#include "core/livepatch_elf.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "debug/probes.h"

namespace duetos::core::livepatch
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_LP_ELF_NOINLINE __declspec(noinline)
#else
#define DUETOS_LP_ELF_NOINLINE __attribute__((noinline))
#endif

constexpr u8 kSignDomain[kKpatchSignDomainBytes] = {
    'D', 'U', 'E', 'T', 'O', 'S', '-', 'D', 'K', 'P', 'T', '-', 'S', 'I', 'G', '-', 'V', '1', '\0',
};

constexpr u8 kPayloadDomain[kKpatchPayloadDomainBytes] = {
    'D', 'U', 'E', 'T', 'O', 'S', '-', 'D', 'K', 'P', 'T', '-', 'P', 'A', 'Y', 'L', 'O', 'A', 'D', '-', 'V', '1', '\0',
};

u16 LoadLe16(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 LoadLe32(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 LoadLe64(const u8* p) noexcept
{
    return static_cast<u64>(p[0]) | (static_cast<u64>(p[1]) << 8u) | (static_cast<u64>(p[2]) << 16u) |
           (static_cast<u64>(p[3]) << 24u) | (static_cast<u64>(p[4]) << 32u) | (static_cast<u64>(p[5]) << 40u) |
           (static_cast<u64>(p[6]) << 48u) | (static_cast<u64>(p[7]) << 56u);
}

i64 LoadLeI64(const u8* p) noexcept
{
    return static_cast<i64>(LoadLe64(p));
}

void StoreLe32(u8* p, u32 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void StoreLe64(u8* p, u64 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[4] = static_cast<u8>((v >> 32u) & 0xFFu);
    p[5] = static_cast<u8>((v >> 40u) & 0xFFu);
    p[6] = static_cast<u8>((v >> 48u) & 0xFFu);
    p[7] = static_cast<u8>((v >> 56u) & 0xFFu);
}

void CopyMem(u8* dst, const u8* src, u64 len) noexcept
{
    for (u64 i = 0ULL; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

bool StrEq(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    u64 i = 0ULL;
    for (;;)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
        ++i;
    }
}

bool HasValidSymbolName(const char (&sym)[kLivePatchSymbolCap]) noexcept
{
    if (sym[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0u; i < kLivePatchSymbolCap; ++i)
    {
        if (sym[i] == '\0')
        {
            return true;
        }
    }
    return false;
}

bool IsPowerOfTwo(u64 v) noexcept
{
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

bool RangeWithin(u64 offset, u64 size, u64 total) noexcept
{
    return (offset <= total) && (size <= (total - offset));
}

bool CheckedAddSigned(u64 base, i64 addend, u64* out) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    if (addend >= 0)
    {
        const u64 delta = static_cast<u64>(addend);
        if (base > (~0ULL - delta))
        {
            return false;
        }
        *out = base + delta;
        return true;
    }
    // Avoid signed overflow on INT64_MIN.
    const u64 mag = static_cast<u64>(-(addend + 1)) + 1ULL;
    if (base < mag)
    {
        return false;
    }
    *out = base - mag;
    return true;
}

bool ComputeRel32Disp(u64 place_va, u64 target_va, u32* out_raw) noexcept
{
    if (out_raw == nullptr)
    {
        return false;
    }
    if (target_va >= place_va)
    {
        const u64 diff = target_va - place_va;
        if (diff > 0x7FFFFFFFULL)
        {
            return false;
        }
        *out_raw = static_cast<u32>(diff);
        return true;
    }
    const u64 diff = place_va - target_va;
    if (diff > 0x80000000ULL)
    {
        return false;
    }
    *out_raw = static_cast<u32>(~static_cast<u32>(diff)) + 1u;
    return true;
}

void Sha256UpdateChunked(crypto::Sha256Ctx& ctx, const u8* data, u64 len) noexcept
{
    constexpr u64 kChunk = 0x40000000ULL;
    u64 off = 0ULL;
    while (off < len)
    {
        const u64 rem = len - off;
        const u32 step = static_cast<u32>((rem > kChunk) ? kChunk : rem);
        crypto::Sha256Update(ctx, data + off, step);
        off += static_cast<u64>(step);
    }
}

void ParseElfEhdr(const u8* buf, Elf64_Ehdr* out) noexcept
{
    for (u32 i = 0u; i < 16u; ++i)
    {
        out->e_ident[i] = buf[i];
    }
    out->e_type = LoadLe16(buf + 16u);
    out->e_machine = LoadLe16(buf + 18u);
    out->e_version = LoadLe32(buf + 20u);
    out->e_entry = LoadLe64(buf + 24u);
    out->e_phoff = LoadLe64(buf + 32u);
    out->e_shoff = LoadLe64(buf + 40u);
    out->e_flags = LoadLe32(buf + 48u);
    out->e_ehsize = LoadLe16(buf + 52u);
    out->e_phentsize = LoadLe16(buf + 54u);
    out->e_phnum = LoadLe16(buf + 56u);
    out->e_shentsize = LoadLe16(buf + 58u);
    out->e_shnum = LoadLe16(buf + 60u);
    out->e_shstrndx = LoadLe16(buf + 62u);
}

void ParseElfShdr(const u8* buf, Elf64_Shdr* out) noexcept
{
    out->sh_name = LoadLe32(buf + 0u);
    out->sh_type = LoadLe32(buf + 4u);
    out->sh_flags = LoadLe64(buf + 8u);
    out->sh_addr = LoadLe64(buf + 16u);
    out->sh_offset = LoadLe64(buf + 24u);
    out->sh_size = LoadLe64(buf + 32u);
    out->sh_link = LoadLe32(buf + 40u);
    out->sh_info = LoadLe32(buf + 44u);
    out->sh_addralign = LoadLe64(buf + 48u);
    out->sh_entsize = LoadLe64(buf + 56u);
}

void ParseElfSym(const u8* buf, Elf64_Sym* out) noexcept
{
    out->st_name = LoadLe32(buf + 0u);
    out->st_info = buf[4u];
    out->st_other = buf[5u];
    out->st_shndx = LoadLe16(buf + 6u);
    out->st_value = LoadLe64(buf + 8u);
    out->st_size = LoadLe64(buf + 16u);
}

void ParseElfRela(const u8* buf, Elf64_Rela* out) noexcept
{
    out->r_offset = LoadLe64(buf + 0u);
    out->r_info = LoadLe64(buf + 8u);
    out->r_addend = LoadLeI64(buf + 16u);
}

bool LoadSectionHeader(const u8* elf, u64 elf_size, const Elf64_Ehdr& ehdr, u16 index, Elf64_Shdr* out) noexcept
{
    if (index >= ehdr.e_shnum || out == nullptr)
    {
        return false;
    }
    const u64 shdr_off = ehdr.e_shoff + (static_cast<u64>(index) * static_cast<u64>(kElf64ShdrSize));
    if (!RangeWithin(shdr_off, kElf64ShdrSize, elf_size))
    {
        return false;
    }
    ParseElfShdr(elf + shdr_off, out);
    return true;
}

bool SetArenaProt(KpatchCodeArena& arena, KpatchArenaProt prot) noexcept
{
    if (arena.set_prot != nullptr)
    {
        if (!arena.set_prot(arena.prot_ctx, arena.base_va, static_cast<u64>(arena.byte_capacity), prot))
        {
            return false;
        }
    }
    arena.prot = prot;
    return true;
}

void ScrubAndUnmapArena(KpatchCodeArena& arena, u64 wipe_len) noexcept
{
    const u64 bounded =
        (wipe_len > static_cast<u64>(arena.byte_capacity)) ? static_cast<u64>(arena.byte_capacity) : wipe_len;
    if (arena.backing != nullptr && bounded > 0ULL)
    {
        if (arena.prot != KpatchArenaProt::ReadWrite)
        {
            (void)SetArenaProt(arena, KpatchArenaProt::ReadWrite);
        }
        crypto::VolatileZero(arena.backing, bounded);
    }
    arena.used_bytes = 0u;
    (void)SetArenaProt(arena, KpatchArenaProt::Unmapped);
}

void UnregisterKcfiEntries(security::kcfi::KcfiRegistry* kcfi_reg, KpatchTransaction& tx) noexcept
{
    if (kcfi_reg != nullptr)
    {
        for (u32 i = tx.registered_kcfi_count; i > 0u; --i)
        {
            (void)kcfi_reg->UnregisterTarget(tx.registered_kcfi_vas[i - 1u]);
            tx.registered_kcfi_vas[i - 1u] = 0ULL;
        }
    }
    tx.registered_kcfi_count = 0u;
}

bool IsInKcfiExecWindow(const security::kcfi::KcfiRegistry& reg, u64 va) noexcept
{
    if (reg.exec_window_size == 0ULL)
    {
        return true;
    }
    return (va >= reg.exec_window_base) && ((va - reg.exec_window_base) < reg.exec_window_size);
}

/// Run the configured trampoline verifier, or the production default (the
/// apply registry's validator, else the global KCFI facade, which refuses
/// unless its owner registered a livepatch arena). Never skips.
security::kcfi::KcfiTrampolineVerdict VerifyPatchTrampoline(const KpatchApplyOptions& opts, u64 patch_site_va,
                                                            u64 target_va, u32 expected_type_hash) noexcept
{
    if (opts.trampoline_verifier.verify != nullptr)
    {
        return opts.trampoline_verifier.verify(opts.trampoline_verifier.ctx, patch_site_va, target_va,
                                               expected_type_hash);
    }
    if (opts.kcfi_reg != nullptr)
    {
        return opts.kcfi_reg->VerifyLivepatchTrampoline(patch_site_va, target_va, expected_type_hash);
    }
    return security::kcfi::KcfiVerifyLivepatchTrampoline(patch_site_va, target_va, expected_type_hash);
}

DUETOS_LP_ELF_NOINLINE bool VerifyHeaderEd25519(const KpatchBundleHeader& hdr,
                                                const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes]) noexcept
{
    u8 sign_msg[kKpatchSignMessageSize] = {};
    if (!BuildKpatchSignMessage(hdr, sign_msg))
    {
        return false;
    }
    return crypto::Ed25519Verify(trusted_pubkey, sign_msg, kKpatchSignMessageSize, hdr.ed25519_sig);
}

DUETOS_LP_ELF_NOINLINE bool VerifyPayloadDigest(const u8* manifest, u64 manifest_size, const u8* elf, u64 elf_size,
                                                const u8 expected[crypto::kSha256DigestBytes]) noexcept
{
    u8 computed[crypto::kSha256DigestBytes] = {};
    crypto::ScopeWipe wipe_digest{computed, sizeof(computed)};
    if (!ComputeKpatchPayloadSha256(manifest, manifest_size, elf, elf_size, computed))
    {
        return false;
    }
    return crypto::ConstTimeEqual(computed, expected, crypto::kSha256DigestBytes);
}

void EmitElfSelfTestPass(const char* detail) noexcept
{
    arch::SerialWrite("[livepatch-elf-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitElfSelfTestFail(const char* reason) noexcept
{
    arch::SerialWrite("[livepatch-elf-selftest] FAIL (");
    arch::SerialWrite(reason);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2104u);
}

// ---------------------------------------------------------------------------
// Precomputed RFC 8032 TEST 1 signed `.kpatch` bundle for LivepatchElfSelfTest
//
// Target:     duetos::selftest::PatchTarget0 @ 0xFFFFFFFF80301000 (len=32)
// KCFI hash:  KcfiTypeHashString("i32(u64)") == 0x8D44447Fu
// Arena VA:   0xFFFFFFFF80310000 (16-byte aligned)
// Relocs (3): R_X86_64_PLT32 -> duetos_lp_helper (0xFFFFFFFF80304000, A=-4)
//             R_X86_64_PC32  -> duetos_lp_data   (0xFFFFFFFF80308000, A=-4)
//             R_X86_64_64    -> patch_entry      (internal +0,        A=+16)
// ---------------------------------------------------------------------------

constexpr u8 kSelfTestPubKey[crypto::kEd25519PublicKeyBytes] = {
    0xD7u, 0x5Au, 0x98u, 0x01u, 0x82u, 0xB1u, 0x0Au, 0xB7u, 0xD5u, 0x4Bu, 0xFEu, 0xD3u, 0xC9u, 0x64u, 0x07u, 0x3Au,
    0x0Eu, 0xE1u, 0x72u, 0xF3u, 0xDAu, 0xA6u, 0x23u, 0x25u, 0xAFu, 0x02u, 0x1Au, 0x68u, 0xF7u, 0x07u, 0x51u, 0x1Au,
};

constexpr u8 kSelfTestSignedBundle[1016] = {
    0x44u, 0x4Bu, 0x50u, 0x54u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xF8u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x90u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x70u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1Au, 0x9Eu, 0xE4u, 0x54u, 0x29u, 0xF4u, 0x1Cu, 0xBBu, 0xEAu, 0x1Au, 0xEEu, 0xE6u, 0x59u, 0x5Eu, 0xEAu, 0xA1u,
    0xCCu, 0x40u, 0x9Fu, 0xACu, 0xAFu, 0x0Bu, 0x80u, 0xF3u, 0xEFu, 0x85u, 0xB4u, 0xA4u, 0xCBu, 0xE9u, 0x0Fu, 0x26u,
    0x5Cu, 0xE5u, 0xA8u, 0x22u, 0x7Bu, 0x47u, 0x89u, 0xA7u, 0x18u, 0x6Fu, 0x4Eu, 0xD0u, 0xA3u, 0x29u, 0xE3u, 0x5Au,
    0xCBu, 0x35u, 0x73u, 0xF3u, 0xDAu, 0x64u, 0xC3u, 0x1Cu, 0x7Cu, 0xE7u, 0x44u, 0x49u, 0x0Au, 0x45u, 0x41u, 0x81u,
    0xD9u, 0x65u, 0xA2u, 0x00u, 0x1Cu, 0x04u, 0x5Du, 0x42u, 0x5Au, 0x31u, 0x6Au, 0xECu, 0xDFu, 0x73u, 0x78u, 0x0Cu,
    0x3Cu, 0xDFu, 0xA9u, 0x3Bu, 0xB8u, 0xC7u, 0xA0u, 0x3Au, 0x49u, 0x3Bu, 0x12u, 0xBCu, 0x47u, 0x5Eu, 0x13u, 0x05u,
    0x01u, 0x00u, 0x04u, 0x21u, 0x01u, 0x00u, 0x00u, 0x00u, 0x64u, 0x75u, 0x65u, 0x74u, 0x6Fu, 0x73u, 0x3Au, 0x3Au,
    0x73u, 0x65u, 0x6Cu, 0x66u, 0x74u, 0x65u, 0x73u, 0x74u, 0x3Au, 0x3Au, 0x50u, 0x61u, 0x74u, 0x63u, 0x68u, 0x54u,
    0x61u, 0x72u, 0x67u, 0x65u, 0x74u, 0x30u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x30u, 0x80u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x7Fu, 0x44u, 0x44u, 0x8Du,
    0x20u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x7Fu, 0x45u, 0x4Cu, 0x46u, 0x02u, 0x01u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x3Eu, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x78u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x06u, 0x00u, 0x01u, 0x00u,
    0x00u, 0x2Eu, 0x73u, 0x68u, 0x73u, 0x74u, 0x72u, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu, 0x74u, 0x65u, 0x78u, 0x74u,
    0x2Eu, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x00u, 0x2Eu, 0x73u, 0x74u, 0x72u, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu,
    0x73u, 0x79u, 0x6Du, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu, 0x72u, 0x65u, 0x6Cu, 0x61u, 0x2Eu, 0x74u, 0x65u, 0x78u,
    0x74u, 0x2Eu, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xE8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0xB9u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xC3u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u,
    0x00u, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x5Fu, 0x65u, 0x6Eu, 0x74u, 0x72u, 0x79u, 0x00u, 0x64u, 0x75u, 0x65u,
    0x74u, 0x6Fu, 0x73u, 0x5Fu, 0x6Cu, 0x70u, 0x5Fu, 0x68u, 0x65u, 0x6Cu, 0x70u, 0x65u, 0x72u, 0x00u, 0x64u, 0x75u,
    0x65u, 0x74u, 0x6Fu, 0x73u, 0x5Fu, 0x6Cu, 0x70u, 0x5Fu, 0x64u, 0x61u, 0x74u, 0x61u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x12u, 0x00u, 0x02u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0Du, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Eu, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0xFCu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0xFCu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0x0Eu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x38u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Bu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x17u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xA0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xD0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x27u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x30u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
};

constexpr u64 kSelfTestTargetVa = 0xFFFFFFFF80301000ULL;
constexpr u64 kSelfTestHelperVa = 0xFFFFFFFF80304000ULL;
constexpr u64 kSelfTestDataVa = 0xFFFFFFFF80308000ULL;
constexpr u64 kSelfTestArenaVa = 0xFFFFFFFF80310000ULL;

struct SelfTestWxTracker
{
    u32 rw_calls;
    u32 rx_calls;
    u32 unmap_calls;
};

bool SelfTestSetProt(void* ctx, u64, u64, KpatchArenaProt prot) noexcept
{
    auto* t = static_cast<SelfTestWxTracker*>(ctx);
    if (t == nullptr)
    {
        return false;
    }
    if (prot == KpatchArenaProt::ReadWrite)
    {
        ++t->rw_calls;
    }
    else if (prot == KpatchArenaProt::ReadExecute)
    {
        ++t->rx_calls;
    }
    else
    {
        ++t->unmap_calls;
    }
    return true;
}

/// Self-test stand-in for the production trampoline validator: the fixture
/// addresses are not real kernel `.text`, so the self-test checks the apply
/// path's call contract (one call per patch, patch site -> staged replacement,
/// declared hash) and its refusal handling, not the KCFI validator itself
/// (host-tested against a fake image `.text`).
struct SelfTestTrampolineCheck
{
    u32 calls;
    u64 last_site;
    u64 last_target;
    u32 last_hash;
    bool reject;
};

security::kcfi::KcfiTrampolineVerdict SelfTestVerifyTrampoline(void* ctx, u64 patch_site_va, u64 target_va,
                                                               u32 expected_type_hash) noexcept
{
    auto* t = static_cast<SelfTestTrampolineCheck*>(ctx);
    if (t == nullptr)
    {
        return security::kcfi::KcfiTrampolineVerdict::OutsideKernelText;
    }
    ++t->calls;
    t->last_site = patch_site_va;
    t->last_target = target_va;
    t->last_hash = expected_type_hash;
    return t->reject ? security::kcfi::KcfiTrampolineVerdict::PrologueHashMismatch
                     : security::kcfi::KcfiTrampolineVerdict::Valid;
}

bool SelfTestResolveSym(void*, const char* name, u64* out_va) noexcept
{
    if (name == nullptr || out_va == nullptr)
    {
        return false;
    }
    if (StrEq(name, "duetos_lp_helper"))
    {
        *out_va = kSelfTestHelperVa;
        return true;
    }
    if (StrEq(name, "duetos_lp_data"))
    {
        *out_va = kSelfTestDataVa;
        return true;
    }
    return false;
}

DUETOS_LP_ELF_NOINLINE const char* RunSelfTestSuite() noexcept
{
    using namespace security::kcfi;

    static KcfiRegistry s_reg;
    static LivePatchLedger s_ledger;
    static KpatchTransaction s_tx;
    static u8 s_arena_buf[256];
    static u8 s_tampered[sizeof(kSelfTestSignedBundle)];
    static u8 s_target_code[16];

    const u8 orig_prologue[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    const u32 target_hash = KcfiTypeHashString("i32(u64)");
    if (target_hash != 0x8D44447Fu)
    {
        return "kcfi-hash-const";
    }

    auto reset_target = [&]() noexcept
    {
        for (u32 i = 0u; i < 16u; ++i)
        {
            s_target_code[i] = 0x90u;
        }
        CopyMem(s_target_code, orig_prologue, kLivePatchJmpSize);
        s_target_code[5] = 0xC3u;
    };

    SelfTestWxTracker wx{};
    KpatchCodeArena arena{};
    arena.backing = s_arena_buf;
    arena.base_va = kSelfTestArenaVa;
    arena.byte_capacity = static_cast<u32>(sizeof(s_arena_buf));
    arena.used_bytes = 0u;
    arena.prot = KpatchArenaProt::Unmapped;
    arena.set_prot = SelfTestSetProt;
    arena.prot_ctx = &wx;

    u8* backings[1] = {s_target_code};

    KpatchApplyOptions opts{};
    opts.trusted_pubkey = kSelfTestPubKey;
    opts.mem_ops = nullptr;
    opts.target_backings = backings;
    opts.target_backing_count = 1u;
    opts.active_rips = nullptr;
    opts.active_rip_count = 0u;
    opts.kcfi_module_id = kKpatchDefaultKcfiModuleId;
    opts.kcfi_reg = &s_reg;
    opts.symbol_resolver = KpatchSymbolResolver{SelfTestResolveSym, nullptr};
    SelfTestTrampolineCheck tramp{};
    opts.trampoline_verifier = KpatchTrampolineVerifier{SelfTestVerifyTrampoline, &tramp};

    // 1. Tampered signature byte must fail closed before touching target/arena.
    reset_target();
    s_reg.Reset(KcfiMode::Enforce);
    if (!s_reg.SetExecutableWindow(0xFFFFFFFF80300000ULL, 0x00100000ULL) ||
        !s_reg.RegisterTarget(kSelfTestTargetVa, target_hash, 1u, true))
    {
        return "reg-init";
    }
    CopyMem(s_tampered, kSelfTestSignedBundle, sizeof(kSelfTestSignedBundle));
    s_tampered[80u] ^= 0x01u;
    if (StageAndCommitKpatchBundle(s_tampered, sizeof(s_tampered), opts, arena, s_ledger, &s_tx) !=
        KpatchStatus::BadSignature)
    {
        return "tampered-sig";
    }
    if (!crypto::ConstTimeEqual(s_target_code, orig_prologue, kLivePatchJmpSize))
    {
        return "tampered-sig-mutated";
    }

    // 2. Tampered ELF payload byte must fail SHA-256 check before ELF parsing.
    CopyMem(s_tampered, kSelfTestSignedBundle, sizeof(kSelfTestSignedBundle));
    s_tampered[260u] ^= 0x80u;
    if (StageAndCommitKpatchBundle(s_tampered, sizeof(s_tampered), opts, arena, s_ledger, &s_tx) !=
        KpatchStatus::BadPayloadHash)
    {
        return "tampered-payload";
    }

    // 3. KCFI target hash mismatch must fail closed.
    s_reg.Reset(KcfiMode::Enforce);
    if (!s_reg.SetExecutableWindow(0xFFFFFFFF80300000ULL, 0x00100000ULL) ||
        !s_reg.RegisterTarget(kSelfTestTargetVa, target_hash ^ 0x55AAu, 1u, true))
    {
        return "kcfi-bad-init";
    }
    if (StageAndCommitKpatchBundle(kSelfTestSignedBundle, sizeof(kSelfTestSignedBundle), opts, arena, s_ledger,
                                   &s_tx) != KpatchStatus::KcfiMismatch)
    {
        return "kcfi-mismatch";
    }
    if (!crypto::ConstTimeEqual(s_target_code, orig_prologue, kLivePatchJmpSize))
    {
        return "kcfi-mutated";
    }

    // 4. Quiescence active-frame collision must fail and roll back KCFI + arena.
    s_reg.Reset(KcfiMode::Enforce);
    if (!s_reg.SetExecutableWindow(0xFFFFFFFF80300000ULL, 0x00100000ULL) ||
        !s_reg.RegisterTarget(kSelfTestTargetVa, target_hash, 1u, true))
    {
        return "quiesce-init";
    }
    const u64 busy_rips[1] = {kSelfTestTargetVa + 8ULL};
    opts.active_rips = busy_rips;
    opts.active_rip_count = 1u;
    if (StageAndCommitKpatchBundle(kSelfTestSignedBundle, sizeof(kSelfTestSignedBundle), opts, arena, s_ledger,
                                   &s_tx) != KpatchStatus::LedgerCommitFailed ||
        s_tx.ledger_status != LivePatchStatus::ActiveFrameCollision)
    {
        return "quiesce-reject";
    }
    if (s_reg.LookupTarget(kSelfTestArenaVa) != nullptr || arena.prot != KpatchArenaProt::Unmapped ||
        !crypto::ConstTimeEqual(s_target_code, orig_prologue, kLivePatchJmpSize))
    {
        return "quiesce-rollback";
    }

    // 5. A trampoline the validator refuses must fail before any target byte
    //    is written and roll back KCFI registration + arena staging.
    const u64 quiet_rips[1] = {kSelfTestTargetVa + 64ULL};
    opts.active_rips = quiet_rips;
    opts.active_rip_count = 1u;
    tramp = SelfTestTrampolineCheck{};
    tramp.reject = true;
    if (StageAndCommitKpatchBundle(kSelfTestSignedBundle, sizeof(kSelfTestSignedBundle), opts, arena, s_ledger,
                                   &s_tx) != KpatchStatus::TrampolineRejected ||
        s_tx.committed)
    {
        return "trampoline-reject";
    }
    if (tramp.calls != 1u || tramp.last_site != kSelfTestTargetVa || tramp.last_target != kSelfTestArenaVa ||
        tramp.last_hash != target_hash || s_reg.LookupTarget(kSelfTestArenaVa) != nullptr ||
        arena.prot != KpatchArenaProt::Unmapped ||
        !crypto::ConstTimeEqual(s_target_code, orig_prologue, kLivePatchJmpSize))
    {
        return "trampoline-reject-rollback";
    }
    tramp = SelfTestTrampolineCheck{};

    // 6. Clean signed commit: verify W^X, 3 relocations, KCFI target, and JMP.
    wx = SelfTestWxTracker{};
    if (StageAndCommitKpatchBundle(kSelfTestSignedBundle, sizeof(kSelfTestSignedBundle), opts, arena, s_ledger,
                                   &s_tx) != KpatchStatus::Ok)
    {
        return "commit";
    }
    if (!s_tx.committed || s_tx.reverted || s_tx.applied_reloc_count != 3u || s_tx.staged_code_bytes != 32u ||
        arena.prot != KpatchArenaProt::ReadExecute || wx.rw_calls == 0u || wx.rx_calls == 0u)
    {
        return "commit-state";
    }
    if (s_reg.CheckCall(kSelfTestArenaVa, target_hash, kSelfTestTargetVa) != KcfiVerdict::Allowed)
    {
        return "kcfi-repl";
    }

    // Check resolved relocations in arena:
    //   [1..4]  R_X86_64_PLT32 -> 0xFFFF3FFB (-0xC005)
    //   [8..11] R_X86_64_PC32  -> 0xFFFF7FF4 (-0x800C)
    //   [14..21] R_X86_64_64   -> kSelfTestArenaVa + 16
    if (LoadLe32(s_arena_buf + 1u) != 0xFFFF3FFBu || LoadLe32(s_arena_buf + 8u) != 0xFFFF7FF4u ||
        LoadLe64(s_arena_buf + 14u) != (kSelfTestArenaVa + 16ULL))
    {
        return "reloc-values";
    }

    u64 decoded_dest = 0ULL;
    if (!LivePatchDecodeJmpRel32(kSelfTestTargetVa, s_target_code, &decoded_dest) || decoded_dest != kSelfTestArenaVa)
    {
        return "jmp-decode";
    }

    if (tramp.calls != 1u || tramp.last_site != kSelfTestTargetVa || tramp.last_target != kSelfTestArenaVa)
    {
        return "trampoline-args";
    }

    // 7. Revert must fail closed if an active RIP is still executing inside the replacement arena.
    const u64 arena_busy_rips[1] = {kSelfTestArenaVa + 4ULL};
    if (RevertKpatchBundle(s_tx, arena, s_ledger, &s_reg, arena_busy_rips, 1u) != KpatchStatus::ActiveFrameCollision)
    {
        return "revert-quiesce";
    }
    if (!s_tx.committed || s_tx.reverted || arena.prot != KpatchArenaProt::ReadExecute ||
        s_reg.LookupTarget(kSelfTestArenaVa) == nullptr || LoadLe32(s_arena_buf + 1u) != 0xFFFF3FFBu)
    {
        return "revert-quiesce-state";
    }

    // 8. Full atomic revert must restore original prologue, unregister KCFI, and wipe arena.
    if (RevertKpatchBundle(s_tx, arena, s_ledger, &s_reg, quiet_rips, 1u) != KpatchStatus::Ok)
    {
        return "revert";
    }
    if (s_tx.committed || !s_tx.reverted || arena.prot != KpatchArenaProt::Unmapped || arena.used_bytes != 0u ||
        s_reg.LookupTarget(kSelfTestArenaVa) != nullptr ||
        !crypto::ConstTimeEqual(s_target_code, orig_prologue, kLivePatchJmpSize) ||
        !crypto::ConstTimeIsZero(s_arena_buf, 32u))
    {
        return "revert-state";
    }

    return nullptr;
}

} // namespace

// ---------------------------------------------------------------------------
// Status stringifier
// ---------------------------------------------------------------------------

const char* KpatchStatusName(KpatchStatus status) noexcept
{
    switch (status)
    {
    case KpatchStatus::Ok:
        return "Ok";
    case KpatchStatus::InvalidArgs:
        return "InvalidArgs";
    case KpatchStatus::BundleTooSmall:
        return "BundleTooSmall";
    case KpatchStatus::BundleTooLarge:
        return "BundleTooLarge";
    case KpatchStatus::BadMagic:
        return "BadMagic";
    case KpatchStatus::UnsupportedVersion:
        return "UnsupportedVersion";
    case KpatchStatus::InvalidFlags:
        return "InvalidFlags";
    case KpatchStatus::InvalidPatchCount:
        return "InvalidPatchCount";
    case KpatchStatus::BadSignature:
        return "BadSignature";
    case KpatchStatus::InvalidSectionBounds:
        return "InvalidSectionBounds";
    case KpatchStatus::OverlappingSections:
        return "OverlappingSections";
    case KpatchStatus::BadPayloadHash:
        return "BadPayloadHash";
    case KpatchStatus::InvalidManifest:
        return "InvalidManifest";
    case KpatchStatus::ElfTooSmall:
        return "ElfTooSmall";
    case KpatchStatus::ElfBadHeader:
        return "ElfBadHeader";
    case KpatchStatus::ElfNotRelocatable:
        return "ElfNotRelocatable";
    case KpatchStatus::ElfBadMachine:
        return "ElfBadMachine";
    case KpatchStatus::ElfBadSectionTable:
        return "ElfBadSectionTable";
    case KpatchStatus::ElfMissingTextPatch:
        return "ElfMissingTextPatch";
    case KpatchStatus::ElfWritableExecutable:
        return "ElfWritableExecutable";
    case KpatchStatus::ElfBadSymtab:
        return "ElfBadSymtab";
    case KpatchStatus::ElfBadRelocSection:
        return "ElfBadRelocSection";
    case KpatchStatus::ElfRelocOutOfBounds:
        return "ElfRelocOutOfBounds";
    case KpatchStatus::ElfUnsupportedReloc:
        return "ElfUnsupportedReloc";
    case KpatchStatus::ElfRelocOverflow:
        return "ElfRelocOverflow";
    case KpatchStatus::ElfUnalignedSymbol:
        return "ElfUnalignedSymbol";
    case KpatchStatus::ElfUnresolvedSymbol:
        return "ElfUnresolvedSymbol";
    case KpatchStatus::ArenaTooSmall:
        return "ArenaTooSmall";
    case KpatchStatus::ArenaNotCanonical:
        return "ArenaNotCanonical";
    case KpatchStatus::ArenaProtFailed:
        return "ArenaProtFailed";
    case KpatchStatus::KcfiRequired:
        return "KcfiRequired";
    case KpatchStatus::KcfiMismatch:
        return "KcfiMismatch";
    case KpatchStatus::KcfiRegisterFailed:
        return "KcfiRegisterFailed";
    case KpatchStatus::LedgerStageFailed:
        return "LedgerStageFailed";
    case KpatchStatus::LedgerCommitFailed:
        return "LedgerCommitFailed";
    case KpatchStatus::LedgerRollbackFailed:
        return "LedgerRollbackFailed";
    case KpatchStatus::NotApplied:
        return "NotApplied";
    case KpatchStatus::ActiveFrameCollision:
        return "ActiveFrameCollision";
    case KpatchStatus::TrampolineRejected:
        return "TrampolineRejected";
    }
    return "Unknown";
}

// ---------------------------------------------------------------------------
// Wire codec & cryptographic helpers
// ---------------------------------------------------------------------------

bool SerializeKpatchHeader(const KpatchBundleHeader& hdr, u8 out[kKpatchHeaderWireSize]) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    CopyMem(out + 0u, hdr.magic, 4ULL);
    StoreLe32(out + 4u, hdr.version);
    StoreLe32(out + 8u, hdr.flags);
    StoreLe32(out + 12u, hdr.patch_count);
    StoreLe64(out + 16u, hdr.elf_offset);
    StoreLe64(out + 24u, hdr.elf_size);
    StoreLe64(out + 32u, hdr.manifest_offset);
    StoreLe64(out + 40u, hdr.manifest_size);
    CopyMem(out + 48u, hdr.payload_sha256, crypto::kSha256DigestBytes);
    CopyMem(out + 80u, hdr.ed25519_sig, crypto::kEd25519SignatureBytes);
    return true;
}

bool ParseKpatchHeader(const u8* buf, u64 len, KpatchBundleHeader* out) noexcept
{
    if (buf == nullptr || out == nullptr || len < kKpatchHeaderWireSize)
    {
        return false;
    }
    CopyMem(out->magic, buf + 0u, 4ULL);
    out->version = LoadLe32(buf + 4u);
    out->flags = LoadLe32(buf + 8u);
    out->patch_count = LoadLe32(buf + 12u);
    out->elf_offset = LoadLe64(buf + 16u);
    out->elf_size = LoadLe64(buf + 24u);
    out->manifest_offset = LoadLe64(buf + 32u);
    out->manifest_size = LoadLe64(buf + 40u);
    CopyMem(out->payload_sha256, buf + 48u, crypto::kSha256DigestBytes);
    CopyMem(out->ed25519_sig, buf + 80u, crypto::kEd25519SignatureBytes);
    return true;
}

bool SerializeKpatchPatchDesc(const KpatchPatchDesc& desc, u8 out[kKpatchDescWireSize]) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    StoreLe32(out + 0u, desc.patch_id);
    StoreLe32(out + 4u, desc.version);
    for (u32 i = 0u; i < kLivePatchSymbolCap; ++i)
    {
        out[8u + i] = static_cast<u8>(desc.target_symbol[i]);
    }
    StoreLe64(out + 72u, desc.target_addr);
    StoreLe64(out + 80u, desc.sym_offset_in_elf);
    StoreLe32(out + 88u, desc.target_len);
    StoreLe32(out + 92u, desc.kcfi_type_hash);
    StoreLe32(out + 96u, desc.replacement_size);
    CopyMem(out + 100u, desc.expected_prologue, kLivePatchJmpSize);
    CopyMem(out + 105u, desc.reserved, 7ULL);
    return true;
}

bool ParseKpatchPatchDesc(const u8* buf, u64 len, KpatchPatchDesc* out) noexcept
{
    if (buf == nullptr || out == nullptr || len < kKpatchDescWireSize)
    {
        return false;
    }
    out->patch_id = LoadLe32(buf + 0u);
    out->version = LoadLe32(buf + 4u);
    for (u32 i = 0u; i < kLivePatchSymbolCap; ++i)
    {
        out->target_symbol[i] = static_cast<char>(buf[8u + i]);
    }
    out->target_addr = LoadLe64(buf + 72u);
    out->sym_offset_in_elf = LoadLe64(buf + 80u);
    out->target_len = LoadLe32(buf + 88u);
    out->kcfi_type_hash = LoadLe32(buf + 92u);
    out->replacement_size = LoadLe32(buf + 96u);
    CopyMem(out->expected_prologue, buf + 100u, kLivePatchJmpSize);
    CopyMem(out->reserved, buf + 105u, 7ULL);

    for (u32 i = 0u; i < 7u; ++i)
    {
        if (out->reserved[i] != static_cast<u8>(0u))
        {
            return false;
        }
    }
    return true;
}

bool ComputeKpatchPayloadSha256(const u8* manifest, u64 manifest_size, const u8* elf, u64 elf_size,
                                u8 out[crypto::kSha256DigestBytes]) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    if ((manifest_size > 0ULL && manifest == nullptr) || (elf_size > 0ULL && elf == nullptr))
    {
        return false;
    }

    crypto::Sha256Ctx ctx{};
    crypto::ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, kPayloadDomain, kKpatchPayloadDomainBytes);

    u8 len_buf[8] = {};
    StoreLe64(len_buf, manifest_size);
    crypto::Sha256Update(ctx, len_buf, 8u);
    if (manifest_size > 0ULL)
    {
        Sha256UpdateChunked(ctx, manifest, manifest_size);
    }

    StoreLe64(len_buf, elf_size);
    crypto::Sha256Update(ctx, len_buf, 8u);
    if (elf_size > 0ULL)
    {
        Sha256UpdateChunked(ctx, elf, elf_size);
    }

    crypto::Sha256Final(ctx, out);
    return true;
}

bool BuildKpatchSignMessage(const KpatchBundleHeader& hdr, u8 out[kKpatchSignMessageSize]) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    u8 wire_hdr[kKpatchHeaderWireSize] = {};
    if (!SerializeKpatchHeader(hdr, wire_hdr))
    {
        return false;
    }
    CopyMem(out, kSignDomain, kKpatchSignDomainBytes);
    CopyMem(out + kKpatchSignDomainBytes, wire_hdr, kKpatchSignedHeaderBytes);
    return true;
}

// ---------------------------------------------------------------------------
// Fail-closed cryptographic bundle verification
// ---------------------------------------------------------------------------

KpatchStatus VerifyKpatchBundle(const u8* bundle, u64 bundle_len,
                                const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes],
                                KpatchVerifiedBundle* out_verified) noexcept
{
    if (bundle == nullptr || trusted_pubkey == nullptr)
    {
        return KpatchStatus::InvalidArgs;
    }
    if (bundle_len < kKpatchHeaderWireSize)
    {
        return KpatchStatus::BundleTooSmall;
    }
    if (bundle_len > kKpatchMaxBundleSize)
    {
        return KpatchStatus::BundleTooLarge;
    }

    KpatchBundleHeader hdr{};
    if (!ParseKpatchHeader(bundle, bundle_len, &hdr))
    {
        return KpatchStatus::BundleTooSmall;
    }

    if (hdr.magic[0] != kKpatchMagic[0] || hdr.magic[1] != kKpatchMagic[1] || hdr.magic[2] != kKpatchMagic[2] ||
        hdr.magic[3] != kKpatchMagic[3])
    {
        return KpatchStatus::BadMagic;
    }
    if (hdr.version != kKpatchVersion)
    {
        return KpatchStatus::UnsupportedVersion;
    }
    if ((hdr.flags & ~kKpatchKnownFlagsMask) != 0u)
    {
        return KpatchStatus::InvalidFlags;
    }
    if (hdr.patch_count == 0u || hdr.patch_count > kMaxLivePatchOps)
    {
        return KpatchStatus::InvalidPatchCount;
    }

    // Step 1: Fail-closed Ed25519 signature check over header metadata +
    // payload_sha256 BEFORE trusting any section offsets or ELF headers.
    if (!VerifyHeaderEd25519(hdr, trusted_pubkey))
    {
        return KpatchStatus::BadSignature;
    }

    // Step 2: Overflow-free section bounds and non-overlap checks.
    const u64 expected_manifest_size = static_cast<u64>(hdr.patch_count) * static_cast<u64>(kKpatchDescWireSize);
    if (hdr.manifest_size != expected_manifest_size || hdr.manifest_offset < kKpatchHeaderWireSize ||
        !RangeWithin(hdr.manifest_offset, hdr.manifest_size, bundle_len))
    {
        return KpatchStatus::InvalidSectionBounds;
    }
    if (hdr.elf_size < kElf64EhdrSize || hdr.elf_size > kKpatchMaxElfSize || hdr.elf_offset < kKpatchHeaderWireSize ||
        !RangeWithin(hdr.elf_offset, hdr.elf_size, bundle_len))
    {
        return KpatchStatus::InvalidSectionBounds;
    }

    const u64 manifest_end = hdr.manifest_offset + hdr.manifest_size;
    const u64 elf_end = hdr.elf_offset + hdr.elf_size;
    if ((hdr.manifest_offset < elf_end) && (hdr.elf_offset < manifest_end))
    {
        return KpatchStatus::OverlappingSections;
    }

    const u8* manifest_ptr = bundle + hdr.manifest_offset;
    const u8* elf_ptr = bundle + hdr.elf_offset;

    // Step 3: Constant-time SHA-256 verification over manifest + ELF bytes
    // BEFORE reading any manifest entries or ELF structures.
    if (!VerifyPayloadDigest(manifest_ptr, hdr.manifest_size, elf_ptr, hdr.elf_size, hdr.payload_sha256))
    {
        return KpatchStatus::BadPayloadHash;
    }

    if (out_verified != nullptr)
    {
        out_verified->header = hdr;
        out_verified->manifest_bytes = manifest_ptr;
        out_verified->manifest_size = hdr.manifest_size;
        out_verified->elf_bytes = elf_ptr;
        out_verified->elf_size = hdr.elf_size;
    }
    return KpatchStatus::Ok;
}

// ---------------------------------------------------------------------------
// Strict bounds-checked ELF64 ET_REL parser & relocator
// ---------------------------------------------------------------------------

KpatchStatus ValidateKpatchElf(const u8* elf, u64 elf_size, KpatchElfView* out_view) noexcept
{
    if (elf == nullptr || out_view == nullptr)
    {
        return KpatchStatus::InvalidArgs;
    }
    *out_view = KpatchElfView{};

    if (elf_size < kElf64EhdrSize)
    {
        return KpatchStatus::ElfTooSmall;
    }
    if (elf_size > kKpatchMaxElfSize)
    {
        return KpatchStatus::ElfBadHeader;
    }

    Elf64_Ehdr ehdr{};
    ParseElfEhdr(elf, &ehdr);

    if (ehdr.e_ident[0] != kElfMagic0 || ehdr.e_ident[1] != kElfMagic1 || ehdr.e_ident[2] != kElfMagic2 ||
        ehdr.e_ident[3] != kElfMagic3)
    {
        return KpatchStatus::ElfBadHeader;
    }
    if (ehdr.e_ident[4] != kElfClass64 || ehdr.e_ident[5] != kElfData2Lsb || ehdr.e_ident[6] != kElfEvCurrent ||
        ehdr.e_version != kElfEvCurrent || static_cast<u32>(ehdr.e_ehsize) != kElf64EhdrSize)
    {
        return KpatchStatus::ElfBadHeader;
    }
    if (ehdr.e_type != kElfEtRel)
    {
        return KpatchStatus::ElfNotRelocatable;
    }
    if (ehdr.e_machine != kElfEmX86_64)
    {
        return KpatchStatus::ElfBadMachine;
    }
    if (static_cast<u32>(ehdr.e_shentsize) != kElf64ShdrSize || ehdr.e_shnum < static_cast<u16>(2u) ||
        static_cast<u32>(ehdr.e_shnum) > kKpatchMaxSections || ehdr.e_shoff < kElf64EhdrSize)
    {
        return KpatchStatus::ElfBadSectionTable;
    }

    const u64 sh_table_bytes = static_cast<u64>(ehdr.e_shnum) * static_cast<u64>(kElf64ShdrSize);
    if (!RangeWithin(ehdr.e_shoff, sh_table_bytes, elf_size))
    {
        return KpatchStatus::ElfBadSectionTable;
    }
    if (ehdr.e_shstrndx == kElfShnUndef || ehdr.e_shstrndx >= ehdr.e_shnum)
    {
        return KpatchStatus::ElfBadSectionTable;
    }

    Elf64_Shdr sh0{};
    if (!LoadSectionHeader(elf, elf_size, ehdr, 0u, &sh0) || sh0.sh_type != kElfShtNull)
    {
        return KpatchStatus::ElfBadSectionTable;
    }

    Elf64_Shdr shstr{};
    if (!LoadSectionHeader(elf, elf_size, ehdr, ehdr.e_shstrndx, &shstr) || shstr.sh_type != kElfShtStrtab ||
        shstr.sh_size == 0ULL || !RangeWithin(shstr.sh_offset, shstr.sh_size, elf_size))
    {
        return KpatchStatus::ElfBadSectionTable;
    }
    if (elf[shstr.sh_offset + shstr.sh_size - 1ULL] != static_cast<u8>(0u))
    {
        return KpatchStatus::ElfBadSectionTable;
    }

    bool found_text = false;
    u16 text_shndx = 0u;
    Elf64_Shdr text_shdr{};

    bool found_symtab = false;
    u16 symtab_shndx = 0u;
    Elf64_Shdr symtab_shdr{};

    bool found_rela = false;
    u16 rela_shndx = 0u;
    Elf64_Shdr rela_shdr{};

    for (u16 idx = 1u; idx < ehdr.e_shnum; ++idx)
    {
        Elf64_Shdr sh{};
        if (!LoadSectionHeader(elf, elf_size, ehdr, idx, &sh))
        {
            return KpatchStatus::ElfBadSectionTable;
        }
        if (sh.sh_type != kElfShtNull && sh.sh_type != kElfShtNobits)
        {
            if (!RangeWithin(sh.sh_offset, sh.sh_size, elf_size))
            {
                return KpatchStatus::ElfBadSectionTable;
            }
        }
        if (sh.sh_addralign != 0ULL && (!IsPowerOfTwo(sh.sh_addralign) || sh.sh_addralign > 4096ULL))
        {
            return KpatchStatus::ElfBadSectionTable;
        }
        if (static_cast<u64>(sh.sh_name) >= shstr.sh_size)
        {
            return KpatchStatus::ElfBadSectionTable;
        }

        const char* sec_name = reinterpret_cast<const char*>(elf + shstr.sh_offset + sh.sh_name);
        if (StrEq(sec_name, ".text.patch"))
        {
            if (found_text)
            {
                return KpatchStatus::ElfBadSectionTable;
            }
            if (sh.sh_type != kElfShtProgbits || sh.sh_size == 0ULL || sh.sh_size > kKpatchMaxCodeBytes)
            {
                return KpatchStatus::ElfMissingTextPatch;
            }
            if ((sh.sh_flags & kElfShfWrite) != 0ULL)
            {
                return KpatchStatus::ElfWritableExecutable;
            }
            if ((sh.sh_flags & (kElfShfAlloc | kElfShfExecInstr)) != (kElfShfAlloc | kElfShfExecInstr))
            {
                return KpatchStatus::ElfMissingTextPatch;
            }
            found_text = true;
            text_shndx = idx;
            text_shdr = sh;
        }
        else if (sh.sh_type == kElfShtSymtab)
        {
            if (found_symtab)
            {
                return KpatchStatus::ElfBadSymtab;
            }
            found_symtab = true;
            symtab_shndx = idx;
            symtab_shdr = sh;
        }
    }

    if (!found_text)
    {
        return KpatchStatus::ElfMissingTextPatch;
    }

    // Locate any relocation section targeting `.text.patch` (reject SHT_REL).
    for (u16 idx = 1u; idx < ehdr.e_shnum; ++idx)
    {
        Elf64_Shdr sh{};
        if (!LoadSectionHeader(elf, elf_size, ehdr, idx, &sh))
        {
            return KpatchStatus::ElfBadSectionTable;
        }
        if (sh.sh_type == kElfShtRel && sh.sh_info == static_cast<u32>(text_shndx))
        {
            return KpatchStatus::ElfBadRelocSection;
        }
        if (sh.sh_type == kElfShtRela && sh.sh_info == static_cast<u32>(text_shndx))
        {
            if (found_rela)
            {
                return KpatchStatus::ElfBadRelocSection;
            }
            found_rela = true;
            rela_shndx = idx;
            rela_shdr = sh;
        }
    }

    const u64 text_align = (text_shdr.sh_addralign > 0ULL) ? text_shdr.sh_addralign : 1ULL;

    u16 strtab_shndx = 0u;
    Elf64_Shdr strtab_shdr{};
    u32 sym_count = 0u;

    if (found_symtab)
    {
        if (symtab_shdr.sh_entsize != kElf64SymSize || symtab_shdr.sh_size == 0ULL ||
            (symtab_shdr.sh_size % kElf64SymSize) != 0ULL)
        {
            return KpatchStatus::ElfBadSymtab;
        }
        const u64 raw_sym_count = symtab_shdr.sh_size / kElf64SymSize;
        if (raw_sym_count == 0ULL || raw_sym_count > static_cast<u64>(kKpatchMaxSymbols))
        {
            return KpatchStatus::ElfBadSymtab;
        }
        sym_count = static_cast<u32>(raw_sym_count);

        if (symtab_shdr.sh_link == 0u || symtab_shdr.sh_link >= static_cast<u32>(ehdr.e_shnum))
        {
            return KpatchStatus::ElfBadSymtab;
        }
        strtab_shndx = static_cast<u16>(symtab_shdr.sh_link);
        if (!LoadSectionHeader(elf, elf_size, ehdr, strtab_shndx, &strtab_shdr) ||
            strtab_shdr.sh_type != kElfShtStrtab || strtab_shdr.sh_size == 0ULL ||
            !RangeWithin(strtab_shdr.sh_offset, strtab_shdr.sh_size, elf_size) ||
            elf[strtab_shdr.sh_offset + strtab_shdr.sh_size - 1ULL] != static_cast<u8>(0u))
        {
            return KpatchStatus::ElfBadSymtab;
        }

        for (u32 s = 0u; s < sym_count; ++s)
        {
            Elf64_Sym sym{};
            ParseElfSym(elf + symtab_shdr.sh_offset + (static_cast<u64>(s) * kElf64SymSize), &sym);
            if (static_cast<u64>(sym.st_name) >= strtab_shdr.sh_size)
            {
                return KpatchStatus::ElfBadSymtab;
            }
            if (sym.st_shndx == text_shndx)
            {
                if (!RangeWithin(sym.st_value, sym.st_size, text_shdr.sh_size))
                {
                    return KpatchStatus::ElfBadSymtab;
                }
                if (Elf64SymType(sym.st_info) == kElfSttFunc && text_align > 1ULL &&
                    (sym.st_value & (text_align - 1ULL)) != 0ULL)
                {
                    return KpatchStatus::ElfUnalignedSymbol;
                }
            }
        }
    }

    u32 rela_count = 0u;
    if (found_rela)
    {
        if (!found_symtab || rela_shdr.sh_link != static_cast<u32>(symtab_shndx))
        {
            return KpatchStatus::ElfBadRelocSection;
        }
        if (rela_shdr.sh_entsize != kElf64RelaSize || (rela_shdr.sh_size % kElf64RelaSize) != 0ULL)
        {
            return KpatchStatus::ElfBadRelocSection;
        }
        const u64 raw_rela_count = rela_shdr.sh_size / kElf64RelaSize;
        if (raw_rela_count > static_cast<u64>(kKpatchMaxRelocs))
        {
            return KpatchStatus::ElfBadRelocSection;
        }
        rela_count = static_cast<u32>(raw_rela_count);

        for (u32 r = 0u; r < rela_count; ++r)
        {
            Elf64_Rela rela{};
            ParseElfRela(elf + rela_shdr.sh_offset + (static_cast<u64>(r) * kElf64RelaSize), &rela);

            const u32 r_type = Elf64RelType(rela.r_info);
            const u32 sym_idx = Elf64RelSym(rela.r_info);

            u64 patch_width = 0ULL;
            if (r_type == kElfRelX86_64_64)
            {
                patch_width = 8ULL;
            }
            else if (r_type == kElfRelX86_64_PC32 || r_type == kElfRelX86_64_PLT32)
            {
                patch_width = 4ULL;
            }
            else
            {
                return KpatchStatus::ElfUnsupportedReloc;
            }

            if (!RangeWithin(rela.r_offset, patch_width, text_shdr.sh_size))
            {
                return KpatchStatus::ElfRelocOutOfBounds;
            }
            if (sym_idx == 0u || sym_idx >= sym_count)
            {
                return KpatchStatus::ElfRelocOutOfBounds;
            }

            Elf64_Sym sym{};
            ParseElfSym(elf + symtab_shdr.sh_offset + (static_cast<u64>(sym_idx) * kElf64SymSize), &sym);
            if (sym.st_shndx != text_shndx && sym.st_shndx != kElfShnAbs && sym.st_shndx != kElfShnUndef)
            {
                return KpatchStatus::ElfBadSymtab;
            }
        }
    }

    out_view->text_bytes = elf + text_shdr.sh_offset;
    out_view->text_size = text_shdr.sh_size;
    out_view->text_align = text_align;
    out_view->text_shndx = text_shndx;
    out_view->symtab_shndx = symtab_shndx;
    out_view->strtab_shndx = strtab_shndx;
    out_view->rela_shndx = rela_shndx;
    out_view->sym_count = sym_count;
    out_view->rela_count = rela_count;
    out_view->has_symtab = found_symtab;
    out_view->has_rela = found_rela;
    return KpatchStatus::Ok;
}

KpatchStatus StageAndRelocateKpatchElf(const u8* elf, u64 elf_size, const KpatchElfView& view, KpatchCodeArena& arena,
                                       const KpatchSymbolResolver* resolver, u32* out_reloc_count) noexcept
{
    if (out_reloc_count != nullptr)
    {
        *out_reloc_count = 0u;
    }
    if (elf == nullptr || view.text_bytes == nullptr || view.text_size == 0ULL ||
        view.text_size > kKpatchMaxCodeBytes || arena.backing == nullptr || arena.byte_capacity == 0u)
    {
        return KpatchStatus::InvalidArgs;
    }
    if (view.text_size > static_cast<u64>(arena.byte_capacity))
    {
        return KpatchStatus::ArenaTooSmall;
    }
    if (arena.base_va == 0ULL || !security::kcfi::KcfiIsCanonicalVa(arena.base_va) ||
        arena.base_va > (~0ULL - static_cast<u64>(arena.byte_capacity)) ||
        !security::kcfi::KcfiIsCanonicalVa(arena.base_va + static_cast<u64>(arena.byte_capacity) - 1ULL))
    {
        return KpatchStatus::ArenaNotCanonical;
    }
    if (view.text_align > 1ULL &&
        (!IsPowerOfTwo(view.text_align) || (arena.base_va & (view.text_align - 1ULL)) != 0ULL))
    {
        return KpatchStatus::ElfUnalignedSymbol;
    }

    // W^X step 1: stage into ReadWrite arena before copying/relocating.
    if (!SetArenaProt(arena, KpatchArenaProt::ReadWrite))
    {
        return KpatchStatus::ArenaProtFailed;
    }
    CopyMem(arena.backing, view.text_bytes, view.text_size);

    u32 applied = 0u;
    if (view.has_rela && view.rela_count > 0u)
    {
        if (elf_size < kElf64EhdrSize || !view.has_symtab)
        {
            ScrubAndUnmapArena(arena, view.text_size);
            return KpatchStatus::ElfBadRelocSection;
        }
        Elf64_Ehdr ehdr{};
        ParseElfEhdr(elf, &ehdr);

        Elf64_Shdr rela_shdr{};
        Elf64_Shdr symtab_shdr{};
        Elf64_Shdr strtab_shdr{};
        if (!LoadSectionHeader(elf, elf_size, ehdr, view.rela_shndx, &rela_shdr) ||
            !LoadSectionHeader(elf, elf_size, ehdr, view.symtab_shndx, &symtab_shdr) ||
            !LoadSectionHeader(elf, elf_size, ehdr, view.strtab_shndx, &strtab_shdr))
        {
            ScrubAndUnmapArena(arena, view.text_size);
            return KpatchStatus::ElfBadRelocSection;
        }
        if (!RangeWithin(rela_shdr.sh_offset, static_cast<u64>(view.rela_count) * kElf64RelaSize, elf_size) ||
            !RangeWithin(symtab_shdr.sh_offset, static_cast<u64>(view.sym_count) * kElf64SymSize, elf_size) ||
            !RangeWithin(strtab_shdr.sh_offset, strtab_shdr.sh_size, elf_size) || strtab_shdr.sh_size == 0ULL ||
            elf[strtab_shdr.sh_offset + strtab_shdr.sh_size - 1ULL] != static_cast<u8>(0u))
        {
            ScrubAndUnmapArena(arena, view.text_size);
            return KpatchStatus::ElfBadRelocSection;
        }

        for (u32 r = 0u; r < view.rela_count; ++r)
        {
            Elf64_Rela rela{};
            ParseElfRela(elf + rela_shdr.sh_offset + (static_cast<u64>(r) * kElf64RelaSize), &rela);

            const u32 r_type = Elf64RelType(rela.r_info);
            const u32 sym_idx = Elf64RelSym(rela.r_info);
            if (sym_idx == 0u || sym_idx >= view.sym_count)
            {
                ScrubAndUnmapArena(arena, view.text_size);
                return KpatchStatus::ElfRelocOutOfBounds;
            }

            Elf64_Sym sym{};
            ParseElfSym(elf + symtab_shdr.sh_offset + (static_cast<u64>(sym_idx) * kElf64SymSize), &sym);

            u64 sym_va = 0ULL;
            if (sym.st_shndx == view.text_shndx)
            {
                if (sym.st_value > view.text_size)
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfBadSymtab;
                }
                sym_va = arena.base_va + sym.st_value;
            }
            else if (sym.st_shndx == kElfShnAbs)
            {
                sym_va = sym.st_value;
            }
            else if (sym.st_shndx == kElfShnUndef)
            {
                if (static_cast<u64>(sym.st_name) >= strtab_shdr.sh_size)
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfBadSymtab;
                }
                const char* sym_name = reinterpret_cast<const char*>(elf + strtab_shdr.sh_offset + sym.st_name);
                if (sym_name[0] == '\0' || resolver == nullptr || resolver->resolve == nullptr ||
                    !resolver->resolve(resolver->ctx, sym_name, &sym_va) || sym_va == 0ULL ||
                    !security::kcfi::KcfiIsCanonicalVa(sym_va))
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfUnresolvedSymbol;
                }
            }
            else
            {
                ScrubAndUnmapArena(arena, view.text_size);
                return KpatchStatus::ElfBadSymtab;
            }

            if (r_type == kElfRelX86_64_64)
            {
                if (!RangeWithin(rela.r_offset, 8ULL, view.text_size))
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfRelocOutOfBounds;
                }
                u64 resolved = 0ULL;
                if (!CheckedAddSigned(sym_va, rela.r_addend, &resolved))
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfRelocOverflow;
                }
                StoreLe64(arena.backing + rela.r_offset, resolved);
                ++applied;
            }
            else if (r_type == kElfRelX86_64_PC32 || r_type == kElfRelX86_64_PLT32)
            {
                if (!RangeWithin(rela.r_offset, 4ULL, view.text_size))
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfRelocOutOfBounds;
                }
                u64 target = 0ULL;
                if (!CheckedAddSigned(sym_va, rela.r_addend, &target))
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfRelocOverflow;
                }
                const u64 place_va = arena.base_va + rela.r_offset;
                u32 disp_raw = 0u;
                if (!ComputeRel32Disp(place_va, target, &disp_raw))
                {
                    ScrubAndUnmapArena(arena, view.text_size);
                    return KpatchStatus::ElfRelocOverflow;
                }
                StoreLe32(arena.backing + rela.r_offset, disp_raw);
                ++applied;
            }
            else
            {
                ScrubAndUnmapArena(arena, view.text_size);
                return KpatchStatus::ElfUnsupportedReloc;
            }
        }
    }

    arena.used_bytes = static_cast<u32>(view.text_size);

    // W^X step 2: seal arena as ReadExecute BEFORE exposing code to execution.
    if (!SetArenaProt(arena, KpatchArenaProt::ReadExecute))
    {
        ScrubAndUnmapArena(arena, view.text_size);
        return KpatchStatus::ArenaProtFailed;
    }

    if (out_reloc_count != nullptr)
    {
        *out_reloc_count = applied;
    }
    return KpatchStatus::Ok;
}

// ---------------------------------------------------------------------------
// Atomic end-to-end bundle driver
// ---------------------------------------------------------------------------

KpatchStatus StageAndCommitKpatchBundle(const u8* bundle, u64 bundle_len, const KpatchApplyOptions& opts,
                                        KpatchCodeArena& arena, LivePatchLedger& ledger,
                                        KpatchTransaction* out_tx) noexcept
{
    if (out_tx == nullptr)
    {
        return KpatchStatus::InvalidArgs;
    }
    *out_tx = KpatchTransaction{};

    auto fail = [&](KpatchStatus st, LivePatchStatus lp = LivePatchStatus::Ok) noexcept -> KpatchStatus
    {
        out_tx->status = st;
        out_tx->ledger_status = lp;
        return st;
    };

    if (bundle == nullptr || opts.trusted_pubkey == nullptr || arena.backing == nullptr || arena.byte_capacity == 0u)
    {
        return fail(KpatchStatus::InvalidArgs);
    }
    if (arena.base_va == 0ULL || !security::kcfi::KcfiIsCanonicalVa(arena.base_va) ||
        arena.base_va > (~0ULL - static_cast<u64>(arena.byte_capacity)) ||
        !security::kcfi::KcfiIsCanonicalVa(arena.base_va + static_cast<u64>(arena.byte_capacity) - 1ULL))
    {
        return fail(KpatchStatus::ArenaNotCanonical);
    }

    if (opts.target_backings == nullptr && opts.target_backing_count != 0u)
    {
        return fail(KpatchStatus::InvalidArgs);
    }

    // 1. Fail-closed Ed25519 signature + SHA-256 verification.
    KpatchVerifiedBundle verified{};
    const KpatchStatus vstatus = VerifyKpatchBundle(bundle, bundle_len, opts.trusted_pubkey, &verified);
    if (vstatus != KpatchStatus::Ok)
    {
        return fail(vstatus);
    }

    if (opts.target_backings != nullptr && opts.target_backing_count < verified.header.patch_count)
    {
        return fail(KpatchStatus::InvalidArgs);
    }

    if ((verified.header.flags & kKpatchFlagRequireKcfi) != 0u && opts.kcfi_reg == nullptr)
    {
        return fail(KpatchStatus::KcfiRequired);
    }

    // 2. Strict read-only ELF64 ET_REL structural validation.
    KpatchElfView elf_view{};
    const KpatchStatus estatus = ValidateKpatchElf(verified.elf_bytes, verified.elf_size, &elf_view);
    if (estatus != KpatchStatus::Ok)
    {
        return fail(estatus);
    }
    if (elf_view.text_size > static_cast<u64>(arena.byte_capacity))
    {
        return fail(KpatchStatus::ArenaTooSmall);
    }

    const u64 required_align = ((verified.header.flags & kKpatchFlagStrictAlign) != 0u && elf_view.text_align < 16ULL)
                                   ? 16ULL
                                   : elf_view.text_align;
    if (required_align > 1ULL && (arena.base_va & (required_align - 1ULL)) != 0ULL)
    {
        return fail(KpatchStatus::ElfUnalignedSymbol);
    }

    // 3. Read-only manifest + KCFI pre-flight pass BEFORE mutating arena/KCFI/ledger.
    for (u32 i = 0u; i < verified.header.patch_count; ++i)
    {
        KpatchPatchDesc desc{};
        const u64 desc_off = static_cast<u64>(i) * static_cast<u64>(kKpatchDescWireSize);
        if (!ParseKpatchPatchDesc(verified.manifest_bytes + desc_off, verified.manifest_size - desc_off, &desc))
        {
            return fail(KpatchStatus::InvalidManifest);
        }
        if (desc.patch_id == 0u || desc.version == 0u || desc.target_len < kLivePatchJmpSize ||
            desc.replacement_size == 0u || !HasValidSymbolName(desc.target_symbol))
        {
            return fail(KpatchStatus::InvalidManifest);
        }
        if (!RangeWithin(desc.sym_offset_in_elf, static_cast<u64>(desc.replacement_size), elf_view.text_size))
        {
            return fail(KpatchStatus::InvalidManifest);
        }
        if (required_align > 1ULL && (desc.sym_offset_in_elf & (required_align - 1ULL)) != 0ULL)
        {
            return fail(KpatchStatus::ElfUnalignedSymbol);
        }

        const u64 repl_va = arena.base_va + desc.sym_offset_in_elf;
        LivePatchPackage probe_pkg{};
        probe_pkg.patch_id = desc.patch_id;
        probe_pkg.version = desc.version;
        for (u32 c = 0u; c < kLivePatchSymbolCap; ++c)
        {
            probe_pkg.target_symbol[c] = desc.target_symbol[c];
        }
        probe_pkg.target_addr = desc.target_addr;
        probe_pkg.replacement_addr = repl_va;
        probe_pkg.target_len = desc.target_len;
        probe_pkg.kcfi_type_hash = desc.kcfi_type_hash;
        CopyMem(probe_pkg.expected_prologue, desc.expected_prologue, kLivePatchJmpSize);

        const LivePatchStatus pstatus = LivePatchValidatePackage(probe_pkg);
        if (pstatus != LivePatchStatus::Ok)
        {
            return fail(KpatchStatus::InvalidManifest, pstatus);
        }

        if (opts.kcfi_reg != nullptr)
        {
            if (desc.kcfi_type_hash == 0u)
            {
                return fail(KpatchStatus::KcfiMismatch);
            }
            const security::kcfi::KcfiTargetEntry* target_entry = opts.kcfi_reg->LookupTarget(desc.target_addr);
            if (target_entry == nullptr || !target_entry->active || !target_entry->executable ||
                target_entry->type_hash != desc.kcfi_type_hash)
            {
                return fail(KpatchStatus::KcfiMismatch);
            }
            if (!IsInKcfiExecWindow(*opts.kcfi_reg, repl_va))
            {
                return fail(KpatchStatus::KcfiMismatch);
            }
            const security::kcfi::KcfiTargetEntry* repl_entry = opts.kcfi_reg->LookupTarget(repl_va);
            if (repl_entry != nullptr)
            {
                if (!repl_entry->active || !repl_entry->executable || repl_entry->type_hash != desc.kcfi_type_hash)
                {
                    return fail(KpatchStatus::KcfiMismatch);
                }
            }
        }
    }

    // 4. Stage `.text.patch` RW, resolve relocations, and seal RX (W^X).
    u32 reloc_count = 0u;
    const KpatchStatus rstatus = StageAndRelocateKpatchElf(verified.elf_bytes, verified.elf_size, elf_view, arena,
                                                           &opts.symbol_resolver, &reloc_count);
    if (rstatus != KpatchStatus::Ok)
    {
        return fail(rstatus);
    }

    // 5. Register newly signed replacement targets in KcfiRegistry (tracked for rollback).
    if (opts.kcfi_reg != nullptr)
    {
        const u32 mod_id = (opts.kcfi_module_id != 0u) ? opts.kcfi_module_id : kKpatchDefaultKcfiModuleId;
        for (u32 i = 0u; i < verified.header.patch_count; ++i)
        {
            KpatchPatchDesc desc{};
            const u64 desc_off = static_cast<u64>(i) * static_cast<u64>(kKpatchDescWireSize);
            (void)ParseKpatchPatchDesc(verified.manifest_bytes + desc_off, verified.manifest_size - desc_off, &desc);

            const u64 repl_va = arena.base_va + desc.sym_offset_in_elf;
            const security::kcfi::KcfiTargetEntry* existing = opts.kcfi_reg->LookupTarget(repl_va);
            if (existing != nullptr)
            {
                if (!existing->active || !existing->executable || existing->type_hash != desc.kcfi_type_hash)
                {
                    UnregisterKcfiEntries(opts.kcfi_reg, *out_tx);
                    ScrubAndUnmapArena(arena, elf_view.text_size);
                    return fail(KpatchStatus::KcfiMismatch);
                }
            }
            else
            {
                if (out_tx->registered_kcfi_count >= kMaxLivePatchOps ||
                    !opts.kcfi_reg->RegisterTarget(repl_va, desc.kcfi_type_hash, mod_id, true))
                {
                    UnregisterKcfiEntries(opts.kcfi_reg, *out_tx);
                    ScrubAndUnmapArena(arena, elf_view.text_size);
                    return fail(KpatchStatus::KcfiRegisterFailed);
                }
                out_tx->registered_kcfi_vas[out_tx->registered_kcfi_count++] = repl_va;
            }
        }
    }

    // 6. Verify every `E9 rel32` trampoline (patch site -> staged, registered
    //    replacement) BEFORE the ledger writes a single target byte. Runs
    //    after staging/registration so the validator sees the final
    //    replacement entry. The apply registry's livepatch arena is pinned to
    //    exactly the staged bytes `[base_va, base_va + used_bytes)` for the
    //    duration of the check (the validator requires every replacement
    //    target inside it and reads any KCFI prologue from `arena.backing`),
    //    then cleared so the registry never keeps a pointer to the backing.
    bool trampolines_ok = true;
    if (opts.kcfi_reg != nullptr && opts.trampoline_verifier.verify == nullptr &&
        !opts.kcfi_reg->SetLivepatchArena(arena.base_va, static_cast<u64>(arena.used_bytes), arena.backing))
    {
        trampolines_ok = false;
    }
    for (u32 i = 0u; trampolines_ok && i < verified.header.patch_count; ++i)
    {
        KpatchPatchDesc desc{};
        const u64 desc_off = static_cast<u64>(i) * static_cast<u64>(kKpatchDescWireSize);
        (void)ParseKpatchPatchDesc(verified.manifest_bytes + desc_off, verified.manifest_size - desc_off, &desc);
        const u64 repl_va = arena.base_va + desc.sym_offset_in_elf;
        if (VerifyPatchTrampoline(opts, desc.target_addr, repl_va, desc.kcfi_type_hash) !=
            security::kcfi::KcfiTrampolineVerdict::Valid)
        {
            trampolines_ok = false;
        }
    }
    if (opts.kcfi_reg != nullptr && opts.trampoline_verifier.verify == nullptr)
    {
        (void)opts.kcfi_reg->SetLivepatchArena(0ULL, 0ULL, nullptr);
    }
    if (!trampolines_ok)
    {
        UnregisterKcfiEntries(opts.kcfi_reg, *out_tx);
        ScrubAndUnmapArena(arena, elf_view.text_size);
        return fail(KpatchStatus::TrampolineRejected);
    }

    // 7. Stage every patch into LivePatchLedger and commit atomically.
    if (opts.mem_ops != nullptr)
    {
        ledger.Reset(opts.mem_ops);
    }
    else
    {
        const LivePatchMemoryOps existing_ops = ledger.mem_ops;
        ledger.Reset(&existing_ops);
    }

    for (u32 i = 0u; i < verified.header.patch_count; ++i)
    {
        KpatchPatchDesc desc{};
        const u64 desc_off = static_cast<u64>(i) * static_cast<u64>(kKpatchDescWireSize);
        (void)ParseKpatchPatchDesc(verified.manifest_bytes + desc_off, verified.manifest_size - desc_off, &desc);

        LivePatchPackage pkg{};
        pkg.patch_id = desc.patch_id;
        pkg.version = desc.version;
        for (u32 c = 0u; c < kLivePatchSymbolCap; ++c)
        {
            pkg.target_symbol[c] = desc.target_symbol[c];
        }
        pkg.target_addr = desc.target_addr;
        pkg.replacement_addr = arena.base_va + desc.sym_offset_in_elf;
        pkg.target_len = desc.target_len;
        pkg.kcfi_type_hash = desc.kcfi_type_hash;
        CopyMem(pkg.expected_prologue, desc.expected_prologue, kLivePatchJmpSize);
        pkg.target_backing =
            (opts.target_backings != nullptr && i < opts.target_backing_count) ? opts.target_backings[i] : nullptr;

        const LivePatchStatus sstatus = ledger.Stage(pkg);
        if (sstatus != LivePatchStatus::Ok)
        {
            UnregisterKcfiEntries(opts.kcfi_reg, *out_tx);
            ScrubAndUnmapArena(arena, elf_view.text_size);
            return fail(KpatchStatus::LedgerStageFailed, sstatus);
        }
    }

    const LivePatchStatus cstatus = ledger.CommitBatch(opts.active_rips, opts.active_rip_count, opts.kcfi_reg);
    if (cstatus != LivePatchStatus::Ok)
    {
        UnregisterKcfiEntries(opts.kcfi_reg, *out_tx);
        ScrubAndUnmapArena(arena, elf_view.text_size);
        return fail(KpatchStatus::LedgerCommitFailed, cstatus);
    }

    out_tx->patch_count = verified.header.patch_count;
    out_tx->applied_reloc_count = reloc_count;
    out_tx->staged_code_bytes = static_cast<u32>(elf_view.text_size);
    out_tx->status = KpatchStatus::Ok;
    out_tx->ledger_status = LivePatchStatus::Ok;
    out_tx->committed = true;
    out_tx->reverted = false;
    return KpatchStatus::Ok;
}

KpatchStatus RevertKpatchBundle(KpatchTransaction& tx, KpatchCodeArena& arena, LivePatchLedger& ledger,
                                security::kcfi::KcfiRegistry* kcfi_reg, const u64* active_rips, u32 rip_count) noexcept
{
    if (!tx.committed || tx.reverted)
    {
        tx.status = KpatchStatus::NotApplied;
        return KpatchStatus::NotApplied;
    }
    if (rip_count > 0u && active_rips == nullptr)
    {
        tx.status = KpatchStatus::InvalidArgs;
        return KpatchStatus::InvalidArgs;
    }

    // Quiescence pre-flight BEFORE modifying target prologues, KCFI, or scrubbing/unmapping the arena:
    // reject if any active CPU/task RIP still executes inside the replacement code arena or any patched target.
    const u32 arena_span = (arena.used_bytes > 0u) ? arena.used_bytes : tx.staged_code_bytes;
    if (arena_span > 0u && !LivePatchVerifyNoActiveFrames(arena.base_va, arena_span, active_rips, rip_count))
    {
        tx.status = KpatchStatus::ActiveFrameCollision;
        tx.ledger_status = LivePatchStatus::ActiveFrameCollision;
        return KpatchStatus::ActiveFrameCollision;
    }

    const u32 entry_count = ledger.EntryCount();
    for (u32 i = 0u; i < entry_count; ++i)
    {
        const LivePatchJournalEntry* e = ledger.Entry(i);
        if (e != nullptr &&
            !LivePatchVerifyNoActiveFrames(e->package.target_addr, e->package.target_len, active_rips, rip_count))
        {
            tx.status = KpatchStatus::ActiveFrameCollision;
            tx.ledger_status = LivePatchStatus::ActiveFrameCollision;
            return KpatchStatus::ActiveFrameCollision;
        }
    }

    const LivePatchStatus rstatus = ledger.RollbackBatch();
    tx.ledger_status = rstatus;
    if (rstatus != LivePatchStatus::Ok)
    {
        tx.status = KpatchStatus::LedgerRollbackFailed;
        return KpatchStatus::LedgerRollbackFailed;
    }

    UnregisterKcfiEntries(kcfi_reg, tx);
    ScrubAndUnmapArena(arena, static_cast<u64>(tx.staged_code_bytes));

    tx.committed = false;
    tx.reverted = true;
    tx.status = KpatchStatus::Ok;
    return KpatchStatus::Ok;
}

// ---------------------------------------------------------------------------
// Boot / host self-test
// ---------------------------------------------------------------------------

void LivepatchElfSelfTest() noexcept
{
    const char* failure = RunSelfTestSuite();
    if (failure != nullptr)
    {
        EmitElfSelfTestFail(failure);
        return;
    }
    EmitElfSelfTestPass("ed25519+sha256+elf64+reloc+kcfi+trampoline+wx+revert");
}

} // namespace duetos::core::livepatch
