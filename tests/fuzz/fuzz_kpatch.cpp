// DuetOS — LibFuzzer harness for signed ELF64 `.kpatch` live-patch bundles,
// ELF64 ET_REL parser & relocator, Ed25519 + SHA-256 verification, atomic
// LivePatchLedger transactions, and KCFI / KASAN shadow enforcement:
//   - kernel/core/livepatch_elf.cpp
//   - kernel/core/livepatch.cpp
//   - kernel/security/kcfi.cpp
//   - kernel/crypto/{ed25519,sha256,sha512}.cpp
//
// Byte 0 selects the entry-point mode (`data[0] & 0x07u`) so corpus seeds can
// directly exercise bundle verification, raw ELF64 ET_REL parsing/relocation,
// manifest descriptor validation, full StageAndCommitKpatchBundle -> Revert,
// LivePatchLedger multi-patch transactions, Ed25519 verification, and KCFI +
// KASAN shadow operations from cycle 1.

#include "core/livepatch.h"
#include "core/livepatch_elf.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "debug/probes.h"
#include "security/kcfi.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace duetos::debug
{
// Boot self-test failure paths in livepatch_elf.cpp / livepatch.cpp reference
// ProbeFire; the harness never runs boot self-tests, so a no-op satisfies link.
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::core::livepatch;
using namespace duetos::security::kcfi;

constexpr usize kFuzzMaxInputBytes = 32768u;
constexpr u64 kFuzzTargetBaseVa = 0xFFFFFFFF80301000ULL;
constexpr u64 kFuzzHelperVa = 0xFFFFFFFF80304000ULL;
constexpr u64 kFuzzDataVa = 0xFFFFFFFF80308000ULL;
constexpr u64 kFuzzFarVa = 0xFFFFFFFF00001000ULL;
constexpr u64 kFuzzArenaVa = 0xFFFFFFFF80310000ULL;
constexpr u64 kFuzzKasanBaseVa = 0xFFFFFFFF80400000ULL;

// RFC 8032 TEST 1 public key matching pre-signed `.kpatch` seeds.
constexpr u8 kFuzzPubKey[crypto::kEd25519PublicKeyBytes] = {
    0xD7u, 0x5Au, 0x98u, 0x01u, 0x82u, 0xB1u, 0x0Au, 0xB7u, 0xD5u, 0x4Bu, 0xFEu, 0xD3u, 0xC9u, 0x64u, 0x07u, 0x3Au,
    0x0Eu, 0xE1u, 0x72u, 0xF3u, 0xDAu, 0xA6u, 0x23u, 0x25u, 0xAFu, 0x02u, 0x1Au, 0x68u, 0xF7u, 0x07u, 0x51u, 0x1Au,
};

// Keep heavy kernel structs off the stack (ASan stack budget).
KcfiRegistry g_kcfi_reg{};
KasanShadowWindow g_kasan_win{};
LivePatchLedger g_ledger{};
KpatchTransaction g_tx{};
alignas(16) u8 g_arena_buf[4096]{};
u8 g_target_code[kMaxLivePatchOps][16]{};
u8* g_target_ptrs[kMaxLivePatchOps]{};

u16 ReadLe16(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p) noexcept
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

bool FuzzArenaSetProt(void* ctx, u64, u64, KpatchArenaProt prot) noexcept
{
    auto* fail_mode = static_cast<u8*>(ctx);
    if (fail_mode == nullptr)
    {
        return true;
    }
    if (*fail_mode == 1u && prot == KpatchArenaProt::ReadWrite)
    {
        return false;
    }
    if (*fail_mode == 2u && prot == KpatchArenaProt::ReadExecute)
    {
        return false;
    }
    return true;
}

bool FuzzResolveSym(void*, const char* name, u64* out_va) noexcept
{
    if (name == nullptr || out_va == nullptr)
    {
        return false;
    }
    if (std::strcmp(name, "duetos_lp_helper") == 0)
    {
        *out_va = kFuzzHelperVa;
        return true;
    }
    if (std::strcmp(name, "duetos_lp_data") == 0)
    {
        *out_va = kFuzzDataVa;
        return true;
    }
    if (std::strcmp(name, "duetos_lp_far") == 0)
    {
        *out_va = kFuzzFarVa;
        return true;
    }
    return false;
}

void ResetTargetBackings() noexcept
{
    constexpr u8 kOrigPrologue[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    for (u32 i = 0u; i < kMaxLivePatchOps; ++i)
    {
        std::memset(g_target_code[i], 0x90, sizeof(g_target_code[i]));
        std::memcpy(g_target_code[i], kOrigPrologue, kLivePatchJmpSize);
        g_target_code[i][5] = 0xC3u;
        g_target_ptrs[i] = g_target_code[i];
    }
}

void FuzzModeHeaderAndBundleVerify(const u8* buf, usize len) noexcept
{
    KpatchBundleHeader hdr{};
    if (ParseKpatchHeader(buf, static_cast<u64>(len), &hdr))
    {
        u8 reenc[kKpatchHeaderWireSize] = {};
        (void)SerializeKpatchHeader(hdr, reenc);
        u8 sign_msg[kKpatchSignMessageSize] = {};
        (void)BuildKpatchSignMessage(hdr, sign_msg);
    }

    // Verify full input against the known test pubkey.
    KpatchVerifiedBundle verified{};
    const KpatchStatus st = VerifyKpatchBundle(buf, static_cast<u64>(len), kFuzzPubKey, &verified);
    (void)KpatchStatusName(st);
    if (st == KpatchStatus::Ok)
    {
        KpatchElfView view{};
        (void)ValidateKpatchElf(verified.elf_bytes, verified.elf_size, &view);
    }

    // Also test attacker-chosen pubkey (first 32 bytes) + remaining bundle.
    if (len > crypto::kEd25519PublicKeyBytes)
    {
        KpatchVerifiedBundle verified2{};
        (void)VerifyKpatchBundle(buf + crypto::kEd25519PublicKeyBytes,
                                 static_cast<u64>(len - crypto::kEd25519PublicKeyBytes), buf, &verified2);
    }
}

void FuzzModeRawElfValidateAndRelocate(const u8* buf, usize len) noexcept
{
    KpatchElfView view{};
    const KpatchStatus vst = ValidateKpatchElf(buf, static_cast<u64>(len), &view);
    (void)KpatchStatusName(vst);
    if (vst != KpatchStatus::Ok)
    {
        return;
    }

    // Run 1: Stage & relocate into canonical W^X arena with symbol resolver.
    u8 fail_mode = 0u;
    KpatchCodeArena arena{};
    arena.backing = g_arena_buf;
    arena.base_va = kFuzzArenaVa;
    arena.byte_capacity = static_cast<u32>(sizeof(g_arena_buf));
    arena.used_bytes = 0u;
    arena.prot = KpatchArenaProt::Unmapped;
    arena.set_prot = &FuzzArenaSetProt;
    arena.prot_ctx = &fail_mode;

    const KpatchSymbolResolver resolver{&FuzzResolveSym, nullptr};
    u32 reloc_count = 0u;
    (void)StageAndRelocateKpatchElf(buf, static_cast<u64>(len), view, arena, &resolver, &reloc_count);

    // Run 2: Exercise unresolved-symbol / prot-failure rollback & arena wipe.
    fail_mode = (len > 0u) ? static_cast<u8>(buf[0] % 3u) : 0u;
    arena.used_bytes = 0u;
    arena.prot = KpatchArenaProt::Unmapped;
    (void)StageAndRelocateKpatchElf(buf, static_cast<u64>(len), view, arena, nullptr, &reloc_count);
}

void FuzzModePatchDescAndJmpCodec(const u8* buf, usize len) noexcept
{
    usize off = 0u;
    for (u32 i = 0u; i < 8u && off < len; ++i)
    {
        KpatchPatchDesc desc{};
        const u64 rem = static_cast<u64>(len - off);
        if (ParseKpatchPatchDesc(buf + off, rem, &desc))
        {
            u8 reenc[kKpatchDescWireSize] = {};
            (void)SerializeKpatchPatchDesc(desc, reenc);

            LivePatchPackage pkg{};
            pkg.patch_id = desc.patch_id;
            pkg.version = desc.version;
            std::memcpy(pkg.target_symbol, desc.target_symbol, kLivePatchSymbolCap);
            pkg.target_addr = desc.target_addr;
            pkg.replacement_addr = kFuzzArenaVa + (desc.sym_offset_in_elf & 0xFFFFULL);
            pkg.target_len = desc.target_len;
            pkg.kcfi_type_hash = desc.kcfi_type_hash;
            std::memcpy(pkg.expected_prologue, desc.expected_prologue, kLivePatchJmpSize);
            pkg.target_backing = g_target_code[0];

            u8 jmp[kLivePatchJmpSize] = {};
            i32 rel32 = 0;
            const LivePatchStatus st = LivePatchValidatePackage(pkg, jmp, &rel32);
            (void)LivePatchStatusName(st);

            u64 decoded_dest = 0ULL;
            i32 decoded_rel32 = 0;
            (void)LivePatchDecodeJmpRel32(pkg.target_addr, jmp, &decoded_dest, &decoded_rel32);

            const u64 active_rips[2] = {pkg.target_addr, pkg.target_addr + 4ULL};
            u64 colliding = 0ULL;
            (void)LivePatchVerifyNoActiveFrames(pkg.target_addr, pkg.target_len, active_rips, 2u, &colliding);
        }
        off += (rem >= kKpatchDescWireSize) ? static_cast<usize>(kKpatchDescWireSize) : static_cast<usize>(rem);
    }

    if (len >= 16u)
    {
        const u64 src_va = ReadLe64(buf);
        const u64 dst_va = ReadLe64(buf + 8u);
        u8 jmp[kLivePatchJmpSize] = {};
        i32 rel32 = 0;
        if (LivePatchEncodeJmpRel32(src_va, dst_va, jmp, &rel32))
        {
            u64 roundtrip = 0ULL;
            (void)LivePatchDecodeJmpRel32(src_va, jmp, &roundtrip, nullptr);
        }
    }
}

void FuzzModeFullCommitAndRevert(const u8* buf, usize len) noexcept
{
    ResetTargetBackings();
    g_kcfi_reg.Reset(KcfiMode::Enforce);
    (void)g_kcfi_reg.SetExecutableWindow(0xFFFFFFFF80300000ULL, 0x00100000ULL);
    const u32 target_hash = KcfiTypeHashString("i32(u64)");
    (void)g_kcfi_reg.RegisterTarget(kFuzzTargetBaseVa, target_hash, 1u, true);
    g_ledger.Reset(nullptr);

    u8 fail_mode = 0u;
    KpatchCodeArena arena{};
    arena.backing = g_arena_buf;
    arena.base_va = kFuzzArenaVa;
    arena.byte_capacity = static_cast<u32>(sizeof(g_arena_buf));
    arena.used_bytes = 0u;
    arena.prot = KpatchArenaProt::Unmapped;
    arena.set_prot = &FuzzArenaSetProt;
    arena.prot_ctx = &fail_mode;

    const u64 quiet_rips[1] = {kFuzzTargetBaseVa + 64ULL};
    KpatchApplyOptions opts{};
    opts.trusted_pubkey = kFuzzPubKey;
    opts.mem_ops = nullptr;
    opts.target_backings = g_target_ptrs;
    opts.target_backing_count = kMaxLivePatchOps;
    opts.active_rips = quiet_rips;
    opts.active_rip_count = 1u;
    opts.kcfi_module_id = kKpatchDefaultKcfiModuleId;
    opts.kcfi_reg = &g_kcfi_reg;
    opts.symbol_resolver = KpatchSymbolResolver{&FuzzResolveSym, nullptr};

    const KpatchStatus st = StageAndCommitKpatchBundle(buf, static_cast<u64>(len), opts, arena, g_ledger, &g_tx);
    (void)KpatchStatusName(st);
    if (st == KpatchStatus::Ok)
    {
        // Test active-frame refusal on revert, then clean revert.
        const u64 busy_arena_rip[1] = {kFuzzArenaVa + 2ULL};
        (void)RevertKpatchBundle(g_tx, arena, g_ledger, &g_kcfi_reg, busy_arena_rip, 1u);
        (void)RevertKpatchBundle(g_tx, arena, g_ledger, &g_kcfi_reg, quiet_rips, 1u);
    }
}

struct FuzzMemOpsCtx
{
    u32 write_count;
    u32 fail_write_at; // 0 => never fail
    u8* backing_slots[8];
    u64 slot_vas[8];
    u32 slot_count;
};

bool FuzzMemRead(void* ctx, u64 target_va, u8* out_buf, u32 len) noexcept
{
    const auto* st = static_cast<const FuzzMemOpsCtx*>(ctx);
    if (st == nullptr || out_buf == nullptr || len > 16u)
    {
        return false;
    }
    for (u32 i = 0u; i < st->slot_count; ++i)
    {
        if (st->slot_vas[i] == target_va)
        {
            std::memcpy(out_buf, st->backing_slots[i], len);
            return true;
        }
    }
    return false;
}

bool FuzzMemWrite(void* ctx, u64 target_va, const u8* in_buf, u32 len) noexcept
{
    auto* st = static_cast<FuzzMemOpsCtx*>(ctx);
    if (st == nullptr || in_buf == nullptr || len > 16u)
    {
        return false;
    }
    ++st->write_count;
    if (st->fail_write_at != 0u && st->write_count == st->fail_write_at)
    {
        return false;
    }
    for (u32 i = 0u; i < st->slot_count; ++i)
    {
        if (st->slot_vas[i] == target_va)
        {
            std::memcpy(st->backing_slots[i], in_buf, len);
            return true;
        }
    }
    return false;
}

void FuzzModeLivePatchLedger(const u8* buf, usize len) noexcept
{
    if (len < 4u)
    {
        return;
    }
    ResetTargetBackings();
    g_kcfi_reg.Reset(KcfiMode::Enforce);

    const u32 n_patches = static_cast<u32>((buf[0] & 0x07u) + 1u);
    const u32 fail_at = static_cast<u32>(buf[1] & 0x07u);
    const bool use_kcfi = (buf[2] & 1u) != 0u;
    const u32 active_rip_off = static_cast<u32>(buf[3]);

    FuzzMemOpsCtx mem_ctx{};
    mem_ctx.fail_write_at = fail_at;
    mem_ctx.slot_count = n_patches;
    for (u32 i = 0u; i < n_patches; ++i)
    {
        mem_ctx.backing_slots[i] = g_target_code[i];
        mem_ctx.slot_vas[i] = kFuzzTargetBaseVa + (static_cast<u64>(i) * 64ULL);
    }

    const LivePatchMemoryOps ops{&FuzzMemRead, &FuzzMemWrite, &mem_ctx};
    g_ledger.Reset(&ops);

    usize off = 4u;
    for (u32 i = 0u; i < n_patches && (off + 8u) <= len; ++i)
    {
        LivePatchPackage pkg{};
        pkg.patch_id = static_cast<u32>(buf[off + 0u]);
        pkg.version = static_cast<u32>(buf[off + 1u]);
        pkg.target_symbol[0] = 'f';
        pkg.target_symbol[1] = static_cast<char>('0' + static_cast<char>(i));
        pkg.target_symbol[2] = '\0';
        pkg.target_addr = mem_ctx.slot_vas[i];
        pkg.replacement_addr = kFuzzArenaVa + (static_cast<u64>(ReadLe16(buf + off + 2u)) & 0x0FF0ULL);
        pkg.target_len = static_cast<u32>(buf[off + 4u]);
        const u32 khash = KcfiTypeHashString("i32(u64)");
        pkg.kcfi_type_hash = ((buf[off + 5u] & 1u) != 0u) ? khash : static_cast<u32>(buf[off + 5u]);
        if ((buf[off + 6u] & 1u) != 0u)
        {
            std::memcpy(pkg.expected_prologue, g_target_code[i], kLivePatchJmpSize);
        }
        else
        {
            std::memset(pkg.expected_prologue, buf[off + 7u], kLivePatchJmpSize);
        }
        pkg.target_backing = g_target_code[i];

        if (use_kcfi && khash != 0u)
        {
            (void)g_kcfi_reg.RegisterTarget(pkg.target_addr, khash, 1u, true);
        }
        (void)g_ledger.Stage(pkg);
        off += 8u;
    }

    const u64 active_rips[1] = {kFuzzTargetBaseVa + static_cast<u64>(active_rip_off)};
    const KcfiRegistry* kptr = use_kcfi ? &g_kcfi_reg : nullptr;
    (void)g_ledger.VerifyBatch(active_rips, 1u, kptr);
    if (g_ledger.CommitBatch(active_rips, 1u, kptr) == LivePatchStatus::Ok)
    {
        (void)g_ledger.RollbackBatch();
    }
    (void)LivePatchStateName(g_ledger.State());
}

void FuzzModeEd25519AndSha256(const u8* buf, usize len) noexcept
{
    if (len >= (crypto::kEd25519PublicKeyBytes + crypto::kEd25519SignatureBytes))
    {
        const u8* pub = buf;
        const u8* sig = buf + crypto::kEd25519PublicKeyBytes;
        const u8* msg = buf + crypto::kEd25519PublicKeyBytes + crypto::kEd25519SignatureBytes;
        const u32 msg_len = static_cast<u32>(len - (crypto::kEd25519PublicKeyBytes + crypto::kEd25519SignatureBytes));
        (void)crypto::Ed25519Verify(pub, msg, msg_len, sig);
    }

    const u64 split = (len > 0u) ? (static_cast<u64>(buf[0]) % (static_cast<u64>(len) + 1ULL)) : 0ULL;
    u8 digest[crypto::kSha256DigestBytes] = {};
    (void)ComputeKpatchPayloadSha256(buf, split, buf + split, static_cast<u64>(len) - split, digest);
}

void FuzzModeKcfiAndKasan(const u8* buf, usize len) noexcept
{
    g_kcfi_reg.Reset(KcfiMode::Enforce);
    (void)g_kcfi_reg.SetExecutableWindow(kFuzzTargetBaseVa, 0x00100000ULL);
    (void)g_kasan_win.Init(kFuzzKasanBaseVa, kKasanWindowBytes, kKasanShadowHeapRedzone);

    usize off = 0u;
    for (u32 step = 0u; step < 32u && (off + 8u) <= len; ++step)
    {
        const u8 op = static_cast<u8>(buf[off] & 0x07u);
        const u16 a16 = ReadLe16(buf + off + 1u);
        const u16 b16 = ReadLe16(buf + off + 3u);
        const u8 tag = buf[off + 5u];
        const u8 flags = buf[off + 6u];
        off += 8u;

        switch (op)
        {
        case 0u:
            g_kcfi_reg.SetMode(static_cast<KcfiMode>(tag % 3u));
            break;
        case 1u:
        {
            const u64 va = ((flags & 1u) != 0u) ? (kFuzzTargetBaseVa + static_cast<u64>(a16))
                                                : (0x0001000000000000ULL | static_cast<u64>(a16));
            (void)g_kcfi_reg.RegisterTarget(va, static_cast<u32>(b16) | 1u, static_cast<u32>(tag & 0x0Fu),
                                            (flags & 2u) != 0u);
            break;
        }
        case 2u:
        {
            const u64 va = kFuzzTargetBaseVa + static_cast<u64>(a16);
            KcfiVerdict raw_v = KcfiVerdict::Allowed;
            const KcfiVerdict v = g_kcfi_reg.CheckCall(va, static_cast<u32>(b16), kFuzzTargetBaseVa, &raw_v);
            (void)KcfiVerdictName(v);
            break;
        }
        case 3u:
            (void)g_kcfi_reg.UnregisterTarget(kFuzzTargetBaseVa + static_cast<u64>(a16));
            break;
        case 4u:
            (void)g_kcfi_reg.UnregisterModule(static_cast<u32>(tag & 0x0Fu));
            break;
        case 5u:
        {
            const u64 addr = kFuzzKasanBaseVa + (static_cast<u64>(a16) & 0xFFF8ULL);
            (void)g_kasan_win.UnpoisonRange(addr, static_cast<u64>(b16 & 0x03FFu));
            break;
        }
        case 6u:
        {
            const u64 addr = kFuzzKasanBaseVa + (static_cast<u64>(a16) & 0xFFF8ULL);
            (void)g_kasan_win.PoisonRange(addr, static_cast<u64>(b16 & 0x03FFu), tag);
            break;
        }
        default:
        {
            const u64 addr = kFuzzKasanBaseVa + static_cast<u64>(a16);
            const KasanAccessResult res =
                g_kasan_win.CheckAccess(addr, static_cast<u64>((b16 & 0x7Fu) + 1u), (flags & 1u) != 0u);
            (void)KasanAccessResultName(res);
            bool valid = false;
            (void)g_kasan_win.ReadShadowByte(addr, &valid);
            break;
        }
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kFuzzMaxInputBytes)
    {
        return 0;
    }

    const u8 mode = static_cast<u8>(data[0] & 0x07u);
    const u8* const buf = reinterpret_cast<const u8*>(data + 1u);
    const usize len = static_cast<usize>(size - 1u);

    switch (mode)
    {
    case 0u:
        FuzzModeHeaderAndBundleVerify(buf, len);
        break;
    case 1u:
        FuzzModeRawElfValidateAndRelocate(buf, len);
        break;
    case 2u:
        FuzzModePatchDescAndJmpCodec(buf, len);
        break;
    case 3u:
        FuzzModeFullCommitAndRevert(buf, len);
        break;
    case 4u:
        FuzzModeLivePatchLedger(buf, len);
        break;
    case 5u:
        FuzzModeEd25519AndSha256(buf, len);
        break;
    case 6u:
        FuzzModeKcfiAndKasan(buf, len);
        break;
    default:
        FuzzModeHeaderAndBundleVerify(buf, len);
        FuzzModeRawElfValidateAndRelocate(buf, len);
        FuzzModePatchDescAndJmpCodec(buf, len);
        break;
    }

    return 0;
}
