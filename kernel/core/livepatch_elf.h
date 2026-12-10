#pragma once

#include "core/livepatch.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "security/kcfi.h"
#include "util/types.h"

/*
 * DuetOS — Signed ELF64 `.kpatch` Bundle Parser, Ed25519 + SHA-256 Verifier,
 * KCFI Pre-Flight Validator, and Atomic Live-Patch Transaction Driver.
 *
 * Strictly layered on top of:
 *   - `duetos::core::livepatch::LivePatchLedger` (`kernel/core/livepatch.h`)
 *   - `duetos::security::kcfi::KcfiRegistry`     (`kernel/security/kcfi.h`)
 *   - `duetos::crypto::Ed25519Verify`            (`kernel/crypto/ed25519.h`)
 *   - `duetos::crypto::Sha256*`                  (`kernel/crypto/sha256.h`)
 *
 * Security invariants (fail-closed):
 *   1. Cryptographic authentication BEFORE ELF parsing:
 *      - Wire header (`KpatchBundleHeader`, 144 B) is parsed and verified via
 *        domain-separated RFC 8032 PureEd25519 (`"DUETOS-DKPT-SIG-V1\0" ||
 *        wire_header[0..80)`) BEFORE trusting any manifest or ELF offsets.
 *      - Section bounds are checked overflow-free and non-overlapping, then
 *        SHA-256 (`"DUETOS-DKPT-PAYLOAD-V1\0" || le64(manifest_size) ||
 *        manifest || le64(elf_size) || elf`) is compared in constant time
 *        against `payload_sha256` BEFORE inspecting a single ELF byte.
 *   2. Strict bounds-checked ELF64 `ET_REL` (`EM_X86_64`) parsing:
 *      - Enforces W^X on `.text.patch` (requires `SHF_ALLOC | SHF_EXECINSTR`,
 *        rejects `SHF_WRITE`).
 *      - Validates `.shstrtab`/`.strtab` NUL termination, symbol bounds and
 *        alignment, relocation section types (`SHT_RELA` only), relocation
 *        offsets/widths, and overflow-free `R_X86_64_PC32`, `R_X86_64_PLT32`,
 *        and `R_X86_64_64` resolution into a W^X-staged patch code arena.
 *   3. KCFI pre-flight + atomic `LivePatchLedger` commit / revert:
 *      - Verifies every target function's KCFI type hash against
 *        `KcfiRegistry`, stages code RW -> RX, registers newly signed
 *        replacement targets, and commits through `LivePatchLedger`.
 *      - Before any target byte is written, verifies every `E9 rel32`
 *        trampoline (patch site -> staged replacement) with the KCFI
 *        trampoline validator (`VerifyLivepatchTrampoline`: patch site inside
 *        the boot-pinned kernel `.text` bounds, replacement inside the staged
 *        livepatch arena, rel32 range, registered executable replacement of
 *        the declared type, and -- in KCFI builds only -- a validator-read
 *        4-byte KCFI prologue). Any verdict other than `Valid` refuses the
 *        whole bundle (`KpatchStatus::TrampolineRejected`).
 *      - On ANY quiescence, KCFI, prologue, or write failure, rolls back
 *        target bytes, unregisters newly added KCFI entries, wipes staged
 *        arena bytes, and drops the arena out of `ReadExecute`.
 *
 * Context: freestanding C++23 (kernel + hosted CTest). No heap allocation;
 * keep `KpatchCodeArena` backing buffers, `LivePatchLedger`, and
 * `KcfiRegistry` in static BSS or caller-managed storage (stack < 2048 B).
 */

namespace duetos::core::livepatch
{

// ---------------------------------------------------------------------------
// `.kpatch` binary format constants
// ---------------------------------------------------------------------------

inline constexpr u8 kKpatchMagic[4] = {'D', 'K', 'P', 'T'};
inline constexpr u32 kKpatchVersion = 1u;
inline constexpr u32 kKpatchHeaderWireSize = 144u;
inline constexpr u32 kKpatchSignedHeaderBytes = 80u;
inline constexpr u32 kKpatchDescWireSize = 112u;
inline constexpr u32 kKpatchSignDomainBytes = 19u; // "DUETOS-DKPT-SIG-V1\0"
inline constexpr u32 kKpatchSignMessageSize = kKpatchSignDomainBytes + kKpatchSignedHeaderBytes;
inline constexpr u32 kKpatchPayloadDomainBytes = 23u; // "DUETOS-DKPT-PAYLOAD-V1\0"

inline constexpr u64 kKpatchMaxBundleSize = 256ULL * 1024ULL;
inline constexpr u64 kKpatchMaxElfSize = 192ULL * 1024ULL;
inline constexpr u64 kKpatchMaxCodeBytes = 64ULL * 1024ULL;
inline constexpr u32 kKpatchMaxSections = 64u;
inline constexpr u32 kKpatchMaxSymbols = 256u;
inline constexpr u32 kKpatchMaxRelocs = 256u;
inline constexpr u32 kKpatchDefaultKcfiModuleId = 0x4B505431u; // "KPT1"

inline constexpr u32 kKpatchFlagNone = 0u;
inline constexpr u32 kKpatchFlagRequireKcfi = 1u << 0u;
inline constexpr u32 kKpatchFlagStrictAlign = 1u << 1u;
inline constexpr u32 kKpatchKnownFlagsMask = kKpatchFlagRequireKcfi | kKpatchFlagStrictAlign;

// ---------------------------------------------------------------------------
// ELF64 x86_64 `ET_REL` wire types & constants
// ---------------------------------------------------------------------------

inline constexpr u8 kElfMagic0 = 0x7Fu;
inline constexpr u8 kElfMagic1 = static_cast<u8>('E');
inline constexpr u8 kElfMagic2 = static_cast<u8>('L');
inline constexpr u8 kElfMagic3 = static_cast<u8>('F');
inline constexpr u8 kElfClass64 = 2u;
inline constexpr u8 kElfData2Lsb = 1u;
inline constexpr u8 kElfEvCurrent = 1u;
inline constexpr u16 kElfEtRel = 1u;
inline constexpr u16 kElfEmX86_64 = 62u;

inline constexpr u32 kElfShtNull = 0u;
inline constexpr u32 kElfShtProgbits = 1u;
inline constexpr u32 kElfShtSymtab = 2u;
inline constexpr u32 kElfShtStrtab = 3u;
inline constexpr u32 kElfShtRela = 4u;
inline constexpr u32 kElfShtNobits = 8u;
inline constexpr u32 kElfShtRel = 9u;

inline constexpr u64 kElfShfWrite = 0x1ULL;
inline constexpr u64 kElfShfAlloc = 0x2ULL;
inline constexpr u64 kElfShfExecInstr = 0x4ULL;

inline constexpr u16 kElfShnUndef = 0u;
inline constexpr u16 kElfShnAbs = 0xFFF1u;

inline constexpr u8 kElfSttNoType = 0u;
inline constexpr u8 kElfSttFunc = 2u;
inline constexpr u8 kElfStbGlobal = 1u;

inline constexpr u32 kElfRelX86_64_64 = 1u;
inline constexpr u32 kElfRelX86_64_PC32 = 2u;
inline constexpr u32 kElfRelX86_64_PLT32 = 4u;

inline constexpr u32 kElf64EhdrSize = 64u;
inline constexpr u32 kElf64ShdrSize = 64u;
inline constexpr u32 kElf64SymSize = 24u;
inline constexpr u32 kElf64RelaSize = 24u;

struct Elf64_Ehdr
{
    u8 e_ident[16];
    u16 e_type;
    u16 e_machine;
    u32 e_version;
    u64 e_entry;
    u64 e_phoff;
    u64 e_shoff;
    u32 e_flags;
    u16 e_ehsize;
    u16 e_phentsize;
    u16 e_phnum;
    u16 e_shentsize;
    u16 e_shnum;
    u16 e_shstrndx;
};

struct Elf64_Shdr
{
    u32 sh_name;
    u32 sh_type;
    u64 sh_flags;
    u64 sh_addr;
    u64 sh_offset;
    u64 sh_size;
    u32 sh_link;
    u32 sh_info;
    u64 sh_addralign;
    u64 sh_entsize;
};

struct Elf64_Sym
{
    u32 st_name;
    u8 st_info;
    u8 st_other;
    u16 st_shndx;
    u64 st_value;
    u64 st_size;
};

struct Elf64_Rela
{
    u64 r_offset;
    u64 r_info;
    i64 r_addend;
};

static_assert(sizeof(Elf64_Ehdr) == kElf64EhdrSize, "Elf64_Ehdr must be 64 bytes");
static_assert(sizeof(Elf64_Shdr) == kElf64ShdrSize, "Elf64_Shdr must be 64 bytes");
static_assert(sizeof(Elf64_Sym) == kElf64SymSize, "Elf64_Sym must be 24 bytes");
static_assert(sizeof(Elf64_Rela) == kElf64RelaSize, "Elf64_Rela must be 24 bytes");

constexpr u32 Elf64RelSym(u64 r_info) noexcept
{
    return static_cast<u32>(r_info >> 32u);
}

constexpr u32 Elf64RelType(u64 r_info) noexcept
{
    return static_cast<u32>(r_info & 0xFFFFFFFFULL);
}

constexpr u64 Elf64RelInfo(u32 sym, u32 type) noexcept
{
    return (static_cast<u64>(sym) << 32u) | static_cast<u64>(type);
}

constexpr u8 Elf64SymType(u8 st_info) noexcept
{
    return static_cast<u8>(st_info & 0x0Fu);
}

constexpr u8 Elf64SymInfo(u8 bind, u8 type) noexcept
{
    return static_cast<u8>((static_cast<u32>(bind & 0x0Fu) << 4u) | static_cast<u32>(type & 0x0Fu));
}

// ---------------------------------------------------------------------------
// `.kpatch` bundle structs & status codes
// ---------------------------------------------------------------------------

struct KpatchBundleHeader
{
    u8 magic[4];
    u32 version;
    u32 flags;
    u32 patch_count;
    u64 elf_offset;
    u64 elf_size;
    u64 manifest_offset;
    u64 manifest_size;
    u8 payload_sha256[crypto::kSha256DigestBytes];
    u8 ed25519_sig[crypto::kEd25519SignatureBytes];
};

struct KpatchPatchDesc
{
    u32 patch_id;
    u32 version;
    char target_symbol[kLivePatchSymbolCap];
    u64 target_addr;
    u64 sym_offset_in_elf;
    u32 target_len;
    u32 kcfi_type_hash;
    u32 replacement_size;
    u8 expected_prologue[kLivePatchJmpSize];
    u8 reserved[7];
};

enum class KpatchStatus : u8
{
    Ok = 0,
    InvalidArgs = 1,
    BundleTooSmall = 2,
    BundleTooLarge = 3,
    BadMagic = 4,
    UnsupportedVersion = 5,
    InvalidFlags = 6,
    InvalidPatchCount = 7,
    BadSignature = 8,
    InvalidSectionBounds = 9,
    OverlappingSections = 10,
    BadPayloadHash = 11,
    InvalidManifest = 12,
    ElfTooSmall = 13,
    ElfBadHeader = 14,
    ElfNotRelocatable = 15,
    ElfBadMachine = 16,
    ElfBadSectionTable = 17,
    ElfMissingTextPatch = 18,
    ElfWritableExecutable = 19,
    ElfBadSymtab = 20,
    ElfBadRelocSection = 21,
    ElfRelocOutOfBounds = 22,
    ElfUnsupportedReloc = 23,
    ElfRelocOverflow = 24,
    ElfUnalignedSymbol = 25,
    ElfUnresolvedSymbol = 26,
    ArenaTooSmall = 27,
    ArenaNotCanonical = 28,
    ArenaProtFailed = 29,
    KcfiRequired = 30,
    KcfiMismatch = 31,
    KcfiRegisterFailed = 32,
    LedgerStageFailed = 33,
    LedgerCommitFailed = 34,
    LedgerRollbackFailed = 35,
    NotApplied = 36,
    ActiveFrameCollision = 37,
    TrampolineRejected = 38,
};

const char* KpatchStatusName(KpatchStatus status) noexcept;

/// W^X protection states for staged patch code (never simultaneously W+X).
enum class KpatchArenaProt : u8
{
    Unmapped = 0,
    ReadWrite = 1,
    ReadExecute = 2,
};

struct KpatchCodeArena
{
    u8* backing;
    u64 base_va;
    u32 byte_capacity;
    u32 used_bytes;
    KpatchArenaProt prot;
    u8 reserved[3];
    bool (*set_prot)(void* ctx, u64 base_va, u64 size, KpatchArenaProt prot);
    void* prot_ctx;
};

struct KpatchSymbolResolver
{
    bool (*resolve)(void* ctx, const char* symbol_name, u64* out_va);
    void* ctx;
};

struct KpatchVerifiedBundle
{
    KpatchBundleHeader header;
    const u8* manifest_bytes;
    u64 manifest_size;
    const u8* elf_bytes;
    u64 elf_size;
};

struct KpatchElfView
{
    const u8* text_bytes;
    u64 text_size;
    u64 text_align;
    u16 text_shndx;
    u16 symtab_shndx;
    u16 strtab_shndx;
    u16 rela_shndx;
    u32 sym_count;
    u32 rela_count;
    bool has_symtab;
    bool has_rela;
    u8 reserved[2];
};

/// Livepatch trampoline verifier: judge the `E9 rel32` jump that would be
/// written at `patch_site_va` (the patched function entry) to `target_va`
/// (the staged replacement entry) for a patch declaring `expected_type_hash`.
/// Only `KcfiTrampolineVerdict::Valid` lets the patch proceed.
struct KpatchTrampolineVerifier
{
    security::kcfi::KcfiTrampolineVerdict (*verify)(void* ctx, u64 patch_site_va, u64 target_va,
                                                    u32 expected_type_hash) noexcept;
    void* ctx;
};

struct KpatchApplyOptions
{
    const u8* trusted_pubkey = nullptr;
    const LivePatchMemoryOps* mem_ops = nullptr;
    u8* const* target_backings = nullptr;
    u32 target_backing_count = 0u;
    u32 active_rip_count = 0u;
    const u64* active_rips = nullptr;
    u32 kcfi_module_id = 0u;
    u32 reserved_pad = 0u;
    security::kcfi::KcfiRegistry* kcfi_reg = nullptr;
    KpatchSymbolResolver symbol_resolver{};
    /// Trampoline check run on every patch after the replacement code is
    /// staged RX and registered, before the ledger writes any target byte.
    /// `verify == nullptr` selects the production default:
    /// `kcfi_reg->VerifyLivepatchTrampoline` when `kcfi_reg` is set (the
    /// registry the replacements were registered in; its kernel `.text`
    /// bounds must have been pinned by its owner, and the apply path pins its
    /// livepatch arena to the staged bytes for the check), otherwise the
    /// global `KcfiVerifyLivepatchTrampoline` (bounds pinned at boot by
    /// `KcfiBootSetKernelTextBounds`; refuses unless an arena was registered
    /// with `KcfiSetLivepatchArena`). Patch sites must be in kernel `.text`,
    /// replacements in the arena; the `target - 4` KCFI prologue hash is
    /// compared only in KCFI builds (`KcfiPrologueHashEnforced`). There is no
    /// way to skip the check: a non-`Valid` verdict always refuses the
    /// bundle.
    KpatchTrampolineVerifier trampoline_verifier{};
};

struct KpatchTransaction
{
    u64 registered_kcfi_vas[kMaxLivePatchOps];
    u32 registered_kcfi_count;
    u32 patch_count;
    u32 applied_reloc_count;
    u32 staged_code_bytes;
    KpatchStatus status;
    LivePatchStatus ledger_status;
    bool committed;
    bool reverted;
};

// ---------------------------------------------------------------------------
// Wire codec & cryptographic helpers
// ---------------------------------------------------------------------------

bool SerializeKpatchHeader(const KpatchBundleHeader& hdr, u8 out[kKpatchHeaderWireSize]) noexcept;
bool ParseKpatchHeader(const u8* buf, u64 len, KpatchBundleHeader* out) noexcept;
bool SerializeKpatchPatchDesc(const KpatchPatchDesc& desc, u8 out[kKpatchDescWireSize]) noexcept;
bool ParseKpatchPatchDesc(const u8* buf, u64 len, KpatchPatchDesc* out) noexcept;
bool ComputeKpatchPayloadSha256(const u8* manifest, u64 manifest_size, const u8* elf, u64 elf_size,
                                u8 out[crypto::kSha256DigestBytes]) noexcept;
bool BuildKpatchSignMessage(const KpatchBundleHeader& hdr, u8 out[kKpatchSignMessageSize]) noexcept;

// ---------------------------------------------------------------------------
// Fail-closed bundle verification & ELF64 ET_REL staging
// ---------------------------------------------------------------------------

/// Verify Ed25519 signature over bundle metadata and SHA-256 over manifest+ELF
/// fail-closed before trusting any manifest entries or ELF headers/offsets.
KpatchStatus VerifyKpatchBundle(const u8* bundle, u64 bundle_len,
                                const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes],
                                KpatchVerifiedBundle* out_verified = nullptr) noexcept;

/// Strictly validate an ELF64 `ET_REL` (`EM_X86_64`) object without mutating
/// any arena or ledger state.
KpatchStatus ValidateKpatchElf(const u8* elf, u64 elf_size, KpatchElfView* out_view) noexcept;

/// Copy `.text.patch` into `arena` under `ReadWrite`, resolve `R_X86_64_PC32`,
/// `R_X86_64_PLT32`, and `R_X86_64_64` relocations with overflow checks, and
/// transition `arena` to `ReadExecute` (W^X).
KpatchStatus StageAndRelocateKpatchElf(const u8* elf, u64 elf_size, const KpatchElfView& view, KpatchCodeArena& arena,
                                       const KpatchSymbolResolver* resolver, u32* out_reloc_count = nullptr) noexcept;

// ---------------------------------------------------------------------------
// End-to-end atomic bundle commit & revert driver
// ---------------------------------------------------------------------------

/// Verify `.kpatch` signature + SHA-256, validate ELF64 `ET_REL`, pre-flight
/// KCFI target hashes, stage & relocate `.text.patch` W^X-safely, register
/// valid signed replacement KCFI targets, verify every patch's trampoline
/// (`KpatchApplyOptions::trampoline_verifier`; refusal ->
/// `TrampolineRejected` with no target byte written), and commit atomically
/// through `LivePatchLedger`. On any failure, rolls back all state cleanly.
KpatchStatus StageAndCommitKpatchBundle(const u8* bundle, u64 bundle_len, const KpatchApplyOptions& opts,
                                        KpatchCodeArena& arena, LivePatchLedger& ledger,
                                        KpatchTransaction* out_tx) noexcept;

/// Atomically revert a committed `.kpatch` bundle, verifying quiescence
/// against `[arena.base_va, arena.base_va + arena.used_bytes)` and every
/// patched target region BEFORE restoring original target prologues,
/// unregistering replacement KCFI entries, and scrubbing/unmapping the arena.
KpatchStatus RevertKpatchBundle(KpatchTransaction& tx, KpatchCodeArena& arena, LivePatchLedger& ledger,
                                security::kcfi::KcfiRegistry* kcfi_reg = nullptr, const u64* active_rips = nullptr,
                                u32 rip_count = 0u) noexcept;

/// Boot-time / host self-test exercising Ed25519 + SHA-256 verification,
/// ELF64 `ET_REL` parsing + relocations, KCFI mismatch rejection, quiescence
/// rollback, W^X arena staging, atomic commit, and full revert.
/// Emits `[livepatch-elf-selftest] PASS (...)\n` on success or
/// `[livepatch-elf-selftest] FAIL (...)\n` + `KBP_PROBE_V(..., 0x2104u)` on failure.
void LivepatchElfSelfTest() noexcept;

} // namespace duetos::core::livepatch
