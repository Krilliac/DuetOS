#pragma once

#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS — Kernel Control-Flow Integrity (KCFI) & KASAN Shadow Contract.
 *
 * Strictly disjoint from `duetos::mm::Poison*` (hardware-poison frame
 * blacklist / slab canaries in `kernel/mm/poison.h`) and
 * `duetos::debug::HotPatch*` (`kernel/debug/hot_patch.h`).
 *
 * Components:
 *   1. KCFI indirect-call target verification (`KcfiRegistry`):
 *      - Bounded registry (`kKcfiMaxTargets = 128`) mapping canonical
 *        executable target VAs to 32-bit FNV-1a / Clang-style type hashes
 *        and owning module IDs.
 *      - Policy modes: `Enforce` (block + record), `Audit` (allow + record),
 *        and `Disabled` (allow without recording).
 *      - 32-entry circular fault ring (`KcfiViolationRecord`) and monotonic
 *        statistics counters (`KcfiStats`).
 *
 *   2. KASAN 8:1 shadow-byte window (`KasanShadowWindow`):
 *      - Covers up to 64 KiB of managed address space using an 8 KiB shadow
 *        byte array (embedded inside the struct; allocate in static BSS,
 *        never on a kernel stack frame).
 *      - Exact 8:1 encoding: `0x00` = all 8 bytes accessible, `1..7` =
 *        leading N bytes accessible (partial tail precision), `0xFA` = heap
 *        redzone, `0xFB` = freed, `0xFC` = global redzone, `0xFD` = stack
 *        redzone, `0xFE` = quarantine.
 *      - Overflow-free span checks classifying `Ok`, `UseAfterFree`,
 *        `OutOfBoundsRight`, `OutOfBoundsLeft`, `RedzoneHit`, and `Unmapped`.
 *
 * Context: freestanding C++23 (kernel + hosted CTest). No heap allocation;
 * global wrappers serialize via spinlock and never log while holding a lock.
 */

namespace duetos::security::kcfi
{

// ---------------------------------------------------------------------------
// KCFI constants & helpers
// ---------------------------------------------------------------------------

inline constexpr u32 kKcfiMaxTargets = 128u;
inline constexpr u32 kKcfiViolationRingSize = 32u;

inline constexpr u32 kKcfiFnv1aOffsetBasis = 0x811C9DC5u;
inline constexpr u32 kKcfiFnv1aPrime = 0x01000193u;

/// Compute a deterministic 32-bit FNV-1a type hash over a byte sequence.
/// Used to derive Clang-style KCFI indirect-call type hashes from canonical
/// function signature strings without runtime allocation.
DUETOS_NO_SANITIZE_WRAP constexpr u32 KcfiTypeHashBytes(const u8* data, u32 len) noexcept
{
    if (data == nullptr || len == 0u)
    {
        return 0u;
    }
    u32 hash = kKcfiFnv1aOffsetBasis;
    for (u32 i = 0u; i < len; ++i)
    {
        hash ^= static_cast<u32>(data[i]);
        hash *= kKcfiFnv1aPrime;
    }
    return (hash == 0u) ? 1u : hash;
}

/// Compute a 32-bit FNV-1a type hash over a NUL-terminated signature string.
DUETOS_NO_SANITIZE_WRAP constexpr u32 KcfiTypeHashString(const char* sig) noexcept
{
    if (sig == nullptr || sig[0] == '\0')
    {
        return 0u;
    }
    u32 hash = kKcfiFnv1aOffsetBasis;
    for (u32 i = 0u; sig[i] != '\0'; ++i)
    {
        hash ^= static_cast<u32>(static_cast<u8>(sig[i]));
        hash *= kKcfiFnv1aPrime;
    }
    return (hash == 0u) ? 1u : hash;
}

/// Returns true iff `va` is a canonical 48-bit x86_64 virtual address
/// (either lower-half canonical or higher-half canonical).
constexpr bool KcfiIsCanonicalVa(u64 va) noexcept
{
    const u64 top = va >> 47u;
    return (top == 0ULL) || (top == 0x1FFFFULL);
}

inline constexpr u32 kKcfiPrologueHashBytes = 4u;
inline constexpr u64 kKcfiTrampolineJmpBytes = 5ULL;

// True when this translation unit is compiled with Clang's `-fsanitize=kcfi`,
// i.e. every kernel function (and every replacement built the same way)
// carries its 4-byte KCFI type hash at `entry - 4`. Only then can a livepatch
// trampoline verifier demand that prologue. GCC/MSVC and Clang without
// `-fsanitize=kcfi` report false.
#if defined(__has_feature)
#if __has_feature(kcfi)
#define DUETOS_KCFI_PROLOGUES 1
#endif
#endif
#if !defined(DUETOS_KCFI_PROLOGUES)
#define DUETOS_KCFI_PROLOGUES 0
#endif
inline constexpr bool kKcfiBuiltWithPrologues = (DUETOS_KCFI_PROLOGUES != 0);

/// Constant-time 32-bit KCFI type-hash equality check.
/// Uses a volatile optimization barrier so the compiler cannot emit secret-
/// dependent short-circuit branches before the final equality check.
inline bool KcfiConstTimeTypeHashEqual(u32 expected_hash, u32 actual_hash) noexcept
{
    const u32 diff = expected_hash ^ actual_hash;
    volatile u32 barrier = diff;
    return barrier == 0u;
}

/// Encode a 32-bit KCFI prologue hash word in little-endian x86_64 order
/// (placed immediately at `[target_va - 4, target_va)` before function entry).
constexpr void KcfiEncodePrologueHash(u32 type_hash, u8 out_prologue[kKcfiPrologueHashBytes]) noexcept
{
    if (out_prologue == nullptr)
    {
        return;
    }
    out_prologue[0] = static_cast<u8>(type_hash & 0xFFu);
    out_prologue[1] = static_cast<u8>((type_hash >> 8u) & 0xFFu);
    out_prologue[2] = static_cast<u8>((type_hash >> 16u) & 0xFFu);
    out_prologue[3] = static_cast<u8>((type_hash >> 24u) & 0xFFu);
}

/// Decode a 4-byte little-endian KCFI prologue hash word.
constexpr u32 KcfiDecodePrologueHash(const u8 prologue[kKcfiPrologueHashBytes]) noexcept
{
    if (prologue == nullptr)
    {
        return 0u;
    }
    return static_cast<u32>(prologue[0]) | (static_cast<u32>(prologue[1]) << 8u) |
           (static_cast<u32>(prologue[2]) << 16u) | (static_cast<u32>(prologue[3]) << 24u);
}

enum class KcfiMode : u8
{
    Disabled = 0,
    Audit = 1,
    Enforce = 2,
};

enum class KcfiVerdict : u8
{
    Allowed = 0,
    UnknownTarget = 1,
    TypeHashMismatch = 2,
    NonCanonicalTarget = 3,
    NotExecutable = 4,
};

enum class KcfiTrampolineVerdict : u8
{
    Valid = 0,
    NonCanonicalTarget = 1,
    OutsideKernelText = 2,
    UnregisteredTarget = 3,
    NotExecutable = 4,
    TypeHashMismatch = 5,
    PrologueHashMismatch = 6,
    InvalidRel32Displacement = 7,
    PrologueUnreadable = 8,
    OutsideLivepatchArena = 9,
};

const char* KcfiModeName(KcfiMode mode) noexcept;
const char* KcfiVerdictName(KcfiVerdict verdict) noexcept;
const char* KcfiTrampolineVerdictName(KcfiTrampolineVerdict verdict) noexcept;

/// Verified executable kernel `.text` span `[text_start, text_end)`.
struct KcfiKernelTextBounds
{
    u64 text_start;
    u64 text_end;
};

/// Monotonic invalid-target rejection statistics for bounded livepatch
/// trampoline verification.
struct KcfiTrampolineRejectionStats
{
    u64 total_checks;
    u64 accepted;
    u64 rejected;
    u64 non_canonical_rejections;
    u64 outside_text_rejections;
    u64 unregistered_rejections;
    u64 not_executable_rejections;
    u64 type_mismatch_rejections;
    u64 prologue_hash_rejections;
    u64 rel32_range_rejections;
    u64 unreadable_prologue_rejections;
    u64 outside_arena_rejections;
    /// Trampolines accepted with the `target - 4` prologue-hash comparison
    /// skipped because the kernel has no KCFI prologues
    /// (`KcfiPrologueHashEnforced() == false`). Also counted in `accepted`.
    u64 accepted_without_prologue_hash;
};

/// Registered livepatch replacement-code arena `[base_va, base_va + size)`.
/// `backing` is a kernel-readable view of exactly those `size` bytes (the
/// staged code), used to read a replacement's KCFI prologue without
/// dereferencing `base_va`. Not owned: the registrant keeps it alive (and
/// unchanged) while registered.
struct KcfiLivepatchArena
{
    u64 base_va;
    u64 size;
    const u8* backing;
};

struct KcfiTargetEntry
{
    u64 target_va;
    u32 type_hash;
    u32 module_id;
    bool executable;
    bool active;
    u8 reserved[6];
};

struct KcfiViolationRecord
{
    u64 target_va;
    u64 caller_va;
    u32 expected_type_hash;
    u32 actual_type_hash;
    u32 module_id;
    u32 seq;
    KcfiVerdict verdict;
    KcfiMode mode_at_fault;
    bool blocked;
    u8 reserved[5];
};

struct KcfiStats
{
    u64 total_checks;
    u64 allowed_calls;
    u64 audit_logged_violations;
    u64 enforced_blocks;
    u64 unknown_target_faults;
    u64 type_mismatch_faults;
    u64 non_canonical_faults;
    u64 not_executable_faults;
    u32 registered_targets;
    u32 violation_ring_count;
};

/// Bounded KCFI policy & target verification engine (~4.5 KiB).
/// Store in static BSS or caller-managed storage — never on a kernel stack.
struct KcfiRegistry
{
    KcfiTargetEntry targets[kKcfiMaxTargets];
    KcfiViolationRecord violations[kKcfiViolationRingSize];
    KcfiStats stats;
    KcfiTrampolineRejectionStats trampoline_stats;
    KcfiKernelTextBounds kernel_text_bounds;
    KcfiLivepatchArena livepatch_arena;
    u64 exec_window_base;
    u64 exec_window_size;
    u32 violation_head;
    u32 violation_seq;
    KcfiMode mode;
    u8 reserved[7];

    void Reset(KcfiMode initial_mode = KcfiMode::Enforce) noexcept;
    void SetMode(KcfiMode new_mode) noexcept;
    KcfiMode Mode() const noexcept;

    /// Optionally constrain executable targets to `[base_va, base_va + size_bytes)`.
    /// Pass `(0, 0)` to disable the global window check and rely solely on
    /// per-target `executable` bits.
    bool SetExecutableWindow(u64 base_va, u64 size_bytes) noexcept;

    /// Configure verified executable kernel `.text` bounds `[text_start, text_end)`
    /// required by `VerifyLivepatchTrampoline`. Rejects non-canonical, wrapping,
    /// cross-half, or `< 4`-byte spans, and any span not contained in the kernel
    /// image `.text` (`[_text_start, _text_end)` from the linker script; the
    /// host-test image installed via `KcfiHostTestSetImageText` under
    /// DUETOS_HOST_TEST). Pass `(0, 0)` to clear.
    bool SetKernelTextBounds(u64 text_start, u64 text_end) noexcept;
    KcfiKernelTextBounds KernelTextBounds() const noexcept;

    /// Register the livepatch replacement-code arena `[base_va, base_va +
    /// size_bytes)` that `VerifyLivepatchTrampoline` requires every
    /// replacement target to lie in; `backing` must expose those `size_bytes`
    /// bytes. Rejects zero/non-canonical/wrapping/cross-half spans and a null
    /// backing. Pass `(0, 0, nullptr)` to clear (every trampoline is then
    /// refused).
    bool SetLivepatchArena(u64 base_va, u64 size_bytes, const u8* backing) noexcept;
    KcfiLivepatchArena LivepatchArena() const noexcept;

    /// Register a valid indirect-call target. Rejects zero/non-canonical VAs,
    /// zero type hashes, duplicates, and full tables.
    bool RegisterTarget(u64 target_va, u32 type_hash, u32 module_id, bool executable = true) noexcept;

    bool UnregisterTarget(u64 target_va) noexcept;
    u32 UnregisterModule(u32 module_id) noexcept;
    bool SetTargetExecutable(u64 target_va, bool executable) noexcept;
    const KcfiTargetEntry* LookupTarget(u64 target_va) const noexcept;

    /// Verify an indirect call from `caller_va` to `target_va` expecting
    /// `expected_type_hash`.
    ///   - In `Disabled` mode: always returns `Allowed` without recording.
    ///   - In `Audit` mode: records any fault into the violation ring with
    ///     `blocked = false`, writes the underlying fault to `out_raw_verdict`
    ///     if non-null, and returns `Allowed`.
    ///   - In `Enforce` mode: records any fault with `blocked = true` and
    ///     returns the fault verdict.
    KcfiVerdict CheckCall(u64 target_va, u32 expected_type_hash, u64 caller_va,
                          KcfiVerdict* out_raw_verdict = nullptr) noexcept;

    /// Verify a bounded livepatch trampoline from `patch_site_va` to `target_va`:
    ///   - both VAs canonical, signed `E9 rel32` displacement in range
    ///   - the 5-byte patch site `[patch_site_va, patch_site_va + 5)` lies
    ///     inside verified kernel `.text` (`SetKernelTextBounds`)
    ///   - `target_va` lies inside the registered livepatch arena
    ///     (`SetLivepatchArena`); with KCFI prologues enforced the whole
    ///     `[target_va - 4, target_va]` must
    ///   - `target_va` is registered & executable (and inside `exec_window` if set)
    ///   - constant-time match of the registered `type_hash` against
    ///     `expected_type_hash`
    ///   - when `KcfiPrologueHashEnforced()`: constant-time match of the 4-byte
    ///     KCFI prologue hash, READ BY THE VALIDATOR from the arena backing at
    ///     `[target_va - 4, target_va)`; no caller-supplied copy is trusted.
    ///     Otherwise (kernel built without KCFI) only this comparison is
    ///     skipped and `accepted_without_prologue_hash` records it.
    /// Records every invalid-target rejection in `trampoline_stats`.
    KcfiTrampolineVerdict VerifyLivepatchTrampoline(u64 patch_site_va, u64 target_va, u32 expected_type_hash) noexcept;

    KcfiStats Stats() const noexcept;
    KcfiTrampolineRejectionStats TrampolineStats() const noexcept;
    u32 CopyViolations(KcfiViolationRecord* out, u32 max_count) const noexcept;
    bool LatestViolation(KcfiViolationRecord* out) const noexcept;
};

// ---------------------------------------------------------------------------
// Global thread-safe KCFI facade (backed by static BSS registry)
// ---------------------------------------------------------------------------

void KcfiInit(KcfiMode mode = KcfiMode::Enforce) noexcept;
void KcfiSetMode(KcfiMode mode) noexcept;
KcfiMode KcfiGetMode() noexcept;
bool KcfiSetExecutableWindow(u64 base_va, u64 size_bytes) noexcept;
bool KcfiSetKernelTextBounds(u64 text_start, u64 text_end) noexcept;
KcfiKernelTextBounds KcfiGetKernelTextBounds() noexcept;
bool KcfiSetLivepatchArena(u64 base_va, u64 size_bytes, const u8* backing) noexcept;

/// True when livepatch trampoline verification compares the replacement's
/// `target - 4` KCFI prologue hash: `kKcfiBuiltWithPrologues` in kernel
/// builds (fixed at compile time); host tests may override it with
/// `KcfiHostTestOverridePrologueHash`.
bool KcfiPrologueHashEnforced() noexcept;

/// Pin the global registry's verified kernel `.text` bounds to the whole
/// kernel image `.text` (`[_text_start, _text_end)` from the linker script;
/// the image installed via `KcfiHostTestSetImageText` under DUETOS_HOST_TEST).
/// Runs once at boot from the `security/kcfi.text-bounds` initcall
/// (Phase::Paging); the livepatch apply path copies these bounds into its own
/// registry before verifying trampolines. False (bounds left unset, so every
/// trampoline is refused) when the image span is unavailable or invalid.
bool KcfiBootSetKernelTextBounds() noexcept;
bool KcfiRegisterTarget(u64 target_va, u32 type_hash, u32 module_id, bool executable = true) noexcept;
bool KcfiUnregisterTarget(u64 target_va) noexcept;
u32 KcfiUnregisterModule(u32 module_id) noexcept;
bool KcfiSetTargetExecutable(u64 target_va, bool executable) noexcept;
KcfiVerdict KcfiCheckCall(u64 target_va, u32 expected_type_hash, u64 caller_va,
                          KcfiVerdict* out_raw_verdict = nullptr) noexcept;
KcfiTrampolineVerdict KcfiVerifyLivepatchTrampoline(u64 patch_site_va, u64 target_va, u32 expected_type_hash) noexcept;

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
/// Host-test reader for the fake kernel image `.text`: copy `len` bytes at
/// `va` into `out`, or return false if that range is not readable.
using KcfiHostTextReader = bool (*)(u64 va, u8* out, u32 len, void* ctx) noexcept;

/// Host-test seam standing in for the linker-provided kernel image `.text`
/// span. The span counts as installed only with a non-null `reader` (the
/// stand-in for the kernel's readable image mapping). Process-wide; pass
/// `(0, 0, nullptr, nullptr)` to uninstall (then `SetKernelTextBounds`
/// rejects every non-empty span). Not thread-safe against concurrent
/// verification; tests call it single-threaded.
void KcfiHostTestSetImageText(u64 image_text_start, u64 image_text_end, KcfiHostTextReader reader, void* ctx) noexcept;

/// Host-test seam for `KcfiPrologueHashEnforced`: `override_active == false`
/// restores the compile-time `kKcfiBuiltWithPrologues`; otherwise `enforced`
/// is reported. Process-wide, single-threaded test use only.
void KcfiHostTestOverridePrologueHash(bool override_active, bool enforced) noexcept;
#endif
KcfiStats KcfiGetStats() noexcept;
KcfiTrampolineRejectionStats KcfiGetTrampolineStats() noexcept;
u32 KcfiCopyViolations(KcfiViolationRecord* out, u32 max_count) noexcept;
bool KcfiLatestViolation(KcfiViolationRecord* out) noexcept;

// ---------------------------------------------------------------------------
// KASAN 8:1 shadow-byte window contract
// ---------------------------------------------------------------------------

inline constexpr u32 kKasanShadowScaleShift = 3u;
inline constexpr u32 kKasanGranuleBytes = 8u;
inline constexpr u32 kKasanWindowBytes = 64u * 1024u;
inline constexpr u32 kKasanShadowBytes = kKasanWindowBytes >> kKasanShadowScaleShift;

inline constexpr u8 kKasanShadowAccessible = 0x00u;
inline constexpr u8 kKasanShadowHeapRedzone = 0xFAu;
inline constexpr u8 kKasanShadowFreed = 0xFBu;
inline constexpr u8 kKasanShadowGlobalRedzone = 0xFCu;
inline constexpr u8 kKasanShadowStackRedzone = 0xFDu;
inline constexpr u8 kKasanShadowQuarantine = 0xFEu;

enum class KasanAccessResult : u8
{
    Ok = 0,
    UseAfterFree = 1,
    OutOfBoundsRight = 2,
    OutOfBoundsLeft = 3,
    RedzoneHit = 4,
    Unmapped = 5,
};

const char* KasanAccessResultName(KasanAccessResult result) noexcept;

struct KasanFaultRecord
{
    u64 addr;
    u64 access_size;
    u32 seq;
    KasanAccessResult result;
    u8 shadow_tag;
    bool is_write;
    u8 reserved;
};

struct KasanStats
{
    u64 total_checks;
    u64 ok_checks;
    u64 uaf_faults;
    u64 oob_right_faults;
    u64 oob_left_faults;
    u64 redzone_faults;
    u64 unmapped_faults;
    u64 poison_ops;
    u64 unpoison_ops;
};

/// Bounded 8:1 KASAN shadow window (~8.2 KiB).
/// Store in static BSS or caller-managed storage — never on a kernel stack.
struct KasanShadowWindow
{
    u64 base_va;
    u64 region_size;
    u8 shadow[kKasanShadowBytes];
    KasanStats stats;
    KasanFaultRecord last_fault;
    u32 fault_seq;
    bool has_fault;
    bool initialized;
    u8 reserved[2];

    /// Initialize a managed region `[base_va, base_va + region_size)` where
    /// `base_va` and `region_size` are 8-byte aligned and
    /// `0 < region_size <= kKasanWindowBytes`.
    bool Init(u64 base, u64 size = kKasanWindowBytes, u8 initial_tag = kKasanShadowHeapRedzone) noexcept;
    void Reset() noexcept;

    /// Poison `[addr, addr + size)` with `poison_tag` (must be >= 0x08).
    bool PoisonRange(u64 addr, u64 size, u8 poison_tag) noexcept;

    /// Unpoison `[addr, addr + size)` with exact 1..7 byte partial-tail
    /// precision. `addr` must be 8-byte aligned within the managed window.
    bool UnpoisonRange(u64 addr, u64 size) noexcept;

    /// Verify a memory access of `access_size` bytes at `addr`.
    KasanAccessResult CheckAccess(u64 addr, u64 access_size, bool is_write) noexcept;

    u8 ReadShadowByte(u64 addr, bool* out_valid = nullptr) const noexcept;
    KasanStats Stats() const noexcept;
    bool LastFault(KasanFaultRecord* out) const noexcept;
    u64 BaseVa() const noexcept;
    u64 RegionSize() const noexcept;
    bool IsInitialized() const noexcept;
};

// ---------------------------------------------------------------------------
// Global thread-safe KASAN shadow facade (backed by static BSS window)
// ---------------------------------------------------------------------------

bool KasanInitWindow(u64 base_va, u64 region_size = kKasanWindowBytes,
                     u8 initial_tag = kKasanShadowHeapRedzone) noexcept;
void KasanResetWindow() noexcept;
bool KasanPoisonRange(u64 addr, u64 size, u8 poison_tag) noexcept;
bool KasanUnpoisonRange(u64 addr, u64 size) noexcept;
KasanAccessResult KasanCheckAccess(u64 addr, u64 access_size, bool is_write) noexcept;
u8 KasanReadShadowByte(u64 addr, bool* out_valid = nullptr) noexcept;
KasanStats KasanGetStats() noexcept;
bool KasanGetLastFault(KasanFaultRecord* out) noexcept;

} // namespace duetos::security::kcfi
