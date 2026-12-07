#pragma once

#include "security/kcfi.h"
#include "util/types.h"

/*
 * DuetOS — Atomic Kernel Live-Patch Staging, Consistency & Rollback Engine.
 *
 * Strictly disjoint from `duetos::debug::HotPatch*` (`kernel/debug/hot_patch.h`)
 * and `duetos::mm::Poison*` (`kernel/mm/poison.h`).
 *
 * Design:
 *   - Package validation (`LivePatchPackage`): verifies patch ID, version,
 *     non-empty NUL-terminated symbol name, canonical target/replacement VAs,
 *     window bounds, overflow-free `E9 rel32` jump encoding, expected 5-byte
 *     prologue bytes, and optional KCFI type-hash agreement.
 *   - Per-CPU quiescence / task backtrace safety gate
 *     (`LivePatchVerifyNoActiveFrames`): refuses any patch whose target span
 *     `[target_va, target_va + target_len)` intersects any active CPU or task
 *     frame RIP.
 *   - Transactional multi-patch ledger (`LivePatchLedger`, `kMaxLivePatchOps = 32`):
 *     supports staging up to 32 non-overlapping patches, verifying every entry
 *     before writing a single byte, committing atomically with automatic full
 *     rollback on any validation/quiescence/write failure, and explicit revert
 *     of an applied batch back to saved prologues.
 *   - State machine: `Empty` -> `Staged` -> `Applied` -> `Reverted`, or
 *     `Staged` -> `FailedRolledBack` on any failure.
 *
 * Context: freestanding C++23 (kernel + hosted CTest). No heap allocation;
 * `LivePatchLedger` (~4.5 KiB) must live in static BSS or caller-managed
 * storage, never on a kernel stack frame.
 */

namespace duetos::core::livepatch
{

inline constexpr u32 kMaxLivePatchOps = 32u;
inline constexpr u32 kLivePatchJmpSize = 5u;
inline constexpr u32 kLivePatchSymbolCap = 64u;
inline constexpr u8 kLivePatchJmpOpcode = 0xE9u;

enum class LivePatchState : u8
{
    Empty = 0,
    Staged = 1,
    Applied = 2,
    Reverted = 3,
    FailedRolledBack = 4,
};

enum class LivePatchStatus : u8
{
    Ok = 0,
    InvalidPackage = 1,
    NonCanonicalAddress = 2,
    Rel32OutOfRange = 3,
    PrologueMismatch = 4,
    ActiveFrameCollision = 5,
    KcfiMismatch = 6,
    DuplicateTarget = 7,
    DuplicatePatchId = 8,
    JournalFull = 9,
    EmptyBatch = 10,
    ReadFailed = 11,
    WriteFailed = 12,
    NotApplied = 13,
    InvalidState = 14,
};

const char* LivePatchStateName(LivePatchState state) noexcept;
const char* LivePatchStatusName(LivePatchStatus status) noexcept;

/// Optional memory read/write hooks for target code modification.
/// When omitted (`read_bytes == nullptr || write_bytes == nullptr`), the
/// ledger reads and writes through each package's `target_backing` pointer.
struct LivePatchMemoryOps
{
    bool (*read_bytes)(void* ctx, u64 target_va, u8* out_buf, u32 len);
    bool (*write_bytes)(void* ctx, u64 target_va, const u8* in_buf, u32 len);
    void* ctx;
};

struct LivePatchPackage
{
    u32 patch_id;
    u32 version;
    char target_symbol[kLivePatchSymbolCap];
    u64 target_addr;
    u64 replacement_addr;
    u32 target_len;
    u32 kcfi_type_hash;
    u8 expected_prologue[kLivePatchJmpSize];
    u8 reserved[3];
    u8* target_backing;
};

struct LivePatchJournalEntry
{
    LivePatchPackage package;
    u8 saved_prologue[kLivePatchJmpSize];
    u8 encoded_jmp[kLivePatchJmpSize];
    u8 reserved_bytes[2];
    i32 rel32;
    LivePatchState state;
    LivePatchStatus last_status;
    bool wrote_to_target;
    u8 reserved;
    u32 reserved_pad;
    u64 colliding_rip;
};

/// Overflow-free `JMP rel32` (`E9 <i32 LE>`) encoder for a jump placed at
/// `target_va` targeting `replacement_va`. Returns false if `target_va + 5`
/// wraps or the signed displacement falls outside `[-2147483648, +2147483647]`.
bool LivePatchEncodeJmpRel32(u64 target_va, u64 replacement_va, u8 out_bytes[kLivePatchJmpSize],
                             i32* out_rel32 = nullptr) noexcept;

/// Decode a 5-byte `JMP rel32` placed at `target_va` back to its destination VA.
bool LivePatchDecodeJmpRel32(u64 target_va, const u8 in_bytes[kLivePatchJmpSize], u64* out_replacement_va,
                             i32* out_rel32 = nullptr) noexcept;

/// Per-CPU quiescence / task backtrace safety gate.
/// Returns true iff NO active RIP falls within `[target_va, target_va + target_len)`.
/// Fails closed (returns false) on zero length, address wraparound, or a null
/// `active_rips` pointer with `rip_count > 0`.
bool LivePatchVerifyNoActiveFrames(u64 target_va, u32 target_len, const u64* active_rips, u32 rip_count,
                                   u64* out_colliding_rip = nullptr) noexcept;

/// Validate static structural invariants of a `LivePatchPackage` and compute
/// its encoded `E9 rel32` trampoline.
LivePatchStatus LivePatchValidatePackage(const LivePatchPackage& pkg, u8 out_jmp[kLivePatchJmpSize] = nullptr,
                                         i32* out_rel32 = nullptr) noexcept;

/// Bounded transactional live-patch ledger (~5 KiB).
/// Store in static BSS or caller-managed storage — never on a kernel stack.
struct LivePatchLedger
{
    LivePatchJournalEntry entries[kMaxLivePatchOps];
    LivePatchMemoryOps mem_ops;
    u32 count;
    u32 applied_count;
    u32 total_commits;
    u32 total_rollbacks;
    LivePatchState batch_state;
    LivePatchStatus last_error;
    u8 reserved[6];

    void Reset(const LivePatchMemoryOps* ops = nullptr) noexcept;

    /// Stage a package into the current transaction batch.
    LivePatchStatus Stage(const LivePatchPackage& pkg) noexcept;

    /// Verify quiescence, optional KCFI type hash, and live prologue bytes for
    /// every staged entry without mutating any target bytes.
    LivePatchStatus VerifyBatch(const u64* active_rips, u32 rip_count,
                                const security::kcfi::KcfiRegistry* kcfi_reg = nullptr) noexcept;

    /// Atomically verify and commit every staged patch. If any validation,
    /// quiescence, KCFI, prologue, or write step fails, all previously written
    /// entries in the batch are rolled back to their saved prologues and the
    /// batch transitions to `FailedRolledBack`.
    LivePatchStatus CommitBatch(const u64* active_rips, u32 rip_count,
                                const security::kcfi::KcfiRegistry* kcfi_reg = nullptr) noexcept;

    /// Revert an `Applied` batch in reverse order, restoring all saved
    /// prologues and transitioning to `Reverted`.
    LivePatchStatus RollbackBatch() noexcept;

    LivePatchState State() const noexcept;
    LivePatchStatus LastError() const noexcept;
    u32 EntryCount() const noexcept;
    u32 AppliedCount() const noexcept;
    u32 TotalCommits() const noexcept;
    u32 TotalRollbacks() const noexcept;
    const LivePatchJournalEntry* Entry(u32 index) const noexcept;
};

// ---------------------------------------------------------------------------
// Global thread-safe live-patch facade (backed by static BSS ledger)
// ---------------------------------------------------------------------------

void LivePatchReset(const LivePatchMemoryOps* ops = nullptr) noexcept;
LivePatchStatus LivePatchStage(const LivePatchPackage& pkg) noexcept;
LivePatchStatus LivePatchVerify(const u64* active_rips, u32 rip_count,
                                const security::kcfi::KcfiRegistry* kcfi_reg = nullptr) noexcept;
LivePatchStatus LivePatchCommit(const u64* active_rips, u32 rip_count,
                                const security::kcfi::KcfiRegistry* kcfi_reg = nullptr) noexcept;
LivePatchStatus LivePatchRollback() noexcept;
LivePatchState LivePatchGetState() noexcept;
LivePatchStatus LivePatchGetLastError() noexcept;
u32 LivePatchGetEntryCount() noexcept;
bool LivePatchCopyEntry(u32 index, LivePatchJournalEntry* out) noexcept;

/// Boot-time / host self-test covering KCFI, KASAN 8:1 shadow window, and
/// atomic live-patch staging/quiescence/commit/rollback.
/// Emits `[kcfi-livepatch-selftest] PASS (...)\n` on success or
/// `[kcfi-livepatch-selftest] FAIL (...)\n` + `KBP_PROBE_V(..., 0x2004u)` on failure.
void KcfiLivePatchSelfTest() noexcept;

} // namespace duetos::core::livepatch
