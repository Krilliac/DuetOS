#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Per-Volume / Per-UID Disk Quota Accounting and Enforcement.
 *
 * Freestanding, fixed-capacity quota engine tracking block and inode usage
 * per (volume_id, uid) pair alongside volume-level capacity ceilings and
 * configurable soft-limit grace periods.
 *
 * Design invariants:
 *   - Fixed static tables (`kQuotaMaxVolumes = 16`, `kQuotaMaxEntries = 128`);
 *     zero heap allocations, zero STL headers, small stack frames (< 512 B).
 *   - Limit value `0` means "unlimited" for that individual metric (soft or
 *     hard). When both soft and hard limits are non-zero, `soft <= hard` is
 *     enforced fail-closed at `QuotaSetLimit`.
 *   - Fail-closed preflight and atomic commit: `QuotaCharge` and
 *     `QuotaTransferUid` validate EVERY constraint (volume capacity, overflow,
 *     hard limits, soft-limit grace expiration, table capacity, and underflow)
 *     before mutating any counter or grace deadline. A failure never leaves
 *     partial block/inode updates behind.
 *   - Thread-safe via `sync::SpinLock` + `sync::SpinLockGuard` in kernel
 *     builds and a freestanding atomic spinlock guard in hosted tests.
 *     Logging/serial/probes are NEVER invoked while holding the table lock.
 *
 * Context: kernel (and host unit tests with DUETOS_HOST_TEST / DUETOS_HOSTED_TEST).
 */

namespace duetos::fs::quota
{

inline constexpr u32 kQuotaMaxVolumes = 16u;
inline constexpr u32 kQuotaMaxEntries = 128u;
inline constexpr u32 kQuotaInvalidVolumeId = 0xFFFFFFFFu;

enum class QuotaStatus : u8
{
    Ok = 0,
    NotTracked,
    EdquotHard,
    EdquotGraceExpired,
    Enospc,
    InvalidArg,
    TableFull,
    UnderflowBlocked,
};

struct QuotaVolume
{
    u32 volume_id;
    u64 total_blocks;
    u64 total_inodes;
    u64 used_blocks;
    u64 used_inodes;
    u64 block_grace_ticks;
    u64 inode_grace_ticks;
    bool active;
};

struct QuotaEntry
{
    u32 volume_id;
    u32 uid;
    u64 block_soft;
    u64 block_hard;
    u64 blocks_used;
    u64 inode_soft;
    u64 inode_hard;
    u64 inodes_used;
    u64 block_grace_deadline;
    u64 inode_grace_deadline;
    bool block_grace_active;
    bool inode_grace_active;
    bool in_use;
};

/// Human-readable status name in .rodata.
const char* QuotaStatusName(QuotaStatus status);

/// Translate `QuotaStatus` to the kernel-wide `core::ErrorCode`.
core::ErrorCode QuotaStatusToErrorCode(QuotaStatus status);

/// True when `entry` is currently above its configured soft block limit.
inline bool QuotaIsOverBlockSoft(const QuotaEntry& entry)
{
    return entry.block_soft > 0ull && entry.blocks_used > entry.block_soft;
}

/// True when `entry` is currently above its configured soft inode limit.
inline bool QuotaIsOverInodeSoft(const QuotaEntry& entry)
{
    return entry.inode_soft > 0ull && entry.inodes_used > entry.inode_soft;
}

/// Register a volume with fixed block/inode capacities and soft-limit grace
/// durations (in caller-supplied monotonic ticks). Rejects `kQuotaInvalidVolumeId`,
/// zero capacity, or duplicate registration with `InvalidArg`; returns
/// `TableFull` when all `kQuotaMaxVolumes` slots are occupied.
[[nodiscard]] QuotaStatus QuotaInitVolume(u32 volume_id, u64 total_blocks, u64 total_inodes, u64 block_grace_ticks,
                                          u64 inode_grace_ticks);

/// Unregister `volume_id` and purge all per-UID entries belonging to it.
/// Returns `NotTracked` if `volume_id` is not registered.
[[nodiscard]] QuotaStatus QuotaRemoveVolume(u32 volume_id);

/// Configure soft and hard limits for `(volume_id, uid)`. A limit of `0`
/// disables enforcement for that bound. Rejects `soft > hard` (when both are
/// non-zero) with `InvalidArg`. Preserves existing usage counters when
/// updating an existing entry, and clears grace timers if current usage is at
/// or below the updated soft limit.
[[nodiscard]] QuotaStatus QuotaSetLimit(u32 volume_id, u32 uid, u64 block_soft, u64 block_hard, u64 inode_soft,
                                        u64 inode_hard);

/// Re-arm the soft-limit grace timers of `(volume_id, uid)` at saved
/// deadlines, in the caller's ticks. A zero deadline, or usage at or below the
/// soft limit, leaves that timer alone. `NotTracked` without an entry.
[[nodiscard]] QuotaStatus QuotaRestoreGrace(u32 volume_id, u32 uid, u64 block_deadline, u64 inode_deadline);

/// Snapshot the quota entry for `(volume_id, uid)` into `*out`.
/// Returns `InvalidArg` if `out == nullptr`, or `NotTracked` if either the
/// volume or the `(volume_id, uid)` entry is not tracked.
[[nodiscard]] QuotaStatus QuotaQuery(u32 volume_id, u32 uid, QuotaEntry* out);

/// Snapshot the volume state for `volume_id` into `*out`.
/// Returns `InvalidArg` if `out == nullptr`, or `NotTracked` if unregistered.
[[nodiscard]] QuotaStatus QuotaQueryVolume(u32 volume_id, QuotaVolume* out);

/// Number of currently active tracked volumes.
u32 QuotaVolumeCount();

/// Number of currently active per-UID quota entries across all volumes.
u32 QuotaEntryCount();

/// Non-mutating overflow-safe preflight checking:
///   1. Volume registration (`NotTracked`)
///   2. Volume block & inode capacity (`Enospc`)
///   3. Per-UID hard block & inode limits (`EdquotHard`)
///   4. Per-UID soft-limit grace expiration at `now_tick` (`EdquotGraceExpired`)
///   5. Table capacity if an entry slot would be needed (`TableFull`)
[[nodiscard]] QuotaStatus QuotaCheckAlloc(u32 volume_id, u32 uid, u64 add_blocks, u64 add_inodes, u64 now_tick);

/// Atomic check-and-commit allocation charge. Runs the full preflight under
/// the table lock before mutating any counter. Starts the grace timer when
/// crossing a soft limit, keeps an active deadline intact while still over
/// soft limit, and clears the grace timer if usage is at or below soft limit.
/// Never partially mutates blocks without inodes (or vice versa) on failure.
[[nodiscard]] QuotaStatus QuotaCharge(u32 volume_id, u32 uid, u64 add_blocks, u64 add_inodes, u64 now_tick);

/// Atomic, fail-closed usage release. Rejects any block or inode underflow
/// against either the UID entry or volume totals with `UnderflowBlocked` and
/// zero mutation. Clears active/expired grace deadlines when usage drops to or
/// below the configured soft limit.
[[nodiscard]] QuotaStatus QuotaRelease(u32 volume_id, u32 uid, u64 sub_blocks, u64 sub_inodes);

/// `QuotaRelease` for a caller that cannot know how much of its refund was ever
/// charged (a file older than the quota), under one lock hold: `exact_blocks` is
/// released in full or nothing is (`UnderflowBlocked`), then up to
/// `capped_blocks` / `capped_inodes` of what the uid is still charged. A uid
/// without an entry has nothing capped to get back and returns `Ok`.
[[nodiscard]] QuotaStatus QuotaReleaseCapped(u32 volume_id, u32 uid, u64 exact_blocks, u64 capped_blocks,
                                             u64 capped_inodes);

/// Atomic UID ownership transfer (for `chown`). Volume totals are unchanged.
/// Validates source balance (`UnderflowBlocked`), destination entry slot
/// (`TableFull`), and destination hard/soft-grace quotas (`EdquotHard`,
/// `EdquotGraceExpired`) BEFORE debiting `from_uid`.
[[nodiscard]] QuotaStatus QuotaTransferUid(u32 volume_id, u32 from_uid, u32 to_uid, u64 blocks, u64 inodes,
                                           u64 now_tick);

/// Clear all tracked volumes and quota entries (for deterministic test isolation).
void QuotaResetAll();

/// Boot-time self-test exercising volume lifecycle, soft/grace expiration,
/// hard limits, ENOSPC, atomic rollback, underflow rejection, and UID transfer.
/// Uses an isolated synthetic volume ID and removes it before returning.
void QuotaSelfTest();

} // namespace duetos::fs::quota
