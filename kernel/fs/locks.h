#pragma once

/*
 * DuetOS -- kernel-owned advisory file locks (shared by Linux flock(2),
 * fcntl F_GETLK / F_SETLK / F_SETLKW, and future Win32 LockFileEx front ends).
 *
 * One kernel-global table (kernel/fs/locks.cpp) holds both flavours; they
 * never conflict with each other, matching Linux:
 *   Flock -- owner = monotonic non-zero OFD incarnation id (linux_ofd
 *            lock_gen), whole file. A conversion drops the old lock before
 *            trying the new one (Linux flock_lock_inode). Released by LOCK_UN
 *            or when the last reference to the OFD is dropped (OfdReleaseAndReap).
 *   Posix -- owner = thread-group pid, inclusive byte range [start, end]
 *            (end = kLockOffsetMax: to EOF and beyond). Setting a lock first
 *            carves the owner's own overlapping ranges. Released by F_UNLCK,
 *            close() of any fd on the file, and lazily once the owner has no
 *            live task.
 *
 * Files are keyed by (dev, ino) supplied by the ABI front end.
 *
 * OWNERSHIP / THREADING: everything above "kernel entry points" is pure; the
 * caller holds the table lock. The kernel entry points serialize on one leaf
 * spinlock (never held across user copy, stat, scheduler lookup, or sleep).
 * No dynamic allocation anywhere.
 *
 * Host-tested in tests/host/test_linux_file_locks.cpp.
 */

#include "util/types.h"

namespace duetos::fs::locks
{

inline constexpr u32 kFileLockCap = 64;
inline constexpr u8 kLockRead = 0;   // F_RDLCK, LOCK_SH
inline constexpr u8 kLockWrite = 1;  // F_WRLCK, LOCK_EX
inline constexpr u8 kLockUnlock = 2; // F_UNLCK, LOCK_UN
inline constexpr u64 kLockOffsetMax = 0x7FFF'FFFF'FFFF'FFFFull;

enum class LockFlavor : u8
{
    Free = 0,
    Flock,
    Posix,
};

struct FileLockKey
{
    u64 dev;
    u64 ino;
};

struct FileLock
{
    LockFlavor flavor; // Free = unused row
    u8 type;           // kLockRead / kLockWrite
    FileLockKey key;
    u64 owner; // Flock: monotonic OFD lock_gen; Posix: thread-group pid
    u64 start; // first byte, inclusive (Flock: 0)
    u64 end;   // last byte, inclusive (Flock: kLockOffsetMax)
};

struct FileLockTable
{
    FileLock rows[kFileLockCap];
};

enum class LockResult : u8
{
    Ok,
    Conflict,
    NoSpace,
};

constexpr bool LockRowIs(const FileLock& r, LockFlavor flavor, const FileLockKey& key)
{
    return r.flavor == flavor && r.key.dev == key.dev && r.key.ino == key.ino;
}

constexpr bool LockTypesConflict(u8 a, u8 b)
{
    return a == kLockWrite || b == kLockWrite;
}

inline FileLock* LockFreeRow(FileLockTable& t)
{
    for (auto& r : t.rows)
    {
        if (r.flavor == LockFlavor::Free)
            return &r;
    }
    return nullptr;
}

constexpr u32 LockFreeCount(const FileLockTable& t)
{
    u32 n = 0;
    for (const auto& r : t.rows)
    {
        if (r.flavor == LockFlavor::Free)
            ++n;
    }
    return n;
}

// flock(2) on `key` by open file description incarnation `ofd_key`.
inline LockResult FlockApply(FileLockTable& t, const FileLockKey& key, u64 ofd_key, u8 type)
{
    for (auto& r : t.rows)
    {
        if (!LockRowIs(r, LockFlavor::Flock, key) || r.owner != ofd_key)
            continue;
        if (r.type == type)
            return LockResult::Ok;
        r = FileLock{}; // Linux drops the old lock before trying the new one
    }
    if (type == kLockUnlock)
        return LockResult::Ok;
    for (const auto& r : t.rows)
    {
        if (LockRowIs(r, LockFlavor::Flock, key) && r.owner != ofd_key && LockTypesConflict(r.type, type))
            return LockResult::Conflict;
    }
    FileLock* slot = LockFreeRow(t);
    if (slot == nullptr)
        return LockResult::NoSpace;
    *slot = FileLock{LockFlavor::Flock, type, key, ofd_key, 0, kLockOffsetMax};
    return LockResult::Ok;
}

// First POSIX lock of another owner overlapping [start, end] that conflicts with `type`.
inline const FileLock* PosixFindConflict(const FileLockTable& t, const FileLockKey& key, u64 owner, u8 type, u64 start,
                                         u64 end)
{
    for (const auto& r : t.rows)
    {
        if (LockRowIs(r, LockFlavor::Posix, key) && r.owner != owner && r.start <= end && start <= r.end &&
            LockTypesConflict(r.type, type))
            return &r;
    }
    return nullptr;
}

constexpr bool PosixOwnRowOverlaps(const FileLock& r, const FileLockKey& key, u64 owner, u64 start, u64 end)
{
    return LockRowIs(r, LockFlavor::Posix, key) && r.owner == owner && r.start <= end && start <= r.end;
}

// F_SETLK / F_SETLKW semantics for `owner` (type kLockUnlock unlocks).
// Failure-atomic: Conflict and NoSpace leave the table untouched.
// GAP: an owner's adjacent same-type ranges are not coalesced (Linux merges
// them), so F_GETLK may report a fragment -- revisit if a caller depends on
// the merged extent.
inline LockResult PosixSet(FileLockTable& t, const FileLockKey& key, u64 owner, u8 type, u64 start, u64 end,
                           u64* conflict_owner)
{
    if (type != kLockUnlock)
    {
        if (const FileLock* c = PosixFindConflict(t, key, owner, type, start, end))
        {
            if (conflict_owner != nullptr)
                *conflict_owner = c->owner;
            return LockResult::Conflict;
        }
    }
    // The owner's rows are disjoint, so at most one strictly contains
    // [start, end] (and then nothing else of the owner overlaps). Count
    // slots before mutating.
    bool split = false;
    u32 covered = 0;
    for (const auto& r : t.rows)
    {
        if (!PosixOwnRowOverlaps(r, key, owner, start, end))
            continue;
        if (r.start < start && r.end > end)
            split = true;
        else if (r.start >= start && r.end <= end)
            ++covered;
    }
    const u32 need = (split ? 1u : 0u) + (type != kLockUnlock ? 1u : 0u);
    if (LockFreeCount(t) + covered < need)
        return LockResult::NoSpace;
    for (auto& r : t.rows)
    {
        if (!PosixOwnRowOverlaps(r, key, owner, start, end))
            continue;
        if (r.start >= start && r.end <= end)
        {
            r = FileLock{};
        }
        else if (r.start < start && r.end > end)
        {
            FileLock tail = r;
            tail.start = end + 1;
            r.end = start - 1;
            *LockFreeRow(t) = tail; // reserved by the count above
        }
        else if (r.start < start)
        {
            r.end = start - 1;
        }
        else
        {
            r.start = end + 1;
        }
    }
    if (type != kLockUnlock)
        *LockFreeRow(t) = FileLock{LockFlavor::Posix, type, key, owner, start, end};
    return LockResult::Ok;
}

// Drop every lock of `flavor` held by `owner` (OFD final release, dead POSIX owner).
inline void LockReleaseOwner(FileLockTable& t, LockFlavor flavor, u64 owner)
{
    for (auto& r : t.rows)
    {
        if (r.flavor == flavor && r.owner == owner)
            r = FileLock{};
    }
}

// close(): drop every POSIX lock `owner` holds on `key`.
inline void PosixReleaseOwnerFile(FileLockTable& t, const FileLockKey& key, u64 owner)
{
    for (auto& r : t.rows)
    {
        if (LockRowIs(r, LockFlavor::Posix, key) && r.owner == owner)
            r = FileLock{};
    }
}

constexpr bool PosixOwnerHoldsAny(const FileLockTable& t, u64 owner)
{
    for (const auto& r : t.rows)
    {
        if (r.flavor == LockFlavor::Posix && r.owner == owner)
            return true;
    }
    return false;
}

// Rekey all rows (Flock and Posix) from `old_key` to `new_key`, e.g. when a
// deferred FAT32 PendingCreate materializes its on-disk slot identity on first
// write. Rows that would conflict with an already-present lock on `new_key`
// are left unchanged so mutual exclusion is never violated.
constexpr void LockRekey(FileLockTable& t, const FileLockKey& old_key, const FileLockKey& new_key)
{
    if (old_key.dev == new_key.dev && old_key.ino == new_key.ino)
        return;
    for (auto& r : t.rows)
    {
        if (r.flavor == LockFlavor::Free || r.key.dev != old_key.dev || r.key.ino != old_key.ino)
            continue;
        bool conflicts = false;
        for (const auto& other : t.rows)
        {
            if (!LockRowIs(other, r.flavor, new_key) || other.owner == r.owner)
                continue;
            const bool overlap = r.flavor == LockFlavor::Flock || (r.start <= other.end && other.start <= r.end);
            if (overlap && LockTypesConflict(r.type, other.type))
            {
                conflicts = true;
                break;
            }
        }
        if (!conflicts)
            r.key = new_key;
    }
}

// ---- kernel entry points (kernel/fs/locks.cpp; not header-only) ----

/// Global flock(2) operation under the leaf lock. Any context.
LockResult FlockApplyGlobal(const FileLockKey& key, u64 ofd_key, u8 type);

/// Copies the first conflicting POSIX lock into `*out` if any. Returns true on conflict.
bool PosixFindConflictGlobal(const FileLockKey& key, u64 owner, u8 type, u64 start, u64 end, FileLock* out);

/// Global POSIX record-lock mutation under the leaf lock. Failure-atomic.
LockResult PosixSetGlobal(const FileLockKey& key, u64 owner, u8 type, u64 start, u64 end, u64* conflict_owner);

/// Snapshot distinct POSIX owner ids (up to `cap`) for lazy dead-owner reaping.
u32 PosixCollectOwnersGlobal(u64* out_owners, u32 cap);

/// Cheap probe for close(): returns true iff `owner` holds any POSIX lock.
bool PosixOwnerHoldsAnyGlobal(u64 owner);

/// Rekey all locks from `old_key` to `new_key` under the leaf lock.
void RekeyGlobal(const FileLockKey& old_key, const FileLockKey& new_key);

/// Drop every POSIX lock owned by `owner`.
void ReleasePosixOwner(u64 owner);

/// Drop every POSIX lock owned by `owner` on `key`.
void ReleasePosixOwnerFile(const FileLockKey& key, u64 owner);

/// Called by the OFD final-release funnel (linux_ofd_pool.h) after dropping
/// g_ofd_lock. Drops every flock(2) lock held by `ofd_key`. Safe from any
/// context; acquires only the leaf table spinlock.
void ReleaseFlockOwner(u64 ofd_key);

} // namespace duetos::fs::locks
