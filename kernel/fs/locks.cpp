/*
 * DuetOS -- kernel-owned advisory file-lock table.
 *
 * Rules live in fs/locks.h. This TU owns the single global table and its
 * pure leaf spinlock (never held across user copies, stats, scheduler
 * lookups, FAT32 reaps, or sleeps).
 *
 * Win32 note: LockFileEx / UnlockFileEx / NtLockFile are currently stubs;
 * when implemented they should call into these entry points so Linux and
 * Win32 share one advisory-lock authority.
 */

#include "fs/locks.h"

#include "sync/spinlock.h"

namespace duetos::fs::locks
{

namespace
{

constinit sync::SpinLock g_file_lock_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassUnclassified,
};
constinit FileLockTable g_file_locks = {};

} // namespace

LockResult FlockApplyGlobal(const FileLockKey& key, u64 ofd_key, u8 type)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    return FlockApply(g_file_locks, key, ofd_key, type);
}

bool PosixFindConflictGlobal(const FileLockKey& key, u64 owner, u8 type, u64 start, u64 end, FileLock* out)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    const FileLock* c = PosixFindConflict(g_file_locks, key, owner, type, start, end);
    if (c == nullptr)
        return false;
    if (out != nullptr)
        *out = *c;
    return true;
}

LockResult PosixSetGlobal(const FileLockKey& key, u64 owner, u8 type, u64 start, u64 end, u64* conflict_owner)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    return PosixSet(g_file_locks, key, owner, type, start, end, conflict_owner);
}

u32 PosixCollectOwnersGlobal(u64* out_owners, u32 cap)
{
    if (out_owners == nullptr || cap == 0)
        return 0;
    sync::SpinLockGuard guard(g_file_lock_lock);
    u32 count = 0;
    for (const auto& r : g_file_locks.rows)
    {
        if (r.flavor != LockFlavor::Posix)
            continue;
        bool seen = false;
        for (u32 i = 0; i < count; ++i)
        {
            if (out_owners[i] == r.owner)
            {
                seen = true;
                break;
            }
        }
        if (!seen && count < cap)
            out_owners[count++] = r.owner;
    }
    return count;
}

bool PosixOwnerHoldsAnyGlobal(u64 owner)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    return PosixOwnerHoldsAny(g_file_locks, owner);
}

void RekeyGlobal(const FileLockKey& old_key, const FileLockKey& new_key)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    LockRekey(g_file_locks, old_key, new_key);
}

void ReleasePosixOwner(u64 owner)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    LockReleaseOwner(g_file_locks, LockFlavor::Posix, owner);
}

void ReleasePosixOwnerFile(const FileLockKey& key, u64 owner)
{
    sync::SpinLockGuard guard(g_file_lock_lock);
    PosixReleaseOwnerFile(g_file_locks, key, owner);
}

void ReleaseFlockOwner(u64 ofd_key)
{
    if (ofd_key == 0)
        return;
    sync::SpinLockGuard guard(g_file_lock_lock);
    LockReleaseOwner(g_file_locks, LockFlavor::Flock, ofd_key);
}

} // namespace duetos::fs::locks
