#pragma once

#include "fs/fat32.h"
#include "fs/tmpfs.h"
#include "log/klog.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/types.h"

/*
 * DuetOS -- Linux open-file-description (OFD) pool primitives.
 *
 * The pool itself (storage, capacity, lock) lives in kernel/proc/process.cpp;
 * this header holds the description record and the alloc / retain / release
 * / identity-probe operations on it, so hosted tests run the same code the
 * kernel does (tests/host/test_fs_fat32_page_cache_identity_wave26.cpp).
 *
 * FAT32 holders: a description of a FAT32 regular file is a holder of that
 * file incarnation (fs::fat32::Fat32RegisterIdentityProbe). Holders release
 * without calling into FAT32, so the release funnel below reaps the volume
 * (frees the chain of a file unlinked while open, drops rename forwards)
 * once the LAST reference to such a description is gone. Every fd release
 * path -- close, close-on-exec, process exit, dup2 displacement, a dropped
 * SCM_RIGHTS transfer, an in-flight I/O receipt outliving its fd -- ends in
 * that funnel.
 *
 * RamVol holders: a description of a /tmp or /run file owns one reference on
 * its node (ram_node_ref), taken by LinuxFdPrepare and released by the same
 * funnel, so an unlinked file lives until its last close.
 *
 * OWNERSHIP / THREADING: the pool is kernel-wide, serialized by one leaf
 * spinlock (`*Locked` functions require it held). OfdReleaseAndReap takes
 * the lock itself and runs the reap after dropping it; its caller must hold
 * no spinlock (the reap takes the FAT32 volume mutex and may do I/O; the
 * RamVol release takes the RamVol lock and may free the file's frames). No
 * allocation anywhere.
 */

namespace duetos::core::linux_ofd
{

struct OpenFileDescription
{
    u32 refcount;     // number of fds (across all processes) pointing here
    u32 status_flags; // O_* status flags shared by all referencing fds
    u64 offset;       // shared file offset (read/write cursor)
    // Authoritative mutable backing metadata for regular files. Descriptor
    // slots retain compatibility mirrors, but dup/fork siblings observe and
    // commit these fields through the one shared OFD.
    u8 _regular_pad[3];
    u32 first_cluster;
    u32 size;
    // Backing file identity (LinuxFd::vfs_object / vfs_generation), shared so
    // a dup/fork sibling observes an identity refresh (FAT32 truncate-to-0).
    u64 vfs_object;
    u64 vfs_generation;
    // Monotonic non-zero incarnation id assigned on allocation under g_ofd_lock.
    // Used as the flock(2) owner key (fs/locks.h) so a recycled pool slot can
    // never alias a prior OFD's lock row. Zero while the slot is free.
    u64 lock_gen;
    // FAT32 volume index + 1 when this describes a FAT32 regular file (a
    // FAT32 holder), 0 for every other backing. Fixed at allocation: a
    // description never changes backing or volume.
    u32 fat32_volume_tag;
    // How many of the `refcount` references belong to epoll interest lists
    // (LinuxFdWatchAcquire). They keep the object usable for a poll in
    // progress but do not keep the description open: see OfdReleaseAndReap.
    u32 watch_refs;
    // RamVol node this description keeps alive (one RamVolNodeAcquireById
    // reference, owned by the slot), 0 for every other backing. Set right
    // after allocation, dropped by the release funnel.
    u64 ram_node_ref;
    // Sleepable I/O/position serialization. Never acquire while holding
    // g_ofd_lock or a Process fd spinlock. A retained receipt pins this OFD
    // while a caller sleeps on or holds the mutex.
    sched::Mutex position_lock;
};

/// FAT32 holder tag for a description opened from descriptor payload `fd`.
inline u32 Fat32VolumeTag(const Process::LinuxFd& fd)
{
    if (fd.state != 2 || fd.vfs_backing != Process::kLinuxFdBackingFat32)
        return 0;
    return fd.vfs_volume + 1U;
}

/// RamVol node a description opened from descriptor payload `fd` must hold.
inline u64 RamNodeToHold(const Process::LinuxFd& fd)
{
    return (fd.state == 2 && fd.vfs_backing == Process::kLinuxFdBackingRamVol) ? fd.vfs_object : 0;
}

/// Allocate a fresh description with refcount 1. Returns the 1-based pool
/// index, or 0 if the pool is exhausted. Caller holds the pool lock.
inline u16 OfdAllocLocked(OpenFileDescription* pool, u32 cap, u64 offset, u32 status_flags, u32 first_cluster, u32 size,
                          u64 vfs_object, u64 vfs_generation, u32 fat32_volume_tag, u64 lock_gen = 0)
{
    for (u32 i = 0; i < cap; ++i)
    {
        if (pool[i].refcount == 0)
        {
            pool[i].refcount = 1;
            pool[i].offset = offset;
            pool[i].status_flags = status_flags;
            pool[i].first_cluster = first_cluster;
            pool[i].size = size;
            pool[i].vfs_object = vfs_object;
            pool[i].vfs_generation = vfs_generation;
            pool[i].lock_gen = lock_gen;
            pool[i].fat32_volume_tag = fat32_volume_tag;
            pool[i].watch_refs = 0;
            pool[i].ram_node_ref = 0;
            return static_cast<u16>(i + 1);
        }
    }
    return 0;
}

/// Checked retain for an existing description. Caller holds the pool lock.
inline bool OfdRetainLocked(OpenFileDescription* pool, u32 cap, u16 ofd)
{
    if (ofd == 0 || ofd > cap)
        return false;
    OpenFileDescription& d = pool[ofd - 1];
    if (d.refcount == 0 || d.refcount == static_cast<u32>(-1))
        return false;
    ++d.refcount;
    return true;
}

/// Drop one reference; frees (refcount -> 0) the description on the last
/// close. `ofd` is 1-based; 0 is a no-op. Returns the freed description's
/// FAT32 tag (0 when it was not the last reference or not a FAT32 file) and
/// optionally outputs its `lock_gen` incarnation id for flock(2) release and
/// the RamVol node reference it held, which the caller must now release (after
/// dropping the pool lock). If references remain and all of them belong to
/// epoll interest lists, `out_unwatch` gets the lock_gen: the description is
/// closed as far as programs can tell. Caller holds the pool lock.
inline u32 OfdReleaseLockedWithLockKey(OpenFileDescription* pool, u32 cap, u16 ofd, u64* out_lock_gen,
                                       u64* out_ram_node, u64* out_unwatch = nullptr)
{
    if (out_unwatch != nullptr)
        *out_unwatch = 0;
    if (out_lock_gen != nullptr)
        *out_lock_gen = 0;
    if (out_ram_node != nullptr)
        *out_ram_node = 0;
    if (ofd == 0 || ofd > cap)
        return 0;
    OpenFileDescription& d = pool[ofd - 1];
    if (d.refcount == 0)
    {
        // Double-release / stale index — refcount asymmetry bug.
        // Surface once; do not underflow the counter.
        KLOG_ONCE_WARN_V("proc/linux-fd", "OFD release on zero-refcount slot (1-based idx)", ofd);
        return 0;
    }
    if (--d.refcount != 0)
    {
        if (out_unwatch != nullptr && d.refcount == d.watch_refs)
            *out_unwatch = d.lock_gen;
        return 0;
    }
    const u32 tag = d.fat32_volume_tag;
    if (out_lock_gen != nullptr)
        *out_lock_gen = d.lock_gen;
    if (out_ram_node != nullptr)
        *out_ram_node = d.ram_node_ref;
    d.offset = 0;
    d.status_flags = 0;
    d.first_cluster = 0;
    d.size = 0;
    d.vfs_object = 0;
    d.vfs_generation = 0;
    d.lock_gen = 0;
    d.fat32_volume_tag = 0;
    d.watch_refs = 0;
    d.ram_node_ref = 0;
    return tag;
}

/// FAT32 holder probe body: does a live FAT32 description carry the file
/// incarnation (`object`, `generation`)? Other backings (DuetFS node ids,
/// NTFS MFT references, ext4 inodes) are never matched, so they cannot keep
/// a FAT32 orphan alive. Caller holds the pool lock.
inline bool OfdReferencesFat32IdentityLocked(const OpenFileDescription* pool, u32 cap, u64 object, u64 generation)
{
    if (object == 0)
        return false;
    for (u32 i = 0; i < cap; ++i)
    {
        const OpenFileDescription& d = pool[i];
        if (d.refcount != 0 && d.fat32_volume_tag != 0 && d.vfs_object == object && d.vfs_generation == generation)
            return true;
    }
    return false;
}

using OfdFinalReleaseFn = void (*)(u64 lock_key);
using OfdUnwatchFn = void (*)(u64 lock_key);

/// Release funnel: drop one reference under `lock`; if it was the last one,
/// invoke `on_final_release(lock_gen)` (for advisory flock release), reap any
/// FAT32 volume and release any RamVol node after dropping `lock`. If only
/// epoll interest lists still hold the description, invoke `on_unwatch(lock_gen)`,
/// which must take it out of them (epoll(7): closing the last descriptor does).
/// A list never hands out a reference that a program can keep, so from then on
/// the count only falls; a poll in progress may repeat the call, which then
/// finds nothing. Returns true if the last reference went; `out_status_flags`
/// then gets the O_* flags the description had. Caller holds no spinlock.
inline bool OfdReleaseAndReap(OpenFileDescription* pool, u32 cap, sync::SpinLock& lock, u16 ofd,
                              OfdFinalReleaseFn on_final_release = nullptr, OfdUnwatchFn on_unwatch = nullptr,
                              u32* out_status_flags = nullptr)
{
    if (ofd == 0 || ofd > cap)
        return false;
    bool last = false;
    u32 status_flags = 0;
    u32 fat32_tag = 0;
    u64 lock_gen = 0;
    u64 ram_node = 0;
    u64 unwatch = 0;
    {
        sync::SpinLockGuard guard(lock);
        const bool live = pool[ofd - 1].refcount != 0;
        status_flags = pool[ofd - 1].status_flags;
        fat32_tag = OfdReleaseLockedWithLockKey(pool, cap, ofd, &lock_gen, &ram_node, &unwatch);
        last = live && pool[ofd - 1].refcount == 0;
    }
    if (unwatch != 0 && on_unwatch != nullptr)
        on_unwatch(unwatch);
    if (lock_gen != 0 && on_final_release != nullptr)
        on_final_release(lock_gen);
    if (fat32_tag != 0)
        fs::fat32::Fat32ReapUnreferenced(fs::fat32::Fat32Volume(fat32_tag - 1U));
    if (ram_node != 0)
        fs::RamVolNodeRelease(ram_node);
    if (last && out_status_flags != nullptr)
        *out_status_flags = status_flags;
    return last;
}

} // namespace duetos::core::linux_ofd
