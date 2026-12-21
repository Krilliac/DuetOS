#pragma once

/*
 * DuetOS -- Linux ABI front end for kernel/fs/locks.{h,cpp}:
 * flock(2), fcntl F_GETLK / F_SETLK / F_SETLKW, and close() POSIX-lock drop.
 *
 * LinuxPosixLockRange is pure and host-tested directly.
 */

#include "fs/locks.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

// struct flock -> inclusive range [start, end], matching Linux
// flock64_to_posix_lock. `base` is 0, the file position, or the file size
// for SEEK_SET / SEEK_CUR / SEEK_END. Returns 0, kEINVAL, or kEOVERFLOW.
constexpr i64 LinuxPosixLockRange(i64 base, i64 l_start, i64 l_len, u64* out_start, u64* out_end)
{
    constexpr i64 kMax = static_cast<i64>(fs::locks::kLockOffsetMax);
    if (base < 0)
        return kEINVAL;
    if (l_start > kMax - base)
        return kEOVERFLOW;
    i64 start = base + l_start;
    if (start < 0)
        return kEINVAL;
    i64 end = kMax;
    if (l_len > 0)
    {
        if (l_len - 1 > kMax - start)
            return kEOVERFLOW;
        end = start + (l_len - 1);
    }
    else if (l_len < 0)
    {
        if (start + l_len < 0)
            return kEINVAL;
        end = start - 1;
        start += l_len;
    }
    *out_start = static_cast<u64>(start);
    *out_end = static_cast<u64>(end);
    return 0;
}

/// flock(2) on an acquired fd: `type` = fs::locks::kLock*, `nonblock` = LOCK_NB.
/// Returns 0, kEAGAIN, kEINTR, kENOLCK, or kEBADF.
i64 LinuxFlockAcquired(core::Process* p, const core::LinuxFdAcquired& acquired, u8 type, bool nonblock);

/// fcntl F_GETLK (5) / F_SETLK (6) / F_SETLKW (7) on acquired fd `fd`;
/// `user_flock` = user struct flock*.
i64 LinuxFcntlLock(core::Process* p, u64 fd, const core::LinuxFdAcquired& acquired, u64 cmd, u64 user_flock);

/// close(fd): drop the caller's POSIX locks on the fd's file.
/// GAP: dup2 / dup3 displacement, close_range and exec-time cloexec do not
/// drop POSIX locks (their OFD flock locks are released via OfdReleaseAndReap)
/// -- revisit by routing those paths through this hook.
void LinuxFileLocksOnClose(core::Process* p, const core::LinuxFdAcquired& acquired);

/// Migrate any flock / POSIX locks taken on a deferred FAT32 PendingCreate fd
/// (keyed by path hash) to the newly materialized (slot_pos, slot_gen) key.
void LinuxFileLocksRekeyFat32(u32 vol_idx, const char* path, u64 vfs_object, u64 vfs_generation);

} // namespace duetos::subsystems::linux::internal
