#pragma once

/*
 * DuetOS - Linux regular-file content-change and close notification
 * (IN_MODIFY, IN_CLOSE_WRITE).
 *
 * `PublishLinuxFdModify` turns "bytes of the file behind this fd changed"
 * into one `FsWatchMask::kModify` event on the file's own volume, keyed by
 * the backend path inotify watches are keyed on. Callers run it AFTER the
 * fd's I/O guard and the fd-table reference are released: sinks run
 * synchronously and take their own locks.
 *
 * `PublishLinuxFileClosed` is called by the descriptor release funnel
 * (proc/process.cpp) when the last reference to a description is gone.
 *
 * GAP: only Linux descriptors publish a close; one by a Win32 or native handle, and IN_CLOSE_NOWRITE, are not sent
 * -- revisit when those handles pass one release funnel.
 *
 * Path source per backing:
 *   - RamVol fds store the backend path in `snap.path` already. FAT32 fds store
 *     the leaf WITHOUT the leading '/'; inotify keys FAT32 watches by the
 *     '/'-prefixed backend path, so the '/' is added here.
 *   - DuetFS fds store the caller-namespace path; it is mapped back through
 *     `VfsMapPathForProcess` and accepted only when it still names the same
 *     DuetFS volume (a renamed or unlinked-while-open file publishes
 *     nothing, the same fallback LinuxDuetFsLiveSize uses).
 *
 * Thread affinity: any task context; takes no lock of its own.
 */

#include "fs/duetfs.h"
#include "fs/fs_watch.h"
#include "fs/vfs.h"
#include "proc/process.h"

namespace duetos::subsystems::linux::internal
{

/// Publish `mask` for a FAT32 file named by its volume-relative path, with or
/// without the leading '/' (the watch keys carry it).
inline void PublishFat32FileEvent(u32 volume, const char* path, u32 mask)
{
    char key[sizeof(core::Process::LinuxFd::path) + 1];
    usize n = 0;
    if (path[0] != '/')
        key[n++] = '/';
    for (usize i = 0; n < sizeof(key) - 1 && path[i] != '\0'; ++i)
        key[n++] = path[i];
    key[n] = '\0';
    fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::Fat32), volume}, key, mask);
}

/// Publish `mask` for the file behind `snap`. Nothing for a backing that is not
/// a writable volume. `process` may be null: then DuetFS files stay silent.
inline void PublishLinuxFdEvent(const core::Process* process, const core::Process::LinuxFd& snap, u32 mask)
{
    if (snap.path[0] == '\0')
        return;
    if (snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::RamVol), 0}, snap.path, mask);
    }
    else if (snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        PublishFat32FileEvent(snap.vfs_volume, snap.path, mask);
    }
    else if (snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        if (snap.vfs_volume != fs::duetfs::kBootHandleSentinel && snap.vfs_block_gen == 0u)
            return;
        fs::VfsBackendTarget mapped{};
        if (!fs::VfsMapPathForProcess(process, snap.path, sizeof(snap.path), &mapped) ||
            mapped.backend != fs::VfsBackend::DuetFs || mapped.handle != snap.vfs_volume ||
            mapped.expected_block_generation != snap.vfs_block_gen)
            return;
        fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::DuetFs), mapped.handle},
                                   mapped.backend_path, mask);
    }
}

inline void PublishLinuxFdModify(const core::Process* process, const core::Process::LinuxFd& snap)
{
    PublishLinuxFdEvent(process, snap, fs::FsWatchMask::kModify);
}

/// `status_flags`: the O_* flags of the description that ended.
inline void PublishLinuxFileClosed(const core::Process* process, const core::Process::LinuxFd& snap, u32 status_flags)
{
    constexpr u32 kAccessMode = 3;
    constexpr u32 kReadOnly = 0;
    constexpr u32 kPathOnly = 0x200000; // O_PATH
    if (snap.state == 2 && (status_flags & kAccessMode) != kReadOnly && (status_flags & kPathOnly) == 0)
        PublishLinuxFdEvent(process, snap, fs::FsWatchMask::kCloseWrite);
}

} // namespace duetos::subsystems::linux::internal
