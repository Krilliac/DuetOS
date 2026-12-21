#pragma once

/*
 * DuetOS - Linux regular-file content-change notification (IN_MODIFY).
 *
 * `PublishLinuxFdModify` turns "bytes of the file behind this fd changed"
 * into one `FsWatchMask::kModify` event on the file's own volume, keyed by
 * the backend path inotify watches are keyed on. Callers run it AFTER the
 * fd's I/O guard and the fd-table reference are released: sinks run
 * synchronously and take their own locks.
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

inline void PublishLinuxFdModify(const core::Process* process, const core::Process::LinuxFd& snap)
{
    if (snap.path[0] == '\0')
        return;
    if (snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::RamVol), 0}, snap.path,
                                   fs::FsWatchMask::kModify);
    }
    else if (snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        char key[sizeof(snap.path) + 1];
        usize n = 0;
        if (snap.path[0] != '/')
            key[n++] = '/';
        for (usize i = 0; i < sizeof(snap.path) && snap.path[i] != '\0'; ++i)
            key[n++] = snap.path[i];
        key[n] = '\0';
        fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::Fat32), snap.vfs_volume}, key,
                                   fs::FsWatchMask::kModify);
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
                                   mapped.backend_path, fs::FsWatchMask::kModify);
    }
}

} // namespace duetos::subsystems::linux::internal
