/*
 * DuetOS — Linux ABI: CWD / path handlers.
 *
 * Sibling TU of syscall.cpp. Houses chdir / fchdir / getcwd.
 * The per-process CWD is recorded through core's coherent Process
 * snapshot/replacement API as a canonical absolute path in the
 * process's namespace (chdir resolves and checks it is a directory;
 * fchdir takes the directory fd's recorded canonical path), so every
 * *at / relative-path resolver can anchor on it directly.
 *
 * utimensat and other path-rewriting handlers stay in syscall.cpp
 * for now — they share the StripFatPrefix / CopyAndStripFatPath
 * helpers with the file / fs_mut slices, and that helper hasn't
 * been hoisted to syscall_internal.h yet.
 */

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/syscall_internal.h"

#include "log/klog.h"
#include "proc/process.h"
#include "mm/address_space.h"
#include "mm/paging.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

// Linux: chdir(path). Resolves the path like open() does (relative to the
// current CWD, symlinks followed, clamped at the process root), requires the
// result to be an existing directory, and stores the canonical absolute path.
//   -EFAULT / -ENAMETOOLONG / -ENOENT (empty) from the copy + canonicalize;
//   -ENOENT when nothing is there, -EACCES when the caller lacks kCapFsRead
//   for a real filesystem path (the LinuxStatCanonicalPath gate, so chdir is
//   not an existence oracle stat would refuse), -ENOTDIR for a non-directory.
// "/" always exists and is always a directory, so it needs no cap.
i64 DoChdir(u64 user_path)
{
    KLOG_TRACE_V("linux/path", "DoChdir: user_path", user_path);
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
    {
        KLOG_WARN("linux/path", "DoChdir: no current Process");
        return kEINVAL;
    }
    char canon[256];
    const i64 path_rc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, true);
    if (path_rc < 0)
    {
        KLOG_DEBUG_V("linux/path", "DoChdir: path copy/canonicalize failed", static_cast<u64>(path_rc));
        return path_rc;
    }
    if (!(canon[0] == '/' && canon[1] == '\0'))
    {
        u8 stat_buf[144];
        const i64 stat_rc = LinuxStatCanonicalPath(p, canon, true, stat_buf);
        if (stat_rc < 0)
        {
            KLOG_DEBUG_S("linux/path", "DoChdir: target stat failed", "path", canon);
            return stat_rc;
        }
        // struct stat (x86_64): st_mode is the u32 at byte offset 24.
        const u32 st_mode = static_cast<u32>(stat_buf[24]) | (static_cast<u32>(stat_buf[25]) << 8) |
                            (static_cast<u32>(stat_buf[26]) << 16) | (static_cast<u32>(stat_buf[27]) << 24);
        constexpr u32 kSIfmt = 0xF000;
        constexpr u32 kSIfdir = 0x4000;
        if ((st_mode & kSIfmt) != kSIfdir)
        {
            KLOG_DEBUG_S("linux/path", "DoChdir: ENOTDIR", "path", canon);
            return kENOTDIR;
        }
    }
    u64 len = 0;
    while (len < sizeof(canon) && canon[len] != '\0')
        ++len;
    if (len >= core::Process::kLinuxCwdCap)
        return kENAMETOOLONG;
    if (!core::ProcessReplaceLinuxCwd(p, canon, len))
    {
        KLOG_WARN("linux/path", "DoChdir: Process CWD replacement rejected validated path");
        return kEINVAL;
    }
    KLOG_INFO_S("linux/path", "DoChdir: cwd set", "cwd", canon);
    return 0;
}

// Linux: fchdir(fd). Use the file's cached path as the new cwd
// (the FAT32 fd-table records the volume-relative path on open).
// v0 only honours fds whose cached path is non-empty.
i64 DoFchdir(u64 fd)
{
    KLOG_TRACE_V("linux/path", "DoFchdir: fd", fd);
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
    {
        KLOG_WARN_V("linux/path", "DoFchdir: EBADF (no proc or out-of-range fd)", fd);
        return kEBADF;
    }
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
    {
        KLOG_WARN_V("linux/path", "DoFchdir: EBADF (fd not open)", fd);
        return kEBADF;
    }
    // POSIX: fchdir on a non-directory fd returns -ENOTDIR
    // (not -EINVAL). state==1 (reserved-tty), 3/4 (pipe ends),
    // 5 (eventfd), 6 (socket) are all not-directories. State
    // 11 IS a directory; state 2 is a regular file.
    const bool is_virtual_dir =
        (acquired.snapshot.state == 2 && ((acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingDevPts &&
                                           acquired.snapshot.vfs_subkind == kDevPtsSubkindDir) ||
                                          LinuxCgroupIsDirFd(acquired.snapshot)));
    if (acquired.snapshot.state != 11 && !is_virtual_dir)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        KLOG_WARN_V("linux/path", "DoFchdir: ENOTDIR (fd not a directory)", fd);
        return kENOTDIR;
    }
    char cwd[core::Process::kLinuxCwdCap]{};
    u64 cwd_len = 0;
    while (cwd_len < sizeof(acquired.snapshot.path) && acquired.snapshot.path[cwd_len] != 0)
    {
        cwd[cwd_len] = acquired.snapshot.path[cwd_len];
        ++cwd_len;
    }
    const bool path_terminated = cwd_len < sizeof(acquired.snapshot.path);
    core::LinuxFdAcquiredRelease(&acquired);
    if (cwd_len == 0)
    {
        KLOG_WARN_V("linux/path", "DoFchdir: ENOTDIR (fd has no path)", fd);
        return kENOTDIR;
    }
    if (!path_terminated)
    {
        KLOG_WARN_V("linux/path", "DoFchdir: ENAMETOOLONG (fd path unterminated)", fd);
        return kENAMETOOLONG;
    }
    if (!core::ProcessReplaceLinuxCwd(p, cwd, cwd_len))
    {
        KLOG_WARN_V("linux/path", "DoFchdir: Process CWD replacement rejected fd path", fd);
        return kEINVAL;
    }
    KLOG_INFO_S("linux/path", "DoFchdir: cwd set", "cwd", cwd);
    return 0;
}

// Linux: getcwd(buf, size). Returns a coherent snapshot of the current
// process's CWD — written by chdir / fchdir, defaults to "/". POSIX
// getcwd returns the byte length INCLUDING the NUL
// terminator (so "/" → 2). -ERANGE if the buffer is too small.
i64 DoGetcwd(u64 user_buf, u64 size)
{
    KLOG_TRACE_V("linux/path", "DoGetcwd: user buf size", size);
    core::Process* p = core::CurrentProcess();
    core::LinuxCwdSnapshot cwd{};
    if (p == nullptr)
    {
        cwd.path[0] = '/';
        cwd.length = 1;
    }
    else if (!core::ProcessSnapshotLinuxCwd(p, &cwd))
    {
        KLOG_WARN("linux/path", "DoGetcwd: Process CWD snapshot failed");
        return kEINVAL;
    }
    const u64 need = cwd.length + 1; // include NUL
    if (size < need)
    {
        KLOG_WARN_2V("linux/path", "DoGetcwd: ERANGE", "have", size, "need", need);
        return kERANGE;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), cwd.path, need))
    {
        KLOG_WARN_V("linux/path", "DoGetcwd: CopyToUser failed", user_buf);
        return kEFAULT;
    }
    KLOG_DEBUG_S("linux/path", "DoGetcwd: returned cwd", "cwd", cwd.path);
    return static_cast<i64>(need);
}

} // namespace duetos::subsystems::linux::internal
