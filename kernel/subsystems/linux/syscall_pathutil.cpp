/*
 * DuetOS — Linux ABI: path-handling helpers shared across slices.
 *
 * Sibling TU of syscall.cpp. Houses the small primitives every
 * filesystem-touching handler reuses:
 *
 *   StripFatPrefix:        skip a leading "/fat/" mount prefix.
 *   CopyAndStripFatPath:   user pointer → kernel buffer + strip.
 *   AtFdCwdOnly:           the *at-family AT_FDCWD-only guard.
 *
 * These have no internal state and depend only on mm::CopyFromUse
 * + serial logging, so they sit in their own TU rather than living
 * inside any per-domain handler file. Decls in syscall_internal.h.
 */

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/serial.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

bool HasDotDotSegment(const char* p)
{
    if (p == nullptr)
        return true;
    while (*p != '\0')
    {
        while (*p == '/' || *p == '\\')
            ++p;
        if (*p == '\0')
            break;
        const char* start = p;
        while (*p != '\0' && *p != '/' && *p != '\\')
            ++p;
        if (static_cast<u64>(p - start) == 2u && start[0] == '.' && start[1] == '.')
            return true;
    }
    return false;
}

const char* StripFatPrefix(const char* p)
{
    while (*p == '/')
        ++p;
    if (p[0] == 'f' && p[1] == 'a' && p[2] == 't' && p[3] == '/')
        return p + 4;
    return p;
}

bool CopyAndStripFatPath(u64 user_path, char (&kbuf)[64], const char*& out_leaf)
{
    KLOG_TRACE_V("linux/pathutil", "CopyAndStripFatPath: user_path", user_path);
    const auto copy = mm::CopyUserCString(kbuf, sizeof(kbuf), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
    {
        KLOG_WARN_V("linux/pathutil", "CopyAndStripFatPath: user string copy failed", user_path);
        return false;
    }
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
    {
        KLOG_WARN("linux/pathutil", "CopyAndStripFatPath: path missing NUL terminator within buffer");
        return false;
    }
    if (HasDotDotSegment(kbuf))
    {
        KLOG_WARN("linux/pathutil", "CopyAndStripFatPath: rejected '..' traversal component");
        return false;
    }
    out_leaf = StripFatPrefix(kbuf);
    KLOG_DEBUG_S("linux/pathutil", "CopyAndStripFatPath: stripped leaf", "leaf", out_leaf);
    return true;
}

bool CopyAndStripFatPath(u64 user_path, char (&kbuf)[256], const char*& out_leaf)
{
    KLOG_TRACE_V("linux/pathutil", "CopyAndStripFatPath256: user_path", user_path);
    const auto copy = mm::CopyUserCString(kbuf, sizeof(kbuf), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
    {
        KLOG_WARN_V("linux/pathutil", "CopyAndStripFatPath256: user string copy failed", user_path);
        return false;
    }
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
    {
        KLOG_WARN("linux/pathutil", "CopyAndStripFatPath256: path missing NUL terminator within buffer");
        return false;
    }
    if (HasDotDotSegment(kbuf))
    {
        KLOG_WARN("linux/pathutil", "CopyAndStripFatPath256: rejected '..' traversal component");
        return false;
    }
    out_leaf = StripFatPrefix(kbuf);
    return true;
}

i64 CopyAndCanonicalizeLinuxPathAt(core::Process* p, i64 dirfd, u64 user_path, char (&out)[256],
                                   bool follow_final_symlink)
{
    if (p == nullptr)
        return kEIO;
    // Sign-extend 32-bit int dirfd (glibc passes AT_FDCWD via 32-bit `mov edi, -100`
    // which zero-extends to 0x00000000FFFFFF9C in rdi).
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    char raw[256];
    const auto copy = mm::CopyUserCString(raw, sizeof(raw), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (raw[0] == '\0')
        return kENOENT;

    // Normalize any Win32-style backslashes to '/'? No — keep POSIX literal
    // except canonicalizing relative to dirfd/CWD.
    char base_dir[256] = {'/', '\0'};
    if (raw[0] != '/')
    {
        if (dirfd == kAtFdCwd)
        {
            core::LinuxCwdSnapshot cwd{};
            if (core::ProcessSnapshotLinuxCwd(p, &cwd) && cwd.length > 0 && cwd.length < sizeof(base_dir))
            {
                for (u64 i = 0; i <= cwd.length; ++i)
                    base_dir[i] = cwd.path[i];
            }
        }
        else
        {
            if (dirfd < 0 || dirfd >= 16)
                return kEBADF;
            const u64 masked_fd = util::MaskedIndex(static_cast<u64>(dirfd), 16);
            core::LinuxFdAcquired acquired{};
            if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
                return kEBADF;
            const bool is_virtual_dir = (acquired.snapshot.state == 2 &&
                                         ((acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingDevPts &&
                                           acquired.snapshot.vfs_subkind == kDevPtsSubkindDir) ||
                                          LinuxCgroupIsDirFd(acquired.snapshot)));
            if (acquired.snapshot.state != 11 && !is_virtual_dir)
            {
                core::LinuxFdAcquiredRelease(&acquired);
                return kENOTDIR;
            }
            u64 len = 0;
            while (len + 1 < sizeof(base_dir) && len < sizeof(acquired.snapshot.path) &&
                   acquired.snapshot.path[len] != '\0')
            {
                base_dir[len] = acquired.snapshot.path[len];
                ++len;
            }
            base_dir[len] = '\0';
            core::LinuxFdAcquiredRelease(&acquired);
            if (len == 0)
            {
                base_dir[0] = '/';
                base_dir[1] = '\0';
            }
        }
    }

    bool loop = false;
    if (!fs::VfsResolvePathFollowingSymlinksForProcess(p, base_dir, raw, out, sizeof(out), follow_final_symlink, 8,
                                                       &loop))
    {
        return loop ? kELOOP : kENAMETOOLONG;
    }
    return 0;
}

i64 CopyAndCanonicalizeLinuxPath(core::Process* p, u64 user_path, char (&out)[256], bool follow_final_symlink)
{
    return CopyAndCanonicalizeLinuxPathAt(p, kAtFdCwd, user_path, out, follow_final_symlink);
}

i64 AtFdCwdOnly(i64 dirfd)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if (dirfd == kAtFdCwd)
        return 0;
    arch::SerialWrite("[linux] *at-family: unsupported dirfd=");
    arch::SerialWriteHex(static_cast<u64>(dirfd));
    arch::SerialWrite(" (AT_FDCWD-only in v0)\n");
    KLOG_WARN_V("linux/pathutil", "AtFdCwdOnly: unsupported dirfd (AT_FDCWD-only in v0)", static_cast<u64>(dirfd));
    return kEBADF;
}

} // namespace duetos::subsystems::linux::internal
