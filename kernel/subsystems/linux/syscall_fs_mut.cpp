/*
 * DuetOS — Linux ABI: filesystem-mutating handlers.
 *
 * Sibling TU of syscall.cpp. Houses every Linux call that
 * mutates the FAT32 namespace or pretends to mutate filesystem
 * metadata:
 *
 *   - chmod / fchmod / chown / fchown / lchown — no-op (no
 *     permission / uid / gid model) but verify target exists.
 *   - utime — no-op (no time model) but verify target exists.
 *   - mknod — -EPERM (no special-file machinery).
 *   - truncate / ftruncate — Fat32TruncateAtPath.
 *   - unlink — Fat32DeleteAtPath.
 *   - mkdir / rmdir — Fat32MkdirAtPath / Fat32RmdirAtPath.
 *   - The *at-family (mkdirat / unlinkat / linkat / symlinkat /
 *     renameat / renameat2 / fchownat / futimesat / fchmodat /
 *     faccessat / faccessat2 / utimensat) delegates to the
 *     non-*at handler when dirfd == AT_FDCWD.
 *
 * All path-touching handlers consume CopyAndStripFatPath from
 * syscall_pathutil.cpp. The *at delegations call AtFdCwdOnly first.
 */

#include "subsystems/linux/syscall_internal.h"

#include "proc/process.h"
#include "fs/fat32.h"
#include "fs/vfs.h"
#include "security/canary.h"
#include "subsystems/linux/inotify.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

// Subsystem isolation gate. Every Linux-ABI FS-mutation handle
// in this TU calls this first; on miss it records the denial
// and returns -EACCES so the gate is observable from userland.
// Mirrors the kCapFsWrite check the native ABI's SYS_FILE_WRITE /
// SYS_FILE_CREATE / SYS_FILE_UNLINK / SYS_FILE_RENAME paths
// enforce — Linux ELF binaries don't get to skip the gate by
// entering through their ABI front-end. See
// wiki/kernel/Subsystem-Isolation.md.
static inline bool RequireFsWrite(core::Process* p)
{
    if (p == nullptr || !core::ProcessHasCap(p, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return false;
    }
    return true;
}

static inline bool LinuxFat32MountVisible(const core::Process* p)
{
    return p != nullptr && fs::VfsMountVisibleFromRoot(p->root, "/disk/0");
}

// chmod / fchmod / chown / fchown / lchown: v0 has no permission
// model and no uid/gid model, but mutating metadata requires write
// capability and mount visibility matching other FS-mutation handlers.
i64 DoChmod(u64 user_path, u64 mode)
{
    (void)mode;
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char kbuf[64];
    const char* leaf = nullptr;
    if (!CopyAndStripFatPath(user_path, kbuf, leaf))
        return kEFAULT;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    fs::fat32::DirEntry probe;
    if (!fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kENOENT;
    return 0;
}
i64 DoFchmod(u64 fd, u64 mode)
{
    (void)mode;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    core::LinuxFdAcquiredRelease(&acquired);
    return 0;
}
i64 DoChown(u64 user_path, u64 uid, u64 gid)
{
    (void)uid;
    (void)gid;
    return DoChmod(user_path, 0);
}
i64 DoFchown(u64 fd, u64 uid, u64 gid)
{
    (void)uid;
    (void)gid;
    return DoFchmod(fd, 0);
}
i64 DoLchown(u64 user_path, u64 uid, u64 gid)
{
    return DoChown(user_path, uid, gid);
}

// utime(path, buf): set atime/mtime on a file. v0 doesn't track
// either, so accept as no-op — but verify the path is real before
// pretending success. A program that utimes a nonexistent file
// expects -ENOENT, not silent success.
i64 DoUtime(u64 user_path, u64 user_buf)
{
    (void)user_buf;
    char kbuf[64];
    const char* leaf = nullptr;
    if (!CopyAndStripFatPath(user_path, kbuf, leaf))
        return kEFAULT;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return 0; // No FAT32 — pretend success (path may be ramfs).
    fs::fat32::DirEntry probe;
    if (!fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kENOENT;
    return 0;
}

// mknod(path, mode, dev): create a special file (FIFO, char,
// block, etc.). v0 has none of these. -EPERM is the standard
// "you don't have CAP_MKNOD" return; honest enough.
i64 DoMknod(u64 user_path, u64 mode, u64 dev)
{
    (void)user_path;
    (void)mode;
    (void)dev;
    return kEPERM;
}

// truncate(path, length): shrink/grow a file to `length` bytes.
i64 DoTruncate(u64 user_path, u64 length)
{
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char kbuf[64];
    const char* leaf = nullptr;
    if (!CopyAndStripFatPath(user_path, kbuf, leaf))
        return kEFAULT;
    if (::duetos::security::CanaryCheck(leaf, "truncate"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(leaf, "truncate"))
        return kEACCES;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    const i64 rc = fs::fat32::Fat32TruncateAtPath(v, leaf, length);
    if (rc < 0)
        return kEIO;
    return 0;
}

// ftruncate(fd, length): same as truncate but by fd. Use the
// cached path on the LinuxFd entry.
i64 DoFtruncate(u64 fd, u64 length)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 2, &acquired))
        return kEBADF;
    if ((acquired.snapshot.flags & core::Process::kLinuxFdFlagCanary) != 0)
    {
        ::duetos::security::CanaryTrip(acquired.snapshot.path, "ftruncate-existing");
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    if (!RequireFsWrite(p))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    if (::duetos::security::PersistenceCheck(acquired.snapshot.path, "ftruncate"))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kENOENT;
    }
    const i64 rc = fs::fat32::Fat32TruncateAtPath(v, acquired.snapshot.path, length);
    if (rc < 0)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEIO;
    }
    // Commit the shared OFD size; the exact live slot mirror is refreshed only
    // if close/reuse has not replaced this descriptor generation.
    core::LinuxFdRegularMetadataCommit commit{};
    commit.update_size = true;
    commit.size = static_cast<u32>(length);
    const bool committed =
        core::LinuxFdCommitRegularMetadataAcquired(p, static_cast<u32>(fd), &acquired, &guard, &commit);
    core::LinuxFdIoGuardExit(&guard);
    core::LinuxFdAcquiredRelease(&acquired);
    if (!committed)
        return kEIO;
    return 0;
}

// unlink(path): delete a file. Returns 0 on success, -ENOENT
// if the file doesn't exist.
i64 DoUnlink(u64 user_path)
{
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char kbuf[64];
    const char* leaf = nullptr;
    if (!CopyAndStripFatPath(user_path, kbuf, leaf))
        return kEFAULT;
    // Canary wall: a Linux ELF deleting a canary file dies the
    // same way a Win32 PE does. Subsystem isolation means the
    // canary check must live on every ABI's mutation path.
    if (::duetos::security::CanaryCheck(leaf, "unlink"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(leaf, "unlink"))
        return kEACCES;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    if (!fs::fat32::Fat32DeleteAtPath(v, leaf))
        return kENOENT;
    return 0;
}

// mkdir(path, mode): create a directory. Mode is ignored (no
// permission model).
i64 DoMkdir(u64 user_path, u64 mode)
{
    (void)mode;
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char kbuf[64];
    const char* leaf = nullptr;
    if (!CopyAndStripFatPath(user_path, kbuf, leaf))
        return kEFAULT;
    if (::duetos::security::CanaryCheck(leaf, "mkdir"))
        return kEACCES;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    // Fat32MkdirAtPath returns bool — collapses every failure (path
    // already exists, parent missing, FS full, etc.) into "false".
    // Probe with Fat32LookupPath first to distinguish -EEXIST from
    // -EIO, matching Linux semantics.
    fs::fat32::DirEntry probe;
    if (fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kEEXIST;
    if (!fs::fat32::Fat32MkdirAtPath(v, leaf))
        return kEIO;
    InotifyPublish(leaf, kInCreate | kInIsDir);
    return 0;
}

// rmdir(path): remove an empty directory.
i64 DoRmdir(u64 user_path)
{
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char kbuf[64];
    const char* leaf = nullptr;
    if (!CopyAndStripFatPath(user_path, kbuf, leaf))
        return kEFAULT;
    if (::duetos::security::CanaryCheck(leaf, "rmdir"))
        return kEACCES;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    // Same lookup-probe strategy as mkdir to distinguish errnos:
    //   missing       -> -ENOENT
    //   not a dir     -> -ENOTDIR
    //   non-empty / FS error -> -ENOTEMPTY (best-effort —
    //   Fat32RmdirAtPath collapses both into bool)
    fs::fat32::DirEntry probe;
    if (!fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kENOENT;
    if ((probe.attributes & 0x10) == 0)
        return kENOTDIR;
    if (!fs::fat32::Fat32RmdirAtPath(v, leaf))
        return kENOTEMPTY;
    InotifyPublish(leaf, kInDelete | kInIsDir);
    return 0;
}

// *at-family delegations. Every one of these routes through the
// non-*at handler when dirfd == AT_FDCWD, or returns -EBADF.

// mkdirat(dirfd, path, mode)
i64 DoMkdirat(i64 dirfd, u64 user_path, u64 mode)
{
    if (const i64 rv = AtFdCwdOnly(dirfd); rv != 0)
        return rv;
    return DoMkdir(user_path, mode);
}

// rename(old, new): rename a regular file. Wires through to
// Fat32RenameAtPath (§11.9): copy-then-delete via a 64 KiB
// kernel-heap bounce buffer. Same sub-GAPs apply (non-atomic,
// 64 KiB cap, refuses overwrite, regular files only).
i64 DoRename(u64 user_old, u64 user_new)
{
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char old_buf[64];
    char new_buf[64];
    const char* old_leaf = nullptr;
    const char* new_leaf = nullptr;
    if (!CopyAndStripFatPath(user_old, old_buf, old_leaf))
        return kEFAULT;
    if (!CopyAndStripFatPath(user_new, new_buf, new_leaf))
        return kEFAULT;
    // Canary wall: trip on either endpoint. See RenameForProcess
    // in kernel/fs/file_route.cpp for the rationale.
    if (::duetos::security::CanaryCheck(old_leaf, "rename-src"))
        return kEACCES;
    if (::duetos::security::CanaryCheck(new_leaf, "rename-dst"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(old_leaf, "rename-src"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(new_leaf, "rename-dst"))
        return kEACCES;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    if (!fs::fat32::Fat32RenameAtPath(v, old_leaf, new_leaf))
        return kEIO;
    return 0;
}

// unlinkat(dirfd, path, flags): flags & AT_REMOVEDIR -> rmdir.
i64 DoUnlinkat(i64 dirfd, u64 user_path, u64 flags)
{
    if (const i64 rv = AtFdCwdOnly(dirfd); rv != 0)
        return rv;
    if (flags & kAtRemoveDir)
        return DoRmdir(user_path);
    return DoUnlink(user_path);
}

// linkat / symlinkat / renameat / renameat2 — all map onto the
// non-*at stubs that already return -ENOSYS.
i64 DoLinkat(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath, u64 flags)
{
    if (const i64 rv = AtFdCwdOnly(olddirfd); rv != 0)
        return rv;
    if (const i64 rv = AtFdCwdOnly(newdirfd); rv != 0)
        return rv;
    (void)flags;
    return DoLink(oldpath, newpath);
}
i64 DoSymlinkat(u64 target, i64 newdirfd, u64 linkpath)
{
    if (const i64 rv = AtFdCwdOnly(newdirfd); rv != 0)
        return rv;
    return DoSymlink(target, linkpath);
}
i64 DoRenameat(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath)
{
    if (const i64 rv = AtFdCwdOnly(olddirfd); rv != 0)
        return rv;
    if (const i64 rv = AtFdCwdOnly(newdirfd); rv != 0)
        return rv;
    return DoRename(oldpath, newpath);
}
i64 DoRenameat2(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath, u64 flags)
{
    (void)flags;
    return DoRenameat(olddirfd, oldpath, newdirfd, newpath);
}

// fchownat / futimesat / fchmodat / faccessat — identity/ACL
// mutations the caller wants; v0 has no permission model, so
// the non-*at versions are already no-ops. Delegate.
i64 DoFchownat(i64 dirfd, u64 user_path, u64 uid, u64 gid, u64 flags)
{
    if (const i64 rv = AtFdCwdOnly(dirfd); rv != 0)
        return rv;
    (void)flags;
    return DoChown(user_path, uid, gid);
}
i64 DoFutimesat(i64 dirfd, u64 user_path, u64 user_times)
{
    if (const i64 rv = AtFdCwdOnly(dirfd); rv != 0)
        return rv;
    return DoUtime(user_path, user_times);
}
i64 DoFchmodat(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    if (const i64 rv = AtFdCwdOnly(dirfd); rv != 0)
        return rv;
    (void)flags;
    return DoChmod(user_path, mode);
}
i64 DoFaccessat(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    if (const i64 rv = AtFdCwdOnly(dirfd); rv != 0)
        return rv;
    (void)flags;
    return DoAccess(user_path, mode);
}
i64 DoFaccessat2(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    return DoFaccessat(dirfd, user_path, mode, flags);
}

// utimensat(dirfd, path, times, flags): set atime/mtime to
// nanosecond-precision values. No time-tracking in v0, but mirro
// utime's path-validation flow so a typo'd path surfaces -ENOENT
// and a bogus dirfd surfaces -EBADF.
i64 DoUtimensat(i64 dirfd, u64 user_path, u64 user_times, u64 flags)
{
    if (dirfd != kAtFdCwd && user_path != 0)
        return kEBADF;
    (void)user_times;
    (void)flags;
    if (user_path != 0)
    {
        core::Process* p = core::CurrentProcess();
        if (!RequireFsWrite(p))
            return kEACCES;
        if (!LinuxFat32MountVisible(p))
            return kENOENT;
        // path-relative form: validate the target exists when it
        // looks like a FAT32 path.
        char kbuf[64];
        const char* leaf = nullptr;
        if (!CopyAndStripFatPath(user_path, kbuf, leaf))
            return kEFAULT;
        const auto* v = fs::fat32::Fat32Volume(0);
        if (v != nullptr)
        {
            fs::fat32::DirEntry probe;
            if (!fs::fat32::Fat32LookupPath(v, leaf, &probe))
                return kENOENT;
        }
        return 0;
    }
    // NULL path means "operate on the file referenced by dirfd"
    // (futimens semantics). Requires a real file fd. AT_FDCWD
    // with NULL path is undefined / -EFAULT in Linux.
    if (dirfd == kAtFdCwd)
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || dirfd < 0 || dirfd >= 16)
        return kEBADF;
    if (!RequireFsWrite(p))
        return kEACCES;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    const u64 masked_dirfd = util::MaskedIndex(static_cast<u64>(dirfd), 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_dirfd), 0, &acquired))
        return kEBADF;
    core::LinuxFdAcquiredRelease(&acquired);
    return 0;
}

// =============================================================
// FS-mutation handlers whose v0 impl is a thin re-route to an
// existing handler. Real callers along the AT_FDCWD common path
// behave correctly; non-AT_FDCWD dirfds are -EBADF since v0 has
// no per-fd cwd.
// =============================================================

// mknodat(dirfd, path, mode, dev) — same as mknod when dirfd
// is AT_FDCWD.
i64 DoMknodat(i64 dirfd, u64 user_path, u64 mode, u64 dev)
{
    if (dirfd != kAtFdCwd)
        return kEBADF;
    return DoMknod(user_path, mode, dev);
}

// utimes(path, times) — older sibling of utimensat. Times is a
// `struct timeval[2]` (sec + usec) instead of timespec[2] (sec
// + nsec). DoUtimensat is permissive about the struct layout in
// v0 (it touches the file's mtime but doesn't actually decode
// the timespec); pass-through works for the common "tag the
// file as freshly-modified" path.
i64 DoUtimes(u64 user_path, u64 user_times)
{
    return DoUtimensat(kAtFdCwd, user_path, user_times, 0);
}

// fchmodat2(dirfd, path, mode, flags) — fchmodat with an
// extended flags argument. Same shape as fchmodat which we
// already have, so just call it. The flags argument is
// advisory in v0 since we don't follow symlinks anyway.
i64 DoFchmodat2(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    return DoFchmodat(dirfd, user_path, mode, flags);
}

} // namespace duetos::subsystems::linux::internal
