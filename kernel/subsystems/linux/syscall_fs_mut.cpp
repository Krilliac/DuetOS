/*
 * DuetOS — Linux ABI: filesystem-mutating handlers.
 *
 * Sibling TU of syscall.cpp. Houses every Linux call that mutates the
 * VFS namespace (RamVol /tmp & /run, FAT32 /disk/N + vol-0 fallback)
 * or metadata:
 *
 *   - chmod / fchmod / chown / fchown / lchown / utime / utimensat
 *   - mknod / mknodat
 *   - truncate / ftruncate (including memfd + RamVol + FAT32)
 *   - unlink / unlinkat / mkdir / mkdirat / rmdir
 *   - rename / renameat / renameat2 (atomic overwrite on RamVol,
 *     overwrite-capable 4 MiB bounce on FAT32)
 *   - symlinkat (RamVol symlinks)
 *   - faccessat / faccessat2 / fchmodat / fchmodat2 / fchownat / futimesat
 */

#include "subsystems/linux/syscall_internal.h"

#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "security/canary.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u64 kRenameNoreplace = 0x1;

// Subsystem isolation gate. Every Linux-ABI FS-mutation handler in this
// TU calls this first; on miss it records the denial and returns -EACCES.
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

bool IsMountedRamVolPath(const core::Process* p, const char* canon, bool* out_private_denied)
{
    if (out_private_denied != nullptr)
        *out_private_denied = false;
    const char* sub = nullptr;
    const fs::MountEntry* me = fs::VfsMountResolve(canon, &sub);
    if (me == nullptr || me->fs_type != fs::FsType::RamVol)
        return false;
    if (!fs::VfsMountVisibleFromRoot(p->root, me->mount_point) || fs::routing::IsKernelPrivateRamVolPath(canon))
    {
        if (out_private_denied != nullptr)
            *out_private_denied = true;
        return true;
    }
    return true;
}

const fs::fat32::Volume* ResolveFat32ForMutation(const core::Process* p, const char* canon, const char** out_leaf)
{
    const char* sub = nullptr;
    const fs::MountEntry* me = fs::VfsMountResolve(canon, &sub);
    if (me != nullptr && me->fs_type == fs::FsType::Fat32)
    {
        if (!fs::VfsMountVisibleFromRoot(p->root, me->mount_point))
            return nullptr;
        const u32 count = fs::fat32::Fat32VolumeCount();
        for (u32 i = 0; i < count; ++i)
        {
            const fs::fat32::Volume* v = fs::fat32::Fat32Volume(i);
            if (v != nullptr && v->block_handle == me->block_handle)
            {
                if (out_leaf != nullptr)
                    *out_leaf = (sub != nullptr && sub[0] == '/') ? (sub + 1) : sub;
                return v;
            }
        }
        return nullptr;
    }
    if (!LinuxFat32MountVisible(p))
        return nullptr;
    if (out_leaf != nullptr)
        *out_leaf = StripFatPrefix(canon);
    return fs::fat32::Fat32Volume(0);
}

// Helper for ftruncate on memfd fds (state 14) so DoFtruncate's regular-file
// contract token ordering stays completely intact.
// Returns 1 if fd is not a memfd; 0 on success; negative errno on failure.
i64 TryFtruncateMemfd(core::Process* p, u32 fd, u64 length)
{
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, fd, 14, &acquired))
        return 1;
    const u32 memfd_idx = acquired.snapshot.first_cluster;
    core::LinuxFdAcquiredRelease(&acquired);
    if (!MemfdResize(memfd_idx, length))
        return kEINVAL;
    return 0;
}

i64 UnlinkCanonical(core::Process* p, const char* canon)
{
    if (!RequireFsWrite(p))
        return kEACCES;

    bool denied = false;
    if (IsMountedRamVolPath(p, canon, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(canon, "unlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(canon, "unlink"))
            return kEACCES;
        if (!fs::RamVolUnlink(canon))
            return kENOENT;
        fs::FsWatchPublish(canon, fs::FsWatchMask::kDelete);
        return 0;
    }

    const char* leaf = nullptr;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, &leaf);
    if (v == nullptr)
        return kENOENT;
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "unlink"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(leaf, "unlink"))
        return kEACCES;
    if (!fs::fat32::Fat32DeleteAtPath(v, leaf))
        return kENOENT;
    fs::FsWatchPublish(leaf, fs::FsWatchMask::kDelete);
    return 0;
}

i64 MkdirCanonical(core::Process* p, const char* canon)
{
    if (!RequireFsWrite(p))
        return kEACCES;

    bool denied = false;
    if (IsMountedRamVolPath(p, canon, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(canon, "mkdir"))
            return kEACCES;
        u64 sz = 0;
        bool is_dir = false;
        bool sealed = false;
        if (fs::RamVolStat(canon, &sz, &is_dir, &sealed))
            return kEEXIST;
        if (!fs::RamVolMkdir(canon))
            return kEIO;
        fs::FsWatchPublish(canon, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
        return 0;
    }

    const char* leaf = nullptr;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, &leaf);
    if (v == nullptr)
        return kENOENT;
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "mkdir"))
        return kEACCES;
    fs::fat32::DirEntry probe{};
    if (fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kEEXIST;
    if (!fs::fat32::Fat32MkdirAtPath(v, leaf))
        return kEIO;
    fs::FsWatchPublish(leaf, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
    return 0;
}

i64 RmdirCanonical(core::Process* p, const char* canon)
{
    if (!RequireFsWrite(p))
        return kEACCES;

    bool denied = false;
    if (IsMountedRamVolPath(p, canon, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(canon, "rmdir"))
            return kEACCES;
        u64 sz = 0;
        bool is_dir = false;
        bool sealed = false;
        if (!fs::RamVolStat(canon, &sz, &is_dir, &sealed))
            return kENOENT;
        if (!is_dir)
            return kENOTDIR;
        if (!fs::RamVolRmdir(canon))
            return kENOTEMPTY;
        fs::FsWatchPublish(canon, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
        return 0;
    }

    const char* leaf = nullptr;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, &leaf);
    if (v == nullptr)
        return kENOENT;
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "rmdir"))
        return kEACCES;
    fs::fat32::DirEntry probe{};
    if (!fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kENOENT;
    if ((probe.attributes & 0x10) == 0)
        return kENOTDIR;
    if (!fs::fat32::Fat32RmdirAtPath(v, leaf))
        return kENOTEMPTY;
    fs::FsWatchPublish(leaf, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
    return 0;
}

i64 RenameCanonical(core::Process* p, const char* old_canon, const char* new_canon, u64 flags)
{
    if (!RequireFsWrite(p))
        return kEACCES;

    bool old_denied = false;
    bool new_denied = false;
    const bool old_rv = IsMountedRamVolPath(p, old_canon, &old_denied);
    const bool new_rv = IsMountedRamVolPath(p, new_canon, &new_denied);
    if (old_rv || new_rv)
    {
        if (!old_rv || !new_rv)
            return kEINVAL; // cross-device rename
        if (old_denied || new_denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(old_canon, "rename-src"))
            return kEACCES;
        if (::duetos::security::CanaryCheck(new_canon, "rename-dst"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(old_canon, "rename-src"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(new_canon, "rename-dst"))
            return kEACCES;
        if ((flags & kRenameNoreplace) != 0)
        {
            u64 sz = 0;
            bool is_dir = false;
            bool sealed = false;
            if (fs::RamVolStat(new_canon, &sz, &is_dir, &sealed))
                return kEEXIST;
        }
        if (!fs::RamVolRename(old_canon, new_canon))
            return kENOENT;
        fs::FsWatchPublish(old_canon, fs::FsWatchMask::kMovedFrom);
        fs::FsWatchPublish(new_canon, fs::FsWatchMask::kMovedTo);
        return 0;
    }

    const char* old_leaf = nullptr;
    const char* new_leaf = nullptr;
    const fs::fat32::Volume* old_v = ResolveFat32ForMutation(p, old_canon, &old_leaf);
    const fs::fat32::Volume* new_v = ResolveFat32ForMutation(p, new_canon, &new_leaf);
    if (old_v == nullptr || new_v == nullptr)
        return kENOENT;
    if (old_v != new_v)
        return kEINVAL;
    if (fs::fat32::Fat32VolumeIsReadOnly(old_v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(old_leaf, "rename-src"))
        return kEACCES;
    if (::duetos::security::CanaryCheck(new_leaf, "rename-dst"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(old_leaf, "rename-src"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(new_leaf, "rename-dst"))
        return kEACCES;
    if ((flags & kRenameNoreplace) != 0)
    {
        fs::fat32::DirEntry probe{};
        if (fs::fat32::Fat32LookupPath(old_v, new_leaf, &probe))
            return kEEXIST;
    }
    if (!fs::fat32::Fat32RenameAtPathOverwrite(old_v, old_leaf, new_leaf))
        return kEIO;
    fs::FsWatchPublish(old_leaf, fs::FsWatchMask::kMovedFrom);
    fs::FsWatchPublish(new_leaf, fs::FsWatchMask::kMovedTo);
    return 0;
}

} // namespace

// chmod / fchmod / chown / fchown / lchown: v0 has no permission
// model and no uid/gid model, but mutating metadata requires write
// capability and target existence matching other FS-mutation handlers.
i64 DoChmod(u64 user_path, u64 mode)
{
    return DoFchmodat(kAtFdCwd, user_path, mode, 0);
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

i64 DoUtime(u64 user_path, u64 user_buf)
{
    (void)user_buf;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char canon[256];
    const i64 rc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, true);
    if (rc < 0)
        return rc;
    u8 sbuf[144];
    return LinuxStatCanonicalPath(p, canon, true, sbuf);
}

// mknod(path, mode, dev): create a special file (FIFO, char,
// block, etc.). v0 has none of these.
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
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, true);
    if (prc < 0)
        return prc;

    bool denied = false;
    if (IsMountedRamVolPath(p, canon, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(canon, "truncate"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(canon, "truncate"))
            return kEACCES;
        return fs::RamVolTruncate(canon, length) ? 0 : kEIO;
    }

    const char* leaf = nullptr;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, &leaf);
    if (v == nullptr)
        return kENOENT;
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "truncate"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(leaf, "truncate"))
        return kEACCES;
    const i64 rc = fs::fat32::Fat32TruncateAtPath(v, leaf, length);
    if (rc < 0)
        return kEIO;
    return 0;
}

// ftruncate(fd, length): same as truncate but by fd. Supports memfd,
// RamVol (/tmp, /run), and FAT32.
i64 DoFtruncate(u64 fd, u64 length)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);

    const i64 memfd_rc = TryFtruncateMemfd(p, static_cast<u32>(fd), length);
    if (memfd_rc != 1)
        return memfd_rc;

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
    if (acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(acquired.snapshot.path) ||
            !fs::RamVolTruncate(acquired.snapshot.path, length))
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEIO;
        }
    }
    else
    {
        const auto* v = fs::fat32::Fat32Volume(acquired.snapshot.vfs_volume);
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

i64 DoUnlink(u64 user_path)
{
    return DoUnlinkat(kAtFdCwd, user_path, 0);
}

i64 DoMkdir(u64 user_path, u64 mode)
{
    return DoMkdirat(kAtFdCwd, user_path, mode);
}

i64 DoRmdir(u64 user_path)
{
    return DoUnlinkat(kAtFdCwd, user_path, kAtRemoveDir);
}

i64 DoMkdirat(i64 dirfd, u64 user_path, u64 mode)
{
    (void)mode;
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, false);
    if (prc < 0)
        return prc;
    return MkdirCanonical(p, canon);
}

i64 DoRename(u64 user_old, u64 user_new)
{
    return DoRenameat2(kAtFdCwd, user_old, kAtFdCwd, user_new, 0);
}

i64 DoUnlinkat(i64 dirfd, u64 user_path, u64 flags)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, false);
    if (prc < 0)
        return prc;
    if ((flags & kAtRemoveDir) != 0)
        return RmdirCanonical(p, canon);
    return UnlinkCanonical(p, canon);
}

i64 DoLinkat(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath, u64 flags)
{
    olddirfd = static_cast<i64>(static_cast<i32>(olddirfd));
    newdirfd = static_cast<i64>(static_cast<i32>(newdirfd));
    if (const i64 rv = AtFdCwdOnly(olddirfd); rv != 0)
        return rv;
    if (const i64 rv = AtFdCwdOnly(newdirfd); rv != 0)
        return rv;
    (void)flags;
    return DoLink(oldpath, newpath);
}

i64 DoSymlinkat(u64 target, i64 newdirfd, u64 linkpath)
{
    newdirfd = static_cast<i64>(static_cast<i32>(newdirfd));
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;

    char target_buf[256];
    const auto tcopy = mm::CopyUserCString(target_buf, sizeof(target_buf), reinterpret_cast<const void*>(target));
    if (tcopy.status == mm::UserStringCopyStatus::Fault || tcopy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (tcopy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (target_buf[0] == '\0')
        return kENOENT;

    char link_canon[256];
    const i64 lrc = CopyAndCanonicalizeLinuxPathAt(p, newdirfd, linkpath, link_canon, false);
    if (lrc < 0)
        return lrc;

    bool denied = false;
    if (IsMountedRamVolPath(p, link_canon, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(link_canon, "symlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(link_canon, "symlink"))
            return kEACCES;
        u64 sz = 0;
        bool is_dir = false;
        bool sealed = false;
        if (fs::RamVolStat(link_canon, &sz, &is_dir, &sealed))
            return kEEXIST;
        if (!fs::RamVolSymlink(link_canon, target_buf))
            return kEIO;
        fs::FsWatchPublish(link_canon, fs::FsWatchMask::kCreate);
        return 0;
    }

    return kEOPNOTSUPP;
}

i64 DoRenameat(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath)
{
    return DoRenameat2(olddirfd, oldpath, newdirfd, newpath, 0);
}

i64 DoRenameat2(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath, u64 flags)
{
    olddirfd = static_cast<i64>(static_cast<i32>(olddirfd));
    newdirfd = static_cast<i64>(static_cast<i32>(newdirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char old_canon[256];
    char new_canon[256];
    const i64 orc = CopyAndCanonicalizeLinuxPathAt(p, olddirfd, oldpath, old_canon, false);
    if (orc < 0)
        return orc;
    const i64 nrc = CopyAndCanonicalizeLinuxPathAt(p, newdirfd, newpath, new_canon, false);
    if (nrc < 0)
        return nrc;
    return RenameCanonical(p, old_canon, new_canon, flags);
}

i64 DoFchownat(i64 dirfd, u64 user_path, u64 uid, u64 gid, u64 flags)
{
    (void)uid;
    (void)gid;
    return DoFchmodat(dirfd, user_path, 0, flags);
}

i64 DoFutimesat(i64 dirfd, u64 user_path, u64 user_times)
{
    return DoUtimensat(dirfd, user_path, user_times, 0);
}

i64 DoFchmodat(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    (void)mode;
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    const bool follow_final = (flags & 0x100u) == 0;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (prc < 0)
        return prc;
    u8 sbuf[144];
    return LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
}

i64 DoFaccessat(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    (void)mode;
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    const bool follow_final = (flags & 0x100u) == 0;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (prc < 0)
        return prc;
    u8 sbuf[144];
    return LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
}

i64 DoFaccessat2(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    return DoFaccessat(dirfd, user_path, mode, flags);
}

i64 DoUtimensat(i64 dirfd, u64 user_path, u64 user_times, u64 flags)
{
    (void)user_times;
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    if (user_path != 0)
    {
        if (!RequireFsWrite(p))
            return kEACCES;
        const bool follow_final = (flags & 0x100u) == 0;
        char canon[256];
        const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
        if (prc < 0)
            return prc;
        u8 sbuf[144];
        return LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
    }
    if (dirfd == kAtFdCwd)
        return kEFAULT;
    if (dirfd < 0 || dirfd >= 16)
        return kEBADF;
    if (!RequireFsWrite(p))
        return kEACCES;
    const u64 masked_dirfd = util::MaskedIndex(static_cast<u64>(dirfd), 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_dirfd), 0, &acquired))
        return kEBADF;
    core::LinuxFdAcquiredRelease(&acquired);
    return 0;
}

i64 DoMknodat(i64 dirfd, u64 user_path, u64 mode, u64 dev)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if (dirfd != kAtFdCwd)
        return kEBADF;
    return DoMknod(user_path, mode, dev);
}

i64 DoUtimes(u64 user_path, u64 user_times)
{
    return DoUtimensat(kAtFdCwd, user_path, user_times, 0);
}

i64 DoFchmodat2(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    return DoFchmodat(dirfd, user_path, mode, flags);
}

} // namespace duetos::subsystems::linux::internal
