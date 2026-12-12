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

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/syscall_internal.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/page_cache_identity.h"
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
    return p != nullptr && !core::ProcessHasCustomVfsRoot(p) && !fs::VfsHasGlobalRootOverride() &&
           fs::VfsMountVisibleFromRoot(p->root, "/disk/0");
}

u64 MutPathLen(const char* s)
{
    if (s == nullptr)
        return 0;
    u64 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

bool CopyMutPath(char (&dst)[256], const char* src)
{
    if (src == nullptr)
    {
        dst[0] = '\0';
        return false;
    }
    u64 i = 0;
    while (src[i] != '\0' && i + 1 < sizeof(dst))
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return src[i] == '\0';
}

bool ResolveRamVolForMutation(const core::Process* p, const char* canon, char (&out_abs)[256], bool* out_private_denied)
{
    out_abs[0] = '\0';
    if (out_private_denied != nullptr)
        *out_private_denied = false;
    if (p == nullptr || canon == nullptr)
        return false;
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, 256, &mapped) && mapped.backend == fs::VfsBackend::RamVol)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(canon) ||
            fs::routing::IsKernelPrivateRamVolPath(mapped.backend_path))
        {
            if (out_private_denied != nullptr)
                *out_private_denied = true;
            return true;
        }
        return CopyMutPath(out_abs, mapped.backend_path);
    }
    if (!core::ProcessHasCustomVfsRoot(p))
    {
        const char* sub = nullptr;
        const fs::MountEntry* me = fs::VfsMountResolve(canon, &sub);
        if (me != nullptr && me->fs_type == fs::FsType::RamVol)
        {
            if (out_private_denied != nullptr)
                *out_private_denied = true;
            return true;
        }
    }
    return false;
}

bool ResolveDuetFsForMutation(const core::Process* p, const char* canon, u32* out_handle, char (&out_sub)[256])
{
    out_sub[0] = '\0';
    if (p == nullptr || canon == nullptr || out_handle == nullptr)
        return false;
    fs::VfsBackendTarget mapped{};
    if (!fs::VfsMapPathForProcess(p, canon, 256, &mapped) || mapped.backend != fs::VfsBackend::DuetFs)
        return false;
    *out_handle = mapped.handle;
    return CopyMutPath(out_sub, mapped.backend_path);
}

// Index of `v` in the FAT32 volume table (the Linux fd `vfs_volume` value);
// 0 when not found (the boot volume).
u32 Fat32VolumeIndexOf(const fs::fat32::Volume* v)
{
    const u32 n = fs::fat32::Fat32VolumeCount();
    for (u32 i = 0; i < n; ++i)
    {
        if (fs::fat32::Fat32Volume(i) == v)
            return i;
    }
    return 0;
}

const fs::fat32::Volume* ResolveFat32ForMutation(const core::Process* p, const char* canon, char (&out_leaf)[256])
{
    out_leaf[0] = '\0';
    if (p == nullptr || canon == nullptr)
        return nullptr;
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, 256, &mapped))
    {
        if (mapped.backend == fs::VfsBackend::Fat32)
        {
            const fs::fat32::Volume* v = fs::fat32::Fat32Volume(mapped.handle);
            if (v == nullptr)
                return nullptr;
            const char* leaf = (mapped.backend_path[0] == '/') ? (mapped.backend_path + 1) : mapped.backend_path;
            return CopyMutPath(out_leaf, leaf) ? v : nullptr;
        }
        if (mapped.custom_root)
            return nullptr;
    }
    if (!LinuxFat32MountVisible(p))
        return nullptr;
    return CopyMutPath(out_leaf, StripFatPrefix(canon)) ? fs::fat32::Fat32Volume(0) : nullptr;
}

// Helper for ftruncate on memfd fds (state 14) so DoFtruncate's regular-file
// contract token ordering stays completely intact.
// Returns 1 if fd is not a memfd; 0 on success; negative errno on failure.
i64 TryFtruncateMemfd(core::Process* p, u32 fd, u64 length)
{
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, fd, 14, &acquired))
        return 1;
    // The acquired fd's KFile reference keeps its memfd reference — and so
    // the pool slot — alive. Hold it across the resize: releasing it first
    // let a concurrent final close free the slot and a new memfd_create
    // reuse it, so the stale index resized another owner's memfd.
    const u32 memfd_idx = acquired.snapshot.first_cluster;
    const bool resized = MemfdResize(memfd_idx, length);
    core::LinuxFdAcquiredRelease(&acquired);
    return resized ? 0 : kEINVAL;
}

i64 UnlinkCanonical(core::Process* p, const char* canon)
{
    if (!RequireFsWrite(p))
        return kEACCES;

    bool denied = false;
    char rv_abs[256];
    if (ResolveRamVolForMutation(p, canon, rv_abs, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(rv_abs, "unlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(rv_abs, "unlink"))
            return kEACCES;
        if (!fs::RamVolUnlink(rv_abs))
            return kENOENT;
        fs::FsWatchPublish(rv_abs, fs::FsWatchMask::kDelete);
        return 0;
    }

    u32 duet_handle = 0;
    char duet_sub[256];
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "unlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(duet_sub, "unlink"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandle(duet_handle);
        if (dev.read == nullptr)
            return kEIO;
        const u32 st = fs::duetfs::DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub),
                                                           static_cast<usize>(MutPathLen(duet_sub) + 1));
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        fs::FsWatchPublish(duet_sub, fs::FsWatchMask::kDelete);
        return 0;
    }

    char leaf[256];
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf);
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
    if (LinuxCgroupIsPath(canon))
        return LinuxCgroupMkdir(p, canon);

    if (!RequireFsWrite(p))
        return kEACCES;

    bool denied = false;
    char rv_abs[256];
    if (ResolveRamVolForMutation(p, canon, rv_abs, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(rv_abs, "mkdir"))
            return kEACCES;
        u64 sz = 0;
        bool is_dir = false;
        bool sealed = false;
        if (fs::RamVolStat(rv_abs, &sz, &is_dir, &sealed))
            return kEEXIST;
        if (!fs::RamVolMkdir(rv_abs))
            return kEIO;
        fs::FsWatchPublish(rv_abs, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
        return 0;
    }

    u32 duet_handle = 0;
    char duet_sub[256];
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "mkdir"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandle(duet_handle);
        if (dev.read == nullptr)
            return kEIO;
        u32 new_id = 0;
        const u32 st =
            fs::duetfs::duetfs_create_path(&dev, reinterpret_cast<const u8*>(duet_sub),
                                           static_cast<usize>(MutPathLen(duet_sub) + 1), fs::duetfs::kKindDir, &new_id);
        if (st == fs::duetfs::kStatusNameExists)
            return kEEXIST;
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        fs::FsWatchPublish(duet_sub, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
        return 0;
    }

    char leaf[256];
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf);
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
    if (LinuxCgroupIsPath(canon))
        return LinuxCgroupRmdir(p, canon);

    if (!RequireFsWrite(p))
        return kEACCES;

    bool denied = false;
    char rv_abs[256];
    if (ResolveRamVolForMutation(p, canon, rv_abs, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(rv_abs, "rmdir"))
            return kEACCES;
        u64 sz = 0;
        bool is_dir = false;
        bool sealed = false;
        if (!fs::RamVolStat(rv_abs, &sz, &is_dir, &sealed))
            return kENOENT;
        if (!is_dir)
            return kENOTDIR;
        if (!fs::RamVolRmdir(rv_abs))
            return kENOTEMPTY;
        fs::FsWatchPublish(rv_abs, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
        return 0;
    }

    u32 duet_handle = 0;
    char duet_sub[256];
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "rmdir"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandle(duet_handle);
        if (dev.read == nullptr)
            return kEIO;
        fs::duetfs::LookupResult probe{};
        const usize plen = static_cast<usize>(MutPathLen(duet_sub) + 1);
        if (fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(duet_sub), plen, &probe) !=
            fs::duetfs::kStatusOk)
            return kENOENT;
        if (probe.kind != fs::duetfs::kKindDir)
            return kENOTDIR;
        const u32 st =
            fs::duetfs::DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub), plen);
        if (st == fs::duetfs::kStatusDirNotEmpty)
            return kENOTEMPTY;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        fs::FsWatchPublish(duet_sub, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
        return 0;
    }

    char leaf[256];
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf);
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
    char old_rv_abs[256];
    char new_rv_abs[256];
    const bool old_rv = ResolveRamVolForMutation(p, old_canon, old_rv_abs, &old_denied);
    const bool new_rv = ResolveRamVolForMutation(p, new_canon, new_rv_abs, &new_denied);
    if (old_rv || new_rv)
    {
        if (!old_rv || !new_rv)
            return kEINVAL; // cross-device rename
        if (old_denied || new_denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(old_rv_abs, "rename-src"))
            return kEACCES;
        if (::duetos::security::CanaryCheck(new_rv_abs, "rename-dst"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(old_rv_abs, "rename-src"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(new_rv_abs, "rename-dst"))
            return kEACCES;
        if ((flags & kRenameNoreplace) != 0)
        {
            u64 sz = 0;
            bool is_dir = false;
            bool sealed = false;
            if (fs::RamVolStat(new_rv_abs, &sz, &is_dir, &sealed))
                return kEEXIST;
        }
        if (!fs::RamVolRename(old_rv_abs, new_rv_abs))
            return kENOENT;
        fs::FsWatchPublish(old_rv_abs, fs::FsWatchMask::kMovedFrom);
        fs::FsWatchPublish(new_rv_abs, fs::FsWatchMask::kMovedTo);
        return 0;
    }

    u32 old_duet_h = 0;
    u32 new_duet_h = 0;
    char old_duet_sub[256];
    char new_duet_sub[256];
    const bool old_duet = ResolveDuetFsForMutation(p, old_canon, &old_duet_h, old_duet_sub);
    const bool new_duet = ResolveDuetFsForMutation(p, new_canon, &new_duet_h, new_duet_sub);
    if (old_duet || new_duet)
    {
        if (!old_duet || !new_duet || old_duet_h != new_duet_h)
            return kEINVAL;
        if (::duetos::security::CanaryCheck(old_duet_sub, "rename-src"))
            return kEACCES;
        if (::duetos::security::CanaryCheck(new_duet_sub, "rename-dst"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(old_duet_sub, "rename-src"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(new_duet_sub, "rename-dst"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandle(old_duet_h);
        if (dev.read == nullptr)
            return kEIO;
        if ((flags & kRenameNoreplace) != 0)
        {
            fs::duetfs::LookupResult probe{};
            if (fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(new_duet_sub),
                                          static_cast<usize>(MutPathLen(new_duet_sub) + 1),
                                          &probe) == fs::duetfs::kStatusOk)
                return kEEXIST;
        }
        const u32 st = fs::duetfs::DuetFsRenameTracked(&dev, old_duet_h, reinterpret_cast<const u8*>(old_duet_sub),
                                                       static_cast<usize>(MutPathLen(old_duet_sub) + 1),
                                                       reinterpret_cast<const u8*>(new_duet_sub),
                                                       static_cast<usize>(MutPathLen(new_duet_sub) + 1));
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        fs::FsWatchPublish(old_duet_sub, fs::FsWatchMask::kMovedFrom);
        fs::FsWatchPublish(new_duet_sub, fs::FsWatchMask::kMovedTo);
        return 0;
    }

    char old_leaf[256];
    char new_leaf[256];
    const fs::fat32::Volume* old_v = ResolveFat32ForMutation(p, old_canon, old_leaf);
    const fs::fat32::Volume* new_v = ResolveFat32ForMutation(p, new_canon, new_leaf);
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
    char rv_abs[256];
    if (ResolveRamVolForMutation(p, canon, rv_abs, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(rv_abs, "truncate"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(rv_abs, "truncate"))
            return kEACCES;
        if (!fs::RamVolTruncate(rv_abs, length))
            return kEIO;
        fs::PageCacheNoteBackingTruncate(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, 0, 0), rv_abs,
                                         length);
        return 0;
    }

    u32 duet_handle = 0;
    char duet_sub[256];
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "truncate"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(duet_sub, "truncate"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandle(duet_handle);
        if (dev.read == nullptr)
            return kEIO;
        fs::duetfs::LookupResult probe{};
        if (fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(duet_sub),
                                      static_cast<usize>(MutPathLen(duet_sub) + 1), &probe) != fs::duetfs::kStatusOk)
            return kENOENT;
        if (probe.kind != fs::duetfs::kKindFile)
            return kEISDIR;
        if (fs::duetfs::duetfs_truncate(&dev, probe.node_id, static_cast<u32>(length)) != fs::duetfs::kStatusOk)
            return kEIO;
        fs::PageCacheNoteBackingTruncate(
            fs::BackingIdentityOf(core::Process::kLinuxFdBackingDuetFs, duet_handle, probe.node_id,
                                  fs::duetfs::DuetFsNodeGeneration(duet_handle, probe.node_id)),
            duet_sub, length);
        return 0;
    }

    char leaf[256];
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf);
    if (v == nullptr)
        return kENOENT;
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "truncate"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(leaf, "truncate"))
        return kEACCES;
    // The page-cache identity is the slot + generation (unchanged by the
    // truncate). It is captured under the same volume-lock hold as the
    // truncate, so it always names the file that was actually truncated.
    fs::fat32::DirEntry before{};
    const auto st = fs::fat32::Fat32TruncateChecked(v, leaf, 0, 0, length, &before, nullptr);
    if (st == fs::fat32::Fat32CheckedStatus::Stale)
    {
        // Nothing was modified; classify the errno only.
        fs::fat32::DirEntry probe{};
        return (fs::fat32::Fat32LookupPath(v, leaf, &probe) && (probe.attributes & 0x10) != 0) ? kEISDIR : kENOENT;
    }
    if (st != fs::fat32::Fat32CheckedStatus::Ok)
        return kEIO;
    fs::PageCacheNoteBackingTruncate(fs::BackingIdentityFat32(Fat32VolumeIndexOf(v), before), leaf, length);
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
    core::LinuxFdRegularMetadataCommit identity_commit{};
    // OFD-authoritative backing state (a dup/fork sibling may have refreshed
    // the identity since the acquire snapshot).
    core::Process::LinuxFd fresh = acquired.snapshot;
    (void)core::LinuxFdRefreshRetainedRegular(&acquired, &guard, &fresh);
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
    else if (acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        const auto dev = fs::duetfs::DeviceForMountHandle(acquired.snapshot.vfs_volume);
        // A retired node id may belong to another file now: never touch it.
        if (dev.read == nullptr ||
            fs::duetfs::DuetFsNodeGeneration(fresh.vfs_volume, fresh.first_cluster) != fresh.vfs_generation ||
            fs::duetfs::duetfs_truncate(&dev, acquired.snapshot.first_cluster, static_cast<u32>(length)) !=
                fs::duetfs::kStatusOk)
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEIO;
        }
    }
    else if (acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        const auto* v = fs::fat32::Fat32Volume(acquired.snapshot.vfs_volume);
        if (v == nullptr)
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kENOENT;
        }
        // Truncate the fd's file by its identity (slot + generation), never
        // by path: the file may have been renamed or unlinked while open
        // (POSIX: ftruncate still applies to it), and a file that replaced
        // it at the path is never touched. Resolution and truncate are one
        // volume-lock hold (Fat32TruncateAtSlot). A descriptor without an
        // identity keeps the path-checked form.
        fs::fat32::DirEntry after{};
        bool ok = false;
        if (fresh.vfs_object != 0)
        {
            ok = fs::fat32::Fat32TruncateAtSlot(v, fresh.vfs_object, fresh.vfs_generation, length) >= 0 &&
                 fs::fat32::Fat32EntryAtSlot(v, fresh.vfs_object, fresh.vfs_generation, &after);
        }
        else
        {
            ok = fs::fat32::Fat32TruncateChecked(v, fresh.path, 0, 0, length, nullptr, &after) ==
                 fs::fat32::Fat32CheckedStatus::Ok;
        }
        if (!ok)
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEIO;
        }
        // The identity is unchanged by a truncate (even to 0); refresh this
        // description's first-cluster mirror to the live chain (every other
        // description resolves the live entry on use).
        if (fresh.vfs_object != 0 && after.slot_pos == fresh.vfs_object)
        {
            identity_commit.update_identity = true;
            identity_commit.vfs_object = after.slot_pos;
            identity_commit.vfs_generation = after.slot_gen;
            identity_commit.update_first_cluster = true;
            identity_commit.first_cluster = after.first_cluster;
        }
    }
    else
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEROFS;
    }
    // Mappings of the file see the new size (and zeros past it) at once.
    LinuxPageCacheNoteTruncate(fresh, length);
    // Commit the shared OFD size; the exact live slot mirror is refreshed only
    // if close/reuse has not replaced this descriptor generation.
    core::LinuxFdRegularMetadataCommit commit = identity_commit;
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
    char rv_abs[256];
    if (ResolveRamVolForMutation(p, link_canon, rv_abs, &denied))
    {
        if (denied)
            return kEACCES;
        if (::duetos::security::CanaryCheck(rv_abs, "symlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(rv_abs, "symlink"))
            return kEACCES;
        u64 sz = 0;
        bool is_dir = false;
        bool sealed = false;
        if (fs::RamVolStat(rv_abs, &sz, &is_dir, &sealed))
            return kEEXIST;
        if (!fs::RamVolSymlink(rv_abs, target_buf))
            return kEIO;
        fs::FsWatchPublish(rv_abs, fs::FsWatchMask::kCreate);
        return 0;
    }

    u32 duet_handle = 0;
    char duet_sub[256];
    if (ResolveDuetFsForMutation(p, link_canon, &duet_handle, duet_sub))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "symlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(duet_sub, "symlink"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandle(duet_handle);
        if (dev.read == nullptr)
            return kEIO;
        u32 new_id = 0;
        const u32 st = fs::duetfs::duetfs_create_symlink(
            &dev, reinterpret_cast<const u8*>(duet_sub), static_cast<usize>(MutPathLen(duet_sub) + 1),
            reinterpret_cast<const u8*>(target_buf), static_cast<usize>(MutPathLen(target_buf) + 1), &new_id);
        if (st == fs::duetfs::kStatusNameExists)
            return kEEXIST;
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        fs::FsWatchPublish(duet_sub, fs::FsWatchMask::kCreate);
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
