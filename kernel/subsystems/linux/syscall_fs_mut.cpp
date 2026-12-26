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
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/linux_mount_gate.h"
#include "subsystems/linux/linux_stat_times.h"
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

// renameat2 flags (include/uapi/linux/fs.h).
constexpr u64 kRenameNoreplace = 0x1;
constexpr u64 kRenameExchange = 0x2;
constexpr u64 kRenameWhiteout = 0x4;
constexpr i64 kRenameEBUSY = -16; // EBUSY; syscall_internal.h has no shared constant

// open(2) access mode (include/uapi/asm-generic/fcntl.h).
constexpr u32 kOAccmode = 0x3;
constexpr u32 kORdonly = 0x0;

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

// GAP: a read-only flag on a RamVol mount entry is ignored, here and in open:
// the calls change the volume. No boot or shell path mounts RamVol read-only --
// revisit when one does.
bool ResolveRamVolForMutation(const core::Process* p, const char* canon, char (&out_abs)[256], bool* out_private_denied)
{
    out_abs[0] = '\0';
    if (out_private_denied != nullptr)
        *out_private_denied = false;
    if (p == nullptr || canon == nullptr)
        return false;
    // Virtual /dev, /proc, /dev/pts and cgroup paths take precedence over any
    // process root (LinuxStatCanonicalPath steps 1-2). Never map them into a
    // custom or pivoted RamVol root: chmod("/dev/null") must answer EPERM (via
    // ChmodUnstoredError), not ENOENT from a missing RamVol entry.
    if (LinuxIsVirtualPath(p, canon))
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

// `out_read_only` (optional): whether the mapping itself is read-only (a
// read-only device answers kStatusReadOnly from the DuetFS call instead).
bool ResolveDuetFsForMutation(const core::Process* p, const char* canon, u32* out_handle, char (&out_sub)[256],
                              bool* out_read_only = nullptr, u32* out_block_gen = nullptr)
{
    out_sub[0] = '\0';
    if (out_read_only != nullptr)
        *out_read_only = false;
    if (out_block_gen != nullptr)
        *out_block_gen = 0u;
    if (p == nullptr || canon == nullptr || out_handle == nullptr)
        return false;
    fs::VfsBackendTarget mapped{};
    if (!fs::VfsMapPathForProcess(p, canon, 256, &mapped) || mapped.backend != fs::VfsBackend::DuetFs)
        return false;
    *out_handle = mapped.handle;
    if (out_read_only != nullptr)
        *out_read_only = mapped.read_only;
    if (out_block_gen != nullptr)
        *out_block_gen = mapped.expected_block_generation;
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

// fs_watch publishers of this TU. Every event carries its volume
// (FsWatchPublishOnVolume) so inotify matches it only against watches on
// that same volume: DuetFS / FAT32 event paths are volume-relative, so a
// bare "/x" matched the same name on every volume. Paths are the backend
// paths inotify keys its watches on (VfsBackendTarget::backend_path): the
// full RamVol path, or the volume-relative path with its leading '/'.
void PublishRamVolEvent(const char* rv_abs, u32 mask, u32 cookie = 0)
{
    fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::RamVol), 0, cookie}, rv_abs, mask);
}

void PublishDuetFsEvent(u32 duet_handle, const char* duet_sub, u32 mask, u32 cookie = 0)
{
    fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::DuetFs), duet_handle, cookie},
                               duet_sub, mask);
}

// The FAT32 calls here take the leaf WITHOUT its leading '/'; watch keys
// (and the Win32 router's FAT32 events) carry it, so add it back.
void PublishFat32Event(const fs::fat32::Volume* v, const char* leaf, u32 mask, u32 cookie = 0)
{
    char path[258];
    u32 n = 0;
    path[n++] = '/';
    for (const char* c = (leaf[0] == '/') ? leaf + 1 : leaf; *c != '\0' && n < sizeof(path) - 1; ++c)
        path[n++] = *c;
    path[n] = '\0';
    fs::FsWatchPublishOnVolume(
        fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::Fat32), Fat32VolumeIndexOf(v), cookie}, path, mask);
}

// The FAT32 volume and leaf a mutation of `canon` applies to, or null with the
// errno in *out_err. Volume 0 is the fallback only for a path outside every
// mount (linux_mount_gate.h). A refusal here comes before any lookup of the
// name; mkdir and truncate look it up first (RefusalAfterLookup).
const fs::fat32::Volume* ResolveFat32ForMutation(const core::Process* p, const char* canon, char (&out_leaf)[256],
                                                 i64* out_err)
{
    out_leaf[0] = '\0';
    *out_err = kENOENT;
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
            if (mapped.read_only)
            {
                *out_err = kEROFS;
                return nullptr;
            }
            const char* leaf = (mapped.backend_path[0] == '/') ? (mapped.backend_path + 1) : mapped.backend_path;
            return CopyMutPath(out_leaf, leaf) ? v : nullptr;
        }
        if (const i64 uerr = LinuxUnroutedMutationError(mapped); uerr != 0)
        {
            *out_err = uerr;
            return nullptr;
        }
        if (mapped.custom_root)
            return nullptr;
    }
    if (const i64 ferr = LinuxFat32FallbackError(p, canon); ferr != 0)
    {
        *out_err = ferr;
        return nullptr;
    }
    return CopyMutPath(out_leaf, StripFatPrefix(canon)) ? fs::fat32::Fat32Volume(0) : nullptr;
}

// Linux looks the name up before it finds the mount read-only in truncate
// (ENOENT) and mkdir (EEXIST). `err` is ResolveFat32ForMutation's refusal;
// `missing` / `existing` is the errno for a name that is not / is there, 0 to
// keep `err`.
i64 RefusalAfterLookup(core::Process* p, const char* canon, i64 err, i64 missing, i64 existing)
{
    if (err != kEROFS && err != kEOPNOTSUPP)
        return err;
    u8 sbuf[144];
    const i64 src = LinuxStatCanonicalPath(p, canon, true, sbuf);
    if (src == 0)
        return existing != 0 ? existing : err;
    return (src == kENOENT && missing != 0) ? missing : err;
}

// truncate / ftruncate length gate, in Linux order: a negative length is
// EINVAL; a length past the largest file a Linux fd can describe is EFBIG
// (the OFD size mirror and the FAT32 / DuetFS size fields are u32). Every
// backend arm below narrows the length to u32 after this gate; without it
// truncate(path, 4 GiB) became truncate(path, 0).
i64 LinuxTruncateLengthError(u64 length)
{
    if (static_cast<i64>(length) < 0)
        return kEINVAL;
    static_assert(fs::duetfs::kMaxFileBytes == 0xFFFFFFFFu, "DuetFS file ceiling must match the fd size mirror");
    if (length > 0xFFFFFFFFull)
        return kEFBIG;
    return 0;
}

// errno for a failed duetfs_truncate (length already within kMaxFileBytes,
// the u32 on-disk size, by LinuxTruncateLengthError). A file that cannot
// grow further (per-file extent table full) is EFBIG, as Linux reports a
// size the filesystem cannot hold; a full volume is ENOSPC; else EIO.
i64 DuetFsTruncateErrno(u32 st)
{
    if (st == fs::duetfs::kStatusNoSpaceExtents)
        return kEFBIG;
    if (st == fs::duetfs::kStatusNoSpaceData)
        return kENOSPC;
    if (st == fs::duetfs::kStatusReadOnly)
        return kEROFS;
    return kEIO;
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
    bool sealed = false;
    const bool resized = MemfdResize(memfd_idx, length, &sealed);
    core::LinuxFdAcquiredRelease(&acquired);
    if (resized)
        return 0;
    return sealed ? kEPERM : kEINVAL; // F_SEAL_SHRINK / F_SEAL_GROW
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
        core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        PublishRamVolEvent(rv_abs, fs::FsWatchMask::kDelete);
        return 0;
    }

    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    bool duet_read_only = false;
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub, &duet_read_only, &duet_block_gen))
    {
        if (duet_read_only)
            return kEROFS;
        if (::duetos::security::CanaryCheck(duet_sub, "unlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(duet_sub, "unlink"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, duet_block_gen);
        if (dev.read == nullptr)
            return kEIO;
        const u32 st = fs::duetfs::DuetFsUnlinkPathTracked(&dev, duet_handle, reinterpret_cast<const u8*>(duet_sub),
                                                           static_cast<usize>(MutPathLen(duet_sub) + 1));
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kDelete);
        return 0;
    }

    char leaf[256];
    i64 resolve_err = 0;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf, &resolve_err);
    if (v == nullptr)
        return resolve_err;
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "unlink"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(leaf, "unlink"))
        return kEACCES;
    fs::fat32::DirEntry probe{};
    if (fs::fat32::Fat32LookupPath(v, leaf, &probe) && (probe.attributes & 0x10) != 0)
        return kEISDIR;
    if (!fs::fat32::Fat32DeleteAtPath(v, leaf))
    {
        fs::fat32::DirEntry e{};
        return (fs::fat32::Fat32LookupPath(v, leaf, &e) && (e.attributes & 0x10) != 0) ? kEISDIR : kENOENT;
    }
    core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
    PublishFat32Event(v, leaf, fs::FsWatchMask::kDelete);
    return 0;
}

// `mode`: the mkdir(2) mode. DuetFS stores LinuxCreateModeBits(mode, true)
// (owner decision 2026-12-13); RamVol and FAT32 ignore it.
i64 MkdirCanonical(core::Process* p, const char* canon, u64 mode)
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
        // GAP: RamVol creates ignore the requested mode and umask — revisit when RamVol create takes a mode.
        if (!fs::RamVolMkdir(rv_abs))
            return kEIO;
        PublishRamVolEvent(rv_abs, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
        return 0;
    }

    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    bool duet_read_only = false;
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub, &duet_read_only, &duet_block_gen))
    {
        if (const i64 rorc =
                LinuxDuetFsReadOnlyCreateError(duet_handle, duet_sub, duet_read_only, true, duet_block_gen);
            rorc != 0)
            return rorc;
        if (::duetos::security::CanaryCheck(duet_sub, "mkdir"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, duet_block_gen);
        if (dev.read == nullptr)
            return kEIO;
        u32 new_id = 0;
        const u32 st = fs::duetfs::duetfs_create_path_mode(
            &dev, reinterpret_cast<const u8*>(duet_sub), static_cast<usize>(MutPathLen(duet_sub) + 1),
            fs::duetfs::kKindDir, LinuxCreateModeBits(mode, true, LinuxProcessUmask(p)), &new_id);
        if (st == fs::duetfs::kStatusNameExists)
            return kEEXIST;
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st == fs::duetfs::kStatusNotADir)
            return kENOTDIR;
        if (st == fs::duetfs::kStatusReadOnly)
            return kEROFS;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
        return 0;
    }

    char leaf[256];
    i64 resolve_err = 0;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf, &resolve_err);
    if (v == nullptr)
        return RefusalAfterLookup(p, canon, resolve_err, 0, kEEXIST);
    if (fs::fat32::Fat32VolumeIsReadOnly(v))
        return kEROFS;
    if (::duetos::security::CanaryCheck(leaf, "mkdir"))
        return kEACCES;
    fs::fat32::DirEntry probe{};
    if (fs::fat32::Fat32LookupPath(v, leaf, &probe))
        return kEEXIST;
    if (!fs::fat32::Fat32MkdirAtPath(v, leaf))
        return kEIO;
    PublishFat32Event(v, leaf, fs::FsWatchMask::kCreate | fs::FsWatchMask::kIsDir);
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
        PublishRamVolEvent(rv_abs, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
        return 0;
    }

    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    bool duet_read_only = false;
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub, &duet_read_only, &duet_block_gen))
    {
        if (duet_read_only)
            return kEROFS;
        if (::duetos::security::CanaryCheck(duet_sub, "rmdir"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, duet_block_gen);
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
        PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
        return 0;
    }

    char leaf[256];
    i64 resolve_err = 0;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf, &resolve_err);
    if (v == nullptr)
        return resolve_err;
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
    PublishFat32Event(v, leaf, fs::FsWatchMask::kDelete | fs::FsWatchMask::kIsDir);
    return 0;
}

// RENAME_NOREPLACE veto for Fat32RenameAtPathOverwriteIf. `ctx` is the
// source DirEntry found by the pre-check; only that slot is allowed, so a
// regular file at the destination -- even one created after the pre-check --
// vetoes the rename inside the volume-guard hold that would replace it.
bool Fat32NoReplaceAllow(const fs::fat32::Volume* v, const fs::fat32::DirEntry& e, void* ctx)
{
    (void)v;
    const auto* src = static_cast<const fs::fat32::DirEntry*>(ctx);
    return e.slot_pos == src->slot_pos && e.slot_gen == src->slot_gen;
}

// renameat2 flag gate, in Linux order (fs/namei.c do_renameat2): unknown
// bits, EXCHANGE combined with NOREPLACE / WHITEOUT, and WHITEOUT itself
// (no backend has overlay whiteouts) are EINVAL. A flag a backend cannot
// honour must fail; it never degrades to the replacing rename.
i64 RenameFlagsError(u64 flags)
{
    if ((flags & ~(kRenameNoreplace | kRenameExchange | kRenameWhiteout)) != 0)
        return kEINVAL;
    if ((flags & kRenameExchange) != 0 && (flags & (kRenameNoreplace | kRenameWhiteout)) != 0)
        return kEINVAL;
    if ((flags & kRenameWhiteout) != 0)
        return kEINVAL;
    return 0;
}

i64 RenameCanonical(core::Process* p, const char* old_canon, const char* new_canon, u64 flags)
{
    if (const i64 frc = RenameFlagsError(flags); frc != 0)
        return frc;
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
        // /tmp and /run are two mounts on the one RamVol.
        if (!old_rv || !new_rv || !LinuxPathsOnSameMount(p, old_canon, new_canon))
            return kEXDEV;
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
        // RamVol does NOREPLACE and EXCHANGE natively: the existence check /
        // swap and the relink are one hold of the RamVol lock.
        const fs::RamVolRenameMode mode = (flags & kRenameExchange) != 0    ? fs::RamVolRenameMode::Exchange
                                          : (flags & kRenameNoreplace) != 0 ? fs::RamVolRenameMode::NoReplace
                                                                            : fs::RamVolRenameMode::Replace;
        // For the mass-overwrite guard; the backends do not say what they replaced.
        const bool replaces =
            mode == fs::RamVolRenameMode::Replace && fs::RamVolStat(new_rv_abs, nullptr, nullptr, nullptr);
        switch (fs::RamVolRenameEx(old_rv_abs, new_rv_abs, mode))
        {
        case fs::RamVolRenameStatus::Ok:
            break;
        case fs::RamVolRenameStatus::Exists:
            return kEEXIST;
        case fs::RamVolRenameStatus::Invalid:
            return kEINVAL;
        case fs::RamVolRenameStatus::NotEmpty:
            return kENOTEMPTY;
        case fs::RamVolRenameStatus::IsDir:
            return kEISDIR;
        case fs::RamVolRenameStatus::NotDir:
            return kENOTDIR;
        case fs::RamVolRenameStatus::Busy:
            return kRenameEBUSY; // Linux: renaming a mount point
        case fs::RamVolRenameStatus::Sealed:
            return kEPERM; // Linux: renaming an immutable inode
        case fs::RamVolRenameStatus::NoSpace:
            return kENOSPC; // destination directory hit kRamVolMaxDirChildren
        case fs::RamVolRenameStatus::NotFound:
        default:
            return kENOENT;
        }
        if (replaces)
            core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        const u32 ram_cookie = fs::FsWatchNewCookie();
        PublishRamVolEvent(old_rv_abs, fs::FsWatchMask::kMovedFrom, ram_cookie);
        PublishRamVolEvent(new_rv_abs, fs::FsWatchMask::kMovedTo, ram_cookie);
        if (mode == fs::RamVolRenameMode::Exchange)
        {
            // Linux reports an exchange as two moves (fsnotify_move each way).
            const u32 swap_cookie = fs::FsWatchNewCookie();
            PublishRamVolEvent(new_rv_abs, fs::FsWatchMask::kMovedFrom, swap_cookie);
            PublishRamVolEvent(old_rv_abs, fs::FsWatchMask::kMovedTo, swap_cookie);
        }
        return 0;
    }

    u32 old_duet_h = 0;
    u32 new_duet_h = 0;
    u32 old_duet_gen = 0;
    u32 new_duet_gen = 0;
    char old_duet_sub[256];
    char new_duet_sub[256];
    bool old_duet_ro = false;
    bool new_duet_ro = false;
    const bool old_duet =
        ResolveDuetFsForMutation(p, old_canon, &old_duet_h, old_duet_sub, &old_duet_ro, &old_duet_gen);
    const bool new_duet =
        ResolveDuetFsForMutation(p, new_canon, &new_duet_h, new_duet_sub, &new_duet_ro, &new_duet_gen);
    if (old_duet || new_duet)
    {
        if (!old_duet || !new_duet || old_duet_h != new_duet_h || old_duet_gen != new_duet_gen)
            return kEXDEV;
        if (old_duet_ro || new_duet_ro)
            return kEROFS;
        if (::duetos::security::CanaryCheck(old_duet_sub, "rename-src"))
            return kEACCES;
        if (::duetos::security::CanaryCheck(new_duet_sub, "rename-dst"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(old_duet_sub, "rename-src"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(new_duet_sub, "rename-dst"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(old_duet_h, old_duet_gen);
        if (dev.read == nullptr)
            return kEIO;
        const u8* old_path = reinterpret_cast<const u8*>(old_duet_sub);
        const u8* new_path = reinterpret_cast<const u8*>(new_duet_sub);
        const usize old_max = static_cast<usize>(MutPathLen(old_duet_sub) + 1);
        const usize new_max = static_cast<usize>(MutPathLen(new_duet_sub) + 1);
        if ((flags & kRenameExchange) != 0)
        {
            // Linux resolves both names before asking the filesystem: a
            // missing one is ENOENT.
            fs::duetfs::LookupResult probe{};
            if (fs::duetfs::duetfs_lookup(&dev, old_path, old_max, &probe) != fs::duetfs::kStatusOk ||
                fs::duetfs::duetfs_lookup(&dev, new_path, new_max, &probe) != fs::duetfs::kStatusOk)
                return kENOENT;
            // GAP: DuetFS has no atomic two-name swap -- RENAME_EXCHANGE is
            // EINVAL (as Linux on a filesystem without it) until ops.rs grows one.
            return kEINVAL;
        }
        fs::duetfs::LookupResult replaced{};
        const bool replaces = (flags & kRenameNoreplace) == 0 &&
                              fs::duetfs::duetfs_lookup(&dev, new_path, new_max, &replaced) == fs::duetfs::kStatusOk;
        // NOREPLACE checks and moves in one FFI call (one metadata-lock
        // hold). It replaces nothing, so no node needs the tracked retire.
        const u32 st = (flags & kRenameNoreplace) != 0
                           ? fs::duetfs::duetfs_rename_noreplace(&dev, old_path, old_max, new_path, new_max)
                           : fs::duetfs::DuetFsRenameTracked(&dev, old_duet_h, old_path, old_max, new_path, new_max);
        if (st == fs::duetfs::kStatusNameExists)
            return kEEXIST;
        if (st == fs::duetfs::kStatusNotFound)
            return kENOENT;
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        if (replaces)
            core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        const u32 duet_cookie = fs::FsWatchNewCookie();
        PublishDuetFsEvent(old_duet_h, old_duet_sub, fs::FsWatchMask::kMovedFrom, duet_cookie);
        PublishDuetFsEvent(old_duet_h, new_duet_sub, fs::FsWatchMask::kMovedTo, duet_cookie);
        return 0;
    }

    char old_leaf[256];
    char new_leaf[256];
    i64 old_err = 0;
    i64 new_err = 0;
    const fs::fat32::Volume* old_v = ResolveFat32ForMutation(p, old_canon, old_leaf, &old_err);
    const fs::fat32::Volume* new_v = ResolveFat32ForMutation(p, new_canon, new_leaf, &new_err);
    if (old_v == nullptr || new_v == nullptr)
    {
        // A name in a part of the tree the caller does not have is ENOENT first.
        if ((old_v == nullptr && old_err == kENOENT) || (new_v == nullptr && new_err == kENOENT))
            return kENOENT;
        // Linux compares the mounts before it asks whether they are writable.
        if (!LinuxPathsOnSameMount(p, old_canon, new_canon))
            return kEXDEV;
        return old_v == nullptr ? old_err : new_err;
    }
    if (old_v != new_v)
        return kEXDEV;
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
    if ((flags & kRenameExchange) != 0)
    {
        // Both names must exist (Linux resolves them first): else ENOENT.
        fs::fat32::DirEntry probe{};
        if (!fs::fat32::Fat32LookupPath(old_v, old_leaf, &probe) ||
            !fs::fat32::Fat32LookupPath(old_v, new_leaf, &probe))
            return kENOENT;
        // GAP: FAT32 has no atomic two-name swap -- RENAME_EXCHANGE is EINVAL.
        return kEINVAL;
    }
    fs::fat32::DirEntry replaced{};
    const bool replaces = (flags & kRenameNoreplace) == 0 && fs::fat32::Fat32LookupPath(old_v, new_leaf, &replaced);
    if ((flags & kRenameNoreplace) != 0)
    {
        // The pre-check reports any existing target (directories included);
        // the guarded rename's veto closes the window after it for regular
        // files. A directory created there makes the overwrite rename fail
        // (it never replaces a directory); that failure is classified below.
        fs::fat32::DirEntry probe{};
        if (fs::fat32::Fat32LookupPath(old_v, new_leaf, &probe))
            return kEEXIST;
        fs::fat32::DirEntry src{};
        if (!fs::fat32::Fat32LookupPath(old_v, old_leaf, &src))
            return kENOENT;
        const fs::fat32::Fat32GuardedStatus gst =
            fs::fat32::Fat32RenameAtPathOverwriteIf(old_v, old_leaf, new_leaf, &Fat32NoReplaceAllow, &src);
        if (gst == fs::fat32::Fat32GuardedStatus::Vetoed)
            return kEEXIST;
        if (gst != fs::fat32::Fat32GuardedStatus::Ok)
        {
            // Nothing was renamed; classify the errno only. A target that
            // exists now appeared after the pre-check: EEXIST, as NOREPLACE
            // promises, not a generic I/O error.
            if (fs::fat32::Fat32LookupPath(old_v, new_leaf, &probe))
                return kEEXIST;
            if (!fs::fat32::Fat32LookupPath(old_v, old_leaf, &probe))
                return kENOENT;
            return kEIO;
        }
    }
    else if (!fs::fat32::Fat32RenameAtPathOverwrite(old_v, old_leaf, new_leaf))
    {
        return kEIO;
    }
    if (replaces)
        core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
    const u32 fat_cookie = fs::FsWatchNewCookie();
    PublishFat32Event(old_v, old_leaf, fs::FsWatchMask::kMovedFrom, fat_cookie);
    PublishFat32Event(old_v, new_leaf, fs::FsWatchMask::kMovedTo, fat_cookie);
    return 0;
}

} // namespace

// Linux reports EROFS only for a name it would create: filename_create
// (mkdir, mknod) walks to the parent first (ENOENT / ENOTDIR / ELOOP), then
// answers EEXIST for an existing last component, and only then the
// mnt_want_write error; lookup_open (open(O_CREAT)) does the same minus the
// EEXIST, which it leaves to O_EXCL. The device check covers a read-only
// image the mapping does not know about.
i64 LinuxDuetFsReadOnlyCreateError(u32 duet_handle, const char* sub, bool mapping_read_only, bool existing_is_eexist,
                                   u32 expected_block_gen)
{
    if (duet_handle != fs::duetfs::kBootHandleSentinel && expected_block_gen == 0u)
        return kEIO;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, expected_block_gen);
    if (dev.read == nullptr)
        return kEIO;
    if (!mapping_read_only && dev.read_only == 0)
        return 0;
    char parent[256];
    if (sub == nullptr || sub[0] != '/' || !CopyMutPath(parent, sub))
        return kENOENT;
    // Parent of "/a/b" is "/a"; of "/b" (and of "/") it is "/". sub[0] is
    // '/', so the walk stops at index 1 at the latest.
    u64 cut = MutPathLen(parent);
    while (cut > 1 && parent[cut - 1] != '/')
        --cut;
    if (cut > 1)
        --cut; // drop the separator
    parent[cut] = '\0';
    fs::duetfs::LookupResult node{};
    const u32 pst = fs::duetfs::duetfs_lookup_follow(&dev, reinterpret_cast<const u8*>(parent),
                                                     static_cast<usize>(MutPathLen(parent) + 1), &node);
    if (pst == fs::duetfs::kStatusNotFound)
        return kENOENT;
    if (pst == fs::duetfs::kStatusNotADir || (pst == fs::duetfs::kStatusOk && node.kind != fs::duetfs::kKindDir))
        return kENOTDIR;
    if (pst == fs::duetfs::kStatusSymlinkLoop)
        return kELOOP;
    if (pst != fs::duetfs::kStatusOk)
        return kEIO;
    if (existing_is_eexist &&
        fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(sub), static_cast<usize>(MutPathLen(sub) + 1),
                                  &node) == fs::duetfs::kStatusOk)
        return kEEXIST;
    return kEROFS;
}

namespace
{

// *at() flag bits (include/uapi/linux/fcntl.h).
constexpr u64 kAtSymlinkNofollow = 0x100;
constexpr u64 kAtEmptyPath = 0x1000;
// chown's "leave this id unchanged" value, (uid_t)-1.
constexpr u32 kOwnerUnchanged = 0xFFFFFFFFu;
// st_mode file-type bits.
constexpr u32 kStatIfmt = 0170000;
constexpr u32 kStatIflnk = 0120000;

// st_mode of a 144-byte Linux struct stat (offset 24, little-endian), as
// LinuxStatCanonicalPath / LinuxFillStatFromSnapshot fill it.
u32 StatModeOf(const u8* st)
{
    return static_cast<u32>(st[24]) | (static_cast<u32>(st[25]) << 8) | (static_cast<u32>(st[26]) << 16) |
           (static_cast<u32>(st[27]) << 24);
}

// chmod of a file whose backend stores no permission bits (and is not
// FAT32 / exFAT, see ResolveModelessFatForMutation): stat reports a fixed
// mode for it, so only a request for exactly that mode can succeed. Any
// other request is EPERM -- never a success that stat then contradicts.
// GAP: RamVol and DuetFS store permission bits; ext4 / NTFS and the
// virtual / pipe / socket / memfd objects do not -- revisit when a
// backend's on-disk format carries a mode.
i64 ChmodUnstoredError(u32 reported_mode, u64 mode)
{
    const u32 want = static_cast<u32>(mode) & fs::kRamVolModePermMask;
    return (want == (reported_mode & fs::kRamVolModePermMask)) ? 0 : kEPERM;
}

// chown: every file reports owner 0:0 (FillStatRaw) and no backend stores an
// owner, so only "unchanged" ((uid_t)-1) or 0 can succeed; any other id is
// EPERM (what Linux returns to a caller that may not give the file away).
// GAP: no uid/gid model for Linux processes (authority is capabilities) --
// revisit if one lands.
i64 ChownRequestError(u64 uid, u64 gid)
{
    const u32 u = static_cast<u32>(uid);
    const u32 g = static_cast<u32>(gid);
    const bool uid_ok = (u == kOwnerUnchanged || u == 0);
    const bool gid_ok = (g == kOwnerUnchanged || g == 0);
    return (uid_ok && gid_ok) ? 0 : kEPERM;
}

// utimensat's times array: null ("now" for both), or two timespecs whose
// tv_nsec is UTIME_NOW, UTIME_OMIT or in [0, 1e9) (Linux nsec_valid). Reads
// the array and resolves it against "now" into `*out`.
i64 ReadUtimensRequest(u64 user_times, LinuxUtimeRequest* out)
{
    i64 ts[4] = {};
    if (user_times != 0 && !mm::CopyFromUser(ts, reinterpret_cast<const void*>(user_times), sizeof(ts)))
        return kEFAULT;
    return LinuxUtimeRequestFromTimespec(user_times != 0, ts, LinuxNowFiletime(), out) ? 0 : kEINVAL;
}

// utimes / futimesat's times array: null, or two timevals whose tv_usec is
// in [0, 1e6) (Linux do_futimesat). No UTIME_NOW / UTIME_OMIT here.
i64 ReadUtimesRequest(u64 user_times, LinuxUtimeRequest* out)
{
    i64 tv[4] = {};
    if (user_times != 0 && !mm::CopyFromUser(tv, reinterpret_cast<const void*>(user_times), sizeof(tv)))
        return kEFAULT;
    return LinuxUtimeRequestFromTimeval(user_times != 0, tv, LinuxNowFiletime(), out) ? 0 : kEINVAL;
}

// Little-endian u64 field of a 144-byte Linux struct stat: st_dev at 0,
// st_ino at 8 (as syscall_file.cpp FillStatRaw writes them).
u64 StatU64At(const u8* st, u32 off)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= static_cast<u64>(st[off + i]) << (i * 8);
    return v;
}

// True when the stat answer `st` is FAT32 volume `vol_idx`'s node at `leaf`
// (volume-relative, no leading '/'), by the identity stat reports for it
// (linux_file_id.h). LinuxStatCanonicalPath answers the virtual /dev, /proc,
// /dev/pts and cgroup paths before any mount lookup, with st_dev 0, 2, 5 / 9
// or 10, or the fstat of the fd behind a /proc/self/fd/N-style link; this
// check is what keeps those paths off the FAT32 quiet rule.
bool StatIsFat32Node(const fs::fat32::Volume* v, u32 vol_idx, const char* leaf, const u8* st)
{
    if (v == nullptr || leaf == nullptr)
        return false;
    const bool is_vol_root = leaf[0] == '\0' || (leaf[0] == '/' && leaf[1] == '\0');
    fs::fat32::DirEntry entry{};
    if (!fs::fat32::Fat32LookupPath(v, is_vol_root ? "/" : leaf, &entry))
        return false;
    const LinuxFileId id =
        is_vol_root ? LinuxFat32RootId(vol_idx, entry.first_cluster) : LinuxFat32FileId(vol_idx, entry);
    return StatU64At(st, 0) == id.dev && StatU64At(st, 8) == id.ino;
}

// FAT32 and exFAT have no field for a POSIX owner or permission bits, so
// chmod and chown on them succeed and change nothing, as Linux vfat / exfat
// mounted with `quiet` do (owner decision 2026-12-13): `install -m755`,
// `cp -p`, pip script installs and tar run as root treat EPERM there as a
// hard error. stat keeps reporting the fixed 0644 / 0755 and owner 0:0. A
// read-only volume is EROFS first, as Linux checks the mount before the
// filesystem. True when `st`, the LinuxStatCanonicalPath answer for
// `canon`, came from FAT32 / exFAT; *out_read_only then says whether that
// volume refuses writes. The backend is the one stat's step 3 / 5 would
// pick (a mapped FAT32 / exFAT target, else the legacy /disk/0 view), and
// the stat identity must match it, so a path stat answered itself (the
// virtual /dev, /proc, /dev/pts and cgroup objects) or from another
// backend (RamVol, ramfs, DuetFS, ext4, NTFS) is never quiet. Every exFAT
// target is read-only through the Linux ABI (VfsMapPath* marks it so; open
// refuses write access).
bool ResolveModelessFatForMutation(const core::Process* p, const char* canon, const u8* st, bool* out_read_only)
{
    constexpr u64 kStatDevExfat = 8;
    *out_read_only = false;
    if (p == nullptr || canon == nullptr || st == nullptr)
        return false;
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, 256, &mapped) && mapped.backend != fs::VfsBackend::Ramfs)
    {
        if (mapped.backend == fs::VfsBackend::Fat32)
        {
            const fs::fat32::Volume* v = fs::fat32::Fat32Volume(mapped.handle);
            const char* leaf = (mapped.backend_path[0] == '/') ? (mapped.backend_path + 1) : mapped.backend_path;
            if (!StatIsFat32Node(v, mapped.handle, leaf, st))
                return false;
            *out_read_only = mapped.read_only || fs::fat32::Fat32VolumeIsReadOnly(v);
            return true;
        }
        if (mapped.backend == fs::VfsBackend::Exfat && StatU64At(st, 0) == kStatDevExfat)
        {
            *out_read_only = mapped.read_only;
            return true;
        }
        return false;
    }
    if (LinuxFat32FallbackError(p, canon) != 0)
        return false;
    const fs::fat32::Volume* v0 = fs::fat32::Fat32Volume(0);
    if (!StatIsFat32Node(v0, 0, StripFatPrefix(canon), st))
        return false;
    *out_read_only = fs::fat32::Fat32VolumeIsReadOnly(v0);
    return true;
}

// fd twin of ResolveModelessFatForMutation: a regular file opened on FAT32 /
// exFAT, or a directory fd whose path stats as a FAT32 / exFAT node. A
// FAT32 fd whose volume has gone away is refused as read-only
// (Fat32VolumeIsReadOnly(nullptr) is true, as for every FAT32 mutator).
// GAP: a directory fd is resolved by the path it was opened with (directory
// snapshot fds carry no backend), so a directory renamed since is judged by
// whatever now holds that path -- revisit if directory fds gain a backend tag.
bool ModelessFatFd(core::Process* p, const core::Process::LinuxFd& snap, bool* out_read_only)
{
    *out_read_only = false;
    if (snap.state == 11) // directory snapshot (OpenDirSnapshotFd)
    {
        u8 st[144];
        return LinuxStatCanonicalPath(p, snap.path, true, st) == 0 &&
               ResolveModelessFatForMutation(p, snap.path, st, out_read_only);
    }
    if (snap.state != 2)
        return false;
    if (snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        *out_read_only = fs::fat32::Fat32VolumeIsReadOnly(fs::fat32::Fat32Volume(snap.vfs_volume));
        return true;
    }
    if (snap.vfs_backing == core::Process::kLinuxFdBackingExfat)
    {
        *out_read_only = true;
        return true;
    }
    return false;
}

// Ext4, NTFS and the network shares (no Linux write arm yet, see
// linux_mount_gate.h) are read-only tiers through the Linux ABI (st_dev 6, 7,
// 11 and 12 from LinuxStatCanonicalPath). Like Linux's mnt_want_write, any chmod or
// chown on them answers EROFS (even for the same mode or unchanged owner).
bool StatIsReadOnlyTier(const u8* st)
{
    constexpr u64 kStatDevExt4 = 6;
    constexpr u64 kStatDevNtfs = 7;
    constexpr u64 kStatDevSmb2 = 11;
    constexpr u64 kStatDevNfs3 = 12;
    if (st == nullptr)
        return false;
    const u64 dev = StatU64At(st, 0);
    return dev == kStatDevExt4 || dev == kStatDevNtfs || dev == kStatDevSmb2 || dev == kStatDevNfs3;
}

bool ReadOnlyTierFd(core::Process* p, const core::Process::LinuxFd& snap)
{
    if (snap.state == 11)
    {
        u8 st[144];
        return LinuxStatCanonicalPath(p, snap.path, true, st) == 0 && StatIsReadOnlyTier(st);
    }
    return snap.state == 2 && (snap.vfs_backing == core::Process::kLinuxFdBackingExt4 ||
                               snap.vfs_backing == core::Process::kLinuxFdBackingNtfs);
}

// Store `mode` on the RamVol node `rv_abs` (RamVol and DuetFS keep permission
// bits; DuetFS goes through DuetFsChmodPath). EPERM for a sealed node, ENOENT
// if it went away.
i64 RamVolChmodErrno(const char* rv_abs, u64 mode)
{
    if (::duetos::security::CanaryCheck(rv_abs, "chmod"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(rv_abs, "chmod"))
        return kEACCES;
    if (!fs::RamVolChmod(rv_abs, static_cast<u32>(mode)))
        return fs::RamVolMode(rv_abs, nullptr) ? kEPERM : kENOENT;
    PublishRamVolEvent(rv_abs, fs::FsWatchMask::kAttrib);
    return 0;
}

// DuetFS stores permission bits (owner decision 2026-12-13). True when
// `st`, the LinuxStatCanonicalPath answer for `canon`, is the DuetFS node
// `canon` maps to: st_dev 5 and st_ino that node's id, the identity stat
// writes for it. A path stat answered itself (the virtual /dev, /proc,
// /dev/pts and cgroup objects, or a /proc/self/fd/N link) under a DuetFS
// root is never claimed. Fills the mount handle, volume-relative path and
// whether the mapping is read-only.
bool ResolveDuetFsChmodTarget(const core::Process* p, const char* canon, const u8* st, u32* out_handle,
                              char (&out_sub)[256], bool* out_read_only, u32* out_block_gen = nullptr)
{
    constexpr u64 kStatDevDuetFs = 5;
    u32 block_gen = 0;
    if (!ResolveDuetFsForMutation(p, canon, out_handle, out_sub, out_read_only, &block_gen) ||
        StatU64At(st, 0) != kStatDevDuetFs)
        return false;
    if (out_block_gen != nullptr)
        *out_block_gen = block_gen;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(*out_handle, block_gen);
    if (dev.read == nullptr)
        return false;
    if (out_read_only != nullptr && dev.read_only != 0)
        *out_read_only = true;
    fs::duetfs::LookupResult node{};
    if (fs::duetfs::duetfs_lookup_follow(&dev, reinterpret_cast<const u8*>(out_sub),
                                         static_cast<usize>(MutPathLen(out_sub) + 1), &node) != fs::duetfs::kStatusOk)
        return false;
    return StatU64At(st, 8) == node.node_id;
}

// errno for a failed duetfs_set_mode / duetfs_set_mode_path.
i64 DuetFsChmodErrno(u32 st)
{
    if (st == fs::duetfs::kStatusOk)
        return 0;
    if (st == fs::duetfs::kStatusReadOnly)
        return kEROFS;
    if (st == fs::duetfs::kStatusNotFound)
        return kENOENT;
    if (st == fs::duetfs::kStatusNotADir)
        return kENOTDIR;
    if (st == fs::duetfs::kStatusSymlinkLoop)
        return kELOOP;
    return kEIO;
}

// chmod of the DuetFS node at volume-relative `duet_sub`: store mode & 07777
// (permission, setuid, setgid and sticky bits; the file type never changes)
// and publish IN_ATTRIB. Metadata only: nothing enforces the bits.
i64 DuetFsChmodPath(u32 duet_handle, const char* duet_sub, u64 mode, u32 expected_block_gen = 0u)
{
    if (::duetos::security::CanaryCheck(duet_sub, "chmod"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(duet_sub, "chmod"))
        return kEACCES;
    if (duet_handle != fs::duetfs::kBootHandleSentinel && expected_block_gen == 0u)
        return kEIO;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, expected_block_gen);
    if (dev.read == nullptr)
        return kEIO;
    const u32 st = fs::duetfs::duetfs_set_mode_path(&dev, reinterpret_cast<const u8*>(duet_sub),
                                                    static_cast<usize>(MutPathLen(duet_sub) + 1),
                                                    static_cast<u32>(mode) & fs::duetfs::kModePermMask);
    if (st != fs::duetfs::kStatusOk)
        return DuetFsChmodErrno(st);
    PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kAttrib);
    return 0;
}

// fchmod of a regular file opened on DuetFS: the fd names its node by id, so
// a rename since the open does not matter. A node id the fd no longer owns
// (its file was unlinked and the id retired) is never touched: EIO, as the
// fd read / write paths answer. The canary walls and the IN_ATTRIB event use
// the volume-relative path the fd's open path maps to now, when it still
// maps to this volume.
i64 DuetFsChmodFd(const core::Process* p, const core::Process::LinuxFd& snap, u64 mode)
{
    if (snap.vfs_volume != fs::duetfs::kBootHandleSentinel && snap.vfs_block_gen == 0u)
        return kEIO;
    fs::VfsBackendTarget mapped{};
    const bool mapped_here = fs::VfsMapPathForProcess(p, snap.path, 256, &mapped) &&
                             mapped.backend == fs::VfsBackend::DuetFs && mapped.handle == snap.vfs_volume &&
                             mapped.expected_block_generation == snap.vfs_block_gen;
    if (mapped_here && mapped.read_only)
        return kEROFS;
    const char* wall_path = mapped_here ? mapped.backend_path : snap.path;
    if (::duetos::security::CanaryCheck(wall_path, "chmod"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(wall_path, "chmod"))
        return kEACCES;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(snap.vfs_volume, snap.vfs_block_gen);
    if (dev.read == nullptr)
        return kEIO;
    // One locked call: a retired generation is kStatusIo (EIO) and the node
    // is never touched.
    const u32 st = fs::duetfs::DuetFsSetModeTracked(&dev, snap.vfs_volume, snap.first_cluster, snap.vfs_generation,
                                                    static_cast<u32>(mode) & fs::duetfs::kModePermMask);
    if (st != fs::duetfs::kStatusOk)
        return DuetFsChmodErrno(st);
    if (mapped_here)
        PublishDuetFsEvent(snap.vfs_volume, mapped.backend_path, fs::FsWatchMask::kAttrib);
    return 0;
}

// chmod of canonical path `canon`, after the *at() flags are decoded. The
// target must exist (stat); RamVol and DuetFS store the bits, FAT32 / exFAT
// accept anything and keep nothing, every other backend takes only its
// reported mode.
i64 ChmodCanonical(core::Process* p, const char* canon, u64 mode, bool follow_final)
{
    u8 sbuf[144];
    const i64 src = LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
    if (src < 0)
        return src;
    const u32 reported = StatModeOf(sbuf);
    // fchmodat2(AT_SYMLINK_NOFOLLOW) on a symlink: Linux has no symlink modes.
    if ((reported & kStatIfmt) == kStatIflnk)
        return kEOPNOTSUPP;
    constexpr u64 kStatDevRamVol = 3;
    bool denied = false;
    char rv_abs[256];
    if (StatU64At(sbuf, 0) == kStatDevRamVol && ResolveRamVolForMutation(p, canon, rv_abs, &denied))
    {
        const i64 rc = denied ? kEACCES : RamVolChmodErrno(rv_abs, mode);
        if (rc == 0)
            LinuxFileTimesNoteCtime(p, canon, LinuxNowFiletime(), LinuxStatGetTimes(sbuf));
        return rc;
    }
    bool read_only = false;
    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    if (ResolveDuetFsChmodTarget(p, canon, sbuf, &duet_handle, duet_sub, &read_only, &duet_block_gen))
    {
        if (read_only)
            return kEROFS;
        const i64 rc = DuetFsChmodPath(duet_handle, duet_sub, mode, duet_block_gen);
        if (rc == 0)
            LinuxFileTimesNoteCtime(p, canon, LinuxNowFiletime(), LinuxStatGetTimes(sbuf));
        return rc;
    }
    if (ResolveModelessFatForMutation(p, canon, sbuf, &read_only))
    {
        if (read_only)
            return kEROFS;
        LinuxFileTimesNoteCtime(p, canon, LinuxNowFiletime(), LinuxStatGetTimes(sbuf));
        return 0;
    }
    if (StatIsReadOnlyTier(sbuf))
        return kEROFS;
    // GAP: chmod through a /proc/self/fd/N link to a DuetFS file is judged
    // by the mode stat reports for it (only that mode succeeds) -- revisit
    // if magic links gain a backend target the chmod path can follow.
    return ChmodUnstoredError(reported, mode);
}

// chmod by user path, after the *at() flags are decoded.
i64 ChmodCanonicalAt(core::Process* p, i64 dirfd, u64 user_path, u64 mode, bool follow_final)
{
    if (!RequireFsWrite(p))
        return kEACCES;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (prc < 0)
        return prc;
    return ChmodCanonical(p, canon, mode, follow_final);
}

// mknod / mknodat: a regular file (file type S_IFREG or 0) on DuetFS is
// created with LinuxCreateModeBits(mode) stored in its node (owner decision
// 2026-12-13), as open(O_CREAT | O_EXCL) would create it. The final
// component is not followed; an existing name is EEXIST.
// GAP: FIFO / char / block / socket nodes, and regular files on backends
// other than DuetFS, are EPERM — revisit when a backend stores special
// files (or mknod grows a RamVol / FAT32 regular-file path).
i64 MknodCanonicalAt(core::Process* p, i64 dirfd, u64 user_path, u64 mode)
{
    constexpr u32 kStatIfreg = 0100000;
    const u32 type = static_cast<u32>(mode) & kStatIfmt;
    if (type != 0 && type != kStatIfreg)
        return kEPERM;
    if (!RequireFsWrite(p))
        return kEACCES;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, false);
    if (prc < 0)
        return prc;
    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    bool read_only = false;
    if (!ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub, &read_only, &duet_block_gen))
        return kEPERM;
    if (const i64 rorc = LinuxDuetFsReadOnlyCreateError(duet_handle, duet_sub, read_only, true, duet_block_gen);
        rorc != 0)
        return rorc;
    if (::duetos::security::CanaryCheck(duet_sub, "mknod"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(duet_sub, "mknod"))
        return kEACCES;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, duet_block_gen);
    if (dev.read == nullptr)
        return kEIO;
    u32 new_id = 0;
    const u32 st = fs::duetfs::duetfs_create_path_mode(
        &dev, reinterpret_cast<const u8*>(duet_sub), static_cast<usize>(MutPathLen(duet_sub) + 1),
        fs::duetfs::kKindFile, LinuxCreateModeBits(mode, false, LinuxProcessUmask(p)), &new_id);
    if (st == fs::duetfs::kStatusNameExists)
        return kEEXIST;
    if (st == fs::duetfs::kStatusNotFound)
        return kENOENT;
    if (st == fs::duetfs::kStatusNotADir)
        return kENOTDIR;
    if (st == fs::duetfs::kStatusReadOnly)
        return kEROFS;
    if (st != fs::duetfs::kStatusOk)
        return kEIO;
    PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kCreate);
    LinuxFileTimesNoteCreate(p, canon, LinuxNowFiletime());
    return 0;
}

// chown by path: the target must exist (stat); FAT32 / exFAT accept any
// owner and keep none (ResolveModelessFatForMutation), the read-only ext4 /
// NTFS tiers answer EROFS (StatIsReadOnlyTier), everything else follows
// ChownRequestError.
i64 ChownCanonicalAt(core::Process* p, i64 dirfd, u64 user_path, u64 uid, u64 gid, bool follow_final)
{
    if (!RequireFsWrite(p))
        return kEACCES;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (prc < 0)
        return prc;
    u8 sbuf[144];
    const i64 src = LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
    if (src < 0)
        return src;
    bool read_only = false;
    if (ResolveModelessFatForMutation(p, canon, sbuf, &read_only))
        return read_only ? kEROFS : 0;
    if (StatIsReadOnlyTier(sbuf))
        return kEROFS;
    return ChownRequestError(uid, gid);
}

// utime / utimes / futimesat / utimensat by path, after the times array was
// validated and resolved: the target must exist (stat). The request lands in
// the fs::file_times overlay (keyed by the canonical path, see
// linux_stat_times.h), which the stat family reads back; a time the request
// omits keeps the target's current value, and ctime becomes now.
// GAP: the overlay is boot-session scoped (nothing is written to the
// backend), so a time set here is lost at reboot -- revisit with per-backend
// persistent times.
i64 TouchCanonicalAt(core::Process* p, i64 dirfd, u64 user_path, bool follow_final, const LinuxUtimeRequest& req)
{
    // Both UTIME_OMIT: Linux returns 0 without lookup or timestamp mutation.
    if (!req.set_atime && !req.set_mtime)
        return 0;
    if (!RequireFsWrite(p))
        return kEACCES;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (prc < 0)
        return prc;
    u8 sbuf[144];
    const i64 src = LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
    if (src < 0)
        return src;
    bool read_only = false;
    u32 duet_handle = 0;
    char duet_sub[256];
    if (ResolveDuetFsChmodTarget(p, canon, sbuf, &duet_handle, duet_sub, &read_only) && read_only)
        return kEROFS;
    if (ResolveModelessFatForMutation(p, canon, sbuf, &read_only) && read_only)
        return kEROFS;
    if (StatIsReadOnlyTier(sbuf))
        return kEROFS;
    (void)LinuxFileTimesStoreRequest(p, canon, req, LinuxNowFiletime(), LinuxStatGetTimes(sbuf));
    return 0;
}

// futimens: the fd form, stored under the path the fd was opened with. An
// fd with no filesystem path (pipe, socket, memfd) has nothing observable to
// update and succeeds, as on Linux.
i64 TouchFd(core::Process* p, i64 fd, const LinuxUtimeRequest& req)
{
    if (fd < 0 || fd >= 16)
        return kEBADF;
    const u64 masked_fd = util::MaskedIndex(static_cast<u64>(fd), 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
        return kEBADF;
    // Both UTIME_OMIT: fd validated, return 0 without modifying timestamps/ctime.
    if (!req.set_atime && !req.set_mtime)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return 0;
    }
    if (!RequireFsWrite(p))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    const core::Process::LinuxFd& snap = acquired.snapshot;
    const char* tpath = LinuxFdTimesPath(snap);
    i64 rc = 0;
    bool read_only = false;
    if (ReadOnlyTierFd(p, snap))
    {
        rc = kEROFS;
    }
    else if (ModelessFatFd(p, snap, &read_only) && read_only)
    {
        rc = kEROFS;
    }
    else if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        if (snap.vfs_volume != fs::duetfs::kBootHandleSentinel && snap.vfs_block_gen == 0u)
        {
            rc = kEIO;
        }
        else
        {
            bool duet_ro = false;
            fs::VfsBackendTarget mapped{};
            if (tpath != nullptr && fs::VfsMapPathForProcess(p, tpath, 256, &mapped) &&
                mapped.backend == fs::VfsBackend::DuetFs && mapped.handle == snap.vfs_volume &&
                mapped.expected_block_generation == snap.vfs_block_gen && mapped.read_only)
                duet_ro = true;
            const fs::duetfs::Device dev =
                fs::duetfs::DeviceForMountHandleForGeneration(snap.vfs_volume, snap.vfs_block_gen);
            if (dev.read == nullptr)
                rc = kEIO;
            else if (duet_ro || dev.read_only != 0)
                rc = kEROFS;
        }
    }
    else if (snap.state == 11 && tpath != nullptr)
    {
        fs::VfsBackendTarget mapped{};
        if (!fs::VfsMapPathForProcess(p, tpath, 256, &mapped))
        {
            // Propagate stale block generation / unmounted target rejection
            // instead of falling through to stamp file times (FL-w6-pr3-merge-followups).
            rc = kEIO;
        }
        else if (mapped.backend == fs::VfsBackend::DuetFs)
        {
            const fs::duetfs::Device dev =
                fs::duetfs::DeviceForMountHandleForGeneration(mapped.handle, mapped.expected_block_generation);
            if (dev.read == nullptr)
                rc = kEIO;
            else if (mapped.read_only || dev.read_only != 0)
                rc = kEROFS;
        }
    }
    if (rc == 0 && tpath != nullptr)
    {
        u8 sbuf[144];
        const bool have = LinuxFillStatFromSnapshot(p, snap, sbuf);
        const fs::file_times::FileTimes base = have ? LinuxStatGetTimes(sbuf) : fs::file_times::FileTimes{};
        (void)LinuxFileTimesStoreRequest(p, tpath, req, LinuxNowFiletime(), base);
    }
    core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

} // namespace

// chmod / fchmod / chown / fchown / lchown: a request takes effect (RamVol
// and DuetFS store permission bits; DuetFS answers EROFS on a read-only
// mount or device), is a silent no-op (FAT32 / exFAT, vfat `quiet`; see
// ResolveModelessFatForMutation), answers EROFS (the read-only ext4 / NTFS
// tiers, StatIsReadOnlyTier), or fails rather than report success for a
// change stat would contradict. Mutating metadata needs kCapFsWrite and an
// existing target, like every other FS-mutation handler here.
i64 DoChmod(u64 user_path, u64 mode)
{
    return ChmodCanonicalAt(core::CurrentProcess(), kAtFdCwd, user_path, mode, true);
}

// umask(2): never fails. Stores mask & 0777 for the calling process (shared
// by its CLONE_THREAD siblings) and returns the previous mask.
i64 DoUmask(u64 mask)
{
    return static_cast<i64>(LinuxUmaskExchange(core::CurrentProcess(), mask));
}

i64 DoFchmod(u64 fd, u64 mode)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    i64 rc = 0;
    const core::Process::LinuxFd& snap = acquired.snapshot;
    u8 sbuf[144];
    bool read_only = false;
    if (!RequireFsWrite(p))
    {
        rc = kEACCES;
    }
    else if (snap.state == 11) // directory snapshot (OpenDirSnapshotFd)
    {
        // GAP: a directory fd carries no backend node, so it is judged by the
        // path it was opened with (chmod of that path: RamVol / DuetFS store,
        // FAT32 / exFAT are quiet); a directory renamed since is missed or
        // hit in its place — revisit if directory fds gain a backend tag.
        rc = ChmodCanonical(p, snap.path, mode, true);
        // The directory was removed since the open. Linux keeps the inode
        // alive for the fd and fchmod succeeds on it; here nothing is left to
        // store the bits in (the fd's fstat reports the default), so the
        // call succeeds without effect rather than say the fd's object is
        // gone.
        if (rc == kENOENT)
            rc = 0;
    }
    else if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(snap.path))
        {
            rc = kEACCES;
        }
        else if (::duetos::security::CanaryCheck(snap.path, "chmod") ||
                 ::duetos::security::PersistenceCheck(snap.path, "chmod"))
        {
            rc = kEACCES;
        }
        else if (snap.vfs_object == 0)
        {
            rc = kENOENT;
        }
        else
        {
            i64 rv_err = 0;
            if (!fs::RamVolChmodNode(snap.vfs_object, static_cast<u32>(mode), &rv_err))
            {
                rc = (rv_err == fs::kRamVolNodeSealed) ? kEPERM : kENOENT;
            }
            else
            {
                PublishRamVolEvent(snap.path, fs::FsWatchMask::kAttrib);
                rc = 0;
            }
        }
        if (rc == 0)
        {
            if (const char* tpath = LinuxFdTimesPath(snap); tpath != nullptr)
            {
                const bool have = LinuxFillStatFromSnapshot(p, snap, sbuf);
                const fs::file_times::FileTimes base = have ? LinuxStatGetTimes(sbuf) : fs::file_times::FileTimes{};
                LinuxFileTimesNoteCtime(p, tpath, LinuxNowFiletime(), base);
            }
        }
    }
    else if (snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        rc = DuetFsChmodFd(p, snap, mode);
        if (rc == 0)
        {
            if (const char* tpath = LinuxFdTimesPath(snap); tpath != nullptr)
            {
                const bool have = LinuxFillStatFromSnapshot(p, snap, sbuf);
                const fs::file_times::FileTimes base = have ? LinuxStatGetTimes(sbuf) : fs::file_times::FileTimes{};
                LinuxFileTimesNoteCtime(p, tpath, LinuxNowFiletime(), base);
            }
        }
    }
    else if (ModelessFatFd(p, snap, &read_only))
    {
        rc = read_only ? kEROFS : 0;
        if (rc == 0)
        {
            if (const char* tpath = LinuxFdTimesPath(snap); tpath != nullptr)
            {
                const bool have = LinuxFillStatFromSnapshot(p, snap, sbuf);
                const fs::file_times::FileTimes base = have ? LinuxStatGetTimes(sbuf) : fs::file_times::FileTimes{};
                LinuxFileTimesNoteCtime(p, tpath, LinuxNowFiletime(), base);
            }
        }
    }
    else if (ReadOnlyTierFd(p, snap))
    {
        rc = kEROFS;
    }
    else
    {
        // Every other object reports a fixed mode (fstat); only that one.
        rc = LinuxFillStatFromSnapshot(p, snap, sbuf) ? ChmodUnstoredError(StatModeOf(sbuf), mode) : kEBADF;
    }
    core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

i64 DoChown(u64 user_path, u64 uid, u64 gid)
{
    return ChownCanonicalAt(core::CurrentProcess(), kAtFdCwd, user_path, uid, gid, true);
}

i64 DoFchown(u64 fd, u64 uid, u64 gid)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    if (!RequireFsWrite(p))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    bool read_only = false;
    const bool quiet = ModelessFatFd(p, acquired.snapshot, &read_only);
    const bool ro_tier = !quiet && ReadOnlyTierFd(p, acquired.snapshot);
    core::LinuxFdAcquiredRelease(&acquired);
    if (quiet)
        return read_only ? kEROFS : 0;
    if (ro_tier)
        return kEROFS;
    return ChownRequestError(uid, gid);
}

// lchown: chown of the link itself (the final symlink is not followed).
i64 DoLchown(u64 user_path, u64 uid, u64 gid)
{
    return ChownCanonicalAt(core::CurrentProcess(), kAtFdCwd, user_path, uid, gid, false);
}

// utime(path, struct utimbuf*): whole seconds, nothing to range-check; an
// unreadable buffer is EFAULT.
i64 DoUtime(u64 user_path, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    i64 utimbuf[2] = {};
    if (user_buf != 0 && !mm::CopyFromUser(utimbuf, reinterpret_cast<const void*>(user_buf), sizeof(utimbuf)))
        return kEFAULT;
    const LinuxUtimeRequest req = LinuxUtimeRequestFromUtimbuf(user_buf != 0, utimbuf, LinuxNowFiletime());
    return TouchCanonicalAt(p, kAtFdCwd, user_path, true, req);
}

// mknod(path, mode, dev): create a filesystem node. `dev` matters only for
// device nodes, which are refused.
i64 DoMknod(u64 user_path, u64 mode, u64 dev)
{
    (void)dev;
    return MknodCanonicalAt(core::CurrentProcess(), kAtFdCwd, user_path, mode);
}

// truncate(path, length): shrink/grow a file to `length` bytes.
i64 DoTruncate(u64 user_path, u64 length)
{
    core::Process* p = core::CurrentProcess();
    if (!RequireFsWrite(p))
        return kEACCES;
    if (const i64 lrc = LinuxTruncateLengthError(length); lrc != 0)
        return lrc;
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
        fs::VfsQuotaWriteGuard q_guard{};
        (void)q_guard.Lock(fs::VfsBackend::RamVol, 0u);
        u64 q_old = 0;
        u64 ram_node = 0;
        bool is_dir = false;
        bool sealed = false;
        if (!fs::RamVolStatWithNode(rv_abs, &q_old, &is_dir, &sealed, &ram_node))
            return kENOENT;
        if (is_dir)
            return kEISDIR;
        if (ram_node == 0)
            return kENOENT;
        if (q_guard.Locked())
        {
            if (const i64 q_err = q_guard.Reserve(p, q_old, length); q_err < 0)
                return q_err;
        }
        i64 rv_err = 0;
        u64 rv_old_sz = 0;
        if (!fs::RamVolTruncateNode(ram_node, length, &rv_err, &rv_old_sz))
        {
            (void)q_guard.Abort();
            return (rv_err == fs::kRamVolNodeGone) ? kENOENT : (rv_err == fs::kRamVolNodeSealed) ? kEROFS : kEIO;
        }
        (void)q_guard.Commit(length, rv_old_sz);
        fs::PageCacheNoteBackingTruncate(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, ram_node, 0),
                                         rv_abs, length);
        if (length < rv_old_sz)
            core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        PublishRamVolEvent(rv_abs, fs::FsWatchMask::kModify);
        LinuxFileTimesNoteWrite(p, canon, LinuxNowFiletime());
        return 0;
    }

    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    bool duet_read_only = false;
    if (ResolveDuetFsForMutation(p, canon, &duet_handle, duet_sub, &duet_read_only, &duet_block_gen))
    {
        if (::duetos::security::CanaryCheck(duet_sub, "truncate"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(duet_sub, "truncate"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, duet_block_gen);
        if (dev.read == nullptr)
            return kEIO;
        fs::duetfs::LookupResult probe{};
        if (fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(duet_sub),
                                      static_cast<usize>(MutPathLen(duet_sub) + 1), &probe) != fs::duetfs::kStatusOk)
            return kENOENT;
        if (probe.kind != fs::duetfs::kKindFile)
            return kEISDIR;
        if (duet_read_only)
            return kEROFS;
        const u32 tst = fs::duetfs::duetfs_truncate(&dev, probe.node_id, static_cast<u32>(length));
        if (tst != fs::duetfs::kStatusOk)
            return DuetFsTruncateErrno(tst);
        fs::PageCacheNoteBackingTruncate(
            fs::BackingIdentityOf(core::Process::kLinuxFdBackingDuetFs, duet_handle, probe.node_id,
                                  fs::duetfs::DuetFsNodeGeneration(duet_handle, probe.node_id), duet_block_gen),
            duet_sub, length);
        if (length < probe.size_bytes)
            core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kModify);
        LinuxFileTimesNoteWrite(p, canon, LinuxNowFiletime());
        return 0;
    }

    char leaf[256];
    i64 resolve_err = 0;
    const fs::fat32::Volume* v = ResolveFat32ForMutation(p, canon, leaf, &resolve_err);
    if (v == nullptr)
        return RefusalAfterLookup(p, canon, resolve_err, kENOENT, 0);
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
    // Disk quota: growth is charged first and refunded if the truncate fails.
    // By volume index: the volume lock is not held here (fs/quota_hooks.h).
    const fs::quota::QuotaHookResize quota_file(
        true, {fs::quota::QuotaHookBackend::Fat32, Fat32VolumeIndexOf(v), nullptr},
        [v, &leaf]
        {
            fs::fat32::DirEntry now{};
            return fs::fat32::Fat32LookupPath(v, leaf, &now) ? static_cast<u64>(now.size_bytes) : 0ull;
        });
    fs::quota::QuotaHookReservation growth(quota_file.Target(), 0u, quota_file.Old(), quota_file.GrownTo(length));
    if (!growth.Ok())
        return -122; // -EDQUOT
    const auto st = fs::fat32::Fat32TruncateChecked(v, leaf, 0, 0, length, &before, nullptr);
    if (st == fs::fat32::Fat32CheckedStatus::Stale)
    {
        // Nothing was modified; classify the errno only.
        fs::fat32::DirEntry probe{};
        return (fs::fat32::Fat32LookupPath(v, leaf, &probe) && (probe.attributes & 0x10) != 0) ? kEISDIR : kENOENT;
    }
    if (st != fs::fat32::Fat32CheckedStatus::Ok)
        return kEIO;
    growth.Keep();
    quota_file.ShrunkTo(length);
    fs::PageCacheNoteBackingTruncate(fs::BackingIdentityFat32(Fat32VolumeIndexOf(v), before), leaf, length);
    if (length < before.size_bytes)
        core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
    PublishFat32Event(v, leaf, fs::FsWatchMask::kModify);
    LinuxFileTimesNoteWrite(p, canon, LinuxNowFiletime());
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
    if (const i64 lrc = LinuxTruncateLengthError(length); lrc != 0)
        return lrc;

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
    // Linux: ftruncate needs a description opened for writing (FMODE_WRITE),
    // else EINVAL. The access mode lives in the shared OFD status flags.
    u32 status_flags = 0;
    const bool have_flags = core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags);
    if (!have_flags || (status_flags & kOAccmode) == kORdonly)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return have_flags ? kEINVAL : kEBADF;
    }
    core::LinuxFdRegularMetadataCommit identity_commit{};
    // OFD-authoritative backing state (a dup/fork sibling may have refreshed
    // the identity since the acquire snapshot).
    core::Process::LinuxFd fresh = acquired.snapshot;
    (void)core::LinuxFdRefreshRetainedRegular(&acquired, &guard, &fresh);
    if (acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(acquired.snapshot.path) || fresh.vfs_object == 0)
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEIO;
        }
        fs::VfsQuotaWriteGuard q_guard{};
        if (q_guard.Lock(fs::VfsBackend::RamVol, 0u))
        {
            u64 q_old = fresh.size;
            bool is_dir = false;
            bool sealed = false;
            if (!fs::RamVolStatNode(fresh.vfs_object, &q_old, &is_dir, &sealed))
            {
                (void)q_guard.Abort();
                core::LinuxFdIoGuardExit(&guard);
                core::LinuxFdAcquiredRelease(&acquired);
                return kENOENT;
            }
            if (const i64 q_err = q_guard.Reserve(p, q_old, length); q_err < 0)
            {
                (void)q_guard.Abort();
                core::LinuxFdIoGuardExit(&guard);
                core::LinuxFdAcquiredRelease(&acquired);
                return q_err;
            }
        }
        i64 rv_err = 0;
        u64 rv_old_sz = 0;
        if (!fs::RamVolTruncateNode(fresh.vfs_object, length, &rv_err, &rv_old_sz))
        {
            (void)q_guard.Abort();
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return (rv_err == fs::kRamVolNodeGone) ? kENOENT : (rv_err == fs::kRamVolNodeSealed) ? kEROFS : kEIO;
        }
        (void)q_guard.Commit(length, rv_old_sz);
        fs::PageCacheNoteBackingTruncate(
            fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, fresh.vfs_object, 0), acquired.snapshot.path,
            length);
    }
    else if (acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        const bool pinned_ok = (fresh.vfs_volume == fs::duetfs::kBootHandleSentinel) || (fresh.vfs_block_gen != 0u);
        const auto dev = pinned_ok
                             ? fs::duetfs::DeviceForMountHandleForGeneration(fresh.vfs_volume, fresh.vfs_block_gen)
                             : fs::duetfs::Device{};
        // A retired node id or replaced block device may belong to another file now: never touch it.
        const bool live = dev.read != nullptr && fs::duetfs::DuetFsNodeGeneration(
                                                     fresh.vfs_volume, fresh.first_cluster) == fresh.vfs_generation;
        fs::VfsQuotaWriteGuard q_guard{};
        u64 q_old = fresh.size;
        if (live && q_guard.Lock(fs::VfsBackend::DuetFs, fresh.vfs_volume))
        {
            // Fail closed when live size cannot be queried under enforced quota.
            u32 live_duet_sz = 0;
            if (fs::duetfs::duetfs_node_size(&dev, fresh.first_cluster, &live_duet_sz) != fs::duetfs::kStatusOk)
            {
                (void)q_guard.Abort();
                core::LinuxFdIoGuardExit(&guard);
                core::LinuxFdAcquiredRelease(&acquired);
                return kEIO;
            }
            q_old = live_duet_sz;
            if (const i64 q_err = q_guard.Reserve(p, q_old, length); q_err < 0)
            {
                (void)q_guard.Abort();
                core::LinuxFdIoGuardExit(&guard);
                core::LinuxFdAcquiredRelease(&acquired);
                return q_err;
            }
        }
        const u32 tst = live ? fs::duetfs::duetfs_truncate(&dev, fresh.first_cluster, static_cast<u32>(length))
                             : fs::duetfs::kStatusIo;
        if (tst != fs::duetfs::kStatusOk)
        {
            (void)q_guard.Abort();
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return DuetFsTruncateErrno(tst);
        }
        (void)q_guard.Commit(length, q_old);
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
        fs::VfsQuotaWriteGuard q_guard{};
        u64 q_old = fresh.size;
        if (q_guard.Lock(fs::VfsBackend::Fat32, acquired.snapshot.vfs_volume))
        {
            fs::fat32::DirEntry before{};
            if (fresh.vfs_object != 0)
            {
                // Pinned fd: never fall back to path lookup on a retired slot.
                if (!fs::fat32::Fat32EntryAtSlot(v, fresh.vfs_object, fresh.vfs_generation, &before))
                {
                    (void)q_guard.Abort();
                    core::LinuxFdIoGuardExit(&guard);
                    core::LinuxFdAcquiredRelease(&acquired);
                    return kENOENT;
                }
            }
            else if (!fs::fat32::Fat32LookupPath(v, fresh.path, &before))
            {
                (void)q_guard.Abort();
                core::LinuxFdIoGuardExit(&guard);
                core::LinuxFdAcquiredRelease(&acquired);
                return kENOENT;
            }
            q_old = before.size_bytes;
            if (const i64 q_err = q_guard.Reserve(p, q_old, length); q_err < 0)
            {
                (void)q_guard.Abort();
                core::LinuxFdIoGuardExit(&guard);
                core::LinuxFdAcquiredRelease(&acquired);
                return q_err;
            }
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
            (void)q_guard.Abort();
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEIO;
        }
        (void)q_guard.Commit(length, q_old);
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
    // Nothing for the mass-overwrite guard: a descriptor that may cut was
    // opened for writing, and LinuxFdNoteOpenForGuard counted its file then
    // unless it was empty. Counting here too made one file two, or ten. The
    // price is on the Roadmap: a descriptor from an earlier window is not
    // counted again.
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
    PublishLinuxFdModify(p, fresh);
    if (const char* tpath = LinuxFdTimesPath(fresh); tpath != nullptr)
        LinuxFileTimesNoteWrite(p, tpath, LinuxNowFiletime());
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
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char canon[256];
    const i64 prc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, false);
    if (prc < 0)
        return prc;
    const i64 mrc = MkdirCanonical(p, canon, mode);
    if (mrc == 0)
        LinuxFileTimesNoteCreate(p, canon, LinuxNowFiletime());
    return mrc;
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
    const i64 urc = ((flags & kAtRemoveDir) != 0) ? RmdirCanonical(p, canon) : UnlinkCanonical(p, canon);
    if (urc == 0)
        LinuxFileTimesForget(p, canon);
    return urc;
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
        PublishRamVolEvent(rv_abs, fs::FsWatchMask::kCreate);
        LinuxFileTimesNoteCreate(p, link_canon, LinuxNowFiletime());
        return 0;
    }

    u32 duet_handle = 0;
    u32 duet_block_gen = 0;
    char duet_sub[256];
    bool duet_read_only = false;
    if (ResolveDuetFsForMutation(p, link_canon, &duet_handle, duet_sub, &duet_read_only, &duet_block_gen))
    {
        if (const i64 rorc =
                LinuxDuetFsReadOnlyCreateError(duet_handle, duet_sub, duet_read_only, true, duet_block_gen);
            rorc != 0)
            return rorc;
        if (::duetos::security::CanaryCheck(duet_sub, "symlink"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(duet_sub, "symlink"))
            return kEACCES;
        const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(duet_handle, duet_block_gen);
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
        PublishDuetFsEvent(duet_handle, duet_sub, fs::FsWatchMask::kCreate);
        LinuxFileTimesNoteCreate(p, link_canon, LinuxNowFiletime());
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
    // Linux rejects bad flags before touching either path.
    if (const i64 frc = RenameFlagsError(flags); frc != 0)
        return frc;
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
    const i64 rrc = RenameCanonical(p, old_canon, new_canon, flags);
    // The object keeps its times under the new name (an editor's atomic save
    // keeps the new mtime); RENAME_EXCHANGE swaps the two rows.
    // GAP: renaming a directory does not carry the rows of the files under it.
    if (rrc == 0)
        LinuxFileTimesRename(p, old_canon, new_canon, (flags & kRenameExchange) != 0, LinuxNowFiletime());
    return rrc;
}

// fchownat(dirfd, path, uid, gid, flags). GAP: AT_EMPTY_PATH is accepted
// but an empty path is not resolved to dirfd itself (path lookup gives
// ENOENT) — revisit with AT_EMPTY_PATH in the shared path resolver.
i64 DoFchownat(i64 dirfd, u64 user_path, u64 uid, u64 gid, u64 flags)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if ((flags & ~(kAtSymlinkNofollow | kAtEmptyPath)) != 0)
        return kEINVAL;
    return ChownCanonicalAt(core::CurrentProcess(), dirfd, user_path, uid, gid, (flags & kAtSymlinkNofollow) == 0);
}

// futimesat(dirfd, path, struct timeval[2]): no flags; NULL path targets dirfd.
i64 DoFutimesat(i64 dirfd, u64 user_path, u64 user_times)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    LinuxUtimeRequest req{};
    if (const i64 trc = ReadUtimesRequest(user_times, &req); trc != 0)
        return trc;
    if (user_path == 0)
        return (dirfd == kAtFdCwd) ? kEFAULT : TouchFd(p, dirfd, req);
    return TouchCanonicalAt(p, dirfd, user_path, true, req);
}

// fchmodat(dirfd, path, mode) takes no flags argument (Linux passes 0 to
// do_fchmodat); the dispatcher hands over r10 regardless, which is whatever
// the caller left there, so it is ignored. fchmodat2 carries real flags.
i64 DoFchmodat(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    (void)flags;
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    return ChmodCanonicalAt(core::CurrentProcess(), dirfd, user_path, mode, true);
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

// utimensat(dirfd, path, struct timespec[2], flags); path == NULL is
// futimens(dirfd). Flags and times are validated as Linux does before
// anything is looked up.
i64 DoUtimensat(i64 dirfd, u64 user_path, u64 user_times, u64 flags)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    if ((flags & ~(kAtSymlinkNofollow | kAtEmptyPath)) != 0)
        return kEINVAL;
    LinuxUtimeRequest req{};
    if (const i64 trc = ReadUtimensRequest(user_times, &req); trc != 0)
        return trc;
    if (user_path != 0)
    {
        // AT_EMPTY_PATH with "" names dirfd itself (or CWD when AT_FDCWD).
        if ((flags & kAtEmptyPath) != 0)
        {
            char first = 'x';
            if (!mm::CopyFromUser(&first, reinterpret_cast<const void*>(user_path), 1))
                return kEFAULT;
            if (first == '\0')
            {
                if (dirfd != kAtFdCwd)
                    return TouchFd(p, dirfd, req);
                if (!req.set_atime && !req.set_mtime)
                    return 0;
                if (!RequireFsWrite(p))
                    return kEACCES;
                core::LinuxCwdSnapshot cwd_snap{};
                const char* cwd_path = "/";
                if (core::ProcessSnapshotLinuxCwd(p, &cwd_snap) && cwd_snap.path[0] == '/')
                    cwd_path = cwd_snap.path;
                u8 sbuf[144];
                const i64 src = LinuxStatCanonicalPath(p, cwd_path, true, sbuf);
                if (src < 0)
                    return src;
                bool read_only = false;
                u32 duet_handle = 0;
                char duet_sub[256];
                if (ResolveDuetFsChmodTarget(p, cwd_path, sbuf, &duet_handle, duet_sub, &read_only) && read_only)
                    return kEROFS;
                if (ResolveModelessFatForMutation(p, cwd_path, sbuf, &read_only) && read_only)
                    return kEROFS;
                if (StatIsReadOnlyTier(sbuf))
                    return kEROFS;
                (void)LinuxFileTimesStoreRequest(p, cwd_path, req, LinuxNowFiletime(), LinuxStatGetTimes(sbuf));
                return 0;
            }
        }
        return TouchCanonicalAt(p, dirfd, user_path, (flags & kAtSymlinkNofollow) == 0, req);
    }
    // futimens(fd, times) is utimensat(fd, NULL, times, 0): Linux refuses any
    // flag without a path, and AT_FDCWD with no path is a bad address.
    if (dirfd == kAtFdCwd)
        return kEFAULT;
    if (flags != 0)
        return kEINVAL;
    return TouchFd(p, dirfd, req);
}

i64 DoMknodat(i64 dirfd, u64 user_path, u64 mode, u64 dev)
{
    (void)dev;
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    return MknodCanonicalAt(core::CurrentProcess(), dirfd, user_path, mode);
}

// utimes(path, struct timeval[2]).
i64 DoUtimes(u64 user_path, u64 user_times)
{
    return DoFutimesat(kAtFdCwd, user_path, user_times);
}

// fchmodat2(dirfd, path, mode, flags): AT_SYMLINK_NOFOLLOW (a symlink is
// EOPNOTSUPP) and AT_EMPTY_PATH (see DoFchownat's GAP); anything else EINVAL.
i64 DoFchmodat2(i64 dirfd, u64 user_path, u64 mode, u64 flags)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if ((flags & ~(kAtSymlinkNofollow | kAtEmptyPath)) != 0)
        return kEINVAL;
    return ChmodCanonicalAt(core::CurrentProcess(), dirfd, user_path, mode, (flags & kAtSymlinkNofollow) == 0);
}

} // namespace duetos::subsystems::linux::internal
