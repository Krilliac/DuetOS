#pragma once

/*
 * DuetOS -- Linux ABI: when may a path fall back to FAT32 volume 0?
 *
 * Linux programs see the system disk at "/" ("/HELLO.TXT", "/fat/...",
 * "/lib64/...") although no mount entry says so: a path no other backend
 * claims is looked up on FAT32 volume 0. That fallback is only for paths
 * outside every mount. A path under a mount belongs to that mount, also when
 * its backend has no arm for the call or its backing went away (stick pulled,
 * volume replaced); falling through would change a hidden or made-up file on
 * the system disk and report success. fs::routing has the same rule for Win32.
 *
 * Context: process context, no lock held. The mount table is read as value
 * copies, so a concurrent mount or unmount only decides which answer is given.
 */

#include "fs/mount.h"
#include "fs/vfs.h"
#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"

namespace duetos::subsystems::linux::internal
{

/// True when `p` sees the system disk at "/": no root of its own, no pivoted
/// global root, and /disk/0 visible.
inline bool LinuxFat32MountVisible(const core::Process* p)
{
    return p != nullptr && !core::ProcessHasCustomVfsRoot(p) && !fs::VfsHasGlobalRootOverride() &&
           fs::VfsMountVisibleFromRoot(p->root, "/disk/0");
}

/// For a canonical path that no backend arm took: 0 when it may be looked up on
/// FAT32 volume 0, else the errno. ENOENT when `p` does not see that volume; EIO
/// when a mount covers the path (its backing could not be mapped, or the arms
/// above would have taken it).
// GAP: mount points match byte for byte, FAT32 names in any case: /DOCS/a under
// a mount at /docs still reaches the hidden docs/a on volume 0 -- revisit with a
// case-folded match of the visible mount points here.
inline i64 LinuxFat32FallbackError(const core::Process* p, const char* canon)
{
    if (canon == nullptr || !LinuxFat32MountVisible(p))
        return kENOENT;
    fs::MountEntry covering{};
    const char* sub = nullptr;
    return fs::VfsMountResolveVisibleCopy(p->root, canon, 256, &covering, &sub) ? kEIO : 0;
}

/// True when both canonical paths lie on the same mount, or both outside every
/// mount. A process with its own root lives on one backend, so always true.
inline bool LinuxPathsOnSameMount(const core::Process* p, const char* a, const char* b)
{
    if (p == nullptr || core::ProcessHasCustomVfsRoot(p))
        return true;
    fs::MountEntry ma{};
    fs::MountEntry mb{};
    const char* sub = nullptr;
    const bool has_a = fs::VfsMountResolveVisibleCopy(p->root, a, 256, &ma, &sub);
    const bool has_b = fs::VfsMountResolveVisibleCopy(p->root, b, 256, &mb, &sub);
    return has_a == has_b && (!has_a || ma.mount_seq == mb.mount_seq);
}

/// errno of a call that would change `mapped`, a backend the Linux ABI cannot
/// write: EROFS on a read-only mount or a read-only tier (ext4, NTFS, exFAT),
/// EOPNOTSUPP on a writable network share. 0 for every other backend.
// GAP: writes to a network share are refused although the share allows them --
// revisit when Linux fds and the path mutators get an SMB2 / NFS arm.
inline i64 LinuxUnroutedMutationError(const fs::VfsBackendTarget& mapped)
{
    switch (mapped.backend)
    {
    case fs::VfsBackend::Exfat:
    case fs::VfsBackend::Ext4:
    case fs::VfsBackend::Ntfs:
        return kEROFS;
    case fs::VfsBackend::Smb2:
    case fs::VfsBackend::Nfs3:
        return mapped.read_only ? kEROFS : kEOPNOTSUPP;
    default:
        return 0;
    }
}

} // namespace duetos::subsystems::linux::internal
