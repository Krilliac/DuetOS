/*
 * DuetOS -- Linux ABI: extended attributes (xattr).
 *
 * The twelve calls ({set,get,list,remove} x {path, l, f}) act on the file a
 * path or descriptor names, resolved like every other handler does: through
 * the caller's root, working directory and symlinks. The attributes live in
 * the file system, so they follow the file through a rename, end with it, and
 * no process sees more of them than its mounts show it.
 *
 * DuetFS stores them (one block per file, kXattrValueMax bytes per value).
 * GAP: every other backend answers EOPNOTSUPP, and lists nothing, like a
 * Linux file system without attributes -- revisit when one of them can store
 * them.
 *
 * Programs get the "user." names of regular files and directories. "trusted."
 * and "security." names need privileges no Linux process has here, and
 * "system." names (ACLs) are not implemented. The kernel enforces none of
 * them, but a disk may be read by a system that does.
 *
 * Context: task context; the DuetFS calls sleep. g_set_lock is held across
 * the check and the store of XATTR_CREATE / XATTR_REPLACE, outside the DuetFS
 * metadata lock.
 */

#include "subsystems/linux/syscall_internal.h"

#include "fs/duetfs.h"
#include "fs/fs_watch.h"
#include "fs/vfs.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

namespace duet = fs::duetfs;

// Errnos that aren't in syscall_internal.h.
constexpr i64 kE2BIG = -7;
constexpr i64 kENODATA = -61; // no attribute of that name

constexpr u64 kXattrCreate = 0x1;
constexpr u64 kXattrReplace = 0x2;
constexpr u64 kXattrSizeMax = 65536; // Linux XATTR_SIZE_MAX, over it E2BIG
constexpr u32 kXattrListMax = 4096;  // DuetFS keeps a file's attributes in one block
constexpr char kUserPrefix[] = "user.";

constinit sched::Mutex g_set_lock{};

enum class Access : u8
{
    Read,
    Write,
};

struct XattrName
{
    char text[duet::kXattrNameMax + 1];
    u32 len;
};

// A file on a DuetFS volume.
struct XattrTarget
{
    duet::Device dev;
    u32 handle;
    u32 node_id;
    u32 kind;
    bool stored; // false: the file exists on a backend without attributes
    bool read_only;
    char path[256]; // volume-relative
};

const u8* Bytes(const char* text)
{
    return reinterpret_cast<const u8*>(text);
}

usize PathSize(const XattrTarget& target)
{
    usize n = 0;
    while (target.path[n] != '\0')
        ++n;
    return n + 1;
}

bool StartsWith(const char* text, const char* prefix)
{
    for (; *prefix != '\0'; ++text, ++prefix)
    {
        if (*text != *prefix)
            return false;
    }
    return true;
}

bool HasCap(core::Process* p, Access access)
{
    const core::Cap cap = access == Access::Write ? core::kCapFsWrite : core::kCapFsRead;
    if (p != nullptr && core::ProcessHasCap(p, cap))
        return true;
    core::RecordSandboxDenial(cap);
    return false;
}

i64 StatusErrno(u32 status)
{
    switch (status)
    {
    case duet::kStatusOk:
        return 0;
    case duet::kStatusNotFound:
        return kENODATA;
    case duet::kStatusReadOnly:
        return kEROFS;
    case duet::kStatusNoSpaceData:
    case duet::kStatusNoSpaceExtents:
        return kENOSPC;
    default:
        return kEIO;
    }
}

// Copy in the attribute name. Only copy errors are answered here.
i64 CopyName(u64 user_name, XattrName* out)
{
    if (user_name == 0)
        return kEFAULT;
    const auto copy = mm::CopyUserCString(out->text, sizeof(out->text), reinterpret_cast<const void*>(user_name));
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kERANGE;
    if (!copy.ok())
        return kEFAULT;
    out->len = 0;
    while (out->text[out->len] != '\0')
        ++out->len;
    return out->len == 0 ? kERANGE : 0;
}

// May a program use this name? Asked after the file was found, so that errno
// still tells a missing file or descriptor from a missing attribute.
i64 NameVerdict(const XattrName& name, Access access)
{
    if (StartsWith(name.text, "trusted.") || StartsWith(name.text, "security."))
        return access == Access::Write ? kEPERM : kENODATA;
    if (!StartsWith(name.text, kUserPrefix))
        return kEOPNOTSUPP;
    return name.len == sizeof(kUserPrefix) - 1 ? kEINVAL : 0;
}

// Find the file at canonical path `canon` and its DuetFS volume. Only a node
// that stat agrees on is taken: /proc, /dev and descriptor links that lie
// under a DuetFS root are answered by stat itself and are not on the volume.
i64 ResolveCanonical(core::Process* p, const char* canon, XattrTarget* out)
{
    constexpr u64 kStatDevDuetFs = 5;
    u8 st[144];
    if (const i64 rc = LinuxStatCanonicalPath(p, canon, false, st); rc < 0)
        return rc;
    u64 st_dev = 0;
    u64 st_ino = 0;
    for (u32 i = 0; i < 8; ++i)
    {
        st_dev |= static_cast<u64>(st[i]) << (i * 8);
        st_ino |= static_cast<u64>(st[8 + i]) << (i * 8);
    }
    out->stored = false;
    fs::VfsBackendTarget mapped{};
    if (st_dev != kStatDevDuetFs || !fs::VfsMapPathForProcess(p, canon, 256, &mapped) ||
        mapped.backend != fs::VfsBackend::DuetFs)
        return 0;
    out->handle = mapped.handle;
    for (u32 i = 0; i < sizeof(out->path); ++i)
        out->path[i] = mapped.backend_path[i];
    out->dev = duet::DeviceForMountHandleForGeneration(mapped.handle, mapped.expected_block_generation);
    if (out->dev.read == nullptr)
        return kEIO;
    out->read_only = mapped.read_only || out->dev.read_only != 0;
    duet::LookupResult node{};
    const u32 status = duet::duetfs_lookup(&out->dev, Bytes(out->path), PathSize(*out), &node);
    if (status == duet::kStatusNotFound)
        return kENOENT;
    if (status != duet::kStatusOk)
        return kEIO;
    out->node_id = node.node_id;
    out->kind = node.kind;
    out->stored = node.node_id == st_ino;
    return 0;
}

i64 ResolvePath(core::Process* p, u64 user_path, bool follow, XattrTarget* out)
{
    char canon[256];
    if (const i64 rc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, follow); rc < 0)
        return rc;
    return ResolveCanonical(p, canon, out);
}

// Does the path the descriptor was opened by now lead to another disk in the
// same block handle? Handle, node id and node generation can all match that
// disk, so only the block generation tells.
bool DiskWasReplaced(core::Process* p, const core::Process::LinuxFd& file)
{
    fs::VfsBackendTarget mapped{};
    return fs::VfsMapPathForProcess(p, file.path, 256, &mapped) && mapped.backend == fs::VfsBackend::DuetFs &&
           mapped.handle == file.vfs_volume && mapped.expected_block_generation != file.vfs_block_gen;
}

// The file behind a descriptor. DuetFS takes attributes by path, so the path
// the file was opened by must still name the same incarnation of the node.
// GAP: EOPNOTSUPP for a file that was renamed or unlinked since the open, and
// for a directory descriptor; a rename or symlink swap between the check and
// the DuetFS call acts on the file the path names by then, as it does for the
// other path-based DuetFS calls -- revisit with by-node attribute calls there.
i64 ResolveFd(core::Process* p, u64 fd, XattrTarget* out)
{
    constexpr u64 kFdCap = sizeof(core::Process::linux_fds) / sizeof(core::Process::LinuxFd);
    if (fd >= kFdCap)
        return kEBADF;
    const u32 slot = static_cast<u32>(util::MaskedIndex(fd, kFdCap));
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, slot, 0, &acquired))
        return kEBADF;
    const core::Process::LinuxFd& file = acquired.snapshot;
    out->stored = false;
    i64 rc = 0;
    if (file.state == 2 && file.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        rc = ResolveCanonical(p, file.path, out);
        if (rc == kENOENT)
            rc = 0;
        // EIO, as read and write answer. Asked after the device was pinned: a
        // disk swapped in between is refused here or by the pinned device.
        if (rc == 0 && DiskWasReplaced(p, file))
            rc = kEIO;
        if (rc == 0 && out->stored)
            out->stored = out->handle == file.vfs_volume && out->node_id == file.first_cluster &&
                          duet::DuetFsNodeGeneration(out->handle, out->node_id) == file.vfs_generation;
    }
    core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

// May a program use "user." names on this file?
i64 CheckTarget(const XattrTarget& target, Access access)
{
    if (!target.stored)
        return kEOPNOTSUPP;
    if (target.kind != duet::kKindFile && target.kind != duet::kKindDir)
        return access == Access::Write ? kEPERM : kENODATA;
    if (access == Access::Read)
        return 0;
    if (target.read_only)
        return kEROFS;
    if (security::CanaryCheck(target.path, "setxattr") || security::PersistenceCheck(target.path, "setxattr"))
        return kEACCES;
    return 0;
}

// GAP: ctime keeps its value -- revisit when DuetFS stores file times.
void PublishChange(const XattrTarget& target)
{
    fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::DuetFs), target.handle}, target.path,
                               fs::FsWatchMask::kAttrib);
}

i64 StoreValue(const XattrTarget& target, const XattrName& name, const u8* value, u64 size, u64 flags)
{
    if (const i64 rc = CheckTarget(target, Access::Write); rc != 0)
        return rc;
    if (size > duet::kXattrValueMax)
        return kENOSPC;
    const usize path_size = PathSize(target);
    u32 status = duet::kStatusOk;
    sched::MutexLock(&g_set_lock);
    if (flags != 0)
    {
        u8 probe = 0;
        usize len = 0;
        status = duet::duetfs_xattr_get(&target.dev, Bytes(target.path), path_size, Bytes(name.text), name.len, &probe,
                                        0, &len);
        if (status == duet::kStatusOk && (flags & kXattrCreate) != 0)
        {
            sched::MutexUnlock(&g_set_lock);
            return kEEXIST;
        }
        if (status == duet::kStatusNotFound && (flags & kXattrReplace) == 0)
            status = duet::kStatusOk;
    }
    if (status != duet::kStatusOk)
    {
        sched::MutexUnlock(&g_set_lock);
        return StatusErrno(status);
    }
    status =
        duet::duetfs_xattr_set(&target.dev, Bytes(target.path), path_size, Bytes(name.text), name.len, value, size);
    sched::MutexUnlock(&g_set_lock);
    if (status == duet::kStatusNotFound)
        return kENOENT; // the file went away
    if (status == duet::kStatusOk)
        PublishChange(target);
    return StatusErrno(status);
}

template <typename Resolve> i64 SetXattr(u64 user_name, u64 user_value, u64 size, u64 flags, Resolve resolve)
{
    core::Process* p = core::CurrentProcess();
    if (!HasCap(p, Access::Write))
        return kEACCES;
    if ((flags & ~(kXattrCreate | kXattrReplace)) != 0)
        return kEINVAL;
    XattrName name;
    const i64 name_rc = CopyName(user_name, &name);
    if (name_rc != 0)
        return name_rc;
    if (size > kXattrSizeMax)
        return kE2BIG;
    // A value DuetFS cannot hold is refused by StoreValue; do not copy it in.
    const u64 staged_size = size > duet::kXattrValueMax ? 0 : size;
    u8* staged = static_cast<u8*>(mm::KMalloc(duet::kXattrValueMax));
    if (staged == nullptr)
        return kENOMEM;
    i64 rc = 0;
    if (staged_size != 0 && !mm::CopyFromUser(staged, reinterpret_cast<const void*>(user_value), staged_size))
        rc = kEFAULT;
    XattrTarget target{};
    if (rc == 0)
        rc = resolve(p, &target);
    if (rc == 0)
        rc = NameVerdict(name, Access::Write);
    if (rc == 0)
        rc = StoreValue(target, name, staged, size, flags);
    mm::KFree(staged);
    return rc;
}

template <typename Resolve> i64 GetXattr(u64 user_name, u64 user_value, u64 size, Resolve resolve)
{
    core::Process* p = core::CurrentProcess();
    if (!HasCap(p, Access::Read))
        return kEACCES;
    XattrName name;
    const i64 name_rc = CopyName(user_name, &name);
    if (name_rc != 0)
        return name_rc;
    XattrTarget target{};
    if (const i64 rc = resolve(p, &target); rc != 0)
        return rc;
    if (const i64 rc = NameVerdict(name, Access::Read); rc != 0)
        return rc;
    if (const i64 rc = CheckTarget(target, Access::Read); rc != 0)
        return rc;
    u8* staged = static_cast<u8*>(mm::KMalloc(duet::kXattrValueMax));
    if (staged == nullptr)
        return kENOMEM;
    usize len = 0;
    i64 rc = StatusErrno(duet::duetfs_xattr_get(&target.dev, Bytes(target.path), PathSize(target), Bytes(name.text),
                                                name.len, staged, duet::kXattrValueMax, &len));
    if (rc == 0 && len > duet::kXattrValueMax)
        rc = kEIO;
    if (rc == 0 && size != 0)
    {
        if (size < len)
            rc = kERANGE;
        else if (len != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_value), staged, len))
            rc = kEFAULT;
    }
    mm::KFree(staged);
    return rc != 0 ? rc : static_cast<i64>(len);
}

// Keep the "user." names of the `len` bytes of NUL-separated names in `list`.
u64 KeepUserNames(char* list, usize len)
{
    u64 kept = 0;
    usize at = 0;
    while (at < len)
    {
        usize end = at;
        while (end < len && list[end] != '\0')
            ++end;
        if (end == len) // no terminator: not a list DuetFS writes
            break;
        const bool keep = StartsWith(&list[at], kUserPrefix);
        for (; at <= end; ++at)
        {
            if (keep)
                list[kept++] = list[at];
        }
    }
    return kept;
}

template <typename Resolve> i64 ListXattr(u64 user_list, u64 size, Resolve resolve)
{
    core::Process* p = core::CurrentProcess();
    if (!HasCap(p, Access::Read))
        return kEACCES;
    XattrTarget target{};
    if (const i64 rc = resolve(p, &target); rc != 0)
        return rc;
    if (!target.stored)
        return 0;
    char* list = static_cast<char*>(mm::KMalloc(kXattrListMax));
    if (list == nullptr)
        return kENOMEM;
    usize len = 0;
    i64 rc = StatusErrno(duet::duetfs_xattr_list(&target.dev, Bytes(target.path), PathSize(target),
                                                 reinterpret_cast<u8*>(list), kXattrListMax, &len));
    if (rc == kENODATA)
        rc = kENOENT; // the file went away
    if (rc == 0 && len > kXattrListMax)
        rc = kEIO;
    u64 total = 0;
    if (rc == 0)
    {
        total = KeepUserNames(list, len);
        if (size != 0 && size < total)
            rc = kERANGE;
        else if (size != 0 && total != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_list), list, total))
            rc = kEFAULT;
    }
    mm::KFree(list);
    return rc != 0 ? rc : static_cast<i64>(total);
}

template <typename Resolve> i64 RemoveXattr(u64 user_name, Resolve resolve)
{
    core::Process* p = core::CurrentProcess();
    if (!HasCap(p, Access::Write))
        return kEACCES;
    XattrName name;
    const i64 name_rc = CopyName(user_name, &name);
    if (name_rc != 0)
        return name_rc;
    XattrTarget target{};
    if (const i64 rc = resolve(p, &target); rc != 0)
        return rc;
    if (const i64 rc = NameVerdict(name, Access::Write); rc != 0)
        return rc;
    if (const i64 rc = CheckTarget(target, Access::Write); rc != 0)
        return rc;
    sched::MutexLock(&g_set_lock);
    const u32 status =
        duet::duetfs_xattr_remove(&target.dev, Bytes(target.path), PathSize(target), Bytes(name.text), name.len);
    sched::MutexUnlock(&g_set_lock);
    if (status == duet::kStatusOk)
        PublishChange(target);
    return StatusErrno(status);
}

// How each form of a call names its file.
auto ByPath(u64 path)
{
    return [path](core::Process* p, XattrTarget* out) { return ResolvePath(p, path, true, out); };
}
auto ByLink(u64 path)
{
    return [path](core::Process* p, XattrTarget* out) { return ResolvePath(p, path, false, out); };
}
auto ByFd(u64 fd)
{
    return [fd](core::Process* p, XattrTarget* out) { return ResolveFd(p, fd, out); };
}

} // namespace

i64 DoSetxattr(u64 path, u64 name, u64 value, u64 size, u64 flags)
{
    return SetXattr(name, value, size, flags, ByPath(path));
}
i64 DoLsetxattr(u64 path, u64 name, u64 value, u64 size, u64 flags)
{
    return SetXattr(name, value, size, flags, ByLink(path));
}
i64 DoFsetxattr(u64 fd, u64 name, u64 value, u64 size, u64 flags)
{
    return SetXattr(name, value, size, flags, ByFd(fd));
}

i64 DoGetxattr(u64 path, u64 name, u64 value, u64 size)
{
    return GetXattr(name, value, size, ByPath(path));
}
i64 DoLgetxattr(u64 path, u64 name, u64 value, u64 size)
{
    return GetXattr(name, value, size, ByLink(path));
}
i64 DoFgetxattr(u64 fd, u64 name, u64 value, u64 size)
{
    return GetXattr(name, value, size, ByFd(fd));
}

i64 DoListxattr(u64 path, u64 list, u64 size)
{
    return ListXattr(list, size, ByPath(path));
}
i64 DoLlistxattr(u64 path, u64 list, u64 size)
{
    return ListXattr(list, size, ByLink(path));
}
i64 DoFlistxattr(u64 fd, u64 list, u64 size)
{
    return ListXattr(list, size, ByFd(fd));
}

i64 DoRemovexattr(u64 path, u64 name)
{
    return RemoveXattr(name, ByPath(path));
}
i64 DoLremovexattr(u64 path, u64 name)
{
    return RemoveXattr(name, ByLink(path));
}
i64 DoFremovexattr(u64 fd, u64 name)
{
    return RemoveXattr(name, ByFd(fd));
}

} // namespace duetos::subsystems::linux::internal
