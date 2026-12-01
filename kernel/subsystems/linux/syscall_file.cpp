/*
 * DuetOS — Linux ABI: file-table handlers.
 *
 * Sibling TU of syscall.cpp. Houses open / close / stat / fstat
 * / lstat / access / openat / newfstatat.
 *
 * v0 backs every open file by an entry in core::Process::linux_fds
 * (16-slot table). open snapshots the FAT32 directory entry into
 * the slot at first use; close clears the slot. stat / fstat /
 * lstat fill a 144-byte Linux struct stat from the entry; lstat
 * aliases stat (no symlinks). openat / newfstatat enforce the
 * AT_FDCWD-only restriction via AtFdCwdOnly — per-fd directory
 * state is a future slice.
 *
 * Read / write / lseek / pread / pwrite / readv / writev /
 * fsync / ioctl live in their own io slice; this file is purely
 * the slot-table + metadata surface.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"

#include "diag/fix_journal.h"
#include "ipc/kfile.h"
#include "proc/process.h"
#include "fs/dir_snapshot.h"
#include "fs/fat32.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "mm/paging.h"
#include "security/canary.h"
#include "util/nospec.h"
#include "log/klog.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u32 LinuxOpenStatusFlags(u64 flags)
{
    // F_GETFL-visible access/status bits. Creation, path-resolution, and
    // descriptor-only flags (notably O_CLOEXEC) never enter the shared OFD.
    constexpr u64 kStatusMask = 0x3 /* O_ACCMODE */ | 0x400 /* O_APPEND */ | 0x800 /* O_NONBLOCK */ |
                                0x1000 /* O_DSYNC */ | 0x2000 /* O_ASYNC */ | 0x4000 /* O_DIRECT */ |
                                0x8000 /* O_LARGEFILE */ | 0x40000 /* O_NOATIME */ | 0x100000 /* __O_SYNC */ |
                                0x200000; /* O_PATH */
    // Unreachable for FAT32 unless explicitly mounted in caller's root, and
    // callers MUST hold kCapFsRead before probing/opening files (mirrors
    // native SYS_FILE_OPEN / SYS_FILE_STAT / SYS_FILE_EXISTS).
    return static_cast<u32>(flags & kStatusMask);
}

static inline bool RequireFsRead(core::Process* p)
{
    if (p == nullptr || !core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return false;
    }
    return true;
}

static inline bool LinuxFat32MountVisible(const core::Process* p)
{
    return p != nullptr && fs::VfsMountVisibleFromRoot(p->root, "/disk/0");
}

// Owner-aware release callback for dirfd KFiles. Fires from
// `KFileDestroy` when the last reference (close / process exit /
// inherited-then-closed) drops; frees the directory-snapshot slot on
// the owning process via `fs::DirSnapshotClose`. Owner is pinned at
// attach time and dirfd never crosses processes (pidfd_splice refuses
// state 11; fork closes the child's dirfd slots immediately) so the
// owner pointer is always valid.
void DirfdReleaseOwnerAware(::duetos::core::Process* owner, u32 pool_index)
{
    ::duetos::fs::DirSnapshotClose(owner, pool_index);
}

// Fill a Linux struct stat from the given FAT32 directory entry.
// Layout matches uapi/asm-generic/stat.h for x86_64 (144 bytes).
// Times are zeroed — no RTC integration yet.
void FillStatFromEntry(const fs::fat32::DirEntry& e, u8* out_144)
{
    for (u64 i = 0; i < 144; ++i)
        out_144[i] = 0;
    auto put_u64 = [&](u64 off, u64 v)
    {
        for (u64 i = 0; i < 8; ++i)
            out_144[off + i] = static_cast<u8>(v >> (i * 8));
    };
    auto put_u32 = [&](u64 off, u32 v)
    {
        for (u64 i = 0; i < 4; ++i)
            out_144[off + i] = static_cast<u8>(v >> (i * 8));
    };
    // st_dev = 0 (no device namespace yet).
    put_u64(0, 0);
    // st_ino = first_cluster — stable identity per on-disk entry.
    put_u64(8, e.first_cluster);
    // st_nlink = 1 for files, 1 for dirs (no hard links).
    put_u64(16, 1);
    // st_mode: dir or regular file, default permissions rw-r--r-- / rwxr-xr-x.
    const u32 mode = (e.attributes & 0x10) ? 0x41EDu  /* S_IFDIR | 0755 */
                                           : 0x81A4u; /* S_IFREG | 0644 */
    put_u32(24, mode);
    // st_uid/gid/rdev = 0.
    // st_size at offset 48.
    put_u64(48, e.size_bytes);
    // st_blksize at offset 56.
    put_u64(56, 4096);
    // st_blocks (in 512-byte units) at offset 64.
    put_u64(64, (u64(e.size_bytes) + 511) / 512);
    // times: all zero — RTC integration follows.
}

} // namespace

// Linux: open(path, flags, mode). v0 scope:
//   - Read-only. Any write/create/truncate flag bits in `flags`
//     are silently ignored; the FAT32 entry has to exist already.
//   - Only FAT32 volume 0. Path may be absolute ("/HELLO.TXT"),
//     mount-prefixed ("/fat/HELLO.TXT"), or bare ("HELLO.TXT").
// Returns the new fd on success, -errno otherwise.
//
// GAP: mount-aware routing through `fs::routing::OpenForProcess`
// — the routing facade currently returns a Win32 handle that
// doesn't fit the Linux fd shape. Migration is a bigger slice
// (introduce a Linux-side routing helper that shares the mount
// table walk with file_route but returns a Linux fd state).
i64 DoOpen(u64 user_path, u64 flags, u64 mode)
{
    (void)mode;
    FIX_NOTE_GAP("subsystems/linux/syscall_file.cpp:DoOpen", "Linux fd via fs::routing mount-aware open");
    KLOG_ONCE_WARN("subsystems/linux", "fix-journal hot: Linux fd via fs::routing mount-aware op");
    // Linux open flags we care about for the FAT32-backed v0 path.
    // kSysOpen and kSysOpenat both come through here, so the same
    // bits mean the same thing.
    constexpr u64 kO_CREAT = 0x40;
    constexpr u64 kO_EXCL = 0x80;
    constexpr u64 kO_CLOEXEC = 0x80000;
    char path[64];
    const auto copy = mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
    {
        return kEFAULT;
    }
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
    {
        return kENAMETOOLONG;
    }
    if (HasDotDotSegment(path))
    {
        return kEACCES;
    }

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
    {
        return kEIO;
    }
    if (!RequireFsRead(p))
    {
        return kEACCES;
    }
    if (!LinuxFat32MountVisible(p))
    {
        return kENOENT;
    }
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
    {
        return kENOENT;
    }
    fs::fat32::DirEntry entry;
    const char* leaf = StripFatPrefix(path);
    bool exists = fs::fat32::Fat32LookupPath(v, leaf, &entry);
    bool pending_create = false;
    if (!exists)
    {
        if ((flags & kO_CREAT) == 0)
        {
            return kENOENT;
        }
        // Subsystem isolation: O_CREAT mutates the filesystem, so
        // it requires kCapFsWrite — the same gate the native ABI's
        // SYS_FILE_CREATE enforces up front. A cap-less Linux ELF
        // does not get to advance the create (consume an fd slot,
        // run the persistence side-effect path, mark pending-create)
        // by entering through its ABI front-end. Previously this was
        // only enforced later in DoWrite, letting a cap-less guest
        // get further than a native process would. See
        // wiki/kernel/Subsystem-Isolation.md.
        if (!core::ProcessHasCap(p, core::kCapFsWrite))
        {
            // RecordSandboxDenial is the structured denial channel
            // (same one native SYS_FILE_CREATE and Linux write() use);
            // this TU has no klog facility and the recorder is the
            // signal a triage path consults — no extra log line.
            core::RecordSandboxDenial(core::kCapFsWrite);
            return kEACCES;
        }
        // Canary wall: O_CREAT means "create this path". Same
        // policy as Win32 SYS_FILE_CREATE — refuse if the path
        // is a canary or has a suspicious extension.
        if (::duetos::security::CanaryCheck(leaf, "open-O_CREAT"))
            return kEACCES;
        // Persistence-drop detector. Advisory by default; the
        // counter bumps even when the writer is allowed through.
        if (::duetos::security::PersistenceCheck(leaf, "open-O_CREAT"))
            return kEACCES;
        // O_CREAT path: don't physically create the file yet —
        // FAT32's AppendInDir explicitly refuses to grow zero-byte
        // files (first_cluster<2 guards in fat32_write.cpp), so a
        // 0-byte create followed by a write would fail with -EIO.
        // Mark the fd as pending-create; DoWrite then routes the
        // FIRST extending write through Fat32CreateAtPath, which
        // allocates clusters as part of the create. kCapFsWrite was
        // verified above (mirrors native SYS_FILE_CREATE); DoWrite
        // re-checks it as defence in depth on the actual mutation.
        pending_create = true;
        // Synthesise a dir-entry shape so the fd-bind code below
        // sees zero size + zero first_cluster.
        for (u64 i = 0; i < sizeof(entry.name); ++i)
            entry.name[i] = 0;
        entry.attributes = 0;
        entry.first_cluster = 0;
        entry.size_bytes = 0;
    }
    else if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
    {
        // O_CREAT|O_EXCL on an existing file is an error.
        return -17 /*-EEXIST*/;
    }
    // O_TRUNC on an existing regular file is a sub-GAP — Fat32 has
    // a TruncateAtPath but it can't shrink past first_cluster<2
    // either. Real callers rarely combine O_TRUNC with non-empty
    // existing files in synxtest/synfs scope; revisit when one does.
    // (`p` was resolved above for the O_CREAT cap gate.)
    if (entry.attributes & 0x10)
    {
        // Directory open — allocate a kernel directory snapshot and bind
        // a Linux fd (state 11). The path passed to `DirSnapshotOpen`
        // must include the "/disk/0/" prefix that routes to FAT32;
        // DoOpen has already stripped that prefix off `leaf`, so
        // re-construct.
        char dir_path[80];
        for (u32 i = 0; i < sizeof(dir_path); ++i)
            dir_path[i] = 0;
        constexpr char dprefix[] = "/disk/0/";
        u32 di = 0;
        while (di < sizeof(dprefix) - 1 && dprefix[di] != '\0')
        {
            dir_path[di] = dprefix[di];
            ++di;
        }
        // Skip leading '/' on `leaf` to avoid doubling.
        const char* lc = leaf;
        if (lc[0] == '/')
            ++lc;
        u32 li = 0;
        while (lc[li] != '\0' && di + 1 < sizeof(dir_path))
        {
            dir_path[di] = lc[li];
            ++di;
            ++li;
        }
        dir_path[di] = '\0';
        const i32 dslot_res = ::duetos::fs::DirSnapshotOpen(p, dir_path);
        if (dslot_res < 0)
            return kENOMEM;
        const u32 dslot = static_cast<u32>(dslot_res);
        auto kfile_result = ::duetos::ipc::KFileCreateWithOwner(::duetos::ipc::KFileKind::DirSnapshot, dslot,
                                                                &DirfdReleaseOwnerAware, p, nullptr, 0);
        if (!kfile_result.has_value())
        {
            ::duetos::fs::DirSnapshotClose(p, dslot);
            return kENOMEM;
        }

        core::Process::LinuxFd payload{};
        payload.state = 11;
        payload.first_cluster = dslot;
        core::LinuxFdPrepared prepared{};
        // Attach a KFile sidecar so close / fork-then-close /
        // process-exit all route through the unified handle table.
        // The owner-aware release fires `SysDirClose(p, ...)` once
        // per dirfd lifetime — same shape as the legacy DoClose
        // arm, but driven by KObject refcounting instead of an
        // open-coded per-state branch.
        if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, LinuxOpenStatusFlags(flags)))
        {
            // Prepare leaves ownership with the caller on failure. Dropping
            // the KFile runs the owner-aware dir-snapshot cleanup exactly once.
            ::duetos::ipc::KObjectRelease(&kfile_result.value()->base);
            return kENFILE;
        }
        const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kO_CLOEXEC) != 0);
        if (fd < 0)
        {
            core::LinuxFdPreparedRelease(&prepared);
            return kEMFILE;
        }
        return static_cast<i64>(fd);
    }
    // Stamp the canary flag at open time — same wall the Win32
    // SYS_FILE_OPEN path uses (see file_route.cpp). Pending-
    // create paths already failed the CanaryCheck above (the
    // O_CREAT branch ran the matcher before falling here), so
    // those handles are by-construction not canaries; existing
    // files we just check.
    const bool open_canary = !pending_create && ::duetos::security::CanaryMatchesPath(leaf);
    core::Process::LinuxFd payload{};
    payload.state = 2;
    u8 fd_flags = pending_create ? core::Process::kLinuxFdFlagPendingCreate : 0;
    if (open_canary)
        fd_flags |= core::Process::kLinuxFdFlagCanary;
    payload.flags = fd_flags;
    payload.first_cluster = entry.first_cluster;
    payload.size = entry.size_bytes;
    // Remember the (stripped) volume-relative path so
    // sys_write can call Fat32AppendAtPath on extend.
    u32 pi = 0;
    while (leaf[pi] != 0 && pi + 1 < sizeof(payload.path))
    {
        payload.path[pi] = leaf[pi];
        ++pi;
    }
    payload.path[pi] = 0;

    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, LinuxOpenStatusFlags(flags)))
        return kENFILE;
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kO_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    return static_cast<i64>(fd);
}

// Linux: close(fd). Marks the slot unused. No destructor work
// for FAT32-backed regular files (snapshotted at open). Fo
// pool-backed kinds the per-pool release is driven by the
// slot's retained KFile receipt: `LinuxFdUnbind` detaches table
// ownership, then `LinuxFdDetachedRelease` fires `KFileDestroy`
// and its per-pool callback after all table locks are gone.
//
// Every state-kind that owns a per-pool ref (3..10, 11, 12..15)
// is now on the KFile path — there are no legacy explicit
// `*Release` arms left in this handler.
i64 DoClose(u64 fd)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
    {
        return kEBADF;
    }
    // Spectre v1 nospec — see DoWrite for the rationale.
    fd = util::MaskedIndex(fd, 16);
    // Reserved-tty slots (state 1) on fd 0/1/2 stay pinned and refuse close.
    // Redirected stdio slots (state != 1, e.g. dup2 or spawn-attached pipes)
    // close normally so closing a redirected write end delivers EOF.
    if (fd < 3)
    {
        core::LinuxFdAcquired acquired{};
        if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
            return kEBADF;
        if (acquired.snapshot.state == 1)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        core::LinuxFdDetached detached{};
        const bool unbound = core::LinuxFdUnbindAcquired(p, static_cast<u32>(fd), &acquired, &detached);
        core::LinuxFdAcquiredRelease(&acquired);
        if (!unbound)
            return kEBADF;
        core::LinuxFdDetachedRelease(&detached);
        return 0;
    }

    // Centralised teardown returns ownership explicitly so pool
    // callbacks cannot run beneath the fd-table lock.
    core::LinuxFdDetached detached{};
    if (!core::LinuxFdUnbind(p, static_cast<u32>(fd), &detached))
        return kEBADF;
    core::LinuxFdDetachedRelease(&detached);
    return 0;
}

// Linux: stat(path, buf) / lstat(path, buf).
// Looks up the path in FAT32 volume 0, fills a struct stat, copies
// it to user. Treats symlinks as regular files (we have none).
i64 DoStat(u64 user_path, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (!RequireFsRead(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char path[64];
    const auto copy = mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (HasDotDotSegment(path))
        return kEACCES;

    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    fs::fat32::DirEntry entry;
    if (!fs::fat32::Fat32LookupPath(v, StripFatPrefix(path), &entry))
        return kENOENT;

    u8 sbuf[144];
    FillStatFromEntry(entry, sbuf);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf)))
        return kEFAULT;
    return 0;
}

// Linux: fstat(fd, buf). Synthesises a DirEntry from the fd's
// cached state; doesn't re-read the directory.
i64 DoFstat(u64 fd, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see DoWrite for the rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    const auto state = acquired.snapshot.state;
    fs::fat32::DirEntry entry;
    for (u64 i = 0; i < sizeof(entry.name); ++i)
        entry.name[i] = 0;
    if (state == 1)
    {
        // tty — character-device-ish. Mode S_IFCHR | 0600 = 020600 = 0x2180.
        u8 sbuf[144];
        for (u64 i = 0; i < sizeof(sbuf); ++i)
            sbuf[i] = 0;
        // st_mode at 24:
        sbuf[24] = 0x80;
        sbuf[25] = 0x21;
        // st_nlink=1 at 16:
        sbuf[16] = 1;
        const bool copied = mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf));
        core::LinuxFdAcquiredRelease(&acquired);
        if (!copied)
            return kEFAULT;
        return 0;
    }
    if (state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    entry.attributes = 0;
    entry.first_cluster = acquired.snapshot.first_cluster;
    entry.size_bytes = acquired.snapshot.size;
    u8 sbuf[144];
    FillStatFromEntry(entry, sbuf);
    const bool copied = mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf));
    core::LinuxFdAcquiredRelease(&acquired);
    if (!copied)
        return kEFAULT;
    return 0;
}

// lstat is identical to stat in v0 — there are no symlinks.
i64 DoLstat(u64 user_path, u64 user_buf)
{
    return DoStat(user_path, user_buf);
}

// Linux: access(path, mode). v0 implements as a presence probe —
// if FAT32LookupPath finds the entry, return 0 (success); else
// -ENOENT. The `mode` bits (R_OK, W_OK, X_OK, F_OK) are ignored:
// everything in FAT32 is effectively rwx from the Linux task's
// perspective.
i64 DoAccess(u64 user_path, u64 mode)
{
    (void)mode;
    core::Process* p = core::CurrentProcess();
    if (!RequireFsRead(p))
        return kEACCES;
    if (!LinuxFat32MountVisible(p))
        return kENOENT;
    char path[64];
    const auto copy = mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (HasDotDotSegment(path))
        return kEACCES;
    const auto* v = fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return kENOENT;
    fs::fat32::DirEntry entry;
    return fs::fat32::Fat32LookupPath(v, StripFatPrefix(path), &entry) ? 0 : kENOENT;
}

// Linux: openat(dirfd, pathname, flags, mode). Modern glibc's
// `open()` is usually `openat(AT_FDCWD, ...)` under the hood —
// this handler is what real compiled-C binaries actually hit.
// v0 only honours AT_FDCWD; any other dirfd is -EBADF until
// per-fd directory state lands (same limitation fchdir has).
i64 DoOpenat(i64 dirfd, u64 user_path, u64 flags, u64 mode)
{
    if (dirfd != kAtFdCwd)
        return kEBADF;
    return DoOpen(user_path, flags, mode);
}

// Linux: newfstatat(dirfd, pathname, statbuf, flags).
// Shape: if AT_EMPTY_PATH (0x1000) is set + dirfd is a valid fd,
// stat the fd (≡ fstat). Else resolve `pathname` relative to
// dirfd (we only accept AT_FDCWD for now). No-follow-symlink
// flag (0x100) is accepted + ignored — we have no symlinks.
i64 DoNewFstatat(i64 dirfd, u64 user_path, u64 user_buf, u64 flags)
{
    constexpr u64 kAtEmptyPath = 0x1000;
    if ((flags & kAtEmptyPath) != 0)
    {
        if (dirfd < 0)
            return kEBADF;
        return DoFstat(static_cast<u64>(dirfd), user_buf);
    }
    if (dirfd != kAtFdCwd)
        return kEBADF;
    return DoStat(user_path, user_buf);
}

// =============================================================
// creat + openat2 — re-shapes of open/openat for legacy and
// extended-flags callers.
// =============================================================

// creat(path, mode) — equivalent to open(path,
// O_CREAT|O_WRONLY|O_TRUNC, mode). Linux's libc stopped using
// this ages ago but ld.so and a couple of legacy build tools
// still reach for it on bootstrap.
i64 DoCreat(u64 user_path, u64 mode)
{
    constexpr u64 kOCreat = 0x40;
    constexpr u64 kOWrOnly = 0x1;
    constexpr u64 kOTrunc = 0x200;
    return DoOpen(user_path, kOCreat | kOWrOnly | kOTrunc, mode);
}

// openat2(dirfd, path, how_struct, how_size) — extended openat
// where the open arguments are bundled in a `struct open_how`
// (flags, mode, resolve). v0 reads the first two fields and
// passes them to DoOpenat; resolve flags (RESOLVE_NO_SYMLINKS,
// RESOLVE_BENEATH, ...) are advisory and quietly ignored.
i64 DoOpenat2(i64 dirfd, u64 user_path, u64 user_how, u64 how_size)
{
    if (how_size < 24)
        return kEINVAL;
    struct OpenHow
    {
        u64 flags;
        u64 mode;
        u64 resolve;
    } how = {};
    const u64 to_copy = how_size < sizeof(how) ? how_size : sizeof(how);
    if (!mm::CopyFromUser(&how, reinterpret_cast<const void*>(user_how), to_copy))
        return kEFAULT;
    return DoOpenat(dirfd, user_path, how.flags, how.mode);
}

} // namespace duetos::subsystems::linux::internal
