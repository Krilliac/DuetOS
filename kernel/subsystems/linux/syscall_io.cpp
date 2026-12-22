/*
 * DuetOS — Linux ABI: I/O handlers.
 *
 * Sibling TU of syscall.cpp. Houses read / write / lseek / ioctl
 * / fsync / fdatasync / pread64 / pwrite64 / readv / writev.
 *
 * fd 0 (stdin) reads return 0 (EOF). fd 1 / 2 (stdout / stderr)
 * writes go to COM1; reads return -EBADF. fd >= 3 are FAT32
 * file handles tracked in core::Process::linux_fds.
 *
 * write supports both in-bounds (Fat32WriteInPlace) and extending
 * (Fat32AppendAtSlot) regions; off > size returns -EINVAL (FAT32
 * has no sparse-file support yet).
 *
 * read scratches the entire file (4 KiB cap), then slices from
 * the per-fd offset. A streaming offset-aware read helper in the
 * FAT32 driver is the next iteration.
 *
 * ioctl handles three TTY commands: TCGETS (returns a sane
 * termios so isatty passes), TCSETS / TCSETSW / TCSETSF (accept
 * + ignore), TIOCGWINSZ (fake 80×24).
 */

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/linux_append_section.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_file_locks.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_tty_gate.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/mount.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "sync/lockdep.h"
#include "time/timekeeper.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

// linux_append_section.h: serialises every Linux append-mode write (B19).
constinit sched::Mutex g_linux_append_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

namespace
{

// Per-process Linux fd cap on a single write/read. A real kernel
// wouldn't impose this but musl's newline-buffered stdout rarely
// issues writes over a few KiB. Cap matches the native int-0x80
// write path so behaviour stays predictable across ABIs.
constexpr u64 kLinuxIoMax = 4096;

// LinuxFd::vfs_subkind of /dev/tty under kLinuxFdBackingVirtualDev (the
// subkind table lives in syscall_file.cpp, which opens /dev/*).
constexpr u8 kDevTty = 5;

constexpr u32 kOAccmode = 0x3;
constexpr u32 kOWronly = 0x1;
constexpr u32 kOAppend = 0x400;
constexpr u32 kONonblock = 0x800;

bool SnapshotAcquiredNonblocking(const core::LinuxFdAcquired& acquired, bool* nonblocking_out)
{
    if (nonblocking_out == nullptr)
        return false;
    *nonblocking_out = false;
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
        return false;
    u32 status_flags = 0;
    const bool valid = core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags);
    core::LinuxFdIoGuardExit(&guard);
    if (!valid)
        return false;
    *nonblocking_out = (status_flags & kONonblock) != 0;
    return true;
}

i64 FinishRegularIo(core::LinuxFdIoGuard* guard, core::LinuxFdAcquired* acquired, i64 result)
{
    core::LinuxFdIoGuardExit(guard);
    core::LinuxFdAcquiredRelease(acquired);
    return result;
}

i64 FinishRegularWrite(core::Process* process, core::LinuxFdIoGuard* guard, core::LinuxFdAcquired* acquired,
                       u64 written, i64 result)
{
    // IN_MODIFY: copy the fd identity out before the reference is dropped, publish
    // after the guard and reference are released (sinks take their own locks).
    core::Process::LinuxFd modified{};
    if (written != 0)
        modified = acquired->snapshot;
    core::LinuxFdIoGuardExit(guard);
    core::LinuxFdAcquiredRelease(acquired);
    if (written != 0)
    {
        core::RecordFsWrite(process, written);
        // mtime and ctime = now for a file with a canonical Linux timestamp
        // path (including FAT32 and custom-root RamVol fds via times_path;
        // virtual /dev, /proc, devpts and cgroup fds have no stored times).
        if (const char* tpath = LinuxFdTimesPath(modified);
            tpath != nullptr && modified.vfs_backing != core::Process::kLinuxFdBackingVirtualDev &&
            modified.vfs_backing != core::Process::kLinuxFdBackingVirtualProc &&
            modified.vfs_backing != core::Process::kLinuxFdBackingDevPts &&
            modified.vfs_backing != core::Process::kLinuxFdBackingCgroup)
            LinuxFileTimesNoteWrite(process, tpath, LinuxNowFiletime());
        PublishLinuxFdModify(process, modified);
    }
    return result;
}

// Live size of the DuetFS file a Linux fd names. The fd's `size` is a per-OFD
// mirror: once another open file description (or a path truncate) resizes
// the file it is stale, and an O_APPEND write or SEEK_END placed by it would
// land inside the other writer's data or leave a hole. The node is looked up
// by the fd's path in the caller's namespace and accepted only when that
// path still names the fd's node incarnation on the same volume.
// GAP: no DuetFS stat-by-node FFI, so a file renamed or unlinked while open
// falls back to the mirror (false) — revisit when the crate exports one.
u64 CgroupIoNowUs()
{
    const u64 ns = time::MonotonicNs();
    if (ns != 0)
    {
        return ns / 1000ULL;
    }
    return sched::SchedNowTicks() * (sched::kSchedTickNs / 1000ULL);
}

// Tracks admitted cgroup io.max bytes for one regular-file read/write and
// automatically refunds any un-transferred bytes on EOF, short I/O, or error.
struct CgroupIoReconciler
{
    LinuxCgroupIoChargeReceipt receipt{};
    u64 actual = 0;

    ~CgroupIoReconciler()
    {
        if (receipt.count != 0u && receipt.charged_bytes > actual)
        {
            LinuxCgroupRefundPidIoBytes(receipt, receipt.charged_bytes - actual);
        }
    }
};

// cgroup v2 io.max enforcement: charge storage-backed regular-file I/O against
// per-cgroup 1-second rolling byte/IOPS windows. Must run in task context with
// NO spinlock, NO OFD position_lock, and NO append mutex held. Zero overhead
// when no io.max rule exists. Returns 0 ONLY on confirmed admission (or when
// unconstrained); returns -EINTR if cancellation arrives while throttled and
// never falls through into uncharged backend I/O.
i64 EnforceCgroupIoThrottle(const core::Process* process, const core::Process::LinuxFd& snapshot, bool is_write,
                            u64 bytes, CgroupIoReconciler* reconciler)
{
    if (process == nullptr || process->pid == 0 || process->pid > 0xFFFFFFFFULL || bytes == 0 ||
        !LinuxCgroupHasActiveIoRules())
    {
        return 0;
    }
    u32 dev_major = 0u;
    u32 dev_minor = 0u;
    if (!LinuxCgroupBackingToDev(snapshot.vfs_backing, snapshot.vfs_volume, &dev_major, &dev_minor))
    {
        return 0;
    }
    const u32 cg_pid = static_cast<u32>(process->pid);
    const u64 tick_us = sched::kSchedTickNs / 1000ULL;
    constexpr u64 kMaxSliceTicks = 10ULL;
    const u64 max_slice_us = kMaxSliceTicks * tick_us;
    for (;;)
    {
        if (sched::SchedCurrentTaskKillPending())
        {
            return kEINTR;
        }
        LinuxCgroupIoChargeReceipt receipt{};
        const u64 wait_us = LinuxCgroupChargePidIo(cg_pid, dev_major, dev_minor, is_write, bytes, CgroupIoNowUs(),
                                                   reconciler != nullptr ? &receipt : nullptr);
        if (wait_us == 0ULL)
        {
            if (reconciler != nullptr)
            {
                reconciler->receipt = receipt;
                reconciler->actual = 0;
            }
            return 0;
        }
        if (sched::SchedCurrentTaskKillPending())
        {
            return kEINTR;
        }
        const u64 clamped_us = (wait_us > max_slice_us) ? max_slice_us : wait_us;
        u64 ticks = (clamped_us + tick_us - 1ULL) / tick_us;
        if (ticks == 0ULL)
        {
            ticks = 1ULL;
        }
        sched::SchedSleepTicks(ticks);
    }
}

bool LinuxDuetFsLiveSize(const core::Process* process, const core::Process::LinuxFd& snap, u64* size_out)
{
    if (snap.vfs_volume != fs::duetfs::kBootHandleSentinel && snap.vfs_block_gen == 0u)
        return false;
    if (fs::duetfs::DuetFsNodeGeneration(snap.vfs_volume, snap.first_cluster) != snap.vfs_generation)
        return false;
    fs::VfsBackendTarget mapped{};
    if (!fs::VfsMapPathForProcess(process, snap.path, sizeof(snap.path), &mapped) ||
        mapped.backend != fs::VfsBackend::DuetFs || mapped.handle != snap.vfs_volume ||
        mapped.expected_block_generation != snap.vfs_block_gen)
        return false;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(snap.vfs_volume, snap.vfs_block_gen);
    if (dev.read == nullptr)
        return false;
    usize path_len = 0;
    while (path_len < sizeof(mapped.backend_path) - 1 && mapped.backend_path[path_len] != '\0')
        ++path_len;
    fs::duetfs::LookupResult probe{};
    if (fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(mapped.backend_path), path_len + 1, &probe) !=
            fs::duetfs::kStatusOk ||
        probe.kind != fs::duetfs::kKindFile || probe.node_id != snap.first_cluster)
        return false;
    *size_out = probe.size_bytes;
    return true;
}

i64 ReadRegularAcquired(core::Process* process, u32 fd, core::LinuxFdAcquired* acquired, u64 user_buf, u64 len,
                        bool positioned, u64 position, void* kernel_dst = nullptr)
{
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(acquired);
        return kEBADF;
    }

    core::Process::LinuxFd snapshot{};
    u32 status_flags = 0;
    if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
        !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
        return FinishRegularIo(&guard, acquired, kEBADF);
    if ((status_flags & kOAccmode) == kOWronly)
        return FinishRegularIo(&guard, acquired, kEBADF);
    if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDevPts)
    {
        if (snapshot.vfs_subkind == kDevPtsSubkindDir)
            return FinishRegularIo(&guard, acquired, kEISDIR);
        if (positioned)
            return FinishRegularIo(&guard, acquired, kESPIPE);
        if (len == 0)
            return FinishRegularIo(&guard, acquired, 0);
        const i64 rc = (kernel_dst != nullptr)
                           ? LinuxDevPtsReadRaw(snapshot.vfs_subkind, LinuxDevPtsDecodeHandle(snapshot),
                                                static_cast<u8*>(kernel_dst), len)
                           : LinuxDevPtsRead(snapshot, user_buf, len);
        return FinishRegularIo(&guard, acquired, rc);
    }
    if (len == 0)
        return FinishRegularIo(&guard, acquired, 0);

    u64 offset = position;
    if (!positioned && !core::LinuxFdIoGuardGetOffset(&guard, &offset))
        return FinishRegularIo(&guard, acquired, kEBADF);

    u64 to_read = (len > kLinuxIoMax) ? kLinuxIoMax : len;
    CgroupIoReconciler io_reconciler{};
    if (LinuxCgroupHasActiveIoRules())
    {
        // Pre-clamp against live EOF when known so EOF reads charge 0 bytes,
        // and release the OFD position_lock BEFORE any throttle sleep so a
        // throttled read never stalls sibling dup'd/inherited fd operations.
        u64 charge_bytes = to_read;
        if (snapshot.vfs_backing == core::Process::kLinuxFdBackingRamVol)
        {
            if (snapshot.vfs_object == 0)
                return FinishRegularIo(&guard, acquired, kEIO);
            u64 live_size = 0;
            bool is_dir = false;
            bool sealed = false;
            if (!fs::RamVolStatNode(snapshot.vfs_object, &live_size, &is_dir, &sealed))
                return FinishRegularIo(&guard, acquired, kENOENT);
            if (offset >= live_size)
                return FinishRegularIo(&guard, acquired, 0);
            if (charge_bytes > live_size - offset)
                charge_bytes = live_size - offset;
        }
        else if (snapshot.vfs_backing == core::Process::kLinuxFdBackingFat32)
        {
            const auto* volume = fs::fat32::Fat32Volume(snapshot.vfs_volume);
            if (volume != nullptr)
            {
                fs::fat32::DirEntry entry{};
                entry.first_cluster = snapshot.first_cluster;
                entry.size_bytes = snapshot.size;
                if (snapshot.vfs_object == 0 ||
                    fs::Fat32LiveEntryFor(volume, snapshot.path, snapshot.vfs_object, snapshot.vfs_generation, &entry))
                {
                    if (offset >= entry.size_bytes)
                        return FinishRegularIo(&guard, acquired, 0);
                    if (charge_bytes > entry.size_bytes - offset)
                        charge_bytes = entry.size_bytes - offset;
                }
            }
        }
        const core::Process::LinuxFd throttle_snap = snapshot;
        core::LinuxFdIoGuardExit(&guard);
        const i64 io_rc = EnforceCgroupIoThrottle(process, throttle_snap, false, charge_bytes, &io_reconciler);
        if (io_rc < 0)
        {
            core::LinuxFdAcquiredRelease(acquired);
            return io_rc;
        }
        if (!core::LinuxFdIoGuardEnter(acquired, &guard))
        {
            core::LinuxFdAcquiredRelease(acquired);
            return kEBADF;
        }
        if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
            !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
            return FinishRegularIo(&guard, acquired, kEBADF);
        if ((status_flags & kOAccmode) == kOWronly)
            return FinishRegularIo(&guard, acquired, kEBADF);
        if (!positioned && !core::LinuxFdIoGuardGetOffset(&guard, &offset))
            return FinishRegularIo(&guard, acquired, kEBADF);
        if (to_read > charge_bytes)
            to_read = charge_bytes;
    }
    u8 scratch[kLinuxIoMax];
    i64 got = 0;

    if (snapshot.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        const auto* volume = fs::fat32::Fat32Volume(snapshot.vfs_volume);
        if (volume == nullptr)
            return FinishRegularIo(&guard, acquired, kEIO);
        fs::fat32::DirEntry entry{};
        entry.first_cluster = snapshot.first_cluster;
        entry.size_bytes = snapshot.size;
        // Read the file as it is NOW (another description may have
        // truncated or regrown it): live chain and size via its slot.
        if (snapshot.vfs_object != 0 &&
            !fs::Fat32LiveEntryFor(volume, snapshot.path, snapshot.vfs_object, snapshot.vfs_generation, &entry))
            return FinishRegularIo(&guard, acquired, kEIO);
        if (offset >= entry.size_bytes)
            return FinishRegularIo(&guard, acquired, 0);
        if (to_read > entry.size_bytes - offset)
            to_read = entry.size_bytes - offset;
        got = fs::fat32::Fat32ReadAt(volume, &entry, offset, scratch, to_read);
        if (got < 0)
            return FinishRegularIo(&guard, acquired, kEIO);
    }
    else
    {
        got = LinuxReadRegularVfsBytes(process, snapshot, offset, scratch, to_read);
        if (got < 0)
            return FinishRegularIo(&guard, acquired, got);
    }

    const u64 to_copy = static_cast<u64>(got);
    io_reconciler.actual = to_copy;
    if (to_copy == 0)
        return FinishRegularIo(&guard, acquired, 0);

    if (kernel_dst != nullptr)
    {
        auto* dst = static_cast<u8*>(kernel_dst);
        for (u64 i = 0; i < to_copy; ++i)
            dst[i] = scratch[i];
    }
    else if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), scratch, to_copy))
    {
        return FinishRegularIo(&guard, acquired, kEFAULT);
    }
    const bool advance_offset = !positioned && (snapshot.vfs_backing != core::Process::kLinuxFdBackingVirtualDev);
    if (advance_offset && !core::LinuxFdIoGuardSetOffset(&guard, offset + to_copy))
        return FinishRegularIo(&guard, acquired, kEBADF);
    return FinishRegularIo(&guard, acquired, static_cast<i64>(to_copy));
}

// Largest file end any Linux regular-file write may produce: the OFD size
// mirror (LinuxFdRegularMetadataCommit::size) and the FAT32 / DuetFS size
// fields are u32.
constexpr u64 kLinuxMaxFileEnd = 0xFFFFFFFFull;
static_assert(kLinuxMaxFileEnd == fs::duetfs::kMaxFileBytes, "DuetFS file ceiling must match the fd size mirror");

// Linux generic_write_check_limits against a backend's largest file end
// `max_end`: a write starting at or past it is EFBIG (returns false); one
// crossing it is shortened to end there (a short write). Checking `offset`
// first keeps `max_end - offset` from wrapping for an offset past the limit
// (which used to reach the backends narrowed to u32, i.e. write at offset -
// 4 GiB).
bool LinuxRegularWriteClamp(u64 offset, u64* len, u64 max_end)
{
    if (offset > max_end)
        return false;
    if (*len > max_end - offset)
    {
        if (offset == max_end)
            return false;
        *len = max_end - offset;
    }
    return true;
}

// `force_append` (pwritev2 RWF_APPEND): write at the live end of file whatever
// `position` / O_APPEND say; the cursor still moves only when !positioned.
i64 WriteRegularAcquired(core::Process* process, u32 fd, core::LinuxFdAcquired* acquired, u64 user_buf, u64 len,
                         bool positioned, u64 position, const void* kernel_src = nullptr, bool force_append = false)
{
    // Canary is descriptor-local and immutable for the lifetime of this exact
    // receipt, so trip the wall before taking the sleepable OFD I/O guard.
    if ((acquired->snapshot.flags & core::Process::kLinuxFdFlagCanary) != 0)
    {
        ::duetos::security::CanaryTrip(acquired->snapshot.path, "write-existing");
        core::LinuxFdAcquiredRelease(acquired);
        return kEACCES;
    }

    // Virtual /dev/* devices (/dev/null, /dev/zero, /dev/tty, /dev/urandom)
    // and PTYs do not mutate any filesystem and do not require kCapFsWrite.
    if (acquired->snapshot.vfs_backing == core::Process::kLinuxFdBackingDevPts)
    {
        core::LinuxFdIoGuard guard{};
        if (!core::LinuxFdIoGuardEnter(acquired, &guard))
        {
            core::LinuxFdAcquiredRelease(acquired);
            return kEBADF;
        }
        core::Process::LinuxFd snapshot{};
        u32 status_flags = 0;
        if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
            !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
            return FinishRegularIo(&guard, acquired, kEBADF);
        if ((status_flags & kOAccmode) == 0)
            return FinishRegularIo(&guard, acquired, kEBADF);
        if (positioned)
            return FinishRegularIo(&guard, acquired, kESPIPE);
        if (len == 0)
            return FinishRegularIo(&guard, acquired, 0);
        const i64 rc = (kernel_src != nullptr)
                           ? LinuxDevPtsWriteRaw(snapshot.vfs_subkind, LinuxDevPtsDecodeHandle(snapshot),
                                                 static_cast<const u8*>(kernel_src), len)
                           : LinuxDevPtsWrite(snapshot, user_buf, len);
        return FinishRegularIo(&guard, acquired, rc);
    }
    if (acquired->snapshot.vfs_backing == core::Process::kLinuxFdBackingCgroup)
    {
        core::LinuxFdIoGuard guard{};
        if (!core::LinuxFdIoGuardEnter(acquired, &guard))
        {
            core::LinuxFdAcquiredRelease(acquired);
            return kEBADF;
        }
        core::Process::LinuxFd snapshot{};
        u32 status_flags = 0;
        if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
            !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
            return FinishRegularIo(&guard, acquired, kEBADF);
        if ((status_flags & kOAccmode) == 0)
            return FinishRegularIo(&guard, acquired, kEBADF);
        if (kernel_src != nullptr)
        {
            if (snapshot.vfs_subkind == kLinuxCgroupSubkindDir)
                return FinishRegularIo(&guard, acquired, kEISDIR);
            if (!core::ProcessHasCap(process, core::kCapServiceControl) &&
                // debug-access: not-required (cgroup control-file write privilege; foreign targets are checked in WriteCgroupRelPathValidated)
                !core::ProcessHasCap(process, core::kCapDebug))
            {
                core::RecordSandboxDenial(core::kCapServiceControl);
                return FinishRegularIo(&guard, acquired, kEACCES);
            }
            if (len == 0)
                return FinishRegularIo(&guard, acquired, 0);
            if (len > static_cast<u64>(proc::cgroup::kCgroupFsMaxWriteLen))
                return FinishRegularIo(&guard, acquired, kEINVAL);
            const i64 rc = LinuxCgroupWriteKernel(process, snapshot, static_cast<const char*>(kernel_src),
                                                  static_cast<usize>(len));
            return FinishRegularIo(&guard, acquired, rc);
        }
        return FinishRegularIo(&guard, acquired, LinuxCgroupWrite(process, snapshot, user_buf, len));
    }
    if (acquired->snapshot.vfs_backing == core::Process::kLinuxFdBackingVirtualDev)
    {
        core::LinuxFdIoGuard guard{};
        if (!core::LinuxFdIoGuardEnter(acquired, &guard))
        {
            core::LinuxFdAcquiredRelease(acquired);
            return kEBADF;
        }
        core::Process::LinuxFd snapshot{};
        u32 status_flags = 0;
        if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
            !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
            return FinishRegularIo(&guard, acquired, kEBADF);
        if ((status_flags & kOAccmode) == 0)
            return FinishRegularIo(&guard, acquired, kEBADF);
        if (len == 0)
            return FinishRegularIo(&guard, acquired, 0);
        const u64 to_copy = (len > kLinuxIoMax) ? kLinuxIoMax : len;
        u8 kbuf[kLinuxIoMax];
        if (kernel_src != nullptr)
        {
            const auto* src = static_cast<const u8*>(kernel_src);
            for (u64 i = 0; i < to_copy; ++i)
                kbuf[i] = src[i];
        }
        else if (!mm::CopyFromUser(kbuf, reinterpret_cast<const void*>(user_buf), to_copy))
        {
            return FinishRegularIo(&guard, acquired, kEFAULT);
        }
        const i64 rc = LinuxWriteVirtualFile(process, snapshot, kbuf, to_copy);
        return FinishRegularIo(&guard, acquired, rc);
    }

    if (acquired->snapshot.vfs_backing == core::Process::kLinuxFdBackingVirtualProc ||
        acquired->snapshot.vfs_backing == core::Process::kLinuxFdBackingRamfs)
    {
        core::LinuxFdAcquiredRelease(acquired);
        return kEROFS;
    }

    if (!core::ProcessHasCap(process, core::kCapFsWrite))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "write: kCapFsWrite gate REFUSED -> EACCES; fd", fd);
        core::RecordSandboxDenial(core::kCapFsWrite);
        core::LinuxFdAcquiredRelease(acquired);
        return kEACCES;
    }

    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(acquired);
        return kEBADF;
    }

    core::Process::LinuxFd snapshot{};
    u32 status_flags = 0;
    if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
        !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
        return FinishRegularIo(&guard, acquired, kEBADF);
    if ((status_flags & kOAccmode) == 0)
        return FinishRegularIo(&guard, acquired, kEBADF);
    if (len == 0)
        return FinishRegularIo(&guard, acquired, 0);

    // Copy the bytes in before the size probe: an append holds the append
    // section from the probe to the size commit, never across a user fault.
    u64 to_copy = len;
    if (to_copy > kLinuxIoMax)
        to_copy = kLinuxIoMax;
    u8 kbuf[kLinuxIoMax];
    if (kernel_src != nullptr)
    {
        const auto* src = static_cast<const u8*>(kernel_src);
        for (u64 i = 0; i < to_copy; ++i)
            kbuf[i] = src[i];
    }
    else if (!mm::CopyFromUser(kbuf, reinterpret_cast<const void*>(user_buf), to_copy))
    {
        return FinishRegularIo(&guard, acquired, kEFAULT);
    }

    CgroupIoReconciler io_reconciler{};
    if (LinuxCgroupHasActiveIoRules())
    {
        // Release the OFD position_lock BEFORE any throttle sleep so a
        // throttled write never stalls sibling dup'd/inherited fd operations.
        const core::Process::LinuxFd throttle_snap = snapshot;
        core::LinuxFdIoGuardExit(&guard);
        const i64 io_rc = EnforceCgroupIoThrottle(process, throttle_snap, true, to_copy, &io_reconciler);
        if (io_rc < 0)
        {
            core::LinuxFdAcquiredRelease(acquired);
            return io_rc;
        }
        if (!core::LinuxFdIoGuardEnter(acquired, &guard))
        {
            core::LinuxFdAcquiredRelease(acquired);
            return kEBADF;
        }
        if (!core::LinuxFdRefreshAcquired(process, fd, acquired, &guard, &snapshot) ||
            !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
            return FinishRegularIo(&guard, acquired, kEBADF);
        if ((status_flags & kOAccmode) == 0)
            return FinishRegularIo(&guard, acquired, kEBADF);
    }

    const bool append = force_append || (!positioned && (status_flags & kOAppend) != 0);
    const LinuxAppendSection append_section(append);
    fs::VfsQuotaWriteGuard q_guard{};

    u64 size = snapshot.size;
    u64 offset = position;
    if (!positioned && !core::LinuxFdIoGuardGetOffset(&guard, &offset))
        return FinishRegularIo(&guard, acquired, kEBADF);

    fs::fat32::DirEntry fat_live{};
    const bool fat_have_live = snapshot.vfs_backing == core::Process::kLinuxFdBackingFat32 && snapshot.vfs_object != 0;

    if (snapshot.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(snapshot.path))
            return FinishRegularIo(&guard, acquired, kEACCES);
        if (snapshot.vfs_object == 0)
            return FinishRegularIo(&guard, acquired, kEIO);
        // Acquire per-volume quota lock BEFORE reading live size so concurrent
        // writes / truncates never compute deltas from a stale pre-size.
        (void)q_guard.Lock(fs::VfsBackend::RamVol, 0u);
        u64 live_size = size;
        bool is_dir = false;
        bool sealed = false;
        if (!fs::RamVolStatNode(snapshot.vfs_object, &live_size, &is_dir, &sealed))
            return FinishRegularIo(&guard, acquired, kENOENT);
        size = live_size;
        if (append)
            offset = size;
        if (!LinuxRegularWriteClamp(offset, &to_copy, kLinuxMaxFileEnd))
            return FinishRegularIo(&guard, acquired, kEFBIG);
        const u64 q_old = size;
        const u64 q_new = (offset + to_copy > q_old) ? (offset + to_copy) : q_old;
        if (q_guard.Locked())
        {
            if (const i64 q_err = q_guard.Reserve(process, q_old, q_new); q_err < 0)
                return FinishRegularIo(&guard, acquired, q_err);
        }
        u64 ram_end = 0;
        u64 ram_old_sz = 0;
        const i64 rc =
            fs::RamVolWriteFileNode(snapshot.vfs_object, offset, kbuf, to_copy, append, &ram_end, &ram_old_sz);
        if (rc < 0)
        {
            (void)q_guard.Abort();
            const i64 err = (rc == fs::kRamVolNodeGone) ? kENOENT : (rc == fs::kRamVolNodeSealed) ? kEROFS : kEIO;
            return FinishRegularIo(&guard, acquired, err);
        }
        const u64 written = static_cast<u64>(rc);
        io_reconciler.actual = written;
        const u64 final_end = (append && ram_end >= written) ? ram_end : (offset + written);
        const u64 write_off = (append && ram_end >= written) ? (ram_end - written) : offset;
        (void)q_guard.Commit((final_end > ram_old_sz) ? final_end : ram_old_sz, ram_old_sz);
        // Keep file mmaps coherent by the fd's pinned node id.
        fs::PageCacheNoteBackingWrite(
            fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, snapshot.vfs_object, 0), snapshot.path,
            write_off, kbuf, written);
        core::LinuxFdRegularMetadataCommit commit{};
        commit.update_size = final_end > size;
        commit.size = static_cast<u32>(commit.update_size ? final_end : size);
        if (commit.update_size && !core::LinuxFdCommitRegularMetadataAcquired(process, fd, acquired, &guard, &commit))
            return FinishRegularWrite(process, &guard, acquired, written,
                                      written != 0 ? static_cast<i64>(written) : kEBADF);
        if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, final_end))
            return FinishRegularWrite(process, &guard, acquired, written,
                                      written != 0 ? static_cast<i64>(written) : kEBADF);
        return FinishRegularWrite(process, &guard, acquired, written, static_cast<i64>(written));
    }

    if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        if (snapshot.vfs_volume != fs::duetfs::kBootHandleSentinel && snapshot.vfs_block_gen == 0u)
            return FinishRegularIo(&guard, acquired, kEIO);
        const fs::duetfs::Device dev =
            fs::duetfs::DeviceForMountHandleForGeneration(snapshot.vfs_volume, snapshot.vfs_block_gen);
        if (dev.read == nullptr)
            return FinishRegularIo(&guard, acquired, kEIO);
        // A retired node id may belong to another file now: never write it.
        if (fs::duetfs::DuetFsNodeGeneration(snapshot.vfs_volume, snapshot.first_cluster) != snapshot.vfs_generation)
            return FinishRegularIo(&guard, acquired, kEIO);
        (void)q_guard.Lock(fs::VfsBackend::DuetFs, snapshot.vfs_volume);
        u64 q_old = size;
        if (q_guard.Locked())
        {
            // Fail closed when live size cannot be queried under enforced quota.
            u32 live_duet_sz = 0;
            if (fs::duetfs::duetfs_node_size(&dev, snapshot.first_cluster, &live_duet_sz) != fs::duetfs::kStatusOk)
                return FinishRegularIo(&guard, acquired, kEIO);
            q_old = live_duet_sz;
            if (append)
                size = live_duet_sz;
        }
        else if (append)
        {
            // Only an append needs the live end (a positioned DuetFS write
            // addresses the node directly and keeps the mirror).
            u64 live_size = size;
            if (LinuxDuetFsLiveSize(process, snapshot, &live_size))
                size = live_size;
        }
        if (append)
            offset = size;
        if (!LinuxRegularWriteClamp(offset, &to_copy, kLinuxMaxFileEnd))
            return FinishRegularIo(&guard, acquired, kEFBIG);
        if (q_guard.Locked())
        {
            const u64 q_new = (offset + to_copy > q_old) ? (offset + to_copy) : q_old;
            if (const i64 q_err = q_guard.Reserve(process, q_old, q_new); q_err < 0)
                return FinishRegularIo(&guard, acquired, q_err);
        }
        // LinuxRegularWriteClamp above already bounds offset + to_copy by
        // kMaxFileBytes (the u32 on-disk size), and to_copy <= kLinuxIoMax
        // is within one FFI transfer, so the narrowing below is exact.
        static_assert(kLinuxIoMax <= fs::duetfs::kMaxIoBytes, "one Linux write must fit one DuetFS transfer");
        usize duet_written = 0;
        const u32 st = fs::duetfs::duetfs_write_at(&dev, snapshot.first_cluster, static_cast<u32>(offset), kbuf,
                                                   static_cast<usize>(to_copy), &duet_written);
        if (st != fs::duetfs::kStatusOk)
        {
            (void)q_guard.Abort();
            if (st == fs::duetfs::kStatusHoleTooLarge)
                return FinishRegularIo(&guard, acquired, kEFBIG); // hole past EOF over the fill cap
            if (st == fs::duetfs::kStatusNoSpaceExtents)
                return FinishRegularIo(&guard, acquired, kEFBIG); // the file cannot grow further
            if (st == fs::duetfs::kStatusNoSpaceData)
                return FinishRegularIo(&guard, acquired, kENOSPC);
            return FinishRegularIo(&guard, acquired, kEIO);
        }
        const u64 written = static_cast<u64>(duet_written);
        io_reconciler.actual = written;
        const u64 final_end = offset + written;
        (void)q_guard.Commit((final_end > q_old) ? final_end : q_old, q_old);
        LinuxPageCacheNoteWrite(snapshot, offset, kbuf, written); // keep file mmaps coherent
        core::LinuxFdRegularMetadataCommit commit{};
        commit.update_size = final_end > size;
        commit.size = static_cast<u32>(commit.update_size ? final_end : size);
        if (commit.update_size && !core::LinuxFdCommitRegularMetadataAcquired(process, fd, acquired, &guard, &commit))
            return FinishRegularWrite(process, &guard, acquired, written,
                                      written != 0 ? static_cast<i64>(written) : kEBADF);
        if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, final_end))
            return FinishRegularWrite(process, &guard, acquired, written,
                                      written != 0 ? static_cast<i64>(written) : kEBADF);
        return FinishRegularWrite(process, &guard, acquired, written, static_cast<i64>(written));
    }

    const auto* volume = fs::fat32::Fat32Volume(snapshot.vfs_volume);
    if (volume == nullptr)
        return FinishRegularIo(&guard, acquired, kEIO);
    if (fs::fat32::Fat32VolumeIsReadOnly(volume))
        return FinishRegularIo(&guard, acquired, kEROFS);

    (void)q_guard.Lock(fs::VfsBackend::Fat32, snapshot.vfs_volume);
    // FAT32: name the file by its directory slot + slot generation, never by
    // the fd's first-cluster / size mirrors -- a truncate or regrow through
    // another description changes both (the identity stays). The live entry
    // supplies them; a path that names another file now fails closed.
    if (fat_have_live)
    {
        if (!fs::Fat32LiveEntryFor(volume, snapshot.path, snapshot.vfs_object, snapshot.vfs_generation, &fat_live))
            return FinishRegularIo(&guard, acquired, kEIO);
        size = fat_live.size_bytes;
    }
    else if (q_guard.Locked() && (snapshot.flags & core::Process::kLinuxFdFlagPendingCreate) == 0)
    {
        fs::fat32::DirEntry live{};
        if (!fs::fat32::Fat32LookupPath(volume, snapshot.path, &live))
            return FinishRegularIo(&guard, acquired, kENOENT);
        size = live.size_bytes;
    }
    if (append)
        offset = size;
    if (offset > size)
        return FinishRegularIo(&guard, acquired, kEINVAL);
    if (!LinuxRegularWriteClamp(offset, &to_copy, kLinuxMaxFileEnd))
        return FinishRegularIo(&guard, acquired, kEFBIG);

    if (q_guard.Locked())
    {
        const u64 fat_q_new = (offset + to_copy > size) ? (offset + to_copy) : size;
        if (const i64 q_err = q_guard.Reserve(process, size, fat_q_new); q_err < 0)
            return FinishRegularIo(&guard, acquired, q_err);
    }

    // Live chain resolved above (fat_live) for slot-identified fds.
    const bool have_live = fat_have_live;
    const u32 live_first_cluster = have_live ? fat_live.first_cluster : snapshot.first_cluster;

    u64 written = 0;
    if (offset < size)
    {
        const u64 in_bounds_len = (size - offset < to_copy) ? (size - offset) : to_copy;
        fs::fat32::DirEntry entry{};
        entry.first_cluster = live_first_cluster;
        entry.size_bytes = static_cast<u32>(size);
        if (have_live)
        {
            // Identified fd: Fat32WriteInPlace re-resolves the chain under its
            // own guard hold (the live entry above is from an earlier one; the
            // copy-in in between can sleep), so a truncate + cluster reuse by
            // another holder meanwhile can never redirect this write.
            entry.slot_pos = snapshot.vfs_object;
            entry.slot_gen = snapshot.vfs_generation;
            entry.mount_incarnation = fat_live.mount_incarnation;
        }
        // GAP: the size check above, this overwrite and the Fat32AppendAtSlot
        // below run in separate volume-lock holds, so a truncate by another
        // holder in between gives EIO (or a short count) instead of the POSIX
        // extend (ledger FL-65) - revisit by converting the identified path to
        // one Fat32WriteAtSlot call (ExtendWithHole / ExtendNoHole), keeping
        // the pending-create and offset > size handling.
        const i64 count = fs::fat32::Fat32WriteInPlace(volume, &entry, offset, kbuf, in_bounds_len);
        if (count < 0)
        {
            (void)q_guard.Abort();
            return FinishRegularIo(&guard, acquired, kEIO);
        }
        written = static_cast<u64>(count);
        if (written < in_bounds_len)
        {
            const u64 partial_end = offset + written;
            (void)q_guard.Commit((partial_end > size) ? partial_end : size, size);
            if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, partial_end))
                return FinishRegularWrite(process, &guard, acquired, written, kEBADF);
            return FinishRegularWrite(process, &guard, acquired, written, static_cast<i64>(written));
        }
    }

    bool clear_pending_create = false;
    bool update_first_cluster = live_first_cluster != snapshot.first_cluster;
    u32 first_cluster = live_first_cluster;
    bool update_identity = false;
    core::Process::LinuxFd noted = snapshot; // identity the write is noted under
    if (written < to_copy)
    {
        const u64 extend_len = to_copy - written;
        i64 count = -1;
        if ((snapshot.flags & core::Process::kLinuxFdFlagPendingCreate) != 0)
        {
            count = fs::fat32::Fat32CreateAtPath(volume, snapshot.path, kbuf + written, extend_len);
            if (count >= 0)
            {
                clear_pending_create = true;
                fs::fat32::DirEntry created{};
                if (fs::fat32::Fat32LookupPath(volume, snapshot.path, &created))
                {
                    update_first_cluster = true;
                    first_cluster = created.first_cluster;
                    // The file exists now: adopt its slot identity and migrate
                    // any locks taken while the fd was still PendingCreate.
                    update_identity = true;
                    noted.vfs_object = created.slot_pos;
                    noted.vfs_generation = created.slot_gen;
                    LinuxFileLocksRekeyFat32(snapshot.vfs_volume, snapshot.path, created.slot_pos, created.slot_gen);
                }
            }
        }
        else if (have_live)
        {
            // By identity, not path: the file may have been renamed (or
            // unlinked while open) since this fd was opened.
            count = fs::fat32::Fat32AppendAtSlot(volume, snapshot.vfs_object, snapshot.vfs_generation, kbuf + written,
                                                 extend_len);
            // An append to an empty file allocates its first cluster; the
            // slot identity is unchanged.
            fs::fat32::DirEntry grown{};
            if (count >= 0 && fs::fat32::Fat32EntryAtSlot(volume, snapshot.vfs_object, snapshot.vfs_generation, &grown))
            {
                update_first_cluster = grown.first_cluster != snapshot.first_cluster;
                first_cluster = grown.first_cluster;
            }
        }
        else
        {
            // Legacy descriptor without a slot identity: path-addressed.
            count = fs::fat32::Fat32AppendAtPath(volume, snapshot.path, kbuf + written, extend_len);
        }
        if (count < 0)
        {
            const u64 partial_end = offset + written;
            if (written > 0)
                (void)q_guard.Commit((partial_end > size) ? partial_end : size, size);
            else
                (void)q_guard.Abort();
            io_reconciler.actual = written;
            if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, partial_end))
                return FinishRegularWrite(process, &guard, acquired, written, kEBADF);
            const i64 result = written != 0 ? static_cast<i64>(written) : kEIO;
            return FinishRegularWrite(process, &guard, acquired, written, result);
        }
        written += static_cast<u64>(count);
    }

    io_reconciler.actual = written;
    const u64 final_end = offset + written;
    (void)q_guard.Commit((final_end > size) ? final_end : size, size);
    LinuxPageCacheNoteWrite(noted, offset, kbuf, written); // keep file mmaps coherent
    core::LinuxFdRegularMetadataCommit commit{};
    if (clear_pending_create)
    {
        commit.flags_mask = core::Process::kLinuxFdFlagPendingCreate;
        commit.flags_value = 0;
    }
    commit.update_first_cluster = update_first_cluster;
    commit.first_cluster = first_cluster;
    // Mirror the live size too when another description resized the file.
    commit.update_size = final_end > size || size != snapshot.size;
    commit.size = static_cast<u32>(final_end > size ? final_end : size);
    commit.update_identity = update_identity;
    commit.vfs_object = noted.vfs_object;
    commit.vfs_generation = noted.vfs_generation;
    if ((commit.flags_mask != 0 || commit.update_first_cluster || commit.update_size || commit.update_identity) &&
        !core::LinuxFdCommitRegularMetadataAcquired(process, fd, acquired, &guard, &commit))
        return FinishRegularWrite(process, &guard, acquired, written,
                                  written != 0 ? static_cast<i64>(written) : kEBADF);
    if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, final_end))
        return FinishRegularWrite(process, &guard, acquired, written,
                                  written != 0 ? static_cast<i64>(written) : kEBADF);
    return FinishRegularWrite(process, &guard, acquired, written, static_cast<i64>(written));
}

i64 ReadMemfdAcquired(core::LinuxFdAcquired* acquired, u64 user_buf, u64 len, bool positioned, u64 position)
{
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(acquired);
        return kEBADF;
    }
    if (len == 0)
        return FinishRegularIo(&guard, acquired, 0);
    u64 offset = position;
    if (!positioned && !core::LinuxFdIoGuardGetOffset(&guard, &offset))
        return FinishRegularIo(&guard, acquired, kEBADF);
    const u64 to_read = (len > kLinuxIoMax) ? kLinuxIoMax : len;
    u8 scratch[kLinuxIoMax];
    const i64 got = MemfdRead(acquired->snapshot.first_cluster, offset, scratch, to_read);
    if (got <= 0)
        return FinishRegularIo(&guard, acquired, got);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), scratch, static_cast<u64>(got)))
        return FinishRegularIo(&guard, acquired, kEFAULT);
    if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, offset + static_cast<u64>(got)))
        return FinishRegularIo(&guard, acquired, kEBADF);
    return FinishRegularIo(&guard, acquired, got);
}

// `kernel_src`, when set, supplies the bytes from a kernel buffer of at least
// min(len, kLinuxIoMax) bytes (writev's gathered unit) instead of `user_buf`.
i64 WriteMemfdAcquired(core::LinuxFdAcquired* acquired, u64 user_buf, u64 len, bool positioned, u64 position,
                       bool force_append = false, const void* kernel_src = nullptr)
{
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(acquired);
        return kEBADF;
    }
    if (len == 0)
        return FinishRegularIo(&guard, acquired, 0);
    u32 status_flags = 0;
    if (!core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
        return FinishRegularIo(&guard, acquired, kEBADF);
    const u64 to_copy = (len > kLinuxIoMax) ? kLinuxIoMax : len;
    u8 kbuf[kLinuxIoMax];
    const void* src = kernel_src;
    if (src == nullptr)
    {
        if (!mm::CopyFromUser(kbuf, reinterpret_cast<const void*>(user_buf), to_copy))
            return FinishRegularIo(&guard, acquired, kEFAULT);
        src = kbuf;
    }
    // A memfd is shared across processes (fd passing, fork): appends through
    // separate descriptions are serialised like regular-file appends (B19).
    const bool append = force_append || (!positioned && (status_flags & kOAppend) != 0);
    const LinuxAppendSection append_section(append);
    u64 offset = position;
    if (!positioned && !core::LinuxFdIoGuardGetOffset(&guard, &offset))
        return FinishRegularIo(&guard, acquired, kEBADF);
    if (append)
        offset = MemfdSize(acquired->snapshot.first_cluster);
    const i64 wrote = MemfdWrite(acquired->snapshot.first_cluster, offset, src, to_copy);
    if (wrote < 0)
        return FinishRegularIo(&guard, acquired, wrote);
    if (!positioned && !core::LinuxFdIoGuardSetOffset(&guard, offset + static_cast<u64>(wrote)))
        return FinishRegularIo(&guard, acquired, kEBADF);
    return FinishRegularIo(&guard, acquired, wrote);
}

} // namespace

// Gate for every Linux path that writes guest bytes to COM1 (reserved-tty
// fd 1/2, sendfile to fd 1/2, /dev/tty in syscall_file.cpp). COM1 is the
// kernel log and audit channel, so this is the same policy as native
// SYS_WRITE (kernel/syscall/syscall.cpp DoWrite): kCapSerialConsole is
// required, and a denial is counted toward the sandbox-denial threshold and
// logged at the shared rate limit. Without it a sandboxed ELF could forge
// kernel log lines or flood the serial port. Declared in linux_tty_gate.h.
bool LinuxTtySerialWriteAllowed(const core::Process* p)
{
    if (p != nullptr && core::ProcessHasCap(p, core::kCapSerialConsole))
        return true;
    const u64 denial_index = core::RecordSandboxDenial(core::kCapSerialConsole);
    if (p != nullptr && core::ShouldLogDenial(denial_index))
    {
        arch::SerialWrite("[linux] denied tty-write pid=");
        arch::SerialWriteHex(p->pid);
        arch::SerialWrite(" cap=");
        arch::SerialWrite(core::CapName(core::kCapSerialConsole));
        arch::SerialWrite(" denial_idx=");
        arch::SerialWriteHex(denial_index);
        arch::SerialWrite("\n");
    }
    return false;
}

namespace
{

// Socket fd data path gate (read / write and everything that funnels through
// them: readv / writev / io_uring READ / WRITE). The native ABI checks kCapNet
// on every SYS_SOCKET_OP, send and recv included, and the Linux dispatcher
// checks it on every socket-family syscall number. Without this check a
// socket fd obtained while the cap was held (or passed in over SCM_RIGHTS)
// kept moving data after the cap was gone. Thread affinity: the calling
// task's own syscall path; reads the caller's live cap snapshot, no lock.
bool LinuxSocketFdIoAllowed(const core::Process* p)
{
    if (p != nullptr && core::ProcessHasCap(p, core::kCapNet))
        return true;
    const u64 denial_index = core::RecordSandboxDenial(core::kCapNet);
    if (p != nullptr && core::ShouldLogDenial(denial_index))
    {
        arch::SerialWrite("[linux] denied socket-fd-io pid=");
        arch::SerialWriteHex(p->pid);
        arch::SerialWrite(" cap=Net denial_idx=");
        arch::SerialWriteHex(denial_index);
        arch::SerialWrite("\n");
    }
    return false;
}

// Reserved-tty (state 1) stdout/stderr write: copy up to kLinuxIoMax
// bytes from the user buffer and emit them on COM1, behind the serial
// console cap gate. The caller has already rejected fd 0.
i64 LinuxTtyWriteToSerial(core::Process* p, u64 user_buf, u64 len)
{
    if (!LinuxTtySerialWriteAllowed(p))
        return kEACCES;
    const u64 to_copy = (len > kLinuxIoMax) ? kLinuxIoMax : len;
    if (to_copy == 0)
        return 0;
    u8 kbuf[kLinuxIoMax];
    if (!mm::CopyFromUser(kbuf, reinterpret_cast<const void*>(user_buf), to_copy))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io",
                     "write(stdout/stderr): CopyFromUser failed -> EFAULT; user_buf", user_buf);
        return kEFAULT;
    }
    arch::SerialWriteN(reinterpret_cast<const char*>(kbuf), to_copy);
    return static_cast<i64>(to_copy);
}

} // namespace

// Linux: write(fd, buf, count).
//   fd 0/1/2 start in state 1 (reserved-tty): fd 1/2 write to COM1 (only
//   with kCapSerialConsole, else -EACCES), fd 0 returns -EBADF. When
//   redirected (dup2/dup3 or spawn-time stdio pipe
//   attachment), the slot holds a non-TTY kind (e.g. state 4 = PipeWrite)
//   and dispatches through the normal fd table below.
i64 DoWrite(u64 fd, u64 user_buf, u64 len)
{
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "write ENTRY; fd", fd);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "  len", len);
    if (fd >= 16)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "write: fd out of range -> EBADF; fd", fd);
        return kEBADF;
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "write: no Process -> EBADF; fd", fd);
        return kEBADF;
    }
    // Spectre v1 nospec: even though the runtime check above proves
    // fd < 16, the speculator could redirect through the branch and
    // dereference linux_fds[fd] for an OOB fd. Mask the index so the
    // speculative load is bounded to [0, 16). wiki/security/Linux-CVE-Audit.md
    // class N.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "write: fd not open (state=0) -> EBADF; fd", fd);
        return kEBADF;
    }
    const u8 state = acquired.snapshot.state;
    // Reserved-tty default (state=1): fd 1/2 -> COM1, fd 0 -> -EBADF.
    if (state == 1)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        if (fd != 1 && fd != 2)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "write: tty stdin -> EBADF; fd", fd);
            return kEBADF;
        }
        return LinuxTtyWriteToSerial(p, user_buf, len);
    }
    // Pipe-write end → dispatch to kernel pipe pool.
    if (state == 4)
    {
        // O_NONBLOCK (pipe2 flag or F_SETFL): -EAGAIN instead of blocking
        // when the ring is full and readers remain; no readers is still EPIPE.
        // PipeTryWrite decides under the pool lock: a readiness probe followed
        // by the blocking PipeWrite let a competing writer fill the ring in
        // the gap and park this O_NONBLOCK caller.
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const u32 pipe_idx = acquired.snapshot.first_cluster;
        const i64 result = nonblocking ? ::duetos::ipc::PipeTryWrite(pipe_idx, user_buf, len)
                                       : ::duetos::ipc::PipeWrite(pipe_idx, user_buf, len);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    // Eventfd → dispatch to eventfd pool (counter add).
    if (state == 5)
    {
        const i64 result = EventfdWrite(acquired.snapshot.first_cluster, user_buf, len);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    // Socket → dispatch to socket layer, behind the kCapNet gate.
    if (state == 6)
    {
        if (!LinuxSocketFdIoAllowed(p))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEACCES;
        }
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 result = SocketFdWrite(acquired.snapshot.first_cluster, user_buf, len, nonblocking);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    // Memfd → writable anonymous memory file.
    if (state == 14)
        return WriteMemfdAcquired(&acquired, user_buf, len, false, 0);
    // Pipe-read end / timerfd / signalfd / epoll / inotify — all
    // read-only fd kinds reject writes with -EBADF, matching Linux.
    if (state == 3 || state == 7 || state == 8 || state == 9 || state == 10 || state == 12 || state == 13 ||
        state == 15)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    if (state == 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEISDIR;
    }
    if (state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    return WriteRegularAcquired(p, static_cast<u32>(fd), &acquired, user_buf, len, false, 0);
}

// Linux: read(fd, buf, count).
//   fd 0/1/2 start in state 1 (reserved-tty): fd 0 returns 0 (EOF),
//   fd 1/2 return -EBADF. When redirected (dup2/dup3 or spawn-time stdio
//   pipe attachment), the slot holds a non-TTY kind (e.g. state 3 =
//   PipeRead) and dispatches through the normal fd table below.
//   fd >= 3 file handle: read from the current offset into the
//     user buffer, advance the cursor, return the byte count.
//     Implementation reads the ENTIRE file into scratch and
//     slices — simple, bounded by 4 KiB (v0 file cap).
i64 DoRead(u64 fd, u64 user_buf, u64 len)
{
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "read ENTRY; fd", fd);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "  len", len);
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "read: fd out of range -> EBADF; fd", fd);
        return kEBADF;
    }
    // Spectre v1 nospec — see DoWrite for the rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    const u8 state = acquired.snapshot.state;
    // Reserved-tty default (state=1): fd 0 -> EOF (0), fd 1/2 -> -EBADF.
    if (state == 1)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return (fd == 0) ? 0 : kEBADF;
    }
    // Pipe-read end → dispatch to kernel pipe pool.
    if (state == 3)
    {
        // O_NONBLOCK: -EAGAIN instead of blocking when the ring is empty
        // and writers remain; no writers is still EOF (0). PipeTryRead
        // decides under the pool lock (see the DoWrite pipe arm).
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const u32 pipe_idx = acquired.snapshot.first_cluster;
        const i64 result = nonblocking ? ::duetos::ipc::PipeTryRead(pipe_idx, user_buf, len)
                                       : ::duetos::ipc::PipeRead(pipe_idx, user_buf, len);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    // Eventfd → dispatch to eventfd pool (counter read).
    if (state == 5)
    {
        const i64 result = EventfdRead(acquired.snapshot.first_cluster, user_buf, len);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    // Socket → dispatch to socket layer, behind the kCapNet gate.
    if (state == 6)
    {
        if (!LinuxSocketFdIoAllowed(p))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEACCES;
        }
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 result = SocketFdRead(acquired.snapshot.first_cluster, user_buf, len, nonblocking);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    // Timerfd / signalfd → dispatch to async-I/O pools.
    if (state == 7)
    {
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 result = TimerfdRead(acquired.snapshot.first_cluster, user_buf, len, nonblocking);
        core::LinuxFdAcquiredRelease(&acquired);
        return result;
    }
    if (state == 8)
    {
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 result = SignalfdRead(acquired.snapshot.first_cluster, user_buf, len, nonblocking);
        core::LinuxFdAcquiredRelease(&acquired);
        return result;
    }
    // Epoll instance — Linux returns -EINVAL on read.
    if (state == 9)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    // Inotify instance → drain event ring.
    if (state == 10)
    {
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 result = InotifyRead(acquired.snapshot.first_cluster, user_buf, len, nonblocking);
        core::LinuxFdAcquiredRelease(&acquired);
        return result;
    }
    // Directory iterator — read() on a dirfd is an error in Linux;
    // callers must use getdents64 instead.
    if (state == 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEISDIR;
    }
    // pidfd — read is unsupported on Linux too.
    if (state == 12)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    // POSIX message queue — must use mq_timedreceive, not read.
    if (state == 13)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    // memfd — readable anonymous memory file.
    if (state == 14)
        return ReadMemfdAcquired(&acquired, user_buf, len, false, 0);
    // fanotify instance — drain event ring.
    if (state == 15)
    {
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 result = FanotifyRead(acquired.snapshot.first_cluster, user_buf, len, nonblocking);
        core::LinuxFdAcquiredRelease(&acquired);
        return result;
    }
    // Pipe-write end is write-only.
    if (state == 4)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    if (state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    return ReadRegularAcquired(p, static_cast<u32>(fd), &acquired, user_buf, len, false, 0);
}

namespace
{

// True for the fd kinds writev gathers (WriteIovecRegular): a memfd, and a
// file on a real backend (RamVol, ramfs, FAT32, DuetFS, ext4, NTFS, exFAT;
// /proc refuses writes either way). /dev devices and ptys are streams; a
// cgroup control file takes one command per write (kCgroupFsMaxWriteLen), so
// a gathered unit longer than that would be refused where element-by-element
// writes succeed.
bool WritevGathers(const core::Process::LinuxFd& snap)
{
    if (snap.state == 14)
        return true;
    return snap.state == 2 && snap.vfs_backing != core::Process::kLinuxFdBackingVirtualDev &&
           snap.vfs_backing != core::Process::kLinuxFdBackingDevPts &&
           snap.vfs_backing != core::Process::kLinuxFdBackingCgroup;
}

// A user iovec written to a file (WritevGathers): the vector is gathered into
// one kernel buffer per kLinuxIoMax unit, and each unit goes through ONE
// WriteRegularAcquired / WriteMemfdAcquired call -- one OFD guard hold and,
// for an append, one append section. A record of up to kLinuxIoMax bytes
// spread over several elements therefore lands contiguously, never
// interleaved with another writer's (triage U18; Linux writes a whole writev
// under one f_pos lock).
// GAP: a vector longer than kLinuxIoMax is committed in kLinuxIoMax units,
// each atomic on its own (the regular-file transfer unit of this ABI layer)
// — revisit with a multi-unit WriteRegularAcquired.
// `*not_regular` is set, with nothing written, when the fd is not a gathered
// kind at the first unit; the caller then takes its per-element path. A fd
// replaced mid-call ends the call short. `position` is used only when
// `positioned`. Returns bytes written, or a negative errno when none were.
i64 WriteIovecRegular(core::Process* process, u32 fd, u64 user_iov, u64 iovcnt, bool positioned, u64 position,
                      bool force_append, bool* not_regular)
{
    struct IovEntry
    {
        u64 base;
        u64 len;
    };
    *not_regular = false;
    u64 next = 0;     // next iovec element to read
    IovEntry cur{};   // element being gathered from
    u64 consumed = 0; // bytes of `cur` already gathered
    i64 total = 0;
    u8 gather[kLinuxIoMax];
    for (;;)
    {
        core::LinuxFdAcquired acquired{};
        if (!core::LinuxFdAcquire(process, fd, 0, &acquired))
            return (total > 0) ? total : kEBADF;
        if (!WritevGathers(acquired.snapshot))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            *not_regular = (total == 0);
            return total;
        }

        u64 gathered = 0;
        bool fault = false;
        while (gathered < kLinuxIoMax)
        {
            if (consumed == cur.len)
            {
                if (next == iovcnt)
                    break;
                if (!mm::CopyFromUser(&cur, reinterpret_cast<const void*>(user_iov + next * sizeof(IovEntry)),
                                      sizeof(cur)))
                {
                    fault = true;
                    break;
                }
                ++next;
                consumed = 0;
                continue;
            }
            u64 take = cur.len - consumed;
            if (take > kLinuxIoMax - gathered)
                take = kLinuxIoMax - gathered;
            if (!mm::CopyFromUser(gather + gathered, reinterpret_cast<const void*>(cur.base + consumed), take))
            {
                fault = true;
                break;
            }
            gathered += take;
            consumed += take;
        }
        if (gathered == 0)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            if (total > 0)
                return total;
            return fault ? kEFAULT : 0;
        }

        const u64 unit_position = position + static_cast<u64>(total);
        const i64 n = (acquired.snapshot.state == 14)
                          ? WriteMemfdAcquired(&acquired, 0, gathered, positioned, unit_position, force_append, gather)
                          : WriteRegularAcquired(process, fd, &acquired, 0, gathered, positioned, unit_position, gather,
                                                 force_append);
        if (n < 0)
            return (total > 0) ? total : n;
        total += n;
        if (static_cast<u64>(n) < gathered || fault)
            return total;
    }
}

} // namespace

// Linux: writev(fd, iov, iovcnt). Each iovec is two u64s: base pointer +
// length. Returns the bytes written in order; a short write stops the vector
// early, as on Linux.
i64 DoWritev(u64 fd, u64 user_iov, u64 iovcnt)
{
    if (iovcnt == 0)
        return 0;
    if (iovcnt > 1024)
        return kEINVAL; // sanity cap
    if (user_iov > (~u64(0) - iovcnt * 16))
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // A file or memfd takes the gathered path (one guard per unit, U18);
    // pipes, sockets, ttys, /dev devices and cgroup files go element by
    // element through DoWrite, a short write stopping the scatter early.
    bool not_regular = false;
    const i64 regular = WriteIovecRegular(p, static_cast<u32>(util::MaskedIndex(fd, 16)), user_iov, iovcnt, false, 0,
                                          false, &not_regular);
    if (!not_regular)
        return regular;
    i64 total = 0;
    for (u64 i = 0; i < iovcnt; ++i)
    {
        struct
        {
            u64 base;
            u64 len;
        } iov;
        if (!mm::CopyFromUser(&iov, reinterpret_cast<const void*>(user_iov + i * 16), sizeof(iov)))
        {
            return total > 0 ? total : kEFAULT;
        }
        if (iov.len == 0)
            continue;
        const i64 n = DoWrite(fd, iov.base, iov.len);
        if (n < 0)
        {
            return total > 0 ? total : n;
        }
        total += n;
        if (static_cast<u64>(n) < iov.len)
            break; // partial write — stop per spec
    }
    return total;
}

// Linux: readv(fd, iov, iovcnt). Symmetric with writev; streams each
// iovec through DoRead and stops on short read / error.
i64 DoReadv(u64 fd, u64 user_iov, u64 iovcnt)
{
    if (iovcnt == 0)
        return 0;
    if (iovcnt > 1024)
        return kEINVAL;
    if (user_iov > (~u64(0) - iovcnt * 16))
        return kEFAULT;
    i64 total = 0;
    for (u64 i = 0; i < iovcnt; ++i)
    {
        struct
        {
            u64 base;
            u64 len;
        } iov;
        if (!mm::CopyFromUser(&iov, reinterpret_cast<const void*>(user_iov + i * 16), sizeof(iov)))
        {
            return total > 0 ? total : kEFAULT;
        }
        if (iov.len == 0)
            continue;
        const i64 n = DoRead(fd, iov.base, iov.len);
        if (n < 0)
            return total > 0 ? total : n;
        total += n;
        if (static_cast<u64>(n) < iov.len)
            break;
    }
    return total;
}

// Linux: lseek(fd, offset, whence).
//   whence 0 = SEEK_SET — absolute
//   whence 1 = SEEK_CUR — relative to current
//   whence 2 = SEEK_END — relative to file size
// Only file fds support seek; tty fds return -ESPIPE so musl's
// isatty() heuristic works without extra plumbing.
i64 DoLseek(u64 fd, i64 offset, u64 whence)
{
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "lseek ENTRY; fd", fd);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "  offset", static_cast<u64>(offset));
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "  whence", whence);
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state == 1 || acquired.snapshot.state == 3 || acquired.snapshot.state == 4 ||
        acquired.snapshot.state == 6)
    {
        KLOG_DEBUG_AV(::duetos::core::LogArea::Linux, "linux/io", "lseek on tty/pipe/sock -> ESPIPE; fd", fd);
        core::LinuxFdAcquiredRelease(&acquired);
        return kESPIPE;
    }
    if (acquired.snapshot.state == 2 && acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingVirtualDev)
    {
        const u8 subkind = acquired.snapshot.vfs_subkind;
        core::LinuxFdAcquiredRelease(&acquired);
        return (subkind == 5) ? kESPIPE : 0; // /dev/tty -> ESPIPE; null/zero/urandom -> 0
    }
    if (acquired.snapshot.state == 2 && acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingDevPts)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kESPIPE;
    }
    if (acquired.snapshot.state != 2 && acquired.snapshot.state != 14)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "lseek: fd not a regular file -> EBADF; fd", fd);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }

    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    core::Process::LinuxFd snapshot{};
    if (!core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd), &acquired, &guard, &snapshot))
        return FinishRegularIo(&guard, &acquired, kEBADF);

    u64 base = 0;
    switch (whence)
    {
    case 0:
        break;
    case 1:
        if (!core::LinuxFdIoGuardGetOffset(&guard, &base))
            return FinishRegularIo(&guard, &acquired, kEBADF);
        break;
    case 2:
        if (snapshot.state == 14)
        {
            base = MemfdSize(snapshot.first_cluster);
        }
        else if (snapshot.vfs_backing == core::Process::kLinuxFdBackingRamVol)
        {
            if (snapshot.vfs_object == 0)
                return FinishRegularIo(&guard, &acquired, kEIO);
            u64 live_size = snapshot.size;
            bool is_dir = false;
            bool sealed = false;
            if (!fs::RamVolStatNode(snapshot.vfs_object, &live_size, &is_dir, &sealed))
                return FinishRegularIo(&guard, &acquired, kENOENT);
            base = live_size;
        }
        else if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
        {
            // The live end, not this description's size mirror (stale once
            // another description resized the file).
            base = snapshot.size;
            u64 live_size = 0;
            if (LinuxDuetFsLiveSize(p, snapshot, &live_size))
                base = live_size;
        }
        else if (snapshot.vfs_backing == core::Process::kLinuxFdBackingFat32 && snapshot.vfs_object != 0)
        {
            fs::fat32::DirEntry live{};
            base = fs::Fat32LiveEntryFor(fs::fat32::Fat32Volume(snapshot.vfs_volume), snapshot.path,
                                         snapshot.vfs_object, snapshot.vfs_generation, &live)
                       ? live.size_bytes
                       : snapshot.size;
        }
        else
        {
            base = snapshot.size;
        }
        break;
    default:
        return FinishRegularIo(&guard, &acquired, kEINVAL);
    }

    u64 new_offset = 0;
    if (whence == 0)
    {
        if (offset < 0)
            return FinishRegularIo(&guard, &acquired, kEINVAL);
        new_offset = static_cast<u64>(offset);
    }
    else if (offset >= 0)
    {
        constexpr u64 kSignedOffsetMax = (~u64(0)) >> 1;
        const u64 delta = static_cast<u64>(offset);
        if (delta > kSignedOffsetMax - base)
            return FinishRegularIo(&guard, &acquired, kEOVERFLOW);
        new_offset = base + delta;
    }
    else
    {
        const u64 magnitude = static_cast<u64>(-(offset + 1)) + 1;
        if (magnitude > base)
            return FinishRegularIo(&guard, &acquired, kEINVAL);
        new_offset = base - magnitude;
        constexpr u64 kSignedOffsetMax = (~u64(0)) >> 1;
        if (new_offset > kSignedOffsetMax)
            return FinishRegularIo(&guard, &acquired, kEOVERFLOW);
    }
    if (!core::LinuxFdIoGuardSetOffset(&guard, new_offset))
        return FinishRegularIo(&guard, &acquired, kEBADF);
    return FinishRegularIo(&guard, &acquired, static_cast<i64>(new_offset));
}

namespace
{

// ioctl(FIONBIO): O_NONBLOCK of the open file description := (*arg != 0).
// The reserved tty has no description and accepts it, as F_SETFL does.
i64 IoctlSetNonblock(const core::LinuxFdAcquired& acquired, u64 arg)
{
    i32 on = 0;
    if (!mm::CopyFromUser(&on, reinterpret_cast<const void*>(arg), sizeof(on)))
        return kEFAULT;
    if (acquired.snapshot.ofd == 0)
        return 0;
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
        return kEBADF;
    u32 status_flags = 0;
    bool updated = core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags);
    if (updated)
    {
        const u32 wanted = (on != 0) ? (status_flags | kONonblock) : (status_flags & ~kONonblock);
        updated = core::LinuxFdIoGuardSetStatusFlags(&guard, wanted);
    }
    core::LinuxFdIoGuardExit(&guard);
    return updated ? 0 : kEBADF;
}

// ioctl(FIONREAD): how many bytes a read could return now, clamped to an int.
// ENOTTY for a descriptor without such a count, as on Linux; never a false 0,
// which a program that sizes its read from the answer takes for "nothing".
i64 IoctlBytesReady(core::Process* p, const core::LinuxFdAcquired& acquired, u64 arg)
{
    const core::Process::LinuxFd& snap = acquired.snapshot;
    const bool is_dev = snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingVirtualDev;
    u64 ready = 0;
    if (snap.state == 1 || (is_dev && snap.vfs_subkind == kDevTty))
        ready = 0; // the serial tty has no input: a read is end-of-file
    else if (snap.state == 3 || snap.state == 4)
        ready = ::duetos::ipc::PipeBytesReady(snap.first_cluster);
    else if (snap.state == 10)
        ready = InotifyBytesReady(snap.first_cluster);
    else if ((snap.state == 2 && !is_dev) || snap.state == 14)
    {
        constexpr u64 kStatSizeOffset = 48; // struct stat st_size, x86_64
        u8 stat[144] = {};
        u64 size = 0;
        u64 offset = 0;
        core::LinuxFdIoGuard guard{};
        if (!LinuxFillStatFromSnapshot(p, snap, stat) || !core::LinuxFdIoGuardEnter(&acquired, &guard))
            return kEBADF;
        const bool have_offset = core::LinuxFdIoGuardGetOffset(&guard, &offset);
        core::LinuxFdIoGuardExit(&guard);
        if (!have_offset)
            return kEBADF;
        __builtin_memcpy(&size, stat + kStatSizeOffset, sizeof(size));
        ready = (size > offset) ? size - offset : 0;
    }
    else
    {
        // GAP: a socket's queued byte count (SIOCINQ) is not available here --
        // revisit when syscall_socket.cpp exports one.
        return kENOTTY;
    }
    constexpr u64 kIntMax = 0x7FFFFFFF;
    const i32 answer = static_cast<i32>((ready < kIntMax) ? ready : kIntMax);
    return mm::CopyToUser(reinterpret_cast<void*>(arg), &answer, sizeof(answer)) ? 0 : kEFAULT;
}

} // namespace

// Linux: ioctl(fd, cmd, arg). FIONBIO, FIOCLEX, FIONCLEX and FIONREAD work on
// every kind of fd; the rest are the ioctls musl's
// stdio actually reaches under a CRT bring-up:
//   TCGETS      (0x5401) — "is this a tty?" probe.
//   TCSETS      (0x5402) — swallow.
//   TIOCGWINSZ  (0x5413) — report a fake 80×24 terminal.
// Anything else on a tty fd: -EINVAL. On a non-tty fd: -ENOTTY.
// On a closed slot: -EBADF.
i64 DoIoctl(u64 fd, u64 cmd, u64 arg)
{
    constexpr u64 kTCGETS = 0x5401;
    constexpr u64 kTCSETS = 0x5402;
    constexpr u64 kTCSETSW = 0x5403;
    constexpr u64 kTCSETSF = 0x5404;
    constexpr u64 kTIOCGWINSZ = 0x5413;
    constexpr u64 kTIOCGPGRP = 0x540F;
    constexpr u64 kTIOCSPGRP = 0x5410;
    constexpr u64 kFIONREAD = 0x541B;
    constexpr u64 kFIONBIO = 0x5421;
    constexpr u64 kFIONCLEX = 0x5450;
    constexpr u64 kFIOCLEX = 0x5451;
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "ioctl ENTRY; fd", fd);
    KLOG_TRACE_AV(::duetos::core::LogArea::Linux, "linux/io", "  cmd", cmd);
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/io", "ioctl: fd not open -> EBADF; fd", fd);
        return kEBADF;
    }
    if (cmd == kFIONBIO)
    {
        const i64 rc = IoctlSetNonblock(acquired, arg);
        core::LinuxFdAcquiredRelease(&acquired);
        return rc;
    }
    if (cmd == kFIOCLEX || cmd == kFIONCLEX)
    {
        const bool done = core::LinuxFdSetCloexecAcquired(p, static_cast<u32>(fd), &acquired, cmd == kFIOCLEX);
        core::LinuxFdAcquiredRelease(&acquired);
        return done ? 0 : kEBADF;
    }
    if (acquired.snapshot.state == 2 && LinuxDevPtsIsFd(acquired.snapshot))
    {
        // Keep `acquired` (and its pinned DevPtsHandle ref) live across ioctl so a
        // concurrent close + open("/dev/ptmx") can never recycle the PTY slot.
        const i64 rc = LinuxDevPtsIoctl(acquired.snapshot, cmd, arg);
        core::LinuxFdAcquiredRelease(&acquired);
        return rc;
    }
    if (cmd == kFIONREAD)
    {
        const i64 rc = IoctlBytesReady(p, acquired, arg);
        core::LinuxFdAcquiredRelease(&acquired);
        return rc;
    }
    const bool is_tty =
        (acquired.snapshot.state == 1) ||
        (acquired.snapshot.state == 2 && acquired.snapshot.vfs_backing == core::Process::kLinuxFdBackingVirtualDev &&
         acquired.snapshot.vfs_subkind == 5);
    if (!is_tty)
    {
        KLOG_DEBUG_AV(::duetos::core::LogArea::Linux, "linux/io", "ioctl: fd is not a tty -> ENOTTY; fd", fd);
        core::LinuxFdAcquiredRelease(&acquired);
        return kENOTTY;
    }
    switch (cmd)
    {
    case kTCGETS:
    {
        // Linux kernel-ABI termios: 4×u32 flags + 1×u8 c_line +
        // 19×u8 c_cc + pad to 36 bytes. Emit a sensible baseline:
        // ICRNL on input, OPOST on output, CS8 + CREAD + B38400 on
        // control, and ISIG|ICANON|ECHO on lflag so isatty probes
        // that look for "tty with sane defaults" pass.
        struct Termios
        {
            u32 c_iflag;
            u32 c_oflag;
            u32 c_cflag;
            u32 c_lflag;
            u8 c_line;
            u8 c_cc[19];
        } t{};
        static_assert(sizeof(Termios) == 36, "Linux termios ABI is 36 bytes");
        t.c_iflag = 0x100;              // ICRNL
        t.c_oflag = 0x01;               // OPOST
        t.c_cflag = 0x30 | 0x80 | 0x0F; // CS8 | CREAD | B38400 baud
        t.c_lflag = 0x01 | 0x02 | 0x08; // ISIG | ICANON | ECHO
        t.c_line = 0;
        t.c_cc[0] = 0x03; // VINTR
        t.c_cc[1] = 0x1C; // VQUIT
        t.c_cc[2] = 0x7F; // VERASE
        t.c_cc[3] = 0x15; // VKILL
        t.c_cc[4] = 0x04; // VEOF
        const bool copied = mm::CopyToUser(reinterpret_cast<void*>(arg), &t, sizeof(t));
        core::LinuxFdAcquiredRelease(&acquired);
        if (!copied)
            return kEFAULT;
        return 0;
    }
    case kTCSETS:
    case kTCSETSW:
    case kTCSETSF:
        // Accept + ignore. The cooked-mode / raw-mode distinction
        // has no observable effect on a serial-only tty today.
        (void)arg;
        core::LinuxFdAcquiredRelease(&acquired);
        return 0;
    case kTIOCGWINSZ:
    {
        struct WinSize
        {
            u16 ws_row;
            u16 ws_col;
            u16 ws_xpixel;
            u16 ws_ypixel;
        } w{};
        w.ws_row = 24;
        w.ws_col = 80;
        const bool copied = mm::CopyToUser(reinterpret_cast<void*>(arg), &w, sizeof(w));
        core::LinuxFdAcquiredRelease(&acquired);
        if (!copied)
            return kEFAULT;
        return 0;
    }
    case kTIOCGPGRP:
    {
        // There's no process-group concept in v0; report pid back
        // as the foreground pgid so shells' "am I in the fg?" test
        // resolves to yes.
        const i32 pgid = i32(p->pid);
        const bool copied = mm::CopyToUser(reinterpret_cast<void*>(arg), &pgid, sizeof(pgid));
        core::LinuxFdAcquiredRelease(&acquired);
        if (!copied)
            return kEFAULT;
        return 0;
    }
    case kTIOCSPGRP:
        (void)arg;
        core::LinuxFdAcquiredRelease(&acquired);
        return 0;
    default:
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
}

// Linux: fsync(fd) / fdatasync(fd). Writes reach the block device before
// returning, so durability is the device cache flush (LinuxFsyncAcquired);
// fdatasync is the same flush (there is no separate metadata write-back).
namespace
{

// Flush FAT32 volume `volume_index`: 0, or EIO when the flush failed. A
// device without a flush command (Fat32SyncStatus NoBarrier) is not an error.
// Take the volume's own lock and re-check the published slot before reading
// `volume`: Fat32ForgetVolume unpublishes the slot and takes the same lock
// before zeroing Volume (matching DoSync's teardown safety).
i64 LinuxFlushFat32Volume(u32 volume_index)
{
    const auto* volume = fs::fat32::Fat32Volume(volume_index);
    if (volume == nullptr)
        return kEIO;
    constexpr u64 kSyncVolumeLockTicks = 10 * fs::fat32::kFat32BestEffortTicks; // 5 s at 100 Hz
    if (!fs::fat32::Fat32BeginBestEffortForVolume(volume, kSyncVolumeLockTicks))
        return kEIO;
    const bool ok = fs::fat32::Fat32Volume(volume_index) == volume &&
                    fs::fat32::Fat32SyncStatus(volume) != fs::fat32::Fat32SyncResult::Failed;
    fs::fat32::Fat32EndBestEffortForVolume(volume);
    return ok ? 0 : kEIO;
}

// Flush the block device under the DuetFS volume `block_handle`. The boot
// volume is the RAM image in .bss: nothing to flush. A device without a flush
// command (kBlockFlushUnsupported, a positive value) is not an error.
i64 LinuxFlushDuetFsVolume(u32 block_handle, u32 expected_block_gen = 0u)
{
    if (block_handle == fs::duetfs::kBootHandleSentinel)
        return 0;
    if (expected_block_gen == 0u)
        return kEIO;
    return (drivers::storage::BlockDeviceFlushForGeneration(block_handle, expected_block_gen) >= 0) ? 0 : kEIO;
}

// fsync on a directory fd. Create / rename / unlink metadata sits in the same
// device cache as file data on FAT32 and DuetFS, so the durable-rename
// pattern (write tmp, fsync, rename, fsync(dirfd)) needs this flush. A
// directory fd records only its path, so the volume is found by mapping that
// path in the caller's namespace. RamVol and ramfs hold nothing volatile;
// ext4 / NTFS / exFAT and read-only mounts are never written here; SMB2 / NFS
// keep no local write cache: 0 for all of them.
// GAP: a directory renamed or removed while open is judged by what its path
// names now (another volume is flushed, nothing mapped returns 0) — revisit
// when a directory fd records its volume.
i64 LinuxFsyncDirectory(const core::Process* process, const core::Process::LinuxFd& snap)
{
    fs::VfsBackendTarget mapped{};
    if (!fs::VfsMapPathForProcess(process, snap.path, sizeof(snap.path), &mapped) || mapped.read_only)
        return 0;
    if (mapped.backend == fs::VfsBackend::Fat32)
        return LinuxFlushFat32Volume(mapped.handle);
    if (mapped.backend == fs::VfsBackend::DuetFs)
        return LinuxFlushDuetFsVolume(mapped.handle, mapped.expected_block_generation);
    return 0;
}

// Make what reached a Linux fd's file durable: fsync / fdatasync,
// sync_file_range and pwritev2 RWF_[D]SYNC (triage U3). The backends write
// through to their block device (no file-level writeback cache), so
// durability is the device flush: FAT32 through Fat32SyncStatus, DuetFS by
// the block handle the fd records, a directory through its mapped volume
// (LinuxFsyncDirectory). RamVol, the embedded ramfs and a memfd hold nothing
// volatile: 0 (Linux noop_fsync). ext4, NTFS and exFAT are read-only through
// this ABI (the Linux open path refuses write access with EROFS), so a fd
// there cannot have written anything: 0, no flush. A tty, pipe, eventfd,
// socket, or a virtual /dev, /proc or cgroup file has no fsync: EINVAL, as on
// Linux.
// Only a caller holding kCapFsWrite flushes. Every Linux file write is gated
// on it (WriteRegularAcquired), so without it there is nothing of the
// caller's in the device cache, and a sandboxed ELF must not be able to issue
// device flushes in a loop that a native process cannot. It gets 0.
// GAP: dirty MAP_SHARED pages reach the backend at msync / munmap (the PTE
// dirty scan), not here — revisit with write-protect dirty tracking.
// Consumes `acquired`. Task context (the flush sleeps); no lock held.
i64 LinuxFsyncAcquired(const core::Process* process, core::LinuxFdAcquired* acquired)
{
    const core::Process::LinuxFd& snap = acquired->snapshot;
    enum class Kind
    {
        NoFsync,
        NothingVolatile,
        Fat32,
        DuetFs,
        Directory,
    };
    Kind kind = Kind::NoFsync;
    if (snap.state == 14)
        kind = Kind::NothingVolatile;
    else if (snap.state == 11)
        kind = Kind::Directory;
    else if (snap.state == 2)
    {
        switch (snap.vfs_backing)
        {
        case core::Process::kLinuxFdBackingRamVol:
        case core::Process::kLinuxFdBackingRamfs:
        case core::Process::kLinuxFdBackingExt4:
        case core::Process::kLinuxFdBackingNtfs:
        case core::Process::kLinuxFdBackingExfat:
            kind = Kind::NothingVolatile;
            break;
        case core::Process::kLinuxFdBackingFat32:
            kind = Kind::Fat32;
            break;
        case core::Process::kLinuxFdBackingDuetFs:
            kind = Kind::DuetFs;
            break;
        default: // VirtualDev, VirtualProc, DevPts, Cgroup
            kind = Kind::NoFsync;
            break;
        }
    }
    i64 rc = 0;
    if (kind == Kind::NoFsync)
        rc = kEINVAL;
    else if (kind == Kind::NothingVolatile || !core::ProcessHasCap(process, core::kCapFsWrite))
        rc = 0;
    else if (kind == Kind::Fat32)
        rc = LinuxFlushFat32Volume(snap.vfs_volume);
    else if (kind == Kind::DuetFs)
        rc = LinuxFlushDuetFsVolume(snap.vfs_volume, snap.vfs_block_gen);
    else
        rc = LinuxFsyncDirectory(process, snap);
    core::LinuxFdAcquiredRelease(acquired);
    return rc;
}

i64 LinuxFsyncFd(u64 fd)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    return LinuxFsyncAcquired(p, &acquired);
}

} // namespace

i64 DoFsync(u64 fd)
{
    return LinuxFsyncFd(fd);
}
i64 DoFdatasync(u64 fd)
{
    return DoFsync(fd);
}

// Linux: pread64(fd, buf, count, offset). Read at an explicit
// offset without mutating the shared open-file-description cursor.
i64 DoPread64(u64 fd, u64 user_buf, u64 len, i64 offset)
{
    if (fd >= 16)
        return kEBADF;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEBADF;
    if (offset < 0)
        return kEINVAL;
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state == 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEISDIR;
    }
    if (acquired.snapshot.state == 14)
        return ReadMemfdAcquired(&acquired, user_buf, len, true, static_cast<u64>(offset));
    if (acquired.snapshot.state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kESPIPE;
    }
    return ReadRegularAcquired(p, static_cast<u32>(fd), &acquired, user_buf, len, true, static_cast<u64>(offset));
}

// Linux: pwrite64(fd, buf, count, offset). Mirror of pread64.
i64 DoPwrite64(u64 fd, u64 user_buf, u64 len, i64 offset)
{
    if (fd >= 16)
        return kEBADF;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEBADF;
    if (offset < 0)
        return kEINVAL;
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state == 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEISDIR;
    }
    if (acquired.snapshot.state == 14)
        return WriteMemfdAcquired(&acquired, user_buf, len, true, static_cast<u64>(offset));
    if (acquired.snapshot.state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kESPIPE;
    }
    return WriteRegularAcquired(p, static_cast<u32>(fd), &acquired, user_buf, len, true, static_cast<u64>(offset));
}

// =============================================================
// Vector forms of the scalar pread/pwrite + sendfile + the
// range-coarse sync_file_range. Each loop walks the user iovec
// with a running byte cursor.
// =============================================================

namespace
{

struct UserIovec
{
    u64 base;
    u64 len;
};

constexpr u64 kIovMax = 1024;
constexpr i64 kSignedI64Max = static_cast<i64>(~u64(0) >> 1);

bool ValidateIovecTotal(const UserIovec* iov, u64 iovcnt)
{
    u64 sum = 0;
    for (u64 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len > static_cast<u64>(kSignedI64Max) - sum)
            return false;
        sum += iov[i].len;
    }
    return true;
}

i64 PreadvLoop(u64 fd, u64 user_iov, u64 iovcnt, i64 offset)
{
    if (offset < 0)
        return kEINVAL;
    if (iovcnt == 0)
        return 0;
    if (iovcnt > kIovMax)
        return kEINVAL;
    if (user_iov > (~u64(0) - iovcnt * sizeof(UserIovec)))
        return kEFAULT;
    UserIovec iov[kIovMax];
    if (!mm::CopyFromUser(iov, reinterpret_cast<const void*>(user_iov), iovcnt * sizeof(UserIovec)))
        return kEFAULT;
    if (!ValidateIovecTotal(iov, iovcnt))
        return kEINVAL;
    i64 total = 0;
    i64 cursor = offset;
    for (u64 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len == 0)
            continue;
        if (cursor == kSignedI64Max)
            break;
        const u64 max_step = static_cast<u64>(kSignedI64Max - cursor);
        const u64 req_len = (iov[i].len <= max_step) ? iov[i].len : max_step;
        const i64 got = DoPread64(fd, iov[i].base, req_len, cursor);
        if (got < 0)
            return total > 0 ? total : got;
        total += got;
        cursor += got;
        if (static_cast<u64>(got) < iov[i].len)
            break;
    }
    return total;
}

i64 PwritevLoop(u64 fd, u64 user_iov, u64 iovcnt, i64 offset)
{
    if (offset < 0)
        return kEINVAL;
    if (iovcnt == 0)
        return 0;
    if (iovcnt > kIovMax)
        return kEINVAL;
    if (user_iov > (~u64(0) - iovcnt * sizeof(UserIovec)))
        return kEFAULT;
    UserIovec iov[kIovMax];
    if (!mm::CopyFromUser(iov, reinterpret_cast<const void*>(user_iov), iovcnt * sizeof(UserIovec)))
        return kEFAULT;
    if (!ValidateIovecTotal(iov, iovcnt))
        return kEINVAL;
    i64 total = 0;
    i64 cursor = offset;
    for (u64 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len == 0)
            continue;
        if (cursor == kSignedI64Max)
            break;
        const u64 max_step = static_cast<u64>(kSignedI64Max - cursor);
        const u64 req_len = (iov[i].len <= max_step) ? iov[i].len : max_step;
        const i64 put = DoPwrite64(fd, iov[i].base, req_len, cursor);
        if (put < 0)
            return total > 0 ? total : put;
        total += put;
        cursor += put;
        if (static_cast<u64>(put) < iov[i].len)
            break;
    }
    return total;
}

i64 SendfileReadRegular(core::Process* process, u64 fd, u8* kernel_dst, u64 len, bool positioned, u64 position)
{
    if (fd >= 16)
        return kEBADF;
    const u64 masked_fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(process, static_cast<u32>(masked_fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state == 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEISDIR;
    }
    if (acquired.snapshot.state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    return ReadRegularAcquired(process, static_cast<u32>(masked_fd), &acquired, 0, len, positioned, position,
                               kernel_dst);
}

// True when sendfile's writes to `fd` go to COM1: fd 1/2 still the reserved
// tty (state 1) slot, or any fd open on /dev/tty (state 2, VirtualDev
// subkind 5, written through LinuxWriteVirtualFile). A redirected fd 1/2
// (dup2 / spawn-time stdio pipe) is not.
bool SendfileOutIsReservedTty(core::Process* process, u64 fd)
{
    if (fd >= 16)
        return false;
    const u64 masked_fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(process, static_cast<u32>(masked_fd), 0, &acquired))
        return false;
    const core::Process::LinuxFd& snap = acquired.snapshot;
    const bool reserved_tty = snap.state == 1 && (masked_fd == 1 || masked_fd == 2);
    const bool dev_tty =
        snap.state == 2 && snap.vfs_backing == core::Process::kLinuxFdBackingVirtualDev && snap.vfs_subkind == kDevTty;
    core::LinuxFdAcquiredRelease(&acquired);
    return reserved_tty || dev_tty;
}

// Write one sendfile chunk to `fd` according to what the fd actually is, the
// same dispatch DoWrite uses: the reserved tty (fd 1/2 only, behind the
// serial-console gate), a pipe write end, or a regular file. A redirected
// stdout therefore receives the bytes instead of COM1.
i64 SendfileWriteChunk(core::Process* process, u64 fd, const u8* kernel_src, u64 len)
{
    if (fd >= 16)
        return kEBADF;
    const u64 masked_fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(process, static_cast<u32>(masked_fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state == 1)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        if (masked_fd != 1 && masked_fd != 2)
            return kEBADF;
        if (!LinuxTtySerialWriteAllowed(process))
            return kEACCES;
        const u64 to_copy = (len > kLinuxIoMax) ? kLinuxIoMax : len;
        if (to_copy > 0)
            arch::SerialWriteN(reinterpret_cast<const char*>(kernel_src), to_copy);
        return static_cast<i64>(to_copy);
    }
    if (acquired.snapshot.state == 4)
    {
        bool nonblocking = false;
        if (!SnapshotAcquiredNonblocking(acquired, &nonblocking))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const u32 pipe_idx = acquired.snapshot.first_cluster;
        const i64 result = nonblocking ? ::duetos::ipc::PipeTryWriteKernel(pipe_idx, kernel_src, len)
                                       : ::duetos::ipc::PipeWriteKernel(pipe_idx, kernel_src, len);
        core::LinuxFdAcquiredRelease(&acquired);
        if (result > 0)
            LinuxPollEventWake();
        return result;
    }
    if (acquired.snapshot.state == 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEISDIR;
    }
    if (acquired.snapshot.state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    return WriteRegularAcquired(process, static_cast<u32>(masked_fd), &acquired, 0, len, false, 0, kernel_src);
}

} // namespace

i64 DoPreadv(u64 fd, u64 user_iov, u64 iovcnt, i64 offset)
{
    return PreadvLoop(fd, user_iov, iovcnt, offset);
}
i64 DoPwritev(u64 fd, u64 user_iov, u64 iovcnt, i64 offset)
{
    return PwritevLoop(fd, user_iov, iovcnt, offset);
}
namespace
{

// preadv2 / pwritev2 RWF_* flags (include/uapi/linux/fs.h).
constexpr u64 kRwfHipri = 0x01; // polled-I/O hint: no polled queues here, a no-op (as on Linux without one)
constexpr u64 kRwfDsync = 0x02;
constexpr u64 kRwfSync = 0x04;
constexpr u64 kRwfAppend = 0x10;
// Everything else is EOPNOTSUPP, Linux's answer for a flag the file or kernel
// does not support: RWF_NOWAIT (0x08; no backend here can promise not to
// block, Linux needs FMODE_NOWAIT), RWF_NOAPPEND (0x20), RWF_ATOMIC (0x40),
// RWF_DONTCACHE (0x80) and unknown bits.
constexpr u64 kRwfAccepted = kRwfHipri | kRwfDsync | kRwfSync | kRwfAppend;

// pwritev2 RWF_APPEND: every byte goes to the live end of file, whatever the
// offset; the cursor moves only for offset -1 (`use_cursor`). A file or memfd
// takes the gathered path (one append section per unit). A pipe, socket, tty
// or device has no end of file: with the cursor the flag changes nothing
// there (as on Linux), with an explicit offset it is pwritev (ESPIPE for a
// stream).
i64 PwritevAppend(u64 fd, u64 user_iov, u64 iovcnt, bool use_cursor)
{
    if (iovcnt == 0)
        return 0;
    if (iovcnt > kIovMax)
        return kEINVAL;
    if (user_iov > (~u64(0) - iovcnt * sizeof(UserIovec)))
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    const u32 masked_fd = static_cast<u32>(util::MaskedIndex(fd, 16));
    bool not_regular = false;
    const i64 regular = WriteIovecRegular(p, masked_fd, user_iov, iovcnt, !use_cursor, 0, true, &not_regular);
    if (!not_regular)
        return regular;

    core::LinuxFdAcquired probe{};
    if (!core::LinuxFdAcquire(p, masked_fd, 0, &probe))
        return kEBADF;
    const u8 state = probe.snapshot.state;
    core::LinuxFdAcquiredRelease(&probe);
    if (state == 11)
        return kEISDIR;
    if (use_cursor)
        return DoWritev(fd, user_iov, iovcnt);
    // A /dev device, pty or cgroup file at an explicit offset: what pwritev
    // does with it (a device has no end of file to append at).
    return (state == 2) ? PwritevLoop(fd, user_iov, iovcnt, 0) : kESPIPE;
}

} // namespace

// preadv2 / pwritev2: preadv / pwritev plus `flags`, and offset -1 meaning
// "the current file position, which then advances" (readv / writev). Reads
// accept RWF_DSYNC / RWF_SYNC / RWF_APPEND without effect, as Linux does.
i64 DoPreadv2(u64 fd, u64 user_iov, u64 iovcnt, i64 offset, u64 flags)
{
    if ((flags & ~kRwfAccepted) != 0)
        return kEOPNOTSUPP;
    if (offset == -1)
        return DoReadv(fd, user_iov, iovcnt);
    return PreadvLoop(fd, user_iov, iovcnt, offset);
}
i64 DoPwritev2(u64 fd, u64 user_iov, u64 iovcnt, i64 offset, u64 flags)
{
    if ((flags & ~kRwfAccepted) != 0)
        return kEOPNOTSUPP;
    if (offset < -1)
        return kEINVAL;
    i64 rc = 0;
    if ((flags & kRwfAppend) != 0)
        rc = PwritevAppend(fd, user_iov, iovcnt, offset == -1);
    else if (offset == -1)
        rc = DoWritev(fd, user_iov, iovcnt);
    else
        rc = PwritevLoop(fd, user_iov, iovcnt, offset);
    // RWF_DSYNC / RWF_SYNC: the bytes are durable before the call returns
    // (Linux generic_write_sync, whose error replaces the count). A file
    // kind without a flush (pipe, socket, tty) ignores the flag.
    if (rc > 0 && (flags & (kRwfDsync | kRwfSync)) != 0)
    {
        const i64 flushed = LinuxFsyncFd(fd);
        if (flushed < 0 && flushed != kEINVAL)
            return flushed;
    }
    return rc;
}

// sendfile(out_fd, in_fd, offset_ptr, count) — fd-to-fd copy
// that lets glibc skip the userspace bounce buffer. Uses the internal
// kernel bounce helpers rather than routing kernel pointers through
// CopyFromUser / CopyToUser.
// GAP: sendfile into a regular file does not advance its mtime / ctime (see DoFallocate).
i64 DoSendfile(u64 out_fd, u64 in_fd, u64 user_offset, u64 count)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEBADF;
    // Both descriptors are judged by what they are, never by number (B30): a
    // file dup2'd onto fd 0..2 is a file. A reserved-tty in_fd is refused by
    // SendfileReadRegular (EINVAL, not a regular file), a reserved-tty fd 0
    // out by SendfileWriteChunk (EBADF).
    if (in_fd >= 16 || out_fd >= 16)
        return kEBADF;
    if (count == 0)
        return 0;
    // A reserved-tty fd 1/2 or a /dev/tty fd sends to COM1. Gate it before
    // the first read so a denied caller does not consume input bytes it can
    // never write. A redirected fd 1/2 is not COM1 and is not gated.
    if (SendfileOutIsReservedTty(p, out_fd) && !LinuxTtySerialWriteAllowed(p))
        return kEACCES;

    i64 off = 0;
    // NULL offset on a seekable in_fd: read at its file position and move the
    // position by the bytes the output ACCEPTED (B29). Advancing it by the
    // bytes read, before the write, dropped the unwritten tail of a short or
    // failed write (a full pipe) from the stream. A stream in_fd (lseek
    // ESPIPE: /dev/tty, a pty) has no position and is read in place.
    bool at_cursor = false;
    if (user_offset != 0)
    {
        if (!mm::CopyFromUser(&off, reinterpret_cast<const void*>(user_offset), sizeof(off)))
            return kEFAULT;
        if (off < 0)
            return kEINVAL;
    }
    else
    {
        constexpr u64 kSeekCur = 1;
        const i64 cursor = DoLseek(in_fd, 0, kSeekCur);
        if (cursor >= 0)
        {
            off = cursor;
            at_cursor = true;
        }
    }
    const bool positioned = (user_offset != 0) || at_cursor;

    constexpr u64 kChunk = 4096;
    u8 chunk[kChunk];
    i64 transferred = 0;
    // One call moves a bounded number of bytes, ends early for a kill or a
    // signal, and lets other tasks run: /dev/zero to /dev/null never blocks,
    // and a syscall runs with interrupts off, so nothing else would stop it.
    constexpr u32 kChunksPerYield = 16;
    u32 chunks = 0;
    u64 remaining = (count <= kLinuxMaxRwCount) ? count : kLinuxMaxRwCount;
    while (remaining > 0)
    {
        u64 want = remaining < kChunk ? remaining : kChunk;
        if (positioned)
        {
            if (off == kSignedI64Max)
                break;
            const u64 max_step = static_cast<u64>(kSignedI64Max - off);
            if (want > max_step)
                want = max_step;
        }
        const i64 got = positioned ? SendfileReadRegular(p, in_fd, chunk, want, true, static_cast<u64>(off))
                                   : SendfileReadRegular(p, in_fd, chunk, want, false, 0);
        if (got <= 0)
            return transferred > 0 ? transferred : got;
        const i64 put = SendfileWriteChunk(p, out_fd, chunk, static_cast<u64>(got));
        if (put < 0)
            return transferred > 0 ? transferred : put;
        transferred += put;
        if (user_offset != 0)
        {
            off += put;
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_offset), &off, sizeof(off)))
                return transferred > 0 ? transferred : kEFAULT;
        }
        else if (at_cursor)
        {
            constexpr u64 kSeekSet = 0;
            off += put;
            if (DoLseek(in_fd, off, kSeekSet) < 0)
                return transferred;
        }
        if (put < got)
            break;
        remaining -= static_cast<u64>(put);
        if (sched::SchedCurrentTaskKillPending() || LinuxWaitInterrupted(p))
            break;
        if (++chunks % kChunksPerYield == 0)
            sched::SchedYield();
    }
    return transferred;
}

// sync_file_range(fd, offset, nbytes, flags) — durable flush of a byte range.
// Flags (include/uapi/linux/fs.h): WAIT_BEFORE 1, WRITE 2, WAIT_AFTER 4.
// Writes here complete synchronously, so the WAIT_* halves have nothing in
// flight to wait for; WRITE flushes the fd's whole file through the fsync
// path (no per-range flush exists; the whole file is a superset of the
// range). A tty / pipe / socket / eventfd / device is ESPIPE, as on Linux.
i64 DoSyncFileRange(u64 fd, u64 offset, u64 nbytes, u64 flags)
{
    constexpr u64 kSyncFileRangeWrite = 0x2;
    constexpr u64 kSyncFileRangeValid = 0x7;
    core::Process* process = core::CurrentProcess();
    if (process == nullptr || fd >= 16)
        return kEBADF;
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(process, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    // loff_t offset / nbytes: unknown flags, a negative value or an end past
    // the signed range is EINVAL.
    const bool range_ok = offset <= static_cast<u64>(kSignedI64Max) && nbytes <= static_cast<u64>(kSignedI64Max) &&
                          nbytes <= static_cast<u64>(kSignedI64Max) - offset;
    if ((flags & ~kSyncFileRangeValid) != 0 || !range_ok)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    const core::Process::LinuxFd& snap = acquired.snapshot;
    const bool stream = (snap.state != 2 && snap.state != 11 && snap.state != 14) ||
                        (snap.state == 2 && (snap.vfs_backing == core::Process::kLinuxFdBackingVirtualDev ||
                                             snap.vfs_backing == core::Process::kLinuxFdBackingDevPts));
    if (stream)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kESPIPE;
    }
    // /proc and cgroup files are regular files with nothing to write back.
    const bool nothing_to_write = (flags & kSyncFileRangeWrite) == 0 ||
                                  (snap.state == 2 && (snap.vfs_backing == core::Process::kLinuxFdBackingVirtualProc ||
                                                       snap.vfs_backing == core::Process::kLinuxFdBackingCgroup));
    if (nothing_to_write)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return 0;
    }
    return LinuxFsyncAcquired(process, &acquired);
}

// fallocate(fd, mode, offset, len) — preallocate / punch /
// collapse-range. mode==0 is the default "extend the file to
// at least offset+len with zeros if needed" — we implement
// this by routing through Fat32TruncateAtPath when the
// requested end exceeds the current size. Other modes
// (FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, ...) are
// unimplemented (the FAT32 backend has no per-range cluste
// release).
// GAP: fallocate does not advance mtime / ctime -- revisit with the other non-write
// mutators (sendfile, splice, io_uring writes, MAP_SHARED writeback) that skip FinishRegularWrite.
i64 DoFallocate(u64 fd, u64 mode, u64 offset, u64 len)
{
    if (mode != 0)
        return kENOSYS;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Overflow-safe end computation. Without this, a caller passing
    // offset near u64-max with a small len would wrap `want_end` to
    // a tiny value, bypass the live-size check, and truncate the file.
    if (len > 0 && offset > (~u64(0)) - len)
        return kEINVAL;
    const u64 want_end = offset + len;

    fd = ::duetos::util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state != 2)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    // Explicit backend allowlist (gm:s41:00): only RamVol, Fat32, and DuetFs
    // support fallocate(mode=0). Read-only / virtual / unsupported backings
    // (Ramfs, Ext4, Ntfs, DevPts, Cgroup, VirtualDev, VirtualProc) return
    // -EOPNOTSUPP instead of falling into the FAT32 path.
    const u8 backing = acquired.snapshot.vfs_backing;
    if (backing != core::Process::kLinuxFdBackingRamVol && backing != core::Process::kLinuxFdBackingFat32 &&
        backing != core::Process::kLinuxFdBackingDuetFs)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEOPNOTSUPP;
    }
    if ((acquired.snapshot.flags & core::Process::kLinuxFdFlagCanary) != 0)
    {
        ::duetos::security::CanaryTrip(acquired.snapshot.path, "fallocate-existing");
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    if (::duetos::security::PersistenceCheck(acquired.snapshot.path, "fallocate"))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }
    if (!core::ProcessHasCap(p, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEACCES;
    }

    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    core::Process::LinuxFd snapshot{};
    u32 status_flags = 0;
    if (!core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd), &acquired, &guard, &snapshot) ||
        !core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags))
        return FinishRegularIo(&guard, &acquired, kEBADF);
    if ((status_flags & kOAccmode) == 0)
        return FinishRegularIo(&guard, &acquired, kEBADF);
    if (want_end > 0xFFFFFFFFULL)
        return FinishRegularIo(&guard, &acquired, kEFBIG);

    core::Process::LinuxFd noted = snapshot;
    core::LinuxFdRegularMetadataCommit commit{};
    u64 old_live_size = snapshot.size;
    u64 final_size = want_end;
    bool did_mutate = false;

    if (snapshot.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        if (fs::routing::IsKernelPrivateRamVolPath(snapshot.path) || snapshot.vfs_object == 0)
            return FinishRegularIo(&guard, &acquired, kEIO);
        fs::VfsQuotaWriteGuard q_guard{};
        (void)q_guard.Lock(fs::VfsBackend::RamVol, 0u);
        u64 q_old = 0;
        bool is_dir = false;
        bool sealed = false;
        if (!fs::RamVolStatNode(snapshot.vfs_object, &q_old, &is_dir, &sealed))
            return FinishRegularIo(&guard, &acquired, kENOENT);
        old_live_size = q_old;
        if (want_end <= q_old)
            return FinishRegularIo(&guard, &acquired, 0);
        if (q_guard.Locked())
        {
            if (const i64 q_err = q_guard.Reserve(p, q_old, want_end); q_err < 0)
                return FinishRegularIo(&guard, &acquired, q_err);
        }
        i64 rv_err = 0;
        u64 rv_old_sz = 0;
        if (!fs::RamVolTruncateNode(snapshot.vfs_object, want_end, &rv_err, &rv_old_sz))
        {
            (void)q_guard.Abort();
            const i64 err = (rv_err == fs::kRamVolNodeGone)     ? kENOENT
                            : (rv_err == fs::kRamVolNodeSealed) ? kEROFS
                                                                : kEIO;
            return FinishRegularIo(&guard, &acquired, err);
        }
        (void)q_guard.Commit(want_end, rv_old_sz);
        fs::PageCacheNoteBackingTruncate(
            fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, snapshot.vfs_object, 0), snapshot.path,
            want_end);
        final_size = want_end;
        did_mutate = true;
    }
    else if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        if (snapshot.first_cluster == 0)
            return FinishRegularIo(&guard, &acquired, kEIO);
        const fs::duetfs::Device dev =
            fs::duetfs::DeviceForMountHandleForGeneration(snapshot.vfs_volume, snapshot.vfs_block_gen);
        if (dev.read == nullptr)
            return FinishRegularIo(&guard, &acquired, kEIO);
        if (dev.read_only != 0 || dev.write == nullptr)
            return FinishRegularIo(&guard, &acquired, kEROFS);
        fs::VfsQuotaWriteGuard q_guard{};
        (void)q_guard.Lock(fs::VfsBackend::DuetFs, snapshot.vfs_volume);
        if (q_guard.Locked())
        {
            if (fs::duetfs::DuetFsNodeGeneration(snapshot.vfs_volume, snapshot.first_cluster) !=
                snapshot.vfs_generation)
                return FinishRegularIo(&guard, &acquired, kEIO);
            u32 pre_sz = 0;
            const u32 sz_st = fs::duetfs::duetfs_node_size(&dev, snapshot.first_cluster, &pre_sz);
            if (sz_st != fs::duetfs::kStatusOk)
                return FinishRegularIo(&guard, &acquired, kEIO);
            if (want_end <= pre_sz)
                return FinishRegularIo(&guard, &acquired, 0);
            if (const i64 q_err = q_guard.Reserve(p, pre_sz, want_end); q_err < 0)
                return FinishRegularIo(&guard, &acquired, q_err);
        }
        u32 duet_old = 0;
        u32 duet_new = 0;
        const u32 st =
            fs::duetfs::DuetFsGrowTracked(&dev, snapshot.vfs_volume, snapshot.first_cluster, snapshot.vfs_generation,
                                          static_cast<u32>(want_end), &duet_old, &duet_new);
        if (st != fs::duetfs::kStatusOk)
        {
            (void)q_guard.Abort();
            const i64 err = (st == fs::duetfs::kStatusReadOnly) ? kEROFS
                            : (st == fs::duetfs::kStatusNoSpaceData || st == fs::duetfs::kStatusNoSpaceNodes ||
                               st == fs::duetfs::kStatusNoSpaceExtents)
                                ? kENOSPC
                            : (st == fs::duetfs::kStatusNotFound) ? kENOENT
                                                                  : kEIO;
            return FinishRegularIo(&guard, &acquired, err);
        }
        old_live_size = duet_old;
        final_size = duet_new;
        if (duet_new <= duet_old)
        {
            (void)q_guard.Abort();
            return FinishRegularIo(&guard, &acquired, 0);
        }
        (void)q_guard.Commit(duet_new, duet_old);
        did_mutate = true;
    }
    else
    {
        const auto* v = ::duetos::fs::fat32::Fat32Volume(snapshot.vfs_volume);
        if (v == nullptr)
            return FinishRegularIo(&guard, &acquired, kENOENT);
        if (::duetos::fs::fat32::Fat32VolumeIsReadOnly(v))
            return FinishRegularIo(&guard, &acquired, kEROFS);
        fs::VfsQuotaWriteGuard q_guard{};
        (void)q_guard.Lock(fs::VfsBackend::Fat32, snapshot.vfs_volume);
        if ((snapshot.flags & core::Process::kLinuxFdFlagPendingCreate) != 0)
        {
            old_live_size = 0;
            if (q_guard.Locked())
            {
                if (const i64 q_err = q_guard.Reserve(p, 0u, want_end); q_err < 0)
                    return FinishRegularIo(&guard, &acquired, q_err);
            }
            if (::duetos::fs::fat32::Fat32CreateAtPath(v, snapshot.path, "", 0) < 0)
            {
                (void)q_guard.Abort();
                return FinishRegularIo(&guard, &acquired, kEIO);
            }
            if (want_end > 0 && ::duetos::fs::fat32::Fat32TruncateAtPath(v, snapshot.path, want_end) < 0)
            {
                (void)q_guard.Abort();
                return FinishRegularIo(&guard, &acquired, kEIO);
            }
            (void)q_guard.Commit(want_end, 0u);
            commit.flags_mask = core::Process::kLinuxFdFlagPendingCreate;
            commit.flags_value = 0;
            fs::fat32::DirEntry created{};
            if (::duetos::fs::fat32::Fat32LookupPath(v, snapshot.path, &created))
            {
                commit.update_first_cluster = true;
                commit.first_cluster = created.first_cluster;
                commit.update_identity = true;
                commit.vfs_object = created.slot_pos;
                commit.vfs_generation = created.slot_gen;
                noted.first_cluster = created.first_cluster;
                noted.vfs_object = created.slot_pos;
                noted.vfs_generation = created.slot_gen;
                LinuxFileLocksRekeyFat32(snapshot.vfs_volume, snapshot.path, created.slot_pos, created.slot_gen);
            }
            final_size = want_end;
            did_mutate = true;
        }
        else
        {
            // Always consult LIVE size (regardless of whether quota is locked)
            // so a stale snapshot.size can never shrink a concurrently grown
            // file or skip extending a concurrently shrunk file (gm:s41:00).
            fs::fat32::DirEntry live{};
            if (snapshot.vfs_object != 0)
            {
                // Pinned fd: never fall back to path lookup on a retired slot.
                if (!fs::fat32::Fat32EntryAtSlot(v, snapshot.vfs_object, snapshot.vfs_generation, &live))
                    return FinishRegularIo(&guard, &acquired, kENOENT);
            }
            else if (!fs::fat32::Fat32LookupPath(v, snapshot.path, &live))
            {
                return FinishRegularIo(&guard, &acquired, kENOENT);
            }
            const u64 q_old = live.size_bytes;
            old_live_size = q_old;
            if (want_end <= q_old)
                return FinishRegularIo(&guard, &acquired, 0);
            if (q_guard.Locked())
            {
                if (const i64 q_err = q_guard.Reserve(p, q_old, want_end); q_err < 0)
                    return FinishRegularIo(&guard, &acquired, q_err);
            }
            const i64 rc = (snapshot.vfs_object != 0)
                               ? ::duetos::fs::fat32::Fat32TruncateAtSlot(v, snapshot.vfs_object,
                                                                          snapshot.vfs_generation, want_end)
                               : ::duetos::fs::fat32::Fat32TruncateAtPath(v, snapshot.path, want_end);
            if (rc < 0)
            {
                (void)q_guard.Abort();
                return FinishRegularIo(&guard, &acquired, kEIO);
            }
            (void)q_guard.Commit(want_end, q_old);
            final_size = want_end;
            did_mutate = true;
        }
    }
    if (did_mutate)
        LinuxPageCacheNoteTruncate(noted, final_size); // grown: mapped readers see the zeroed tail

    commit.update_size = true;
    commit.size = static_cast<u32>(final_size);
    const u64 growth = (final_size > old_live_size) ? (final_size - old_live_size) : 0u;
    if (!core::LinuxFdCommitRegularMetadataAcquired(p, static_cast<u32>(fd), &acquired, &guard, &commit))
        return FinishRegularWrite(p, &guard, &acquired, growth, kEBADF);
    return FinishRegularWrite(p, &guard, &acquired, growth, 0);
}

} // namespace duetos::subsystems::linux::internal
