/*
 * DuetOS — Linux ABI: child-reaping + page-cache-hint +
 * compat/tracing/mount stub handlers.
 *
 * Sibling TU of syscall.cpp. The subsystems this file used to
 * stub with -ENOSYS now have real homes elsewhere:
 *   - pipe / pipe2, eventfd / eventfd2  → syscall_pipe.cpp
 *   - timerfd_* / signalfd / epoll_*    → syscall_async_io.cpp
 *   - inotify_*                         → inotify.cpp (real ring
 *                                         + watch table wired to
 *                                         fs::routing mutations)
 *
 * What still lives here:
 *   - wait4 / waitid        → real: atomically consume durable
 *                             parent-owned child relation rows;
 *                             -ECHILD is selector-specific and
 *                             blocking uses a sequence-aware SMP
 *                             predicate/enqueue handoff. Sub-GAPs:
 *                             no pgid model (group selectors
 *                             collapse to any child),
 *                             rusage zero-filled, no stop/continue
 *                             reporting.
 *   - fadvise64 / readahead → 0 after fd validation (no readahead
 *                             engine, but a bad fd still sees
 *                             -EBADF).
 *   - compat / tracing / mount group: ptrace (cap-gated, engine
 *                             absent), syslog (-EPERM, dmesg_restrict
 *                             model), vhangup, acct (-ENOSYS), mount /
 *                             umount2, sync / syncfs (block-device
 *                             flush), link / symlink,
 *                             set_thread_area / get_thread_area,
 *                             ioprio_get / ioprio_set. Each
 *                             returns the spec-correct errno for
 *                             "v0 has no machinery for this" (see
 *                             the per-handler comments).
 */

#include "subsystems/linux/syscall_internal.h"

#include "subsystems/linux/linux_exit_work.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

// pipe / pipe2: no pipe machinery yet — return -ENFILE so musl's
// "create my CLOEXEC pipe pair" probe at startup falls back
// gracefully. -ENOSYS would also work but Linux returns -ENFILE
// when the system pipe-fd table is exhausted, which is a closer
// fit for "we don't have any pipes to give you."
// DoPipe / DoPipe2 moved to syscall_pipe.cpp.

// wait4 / waitid atomically scan and consume parent-owned relation rows.
// fork reserves a Live row before scheduler publication; only the child's
// post-teardown Exited publication can make that same row waitable. Blocking
// snapshots the parent's monotonic event sequence under the relation lock,
// then the scheduler rechecks it while atomically enqueueing the caller.
//
// Sub-GAPs: process-group / session matching (pid == 0 / pid <= -1
// as group selectors) collapse to "any child" — no pgid model
// in v0. WCONTINUED / WUNTRACED ignored — no stop / continue
// state-machine. rusage is filled with zeros.
namespace
{

constexpr u32 kWNOHANG = 0x1;
constexpr i64 kWaitPidAny = -1;

i32 EncodeWStatus(const core::Process::LinuxChildExit& exit)
{
    if (exit.was_signaled)
        return static_cast<i32>(exit.exit_signal & 0x7F);  // WIFSIGNALED + WTERMSIG
    return static_cast<i32>((exit.exit_code & 0xFF) << 8); // WIFEXITED + WEXITSTATUS
}

// Sleep until a child's row may have changed. False: a signal or a kill ends
// the call.
bool WaitForChildEvent(core::Process* p, u64 observed_sequence)
{
    return LinuxWaitOnObject(p, &p->linux_wait_wq, &p->linux_child_event_sequence, observed_sequence, ~u64{0}) ==
           LinuxWaitResult::Ready;
}

} // namespace

i64 DoWait4(u64 pid, u64 user_status, u64 options, u64 user_rusage)
{
    // Linux rejects unknown options bits with -EINVAL. WUNTRACED (0x2)
    // and WCONTINUED (0x8) are recognised but unimplemented in v0 —
    // we accept them silently and fall back to the WNOHANG/blocking
    // semantics only — but unknown bits past 0xF are a caller error
    // that must surface so a misuse doesn't get swallowed.
    constexpr u32 kWUNTRACED = 0x2;
    constexpr u32 kWCONTINUED = 0x8;
    constexpr u64 kValidOptions = kWNOHANG | kWUNTRACED | kWCONTINUED;
    if ((options & ~kValidOptions) != 0)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kECHILD;
    const i64 target_pid = static_cast<i64>(pid);
    const bool nonblocking = (options & kWNOHANG) != 0;
    while (true)
    {
        core::Process::LinuxChildExit exit{};
        u64 claim_token = 0;
        u64 observed_sequence = 0;
        const core::LinuxChildWaitResult wait_result =
            core::ProcessClaimLinuxChild(p, target_pid, &exit, &claim_token, &observed_sequence);
        if (wait_result != core::LinuxChildWaitResult::Exited)
        {
            // ECHILD is derived from the exact registered selector, not task
            // counts. waitpid(specific_pid) therefore rejects a nonexistent
            // child even while an unrelated child remains Live.
            if (wait_result == core::LinuxChildWaitResult::NoMatchingChild)
                return kECHILD;
            if (nonblocking)
                return 0;

            // Whether this call blocks or observes a raced producer, the
            // loop must rescan the relation table.
            if (!WaitForChildEvent(p, observed_sequence))
                return kEINTR;
            continue;
        }
        // Fault-safe user writeback: the row is held in `Reaping` while copying
        // to user memory outside any spinlock. On EFAULT, abort the claim so
        // the child remains Exited and a subsequent wait4/waitid can reap it.
        if (user_status != 0)
        {
            const i32 wstatus = EncodeWStatus(exit);
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_status), &wstatus, sizeof(wstatus)))
            {
                (void)core::ProcessAbortLinuxChildClaim(p, claim_token);
                return kEFAULT;
            }
        }
        if (user_rusage != 0)
        {
            // struct rusage is 144 bytes; zero-fill is honest given
            // the v0 absence of per-process accounting.
            u8 zero[144];
            for (u32 i = 0; i < sizeof(zero); ++i)
                zero[i] = 0;
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_rusage), zero, sizeof(zero)))
            {
                (void)core::ProcessAbortLinuxChildClaim(p, claim_token);
                return kEFAULT;
            }
        }
        (void)core::ProcessCommitLinuxChildClaim(p, claim_token);
        arch::SerialWrite("[linux/wait4] reaped pid=");
        arch::SerialWriteHex(exit.pid);
        arch::SerialWrite(" code=");
        arch::SerialWriteHex(exit.exit_code);
        arch::SerialWrite("\n");
        return static_cast<i64>(exit.pid);
    }
}

i64 DoWaitid(u64 idtype, u64 id, u64 user_info, u64 options, u64 user_rusage)
{
    // idtype: P_PID = 1, P_PGID = 2, P_ALL = 0. v0 collapses P_PGID
    // to "any child" because there is no pgid model, while P_PID remains
    // an exact positive-PID selector. WNOHANG is honoured.
    constexpr u64 kPAll = 0;
    constexpr u64 kPPid = 1;
    constexpr u64 kPPgid = 2;
    constexpr u64 kMaxSignedPid = 0x7FFFFFFFFFFFFFFFull;
    constexpr u64 kWExited = 0x4;
    constexpr u64 kWNowait = 0x01000000;
    constexpr u64 kSupportedOptions = kWNOHANG | kWExited | kWNowait;
    if (idtype != kPAll && idtype != kPPid && idtype != kPPgid)
        return kEINVAL;
    if (idtype == kPPid && (id == 0 || id > kMaxSignedPid))
        return kEINVAL;
    // Only exit events exist today. Requiring WEXITED prevents WSTOPPED- or
    // WCONTINUED-only calls from consuming an unrelated terminal row; WNOWAIT
    // is supported via the claim/abort seam so the child stays waitable.
    if ((options & kWExited) == 0 || (options & ~kSupportedOptions) != 0)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kECHILD;
    const i64 target_pid = (idtype == kPPid) ? static_cast<i64>(id) : kWaitPidAny;
    const bool nonblocking = (options & kWNOHANG) != 0;
    const bool nowait = (options & kWNowait) != 0;
    while (true)
    {
        core::Process::LinuxChildExit exit{};
        u64 claim_token = 0;
        u64 observed_sequence = 0;
        const core::LinuxChildWaitResult wait_result =
            core::ProcessClaimLinuxChild(p, target_pid, &exit, &claim_token, &observed_sequence);
        if (wait_result != core::LinuxChildWaitResult::Exited)
        {
            if (wait_result == core::LinuxChildWaitResult::NoMatchingChild)
                return kECHILD;
            if (nonblocking)
            {
                if (user_info != 0)
                {
                    u8 zero[128];
                    for (u32 i = 0; i < sizeof(zero); ++i)
                        zero[i] = 0;
                    // waitid(WNOHANG) zeroes *infop to indicate "no
                    // children waiting". A faulting writeback violates
                    // the contract — the caller would read uninitialised
                    // siginfo_t and interpret it as a real child status.
                    if (!mm::CopyToUser(reinterpret_cast<void*>(user_info), zero, sizeof(zero)))
                        return kEFAULT;
                }
                return 0;
            }
            if (!WaitForChildEvent(p, observed_sequence))
                return kEINTR;
            continue;
        }
        // Fault-safe user writeback: abort the claim on EFAULT so the child
        // stays Exited for retry. On success with WNOWAIT, also abort the claim
        // so the child remains waitable; otherwise commit/consume the row.
        if (user_info != 0)
        {
            // struct siginfo_t — first 32 bytes carry si_signo /
            // si_errno / si_code / si_pid / si_uid / si_status / etc.
            // Encode the minimum musl reads: si_signo = SIGCHLD (17),
            // si_pid = exit.pid, si_status = exit_code.
            struct __attribute__((packed))
            {
                i32 si_signo;
                i32 si_errno;
                i32 si_code;
                i32 _pad0;
                u32 si_pid;
                u32 si_uid;
                i32 si_status;
                u8 _pad1[100];
            } info{};
            info.si_signo = 17; // SIGCHLD
            info.si_pid = static_cast<u32>(exit.pid);
            info.si_status =
                exit.was_signaled ? static_cast<i32>(exit.exit_signal & 0x7F) : static_cast<i32>(exit.exit_code & 0xFF);
            info.si_code = exit.was_signaled ? 2 /*CLD_KILLED*/ : 1 /*CLD_EXITED*/;
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_info), &info, sizeof(info)))
            {
                (void)core::ProcessAbortLinuxChildClaim(p, claim_token);
                return kEFAULT;
            }
        }
        if (user_rusage != 0)
        {
            u8 zero[144];
            for (u32 i = 0; i < sizeof(zero); ++i)
                zero[i] = 0;
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_rusage), zero, sizeof(zero)))
            {
                (void)core::ProcessAbortLinuxChildClaim(p, claim_token);
                return kEFAULT;
            }
        }
        if (nowait)
            (void)core::ProcessAbortLinuxChildClaim(p, claim_token);
        else
            (void)core::ProcessCommitLinuxChildClaim(p, claim_token);
        return 0; // waitid returns 0 on success (pid is in si_pid)
    }
}

// eventfd / eventfd2 moved to syscall_pipe.cpp.
// timerfd_create / timerfd_settime / timerfd_gettime / signalfd
// moved to syscall_async_io.cpp — backed by real expirations
// counters, scheduler-tick conversions, and per-instance wait
// queues. signalfd reads drain matching bits of the pending-signal
// bitmap into signalfd_siginfo records (sender fields zero: the
// bitmap carries no per-signal siginfo).

// fadvise64(fd, offset, len, advice): readahead / dontneed hint.
// No readahead engine — accept the call as a no-op so callers
// that fadvise their input files at startup don't bail. Validate
// the fd so a bogus call sees -EBADF.
i64 DoFadvise64(u64 fd, u64 offset, u64 len, u64 advice)
{
    (void)offset;
    (void)len;
    (void)advice;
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

// readahead(fd, offset, count): explicitly populate the page
// cache for a file extent. No page cache → no work to do →
// validate the fd and return 0.
i64 DoReadahead(u64 fd, u64 offset, u64 count)
{
    (void)offset;
    (void)count;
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

// epoll moved to syscall_async_io.cpp.
// inotify moved to inotify.cpp — real ring + watch table + FS-
// mutation publish-subscribe through fs::routing.

// ---------------------------------------------------------------
// Compat / tracing / mount / link / rename stub group.
// ---------------------------------------------------------------

// ptrace(request, pid, addr, data): process tracing. v0 cap-
// gates on kCapDebug — same gate that protects cross-AS VM
// access. Without the cap, return -EPERM (the "tracing not
// permitted" answer Linux gives unprivileged callers). With
// the cap, requests that would do real work return -ENOSYS
// because the ptrace state machine itself doesn't exist;
// callers needing cross-process introspection use the
// kernel-side SYS_PROCESS_VM_READ / WRITE / SYS_THREAD_GET /
// SET_CONTEXT directly via the native ABI today.
i64 DoPtrace(u64 request, u64 pid, u64 addr, u64 data)
{
    core::Process* proc = core::CurrentProcess();
    // debug-access: not-required (ptrace stub: no foreign process is touched, every request returns ENOSYS)
    if (proc == nullptr || !core::ProcessHasCap(proc, core::kCapDebug))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return kEPERM;
    }
    (void)request;
    (void)pid;
    (void)addr;
    (void)data;
    // Cap-cleared callers reach the real engine, which doesn't
    // exist yet — return -ENOSYS so the caller can distinguish
    // "you're not allowed" (-EPERM, no cap) from "kernel doesn't
    // have it" (-ENOSYS).
    return kENOSYS;
}

// syslog(type, bufp, len): kernel log read/control. Modelled as Linux
// with kernel.dmesg_restrict = 1: every action, including an unknown type,
// needs CAP_SYSLOG, which no DuetOS Linux process holds, so the answer is
// -EPERM. The kernel log carries kernel addresses, so handing it to an
// arbitrary ELF would leak the KASLR layout.
// GAP: no privileged Linux reader of the klog ring — revisit with a
// cap-gated klog copy-out (a CAP_SYSLOG mapping) if a Linux dmesg is needed.
i64 DoSyslog(u64 type, u64 bufp, u64 len)
{
    (void)type;
    (void)bufp;
    (void)len;
    return kEPERM;
}

// vhangup: revoke the controlling terminal. Linux requires
// CAP_SYS_TTY_CONFIG; an unprivileged caller gets -EPERM. We
// don't model that capability so unconditional -EPERM matches
// the user-visible behaviour of an unprivileged Linux process.
i64 DoVhangup()
{
    return kEPERM;
}

// acct(filename): BSD process accounting. DuetOS has none, so this is a
// kernel built without CONFIG_BSD_PROCESS_ACCT: -ENOSYS (claiming success
// would tell an accounting daemon records are being written).
i64 DoAcct(u64 filename)
{
    (void)filename;
    return kENOSYS;
}

// mount(source, target, fstype, flags, data): mount a filesystem.
// v0 mounts FAT32 volume 0 implicitly at boot and does not expose
// a user-mode mount API. -EPERM is the appropriate return.
i64 DoMount(u64 source, u64 target, u64 fstype, u64 flags, u64 data)
{
    (void)source;
    (void)target;
    (void)fstype;
    (void)flags;
    (void)data;
    return kEPERM;
}
i64 DoUmount2(u64 target, u64 flags)
{
    (void)target;
    (void)flags;
    return kEPERM;
}

// sync / syncfs: make written data durable. FAT32 and DuetFS write through
// to their block device (no file-level writeback cache), so the volatile
// state is the device cache under each writable mounted volume. Both go
// through the filesystem layer's own flush entry points, never the block
// layer (subsystem isolation rule 4).

// sync() cannot fail on Linux: always 0. Flushes every writable FAT32
// volume with Fat32SyncStatus -- the flush FAT32 itself issues to order a
// mutation, so a native process writing files already reaches it. Only a
// caller holding kCapFsWrite flushes: every Linux file write is gated on it,
// so without it nothing of the caller's is cached, and a sandboxed ELF must
// not be able to issue device flushes in a loop (fsync's rule).
// Each volume is read and flushed under its own lock: Fat32ForgetVolume
// unpublishes the slot and then takes that same lock before it zeroes the
// Volume, so a slot still published once the lock is held cannot be torn
// down mid-read (an unlocked read could flush the zeroed block_handle 0).
// GAP: a volume whose lock stays held past kSyncVolumeLockTicks (a wedged or
// very long FAT32 operation) is skipped, not flushed, so sync() cannot hang
// with it — revisit when fs/fat32 exports a blocking, revalidating flush.
i64 DoSync()
{
    if (!core::ProcessHasCap(core::CurrentProcess(), core::kCapFsWrite))
        return 0;
    constexpr u64 kSyncVolumeLockTicks = 10 * fs::fat32::kFat32BestEffortTicks; // 5 s at 100 Hz
    const u32 count = fs::fat32::Fat32VolumeCount(); // high-water slot index; empty slots are null
    for (u32 index = 0; index < count; ++index)
    {
        const fs::fat32::Volume* volume = fs::fat32::Fat32Volume(index);
        if (volume == nullptr)
            continue;
        if (!fs::fat32::Fat32BeginBestEffortForVolume(volume, kSyncVolumeLockTicks))
            continue;
        // Re-check under the lock: a Fat32ForgetVolume that unpublished the
        // slot meanwhile is waiting for this lock to zero it.
        if (fs::fat32::Fat32Volume(index) == volume && !fs::fat32::Fat32VolumeIsReadOnly(volume))
            (void)fs::fat32::Fat32SyncStatus(volume);
        fs::fat32::Fat32EndBestEffortForVolume(volume);
    }
    const u32 duetfs_count = fs::duetfs::DiskMountCount();
    for (u32 index = 0; index < duetfs_count; ++index)
        (void)fs::duetfs::DiskMountFlush(index);
    return 0;
}

// syncfs(fd): flush the filesystem holding `fd`. With write-through backends
// that is exactly fsync's per-volume device flush (DoFsync: the fd's FAT32 /
// DuetFS device, a directory's mapped volume, nothing for RAM-backed and
// read-only mounts; the same kCapFsWrite gate), so it delegates. An object
// fsync rejects (-EINVAL: pipe, socket, tty, virtual file) lives on a
// filesystem with nothing to write back: 0, as on Linux. -EBADF for a closed
// fd and -EIO for a failed flush pass through.
i64 DoSyncfs(u64 fd)
{
    const i64 rc = DoFsync(fd);
    return rc == kEINVAL ? 0 : rc;
}

// DoRename moved to syscall_fs_mut.cpp (now wires through to
// fat32 Fat32RenameAtPath via the §11.9 mutation primitives).
//
// link / symlink: FAT32 has no hardlink concept and v0 has no
// symlink storage. -EOPNOTSUPP is the spec-correct errno when
// the FS doesn't support the operation (POSIX EPERM is also
// allowed; we pick the more specific EOPNOTSUPP so glibc's
// "fall back to copy-then-rename" path activates instead of
// the "you're not allowed" error message).
i64 DoLink(u64 old_path, u64 new_path)
{
    (void)old_path;
    (void)new_path;
    return kEOPNOTSUPP;
}
i64 DoSymlink(u64 target, u64 linkpath)
{
    (void)target;
    (void)linkpath;
    return kEOPNOTSUPP;
}

// set_thread_area / get_thread_area: x86_32 LDT entry for TLS.
// 64-bit code uses arch_prctl(ARCH_SET_FS) instead. Reject cleanly.
i64 DoSetThreadArea(u64 u_info)
{
    (void)u_info;
    return kEINVAL;
}
i64 DoGetThreadArea(u64 u_info)
{
    (void)u_info;
    return kEINVAL;
}

// ioprio_get / ioprio_set: per-process I/O priority. Flat
// scheduler; accept + return 0 (the default "BE / nice=4" level).
i64 DoIoprioGet(u64 which, u64 who)
{
    (void)which;
    (void)who;
    return 0;
}
i64 DoIoprioSet(u64 which, u64 who, u64 ioprio)
{
    (void)which;
    (void)who;
    (void)ioprio;
    return 0;
}

} // namespace duetos::subsystems::linux::internal
