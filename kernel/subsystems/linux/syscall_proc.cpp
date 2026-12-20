/*
 * DuetOS — Linux ABI: process-control handlers.
 *
 * Sibling TU of syscall.cpp. Houses exit / exit_group / getpid /
 * gettid / sched_yield / tgkill / kill / getppid / getpgid /
 * getsid / setpgid / getpgrp / setsid.
 *
 * exit ends the calling thread only; exit_group ends the whole
 * thread group (every CLONE_THREAD sibling) through the kernel's
 * process-wide kill (sched::SchedKillByProcess, the same path native
 * NtTerminateProcess(self) uses). Process teardown itself stays
 * kernel-owned: it runs when the last task is reaped.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/signal_source_rules.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "diag/log_names.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"

namespace duetos::subsystems::linux::internal
{

i64 DoExitGroup(u64 status)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    KLOG_INFO_V("linux/proc", "DoExitGroup: status", status);
    SerialWrite("[linux] exit_group status=");
    SerialWriteHex(status);
    SerialWrite("\n");
    // Stash the exit code on the Process so the eventual
    // last-task runtime teardown can pass it to a waiting parent.
    // Linux encodes the 8-bit status in bits 8..15 of wstatus when
    // WIFEXITED is true; we keep the raw status here and let
    // wait4 do the encoding.
    // Group termination: the first one (this, a racing exit_group or a fatal
    // signal) fixes the process status; later ones cannot overwrite it.
    (void)core::ProcessLinuxPublishGroupExit(core::CurrentProcess(), false, 0, static_cast<u32>(status & 0xFF));
    // Prompt pidfd pollers before publishing the deferred exit request. The
    // reaper issues the authoritative second wake after publishing Exited, so
    // an SMP poller that rechecks early cannot remain asleep.
    LinuxPidfdExitWake();
    sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit, static_cast<u32>(status & 0xFF));
    // exit_group ends the whole thread group: flag every CLONE_THREAD
    // sibling through the kernel's process-wide kill, which also closes the
    // Process to new task publication. The caller's own request is already
    // published above, so it keeps reason ExplicitExit and its exact status;
    // the walk skips tasks with a pending request. Siblings unwind at their
    // own cancellation boundaries; the last one reaped runs process teardown.
    if (core::Process* p = core::CurrentProcess(); p != nullptr)
        (void)sched::SchedKillByProcess(p, static_cast<u32>(status & 0xFF));
    // Return through the Linux dispatcher so handler-local and dispatcher
    // guards unwind before the outer cancellation boundary terminates us.
    return 0;
}

// Linux exit(status) ends only the calling thread and never touches the
// group status. Its status is recorded as the fallback the final reap
// publishes when no group termination did (the last thread to exit wins).
i64 DoExit(u64 status)
{
    KLOG_INFO_V("linux/proc", "DoExit: status", status);
    core::ProcessLinuxRecordThreadExit(core::CurrentProcess(), static_cast<u32>(status & 0xFF));
    LinuxPidfdExitWake();
    sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit, static_cast<u32>(status & 0xFF));
    return 0;
}

// Linux getpid() returns the TGID — in our v0 single-thread-per-
// process model this is the Process pid (Process::pid, the same id
// scheduler process lookup resolves against). Returning CurrentTaskId()
// here would hand back the scheduler task tid, which is a different
// counter; the immediate symptom was pidfd_open(getpid()) coming
// back -ESRCH because the tid never matched any Process->pid.
i64 DoGetPid()
{
    KLOG_TRACE("linux/proc", "DoGetPid: query");
    if (core::Process* p = core::CurrentProcess(); p != nullptr)
        return static_cast<i64>(p->pid);
    return static_cast<i64>(sched::CurrentTaskId());
}

// Linux: gettid returns the per-thread ID (kernel task tid). In a
// single-thread-per-process model getpid() == gettid() conceptually,
// but the underlying counters in DuetOS are distinct (Process::pid
// vs. Task::id), so keep this on CurrentTaskId().
i64 DoGetTid()
{
    KLOG_TRACE("linux/proc", "DoGetTid: query");
    return static_cast<i64>(sched::CurrentTaskId());
}

// Linux: sched_yield. Direct passthrough to the native scheduler.
i64 DoSchedYield()
{
    KLOG_TRACE("linux/proc", "DoSchedYield: voluntary preempt");
    sched::SchedYield();
    return 0;
}

namespace
{

// SI_TKILL info for tgkill/tkill: Linux do_send_specific() fills si_pid /
// si_uid of the sender's thread group.
core::LinuxSigInfo TkillInfo(u32 signum)
{
    const core::Process* self = core::CurrentProcess();
    core::LinuxSigInfo info{};
    info.signo = signum;
    info.code = core::kLinuxSiTkillCode;
    info.pid = self != nullptr ? static_cast<i32>(self->pid) : 0;
    info.uid = 0;
    return info;
}

// Thread-directed send shared by tgkill / tkill / rt_tgsigqueueinfo.
// `tgid` == 0 skips the thread-group check (tkill). The retained TID lookup
// and TGID validation prevent a task lookup/reap race and reject a
// thread-group mismatch with -ESRCH. The instance lands on the named
// thread's private pending set.
// Linux check_kill_permission for a signal-0 probe: the full delivery path
// (LinuxSignalDeliverInfo) applies the same gate, a probe must not bypass it.
// Self is always allowed; any other target needs kCapDebug (SEC-001).
i64 ProbePermission(const core::Process* target)
{
    const core::Process* self = core::CurrentProcess();
    if (target == self)
        return 0;
    if (self == nullptr || !core::ProcessHasCap(self, core::kCapDebug))
        return kEPERM;
    if (!core::ProcessMayDebug(self, target))
        return kEPERM;
    return 0;
}

i64 SendToThread(u64 tgid, u64 tid, const core::LinuxSigInfo& info, bool probe_only, bool override_rlimit)
{
    core::ScopedProcessRef target(sched::SchedFindProcessByTidRetained(tid));
    if (!target || (tgid != 0 && target->pid != tgid))
    {
        KLOG_WARN_V("linux/proc", "SendToThread: ESRCH (tid not found)", tid);
        return kESRCH;
    }
    core::ScopedProcessRuntimeAccess target_runtime(target.Get());
    if (!target_runtime)
        return kESRCH;
    if (!sched::SchedProcessAlive(target->pid))
        return kESRCH;
    if (probe_only)
        return ProbePermission(target.Get());
    return LinuxSignalDeliverInfo(target.Get(), info, tid, override_rlimit);
}

// rt_sigqueueinfo / rt_tgsigqueueinfo payload: copy the caller's 128-byte
// siginfo, force si_signo = sig (Linux overwrites it), and refuse a forged
// kernel/kill si_code toward another process (Linux: si_code >= 0 or
// SI_TKILL from userspace to a non-self target is -EPERM).
i64 CopyQueueInfo(u64 user_info, u32 signum, bool target_is_self, core::LinuxSigInfo* out)
{
    struct UserSiginfoHead
    {
        i32 si_signo;
        i32 si_errno;
        i32 si_code;
        i32 pad0;
        i32 si_pid;
        u32 si_uid;
        u64 si_value;
    } head{};
    if (user_info == 0)
        return kEFAULT;
    if (!mm::CopyFromUser(&head, reinterpret_cast<const void*>(user_info), sizeof(head)))
        return kEFAULT;
    if ((head.si_code >= 0 || head.si_code == core::kLinuxSiTkillCode) && !target_is_self)
        return kEPERM;
    out->signo = signum;
    out->errno_value = head.si_errno;
    out->code = head.si_code;
    out->pid = head.si_pid;
    out->uid = head.si_uid;
    out->status = 0;
    out->value = head.si_value;
    return 0;
}

} // namespace

// Linux: tgkill(tgid, tid, sig). Thread-directed: the signal is queued on
// the named thread's private pending set with SI_TKILL sender info.
i64 DoTgkill(u64 tgid, u64 tid, u64 sig)
{
    KLOG_INFO_2V("linux/proc", "DoTgkill", "tid", tid, "sig", sig);
    if (static_cast<i64>(tgid) <= 0 || static_cast<i64>(tid) <= 0)
        return kEINVAL;
    if (sig >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    return SendToThread(tgid, tid, TkillInfo(static_cast<u32>(sig)), sig == 0, true);
}

namespace
{

// ---------------------------------------------------------------------------
// Linux process-table walk for group / session / broadcast operations.
//
// SchedEnumerate snapshots every live task's owner pid with the task lists
// pinned; each pid is then re-resolved through a retained lookup, so no
// Process pointer escapes the scheduler lock. Bounded to kPgrpWalkCap
// distinct Linux processes (heap scratch: 2 KiB, not kernel stack).
// ---------------------------------------------------------------------------

constexpr u32 kPgrpWalkCap = 256;

struct LinuxPidSet
{
    u64 pids[kPgrpWalkCap];
    u32 count;
};

void CollectLinuxProcess(const sched::SchedTaskInfo& info, void* cookie)
{
    auto* set = static_cast<LinuxPidSet*>(cookie);
    if (!info.has_process || info.abi != sched::kTaskAbiLinux || info.owner_pid == 0)
        return;
    for (u32 i = 0; i < set->count; ++i)
    {
        if (set->pids[i] == info.owner_pid)
            return;
    }
    if (set->count < kPgrpWalkCap)
        set->pids[set->count++] = info.owner_pid;
}

// RAII heap snapshot of the live Linux pids.
class LinuxPidSnapshot
{
  public:
    LinuxPidSnapshot() : set_(static_cast<LinuxPidSet*>(mm::KMalloc(sizeof(LinuxPidSet))))
    {
        if (set_ == nullptr)
            return;
        set_->count = 0;
        sched::SchedEnumerate(&CollectLinuxProcess, set_);
    }
    ~LinuxPidSnapshot()
    {
        if (set_ != nullptr)
            mm::KFree(set_);
    }
    LinuxPidSnapshot(const LinuxPidSnapshot&) = delete;
    LinuxPidSnapshot& operator=(const LinuxPidSnapshot&) = delete;

    bool Ok() const { return set_ != nullptr; }
    u32 Count() const { return set_ != nullptr ? set_->count : 0; }
    u64 Pid(u32 i) const { return set_->pids[i]; }

  private:
    LinuxPidSet* set_;
};

// Serializes setpgid / setsid membership transactions (Linux holds
// tasklist_lock for the same check-then-move). A sleeping mutex because
// the transaction walks the process table through retained lookups.
constinit sched::Mutex g_linux_pgrp_mutex = {};

class PgrpTransaction
{
  public:
    PgrpTransaction() { sched::MutexLock(&g_linux_pgrp_mutex); }
    ~PgrpTransaction() { sched::MutexUnlock(&g_linux_pgrp_mutex); }
    PgrpTransaction(const PgrpTransaction&) = delete;
    PgrpTransaction& operator=(const PgrpTransaction&) = delete;
};

// True when some live Linux process (optionally restricted to session
// `sid`, 0 = any) has process group `pgid`.
bool PgrpExists(const LinuxPidSnapshot& snap, u64 pgid, u64 sid)
{
    for (u32 i = 0; i < snap.Count(); ++i)
    {
        core::ScopedProcessRef proc(sched::SchedFindProcessByPidRetained(snap.Pid(i)));
        if (!proc)
            continue;
        if (core::ProcessLinuxPgid(proc.Get()) == pgid && (sid == 0 || core::ProcessLinuxSid(proc.Get()) == sid))
            return true;
    }
    return false;
}

// Deliver to one retained, runtime-admitted target. Per-target permission
// is LinuxSignalDeliver's chokepoint check (self, or kCapDebug for anyone
// else; v0 credentials make every Linux uid 0, so the Linux uid rule of
// kill_ok_by_cred is always satisfied and the DuetOS capability decides).
i64 SignalRetainedPid(u64 pid, u32 sig)
{
    core::Process* self = core::CurrentProcess();
    core::ScopedProcessRef retained;
    core::Process* target = nullptr;
    if (self != nullptr && pid == self->pid)
    {
        target = self;
    }
    else
    {
        retained.Reset(sched::SchedFindProcessByPidRetained(pid));
        target = retained.Get();
    }
    if (target == nullptr)
        return kESRCH;
    core::ScopedProcessRuntimeAccess target_runtime(target);
    if (!target_runtime || !sched::SchedProcessAlive(target->pid))
        return kESRCH;
    if (sig == 0)
        return ProbePermission(target); // existence + permission probe
    return LinuxSignalDeliver(target, sig);
}

// kill(-pgid) / kill(0): every member of the group. The caller's own
// process is signalled LAST so a fatal self-signal cannot cut the walk
// short (Linux delivers to the whole group regardless of order).
i64 KillProcessGroup(u64 pgid, u32 sig)
{
    LinuxPidSnapshot snap;
    if (!snap.Ok())
        return kENOMEM;
    core::Process* self = core::CurrentProcess();
    LinuxKillFold fold{};
    bool self_member = false;
    for (u32 i = 0; i < snap.Count(); ++i)
    {
        const u64 pid = snap.Pid(i);
        {
            core::ScopedProcessRef proc(sched::SchedFindProcessByPidRetained(pid));
            if (!proc || core::ProcessLinuxPgid(proc.Get()) != pgid)
                continue;
        }
        if (self != nullptr && pid == self->pid)
        {
            self_member = true;
            continue;
        }
        fold.Add(SignalRetainedPid(pid, sig));
    }
    if (self_member)
        fold.Add(SignalRetainedPid(self->pid, sig));
    return fold.Result();
}

// kill(-1): every Linux process except init and the caller, each gated by
// the per-target permission check. Success if any target accepted it.
i64 KillBroadcast(u32 sig)
{
    LinuxPidSnapshot snap;
    if (!snap.Ok())
        return kENOMEM;
    const core::Process* self = core::CurrentProcess();
    const u64 self_pid = self != nullptr ? self->pid : 0;
    LinuxKillFold fold{};
    for (u32 i = 0; i < snap.Count(); ++i)
    {
        const u64 pid = snap.Pid(i);
        if (!LinuxKillBroadcastIncludes(pid, self_pid, true))
            continue;
        fold.Add(SignalRetainedPid(pid, sig));
    }
    return fold.Result();
}

} // namespace

// Linux: kill(pid, sig). pid > 0 names one process; pid == 0 the caller's
// process group; pid < -1 the group -pid; pid == -1 every Linux process
// the caller may signal except init and itself. Group and broadcast forms
// walk the live process table and apply the per-target permission check
// to each member (success if any member accepted the signal, else the
// last error, -ESRCH if no member existed). Resolution is pure
// (LinuxKillResolveTarget in signal_source_rules.h).
i64 DoKill(u64 pid, u64 sig)
{
    KLOG_INFO_2V("linux/proc", "DoKill", "pid", pid, "sig", sig);
    if (sig >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    const i64 spid = static_cast<i64>(pid);
    core::Process* self = core::CurrentProcess();
    u64 target_id = 0;
    const LinuxKillForm form = LinuxKillResolveTarget(spid, core::ProcessLinuxPgid(self), &target_id);
    if (form == LinuxKillForm::Invalid)
        return kESRCH;
    if (form == LinuxKillForm::Broadcast)
        return KillBroadcast(static_cast<u32>(sig));
    if (target_id == 0)
        return kESRCH;
    if (form == LinuxKillForm::Group)
        return KillProcessGroup(target_id, static_cast<u32>(sig));
    const i64 rc = SignalRetainedPid(target_id, static_cast<u32>(sig));
    if (rc == kESRCH)
        KLOG_WARN_V("linux/proc", "DoKill: ESRCH (target not found)", pid);
    return rc;
}

// Linux: getppid / getpgid / getsid / setpgid / setsid. Process groups and
// sessions are real: identity lives in Process::linux_pgid / linux_sid
// (defaulting to the process's own pid), fork() inherits both, and the
// membership rules follow kernel/sys.c (LinuxSetpgidCheck /
// LinuxSetsidCheck in signal_source_rules.h).
i64 DoGetPpid()
{
    // Linux convention: each process knows its parent pid.
    // v0 records linux_parent_pid on fork; everyone else
    // (kernel-spawned smoke processes, init) reports 1
    // (init's pid) which is the canonical "no real parent"
    // answer in Linux.
    const auto* p = core::CurrentProcess();
    if (p == nullptr)
        return 1;
    return (p->linux_parent_pid != 0) ? static_cast<i64>(p->linux_parent_pid) : 1;
}
namespace
{

// Retain the process named by a getpgid/getsid/setpgid pid argument
// (0 = caller). Null when it does not exist.
core::Process* ResolvePgrpTarget(u64 pid, core::ScopedProcessRef& holder)
{
    core::Process* self = core::CurrentProcess();
    if (pid == 0 || (self != nullptr && pid == self->pid))
        return self;
    holder.Reset(sched::SchedFindProcessByPidRetained(pid));
    return holder.Get();
}

} // namespace

i64 DoGetPgid(u64 pid)
{
    if (static_cast<i64>(pid) < 0)
        return kESRCH;
    core::ScopedProcessRef holder;
    core::Process* target = ResolvePgrpTarget(pid, holder);
    if (target == nullptr)
        return kESRCH;
    return static_cast<i64>(core::ProcessLinuxPgid(target));
}
i64 DoGetSid(u64 pid)
{
    if (static_cast<i64>(pid) < 0)
        return kESRCH;
    core::ScopedProcessRef holder;
    core::Process* target = ResolvePgrpTarget(pid, holder);
    if (target == nullptr)
        return kESRCH;
    return static_cast<i64>(core::ProcessLinuxSid(target));
}

// setpgid(pid, pgid): move the caller or one of its not-yet-exec'd
// children (same session) into an existing group of the caller's session
// or a new group named after the target. Serialized by g_linux_pgrp_mutex
// so the membership check and the move are one transaction.
i64 DoSetPgid(u64 pid, u64 pgid)
{
    core::Process* self = core::CurrentProcess();
    if (self == nullptr)
        return kESRCH;
    if (static_cast<i64>(pgid) < 0)
        return kEINVAL;
    if (static_cast<i64>(pid) < 0)
        return kESRCH;
    core::ScopedProcessRef holder;
    core::Process* target = ResolvePgrpTarget(pid, holder);
    if (target == nullptr)
        return kESRCH;
    const u64 want = pgid == 0 ? target->pid : pgid;

    PgrpTransaction txn;
    LinuxPgrpTarget info{};
    info.pid = target->pid;
    info.parent_pid = target->linux_parent_pid;
    info.sid = core::ProcessLinuxSid(target);
    info.did_exec = __atomic_load_n(&target->linux_did_exec, __ATOMIC_ACQUIRE) != 0;
    const u64 caller_sid = core::ProcessLinuxSid(self);
    bool group_in_session = false;
    if (want != target->pid)
    {
        LinuxPidSnapshot snap;
        if (!snap.Ok())
            return kENOMEM;
        group_in_session = PgrpExists(snap, want, caller_sid);
    }
    const i64 rc = LinuxSetpgidCheck(self->pid, caller_sid, info, static_cast<i64>(want), group_in_session);
    if (rc != 0)
        return rc;
    core::ProcessLinuxSetPgid(target, want);
    return 0;
}

// getpgrp() == getpgid(0).
i64 DoGetpgrp()
{
    return DoGetPgid(0);
}

// setsid(): the caller becomes leader of a new session and of a new
// process group, both named after its pid. EPERM when some process
// (including the caller) already has a process group equal to the
// caller's pid.
i64 DoSetsid()
{
    core::Process* self = core::CurrentProcess();
    if (self == nullptr)
        return kEPERM;
    PgrpTransaction txn;
    bool leads_group = core::ProcessLinuxPgid(self) == self->pid;
    if (!leads_group)
    {
        LinuxPidSnapshot snap;
        if (!snap.Ok())
            return kENOMEM;
        leads_group = PgrpExists(snap, self->pid, 0);
    }
    if (const i64 rc = LinuxSetsidCheck(leads_group); rc != 0)
        return rc;
    core::ProcessLinuxSetSession(self, self->pid);
    return static_cast<i64>(self->pid);
}

// =============================================================
// Signal/scheduler entry points. The sigqueue variants carry their
// caller-supplied siginfo through the per-signal queue; sched_setattr's
// extended attrs remain unsupported (-EINVAL below).
// =============================================================

// tkill(tid, sig) — legacy per-TID delivery without tgkill's caller-supplied
// thread-group check. Thread-directed, SI_TKILL.
i64 DoTkill(u64 tid, u64 sig)
{
    if (static_cast<i64>(tid) <= 0)
        return kEINVAL;
    if (sig >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    return SendToThread(0, tid, TkillInfo(static_cast<u32>(sig)), sig == 0, true);
}

// rt_tgsigqueueinfo(tgid, tid, sig, info) -- tgkill with a caller-supplied
// siginfo payload, queued on the named thread. A negative si_code is
// RLIMIT_SIGPENDING-bounded (-EAGAIN), as in Linux.
i64 DoRtTgsigqueueinfo(u64 tgid, u64 tid, u64 sig, u64 user_info)
{
    if (static_cast<i64>(tgid) <= 0 || static_cast<i64>(tid) <= 0)
        return kEINVAL;
    if (sig >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    const core::Process* self = core::CurrentProcess();
    core::LinuxSigInfo info{};
    const i64 rc = CopyQueueInfo(user_info, static_cast<u32>(sig), self != nullptr && self->pid == tgid, &info);
    if (rc != 0)
        return rc;
    return SendToThread(tgid, tid, info, sig == 0, info.code >= 0);
}

// rt_sigqueueinfo(tgid, sig, info) — process-wide sibling of
// rt_tgsigqueueinfo (sigqueue(3)). A Process PID is not a scheduler Task
// TID, so the target is resolved through the retained PID lookup.
i64 DoRtSigqueueinfo(u64 tgid, u64 sig, u64 user_info)
{
    if (static_cast<i64>(tgid) <= 0)
        return kESRCH;
    if (sig >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    core::Process* self = core::CurrentProcess();
    const bool to_self = self != nullptr && self->pid == tgid;
    core::LinuxSigInfo info{};
    const i64 rc = CopyQueueInfo(user_info, static_cast<u32>(sig), to_self, &info);
    if (rc != 0)
        return rc;
    core::ScopedProcessRef retained_target;
    core::Process* target = self;
    if (!to_self)
    {
        retained_target.Reset(sched::SchedFindProcessByPidRetained(tgid));
        target = retained_target.Get();
    }
    if (target == nullptr)
        return kESRCH;
    core::ScopedProcessRuntimeAccess target_runtime(target);
    if (!target_runtime || !sched::SchedProcessAlive(target->pid))
        return kESRCH;
    if (sig == 0)
        return ProbePermission(target);
    return LinuxSignalDeliverInfo(target, info, 0, info.code >= 0);
}

// sched_setattr / sched_getattr — extended scheduler policy
// surface (SCHED_DEADLINE etc.). The v0 scheduler is MLFQ-style
// and doesn't expose deadline attributes; -EINVAL matches the
// Linux response when the requested policy isn't supported.
i64 DoSchedSetattr(u64 pid, u64 attr, u64 flags)
{
    (void)pid;
    (void)attr;
    (void)flags;
    return kEINVAL;
}
i64 DoSchedGetattr(u64 pid, u64 attr, u64 size, u64 flags)
{
    (void)pid;
    (void)attr;
    (void)size;
    (void)flags;
    return kEINVAL;
}

} // namespace duetos::subsystems::linux::internal
