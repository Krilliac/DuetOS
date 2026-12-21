/*
 * DuetOS — Linux ABI: signal handlers.
 *
 * Sibling TU of syscall.cpp. Houses the rt_sigaction /
 * rt_sigprocmask / sigaltstack / rt_sigreturn / rt_sigpending /
 * rt_sigsuspend / rt_sigtimedwait entry points.
 *
 * Also the send path (LinuxSignalDeliverInfo: kill / tgkill / sigqueue /
 * kernel raises). Handlers run from the syscall / IRQ return path
 * (signal_deliver.cpp); rt_sigsuspend and rt_sigtimedwait sleep on the
 * process signal wait queue. rt_sigreturn on a task without a signal frame
 * is a fatal protocol violation: kill the task rather than silently
 * returning.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/linux_time_rules.h"

#include "arch/x86_64/serial.h"
#include "proc/process.h"
#include "mm/address_space.h"
#include "sched/sched.h"

namespace duetos::subsystems::linux::internal
{


// =====================================================
// Real signal delivery — v0
// =====================================================
//
// Fatal-default signals (LinuxSignalIsFatalDefault) left at SIG_DFL
// terminate the target process via SchedKillByProcess -- at send time when
// the target does not block the signal (SIGKILL always), otherwise when it is
// unblocked (LinuxSignalCheckAndDeliver). A blocked one stays pending, so
// sigwait / signalfd can take it. Signals raised straight into the pending
// set (interval timers: SIGALRM / SIGVTALRM / SIGPROF, syscall_timer.cpp)
// reach the same return-path decision. Non-fatal signals sit in the pending
// bitmap where signalfd / rt_sigpending / rt_sigtimedwait can observe
// them. User-installed handlers (sigaction with handler_va not in
// {SIG_DFL=0, SIG_IGN=1}) stay pending until the syscall / IRQ
// return path builds the rt_sigframe (signal_deliver.cpp).

// Linux default actions (signal(7); kernel/signal.c SIG_KERNEL_IGNORE_MASK /
// SIG_KERNEL_STOP_MASK): ignore = SIGCHLD, SIGURG, SIGWINCH; continue =
// SIGCONT; stop = SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU. Every other signal
// 1..64 terminates the process: SIGALRM / SIGVTALRM / SIGPROF, SIGSTKFLT,
// SIGIO, SIGPWR, the core-dump class (SIGQUIT SIGILL SIGTRAP SIGABRT SIGBUS
// SIGFPE SIGSEGV SIGXCPU SIGXFSZ SIGSYS; no core file is written) and every
// real-time signal SIGRTMIN..SIGRTMAX. Written as "1..64 minus the
// non-terminating set" so no terminate-by-default signal can fall out of an
// explicit allow-list.
bool LinuxSignalIsFatalDefault(u32 signum)
{
    constexpr u32 kSIGCHLD = 17;
    constexpr u32 kSIGCONT = 18;
    constexpr u32 kSIGSTOP = 19;
    constexpr u32 kSIGTSTP = 20;
    constexpr u32 kSIGTTIN = 21;
    constexpr u32 kSIGTTOU = 22;
    constexpr u32 kSIGURG = 23;
    constexpr u32 kSIGWINCH = 28;
    if (signum == 0 || signum >= core::Process::kLinuxSignalCount)
        return false;
    switch (signum)
    {
    case kSIGCHLD:
    case kSIGCONT:
    case kSIGSTOP:
    case kSIGTSTP:
    case kSIGTTIN:
    case kSIGTTOU:
    case kSIGURG:
    case kSIGWINCH:
        return false;
    default:
        return true;
    }
}

// Default sender identity for signals without explicit siginfo: Linux
// SEND_SIG_NOINFO -> SI_USER from the current thread group (kill(2), raise,
// SIGPIPE). Kernel tasks with no Process report pid 0.
i64 LinuxSignalDeliver(core::Process* target, u32 signum)
{
    const core::Process* caller = core::CurrentProcess();
    core::LinuxSigInfo info{};
    info.signo = signum;
    info.code = core::kLinuxSiUserCode;
    info.pid = caller != nullptr ? static_cast<i32>(caller->pid) : 0;
    info.uid = 0; // v0 credentials: every Linux task runs as uid 0
    return LinuxSignalDeliverInfo(target, info, 0, true);
}

i64 LinuxSignalDeliverInfo(core::Process* target, const core::LinuxSigInfo& info, u64 target_tid, bool override_rlimit,
                           bool* queued_out)
{
    if (queued_out != nullptr)
        *queued_out = false;
    const u32 signum = info.signo;
    if (target == nullptr)
        return kEINVAL;
    if (signum == 0 || signum >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    // SEC-001 (CWE-862): signalling a process other than self is the same
    // threat class as the native SYS_PROCESS_TERMINATE path (syscall.cpp) and
    // the sibling DoPidfdGetfd (pidfd_splice.cpp) — both require kCapDebug.
    // Every kill/tgkill/tkill/pidfd_send_signal caller funnels through here,
    // so gate at the chokepoint: a sandboxed PE/ELF must not be able to send
    // a fatal signal to an arbitrary pid when a native cap-gated process
    // couldn't. Self-signalling (musl abort(), raise()) stays ungated.
    core::Process* caller = core::CurrentProcess();
    if (target != caller)
    {
        if (caller == nullptr || !core::ProcessHasCap(caller, core::kCapDebug))
        {
            core::RecordSandboxDenial(core::kCapDebug);
            return kEPERM;
        }
        // Debug alone must not let a weaker process kill or steer a stronger one.
        if (!core::ProcessMayDebug(caller, target))
            return kEPERM;
    }
    constexpr u32 kSIGKILL = 9;
    constexpr u32 kSIGSTOP = 19;
    constexpr u64 kSigDfl = 0;
    constexpr u64 kSigIgn = 1;
    const u64 handler = LinuxSignalGetHandlerVa(target, signum);
    // SIGKILL / SIGSTOP cannot be ignored or caught — they always
    // get the default kernel action. Mirror Linux's sigprocmask /
    // sigaction restriction here so a malicious caller can't shield
    // a target from SIGKILL by installing SIG_IGN.
    const bool force_default = (signum == kSIGKILL || signum == kSIGSTOP);
    if (!force_default && handler == kSigIgn)
    {
        // Drop silently — Linux semantics. Don't even mark the
        // signal pending; SIG_IGN means "the kernel discards it
        // before it reaches the bitmap."
        return 0;
    }
    // Pending publication is an SMP atomic operation. Disabling interrupts on
    // the calling CPU cannot serialize a producer running on another CPU, and
    // signalfd is an independent consumer. The Process helper queues the
    // siginfo (rt signals one entry per send, RLIMIT_SIGPENDING-bounded) and
    // preserves the caller's interrupt state while waking readers.
    bool thread_directed = false;
    const i64 send_rc =
        core::ProcessLinuxSignalSend(target, info, target_tid, override_rlimit, queued_out, &thread_directed);
    if (send_rc != 0)
        return send_rc;
    // poll / select / epoll_wait sleep on the shared poll queue, not on the
    // process signal queue: wake them so a signalfd that just became readable
    // or a now-pending handled signal (-EINTR) is seen at once.
    LinuxPollEventWake();
    arch::SerialWrite("[linux/signal] deliver pid=");
    arch::SerialWriteHex(target->pid);
    arch::SerialWrite(" sig=");
    arch::SerialWriteHex(signum);
    arch::SerialWrite(" handler=");
    arch::SerialWriteHex(handler);
    arch::SerialWrite("\n");
    if (force_default || handler == kSigDfl)
    {
        // Linux applies a fatal default at send time only when an eligible
        // target thread does not block the signal (complete_signal / sig_fatal);
        // a blocked one stays pending for sigwait / signalfd, and the return
        // path terminates the process if unblocked while still pending.
        // Only take g_sched_lock (via SchedLinuxSignalTarget) when SIG_DFL is
        // actually fatal so SIGCHLD / ignore / handled signals never touch it.
        // Atomically claim strictly from the destination queue (thread-directed
        // vs process-wide) and re-verify SIG_DFL before killing so a racing
        // signalfd / rt_sigtimedwait / rt_sigaction cannot mis-kill.
        if (signum == kSIGKILL)
        {
            (void)core::ProcessLinuxPublishGroupExit(target, true, static_cast<u8>(signum & 0x7F), 0);
            (void)sched::SchedKillByProcess(target);
            return 0;
        }
        const u64 sig_bit = core::ProcessLinuxSignalBit(signum);
        const u64 claim_tid = thread_directed ? target_tid : 0;
        if (LinuxSignalIsFatalDefault(signum) &&
            ::duetos::sched::SchedLinuxSignalTarget(target, sig_bit, claim_tid) != 0)
        {
            if (!force_default && LinuxSignalGetHandlerVa(target, signum) != kSigDfl)
            {
                return 0;
            }
            bool claimed = false;
            if (thread_directed)
            {
                core::LinuxSigInfo unused_info{};
                bool unused_has = false;
                claimed = core::ProcessLinuxThreadSignalClaim(target, target_tid, signum, &unused_info, &unused_has);
            }
            else
            {
                claimed = core::ProcessLinuxSignalClaimPending(target, signum);
            }
            if (claimed)
            {
                // Publish the signaled exit BEFORE killing so the final reap
                // forwards was_signaled / exit_signal to the parent's wait4.
                // Write-once: an exit_group or fatal signal that got there
                // first keeps its status.
                (void)core::ProcessLinuxPublishGroupExit(target, true, static_cast<u8>(signum & 0x7F), 0);
                (void)sched::SchedKillByProcess(target);
                return 0;
            }
        }
        // Non-fatal default, blocked fatal signal, or already-claimed signal:
        // leave remaining pending state intact for signalfd / rt_sigpending.
        return 0;
    }
    // User handler installed. The bit stays pending; the dispatcher's
    // return path (LinuxSignalCheckAndDeliver in signal_deliver.cpp)
    // builds the rt_sigframe and runs the handler, or signalfd_read
    // drains it first if the signal is blocked.
    return 0;
}

// Linux: rt_sigaction(signum, new_act, old_act, sigsetsize).
// Persists per-process disposition for `signum` so a caller that
// installs SIG_IGN and then queries the slot back gets the same
// value. We don't actually deliver signals yet, but musl + glibc
// race startup paths inspect the slot table to decide e.g.
// whether SIGPIPE is SIG_IGN'd — returning the previous value
// matters even though we never actually raise a signal.
//
// Linux sigaction layout (offsets into the user struct):
//   0x00  sa_handler (u64) or sa_sigaction
//   0x08  sa_flags (u64)
//   0x10  sa_restorer (u64)
//   0x18  sa_mask (u64, first u64 of the sigset)
i64 DoRtSigaction(u64 signum, u64 new_act, u64 old_act, u64 sigsetsize)
{
    // Linux: sigsetsize must be exactly sizeof(sigset_t) (8 on x86_64).
    if (sigsetsize != kLinuxSigsetBytes)
        return kEINVAL;
    if (signum == 0 || signum >= core::Process::kLinuxSignalCount)
        return kEINVAL;
    // POSIX: SIGKILL (9) and SIGSTOP (19) MUST NOT have user-installable
    // handlers. Linux rejects with -EINVAL at the syscall boundary. We
    // do force-default these at delivery time (signal_deliver.cpp:148),
    // but storing the user-supplied handler still pollutes the slot
    // table — subsequent rt_sigaction queries observe it, and a future
    // refactor that loses the force-default check would suddenly start
    // dispatching the handler. Reject up-front so the contract holds
    // independent of the delivery path's defenses.
    constexpr u32 kSIGKILL = 9;
    constexpr u32 kSIGSTOP = 19;
    if (signum == kSIGKILL || signum == kSIGSTOP)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;

    // Validate and stage the incoming sigaction BEFORE touching any kernel
    // state so non-canonical handler/restorer pointers fail cleanly with
    // -EINVAL (preventing ring-0 iretq #GP(0) after swapgs).
    core::Process::LinuxSigAction next{};
    if (new_act != 0)
    {
        u64 in[4] = {0, 0, 0, 0};
        if (!mm::CopyFromUser(in, reinterpret_cast<const void*>(new_act), sizeof(in)))
            return kEFAULT;
        if (!LinuxValidateSigactionHandler(in[0]) || !LinuxValidateSigactionRestorer(in[1], in[2]))
            return kEINVAL;
        constexpr u64 kUnblockable = core::ProcessLinuxSignalBit(kSIGKILL) | core::ProcessLinuxSignalBit(kSIGSTOP);
        next.handler_va = in[0];
        next.flags = in[1];
        next.restorer_va = in[2];
        next.mask = in[3] & ~kUnblockable;
    }

    // Exchange under g_signal_deliver_lock so concurrent CLONE_THREAD callers
    // and LinuxSignalCheckAndDeliver observe a consistent 4-field sigaction
    // record. All user copies stay strictly outside the spinlock.
    core::Process::LinuxSigAction prev{};
    LinuxSignalExchangeAction(p, static_cast<u32>(signum), new_act != 0 ? &next : nullptr,
                              old_act != 0 ? &prev : nullptr);

    if (old_act != 0)
    {
        u64 out[4] = {prev.handler_va, prev.flags, prev.restorer_va, prev.mask};
        if (!mm::CopyToUser(reinterpret_cast<void*>(old_act), out, sizeof(out)))
        {
            if (new_act != 0)
                LinuxSignalExchangeAction(p, static_cast<u32>(signum), &prev, nullptr);
            return kEFAULT;
        }
    }
    // Linux do_sigaction(): setting SIG_IGN discards every pending instance
    // (shared + per-thread sets and their queued siginfo).
    constexpr u64 kSigIgnHandler = 1;
    if (new_act != 0 && next.handler_va == kSigIgnHandler)
        core::ProcessLinuxSignalDiscard(p, static_cast<u32>(signum));
    return 0;
}

// Linux: rt_sigprocmask(how, set, oldset, sigsetsize).
//   how == 0 SIG_BLOCK   — mask |= set
//   how == 1 SIG_UNBLOCK — mask &= ~set
//   how == 2 SIG_SETMASK — mask  = set
i64 DoRtSigprocmask(u64 how, u64 user_set, u64 user_oldset, u64 sigsetsize)
{
    if (sigsetsize != kLinuxSigsetBytes)
        return kEINVAL;
    constexpr u64 kSigSetMask = 2;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;
    u64 set = 0;
    if (user_set != 0)
    {
        if (how > kSigSetMask)
            return kEINVAL;
        if (!mm::CopyFromUser(&set, reinterpret_cast<const void*>(user_set), sizeof(set)))
            return kEFAULT;
    }
    u64 prev = 0;
    if (!LinuxSignalUpdateMask(p, how, user_set != 0, set, &prev))
        return kEINVAL;
    if (user_oldset != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_oldset), &prev, sizeof(prev)))
        {
            if (user_set != 0)
                (void)LinuxSignalUpdateMask(p, kSigSetMask, true, prev, nullptr);
            return kEFAULT;
        }
    }
    return 0;
}

// Linux: sigaltstack(ss, old_ss). Delegates to signal_deliver.cpp's bounded
// per-(pid, tid) sigaltstack table (SS_ONSTACK / SS_DISABLE / SS_AUTODISARM).
i64 DoSigaltstack(u64 ss, u64 old_ss, u64 current_rsp)
{
    return LinuxSignalDoSigaltstack(ss, old_ss, current_rsp);
}

// Linux: rt_sigreturn. Called by the user-mode trampoline (sa_restorer)
// at the end of a signal handler. The trap frame on entry has its rsp
// pointing at the LinuxSignalFrame the kernel wrote in
// LinuxSignalCheckAndDeliver; this handler restores every saved
// register and the signal mask so iretq lands the original syscall
// caller exactly where it was, with the original syscall's rax
// preserved.
//
// If the slot table doesn't have a recorded delivery for this pid,
// or the magic header on the user stack is corrupt, treat as a
// fatal protocol violation and kill the task — better than letting
// a malicious user program fabricate a bogus frame and inject
// arbitrary register state.
i64 DoRtSigreturn(arch::TrapFrame* frame)
{
    if (!LinuxSignalRestoreFrame(frame))
    {
        arch::SerialWrite("[linux] rt_sigreturn on task without saved frame — exiting\n");
        sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
        return 0;
    }
    // The dispatcher will write rv into frame->rax; we already
    // restored frame->rax to the original syscall's value. Return
    // the same value so that overwrite is a no-op.
    return static_cast<i64>(frame->rax);
}

// rt_sigpending(set, sigsetsize). Reads the per-process pending
// bitmap that LinuxSignalDeliver populates. The mask the caller
// has blocked via rt_sigprocmask doesn't filter the bitmap; in
// real Linux, blocked-and-pending IS the result, which is exactly
// what we report. Linux accepts any sigsetsize up to sizeof(sigset_t) and
// copies exactly that many bytes (0 copies nothing and succeeds).
i64 DoRtSigpending(u64 user_set, u64 sigsetsize)
{
    if (sigsetsize > kLinuxSigsetBytes)
        return kEINVAL;
    if (sigsetsize == 0)
        return 0;
    if (user_set == 0)
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    // Linux reports the thread's private set united with the shared set.
    const u64 pending = core::ProcessLinuxSignalPendingSnapshot(p) |
                        core::ProcessLinuxThreadSignalPendingSnapshot(p, sched::CurrentTaskId());
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_set), &pending, sigsetsize))
        return kEFAULT;
    return 0;
}

// rt_sigsuspend(mask, sigsetsize): install `mask` temporarily and sleep
// until a handled signal is pending. The handler frame delivered on this
// syscall's return records the ORIGINAL mask, so sigreturn restores it
// (LinuxSigsuspendBegin / signal_deliver.cpp); if nothing gets delivered the
// syscall exit restores it (LinuxSigsuspendRestoreIfPending). Always -EINTR.
i64 DoRtSigsuspend(u64 user_mask, u64 sigsetsize)
{
    if (sigsetsize != kLinuxSigsetBytes)
        return kEINVAL;
    u64 mask = 0;
    if (!mm::CopyFromUser(&mask, reinterpret_cast<const void*>(user_mask), sizeof(mask)))
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINTR;
    // Install this thread's temporary mask (saved per-thread on Task, so
    // sibling threads run rt_sigsuspend independently; a nested call preserves
    // the original saved mask and returns true, returning false only when the
    // process or current task is invalid).
    if (!LinuxSigsuspendBegin(p, sched::CurrentTaskId(), mask))
        return kEINTR;
    (void)LinuxInterruptibleWait(p, ~u64{0});
    return kEINTR;
}
// rt_sigtimedwait(set, info, timeout, sigsetsize): take one pending signal
// of `set` (SIGKILL / SIGSTOP are never taken) and return its number, filling
// `info` when non-NULL. With none pending, sleep until one arrives (each
// publication wakes Process::linux_signal_wq), the timeout passes (-EAGAIN;
// NULL waits forever), or a handled signal outside the set is pending or the
// task is cancelled (-EINTR). A zero timeout polls once, after raising any
// due timer, and answers -EAGAIN even with some other handled signal pending:
// Linux do_sigtimedwait sleeps only for a non-zero timeout and reports
// -EINTR only for a sleep a signal cut short. A failed `info` copy-out puts
// the signal back and returns -EFAULT.
// The caller normally blocks the waited set first (the sigwait contract). A
// blocked signal is never acted on by the send path or the return path --
// even a fatal-default one stays pending (LinuxSignalDeliverInfo) -- so it
// waits here. An unblocked handled signal of the set may be taken by
// whichever consumer claims it first; each instance is claimed exactly once.
i64 DoRtSigtimedwait(u64 user_mask, u64 user_info, u64 user_ts, u64 sigsetsize)
{
    if (sigsetsize != kLinuxSigsetBytes)
        return kEINVAL;
    u64 set = 0;
    if (!mm::CopyFromUser(&set, reinterpret_cast<const void*>(user_mask), sizeof(set)))
        return kEFAULT;
    constexpr u32 kSIGKILL = 9;
    constexpr u32 kSIGSTOP = 19;
    set &= ~(core::ProcessLinuxSignalBit(kSIGKILL) | core::ProcessLinuxSignalBit(kSIGSTOP));
    u64 deadline = ~u64{0};
    bool poll_once = false;
    if (user_ts != 0)
    {
        struct
        {
            i64 tv_sec;
            i64 tv_nsec;
        } ts;
        if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(user_ts), sizeof(ts)))
            return kEFAULT;
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= static_cast<i64>(kLinuxNsPerSec))
            return kEINVAL;
        const u64 timeout_ns = LinuxTimespecToNs(ts.tv_sec, ts.tv_nsec);
        poll_once = timeout_ns == 0;
        const u64 ticks = LinuxNsToTicksCeil(timeout_ns, sched::kSchedTickNs);
        const u64 now = sched::SchedNowTicks();
        deadline = (ticks >= ~u64{0} - now) ? ~u64{0} - 1 : now + ticks;
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;
    // Readiness check of the wait: claim one pending signal of `set` for the
    // calling thread (stack-owned context; runs with no spinlock held).
    struct WaitCtx
    {
        core::Process* p;
        u64 tid;
        u64 set;
        LinuxClaimedSignal claim;
    };
    WaitCtx ctx{p, sched::CurrentTaskId(), set, LinuxClaimedSignal{}};
    bool (*const claim_one)(void*) = [](void* raw) -> bool
    {
        auto* c = static_cast<WaitCtx*>(raw);
        if (!LinuxClaimSignal(c->p, c->tid, c->set, &c->claim))
            return false;
        if (c->claim.rearm)
            core::ProcessLinuxSignalRestorePending(c->p, core::ProcessLinuxSignalBit(c->claim.sig));
        return true;
    };
    LinuxWaitResult wait_result = LinuxWaitResult::Deadline;
    if (poll_once)
    {
        LinuxAlarmCheckAndRaise(p);
        if (claim_one(&ctx))
            wait_result = LinuxWaitResult::Ready;
    }
    else
    {
        wait_result = LinuxInterruptibleWaitUntil(p, deadline, claim_one, &ctx);
    }
    switch (wait_result)
    {
    case LinuxWaitResult::Ready:
        break;
    case LinuxWaitResult::Deadline:
        return kEAGAIN;
    case LinuxWaitResult::Interrupted:
    case LinuxWaitResult::Cancelled:
        return kEINTR;
    }
    LinuxClaimedSignal& claim = ctx.claim;
    if (user_info != 0)
    {
        LinuxSiginfoT info{};
        LinuxFillClaimedSiginfo(p, claim, &info);
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_info), &info, sizeof(info)))
        {
            LinuxUnclaimSignal(p, claim);
            return kEFAULT;
        }
    }
    else
    {
        // Consuming a timer signal resolves its overrun count even unread.
        LinuxResolveClaimedTimer(p, claim);
    }
    return static_cast<i64>(claim.sig);
}

} // namespace duetos::subsystems::linux::internal
