/*
 * Linux signal delivery — user-handler trampoline + sigreturn.
 *
 * Implementation: see signal_deliver.h for the design rationale.
 *
 * The on-user-stack LinuxSignalFrame carries the kernel's magic header,
 * saved trap-frame state, and standard Linux x86_64 siginfo_t (128B) +
 * ucontext_t (424B). When SA_SIGINFO is set, frame->rsi points directly
 * at stage.siginfo and frame->rdx points directly at stage.ucontext, and
 * rt_sigreturn restores GPRs/RIP/RSP/sigmask from ucontext_t after
 * canonical-VA and RFLAGS sanitization. When SA_ONSTACK is set and a
 * valid sigaltstack is configured, delivery switches onto the altstack.
 */

#include "subsystems/linux/signal_deliver.h"

#include "subsystems/linux/linux_exit_work.h"

#include "arch/x86_64/fpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/user_rflags.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::linux::internal
{

// Defined in syscall_sig.cpp (declared in syscall_internal.h); used to force
// SIGSEGV when a signal frame would overflow the sigaltstack.
i64 LinuxSignalDeliver(core::Process* target, u32 signum);
i64 LinuxSignalDeliverInfo(core::Process* target, const core::LinuxSigInfo& info, u64 target_tid, bool override_rlimit,
                           bool* queued_out);
// Defined in syscall_timer.cpp (declared in syscall_internal.h): raise every
// due interval / POSIX timer of `p` (exit-to-user and interruptible waits).
void LinuxAlarmCheckAndRaise(core::Process* p);
// Defined in syscall_sig.cpp (declared in syscall_internal.h): the signal's
// default action terminates the process.
bool LinuxSignalIsFatalDefault(u32 signum);
// Defined in pidfd_splice.cpp (declared in syscall_internal.h): wake
// poll/select/epoll waiters when a shared pending signal is retargeted.
void LinuxPollEventWake();

namespace
{

// Magic sentinel — 'DUETOSSF' as a u64 (little-endian: F S S O T E U D)
constexpr u64 kSignalFrameMagic = 0x4653534F54455544ULL;

// SA_RESTORER — sigaction flag set by glibc / musl when they
// supply their own user-mode trampoline that issues
// rt_sigreturn. Without it, v0 has no user-mode pad we can route
// the handler return through.
constexpr u64 kSaRestorer = 0x04000000;

// SIG_DFL / SIG_IGN sentinels (Linux). Handler VAs equal to one
// of these are NOT user-installed handlers.
constexpr u64 kSigDfl = 0;
constexpr u64 kSigIgn = 1;

constexpr u32 kSIGKILL = 9;
constexpr u32 kSIGSEGV = 11;
constexpr u32 kSIGSTOP = 19;

// Signal frame written onto the user stack just below the
// retaddr slot that the handler's `ret` will pop. Layout is
// 16-byte aligned at the top so the handler sees an x86-64 ABI-
// shaped stack on entry (SP % 16 == 8 right at handler's `push
// rbp`-equivalent).
struct alignas(16) LinuxSignalFrame
{
    u64 magic;    // kSignalFrameMagic — gates rt_sigreturn
    u64 sa_flags; // sigaction flags captured at delivery (SA_SIGINFO, SA_ONSTACK, ...)

    // Saved trap frame — every byte iretq cares about plus the
    // GPRs the dispatcher loaded into the TrapFrame layout.
    u64 saved_r15;
    u64 saved_r14;
    u64 saved_r13;
    u64 saved_r12;
    u64 saved_r11;
    u64 saved_r10;
    u64 saved_r9;
    u64 saved_r8;
    u64 saved_rbp;
    u64 saved_rdi;
    u64 saved_rsi;
    u64 saved_rdx;
    u64 saved_rcx;
    u64 saved_rbx;
    u64 saved_rax; // syscall return value the caller will see post-handler
    u64 saved_rip;
    u64 saved_rflags;
    u64 saved_rsp;
    u64 saved_cs;
    u64 saved_ss;

    // Per-process state captured at delivery time. rt_sigreturn
    // restores `signal_mask` so the kernel's transient mask
    // changes during the handler are reverted.
    u64 saved_signal_mask;

    // Diagnostic — what signal triggered this delivery. Useful
    // for serial logging at sigreturn time.
    u64 signum;

    // Standard Linux x86_64 siginfo_t (128B) + ucontext_t (424B),
    // exposed to SA_SIGINFO handlers via frame->rsi / frame->rdx.
    LinuxSiginfoT siginfo;
    LinuxUcontextT ucontext;
    // Zeroed glibc ucontext_t tail (__fpregs_mem, __ssp) so reads of the full
    // 968-byte glibc struct stay inside the frame; see signal_deliver.h.
    LinuxUcontextGlibcTail uc_tail;
    u64 _tail_pad;
};
static_assert((sizeof(LinuxSignalFrame) % 16) == 0, "LinuxSignalFrame must be 16-byte aligned in size");

// sigaltstack(2) state per (pid, tid); see the LinuxAltStack* helpers in
// signal_deliver.h. Guarded by g_signal_deliver_lock.
LinuxAltStackTable g_altstack_table{};

// Top-of-frame pointer recorded by Deliver and consumed by Restore.
// Stored per-process in `Process::linux_signal_frame_va` (0 = no
// delivery in flight) rather than a global pid-hashed slot table: a
// pid-modular collision in the old `g_slots[pid % 64]` let one
// process's signal frame VA overwrite another's, so the victim's
// rt_sigreturn would CopyFromUser an attacker-controlled frame and
// restore attacker-chosen rip/rsp/registers into its trap frame.
// A BOUNDED STACK, not one slot. The old single-slot form carried the
// comment "1-deep per process is adequate for v0 (no nested delivery)",
// but nothing enforced that premise: no guard refuses delivery while a
// handler is running, and LinuxSignalDeliver is reachable from kill(2),
// tgkill(2) and pidfd_send_signal(2). A second signal overwrote the
// saved frame VA, so the OUTER handler's rt_sigreturn found an empty
// slot — which Restore reports as "caller invented an rt_sigreturn" and
// the caller treats as fatal. Any process able to signal a target could
// therefore kill it by signalling twice while it sat in a handler.
//
// Returns false when the stack is full. Deliver MUST honour that and
// refuse the signal rather than proceed: dropping a signal is
// recoverable, clobbering a live handler's return frame is not.
// Each slot is tagged with the delivering thread's TID so sibling
// CLONE_THREAD tasks cannot pop each other's saved signal frames.
bool SlotPush(::duetos::core::Process* p, u64 tid, u64 frame_va)
{
    return LinuxSignalFrameSlotPush(p->linux_signal_frame_va, p->linux_signal_frame_tid, &p->linux_signal_frame_depth,
                                    ::duetos::core::Process::kLinuxSignalFrameDepth, tid, frame_va);
}

// Pops the MOST RECENT frame belonging to `tid`. Handlers unwind
// last-in-first-out per thread, so rt_sigreturn consumes only the
// calling thread's innermost delivery.
bool SlotTake(::duetos::core::Process* p, u64 tid, u64& out_frame_va)
{
    return LinuxSignalFrameSlotTake(p->linux_signal_frame_va, p->linux_signal_frame_tid, &p->linux_signal_frame_depth,
                                    tid, &out_frame_va);
}

constinit ::duetos::sync::SpinLock g_signal_deliver_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = ::duetos::sync::kLockClassUnclassified,
};

// Linux force_sigsegv()/force_sig(SIGSEGV): if SIGSEGV is the signal that
// just failed, ignored, or blocked in `base_mask`, reset it to SIG_DFL; then
// unblock it and raise it. A default SIGSEGV kills the process with
// SIGSEGV status. Must be called WITHOUT g_signal_deliver_lock held.
void ForceSigsegv(::duetos::core::Process* p, u32 failed_sig, bool use_base_mask, u64 base_mask)
{
    const u64 segv_bit = ::duetos::core::ProcessLinuxSignalBit(kSIGSEGV);
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const u64 mask = use_base_mask ? base_mask : ::duetos::sched::SchedLinuxSigBlocked(self);
    auto& segv_action = p->linux_sigactions[kSIGSEGV];
    if (failed_sig == kSIGSEGV || segv_action.handler_va == kSigIgn || (mask & segv_bit) != 0)
        segv_action = ::duetos::core::Process::LinuxSigAction{};
    ::duetos::sched::SchedLinuxSigBlockedStore(self, mask & ~segv_bit);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    // Linux force_sig(SIGSEGV): SEND_SIG_PRIV, si_code SI_KERNEL, aimed at the
    // faulting thread itself (never a sibling).
    ::duetos::core::LinuxSigInfo info{};
    info.signo = kSIGSEGV;
    info.code = ::duetos::core::kLinuxSiKernelCode;
    (void)LinuxSignalDeliverInfo(p, info, ::duetos::sched::CurrentTaskId(), true, nullptr);
}

// Load the architectural init FPU state (Linux fpu__clear_user_states):
// a signal handler starts with a clean FPU, the interrupted state lives in
// the frame's fpstate image.
void FpuLoadInitState(bool xsave, u64 mask)
{
    alignas(64) u8 init_image[kLinuxXsaveMinBytes];
    LinuxFpuBuildInitImage(init_image, xsave ? kLinuxXsaveMinBytes : kLinuxFxsaveBytes);
    ::FpuRestoreXState(init_image, xsave ? mask : 0);
}

// Pick the lowest-numbered pending, unmasked signal the return path acts on:
// one with a user handler, or one left at SIG_DFL whose default action is
// fatal (`fatal_out` = true). The send path applies a fatal default at once
// unless the signal is blocked, so a fatal one found here was blocked when it
// was sent and has since been unblocked (sigprocmask, sigreturn, the end of
// sigsuspend), or was raised straight into the pending set (an interval
// timer's SIGALRM / SIGVTALRM / SIGPROF); its default action applies now, as
// Linux does when the signal is dequeued. Returns 0 if none. SIGKILL / SIGSTOP are skipped (the kernel
// handles those via LinuxSignalDeliver's default-action path; they never
// reach a user handler): LinuxClassifyUnblockedSignal, the same rule
// LinuxWaitInterrupted applies. Caller holds g_signal_deliver_lock; any
// signal dropped for lacking both SA_RESTORER and vDSO is recorded in
// `dropped_no_restorer_mask` so serial logging runs after unlock.
// The candidate set is the process bitmap plus the calling thread's private
// set (thread-directed signals); `tid` names that thread.
// `rearm_mask` collects process-wide signals whose dropped instance left
// another queued instance behind; the caller re-publishes them after unlock.
u32 PickEligible(::duetos::core::Process* p, u64 tid, u64& dropped_no_restorer_mask, u64& rearm_mask, bool& fatal_out)
{
    fatal_out = false;
    const u64 thread_pending = ::duetos::core::ProcessLinuxThreadSignalPendingSnapshot(p, tid);
    const u64 pending = ::duetos::core::ProcessLinuxSignalPendingSnapshot(p) | thread_pending;
    const u64 deliverable = pending & ~::duetos::sched::SchedLinuxSigBlocked(::duetos::sched::CurrentTask());
    if (deliverable == 0)
        return 0;
    for (u32 sig = 1; sig < ::duetos::core::Process::kLinuxSignalCount; ++sig)
    {
        const u64 bit = ::duetos::core::ProcessLinuxSignalBit(sig);
        if ((deliverable & bit) == 0)
            continue;
        const auto& slot = p->linux_sigactions[sig];
        const LinuxUnblockedSignalAction action =
            LinuxClassifyUnblockedSignal(sig, slot.handler_va, LinuxSignalIsFatalDefault(sig));
        if (action == LinuxUnblockedSignalAction::Keep)
            continue;
        if (action == LinuxUnblockedSignalAction::Terminate)
        {
            fatal_out = true;
            return sig;
        }
        if ((slot.flags & kSaRestorer) == 0 || slot.restorer_va == 0)
        {
            // No SA_RESTORER from the sigaction call. Fall back
            // to the per-process vDSO __kernel_rt_sigreturn
            // trampoline — same path real Linux takes when
            // userland's libc hasn't supplied its own restorer.
            // If the vDSO somehow didn't map (rare; only on frame
            // OOM during spawn), drop the pending bit so a one-off
            // broken PE doesn't hang forever.
            if (p->linux_vdso_rt_sigreturn_va == 0)
            {
                // Claim exactly the bit we observed. A simultaneous producer
                // may re-publish the same coalesced signal after this claim;
                // no read/modify/write store is allowed to erase it. The
                // dropped instance's queued info goes with it.
                LinuxClaimedSignal dropped{};
                if (LinuxClaimSignal(p, tid, bit, &dropped))
                {
                    if (dropped.rearm)
                        rearm_mask |= bit;
                    dropped_no_restorer_mask |= bit;
                }
                continue;
            }
            // Else fall through — Deliver() resolves the restorer
            // VA from sa.restorer_va OR proc->linux_vdso_*.
        }
        return sig;
    }
    return 0;
}

} // namespace

void LinuxCloneInitThreadSignalState(::duetos::sched::Task* child, u64 creator_blocked)
{
    ::duetos::sched::SchedLinuxSigBlockedStore(child, creator_blocked);
    ::duetos::sched::SchedLinuxSigSavedBlockedStore(child, 0);
    ::duetos::sched::SchedLinuxSigSavedActiveStore(child, false);
}

void LinuxSignalRetargetOnThreadExit(::duetos::core::Process* p, u64 tid)
{
    (void)tid;
    if (p == nullptr)
        return;
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    ::duetos::sched::SchedLinuxSigBlockedStore(self, ~u64{0});
    ::duetos::sched::SchedLinuxSigSavedActiveStore(self, false);
    if (::duetos::core::ProcessLinuxSignalPendingSnapshot(p) != 0)
    {
        ::duetos::core::ProcessLinuxSignalNotifyWaiters(p);
        LinuxPollEventWake();
    }
}

bool LinuxClaimSignal(::duetos::core::Process* p, u64 tid, u64 set, LinuxClaimedSignal* out)
{
    const u64 thread_pending = ::duetos::core::ProcessLinuxThreadSignalPendingSnapshot(p, tid) & set;
    for (u32 sig = 1; thread_pending != 0 && sig < ::duetos::core::Process::kLinuxSignalCount; ++sig)
    {
        if ((thread_pending & ::duetos::core::ProcessLinuxSignalBit(sig)) == 0)
            continue;
        LinuxClaimedSignal c{};
        if (::duetos::core::ProcessLinuxThreadSignalClaim(p, tid, sig, &c.info, &c.has_info))
        {
            c.sig = sig;
            c.thread_tid = tid;
            *out = c;
            return true;
        }
    }
    const u64 shared_pending = ::duetos::core::ProcessLinuxSignalPendingSnapshot(p) & set;
    for (u32 sig = 1; shared_pending != 0 && sig < ::duetos::core::Process::kLinuxSignalCount; ++sig)
    {
        // Claim the exact coalesced bit: a producer on another CPU may
        // re-publish it concurrently, and compare/exchange never erases that
        // publication through a stale load/store pair.
        if ((shared_pending & ::duetos::core::ProcessLinuxSignalBit(sig)) == 0 ||
            !::duetos::core::ProcessLinuxSignalClaimPending(p, sig))
            continue;
        LinuxClaimedSignal c{};
        c.sig = sig;
        c.has_info = ::duetos::core::ProcessLinuxSignalTakeInfo(p, sig, &c.info, &c.rearm);
        *out = c;
        return true;
    }
    return false;
}

void LinuxUnclaimSignal(::duetos::core::Process* p, const LinuxClaimedSignal& claimed)
{
    ::duetos::core::ProcessLinuxSignalUnclaim(p, claimed.thread_tid, claimed.sig,
                                              claimed.has_info ? &claimed.info : nullptr);
}

void LinuxResolveClaimedTimer(::duetos::core::Process* p, LinuxClaimedSignal& claimed)
{
    ::duetos::core::LinuxSigInfo& info = claimed.info;
    if (!claimed.has_info || info.code != ::duetos::core::kLinuxSiTimerCode ||
        info.status == kLinuxTimerOverrunResolved)
        return;
    info.uid = LinuxTimerSignalDequeued(p, info.pid);
    info.status = kLinuxTimerOverrunResolved;
}

void LinuxFillClaimedSiginfo(::duetos::core::Process* p, LinuxClaimedSignal& claimed, LinuxSiginfoT* out)
{
    if (!claimed.has_info)
    {
        LinuxFillSiginfo(out, claimed.sig, 0, kLinuxSiKernel, 0, 0u, 0ULL);
        return;
    }
    LinuxResolveClaimedTimer(p, claimed);
    const ::duetos::core::LinuxSigInfo& info = claimed.info;
    LinuxFillQueuedSiginfo(out, claimed.sig, info.errno_value, info.code, info.pid, info.uid, info.status, info.value,
                           info.uid);
}

bool LinuxSignalCheckAndDeliver(::duetos::arch::TrapFrame* frame)
{
    using ::duetos::core::CurrentProcess;
    using ::duetos::core::Process;

    Process* p = CurrentProcess();
    if (p == nullptr)
        return false;
    // Only deliver on a return TO user-mode. cs == kernel selector
    // means a kernel-thread syscall (shouldn't happen for the Linux
    // dispatcher, but guard anyway).
    if ((frame->cs & 3) != 3)
        return false;

    u32 sig = 0;
    u64 handler_va = 0;
    u64 restorer_va = 0;
    u64 sa_flags = 0;
    u64 prev_mask = 0;
    u64 dropped_no_restorer_mask = 0;
    u64 rearm_mask = 0;
    bool fatal = false;
    LinuxClaimedSignal claimed{};
    LinuxStackT alt_stack = LinuxAltStackDisabled();
    const u64 tid = ::duetos::sched::CurrentTaskId();
    ::duetos::sched::Task* self_task = ::duetos::sched::CurrentTask();
    constexpr u64 kUnblockable =
        ::duetos::core::ProcessLinuxSignalBit(kSIGKILL) | ::duetos::core::ProcessLinuxSignalBit(kSIGSTOP);
    const ::duetos::sync::IrqFlags select_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    for (;;)
    {
        sig = PickEligible(p, tid, dropped_no_restorer_mask, rearm_mask, fatal);
        if (sig == 0)
            break;
        // Selection and consumption are separate because signalfd can claim
        // the same coalesced bit on another CPU. Only the successful atomic
        // claimant may construct a handler frame (or apply the default
        // action). The calling thread's private set is taken first (Linux
        // dequeue_signal order).
        if (LinuxClaimSignal(p, tid, ::duetos::core::ProcessLinuxSignalBit(sig), &claimed))
            break;
    }
    claimed.sig = sig;
    if (sig != 0 && !fatal)
    {
        const auto& sa = p->linux_sigactions[sig];
        handler_va = sa.handler_va;
        sa_flags = sa.flags;
        // Restorer VA: prefer the one supplied via sigaction's
        // SA_RESTORER pad; fall back to the per-process vDSO
        // trampoline when the caller's sigaction omitted it. The
        // PickEligible gate above guarantees the vDSO VA is non-zero
        // when we reach this fallback.
        restorer_va =
            ((sa.flags & kSaRestorer) != 0 && sa.restorer_va != 0) ? sa.restorer_va : p->linux_vdso_rt_sigreturn_va;
        const u64 sa_mask = sa.mask;
        prev_mask = ::duetos::sched::SchedLinuxSigBlocked(self_task);
        // rt_sigsuspend: the handler runs on top of the temporary mask, but
        // the frame (and so sigreturn) restores this thread's ORIGINAL mask.
        u64 base_mask = prev_mask;
        if (::duetos::sched::SchedLinuxSigSavedActive(self_task))
        {
            prev_mask = ::duetos::sched::SchedLinuxSigSavedBlocked(self_task);
            ::duetos::sched::SchedLinuxSigSavedActiveStore(self_task, false);
        }
        alt_stack = LinuxAltStackLookup(&g_altstack_table, p->pid, tid);

        // The pending bit was atomically claimed above. Transiently mask the
        // signal unless SA_NODEFER is set; sa_mask additions are honored and
        // SIGKILL/SIGSTOP remain unblockable.
        const u64 self_bit =
            ((sa_flags & kLinuxSaNodeferFlag) != 0) ? 0ULL : ::duetos::core::ProcessLinuxSignalBit(sig);
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, (base_mask | self_bit | sa_mask) & ~kUnblockable);
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, select_flags);

    // Another queued instance of a claimed (or dropped) process-wide signal
    // remains: re-publish its bit now that no spinlock is held.
    if (claimed.rearm)
        rearm_mask |= ::duetos::core::ProcessLinuxSignalBit(sig);
    if (rearm_mask != 0)
        ::duetos::core::ProcessLinuxSignalRestorePending(p, rearm_mask);

    if (dropped_no_restorer_mask != 0)
    {
        for (u32 dropped = 1; dropped < Process::kLinuxSignalCount; ++dropped)
        {
            if ((dropped_no_restorer_mask & ::duetos::core::ProcessLinuxSignalBit(dropped)) != 0)
            {
                ::duetos::arch::SerialWrite("[linux/signal] no SA_RESTORER and no vDSO for sig=");
                ::duetos::arch::SerialWriteHex(dropped);
                ::duetos::arch::SerialWrite(" — pending bit cleared\n");
            }
        }
    }
    if (sig == 0)
        return false;
    if (fatal)
    {
        // Default action of a signal that was blocked when it was sent:
        // terminate the whole thread group. The status is published before
        // the kill so the final reap reports was_signaled / exit_signal;
        // write-once, so a racing exit_group or fatal signal keeps its own.
        (void)::duetos::core::ProcessLinuxPublishGroupExit(p, true, static_cast<u8>(sig & 0x7F), 0);
        (void)::duetos::sched::SchedKillByProcess(p);
        return false;
    }

    // Defense in depth: refuse non-canonical or kernel-half handler/restorer
    // addresses even if a sigaction slot was somehow populated without going
    // through DoRtSigaction. Returning to ring 3 with a non-canonical RIP
    // faults #GP(0) on iretq after swapgs (kernel crash with user GS).
    if (!LinuxIsCanonicalUserVa(handler_va) || !LinuxIsCanonicalUserVa(restorer_va))
    {
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, prev_mask);
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        LinuxUnclaimSignal(p, claimed);
        ::duetos::arch::SerialWrite("[linux/signal] non-canonical handler/restorer VA; deferring\n");
        return false;
    }

    // Lay out user-stack: when SA_ONSTACK is set and a valid sigaltstack is
    // configured (and caller_rsp is not already inside it), switch onto the
    // altstack; otherwise skip the 128-byte red zone on the caller's stack.
    // Guard against unsigned underflow wrapping caller_rsp into kernel space.
    const u64 caller_rsp = frame->rsp;

    // Snapshot the interrupted thread's FPU/SSE/AVX state. The kernel is
    // built without SSE/x87 and the scheduler restores each task's FPU state
    // eagerly on switch-in, so the live registers here ARE the user state.
    // Linux layout: an XSAVE image (64-aligned, _fpx_sw_bytes + MAGIC2) or an
    // FXSAVE image (16-aligned) above the frame, uc_mcontext.fpstate -> it.
    const bool fpu_xsave = ::duetos::arch::FpuHasXsave();
    const u64 fpu_mask = ::duetos::arch::FpuXFeatureMask();
    const u32 fpu_xstate_size = LinuxFpuXstateSize(fpu_xsave, fpu_mask, ::duetos::arch::FpuSaveAreaSize());
    const u32 fpu_bytes = LinuxFpuSigframeBytes(fpu_xsave, fpu_xstate_size);
    alignas(64) u8 fpu_image[kLinuxFpuBufCap];
    if (fpu_bytes > kLinuxFpuBufCap)
    {
        // Only reachable if fpu.cpp enables components beyond x87/SSE/AVX
        // whose area exceeds the staging buffer; never deliver without state.
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, prev_mask);
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        LinuxUnclaimSignal(p, claimed);
        ::duetos::arch::SerialWrite("[linux/signal] xstate area exceeds signal staging buffer; deferring\n");
        return false;
    }
    // XSAVE leaves bytes 464..511 and the reserved header bytes untouched,
    // so start from zero.
    LinuxFpZero(fpu_image, fpu_bytes);
    ::FpuSaveXState(fpu_image, fpu_xsave ? fpu_mask : 0);
    if (fpu_xsave)
        LinuxFpuStampSwBytes(fpu_image, fpu_xstate_size, fpu_mask);

    LinuxSignalDeliveryLayout layout{};
    if (!LinuxIsCanonicalUserVa(caller_rsp) ||
        !LinuxResolveSignalDeliveryStackFpu(caller_rsp, sa_flags, alt_stack, sizeof(LinuxSignalFrame), fpu_bytes,
                                            fpu_xsave ? 64ULL : 16ULL, &layout))
    {
        if (layout.altstack_overflow)
        {
            // Linux get_sigframe() + force_sigsegv(): the frame would run off
            // the altstack, so the signal is consumed and SIGSEGV is forced.
            // A SIGSEGV that itself overflows resets to SIG_DFL (fatal); a
            // blocked or ignored SIGSEGV is reset to SIG_DFL and unblocked.
            ::duetos::arch::SerialWrite("[linux/signal] signal frame overflows sigaltstack; forcing SIGSEGV\n");
            ForceSigsegv(p, sig, true, prev_mask);
            return false;
        }
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, prev_mask);
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        LinuxUnclaimSignal(p, claimed);
        ::duetos::arch::SerialWrite("[linux/signal] invalid caller_rsp for signal frame; deferring\n");
        return false;
    }
    const u64 frame_va = layout.frame_va;
    const u64 retaddr_va = layout.retaddr_va;

    LinuxSignalFrame stage{};
    stage.magic = kSignalFrameMagic;
    stage.sa_flags = sa_flags;
    stage.saved_r15 = frame->r15;
    stage.saved_r14 = frame->r14;
    stage.saved_r13 = frame->r13;
    stage.saved_r12 = frame->r12;
    stage.saved_r11 = frame->r11;
    stage.saved_r10 = frame->r10;
    stage.saved_r9 = frame->r9;
    stage.saved_r8 = frame->r8;
    stage.saved_rbp = frame->rbp;
    stage.saved_rdi = frame->rdi;
    stage.saved_rsi = frame->rsi;
    stage.saved_rdx = frame->rdx;
    stage.saved_rcx = frame->rcx;
    stage.saved_rbx = frame->rbx;
    stage.saved_rax = frame->rax;
    stage.saved_rip = frame->rip;
    stage.saved_rflags = frame->rflags;
    stage.saved_rsp = frame->rsp;
    stage.saved_cs = frame->cs;
    stage.saved_ss = frame->ss;
    stage.saved_signal_mask = prev_mask;
    stage.signum = sig;

    const LinuxSignalRegs regs{
        .r15 = frame->r15,
        .r14 = frame->r14,
        .r13 = frame->r13,
        .r12 = frame->r12,
        .r11 = frame->r11,
        .r10 = frame->r10,
        .r9 = frame->r9,
        .r8 = frame->r8,
        .rbp = frame->rbp,
        .rdi = frame->rdi,
        .rsi = frame->rsi,
        .rdx = frame->rdx,
        .rcx = frame->rcx,
        .rbx = frame->rbx,
        .rax = frame->rax,
        .rip = frame->rip,
        .rflags = frame->rflags,
        .rsp = frame->rsp,
        .cs = frame->cs,
        .ss = frame->ss,
    };
    // Sender identity comes from the claimed instance's queued siginfo
    // (ProcessLinuxSignalSend); bare bitmap raises report SI_KERNEL.
    LinuxFillClaimedSiginfo(p, claimed, &stage.siginfo);
    LinuxFillUcontext(&stage.ucontext, regs, layout.uc_stack, prev_mask, 0ULL);
    stage.ucontext.uc_mcontext.fpstate = layout.fpstate_va;
    stage.ucontext.uc_flags = kLinuxUcSigcontextSs | (fpu_xsave ? kLinuxUcFpXstate : 0ULL);

    if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(layout.fpstate_va), fpu_image, fpu_bytes) ||
        !::duetos::mm::CopyToUser(reinterpret_cast<void*>(frame_va), &stage, sizeof(stage)))
    {
        // CopyToUser miss — the user RSP must be unmapped or
        // outside the user half. Restore the mask under the delivery
        // lock, then re-set the pending bit outside the lock so
        // signalfd can still drain it without nesting g_sched_lock.
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, prev_mask);
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        LinuxUnclaimSignal(p, claimed);
        ::duetos::arch::SerialWrite("[linux/signal] CopyToUser frame failed; deferring\n");
        return false;
    }

    if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(retaddr_va), &restorer_va, sizeof(restorer_va)))
    {
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, prev_mask);
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        LinuxUnclaimSignal(p, claimed);
        ::duetos::arch::SerialWrite("[linux/signal] CopyToUser retaddr failed; deferring\n");
        return false;
    }

    // Push the frame BEFORE mutating the trap frame. If the nesting
    // stack is full, DEFER exactly as the CopyToUser failures above do:
    // restore the mask under the lock, re-pend the signal outside it,
    // and leave the trap frame untouched so the interrupted code
    // resumes normally. The signal is retried at the next delivery
    // point, by which time an inner handler has usually returned and
    // freed a slot.
    //
    // The old code could not fail here — it overwrote whatever was
    // saved — which is precisely how an outer handler lost its return
    // frame and got the process killed.
    const ::duetos::sync::IrqFlags push_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const bool pushed = SlotPush(p, tid, frame_va);
    if (!pushed)
    {
        ::duetos::sched::SchedLinuxSigBlockedStore(self_task, prev_mask);
    }
    else
    {
        if ((sa_flags & kLinuxSaResethandFlag) != 0)
            p->linux_sigactions[sig] = core::Process::LinuxSigAction{};
        if (layout.used_altstack && (static_cast<u32>(alt_stack.ss_flags) & kLinuxSsAutodisarm) != 0)
            LinuxAltStackDisarm(&g_altstack_table, p->pid, tid);
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, push_flags);
    if (!pushed)
    {
        LinuxUnclaimSignal(p, claimed);
        ::duetos::arch::SerialWrite("[linux/signal] nesting depth exhausted; deferring sig\n");
        return false;
    }

    // The handler starts with init FPU state (Linux fpu__clear_user_states);
    // rt_sigreturn reloads the saved image from uc_mcontext.fpstate.
    FpuLoadInitState(fpu_xsave, fpu_mask);

    // Mutate the trap frame so iretq lands in the handler.
    frame->rip = handler_va;
    frame->rsp = retaddr_va;
    frame->rdi = sig; // first arg: signum
    if ((sa_flags & kLinuxSaSiginfoFlag) != 0)
    {
        frame->rsi = frame_va + __builtin_offsetof(LinuxSignalFrame, siginfo);
        frame->rdx = frame_va + __builtin_offsetof(LinuxSignalFrame, ucontext);
    }
    else
    {
        frame->rsi = 0;
        frame->rdx = 0;
    }

    ::duetos::arch::SerialWrite("[linux/signal] deliver sig=");
    ::duetos::arch::SerialWriteHex(sig);
    ::duetos::arch::SerialWrite(" handler=");
    ::duetos::arch::SerialWriteHex(handler_va);
    ::duetos::arch::SerialWrite(" restorer=");
    ::duetos::arch::SerialWriteHex(restorer_va);
    ::duetos::arch::SerialWrite(" frame_va=");
    ::duetos::arch::SerialWriteHex(frame_va);
    ::duetos::arch::SerialWrite("\n");
    return true;
}

bool LinuxSignalForceFault(::duetos::arch::TrapFrame* frame, u32 signum, i32 si_code, u64 fault_addr)
{
    using ::duetos::core::Process;
    Process* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || frame == nullptr || (frame->cs & 3) != 3 || p->abi_flavor != ::duetos::core::kAbiLinux ||
        !LinuxIsFaultSignal(signum))
        return false;
    const u64 bit = ::duetos::core::ProcessLinuxSignalBit(signum);
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    u64 handler = kSigDfl;
    {
        const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        auto& action = p->linux_sigactions[signum];
        const u64 blocked = ::duetos::sched::SchedLinuxSigBlocked(self);
        // force_sig_info_to_task(): a blocked or ignored synchronous fault
        // cannot be deferred or dropped -- reset to SIG_DFL and unblock.
        if ((blocked & bit) != 0 || action.handler_va == kSigIgn)
        {
            action = Process::LinuxSigAction{};
            ::duetos::sched::SchedLinuxSigBlockedStore(self, blocked & ~bit);
        }
        handler = action.handler_va;
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    }
    if (handler != kSigDfl)
    {
        ::duetos::core::LinuxSigInfo info{};
        info.signo = signum;
        info.code = si_code;
        info.value = fault_addr; // si_addr (LinuxFillQueuedSiginfo)
        // Kernel source: never refused for RLIMIT_SIGPENDING.
        if (::duetos::core::ProcessLinuxSignalSend(p, info, ::duetos::sched::CurrentTaskId(), true, nullptr) == 0 &&
            LinuxSignalCheckAndDeliver(frame))
        {
            return true;
        }
    }
    // Default action (terminate + core) or no handler frame could be built.
    // The group status is write-once: a fatal signal already stamped by the
    // delivery attempt (forced SIGSEGV on a bad signal stack) or a racing
    // exit_group keeps its value.
    (void)::duetos::core::ProcessLinuxPublishGroupExit(p, true, static_cast<u8>(signum & 0x7F), 0);
    return false;
}

bool LinuxSignalRestoreFrame(::duetos::arch::TrapFrame* frame)
{
    using ::duetos::core::CurrentProcess;
    using ::duetos::core::Process;

    Process* p = CurrentProcess();
    if (p == nullptr)
        return false;

    // The user-mode trampoline (sa_restorer) issued `syscall
    // rt_sigreturn` with rsp pointing at the LinuxSignalFrame
    // we wrote above. Read it back from there. We trust the
    // recorded slot's user_frame_va over frame->rsp because a
    // misbehaving sa_restorer might have moved rsp; the recorded
    // value is what we wrote and what the magic guards.
    u64 frame_va = 0;
    const u64 tid = ::duetos::sched::CurrentTaskId();
    // User RSP at the rt_sigreturn syscall (inside the signal frame); the
    // altstack re-arm below checks "currently on the altstack" against it,
    // as Linux restore_altstack() uses current_user_stack_pointer().
    const u64 sigreturn_rsp = frame->rsp;
    const ::duetos::sync::IrqFlags pop_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const bool taken = SlotTake(p, tid, frame_va);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, pop_flags);
    if (!taken)
    {
        // No saved frame — caller invented an rt_sigreturn.
        // Caller treats this as fatal (the existing DoRtSigreturn
        // already did that for the no-frame case).
        return false;
    }

    LinuxSignalFrame stage{};
    if (!::duetos::mm::CopyFromUser(&stage, reinterpret_cast<const void*>(frame_va), sizeof(stage)))
        return false;
    if (stage.magic != kSignalFrameMagic)
    {
        ::duetos::arch::SerialWrite("[linux/signal] sigreturn frame magic mismatch\n");
        return false;
    }

    // For SA_SIGINFO handlers, honor any handler edits made to ucontext_t
    // (uc_mcontext GPRs/RIP/RSP/EFLAGS and uc_sigmask) before running the
    // canonical-VA and RFLAGS sanitization gates below.
    if ((stage.sa_flags & kLinuxSaSiginfoFlag) != 0)
    {
        LinuxSignalRegs uc_regs{};
        u64 uc_mask = 0;
        LinuxExtractUcontextRegs(stage.ucontext, &uc_regs, &uc_mask);
        stage.saved_r15 = uc_regs.r15;
        stage.saved_r14 = uc_regs.r14;
        stage.saved_r13 = uc_regs.r13;
        stage.saved_r12 = uc_regs.r12;
        stage.saved_r11 = uc_regs.r11;
        stage.saved_r10 = uc_regs.r10;
        stage.saved_r9 = uc_regs.r9;
        stage.saved_r8 = uc_regs.r8;
        stage.saved_rbp = uc_regs.rbp;
        stage.saved_rdi = uc_regs.rdi;
        stage.saved_rsi = uc_regs.rsi;
        stage.saved_rdx = uc_regs.rdx;
        stage.saved_rcx = uc_regs.rcx;
        stage.saved_rbx = uc_regs.rbx;
        stage.saved_rax = uc_regs.rax;
        stage.saved_rip = uc_regs.rip;
        stage.saved_rflags = uc_regs.rflags;
        stage.saved_rsp = uc_regs.rsp;
        stage.saved_signal_mask = uc_mask;
    }

    // Validate restored RIP and RSP BEFORE mutating the trap frame.
    // `stage` came from user memory, so a malicious handler could overwrite
    // saved_rip or saved_rsp with a non-canonical or kernel-half VA. Letting
    // that reach iretq after swapgs faults #GP(0) in ring 0 with user GS.
    if (!LinuxValidateSigreturnAddresses(stage.saved_rip, stage.saved_rsp))
    {
        ::duetos::arch::SerialWrite("[linux/signal] sigreturn non-canonical user rip/rsp rejected\n");
        return false;
    }

    // Stage and validate the FPU image named by uc_mcontext.fpstate (user
    // memory, so fully attacker-controlled) BEFORE touching the trap frame.
    // Every XRSTOR/FXRSTOR #GP condition is checked on the kernel copy, so a
    // forged frame can neither load bad state nor fault ring 0. An invalid
    // image forces SIGSEGV like Linux's badframe path; fpstate == 0 restores
    // the init state (Linux fpu__restore_sig with buf == NULL).
    const bool fpu_xsave = ::duetos::arch::FpuHasXsave();
    const u64 fpu_mask = ::duetos::arch::FpuXFeatureMask();
    const u32 fpu_xstate_size = LinuxFpuXstateSize(fpu_xsave, fpu_mask, ::duetos::arch::FpuSaveAreaSize());
    const u32 fpu_image_min = fpu_xsave ? kLinuxXsaveMinBytes : kLinuxFxsaveBytes;
    alignas(64) u8 fpu_image[kLinuxFpuBufCap];
    bool fpu_ok = LinuxFpuSigframeBytes(fpu_xsave, fpu_xstate_size) <= kLinuxFpuBufCap;
    const u64 fpstate_va = stage.ucontext.uc_mcontext.fpstate;
    if (fpu_ok && fpstate_va == 0)
    {
        LinuxFpuBuildInitImage(fpu_image, fpu_image_min);
    }
    else if (fpu_ok)
    {
        // MXCSR_MASK comes from a fresh save of the live (user) state.
        LinuxFpZero(fpu_image, fpu_xstate_size);
        ::FpuSaveXState(fpu_image, fpu_xsave ? fpu_mask : 0);
        const u32 mxcsr_mask = LinuxFpuMxcsrMask(fpu_image);
        LinuxFpZero(fpu_image, fpu_xstate_size + (fpu_xsave ? kLinuxFpXstateMagic2Bytes : 0u));
        const u64 align = fpu_xsave ? 64ULL : 16ULL;
        fpu_ok = LinuxFpuUserFpstateVaOk(fpstate_va, align, kLinuxFxsaveBytes) &&
                 ::duetos::mm::CopyFromUser(fpu_image, reinterpret_cast<const void*>(fpstate_va), kLinuxFxsaveBytes);
        u32 copy_size = fpu_ok ? LinuxFpuUserXstateCopySize(fpu_image, fpu_xsave, fpu_xstate_size) : 0u;
        u64 sw_xfeatures = 0;
        if (fpu_ok && copy_size != 0)
        {
            const u32 total = copy_size + kLinuxFpXstateMagic2Bytes;
            fpu_ok = LinuxFpuUserFpstateVaOk(fpstate_va, align, total) &&
                     ::duetos::mm::CopyFromUser(fpu_image + kLinuxFxsaveBytes,
                                                reinterpret_cast<const void*>(fpstate_va + kLinuxFxsaveBytes),
                                                total - kLinuxFxsaveBytes);
            if (fpu_ok)
            {
                // Linux: a missing MAGIC2 demotes the image to FXSAVE-only.
                const u32 magic2_at = copy_size;
                if (LinuxFpLoadU32(fpu_image + magic2_at) != kLinuxFpXstateMagic2)
                    copy_size = 0;
                sw_xfeatures = LinuxFpLoadU64(fpu_image + kLinuxFpxSwXfeaturesOff);
                // MAGIC2 is not part of the XSAVE image.
                LinuxFpZero(fpu_image + magic2_at, kLinuxFpXstateMagic2Bytes);
            }
        }
        if (fpu_ok)
            fpu_ok = LinuxFpuSanitizeRestoreImage(fpu_image, fpu_xstate_size, fpu_xsave, fpu_mask, mxcsr_mask,
                                                  copy_size != 0, sw_xfeatures);
    }
    if (!fpu_ok)
    {
        ::duetos::arch::SerialWrite("[linux/signal] sigreturn invalid fpstate; forcing SIGSEGV\n");
        ForceSigsegv(p, 0, false, 0);
        // The frame was consumed; the trap frame is left untouched and the
        // forced SIGSEGV is delivered (or kills) at the next delivery point.
        return true;
    }

    frame->r15 = stage.saved_r15;
    frame->r14 = stage.saved_r14;
    frame->r13 = stage.saved_r13;
    frame->r12 = stage.saved_r12;
    frame->r11 = stage.saved_r11;
    frame->r10 = stage.saved_r10;
    frame->r9 = stage.saved_r9;
    frame->r8 = stage.saved_r8;
    frame->rbp = stage.saved_rbp;
    frame->rdi = stage.saved_rdi;
    frame->rsi = stage.saved_rsi;
    frame->rdx = stage.saved_rdx;
    frame->rcx = stage.saved_rcx;
    frame->rbx = stage.saved_rbx;
    frame->rax = stage.saved_rax;
    frame->rip = stage.saved_rip;
    // Sanitise RFLAGS rather than restoring it verbatim.
    //
    // `stage` was read back out of the signal frame on the USER stack, so
    // saved_rflags is fully attacker-controlled, and the Linux entry stub
    // returns via iretq — which loads IOPL from that value while still at
    // CPL 0. A sandboxed ELF could raise a signal to itself, poke IOPL=3
    // into its own saved frame, rt_sigreturn, and then drive every I/O port
    // directly (disk, PIC, PIT, serial); or clear IF and wedge the CPU. The
    // lines just below already decline to restore cs/ss for a strictly
    // weaker version of this same concern.
    //
    // Keep only the flags a handler may legitimately have altered on behalf
    // of the interrupted code — the arithmetic flags, DF and (as Linux's
    // FIX_EFLAGS does) RF — then force reserved bit 1 and IF on. Everything
    // else is cleared, so IOPL, NT, AC, VM and TF cannot be set from ring 3.
    // RF only skips an instruction breakpoint once. execve sanitises the same
    // register one directory over with a flat frame->rflags = 0x202.
    // The allow-list is shared with SYS_THREAD_SET_CONTEXT and the debugger
    // register write (arch/x86_64/user_rflags.h).
    frame->rflags = arch::SanitizeUserRflags(stage.saved_rflags);
    frame->rsp = stage.saved_rsp;
    // cs / ss intentionally not restored — they should already be
    // user selectors and re-loading user-controlled values into
    // them risks #GP if the user mutated the saved frame.
    constexpr u64 kUnblockable =
        ::duetos::core::ProcessLinuxSignalBit(kSIGKILL) | ::duetos::core::ProcessLinuxSignalBit(kSIGSTOP);
    const ::duetos::sync::IrqFlags mask_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    ::duetos::sched::SchedLinuxSigBlockedStore(::duetos::sched::CurrentTask(), stage.saved_signal_mask & ~kUnblockable);
    // SS_AUTODISARM disabled this thread's altstack at delivery; re-arm it
    // from the saved uc_stack. The stack_t is user-editable, so this is
    // exactly a sigaltstack(2) call (same validation); errors are ignored.
    LinuxAltStackRestoreOnSigreturn(&g_altstack_table, p->pid, tid, sigreturn_rsp, stage.ucontext.uc_stack);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, mask_flags);
    // Validated above; loads the interrupted thread's FPU/SSE/AVX state.
    ::FpuRestoreXState(fpu_image, fpu_xsave ? fpu_mask : 0);
    return true;
}

u64 LinuxSignalGetHandlerVa(const core::Process* p, u32 signum)
{
    if (p == nullptr || signum == 0 || signum >= core::Process::kLinuxSignalCount)
        return kSigDfl;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const u64 handler = p->linux_sigactions[signum].handler_va;
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    return handler;
}

void LinuxSignalExchangeAction(core::Process* p, u32 signum, const core::Process::LinuxSigAction* new_action,
                               core::Process::LinuxSigAction* old_action_out)
{
    if (p == nullptr || signum == 0 || signum >= core::Process::kLinuxSignalCount)
        return;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    if (old_action_out != nullptr)
        *old_action_out = p->linux_sigactions[signum];
    if (new_action != nullptr)
        p->linux_sigactions[signum] = *new_action;
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

bool LinuxSignalUpdateMask(core::Process* p, u64 how, bool apply_new, u64 set, u64* old_mask_out)
{
    if (p == nullptr)
        return false;
    constexpr u64 kSigBlock = 0;
    constexpr u64 kSigUnblock = 1;
    constexpr u64 kSigSetMask = 2;
    constexpr u64 kUnblockable =
        ::duetos::core::ProcessLinuxSignalBit(kSIGKILL) | ::duetos::core::ProcessLinuxSignalBit(kSIGSTOP);
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const u64 prev = ::duetos::sched::SchedLinuxSigBlocked(self);
    if (old_mask_out != nullptr)
        *old_mask_out = prev;
    u64 next = prev;
    bool ok = true;
    if (apply_new)
    {
        const u64 masked_set = set & ~kUnblockable;
        switch (how)
        {
        case kSigBlock:
            next = prev | masked_set;
            break;
        case kSigUnblock:
            next = prev & ~masked_set;
            break;
        case kSigSetMask:
            next = masked_set;
            break;
        default:
            ok = false;
            break;
        }
        if (ok)
            ::duetos::sched::SchedLinuxSigBlockedStore(self, next);
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    // Linux retarget_shared_pending(): if this thread newly blocked a shared
    // pending signal, wake/kick siblings so an unblocked sibling can claim it.
    if (ok && apply_new && ((next & ~prev) & ::duetos::core::ProcessLinuxSignalPendingSnapshot(p)) != 0)
    {
        ::duetos::core::ProcessLinuxSignalNotifyWaiters(p);
        LinuxPollEventWake();
    }
    return ok;
}

bool LinuxSignalInheritForFork(const core::Process* parent, core::Process* child)
{
    if (parent == nullptr || child == nullptr)
        return false;
    const u64 tid = ::duetos::sched::CurrentTaskId();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    for (u32 i = 0; i < core::Process::kLinuxSignalCount; ++i)
    {
        child->linux_sigactions[i] = parent->linux_sigactions[i];
    }
    // The forking thread's effective altstack (its own slot or the entry it
    // inherited) becomes the child's inherited (tid == 0) entry.
    const bool ok = LinuxAltStackInheritForFork(&g_altstack_table, parent->pid, tid, child->pid);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    return ok;
}

void LinuxSignalResetForExec(core::Process* p)
{
    if (p == nullptr)
        return;
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    for (u32 i = 0; i < core::Process::kLinuxSignalCount; ++i)
    {
        // POSIX execve(2): caught signal handlers reset to SIG_DFL;
        // SIG_IGN dispositions and the calling thread's blocked mask survive.
        if (p->linux_sigactions[i].handler_va != kSigIgn)
        {
            p->linux_sigactions[i] = core::Process::LinuxSigAction{};
        }
    }
    ::duetos::sched::SchedLinuxSigSavedActiveStore(self, false);
    ::duetos::sched::SchedLinuxSigSavedBlockedStore(self, 0);
    p->linux_signal_frame_depth = 0;
    for (u64 i = 0; i < core::Process::kLinuxSignalFrameDepth; ++i)
    {
        p->linux_signal_frame_va[i] = 0;
        p->linux_signal_frame_tid[i] = 0;
    }
    LinuxAltStackClearProcess(&g_altstack_table, p->pid);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    // setpgid(2) on this process by its parent now fails with EACCES.
    __atomic_store_n(&p->linux_did_exec, static_cast<u8>(1), __ATOMIC_RELEASE);
}

void LinuxSignalReleaseProcess(u64 pid)
{
    if (pid == 0)
        return;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    LinuxAltStackClearProcess(&g_altstack_table, pid);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

void LinuxSignalReleaseThread(u64 pid, u64 tid)
{
    if (pid == 0 || tid == 0)
        return;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    LinuxAltStackReleaseThread(&g_altstack_table, pid, tid);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

i64 LinuxSignalDoSigaltstack(u64 user_ss, u64 user_old_ss, u64 current_rsp)
{
    constexpr i64 kEfault = -14;
    constexpr i64 kEinval = -22;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEinval;

    LinuxStackT new_ss{};
    if (user_ss != 0)
    {
        if (!::duetos::mm::CopyFromUser(&new_ss, reinterpret_cast<const void*>(user_ss), sizeof(new_ss)))
            return kEfault;
    }

    const u64 tid = ::duetos::sched::CurrentTaskId();
    LinuxStackT old_ss{};

    // Validation, the old_ss report (the effective, possibly inherited stack)
    // and the on-altstack EPERM check all run before any slot is allocated.
    const ::duetos::sync::IrqFlags lock_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const LinuxAltStackOwnSnapshot own_before = LinuxAltStackSnapshotOwn(&g_altstack_table, p->pid, tid);
    const i64 rc = LinuxAltStackSigaltstack(&g_altstack_table, p->pid, tid, current_rsp,
                                            user_ss != 0 ? &new_ss : nullptr, user_old_ss != 0 ? &old_ss : nullptr);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, lock_flags);

    if (rc != 0)
        return rc;

    if (user_old_ss != 0)
    {
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_old_ss), &old_ss, sizeof(old_ss)))
        {
            if (user_ss != 0)
            {
                const ::duetos::sync::IrqFlags rb_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
                LinuxAltStackRestoreOwn(&g_altstack_table, p->pid, tid, own_before);
                ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rb_flags);
            }
            return kEfault;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Exit-to-user work, interruptible waits, rt_sigsuspend (linux_exit_work.h).
// ---------------------------------------------------------------------------

namespace
{

// Pending signals of the calling thread (process-wide | thread-private).
u64 PendingForThread(const ::duetos::core::Process* p, u64 tid)
{
    return ::duetos::core::ProcessLinuxSignalPendingSnapshot(p) |
           ::duetos::core::ProcessLinuxThreadSignalPendingSnapshot(p, tid);
}

} // namespace

bool LinuxWaitInterrupted(::duetos::core::Process* p)
{
    if (p == nullptr)
        return false;
    // Raise whatever timer is due first, exactly as the syscall return does.
    LinuxAlarmCheckAndRaise(p);
    const u64 tid = ::duetos::sched::CurrentTaskId();
    const u64 pending = PendingForThread(p, tid);
    if (pending == 0)
        return false;
    bool interrupt = false;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const u64 live = pending & ~::duetos::sched::SchedLinuxSigBlocked(::duetos::sched::CurrentTask());
    for (u32 sig = 1; sig < ::duetos::core::Process::kLinuxSignalCount && live != 0; ++sig)
    {
        if ((live & ::duetos::core::ProcessLinuxSignalBit(sig)) == 0)
            continue;
        // Only a signal the return path will actually act on ends the wait
        // (the rule PickEligible applies): a user handler, or a fatal default
        // whose signal was blocked when sent and is now unblocked
        // (LinuxSignalCheckAndDeliver terminates). A SIG_IGN or non-fatal
        // SIG_DFL bit that stays pending has no action, so counting it would
        // turn every later wait into an -EINTR busy loop; a pending SIGKILL
        // cancels the wait through SchedKillByProcess instead.
        if (LinuxClassifyUnblockedSignal(sig, p->linux_sigactions[sig].handler_va, LinuxSignalIsFatalDefault(sig)) ==
            LinuxUnblockedSignalAction::Keep)
            continue;
        interrupt = true;
        break;
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    return interrupt;
}

LinuxWaitResult LinuxInterruptibleWait(::duetos::core::Process* p, u64 deadline_tick)
{
    return LinuxInterruptibleWaitUntil(p, deadline_tick, nullptr, nullptr);
}

LinuxWaitResult LinuxInterruptibleWaitUntil(::duetos::core::Process* p, u64 deadline_tick, bool (*ready)(void*),
                                            void* ctx)
{
    // Fallback re-check period when nothing else bounds a step (a CPU timer
    // of a sibling thread is raised by that thread, which wakes this queue).
    constexpr u64 kMaxStepTicks = 100;
    for (;;)
    {
        // Snapshot BEFORE the predicate: a publication after the check moves
        // the sequence and the block below returns at once.
        const u64 observed = ::duetos::core::ProcessLinuxSignalEventSequenceSnapshot(p);
        if (ready != nullptr && ready(ctx))
            return LinuxWaitResult::Ready;
        if (LinuxWaitInterrupted(p))
            return LinuxWaitResult::Interrupted;
        const u64 step = LinuxWaitClampTicks(p, deadline_tick, kMaxStepTicks);
        if (step == 0)
            return LinuxWaitResult::Deadline;
        const ::duetos::sched::WaitQueueBlockResult wr =
            ::duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
                &p->linux_signal_wq, &p->linux_signal_event_sequence, observed, step);
        if (wr == ::duetos::sched::WaitQueueBlockResult::Cancelled)
            return LinuxWaitResult::Cancelled;
    }
}

bool LinuxSigsuspendBegin(::duetos::core::Process* p, u64 tid, u64 temp_mask)
{
    if (p == nullptr || tid == 0)
        return false;
    constexpr u64 kUnblockable =
        ::duetos::core::ProcessLinuxSignalBit(kSIGKILL) | ::duetos::core::ProcessLinuxSignalBit(kSIGSTOP);
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    if (!::duetos::sched::SchedLinuxSigSavedActive(self))
    {
        ::duetos::sched::SchedLinuxSigSavedBlockedStore(self, ::duetos::sched::SchedLinuxSigBlocked(self));
        ::duetos::sched::SchedLinuxSigSavedActiveStore(self, true);
    }
    ::duetos::sched::SchedLinuxSigBlockedStore(self, temp_mask & ~kUnblockable);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    return true;
}

void LinuxSigsuspendRestoreIfPending(::duetos::core::Process* p, u64 tid)
{
    if (p == nullptr || tid == 0)
        return;
    ::duetos::sched::Task* self = ::duetos::sched::CurrentTask();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    if (::duetos::sched::SchedLinuxSigSavedActive(self))
    {
        // No handler frame took ownership of the original mask (the waking
        // signal was claimed elsewhere, or the wait was cancelled).
        ::duetos::sched::SchedLinuxSigBlockedStore(self, ::duetos::sched::SchedLinuxSigSavedBlocked(self));
        ::duetos::sched::SchedLinuxSigSavedActiveStore(self, false);
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

void LinuxExitToUserMode(::duetos::arch::TrapFrame* frame)
{
    if (frame == nullptr || (frame->cs & 3) != 3)
        return;
    ::duetos::core::Process* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || p->abi_flavor != ::duetos::core::kAbiLinux)
        return;
    const u32 task_work = ::duetos::sched::SchedCurrentTaskTakeUserWork();
    const bool real_due = LinuxRealTimerDue(p);
    const u64 tid = ::duetos::sched::CurrentTaskId();
    const u64 pending = PendingForThread(p, tid);
    const u64 blocked = ::duetos::sched::SchedLinuxSigBlocked(::duetos::sched::CurrentTask());
    const u32 work = LinuxExitToUserWork(true, true, (task_work & ::duetos::sched::kTaskUserWorkTimers) != 0, real_due,
                                         pending, blocked);
    if ((work & kLinuxExitWorkTimers) != 0)
        LinuxAlarmCheckAndRaise(p);
    if ((work & kLinuxExitWorkSignals) != 0)
        (void)LinuxSignalCheckAndDeliver(frame);
}

} // namespace duetos::subsystems::linux::internal
