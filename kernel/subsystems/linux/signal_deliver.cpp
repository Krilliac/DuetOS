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

#include "arch/x86_64/serial.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::linux::internal
{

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
    u64 _tail_pad;
};
static_assert((sizeof(LinuxSignalFrame) % 16) == 0, "LinuxSignalFrame must be 16-byte aligned in size");

constexpr u32 kLinuxAltStackCap = 64;

struct AltStackSlot
{
    bool in_use;
    u8 pad[7];
    u64 pid;
    u64 tid;
    LinuxStackT ss;
};

AltStackSlot g_altstacks[kLinuxAltStackCap];

LinuxStackT DefaultDisabledAltstack()
{
    LinuxStackT s{};
    s.ss_flags = kLinuxSsDisable;
    return s;
}

LinuxStackT AltStackLookupLocked(u64 pid, u64 tid)
{
    if (pid == 0)
        return DefaultDisabledAltstack();
    for (u32 i = 0; i < kLinuxAltStackCap; ++i)
    {
        if (g_altstacks[i].in_use && g_altstacks[i].pid == pid && g_altstacks[i].tid == tid)
            return g_altstacks[i].ss;
    }
    if (tid != 0)
    {
        for (u32 i = 0; i < kLinuxAltStackCap; ++i)
        {
            if (g_altstacks[i].in_use && g_altstacks[i].pid == pid && g_altstacks[i].tid == 0)
                return g_altstacks[i].ss;
        }
    }
    return DefaultDisabledAltstack();
}

AltStackSlot* AltStackFindOrAllocLocked(u64 pid, u64 tid)
{
    if (pid == 0)
        return nullptr;
    for (u32 i = 0; i < kLinuxAltStackCap; ++i)
    {
        if (g_altstacks[i].in_use && g_altstacks[i].pid == pid && g_altstacks[i].tid == tid)
            return &g_altstacks[i];
    }
    for (u32 i = 0; i < kLinuxAltStackCap; ++i)
    {
        if (!g_altstacks[i].in_use)
        {
            g_altstacks[i] = AltStackSlot{};
            g_altstacks[i].in_use = true;
            g_altstacks[i].pid = pid;
            g_altstacks[i].tid = tid;
            g_altstacks[i].ss = DefaultDisabledAltstack();
            return &g_altstacks[i];
        }
    }
    for (u32 i = 0; i < kLinuxAltStackCap; ++i)
    {
        if (g_altstacks[i].in_use && (g_altstacks[i].ss.ss_flags & kLinuxSsDisable) != 0)
        {
            g_altstacks[i] = AltStackSlot{};
            g_altstacks[i].in_use = true;
            g_altstacks[i].pid = pid;
            g_altstacks[i].tid = tid;
            g_altstacks[i].ss = DefaultDisabledAltstack();
            return &g_altstacks[i];
        }
    }
    return nullptr;
}

void AltStackClearForPidLocked(u64 pid)
{
    if (pid == 0)
        return;
    for (u32 i = 0; i < kLinuxAltStackCap; ++i)
    {
        if (g_altstacks[i].in_use && g_altstacks[i].pid == pid)
            g_altstacks[i] = AltStackSlot{};
    }
}

void AltStackDisarmLocked(u64 pid, u64 tid)
{
    if (pid == 0)
        return;
    for (u32 i = 0; i < kLinuxAltStackCap; ++i)
    {
        if (g_altstacks[i].in_use && g_altstacks[i].pid == pid &&
            (g_altstacks[i].tid == tid || g_altstacks[i].tid == 0))
        {
            g_altstacks[i].ss = DefaultDisabledAltstack();
        }
    }
}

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

// Pick the lowest-numbered pending signal that's caught + unmasked.
// Returns 0 if none. Skips SIGKILL / SIGSTOP (the kernel handles
// those via LinuxSignalDeliver's default-action path; they never
// reach a user handler). Caller holds g_signal_deliver_lock; any
// signal dropped for lacking both SA_RESTORER and vDSO is recorded in
// `dropped_no_restorer_mask` so serial logging runs after unlock.
u32 PickEligible(::duetos::core::Process* p, u64& dropped_no_restorer_mask)
{
    const u64 pending = ::duetos::core::ProcessLinuxSignalPendingSnapshot(p);
    const u64 deliverable = pending & ~p->linux_signal_mask;
    if (deliverable == 0)
        return 0;
    for (u32 sig = 1; sig < ::duetos::core::Process::kLinuxSignalCount; ++sig)
    {
        const u64 bit = ::duetos::core::ProcessLinuxSignalBit(sig);
        if ((deliverable & bit) == 0)
            continue;
        if (sig == kSIGKILL || sig == kSIGSTOP)
            continue;
        const auto& slot = p->linux_sigactions[sig];
        if (slot.handler_va == kSigDfl || slot.handler_va == kSigIgn)
            continue;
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
                // no read/modify/write store is allowed to erase it.
                if (::duetos::core::ProcessLinuxSignalClaimPending(p, sig))
                    dropped_no_restorer_mask |= bit;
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
    LinuxStackT alt_stack = DefaultDisabledAltstack();
    const u64 tid = ::duetos::sched::CurrentTaskId();
    constexpr u64 kUnblockable =
        ::duetos::core::ProcessLinuxSignalBit(kSIGKILL) | ::duetos::core::ProcessLinuxSignalBit(kSIGSTOP);
    const ::duetos::sync::IrqFlags select_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    for (;;)
    {
        sig = PickEligible(p, dropped_no_restorer_mask);
        if (sig == 0)
            break;
        // Selection and consumption are separate because signalfd can claim
        // the same coalesced bit on another CPU. Only the successful atomic
        // claimant may construct a handler frame.
        if (::duetos::core::ProcessLinuxSignalClaimPending(p, sig))
            break;
    }
    if (sig != 0)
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
        prev_mask = p->linux_signal_mask;
        alt_stack = AltStackLookupLocked(p->pid, tid);

        // The pending bit was atomically claimed above. Transiently mask the
        // signal unless SA_NODEFER is set; sa_mask additions are honored and
        // SIGKILL/SIGSTOP remain unblockable.
        const u64 self_bit =
            ((sa_flags & kLinuxSaNodeferFlag) != 0) ? 0ULL : ::duetos::core::ProcessLinuxSignalBit(sig);
        p->linux_signal_mask = (prev_mask | self_bit | sa_mask) & ~kUnblockable;
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, select_flags);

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

    // Defense in depth: refuse non-canonical or kernel-half handler/restorer
    // addresses even if a sigaction slot was somehow populated without going
    // through DoRtSigaction. Returning to ring 3 with a non-canonical RIP
    // faults #GP(0) on iretq after swapgs (kernel crash with user GS).
    if (!LinuxIsCanonicalUserVa(handler_va) || !LinuxIsCanonicalUserVa(restorer_va))
    {
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        p->linux_signal_mask = prev_mask;
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        ::duetos::core::ProcessLinuxSignalRestorePending(p, ::duetos::core::ProcessLinuxSignalBit(sig));
        ::duetos::arch::SerialWrite("[linux/signal] non-canonical handler/restorer VA; deferring\n");
        return false;
    }

    // Lay out user-stack: when SA_ONSTACK is set and a valid sigaltstack is
    // configured (and caller_rsp is not already inside it), switch onto the
    // altstack; otherwise skip the 128-byte red zone on the caller's stack.
    // Guard against unsigned underflow wrapping caller_rsp into kernel space.
    const u64 caller_rsp = frame->rsp;
    LinuxSignalDeliveryLayout layout{};
    if (!LinuxIsCanonicalUserVa(caller_rsp) ||
        !LinuxResolveSignalDeliveryStack(caller_rsp, sa_flags, alt_stack, sizeof(LinuxSignalFrame), &layout))
    {
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        p->linux_signal_mask = prev_mask;
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        ::duetos::core::ProcessLinuxSignalRestorePending(p, ::duetos::core::ProcessLinuxSignalBit(sig));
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
    LinuxFillSiginfo(&stage.siginfo, sig, 0, kLinuxSiUser, static_cast<i32>(p->pid), 0u, 0ULL);
    LinuxFillUcontext(&stage.ucontext, regs, layout.uc_stack, prev_mask, 0ULL);

    if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(frame_va), &stage, sizeof(stage)))
    {
        // CopyToUser miss — the user RSP must be unmapped or
        // outside the user half. Restore the mask under the delivery
        // lock, then re-set the pending bit outside the lock so
        // signalfd can still drain it without nesting g_sched_lock.
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        p->linux_signal_mask = prev_mask;
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        ::duetos::core::ProcessLinuxSignalRestorePending(p, ::duetos::core::ProcessLinuxSignalBit(sig));
        ::duetos::arch::SerialWrite("[linux/signal] CopyToUser frame failed; deferring\n");
        return false;
    }

    if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(retaddr_va), &restorer_va, sizeof(restorer_va)))
    {
        const ::duetos::sync::IrqFlags rollback_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
        p->linux_signal_mask = prev_mask;
        ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rollback_flags);
        ::duetos::core::ProcessLinuxSignalRestorePending(p, ::duetos::core::ProcessLinuxSignalBit(sig));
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
        p->linux_signal_mask = prev_mask;
    }
    else
    {
        if ((sa_flags & kLinuxSaResethandFlag) != 0)
            p->linux_sigactions[sig] = core::Process::LinuxSigAction{};
        if (layout.used_altstack && (static_cast<u32>(alt_stack.ss_flags) & kLinuxSsAutodisarm) != 0)
            AltStackDisarmLocked(p->pid, tid);
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, push_flags);
    if (!pushed)
    {
        ::duetos::core::ProcessLinuxSignalRestorePending(p, ::duetos::core::ProcessLinuxSignalBit(sig));
        ::duetos::arch::SerialWrite("[linux/signal] nesting depth exhausted; deferring sig\n");
        return false;
    }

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
    // of the interrupted code — the arithmetic flags and DF — then force
    // reserved bit 1 and IF on. Everything else is cleared, so IOPL, NT, AC,
    // RF, VM and TF cannot be set from ring 3. execve sanitises the same
    // register one directory over with a flat frame->rflags = 0x202.
    constexpr u64 kUserFlagsMask = 0x0CD5u; // CF PF AF ZF SF DF OF
    constexpr u64 kForcedFlags = 0x0202u;   // reserved bit 1 + IF
    frame->rflags = (stage.saved_rflags & kUserFlagsMask) | kForcedFlags;
    frame->rsp = stage.saved_rsp;
    // cs / ss intentionally not restored — they should already be
    // user selectors and re-loading user-controlled values into
    // them risks #GP if the user mutated the saved frame.
    constexpr u64 kUnblockable =
        ::duetos::core::ProcessLinuxSignalBit(kSIGKILL) | ::duetos::core::ProcessLinuxSignalBit(kSIGSTOP);
    const ::duetos::sync::IrqFlags mask_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    p->linux_signal_mask = stage.saved_signal_mask & ~kUnblockable;
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, mask_flags);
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
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    const u64 prev = p->linux_signal_mask;
    if (old_mask_out != nullptr)
        *old_mask_out = prev;
    bool ok = true;
    if (apply_new)
    {
        const u64 masked_set = set & ~kUnblockable;
        switch (how)
        {
        case kSigBlock:
            p->linux_signal_mask = prev | masked_set;
            break;
        case kSigUnblock:
            p->linux_signal_mask = prev & ~masked_set;
            break;
        case kSigSetMask:
            p->linux_signal_mask = masked_set;
            break;
        default:
            ok = false;
            break;
        }
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
    return ok;
}

void LinuxSignalInheritForFork(const core::Process* parent, core::Process* child)
{
    if (parent == nullptr || child == nullptr)
        return;
    const u64 tid = ::duetos::sched::CurrentTaskId();
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    child->linux_signal_mask = parent->linux_signal_mask;
    for (u32 i = 0; i < core::Process::kLinuxSignalCount; ++i)
    {
        child->linux_sigactions[i] = parent->linux_sigactions[i];
    }
    const LinuxStackT parent_alt = AltStackLookupLocked(parent->pid, tid);
    if ((parent_alt.ss_flags & kLinuxSsDisable) == 0 && parent_alt.ss_sp != 0 &&
        parent_alt.ss_size >= kLinuxMinSigStkSz)
    {
        AltStackSlot* child_slot = AltStackFindOrAllocLocked(child->pid, 0);
        if (child_slot != nullptr)
            child_slot->ss = parent_alt;
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

void LinuxSignalResetForExec(core::Process* p)
{
    if (p == nullptr)
        return;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    for (u32 i = 0; i < core::Process::kLinuxSignalCount; ++i)
    {
        // POSIX execve(2): caught signal handlers reset to SIG_DFL;
        // SIG_IGN dispositions and linux_signal_mask are preserved.
        if (p->linux_sigactions[i].handler_va != kSigIgn)
        {
            p->linux_sigactions[i] = core::Process::LinuxSigAction{};
        }
    }
    p->linux_signal_frame_depth = 0;
    for (u64 i = 0; i < core::Process::kLinuxSignalFrameDepth; ++i)
    {
        p->linux_signal_frame_va[i] = 0;
        p->linux_signal_frame_tid[i] = 0;
    }
    AltStackClearForPidLocked(p->pid);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

void LinuxSignalReleaseProcess(u64 pid)
{
    if (pid == 0)
        return;
    const ::duetos::sync::IrqFlags flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    AltStackClearForPidLocked(pid);
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, flags);
}

i64 LinuxSignalDoSigaltstack(u64 user_ss, u64 user_old_ss, u64 current_rsp)
{
    constexpr i64 kEfault = -14;
    constexpr i64 kEinval = -22;
    constexpr i64 kEnomem = -12;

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
    LinuxStackT prev_saved = DefaultDisabledAltstack();
    bool mutated = false;
    i64 rc = 0;

    const ::duetos::sync::IrqFlags lock_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
    if (user_ss != 0)
    {
        AltStackSlot* slot = AltStackFindOrAllocLocked(p->pid, tid);
        if (slot == nullptr)
        {
            rc = kEnomem;
        }
        else
        {
            prev_saved = slot->ss;
            rc = LinuxSigaltstackValidateAndUpdate(&slot->ss, current_rsp, &new_ss,
                                                   user_old_ss != 0 ? &old_ss : nullptr);
            if (rc == 0)
            {
                mutated = true;
                if ((slot->ss.ss_flags & kLinuxSsDisable) != 0)
                    *slot = AltStackSlot{};
            }
        }
    }
    else
    {
        LinuxStackT cur = AltStackLookupLocked(p->pid, tid);
        rc = LinuxSigaltstackValidateAndUpdate(&cur, current_rsp, nullptr, user_old_ss != 0 ? &old_ss : nullptr);
    }
    ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, lock_flags);

    if (rc != 0)
        return rc;

    if (user_old_ss != 0)
    {
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_old_ss), &old_ss, sizeof(old_ss)))
        {
            if (mutated)
            {
                const ::duetos::sync::IrqFlags rb_flags = ::duetos::sync::SpinLockAcquire(g_signal_deliver_lock);
                if ((prev_saved.ss_flags & kLinuxSsDisable) != 0)
                {
                    AltStackDisarmLocked(p->pid, tid);
                }
                else
                {
                    AltStackSlot* slot = AltStackFindOrAllocLocked(p->pid, tid);
                    if (slot != nullptr)
                        slot->ss = prev_saved;
                }
                ::duetos::sync::SpinLockRelease(g_signal_deliver_lock, rb_flags);
            }
            return kEfault;
        }
    }
    return 0;
}

} // namespace duetos::subsystems::linux::internal
