#pragma once

/*
 * Linux signal delivery — user-handler trampoline + sigreturn + ABI helpers.
 *
 * Hook called at every Linux-ABI syscall return that examines the
 * caller's pending+unmasked+caught signal mask and, if a delivery
 * is due, mutates the TrapFrame so iretq lands at the user-space
 * handler instead of the original syscall caller.
 *
 * Concretely: a signal frame (LinuxSignalFrame, defined inside the
 * .cpp) is pushed onto the user stack (or configured sigaltstack when
 * SA_ONSTACK is set) capturing every value iretq needs to restore
 * (rip / rflags / cs / ss / rsp + the 15 GPRs + original signal_mask)
 * together with standard Linux x86_64 siginfo_t (128 bytes) and
 * ucontext_t (424 bytes) structures. Above the frame goes a single
 * retaddr slot containing sa_restorer (or the per-process vDSO
 * __kernel_rt_sigreturn trampoline). When SA_SIGINFO is set, frame->rsi
 * points at the on-stack siginfo_t and frame->rdx points at ucontext_t,
 * and rt_sigreturn restores user-modified GPRs/RIP/RSP/sigmask from
 * ucontext_t after canonical-VA and RFLAGS sanitization.
 *
 * Also hosts pure freestanding Linux x86_64 ABI layout structs and
 * validators shared with msg_queues.cpp, sysv_ipc.cpp, extra_syscalls.cpp,
 * and host unit tests (DUETOS_HOST_TEST).
 */

#include "util/types.h"
#include "mm/uaccess_bounds.h"
#include "proc/linux_sigqueue.h"

#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/traps.h"
#include "proc/process.h"
#endif

namespace duetos::subsystems::linux::internal
{

// Canonical lower-half user VA boundary on 4-level x86-64 paging
// ([0x0000000000000000, 0x0000800000000000)). Anything at or above
// kLinuxUserHalfLimit is either non-canonical (causing #GP(0) in ring 0
// during iretq after swapgs) or kernel-half memory.
inline constexpr u64 kLinuxUserHalfLimit = ::duetos::mm::kUserCanonicalTopExclusive;
inline constexpr u64 kLinuxSaRestorerFlag = 0x04000000ULL;
inline constexpr u64 kLinuxVmspliceMaxSegs = 1024ULL;
inline constexpr u64 kLinuxVmspliceMaxBytes = 64ULL * 1024ULL;

inline constexpr bool LinuxIsCanonicalUserVa(u64 va)
{
    return va < kLinuxUserHalfLimit;
}

inline constexpr bool LinuxValidateSigactionHandler(u64 handler_va)
{
    return handler_va <= 1ULL || LinuxIsCanonicalUserVa(handler_va);
}

inline constexpr bool LinuxValidateSigactionRestorer(u64 flags, u64 restorer_va)
{
    return (flags & kLinuxSaRestorerFlag) == 0 || restorer_va == 0 || LinuxIsCanonicalUserVa(restorer_va);
}

// Linux places no alignment demand on the clone() child stack: musl's __clone
// hands the kernel (top & -16) - 8 (the entry-point argument is stored just
// below top, then popped in the child; fn travels in a register), so an 8-mod-16 stack is the
// normal pthread_create shape. Only null and non-user VAs are refused.
inline constexpr bool LinuxValidateCloneStack(u64 child_stack)
{
    return child_stack != 0 && LinuxIsCanonicalUserVa(child_stack);
}

inline constexpr bool LinuxComputeClone3StackTop(u64 stack_base, u64 stack_size, u64* out_top)
{
    if (out_top == nullptr)
        return false;
    // Fork-style clone3 leaves both stack and stack_size zero.
    if (stack_base == 0 && stack_size == 0)
    {
        *out_top = 0;
        return true;
    }
    if (stack_base == 0 || !LinuxIsCanonicalUserVa(stack_base))
        return false;
    if (stack_size >= kLinuxUserHalfLimit - stack_base)
        return false;
    *out_top = stack_base + stack_size;
    return true;
}

inline constexpr bool LinuxValidateSigreturnAddresses(u64 saved_rip, u64 saved_rsp)
{
    return LinuxIsCanonicalUserVa(saved_rip) && LinuxIsCanonicalUserVa(saved_rsp);
}

// Per-TID bounded signal frame stack. Under CLONE_THREAD, sibling threads share
// the Process struct; tagging each saved frame VA with the owning thread's TID
// prevents one thread's rt_sigreturn from popping and hijacking another thread's
// frame.
inline constexpr bool LinuxSignalFrameSlotPush(u64* frame_vas, u64* frame_tids, u32* depth, u32 cap, u64 tid,
                                               u64 frame_va)
{
    if (frame_vas == nullptr || frame_tids == nullptr || depth == nullptr || *depth >= cap)
        return false;
    frame_vas[*depth] = frame_va;
    frame_tids[*depth] = tid;
    ++(*depth);
    return true;
}

inline constexpr bool LinuxSignalFrameSlotTake(u64* frame_vas, u64* frame_tids, u32* depth, u64 tid, u64* out_frame_va)
{
    if (frame_vas == nullptr || frame_tids == nullptr || depth == nullptr || out_frame_va == nullptr || *depth == 0)
        return false;
    for (u32 idx = *depth; idx > 0; --idx)
    {
        const u32 slot = idx - 1;
        if (frame_tids[slot] != tid)
            continue;
        *out_frame_va = frame_vas[slot];
        for (u32 shift = slot; shift + 1 < *depth; ++shift)
        {
            frame_vas[shift] = frame_vas[shift + 1];
            frame_tids[shift] = frame_tids[shift + 1];
        }
        --(*depth);
        frame_vas[*depth] = 0;
        frame_tids[*depth] = 0;
        return true;
    }
    return false;
}

inline constexpr bool LinuxVmspliceIovAddress(u64 user_iov, u64 index, u64 nr_segs, u64* out_addr)
{
    if (out_addr == nullptr || nr_segs > kLinuxVmspliceMaxSegs || index >= nr_segs)
        return false;
    if (user_iov == 0 || !LinuxIsCanonicalUserVa(user_iov))
        return false;
    const u64 offset = index * 16ULL;
    if (offset >= kLinuxUserHalfLimit - user_iov)
        return false;
    const u64 addr = user_iov + offset;
    if (kLinuxUserHalfLimit - addr < 16ULL)
        return false;
    *out_addr = addr;
    return true;
}

inline constexpr u64 LinuxVmspliceClampChunk(u64 total_written, u64 seg_remaining)
{
    if (total_written >= kLinuxVmspliceMaxBytes)
        return 0;
    const u64 budget = kLinuxVmspliceMaxBytes - total_written;
    return seg_remaining < budget ? seg_remaining : budget;
}

// =========================================================================
// Linux x86_64 signal delivery ABI: siginfo_t, stack_t, mcontext_t, ucontext_t
// =========================================================================

inline constexpr u64 kLinuxSaSiginfoFlag = 0x00000004ULL;
inline constexpr u64 kLinuxSaOnstackFlag = 0x08000000ULL;
inline constexpr u64 kLinuxSaNodeferFlag = 0x40000000ULL;
inline constexpr u64 kLinuxSaResethandFlag = 0x80000000ULL;

inline constexpr i32 kLinuxSsOnstack = 1;
inline constexpr i32 kLinuxSsDisable = 2;
inline constexpr u32 kLinuxSsAutodisarm = 0x80000000u;
inline constexpr u64 kLinuxMinSigStkSz = 2048ULL;
inline constexpr u64 kLinuxSignalRedZone = 128ULL;

inline constexpr i32 kLinuxSiUser = 0;
inline constexpr i32 kLinuxSiKernel = 0x80;

// Linux x86_64 stack_t (24 bytes).
struct LinuxStackT
{
    u64 ss_sp;
    i32 ss_flags;
    u32 pad;
    u64 ss_size;
};
static_assert(sizeof(LinuxStackT) == 24, "Linux x86_64 stack_t must be 24 bytes");

// Linux x86_64 siginfo_t (128 bytes).
struct LinuxSiginfoKillFields
{
    i32 si_pid;
    u32 si_uid;
    u64 si_sigval;
};

struct LinuxSiginfoFaultFields
{
    u64 si_addr;
    i16 si_addr_lsb;
    u16 pad[3];
};

union LinuxSiginfoFields
{
    LinuxSiginfoKillFields kill;
    LinuxSiginfoFaultFields sigfault;
    u8 raw[112];
};

struct LinuxSiginfoT
{
    i32 si_signo;
    i32 si_errno;
    i32 si_code;
    i32 pad0;
    LinuxSiginfoFields fields;
};
static_assert(sizeof(LinuxSiginfoT) == 128, "Linux x86_64 siginfo_t must be 128 bytes");

// Linux x86_64 struct sigcontext / mcontext_t (256 bytes).
// Field order matches arch/x86/include/uapi/asm/sigcontext.h and glibc gregs[23].
struct LinuxMcontextT
{
    u64 r8;
    u64 r9;
    u64 r10;
    u64 r11;
    u64 r12;
    u64 r13;
    u64 r14;
    u64 r15;
    u64 rdi;
    u64 rsi;
    u64 rbp;
    u64 rbx;
    u64 rdx;
    u64 rax;
    u64 rcx;
    u64 rsp;
    u64 rip;
    u64 eflags;
    u16 cs;
    u16 gs;
    u16 fs;
    u16 ss;
    u64 err;
    u64 trapno;
    u64 oldmask;
    u64 cr2;
    u64 fpstate;
    u64 reserved1[8];
};
static_assert(sizeof(LinuxMcontextT) == 256, "Linux x86_64 mcontext_t must be 256 bytes");

// Linux x86_64 ucontext_t (424 bytes: 40B header+stack + 256B mcontext + 128B sigset_t).
struct LinuxUcontextT
{
    u64 uc_flags;
    u64 uc_link;
    LinuxStackT uc_stack;
    LinuxMcontextT uc_mcontext;
    u64 uc_sigmask;
    u64 uc_sigmask_ext[15];
};
static_assert(sizeof(LinuxUcontextT) == 424, "Linux x86_64 ucontext_t must be 424 bytes");

// Arch-neutral register snapshot shared between signal delivery and host tests.
struct LinuxSignalRegs
{
    u64 r15;
    u64 r14;
    u64 r13;
    u64 r12;
    u64 r11;
    u64 r10;
    u64 r9;
    u64 r8;
    u64 rbp;
    u64 rdi;
    u64 rsi;
    u64 rdx;
    u64 rcx;
    u64 rbx;
    u64 rax;
    u64 rip;
    u64 rflags;
    u64 rsp;
    u64 cs;
    u64 ss;
};

inline constexpr bool LinuxIsFaultSignal(u32 signum)
{
    return signum == 4u /* SIGILL */ || signum == 5u /* SIGTRAP */ || signum == 7u /* SIGBUS */ ||
           signum == 8u /* SIGFPE */ || signum == 11u /* SIGSEGV */;
}

inline constexpr void LinuxFillSiginfo(LinuxSiginfoT* out, u32 signum, i32 err_no, i32 code, i32 sender_pid,
                                       u32 sender_uid, u64 fault_addr)
{
    if (out == nullptr)
        return;
    *out = LinuxSiginfoT{};
    out->si_signo = static_cast<i32>(signum);
    out->si_errno = err_no;
    out->si_code = code;
    if (LinuxIsFaultSignal(signum) && fault_addr != 0)
    {
        out->fields.sigfault = LinuxSiginfoFaultFields{fault_addr, 0, {0, 0, 0}};
    }
    else
    {
        out->fields.kill = LinuxSiginfoKillFields{sender_pid, sender_uid, 0ULL};
    }
}

// si_code values carried by queued (non-fault) signal instances.
inline constexpr i32 kLinuxSiQueue = -1;  // SI_QUEUE: sigqueue / rt_sigqueueinfo
inline constexpr i32 kLinuxSiTimer = -2;  // SI_TIMER: POSIX timer expiry
inline constexpr i32 kLinuxSiTkill = -6;  // SI_TKILL: tkill / tgkill
inline constexpr i32 kLinuxCldExited = 1; // CLD_EXITED
inline constexpr i32 kLinuxCldKilled = 2; // CLD_KILLED
inline constexpr u32 kLinuxSigchld = 17;
// A dequeued SI_TIMER instance resolves its overrun exactly once (the
// dequeue hook resets the timer's latch). The resolved count is then kept
// in the instance's otherwise-unused `status` slot with this marker so a
// rolled-back and re-delivered instance reports the same si_overrun.
inline constexpr i32 kLinuxTimerOverrunResolved = 1;

// sizeof(sigset_t) on x86_64 Linux (_NSIG = 64 bits). rt_sigaction /
// rt_sigprocmask / rt_sigsuspend / rt_sigtimedwait / epoll_pwait require
// exactly this sigsetsize; rt_sigpending accepts up to it.
inline constexpr u64 kLinuxSigsetBytes = sizeof(u64);

// One signal instance claimed from the pending sets by LinuxClaimSignal:
// where it came from (a thread's private set or the process bitmap) and its
// queued siginfo, if any, so a failed consumer can put back exactly what it
// took (LinuxUnclaimSignal). Plain value; owned by the consumer's stack.
struct LinuxClaimedSignal
{
    u32 sig = 0;
    u64 thread_tid = 0; // != 0: claimed from that thread's private set
    bool has_info = false;
    bool rearm = false; // process-wide: another queued instance remains; caller re-publishes the bit
    ::duetos::core::LinuxSigInfo info{};
};

// Overlay a queued instance's sender fields onto a siginfo already filled by
// LinuxFillSiginfo. The x86_64 siginfo union places, at byte 16/20/24:
//   _kill/_rt : si_pid,  si_uid,     si_value (8 bytes)
//   _timer    : si_tid,  si_overrun, si_value (8 bytes)
//   _sigchld  : si_pid,  si_uid,     si_status (4 bytes, then utime/stime)
// so `id`/`uid_or_overrun` fill the first two ints for every form and the
// third slot is si_value or si_status. Fault codes are not queued.
inline constexpr void LinuxSiginfoApplyQueued(LinuxSiginfoT* out, i32 code, i32 id, u32 uid, i32 status, u64 value,
                                              u32 overrun)
{
    if (out == nullptr)
        return;
    out->si_code = code;
    for (u32 i = 0; i < sizeof(out->fields.raw); ++i)
        out->fields.raw[i] = 0;
    const u32 second = code == kLinuxSiTimer ? overrun : uid;
    u64 third = value;
    if (static_cast<u32>(out->si_signo) == kLinuxSigchld && code > 0)
        third = static_cast<u64>(static_cast<u32>(status));
    out->fields.kill = LinuxSiginfoKillFields{id, second, third};
}

// Synchronous fault codes (asm-generic/siginfo.h) raised by the kernel.
inline constexpr u32 kLinuxSigbus = 7;
inline constexpr u32 kLinuxSigsegv = 11;
inline constexpr i32 kLinuxBusAdrerr = 2; // BUS_ADRERR: nonexistent physical address (file page past EOF)

// Render one claimed queued instance into the user-visible siginfo. A
// kernel-generated fault instance (fault signal with si_code > 0) carries
// the faulting address in `value` and reports it as si_addr; the sender
// overlay is skipped for it because _sigfault shares the union bytes with
// _kill/_rt/_timer. Every other instance gets the queued sender fields.
inline constexpr void LinuxFillQueuedSiginfo(LinuxSiginfoT* out, u32 signum, i32 err_no, i32 code, i32 id, u32 uid,
                                             i32 status, u64 value, u32 overrun)
{
    const bool fault = LinuxIsFaultSignal(signum) && code > 0;
    LinuxFillSiginfo(out, signum, err_no, code, id, uid, fault ? value : 0ULL);
    if (!fault)
        LinuxSiginfoApplyQueued(out, code, id, uid, status, value, overrun);
}

// struct signalfd_siginfo (128 bytes, linux/signalfd.h) byte offsets.
inline constexpr u32 kLinuxSsiBytes = 128;
inline constexpr u32 kLinuxSsiSignoOff = 0;
inline constexpr u32 kLinuxSsiErrnoOff = 4;
inline constexpr u32 kLinuxSsiCodeOff = 8;
inline constexpr u32 kLinuxSsiPidOff = 12;
inline constexpr u32 kLinuxSsiUidOff = 16;
inline constexpr u32 kLinuxSsiTidOff = 24;
inline constexpr u32 kLinuxSsiOverrunOff = 32;
inline constexpr u32 kLinuxSsiStatusOff = 40;
inline constexpr u32 kLinuxSsiIntOff = 44;
inline constexpr u32 kLinuxSsiPtrOff = 48;

inline constexpr void LinuxSsiStore32(u8* rec, u32 off, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        rec[off + i] = static_cast<u8>((v >> (i * 8U)) & 0xFFU);
}

// Fill one signalfd_siginfo record from a dequeued instance (Linux
// signalfd_copyinfo). `has_info` false -> SI_KERNEL with no sender.
// Timer instances report ssi_tid (timer id) + ssi_overrun; SIGCHLD
// reports ssi_status; queued/rt instances report ssi_int + ssi_ptr from
// si_value.
inline constexpr void LinuxFillSignalfdSiginfo(u8* rec, u32 signo, bool has_info, i32 errno_value, i32 code, i32 id,
                                               u32 uid, i32 status, u64 value, u32 overrun)
{
    if (rec == nullptr)
        return;
    for (u32 i = 0; i < kLinuxSsiBytes; ++i)
        rec[i] = 0;
    LinuxSsiStore32(rec, kLinuxSsiSignoOff, signo);
    if (!has_info)
    {
        LinuxSsiStore32(rec, kLinuxSsiCodeOff, static_cast<u32>(kLinuxSiKernel));
        return;
    }
    LinuxSsiStore32(rec, kLinuxSsiErrnoOff, static_cast<u32>(errno_value));
    LinuxSsiStore32(rec, kLinuxSsiCodeOff, static_cast<u32>(code));
    if (code == kLinuxSiTimer)
    {
        LinuxSsiStore32(rec, kLinuxSsiTidOff, static_cast<u32>(id));
        LinuxSsiStore32(rec, kLinuxSsiOverrunOff, overrun);
    }
    else
    {
        LinuxSsiStore32(rec, kLinuxSsiPidOff, static_cast<u32>(id));
        LinuxSsiStore32(rec, kLinuxSsiUidOff, uid);
    }
    if (signo == kLinuxSigchld && code > 0)
    {
        LinuxSsiStore32(rec, kLinuxSsiStatusOff, static_cast<u32>(status));
        return;
    }
    LinuxSsiStore32(rec, kLinuxSsiIntOff, static_cast<u32>(value & 0xFFFFFFFFULL));
    LinuxSsiStore32(rec, kLinuxSsiPtrOff, static_cast<u32>(value & 0xFFFFFFFFULL));
    LinuxSsiStore32(rec, kLinuxSsiPtrOff + 4U, static_cast<u32>(value >> 32));
}

inline constexpr void LinuxFillUcontext(LinuxUcontextT* out, const LinuxSignalRegs& regs, const LinuxStackT& stack,
                                        u64 sigmask, u64 cr2 = 0)
{
    if (out == nullptr)
        return;
    *out = LinuxUcontextT{};
    out->uc_flags = 0;
    out->uc_link = 0;
    out->uc_stack = stack;
    out->uc_mcontext.r8 = regs.r8;
    out->uc_mcontext.r9 = regs.r9;
    out->uc_mcontext.r10 = regs.r10;
    out->uc_mcontext.r11 = regs.r11;
    out->uc_mcontext.r12 = regs.r12;
    out->uc_mcontext.r13 = regs.r13;
    out->uc_mcontext.r14 = regs.r14;
    out->uc_mcontext.r15 = regs.r15;
    out->uc_mcontext.rdi = regs.rdi;
    out->uc_mcontext.rsi = regs.rsi;
    out->uc_mcontext.rbp = regs.rbp;
    out->uc_mcontext.rbx = regs.rbx;
    out->uc_mcontext.rdx = regs.rdx;
    out->uc_mcontext.rax = regs.rax;
    out->uc_mcontext.rcx = regs.rcx;
    out->uc_mcontext.rsp = regs.rsp;
    out->uc_mcontext.rip = regs.rip;
    out->uc_mcontext.eflags = regs.rflags;
    out->uc_mcontext.cs = static_cast<u16>(regs.cs & 0xFFFFu);
    out->uc_mcontext.gs = 0;
    out->uc_mcontext.fs = 0;
    out->uc_mcontext.ss = static_cast<u16>(regs.ss & 0xFFFFu);
    out->uc_mcontext.oldmask = sigmask;
    out->uc_mcontext.cr2 = cr2;
    out->uc_sigmask = sigmask;
}

inline constexpr void LinuxExtractUcontextRegs(const LinuxUcontextT& uc, LinuxSignalRegs* out_regs, u64* out_sigmask)
{
    if (out_regs != nullptr)
    {
        out_regs->r8 = uc.uc_mcontext.r8;
        out_regs->r9 = uc.uc_mcontext.r9;
        out_regs->r10 = uc.uc_mcontext.r10;
        out_regs->r11 = uc.uc_mcontext.r11;
        out_regs->r12 = uc.uc_mcontext.r12;
        out_regs->r13 = uc.uc_mcontext.r13;
        out_regs->r14 = uc.uc_mcontext.r14;
        out_regs->r15 = uc.uc_mcontext.r15;
        out_regs->rdi = uc.uc_mcontext.rdi;
        out_regs->rsi = uc.uc_mcontext.rsi;
        out_regs->rbp = uc.uc_mcontext.rbp;
        out_regs->rbx = uc.uc_mcontext.rbx;
        out_regs->rdx = uc.uc_mcontext.rdx;
        out_regs->rax = uc.uc_mcontext.rax;
        out_regs->rcx = uc.uc_mcontext.rcx;
        out_regs->rsp = uc.uc_mcontext.rsp;
        out_regs->rip = uc.uc_mcontext.rip;
        out_regs->rflags = uc.uc_mcontext.eflags;
        out_regs->cs = uc.uc_mcontext.cs;
        out_regs->ss = uc.uc_mcontext.ss;
    }
    if (out_sigmask != nullptr)
        *out_sigmask = uc.uc_sigmask;
}

inline constexpr bool LinuxIsOnAltstack(const LinuxStackT& alt, u64 current_rsp)
{
    if ((alt.ss_flags & kLinuxSsDisable) != 0 || alt.ss_sp == 0 || alt.ss_size == 0)
        return false;
    if (!LinuxIsCanonicalUserVa(alt.ss_sp) || alt.ss_size > kLinuxUserHalfLimit - alt.ss_sp)
        return false;
    return current_rsp >= alt.ss_sp && current_rsp < (alt.ss_sp + alt.ss_size);
}

// Pure freestanding sigaltstack(2) validator and state mutator.
// Returns 0 on success, -1 (-EPERM) if modifying while executing on the
// altstack, -12 (-ENOMEM) if enabled size < MINSIGSTKSZ (2048), or -22 (-EINVAL)
// for invalid flags / non-canonical range.
inline constexpr i64 LinuxSigaltstackValidateAndUpdate(LinuxStackT* state, u64 current_rsp, const LinuxStackT* new_ss,
                                                       LinuxStackT* old_ss_out)
{
    if (state == nullptr)
        return -22; // -EINVAL
    const bool currently_on_alt = LinuxIsOnAltstack(*state, current_rsp);
    // Linux reports sas_ss_flags(sp) | t->sas_ss_flags, so a stored
    // SS_AUTODISARM is visible in the old stack_t.
    const i32 stored_autodisarm = static_cast<i32>(static_cast<u32>(state->ss_flags) & kLinuxSsAutodisarm);
    if (old_ss_out != nullptr)
    {
        *old_ss_out = *state;
        if ((state->ss_flags & kLinuxSsDisable) != 0 || state->ss_sp == 0 || state->ss_size == 0)
        {
            old_ss_out->ss_sp = 0;
            old_ss_out->ss_size = 0;
            old_ss_out->ss_flags = kLinuxSsDisable | stored_autodisarm;
        }
        else
        {
            old_ss_out->ss_flags = (currently_on_alt ? kLinuxSsOnstack : 0) | stored_autodisarm;
        }
        old_ss_out->pad = 0;
    }
    if (new_ss == nullptr)
        return 0;
    if (currently_on_alt)
        return -1; // -EPERM

    const u32 raw_flags = static_cast<u32>(new_ss->ss_flags);
    const u32 mode_flags = raw_flags & ~kLinuxSsAutodisarm;
    if (mode_flags != 0u && mode_flags != static_cast<u32>(kLinuxSsDisable))
        return -22; // -EINVAL

    if (mode_flags == static_cast<u32>(kLinuxSsDisable))
    {
        state->ss_sp = 0;
        state->ss_size = 0;
        state->ss_flags = kLinuxSsDisable | static_cast<i32>(raw_flags & kLinuxSsAutodisarm);
        state->pad = 0;
        return 0;
    }

    if (new_ss->ss_size < kLinuxMinSigStkSz)
        return -12; // -ENOMEM
    if (new_ss->ss_sp == 0 || !LinuxIsCanonicalUserVa(new_ss->ss_sp) ||
        new_ss->ss_size > kLinuxUserHalfLimit - new_ss->ss_sp)
    {
        return -22; // -EINVAL
    }

    state->ss_sp = new_ss->ss_sp;
    state->ss_size = new_ss->ss_size;
    state->ss_flags = static_cast<i32>(raw_flags & kLinuxSsAutodisarm);
    state->pad = 0;
    return 0;
}

// Compute the 16-byte aligned user signal frame address and retaddr slot,
// honoring SA_ONSTACK + sigaltstack when configured and not already on-stack.
struct LinuxSignalDeliveryLayout
{
    u64 frame_va;
    u64 retaddr_va;
    // User VA of the FPU/xstate area placed above the frame (Linux
    // fpu__alloc_mathframe layout), or 0 when no area was requested.
    u64 fpstate_va;
    LinuxStackT uc_stack;
    bool used_altstack;
    // Set (with a false return) when the frame would not fit inside the
    // altstack the thread is entering or already running on. Linux's
    // get_sigframe() returns a bogus address in that case so the delivery
    // fails with a forced SIGSEGV instead of silently overrunning the
    // memory below ss_sp. Other false returns leave this false (defer).
    bool altstack_overflow;
};

// Layout, top to bottom (Linux get_sigframe on x86_64): start at the altstack
// top when switching onto it, else 128 bytes below the caller's RSP (red zone);
// then the FPU area (`fpu_bytes`, aligned down to `fpu_align`, a power of two);
// then the 16-byte aligned frame with the 8-byte retaddr slot just below it.
inline constexpr bool LinuxResolveSignalDeliveryStackFpu(u64 caller_rsp, u64 sa_flags, const LinuxStackT& alt,
                                                         u64 frame_size, u64 fpu_bytes, u64 fpu_align,
                                                         LinuxSignalDeliveryLayout* out)
{
    if (out == nullptr)
        return false;
    out->altstack_overflow = false;
    if (frame_size == 0 || !LinuxIsCanonicalUserVa(caller_rsp))
        return false;
    if (fpu_bytes != 0 && (fpu_align < 16ULL || (fpu_align & (fpu_align - 1ULL)) != 0))
        return false;

    const bool alt_enabled = (alt.ss_flags & kLinuxSsDisable) == 0 && alt.ss_sp != 0 &&
                             alt.ss_size >= kLinuxMinSigStkSz && LinuxIsCanonicalUserVa(alt.ss_sp) &&
                             alt.ss_size <= kLinuxUserHalfLimit - alt.ss_sp;
    const bool already_on_alt = alt_enabled && LinuxIsOnAltstack(alt, caller_rsp);
    const bool switch_to_alt = ((sa_flags & kLinuxSaOnstackFlag) != 0) && alt_enabled && !already_on_alt;
    // Any "does not fit" while entering or running on the altstack is an
    // overflow (forced SIGSEGV); on the normal stack it is a deferral.
    const bool on_alt = switch_to_alt || already_on_alt;

    u64 sp = 0;
    if (switch_to_alt)
    {
        sp = alt.ss_sp + alt.ss_size;
    }
    else
    {
        if (caller_rsp < kLinuxSignalRedZone)
        {
            out->altstack_overflow = on_alt;
            return false;
        }
        sp = caller_rsp - kLinuxSignalRedZone;
    }

    u64 fpstate_va = 0;
    if (fpu_bytes != 0)
    {
        if (sp < fpu_bytes + fpu_align)
        {
            out->altstack_overflow = on_alt;
            return false;
        }
        sp = (sp - fpu_bytes) & ~(fpu_align - 1ULL);
        fpstate_va = sp;
    }

    if (sp < frame_size + 16ULL)
    {
        out->altstack_overflow = on_alt;
        return false;
    }
    const u64 frame_va = (sp - frame_size) & ~static_cast<u64>(0xFULL);
    if (frame_va < 8ULL)
    {
        out->altstack_overflow = on_alt;
        return false;
    }
    const u64 retaddr_va = frame_va - 8ULL;
    // The whole delivery (retaddr slot .. FPU area) must stay inside the
    // altstack it is entering or already running on.
    if (on_alt && retaddr_va < alt.ss_sp)
    {
        out->altstack_overflow = true;
        return false;
    }
    if (!LinuxIsCanonicalUserVa(frame_va))
        return false;

    out->frame_va = frame_va;
    out->retaddr_va = retaddr_va;
    out->fpstate_va = fpstate_va;
    out->used_altstack = switch_to_alt;
    out->uc_stack = LinuxStackT{};
    if (alt_enabled)
    {
        out->uc_stack.ss_sp = alt.ss_sp;
        out->uc_stack.ss_size = alt.ss_size;
        // Linux __save_altstack: sas_ss_flags(sp) | t->sas_ss_flags, so the
        // saved uc_stack carries SS_AUTODISARM for rt_sigreturn to re-arm.
        out->uc_stack.ss_flags = ((switch_to_alt || already_on_alt) ? kLinuxSsOnstack : 0) |
                                 static_cast<i32>(static_cast<u32>(alt.ss_flags) & kLinuxSsAutodisarm);
    }
    else
    {
        out->uc_stack.ss_sp = 0;
        out->uc_stack.ss_size = 0;
        out->uc_stack.ss_flags = kLinuxSsDisable;
    }
    return true;
}

// Frame-only form (no FPU area).
inline constexpr bool LinuxResolveSignalDeliveryStack(u64 caller_rsp, u64 sa_flags, const LinuxStackT& alt,
                                                      u64 frame_size, LinuxSignalDeliveryLayout* out)
{
    return LinuxResolveSignalDeliveryStackFpu(caller_rsp, sa_flags, alt, frame_size, 0, 16, out);
}

// =========================================================================
// sigaltstack(2) bounded per-(pid, tid) table (pure freestanding)
// =========================================================================
//
// Ownership / threading: the kernel instance lives in signal_deliver.cpp and
// every helper below must run with g_signal_deliver_lock held; the table is
// plain data with no internal synchronisation.
//
// A slot with tid == 0 is the fork-inherited entry of `pid`: fork writes it
// once and only exec or process release clears it. A thread of `pid` with no
// slot of its own uses that entry. A per-thread slot holding a DISABLED stack
// is a "disabled marker" while it shadows an enabled inherited entry (that is
// how SS_DISABLE / SS_AUTODISARM in a forked child stay per-thread); when
// nothing would shadow, a disabled per-thread slot is redundant and freed.
//
// Exhaustion: one process holds at most kLinuxAltStackPerPidCap slots, and the
// allocator only ever recycles a redundant slot of the SAME pid, never another
// process's slot or a live disabled marker.

inline constexpr u32 kLinuxAltStackTableCap = 128u;
inline constexpr u32 kLinuxAltStackPerPidCap = 32u;

struct LinuxAltStackSlot
{
    bool in_use;
    u8 pad[7];
    u64 pid;
    u64 tid;
    LinuxStackT ss;
};

struct LinuxAltStackTable
{
    LinuxAltStackSlot slots[kLinuxAltStackTableCap];
};

inline constexpr LinuxStackT LinuxAltStackDisabled()
{
    LinuxStackT s{};
    s.ss_flags = kLinuxSsDisable;
    return s;
}

inline constexpr bool LinuxAltStackIsEnabled(const LinuxStackT& s)
{
    return (s.ss_flags & kLinuxSsDisable) == 0 && s.ss_sp != 0 && s.ss_size != 0;
}

// Index of the exact (pid, tid) slot, or kLinuxAltStackTableCap if absent.
inline constexpr u32 LinuxAltStackFindIndex(const LinuxAltStackTable* table, u64 pid, u64 tid)
{
    if (table == nullptr || pid == 0)
        return kLinuxAltStackTableCap;
    for (u32 i = 0; i < kLinuxAltStackTableCap; ++i)
    {
        const LinuxAltStackSlot& s = table->slots[i];
        if (s.in_use && s.pid == pid && s.tid == tid)
            return i;
    }
    return kLinuxAltStackTableCap;
}

inline constexpr bool LinuxAltStackInheritedEnabled(const LinuxAltStackTable* table, u64 pid)
{
    const u32 idx = LinuxAltStackFindIndex(table, pid, 0);
    return idx < kLinuxAltStackTableCap && LinuxAltStackIsEnabled(table->slots[idx].ss);
}

// Effective stack of (pid, tid): its own slot (enabled or a disabled marker),
// else the fork-inherited entry, else disabled.
inline constexpr LinuxStackT LinuxAltStackLookup(const LinuxAltStackTable* table, u64 pid, u64 tid)
{
    u32 idx = LinuxAltStackFindIndex(table, pid, tid);
    if (idx < kLinuxAltStackTableCap)
        return table->slots[idx].ss;
    if (tid != 0)
    {
        idx = LinuxAltStackFindIndex(table, pid, 0);
        if (idx < kLinuxAltStackTableCap)
            return table->slots[idx].ss;
    }
    return LinuxAltStackDisabled();
}

inline constexpr u32 LinuxAltStackCountPid(const LinuxAltStackTable* table, u64 pid)
{
    if (table == nullptr || pid == 0)
        return 0;
    u32 n = 0;
    for (u32 i = 0; i < kLinuxAltStackTableCap; ++i)
    {
        if (table->slots[i].in_use && table->slots[i].pid == pid)
            ++n;
    }
    return n;
}

// True when freeing slot `idx` leaves every lookup unchanged: a disabled
// inherited entry, or a disabled per-thread slot with no enabled inherited
// entry to shadow.
inline constexpr bool LinuxAltStackSlotIsRedundant(const LinuxAltStackTable* table, u32 idx)
{
    if (table == nullptr || idx >= kLinuxAltStackTableCap)
        return false;
    const LinuxAltStackSlot& s = table->slots[idx];
    if (!s.in_use || LinuxAltStackIsEnabled(s.ss))
        return false;
    if (s.tid == 0)
        return true;
    return !LinuxAltStackInheritedEnabled(table, s.pid);
}

// Return the exact (pid, tid) slot, allocating a fresh disabled one if absent.
// Returns nullptr when `pid` is at its per-pid cap or the table is full and no
// redundant slot of the same pid can be recycled.
inline constexpr LinuxAltStackSlot* LinuxAltStackFindOrAlloc(LinuxAltStackTable* table, u64 pid, u64 tid)
{
    if (table == nullptr || pid == 0)
        return nullptr;
    const u32 found = LinuxAltStackFindIndex(table, pid, tid);
    if (found < kLinuxAltStackTableCap)
        return &table->slots[found];
    u32 target = kLinuxAltStackTableCap;
    if (LinuxAltStackCountPid(table, pid) < kLinuxAltStackPerPidCap)
    {
        for (u32 i = 0; i < kLinuxAltStackTableCap; ++i)
        {
            if (!table->slots[i].in_use)
            {
                target = i;
                break;
            }
        }
    }
    if (target == kLinuxAltStackTableCap)
    {
        for (u32 i = 0; i < kLinuxAltStackTableCap; ++i)
        {
            if (table->slots[i].in_use && table->slots[i].pid == pid && LinuxAltStackSlotIsRedundant(table, i))
            {
                target = i;
                break;
            }
        }
    }
    if (target == kLinuxAltStackTableCap)
        return nullptr;
    LinuxAltStackSlot& s = table->slots[target];
    s = LinuxAltStackSlot{};
    s.in_use = true;
    s.pid = pid;
    s.tid = tid;
    s.ss = LinuxAltStackDisabled();
    return &s;
}

// Make `ss` the effective stack of (pid, tid). A disabled state only keeps a
// slot when it must shadow an enabled inherited entry. Returns 0, -12
// (-ENOMEM) when a needed slot cannot be allocated (table unchanged), or -22.
inline constexpr i64 LinuxAltStackStore(LinuxAltStackTable* table, u64 pid, u64 tid, const LinuxStackT& ss)
{
    if (table == nullptr || pid == 0)
        return -22; // -EINVAL
    const u32 idx = LinuxAltStackFindIndex(table, pid, tid);
    if (!LinuxAltStackIsEnabled(ss) && !(tid != 0 && LinuxAltStackInheritedEnabled(table, pid)))
    {
        if (idx < kLinuxAltStackTableCap)
            table->slots[idx] = LinuxAltStackSlot{};
        return 0;
    }
    LinuxAltStackSlot* s =
        idx < kLinuxAltStackTableCap ? &table->slots[idx] : LinuxAltStackFindOrAlloc(table, pid, tid);
    if (s == nullptr)
        return -12; // -ENOMEM
    s->ss = ss;
    return 0;
}

// SS_AUTODISARM at delivery: disable only the delivering thread's stack.
// The inherited (tid == 0) entry stays intact for sibling threads. If the
// marker cannot be allocated the disarm is not recorded.
inline constexpr void LinuxAltStackDisarm(LinuxAltStackTable* table, u64 pid, u64 tid)
{
    (void)LinuxAltStackStore(table, pid, tid, LinuxAltStackDisabled());
}

// Thread exit: free the thread's own slot (never the inherited entry).
inline constexpr void LinuxAltStackReleaseThread(LinuxAltStackTable* table, u64 pid, u64 tid)
{
    if (tid == 0)
        return;
    const u32 idx = LinuxAltStackFindIndex(table, pid, tid);
    if (idx < kLinuxAltStackTableCap)
        table->slots[idx] = LinuxAltStackSlot{};
}

inline constexpr void LinuxAltStackClearProcess(LinuxAltStackTable* table, u64 pid)
{
    if (table == nullptr || pid == 0)
        return;
    for (u32 i = 0; i < kLinuxAltStackTableCap; ++i)
    {
        if (table->slots[i].in_use && table->slots[i].pid == pid)
            table->slots[i] = LinuxAltStackSlot{};
    }
}

// fork(2): the child's inherited entry becomes the parent thread's effective
// stack. Returns false (table unchanged for the child) when no slot is left.
inline constexpr bool LinuxAltStackInheritForFork(LinuxAltStackTable* table, u64 parent_pid, u64 parent_tid,
                                                  u64 child_pid)
{
    if (table == nullptr || child_pid == 0 || child_pid == parent_pid)
        return false;
    const LinuxStackT eff = LinuxAltStackLookup(table, parent_pid, parent_tid);
    LinuxAltStackClearProcess(table, child_pid);
    if (!LinuxAltStackIsEnabled(eff))
        return true;
    LinuxAltStackSlot* s = LinuxAltStackFindOrAlloc(table, child_pid, 0);
    if (s == nullptr)
        return false;
    s->ss = eff;
    return true;
}

// Snapshot / restore of a thread's own slot, used to undo a committed
// sigaltstack(2) update when copying old_ss back to user memory faults.
struct LinuxAltStackOwnSnapshot
{
    bool had_slot;
    LinuxStackT ss;
};

inline constexpr LinuxAltStackOwnSnapshot LinuxAltStackSnapshotOwn(const LinuxAltStackTable* table, u64 pid, u64 tid)
{
    LinuxAltStackOwnSnapshot snap{};
    snap.ss = LinuxAltStackDisabled();
    const u32 idx = LinuxAltStackFindIndex(table, pid, tid);
    if (idx < kLinuxAltStackTableCap)
    {
        snap.had_slot = true;
        snap.ss = table->slots[idx].ss;
    }
    return snap;
}

inline constexpr void LinuxAltStackRestoreOwn(LinuxAltStackTable* table, u64 pid, u64 tid,
                                              const LinuxAltStackOwnSnapshot& snap)
{
    if (!snap.had_slot)
    {
        const u32 idx = LinuxAltStackFindIndex(table, pid, tid);
        if (idx < kLinuxAltStackTableCap)
            table->slots[idx] = LinuxAltStackSlot{};
        return;
    }
    LinuxAltStackSlot* s = LinuxAltStackFindOrAlloc(table, pid, tid);
    if (s != nullptr)
        s->ss = snap.ss;
}

// sigaltstack(2) against the table. Validation, the old_ss report and the
// on-altstack -EPERM check all run against the thread's EFFECTIVE stack
// (possibly the fork-inherited one) before any slot is allocated, so a failed
// call never leaves a slot behind. Returns the LinuxSigaltstackValidateAndUpdate
// codes, or -12 (-ENOMEM) when the committed state needs a slot and none is
// available (table unchanged).
inline constexpr i64 LinuxAltStackSigaltstack(LinuxAltStackTable* table, u64 pid, u64 tid, u64 current_rsp,
                                              const LinuxStackT* new_ss, LinuxStackT* old_ss_out)
{
    if (table == nullptr || pid == 0)
        return -22; // -EINVAL
    LinuxStackT next = LinuxAltStackLookup(table, pid, tid);
    const i64 rc = LinuxSigaltstackValidateAndUpdate(&next, current_rsp, new_ss, old_ss_out);
    if (rc != 0 || new_ss == nullptr)
        return rc;
    return LinuxAltStackStore(table, pid, tid, next);
}

// rt_sigreturn: when the saved uc_stack carries SS_AUTODISARM, re-install it
// as the thread's altstack (Linux restore_altstack()). SS_ONSTACK in the saved
// flags is a report bit and is stripped. Errors are ignored like Linux.
inline constexpr void LinuxAltStackRestoreOnSigreturn(LinuxAltStackTable* table, u64 pid, u64 tid, u64 current_rsp,
                                                      const LinuxStackT& saved_uc_stack)
{
    if ((static_cast<u32>(saved_uc_stack.ss_flags) & kLinuxSsAutodisarm) == 0)
        return;
    LinuxStackT req = saved_uc_stack;
    req.ss_flags = static_cast<i32>(static_cast<u32>(req.ss_flags) & ~static_cast<u32>(kLinuxSsOnstack));
    (void)LinuxAltStackSigaltstack(table, pid, tid, current_rsp, &req, nullptr);
}

// =========================================================================
// Linux x86_64 signal-frame FPU state (fxsave / xsave image) helpers
// =========================================================================
//
// Linux places the interrupted thread's FPU state above the rt_sigframe:
// an FXSAVE image (16-byte aligned) or a standard-format XSAVE image
// (64-byte aligned) followed by the 4-byte FP_XSTATE_MAGIC2, with
// struct _fpx_sw_bytes in the FXSAVE "sw_reserved" bytes 464..511.
// uc_mcontext.fpstate points at it and uc_flags carries UC_FP_XSTATE when
// the image is an XSAVE one. These helpers build and validate that image in
// a kernel buffer; the kernel then saves/restores it with
// FpuSaveXState / FpuRestoreXState (arch/x86_64/fpu_context.S). All byte
// access is explicit little-endian so it is alias-safe and host-testable.

inline constexpr u32 kLinuxFxsaveBytes = 512u;
inline constexpr u32 kLinuxXsaveHeaderOffset = 512u;
inline constexpr u32 kLinuxXsaveHeaderBytes = 64u;
inline constexpr u32 kLinuxXsaveMinBytes = kLinuxXsaveHeaderOffset + kLinuxXsaveHeaderBytes; // 576
inline constexpr u32 kLinuxXsaveAvxBytes = 256u; // standard-format offset 576 for component 2
inline constexpr u32 kLinuxFpMxcsrOffset = 24u;
inline constexpr u32 kLinuxFpMxcsrMaskOffset = 28u;
inline constexpr u32 kLinuxFpxSwBytesOffset = 464u;
inline constexpr u32 kLinuxFpXstateMagic1 = 0x46505853u;
inline constexpr u32 kLinuxFpXstateMagic2 = 0x46505845u;
inline constexpr u32 kLinuxFpXstateMagic2Bytes = 4u;
inline constexpr u32 kLinuxDefaultMxcsrMask = 0x0000FFBFu; // FXSAVE MXCSR_MASK == 0 means this
inline constexpr u64 kLinuxXfeatureFp = 1ULL << 0;
inline constexpr u64 kLinuxXfeatureSse = 1ULL << 1;
inline constexpr u64 kLinuxXfeatureAvx = 1ULL << 2;
inline constexpr u64 kLinuxUcFpXstate = 0x1ULL;
inline constexpr u64 kLinuxUcSigcontextSs = 0x2ULL;
// Kernel-side staging buffer for the image (on the kernel stack).
inline constexpr u32 kLinuxFpuBufCap = 4096u;

// struct _fpx_sw_bytes (arch/x86/include/uapi/asm/sigcontext.h), 48 bytes.
inline constexpr u32 kLinuxFpxSwMagic1Off = kLinuxFpxSwBytesOffset + 0u;
inline constexpr u32 kLinuxFpxSwExtendedSizeOff = kLinuxFpxSwBytesOffset + 4u;
inline constexpr u32 kLinuxFpxSwXfeaturesOff = kLinuxFpxSwBytesOffset + 8u;
inline constexpr u32 kLinuxFpxSwXstateSizeOff = kLinuxFpxSwBytesOffset + 16u;
inline constexpr u32 kLinuxFpxSwBytesSize = 48u;

inline constexpr u32 LinuxFpLoadU32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline constexpr u64 LinuxFpLoadU64(const u8* p)
{
    return static_cast<u64>(LinuxFpLoadU32(p)) | (static_cast<u64>(LinuxFpLoadU32(p + 4)) << 32);
}

inline constexpr void LinuxFpStoreU32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline constexpr void LinuxFpStoreU64(u8* p, u64 v)
{
    LinuxFpStoreU32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    LinuxFpStoreU32(p + 4, static_cast<u32>(v >> 32));
}

inline constexpr void LinuxFpZero(u8* p, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        p[i] = 0;
}

// Bytes a standard-format XSAVE writes for `mask` (512 for FXSAVE). x87, SSE
// and AVX have architectural standard-format offsets (AVX at 576, 256 bytes);
// any other enabled component falls back to the CPU-reported area size.
inline constexpr u32 LinuxFpuXstateSize(bool xsave, u64 mask, u32 cpu_area_size)
{
    if (!xsave || mask == 0)
        return kLinuxFxsaveBytes;
    if ((mask & ~(kLinuxXfeatureFp | kLinuxXfeatureSse | kLinuxXfeatureAvx)) != 0)
        return cpu_area_size > kLinuxXsaveMinBytes ? cpu_area_size : kLinuxXsaveMinBytes;
    return (mask & kLinuxXfeatureAvx) != 0 ? kLinuxXsaveMinBytes + kLinuxXsaveAvxBytes : kLinuxXsaveMinBytes;
}

// Bytes of user stack the image occupies (XSAVE images carry MAGIC2).
inline constexpr u32 LinuxFpuSigframeBytes(bool xsave, u32 xstate_size)
{
    return xsave ? xstate_size + kLinuxFpXstateMagic2Bytes : kLinuxFxsaveBytes;
}

// Delivery: stamp _fpx_sw_bytes and FP_XSTATE_MAGIC2 into an XSAVE image
// buffer of at least xstate_size + 4 bytes.
inline constexpr void LinuxFpuStampSwBytes(u8* area, u32 xstate_size, u64 xfeatures)
{
    if (area == nullptr)
        return;
    LinuxFpZero(area + kLinuxFpxSwBytesOffset, kLinuxFpxSwBytesSize);
    LinuxFpStoreU32(area + kLinuxFpxSwMagic1Off, kLinuxFpXstateMagic1);
    LinuxFpStoreU32(area + kLinuxFpxSwExtendedSizeOff, xstate_size + kLinuxFpXstateMagic2Bytes);
    LinuxFpStoreU64(area + kLinuxFpxSwXfeaturesOff, xfeatures);
    LinuxFpStoreU32(area + kLinuxFpxSwXstateSizeOff, xstate_size);
    LinuxFpStoreU32(area + xstate_size, kLinuxFpXstateMagic2);
}

// Architectural init image (FCW 0x037F, MXCSR 0x1F80, zero XSAVE header =>
// every component in init state) in area[0, len). len >= 512 (>= 576 for XSAVE).
inline constexpr void LinuxFpuBuildInitImage(u8* area, u32 len)
{
    if (area == nullptr)
        return;
    LinuxFpZero(area, len);
    area[0x00] = 0x7Fu;
    area[0x01] = 0x03u;
    LinuxFpStoreU32(area + kLinuxFpMxcsrOffset, 0x1F80u);
}

// MXCSR_MASK as reported by FXSAVE/XSAVE (0 means the architectural default).
inline constexpr u32 LinuxFpuMxcsrMask(const u8* saved_area)
{
    const u32 m = saved_area == nullptr ? 0u : LinuxFpLoadU32(saved_area + kLinuxFpMxcsrMaskOffset);
    return m == 0 ? kLinuxDefaultMxcsrMask : m;
}

// User fpstate pointer check: canonical, aligned, and the `bytes`-long image
// stays inside the user half. Linux requires 64-byte alignment for XSAVE.
inline constexpr bool LinuxFpuUserFpstateVaOk(u64 va, u64 align, u64 bytes)
{
    if (va == 0 || align == 0 || (va & (align - 1ULL)) != 0 || !LinuxIsCanonicalUserVa(va))
        return false;
    return bytes <= kLinuxUserHalfLimit - va;
}

// Sigreturn, step 1 (after copying the 512-byte legacy region): decide whether
// the user image is a full XSAVE image, per Linux check_xstate_in_sigframe():
// MAGIC1 present, kLinuxXsaveMinBytes <= sw.xstate_size <= max_xstate_size and
// sw.xstate_size <= sw.extended_size. Returns sw.xstate_size (bytes to copy;
// MAGIC2 follows) or 0 for "restore the FXSAVE part only".
inline constexpr u32 LinuxFpuUserXstateCopySize(const u8* legacy, bool xsave, u32 max_xstate_size)
{
    if (legacy == nullptr || !xsave)
        return 0;
    if (LinuxFpLoadU32(legacy + kLinuxFpxSwMagic1Off) != kLinuxFpXstateMagic1)
        return 0;
    const u32 xs = LinuxFpLoadU32(legacy + kLinuxFpxSwXstateSizeOff);
    const u32 ext = LinuxFpLoadU32(legacy + kLinuxFpxSwExtendedSizeOff);
    if (xs < kLinuxXsaveMinBytes || xs > max_xstate_size || xs > ext)
        return 0;
    return xs;
}

// Sigreturn, step 2: sanitize/validate the staged kernel image so the
// following FXRSTOR/XRSTOR cannot fault (#GP) in ring 0.
//   - FXSAVE-only restore (no XSAVE, or step 1 returned 0): MXCSR is masked
//     with the CPU's MXCSR_MASK as Linux does; with XSAVE enabled the header
//     is rebuilt so only x87+SSE come from the image and the rest is init.
//   - Full XSAVE image: XCOMP_BV and the reserved header bytes must be zero,
//     XSTATE_BV must be a subset of the enabled XCR0 mask and MXCSR must have
//     no reserved bits; any violation returns false (caller forces SIGSEGV,
//     as Linux does when the restore fails). Components the user's
//     sw.xfeatures excludes are put in init state.
// `area_len` must cover the image (>= 576 when XSAVE is enabled).
inline constexpr bool LinuxFpuSanitizeRestoreImage(u8* area, u32 area_len, bool xsave, u64 enabled_mask, u32 mxcsr_mask,
                                                   bool full_xstate, u64 sw_xfeatures)
{
    if (area == nullptr || area_len < (xsave ? kLinuxXsaveMinBytes : kLinuxFxsaveBytes))
        return false;
    const u32 mxcsr = LinuxFpLoadU32(area + kLinuxFpMxcsrOffset);
    if (!xsave || !full_xstate)
    {
        LinuxFpStoreU32(area + kLinuxFpMxcsrOffset, mxcsr & mxcsr_mask);
        if (xsave)
        {
            LinuxFpZero(area + kLinuxXsaveHeaderOffset, kLinuxXsaveHeaderBytes);
            LinuxFpStoreU64(area + kLinuxXsaveHeaderOffset, enabled_mask & (kLinuxXfeatureFp | kLinuxXfeatureSse));
        }
        return true;
    }
    if ((mxcsr & ~mxcsr_mask) != 0)
        return false;
    const u64 xstate_bv = LinuxFpLoadU64(area + kLinuxXsaveHeaderOffset);
    if ((xstate_bv & ~enabled_mask) != 0)
        return false;
    for (u32 i = 8; i < kLinuxXsaveHeaderBytes; ++i)
    {
        if (area[kLinuxXsaveHeaderOffset + i] != 0)
            return false; // XCOMP_BV (compacted form) or reserved header bytes
    }
    LinuxFpStoreU64(area + kLinuxXsaveHeaderOffset, xstate_bv & sw_xfeatures);
    return true;
}

// glibc's ucontext_t continues past uc_sigmask with __fpregs_mem (512 bytes,
// struct _libc_fpstate) and __ssp[4] (32 bytes): 968 bytes in total. The
// kernel never fills them (the live FPU image is wherever
// uc_mcontext.fpstate points), but the frame reserves them zeroed right
// after LinuxUcontextT so code that reads the full glibc struct stays inside
// the signal frame.
struct LinuxUcontextGlibcTail
{
    u8 fpregs_mem[512];
    u64 ssp[4];
};
static_assert(sizeof(LinuxUcontextGlibcTail) == 544, "glibc ucontext_t tail must be 544 bytes");
static_assert(sizeof(LinuxUcontextT) + sizeof(LinuxUcontextGlibcTail) == 968,
              "LinuxUcontextT + tail must match glibc x86_64 ucontext_t (968 bytes)");

// =========================================================================
// Linux x86_64 SysV IPC ABI: ipc64_perm, msqid64_ds, shmid64_ds, semid64_ds
// =========================================================================

inline constexpr u32 kLinuxIpcModeMask = 0777u;
inline constexpr u64 kLinuxSysvMqDefaultQbytes = 16ULL * 1024ULL;

// Linux x86_64 struct ipc64_perm (48 bytes).
struct LinuxIpc64Perm
{
    i32 key;
    u32 uid;
    u32 gid;
    u32 cuid;
    u32 cgid;
    u32 mode;
    u16 seq;
    u16 pad2;
    u32 pad3;
    u64 unused1;
    u64 unused2;
};
static_assert(sizeof(LinuxIpc64Perm) == 48, "Linux x86_64 ipc64_perm must be 48 bytes");

// Linux x86_64 struct msqid64_ds (120 bytes).
struct LinuxMsqid64Ds
{
    LinuxIpc64Perm msg_perm;
    i64 msg_stime;
    i64 msg_rtime;
    i64 msg_ctime;
    u64 msg_cbytes;
    u64 msg_qnum;
    u64 msg_qbytes;
    i32 msg_lspid;
    i32 msg_lrpid;
    u64 unused4;
    u64 unused5;
};
static_assert(sizeof(LinuxMsqid64Ds) == 120, "Linux x86_64 msqid64_ds must be 120 bytes");

// Linux x86_64 struct shmid64_ds (112 bytes).
struct LinuxShmid64Ds
{
    LinuxIpc64Perm shm_perm;
    u64 shm_segsz;
    i64 shm_atime;
    i64 shm_dtime;
    i64 shm_ctime;
    i32 shm_cpid;
    i32 shm_lpid;
    u64 shm_nattch;
    u64 unused4;
    u64 unused5;
};
static_assert(sizeof(LinuxShmid64Ds) == 112, "Linux x86_64 shmid64_ds must be 112 bytes");

// Linux x86_64 struct semid64_ds (104 bytes — arch/x86/include/uapi/asm/sembuf.h).
struct LinuxSemid64Ds
{
    LinuxIpc64Perm sem_perm;
    i64 sem_otime;
    u64 unused1;
    i64 sem_ctime;
    u64 unused2;
    u64 sem_nsems;
    u64 unused3;
    u64 unused4;
};
static_assert(sizeof(LinuxSemid64Ds) == 104, "Linux x86_64 semid64_ds must be 104 bytes");

inline constexpr void LinuxFillIpc64Perm(LinuxIpc64Perm* out, i32 key, u32 uid, u32 gid, u32 cuid, u32 cgid, u32 mode,
                                         u16 seq)
{
    if (out == nullptr)
        return;
    *out = LinuxIpc64Perm{};
    out->key = key;
    out->uid = uid;
    out->gid = gid;
    out->cuid = cuid;
    out->cgid = cgid;
    out->mode = mode & kLinuxIpcModeMask;
    out->seq = seq;
}

inline constexpr void LinuxFillMsqid64Ds(LinuxMsqid64Ds* out, i32 key, u32 uid, u32 gid, u32 cuid, u32 cgid, u32 mode,
                                         u16 seq, i64 stime, i64 rtime, i64 ctime, u64 cbytes, u64 qnum, u64 qbytes,
                                         i32 lspid, i32 lrpid)
{
    if (out == nullptr)
        return;
    *out = LinuxMsqid64Ds{};
    LinuxFillIpc64Perm(&out->msg_perm, key, uid, gid, cuid, cgid, mode, seq);
    out->msg_stime = stime;
    out->msg_rtime = rtime;
    out->msg_ctime = ctime;
    out->msg_cbytes = cbytes;
    out->msg_qnum = qnum;
    out->msg_qbytes = qbytes;
    out->msg_lspid = lspid;
    out->msg_lrpid = lrpid;
}

// Validate IPC_SET for msqid64_ds: raising msg_qbytes past the hard ring ceiling
// fails with -EPERM for unprivileged callers (matching Linux CAP_SYS_RESOURCE)
// and -EINVAL if even a privileged caller exceeds the kernel ring cap.
inline constexpr i64 LinuxValidateMsqidSet(u64 requested_qbytes, u64 hard_qbytes_cap, bool is_privileged)
{
    if (requested_qbytes > hard_qbytes_cap)
        return is_privileged ? -22 : -1; // -EINVAL / -EPERM
    return 0;
}

// msgsnd(2) size gate: -22 (-EINVAL) when msgsz exceeds the per-message cap
// (MSGMAX) or the queue's whole msg_qbytes budget (such a message could never
// be enqueued, so the sender would otherwise sleep forever); else 0.
inline constexpr i64 LinuxValidateMsgsndSize(u64 msgsz, u64 max_msg_bytes, u64 qbytes)
{
    if (msgsz > max_msg_bytes || msgsz > qbytes)
        return -22; // -EINVAL
    return 0;
}

inline constexpr void LinuxFillShmid64Ds(LinuxShmid64Ds* out, i32 key, u32 uid, u32 gid, u32 cuid, u32 cgid, u32 mode,
                                         u16 seq, u64 segsz, i64 atime, i64 dtime, i64 ctime, i32 cpid, i32 lpid,
                                         u64 nattch)
{
    if (out == nullptr)
        return;
    *out = LinuxShmid64Ds{};
    LinuxFillIpc64Perm(&out->shm_perm, key, uid, gid, cuid, cgid, mode, seq);
    out->shm_segsz = segsz;
    out->shm_atime = atime;
    out->shm_dtime = dtime;
    out->shm_ctime = ctime;
    out->shm_cpid = cpid;
    out->shm_lpid = lpid;
    out->shm_nattch = nattch;
}

inline constexpr void LinuxApplyIpcPermSet(u32* uid_io, u32* gid_io, u32* mode_io, const LinuxIpc64Perm& in_perm)
{
    if (uid_io != nullptr)
        *uid_io = in_perm.uid;
    if (gid_io != nullptr)
        *gid_io = in_perm.gid;
    if (mode_io != nullptr)
        *mode_io = in_perm.mode & kLinuxIpcModeMask;
}

inline constexpr void LinuxFillSemid64Ds(LinuxSemid64Ds* out, i32 key, u32 uid, u32 gid, u32 cuid, u32 cgid, u32 mode,
                                         u16 seq, i64 otime, i64 ctime, u64 nsems)
{
    if (out == nullptr)
        return;
    *out = LinuxSemid64Ds{};
    LinuxFillIpc64Perm(&out->sem_perm, key, uid, gid, cuid, cgid, mode, seq);
    out->sem_otime = otime;
    out->sem_ctime = ctime;
    out->sem_nsems = nsems;
}

// =========================================================================
// Linux x86_64 POSIX MQ ABI: struct mq_attr (64 bytes) & O_NONBLOCK helper
// =========================================================================

inline constexpr u32 kLinuxONonblock = 0x800u;

struct LinuxMqAttr
{
    i64 mq_flags;
    i64 mq_maxmsg;
    i64 mq_msgsize;
    i64 mq_curmsgs;
    i64 reserved[4];
};
static_assert(sizeof(LinuxMqAttr) == 64, "Linux x86_64 struct mq_attr must be 64 bytes");

inline constexpr bool LinuxMqValidateSetAttrFlags(i64 mq_flags)
{
    if (mq_flags < 0)
        return false;
    const u64 bits = static_cast<u64>(mq_flags);
    return (bits & ~static_cast<u64>(kLinuxONonblock)) == 0;
}

inline constexpr u32 LinuxMqApplyNonblockFlag(u32 current_ofd_flags, i64 requested_mq_flags)
{
    const u32 cleared = current_ofd_flags & ~kLinuxONonblock;
    const u32 nonblock =
        (static_cast<u64>(requested_mq_flags) & static_cast<u64>(kLinuxONonblock)) != 0 ? kLinuxONonblock : 0u;
    return cleared | nonblock;
}

inline constexpr void LinuxFillMqAttr(LinuxMqAttr* out, u32 ofd_status_flags, u32 max_msgs, u32 max_msg_bytes,
                                      u32 cur_msgs)
{
    if (out == nullptr)
        return;
    *out = LinuxMqAttr{};
    out->mq_flags = static_cast<i64>(ofd_status_flags & kLinuxONonblock);
    out->mq_maxmsg = static_cast<i64>(max_msgs);
    out->mq_msgsize = static_cast<i64>(max_msg_bytes);
    out->mq_curmsgs = static_cast<i64>(cur_msgs);
}

// =========================================================================
// Linux mseal(2) per-PID bounded sealed-range tracker (pure freestanding)
// =========================================================================

inline constexpr u64 kLinuxMsealPageSize = 4096ULL;
inline constexpr u32 kLinuxMsealTableCap = 128u;
inline constexpr u32 kLinuxMsealPerPidCap = 32u;

struct LinuxMsealRange
{
    bool in_use;
    u8 pad[7];
    u64 pid;
    u64 start;
    u64 end;
};

struct LinuxMsealTable
{
    LinuxMsealRange entries[kLinuxMsealTableCap];
};

// Validate mseal(start, len, flags) arguments per Linux 6.10+ ABI.
// Returns 0 on success (with *aligned_len_out == 0 for zero-length no-op),
// -22 (-EINVAL) for non-zero flags, unaligned start, or len wraparound,
// or -12 (-ENOMEM) for null/non-canonical/kernel-crossing range.
inline constexpr i64 LinuxMsealValidateRange(u64 start, u64 len, u64 flags, u64* aligned_len_out)
{
    if (aligned_len_out != nullptr)
        *aligned_len_out = 0;
    if (flags != 0)
        return -22; // -EINVAL
    if ((start & (kLinuxMsealPageSize - 1ULL)) != 0)
        return -22; // -EINVAL
    if (len == 0)
        return 0;
    if (len > (~u64{0} - (kLinuxMsealPageSize - 1ULL)))
        return -22; // -EINVAL (overflow)
    const u64 aligned_len = (len + (kLinuxMsealPageSize - 1ULL)) & ~(kLinuxMsealPageSize - 1ULL);
    if (start == 0 || !LinuxIsCanonicalUserVa(start) || aligned_len > kLinuxUserHalfLimit - start)
        return -12; // -ENOMEM
    if (aligned_len_out != nullptr)
        *aligned_len_out = aligned_len;
    return 0;
}

// mseal(2) requires the whole range to be mapped (Linux: ENOMEM on any gap).
// `page_present(va)` reports whether the page at `va` is mapped. Ranges over
// `max_pages` are refused with ENOMEM too so the probe stays bounded under
// the VM transaction. `start` / `aligned_len` come from LinuxMsealValidateRange.
template <typename PagePresent>
inline constexpr i64 LinuxMsealCheckRangeMapped(u64 start, u64 aligned_len, u64 max_pages, PagePresent page_present)
{
    if ((aligned_len / kLinuxMsealPageSize) > max_pages)
        return -12; // -ENOMEM
    for (u64 off = 0; off < aligned_len; off += kLinuxMsealPageSize)
    {
        if (!page_present(start + off))
            return -12; // -ENOMEM
    }
    return 0;
}

inline constexpr bool LinuxMsealPidHasRanges(const LinuxMsealTable* table, u64 pid)
{
    if (table == nullptr || pid == 0)
        return false;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        if (table->entries[i].in_use && table->entries[i].pid == pid)
            return true;
    }
    return false;
}

// True when [addr, addr + len) (page-rounded) touches a sealed range of `pid`.
// A query whose end overflows the address space fails CLOSED: it reports an
// overlap whenever `pid` has any sealed range, since a wrapped length cannot
// be bounded safely by the caller.
inline constexpr bool LinuxMsealRangeOverlaps(const LinuxMsealTable* table, u64 pid, u64 addr, u64 len)
{
    if (table == nullptr || pid == 0 || len == 0)
        return false;
    const u64 page_mask = kLinuxMsealPageSize - 1ULL;
    const u64 aligned_start = addr & ~page_mask;
    const u64 head_pad = addr - aligned_start;
    if (len > (~u64{0} - head_pad))
        return LinuxMsealPidHasRanges(table, pid);
    const u64 span = len + head_pad;
    if (span > (~u64{0} - page_mask))
        return LinuxMsealPidHasRanges(table, pid);
    const u64 aligned_len = (span + page_mask) & ~page_mask;
    if (aligned_len == 0 || aligned_start > ~u64{0} - aligned_len)
        return LinuxMsealPidHasRanges(table, pid);
    const u64 query_end = aligned_start + aligned_len;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        const LinuxMsealRange& r = table->entries[i];
        if (!r.in_use || r.pid != pid)
            continue;
        if (aligned_start < r.end && query_end > r.start)
            return true;
    }
    return false;
}

inline constexpr i64 LinuxMsealRecordRange(LinuxMsealTable* table, u64 pid, u64 start, u64 aligned_len)
{
    if (table == nullptr || pid == 0)
        return -22; // -EINVAL
    if (aligned_len == 0)
        return 0;
    if ((start & (kLinuxMsealPageSize - 1ULL)) != 0 || (aligned_len & (kLinuxMsealPageSize - 1ULL)) != 0)
        return -22;
    if (start == 0 || !LinuxIsCanonicalUserVa(start) || aligned_len > kLinuxUserHalfLimit - start)
        return -12; // -ENOMEM

    u64 new_start = start;
    u64 new_end = start + aligned_len;

    // Fast path: already completely covered by an existing sealed range.
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        const LinuxMsealRange& r = table->entries[i];
        if (r.in_use && r.pid == pid && r.start <= new_start && r.end >= new_end)
            return 0;
    }

    // Coalesce any overlapping or adjacent ranges belonging to the same PID
    // until fixed point so out-of-order insertions cannot leave fragmented spans.
    u32 merge_target = kLinuxMsealTableCap;
    bool merged_any = true;
    while (merged_any)
    {
        merged_any = false;
        for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
        {
            if (i == merge_target)
                continue;
            LinuxMsealRange& r = table->entries[i];
            if (!r.in_use || r.pid != pid)
                continue;
            if (r.start <= new_end && r.end >= new_start)
            {
                if (r.start < new_start)
                    new_start = r.start;
                if (r.end > new_end)
                    new_end = r.end;
                if (merge_target == kLinuxMsealTableCap)
                {
                    merge_target = i;
                }
                else
                {
                    r = LinuxMsealRange{};
                }
                merged_any = true;
            }
        }
    }

    if (merge_target < kLinuxMsealTableCap)
    {
        table->entries[merge_target].start = new_start;
        table->entries[merge_target].end = new_end;
        return 0;
    }

    u32 pid_count = 0;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        if (table->entries[i].in_use && table->entries[i].pid == pid)
            ++pid_count;
    }
    if (pid_count >= kLinuxMsealPerPidCap)
        return -12; // -ENOMEM

    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        if (!table->entries[i].in_use)
        {
            table->entries[i].in_use = true;
            table->entries[i].pid = pid;
            table->entries[i].start = new_start;
            table->entries[i].end = new_end;
            return 0;
        }
    }
    return -12; // -ENOMEM
}

inline constexpr void LinuxMsealClearProcess(LinuxMsealTable* table, u64 pid)
{
    if (table == nullptr || pid == 0)
        return;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        if (table->entries[i].in_use && table->entries[i].pid == pid)
            table->entries[i] = LinuxMsealRange{};
    }
}

// fork(2): seals are a property of the VMAs, which the child's address space
// copies, so every sealed range of `parent_pid` is duplicated for `child_pid`.
// All-or-nothing: any stale `child_pid` rows are dropped first, and if the
// table cannot hold every copy it returns -12 (-ENOMEM) with the parent's rows
// untouched and no child rows present. Returns -22 (-EINVAL) for bad pids.
inline constexpr i64 LinuxMsealCopyProcess(LinuxMsealTable* table, u64 parent_pid, u64 child_pid)
{
    if (table == nullptr || parent_pid == 0 || child_pid == 0 || parent_pid == child_pid)
        return -22; // -EINVAL
    LinuxMsealClearProcess(table, child_pid);
    u32 parent_count = 0;
    u32 free_count = 0;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        const LinuxMsealRange& r = table->entries[i];
        if (!r.in_use)
            ++free_count;
        else if (r.pid == parent_pid)
            ++parent_count;
    }
    if (parent_count == 0)
        return 0;
    if (parent_count > kLinuxMsealPerPidCap || free_count < parent_count)
        return -12; // -ENOMEM
    u32 next_free = 0;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        const LinuxMsealRange src = table->entries[i];
        if (!src.in_use || src.pid != parent_pid)
            continue;
        while (next_free < kLinuxMsealTableCap && table->entries[next_free].in_use)
            ++next_free;
        if (next_free >= kLinuxMsealTableCap)
        {
            // Unreachable (free_count was checked above); stay all-or-nothing.
            LinuxMsealClearProcess(table, child_pid);
            return -12;
        }
        LinuxMsealRange& dst = table->entries[next_free];
        dst = src;
        dst.pid = child_pid;
    }
    return 0;
}

#ifndef DUETOS_HOST_TEST
// Examine the current process's pending-signal bitmap and, if a
// caught (handler != SIG_DFL/SIG_IGN with SA_RESTORER + restorer_va)
// signal is unmasked, mutate the frame to deliver it. An unmasked
// SIG_DFL signal with a fatal default (one that was blocked when it was
// sent) terminates the process instead. Called at the tail of
// LinuxSyscallDispatch and on IRQ returns to ring 3 (LinuxExitToUserMode).
//
// Returns true if a delivery was injected (caller's rax has been
// preserved into the saved frame for sigreturn to restore later).
bool LinuxSignalCheckAndDeliver(arch::TrapFrame* frame);

// Linux force_sig_fault() for the CURRENT task of a Linux-ABI process taking
// a synchronous user fault (e.g. SIGBUS / BUS_ADRERR for a file mapping
// touched past EOF). An ignored or blocked fault signal is reset to SIG_DFL
// and unblocked first. With a user handler, queues a thread-directed
// instance carrying `fault_addr` (si_addr) and builds the handler frame in
// `frame`; returns true when iretq now lands in a handler. Returns false
// when the default action (terminate) applies or the frame could not be
// built: the exit status names `signum` (unless delivery already forced
// another fatal signal) and the caller kills the task. Trap context of a
// ring-3 fault, interrupts as the trap entered; takes g_signal_deliver_lock
// and the sigqueue leaf only.
bool LinuxSignalForceFault(arch::TrapFrame* frame, u32 signum, i32 si_code, u64 fault_addr);

// Restore a saved frame written by the helper above. Called from
// DoRtSigreturn. Returns true on a clean restore; false if the
// magic header is wrong or restored RIP/RSP are non-canonical
// (caller treats as fatal protocol miss).
bool LinuxSignalRestoreFrame(arch::TrapFrame* frame);

// Lock-synchronized accessors for per-process signal disposition and mask state.
// All cross-TU readers/writers (syscall_sig.cpp, syscall_clone.cpp) must route
// through these so CLONE_THREAD siblings and concurrent fork/kill callers share
// one lock domain with LinuxSignalCheckAndDeliver/RestoreFrame.
u64 LinuxSignalGetHandlerVa(const core::Process* p, u32 signum);
void LinuxSignalExchangeAction(core::Process* p, u32 signum, const core::Process::LinuxSigAction* new_action,
                               core::Process::LinuxSigAction* old_action_out);
bool LinuxSignalUpdateMask(core::Process* p, u64 how, bool apply_new, u64 set, u64* old_mask_out);
// Returns false when the child's inherited sigaltstack entry cannot be
// recorded (altstack table exhausted); DoFork then fails the fork with ENOMEM.
bool LinuxSignalInheritForFork(const core::Process* parent, core::Process* child);

// Lock-synchronized sigaltstack(2) implementation backed by signal_deliver.cpp's
// bounded per-(pid, tid) table.
i64 LinuxSignalDoSigaltstack(u64 user_ss, u64 user_old_ss, u64 current_rsp);
void LinuxSignalReleaseProcess(u64 pid);
// Thread exit: free the exiting thread's own sigaltstack slot.
void LinuxSignalReleaseThread(u64 pid, u64 tid);

// POSIX timer expiry instance (si_code SI_TIMER, si_tid = timer_id) was just
// dequeued by signal delivery or signalfd: clear the timer's
// signal-pending latch and return the overrun count to report as
// si_overrun (also what timer_getoverrun reports until the next delivery).
// Defined in syscall_timer.cpp; takes g_linux_timer_lock (call with no
// other Linux signal/timer spinlock held).
u32 LinuxTimerSignalDequeued(core::Process* p, i32 timer_id);

// Claim one pending signal of `set` for thread `tid`: the lowest-numbered
// one in its private set first, then in the process-wide bitmap (Linux
// dequeue_signal order). Each claim is an atomic compare/exchange, so the
// return path, signalfd and rt_sigtimedwait never consume the same instance.
// A process-wide claim with another queued instance left sets `rearm`; the
// caller re-publishes the bit (ProcessLinuxSignalRestorePending) once it
// holds no spinlock. False (and *out untouched) when nothing of `set` is
// pending. Takes only the sigqueue leaf; callable under another spinlock.
// Copy a thread's blocked-signal set to a freshly created child Task (both
// fork and CLONE_THREAD). Call from SchedCreateUserPrepared while the child
// Task is still private; clears any sigsuspend saved mask on the child.
void LinuxCloneInitThreadSignalState(::duetos::sched::Task* child, u64 creator_blocked);
// Linux exit_signals(): an exiting thread masks all signals and wakes sibling
// threads if any process-wide pending signal remains for them to claim.
void LinuxSignalRetargetOnThreadExit(::duetos::core::Process* p, u64 tid);
// Shared signal-instance claim: the exact same lock-free consumption path
// used by the delivery return path, signalfd and rt_sigtimedwait.
bool LinuxClaimSignal(core::Process* p, u64 tid, u64 set, LinuxClaimedSignal* out);
// Put a claimed instance back after a failed consumer (wakes signalfd
// readers). Call with no spinlock held.
void LinuxUnclaimSignal(core::Process* p, const LinuxClaimedSignal& claimed);
// A consumed SI_TIMER instance resolves its timer's overrun count exactly
// once (LinuxTimerSignalDequeued; takes g_linux_timer_lock, so call with no
// other Linux signal / timer spinlock held). No-op for other instances.
void LinuxResolveClaimedTimer(core::Process* p, LinuxClaimedSignal& claimed);
// Build the user-visible siginfo_t for a claimed instance (resolves a timer
// overrun first). Queued info carries the sender; a bare bitmap publication
// reports SI_KERNEL with no sender. Same lock rule as LinuxResolveClaimedTimer.
void LinuxFillClaimedSiginfo(core::Process* p, LinuxClaimedSignal& claimed, LinuxSiginfoT* out);

// Query / release helpers for mseal(2) sealed VA ranges (defined in extra_syscalls.cpp).
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len);
void LinuxMsealReleaseProcess(u64 pid);
// fork(2): duplicate the parent's sealed ranges for the child. Returns false
// (no child rows recorded) when the table cannot hold them all.
bool LinuxMsealInheritForFork(u64 parent_pid, u64 child_pid);
#endif

} // namespace duetos::subsystems::linux::internal
