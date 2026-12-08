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
inline constexpr u64 kLinuxUserHalfLimit = 0x0000800000000000ULL;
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

inline constexpr bool LinuxValidateCloneStack(u64 child_stack)
{
    return child_stack != 0 && (child_stack & 0xFULL) == 0 && LinuxIsCanonicalUserVa(child_stack);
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
    if (old_ss_out != nullptr)
    {
        *old_ss_out = *state;
        if ((state->ss_flags & kLinuxSsDisable) != 0 || state->ss_sp == 0 || state->ss_size == 0)
        {
            old_ss_out->ss_sp = 0;
            old_ss_out->ss_size = 0;
            old_ss_out->ss_flags = kLinuxSsDisable;
        }
        else
        {
            old_ss_out->ss_flags = currently_on_alt ? kLinuxSsOnstack : 0;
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
        state->ss_flags = kLinuxSsDisable;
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
    LinuxStackT uc_stack;
    bool used_altstack;
};

inline constexpr bool LinuxResolveSignalDeliveryStack(u64 caller_rsp, u64 sa_flags, const LinuxStackT& alt,
                                                      u64 frame_size, LinuxSignalDeliveryLayout* out)
{
    if (out == nullptr || frame_size == 0 || !LinuxIsCanonicalUserVa(caller_rsp))
        return false;

    const bool alt_enabled = (alt.ss_flags & kLinuxSsDisable) == 0 && alt.ss_sp != 0 &&
                             alt.ss_size >= kLinuxMinSigStkSz && LinuxIsCanonicalUserVa(alt.ss_sp) &&
                             alt.ss_size <= kLinuxUserHalfLimit - alt.ss_sp;
    const bool already_on_alt = alt_enabled && LinuxIsOnAltstack(alt, caller_rsp);
    const bool switch_to_alt = ((sa_flags & kLinuxSaOnstackFlag) != 0) && alt_enabled && !already_on_alt;

    u64 frame_va = 0;
    u64 retaddr_va = 0;
    if (switch_to_alt)
    {
        const u64 alt_top = alt.ss_sp + alt.ss_size;
        if (alt_top < frame_size + 16ULL)
            return false;
        frame_va = (alt_top - frame_size) & ~static_cast<u64>(0xFULL);
        if (frame_va < 8ULL)
            return false;
        retaddr_va = frame_va - 8ULL;
        if (retaddr_va < alt.ss_sp || !LinuxIsCanonicalUserVa(frame_va))
            return false;
    }
    else
    {
        const u64 min_rsp = kLinuxSignalRedZone + frame_size + 16ULL;
        if (caller_rsp < min_rsp)
            return false;
        frame_va = (caller_rsp - kLinuxSignalRedZone - frame_size) & ~static_cast<u64>(0xFULL);
        if (frame_va < 8ULL)
            return false;
        retaddr_va = frame_va - 8ULL;
    }

    out->frame_va = frame_va;
    out->retaddr_va = retaddr_va;
    out->used_altstack = switch_to_alt;
    out->uc_stack = LinuxStackT{};
    if (alt_enabled)
    {
        out->uc_stack.ss_sp = alt.ss_sp;
        out->uc_stack.ss_size = alt.ss_size;
        out->uc_stack.ss_flags = (switch_to_alt || already_on_alt) ? kLinuxSsOnstack : 0;
    }
    else
    {
        out->uc_stack.ss_sp = 0;
        out->uc_stack.ss_size = 0;
        out->uc_stack.ss_flags = kLinuxSsDisable;
    }
    return true;
}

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

inline constexpr bool LinuxMsealRangeOverlaps(const LinuxMsealTable* table, u64 pid, u64 addr, u64 len)
{
    if (table == nullptr || pid == 0 || len == 0)
        return false;
    const u64 page_mask = kLinuxMsealPageSize - 1ULL;
    const u64 aligned_start = addr & ~page_mask;
    const u64 head_pad = addr - aligned_start;
    if (len > (~u64{0} - head_pad))
        return false;
    const u64 span = len + head_pad;
    const u64 aligned_len = (span > (~u64{0} - page_mask)) ? (~u64{0} & ~page_mask) : ((span + page_mask) & ~page_mask);
    if (aligned_len == 0 || aligned_start > ~u64{0} - aligned_len)
        return false;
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

#ifndef DUETOS_HOST_TEST
// Examine the current process's pending-signal bitmap and, if a
// caught (handler != SIG_DFL/SIG_IGN with SA_RESTORER + restorer_va)
// signal is unmasked, mutate the frame to deliver it. Called at
// the tail of LinuxSyscallDispatch.
//
// Returns true if a delivery was injected (caller's rax has been
// preserved into the saved frame for sigreturn to restore later).
bool LinuxSignalCheckAndDeliver(arch::TrapFrame* frame);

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
void LinuxSignalInheritForFork(const core::Process* parent, core::Process* child);

// Lock-synchronized sigaltstack(2) implementation backed by signal_deliver.cpp's
// bounded per-(pid, tid) table.
i64 LinuxSignalDoSigaltstack(u64 user_ss, u64 user_old_ss, u64 current_rsp);
void LinuxSignalReleaseProcess(u64 pid);

// Query / release helpers for mseal(2) sealed VA ranges (defined in extra_syscalls.cpp).
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len);
void LinuxMsealReleaseProcess(u64 pid);
#endif

} // namespace duetos::subsystems::linux::internal
