#pragma once

/*
 * Linux signal delivery — user-handler trampoline + sigreturn.
 *
 * Hook called at every Linux-ABI syscall return that examines the
 * caller's pending+unmasked+caught signal mask and, if a delivery
 * is due, mutates the TrapFrame so iretq lands at the user-space
 * handler instead of the original syscall caller.
 *
 * Concretely: a signal frame (LinuxSignalFrame, defined inside the
 * .cpp) is pushed onto the user stack capturing every value iretq
 * needs to restore (rip / rflags / cs / ss / rsp + the 15 GPRs
 * the dispatcher saved + the original signal_mask). Above the
 * frame goes a single retaddr slot containing sa_restorer — the
 * userland trampoline glibc / musl always supply when SA_RESTORER
 * is set. When the handler returns, control lands at sa_restorer
 * which issues `syscall rt_sigreturn` (Linux nr 15); the kernel's
 * DoRtSigreturn (kernel/subsystems/linux/syscall_sig.cpp) reads
 * the frame at rsp and restores the trap-frame for iretq.
 *
 * Sub-GAPs (intentional v0 corners):
 *   - Single signal per syscall return (no nested delivery).
 *   - Only handlers that set SA_RESTORER + a non-zero
 *     restorer_va are honored. Old-style "no SA_RESTORER" callers
 *     get the pending bit cleared with a serial warning — still
 *     better than blocking forever, but doesn't actually invoke
 *     their handler.
 *   - SA_SIGINFO (siginfo_t / ucontext_t pointers) — handler is
 *     called with rdi=signum, rsi=0, rdx=0; the ucontext field
 *     in the saved frame is internal only.
 *   - sa_mask (transient handler-time block) — the handler's mask
 *     is installed but not restored separately; rt_sigreturn
 *     restores the pre-delivery signal_mask wholesale.
 *   - Alt-stack delivery via sigaltstack — not honored (always
 *     uses the caller's normal stack).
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
#endif

} // namespace duetos::subsystems::linux::internal
