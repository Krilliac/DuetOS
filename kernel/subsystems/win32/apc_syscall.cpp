/*
 * SYS_QUEUE_USER_APC / SYS_DRAIN_USER_APC implementation.
 *
 * The kernel-resident APC queue lives on `core::Process::apc_slots`
 * (16 entries, see process.h). SYS_QUEUE_USER_APC writes into the
 * TARGET task's process queue; SYS_DRAIN_USER_APC pops the first
 * entry whose `target_tid` matches the calling task. The kernel
 * never invokes the user-mode pfn — it only stages the
 * (pfn, NormalContext, SystemArgument1, SystemArgument2) tuple so
 * the caller can call it from ring 3 after returning from
 * SYS_DRAIN_USER_APC. Single-argument PAPCFUNC callers leave the
 * SA1 / SA2 register inputs zeroed and the SA1 / SA2 user-pointe
 * outputs at NULL — the kernel stores and copies-back whateve
 * was passed, so 1-arg and 3-arg shapes share the slot table
 * without an ABI fork.
 *
 * Cross-process delivery: a target that does not resolve inside the
 * caller's process is accepted only from a kCapDebug holder (the gate
 * NtOpenThread already applies to producing a foreign thread handle),
 * either as a foreign thread handle (kWin32ForeignThreadBase + idx) or
 * a raw live TID. The tuple is appended to the TARGET process's queue
 * under that process's APC lock while a counted Process reference is
 * held, and `pfn` is validated against the target's address-space
 * mode (PE32 vs PE32+): like Win32, the routine address is
 * interpreted in the target process.
 */

#include "subsystems/win32/apc_syscall.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "syscall/syscall.h"
#include "util/nospec.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kBadResult = static_cast<u64>(-1);
constexpr u64 kApcLockShards = 16;
constinit ::duetos::sync::SpinLock g_apc_locks[kApcLockShards] = {};

inline ::duetos::sync::SpinLock& ApcLockFor(const core::Process* proc)
{
    return g_apc_locks[proc->pid % kApcLockShards];
}

// Win32 GetCurrentThread pseudo-handle (-2) and "no thread"
// sentinels collapse to "self" (both 64-bit sign-extended and
// 32-bit zero-extended PE32 forms).
bool TidIsSelfSentinel(u64 tid)
{
    if (tid == 0)
        return true;
    if (tid == static_cast<u64>(-1) || tid == 0xFFFFFFFFULL)
        return true;
    if (tid == static_cast<u64>(-2) || tid == 0xFFFFFFFEULL)
        return true;
    return false;
}

// Resolve a user-supplied Win32 thread target in `caller`:
//   - self pseudo-handles (0, -1, -2, 0xFFFFFFFF, 0xFFFFFFFE) -> calling task
//   - local CreateThread handle (`kWin32ThreadBase..+kWin32ThreadCap`) ->
//     live, open, non-creating, non-exited thread's scheduler TID
//   - raw same-process scheduler TID -> verified live & owned by `caller`
// Rejects closed/exited handles, foreign-process TIDs, kernel tasks, and ~0ULL.
bool ResolveSameProcessTargetTid(core::Process* caller, u64 raw_target, u64 self_tid, u64* out_tid)
{
    using ::duetos::core::Process;

    if (caller == nullptr || out_tid == nullptr || self_tid == ~u64(0))
    {
        return false;
    }
    if (TidIsSelfSentinel(raw_target))
    {
        *out_tid = self_tid;
        return true;
    }
    if (raw_target >= Process::kWin32ThreadBase && raw_target < Process::kWin32ThreadBase + Process::kWin32ThreadCap)
    {
        const u64 slot = util::MaskedIndex(raw_target - Process::kWin32ThreadBase, Process::kWin32ThreadCap);
        bool slot_in_use = false;
        bool slot_usable = false;
        u64 resolved_tid = 0;
        {
            sync::SpinLockGuard guard(caller->win32_thread_lock);
            const auto& h = caller->win32_threads[slot];
            slot_in_use = h.in_use;
            slot_usable = h.in_use && h.handle_open && !h.creating && !h.exited;
            if (slot_usable)
            {
                resolved_tid = h.tid;
            }
        }
        if (slot_in_use)
        {
            if (!slot_usable || resolved_tid == 0 || resolved_tid == ~u64(0))
            {
                return false;
            }
            if (resolved_tid != self_tid && !sched::SchedTaskBelongsToProcessByTid(resolved_tid, caller))
            {
                return false;
            }
            *out_tid = resolved_tid;
            return true;
        }
        // Slot not occupied: fall through to raw TID check only if a live
        // same-process scheduler TID legitimately falls in this numeric band.
    }
    if (raw_target == self_tid)
    {
        *out_tid = self_tid;
        return true;
    }
    if (raw_target == ~u64(0) || !sched::SchedTaskBelongsToProcessByTid(raw_target, caller))
    {
        return false;
    }
    *out_tid = raw_target;
    return true;
}

u32 CompactApcSlotsLocked(core::Process* proc);

// Resolve a target that is NOT in the caller's process: a foreign thread
// handle the caller opened with NtOpenThread, or a raw live TID. Requires
// kCapDebug (checked by the caller). Returns false for a stale handle or a
// dead / kernel-only task.
bool ResolveForeignTargetTid(core::Process* caller, u64 raw_target, u64* out_tid)
{
    using ::duetos::core::Process;
    u64 tid = raw_target;
    if (raw_target >= Process::kWin32ForeignThreadBase &&
        raw_target < Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
    {
        const u64 slot =
            util::MaskedIndex(raw_target - Process::kWin32ForeignThreadBase, Process::kWin32ForeignThreadCap);
        sync::SpinLockGuard guard(caller->win32_thread_lock);
        const auto& h = caller->win32_foreign_threads[slot];
        tid = h.in_use ? h.tid : 0;
    }
    if (tid == 0 || tid == ~u64(0) || TidIsSelfSentinel(tid))
        return false;
    if (!sched::SchedThreadExistsByTid(tid))
        return false;
    *out_tid = tid;
    return true;
}

// Append one APC tuple at the tail of `proc`'s queue. Returns false when
// the 16-slot queue is full.
bool AppendApcLocked(core::Process* proc, u64 target_tid, u64 pfn, u64 data, u64 arg1, u64 arg2)
{
    const u32 tail = CompactApcSlotsLocked(proc);
    if (tail >= core::Process::kApcSlotCap)
        return false;
    proc->apc_slots[tail].target_tid = target_tid;
    proc->apc_slots[tail].pfn = pfn;
    proc->apc_slots[tail].data = data;
    proc->apc_slots[tail].arg1 = arg1;
    proc->apc_slots[tail].arg2 = arg2;
    proc->apc_slots[tail].in_use = 1;
    return true;
}

// Pack all live APC slots to the front `[0 .. live_count - 1]` preserving their
// exact enqueue order, and zero vacated tail slots. Guarantees strict FIFO
// ordering across interleaved multi-thread enqueues and drains without needing
// extra ring pointers on `core::Process`. Caller MUST hold `ApcLockFor(proc)`.
u32 CompactApcSlotsLocked(core::Process* proc)
{
    u32 write_idx = 0;
    for (u32 read_idx = 0; read_idx < core::Process::kApcSlotCap; ++read_idx)
    {
        if (proc->apc_slots[read_idx].in_use != 0)
        {
            if (write_idx != read_idx)
            {
                proc->apc_slots[write_idx] = proc->apc_slots[read_idx];
                proc->apc_slots[read_idx] = core::Process::ApcSlot{};
            }
            ++write_idx;
        }
    }
    return write_idx;
}

} // namespace

// Forward declaration for Coordinator-optional header hook (`apc_syscall.h`).
u32 CountPendingUserApcsForCurrentTask();

void DoQueueUserApc(arch::TrapFrame* frame)
{
    using ::duetos::core::kCapSpawnThread;
    using ::duetos::core::Process;

    Process* caller = ::duetos::core::CurrentProcess();
    if (caller == nullptr)
    {
        frame->rax = kBadResult;
        return;
    }
    if (!core::ProcessHasCap(caller, kCapSpawnThread))
    {
        ::duetos::core::RecordSandboxDenial(kCapSpawnThread);
        frame->rax = kBadResult;
        return;
    }

    const u64 raw_target = frame->rdi;
    const u64 pfn = frame->rsi;
    const u64 data = frame->rdx;
    // Nt-style three-arg APC payload — SystemArgument1 / SystemArgument2.
    // Legacy QueueUserAPC callers leave r10/r8 zeroed (they only
    // pass rdi/rsi/rdx); the kernel stores whatever was passed and
    // hands it back on drain, so single-arg callers remain wire-
    // compatible without code changes.
    const u64 arg1 = frame->r10;
    const u64 arg2 = frame->r8;

    if (pfn == 0)
    {
        frame->rax = kBadResult;
        return;
    }

    const u64 self_tid = ::duetos::sched::CurrentTaskId();
    u64 target_tid = 0;
    if (!ResolveSameProcessTargetTid(caller, raw_target, self_tid, &target_tid))
    {
        // Not a live thread of this process: cross-process delivery needs
        // kCapDebug, exactly like opening the foreign thread handle did.
        if (!core::ProcessHasCap(caller, core::kCapDebug))
        {
            ::duetos::core::RecordSandboxDenial(core::kCapDebug);
            frame->rax = kBadResult;
            return;
        }
        if (!ResolveForeignTargetTid(caller, raw_target, &target_tid))
        {
            frame->rax = kBadResult;
            return;
        }
        Process* target = sched::SchedFindProcessByTidRetained(target_tid);
        if (target == nullptr)
        {
            frame->rax = kBadResult;
            return;
        }
        // An APC runs code in the target thread with the target's authority:
        // enforce debug permission, target address-space bounds, AND target's
        // GuardCF policy (gm:s44:02).
        if (!core::ProcessMayDebug(caller, target) || core::ThreadStartCfgDenied(target, pfn))
        {
            core::ProcessRelease(target);
            frame->rax = kBadResult;
            return;
        }
        bool queued = false;
        if (mm::IsUserAddressRangeForMode(pfn, 1, target->user_is_pe32))
        {
            ::duetos::sync::SpinLockGuard guard(ApcLockFor(target));
            queued = AppendApcLocked(target, target_tid, pfn, data, arg1, arg2);
        }
        if (queued)
            ipc::KWaitListSignal(&target->alert_waiters);
        core::ProcessRelease(target);
        frame->rax = queued ? 0 : kBadResult;
        return;
    }

    if (!mm::IsUserAddressRangeForMode(pfn, 1, caller->user_is_pe32) || core::ThreadStartCfgDenied(caller, pfn))
    {
        frame->rax = kBadResult;
        return;
    }

    // Compact any holes left by earlier drains and append at the tail so
    // per-thread delivery order is strictly FIFO even across interleaved
    // multi-thread enqueues and drains.
    bool queued = false;
    {
        ::duetos::sync::SpinLockGuard guard(ApcLockFor(caller));
        queued = AppendApcLocked(caller, target_tid, pfn, data, arg1, arg2);
    }
    if (queued)
        ipc::KWaitListSignal(&caller->alert_waiters);

    // Queue full. The user-space queue acts as overflow buffer for self-APCs.
    frame->rax = queued ? 0 : kBadResult;
}

void DoDrainUserApc(arch::TrapFrame* frame)
{
    using ::duetos::core::Process;

    Process* caller = ::duetos::core::CurrentProcess();
    if (caller == nullptr)
    {
        frame->rax = kBadResult;
        return;
    }

    const u64 user_pfn_out = frame->rdi;
    const u64 user_data_out = frame->rsi;
    // SystemArgument1 / SystemArgument2 sinks — optional. NULL
    // means "drop"; the original SYS_DRAIN_USER_APC contract took
    // only pfn + data and we keep that path working by treating
    // the new outs as opt-in. Legacy kernel32!win32_drain_apc_queue
    // callers can ride the same syscall without an ABI fork.
    const u64 user_arg1_out = frame->rdx;
    const u64 user_arg2_out = frame->r10;
    if (user_pfn_out == 0 || user_data_out == 0)
    {
        frame->rax = kBadResult;
        return;
    }

    const u64 self_tid = ::duetos::sched::CurrentTaskId();
    if (self_tid == ~u64(0))
    {
        frame->rax = kBadResult;
        return;
    }

    // Fail-fast probe of every non-null user destination BEFORE destructively
    // popping a queued APC so bad/unmapped pointers never drop pending APCs.
    if (!::duetos::mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_pfn_out), sizeof(u64)) ||
        !::duetos::mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_data_out), sizeof(u64)) ||
        (user_arg1_out != 0 &&
         !::duetos::mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_arg1_out), sizeof(u64))) ||
        (user_arg2_out != 0 &&
         !::duetos::mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_arg2_out), sizeof(u64))))
    {
        frame->rax = kBadResult;
        return;
    }

    bool found = false;
    u64 pfn = 0;
    u64 data = 0;
    u64 arg1 = 0;
    u64 arg2 = 0;
    // Pop oldest matching entry (strict FIFO) and shift subsequent entries left
    // under the APC spinlock, then drop the lock before CopyToUser so a page
    // fault never runs with a spinlock held.
    {
        ::duetos::sync::SpinLockGuard guard(ApcLockFor(caller));
        for (u32 i = 0; i < Process::kApcSlotCap; ++i)
        {
            if (caller->apc_slots[i].in_use != 0 && caller->apc_slots[i].target_tid == self_tid)
            {
                pfn = caller->apc_slots[i].pfn;
                data = caller->apc_slots[i].data;
                arg1 = caller->apc_slots[i].arg1;
                arg2 = caller->apc_slots[i].arg2;
                for (u32 j = i + 1; j < Process::kApcSlotCap; ++j)
                {
                    caller->apc_slots[j - 1] = caller->apc_slots[j];
                }
                caller->apc_slots[Process::kApcSlotCap - 1] = Process::ApcSlot{};
                found = true;
                break;
            }
        }
    }

    if (found)
    {
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_pfn_out), &pfn, sizeof(pfn)) ||
            !::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_data_out), &data, sizeof(data)))
        {
            frame->rax = kBadResult;
            return;
        }
        if (user_arg1_out != 0)
        {
            if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_arg1_out), &arg1, sizeof(arg1)))
            {
                frame->rax = kBadResult;
                return;
            }
        }
        if (user_arg2_out != 0)
        {
            if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_arg2_out), &arg2, sizeof(arg2)))
            {
                frame->rax = kBadResult;
                return;
            }
        }
        frame->rax = 1;
        return;
    }

    // Empty queue.
    frame->rax = 0;
}

u32 CountPendingUserApcsForCurrentTask()
{
    using ::duetos::core::Process;

    Process* caller = ::duetos::core::CurrentProcess();
    if (caller == nullptr)
    {
        return 0;
    }
    const u64 self_tid = ::duetos::sched::CurrentTaskId();
    if (self_tid == ~u64(0))
    {
        return 0;
    }
    u32 pending = 0;
    ::duetos::sync::SpinLockGuard guard(ApcLockFor(caller));
    for (u32 i = 0; i < Process::kApcSlotCap; ++i)
    {
        if (caller->apc_slots[i].in_use != 0 && caller->apc_slots[i].target_tid == self_tid)
        {
            ++pending;
        }
    }
    return pending;
}

bool HasPendingUserApcForCurrentTask()
{
    return CountPendingUserApcsForCurrentTask() != 0;
}

} // namespace duetos::subsystems::win32
