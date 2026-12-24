#include "subsystems/win32/fiber_syscall.h"
#include "subsystems/win32/vmap_syscall.h"

#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::win32
{

// ---------------------------------------------------------------------------
// Fiber syscall handlers
// ---------------------------------------------------------------------------

void DoFiberConvert(arch::TrapFrame* frame)
{
    KLOG_TRACE("win32/fiber", "DoFiberConvert: enter");
    const u64 fiber_data = frame->rdi;

    const u64 result = sched::CurrentTaskFiberConvert(fiber_data);
    if (result == 0)
    {
        KLOG_WARN("win32/fiber", "DoFiberConvert: failed (already fiber or table full)");
    }
    else
    {
        KLOG_DEBUG_V("win32/fiber", "DoFiberConvert: slot", result);
    }
    frame->rax = result;
}

void DoFiberCreate(arch::TrapFrame* frame)
{
    KLOG_TRACE("win32/fiber", "DoFiberCreate: enter");
    const u64 start_address = frame->rdi;
    const u64 fiber_data = frame->rsi;
    u64 stack_size = frame->rdx;

    if (start_address == 0)
    {
        KLOG_WARN("win32/fiber", "DoFiberCreate: null start address");
        frame->rax = 0;
        return;
    }

    if (!sched::CurrentTaskIsFiber())
    {
        KLOG_WARN("win32/fiber", "DoFiberCreate: thread not converted to fiber");
        frame->rax = 0;
        return;
    }

    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }

    if (!mm::IsUserAddressRangeForMode(start_address, 1, proc->user_is_pe32))
    {
        KLOG_WARN_V("win32/fiber", "DoFiberCreate: invalid user start address", start_address);
        frame->rax = 0;
        return;
    }

    // Default stack: 16 pages = 64 KiB.
    constexpr u64 kDefaultFiberStackPages = 16;
    u64 pages = kDefaultFiberStackPages;
    if (stack_size != 0)
    {
        if (stack_size > (~u64(0) - (mm::kPageSize - 1)))
        {
            KLOG_WARN("win32/fiber", "DoFiberCreate: stack-size rounding overflow");
            frame->rax = 0;
            return;
        }
        pages = (stack_size + mm::kPageSize - 1) / mm::kPageSize;
    }
    // Clamp to reasonable bounds.
    if (pages > 64)
    {
        pages = 64; // 256 KiB max per fiber stack
    }

    // Allocate user VA from the process vmap free-list / arena.
    const u64 stack_base = core::VmapAllocPages(proc, pages, 1, false);
    if (stack_base == 0)
    {
        KLOG_WARN("win32/fiber", "DoFiberCreate: vmap arena full");
        frame->rax = 0;
        return;
    }

    // Map physical frames.
    for (u64 i = 0; i < pages; ++i)
    {
        const mm::PhysAddr f = mm::AllocateUserFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            Win32VmapUnmapAndFreePages(proc, stack_base, pages);
            KLOG_WARN("win32/fiber", "DoFiberCreate: OOM allocating stack frames");
            frame->rax = 0;
            return;
        }
        const u64 va = stack_base + i * mm::kPageSize;
        if (!mm::AddressSpaceMapUserPage(proc->as, va, f,
                                         mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute))
        {
            mm::FreeFrame(f);
            Win32VmapUnmapAndFreePages(proc, stack_base, pages);
            KLOG_WARN("win32/fiber", "DoFiberCreate: stack map refused");
            frame->rax = 0;
            return;
        }
    }

    // Register the fiber in the task's fiber table.
    const u64 result = sched::CurrentTaskFiberCreate(start_address, fiber_data, pages, stack_base);
    if (result == 0)
    {
        KLOG_WARN("win32/fiber", "DoFiberCreate: fiber table full");
        Win32VmapUnmapAndFreePages(proc, stack_base, pages);
        frame->rax = 0;
        return;
    }
    else
    {
        KLOG_DEBUG_V("win32/fiber", "DoFiberCreate: fiber addr", result);
    }
    frame->rax = result;
}

void DoFiberSwitch(arch::TrapFrame* frame)
{
    const u64 target_addr = frame->rdi;
    KLOG_TRACE_V("win32/fiber", "DoFiberSwitch: target", target_addr);

    if (target_addr == 0 || target_addr > sched::kFiberCap)
    {
        KLOG_WARN_V("win32/fiber", "DoFiberSwitch: bad target addr", target_addr);
        return; // SwitchToFiber is void — no return value
    }

    const u32 target_slot = static_cast<u32>(target_addr - 1);
    if (!sched::CurrentTaskFiberSwitch(target_slot, frame))
    {
        KLOG_WARN_V("win32/fiber", "DoFiberSwitch: switch failed, slot", target_slot);
    }
    // On success, frame->rip/rsp/regs now point to the target fiber's
    // saved context. When the syscall returns via iretq, execution
    // resumes in the target fiber.
}

void DoFiberDelete(arch::TrapFrame* frame)
{
    const u64 target_addr = frame->rdi;
    KLOG_TRACE_V("win32/fiber", "DoFiberDelete: target", target_addr);

    // ConvertFiberToThread rides the same 1-arg ABI with an all-ones
    // address no real fiber handle (slot+1, 1..kFiberCap) can take.
    if (target_addr == kFiberRevertSentinel)
    {
        const bool ok = sched::CurrentTaskFiberRevert();
        if (!ok)
        {
            KLOG_DEBUG("win32/fiber", "DoFiberDelete: revert refused (not a fiber)");
        }
        frame->rax = ok ? 0ULL : static_cast<u64>(-1);
        return;
    }

    if (target_addr == 0 || target_addr > sched::kFiberCap)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const u32 target_slot = static_cast<u32>(target_addr - 1);

    // Deleting the current fiber terminates the thread.
    if (sched::CurrentTaskFiberIsActive(target_slot))
    {
        KLOG_DEBUG("win32/fiber", "DoFiberDelete: deleting current fiber -> exit");
        sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit);
        frame->rax = 0;
        return;
    }

    u64 stack_base = 0;
    u64 stack_pages = 0;
    if (!sched::CurrentTaskFiberDelete(target_slot, &stack_base, &stack_pages))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    if (stack_base != 0 && stack_pages != 0)
    {
        Win32VmapUnmapAndFreePages(core::CurrentProcess(), stack_base, stack_pages);
    }

    frame->rax = 0;
}

// ---------------------------------------------------------------------------
// FLS syscall handlers
// ---------------------------------------------------------------------------

namespace
{
constexpr u32 kErrorSuccess = 0;
constexpr u32 kErrorNotEnoughMemory = 8;
constexpr u32 kErrorInvalidParameter = 87;
// Keep per-chunk kernel stack staging strictly bounded (8 * 16 B = 128 B) so
// DoFlsFree + DrainTaskFlsChunk / DrainFlsSlotChunk stays < 1.0 KiB total.
constexpr u32 kFlsChunkPairs = 8;

u64 AdvanceFlsGeneration(core::Process* process, u32 slot)
{
    u64 next = process->fls_slot_generation[slot] + 1;
    if (next == 0)
    {
        next = 1;
    }
    process->fls_slot_generation[slot] = next;
    return next;
}

u32 PackValidatedFlsPairs(const core::Process* proc, const sched::FlsDrainEntry* drained, u32 drained_count,
                          FlsCallbackPair* out_pairs, u32 cap)
{
    if (proc == nullptr || drained == nullptr || out_pairs == nullptr || cap == 0)
    {
        return 0;
    }
    u32 written = 0;
    for (u32 i = 0; i < drained_count && written < cap; ++i)
    {
        const u64 cb_va = drained[i].callback_va;
        const u64 val = drained[i].value;
        if (cb_va == 0 || val == 0)
        {
            continue;
        }
        if (!mm::IsUserAddressRangeForMode(cb_va, 1, proc->user_is_pe32))
        {
            KLOG_WARN_V("win32/fls", "PackValidatedFlsPairs: dropped non-user callback VA", cb_va);
            continue;
        }
        out_pairs[written++] = FlsCallbackPair{cb_va, val};
    }
    return written;
}

[[gnu::noinline]] u32 DrainFlsSlotChunk(core::Process* proc, u32 slot, u64 generation, u64 cleanup_cb,
                                        FlsCallbackPair* out_pairs, u32 max_chunk, bool* out_exhausted)
{
    if (proc == nullptr || slot >= core::Process::kWin32FlsCap)
    {
        if (out_exhausted != nullptr)
        {
            *out_exhausted = true;
        }
        return 0;
    }
    const bool wants_pairs = (out_pairs != nullptr && max_chunk != 0);
    if (!wants_pairs)
    {
        (void)sched::SchedDrainFlsSlotForProcess(proc, slot, generation, 0, nullptr, 0);
        if (out_exhausted != nullptr)
        {
            *out_exhausted = true;
        }
        return 0;
    }
    const u32 chunk = (max_chunk > kFlsChunkPairs) ? kFlsChunkPairs : max_chunk;
    sched::FlsDrainEntry drained[kFlsChunkPairs]{};
    const u32 raw_count = sched::SchedDrainFlsSlotForProcess(proc, slot, generation, cleanup_cb, drained, chunk);
    if (out_exhausted != nullptr)
    {
        *out_exhausted = (raw_count < chunk);
    }
    if (raw_count == 0)
    {
        return 0;
    }
    return PackValidatedFlsPairs(proc, drained, raw_count, out_pairs, chunk);
}

[[gnu::noinline]] u32 DrainTaskFlsChunk(core::Process* proc, u32 sched_selector, FlsCallbackPair* out_pairs,
                                        u32 max_chunk, bool* out_exhausted)
{
    if (proc == nullptr || out_pairs == nullptr || max_chunk == 0)
    {
        if (out_exhausted != nullptr)
        {
            *out_exhausted = true;
        }
        return 0;
    }
    const u32 chunk = (max_chunk > kFlsChunkPairs) ? kFlsChunkPairs : max_chunk;
    u32 in_use_mask = 0;
    u64 gens[sched::kFlsCap]{};
    u64 cbs[sched::kFlsCap]{};
    {
        sync::SpinLockGuard guard(proc->fls_lock);
        in_use_mask = proc->fls_slot_in_use;
        for (u32 i = 0; i < sched::kFlsCap; ++i)
        {
            gens[i] = proc->fls_slot_generation[i];
            cbs[i] = proc->fls_cleanup_callback[i];
        }
    }
    sched::FlsDrainEntry drained[kFlsChunkPairs]{};
    const u32 raw_count = sched::SchedDrainCurrentTaskFls(sched_selector, in_use_mask, gens, cbs, drained, chunk);
    if (out_exhausted != nullptr)
    {
        *out_exhausted = (raw_count < chunk);
    }
    if (raw_count == 0)
    {
        return 0;
    }
    return PackValidatedFlsPairs(proc, drained, raw_count, out_pairs, chunk);
}
} // namespace

// Forward declarations for Coordinator-optional header hooks (`fiber_syscall.h`).
u32 CollectFlsCallbacksForFree(core::Process* proc, u32 slot, u64 old_generation, u64 cleanup_cb,
                               FlsCallbackPair* out_pairs, u32 max_pairs);
u32 CollectFlsCallbacksForTaskDrain(core::Process* proc, u32 sched_selector, FlsCallbackPair* out_pairs, u32 max_pairs);

u32 CollectFlsCallbacksForFree(core::Process* proc, u32 slot, u64 old_generation, u64 cleanup_cb,
                               FlsCallbackPair* out_pairs, u32 max_pairs)
{
    if (proc == nullptr || slot >= core::Process::kWin32FlsCap)
    {
        return 0;
    }
    const bool wants_pairs = (out_pairs != nullptr && max_pairs != 0);
    if (!wants_pairs)
    {
        bool exhausted = false;
        (void)DrainFlsSlotChunk(proc, slot, old_generation, 0, nullptr, 0, &exhausted);
        return 0;
    }
    const u32 cap = (max_pairs > kFlsMaxDrainPairs) ? kFlsMaxDrainPairs : max_pairs;
    u32 total = 0;
    while (total < cap)
    {
        bool exhausted = false;
        const u32 n =
            DrainFlsSlotChunk(proc, slot, old_generation, cleanup_cb, out_pairs + total, cap - total, &exhausted);
        total += n;
        if (exhausted)
        {
            break;
        }
    }
    return total;
}

u32 CollectFlsCallbacksForTaskDrain(core::Process* proc, u32 sched_selector, FlsCallbackPair* out_pairs, u32 max_pairs)
{
    if (proc == nullptr || out_pairs == nullptr || max_pairs == 0)
    {
        return 0;
    }
    const u32 cap = (max_pairs > kFlsMaxDrainPairs) ? kFlsMaxDrainPairs : max_pairs;
    u32 total = 0;
    while (total < cap)
    {
        bool exhausted = false;
        const u32 n = DrainTaskFlsChunk(proc, sched_selector, out_pairs + total, cap - total, &exhausted);
        total += n;
        if (exhausted)
        {
            break;
        }
    }
    return total;
}

void DoFlsAlloc(arch::TrapFrame* frame)
{
    KLOG_TRACE("win32/fls", "DoFlsAlloc: enter");
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const u64 cleanup_cb = frame->rdi; // callback VA (0 = none)
    if (cleanup_cb != 0 && !mm::IsUserAddressRangeForMode(cleanup_cb, 1, proc->user_is_pe32))
    {
        KLOG_WARN_V("win32/fls", "DoFlsAlloc: invalid user cleanup callback", cleanup_cb);
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    u64 slot = core::Process::kWin32FlsCap;
    u64 generation = 0;
    {
        sync::SpinLockGuard guard(proc->fls_lock);
        for (u64 i = 0; i < core::Process::kWin32FlsCap; ++i)
        {
            if ((proc->fls_slot_in_use & (1u << i)) == 0)
            {
                slot = i;
                break;
            }
        }
        if (slot != core::Process::kWin32FlsCap)
        {
            proc->fls_slot_in_use |= (1u << slot);
            generation = AdvanceFlsGeneration(proc, static_cast<u32>(slot));
            proc->fls_cleanup_callback[slot] = cleanup_cb;
        }
    }
    if (slot == core::Process::kWin32FlsCap)
    {
        KLOG_WARN("win32/fls", "DoFlsAlloc: all slots in use");
        sched::SetCurrentTaskWin32LastError(kErrorNotEnoughMemory);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // Zero the current fiber's (or plain thread's fallback) FLS value for this
    // slot under g_sched_lock so concurrent cross-thread FlsFree cannot race it.
    sched::CurrentTaskFlsSlotSet(static_cast<u32>(slot), generation, 0);

    KLOG_DEBUG_V("win32/fls", "DoFlsAlloc: granted slot", slot);
    frame->rax = slot;
}

void DoFlsFree(arch::TrapFrame* frame)
{
    KLOG_TRACE_V("win32/fls", "DoFlsFree: selector", frame->rdi);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const u64 selector = frame->rdi;
    const u64 user_pairs = frame->rsi;
    const u64 user_cap = frame->rdx;

    // Single small chunk staging buffer (8 * 16 B = 128 B) shared across both
    // drain-only and slot-free paths so kernel stack usage stays < 1.0 KiB.
    FlsCallbackPair chunk_pairs[kFlsChunkPairs]{};

    // Extended drain-only selectors (DeleteFiber / ConvertFiberToThread / ExitThread):
    // drain non-zero (callback_va, value) pairs from the calling task without freeing
    // process-wide FLS slot indices.
    const bool is_drain_thread = (selector == kFlsDrainCurrentThread);
    const bool is_drain_active = (selector == kFlsDrainActiveFiber);
    const bool is_drain_fiber = (selector >= kFlsDrainFiberBase && selector < kFlsDrainFiberBase + sched::kFiberCap);
    if (is_drain_thread || is_drain_active || is_drain_fiber)
    {
        if (user_pairs == 0 || user_cap == 0)
        {
            sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u32 cap = (user_cap > kFlsMaxDrainPairs) ? kFlsMaxDrainPairs : static_cast<u32>(user_cap);
        if (!mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_pairs),
                                     static_cast<u64>(cap) * sizeof(FlsCallbackPair)))
        {
            sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
            frame->rax = static_cast<u64>(-1);
            return;
        }
        u32 sched_sel = sched::kFiberDrainThread;
        if (is_drain_active)
        {
            sched_sel = sched::kFiberDrainActive;
        }
        else if (is_drain_fiber)
        {
            sched_sel = static_cast<u32>(selector - kFlsDrainFiberBase);
        }
        u32 total_copied = 0;
        while (total_copied < cap)
        {
            bool exhausted = false;
            const u32 n = DrainTaskFlsChunk(proc, sched_sel, chunk_pairs, cap - total_copied, &exhausted);
            if (n > 0)
            {
                const u64 dst_va = user_pairs + static_cast<u64>(total_copied) * sizeof(FlsCallbackPair);
                if (!mm::CopyToUser(reinterpret_cast<void*>(dst_va), chunk_pairs,
                                    static_cast<u64>(n) * sizeof(FlsCallbackPair)))
                {
                    sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
                    frame->rax = static_cast<u64>(-1);
                    return;
                }
                total_copied += n;
            }
            if (exhausted)
            {
                break;
            }
        }
        frame->rax = static_cast<u64>(total_copied);
        return;
    }

    const u64 idx = selector;
    if (idx >= core::Process::kWin32FlsCap)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const bool wants_pairs = (user_pairs != 0 && user_cap != 0);
    const u32 cap = wants_pairs ? ((user_cap > kFlsMaxDrainPairs) ? kFlsMaxDrainPairs : static_cast<u32>(user_cap)) : 0;
    if (wants_pairs && !mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_pairs),
                                                static_cast<u64>(cap) * sizeof(FlsCallbackPair)))
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // Legacy 1-arg callers (`rsi == 0`): free slot immediately and zero all
    // process-wide values in one pass without copying callback pairs.
    if (!wants_pairs)
    {
        bool was_in_use = false;
        u64 old_generation = 0;
        {
            sync::SpinLockGuard guard(proc->fls_lock);
            was_in_use = (proc->fls_slot_in_use & (1u << idx)) != 0;
            if (was_in_use)
            {
                old_generation = proc->fls_slot_generation[idx];
                proc->fls_slot_in_use &= ~(1u << idx);
                AdvanceFlsGeneration(proc, static_cast<u32>(idx));
                proc->fls_cleanup_callback[idx] = 0;
            }
        }
        if (!was_in_use)
        {
            sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
            frame->rax = static_cast<u64>(-1);
            return;
        }
        bool exhausted = false;
        (void)DrainFlsSlotChunk(proc, static_cast<u32>(idx), old_generation, 0, nullptr, 0, &exhausted);
        frame->rax = 0;
        return;
    }

    // Extended callback-draining callers (`user_pairs != 0 && user_cap != 0`):
    // snapshot `(cleanup_cb, cur_generation)` WITHOUT clearing `fls_slot_in_use`
    // or advancing generation yet. If more than `cap` non-zero fiber/thread
    // values exist, we return `cap` with the slot still live so ring 3 invokes
    // the batch and loops `SYS_FLS_FREE(idx)` until every callback is drained;
    // only once `all_drained` is observed do we clear `fls_slot_in_use` and
    // advance `fls_slot_generation[idx]`.
    bool was_in_use = false;
    u64 cleanup_cb = 0;
    u64 cur_generation = 0;
    {
        sync::SpinLockGuard guard(proc->fls_lock);
        was_in_use = (proc->fls_slot_in_use & (1u << idx)) != 0;
        if (was_in_use)
        {
            cleanup_cb = proc->fls_cleanup_callback[idx];
            cur_generation = proc->fls_slot_generation[idx];
        }
    }
    if (!was_in_use)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    u32 total_copied = 0;
    bool all_drained = false;
    while (total_copied < cap)
    {
        bool exhausted = false;
        const u32 n = DrainFlsSlotChunk(proc, static_cast<u32>(idx), cur_generation, cleanup_cb, chunk_pairs,
                                        cap - total_copied, &exhausted);
        if (n > 0)
        {
            const u64 dst_va = user_pairs + static_cast<u64>(total_copied) * sizeof(FlsCallbackPair);
            if (!mm::CopyToUser(reinterpret_cast<void*>(dst_va), chunk_pairs,
                                static_cast<u64>(n) * sizeof(FlsCallbackPair)))
            {
                sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
                frame->rax = static_cast<u64>(-1);
                return;
            }
            total_copied += n;
        }
        if (exhausted)
        {
            all_drained = true;
            break;
        }
    }

    if (all_drained)
    {
        bool freed_now = false;
        {
            sync::SpinLockGuard guard(proc->fls_lock);
            if ((proc->fls_slot_in_use & (1u << idx)) != 0 && proc->fls_slot_generation[idx] == cur_generation)
            {
                proc->fls_slot_in_use &= ~(1u << idx);
                AdvanceFlsGeneration(proc, static_cast<u32>(idx));
                proc->fls_cleanup_callback[idx] = 0;
                freed_now = true;
            }
        }
        if (freed_now)
        {
            // Zero any concurrent FlsSetValue that raced before lock reacquire.
            bool final_exhausted = false;
            (void)DrainFlsSlotChunk(proc, static_cast<u32>(idx), cur_generation, 0, nullptr, 0, &final_exhausted);
        }
    }
    frame->rax = static_cast<u64>(total_copied);
}

void DoFlsGet(arch::TrapFrame* frame)
{
    KLOG_TRACE_V("win32/fls", "DoFlsGet: idx", frame->rdi);
    const u64 idx = frame->rdi;
    if (idx >= core::Process::kWin32FlsCap)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = 0;
        return;
    }

    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = 0;
        return;
    }

    // Snapshot allocation state and generation under the lock.
    bool in_use = false;
    u64 generation = 0;
    {
        sync::SpinLockGuard guard(proc->fls_lock);
        in_use = (proc->fls_slot_in_use & (1u << idx)) != 0;
        if (in_use)
        {
            generation = proc->fls_slot_generation[idx];
        }
    }
    if (!in_use)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = 0;
        return;
    }

    // Read from the active fiber (or plain-thread fallback) under g_sched_lock.
    frame->rax = sched::CurrentTaskFlsSlotGet(static_cast<u32>(idx), generation);
    sched::SetCurrentTaskWin32LastError(kErrorSuccess);
}

void DoFlsSet(arch::TrapFrame* frame)
{
    KLOG_TRACE_V("win32/fls", "DoFlsSet: idx", frame->rdi);
    const u64 idx = frame->rdi;
    if (idx >= core::Process::kWin32FlsCap)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    bool in_use = false;
    u64 generation = 0;
    {
        sync::SpinLockGuard guard(proc->fls_lock);
        in_use = (proc->fls_slot_in_use & (1u << idx)) != 0;
        if (in_use)
        {
            generation = proc->fls_slot_generation[idx];
        }
    }
    if (!in_use)
    {
        sched::SetCurrentTaskWin32LastError(kErrorInvalidParameter);
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // Write to the active fiber (or plain-thread fallback) under g_sched_lock.
    sched::CurrentTaskFlsSlotSet(static_cast<u32>(idx), generation, frame->rsi);
    frame->rax = 0;
}

} // namespace duetos::subsystems::win32
