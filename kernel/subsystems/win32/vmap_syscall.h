#pragma once

#include "util/types.h"

/*
 * Win32 VirtualAlloc / VirtualFree — extracted syscall handlers.
 *
 *   SYS_VMAP   (28) — bump-arena VirtualAlloc. rdi=bytes.
 *                    Rounds up to pages, maps fresh frames RW+NX,
 *                    bumps cursor. Leaks on OOM partway through
 *                    (documented).
 *   SYS_VUNMAP (29) — VirtualFree. v0 no-op with a range check
 *                    — a bump-only arena can't free individually.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::core
{
struct Process;
}

namespace duetos::subsystems::win32
{

void DoVmap(arch::TrapFrame* frame);
void DoVunmap(arch::TrapFrame* frame);

// SYS_VIRTUAL_ALLOC / SYS_VIRTUAL_FREE / SYS_VIRTUAL_PROTECT
// (T5-01 partial). Region-tracking variants honouring
// reserve/commit split + Win32 protection bits.
void DoVirtualAlloc(arch::TrapFrame* frame);
void DoVirtualFree(arch::TrapFrame* frame);
void DoVirtualProtect(arch::TrapFrame* frame);

/// Outcome of an NT VM operation offered to the Win32 VirtualAlloc region
/// tracker: the base lies outside every tracked region, or the tracker
/// applied (Ok) / refused (Failed) it, or the caller's out-pointer faulted
/// before anything changed (OutFault; NT reports STATUS_ACCESS_VIOLATION).
enum class Win32VmapTrackedResult : u8
{
    NotTracked,
    Ok,
    Failed,
    OutFault,
};

/// MEM_RELEASE / MEM_DECOMMIT (`free_type`, exactly one) on the tracked
/// region of `proc` containing `base_va`, with the Win32 contract:
/// MEM_RELEASE needs `size_bytes == 0` and the region base; MEM_DECOMMIT
/// with `size_bytes == 0` decommits from `base_va` to the region end.
/// Caller holds `proc->vm_transaction_lock` (ScopedProcessVmTransaction or
/// ScopedProcessRuntimeAccess). Shared by SYS_VIRTUAL_FREE and SYS_VM_FREE.
Win32VmapTrackedResult Win32VmapFreeTracked(::duetos::core::Process* proc, u64 base_va, u64 size_bytes, u64 free_type);

/// VirtualProtect on the tracked region of `proc` containing `base_va`,
/// requested by `caller` (== `proc` for the self path; a foreign caller has
/// already passed the kCapDebug gate). Writes the region's last-set
/// protection to the caller's `user_old_prot` (when nonzero) before changing
/// anything; returns OutFault if that write faults. Uncommitted pages in the
/// range are skipped, not refused. A foreign caller re-protecting a JIT
/// region must itself hold kCapJitCode. Same lock contract as
/// Win32VmapFreeTracked. Shared by SYS_VIRTUAL_PROTECT and SYS_VM_PROTECT.
Win32VmapTrackedResult Win32VmapProtectTracked(const ::duetos::core::Process* caller, ::duetos::core::Process* proc,
                                               u64 base_va, u64 size_bytes, u64 new_prot, u64 user_old_prot);

/// True when `[lo, hi)` intersects any tracked region of `proc`. Untracked
/// NT VM paths refuse such ranges so they never desynchronise the
/// tracker's commit/protection bookkeeping. Caller holds the VM lock.
bool Win32VmapRangeOverlapsTracked(const ::duetos::core::Process* proc, u64 lo, u64 hi);

/// Win32 PAGE_* constant matching a live user PTE (exec-aware), for an
/// OldProtect out-param on pages the tracker does not own.
u32 Win32ProtFromUserPte(u64 pte);

/// Unmap every mapped user page in `[base_va, base_va + pages * 4096)` (with
/// IF enabled for confirmed SMP TLB shootdown when safe) and return the VA
/// range to `proc`'s coalescing vmap free-list.
void Win32VmapUnmapAndFreePages(::duetos::core::Process* proc, u64 base_va, u64 pages);

/// PAGE_GUARD one-shot fault recovery. Called by the ring-3 #PF
/// handler in `kernel/arch/x86_64/traps.cpp` BEFORE the
/// IsolateTask policy fires: if `cr2` lies inside a Win32 vmap
/// region's currently-guard-armed page, clear the guard bit,
/// re-apply the underlying protection (PAGE_GUARD stripped), and
/// return true so the caller can deliver
/// STATUS_GUARD_PAGE_VIOLATION (0x80000001) to the PE's SEH chain
/// before the faulting instruction retries. Returns false on miss
/// (cr2 not in a vmap region, page not guarded, or page not
/// committed) so the caller proceeds with normal fault dispatch.
bool Win32VmapPageGuardClear(::duetos::u64 cr2);

} // namespace duetos::subsystems::win32
