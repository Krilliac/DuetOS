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
