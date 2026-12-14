#pragma once

#include "util/types.h"

/*
 * DuetOS - lockless user-copy prewalk (pure, host-testable).
 *
 * CopyFromUser / CopyToUser / ProbeUserWriteRange validate every 4 KiB page
 * of a user range against the ACTIVE page tables before the asm copy runs.
 * The walk takes no lock: it races with AddressSpace unmap paths that prune
 * empty PT/PD/PDPT frames and then free them.
 *
 * Lifetime rule (why the walk is safe without a lock):
 *   A reclaimer frees a pruned table frame only after a confirmed TLB
 *   shootdown has run a callback on EVERY CPU in `as->active_cpu_mask` and
 *   waited for each ack (ConfirmedUserTlbShootdown / ConfirmedUserTlbFlushAll
 *   in address_space.cpp). That callback is an IPI, so it cannot run on a CPU
 *   while that CPU has IF=0. A walker that reads CR3 and every table entry of
 *   one page inside a single IRQ-masked window therefore holds off the free of
 *   any frame it can reach: an RCU-sched style read-side critical section.
 *   The walker's CPU is always in the mask of the AS whose root is in CR3
 *   (AddressSpaceActivate sets the bit before the CR3 write and clears the
 *   old AS's bit only after it), and IF=0 also rules out preemption, so a
 *   reclaimer on the walker's own CPU cannot interleave either.
 *
 *   The mask is taken per page, so IRQ latency is bounded by one 4-level walk
 *   regardless of the copy length. A page reclaimed between two pages is seen
 *   as "not present" by the next page's walk, which starts again from CR3.
 *   A caller that already runs with IF=0 (SYSCALL entry) stays IF=0.
 *
 *   Each entry is read exactly once (a relaxed atomic load supplied by the
 *   platform), so a concurrent prune that clears an entry cannot make the
 *   walker test one value and follow another.
 *
 * Permission semantics: leaf-only. User address spaces create every
 * intermediate table with Present | Writable | User, so the leaf PTE alone
 * decides user access there. A PS (huge) entry at the PDPT or PD level fails
 * closed: user address spaces map only 4 KiB leaves, so a huge entry under a
 * user VA (the boot direct map when CR3 is the boot root) is never a valid
 * user-copy target. Missing intermediates read as "not mapped".
 *
 * Platform contract (the kernel instance lives in paging.cpp; the host test
 * supplies simulated physical memory and a modelled IPI):
 *   bool MaskIrqs()                  pushfq + cli; returns whether IF was set.
 *   void RestoreIrqs(bool was_on)    sti iff `was_on`.
 *   const u64* ActiveRoot()          PML4 currently loaded in CR3.
 *   const u64* Table(u64 phys)       Kernel alias of a page-table frame.
 *   u64 LoadEntry(const u64* slot)   One relaxed atomic load of an entry.
 *
 * Context: any CPU, any IF state, no locks held or taken. No allocation.
 */

namespace duetos::mm::uwalk
{

inline constexpr u64 kPtePresent = 1ULL << 0;
inline constexpr u64 kPteWritable = 1ULL << 1;
inline constexpr u64 kPteUser = 1ULL << 2;
inline constexpr u64 kPteHuge = 1ULL << 7; // PS in a PDPTE / PDE
inline constexpr u64 kPteAddrMask = 0x000FFFFFFFFFF000ULL;
inline constexpr u64 kWalkPageSize = 4096;

/// True iff the 4 KiB page containing `virt` is present and user-accessible
/// (and writable when `need_writable`) in the active tables. The caller MUST
/// hold IRQs masked across this call (UserRangeAccessible does).
template <typename Platform> bool UserPageAccessibleIrqMasked(Platform& platform, u64 virt, bool need_writable)
{
    constexpr u32 kLevelShift[4] = {39, 30, 21, 12};
    const u64* table = platform.ActiveRoot();
    for (u32 level = 0; level < 4; ++level)
    {
        const u64 index = (virt >> kLevelShift[level]) & 511;
        const u64 entry = platform.LoadEntry(&table[index]);
        if ((entry & kPtePresent) == 0)
        {
            return false;
        }
        if (level == 3)
        {
            const u64 need = kPtePresent | kPteUser | (need_writable ? kPteWritable : 0);
            return (entry & need) == need;
        }
        if (level != 0 && (entry & kPteHuge) != 0)
        {
            return false;
        }
        table = platform.Table(entry & kPteAddrMask);
    }
    return false;
}

/// True iff every 4 KiB page covered by [addr, addr + len) passes
/// UserPageAccessibleIrqMasked. `len == 0` is vacuously true. The caller
/// bounds the range first (IsUserAddressRange), so `addr + len - 1` does not
/// wrap; the loop still terminates on the last page without stepping past it.
template <typename Platform> bool UserRangeAccessible(Platform& platform, u64 addr, u64 len, bool need_writable)
{
    if (len == 0)
    {
        return true;
    }
    const u64 first_page = addr & ~(kWalkPageSize - 1);
    const u64 last_page = (addr + len - 1) & ~(kWalkPageSize - 1);
    for (u64 page = first_page;; page += kWalkPageSize)
    {
        // CR3 read and all four entry loads inside ONE masked window: this
        // is the read-side section the reclaimer's confirmed shootdown waits
        // out. Any IRQ-enabled point between two of these loads would let the
        // IPI ack (and the frame free behind it) land mid-walk.
        const bool irqs_were_on = platform.MaskIrqs();
        const bool accessible = UserPageAccessibleIrqMasked(platform, page, need_writable);
        platform.RestoreIrqs(irqs_were_on);
        if (!accessible)
        {
            return false;
        }
        if (page == last_page)
        {
            return true;
        }
    }
}

} // namespace duetos::mm::uwalk
