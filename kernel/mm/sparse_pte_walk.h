#pragma once

#include "util/types.h"

/*
 * DuetOS - find the next present page of a user range (pure, host-testable).
 *
 * Range operations (munmap, mmap placement, MAP_FIXED, brk) must cost what is
 * mapped, not what the caller asked for: a 46-bit range is 2^34 pages. An
 * absent PML4, PDPT or PD entry covers 512 GiB, 1 GiB or 2 MiB, so this walk
 * steps over it in one probe.
 *
 * The caller holds whatever keeps the tables from being freed. `max_probes`
 * bounds one call, so a caller that holds a spinlock can drop it in between;
 * it continues at the returned address.
 *
 * Ownership: none. No allocation, no blocking. User address spaces map only
 * 4 KiB leaves; a huge entry is reported as present rather than skipped.
 */

namespace duetos::mm
{

struct SparseWalkStep
{
    u64 va;     // the present page, or where to continue (>= hi when done)
    bool found; // `va` is a present page inside the range
};

/// `root` is the PML4, `va` is page-aligned, `va < hi`, and
/// `table_of(phys)` returns the kernel alias of a page-table frame.
template <typename TableOf>
SparseWalkStep NextPresentLeaf(const u64* root, u64 va, u64 hi, u32 max_probes, TableOf table_of)
{
    constexpr u64 kPresent = 1ULL << 0;
    constexpr u64 kHuge = 1ULL << 7;
    constexpr u64 kAddrMask = 0x000FFFFFFFFFF000ULL;
    for (u32 probe = 0; probe < max_probes && va < hi; ++probe)
    {
        const u64* table = root;
        u32 shift = 39;
        for (;; shift -= 9)
        {
            const u64 entry = table[(va >> shift) & 511];
            if ((entry & kPresent) == 0)
                break;
            if (shift == 12 || (shift != 39 && (entry & kHuge) != 0))
                return {va, true};
            table = table_of(entry & kAddrMask);
        }
        const u64 span = u64{1} << shift;
        const u64 next = (va & ~(span - 1)) + span;
        if (next <= va)
            return {~u64{0}, false}; // past the top of the address space
        va = next;
    }
    return {va, false};
}

} // namespace duetos::mm
