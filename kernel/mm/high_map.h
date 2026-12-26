#pragma once

#include "util/types.h"

/*
 * DuetOS - the high physical map (pure, host-testable part).
 *
 * WHAT
 *   boot.S maps physical [0, 1 GiB) at kKernelVirtualBase. RAM above that is
 *   mapped a second way: physical address P sits at kHighMapBase + P, in a
 *   PML4 slot of its own, writable and never executable. PhysToVirt picks the
 *   right alias, so callers do not care which one they get.
 *
 * WHY only RAM, and only whole 2 MiB pieces
 *   A cacheable alias of device memory can corrupt it (speculative reads,
 *   conflicting memory types). A 2 MiB piece is therefore mapped only if all
 *   of it is usable RAM; the ragged ends of a RAM range stay unused, at most
 *   4 MiB per range.
 *
 * WHY not in the KPTI user root
 *   The map reaches every process's memory. mm/kpti_roots.h keeps user-root
 *   slots 256..510 empty, and kHighMapPml4Index is one of them.
 *
 * Context: any. Pure functions over caller-supplied memory; no locks.
 */

namespace duetos::mm
{

inline constexpr u64 kHighMapPml4Index = 273;
inline constexpr uptr kHighMapBase = 0xFFFF888000000000ULL;
inline constexpr u64 kHighMapFirstPhys = 1ULL << 30; // below this the low map serves
inline constexpr u64 kHighMapEndPhys = 1ULL << 39;   // one PML4 slot: 512 GiB
inline constexpr u64 kHighMapLeaf2M = 1ULL << 21;
inline constexpr u64 kHighMapLeaf1G = 1ULL << 30;

static_assert(((kHighMapBase >> 39) & 0x1FF) == kHighMapPml4Index && (kHighMapBase & (kHighMapEndPhys - 1)) == 0,
              "the high map must fill exactly its own PML4 slot");

struct HighMapRun
{
    u64 base; // physical, 2 MiB aligned
    u64 end;  // exclusive, 2 MiB aligned
};

struct HighMapRuns
{
    static constexpr u32 kMax = 16;
    HighMapRun run[kMax];
    u32 count;
    u64 left_out; // bytes of mappable RAM for which the table had no room
};

/// True if physical address `phys` is covered. Usually one or two compares:
/// a PC has one RAM range below 4 GiB and one above.
constexpr bool HighMapContains(const HighMapRuns& runs, u64 phys)
{
    for (u32 i = 0; i < runs.count; ++i)
    {
        if (phys >= runs.run[i].base && phys < runs.run[i].end)
        {
            return true;
        }
    }
    return false;
}

namespace detail
{

/// Append `next`, which lies above every run of `out`. A full table drops its
/// smallest run for it, or `next` itself: firmware that cuts the RAM below
/// 4 GiB into many pieces must not cost the machine what lies above.
constexpr void HighMapKeepLargest(HighMapRuns& out, HighMapRun next)
{
    if (out.count == HighMapRuns::kMax)
    {
        u32 least = 0;
        for (u32 i = 1; i < out.count; ++i)
        {
            if (out.run[i].end - out.run[i].base < out.run[least].end - out.run[least].base)
            {
                least = i;
            }
        }
        const u64 dropped = out.run[least].end - out.run[least].base;
        if (next.end - next.base <= dropped)
        {
            out.left_out += next.end - next.base;
            return;
        }
        out.left_out += dropped;
        for (u32 i = least + 1; i < out.count; ++i)
        {
            out.run[i - 1] = out.run[i];
        }
        --out.count;
    }
    out.run[out.count++] = next;
}

} // namespace detail

/// Build the list of mappable RAM runs in [1 GiB, 512 GiB), ascending and
/// disjoint: the HighMapRuns::kMax largest ones, `left_out` counts the rest.
/// `for_each_range(cb)` must call `cb(base, end, usable)` for every
/// range of the firmware memory map plus every range the kernel must not hand
/// out (usable = false). Ranges may come in any order, touch or overlap; what
/// any range calls unusable wins. A range with `base >= end` is ignored.
template <class ForEachRange> constexpr HighMapRuns HighMapCollect(ForEachRange&& for_each_range)
{
    HighMapRuns out{};
    u64 pos = kHighMapFirstPhys;
    for (;;)
    {
        // The next usable byte at or after pos, and how far usable ranges chain on from it.
        u64 start = kHighMapEndPhys;
        for_each_range(
            [&](u64 base, u64 end, bool usable)
            {
                const u64 from = (base > pos) ? base : pos;
                if (usable && from < end && from < start)
                {
                    start = from;
                }
            });
        if (start >= kHighMapEndPhys)
        {
            break;
        }
        u64 stop = start;
        bool moved = true;
        while (moved)
        {
            moved = false;
            for_each_range(
                [&](u64 base, u64 end, bool usable)
                {
                    if (usable && base <= stop && end > stop)
                    {
                        stop = end;
                        moved = true;
                    }
                });
        }
        stop = (stop < kHighMapEndPhys) ? stop : kHighMapEndPhys;
        // Cut out what is not usable: move the start past it, or stop before it.
        moved = true;
        while (moved && start < stop)
        {
            moved = false;
            for_each_range(
                [&](u64 base, u64 end, bool usable)
                {
                    if (usable || base >= end || base >= stop || end <= start || start >= stop)
                    {
                        return;
                    }
                    if (base <= start)
                    {
                        start = end;
                    }
                    else
                    {
                        stop = base;
                    }
                    moved = true;
                });
        }
        if (start >= stop)
        {
            pos = start; // all of it was cut; go on behind the cut
            continue;
        }
        pos = stop;
        const u64 first = (start + kHighMapLeaf2M - 1) & ~(kHighMapLeaf2M - 1);
        const u64 last = stop & ~(kHighMapLeaf2M - 1);
        if (first < last)
        {
            detail::HighMapKeepLargest(out, HighMapRun{first, last});
        }
    }
    return out;
}

/// Leaves of each size that map one run.
struct HighMapLeaves
{
    u64 gib;
    u64 mib2;
};

/// Map every run into `pml4` at kHighMapBase, with 1 GiB leaves where a whole
/// GiB is RAM and `gib_pages` says the CPU has them, else 2 MiB leaves.
/// `alloc_table()` returns the physical address of a zeroed table page, 0 on
/// failure; `to_virt(phys)` returns a table's address. False if a table could
/// not be allocated (the map is then incomplete and must not be used). `leaves`,
/// if given, has one zeroed entry per run and receives what was used.
template <class AllocTable, class ToVirt>
bool HighMapBuild(u64* pml4, const HighMapRuns& runs, bool gib_pages, AllocTable&& alloc_table, ToVirt&& to_virt,
                  HighMapLeaves* leaves = nullptr)
{
    constexpr u64 kPresentWritable = 0x3;
    constexpr u64 kPs = 1ULL << 7;
    constexpr u64 kNx = 1ULL << 63;
    constexpr u64 kAddr = 0x000FFFFFFFFFF000ULL;
    const auto descend = [&](u64& entry) -> u64*
    {
        if ((entry & 1) == 0)
        {
            const u64 table = alloc_table();
            if (table == 0)
            {
                return nullptr;
            }
            entry = table | kPresentWritable;
        }
        return to_virt(entry & kAddr);
    };
    for (u32 i = 0; i < runs.count; ++i)
    {
        for (u64 phys = runs.run[i].base; phys < runs.run[i].end;)
        {
            u64* const pdpt = descend(pml4[kHighMapPml4Index]);
            if (pdpt == nullptr)
            {
                return false;
            }
            u64& pdpt_entry = pdpt[(phys >> 30) & 0x1FF];
            if (gib_pages && (phys & (kHighMapLeaf1G - 1)) == 0 && runs.run[i].end - phys >= kHighMapLeaf1G)
            {
                pdpt_entry = phys | kPresentWritable | kPs | kNx;
                phys += kHighMapLeaf1G;
                if (leaves != nullptr)
                {
                    ++leaves[i].gib;
                }
                continue;
            }
            u64* const pd = descend(pdpt_entry);
            if (pd == nullptr)
            {
                return false;
            }
            pd[(phys >> 21) & 0x1FF] = phys | kPresentWritable | kPs | kNx;
            phys += kHighMapLeaf2M;
            if (leaves != nullptr)
            {
                ++leaves[i].mib2;
            }
        }
    }
    return true;
}

} // namespace duetos::mm
