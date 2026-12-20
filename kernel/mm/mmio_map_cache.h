#pragma once

#include "util/types.h"

/*
 * DuetOS -- table of MMIO arena mappings shared between callers
 * (mm::MapMmioShared). Pure and freestanding so tests/host can exercise the
 * containment math; the kernel instance lives in paging.cpp and is guarded
 * by g_paging_lock. Entries are page-aligned and never removed: the arena
 * cannot reclaim VA, so a recorded mapping stays valid for the whole boot
 * (UnmapMmio refuses a range that overlaps one).
 *
 * Context: any (pure); the kernel caller holds g_paging_lock.
 */

namespace duetos::mm
{

inline constexpr u32 kMmioMapCacheSlots = 128;

struct MmioMapCacheEntry
{
    u64 base_phys; // page-aligned
    u64 bytes;     // page multiple
    uptr virt;     // arena VA of base_phys
};

struct MmioMapCache
{
    MmioMapCacheEntry entries[kMmioMapCacheSlots];
    u32 count;
};

/// VA of `phys` when one recorded mapping covers [phys, phys + bytes)
/// entirely, else 0. `bytes == 0` never matches; no u64 overflow.
inline uptr MmioMapCacheLookup(const MmioMapCache& cache, u64 phys, u64 bytes)
{
    if (bytes == 0)
    {
        return 0;
    }
    for (u32 i = 0; i < cache.count; ++i)
    {
        const MmioMapCacheEntry& e = cache.entries[i];
        if (phys < e.base_phys)
        {
            continue;
        }
        const u64 offset = phys - e.base_phys;
        if (offset >= e.bytes || bytes > e.bytes - offset)
        {
            continue;
        }
        return e.virt + offset;
    }
    return 0;
}

/// Record a fresh mapping. False when the table is full or the entry empty.
inline bool MmioMapCacheInsert(MmioMapCache& cache, u64 base_phys, u64 bytes, uptr virt)
{
    if (cache.count >= kMmioMapCacheSlots || bytes == 0 || virt == 0)
    {
        return false;
    }
    cache.entries[cache.count++] = MmioMapCacheEntry{base_phys, bytes, virt};
    return true;
}

/// True when the VA range [virt, virt + bytes) overlaps a recorded window.
/// UnmapMmio uses it to refuse tearing down a shared mapping under its
/// other users. `bytes == 0` never overlaps; a range that would wrap is
/// clamped to the top of the address space.
inline bool MmioMapCacheOverlapsVirt(const MmioMapCache& cache, uptr virt, u64 bytes)
{
    if (bytes == 0)
    {
        return false;
    }
    const uptr last = (bytes - 1u > ~uptr{0} - virt) ? ~uptr{0} : virt + (bytes - 1u);
    for (u32 i = 0; i < cache.count; ++i)
    {
        const MmioMapCacheEntry& e = cache.entries[i];
        const uptr e_last = e.virt + (e.bytes - 1u);
        if (virt <= e_last && e.virt <= last)
        {
            return true;
        }
    }
    return false;
}

} // namespace duetos::mm
