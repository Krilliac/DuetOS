#pragma once

#include "util/saturating.h"
#include "util/types.h"

/*
 * DuetOS — freestanding owned-region write chokepoint registry.
 *
 * Pure state machine + containment predicate backing `BlockOwnedRegionAdd`,
 * `DiskRegionIsOwned`, and the `BlockDeviceWrite` / `BlockDeviceDiscard`
 * allow-list gate in `kernel/drivers/storage/block.cpp`.
 *
 * Kept freestanding (types.h + saturating.h only) so host unit tests
 * (`tests/host/test_owned_write_registry.cpp`) exercise the exact same
 * containment, straddle, overflow, deduplication, and Deny-mode logic
 * that runs in the kernel block layer.
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kOwnedWildcardHandle = 0xFFFFFFFFu;
inline constexpr u64 kMaxOwnedRegions = 32;

struct OwnedRegion
{
    u32 handle; // kOwnedWildcardHandle = match every device
    u64 first_lba;
    u64 count;
    const char* tag;
    bool valid;
    u64 serial; // order of registration; a reused slot gets a new one
};

enum class OwnedWriteVerdict : u8
{
    Allowed = 0,
    AdvisoryUnowned,
    DeniedUnowned,
};

struct OwnedWriteRegistry
{
    OwnedRegion regions[kMaxOwnedRegions] = {};
    u64 region_count = 0;
    u64 next_serial = 0;
    u8 mode = 0; // 0 = Off, 1 = Advisory, 2 = Deny (matches WriteGuardMode)
    util::SatU64 deny_count = 0;

    /// Append one owned region `[first_lba, first_lba + count)`.
    /// Rejects zero-length or u64-overflowing ranges. Deduplicates
    /// regions already fully covered by an existing entry on the same
    /// handle (or wildcard) so repeated registrations (e.g. installer +
    /// post-format probe) do not exhaust table capacity.
    /// Returns false only if the input is invalid or the table is full.
    bool Add(u32 handle, u64 first_lba, u64 count, const char* tag)
    {
        if (count == 0u || first_lba > ~0ULL - count)
            return false;

        const u64 end = first_lba + count;
        u64 free_slot = kMaxOwnedRegions;
        for (u64 i = 0; i < region_count; ++i)
        {
            const OwnedRegion& r = regions[i];
            if (!r.valid)
            {
                if (free_slot == kMaxOwnedRegions)
                    free_slot = i;
                continue;
            }
            if (r.handle == handle)
            {
                const u64 r_end = r.first_lba + r.count;
                if (r.first_lba <= first_lba && end <= r_end)
                    return true; // already fully covered for this handle
            }
        }

        if (free_slot < region_count)
        {
            regions[free_slot] = {handle, first_lba, count, (tag != nullptr) ? tag : "(untagged)", true, next_serial++};
            return true;
        }
        if (region_count >= kMaxOwnedRegions)
            return false;
        regions[region_count] = {handle, first_lba, count, (tag != nullptr) ? tag : "(untagged)", true, next_serial++};
        ++region_count;
        return true;
    }

    /// Invalidate all regions bound specifically to `handle` (leaving wildcard
    /// regions intact). Invalidated slots are reclaimed by subsequent `Add` calls.
    u64 InvalidateHandle(u32 handle)
    {
        if (handle == kOwnedWildcardHandle)
            return 0u;
        u64 cleared = 0u;
        for (u64 i = 0; i < region_count; ++i)
        {
            if (regions[i].valid && regions[i].handle == handle)
            {
                regions[i].valid = false;
                ++cleared;
            }
        }
        return cleared;
    }

    /// True iff `[lba, lba + count)` is non-empty, does not overflow u64,
    /// and is FULLY contained in at least one registered owned region for
    /// `handle` (or the wildcard handle).
    [[nodiscard]] bool IsOwned(u32 handle, u64 lba, u64 count) const
    {
        if (count == 0u || lba > ~0ULL - count)
            return false;
        const u64 end = lba + count;
        for (u64 i = 0; i < region_count; ++i)
        {
            const OwnedRegion& r = regions[i];
            if (!r.valid)
                continue;
            if (r.handle != kOwnedWildcardHandle && r.handle != handle)
                continue;
            const u64 r_end = r.first_lba + r.count;
            if (r.first_lba <= lba && end <= r_end)
                return true;
        }
        return false;
    }

    /// Evaluate a write/discard against the current enforcement mode.
    /// Increments `deny_count` (saturating) only on `DeniedUnowned`.
    OwnedWriteVerdict CheckWrite(u32 handle, u64 lba, u64 count)
    {
        if (mode == 0u)
            return OwnedWriteVerdict::Allowed;
        if (IsOwned(handle, lba, count))
            return OwnedWriteVerdict::Allowed;
        if (mode == 2u)
        {
            ++deny_count;
            return OwnedWriteVerdict::DeniedUnowned;
        }
        return OwnedWriteVerdict::AdvisoryUnowned;
    }

    /// Drop the regions of `handle` (kOwnedWildcardHandle = of every handle)
    /// registered since `next_serial` was `mark`. By serial, not by position:
    /// `Add` may have put a new region into a freed slot in front of older ones.
    void Rollback(u64 mark, u32 handle)
    {
        for (u64 i = 0; i < region_count; ++i)
        {
            if (regions[i].serial >= mark && (handle == kOwnedWildcardHandle || regions[i].handle == handle))
                regions[i].valid = false;
        }
        while (region_count != 0 && !regions[region_count - 1].valid)
            --region_count;
    }
};

} // namespace duetos::drivers::storage
