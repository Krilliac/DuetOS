#pragma once

#include "util/types.h"

/*
 * DuetOS - the one place that decides where a DLL may be mapped. Used by
 * core::DllLoadAtFreeBase for LoadLibrary, the spawn-time preload, the /lib
 * auto-preload and the side-by-side loader.
 *
 * A DYNAMICBASE image gets 32 random rolls just above its origin: the
 * preferred base, or the end of the keep-out ranges it does not fit in front
 * of. If all collide, a scan in 64 KiB steps starts at a RANDOM slot of the
 * near window (up to 0x20000000 for a low-area origin, else 256 MiB), wraps,
 * and only then goes on to the rest of user space. Any other image gets its
 * preferred base or nothing. No base is ever below the preferred one, because
 * DllLoad takes an unsigned relocation delta.
 *
 * Context: pure, freestanding, any context, no allocation, no global state.
 * Also compiled by hosted tests (tests/host/test_dll_base_picker.cpp).
 */

namespace duetos::loader
{

struct DllBaseRange
{
    u64 base;
    u64 size; // half-open [base, base + size); 0 = empty
};

// The fixed layout the picker keeps clear; proc/spawn.cpp static_asserts it
// against the Process constants.
// Win32 heap, thunks, proc-env, TEBs, TLS arenas and stacks.
inline constexpr DllBaseRange kDllBaseSubsystemBlock{0x50000000ull, 0x30000000ull};
// Automatic mappings (section views, Vulkan memory), then VirtualAlloc. A
// relocatable DLL stays out: either allocator may hand these pages out later.
inline constexpr DllBaseRange kDllBaseLowArenas{0x20000000ull, 0x30000000ull};
inline constexpr DllBaseRange kDllBaseHighArena{0x0000020000000000ull, 0x400000000ull}; // 64-bit VirtualAlloc

inline constexpr u64 kDllBasePe32Limit = 0x100000000ull;
inline constexpr u64 kDllBasePe64Limit = 0x00007FFF00000000ull;
inline constexpr u64 kDllBaseNearSpan = 0x10000000ull;
inline constexpr u64 kDllBaseScanStep = 0x10000ull;
inline constexpr u64 kDllBaseRolls = 32;
// A relocatable image with ImageBase 0 is placed from here: page 0 and the rest
// of the first 64 KiB stay unmapped.
inline constexpr u64 kDllBaseFloor = 0x10000ull;

struct DllRollShape
{
    u64 step;  // bytes between two random candidates; a multiple of 4 KiB
    u64 slots; // rolls draw preferred + n * step, n in [0, slots)
};
inline constexpr DllRollShape kDllRollBuiltin{0x1000, 256}; // 1 MiB: curated and /lib DLLs
inline constexpr DllRollShape kDllRollSxs{0x10000, 1024};   // 64 MiB: side-by-side DLLs

struct DllBaseRequest
{
    u64 image_size;
    u64 preferred_base;
    bool dynamic_base;
    bool pe32;
    u64 roll_step;
    u64 roll_slots;
};

struct DllBasePick
{
    bool found;
    u64 base;
};

/// Pick a load base. `occupied_at(i)` yields the i-th of `occupied_count`
/// taken ranges and `random()` a u64. `busy_until(lo, hi)` is asked about a
/// candidate the list allows: it returns 0 if nothing else is mapped in
/// [lo, hi), else an address above `lo` where the obstacle ends. Sizes and
/// bases come from files, so every sum here is bounded before it is formed.
template <typename RangeAt, typename Random, typename Busy>
DllBasePick PickDllBase(const DllBaseRequest& req, u64 occupied_count, RangeAt&& occupied_at, Random&& random,
                        Busy&& busy_until)
{
    constexpr DllBasePick kNone{false, 0};
    const u64 limit = req.pe32 ? kDllBasePe32Limit : kDllBasePe64Limit;
    const u64 size = req.image_size;
    const u64 preferred = req.preferred_base != 0 || !req.dynamic_base ? req.preferred_base : kDllBaseFloor;
    if (size == 0 || preferred == 0 || preferred >= limit || size > limit - preferred)
        return kNone;
    const u64 highest = limit - size; // highest base that still fits

    // 0 if [base, base + size) is free (base <= highest), else where to go on.
    auto blocked_until = [&](u64 base) -> u64
    {
        const u64 end = base + size;
        u64 until = 0;
        auto note = [&](const DllBaseRange& r)
        {
            if (r.size == 0 || r.base >= end)
                return;
            const u64 r_end = r.size > ~0ull - r.base ? ~0ull : r.base + r.size;
            if (base < r_end && r_end > until)
                until = r_end;
        };
        note(kDllBaseSubsystemBlock);
        if (req.dynamic_base)
        {
            note(kDllBaseLowArenas);
            note(kDllBaseHighArena);
        }
        for (u64 i = 0; i < occupied_count; ++i)
            note(occupied_at(i));
        return until != 0 ? until : busy_until(base, end);
    };

    if (!req.dynamic_base)
        return blocked_until(preferred) == 0 ? DllBasePick{true, preferred} : kNone;

    // Randomise from where the image can first go. From a preferred base inside
    // a keep-out range every try would miss and the scan would hand out the
    // first address past the range each time. In ascending order, so that
    // adjacent ranges chain.
    u64 origin = preferred;
    constexpr DllBaseRange kKeepOut[] = {kDllBaseLowArenas, kDllBaseSubsystemBlock, kDllBaseHighArena};
    for (const DllBaseRange& r : kKeepOut)
    {
        if (origin < r.base + r.size && r.base < origin + size)
            origin = r.base + r.size;
    }
    if (origin > highest)
        return kNone;

    for (u64 attempt = 0; attempt < kDllBaseRolls; ++attempt)
    {
        const u64 offset = req.roll_slots != 0 ? (random() % req.roll_slots) * req.roll_step : 0;
        if (offset <= highest - origin && blocked_until(origin + offset) == 0)
            return DllBasePick{true, origin + offset};
    }

    DllBasePick pick = kNone;
    // First free slot in [first, last), slot n being origin + n * 64 KiB.
    auto scan = [&](u64 first, u64 last) -> bool
    {
        for (u64 slot = first; slot < last;)
        {
            const u64 base = origin + slot * kDllBaseScanStep;
            const u64 until = blocked_until(base);
            if (until == 0)
            {
                pick = DllBasePick{true, base};
                return true;
            }
            if (until > highest)
                return false; // everything from here up overlaps the obstacle or does not fit
            const u64 next = (until - origin + kDllBaseScanStep - 1) / kDllBaseScanStep;
            slot = next > slot ? next : slot + 1;
        }
        return false;
    };

    const u64 total_slots = (highest - origin) / kDllBaseScanStep + 1;
    u64 near_end = limit;
    if (origin < kDllBaseLowArenas.base)
        near_end = kDllBaseLowArenas.base;
    else if (limit - origin > kDllBaseNearSpan)
        near_end = origin + kDllBaseNearSpan;
    const u64 near_slots = size <= near_end - origin ? (near_end - size - origin) / kDllBaseScanStep + 1 : 0;
    const u64 start = near_slots != 0 ? random() % near_slots : 0;
    if (!scan(start, near_slots) && !scan(0, start))
        (void)scan(near_slots, total_slots);
    return pick;
}

} // namespace duetos::loader
