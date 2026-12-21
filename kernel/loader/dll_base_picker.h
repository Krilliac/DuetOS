#pragma once

#include "util/types.h"

/*
 * DuetOS - the one place that decides where a DLL may be mapped.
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

struct DllBaseRequest
{
    u64 image_size;
    u64 preferred_base;
    bool dynamic_base;
    bool pe32;
    u64 roll_step;  // bytes between two random candidates
    u64 roll_slots; // rolls draw preferred + n * roll_step, n in [0, roll_slots)
};

struct DllBasePick
{
    bool found;
    u64 base;
};

/// Pick a load base. `occupied_at(i)` yields the i-th of `occupied_count`
/// taken ranges, `random()` a u64, and `busy_until(lo, hi)` the end of any
/// further mapping the caller knows about that touches [lo, hi), else 0.
template <typename RangeAt, typename Random, typename Busy>
DllBasePick PickDllBase(const DllBaseRequest& req, u64 occupied_count, RangeAt&& occupied_at, Random&& random,
                        Busy&& busy_until)
{
    (void)busy_until;
    constexpr u64 kRolls = 32;
    u64 base = req.preferred_base;
    for (u64 attempt = 0; attempt < kRolls; ++attempt)
    {
        const u64 entropy = random();
        base = req.preferred_base + (req.dynamic_base ? (req.roll_slots != 0 ? entropy % req.roll_slots : 0) * req.roll_step : 0);
        bool collides = false;
        for (u64 j = 0; j < occupied_count; ++j)
        {
            const DllBaseRange taken = occupied_at(j);
            if (taken.base < base + req.image_size && base < taken.base + taken.size)
            {
                collides = true;
                break;
            }
        }
        if (!collides || !req.dynamic_base)
            break;
    }
    return DllBasePick{true, base};
}

} // namespace duetos::loader
