#pragma once

#include "util/types.h"

/*
 * Spawn budget inheritance policy.
 *
 * A process-creating syscall (SYS_SPAWN, SYS_PROCESS_SPAWN[_EX], Linux fork)
 * never hands a child more frames or CPU ticks than the caller holds. Frames
 * are clamped to the caller's AS frame budget. Ticks are the caller's
 * REMAINING budget (budget - used): copying the full budget would let a
 * sandboxed process reset its CPU cap by spawning itself and exiting. Zero or
 * exhausted inputs fail closed.
 */

namespace duetos::core
{

struct SpawnChildBudgets
{
    bool ok;
    u64 frames;
    u64 ticks;
};

constexpr SpawnChildBudgets DeriveSpawnChildBudgets(u64 requested_frames, u64 parent_frames, u64 parent_tick_budget,
                                                    u64 parent_ticks_used)
{
    if (requested_frames == 0 || parent_frames == 0 || parent_tick_budget == 0 ||
        parent_ticks_used >= parent_tick_budget)
    {
        return SpawnChildBudgets{false, 0, 0};
    }
    const u64 frames = (requested_frames < parent_frames) ? requested_frames : parent_frames;
    return SpawnChildBudgets{true, frames, parent_tick_budget - parent_ticks_used};
}

} // namespace duetos::core
