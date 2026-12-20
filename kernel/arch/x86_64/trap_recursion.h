#pragma once

#include "util/types.h"

/*
 * DuetOS - runaway trap-recursion ("tight descent") detector step.
 *
 * A fault-on-fault loop hands TrapDispatch frames marching DOWN one
 * kernel stack, each roughly one TrapDispatch frame below the last,
 * and none of those dispatches ever returns. The detector counts
 * consecutive tight descents and halts early (while the trap-entry
 * ring still holds the trigger) when the run passes kMaxTightRecursion.
 *
 * DP-25 (bringup-4cpu "runaway trap recursion" panic at NIC detection):
 * the pre-fix detector was one machine-wide last-frame / run pair that
 * counted ANY frame lower than the previous trap's frame. Sequential,
 * non-nested IRQs sampled while one task's call chain grew deeper (the
 * boot thread: ServiceManagerSelfTest -> Sha256ProcessBlock, e1000
 * probe, DMA ZeroBuffer) qualify as "descents" although every one of
 * them returned, and every CPU wrote the pair without a lock. Now:
 *   - the state is PER CPU (TrapDispatch indexes it by CPU id);
 *   - a TrapDispatch that returns normally calls TightDescentForget, so
 *     only traps that NEST (the previous dispatch on this CPU has not
 *     returned) can extend a run. A real fault loop or nested-IRQ storm
 *     never returns before the next trap nests, so it is still caught,
 *     including a loop inside the dispatcher prologue that never raises
 *     the IRQ nest slot.
 *
 * Context: trap dispatch, any vector except the IST ones (NMI / #DF /
 * #MC), which neither observe nor forget. No locks, no allocation.
 * Host-compilable: includes only util/types.h.
 */

namespace duetos::arch
{

// Moved verbatim from traps.cpp (values unchanged by DP-25).
inline constexpr u64 kTightDescentBytes = 3u * 0x1290u; // up to ~3 frame-sizes below
inline constexpr u64 kMaxTightRecursion = 8;            // 8 tight descents in a row = runaway

struct TightDescentState
{
    u64 last_frame; // previous TrapFrame address seen on this CPU, 0 = none / forgotten
    u64 run;        // consecutive tight descents ending at last_frame
};

/// Observe one trap frame on the CPU that owns `state`. Returns the
/// current run length: a frame strictly below the previous one by less
/// than `window_bytes` extends the run; any other shape (equal, higher,
/// a different stack far away, the first trap after a forget) resets it.
inline u64 TightDescentObserve(TightDescentState& state, u64 frame, u64 window_bytes)
{
    if (state.last_frame != 0 && frame < state.last_frame && (state.last_frame - frame) < window_bytes)
    {
        ++state.run;
    }
    else
    {
        state.run = 0;
    }
    state.last_frame = frame;
    return state.run;
}

/// Called when TrapDispatch returns normally on the CPU owning `state`.
/// A trap that returned was not part of a fault loop, so the next trap
/// on this CPU seeds a fresh run. A genuine fault loop or nested-IRQ
/// storm never returns before the next trap nests, so it is still
/// counted (DP-25: sequential IRQs on one deepening task stack must not
/// build a run).
inline void TightDescentForget(TightDescentState& state)
{
    state.last_frame = 0;
    state.run = 0;
}

} // namespace duetos::arch
