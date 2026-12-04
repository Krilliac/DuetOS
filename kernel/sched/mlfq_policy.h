#pragma once

#include "util/types.h"

/*
 * DuetOS — MLFQ behavioral aging and decay policy (T8-01-followon).
 *
 * Pure, freestanding policy header with zero kernel runtime dependencies
 * beyond `util/types.h`. Included directly by both `kernel/sched/sched.cpp`
 * and host unit tests (`tests/host/test_mlfq_aging.cpp`).
 *
 * Design overview:
 *   - Normal-class tasks run across 4 priority bands [0..3], where band 0 is
 *     highest priority and band 3 (`kBandLow`) is the floor.
 *   - `base_band` is derived from the owning Process's `win32_priority_class`
 *     (or `kBandNormal` for kernel-only tasks). Behavioral promotion may NEVER
 *     raise `effective_band` above `base_band` (numerically `< base_band`),
 *     preserving the Win32 priority-class hierarchy.
 *   - CPU-bound decay (demotion): each timer tick a Normal task runs without
 *     voluntarily blocking or sleeping increments `ticks_in_band`. Once it
 *     reaches `kBandDemoteTicks[effective_band]`, `effective_band` demotes by
 *     1 toward `kBandLow` and `ticks_in_band` resets to 0. Calling
 *     `SchedYield()` is NOT voluntary I/O blocking and does NOT grant boost or
 *     reset `ticks_in_band`.
 *   - Interactive boost: waking after a genuine voluntary block or sleep
 *     (`WaitQueue` / `SchedSleep*`) resets `ticks_in_band` to 0 and restores
 *     `effective_band` back to `base_band`, so a freshly-ready band-2
 *     interactive task always outranks a demoted band-2 -> band-3 CPU hog.
 *   - Starvation aging: a demoted Ready task (`effective_band > base_band`)
 *     that waits on a runqueue for at least `kAgePromoteTicks` without getting
 *     CPU promotes by 1 band toward `base_band` per aging interval, resetting
 *     `enqueued_at_tick` and `ticks_in_band`.
 *   - Runtime `SetPriorityClass`: `SyncBaseBand` detects changes to
 *     `base_band` and immediately snaps `effective_band = new_base` with
 *     `ticks_in_band = 0`; when `base_band` is unchanged it preserves dynamic
 *     behavioral demotion.
 */

namespace duetos::sched::mlfq
{

// Number of Normal-class MLFQ priority bands. Must match `cpu::kSchedBands`.
inline constexpr u8 kBandCount = 4;

// Canonical MLFQ band indices (0 = highest priority, 3 = lowest / floor).
inline constexpr u8 kBandHigh = 0;        // REALTIME / HIGH
inline constexpr u8 kBandAboveNormal = 1; // ABOVE_NORMAL
inline constexpr u8 kBandNormal = 2;      // NORMAL / default / kernel tasks
inline constexpr u8 kBandLow = 3;         // BELOW_NORMAL / IDLE_PRIORITY_CLASS / demotion floor

static_assert(kBandLow + 1 == kBandCount, "MLFQ band indices must span [0, kBandCount)");

// Consecutive running timer ticks (100 Hz) in band `b` without voluntary
// blocking/sleeping before demoting to `b + 1`. 0 at `kBandLow` = floor.
//   band 0 (HIGH):         2 ticks (20 ms)
//   band 1 (ABOVE_NORMAL): 4 ticks (40 ms)
//   band 2 (NORMAL):       6 ticks (60 ms)
//   band 3 (LOW):          0 (floor — no further demotion)
inline constexpr u16 kBandDemoteTicks[kBandCount] = {2, 4, 6, 0};

// Minimum runqueue wait duration (ticks) before starvation aging promotes a
// demoted task (`effective_band > base_band`) by 1 band toward `base_band`.
// 25 ticks = 250 ms at 100 Hz.
inline constexpr u64 kAgePromoteTicks = 25;

// Per-CPU cadence (ticks) for running the bounded runqueue aging sweep.
// 5 ticks = 50 ms at 100 Hz; phase-shifted per CPU to avoid lock convoying.
inline constexpr u64 kAgeSweepIntervalTicks = 5;

// Hard cap on tasks inspected per demotable band (bands 1..3) during a single
// aging sweep under the runqueue lock. Guarantees strictly O(1) IRQ work
// (at most 3 * kAgeSweepMaxPerBand = 18 tasks inspected per sweep) while
// preventing a deep upper band from starving aging checks on lower bands.
inline constexpr u32 kAgeSweepMaxPerBand = 6;

// Maximum saturating counter value for `ticks_in_band`.
inline constexpr u16 kTicksInBandMax = 0xFFFFu;

// Per-task MLFQ behavioral scheduling state (16-byte trivially-copyable POD).
struct MlfqState
{
    u8 base_band;         // [0..kBandLow] from owning Process's win32_priority_class
    u8 effective_band;    // [base_band..kBandLow] dynamic runqueue / preemption band
    u16 ticks_in_band;    // consecutive running ticks in effective_band without blocking
    u32 _pad;             // explicit padding for clean 16-byte layout
    u64 enqueued_at_tick; // monotonic scheduler tick when task entered a runqueue
};

static_assert(sizeof(MlfqState) == 16, "MlfqState must remain a compact 16-byte POD");

/// Clamp an arbitrary band value into `[0, kBandLow]`.
constexpr u8 ClampBand(u8 band)
{
    return (band < kBandCount) ? band : kBandLow;
}

/// Construct clean initial MLFQ state for a newly-created task.
constexpr MlfqState MakeInitialState(u8 base_band, u64 now_tick = 0)
{
    const u8 clamped = ClampBand(base_band);
    return MlfqState{
        .base_band = clamped,
        .effective_band = clamped,
        .ticks_in_band = 0,
        ._pad = 0,
        .enqueued_at_tick = now_tick,
    };
}

/// Reconcile `state` with the process's current `new_base_band` (derived from
/// `win32_priority_class`).
///   - If `new_base_band` differs from `state.base_band`, a runtime priority
///     class change occurred: immediately snap `base_band` and `effective_band`
///     to `new_base_band`, reset `ticks_in_band = 0`, and return `true`.
///   - If unchanged, preserve any behavioral demotion while clamping
///     `effective_band` to `[base_band, kBandLow]`, and return `false`.
constexpr bool SyncBaseBand(MlfqState& state, u8 new_base_band)
{
    const u8 clamped_new = ClampBand(new_base_band);
    if (clamped_new != state.base_band)
    {
        state.base_band = clamped_new;
        state.effective_band = clamped_new;
        state.ticks_in_band = 0;
        return true;
    }
    if (state.effective_band < state.base_band)
    {
        state.effective_band = state.base_band;
    }
    else if (state.effective_band > kBandLow)
    {
        state.effective_band = kBandLow;
    }
    return false;
}

/// Charge one timer tick of on-CPU execution for a Normal-class running task.
/// Saturates `ticks_in_band` at `kTicksInBandMax` so floor-band tasks never
/// wrap. Returns `true` iff the task crossed `kBandDemoteTicks[effective_band]`
/// and was demoted to `effective_band + 1` (caller should request reschedule).
constexpr bool OnTickRunning(MlfqState& state)
{
    state.base_band = ClampBand(state.base_band);
    if (state.effective_band < state.base_band)
    {
        state.effective_band = state.base_band;
    }
    else if (state.effective_band > kBandLow)
    {
        state.effective_band = kBandLow;
    }

    if (state.ticks_in_band < kTicksInBandMax)
    {
        state.ticks_in_band = static_cast<u16>(state.ticks_in_band + 1u);
    }

    const u16 threshold = kBandDemoteTicks[state.effective_band];
    if (threshold != 0 && state.effective_band < kBandLow && state.ticks_in_band >= threshold)
    {
        state.effective_band = static_cast<u8>(state.effective_band + 1u);
        state.ticks_in_band = 0;
        return true;
    }
    return false;
}

/// Voluntary yield hook (`SchedYield`). Yielding without blocking/sleeping is
/// NOT interactive I/O behavior: it preserves both `effective_band` and
/// `ticks_in_band` so a yield-spinning CPU hog still demotes and stays demoted.
/// Enforces band-range invariants only.
constexpr void OnYield(MlfqState& state)
{
    state.base_band = ClampBand(state.base_band);
    if (state.effective_band < state.base_band)
    {
        state.effective_band = state.base_band;
    }
    else if (state.effective_band > kBandLow)
    {
        state.effective_band = kBandLow;
    }
}

/// Interactive boost hook: called when a Normal task wakes after genuinely
/// blocking on a `WaitQueue` or sleeping via `SchedSleepTicks` /
/// `SchedSleepUntil`. Resets `ticks_in_band = 0` and restores `effective_band`
/// to `base_band` (strictly bounded by `>= base_band` so a lower priority class
/// can never surpass its own class ceiling). Returns `true` iff `effective_band`
/// was actually promoted (numerically decreased).
constexpr bool OnVoluntaryBlockWake(MlfqState& state)
{
    state.base_band = ClampBand(state.base_band);
    state.ticks_in_band = 0;
    const u8 clamped_eff = ClampBand(state.effective_band);
    const bool promoted = (clamped_eff > state.base_band);
    state.effective_band = state.base_band;
    return promoted;
}

/// Stamp the monotonic tick at which a task enters a runqueue.
constexpr void OnEnqueued(MlfqState& state, u64 now_tick)
{
    state.enqueued_at_tick = now_tick;
}

/// Wrap-safe monotonic elapsed ticks `(now_tick - since_tick)` without
/// unsigned wraparound underflow (safe under `-fsanitize=integer`).
/// Values more than half the 64-bit tick space ahead of `now_tick` are treated
/// as non-elapsed (0), matching `TickReached`'s signed modular horizon.
constexpr u64 ElapsedTicks(u64 now_tick, u64 since_tick)
{
    constexpr u64 kHalfRange = (~u64{0}) >> 1;
    if (now_tick >= since_tick)
    {
        const u64 diff = now_tick - since_tick;
        return (diff <= kHalfRange) ? diff : 0u;
    }
    // Since `now_tick < since_tick`, `since_tick >= 1`, so `(~u64{0} - since_tick) + 1u`
    // is in `[1, UINT64_MAX]` and adding `now_tick <= since_tick - 1` cannot overflow.
    const u64 wrapped = ((~u64{0} - since_tick) + 1u) + now_tick;
    return (wrapped <= kHalfRange) ? wrapped : 0u;
}

/// True iff `state` represents a demoted task (`effective_band > base_band`)
/// that has waited on a runqueue for at least `kAgePromoteTicks`.
constexpr bool ShouldAgePromote(const MlfqState& state, u64 now_tick)
{
    const u8 base = ClampBand(state.base_band);
    const u8 eff = ClampBand(state.effective_band);
    if (eff <= base)
    {
        return false;
    }
    return ElapsedTicks(now_tick, state.enqueued_at_tick) >= kAgePromoteTicks;
}

/// Attempt one starvation-aging promotion step on a Ready task.
/// If `ShouldAgePromote(state, now_tick)` holds, promotes `effective_band` by
/// 1 step toward `base_band` (never above `base_band`), resets `ticks_in_band`
/// to 0, refreshes `enqueued_at_tick = now_tick`, and returns `true`.
constexpr bool TryAgePromote(MlfqState& state, u64 now_tick)
{
    state.base_band = ClampBand(state.base_band);
    if (state.effective_band < state.base_band)
    {
        state.effective_band = state.base_band;
    }
    else if (state.effective_band > kBandLow)
    {
        state.effective_band = kBandLow;
    }

    if (!ShouldAgePromote(state, now_tick))
    {
        return false;
    }
    state.effective_band = static_cast<u8>(state.effective_band - 1u);
    state.ticks_in_band = 0;
    state.enqueued_at_tick = now_tick;
    return true;
}

/// Phase-shifted per-CPU gate deciding whether `cpu_id` should run its bounded
/// aging sweep on `now_tick`. Overflow-safe near `UINT64_MAX`.
constexpr bool ShouldRunAgeSweep(u64 now_tick, u32 cpu_id)
{
    const u64 tick_mod = now_tick % kAgeSweepIntervalTicks;
    const u64 cpu_mod = static_cast<u64>(cpu_id) % kAgeSweepIntervalTicks;
    return ((tick_mod + cpu_mod) % kAgeSweepIntervalTicks) == 0;
}

/// True iff a task in `candidate_band` strictly outranks a task in
/// `running_band` (lower numeric band index = higher priority).
constexpr bool Outranks(u8 candidate_band, u8 running_band)
{
    return ClampBand(candidate_band) < ClampBand(running_band);
}

} // namespace duetos::sched::mlfq
