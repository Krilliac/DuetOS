#pragma once

#include "util/types.h"

/*
 * DuetOS -- deadline arithmetic for the desktop's periodic work.
 *
 * The win-timer and ui-ticker threads sleep a varying number of scheduler
 * ticks between passes, and a pass can be late by as long as a compose takes.
 * Nothing they drive may therefore count passes: every period is an absolute
 * due tick, compared with the current tick and advanced by whole periods.
 *
 * Pure integer math on 100 Hz ticks; host-tested (test_win_timer_cadence,
 * test_ui_cadence). No state, any context.
 */

namespace duetos::drivers::video
{

inline constexpr u64 kUiTicksPerSecond = 100;
inline constexpr u64 kUiMsPerTick = 10;

/// "Nothing scheduled" for a due tick.
inline constexpr u64 kUiNoDeadline = ~static_cast<u64>(0);

/// Advance `due` past `now` by whole periods. The result keeps the phase of
/// the original deadline (no drift from late passes) and is always in the
/// future (missed periods collapse into the one the caller is serving).
constexpr u64 UiNextDeadline(u64 now, u64 due, u64 period)
{
    if (period == 0)
    {
        period = 1;
    }
    if (now < due)
    {
        return due;
    }
    const u64 missed = (now - due) / period;
    return due + (missed + 1) * period;
}

constexpr u64 UiEarlier(u64 a, u64 b)
{
    return (a < b) ? a : b;
}

/// Ticks to sleep until `due`, at least 1 (the caller must let other lock
/// holders run) and at most `cap`.
constexpr u64 UiSleepTicks(u64 now, u64 due, u64 cap)
{
    if (due <= now + 1)
    {
        return 1;
    }
    const u64 wait = due - now;
    return (wait < cap) ? wait : cap;
}

/// Steps of a one-step-per-tick animation to run at `now`, when the last step
/// ran at `last`. An animation that was idle (`last` is stale) starts with one
/// step; a late pass catches up, bounded by `cap`.
constexpr u32 UiAnimSteps(bool was_running, u64 now, u64 last, u32 cap)
{
    if (!was_running || now < last)
    {
        return 1;
    }
    const u64 steps = now - last;
    return (steps < cap) ? static_cast<u32>(steps) : cap;
}

static_assert(UiNextDeadline(99, 100, 50) == 100);
static_assert(UiNextDeadline(100, 100, 50) == 150);
static_assert(UiNextDeadline(149, 100, 50) == 150);
static_assert(UiNextDeadline(1000, 100, 50) == 1050);
static_assert(UiSleepTicks(10, kUiNoDeadline, 100) == 100);
static_assert(UiSleepTicks(10, 5, 100) == 1);

} // namespace duetos::drivers::video
