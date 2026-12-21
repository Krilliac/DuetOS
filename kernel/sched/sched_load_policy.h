#pragma once

#include "util/types.h"

/*
 * DuetOS - scheduler load decisions, as pure functions.
 *
 * When a CPU runs its balance pass. No kernel state, no locks, no libc:
 * sched.cpp feeds these from per-CPU data and tests/host/test_sched_load_policy.cpp
 * drives them with tables.
 */

namespace duetos::sched::load
{

/// Number of the balance period that tick `now` falls in on CPU `cpu_id`. The
/// CPU id shifts the period so CPUs do not all pick the same heavy peer on the
/// same tick.
///
/// A CPU compares this with the period of its last pass instead of testing
/// `(now + cpu_id) % period == 0`. Only the boot CPU advances the tick count;
/// the other CPUs sample it from their own timers, so one of them can read the
/// same value twice or miss a value, and a test for one exact tick would then
/// run twice or not at all.
constexpr u64 BalancePeriodIndex(u64 now, u32 cpu_id, u64 period)
{
    return (period == 0) ? 0 : (now + cpu_id) / period;
}

/// True when the CPU owes a balance pass: its period moved on, or one was
/// asked for out of turn.
constexpr bool BalanceDue(u64 period_index, u64 last_period_index, bool forced)
{
    return forced || period_index != last_period_index;
}

} // namespace duetos::sched::load
