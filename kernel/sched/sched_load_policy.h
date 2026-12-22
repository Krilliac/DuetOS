#pragma once

#include "util/types.h"

/*
 * DuetOS - scheduler load decisions, as pure functions.
 *
 * When a CPU runs its balance pass, which idle CPU a woken task goes to, whether
 * a yielding task stays where it is, and whether a timer tick has to enter the
 * scheduler. No kernel state, no locks, no libc:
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

inline constexpr u32 kNoIdleCpu = ~0u;

/// What wake placement knows. Bit N of a mask is CPU N.
struct WakePlacement
{
    u32 prev_cpu;          // CPU the task last ran on
    u32 idle;              // CPUs running their idle task with nothing queued
    u32 allowed;           // CPUs the task may run on
    u32 cluster;           // CPUs in prev_cpu's cluster
    u32 efficiency;        // E-cores of a hybrid part, 0 elsewhere
    const u32* core_mates; // [32] for each CPU, the other CPUs of its physical core
};

/// First set bit of `mask` above `after`, wrapping round; `mask` is not 0.
/// Starting behind the previous CPU spreads wakes instead of filling CPU 0.
constexpr u32 NextCpuAfter(u32 mask, u32 after)
{
    const u32 above = (after >= 31u) ? 0u : (mask & ~((2u << after) - 1u));
    return static_cast<u32>(__builtin_ctz((above != 0u) ? above : mask));
}

/// Idle CPU to wake a task on, kNoIdleCpu when every allowed CPU is busy.
///
/// Order: the previous CPU (its caches are warm); a CPU whose whole physical
/// core is idle, in the same cluster; any idle CPU in the cluster; then the
/// same two outside it. Within a step a P-core is taken before an E-core.
constexpr u32 PickIdleCpu(const WakePlacement& w)
{
    const u32 idle = w.idle & w.allowed;
    if (idle == 0u)
    {
        return kNoIdleCpu;
    }
    if (w.prev_cpu < 32u && ((idle >> w.prev_cpu) & 1u) != 0u)
    {
        return w.prev_cpu;
    }
    u32 whole_core = 0u;
    for (u32 rest = idle; rest != 0u; rest &= rest - 1u)
    {
        const u32 cpu = static_cast<u32>(__builtin_ctz(rest));
        // A mate the task may not use still tells whether the core is idle.
        if ((w.core_mates[cpu] & ~w.idle) == 0u)
        {
            whole_core |= 1u << cpu;
        }
    }
    const u32 steps[4] = {whole_core & w.cluster, idle & w.cluster, whole_core, idle};
    for (const u32 step : steps)
    {
        if (step != 0u)
        {
            const u32 performance = step & ~w.efficiency;
            return NextCpuAfter((performance != 0u) ? performance : step, w.prev_cpu);
        }
    }
    return kNoIdleCpu;
}

/// True when a task that gives up the CPU by yielding is queued on that same CPU
/// again, without a look for an idle one. Its CPU still counts as busy at that
/// point, so the look would send a lone yielding task to another CPU on every
/// yield, where it runs at once: polling loops would spin instead of resting.
/// A CPU parking for S3 keeps nothing, and neither does one the task may no
/// longer use.
constexpr bool YieldStaysOnCpu(bool is_yield, bool cpu_parking, bool cpu_allowed)
{
    return is_yield && !cpu_parking && cpu_allowed;
}

/// Ticks after which a tick enters the scheduler whatever the state says. It
/// bounds the delay if a wake was ever queued without a reschedule request.
inline constexpr u32 kTickSafetyPeriod = 10;

/// What a CPU's timer tick sees when it decides about a scheduler pass.
struct TickView
{
    bool idle;            // the CPU runs its idle task
    bool must_leave;      // the current task may not go on running here
    bool local_work;      // a task is queued on this CPU
    bool peer_work;       // a task is queued on some other CPU
    u32 ticks_since_pass; // ticks since this CPU last entered the scheduler
};

/// True when a scheduler pass could change what the CPU runs. Queued local work
/// always counts, so tasks sharing a CPU still take turns every tick. Queued
/// work elsewhere counts for an idle CPU only: that one may steal it.
constexpr bool TickWantsPass(const TickView& v)
{
    return v.must_leave || v.local_work || (v.idle && v.peer_work) || v.ticks_since_pass >= kTickSafetyPeriod;
}

/// True when a task seen on a CPU tick after tick is there because nothing else
/// wants the CPU: the scheduler ran since the last tick and left nothing queued.
/// The soft-lockup detector starts counting again then. A task that keeps the
/// scheduler out, or keeps the CPU while others wait, never gets this answer.
constexpr bool RunsAloneByChoice(bool pass_since_last_tick, bool local_work)
{
    return pass_since_last_tick && !local_work;
}

} // namespace duetos::sched::load
