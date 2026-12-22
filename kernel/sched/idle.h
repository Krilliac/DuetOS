#pragma once

#include "sched/idle_policy.h"
#include "util/types.h"

/*
 * DuetOS -- the per-CPU idle wait.
 *
 * `IdleMain` (sched.cpp) calls IdleEnter() in a loop. On bare metal whose
 * MWAIT can end on a masked interrupt, an idle CPU waits with IF=0 on its own
 * wake line: SmpSendReschedIpi stores to that line instead of sending an
 * interrupt, and the hint (C1 / C1E / C6) follows the recent idle lengths.
 * Everywhere else -- every hypervisor, `idle=c1`, older parts -- it is the
 * plain `sti; mwait hint 0` or `sti; hlt` wait.
 *
 * Threading: a CPU's record is written by its own idle task, except the wake
 * line, which any CPU may store to through IdleWakeByStore().
 */

namespace duetos::sched
{

/// Boot switch. `idle=c1` keeps the plain wait (hint 0, interrupt wakes) on
/// every CPU. Call before SchedStartIdle.
void IdleForceC1();

/// Decide this CPU's idle policy. Called by its idle task before the loop.
void IdleInitThisCpu();

/// Wait once for work or an interrupt. Called by the idle task with nothing
/// held. Returns with interrupts enabled, possibly after other tasks ran.
void IdleEnter();

/// Try to wake `cpu_id` by storing to its wake line. True when the CPU was
/// waiting there, so the caller sends no interrupt. Any context.
bool IdleWakeByStore(u32 cpu_id);

struct IdleCpuStats
{
    bool mwait;
    bool store_wake;
    IdleState deepest;
    u32 avg_idle_us;
    u64 entries[kIdleStateCount];
    u64 store_wakes; // wakes that arrived by store, no interrupt
};

/// Snapshot one CPU's idle record. False for a CPU that never went idle.
bool IdleStatsRead(u32 cpu_id, IdleCpuStats* out);

/// Whether `idle=c1` was given.
bool IdleC1Forced();

/// 10,000 wake-ups back and forth between two pinned tasks on two CPUs, with
/// the wake line in use (polled under a hypervisor, MWAIT otherwise). Checks
/// that every round finished, that stores really replaced interrupts, and
/// that every stored wake was consumed by its CPU and, with MWAIT, ended the
/// wait at once (`late`). There every other 50 rounds poll too: late wakes
/// among those are the machine's noise. In a guest every fifth block of 50
/// rounds waits before it answers, so that the other CPU is really idle.
/// One `[idle-wake-selftest]` line. SKIPs with one CPU.
void IdleWakeSelfTest();

} // namespace duetos::sched
