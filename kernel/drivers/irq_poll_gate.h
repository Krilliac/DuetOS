#pragma once

#include "drivers/irq_poll_policy.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "util/types.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

/*
 * DuetOS - interrupt-to-task gate for ring-draining driver tasks.
 *
 * Closes the lost-wake window between "ring is empty" and "task is blocked":
 * the waker bumps `seq` before it wakes, the task samples `seq` before it
 * drains, and the scheduler re-reads it under its own lock before it blocks.
 *
 * Use, in the task:
 *     GateOpen(gate, irq_bound);             // before the interrupt can fire
 *     for (;;) {
 *         GateBeginPass(gate);
 *         const bool work = Drain();
 *         GateSleep(gate, work, "drivers/x"); // blocks or returns at once
 *     }
 *
 * Context: the two signal calls from interrupt or task context (they take only
 * the scheduler lock). Everything else belongs to the one draining task. The gate
 * must outlive both; it owns nothing.
 */

namespace duetos::drivers::irq_poll
{

struct Gate
{
    u64 seq;  // atomic; bumped by every signal
    u64 irqs; // atomic; bumped by the device's interrupt handler only
    sched::WaitQueue wait;
    // Draining task only:
    u64 observed_seq;  // seq sampled before the current drain
    u64 observed_irqs; // irqs sampled with it
    u64 slept_irqs;    // observed_irqs of the pass before the last sleep
    bool timed_out;    // the last sleep ended by timeout
    Policy policy;
};

// Acquire load / release increment. The cl.exe arm serves the hosted tests that
// include driver headers; x86 loads and locked increments order strongly enough.
inline u64 LoadCount(const u64& count)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return static_cast<u64>(__iso_volatile_load64(reinterpret_cast<const volatile __int64*>(&count)));
#else
    return __atomic_load_n(&count, __ATOMIC_ACQUIRE);
#endif
}

inline void BumpCount(u64& count)
{
#if defined(_MSC_VER) && !defined(__clang__)
    (void)_InterlockedIncrement64(reinterpret_cast<volatile __int64*>(&count));
#else
    (void)__atomic_add_fetch(&count, 1ULL, __ATOMIC_RELEASE);
#endif
}

/// Call before looking at the ring.
inline void GateBeginPass(Gate& g)
{
    g.observed_seq = LoadCount(g.seq);
    g.observed_irqs = LoadCount(g.irqs);
}

/// Reset the task-owned half. The signal counts and the queue are left alone:
/// a waker may be running.
inline void GateOpen(Gate& g, bool irq_bound)
{
    g.policy = MakePolicy(irq_bound);
    GateBeginPass(g);
    g.slept_irqs = g.observed_irqs;
    g.timed_out = false;
}

/// Ask the task to look again (more work, or a stop request).
inline void GateSignal(Gate& g)
{
    BumpCount(g.seq);
    (void)sched::WaitQueueWakeAll(&g.wait);
}

/// Same, from the device's interrupt handler.
inline void GateSignalIrq(Gate& g)
{
    BumpCount(g.irqs);
    GateSignal(g);
}

/// Account the pass, then block until the next signal, the policy's timeout or
/// `max_ticks`. Returns at once when a signal arrived since GateBeginPass.
inline void GateSleep(Gate& g, bool work, const char* subsystem, u32 max_ticks = kSafetyTicks)
{
    const bool irq_seen = LoadCount(g.irqs) != g.slept_irqs;
    if (NotePass(g.policy, work, g.timed_out, irq_seen))
    {
        if (g.policy.degraded)
            KLOG_WARN_V(subsystem, "interrupt lost - polling every tick; missed", g.policy.missed);
        else
            KLOG_INFO_V(subsystem, "interrupts work again - polling stopped; restored", g.policy.restored);
    }
    g.slept_irqs = g.observed_irqs;
    const u32 policy_ticks = WaitTicks(g.policy);
    const u32 ticks = (max_ticks < policy_ticks) ? max_ticks : policy_ticks;
    const sched::WaitQueueBlockResult r =
        sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g.wait, &g.seq, g.observed_seq, ticks);
    g.timed_out = r == sched::WaitQueueBlockResult::TimedOut;
    // Driver tasks are not killable; if one ever is, do not spin on the refusal.
    if (r == sched::WaitQueueBlockResult::Cancelled)
        sched::SchedSleepTicks(kFallbackTicks);
}

} // namespace duetos::drivers::irq_poll
