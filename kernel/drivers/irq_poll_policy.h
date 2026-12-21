#pragma once

#include "util/types.h"

/*
 * DuetOS - sleep policy for driver tasks that drain a ring on interrupt.
 *
 * Such a task drains its ring, then sleeps until the device interrupts. It
 * must also survive a lost interrupt, so the sleep has a safety timeout. This
 * policy picks that timeout: long while interrupts are proven to arrive, one
 * tick once one was missed (or none was ever bound), long again after the
 * device has shown kRestorePasses times in a row that it does interrupt.
 *
 * A miss is work found after the safety timeout with no interrupt counted
 * between the start of the sleep and the end of the drain. Reading the count
 * again AFTER the drain is what keeps an interrupt that is merely late (the
 * event landed just as the timeout fired) from counting as a miss.
 *
 * Pure and host-tested (tests/host/test_irq_poll_policy.cpp). Owned by the one
 * draining task; never touched from interrupt context.
 */

namespace duetos::drivers::irq_poll
{

inline constexpr u32 kSafetyTicks = 100;  // 1 s at the 100 Hz tick
inline constexpr u32 kFallbackTicks = 1;  // today's polling cadence
inline constexpr u32 kRestorePasses = 16; // working interrupts needed to trust the line again

struct Policy
{
    bool irq_bound;
    bool degraded;
    u32 proven;   // consecutive passes whose work was announced by an interrupt
    u64 missed;   // lost interrupts, lifetime
    u64 restored; // times the device earned the long timeout back
};

inline Policy MakePolicy(bool irq_bound)
{
    Policy p{};
    p.irq_bound = irq_bound;
    return p;
}

inline u32 WaitTicks(const Policy& p)
{
    return (p.irq_bound && !p.degraded) ? kSafetyTicks : kFallbackTicks;
}

/// Account one drain pass. `work` = the pass found something; `timed_out` =
/// the sleep before it ended by timeout; `irq_seen` = the interrupt count
/// moved between the start of that sleep and the end of the pass. Returns
/// true when this pass changed the timeout, so the caller can log it once.
inline bool NotePass(Policy& p, bool work, bool timed_out, bool irq_seen)
{
    if (!p.irq_bound || !work)
        return false;
    if (irq_seen)
    {
        if (!p.degraded || ++p.proven < kRestorePasses)
            return false;
        p.degraded = false;
        p.proven = 0;
        ++p.restored;
        return true;
    }
    if (!timed_out)
        return false;
    ++p.missed;
    p.proven = 0;
    if (p.degraded)
        return false;
    p.degraded = true;
    return true;
}

} // namespace duetos::drivers::irq_poll
