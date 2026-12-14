#pragma once

#include "util/types.h"

/*
 * DuetOS -- runtime clocksource watchdog: the verdict logic.
 *
 * WHAT
 *   TimekeeperInit proves the HPET counts once, at boot (the bounded TSC
 *   calibration window). An HPET that stops later -- firmware / SMM bug,
 *   a hypervisor that stops emulating it, a counter that resets -- would
 *   freeze MonotonicNs() and with it every deadline in the kernel. The
 *   timekeeper samples the active clocksource once a second from the
 *   scheduler tick (time/cyclic.h, Lock level) and asks this function
 *   whether it still keeps time, measured against two references that do
 *   not depend on it:
 *     - the scheduler tick count (LAPIC timer, its rate fixed at boot);
 *     - the TSC, when its rate is known.
 *   The reference elapsed time is the SMALLER of the two, so a reference
 *   that runs fast (non-invariant TSC at turbo) or a burst of ticks can
 *   never make a healthy clock look slow; ticks lost to a long IRQ-off
 *   section only shrink it.
 *
 * VERDICT
 *   Stalled   the clock advanced less than 1/kClockWatchdogStallRatio of
 *             the reference over kClockWatchdogBadSamples consecutive
 *             windows of at least kClockWatchdogMinWindowNs each;
 *   Backwards the clock went backwards (immediately fatal: a monotonic
 *             source must never do that).
 *   Windows shorter than kClockWatchdogMinWindowNs are not judged (the
 *   baseline is kept, so they add up).
 *
 * Header-only, freestanding, no state of its own (tests/host pins it).
 * Context: any; the caller serialises calls on one ClockWatchdog (the
 * cyclic dispatcher never runs one cyclic id concurrently).
 */

namespace duetos::time
{

inline constexpr u64 kClockWatchdogMinWindowNs = 250'000'000ULL; // 0.25 s of reference time
inline constexpr u64 kClockWatchdogStallRatio = 16;
inline constexpr u32 kClockWatchdogBadSamples = 2;

enum class ClockWatchdogVerdict : u8
{
    Priming = 0, // first sample, or the window is still too short to judge
    Ok,
    Suspect,  // one slow window; Stalled if the next one is slow too
    Stalled,  // demote the clocksource
    Backwards // demote the clocksource
};

struct ClockWatchdog
{
    u64 last_clock_ns; // highest clock value seen (readers may have seen it)
    u64 last_tsc;
    u64 last_ticks;
    u32 bad_samples;
    bool primed;
};

/// `cycles` of a TSC running at `hz` in ns (divmod: no u64 overflow).
constexpr u64 ClockWatchdogCyclesToNs(u64 cycles, u64 hz)
{
    constexpr u64 kNsPerSec = 1'000'000'000ULL;
    return (cycles / hz) * kNsPerSec + ((cycles % hz) * kNsPerSec) / hz;
}

/// Feed one sample: the watched clock (`clock_ns`), the TSC (`tsc`, its
/// rate `tsc_hz`, 0 = unknown: ticks only) and the scheduler tick count
/// (`ticks`, `tick_ns` per tick).
constexpr ClockWatchdogVerdict ClockWatchdogSample(ClockWatchdog& w, u64 clock_ns, u64 tsc, u64 tsc_hz, u64 ticks,
                                                   u64 tick_ns)
{
    if (!w.primed)
    {
        w.last_clock_ns = clock_ns;
        w.last_tsc = tsc;
        w.last_ticks = ticks;
        w.bad_samples = 0;
        w.primed = true;
        return ClockWatchdogVerdict::Priming;
    }
    if (clock_ns < w.last_clock_ns)
    {
        return ClockWatchdogVerdict::Backwards;
    }
    // Ticks never run backwards; a TSC that did (unsynchronised sockets)
    // simply contributes nothing.
    u64 ref_ns = (ticks - w.last_ticks) * tick_ns;
    if (tsc_hz != 0)
    {
        const u64 tsc_ns = (tsc >= w.last_tsc) ? ClockWatchdogCyclesToNs(tsc - w.last_tsc, tsc_hz) : 0;
        ref_ns = (tsc_ns < ref_ns) ? tsc_ns : ref_ns;
    }
    if (ref_ns < kClockWatchdogMinWindowNs)
    {
        return ClockWatchdogVerdict::Priming;
    }
    const u64 clock_delta = clock_ns - w.last_clock_ns;
    w.last_clock_ns = clock_ns;
    w.last_tsc = tsc;
    w.last_ticks = ticks;
    // clock_delta * ratio < ref_ns, without overflowing the product.
    const bool slow = clock_delta < ref_ns / kClockWatchdogStallRatio;
    if (!slow)
    {
        w.bad_samples = 0;
        return ClockWatchdogVerdict::Ok;
    }
    ++w.bad_samples;
    return (w.bad_samples >= kClockWatchdogBadSamples) ? ClockWatchdogVerdict::Stalled : ClockWatchdogVerdict::Suspect;
}

} // namespace duetos::time
