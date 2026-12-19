#pragma once

#include "util/types.h"

/*
 * DuetOS — high-level time API, v0 (plan A2).
 *
 * Wraps the currently-selected `Clocksource` so consumers get a
 * one-line monotonic read instead of repeating the
 * `arch::HpetReadCounter() * HpetPeriodFemtoseconds() / 1e6`
 * incantation inline.
 *
 * v0 surface:
 *
 *   `time::TimekeeperInit()`
 *       Registers HPET as a clocksource (rating 250, monotonic).
 *       Calls `ClocksourceRefreshCurrent`. Must be called after
 *       `arch::HpetInit`.
 *
 *   `time::MonotonicNs()`
 *       Nanoseconds since boot from the active clocksource.
 *       Returns 0 if no monotonic clocksource is registered (the
 *       caller should treat this as "time is not yet available").
 *
 * Out of scope for v0:
 *   - CLOCK_REALTIME / CLOCK_BOOTTIME (wall-clock conversion stays
 *     in time_syscall.cpp until a follow-up migrates it).
 *   - Hot-swap from one clocksource to another at runtime
 *     (`RefreshCurrent` is callable but the typical use is
 *     "register all providers at boot, pick once").
 *   - Per-CPU time-stamp counters (TSC) — calibration story is
 *     its own slice.
 */

namespace duetos::time
{

/// Register HPET as a clocksource provider and select the best
/// available source. Safe to call before HPET is up — it logs a
/// warning and returns; a later call after HPET init can succeed.
void TimekeeperInit();

/// Nanoseconds since boot from the currently-active monotonic
/// clocksource. Returns 0 if `TimekeeperInit` has not yet
/// successfully selected a source. Cheap (one indirect call to
/// the source's `read_ns`).
u64 MonotonicNs();

/// Resolution (in ns) of the currently-active clocksource, for
/// callers that want to gauge cost of a delay loop. Returns 0 if
/// no source is active.
u64 ResolutionNs();

/// Boot-time elapsed in nanoseconds. v0: alias for `MonotonicNs`,
/// so it does NOT count time spent in S3 (see TimekeeperResume).
/// Kept as a separate accessor so callers that mean "boot time"
/// don't have to be rewritten when a real CLOCK_BOOTTIME lands.
u64 BoottimeNs();

/// S3 resume: the HPET counter and the TSC restarted near zero, so
/// rebase the HPET and TSC clocksources to continue just above every
/// value MonotonicNs() handed out before the sleep (the high-water
/// bound), and re-prime the runtime HPET watchdog. Time asleep is not
/// counted (CLOCK_MONOTONIC semantics). Called by arch::HpetResume from
/// ResumePlatform: BSP, IRQs off, APs parked, before any reader runs.
/// Idempotent apart from a forward step of at most one high-water step.
void TimekeeperResume();

// Feature-test macro for host tests that also build against the earlier
// timekeeper without an S3 rebase (their RED run).
#define DUETOS_TIMEKEEPER_S3_RESUME 1

/// Wall-clock time in Windows FILETIME units — 100-nanosecond
/// ticks since 1601-01-01 00:00:00 UTC. Samples the CMOS RTC and
/// performs the Gregorian-day arithmetic; no clocksource needed
/// (the RTC is its own time source independent of HPET/TSC).
/// Cheap (~hundreds of cycles for the CMOS reads + the arithmetic).
/// Returns 0 only on impossible RTC values; in practice always
/// returns a usable value.
u64 RealtimeFiletime();

/// Wall clock in Unix seconds for TRUST decisions (certificate validity,
/// revocation freshness): the RTC, never earlier than
/// time/realtime_floor.h kRealtimeFloorUnix (a rolled-back or unreadable
/// RTC reads as the floor). Not for display, cookies or file times.
u64 RealtimeUnixFloored();

/// Broken-down wall-clock time. Mirrors the Win32 SYSTEMTIME ABI
/// shape (16 bytes, 8 packed u16s) but lives here so non-Win32
/// callers don't have to reach into `subsystems/win32/`. Field
/// order is fixed by the ABI; `day_of_week` is 0=Sun..6=Sat.
struct BrokenDownTime
{
    u16 year;
    u16 month;
    u16 day_of_week;
    u16 day;
    u16 hour;
    u16 minute;
    u16 second;
    u16 milliseconds;
};

/// Sample the CMOS RTC and fill `out` with the broken-down wall
/// clock. day_of_week is computed via Zeller's congruence. v0
/// always reports milliseconds=0 — sub-second precision lives in
/// `MonotonicNs`, the broken-down view is for human-facing
/// timestamps. `out` MUST be non-null.
void RealtimeBrokenDown(BrokenDownTime* out);

/// Read the CPU's time-stamp counter — single `rdtsc` instruction.
/// Returns the unmodified 64-bit TSC value at call time. Cheap (~20
/// cycles) and meaningful as a relative cycle counter even on CPUs
/// without invariant TSC; absolute conversions to ns require the
/// boot-time HPET calibration to have completed (see `TscToNanos`).
/// Used by the bench harness to bracket microbenchmark loops.
u64 ReadTsc();

/// Convert a TSC cycle delta to nanoseconds using the boot-time
/// calibration. Returns 0 if the TSC was never registered as a
/// clocksource (e.g. invariant-TSC bit absent, or HPET unavailable
/// at boot so calibration never ran). Uses divmod to keep the
/// `cycles * 1e9` intermediate from overflowing u64 — safe across
/// any cycle delta a microbenchmark could plausibly accumulate.
u64 TscToNanos(u64 cycles);

/// True iff the calibration window picked a non-zero TSC frequency.
/// Used by the bench harness to print a one-line warning header
/// when ns conversion is impossible (it falls back to cycles-only
/// reporting). Cheap (one global load).
bool TscCalibrated();

/// Bounded busy-wait deadline for code that may run before or without a
/// clocksource (early boot, no HPET + no usable TSC rate, a clock that
/// froze). `while (MonotonicNs() < deadline)` spins forever when
/// MonotonicNs() is stuck at 0; a SpinDeadline always ends:
///   - with a live clocksource: at the MonotonicNs() deadline, or after a
///     TSC backstop of kSpinBackstopFactor x the requested time;
///   - without one: after the requested time in TSC cycles at the known TSC
///     rate, or at kSpinAssumedMaxTscHz when no rate is known (so the wait
///     is never SHORTER than requested on any CPU up to that rate).
/// The TSC is a baseline feature (CpuMinimumFeatureGate), so the bound
/// holds on every supported CPU. Context: any; no locks, no allocation.
struct SpinDeadline
{
    u64 clock_deadline_ns; // MonotonicNs() deadline when use_clock
    u64 tsc_start;
    u64 tsc_budget; // cycles after tsc_start at which the wait ends regardless
    bool use_clock;
};

inline constexpr u64 kSpinAssumedMaxTscHz = 10'000'000'000ULL;
inline constexpr u64 kSpinBackstopFactor = 4;

/// TSC cycles a SpinDeadline of `ns` may take. `known_tsc_hz` 0 = unknown.
/// Saturates instead of overflowing.
constexpr u64 SpinDeadlineBudgetCycles(u64 ns, u64 known_tsc_hz, bool clock_live)
{
    constexpr u64 kNsPerSec = 1'000'000'000ULL;
    constexpr u64 kMax = ~u64{0};
    const u64 hz = (known_tsc_hz != 0) ? known_tsc_hz : kSpinAssumedMaxTscHz;
    const u64 whole = ns / kNsPerSec;
    const u64 frac = ns % kNsPerSec;
    if (whole != 0 && hz > kMax / whole)
        return kMax;
    u64 cycles = whole * hz;
    // frac < 1e9 and hz <= ~1.8e10 keep frac * (hz / 1e9 + 1) well inside u64.
    const u64 frac_cycles = (frac / 1000ULL) * (hz / 1'000'000ULL) + ((frac % 1000ULL) * hz) / kNsPerSec;
    cycles = (cycles > kMax - frac_cycles) ? kMax : cycles + frac_cycles;
    if (clock_live)
        cycles = (cycles > kMax / kSpinBackstopFactor) ? kMax : cycles * kSpinBackstopFactor;
    return cycles;
}

/// Arm a deadline `ns` from now (see SpinDeadline).
SpinDeadline SpinDeadlineAfterNs(u64 ns);

/// True once the deadline passed (clock or TSC budget, whichever first).
bool SpinDeadlineExpired(const SpinDeadline& deadline);

/// Busy-wait at least ~`ns` (bounded as SpinDeadline). Spins with `pause`.
void SpinDelayNs(u64 ns);

/// Start the runtime clocksource watchdog: a Lock-level cyclic (time/
/// cyclic.h) that samples the active HPET once a second against the TSC
/// and the scheduler tick (time/clock_watchdog.h) and, if it stalls or runs
/// backwards, demotes it -- the TSC (boot-calibrated rate) or the tick
/// clocksource takes over without MonotonicNs() stepping back -- with a
/// KLOG_WARN and probe kTscCalibrationFailed (reference 3). Called once by
/// CyclicInstall. Idle while another source (invariant TSC) keeps time.
void TimekeeperWatchdogInstall();

// Feature-test macro for host tests that build against both this API and
// the earlier boot-only HPET check.
#define DUETOS_TIMEKEEPER_WATCHDOG 1

/// Boot-time self-test. Verifies that after `TimekeeperInit`:
///   - `MonotonicNs()` returns a non-zero, strictly-increasing
///     value across two reads (with a tiny busy-wait in between).
///   - `ResolutionNs()` returns the source's reported resolution.
/// Panics on mismatch. No-op if `TimekeeperInit` could not pick
/// a clocksource (e.g. no HPET on the platform).
void TimekeeperSelfTest();

} // namespace duetos::time
