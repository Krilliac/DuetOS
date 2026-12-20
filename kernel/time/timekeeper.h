#pragma once

#include "util/types.h"

/*
 * DuetOS — high-level time API.
 *
 * Wraps the currently-selected `Clocksource` so consumers get a
 * one-line monotonic read instead of repeating the
 * `arch::HpetReadCounter() * HpetPeriodFemtoseconds() / 1e6`
 * incantation inline.
 *
 * Surface:
 *
 *   `time::TimekeeperInit()`
 *       Registers the HPET clocksource (rating 250) and, when the CPU has
 *       an invariant TSC or there is no HPET, the TSC clocksource
 *       (rating 300) with a rate from HPET calibration, CPUID 0x15/0x16,
 *       the hypervisor leaf or the ACPI PM timer. Calls
 *       `ClocksourceRefreshCurrent`. Must be called after `arch::HpetInit`.
 *
 *   `time::MonotonicNs()`
 *       Nanoseconds since boot from the active clocksource.
 *       Returns 0 if no monotonic clocksource is registered (the
 *       caller should treat this as "time is not yet available").
 *
 *   `time::TimekeeperWatchdogInstall()` / `time::TimekeeperResume()`
 *       The runtime HPET watchdog (demotes a dead HPET to the scheduler
 *       tick clocksource) and the S3 rebase of the HPET and TSC sources.
 *
 *   `time::RealtimeFiletime()` and friends (time/realtime.cpp)
 *       Wall clock from the CMOS RTC.
 *
 * Out of scope:
 *   - Hot-swap from one clocksource to another at runtime other than the
 *     watchdog's one-way HPET demotion.
 *   - Per-CPU time-stamp counter offsets: the TSC clocksource assumes a
 *     cross-CPU synchronized counter (invariant TSC, or the only source
 *     left).
 */

namespace duetos::time
{

/// Register HPET as a clocksource provider and select the best
/// available source. Safe to call before HPET is up — it logs a
/// warning and returns; a later call after HPET init can succeed.
void TimekeeperInit();

/// Late boot step, called once right after the timer bring-up (before SMP).
/// When TimekeeperInit found no TSC rate (no HPET, no PM timer, no CPUID
/// 0x15/0x16, no hypervisor leaf) and registered no clocksource, registers
/// the TSC clocksource with `freq_hz`, the rate the timer bring-up measured
/// against a hardware reference. `measured` must be true only for a rate
/// from a completed bounded measurement window (arch::TimerCalibSourceIsMeasured);
/// a CPUID-derived or synthetic rate is refused. Returns false (and changes
/// nothing) when a clocksource or TSC rate already exists, `measured` is
/// false or `freq_hz` is outside [100 MHz, 20 GHz]. Returns true when the TSC
/// became the current clocksource. The clock starts at 0 ns: no reader can
/// have seen a non-zero value, so monotonicity holds. BSP, before SMP.
bool TimekeeperAdoptLateTscRate(u64 freq_hz, bool measured);

/// Nanoseconds since boot from the currently-active monotonic
/// clocksource. Returns 0 if `TimekeeperInit` has not yet
/// successfully selected a source. Cheap (one indirect call to
/// the source's `read_ns`).
u64 MonotonicNs();

/// Resolution (in ns) of the currently-active clocksource, for
/// callers that want to gauge cost of a delay loop. Returns 0 if
/// no source is active.
u64 ResolutionNs();

/// CLOCK_BOOTTIME: MonotonicNs() plus every S3 sleep measured on the CMOS RTC
/// (whole-second resolution, see BoottimeOffsetNs). 0 when no clocksource is
/// active. Saturates instead of overflowing. Any context. S0ix needs no
/// credit: the clocksources keep counting through it (unlike Linux s2idle,
/// which freezes timekeeping).
u64 BoottimeNs();

/// Total S3 sleep credited so far, in ns (BoottimeNs() - MonotonicNs()).
/// Acquire load of a value written only by TimekeeperResume. Any context.
u64 BoottimeOffsetNs();

/// Sleep credited by the most recent TimekeeperResume, in ns (0 when the RTC
/// did not advance, or no TimekeeperSuspend sample was armed). For the
/// post-resume log line: TimekeeperResume itself does not log, because it
/// runs before the serial participant re-initialises the UART.
u64 BoottimeLastSleepNs();

/// RTC-measured S3 sleep in ns from two RTC FILETIME samples (100 ns ticks,
/// whole-second grain). 0 when there was no pre-sleep sample (0), or the RTC
/// did not advance (it was set backwards while asleep, or the sleep was
/// under a second); saturates at ~0. Pure.
constexpr u64 BoottimeSleepDeltaNs(u64 ft_before, u64 ft_after)
{
    if (ft_before == 0 || ft_after <= ft_before)
    {
        return 0;
    }
    const u64 d = ft_after - ft_before;
    return d > ~u64{0} / 100 ? ~u64{0} : d * 100;
}

/// S3 resume: the HPET counter and the TSC restarted near zero, so
/// rebase the HPET and TSC clocksources to continue just above every
/// value MonotonicNs() handed out before the sleep (the high-water
/// bound), and re-prime the runtime HPET watchdog. Time asleep is not
/// counted (CLOCK_MONOTONIC semantics). Called by arch::HpetResume from
/// ResumePlatform: BSP, IRQs off, APs parked, before any reader runs.
/// Idempotent apart from a forward step of at most one high-water step.
void TimekeeperResume();

/// S3 entry: sample the CMOS RTC for the CLOCK_BOOTTIME sleep credit that the
/// next TimekeeperResume consumes (once). Called by PowerSuspendToRam on the
/// BSP, APs parked, just before AcpiSuspendEnter. A declined sleep leaves the
/// sample armed; the next suspend overwrites it before any resume consumes it.
void TimekeeperSuspend();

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
/// backwards, demotes it -- the scheduler-tick clocksource takes over (never
/// the TSC: see DemoteHpetClocksource) without MonotonicNs() stepping back --
/// with a KLOG_WARN and probe kTscCalibrationFailed (reference 3). Called once by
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
