#pragma once

#include "util/types.h"

/*
 * DuetOS -- bounded TSC calibration against a reference clock (pure,
 * header-only).
 *
 * WHAT
 *   Counts TSC ticks across a window of reference-clock time (the HPET in
 *   the kernel) and returns the TSC frequency. Every exit is bounded: a
 *   reference that never counts, counts backwards, jumps, or a TSC that is
 *   frozen ends the loop with a failure status instead of spinning forever
 *   (deep-pass U7: a disabled HPET whose period stayed set hung boot here).
 *
 * HOW
 *   Three independent bounds, any one of which ends the loop:
 *     - stall: the reference must advance at least once every
 *       kTscCalibrationStallCycles TSC cycles;
 *     - total: the whole window may take at most kTscCalibrationMaxCycles
 *       TSC cycles;
 *     - iterations: at most kTscCalibrationMaxIterations reference reads,
 *       so even a frozen TSC cannot keep the loop alive.
 *
 * Context: any. The callables run on the calling CPU; no locks, no
 *   allocation. Templated so tests/host can drive it with fake clocks.
 *   Thread-safety: pure (the callables decide).
 */

namespace duetos::time
{

enum class TscCalibrationStatus : u8
{
    Ok = 0,
    BadWindow,          // window_ns == 0
    ReferenceStalled,   // reference stopped counting (dead / disabled HPET)
    ReferenceBackwards, // reference went backwards (firmware bug)
    ReferenceJumped,    // reference advanced implausibly far in one read
    TscStalled,         // the TSC never advanced
    Timeout,            // a hard bound (cycles or iterations) tripped
    NoReference,        // no reference timer to calibrate against (no HPET period, no PM timer port)
};

struct TscCalibrationResult
{
    u64 freq_hz;                 // 0 unless status == Ok
    TscCalibrationStatus status; // why the loop ended
    u64 iterations;              // reference reads taken inside the loop
};

/// Calibration window: ~50 ms swamps single-tick noise without stalling boot.
inline constexpr u64 kTscCalibrationWindowNs = 50'000'000ULL;
/// The reference must tick at least once within this many TSC cycles
/// (0.2 s at 5 GHz, 1 s at 1 GHz).
inline constexpr u64 kTscCalibrationStallCycles = 1'000'000'000ULL;
/// Hard cap on the whole window. Also keeps `tsc_delta * 1e9` below 2^64
/// (1e10 * 1e9 = 1e19 < 1.8e19).
inline constexpr u64 kTscCalibrationMaxCycles = 10'000'000'000ULL;
/// Hard cap on reference reads. A 50 ms window needs well under 1M HPET MMIO
/// reads on hardware and under TCG; 16M is a TSC-independent backstop.
inline constexpr u64 kTscCalibrationMaxIterations = 1ULL << 24;
/// A single read may overshoot the window, but never by this factor.
inline constexpr u64 kTscCalibrationMaxOvershoot = 16;

template <typename ReadRefNs, typename ReadTsc, typename Relax>
TscCalibrationResult TscCalibrateAgainstReference(ReadRefNs read_ref_ns, ReadTsc read_tsc, Relax relax,
                                                  u64 window_ns = kTscCalibrationWindowNs)
{
    TscCalibrationResult out{0, TscCalibrationStatus::Timeout, 0};
    if (window_ns == 0 || window_ns > ~u64{0} / kTscCalibrationMaxOvershoot)
    {
        out.status = TscCalibrationStatus::BadWindow;
        return out;
    }
    // Deliberately not `const`: a const integral initialised from a constexpr
    // callable would be a constant expression and trip -Wdivision-by-zero in
    // instantiations whose fake clocks are constant.
    u64 ref_start = read_ref_ns();
    u64 tsc_start = read_tsc();
    u64 ref_last = ref_start;
    u64 tsc_at_last_tick = tsc_start;
    bool tsc_moved = false;
    for (u64 i = 0; i < kTscCalibrationMaxIterations; ++i)
    {
        u64 ref_now = read_ref_ns();
        u64 tsc_now = read_tsc();
        out.iterations = i + 1;
        if (tsc_now != tsc_start)
        {
            tsc_moved = true;
        }
        if (ref_now < ref_last)
        {
            out.status = TscCalibrationStatus::ReferenceBackwards;
            return out;
        }
        const u64 tsc_delta = tsc_now - tsc_start;
        if (tsc_delta > kTscCalibrationMaxCycles)
        {
            out.status = TscCalibrationStatus::Timeout;
            return out;
        }
        const u64 ns_elapsed = ref_now - ref_start;
        if (ns_elapsed >= window_ns)
        {
            if (ns_elapsed > window_ns * kTscCalibrationMaxOvershoot)
            {
                out.status = TscCalibrationStatus::ReferenceJumped;
                return out;
            }
            if (tsc_delta == 0)
            {
                out.status = TscCalibrationStatus::TscStalled;
                return out;
            }
            // tsc_delta <= kTscCalibrationMaxCycles: the product fits u64.
            constexpr u64 kNsPerSec = 1'000'000'000ULL;
            out.freq_hz = (tsc_delta * kNsPerSec) / ns_elapsed;
            out.status = (out.freq_hz != 0) ? TscCalibrationStatus::Ok : TscCalibrationStatus::TscStalled;
            return out;
        }
        if (ref_now != ref_last)
        {
            ref_last = ref_now;
            tsc_at_last_tick = tsc_now;
        }
        else if (tsc_now - tsc_at_last_tick > kTscCalibrationStallCycles)
        {
            out.status = TscCalibrationStatus::ReferenceStalled;
            return out;
        }
        relax();
    }
    out.status = tsc_moved ? TscCalibrationStatus::Timeout : TscCalibrationStatus::TscStalled;
    return out;
}

} // namespace duetos::time
