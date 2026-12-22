#pragma once

#include "util/types.h"

/*
 * LAPIC timer — v0.
 *
 * Periodic kernel tick driven by the per-CPU LAPIC timer, calibrated once
 * at boot using the legacy PIT channel 2. Delivers interrupts at vector
 * 0x20 (IRQ 0 in the remapped IDT layout).
 *
 * Scope limits that will be fixed in later commits:
 *   - Calibration runs on the BSP; APs re-measure their own LAPIC
 *     against the BSP's chosen HPET / PM-timer reference and keep the
 *     BSP value unless they differ (see LapicTimerStartOnCurrent).
 *   - One-shot calibration at boot. No recalibration on CPU frequency
 *     changes (power management). Fine for early bring-up, but any
 *     serious workload will want either TSC-deadline mode or HPET-based
 *     calibration that's aware of turbo/power states.
 *   - Single global tick counter (`g_ticks`). 64-bit wraps in ~6 billion
 *     years at 100 Hz; not a real concern.
 *
 * Context: kernel. Init runs once, after LapicInit. After Init, IRQ 0x20
 * fires at `kTickFrequencyHz` until interrupts are masked.
 */

namespace duetos::arch
{

inline constexpr u8 kTimerVector = 0x20;     // IRQ 0 in remapped layout
inline constexpr u64 kTickFrequencyHz = 100; // 10 ms tick

/// Read the x86_64 Time-Stamp Counter as a u64. Single source of truth
/// so subsystems don't open-code `rdtsc` inline asm — keeps the
/// implementation in one place if/when we need to add an `mfence;
/// rdtsc` ordering variant or switch to `rdtscp` for serialised reads.
/// Callers requiring strict ordering w.r.t. surrounding loads/stores
/// should add their own fence; this helper is the unordered fast path.
/// Safe from any context, including NMI.
inline u64 TscRead()
{
#if defined(_MSC_VER) && !defined(__clang__)
    return 0ULL;
#else
    u32 lo;
    u32 hi;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<u64>(hi) << 32) | lo;
#endif
}

/// Architectural ACPI Power Management Timer frequency (3.579545 MHz).
inline constexpr u64 kAcpiPmTimerHz = 3'579'545ULL;

/// Intel/AMD IA32_TSC_DEADLINE MSR (SDM Vol. 3A §10.5.4.1) and LVT mode bits.
inline constexpr u32 kMsrIa32TscDeadline = 0x6E0u;
inline constexpr u32 kLvtTimerModeTscDeadline = 2u << 17;

/// Source that produced a boot-time TSC or LAPIC timer frequency calibration.
enum class TimerCalibSource : u8
{
    None = 0,
    Cpuid15Crystal,
    Cpuid16BaseMhz,
    Hpet,
    AcpiPmTimer,
    PitChannel2,
    FallbackSynthetic,
};

/// True iff `src` is a TSC rate taken from a completed, bounded measurement
/// window against a hardware reference (HPET, ACPI PM timer, PIT ch2), not
/// from CPUID or a synthetic fallback. Only a measured rate may back a
/// clocksource (time::TimekeeperAdoptLateTscRate).
inline constexpr bool TimerCalibSourceIsMeasured(TimerCalibSource src)
{
    return src == TimerCalibSource::Hpet || src == TimerCalibSource::AcpiPmTimer ||
           src == TimerCalibSource::PitChannel2;
}

inline constexpr const char* TimerCalibSourceName(TimerCalibSource src)
{
    switch (src)
    {
    case TimerCalibSource::Cpuid15Crystal:
        return "cpuid-0x15";
    case TimerCalibSource::Cpuid16BaseMhz:
        return "cpuid-0x16";
    case TimerCalibSource::Hpet:
        return "hpet";
    case TimerCalibSource::AcpiPmTimer:
        return "acpi-pmtmr";
    case TimerCalibSource::PitChannel2:
        return "pit-ch2";
    case TimerCalibSource::FallbackSynthetic:
        return "fallback";
    case TimerCalibSource::None:
    default:
        return "none";
    }
}

struct TimerCalibrationResult
{
    u64 tsc_hz;
    u32 lapic_ticks_per_10ms;
    TimerCalibSource tsc_source;
    TimerCalibSource lapic_source;
    bool tsc_deadline_supported;
    bool tsc_deadline_rate_valid;
    bool cross_check_agreed;
    u8 _pad;
    /// TSC rate from a completed HPET / PM-timer / PIT ch2 window (first that
    /// succeeded), 0 if none. Independent of tsc_source: the CPUID 0x15 crystal
    /// rate may win selection while a PIT window was still measured.
    u64 measured_tsc_hz;
};

struct TscDeadlineValidation
{
    bool cpuid_supported;
    bool invariant_tsc;
    bool rate_valid;
    bool usable;
    u64 tsc_hz;
    u64 ticks_per_kernel_tick;
};

/// Compute HPET main-counter ticks corresponding to `ms` milliseconds given
/// `period_fs` femtoseconds per tick. Rejects zero/spec-invalid periods
/// (> 100 ns = 100'000'000 fs) and oversized windows (> 10 s) by returning 0.
inline constexpr u64 TimerHpetTicksForMs(u32 period_fs, u64 ms)
{
    if (period_fs == 0u || period_fs > 100'000'000u || ms == 0ULL || ms > 10'000ULL)
    {
        return 0ULL;
    }
    return (ms * 1'000'000'000'000ULL) / static_cast<u64>(period_fs);
}

/// Wrap-safe delta between two ACPI PM Timer readings (24-bit or 32-bit).
inline constexpr u32 TimerPmTimerDelta(u32 start, u32 now, bool is_32bit)
{
    const u32 mask = is_32bit ? 0xFFFFFFFFu : 0x00FFFFFFu;
    return (now - start) & mask;
}

/// ACPI PM Timer tick count corresponding to `ms` milliseconds at 3.579545 MHz.
inline constexpr u32 TimerPmTimerTicksForMs(u64 ms)
{
    if (ms == 0ULL || ms > 1000ULL)
    {
        return 0u;
    }
    return static_cast<u32>((kAcpiPmTimerHz * ms) / 1000ULL);
}

/// True iff non-zero frequencies/counts `a` and `b` agree within `max_pct_diff`%.
inline constexpr bool TimerRatesWithinTolerance(u64 a, u64 b, u32 max_pct_diff = 5u)
{
    if (a == 0ULL || b == 0ULL)
    {
        return false;
    }
    const u64 hi = (a >= b) ? a : b;
    const u64 lo = (a >= b) ? b : a;
    if (hi > (~0ULL / 100ULL))
    {
        return false;
    }
    return (hi - lo) * 100ULL <= hi * static_cast<u64>(max_pct_diff);
}

/// Select the authoritative TSC frequency in Hz from CPUID 0x15, CPUID 0x16
/// (gated on Invariant TSC), and hardware timer measurements (HPET, ACPI PM
/// Timer, PIT ch2). Rejects implausible rates outside [100 MHz, 20 GHz].
inline constexpr u64 TimerSelectTscHz(u64 cpuid15_tsc_hz, u16 cpuid16_base_mhz, bool invariant_tsc, u64 hpet_tsc_hz,
                                      u64 pmtmr_tsc_hz, u64 pit_tsc_hz, TimerCalibSource* out_source = nullptr)
{
    constexpr u64 kMinPlausibleTscHz = 100'000'000ULL;
    constexpr u64 kMaxPlausibleTscHz = 20'000'000'000ULL;
    auto plausible = [](u64 hz) { return hz >= kMinPlausibleTscHz && hz <= kMaxPlausibleTscHz; };

    TimerCalibSource src = TimerCalibSource::None;
    u64 chosen = 0ULL;

    if (plausible(cpuid15_tsc_hz))
    {
        chosen = cpuid15_tsc_hz;
        src = TimerCalibSource::Cpuid15Crystal;
    }
    else if (invariant_tsc && cpuid16_base_mhz >= 100u && cpuid16_base_mhz <= 20000u)
    {
        chosen = static_cast<u64>(cpuid16_base_mhz) * 1'000'000ULL;
        src = TimerCalibSource::Cpuid16BaseMhz;
    }
    else if (plausible(hpet_tsc_hz))
    {
        chosen = hpet_tsc_hz;
        src = TimerCalibSource::Hpet;
    }
    else if (plausible(pmtmr_tsc_hz))
    {
        chosen = pmtmr_tsc_hz;
        src = TimerCalibSource::AcpiPmTimer;
    }
    else if (plausible(pit_tsc_hz))
    {
        chosen = pit_tsc_hz;
        src = TimerCalibSource::PitChannel2;
    }

    if (out_source != nullptr)
    {
        *out_source = src;
    }
    return chosen;
}

/// Cross-check HPET, ACPI PM Timer, and PIT ch2 10 ms LAPIC tick counts and
/// pick the most trustworthy value. Falls back to CPUID 0x15 crystal/div and
/// finally a synthetic 62,500-tick floor if every hardware reference failed.
inline constexpr u32 TimerSelectLapicTicksPer10Ms(u32 hpet_ticks, u32 pmtmr_ticks, u32 pit_ticks,
                                                  u32 cpuid15_crystal_hz, u32 lapic_div,
                                                  TimerCalibSource* out_source = nullptr,
                                                  bool* out_cross_check_agreed = nullptr)
{
    constexpr u32 kMinPlausibleTicks = 1000u;
    constexpr u32 kMaxPlausibleTicks = 500'000'000u;
    constexpr u32 kSyntheticFallbackTicks = 62500u;
    auto plausible = [](u32 t) { return t >= kMinPlausibleTicks && t <= kMaxPlausibleTicks; };

    const bool h_ok = plausible(hpet_ticks);
    const bool p_ok = plausible(pmtmr_ticks);
    const bool t_ok = plausible(pit_ticks);

    bool agreed = false;
    TimerCalibSource src = TimerCalibSource::FallbackSynthetic;
    u32 chosen = kSyntheticFallbackTicks;

    if (h_ok && p_ok)
    {
        if (TimerRatesWithinTolerance(hpet_ticks, pmtmr_ticks, 5u))
        {
            agreed = true;
            chosen = hpet_ticks;
            src = TimerCalibSource::Hpet;
        }
        else if (t_ok && TimerRatesWithinTolerance(pmtmr_ticks, pit_ticks, 5u) &&
                 !TimerRatesWithinTolerance(hpet_ticks, pit_ticks, 5u))
        {
            // 2-of-3 quorum: ACPI PM Timer and PIT agree against a drifted HPET.
            agreed = true;
            chosen = pmtmr_ticks;
            src = TimerCalibSource::AcpiPmTimer;
        }
        else
        {
            agreed = t_ok && TimerRatesWithinTolerance(hpet_ticks, pit_ticks, 5u);
            chosen = hpet_ticks;
            src = TimerCalibSource::Hpet;
        }
    }
    else if (h_ok)
    {
        agreed = t_ok && TimerRatesWithinTolerance(hpet_ticks, pit_ticks, 5u);
        chosen = hpet_ticks;
        src = TimerCalibSource::Hpet;
    }
    else if (p_ok)
    {
        agreed = t_ok && TimerRatesWithinTolerance(pmtmr_ticks, pit_ticks, 5u);
        chosen = pmtmr_ticks;
        src = TimerCalibSource::AcpiPmTimer;
    }
    else if (t_ok)
    {
        chosen = pit_ticks;
        src = TimerCalibSource::PitChannel2;
    }
    else if (cpuid15_crystal_hz != 0u && lapic_div != 0u)
    {
        const u64 est = (static_cast<u64>(cpuid15_crystal_hz) / static_cast<u64>(lapic_div)) / 100ULL;
        if (est >= kMinPlausibleTicks && est <= kMaxPlausibleTicks)
        {
            chosen = static_cast<u32>(est);
            src = TimerCalibSource::Cpuid15Crystal;
        }
    }

    if (out_source != nullptr)
    {
        *out_source = src;
    }
    if (out_cross_check_agreed != nullptr)
    {
        *out_cross_check_agreed = agreed;
    }
    return chosen;
}

/// Agreement band (percent) for the per-CPU LAPIC re-measurement below:
/// two samples on one CPU must agree this closely to be trusted, and a
/// trusted result this close to the BSP's value is treated as "same clock".
inline constexpr u32 kTimerPerCpuLapicTolerancePct = 2u;

/// Decide which LAPIC ticks-per-10ms value an AP arms its timer with.
/// `bsp_ticks` is the BSP's boot calibration; `sample_a` / `sample_b` are
/// two back-to-back measurements of THIS CPU's LAPIC against the same
/// shared reference clock the BSP calibrated against (0 = measurement
/// failed). Returns the AP's own rate only when
///   - both samples succeeded and agree within the tolerance band
///     (a preempted / interrupted window disagrees and is rejected),
///   - their mean differs from the BSP value by more than the band
///     (otherwise the BSP value is kept so homogeneous parts stay
///     bit-identical to the BSP), and
///   - the mean is within [bsp/2, bsp*2] (a bus clock off by more than
///     2x is a broken measurement, not package variance).
/// Every other case returns `bsp_ticks`. `*out_own` (optional) reports
/// whether the AP's own measurement was adopted.
inline constexpr u32 TimerSelectPerCpuLapicTicks(u32 bsp_ticks, u32 sample_a, u32 sample_b, bool* out_own = nullptr)
{
    bool own = false;
    u32 chosen = bsp_ticks;
    if (bsp_ticks != 0u && TimerRatesWithinTolerance(sample_a, sample_b, kTimerPerCpuLapicTolerancePct))
    {
        const u64 mean = (static_cast<u64>(sample_a) + static_cast<u64>(sample_b)) / 2ULL;
        const u64 bsp = static_cast<u64>(bsp_ticks);
        const bool same_clock = TimerRatesWithinTolerance(mean, bsp, kTimerPerCpuLapicTolerancePct);
        const bool plausible = (mean * 2ULL >= bsp) && (mean <= bsp * 2ULL);
        if (!same_clock && plausible)
        {
            // mean <= max(sample_a, sample_b), so it fits in u32.
            chosen = static_cast<u32>(mean);
            own = true;
        }
    }
    if (out_own != nullptr)
    {
        *out_own = own;
    }
    return chosen;
}

/// Validate whether `IA32_TSC_DEADLINE` mode is safe to arm on this CPU:
/// requires CPUID leaf 1 ECX[24], Invariant TSC, and a calibrated TSC rate
/// inside [100 MHz, 20 GHz] producing a non-zero per-tick TSC delta.
inline constexpr TscDeadlineValidation TimerValidateTscDeadline(bool cpuid_tsc_deadline, bool invariant_tsc, u64 tsc_hz,
                                                                u64 tick_freq_hz = kTickFrequencyHz)
{
    constexpr u64 kMinPlausibleTscHz = 100'000'000ULL;
    constexpr u64 kMaxPlausibleTscHz = 20'000'000'000ULL;
    const bool rate_ok = (tsc_hz >= kMinPlausibleTscHz && tsc_hz <= kMaxPlausibleTscHz && tick_freq_hz > 0ULL);
    const u64 delta = rate_ok ? (tsc_hz / tick_freq_hz) : 0ULL;
    return TscDeadlineValidation{
        .cpuid_supported = cpuid_tsc_deadline,
        .invariant_tsc = invariant_tsc,
        .rate_valid = rate_ok && delta > 0ULL,
        .usable = cpuid_tsc_deadline && invariant_tsc && rate_ok && delta > 0ULL,
        .tsc_hz = tsc_hz,
        .ticks_per_kernel_tick = delta,
    };
}

/// Read the cached boot-time calibration summary.
const TimerCalibrationResult& TimerCalibrationGet();

/// Calibrated TSC frequency in Hz (0 if calibration has not run or failed).
u64 TimerTscFrequencyHz();

/// Calibrate the LAPIC timer against the PIT, configure it in periodic
/// mode at `kTickFrequencyHz`, install the tick handler on `kTimerVector`,
/// and start the timer. Interrupts are NOT unmasked here — caller should
/// run `sti` (or enter IdleLoop) when ready to receive ticks.
void TimerInit();

/// Verify the armed LAPIC timer actually delivers its IRQ, and fall
/// back to an IOAPIC-routed PIT channel-0 periodic tick if it does
/// not. Call this AFTER interrupts are live and the LAPIC timer is
/// armed (i.e. after `TimerInit()` and the scheduler/`sti`), and
/// BEFORE any long-running / CPU-bound ring-3 task is spawned. It
/// watches the tick counter across a short TSC-bounded window; if it
/// never advances (observed under VirtualBox: the LAPIC timer counts
/// but the underflow interrupt is never raised), it masks the LAPIC
/// timer LVT and drives the scheduler tick from PIT ch0 (periodic,
/// mode 3) routed via the IOAPIC as ISA IRQ 0 to `kTimerVector`.
/// No-op on QEMU / real hardware where the LAPIC timer delivers.
void TimerVerifyDeliveryOrFallback();

/// Global tick counter, monotonically increasing. Safe to read from any
/// context; incremented by the timer IRQ handler. Read-only snapshot,
/// not a synchronised clock.
u64 TimerTicks();

/// Arm the LAPIC timer on the calling CPU. Used by APs in SchedEnterOnAp
/// (and the S3 resume paths). TimerInit ran on the BSP and computed
/// g_lapic_ticks_per_period; on an AP this re-measures the AP's own
/// LAPIC twice against the reference clock the BSP calibration chose
/// (HPET or ACPI PM Timer -- both shared, read-only, safe to sample from
/// many CPUs at once; PIT ch2 is a single one-shot device the BSP owns,
/// so a PIT-/CPUID-/synthetic-calibrated boot keeps the BSP value) and
/// picks via TimerSelectPerCpuLapicTicks. Costs two 10 ms windows per
/// AP with IRQs masked. On the BSP the TimerInit value is used directly.
/// Programs only this CPU's LAPIC timer MMIO registers; doesn't touch
/// the global tick counter or install the IDT handler (BSP-side).
void LapicTimerStartOnCurrent();

/// Inform the init-wedge watchdog that boot init has finished. After
/// this call, steady-state quiet windows (idle loop, compositor naps
/// with no UI activity) stop counting toward the silent-heartbeats
/// threshold. Idempotent; called from `core/main.cpp` at the end of
/// the `Userland` phase.
void MarkInitComplete();

/// True once bring-up, boot self-tests included, has finished. Any context.
bool InitIsComplete();

/// Configure the init-wedge watchdog escalation. 0 (default) =
/// warn-only: the watchdog logs an `[init-wedge] WARN` line and
/// fires the `boot.init_wedge` probe but the kernel keeps trying
/// to progress. >0 = panic: after `silent_heartbeats` consecutive
/// 5 s intervals of zero init progress, the watchdog calls
/// `core::Panic` so an attached debugger / CI grep gets a hard
/// failure instead of a stuck box. Parsed from the kernel cmdline
/// arg `init-wedge-panic=<N>` in `core/main.cpp`.
void SetInitWedgePanicThreshold(u32 silent_heartbeats);

} // namespace duetos::arch
