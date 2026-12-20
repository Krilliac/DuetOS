/*
 * DuetOS — high-level time API implementation.
 *
 * Clocksource glue (HPET, TSC, scheduler tick), TSC rate sources and
 * calibration, the runtime HPET watchdog and the S3 resume rebase. The
 * wall-clock half (RealtimeFiletime and friends) lives in realtime.cpp.
 * MonotonicNs() is the one monotonic source of truth; a few legacy inline
 * `HpetReadCounter() * period_fs / 1e6` call sites outside kernel/time may
 * remain; new code must call MonotonicNs().
 */

#include "time/timekeeper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "time/clock_watchdog.h"
#include "time/clocksource.h"
#include "time/cyclic.h"
#include "time/hpet_scale.h"
#include "time/realtime_floor.h"
#include "time/tick.h"
#include "time/tsc_calibrate.h"
#include "util/types.h"

namespace duetos::time
{

namespace
{

// S3 rebase of the HPET clocksource (TimekeeperResume, deep-pass U15):
// the clock reads g_hpet_base_ns at counter value g_hpet_origin_ticks. Both
// stay 0 until the first resume, so boot-time reads are unchanged. Written
// only by TimekeeperResume (BSP, IRQs off, APs parked), so no reader runs
// concurrently with the store.
constinit u64 g_hpet_base_ns = 0;
constinit u64 g_hpet_origin_ticks = 0;

// CLOCK_BOOTTIME sleep ledger. TimekeeperSuspend samples the RTC just before
// the SLP_TYP write; TimekeeperResume consumes the sample once and adds the
// measured sleep to g_boot_sleep_ns. Both run on the BSP with the APs parked
// and no reader of the offset in flight (readers load it atomically).
constinit u64 g_suspend_rtc_ft = 0;
constinit u64 g_boot_sleep_ns = 0;
constinit u64 g_boot_last_sleep_ns = 0;

// HPET-backed clocksource glue. The math (counter * period_fs /
// 1e6) lives here, not in DoNowNs's syscall handler, so any
// future caller using `time::MonotonicNs()` gets the same value.
u64 HpetClocksourceReadNs()
{
    const u64 counter = arch::HpetReadCounter();
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    if (period_fs == 0)
    {
        return 0;
    }
    // A counter below its resume origin ran backwards: report the base (the
    // watchdog's Backwards verdict) instead of a u64-wrapped forward jump.
    const u64 since_origin = (counter >= g_hpet_origin_ticks) ? counter - g_hpet_origin_ticks : 0;
    // Overflow-safe scaling. The naive `counter * period_fs / 1e6`
    // wraps u64 after ~5.12 hours of uptime on a 14.318 MHz HPET; see
    // time/hpet_scale.h for the identity used and its bounds. Kept in a
    // freestanding header so tests/host/test_hpet_scale.cpp can pin it.
    return g_hpet_base_ns + HpetTicksToNs(since_origin, period_fs);
}

u64 HpetClocksourceResolutionNs()
{
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    if (period_fs == 0)
    {
        return 0;
    }
    // Resolution = one tick in ns, rounded up. period_fs / 1e6
    // truncates (the resolution is at least one tick); add one to
    // err on the conservative side for callers comparing against
    // it.
    return (period_fs / 1'000'000ULL) + 1;
}

constinit Clocksource g_hpet_clocksource = {
    "hpet",
    HpetClocksourceReadNs,
    HpetClocksourceResolutionNs,
    /* monotonic = */ true,
    /* rating   = */ 250,
};

// =====================================================================
// TSC clocksource (plan A2-followup, 2026-04-28).
//
// Registered conditionally — the TSC is only a sensible clocksource
// on CPUs that advertise the invariant-TSC bit (CPUID 0x80000007
// EDX[8]). Without that bit, TSC drifts across P-state / C-state
// transitions and is not monotonic across sleep, which would
// silently violate Clocksource's contract.
//
// Calibration: count TSC ticks elapsed across a known HPET-derived
// interval (~50 ms is enough to swamp single-tick noise). The
// resulting `g_tsc_freq_hz` lets the read-side convert TSC deltas
// to ns. Read math uses divmod to keep `tsc_delta * 1e9` from
// overflowing u64 — at 4 GHz, the naive multiply overflows at
// ~4.6 s of uptime, which is far below typical session lengths.
// =====================================================================

constinit u64 g_tsc_boot = 0;    ///< TSC value at calibration time (re-sampled by TimekeeperResume).
constinit u64 g_tsc_base_ns = 0; ///< Clock value at g_tsc_boot: 0 at boot, the resume point after S3.
constinit u64 g_tsc_freq_hz = 0; ///< Calibrated frequency; 0 = "TSC not registered".
constinit u64 g_tsc_resolution_ns = 0;

u64 TscClocksourceReadNs()
{
    if (g_tsc_freq_hz == 0)
    {
        return 0;
    }
    // A CPU whose TSC lags the origin sample (a non-invariant or
    // unsynchronised TSC, an AP after S3) reports the base instead of a
    // u64-wrapped jump (mirrors HpetClocksourceReadNs).
    const u64 now = ReadTsc();
    const u64 delta = (now >= g_tsc_boot) ? now - g_tsc_boot : 0;
    // Divmod form to avoid u64 overflow on `delta * 1e9`. quot
    // counts whole seconds; rem * 1e9 / freq is the sub-second
    // fraction in ns. At any plausible TSC frequency, the
    // intermediate `rem * 1e9` fits in u64 (rem < freq < 1e10).
    constexpr u64 kNsPerSec = 1'000'000'000ULL;
    const u64 quot = delta / g_tsc_freq_hz;
    const u64 rem = delta % g_tsc_freq_hz;
    return g_tsc_base_ns + quot * kNsPerSec + (rem * kNsPerSec) / g_tsc_freq_hz;
}

u64 TscClocksourceResolutionNs()
{
    return g_tsc_resolution_ns;
}

constinit Clocksource g_tsc_clocksource = {
    "tsc",
    TscClocksourceReadNs,
    TscClocksourceResolutionNs,
    /* monotonic = */ true,
    /* rating   = */ 300,
};

// Scheduler-tick clocksource: the fallback when the HPET dies at run time.
// 10 ms resolution, but it keeps counting (LAPIC timer, one global tick
// count), so deadlines keep expiring. Registered only by the runtime
// watchdog; g_tick_base_ns / g_tick_origin make it continue above every
// value MonotonicNs() has returned.
constinit u64 g_tick_base_ns = 0;
constinit u64 g_tick_origin = 0;

u64 TickClocksourceReadNs()
{
    return g_tick_base_ns + TicksToNs(TickCount() - g_tick_origin);
}

u64 TickClocksourceResolutionNs()
{
    return TickPeriodNs();
}

constinit Clocksource g_tick_clocksource = {
    "tick",
    TickClocksourceReadNs,
    TickClocksourceResolutionNs,
    /* monotonic = */ true,
    /* rating   = */ 50,
};

// Calibrate TSC frequency by counting TSC ticks across a known
// HPET-derived window (~50 ms). Every exit is bounded (see
// time/tsc_calibrate.h): an HPET that stopped counting, went backwards or
// was disabled after HpetInit ends the loop with a failure status instead
// of hanging boot (deep-pass U7). freq_hz == 0 on failure.
TscCalibrationResult CalibrateTscFreqHz()
{
    if (arch::HpetPeriodFemtoseconds() == 0)
    {
        return TscCalibrationResult{0, TscCalibrationStatus::NoReference, 0};
    }
    return TscCalibrateAgainstReference([]() { return HpetClocksourceReadNs(); }, []() { return ReadTsc(); },
                                        []() {
                                            asm volatile("pause" ::: "memory");
                                        });
}

// Same bounded calibration against the ACPI PM timer (3.579545 MHz, FADT
// pm_tmr_blk): the rate source of last resort on a box with no HPET and no
// CPUID TSC rate (QEMU q35 with hpet=off, HPET disabled by HpetInit /
// HpetSelfTest). The 24/32-bit counter wraps, so the reference accumulates
// wrap-safe deltas; the window is far shorter than one wrap (~4.7 s).
TscCalibrationResult CalibrateTscAgainstPmTimer()
{
    const u32 port32 = acpi::PmTimerPort();
    if (port32 == 0u || port32 > 0xFFFFu)
    {
        // No PM timer (HW-reduced ACPI, or none described): nothing was
        // tried, so nothing "stalled".
        return TscCalibrationResult{0, TscCalibrationStatus::NoReference, 0};
    }
    const u16 port = static_cast<u16>(port32);
    const bool is_32bit = acpi::PmTimerIs32Bit();
    u32 last = arch::Inl(port);
    u64 ticks = 0;
    return TscCalibrateAgainstReference(
        [&]()
        {
            const u32 now = arch::Inl(port);
            ticks += arch::TimerPmTimerDelta(last, now, is_32bit);
            last = now;
            // ticks stays below ~2e7 inside the calibration bounds, so the
            // product fits u64.
            return (ticks * 1'000'000'000ULL) / arch::kAcpiPmTimerHz;
        },
        []() { return ReadTsc(); },
        []() {
            asm volatile("pause" ::: "memory");
        });
}

// Calibration results that indict the HPET itself (vs. the TSC or the
// arguments): the counter must not be trusted as a clocksource.
bool HpetReferenceBroken(TscCalibrationStatus st)
{
    return st == TscCalibrationStatus::ReferenceStalled || st == TscCalibrationStatus::ReferenceBackwards ||
           st == TscCalibrationStatus::ReferenceJumped || st == TscCalibrationStatus::Timeout;
}

// Plausible TSC rates for a rate taken on trust rather than measured here
// against the HPET (hypervisor leaf, timer bring-up measurement).
constexpr u64 kMinPlausibleTscHz = 100'000'000ULL;
constexpr u64 kMaxPlausibleTscHz = 20'000'000'000ULL;

// TSC rate a hypervisor publishes in CPUID 0x40000010 EAX (kHz): the leaf
// VMware defined and KVM / QEMU (`vmware-cpuid-freq`) expose. Only trusted
// for those vendor signatures; 0 when absent or implausible.
u64 HypervisorTscHz()
{
    u32 a = 0, b = 0, c = 0, d = 0;
    asm volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1U), "c"(0U));
    if ((c & (1U << 31)) == 0)
    {
        return 0; // not running under a hypervisor
    }
    asm volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000000U), "c"(0U));
    const bool vmware = b == 0x61774D56U && c == 0x4D566572U && d == 0x65726177U; // "VMwareVMware"
    const bool kvm = b == 0x4B4D564BU && c == 0x564B4D56U && d == 0x0000004DU;    // "KVMKVMKVM\0\0\0"
    if ((!vmware && !kvm) || a < 0x40000010U)
    {
        return 0;
    }
    asm volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000010U), "c"(0U));
    const u64 hz = static_cast<u64>(a) * 1000ULL;
    return (hz >= kMinPlausibleTscHz && hz <= kMaxPlausibleTscHz) ? hz : 0;
}

// Publish the TSC clocksource parameters, then register it, so a reader that
// finds the source also sees its rate. g_tsc_freq_hz stays set even when the
// registry refuses (TscToNanos / SpinDeadline can still use it). The caller
// runs ClocksourceRefreshCurrent. Returns false on a registry refusal.
bool RegisterTscClocksource(u64 freq_hz)
{
    g_tsc_freq_hz = freq_hz;
    g_tsc_boot = ReadTsc();
    // Resolution: one tick in ns, rounded up. At 4 GHz this is 0 ns + 1 = 1 ns;
    // at slower frequencies it grows correspondingly.
    g_tsc_resolution_ns = (1'000'000'000ULL / freq_hz) + 1;
    auto tr = ClocksourceRegister(&g_tsc_clocksource);
    if (!tr.has_value())
    {
        KLOG_ERROR_V("time", "ClocksourceRegister(tsc) failed", static_cast<u64>(tr.error()));
        return false;
    }
    KLOG_INFO_V("time", "tsc clocksource registered, freq_hz", freq_hz);
    return true;
}

// Probe value: which reference failed in bits 8+, the status in bits 0-7.
constexpr u64 kProbeRefHpet = 1;
constexpr u64 kProbeRefPmTimer = 2;

constexpr u64 kProbeRefHpetRuntime = 3; // the runtime watchdog (below) found the HPET dead

void ReportCalibrationFailure(const char* msg, u64 reference, const TscCalibrationResult& cal)
{
    KLOG_WARN("time", msg);
    KLOG_DEBUG_V("time", "  calibration status", static_cast<u64>(cal.status));
    KLOG_DEBUG_V("time", "  calibration iterations", cal.iterations);
    KBP_PROBE_V(debug::ProbeId::kTscCalibrationFailed, (reference << 8) | static_cast<u64>(cal.status));
}

// ---------------------------------------------------------------------
// Runtime HPET watchdog (time/clock_watchdog.h). The boot calibration
// proves the HPET counts once; this keeps proving it. A Lock-level cyclic
// (IRQ tail of the scheduler tick, once a second) samples the HPET while
// it is the active clocksource and, if it stalls or runs backwards,
// demotes it to the scheduler-tick clocksource, which continues above the
// high-water mark of returned time so MonotonicNs() never steps back.
// Never to the TSC: the HPET is current only when boot judged the TSC
// unfit (not invariant -- an invariant TSC with a known rate outranks the
// HPET), and a TSC that is not invariant and cross-CPU synchronized can
// run behind the CPU that would set its origin, underflowing
// `ReadTsc() - g_tsc_boot` into a huge forward jump.
//
// Thread affinity: every function below runs only from that one cyclic,
// which the dispatcher never runs concurrently with itself, so the
// watchdog state needs no lock. The demotion publishes the new source's
// parameters before the seqlock-protected switch (ClocksourceRefreshCurrent),
// so a reader that sees the new source also sees its parameters.
// ---------------------------------------------------------------------

// High-water mark of the time MonotonicNs() has handed out. Published at
// kMonoHighWaterStepNs granularity (a CAS at most about once per step
// system-wide, not one per read), so every value ever returned is below
// g_mono_high_water + kMonoHighWaterStepNs. A demotion starts the new
// source at or above that bound and records it as g_mono_floor_ns.
//
// Steady-state reads are never clamped: a clamp to the mark would turn one
// forward glitch (a torn or bad counter read >= 1 ms ahead) into a clock
// frozen at the glitch until the source caught up. Only a read of a
// DEMOTED source -- a reader that loaded the pointer before the switch and
// finished reading the dead counter after it -- is raised to the floor, so
// it never returns a value below where the replacement starts. (It is not
// capped from above: a forward jump of the dead counter still passes
// through for that one read.)
//
// GAP: a reader that read the old source and saw `monotonic` still set
// just before the switch can return up to one step (or one concurrent
// forward glitch) past the floor, so time can step back by that much once
// across a demotion. Closing it needs the switch to wait out in-flight
// readers -- revisit if a demotion is ever seen to matter.
//
// Every runtime source switch is a demotion, which clears the old source's
// `monotonic` flag (release)
// after publishing the floor; that flag is the "this source was replaced"
// test (no extra seqlock read on the hot path).
constexpr u64 kMonoHighWaterStepNs = 1'000'000; // 1 ms
constinit u64 g_mono_high_water = 0;
constinit u64 g_mono_floor_ns = 0; // start of the replacement source (set once, before the switch)

constexpr u64 kClockWatchdogIntervalTicks = 100; // 1 s at the 100 Hz tick
constinit ClockWatchdog g_hpet_watchdog = {};
constinit u64 g_watchdog_tsc_hz = 0;   // TSC rate (verdict reference only; 0 = tick reference only)
constinit bool g_hpet_demoted = false; // one-way

void DemoteHpetClocksource(ClockWatchdogVerdict verdict)
{
    g_hpet_demoted = true;
    // Start above everything a reader may have seen: the high-water mark
    // bound covers values returned since the last watchdog sample (up to a
    // second later than it), the sample covers a clock never read since.
    u64 base_ns = __atomic_load_n(&g_mono_high_water, __ATOMIC_ACQUIRE) + kMonoHighWaterStepNs;
    if (g_hpet_watchdog.last_clock_ns > base_ns)
    {
        base_ns = g_hpet_watchdog.last_clock_ns;
    }
    // Readers still on the HPET clamp to this once they see it demoted
    // (published by the release store of `monotonic` below).
    __atomic_store_n(&g_mono_floor_ns, base_ns, __ATOMIC_RELAXED);
    if (ClocksourceFind(g_tick_clocksource.name) == nullptr)
    {
        g_tick_base_ns = base_ns;
        g_tick_origin = TickCount();
        if (!ClocksourceRegister(&g_tick_clocksource).has_value())
        {
            KLOG_WARN("time", "tick clocksource not registered (registry full)");
        }
    }
    // A dead counter is no longer a monotonic clock: SelectBest skips it.
    __atomic_store_n(&g_hpet_clocksource.monotonic, false, __ATOMIC_RELEASE);
    ClocksourceRefreshCurrent();
    const Clocksource* now_current = ClocksourceCurrent();
    const TscCalibrationStatus status = (verdict == ClockWatchdogVerdict::Backwards)
                                            ? TscCalibrationStatus::ReferenceBackwards
                                            : TscCalibrationStatus::ReferenceStalled;
    KLOG_WARN_S("time", "HPET stopped keeping time at run time; clocksource demoted, now", "name",
                (now_current != nullptr) ? now_current->name : "<none>");
    KLOG_DEBUG_V("time", "  replacement starts at ns", base_ns);
    KLOG_DEBUG_V("time", "  watchdog TSC rate (0 = tick reference only)", g_watchdog_tsc_hz);
    KBP_PROBE_V(debug::ProbeId::kTscCalibrationFailed, (kProbeRefHpetRuntime << 8) | static_cast<u64>(status));
}

// Lock-level cyclic body (IRQ context, IRQs off): a few reads and compares
// per second; the demotion runs at most once.
void HpetWatchdogCyclic(void*)
{
    if (g_hpet_demoted || ClocksourceCurrent() != &g_hpet_clocksource)
    {
        return; // another source keeps time (e.g. invariant TSC); nothing to watch
    }
    const ClockWatchdogVerdict v = ClockWatchdogSample(g_hpet_watchdog, HpetClocksourceReadNs(), ReadTsc(),
                                                       g_watchdog_tsc_hz, TickCount(), TickPeriodNs());
    if (v == ClockWatchdogVerdict::Stalled || v == ClockWatchdogVerdict::Backwards)
    {
        DemoteHpetClocksource(v);
    }
}

} // namespace

u64 ReadTsc()
{
    return ::duetos::arch::TscRead();
}

u64 TscToNanos(u64 cycles)
{
    if (g_tsc_freq_hz == 0)
    {
        return 0;
    }
    // Same divmod trick as TscClocksourceReadNs above — the naive
    // `cycles * 1e9` overflows u64 around ~4.6 s of accumulated
    // TSC ticks at 4 GHz, which a long-running benchmark can hit.
    constexpr u64 kNsPerSec = 1'000'000'000ULL;
    const u64 quot = cycles / g_tsc_freq_hz;
    const u64 rem = cycles % g_tsc_freq_hz;
    return quot * kNsPerSec + (rem * kNsPerSec) / g_tsc_freq_hz;
}

bool TscCalibrated()
{
    return g_tsc_freq_hz != 0;
}

SpinDeadline SpinDeadlineAfterNs(u64 ns)
{
    SpinDeadline d{};
    d.use_clock = ClocksourceCurrent() != nullptr;
    // Best known TSC rate: the timekeeper's own calibration, else the
    // LAPIC-timer bring-up's (HPET / PM timer / PIT), else none.
    const u64 known_hz = (g_tsc_freq_hz != 0) ? g_tsc_freq_hz : arch::TimerTscFrequencyHz();
    d.tsc_budget = SpinDeadlineBudgetCycles(ns, known_hz, d.use_clock);
    if (d.use_clock)
    {
        const u64 now = MonotonicNs();
        d.clock_deadline_ns = (now > ~u64{0} - ns) ? ~u64{0} : now + ns;
    }
    d.tsc_start = ReadTsc();
    return d;
}

bool SpinDeadlineExpired(const SpinDeadline& deadline)
{
    if (deadline.use_clock && MonotonicNs() >= deadline.clock_deadline_ns)
    {
        return true;
    }
    return ReadTsc() - deadline.tsc_start >= deadline.tsc_budget;
}

void SpinDelayNs(u64 ns)
{
    const SpinDeadline d = SpinDeadlineAfterNs(ns);
    while (!SpinDeadlineExpired(d))
    {
        asm volatile("pause" ::: "memory");
    }
}

void TimekeeperInit()
{
    bool hpet_ok = arch::HpetPeriodFemtoseconds() != 0;
    u64 hpet_tsc_hz = 0;
    if (hpet_ok)
    {
        // Prove the HPET counts BEFORE registering it: the bounded
        // calibration window doubles as the liveness check release builds
        // lack (HpetSelfTest is a boot self-test). A frozen / backwards /
        // jumping counter registered as the clocksource would freeze
        // MonotonicNs() and with it every deadline in the kernel.
        const TscCalibrationResult cal = CalibrateTscFreqHz();
        if (cal.status == TscCalibrationStatus::Ok)
        {
            hpet_tsc_hz = cal.freq_hz;
            g_watchdog_tsc_hz = cal.freq_hz;
        }
        else
        {
            ReportCalibrationFailure("TSC calibration against HPET failed", kProbeRefHpet, cal);
            if (HpetReferenceBroken(cal.status))
            {
                arch::HpetDisable();
                hpet_ok = false;
                KLOG_WARN("time", "HPET counter unusable; HPET disabled and not registered as a clocksource");
            }
        }
    }
    if (hpet_ok)
    {
        auto r = ClocksourceRegister(&g_hpet_clocksource);
        if (!r.has_value())
        {
            KLOG_ERROR_V("time", "ClocksourceRegister(hpet) failed", static_cast<u64>(r.error()));
            return;
        }
    }

    // TSC clocksource (plan A2-followup). With an HPET it is registered
    // only if the CPU advertises the invariant-TSC bit AND a frequency is
    // known; rating 300 outranks HPET so ClocksourceSelectBest picks it,
    // and older silicon stays on HPET. WITHOUT an HPET the TSC is the only
    // clocksource left, so it is registered even without the invariant bit:
    // a clock that may drift with P-states beats MonotonicNs() frozen at 0,
    // which turns every `while (MonotonicNs() < deadline)` wait into a
    // hang (deep-pass U7 follow-up: HDA init hung under hpet=off).
    // Rate sources, in order: bounded HPET calibration, CPUID 0x15/0x16
    // (Intel; AMD parts report neither), hypervisor leaf 0x40000010
    // (VMware / KVM), bounded ACPI PM timer calibration.
    // If all four fail (no HPET, HW-reduced ACPI without a PM timer, no CPUID
    // or hypervisor rate), TimekeeperAdoptLateTscRate registers the TSC after
    // the timer bring-up with the rate it measured (HPET / PM timer / PIT ch2).
    // GAP: until then MonotonicNs() reads 0 on such a box -- revisit only if
    // an early-boot caller needs a clock before the timer bring-up;
    // SpinDeadline keeps busy-waits bounded meanwhile.
    const bool invariant_tsc = arch::CpuHasInvariantTsc();
    if (invariant_tsc || !hpet_ok)
    {
        u64 freq_hz = hpet_tsc_hz;
        if (freq_hz == 0)
        {
            freq_hz = arch::CpuInfoGet().tsc_hz_cpuid;
            if (freq_hz != 0)
            {
                KLOG_WARN_V("time", "TSC rate taken from CPUID 0x15/0x16 (uncalibrated), freq_hz", freq_hz);
            }
        }
        if (freq_hz == 0)
        {
            freq_hz = HypervisorTscHz();
            if (freq_hz != 0)
            {
                KLOG_WARN_V("time", "TSC rate taken from hypervisor CPUID 0x40000010, freq_hz", freq_hz);
            }
        }
        if (freq_hz == 0)
        {
            const TscCalibrationResult cal = CalibrateTscAgainstPmTimer();
            if (cal.status == TscCalibrationStatus::Ok)
            {
                freq_hz = cal.freq_hz;
                KLOG_WARN_V("time", "TSC rate calibrated against the ACPI PM timer, freq_hz", freq_hz);
            }
            else
            {
                ReportCalibrationFailure("TSC calibration against the ACPI PM timer failed", kProbeRefPmTimer, cal);
            }
        }
        if (freq_hz > 0 && !invariant_tsc)
        {
            // GAP: non-invariant TSC as the only clocksource drifts across
            // P-/C-state changes — revisit with a PM-timer clocksource fed
            // by the scheduler tick (wrap accumulation).
            KLOG_WARN("time", "no HPET: using a non-invariant TSC clocksource (rate may drift)");
        }
        if (freq_hz > 0)
        {
            (void)RegisterTscClocksource(freq_hz);
        }
        else
        {
            KLOG_WARN("time", "no TSC frequency available yet; deferring to the timer bring-up rate");
        }
    }
    else
    {
        KLOG_INFO("time", "no invariant TSC; staying on HPET");
    }

    if (!hpet_ok && g_tsc_freq_hz == 0)
    {
        // Neither HPET (no ACPI table, or disabled by HpetInit /
        // HpetSelfTest) nor a known TSC rate yet. Don't register a stub
        // source: MonotonicNs() returning 0 is the "not available" signal
        // until TimekeeperAdoptLateTscRate runs.
        KLOG_WARN("time", "TimekeeperInit: no HPET and no TSC rate; clocksource deferred to the timer bring-up");
        return;
    }

    ClocksourceRefreshCurrent();
    const Clocksource* picked = ClocksourceCurrent();
    if (picked == nullptr)
    {
        KLOG_ERROR("time", "TimekeeperInit: no clocksource selected after register");
        return;
    }

    KLOG_INFO_S("time", "clocksource selected", "name", picked->name);
}

void TimekeeperWatchdogInstall()
{
    const CyclicId id =
        CyclicRegister(CyclicLevel::Lock, kClockWatchdogIntervalTicks, &HpetWatchdogCyclic, nullptr, "clock-watchdog");
    if (id == kInvalidCyclicId)
    {
        KLOG_WARN("time", "clocksource watchdog not installed; a dead HPET is only caught at boot");
    }
}

bool TimekeeperAdoptLateTscRate(u64 freq_hz, bool measured)
{
    if (ClocksourceCurrent() != nullptr || g_tsc_freq_hz != 0)
    {
        return false; // TimekeeperInit already found a rate source
    }
    if (!measured || freq_hz < kMinPlausibleTscHz || freq_hz > kMaxPlausibleTscHz)
    {
        KLOG_WARN_V("time", "timer bring-up TSC rate unusable (not measured or implausible); still no clocksource",
                    freq_hz);
        return false;
    }
    KLOG_WARN_V("time", "TSC rate taken from the timer bring-up measurement, freq_hz", freq_hz);
    if (!arch::CpuHasInvariantTsc())
    {
        KLOG_WARN("time", "no HPET: using a non-invariant TSC clocksource (rate may drift)");
    }
    // No reader has seen a non-zero MonotonicNs() (high-water mark 0), so
    // starting the clock at 0 keeps it monotonic; g_tsc_base_ns stays 0.
    if (!RegisterTscClocksource(freq_hz))
    {
        return false;
    }
    ClocksourceRefreshCurrent();
    const Clocksource* picked = ClocksourceCurrent();
    KLOG_INFO_S("time", "clocksource selected", "name", (picked != nullptr) ? picked->name : "<none>");
    return picked == &g_tsc_clocksource;
}

void TimekeeperResume()
{

    // Continue above everything a reader may have seen: every value
    // MonotonicNs() returned is below the high-water mark plus one step, a
    // reader of a demoted source got at most the floor, and the watchdog's
    // last sample is a clock value readers may have seen.
    u64 resume_ns = __atomic_load_n(&g_mono_high_water, __ATOMIC_ACQUIRE) + kMonoHighWaterStepNs;
    const u64 floor_ns = __atomic_load_n(&g_mono_floor_ns, __ATOMIC_RELAXED);
    if (floor_ns > resume_ns)
    {
        resume_ns = floor_ns;
    }
    if (g_hpet_watchdog.last_clock_ns > resume_ns)
    {
        resume_ns = g_hpet_watchdog.last_clock_ns;
    }

    // HpetResume restarted the counter at 0; the platform restarted the TSC.
    // Rebase both, current or not, so a later switch to either is seamless.
    if (arch::HpetPeriodFemtoseconds() != 0)
    {
        g_hpet_origin_ticks = arch::HpetReadCounter();
        g_hpet_base_ns = resume_ns;
    }
    if (g_tsc_freq_hz != 0)
    {
        g_tsc_boot = ReadTsc();
        g_tsc_base_ns = resume_ns;
    }
    // The tick clocksource needs nothing: TickCount() lives in RAM and
    // continues where it stopped (no ticks while asleep).

    // The watchdog's TSC / tick / clock baselines predate the sleep (the TSC
    // one is now ahead of the restarted TSC): re-prime it so the first
    // post-resume window is not judged against them. Its last clock sample
    // is already folded into resume_ns above.
    g_hpet_watchdog = ClockWatchdog{};

    // CLOCK_BOOTTIME: credit the sleep the RTC measured (the only clock that
    // ran through S3). The sample is consumed, so a repeated resume adds
    // nothing and a resume without a suspend sample credits nothing. No
    // logging here: the UART is re-initialised after ResumePlatform.
    // GAP: RTC has 1 s resolution, so each S3 cycle is counted to within +/-1 s;
    // a DST or manual RTC step while asleep skews it -- revisit with an
    // RTC-alarm-period or ACPI wake-timer measurement.
    const u64 before = g_suspend_rtc_ft;
    g_suspend_rtc_ft = 0;
    const u64 slept = BoottimeSleepDeltaNs(before, RealtimeFiletime());
    const u64 cur = g_boot_sleep_ns;
    __atomic_store_n(&g_boot_sleep_ns, (slept > ~u64{0} - cur) ? ~u64{0} : cur + slept, __ATOMIC_RELEASE);
    g_boot_last_sleep_ns = slept;
}

void TimekeeperSuspend()
{
    g_suspend_rtc_ft = RealtimeFiletime();
}

u64 MonotonicNs()
{
    const Clocksource* cs = ClocksourceCurrent();
    if (cs == nullptr || cs->read_ns == nullptr)
    {
        return 0;
    }
    const u64 now = cs->read_ns();
    if (!__atomic_load_n(&cs->monotonic, __ATOMIC_ACQUIRE))
    {
        // This source was demoted while we read it: don't hand out the dead
        // counter's value below where its replacement starts.
        const u64 floor = __atomic_load_n(&g_mono_floor_ns, __ATOMIC_RELAXED);
        return now < floor ? floor : now;
    }
    // High-water mark (see g_mono_high_water): one shared, read-mostly load
    // per call; a CAS only when `now` passed the mark by a full step. Never
    // a clamp: a read below the mark is returned as is.
    u64 mark = __atomic_load_n(&g_mono_high_water, __ATOMIC_RELAXED);
    while (now >= mark && now - mark >= kMonoHighWaterStepNs)
    {
        if (__atomic_compare_exchange_n(&g_mono_high_water, &mark, now, /*weak=*/true, __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED))
        {
            break;
        }
    }
    return now;
}

u64 ResolutionNs()
{
    const Clocksource* cs = ClocksourceCurrent();
    if (cs == nullptr || cs->resolution_ns == nullptr)
    {
        return 0;
    }
    return cs->resolution_ns();
}

u64 BoottimeOffsetNs()
{
    return __atomic_load_n(&g_boot_sleep_ns, __ATOMIC_ACQUIRE);
}

u64 BoottimeLastSleepNs()
{
    return g_boot_last_sleep_ns;
}

u64 BoottimeNs()
{
    const u64 m = MonotonicNs();
    if (m == 0)
    {
        return 0; // no clocksource: same "not available" signal as MonotonicNs
    }
    const u64 off = BoottimeOffsetNs();
    return off > ~u64{0} - m ? ~u64{0} : m + off;
}

void TimekeeperSelfTest()
{
    arch::SerialWrite("[time] timekeeper self-test: monotonic read + resolution\n");

    if (ClocksourceCurrent() == nullptr)
    {
        // HPET not on this platform — TimekeeperInit logged the
        // warning. Nothing to verify; return without panic so a
        // headless ARM64 / no-HPET configuration still boots.
        arch::SerialWrite("[time] timekeeper self-test SKIPPED (no clocksource).\n");
        return;
    }

    const u64 t0 = MonotonicNs();
    if (t0 == 0)
    {
        core::Panic("time/timekeeper self-test", "MonotonicNs returned 0 with active clocksource");
    }

    // Tiny busy-wait — 1000 reads of HPET counter is plenty to
    // tick at least once on real hardware AND on QEMU.
    for (u64 i = 0; i < 1000; ++i)
    {
        (void)arch::HpetReadCounter();
    }

    const u64 t1 = MonotonicNs();
    if (t1 <= t0)
    {
        core::Panic("time/timekeeper self-test", "MonotonicNs did not advance across busy-wait");
    }

    const u64 res = ResolutionNs();
    if (res == 0)
    {
        core::Panic("time/timekeeper self-test", "ResolutionNs returned 0 with active clocksource");
    }

    arch::SerialWrite("[time] timekeeper self-test OK (monotonic + resolution verified).\n");
}

} // namespace duetos::time
