#include "diag/boot_observe.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/init.h"
#include "debug/probes.h"
#include "diag/boot_report_verdict.h"
#include "test/smoke_profile.h"
#include "time/timekeeper.h"
#include "util/types.h"

namespace duetos::diag
{

namespace
{

constexpr u32 kPhaseCount = static_cast<u32>(core::Phase::kPhaseCount);

// One row per phase. Written single-threaded during boot by
// BootPhaseEnter; read by the report.
struct PhaseSlot
{
    bool entered;
    u64 enter_ms;  ///< NowMs() at enter; 0 == clock not online yet.
    u64 enter_tsc; ///< TscRead() at enter; ALWAYS captured (TSC is on
                   ///< from reset on every supported part), so phases
                   ///< that start before HPET is calibrated still have
                   ///< a finalize-time duration.
    u64 dur_ms;    ///< Finalised span (next-enter or report); valid iff dur_known.
    u64 dur_tsc;   ///< Same span in TSC ticks; the report converts it for a
                   ///< phase that ended before the TSC rate was known.
    bool dur_known;
};

constexpr u32 kSlowestSteps = 10;

struct StepCost
{
    const char* name; ///< nullptr == free row.
    u64 tsc_ticks;
};

constinit PhaseSlot g_slots[kPhaseCount] = {};
constinit i32 g_active = -1;                      ///< Ordinal of the active phase, -1 == none.
constinit i32 g_last_entered = -1;                ///< For panic attribution.
constinit StepCost g_slowest[kSlowestSteps] = {}; ///< Longest first.
constinit const char* g_step_name = nullptr;      ///< Open step, nullptr == none.
constinit u64 g_step_tsc = 0;                     ///< TscRead() when it was opened.
constinit bool g_suppressed = false;              ///< InitSelfTest plumbing window.
constinit u32 g_stall_phase = kPhaseCount;        ///< == kPhaseCount means disarmed.
constinit u64 g_first_compose_tsc = 0;            ///< 0 == nothing composed yet.

u64 NowMs()
{
    const u64 ns = time::MonotonicNs();
    return ns != 0 ? ns / 1'000'000 : 0;
}

bool UnderSmoke()
{
    return test::SmokeProfileGet() != test::SmokeProfile::None;
}

// Local decimal formatter. serial.h only ships SerialWriteHex; the
// boot report's whole point is human-readable + trivially bash-
// parseable, so a tiny base-10 emitter earns its place here (and
// nowhere else — it stays file-local).
void SerialWriteDec(u64 value)
{
    char buf[21];
    u32 i = sizeof(buf);
    buf[--i] = '\0';
    if (value == 0)
    {
        buf[--i] = '0';
    }
    while (value != 0 && i > 0)
    {
        buf[--i] = static_cast<char>('0' + (value % 10));
        value /= 10;
    }
    arch::SerialWrite(&buf[i]);
}

void EmitDurField(u64 dur_ms, bool known)
{
    if (known)
    {
        SerialWriteDec(dur_ms);
    }
    else
    {
        arch::SerialWrite("unknown");
    }
}

void FinalisePhase(u32 ord, u64 now_ms)
{
    // Three possible duration sources, picked in order of fidelity:
    //   1. ms-clock at both endpoints (HPET online) — most accurate.
    //   2. TSC calibrated NOW — convert enter_tsc -> now_tsc to ms.
    //   3. TSC not yet calibrated (Earlycon..Vfs run before
    //      TimekeeperInit) — emit raw cycles so an operator can at
    //      least see RELATIVE phase cost; convert in post-processing
    //      once g_tsc_freq_hz is known to a follow-up audit.
    enum class DurSource : u8
    {
        Unknown,
        Ms,
        TscMs,
        TscCycles,
    };
    DurSource src = DurSource::Unknown;
    u64 dur = 0;
    u64 cycles = 0;
    if (g_slots[ord].enter_tsc != 0)
    {
        cycles = arch::TscRead() - g_slots[ord].enter_tsc;
    }
    if (now_ms != 0 && g_slots[ord].enter_ms != 0)
    {
        dur = now_ms - g_slots[ord].enter_ms;
        src = DurSource::Ms;
    }
    else if (cycles != 0 && time::TscCalibrated())
    {
        dur = time::TscToNanos(cycles) / 1'000'000;
        src = DurSource::TscMs;
    }
    else if (cycles != 0)
    {
        dur = cycles;
        src = DurSource::TscCycles;
    }
    // dur_ms in the slot table is always in milliseconds — store 0 for
    // the cycles-only path so a later BootReportEmit pass that has
    // since calibrated TSC can re-derive ms from enter_tsc on its own.
    g_slots[ord].dur_ms = (src == DurSource::TscCycles) ? 0 : dur;
    g_slots[ord].dur_tsc = cycles;
    g_slots[ord].dur_known = (src == DurSource::Ms || src == DurSource::TscMs);

    // Hold g_serial_lock for the whole sentinel so a concurrent AP-
    // bringup / klog / stress line can't slice it. Pre-fix: an AP's
    // `[sched/smp] calling SchedStartIdle ...` (which IS line-guarded)
    // landed BETWEEN our `[boot] phase=` and the phase name, producing
    // `[boot] phase=[sched/smp] calling SchedStartIdle ...` (observed
    // 2026-05-22 on claude/assembly-files-review-ju0dI, hid the actual
    // order of events when chasing an intermittent #PF).
    arch::SerialLineGuard guard;
    arch::SerialWrite("[boot] phase=");
    arch::SerialWrite(core::PhaseName(static_cast<core::Phase>(ord)));
    arch::SerialWrite(" complete t=");
    SerialWriteDec(now_ms);
    arch::SerialWrite(" dur=");
    switch (src)
    {
    case DurSource::Ms:
        SerialWriteDec(dur);
        arch::SerialWrite("ms");
        break;
    case DurSource::TscMs:
        SerialWriteDec(dur);
        arch::SerialWrite("ms(tsc)");
        break;
    case DurSource::TscCycles:
        SerialWriteDec(dur);
        arch::SerialWrite("cyc(pre-clock)");
        break;
    case DurSource::Unknown:
        arch::SerialWrite("unknown");
        break;
    }
    arch::SerialWrite("\n");
}

void CloseStep()
{
    if (g_step_name != nullptr)
    {
        BootStepRecord(g_step_name, arch::TscRead() - g_step_tsc);
        g_step_name = nullptr;
    }
}

} // namespace

void BootObserveSetStallPhase(core::Phase phase)
{
    g_stall_phase = static_cast<u32>(phase);
}

void BootObserveSuppress(bool on)
{
    g_suppressed = on;
}

bool BootObserveIsSuppressed()
{
    return g_suppressed;
}

core::Phase BootPhaseCurrent()
{
    return g_last_entered >= 0 ? static_cast<core::Phase>(g_last_entered) : core::Phase::Earlycon;
}

void BootPhaseEnter(core::Phase phase)
{
    const u32 ord = static_cast<u32>(phase);
    if (ord >= kPhaseCount || g_suppressed)
    {
        return;
    }

    CloseStep();
    const u64 now = NowMs();

    // A phase is active until the NEXT phase enters — the real boot
    // work is the imperative code between RunPhase calls, not the
    // near-instant dispatch. Finalise the previous span here.
    if (g_active >= 0 && static_cast<u32>(g_active) != ord)
    {
        FinalisePhase(static_cast<u32>(g_active), now);
    }

    g_slots[ord].entered = true;
    g_slots[ord].enter_ms = now;
    // TSC is the only monotonic source running before HPET is
    // calibrated; capturing it unconditionally lets FinalisePhase
    // emit a meaningful duration for the early phases (Earlycon ..
    // Vfs) once the calibration completes mid-boot.
    g_slots[ord].enter_tsc = arch::TscRead();
    g_active = static_cast<i32>(ord);
    g_last_entered = static_cast<i32>(ord);

    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[boot] phase=");
        arch::SerialWrite(core::PhaseName(phase));
        arch::SerialWrite(" begin\n");
    }

    // Debug injection: prove the wedge path. Spinning here produces no
    // serial progress, so the existing init-wedge detector in
    // arch/x86_64/timer.cpp trips after ~15 s and calls
    // BootWatchdogOnWedge() → structured STUCK + TestExit under smoke.
    if (g_stall_phase == ord)
    {
        {
            arch::SerialLineGuard guard;
            arch::SerialWrite("[boot] phase=");
            arch::SerialWrite(core::PhaseName(phase));
            arch::SerialWrite(" STALL-INJECTED (debug boot-stall=)\n");
        }
        for (;;)
        {
            asm volatile("pause" ::: "memory");
        }
    }
}

void BootPhaseFailed(core::Phase phase, u32 errcode)
{
    if (g_suppressed)
    {
        return;
    }
    const u8 ec = EncodeExit(BootExitCode::PhaseInitFail, phase);
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[boot] phase=");
        arch::SerialWrite(core::PhaseName(phase));
        arch::SerialWrite(" FAIL ec=");
        arch::SerialWriteHex(ec);
        arch::SerialWrite(" err=");
        arch::SerialWriteHex(errcode);
        arch::SerialWrite("\n");
    }

    // Bare-metal / interactive boots keep their current behaviour: the
    // imperative path uses `RESULT_LOG_AND_DROP` on the RunPhase Result
    // (documented "log and continue" policy in `util/result_check.h`),
    // so we only escalate under a smoke profile, where a structured
    // exit code beats the harness waiting out the full wall timeout.
    if (UnderSmoke())
    {
        arch::TestExit(ec);
    }
}

// GAP: rides the existing init-wedge detector, which only arms once
// the timer IRQ is firing (~Phase::Apic onward). A wedge strictly
// before the timer is up stays owned by the triple-fault domain and
// the early-console path — there is no periodic context to observe it
// from. Revisit only if a pre-timer hang ever needs a structured
// code (would need a non-timer observation point).
void BootWatchdogOnWedge()
{
    if (g_active < 0)
    {
        return;
    }
    const core::Phase phase = static_cast<core::Phase>(g_active);
    const u8 ec = EncodeExit(BootExitCode::HungInPhase, phase);
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[boot] phase=");
        arch::SerialWrite(core::PhaseName(phase));
        arch::SerialWrite(" STUCK ec=");
        arch::SerialWriteHex(ec);
        arch::SerialWrite(" (init-wedge: no serial progress)\n");
    }

    // Under a smoke profile, fail fast with the structured code. On
    // real hardware we only warn — the existing init-wedge mechanism
    // owns escalation there (init-wedge-panic=N), and we must not
    // halt a merely-slow box.
    if (UnderSmoke())
    {
        arch::TestExit(ec);
    }
}

void BootStepMark(const char* name)
{
    if (g_suppressed)
    {
        return;
    }
    CloseStep();
    g_step_name = name;
    g_step_tsc = arch::TscRead();
}

void BootStepRecord(const char* name, u64 tsc_ticks)
{
    if (name == nullptr || g_suppressed)
    {
        return;
    }
    u32 at = kSlowestSteps;
    while (at > 0 && (g_slowest[at - 1].name == nullptr || tsc_ticks > g_slowest[at - 1].tsc_ticks))
    {
        --at;
    }
    if (at == kSlowestSteps)
    {
        return;
    }
    for (u32 i = kSlowestSteps - 1; i > at; --i)
    {
        g_slowest[i] = g_slowest[i - 1];
    }
    g_slowest[at] = {name, tsc_ticks};
}

void BootMarkFirstCompose()
{
    if (g_first_compose_tsc == 0)
    {
        g_first_compose_tsc = arch::TscRead();
    }
}

void BootReportEmit()
{
    CloseStep();
    const u64 now = NowMs();

    // Finalise the phase still active at the sentinel (typically
    // Userland) so its span shows in both the ladder and the report.
    if (g_active >= 0)
    {
        FinalisePhase(static_cast<u32>(g_active), now);
        g_active = -1;
    }

    // Selftest tally combines initcall registry records with any out-of-band
    // `kBootSelftestFail` probe fires so failing void `DUETOS_BOOT_SELFTEST`
    // checks flip `fail` and `result=fail` cleanly instead of reporting green.
    // Pre-compute every field before acquiring `arch::SerialLineGuard` so we
    // never nest locks, probe/initcall queries, or KLOG inside the serial
    // critical section, and emit the entire `[boot-report]` block atomically
    // starting on a fresh line so no concurrent AP/kheartbeat write can slice
    // a sentinel mid-line and trip strict verdict parsers (`malformed_boot_report`).
    u32 initcall_pass = 0;
    u32 initcall_fail = 0;
    const u32 n = core::InitcallCount();
    for (u32 i = 0; i < n; ++i)
    {
        const core::InitcallRecord* rec = core::InitcallGet(i);
        if (rec == nullptr || rec->invoke_count == 0)
        {
            continue;
        }
        if (rec->ran_ok)
        {
            ++initcall_pass;
        }
        else
        {
            ++initcall_fail;
        }
    }
    const BootReportSummary summary = SummarizeBootReport(initcall_pass, initcall_fail, debug::BootSelftestFailCount());
    const char* result_str = BootReportResultString(summary);
    // Both totals are measured from the first phase's TSC: the clocksource
    // comes up part-way through the boot, after the first compose. The rate is
    // the LAPIC-timer bring-up's; the timekeeper registers none without an
    // invariant TSC.
    const u64 first_tsc = g_slots[static_cast<u32>(core::Phase::Earlycon)].enter_tsc;
    const u64 tsc_khz = arch::TimerTscFrequencyHz() / 1000;
    const bool total_known = first_tsc != 0 && tsc_khz != 0;
    const u64 total_ms = total_known ? (arch::TscRead() - first_tsc) / tsc_khz : 0;
    const bool compose_known = total_known && g_first_compose_tsc > first_tsc;
    const u64 compose_ms = compose_known ? (g_first_compose_tsc - first_tsc) / tsc_khz : 0;

    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("\n[boot-report] begin\n");
        for (u32 p = 0; p < kPhaseCount; ++p)
        {
            if (!g_slots[p].entered)
            {
                continue;
            }
            const char* phase_name = core::PhaseName(static_cast<core::Phase>(p));
            arch::SerialWrite("[boot-report] phase=");
            arch::SerialWrite(phase_name);
            arch::SerialWrite(" dur_ms=");
            if (!g_slots[p].dur_known && g_slots[p].dur_tsc != 0 && tsc_khz != 0)
            {
                SerialWriteDec(g_slots[p].dur_tsc / tsc_khz);
            }
            else
            {
                EmitDurField(g_slots[p].dur_ms, g_slots[p].dur_known);
            }
            arch::SerialWrite("\n");
        }
        for (u32 i = 0; i < kSlowestSteps && g_slowest[i].name != nullptr && tsc_khz != 0; ++i)
        {
            arch::SerialWrite("[boot-report] slow_step=");
            arch::SerialWrite(g_slowest[i].name);
            arch::SerialWrite(" ms=");
            SerialWriteDec(g_slowest[i].tsc_ticks / tsc_khz);
            arch::SerialWrite("\n");
        }
        arch::SerialWrite("[boot-report] selftests pass=");
        SerialWriteDec(summary.selftest_pass);
        arch::SerialWrite(" fail=");
        SerialWriteDec(summary.selftest_fail);
        arch::SerialWrite("\n");
        if (compose_known)
        {
            arch::SerialWrite("[boot-report] first_compose_ms=");
            SerialWriteDec(compose_ms);
            arch::SerialWrite("\n");
        }
        arch::SerialWrite("[boot-report] total_ms=");
        if (total_known)
        {
            SerialWriteDec(total_ms);
        }
        else
        {
            arch::SerialWrite("unknown");
        }
        arch::SerialWrite("\n");
        arch::SerialWrite("[boot-report] result=");
        arch::SerialWrite(result_str);
        arch::SerialWrite("\n");
        arch::SerialWrite("[boot-report] end\n");
    }
}

} // namespace duetos::diag
