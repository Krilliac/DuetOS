// Hosted test (L21a, arch-x86-platform:s0ix-wake-attribution): the S0ix
// deep-idle hook could only report EC `_Qxx` wakes. PWRBTN_STS was eaten by
// the SCI handler and turned into a shutdown request, and no RTC alarm was
// ever programmed, so kS0ixWakePowerButton / kS0ixWakeRtc were never
// reported and an S0ix cycle with only those armed ended
// SpuriousWakeExhausted.
//
// Pins the pure pieces: S0ixDecodeWakeCause (power/s0ix_state.h), the armed
// mask applied by the real S0ixCompleteIdleWake (power/s0ix_state.cpp), the
// SCI fixed-event router (acpi/acpi_sci.h: a power-button press during a wake
// capture reaches the wake mask, NOT the shutdown latch) and the state
// machine's Resumed outcome for those causes. Also runs the real
// S0ixSelfTest, which carries the decode leg.

#include "host_test_helper.h"

#include "acpi/acpi_sci.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "power/s0ix_state.h"

#include <cstdio>
#include <cstdlib>

using namespace duetos;
using namespace duetos::power;

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    std::fprintf(stderr, "PANIC %s: %s (%llu)\n", sub, msg, static_cast<unsigned long long>(v));
    std::abort();
}
} // namespace duetos::core

namespace
{

constexpr MwaitPlan kPlan = {true, EncodeMwaitHint(kMwaitCstateC10, 0u), kMwaitEcxBreakOnInterrupt, kMwaitCstateC10, 0u,
                             true};

void TestDecode()
{
    EXPECT_EQ(S0ixDecodeWakeCause(kS0ixWakeNone, true, false), kS0ixWakePowerButton);
    EXPECT_EQ(S0ixDecodeWakeCause(kS0ixWakeNone, false, true), kS0ixWakeRtc);
    EXPECT_EQ(S0ixDecodeWakeCause(kS0ixWakeLid, true, true), kS0ixWakeLid | kS0ixWakePowerButton | kS0ixWakeRtc);
    EXPECT_EQ(S0ixDecodeWakeCause(kS0ixWakeNone, false, false), kS0ixWakeNone);
    EXPECT_EQ(S0ixDecodeWakeCause(0x80000000u, false, false), kS0ixWakeNone); // unknown bits dropped
}

void TestCompleteIdleWakeDropsUnarmed()
{
    const u32 pb = S0ixDecodeWakeCause(kS0ixWakeNone, true, false);
    const u32 rtc = S0ixDecodeWakeCause(kS0ixWakeNone, false, true);
    // Armed: reported.
    EXPECT_EQ(S0ixCompleteIdleWake(kPlan, kS0ixWakePowerButton, 1000, pb, 0).wake_sources, kS0ixWakePowerButton);
    EXPECT_EQ(S0ixCompleteIdleWake(kPlan, kS0ixWakeRtc, 1000, rtc, 0).wake_sources, kS0ixWakeRtc);
    // Not armed: dropped, a spurious wake.
    EXPECT_EQ(S0ixCompleteIdleWake(kPlan, kS0ixWakeLid, 1000, pb, 0).wake_sources, kS0ixWakeNone);
    EXPECT_EQ(S0ixCompleteIdleWake(kPlan, kS0ixWakeLid | kS0ixWakePowerButton, 1000, rtc, 0).wake_sources,
              kS0ixWakeNone);
}

void TestRouter()
{
    // A press during a wake capture is a wake cause and never the shutdown latch.
    acpi::SciPending pend{};
    acpi::SciWakeEvents wake{};
    acpi::AcpiSciRouteFixedEvents(/*capture_pwrbtn=*/true, /*pwrbtn=*/true, /*rtc=*/false, &pend, &wake);
    EXPECT_FALSE(pend.power_button);
    EXPECT_TRUE(wake.power_button);
    EXPECT_FALSE(wake.rtc);

    // Outside a capture the shutdown path is unchanged.
    pend = acpi::SciPending{};
    wake = acpi::SciWakeEvents{};
    acpi::AcpiSciRouteFixedEvents(/*capture_pwrbtn=*/false, /*pwrbtn=*/true, /*rtc=*/false, &pend, &wake);
    EXPECT_TRUE(pend.power_button);
    EXPECT_FALSE(wake.power_button);

    // RTC_STS is a wake cause; with no press the shutdown latch stays clear.
    pend = acpi::SciPending{};
    wake = acpi::SciWakeEvents{};
    acpi::AcpiSciRouteFixedEvents(/*capture_pwrbtn=*/true, /*pwrbtn=*/false, /*rtc=*/true, &pend, &wake);
    EXPECT_FALSE(pend.power_button);
    EXPECT_TRUE(wake.rtc);

    // The router ORs into the latch: a second event does not clear the first.
    acpi::AcpiSciRouteFixedEvents(true, true, false, &pend, &wake);
    EXPECT_TRUE(wake.rtc && wake.power_button);
}

S0ixIdleWakeResult PowerButtonIdle(const MwaitPlan& plan, u32 armed, u32, void*)
{
    return S0ixCompleteIdleWake(plan, armed, 500000ULL, S0ixDecodeWakeCause(kS0ixWakeNone, true, false), 0u);
}

bool Dsm(const Lps0DsmCall& call, void*)
{
    return call.valid;
}

void TestStateMachineResumesOnAttributedWake()
{
    S0ixStateMachine sm{};
    const S0ixPlatformHooks hooks{&Dsm, &PowerButtonIdle, nullptr};
    EXPECT_TRUE(sm.RunCycle(true, kS0ixWakePowerButton, hooks) == S0ixOutcome::Resumed);
    EXPECT_EQ(sm.Stats().last_wake_sources, kS0ixWakePowerButton);
    EXPECT_EQ(sm.Stats().total_spurious_wakes, 0ULL);
    // With only RTC armed the same idle reports nothing: spurious until exhausted.
    S0ixStateMachine sm2{};
    EXPECT_TRUE(sm2.RunCycle(true, kS0ixWakeRtc, hooks) == S0ixOutcome::SpuriousWakeExhausted);
}

// A simulated kernel deep-idle hook: each call idles S0ixDeepIdleWindowNs of
// simulated time (the real hook's window) unless the CMOS alarm, armed by
// PowerEnterS0ix to fire ceil(budget / 1 s) s after arming, lands inside it.
struct AlarmSim
{
    u32 budget_ms = 0u;
    u64 now_ns = 0ULL;
    u64 alarm_ns = 0ULL;
    u32 calls = 0u;
};

S0ixIdleWakeResult AlarmIdle(const MwaitPlan& plan, u32 armed, u32, void* ctx)
{
    auto* sim = static_cast<AlarmSim*>(ctx);
    ++sim->calls;
    const bool want_rtc = (armed & kS0ixWakeRtc) != 0u;
    const u64 window = S0ixDeepIdleWindowNs(sim->budget_ms, want_rtc);
    const u64 start = sim->now_ns;
    const bool fired = want_rtc && sim->alarm_ns != 0ULL && sim->alarm_ns <= start + window;
    sim->now_ns = fired ? (sim->alarm_ns > start ? sim->alarm_ns : start) : start + window;
    return S0ixCompleteIdleWake(plan, armed, sim->now_ns - start, S0ixDecodeWakeCause(kS0ixWakeNone, false, fired), 0u);
}

void TestWindowSizing()
{
    EXPECT_EQ(S0ixDeepIdleWindowNs(0u, false), kS0ixDeepIdleWindowNs);
    EXPECT_EQ(S0ixDeepIdleWindowNs(0u, true), kS0ixDeepIdleWindowNs);
    EXPECT_EQ(S0ixDeepIdleWindowNs(250u, true), 250'000'000ULL); // sub-second: no alarm, the budget
    EXPECT_EQ(S0ixDeepIdleWindowNs(20'000u, false), 20'000'000'000ULL);
    EXPECT_EQ(S0ixDeepIdleWindowNs(20'000u, true), 20'000'000'000ULL + kS0ixRtcAlarmSlackNs);
    EXPECT_EQ(S0ixDeepIdleWindowNs(20'500u, true), 21'000'000'000ULL + kS0ixRtcAlarmSlackNs);
    EXPECT_EQ(S0ixDeepIdleWindowNs(0xFFFFFFFFu, true), 4'294'968ULL * 1'000'000'000ULL + kS0ixRtcAlarmSlackNs);
}

// An idle budget above (max_spurious_wakes + 1) s with only RTC wake armed:
// with fixed 1 s windows RunCycle used up its 16 retries at ~17 s and ended
// SpuriousWakeExhausted before the 20 s alarm, which was never attributed.
void TestLongBudgetRtcWakeAttributed()
{
    constexpr u32 kBudgets[] = {20'000u, 20'500u, 60'000u, 3'000u};
    for (u32 budget_ms : kBudgets)
    {
        AlarmSim sim{};
        sim.budget_ms = budget_ms;
        sim.alarm_ns = ((static_cast<u64>(budget_ms) + 999u) / 1000u) * 1'000'000'000ULL;
        const S0ixPlatformHooks hooks{&Dsm, &AlarmIdle, &sim};
        S0ixStateMachine sm{};
        EXPECT_TRUE(sm.RunCycle(true, kS0ixWakeRtc, hooks, budget_ms) == S0ixOutcome::Resumed);
        EXPECT_EQ(sm.Stats().last_wake_sources, kS0ixWakeRtc);
        EXPECT_EQ(sim.now_ns, sim.alarm_ns);
    }
    // No alarm armed (no RTC in the mask): one call covers the budget, then
    // RunCycle ends on the budget rather than burning every retry.
    AlarmSim sim{};
    sim.budget_ms = 20'000u;
    const S0ixPlatformHooks hooks{&Dsm, &AlarmIdle, &sim};
    S0ixStateMachine sm{};
    EXPECT_TRUE(sm.RunCycle(true, kS0ixWakePowerButton, hooks, 20'000u) == S0ixOutcome::SpuriousWakeExhausted);
    EXPECT_EQ(sim.calls, 1u);
    EXPECT_EQ(sm.Stats().total_budget_expirations, 1ULL);
}

} // namespace

int main()
{
    TestDecode();
    TestCompleteIdleWakeDropsUnarmed();
    TestRouter();
    TestStateMachineResumesOnAttributedWake();
    TestWindowSizing();
    TestLongBudgetRtcWakeAttributed();
    S0ixSelfTest(); // panics (aborts) on any regression, including the decode leg
    return duetos_host_test::finish_main("s0ix_wake_attr_l21a");
}
