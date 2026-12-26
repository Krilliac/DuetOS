// Hosted tests for kernel/proc/launch_timing.h, the per-launch phase clock:
// phases are exclusive and sum to the total, nested scopes restore the outer
// phase, an injected delay lands in its own phase only, and a clock that steps
// back never produces a wrapped duration.

#include "host_test_helper.h"

#include "proc/launch_timing.h"

namespace
{

using duetos::u64;
using namespace duetos::core;

u64 g_now = 0;
u64 g_tick = 0; // added on every read, so a spin on the clock ends

u64 FakeClock()
{
    g_now += g_tick;
    return g_now;
}

u64 SumOfPhases(const LaunchTiming& timing)
{
    u64 sum = 0;
    for (duetos::u32 i = 0; i < kLaunchPhaseCount; ++i)
        sum += timing.Ns(static_cast<LaunchPhase>(i));
    return sum;
}

void TestNestedPhasesAreExclusive()
{
    g_now = 1000;
    g_tick = 0;
    LaunchTiming timing(&FakeClock);
    g_now += 5; // Other
    {
        LaunchPhaseScope map(&timing, LaunchPhase::Map);
        g_now += 100;
        {
            LaunchPhaseScope read(&timing, LaunchPhase::Read);
            g_now += 30;
            {
                LaunchPhaseScope hash(&timing, LaunchPhase::Hash);
                g_now += 7;
            }
            g_now += 1;
        }
        g_now += 10;
    }
    (void)timing.Switch(LaunchPhase::Enter);
    g_now += 50;
    (void)timing.Switch(LaunchPhase::Other);
    EXPECT_EQ(timing.Ns(LaunchPhase::Other), 5ULL);
    EXPECT_EQ(timing.Ns(LaunchPhase::Map), 110ULL);
    EXPECT_EQ(timing.Ns(LaunchPhase::Read), 31ULL);
    EXPECT_EQ(timing.Ns(LaunchPhase::Hash), 7ULL);
    EXPECT_EQ(timing.Ns(LaunchPhase::Enter), 50ULL);
    EXPECT_EQ(timing.TotalNs(), 203ULL);
    EXPECT_EQ(SumOfPhases(timing), timing.TotalNs());
}

void TestInjectedDelayStaysInItsPhase()
{
    g_now = 0;
    g_tick = 1;
    LaunchTiming timing(&FakeClock);
    timing.InjectDelay(LaunchPhase::Bind, 1000000);
    for (int i = 0; i < 3; ++i)
    {
        LaunchPhaseScope dll(&timing, LaunchPhase::Dll);
        LaunchPhaseScope bind(&timing, LaunchPhase::Bind);
    }
    EXPECT_TRUE(timing.Ns(LaunchPhase::Bind) >= 1000000ULL);
    EXPECT_TRUE(timing.Ns(LaunchPhase::Bind) < 1000100ULL); // once, not three times
    EXPECT_TRUE(timing.Ns(LaunchPhase::Dll) < 100ULL);
    EXPECT_TRUE(timing.Ns(LaunchPhase::Other) < 100ULL);
    EXPECT_EQ(SumOfPhases(timing), timing.TotalNs());
}

void TestBackwardClockAndNullTiming()
{
    g_now = 500;
    g_tick = 0;
    LaunchTiming timing(&FakeClock);
    g_now = 400; // another CPU's clock is behind
    (void)timing.Switch(LaunchPhase::Map);
    g_now = 520;
    (void)timing.Switch(LaunchPhase::Other);
    EXPECT_EQ(timing.Ns(LaunchPhase::Other), 0ULL);
    EXPECT_EQ(timing.Ns(LaunchPhase::Map), 20ULL);
    EXPECT_EQ(timing.TotalNs(), 20ULL);
    LaunchPhaseScope none(nullptr, LaunchPhase::Map); // must not touch anything
    LaunchTiming unset;
    (void)unset.Switch(LaunchPhase::Map);
    EXPECT_EQ(unset.TotalNs(), 0ULL);
}

} // namespace

int main()
{
    TestNestedPhasesAreExclusive();
    TestInjectedDelayStaysInItsPhase();
    TestBackwardClockAndNullTiming();
    return ::duetos_host_test::finish_main("launch_timing");
}
