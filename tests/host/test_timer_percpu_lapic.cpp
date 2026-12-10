// tests/host/test_timer_percpu_lapic.cpp
//
// Regression for the former timer.h GAP "per-package LAPIC frequency
// variance -- recalibrate per CPU": pins the pure decision
// TimerSelectPerCpuLapicTicks that LapicTimerStartOnCurrent uses on each
// AP to choose between the BSP calibration and the AP's own two-sample
// re-measurement.

#include "host_test_helper.h"

#include "arch/x86_64/timer.h"

namespace arch = duetos::arch;

using duetos::u32;

int main()
{
    constexpr u32 kBsp = 625000u; // 1 GHz bus / 16, per 10 ms

    // Homogeneous package: samples agree with each other and with the BSP
    // (within 2%) -> the BSP value is kept bit-identically.
    {
        bool own = true;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 624000u, 626000u, &own), kBsp);
        EXPECT_FALSE(own);
    }

    // Real per-package variance: both samples agree (~5% slower bus) and
    // differ from the BSP beyond the band -> the AP's own mean is used.
    {
        bool own = false;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 593000u, 595000u, &own), 594000u);
        EXPECT_TRUE(own);
    }

    // Noisy window (one sample interrupted / preempted): the samples
    // disagree with each other -> fall back to the BSP value.
    {
        bool own = true;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 590000u, 700000u, &own), kBsp);
        EXPECT_FALSE(own);
    }

    // A failed measurement (0 = no AP-safe reference / window timed out).
    {
        bool own = true;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 0u, 600000u, &own), kBsp);
        EXPECT_FALSE(own);
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 0u, 0u, &own), kBsp);
        EXPECT_FALSE(own);
    }

    // Implausible (> 2x off the BSP) even when self-consistent: a broken
    // measurement, not package variance -> BSP value.
    {
        bool own = true;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 1300000u, 1301000u, &own), kBsp);
        EXPECT_FALSE(own);
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 300000u, 300100u, &own), kBsp);
        EXPECT_FALSE(own);
    }

    // Exactly 2x / exactly half are still inside the plausibility band.
    {
        bool own = false;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 1250000u, 1250000u, &own), 1250000u);
        EXPECT_TRUE(own);
        own = false;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 312500u, 312500u, &own), 312500u);
        EXPECT_TRUE(own);
    }

    // Defensive: no BSP calibration -> never invent a rate.
    {
        bool own = true;
        EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(0u, 600000u, 600000u, &own), 0u);
        EXPECT_FALSE(own);
    }

    // Null out_own is allowed; usable in a constant expression.
    static_assert(arch::TimerSelectPerCpuLapicTicks(kBsp, 594000u, 594000u) == 594000u,
                  "constexpr per-CPU LAPIC selection");
    EXPECT_EQ(arch::TimerSelectPerCpuLapicTicks(kBsp, 594000u, 594000u), 594000u);

    return ::duetos_host_test::finish_main("test_timer_percpu_lapic");
}
