// Hosted unit tests for kernel/sched/mlfq_policy.h
// (T8-01-followon: MLFQ behavioral aging, CPU-bound decay, interactive boost,
// starvation promotion, runtime priority-class sync, and tick wraparound).

#include "host_test_helper.h"
#include "sched/mlfq_policy.h"

using namespace duetos;
using namespace duetos::sched::mlfq;

namespace
{

void TestBand2CpuHogDemotesAndHoldsFloor()
{
    MlfqState hog = MakeInitialState(kBandNormal, 100);
    EXPECT_EQ(hog.base_band, kBandNormal);
    EXPECT_EQ(hog.effective_band, kBandNormal);
    EXPECT_EQ(hog.ticks_in_band, static_cast<u16>(0));
    EXPECT_EQ(hog.enqueued_at_tick, 100ULL);

    // Must remain in band 2 for the first (kBandDemoteTicks[2] - 1) ticks.
    for (u16 tick = 1; tick < kBandDemoteTicks[kBandNormal]; ++tick)
    {
        EXPECT_FALSE(OnTickRunning(hog));
        EXPECT_EQ(hog.effective_band, kBandNormal);
        EXPECT_EQ(hog.ticks_in_band, tick);
    }

    // Demotes to band 3 (floor) on tick kBandDemoteTicks[2], resetting ticks_in_band.
    EXPECT_TRUE(OnTickRunning(hog));
    EXPECT_EQ(hog.effective_band, kBandLow);
    EXPECT_EQ(hog.base_band, kBandNormal);
    EXPECT_EQ(hog.ticks_in_band, static_cast<u16>(0));

    // Additional CPU burn stays pinned at band 3 and never reports demotion.
    for (u16 tick = 1; tick <= 32; ++tick)
    {
        EXPECT_FALSE(OnTickRunning(hog));
        EXPECT_EQ(hog.effective_band, kBandLow);
        EXPECT_EQ(hog.ticks_in_band, tick);
    }
}

void TestBand0MonotonicDecayAndInteractiveRecovery()
{
    MlfqState high = MakeInitialState(kBandHigh, 50);
    EXPECT_EQ(high.base_band, kBandHigh);
    EXPECT_EQ(high.effective_band, kBandHigh);

    // Sustained CPU burn demotes 0 -> 1 -> 2 -> 3 monotonically.
    for (u8 expected = kBandHigh; expected < kBandLow; ++expected)
    {
        const u16 quantum = kBandDemoteTicks[expected];
        EXPECT_TRUE(quantum > 0);
        if (quantum == 0)
        {
            return;
        }
        for (u16 i = 0; i + 1 < quantum; ++i)
        {
            EXPECT_FALSE(OnTickRunning(high));
            EXPECT_EQ(high.effective_band, expected);
        }
        EXPECT_TRUE(OnTickRunning(high));
        EXPECT_EQ(high.effective_band, static_cast<u8>(expected + 1u));
        EXPECT_EQ(high.ticks_in_band, static_cast<u16>(0));
    }

    // Floor reached: further ticks do not demote past kBandLow.
    EXPECT_FALSE(OnTickRunning(high));
    EXPECT_EQ(high.effective_band, kBandLow);
    EXPECT_EQ(high.ticks_in_band, static_cast<u16>(1));

    // Voluntary block/sleep wake restores effective_band all the way to base_band (0)
    // and clears ticks_in_band.
    EXPECT_TRUE(OnVoluntaryBlockWake(high));
    EXPECT_EQ(high.effective_band, kBandHigh);
    EXPECT_EQ(high.base_band, kBandHigh);
    EXPECT_EQ(high.ticks_in_band, static_cast<u16>(0));

    // Calling OnVoluntaryBlockWake when already at base_band is idempotent (false).
    EXPECT_FALSE(OnVoluntaryBlockWake(high));
    EXPECT_EQ(high.effective_band, kBandHigh);
}

void TestYieldDoesNotResetDemotionOrBoost()
{
    // Part 1: partial quantum + repeated SchedYield still demotes on schedule.
    MlfqState hog = MakeInitialState(kBandNormal, 10);
    const u16 half = static_cast<u16>(kBandDemoteTicks[kBandNormal] / 2u);
    for (u16 i = 0; i < half; ++i)
    {
        EXPECT_FALSE(OnTickRunning(hog));
    }
    const u16 saved_ticks = hog.ticks_in_band;
    EXPECT_EQ(saved_ticks, half);

    // Yielding mid-quantum MUST NOT reset ticks_in_band or grant boost.
    OnYield(hog);
    EXPECT_EQ(hog.effective_band, kBandNormal);
    EXPECT_EQ(hog.ticks_in_band, saved_ticks);

    // Remaining ticks still trigger demotion at the exact original budget.
    for (u16 i = half; i + 1 < kBandDemoteTicks[kBandNormal]; ++i)
    {
        EXPECT_FALSE(OnTickRunning(hog));
        OnYield(hog);
    }
    EXPECT_TRUE(OnTickRunning(hog));
    EXPECT_EQ(hog.effective_band, kBandLow);
    EXPECT_EQ(hog.ticks_in_band, static_cast<u16>(0));

    // Part 2: yielding after demotion MUST NOT promote back to band 2.
    EXPECT_FALSE(OnTickRunning(hog));
    EXPECT_EQ(hog.ticks_in_band, static_cast<u16>(1));
    for (u32 y = 0; y < 10; ++y)
    {
        OnYield(hog);
        EXPECT_EQ(hog.effective_band, kBandLow);
        EXPECT_EQ(hog.ticks_in_band, static_cast<u16>(1));
    }

    // Re-enqueuing on preemption/yield with unchanged base_band MUST also
    // preserve demotion and ticks_in_band.
    EXPECT_FALSE(SyncBaseBand(hog, kBandNormal));
    EXPECT_EQ(hog.effective_band, kBandLow);
    EXPECT_EQ(hog.ticks_in_band, static_cast<u16>(1));
}

void TestInteractiveBand2BeatsDemotedBand2CpuHog()
{
    MlfqState cpu_hog = MakeInitialState(kBandNormal, 200);
    MlfqState interactive = MakeInitialState(kBandNormal, 200);

    // CPU hog burns its band-2 quantum without blocking -> demoted to band 3.
    for (u16 i = 0; i < kBandDemoteTicks[kBandNormal]; ++i)
    {
        (void)OnTickRunning(cpu_hog);
    }
    EXPECT_EQ(cpu_hog.effective_band, kBandLow);

    // Interactive task ran 1 tick, blocked on I/O, and woke back up -> band 2.
    EXPECT_FALSE(OnTickRunning(interactive));
    EXPECT_FALSE(OnVoluntaryBlockWake(interactive));
    EXPECT_EQ(interactive.effective_band, kBandNormal);
    EXPECT_EQ(interactive.ticks_in_band, static_cast<u16>(0));

    // Freshly-ready band-2 interactive task strictly outranks demoted band-2 hog.
    EXPECT_TRUE(Outranks(interactive.effective_band, cpu_hog.effective_band));
    EXPECT_FALSE(Outranks(cpu_hog.effective_band, interactive.effective_band));
    EXPECT_FALSE(Outranks(interactive.effective_band, interactive.effective_band));

    // Simulate highest-band-first runqueue selection: band 2 drains before band 3.
    u32 band_counts[kBandCount] = {0, 0, 0, 0};
    ++band_counts[cpu_hog.effective_band];
    ++band_counts[interactive.effective_band];
    u8 selected = kBandCount;
    for (u8 b = 0; b < kBandCount; ++b)
    {
        if (band_counts[b] != 0)
        {
            selected = b;
            break;
        }
    }
    EXPECT_EQ(selected, kBandNormal);
    EXPECT_EQ(selected, interactive.effective_band);
}

void TestStarvationAgingStepByStepAndBaseCeiling()
{
    // (1) HIGH (base_band == 0) demoted all the way to band 3 recovers step-by-step:
    //     3 -> 2 -> 1 -> 0, one step per kAgePromoteTicks interval, then stops at 0.
    MlfqState high = MakeInitialState(kBandHigh, 1000);
    for (u8 b = kBandHigh; b < kBandLow; ++b)
    {
        for (u16 i = 0; i < kBandDemoteTicks[b]; ++i)
        {
            (void)OnTickRunning(high);
        }
    }
    EXPECT_EQ(high.effective_band, kBandLow);
    OnEnqueued(high, 1000);

    u64 now = 1000;
    for (u8 expected_after = 2; expected_after < kBandCount; --expected_after)
    {
        // One tick shy of kAgePromoteTicks must NOT promote.
        EXPECT_FALSE(ShouldAgePromote(high, now + kAgePromoteTicks - 1));
        EXPECT_FALSE(TryAgePromote(high, now + kAgePromoteTicks - 1));
        EXPECT_EQ(high.effective_band, static_cast<u8>(expected_after + 1u));

        // At exact kAgePromoteTicks, promotes by exactly 1 band and resets timer.
        now += kAgePromoteTicks;
        EXPECT_TRUE(ShouldAgePromote(high, now));
        EXPECT_TRUE(TryAgePromote(high, now));
        EXPECT_EQ(high.effective_band, expected_after);
        EXPECT_EQ(high.ticks_in_band, static_cast<u16>(0));
        EXPECT_EQ(high.enqueued_at_tick, now);

        // Immediately re-checking at the same tick must NOT double-promote.
        EXPECT_FALSE(TryAgePromote(high, now));

        if (expected_after == 0)
        {
            break;
        }
    }
    EXPECT_EQ(high.effective_band, kBandHigh);

    // At base_band, no further aging ever occurs.
    EXPECT_FALSE(TryAgePromote(high, now + 10 * kAgePromoteTicks));
    EXPECT_EQ(high.effective_band, kBandHigh);

    // (2) BELOW_NORMAL / IDLE_PRIORITY_CLASS (base_band == 3) MUST NEVER promote above band 3.
    MlfqState below = MakeInitialState(kBandLow, 500);
    EXPECT_FALSE(ShouldAgePromote(below, 500 + kAgePromoteTicks));
    EXPECT_FALSE(TryAgePromote(below, 500 + 100 * kAgePromoteTicks));
    EXPECT_EQ(below.effective_band, kBandLow);
    EXPECT_FALSE(OnVoluntaryBlockWake(below));
    EXPECT_EQ(below.effective_band, kBandLow);

    // (3) NORMAL (base_band == 2) demoted to 3 promotes back to 2 and STOPS at 2
    //     (never surpasses base_band to band 1 or band 0).
    MlfqState normal = MakeInitialState(kBandNormal, 700);
    for (u16 i = 0; i < kBandDemoteTicks[kBandNormal]; ++i)
    {
        (void)OnTickRunning(normal);
    }
    EXPECT_EQ(normal.effective_band, kBandLow);
    OnEnqueued(normal, 700);
    EXPECT_TRUE(TryAgePromote(normal, 700 + kAgePromoteTicks));
    EXPECT_EQ(normal.effective_band, kBandNormal);
    EXPECT_FALSE(TryAgePromote(normal, 700 + 10 * kAgePromoteTicks));
    EXPECT_EQ(normal.effective_band, kBandNormal);
}

void TestPriorityClassChangeImmediatelyUpdatesBands()
{
    // Demote a NORMAL task to band 3 and accumulate ticks.
    MlfqState st = MakeInitialState(kBandNormal, 42);
    for (u16 i = 0; i < kBandDemoteTicks[kBandNormal]; ++i)
    {
        (void)OnTickRunning(st);
    }
    EXPECT_FALSE(OnTickRunning(st));
    EXPECT_EQ(st.effective_band, kBandLow);
    EXPECT_EQ(st.ticks_in_band, static_cast<u16>(1));

    // Unchanged priority class -> returns false, preserves demotion and ticks.
    EXPECT_FALSE(SyncBaseBand(st, kBandNormal));
    EXPECT_EQ(st.base_band, kBandNormal);
    EXPECT_EQ(st.effective_band, kBandLow);
    EXPECT_EQ(st.ticks_in_band, static_cast<u16>(1));

    // Raising class via SetPriorityClass(ABOVE_NORMAL) snaps immediately.
    EXPECT_TRUE(SyncBaseBand(st, kBandAboveNormal));
    EXPECT_EQ(st.base_band, kBandAboveNormal);
    EXPECT_EQ(st.effective_band, kBandAboveNormal);
    EXPECT_EQ(st.ticks_in_band, static_cast<u16>(0));

    // Lowering class via SetPriorityClass(BELOW_NORMAL) snaps immediately.
    EXPECT_FALSE(OnTickRunning(st));
    EXPECT_EQ(st.ticks_in_band, static_cast<u16>(1));
    EXPECT_TRUE(SyncBaseBand(st, kBandLow));
    EXPECT_EQ(st.base_band, kBandLow);
    EXPECT_EQ(st.effective_band, kBandLow);
    EXPECT_EQ(st.ticks_in_band, static_cast<u16>(0));

    // Defensive clamping of out-of-range inputs.
    MlfqState corrupt = {.base_band = 99, .effective_band = 77, .ticks_in_band = 5, ._pad = 0, .enqueued_at_tick = 0};
    EXPECT_TRUE(SyncBaseBand(corrupt, 200));
    EXPECT_EQ(corrupt.base_band, kBandLow);
    EXPECT_EQ(corrupt.effective_band, kBandLow);
    EXPECT_EQ(corrupt.ticks_in_band, static_cast<u16>(0));
}

void TestTickWraparoundSaturatingCountersAndSweepPhase()
{
    constexpr u64 kMaxU64 = ~u64{0};

    // ElapsedTicks normal cases.
    EXPECT_EQ(ElapsedTicks(0, 0), 0ULL);
    EXPECT_EQ(ElapsedTicks(100, 100), 0ULL);
    EXPECT_EQ(ElapsedTicks(125, 100), 25ULL);

    // ElapsedTicks backwards / future timestamps clamp to 0 without underflow.
    EXPECT_EQ(ElapsedTicks(99, 100), 0ULL);
    EXPECT_EQ(ElapsedTicks(0, 1), 0ULL);
    EXPECT_EQ(ElapsedTicks(kMaxU64, 0), 0ULL);

    // ElapsedTicks across UINT64_MAX -> 0 wraparound boundary.
    EXPECT_EQ(ElapsedTicks(0, kMaxU64), 1ULL);
    EXPECT_EQ(ElapsedTicks(15, kMaxU64 - 9u), 25ULL);
    EXPECT_EQ(ElapsedTicks(kAgePromoteTicks - 1u, kMaxU64), kAgePromoteTicks);

    // Starvation aging across 64-bit tick wraparound.
    MlfqState st = MakeInitialState(kBandNormal, kMaxU64 - 9u);
    for (u16 i = 0; i < kBandDemoteTicks[kBandNormal]; ++i)
    {
        (void)OnTickRunning(st);
    }
    EXPECT_EQ(st.effective_band, kBandLow);
    OnEnqueued(st, kMaxU64 - 9u);

    EXPECT_FALSE(TryAgePromote(st, 14)); // elapsed = 24 < 25
    EXPECT_EQ(st.effective_band, kBandLow);

    EXPECT_TRUE(TryAgePromote(st, 15)); // elapsed = 25 >= 25
    EXPECT_EQ(st.effective_band, kBandNormal);
    EXPECT_EQ(st.enqueued_at_tick, 15ULL);

    // Saturating ticks_in_band at floor band: never wraps u16 back to 0.
    MlfqState sat = MakeInitialState(kBandLow, 0);
    sat.ticks_in_band = static_cast<u16>(kTicksInBandMax - 1u);
    EXPECT_FALSE(OnTickRunning(sat));
    EXPECT_EQ(sat.ticks_in_band, kTicksInBandMax);
    EXPECT_FALSE(OnTickRunning(sat));
    EXPECT_EQ(sat.ticks_in_band, kTicksInBandMax);
    EXPECT_EQ(sat.effective_band, kBandLow);

    // ShouldRunAgeSweep phase-shifts across CPUs and handles UINT64_MAX safely.
    for (u32 cpu = 0; cpu < 8; ++cpu)
    {
        u32 fires = 0;
        for (u64 t = 0; t < kAgeSweepIntervalTicks; ++t)
        {
            if (ShouldRunAgeSweep(t, cpu))
            {
                ++fires;
            }
        }
        EXPECT_EQ(fires, 1u);

        u32 fires_near_wrap = 0;
        for (u64 offset = 0; offset < kAgeSweepIntervalTicks; ++offset)
        {
            const u64 t = (kMaxU64 - kAgeSweepIntervalTicks) + 1u + offset;
            if (ShouldRunAgeSweep(t, cpu))
            {
                ++fires_near_wrap;
            }
        }
        EXPECT_EQ(fires_near_wrap, 1u);
    }
}

} // namespace

int main()
{
    TestBand2CpuHogDemotesAndHoldsFloor();
    TestBand0MonotonicDecayAndInteractiveRecovery();
    TestYieldDoesNotResetDemotionOrBoost();
    TestInteractiveBand2BeatsDemotedBand2CpuHog();
    TestStarvationAgingStepByStepAndBaseCeiling();
    TestPriorityClassChangeImmediatelyUpdatesBands();
    TestTickWraparoundSaturatingCountersAndSweepPhase();
    return ::duetos_host_test::finish_main("test_mlfq_aging");
}
