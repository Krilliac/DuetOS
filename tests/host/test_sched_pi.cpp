// Hosted unit tests for kernel/sched/pi_policy.h
// (Wave 7 Slice 4: Bounded Priority Inheritance on sched::Mutex — effective
// dispatch band, no-demotion invariants, waiter/multi-mutex recomputation,
// transitive chain bounds & cycle termination, and MLFQ decay suppression).

#include "host_test_helper.h"
#include "sched/pi_policy.h"

#include <array>

using namespace duetos;
using namespace duetos::sched::mlfq;
using namespace duetos::sched::pi;

namespace
{

// Compile-time invariants verifying freestanding constexpr evaluation.
static_assert(kPiNoBoostBand == 0xFFu);
static_assert(kPiNoBoost == kPiNoBoostBand);
static_assert(kPiMaxChainDepth == 8u);
static_assert(!IsValidBoostBand(kPiNoBoostBand));
static_assert(!IsValidBoostBand(kBandCount));
static_assert(IsValidBoostBand(kBandHigh));
static_assert(IsValidBoostBand(kBandLow));

static_assert(EffectiveDispatchBand(kBandLow, kPiNoBoostBand) == kBandLow);
static_assert(EffectiveDispatchBand(kBandLow, kBandHigh) == kBandHigh);
static_assert(EffectiveDispatchBand(kBandHigh, kBandLow) == kBandHigh);
static_assert(EffectiveDispatchBand(99u, kPiNoBoostBand) == kBandLow);

static_assert(CanBoostOwner(kBandHigh, kBandLow));
static_assert(!CanBoostOwner(kBandLow, kBandHigh));
static_assert(!CanBoostOwner(kBandNormal, kBandNormal));

static_assert(
    []()
    {
        const u8 bands[] = {kPiNoBoostBand, kBandNormal, kBandHigh, kBandLow};
        return ComputeOwnerBoostFromWaiters(bands, 4) == kBandHigh &&
               ComputeOwnerBoostFromWaiters(kBandHigh, bands, 4) == kPiNoBoostBand &&
               ComputeOwnerBoostFromWaiters(kBandAboveNormal, bands, 4) == kBandHigh;
    }());

static_assert(
    []()
    {
        const ChainStepResult step = StepChainBoost(0, kBandHigh, kBandLow, kPiNoBoostBand, true);
        return step.boosted && step.new_pi_boost_band == kBandHigh && step.new_effective_dispatch == kBandHigh &&
               step.continue_chain;
    }());

static_assert(
    []()
    {
        const ChainStepResult capped = StepChainBoost(kPiMaxChainDepth, kBandHigh, kBandLow, kPiNoBoostBand, true);
        return !capped.boosted && !capped.continue_chain && capped.new_pi_boost_band == kPiNoBoostBand &&
               capped.new_effective_dispatch == kBandLow;
    }());

static_assert(ShouldSuppressMlfqDecay(kBandLow, kBandHigh));
static_assert(!ShouldSuppressMlfqDecay(kBandNormal, kBandNormal));
static_assert(!ShouldSuppressMlfqDecay(kBandLow, kPiNoBoostBand));

void TestEffectiveDispatchAndBounds()
{
    // Full matrix over valid MLFQ bands and boost candidates [0..kBandCount+2] plus 0xFF.
    for (u8 m = 0; m < kBandCount; ++m)
    {
        EXPECT_EQ(EffectiveDispatchBand(m, kPiNoBoostBand), m);
        EXPECT_FALSE(IsBoostActive(m, kPiNoBoostBand));

        for (u8 p = 0; p < kBandCount; ++p)
        {
            const u8 expected = (p < m) ? p : m;
            EXPECT_EQ(EffectiveDispatchBand(m, p), expected);
            EXPECT_EQ(IsBoostActive(m, p), p < m);
            EXPECT_EQ(CanBoostOwner(p, m), p < m);
        }

        // Values >= kBandCount must never lower or alter the owner's band.
        for (u8 inv = kBandCount; inv <= 6u; ++inv)
        {
            EXPECT_FALSE(IsValidBoostBand(inv));
            EXPECT_EQ(EffectiveDispatchBand(m, inv), m);
            EXPECT_FALSE(IsBoostActive(m, inv));
        }
    }

    // Out-of-range MLFQ inputs clamp symmetrically to kBandLow (3).
    EXPECT_EQ(EffectiveDispatchBand(42u, kPiNoBoostBand), kBandLow);
    EXPECT_EQ(EffectiveDispatchBand(42u, kBandAboveNormal), kBandAboveNormal);
    EXPECT_EQ(EffectiveDispatchBand(42u, kBandCount), kBandLow);
    EXPECT_TRUE(IsBoostActive(42u, kBandAboveNormal));
    EXPECT_FALSE(IsBoostActive(42u, kBandLow));
    EXPECT_TRUE(CanBoostOwner(kBandHigh, 200u));
    EXPECT_FALSE(CanBoostOwner(200u, kBandLow));
}

void TestAccumulateAndComputeOwnerBoost()
{
    u8 best = kPiNoBoostBand;
    best = AccumulateWaiterBand(best, kPiNoBoostBand);
    EXPECT_EQ(best, kPiNoBoostBand);
    best = AccumulateWaiterBand(best, kBandCount);
    EXPECT_EQ(best, kPiNoBoostBand);
    best = AccumulateWaiterBand(best, kBandLow);
    EXPECT_EQ(best, kBandLow);
    best = AccumulateWaiterBand(best, kBandNormal);
    EXPECT_EQ(best, kBandNormal);
    best = AccumulateWaiterBand(best, kPiNoBoostBand);
    EXPECT_EQ(best, kBandNormal);
    best = AccumulateWaiterBand(best, kBandHigh);
    EXPECT_EQ(best, kBandHigh);
    best = AccumulateWaiterBand(best, kBandAboveNormal);
    EXPECT_EQ(best, kBandHigh);

    const u8 empty_arr[] = {kBandHigh};
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(nullptr, 1), kPiNoBoostBand);
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(empty_arr, 0), kPiNoBoostBand);

    const u8 only_invalid[] = {kPiNoBoostBand, kBandCount, 200u};
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(only_invalid, 3), kPiNoBoostBand);
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(kBandLow, only_invalid, 3), kPiNoBoostBand);

    const u8 mixed[] = {kBandLow, kPiNoBoostBand, kBandNormal, kBandAboveNormal};
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(mixed, 4), kBandAboveNormal);
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(kBandLow, mixed, 4), kBandAboveNormal);
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(kBandNormal, mixed, 4), kBandAboveNormal);
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(kBandAboveNormal, mixed, 4), kPiNoBoostBand);
    EXPECT_EQ(ComputeOwnerBoostFromWaiters(kBandHigh, mixed, 4), kPiNoBoostBand);
}

void TestMultiMutexRecomputeSimulation()
{
    // Simulate a task at kBandLow holding M1 (waiter High) and M2 (waiter AboveNormal).
    constexpr u8 kOwnerMlfq = kBandLow;
    std::array<u8, 2> held_mutex_summaries = {kBandHigh, kBandAboveNormal};

    u8 owner_boost = ComputeOwnerBoostFromWaiters(kOwnerMlfq, held_mutex_summaries.data(), held_mutex_summaries.size());
    EXPECT_EQ(owner_boost, kBandHigh);
    EXPECT_EQ(EffectiveDispatchBand(kOwnerMlfq, owner_boost), kBandHigh);

    // Unlock M1 while still holding M2: must step cleanly to AboveNormal (1), not drop to Low (3).
    held_mutex_summaries[0] = kPiNoBoostBand;
    owner_boost = ComputeOwnerBoostFromWaiters(kOwnerMlfq, held_mutex_summaries.data(), held_mutex_summaries.size());
    EXPECT_EQ(owner_boost, kBandAboveNormal);
    EXPECT_EQ(EffectiveDispatchBand(kOwnerMlfq, owner_boost), kBandAboveNormal);

    // Unlock M2: all contention gone -> owner returns to unboosted MLFQ band (Low).
    held_mutex_summaries[1] = kPiNoBoostBand;
    owner_boost = ComputeOwnerBoostFromWaiters(kOwnerMlfq, held_mutex_summaries.data(), held_mutex_summaries.size());
    EXPECT_EQ(owner_boost, kPiNoBoostBand);
    EXPECT_EQ(EffectiveDispatchBand(kOwnerMlfq, owner_boost), kBandLow);

    // Hand-off simulation: #1 waiter (Normal) becomes owner while #2 waiter (High) stays queued.
    const u8 remaining_waiter[] = {kBandHigh};
    const u8 successor_boost = ComputeOwnerBoostFromWaiters(kBandNormal, remaining_waiter, 1);
    EXPECT_EQ(successor_boost, kBandHigh);
    EXPECT_EQ(EffectiveDispatchBand(kBandNormal, successor_boost), kBandHigh);
}

void TestStepChainBoostTwoHopMonotonicAndCycle()
{
    // 2-hop chain: High (0) -> M1 -> Med (2, waiting on M2) -> M2 -> Low (3, running).
    const ChainStepResult hop0 = StepChainBoost(0, kBandHigh, kBandNormal, kPiNoBoostBand, /*owner_is_waiting=*/true);
    EXPECT_TRUE(hop0.boosted);
    EXPECT_TRUE(hop0.continue_chain);
    EXPECT_EQ(hop0.new_pi_boost_band, kBandHigh);
    EXPECT_EQ(hop0.new_effective_dispatch, kBandHigh);

    const ChainStepResult hop1 =
        StepChainBoost(1, hop0.new_effective_dispatch, kBandLow, kPiNoBoostBand, /*owner_is_waiting=*/false);
    EXPECT_TRUE(hop1.boosted);
    EXPECT_FALSE(hop1.continue_chain);
    EXPECT_EQ(hop1.new_pi_boost_band, kBandHigh);
    EXPECT_EQ(hop1.new_effective_dispatch, kBandHigh);

    // Monotonicity: an already-boosted owner (band 0) ignores a weaker waiter (band 2).
    const ChainStepResult non_weakening =
        StepChainBoost(0, kBandNormal, kBandLow, kBandHigh, /*owner_is_waiting=*/true);
    EXPECT_FALSE(non_weakening.boosted);
    EXPECT_FALSE(non_weakening.continue_chain);
    EXPECT_EQ(non_weakening.new_pi_boost_band, kBandHigh);
    EXPECT_EQ(non_weakening.new_effective_dispatch, kBandHigh);

    // Non-demotion: waiter at Low cannot boost AboveNormal owner; invalid stale boost >= band gets normalized.
    const ChainStepResult no_demote =
        StepChainBoost(0, kBandLow, kBandAboveNormal, kBandLow, /*owner_is_waiting=*/true);
    EXPECT_FALSE(no_demote.boosted);
    EXPECT_FALSE(no_demote.continue_chain);
    EXPECT_EQ(no_demote.new_pi_boost_band, kPiNoBoostBand);
    EXPECT_EQ(no_demote.new_effective_dispatch, kBandAboveNormal);

    // Cycle flag terminates propagation immediately without modifying owner state.
    const ChainStepResult cycled = StepChainBoost(0, kBandHigh, kBandLow, kBandNormal, true, /*cycle_detected=*/true);
    EXPECT_FALSE(cycled.boosted);
    EXPECT_FALSE(cycled.continue_chain);
    EXPECT_EQ(cycled.new_pi_boost_band, kBandNormal);
    EXPECT_EQ(cycled.new_effective_dispatch, kBandNormal);
}

void TestChainDepthCapBoundary()
{
    u8 cur_signal = kBandHigh;
    for (u32 depth = 0; depth < kPiMaxChainDepth; ++depth)
    {
        const ChainStepResult step =
            StepChainBoost(depth, cur_signal, kBandLow, kPiNoBoostBand, /*owner_is_waiting=*/true);
        EXPECT_TRUE(step.boosted);
        EXPECT_EQ(step.new_pi_boost_band, kBandHigh);
        EXPECT_EQ(step.new_effective_dispatch, kBandHigh);
        if (depth + 1u < kPiMaxChainDepth)
        {
            EXPECT_TRUE(step.continue_chain);
        }
        else
        {
            EXPECT_FALSE(step.continue_chain);
        }
        cur_signal = step.new_effective_dispatch;
    }

    // Any hop at depth >= kPiMaxChainDepth must refuse to propagate further.
    const ChainStepResult overflow_hop =
        StepChainBoost(kPiMaxChainDepth, cur_signal, kBandLow, kPiNoBoostBand, /*owner_is_waiting=*/true);
    EXPECT_FALSE(overflow_hop.boosted);
    EXPECT_FALSE(overflow_hop.continue_chain);
    EXPECT_EQ(overflow_hop.new_pi_boost_band, kPiNoBoostBand);
    EXPECT_EQ(overflow_hop.new_effective_dispatch, kBandLow);
}

void TestMlfqDecaySuppressionInteraction()
{
    MlfqState owner = MakeInitialState(kBandNormal, 10);
    u8 pi_boost = kBandHigh;

    EXPECT_TRUE(ShouldSuppressMlfqDecay(owner.effective_band, pi_boost));
    EXPECT_EQ(EffectiveDispatchBand(owner.effective_band, pi_boost), kBandHigh);

    // Running longer than Normal quantum while boosted must not decay MLFQ band.
    for (u16 t = 0; t < static_cast<u16>(kBandDemoteTicks[kBandNormal] * 3u); ++t)
    {
        const bool decayed = ShouldSuppressMlfqDecay(owner.effective_band, pi_boost) ? false : OnTickRunning(owner);
        EXPECT_FALSE(decayed);
        EXPECT_EQ(owner.effective_band, kBandNormal);
        EXPECT_EQ(EffectiveDispatchBand(owner.effective_band, pi_boost), kBandHigh);
    }

    // Drop boost on unlock -> owner immediately resumes at kBandNormal and decays to kBandLow cleanly.
    pi_boost = kPiNoBoostBand;
    EXPECT_FALSE(ShouldSuppressMlfqDecay(owner.effective_band, pi_boost));
    EXPECT_EQ(EffectiveDispatchBand(owner.effective_band, pi_boost), kBandNormal);

    for (u16 t = 1; t < kBandDemoteTicks[kBandNormal]; ++t)
    {
        EXPECT_FALSE(OnTickRunning(owner));
    }
    EXPECT_TRUE(OnTickRunning(owner));
    EXPECT_EQ(owner.effective_band, kBandLow);
    EXPECT_EQ(EffectiveDispatchBand(owner.effective_band, pi_boost), kBandLow);

    // Subsequent boost on the already-decayed owner raises dispatch without altering MLFQ base/effective band.
    pi_boost = kBandAboveNormal;
    EXPECT_TRUE(ShouldSuppressMlfqDecay(owner.effective_band, pi_boost));
    EXPECT_EQ(owner.effective_band, kBandLow);
    EXPECT_EQ(EffectiveDispatchBand(owner.effective_band, pi_boost), kBandAboveNormal);
}

} // namespace

int main()
{
    TestEffectiveDispatchAndBounds();
    TestAccumulateAndComputeOwnerBoost();
    TestMultiMutexRecomputeSimulation();
    TestStepChainBoostTwoHopMonotonicAndCycle();
    TestChainDepthCapBoundary();
    TestMlfqDecaySuppressionInteraction();
    return duetos_host_test::finish_main("test_sched_pi");
}
