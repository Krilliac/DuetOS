/*
 * Hosted test: neural_policy cross-task publication (triage S17).
 *
 * Covers: kernel/env/neural_policy.cpp (NeuralPolicyDecideLive,
 * NeuralPolicyReward, NeuralPolicyResetWeights, NeuralPolicyWeightsSnapshot,
 * NeuralPolicyProposalScan, NeuralPolicyActionBreakerTripped).
 *
 * In the kernel, env-monitor decides (writes the decision-context ring,
 * reads w2/b2) while kselfthink rewards (reads the ring, writes w2/b2) and
 * the shell may reset or snapshot, all with no lock. Before the fix the
 * ring slot set `used` before filling `hidden[]` and every shared field was
 * a plain access, so the TSan lane reports data races on g_ctx, g_net and
 * the breaker arrays. This test drives those paths from four threads; under
 * TSan any report fails the run, and in every lane the learned state must
 * stay inside its documented clamps.
 */

#include "host_test_helper.h"

#include "env/neural_policy.h"

#include <atomic>
#include <chrono>
#include <thread>

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::env::AutoAction;
using duetos::env::AutoInputs;
using duetos::env::kB2Clamp;
using duetos::env::kNetHidden;
using duetos::env::kNetOut;
using duetos::env::kW2Clamp;
using duetos::env::NetParams;
using duetos::env::NeuralPolicyActionBreakerTripped;
using duetos::env::NeuralPolicyDecideLive;
using duetos::env::NeuralPolicyProposalScan;
using duetos::env::NeuralPolicyResetWeights;
using duetos::env::NeuralPolicyReward;
using duetos::env::NeuralPolicyWeightsSnapshot;
using duetos::env::PolicyProposal;

namespace
{

AutoInputs MakeInputs(u32 variant)
{
    AutoInputs in = {};
    in.total_frames = 1000u;
    in.cpu_online = 4u;
    switch (variant % 3u)
    {
    case 0: // memory pressure: free 5%
        in.free_frames = 50u;
        break;
    case 1: // thermal throttle
        in.free_frames = 900u;
        in.thermal_throttle = true;
        break;
    default: // cpu saturation: load 2.0 per cpu (Q11)
        in.free_frames = 900u;
        in.loadavg_1min_q11 = 4u * 2u * 2048u;
        break;
    }
    return in;
}

bool WeightsInBounds(const NetParams& p)
{
    for (int j = 0; j < kNetHidden; ++j)
    {
        for (int k = 0; k < kNetOut; ++k)
        {
            if (p.w2[j][k] > kW2Clamp || p.w2[j][k] < -kW2Clamp)
                return false;
        }
    }
    for (int k = 0; k < kNetOut; ++k)
    {
        if (p.b2[k] > kB2Clamp || p.b2[k] < -kB2Clamp)
            return false;
    }
    return true;
}

// A reward for a decision that is still in the ring credits it; once 16
// newer decisions have recycled its slot the reward is a no-op. This is
// the sequential contract the seqlock read path must keep.
void TestSequentialRingContract()
{
    NeuralPolicyResetWeights();
    const NetParams prior = NeuralPolicyWeightsSnapshot();

    (void)NeuralPolicyDecideLive(MakeInputs(0), 1000u);
    NeuralPolicyReward(1000u, AutoAction::MemReclaim, -1);
    const NetParams after = NeuralPolicyWeightsSnapshot();
    EXPECT_TRUE(after.w2[0][0] < prior.w2[0][0]);

    // Recycle every slot with calm decisions (all hidden activations zero).
    NeuralPolicyResetWeights();
    (void)NeuralPolicyDecideLive(MakeInputs(0), 2000u);
    AutoInputs calm = {};
    calm.total_frames = 1000u;
    calm.free_frames = 900u;
    calm.cpu_online = 4u;
    for (u32 i = 1; i <= duetos::env::kLearnCtxRing; ++i)
        (void)NeuralPolicyDecideLive(calm, 2000u + i);
    const NetParams before_stale = NeuralPolicyWeightsSnapshot();
    NeuralPolicyReward(2000u, AutoAction::MemReclaim, -1); // aged out
    const NetParams after_stale = NeuralPolicyWeightsSnapshot();
    EXPECT_EQ(after_stale.w2[0][0], before_stale.w2[0][0]);
    EXPECT_EQ(after_stale.b2[0], before_stale.b2[0]);
    NeuralPolicyResetWeights();
}

void TestConcurrentDecideRewardResetSnapshot()
{
    NeuralPolicyResetWeights();

    constexpr u64 kDecisions = 60000;
    std::atomic<u64> latest{0};
    std::atomic<bool> done{false};

    std::thread decider(
        [&]()
        {
            for (u64 t = 1; t <= kDecisions; ++t)
            {
                (void)NeuralPolicyDecideLive(MakeInputs(static_cast<u32>(t)), t);
                latest.store(t, std::memory_order_release);
            }
            done.store(true, std::memory_order_release);
        });

    u64 rewards = 0;
    std::thread rewarder(
        [&]()
        {
            static constexpr AutoAction kActions[] = {AutoAction::MemReclaim, AutoAction::FootprintTrim,
                                                      AutoAction::ForceHealthScan};
            u64 n = 0;
            while (!done.load(std::memory_order_acquire))
            {
                const u64 t = latest.load(std::memory_order_acquire);
                if (t == 0)
                    continue;
                // Mostly recent ticks (live slots), some just about to be recycled.
                const u64 back = n % 20u;
                const u64 target = t > back ? t - back : t;
                const int reward = static_cast<int>(n % 3u) - 1;
                NeuralPolicyReward(target, kActions[n % 3u], reward);
                ++n;
            }
            rewards = n;
        });

    bool snapshots_ok = true;
    std::thread observer(
        [&]()
        {
            PolicyProposal pr[kNetOut * kNetHidden];
            while (!done.load(std::memory_order_acquire))
            {
                if (!WeightsInBounds(NeuralPolicyWeightsSnapshot()))
                    snapshots_ok = false;
                const u32 n = NeuralPolicyProposalScan(pr, kNetOut * kNetHidden, (latest.load() & 1u) != 0);
                if (n > static_cast<u32>(kNetOut * kNetHidden))
                    snapshots_ok = false;
                (void)NeuralPolicyActionBreakerTripped(AutoAction::MemReclaim, latest.load());
            }
        });

    std::thread resetter(
        [&]()
        {
            while (!done.load(std::memory_order_acquire))
            {
                NeuralPolicyResetWeights();
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        });

    decider.join();
    rewarder.join();
    observer.join();
    resetter.join();

    EXPECT_TRUE(snapshots_ok);
    EXPECT_TRUE(WeightsInBounds(NeuralPolicyWeightsSnapshot()));
    EXPECT_TRUE(rewards > 0);
    NeuralPolicyResetWeights();
}

} // namespace

int main()
{
    TestSequentialRingContract();
    TestConcurrentDecideRewardResetSnapshot();
    return duetos_host_test::finish_main("neural_policy_concurrency");
}
