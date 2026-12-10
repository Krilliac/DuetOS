// tests/host/test_neural_policy_threshold_exact.cpp
//
// Regression for the former neural_policy.cpp GAP "thresholds are exact
// only to the Q16 LSB": the imitation net must agree with the autonomic
// rule's integer predicates BIT-EXACTLY, including the sub-LSB bands
//   - free fraction in [0.10, 0.100006)   (b1[0] = 6554 is 0.100006)
//   - load-per-cpu in (1.0, 1.0 + 1 LSB)  (truncating Q16 division)
// where the pre-fix feature extraction disagreed with the rule.
//
// The rule predicates are restated here from kernel/env/autonomic.cpp
// (AutonomicEvaluate, rules 1 and 4) because autonomic.cpp cannot link
// into a host test; the expressions are copied verbatim so a drift in
// either side shows up as a mismatch.

#include "host_test_helper.h"

#include "env/neural_policy.h"

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::env::AutoAction;
using duetos::env::AutoActionSet;
using duetos::env::AutoInputs;
using duetos::env::ExtractFeatures;
using duetos::env::kMemPressurePctFree;
using duetos::env::kNetIn;
using duetos::env::NeuralPolicyDecide;
using duetos::env::NeuralPolicyResetWeights;

namespace
{

bool Has(const AutoActionSet& s, AutoAction a)
{
    for (u32 i = 0; i < s.count; ++i)
    {
        if (s.actions[i] == a)
        {
            return true;
        }
    }
    return false;
}

// autonomic.cpp rule 1 (level predicate).
bool RuleMemPressure(const AutoInputs& in)
{
    return in.total_frames != 0 && (in.free_frames * 100u) / in.total_frames < kMemPressurePctFree;
}

// autonomic.cpp rule 4 (level predicate); kQ11One = 2048.
bool RuleCpuSaturated(const AutoInputs& in)
{
    constexpr u32 kQ11One = 2048;
    return (in.cpu_online != 0) && (in.loadavg_1min_q11 > in.cpu_online * kQ11One);
}

AutoInputs Healthy()
{
    AutoInputs in = {};
    in.free_frames = 900u;
    in.total_frames = 1000u;
    in.cpu_online = 4u;
    in.loadavg_1min_q11 = 0u;
    in.thermal_throttle = false;
    return in;
}

} // namespace

int main()
{
    NeuralPolicyResetWeights(); // the imitation prior

    // ----- The exact sub-LSB mem case: free/total == 0.10 exactly -----
    // 65536 / 10 = 6553.6 floors to 6553 < 6554, so the old extraction
    // fired MemReclaim while the rule (10% is NOT < 10%) did not.
    {
        AutoInputs in = Healthy();
        in.free_frames = 1u;
        in.total_frames = 10u;
        EXPECT_FALSE(RuleMemPressure(in));
        i32 feat[kNetIn] = {};
        ExtractFeatures(in, feat);
        EXPECT_EQ(feat[0], 6554); // snapped onto the threshold
        EXPECT_FALSE(Has(NeuralPolicyDecide(in), AutoAction::MemReclaim));

        // One frame less is genuinely below 10%: both fire.
        in.free_frames = 0u;
        EXPECT_TRUE(RuleMemPressure(in));
        EXPECT_TRUE(Has(NeuralPolicyDecide(in), AutoAction::MemReclaim));
    }

    // ----- Exhaustive mem sweep: net == rule for every (free, total) ---
    {
        u32 mismatches = 0;
        for (u64 total = 1u; total <= 1200u; ++total)
        {
            for (u64 free = 0u; free <= total; ++free)
            {
                AutoInputs in = Healthy();
                in.free_frames = free;
                in.total_frames = total;
                const bool net = Has(NeuralPolicyDecide(in), AutoAction::MemReclaim);
                if (net != RuleMemPressure(in))
                {
                    ++mismatches;
                }
            }
        }
        EXPECT_EQ(mismatches, 0u);
    }

    // ----- The exact sub-LSB load case: ratio in (1.0, 1.0 + 1 LSB) -----
    // cpu=33, loadavg = 33*2048 + 1 (Q11): ratio*65536 = 65536.97, which
    // the truncating division floors to exactly 1.0 -> the old net did
    // not fire ForceHealthScan while the rule did.
    {
        AutoInputs in = Healthy();
        in.cpu_online = 33u;
        in.loadavg_1min_q11 = 33u * 2048u + 1u;
        EXPECT_TRUE(RuleCpuSaturated(in));
        i32 feat[kNetIn] = {};
        ExtractFeatures(in, feat);
        EXPECT_EQ(feat[2], 65537); // snapped one LSB above 1.0
        EXPECT_TRUE(Has(NeuralPolicyDecide(in), AutoAction::ForceHealthScan));

        // Exactly 1.0 per CPU is NOT saturated (strict >): neither fires.
        in.loadavg_1min_q11 = 33u * 2048u;
        EXPECT_FALSE(RuleCpuSaturated(in));
        EXPECT_FALSE(Has(NeuralPolicyDecide(in), AutoAction::ForceHealthScan));
    }

    // ----- Exhaustive load sweep around the 1.0-per-CPU edge ----------
    {
        u32 mismatches = 0;
        for (u32 cpus = 1u; cpus <= 256u; ++cpus)
        {
            const u32 edge = cpus * 2048u;
            for (u32 load = (edge > 64u ? edge - 64u : 0u); load <= edge + 64u; ++load)
            {
                AutoInputs in = Healthy();
                in.cpu_online = cpus;
                in.loadavg_1min_q11 = load;
                const bool net = Has(NeuralPolicyDecide(in), AutoAction::ForceHealthScan);
                if (net != RuleCpuSaturated(in))
                {
                    ++mismatches;
                }
            }
        }
        EXPECT_EQ(mismatches, 0u);
    }

    return ::duetos_host_test::finish_main("test_neural_policy_threshold_exact");
}
