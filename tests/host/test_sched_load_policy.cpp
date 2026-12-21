// Host tests for kernel/sched/sched_load_policy.h.

#include "host_test_helper.h"

#include "sched/sched_load_policy.h"

#include <cstdint>
#include <vector>

namespace
{

using namespace duetos;
namespace load = duetos::sched::load;

// Passes one CPU runs when its timer samples the shared tick count as listed.
u32 PassesFor(u32 cpu_id, u64 period, const std::vector<u64>& samples)
{
    u64 last = load::BalancePeriodIndex(samples.front(), cpu_id, period);
    u32 passes = 0;
    for (const u64 now : samples)
    {
        const u64 index = load::BalancePeriodIndex(now, cpu_id, period);
        if (load::BalanceDue(index, last, false))
        {
            ++passes;
            last = index;
        }
    }
    return passes;
}

void TestBalanceCadence()
{
    constexpr u64 kPeriod = 8;
    for (u32 cpu = 0; cpu < 32; ++cpu)
    {
        // In step with the boot CPU: one pass per period.
        std::vector<u64> steady;
        for (u64 t = 1000; t <= 1000 + 10 * kPeriod; ++t)
        {
            steady.push_back(t);
        }
        EXPECT_EQ(PassesFor(cpu, kPeriod, steady), 10u);

        // Reading every value twice must not double the passes, and reading
        // only odd or only even values must not lose any: with an exact-tick
        // test half of the CPUs would never balance here.
        std::vector<u64> doubled;
        std::vector<u64> odd;
        std::vector<u64> even;
        for (const u64 t : steady)
        {
            doubled.push_back(t);
            doubled.push_back(t);
            ((t & 1) != 0 ? odd : even).push_back(t);
        }
        EXPECT_EQ(PassesFor(cpu, kPeriod, doubled), 10u);
        EXPECT_TRUE(PassesFor(cpu, kPeriod, odd) >= 9u);
        EXPECT_TRUE(PassesFor(cpu, kPeriod, even) >= 9u);
    }

    // CPUs change period on different ticks.
    u32 changed_on[8] = {};
    for (u32 cpu = 0; cpu < 8; ++cpu)
    {
        for (u64 t = 801; t <= 808; ++t)
        {
            if (load::BalancePeriodIndex(t, cpu, 8) != load::BalancePeriodIndex(t - 1, cpu, 8))
            {
                ++changed_on[t - 801];
            }
        }
    }
    for (const u32 n : changed_on)
    {
        EXPECT_EQ(n, 1u);
    }

    // A forced pass runs whatever the period says; without one an unchanged
    // period never does.
    EXPECT_TRUE(load::BalanceDue(5, 5, true));
    EXPECT_FALSE(load::BalanceDue(5, 5, false));
    EXPECT_TRUE(load::BalanceDue(6, 5, false));
    EXPECT_EQ(load::BalancePeriodIndex(123, 4, 0), 0u);
}

} // namespace

int main()
{
    TestBalanceCadence();
    return duetos_host_test::finish_main("sched_load_policy");
}
