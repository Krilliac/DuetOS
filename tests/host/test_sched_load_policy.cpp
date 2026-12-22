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

// Four cores of two threads: CPU n pairs with n ^ 1.
constexpr u32 kPairs[32] = {1u << 1, 1u << 0, 1u << 3, 1u << 2, 1u << 5, 1u << 4, 1u << 7, 1u << 6};
constexpr u32 kNoMates[32] = {};
constexpr u32 kAll = ~0u;

void TestPickIdleCpu()
{
    struct Row
    {
        const char* what;
        load::WakePlacement in;
        u32 want;
    };
    const Row rows[] = {
        {"previous CPU idle: stay", {2, 0xFF, kAll, kAll, 0, kPairs}, 2},
        {"previous CPU idle, sibling busy: still stay", {2, 0xF7, kAll, kAll, 0, kPairs}, 2},
        {"previous CPU runs a hog, nothing queued: leave it", {2, 0xF0, kAll, kAll, 0, kPairs}, 4},
        {"idle sibling of a busy core loses to an idle core", {0, 0x32, kAll, kAll, 0, kPairs}, 4},
        {"only a sibling is idle: take it", {0, 0x02, kAll, kAll, 0, kPairs}, 1},
        {"search wraps past the last CPU", {6, 0x03, kAll, kAll, 0, kPairs}, 0},
        {"nothing idle", {3, 0, kAll, kAll, 0, kPairs}, load::kNoIdleCpu},
        {"idle CPUs all forbidden", {3, 0xF0, 0x0F, kAll, 0, kPairs}, load::kNoIdleCpu},
        {"previous CPU idle but forbidden", {4, 0xF0, 0xC0, kAll, 0, kPairs}, 6},
        {"idle sibling the task may not use still counts as idle", {0, 0x34, 0x14, kAll, 0, kPairs}, 4},
        {"idle thread in the cluster beats an idle core outside", {0, 0xF2, kAll, 0x0F, 0, kPairs}, 1},
        {"no idle CPU in the cluster: go outside", {0, 0xE0, kAll, 0x0F, 0, kPairs}, 6},
        {"P-core before E-core", {0, 0x3C, kAll, kAll, 0x0C, kNoMates}, 4},
        {"only E-cores idle: use one", {0, 0x0C, kAll, kAll, 0x0C, kNoMates}, 2},
        {"unknown previous CPU", {~0u, 0x06, kAll, kAll, 0, kNoMates}, 1},
        {"CPU 31", {0, 1u << 31, kAll, kAll, 0, kNoMates}, 31},
        {"after CPU 31", {31, 1u << 5, kAll, kAll, 0, kNoMates}, 5},
    };
    for (const Row& r : rows)
    {
        const u32 got = load::PickIdleCpu(r.in);
        if (got != r.want)
        {
            std::fprintf(stderr, "%s:%d: FAIL: %s: got %u, want %u\n", __FILE__, __LINE__, r.what, got, r.want);
            ++::duetos_host_test::failure_count();
        }
    }

    // Whatever the masks, the answer is idle and allowed, and there is an
    // answer whenever such a CPU exists.
    u32 seed = 1;
    const auto next = [&seed]
    {
        seed = static_cast<u32>((static_cast<std::uint64_t>(seed) * 48271u) % 2147483647u);
        return seed;
    };
    for (u32 i = 0; i < 20000; ++i)
    {
        const load::WakePlacement w = {next() % 33u, next(), next(), next(), next(), kPairs};
        const u32 got = load::PickIdleCpu(w);
        const u32 usable = w.idle & w.allowed;
        if (usable == 0)
        {
            EXPECT_EQ(got, load::kNoIdleCpu);
        }
        else
        {
            EXPECT_TRUE(got < 32u && ((usable >> got) & 1u) != 0u);
        }
    }

    // Successive wakes from one busy CPU, each claiming the CPU it got, land
    // on different cores before any core gets a second task.
    u32 idle = 0xFC;
    u32 cores = 0;
    for (u32 i = 0; i < 3; ++i)
    {
        const u32 got = load::PickIdleCpu({0, idle, kAll, kAll, 0, kPairs});
        idle &= ~(1u << got);
        cores |= 1u << (got / 2);
    }
    EXPECT_EQ(cores, 0b1110u);
}

void TestTickWantsPass()
{
    // Every combination, against the rule written out the long way.
    for (u32 bits = 0; bits < 16; ++bits)
    {
        const bool idle = (bits & 1) != 0;
        const bool must_leave = (bits & 2) != 0;
        const bool local_work = (bits & 4) != 0;
        const bool peer_work = (bits & 8) != 0;
        bool want = false;
        if (must_leave)
        {
            want = true;
        }
        if (local_work)
        {
            want = true;
        }
        if (idle && peer_work)
        {
            want = true;
        }
        EXPECT_EQ(load::TickWantsPass({idle, must_leave, local_work, peer_work, 1}), want);
        EXPECT_TRUE(load::TickWantsPass({idle, must_leave, local_work, peer_work, load::kTickSafetyPeriod}));
    }

    // One task alone on a CPU: the safety pass is all that is left.
    u32 since = 0;
    u32 passes = 0;
    for (u32 tick = 0; tick < 100; ++tick)
    {
        ++since;
        if (load::TickWantsPass({false, false, false, true, since}))
        {
            ++passes;
            since = 0;
        }
    }
    EXPECT_EQ(passes, 100 / load::kTickSafetyPeriod);
}

// Longest streak a tick-counting lockup detector sees over `ticks` ticks of one
// task on a CPU. `passes_work` false: the task keeps the scheduler out.
u32 LongestStreak(u32 ticks, bool passes_work, bool local_work)
{
    u32 since = 0;
    u32 streak = 0;
    u32 longest = 0;
    for (u32 t = 0; t < ticks; ++t)
    {
        streak = load::RunsAloneByChoice(since == 0 && t != 0, local_work) ? 0 : streak + 1;
        longest = (streak > longest) ? streak : longest;
        ++since;
        if (load::TickWantsPass({false, false, local_work, false, since}) && passes_work)
        {
            since = 0;
        }
    }
    return longest;
}

void TestRunsAloneByChoice()
{
    EXPECT_TRUE(LongestStreak(1000, true, false) <= load::kTickSafetyPeriod);
    // Scheduler kept out, with and without waiting work: a lockup.
    EXPECT_EQ(LongestStreak(1000, false, false), 1000u);
    EXPECT_EQ(LongestStreak(1000, false, true), 1000u);
    // The scheduler runs but leaves others waiting for this one: still counted.
    EXPECT_EQ(LongestStreak(1000, true, true), 1000u);
}

void TestYieldStaysOnCpu()
{
    EXPECT_TRUE(load::YieldStaysOnCpu(true, false, true));
    // A preempted task is placed like a woken one: an idle CPU may take it.
    EXPECT_FALSE(load::YieldStaysOnCpu(false, false, true));
    // Queued on a parking CPU, or one it may not use, it would never run.
    EXPECT_FALSE(load::YieldStaysOnCpu(true, true, true));
    EXPECT_FALSE(load::YieldStaysOnCpu(true, false, false));
}

} // namespace

int main()
{
    TestBalanceCadence();
    TestPickIdleCpu();
    TestYieldStaysOnCpu();
    TestTickWantsPass();
    TestRunsAloneByChoice();
    return duetos_host_test::finish_main("sched_load_policy");
}
