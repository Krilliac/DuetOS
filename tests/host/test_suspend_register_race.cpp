// Drivers register their sleep hooks from their own tasks: the boot thread
// (nvme, ahci, net), the i2c-hid task, the heartbeat (watchdog) and
// env-monitor (power button). Two that register at the same moment must both
// end up in the table. A lost entry is a controller that is not prepared for
// S3, or a watchdog that keeps counting through the sleep.
//
// PowerSuspendRegister and its table are compiled from kernel/power/suspend.cpp.

#include "host_test_helper.h"

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

#include "power/suspend.h"

#define KLOG_WARN_S(subsys, msg, label, str) ((void)0)

namespace duetos::power
{
namespace
{
#include "srr_tables.inc"
} // namespace
#include "srr_register.inc"
} // namespace duetos::power

using namespace duetos_host_test;
using duetos::u32;
using namespace duetos::power;

namespace
{

constexpr u32 kThreads = 4;
constexpr u32 kPerThread = kMaxParticipants / kThreads;
constexpr u32 kRounds = 400;

const char* const kNames[kMaxParticipants] = {"a", "b", "c", "d", "e", "f", "g", "h",
                                              "i", "j", "k", "l", "m", "n", "o", "p"};

SuspendVerdict Prepare()
{
    return SuspendVerdict::Ready;
}
void Resume() {}

void Reset()
{
    for (u32 i = 0; i < kMaxParticipants; ++i)
        g_participants[i] = {};
    g_participant_count = 0;
}

// Every name registered once, complete, and nothing else published.
bool TableComplete()
{
    if (g_participant_count != kMaxParticipants)
        return false;
    for (const char* name : kNames)
    {
        u32 seen = 0;
        for (u32 i = 0; i < g_participant_count; ++i)
        {
            const bool whole = g_participants[i].resume == &Resume && g_participants[i].prepare == &Prepare;
            seen += (g_participants[i].name == name && whole) ? 1u : 0u;
        }
        if (seen != 1u)
            return false;
    }
    return true;
}

} // namespace

int main()
{
    // One task after the other, to the last slot and one past it.
    Reset();
    EXPECT_FALSE(PowerSuspendRegister(nullptr, &Prepare, &Resume));
    EXPECT_FALSE(PowerSuspendRegister("x", &Prepare, nullptr));
    EXPECT_EQ(g_participant_count, 0u);
    for (const char* name : kNames)
        EXPECT_TRUE(PowerSuspendRegister(name, &Prepare, &Resume));
    EXPECT_TRUE(TableComplete());
    EXPECT_FALSE(PowerSuspendRegister("one-too-many", &Prepare, &Resume));
    EXPECT_TRUE(TableComplete());

    // A task that took a lower slot and has not filled it yet. Registration
    // comes back only when its own hooks are in the part of the table the
    // suspend path reads: the watchdog starts its timer right after.
    Reset();
    g_participants[0].name = "slow";
    std::atomic<bool> back{false};
    std::atomic<bool> accepted{false};
    std::thread late(
        [&]
        {
            accepted.store(PowerSuspendRegister("late", &Prepare, &Resume));
            back.store(true);
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_FALSE(back.load());
    EXPECT_EQ(__atomic_load_n(&g_participant_count, __ATOMIC_SEQ_CST), 0u);
    g_participants[0].prepare = &Prepare;
    __atomic_store_n(&g_participants[0].resume, &Resume, __ATOMIC_SEQ_CST);
    late.join();
    EXPECT_TRUE(accepted.load());
    EXPECT_EQ(g_participant_count, 2u);
    EXPECT_TRUE(g_participants[1].resume == &Resume && g_participants[1].prepare == &Prepare);

    // Four tasks at once.
    u32 broken_rounds = 0;
    u32 refused = 0;
    for (u32 round = 0; round < kRounds; ++round)
    {
        Reset();
        std::atomic<bool> go{false};
        std::atomic<u32> failed{0};
        std::vector<std::thread> tasks;
        for (u32 t = 0; t < kThreads; ++t)
        {
            tasks.emplace_back(
                [&, t]
                {
                    while (!go.load(std::memory_order_acquire))
                    {
                    }
                    for (u32 i = 0; i < kPerThread; ++i)
                    {
                        if (!PowerSuspendRegister(kNames[t * kPerThread + i], &Prepare, &Resume))
                            failed.fetch_add(1);
                    }
                });
        }
        go.store(true, std::memory_order_release);
        for (std::thread& task : tasks)
            task.join();
        refused += failed.load();
        broken_rounds += TableComplete() ? 0u : 1u;
    }
    EXPECT_EQ(refused, 0u);
    EXPECT_EQ(broken_rounds, 0u);
    return finish_main("suspend_register_race");
}
