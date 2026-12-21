// Covers the thread set up by StartHeartbeatThread in
// kernel/diag/heartbeat.cpp (cut out at build time).
//
// The heartbeat reads block devices (boot-slot record, boot-sector health
// checks), and a wedged USB stick can hold one of those reads for ever. The
// hung-task detector exists to report that, so it must keep running while
// the heartbeat is stuck.

#include "core/panic.h"
#include "sched/sched.h"

#include "host_test_helper.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

using duetos::u32;
using duetos::u64;

namespace
{

struct Spawned
{
    duetos::sched::TaskEntry entry;
    std::string name;
};

struct OutOfTime
{
};

std::vector<Spawned> g_spawned;
u64 g_slept_ticks = 0;
u32 g_detector_ticks = 0;

// Ten heartbeat periods of simulated time.
constexpr u64 kRunTicks = 5000;

} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC: %s: %s\n", subsystem, message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry entry, void*, const char* name, TaskPriority)
{
    g_spawned.push_back(Spawned{entry, name});
    return TaskCreateResult{true, static_cast<u64>(g_spawned.size())};
}
void SchedSleepTicks(u64 ticks)
{
    g_slept_ticks += ticks;
    if (g_slept_ticks > kRunTicks)
        throw OutOfTime{};
}
} // namespace duetos::sched

namespace duetos::diag
{
void HungTaskTick()
{
    ++g_detector_ticks;
}
} // namespace duetos::diag

namespace duetos::core
{

namespace
{

[[maybe_unused]] constexpr u64 kHeartbeatTicks = 500;

// The heartbeat, blocked inside a block read: it never comes back to do
// anything else.
void HeartbeatMain(void*) {}

#include "hung_task_watch_main.inc"
} // namespace

#include "hung_task_watch_start.inc"

} // namespace duetos::core

int main()
{
    duetos::core::StartHeartbeatThread();
    bool heartbeat_started = false;
    for (const Spawned& task : g_spawned)
    {
        heartbeat_started = heartbeat_started || task.name == "kheartbeat";
        g_slept_ticks = 0;
        try
        {
            task.entry(nullptr);
        }
        catch (const OutOfTime&)
        {
        }
    }
    EXPECT_TRUE(heartbeat_started);
    // The detector ran on its own cadence with the heartbeat stuck.
    EXPECT_TRUE(g_detector_ticks >= kRunTicks / 500);
    return ::duetos_host_test::finish_main("hung_task_watch");
}
