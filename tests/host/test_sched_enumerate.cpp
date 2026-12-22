// SchedEnumerate (ps, Task Manager, the debugger's lists) reports every task
// once, including one in a wait with no timeout, which is on no run, sleep or
// zombie list.
//
// Compiled verbatim from kernel/sched/sched.cpp: SchedEnumerate.

#include "host_test_helper.h"

#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::sched
{
// The fields the walk reads.
struct Task
{
    u64 id = 0;
    TaskState state = TaskState::Blocked;
    Task* next = nullptr;       // run queue / zombie list
    Task* sleep_next = nullptr; // sleep queue
    Task* all_next = nullptr;   // every task
};
} // namespace duetos::sched

namespace duetos::cpu
{
inline constexpr u32 kSchedBands = 4;
struct PerCpu
{
    sched::Task* runq_head[kSchedBands] = {};
    sched::Task* runq_idle = nullptr;
};
bool BspInstalled()
{
    return true;
}
} // namespace duetos::cpu

namespace
{
int g_lock_depth = 0;
duetos::cpu::PerCpu g_cpus[2];
} // namespace

namespace duetos::arch
{
u32 SmpCpuIdLimit()
{
    return 2;
}
cpu::PerCpu* SmpGetPercpu(u32 id)
{
    return &g_cpus[id];
}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_lock_depth;
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_lock_depth;
}
} // namespace duetos::sync

namespace duetos::sched
{
constinit sync::SpinLock g_sched_lock{};
Task* g_sleep_head = nullptr;
Task* g_zombies = nullptr;
Task* g_all_tasks_head = nullptr;
Task* g_current = nullptr;
// The run, sleep and zombie lists are modelled too: a walk of them alone
// compiles here and fails on the tasks that are on none.

struct Seen
{
    u64 id;
    bool is_running;
};
Seen g_seen[32];
u32 g_seen_count = 0;

Task* Current()
{
    return g_current;
}
Task* RunqHead(cpu::PerCpu* p, u8 band)
{
    return p->runq_head[band];
}
Task* RunqHeadIdle(cpu::PerCpu* p)
{
    return p->runq_idle;
}
void EmitTask(const Task* t, SchedEnumCb, void*, bool is_running)
{
    EXPECT_EQ(g_lock_depth, 1);
    if (g_seen_count < 32u)
        g_seen[g_seen_count++] = Seen{t->id, is_running};
}
void EmitList(Task* head, SchedEnumCb cb, void* cookie, const Task* skip)
{
    for (Task* t = head; t != nullptr; t = t->next)
    {
        if (t != skip)
            EmitTask(t, cb, cookie, false);
    }
}

#include "sched_enumerate.inc"
} // namespace duetos::sched

namespace
{
using duetos::u32;
using duetos::u64;
namespace sched = duetos::sched;

void Ignore(const sched::SchedTaskInfo&, void*) {}

void TestEveryTaskIsListedOnce()
{
    sched::Task tasks[8];
    constexpr u32 kCount = 8;
    for (u32 i = 0; i < kCount; ++i)
    {
        tasks[i].id = i + 1u;
        tasks[i].all_next = (i + 1u < kCount) ? &tasks[i + 1u] : nullptr;
    }
    sched::g_all_tasks_head = tasks;

    // 1: the caller.
    tasks[0].state = sched::TaskState::Running;
    sched::g_current = &tasks[0];
    // 2: ready on a run queue.
    tasks[1].state = sched::TaskState::Ready;
    g_cpus[0].runq_head[1] = &tasks[1];
    // 3: asleep.
    tasks[2].state = sched::TaskState::Sleeping;
    // 4: a wait with a timeout (on the sleep queue and a wait queue).
    tasks[3].state = sched::TaskState::Blocked;
    tasks[2].sleep_next = &tasks[3];
    sched::g_sleep_head = &tasks[2];
    // 5: exited, not yet reaped.
    tasks[4].state = sched::TaskState::Dead;
    sched::g_zombies = &tasks[4];
    // 6: a wait with no timeout (a parked service): on the wait queue only.
    tasks[5].state = sched::TaskState::Blocked;
    // 7: suspended: on the suspended list only.
    tasks[6].state = sched::TaskState::Blocked;
    // 8: running on another CPU.
    tasks[7].state = sched::TaskState::Running;

    sched::SchedEnumerate(&Ignore, nullptr);

    u32 listed[kCount + 1u] = {};
    u32 running = 0;
    for (u32 i = 0; i < sched::g_seen_count; ++i)
    {
        const u64 id = sched::g_seen[i].id;
        EXPECT_TRUE(id >= 1u && id <= kCount);
        if (id >= 1u && id <= kCount)
            ++listed[id];
        if (sched::g_seen[i].is_running)
        {
            ++running;
            EXPECT_EQ(id, 1u);
        }
    }
    for (u32 id = 1; id <= kCount; ++id)
        EXPECT_EQ(listed[id], 1u);
    EXPECT_EQ(running, 1u);
    EXPECT_EQ(g_lock_depth, 0);
}

} // namespace

int main()
{
    TestEveryTaskIsListedOnce();
    return duetos_host_test::finish_main("sched_enumerate");
}
