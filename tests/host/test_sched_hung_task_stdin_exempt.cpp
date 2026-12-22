// A task parked on its process's console-stdin wait queue (an interactive
// shell waiting for a keystroke) is not hung, and only that wait is exempt:
// the same process blocked anywhere else is still reported. A wait queue
// marked idle_wait is skipped too.
//
// Compiled verbatim from kernel/sched/sched.cpp: SchedSnapshotBlockedTasks,
// the hung-task detector's source of blocked tasks.

#include "host_test_helper.h"

#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::core
{
struct Process
{
    struct StdinRing
    {
        sched::WaitQueue waiters;
    };
    StdinRing stdin_ring;
    sched::WaitQueue other_waiters; // a mutex, pipe or file-lock queue
};
} // namespace duetos::core

namespace duetos::cpu
{
bool BspInstalled()
{
    return true;
}
} // namespace duetos::cpu

namespace
{
int g_lock_depth = 0;
} // namespace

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
// The fields the scan reads.
struct Task
{
    TaskState state = TaskState::Blocked;
    u64 block_start_tick = 100;
    bool hung_task_exempt = false;
    core::Process* process = nullptr;
    WaitQueue* waiting_on = nullptr;
    u64 id = 0;
    const char* name = "";
    Task* all_next = nullptr;
};

namespace
{
constinit sync::SpinLock g_sched_lock{};
Task* g_all_tasks_head = nullptr;
} // namespace

#include "sched_snapshot_blocked.inc"
} // namespace duetos::sched

namespace
{
using duetos::u64;
namespace core = duetos::core;
namespace sched = duetos::sched;

void Link(sched::Task* tasks, u64 count)
{
    for (u64 i = 0; i < count; ++i)
    {
        tasks[i].id = i + 1u;
        tasks[i].all_next = (i + 1u < count) ? &tasks[i + 1u] : nullptr;
    }
    sched::g_all_tasks_head = tasks;
}

void TestOnlyTheStdinWaitIsExempt()
{
    core::Process shell{};
    core::Process other{};
    sched::WaitQueue kernel_queue{};

    sched::Task tasks[5];
    // 1: the shell waiting for a keystroke -> exempt.
    tasks[0].process = &shell;
    tasks[0].waiting_on = &shell.stdin_ring.waiters;
    // 2: a second thread of the same process on another queue -> reported.
    tasks[1].process = &shell;
    tasks[1].waiting_on = &shell.other_waiters;
    // 3: waiting on ANOTHER process's stdin queue -> reported.
    tasks[2].process = &other;
    tasks[2].waiting_on = &shell.stdin_ring.waiters;
    // 4: a kernel task (no process) -> reported, no null dereference.
    tasks[3].waiting_on = &kernel_queue;
    // 5: blocked on no queue at all -> reported.
    tasks[4].process = &shell;
    Link(tasks, 5u);

    sched::SchedBlockedTaskInfo out[8] = {};
    const u64 n = sched::SchedSnapshotBlockedTasks(out, 8u);
    EXPECT_EQ(n, 4u);
    for (u64 i = 0; i < n && i < 4u; ++i)
        EXPECT_EQ(out[i].id, i + 2u);
    EXPECT_EQ(g_lock_depth, 0);
}

// The exempt task takes no room in a short output buffer.
void TestExemptTaskDoesNotConsumeCapacity()
{
    core::Process shell{};
    sched::WaitQueue kernel_queue{};
    sched::Task tasks[2];
    tasks[0].process = &shell;
    tasks[0].waiting_on = &shell.stdin_ring.waiters;
    tasks[1].waiting_on = &kernel_queue;
    Link(tasks, 2u);

    sched::SchedBlockedTaskInfo out[1] = {};
    EXPECT_EQ(sched::SchedSnapshotBlockedTasks(out, 1u), 1u);
    EXPECT_EQ(out[0].id, 2u);
    EXPECT_EQ(g_lock_depth, 0);
}

// A queue marked idle_wait (an endless wait for an exit, or for nothing) is
// not a hang; the same kind of queue without the mark is.
void TestIdleWaitQueueIsNotReported()
{
    sched::WaitQueue parked{};
    parked.idle_wait = true;
    sched::WaitQueue unmarked{};
    sched::Task tasks[2];
    tasks[0].waiting_on = &parked;
    tasks[1].waiting_on = &unmarked;
    Link(tasks, 2u);

    sched::SchedBlockedTaskInfo out[4] = {};
    EXPECT_EQ(sched::SchedSnapshotBlockedTasks(out, 4u), 1u);
    EXPECT_EQ(out[0].id, 2u);
    EXPECT_EQ(g_lock_depth, 0);
}

} // namespace

int main()
{
    TestIdleWaitQueueIsNotReported();
    TestOnlyTheStdinWaitIsExempt();
    TestExemptTaskDoesNotConsumeCapacity();
    return duetos_host_test::finish_main("sched_hung_task_stdin_exempt");
}
