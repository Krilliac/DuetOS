// SPDX-License-Identifier: MIT
//
// Single-task scheduler model for test_storage_wait_lost_wake.cpp. The wait
// primitives under test are the production bodies from kernel/sched/sched.cpp
// (host_kernel_function); this header supplies the state they touch and lets a
// test run a "peer CPU" event at the two moments that matter:
//   g_at_sched_lock  as the waiter acquires g_sched_lock to enqueue itself,
//                    i.e. after its last look at the device and before it is
//                    on the wait queue. A wake sent here finds an empty queue.
//   g_while_asleep   once the waiter is enqueued and off the CPU.
// g_slept_ticks counts the timer ticks spent blocked: 0 when a wake (or a
// sequence check) ended the wait, the full timeout when nothing did.
#pragma once

#include "core/panic.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>

namespace duetos::core
{
void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void PanicWithValue(const char* subsystem, const char* message, u64)
{
    Panic(subsystem, message);
}
} // namespace duetos::core

namespace duetos::cpu
{
inline u32 CriticalNesting()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::sched
{
// Only the fields the wait primitives read or write (production: sched.cpp).
struct Task
{
    TaskState state;
    u64 wake_tick;
    u64 block_start_tick;
    Task* next;
    WaitQueue* waiting_on;
    bool wake_by_timeout;
};

inline sync::SpinLock g_sched_lock = {};
inline Task g_task = {};
inline u64 g_tick_now = 1000;
inline u64 g_slept_ticks = 0;
inline u32 g_blocks = 0;
inline void (*g_at_sched_lock)() = nullptr;
inline void (*g_while_asleep)() = nullptr;

inline void ModelReset()
{
    g_task = Task{};
    g_task.state = TaskState::Running;
    g_slept_ticks = 0;
    g_blocks = 0;
    g_at_sched_lock = nullptr;
    g_while_asleep = nullptr;
}

inline Task* Current()
{
    return &g_task;
}
void SchedYield() {}
inline void SchedCpuIncBlocked() {}
inline void SchedCpuIncSleeping() {}
inline void SleepqueueInsert(Task*) {}
inline u64 ClampRelativeWaitTicks(u64 ticks)
{
    return ticks;
}
inline u64 RelativeDeadlineFromNow(u64 now, u64 ticks)
{
    return now + ticks;
}

u64 WaitQueueWakeAll(WaitQueue* wq)
{
    u64 woken = 0;
    while (wq->head != nullptr)
    {
        Task* t = wq->head;
        wq->head = t->next;
        t->next = nullptr;
        t->waiting_on = nullptr;
        t->wake_by_timeout = false;
        t->state = TaskState::Running;
        ++woken;
    }
    wq->tail = nullptr;
    return woken;
}

inline void ScheduleLockedHandoff(sync::IrqFlags)
{
    ++g_blocks;
    if (g_while_asleep != nullptr)
    {
        auto* event = g_while_asleep;
        g_while_asleep = nullptr;
        event();
    }
    if (g_task.state == TaskState::Running)
        return; // explicitly woken
    // Nobody woke the task: the timer expires its deadline.
    g_slept_ticks += g_task.wake_tick - g_tick_now;
    g_tick_now = g_task.wake_tick;
    WaitQueueWakeAll(g_task.waiting_on);
    g_task.wake_by_timeout = true;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (&lock == &sched::g_sched_lock && sched::g_at_sched_lock != nullptr)
    {
        auto* event = sched::g_at_sched_lock;
        sched::g_at_sched_lock = nullptr;
        event();
    }
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
void SpinLockAssertHeld(const SpinLock&) {}
} // namespace duetos::sync

namespace duetos::sched
{
#include "swl_block_until_locked.inc"
#include "swl_block_timeout.inc"
// Absent before the fix.
#include "swl_block_if_seq_timeout.inc"
} // namespace duetos::sched
