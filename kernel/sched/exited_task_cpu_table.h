#pragma once

/*
 * DuetOS -- Scheduler exited-task CPU-clock history + intrusive waiter list.
 *
 * Pure value-type table guarded by `g_sched_lock` in kernel/sched/sched.cpp
 * (and tested directly in host tests). Preserves terminal user/system CPU
 * ticks across task exit and reaping:
 *
 *   - `ring` (64 entries): recent exited task history for post-hoc lookups.
 *   - `waiters_head`: intrusive doubly-linked list of stack-owned waiter nodes
 *     belonging to active sibling-thread CPU-clock sleepers (SleepCpuClock).
 *     `RecordExit` stamps every matching waiter directly so an unbounded
 *     number of concurrent sleepers can never lose their target's terminal
 *     sample even if >64 unrelated threads exit before the sleeper polls.
 *
 * Thread affinity: caller holds `g_sched_lock` for all mutations and lookups.
 */

#include "util/types.h"

namespace duetos::sched
{

struct ExitedTaskCpuRecord
{
    bool in_use;
    u64 tid;
    u64 pid;
    u64 utime_ticks;
    u64 stime_ticks;
};

struct ExitedTaskCpuWaiter
{
    bool linked = false;
    bool exited = false;
    u64 tid = 0;
    u64 pid = 0;
    u64 utime_ticks = 0;
    u64 stime_ticks = 0;
    ExitedTaskCpuWaiter* prev = nullptr;
    ExitedTaskCpuWaiter* next = nullptr;
};

struct ExitedTaskCpuTable
{
    static constexpr u32 kRingCap = 64;

    ExitedTaskCpuRecord ring[kRingCap];
    u32 head;
    ExitedTaskCpuWaiter* waiters_head;

    constexpr void RegisterWaiter(ExitedTaskCpuWaiter* w, u64 target_tid, u64 owner_pid)
    {
        if (w == nullptr)
            return;
        if (w->linked)
            UnregisterWaiter(w);
        *w = {};
        w->linked = true;
        w->tid = target_tid;
        w->pid = owner_pid;

        // If the target already exited and is still in the recent ring, capture
        // its terminal ticks immediately so subsequent ring wrap cannot lose it.
        for (u32 step = 0; step < kRingCap; ++step)
        {
            const u32 idx = (head + kRingCap - 1u - step) % kRingCap;
            const ExitedTaskCpuRecord& rec = ring[idx];
            if (rec.in_use && rec.tid == target_tid && rec.pid == owner_pid)
            {
                w->exited = true;
                w->utime_ticks = rec.utime_ticks;
                w->stime_ticks = rec.stime_ticks;
                break;
            }
        }

        w->prev = nullptr;
        w->next = waiters_head;
        if (waiters_head != nullptr)
            waiters_head->prev = w;
        waiters_head = w;
    }

    constexpr void UnregisterWaiter(ExitedTaskCpuWaiter* w)
    {
        if (w == nullptr || !w->linked)
            return;
        if (w->prev != nullptr)
            w->prev->next = w->next;
        else if (waiters_head == w)
            waiters_head = w->next;
        if (w->next != nullptr)
            w->next->prev = w->prev;
        *w = {};
    }

    constexpr void RecordExit(u64 tid, u64 pid, u64 utime_ticks, u64 stime_ticks)
    {
        ExitedTaskCpuRecord& slot = ring[head % kRingCap];
        head = (head + 1u) % kRingCap;
        slot.in_use = true;
        slot.tid = tid;
        slot.pid = pid;
        slot.utime_ticks = utime_ticks;
        slot.stime_ticks = stime_ticks;

        for (ExitedTaskCpuWaiter* w = waiters_head; w != nullptr; w = w->next)
        {
            if (w->tid == tid && w->pid == pid)
            {
                w->exited = true;
                w->utime_ticks = utime_ticks;
                w->stime_ticks = stime_ticks;
            }
        }
    }

    constexpr bool LookupExited(u64 target_tid, u64 owner_pid, const ExitedTaskCpuWaiter* waiter, u64* utime_out,
                                u64* stime_out) const
    {
        if (waiter != nullptr && waiter->linked && waiter->exited && waiter->tid == target_tid &&
            waiter->pid == owner_pid)
        {
            if (utime_out != nullptr)
                *utime_out = waiter->utime_ticks;
            if (stime_out != nullptr)
                *stime_out = waiter->stime_ticks;
            return true;
        }
        for (u32 step = 0; step < kRingCap; ++step)
        {
            const u32 idx = (head + kRingCap - 1u - step) % kRingCap;
            const ExitedTaskCpuRecord& rec = ring[idx];
            if (rec.in_use && rec.tid == target_tid && rec.pid == owner_pid)
            {
                if (utime_out != nullptr)
                    *utime_out = rec.utime_ticks;
                if (stime_out != nullptr)
                    *stime_out = rec.stime_ticks;
                return true;
            }
        }
        return false;
    }

    constexpr u32 ActiveWaiterCount() const
    {
        u32 n = 0;
        for (const ExitedTaskCpuWaiter* w = waiters_head; w != nullptr; w = w->next)
            ++n;
        return n;
    }
};

} // namespace duetos::sched
