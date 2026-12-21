#pragma once

#include "util/types.h"

/*
 * DuetOS — Freestanding POSIX-style Real-Time Scheduler Policy (Wave 20).
 *
 * Pure, freestanding kernel scheduler policy module with zero heap allocation
 * and zero `std::*` dependencies. Implements:
 *   1. Real-time priority classes `RtClass::Fifo` (SCHED_FIFO) and
 *      `RtClass::Rr` (SCHED_RR) spanning priorities `1..99` (99 highest,
 *      0 invalid/non-RT).
 *   2. O(1) 2-word (`u64 lo`, `u64 hi`) priority bitmap + fixed-capacity
 *      intrusive per-priority FIFO queues (`kRtMaxTasks = 128`).
 *      - `SCHED_FIFO` stays at the head of its priority queue until it blocks
 *        (`RtDequeue`), voluntarily yields (`RtYield`), or is preempted by a
 *        strictly higher-priority RT task.
 *      - `SCHED_RR` decrements its per-task `rr_remaining_ticks` on each
 *        `RtOnTick` and rotates to the tail of its priority queue once the
 *        quantum expires.
 *   3. RT Bandwidth throttling (`RtBandwidthConfig`: `rt_period_us` /
 *      `rt_runtime_us`, default 950ms / 1000ms = 95% cap) so runaway RT tasks
 *      cannot starve non-RT MLFQ workloads. Rejects invalid configs
 *      (`rt_period_us == 0` or `rt_runtime_us > rt_period_us`), charges
 *      consumed microseconds with saturation, throttles RT picks when budget
 *      is exhausted, and replenishes cleanly on period rollover.
 *
 * Live use:
 *   The kernel scheduler (`sched.cpp`) orders `kSchedBandHigh` with
 *   `RtOrderKey`, `RtOrderedInsertAfter` / `RtOrderedInsertHeadAfter`, and
 *   decides same-band wake/reposition preemption with `RtPreempts`. The
 *   `RtRunqueueState` engine below stays the Linux `sched_*` policy record
 *   (`syscall_sched.cpp`) and self-test model, not a parallel dispatch queue.
 *
 * Threading:
 *   Callers synchronize access to an `RtRunqueueState` instance under their
 *   scheduler/runqueue spinlock. Functions in this module never allocate,
 *   never block, and never emit logs.
 */

namespace duetos::sched::rt
{

inline constexpr u8 kRtInvalidPriority = 0u;
inline constexpr u8 kRtMinPriority = 1u;
inline constexpr u8 kRtMaxPriority = 99u;
inline constexpr u32 kRtPriorityCount = 100u;
inline constexpr u32 kRtMaxTasks = 128u;
inline constexpr u16 kRtInvalidSlot = 0xFFFFu;

inline constexpr u32 kRtDefaultRrQuantumTicks = 10u;
inline constexpr u64 kRtDefaultPeriodUs = 1000000ULL;
inline constexpr u64 kRtDefaultRuntimeUs = 950000ULL;

static_assert(kRtMinPriority == 1u, "RT min priority must be 1");
static_assert(kRtMaxPriority == 99u, "RT max priority must be 99");
static_assert(kRtMaxPriority < kRtPriorityCount, "kRtPriorityCount must index kRtMaxPriority");
static_assert(kRtMaxTasks == 128u, "kRtMaxTasks must be 128");
static_assert(kRtMaxTasks < kRtInvalidSlot, "kRtInvalidSlot must exceed kRtMaxTasks");

enum class RtClass : u8
{
    None = 0,
    Fifo = 1,
    Rr = 2,
};

enum class RtStatus : u8
{
    Ok = 0,
    InvalidParam = 1,
    AlreadyQueued = 2,
    NotFound = 3,
    QueueFull = 4,
    Throttled = 5,
    Empty = 6,
};

/// 2-word O(1) priority bitmap covering priorities `1..99`.
/// Priorities `1..63` map to bits `1..63` of `lo`; priorities `64..99` map to
/// bits `0..35` of `hi`. Bit 0 of `lo` is unused and always zero.
struct RtPriorityBitmap
{
    u64 lo;
    u64 hi;
};

struct RtBandwidthConfig
{
    u64 rt_period_us;
    u64 rt_runtime_us;
    bool enabled;
};

struct RtBandwidthState
{
    RtBandwidthConfig config;
    u64 period_start_us;
    u64 consumed_us;
    u64 total_charged_us;
    u64 throttle_events;
    u64 replenish_events;
    bool period_anchored;
    bool throttled;
};

struct RtTaskEntry
{
    u32 task_id;
    RtClass sched_class;
    u8 priority;
    u8 in_use;
    u8 _pad;
    u32 rr_quantum_ticks;
    u32 rr_remaining_ticks;
    u16 prev_slot;
    u16 next_slot;
};

struct RtPrioBucket
{
    u16 head_slot;
    u16 tail_slot;
    u16 count;
    u16 _pad;
};

struct RtRunqueueStats
{
    u64 enqueues;
    u64 dequeues;
    u64 picks;
    u64 throttled_picks;
    u64 rr_rotations;
    u64 yields;
};

struct RtRunqueueState
{
    RtPriorityBitmap bitmap;
    RtPrioBucket buckets[kRtPriorityCount];
    RtTaskEntry tasks[kRtMaxTasks];
    RtBandwidthState bandwidth;
    RtRunqueueStats stats;
    u32 queued_count;
    bool initialized;
};

struct RtPickResult
{
    RtStatus status;
    u32 task_id;
    RtClass sched_class;
    u8 priority;
    u32 rr_remaining_ticks;
};

struct RtTickResult
{
    RtStatus status;
    bool quantum_expired;
    bool rotated;
    bool throttled;
    bool preempt_needed;
    u32 next_task_id;
};

struct RtTaskSnapshot
{
    u32 task_id;
    RtClass sched_class;
    u8 priority;
    u32 rr_quantum_ticks;
    u32 rr_remaining_ticks;
};

/// Return true iff `priority` is within the valid RT range `[1..99]`.
constexpr bool RtIsValidPriority(u8 priority)
{
    return priority >= kRtMinPriority && priority <= kRtMaxPriority;
}

/// Return true iff `sched_class` is a runnable real-time class (`Fifo` or `Rr`).
constexpr bool RtIsValidClass(RtClass sched_class)
{
    return sched_class == RtClass::Fifo || sched_class == RtClass::Rr;
}

/// Validate an RT bandwidth configuration.
/// Rejects `rt_period_us == 0` or `rt_runtime_us > rt_period_us`.
constexpr bool RtValidateBandwidthConfig(const RtBandwidthConfig& cfg)
{
    if (cfg.rt_period_us == 0u)
    {
        return false;
    }
    if (cfg.rt_runtime_us > cfg.rt_period_us)
    {
        return false;
    }
    return true;
}

/// Build the default 950ms / 1000ms (95% cap) RT bandwidth configuration.
constexpr RtBandwidthConfig RtDefaultBandwidthConfig()
{
    return RtBandwidthConfig{
        kRtDefaultPeriodUs,
        kRtDefaultRuntimeUs,
        true,
    };
}

/// Set bit for valid RT priority `1..99` in the 2-word bitmap (O(1)).
constexpr void RtBitmapSet(RtPriorityBitmap& bm, u8 priority)
{
    if (!RtIsValidPriority(priority))
    {
        return;
    }
    if (priority < 64u)
    {
        bm.lo |= (1ULL << static_cast<u32>(priority));
    }
    else
    {
        bm.hi |= (1ULL << static_cast<u32>(priority - 64u));
    }
}

/// Clear bit for valid RT priority `1..99` in the 2-word bitmap (O(1)).
constexpr void RtBitmapClear(RtPriorityBitmap& bm, u8 priority)
{
    if (!RtIsValidPriority(priority))
    {
        return;
    }
    if (priority < 64u)
    {
        bm.lo &= ~(1ULL << static_cast<u32>(priority));
    }
    else
    {
        bm.hi &= ~(1ULL << static_cast<u32>(priority - 64u));
    }
}

/// Query whether priority `1..99` has its bitmap bit set (O(1)).
constexpr bool RtBitmapTest(const RtPriorityBitmap& bm, u8 priority)
{
    if (!RtIsValidPriority(priority))
    {
        return false;
    }
    if (priority < 64u)
    {
        return (bm.lo & (1ULL << static_cast<u32>(priority))) != 0u;
    }
    return (bm.hi & (1ULL << static_cast<u32>(priority - 64u))) != 0u;
}

/// Return true iff no RT priorities are active in the bitmap.
constexpr bool RtBitmapEmpty(const RtPriorityBitmap& bm)
{
    return (bm.lo == 0u) && (bm.hi == 0u);
}

/// In-band ordering key above every Linux RT priority (1..99): kernel-only
/// tasks (`process == nullptr`) so ring-3 SCHED_FIFO/RR tasks can never starve
/// kernel threads sharing `kSchedBandHigh`.
inline constexpr u8 kRtKernelOrderKey = 100u;

/// Ordering key of a task inside `kSchedBandHigh`. `own` and `inherited` are
/// Linux RT priorities 0..99 (`inherited` = highest key of any task blocked on
/// a mutex this task owns). Kernel-only tasks always sort at `kRtKernelOrderKey`
/// (100); while a CPU's per-CPU RT runtime budget (950 ms / 1000 ms) is
/// exhausted, ring-3 RT tasks sort as key 0 so aged / non-RT work in the band
/// cannot be starved.
constexpr u8 RtOrderKey(bool kernel_task, u8 own, u8 inherited, bool rt_budget_exhausted)
{
    if (kernel_task)
    {
        return kRtKernelOrderKey;
    }
    const u8 key = (inherited > own) ? inherited : own;
    return rt_budget_exhausted ? 0u : key;
}

/// Linux RT preemption rule between two tasks sharing `kSchedBandHigh`:
/// a waking/promoted task preempts the running one only with a strictly higher
/// effective ordering key (0..100; 0 = non-RT, never preempts).
constexpr bool RtPreempts(u8 waking_key, u8 running_key)
{
    return waking_key > running_key;
}

/// Insertion point for a task with effective ordering key `key` in a singly
/// linked list kept in descending key order (FIFO arrival order within equal
/// keys — inserts at the tail of `key`'s priority group). Returns the node to
/// insert AFTER, or nullptr to insert at the head. O(1) when the tail already
/// has key >= `key`; never allocates, never logs; caller holds the list lock.
template <typename Node, typename KeyOf, typename NextOf>
constexpr Node* RtOrderedInsertAfter(Node* head, Node* tail, u8 key, KeyOf key_of, NextOf next_of)
{
    if (tail == nullptr)
    {
        return nullptr;
    }
    if (key_of(tail) >= key)
    {
        return tail;
    }
    Node* after = nullptr;
    for (Node* cur = head; cur != nullptr && key_of(cur) >= key; cur = next_of(cur))
    {
        after = cur;
    }
    return after;
}

/// Head-of-group insertion point for a task with effective ordering key `key`
/// in a descending-key singly linked list (places the task ahead of equal-key
/// peers while remaining strictly behind higher-key nodes such as kernel tasks
/// at key 100). Used for PI promotion and preempted SCHED_FIFO tasks. Returns
/// the node to insert AFTER, or nullptr to insert at the head.
template <typename Node, typename KeyOf, typename NextOf>
constexpr Node* RtOrderedInsertHeadAfter(Node* head, Node* tail, u8 key, KeyOf key_of, NextOf next_of)
{
    if (tail == nullptr)
    {
        return nullptr;
    }
    if (key_of(tail) > key)
    {
        return tail;
    }
    Node* after = nullptr;
    for (Node* cur = head; cur != nullptr && key_of(cur) > key; cur = next_of(cur))
    {
        after = cur;
    }
    return after;
}

/// O(1) lookup of the strictly highest set RT priority in `[1..99]`,
/// or `kRtInvalidPriority` (`0`) when empty.
u8 RtBitmapHighestPriority(const RtPriorityBitmap& bm);

/// Initialize (or reset) an `RtRunqueueState` with the default 950ms/1000ms
/// RT bandwidth cap.
void RtRunqueueInit(RtRunqueueState* rq, u64 now_us = 0u);

/// Configure RT bandwidth throttling on `rq`. Rejects invalid configs
/// (`rt_period_us == 0` or `rt_runtime_us > rt_period_us`) without altering
/// existing state.
RtStatus RtSetBandwidthConfig(RtRunqueueState* rq, const RtBandwidthConfig& cfg, u64 now_us);

/// Check whether the current RT bandwidth period has elapsed at `now_us` and
/// replenish budget / clear throttle if due. Returns true if replenished.
bool RtBandwidthReplenishIfDue(RtRunqueueState* rq, u64 now_us);

/// Charge `delta_us` of RT CPU execution at timestamp `now_us`. Performs
/// period rollover before charging. Returns true iff RT is throttled after
/// the charge.
bool RtBandwidthCharge(RtRunqueueState* rq, u64 delta_us, u64 now_us);

/// Return remaining RT bandwidth budget in microseconds for the current period.
u64 RtBandwidthRemainingUs(const RtRunqueueState& rq);

/// Return true iff RT execution is currently throttled by bandwidth capping.
bool RtIsThrottled(const RtRunqueueState& rq);

/// Enqueue a task into its RT priority bucket (FIFO tail append).
/// Rejects invalid class/priority, `rr_quantum_ticks == 0` for `RtClass::Rr`,
/// duplicate `task_id`, or full queue (`kRtMaxTasks`).
RtStatus RtEnqueue(RtRunqueueState* rq, u32 task_id, RtClass sched_class, u8 priority,
                   u32 rr_quantum_ticks = kRtDefaultRrQuantumTicks);

/// Remove a task from the RT runqueue (e.g., on block or exit).
RtStatus RtDequeue(RtRunqueueState* rq, u32 task_id);

/// Voluntarily yield: rotate `task_id` to the tail of its priority bucket and
/// replenish its RR quantum if `RtClass::Rr`.
RtStatus RtYield(RtRunqueueState* rq, u32 task_id);

/// Pick the strictly highest-priority runnable RT task in O(1) via the
/// 2-word bitmap. Checks/replenishes RT bandwidth at `now_us` first and
/// returns `RtStatus::Throttled` if RT budget is exhausted (allowing the
/// caller to fall back to non-RT MLFQ).
RtPickResult RtPickNext(RtRunqueueState* rq, u64 now_us);

/// Account one scheduler timer tick of `tick_duration_us` at `now_us` for the
/// currently executing RT task `running_task_id`:
///   - Charges `tick_duration_us` to RT bandwidth (replenishing if rolled over).
///   - `SCHED_FIFO` stays at the head of its priority bucket.
///   - `SCHED_RR` decrements `rr_remaining_ticks` and rotates to the tail of
///     its priority bucket when the quantum reaches zero.
RtTickResult RtOnTick(RtRunqueueState* rq, u32 running_task_id, u64 tick_duration_us, u64 now_us);

/// Return true iff the RT runqueue has a runnable task that should preempt a
/// currently running task of `(current_class, current_priority)`.
/// Non-RT tasks (`RtClass::None`) are preempted by any runnable RT task;
/// running RT tasks are preempted only by a strictly higher RT priority.
bool RtShouldPreempt(const RtRunqueueState& rq, RtClass current_class, u8 current_priority);

/// Snapshot an individual queued task's state.
bool RtGetTaskSnapshot(const RtRunqueueState* rq, u32 task_id, RtTaskSnapshot* out);

} // namespace duetos::sched::rt
