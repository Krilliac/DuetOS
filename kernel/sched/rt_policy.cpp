#include "sched/rt_policy.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace duetos::sched::rt
{

namespace
{

inline constexpr u64 kMaxU64 = 0xFFFFFFFFFFFFFFFFULL;

u64 SatAddU64(u64 a, u64 b)
{
    if (b > (kMaxU64 - a))
    {
        return kMaxU64;
    }
    return a + b;
}

/// Strictly O(1) index of the most-significant set bit in a non-zero u64 (0..63).
u32 HighestBitIndex64(u64 value)
{
#if defined(_MSC_VER) && !defined(__clang__)
    unsigned long idx = 0u;
    _BitScanReverse64(&idx, value);
    return static_cast<u32>(idx);
#elif defined(__GNUC__) || defined(__clang__)
    return static_cast<u32>(63 - __builtin_clzll(value));
#else
    u32 idx = 0u;
    if ((value & 0xFFFFFFFF00000000ULL) != 0u)
    {
        value >>= 32u;
        idx += 32u;
    }
    if ((value & 0xFFFF0000ULL) != 0u)
    {
        value >>= 16u;
        idx += 16u;
    }
    if ((value & 0xFF00ULL) != 0u)
    {
        value >>= 8u;
        idx += 8u;
    }
    if ((value & 0xF0ULL) != 0u)
    {
        value >>= 4u;
        idx += 4u;
    }
    if ((value & 0xCULL) != 0u)
    {
        value >>= 2u;
        idx += 2u;
    }
    if ((value & 0x2ULL) != 0u)
    {
        idx += 1u;
    }
    return idx;
#endif
}

u16 FindTaskSlot(const RtRunqueueState* rq, u32 task_id)
{
    for (u32 i = 0u; i < kRtMaxTasks; ++i)
    {
        if (rq->tasks[i].in_use != 0u && rq->tasks[i].task_id == task_id)
        {
            return static_cast<u16>(i);
        }
    }
    return kRtInvalidSlot;
}

u16 AllocTaskSlot(const RtRunqueueState* rq)
{
    for (u32 i = 0u; i < kRtMaxTasks; ++i)
    {
        if (rq->tasks[i].in_use == 0u)
        {
            return static_cast<u16>(i);
        }
    }
    return kRtInvalidSlot;
}

void BucketPushTail(RtRunqueueState* rq, u8 prio, u16 slot)
{
    RtPrioBucket& bucket = rq->buckets[prio];
    RtTaskEntry& entry = rq->tasks[slot];

    entry.prev_slot = bucket.tail_slot;
    entry.next_slot = kRtInvalidSlot;

    if (bucket.tail_slot != kRtInvalidSlot)
    {
        rq->tasks[bucket.tail_slot].next_slot = slot;
    }
    else
    {
        bucket.head_slot = slot;
    }
    bucket.tail_slot = slot;
    ++bucket.count;
    RtBitmapSet(rq->bitmap, prio);
}

void BucketUnlink(RtRunqueueState* rq, u8 prio, u16 slot)
{
    RtPrioBucket& bucket = rq->buckets[prio];
    RtTaskEntry& entry = rq->tasks[slot];

    if (entry.prev_slot != kRtInvalidSlot)
    {
        rq->tasks[entry.prev_slot].next_slot = entry.next_slot;
    }
    else
    {
        bucket.head_slot = entry.next_slot;
    }

    if (entry.next_slot != kRtInvalidSlot)
    {
        rq->tasks[entry.next_slot].prev_slot = entry.prev_slot;
    }
    else
    {
        bucket.tail_slot = entry.prev_slot;
    }

    entry.prev_slot = kRtInvalidSlot;
    entry.next_slot = kRtInvalidSlot;

    if (bucket.count > 0u)
    {
        --bucket.count;
    }
    if (bucket.count == 0u)
    {
        bucket.head_slot = kRtInvalidSlot;
        bucket.tail_slot = kRtInvalidSlot;
        RtBitmapClear(rq->bitmap, prio);
    }
}

void BucketMoveToTail(RtRunqueueState* rq, u8 prio, u16 slot)
{
    RtPrioBucket& bucket = rq->buckets[prio];
    if (bucket.count <= 1u || bucket.tail_slot == slot)
    {
        return;
    }
    BucketUnlink(rq, prio, slot);
    BucketPushTail(rq, prio, slot);
}

} // namespace

u8 RtBitmapHighestPriority(const RtPriorityBitmap& bm)
{
    if (bm.hi != 0u)
    {
        const u32 bit = HighestBitIndex64(bm.hi);
        const u32 prio = 64u + bit;
        return (prio <= kRtMaxPriority) ? static_cast<u8>(prio) : kRtMaxPriority;
    }
    if ((bm.lo & ~1ULL) != 0u)
    {
        return static_cast<u8>(HighestBitIndex64(bm.lo & ~1ULL));
    }
    return kRtInvalidPriority;
}

void RtRunqueueInit(RtRunqueueState* rq, u64 now_us)
{
    if (rq == nullptr)
    {
        return;
    }

    rq->bitmap.lo = 0u;
    rq->bitmap.hi = 0u;

    for (u32 i = 0u; i < kRtPriorityCount; ++i)
    {
        rq->buckets[i].head_slot = kRtInvalidSlot;
        rq->buckets[i].tail_slot = kRtInvalidSlot;
        rq->buckets[i].count = 0u;
        rq->buckets[i]._pad = 0u;
    }

    for (u32 i = 0u; i < kRtMaxTasks; ++i)
    {
        rq->tasks[i] = RtTaskEntry{};
        rq->tasks[i].prev_slot = kRtInvalidSlot;
        rq->tasks[i].next_slot = kRtInvalidSlot;
    }

    rq->bandwidth = RtBandwidthState{};
    rq->bandwidth.config = RtDefaultBandwidthConfig();
    rq->bandwidth.period_start_us = now_us;
    rq->bandwidth.period_anchored = true;
    rq->bandwidth.throttled = false;

    rq->stats = RtRunqueueStats{};
    rq->queued_count = 0u;
    rq->initialized = true;
}

RtStatus RtSetBandwidthConfig(RtRunqueueState* rq, const RtBandwidthConfig& cfg, u64 now_us)
{
    if (rq == nullptr || !rq->initialized || !RtValidateBandwidthConfig(cfg))
    {
        return RtStatus::InvalidParam;
    }

    rq->bandwidth.config = cfg;
    rq->bandwidth.period_start_us = now_us;
    rq->bandwidth.period_anchored = true;
    rq->bandwidth.consumed_us = 0u;
    rq->bandwidth.throttled = (cfg.enabled && cfg.rt_runtime_us == 0u);
    if (rq->bandwidth.throttled)
    {
        ++rq->bandwidth.throttle_events;
    }
    return RtStatus::Ok;
}

bool RtBandwidthReplenishIfDue(RtRunqueueState* rq, u64 now_us)
{
    if (rq == nullptr || !rq->initialized)
    {
        return false;
    }

    RtBandwidthState& bw = rq->bandwidth;
    if (!bw.config.enabled || bw.config.rt_period_us == 0u)
    {
        bw.throttled = false;
        return false;
    }

    if (!bw.period_anchored)
    {
        bw.period_start_us = now_us;
        bw.period_anchored = true;
        bw.consumed_us = 0u;
        bw.throttled = (bw.config.rt_runtime_us == 0u);
        return false;
    }

    if (now_us < bw.period_start_us)
    {
        return false;
    }

    const u64 elapsed = now_us - bw.period_start_us;
    if (elapsed < bw.config.rt_period_us)
    {
        return false;
    }

    const u64 periods = elapsed / bw.config.rt_period_us;
    bw.period_start_us += periods * bw.config.rt_period_us;
    bw.consumed_us = 0u;
    bw.throttled = (bw.config.rt_runtime_us == 0u);
    ++bw.replenish_events;
    return true;
}

bool RtBandwidthCharge(RtRunqueueState* rq, u64 delta_us, u64 now_us)
{
    if (rq == nullptr || !rq->initialized)
    {
        return false;
    }

    (void)RtBandwidthReplenishIfDue(rq, now_us);

    RtBandwidthState& bw = rq->bandwidth;
    bw.consumed_us = SatAddU64(bw.consumed_us, delta_us);
    bw.total_charged_us = SatAddU64(bw.total_charged_us, delta_us);

    if (!bw.config.enabled)
    {
        bw.throttled = false;
        return false;
    }

    if (bw.consumed_us >= bw.config.rt_runtime_us)
    {
        if (!bw.throttled)
        {
            bw.throttled = true;
            ++bw.throttle_events;
        }
    }
    return bw.throttled;
}

u64 RtBandwidthRemainingUs(const RtRunqueueState& rq)
{
    if (!rq.initialized)
    {
        return 0u;
    }
    const RtBandwidthState& bw = rq.bandwidth;
    if (!bw.config.enabled)
    {
        return kMaxU64;
    }
    if (bw.throttled || bw.consumed_us >= bw.config.rt_runtime_us)
    {
        return 0u;
    }
    return bw.config.rt_runtime_us - bw.consumed_us;
}

bool RtIsThrottled(const RtRunqueueState& rq)
{
    if (!rq.initialized)
    {
        return false;
    }
    return rq.bandwidth.config.enabled && rq.bandwidth.throttled;
}

RtStatus RtEnqueue(RtRunqueueState* rq, u32 task_id, RtClass sched_class, u8 priority, u32 rr_quantum_ticks)
{
    if (rq == nullptr || !rq->initialized)
    {
        return RtStatus::InvalidParam;
    }
    if (!RtIsValidClass(sched_class) || !RtIsValidPriority(priority))
    {
        return RtStatus::InvalidParam;
    }
    if (sched_class == RtClass::Rr && rr_quantum_ticks == 0u)
    {
        return RtStatus::InvalidParam;
    }
    if (FindTaskSlot(rq, task_id) != kRtInvalidSlot)
    {
        return RtStatus::AlreadyQueued;
    }

    const u16 slot = AllocTaskSlot(rq);
    if (slot == kRtInvalidSlot)
    {
        return RtStatus::QueueFull;
    }

    RtTaskEntry& entry = rq->tasks[slot];
    entry.task_id = task_id;
    entry.sched_class = sched_class;
    entry.priority = priority;
    entry.in_use = 1u;
    entry._pad = 0u;
    entry.rr_quantum_ticks = (sched_class == RtClass::Rr) ? rr_quantum_ticks : 0u;
    entry.rr_remaining_ticks = (sched_class == RtClass::Rr) ? rr_quantum_ticks : 0u;
    entry.prev_slot = kRtInvalidSlot;
    entry.next_slot = kRtInvalidSlot;

    BucketPushTail(rq, priority, slot);
    ++rq->queued_count;
    ++rq->stats.enqueues;
    return RtStatus::Ok;
}

RtStatus RtDequeue(RtRunqueueState* rq, u32 task_id)
{
    if (rq == nullptr || !rq->initialized)
    {
        return RtStatus::InvalidParam;
    }

    const u16 slot = FindTaskSlot(rq, task_id);
    if (slot == kRtInvalidSlot)
    {
        return RtStatus::NotFound;
    }

    const u8 prio = rq->tasks[slot].priority;
    BucketUnlink(rq, prio, slot);

    rq->tasks[slot] = RtTaskEntry{};
    rq->tasks[slot].prev_slot = kRtInvalidSlot;
    rq->tasks[slot].next_slot = kRtInvalidSlot;

    if (rq->queued_count > 0u)
    {
        --rq->queued_count;
    }
    ++rq->stats.dequeues;
    return RtStatus::Ok;
}

RtStatus RtYield(RtRunqueueState* rq, u32 task_id)
{
    if (rq == nullptr || !rq->initialized)
    {
        return RtStatus::InvalidParam;
    }

    const u16 slot = FindTaskSlot(rq, task_id);
    if (slot == kRtInvalidSlot)
    {
        return RtStatus::NotFound;
    }

    RtTaskEntry& entry = rq->tasks[slot];
    if (entry.sched_class == RtClass::Rr)
    {
        entry.rr_remaining_ticks = entry.rr_quantum_ticks;
    }
    BucketMoveToTail(rq, entry.priority, slot);
    ++rq->stats.yields;
    return RtStatus::Ok;
}

RtPickResult RtPickNext(RtRunqueueState* rq, u64 now_us)
{
    RtPickResult res{};
    if (rq == nullptr || !rq->initialized)
    {
        res.status = RtStatus::InvalidParam;
        return res;
    }

    (void)RtBandwidthReplenishIfDue(rq, now_us);

    if (rq->bandwidth.config.enabled &&
        (rq->bandwidth.throttled || rq->bandwidth.consumed_us >= rq->bandwidth.config.rt_runtime_us))
    {
        if (!rq->bandwidth.throttled)
        {
            rq->bandwidth.throttled = true;
            ++rq->bandwidth.throttle_events;
        }
        ++rq->stats.throttled_picks;
        res.status = RtStatus::Throttled;
        return res;
    }

    const u8 prio = RtBitmapHighestPriority(rq->bitmap);
    if (prio == kRtInvalidPriority)
    {
        res.status = RtStatus::Empty;
        return res;
    }

    const u16 slot = rq->buckets[prio].head_slot;
    if (slot == kRtInvalidSlot)
    {
        res.status = RtStatus::Empty;
        return res;
    }

    const RtTaskEntry& entry = rq->tasks[slot];
    res.status = RtStatus::Ok;
    res.task_id = entry.task_id;
    res.sched_class = entry.sched_class;
    res.priority = entry.priority;
    res.rr_remaining_ticks = entry.rr_remaining_ticks;
    ++rq->stats.picks;
    return res;
}

RtTickResult RtOnTick(RtRunqueueState* rq, u32 running_task_id, u64 tick_duration_us, u64 now_us)
{
    RtTickResult res{};
    if (rq == nullptr || !rq->initialized)
    {
        res.status = RtStatus::InvalidParam;
        return res;
    }

    const u16 slot = FindTaskSlot(rq, running_task_id);
    if (slot == kRtInvalidSlot)
    {
        res.status = RtStatus::NotFound;
        return res;
    }

    const bool throttled = RtBandwidthCharge(rq, tick_duration_us, now_us);
    res.throttled = throttled;

    RtTaskEntry& entry = rq->tasks[slot];
    if (entry.sched_class == RtClass::Rr)
    {
        if (entry.rr_remaining_ticks > 0u)
        {
            --entry.rr_remaining_ticks;
        }
        if (entry.rr_remaining_ticks == 0u)
        {
            res.quantum_expired = true;
            entry.rr_remaining_ticks = entry.rr_quantum_ticks;
            if (rq->buckets[entry.priority].count > 1u)
            {
                BucketMoveToTail(rq, entry.priority, slot);
                res.rotated = true;
                ++rq->stats.rr_rotations;
            }
        }
    }

    res.status = RtStatus::Ok;
    if (throttled)
    {
        res.preempt_needed = true;
        res.next_task_id = 0u;
        return res;
    }

    const u8 top_prio = RtBitmapHighestPriority(rq->bitmap);
    if (top_prio != kRtInvalidPriority)
    {
        const u16 top_slot = rq->buckets[top_prio].head_slot;
        if (top_slot != kRtInvalidSlot)
        {
            res.next_task_id = rq->tasks[top_slot].task_id;
            res.preempt_needed = (top_slot != slot);
        }
    }
    return res;
}

bool RtShouldPreempt(const RtRunqueueState& rq, RtClass current_class, u8 current_priority)
{
    if (!rq.initialized || RtIsThrottled(rq))
    {
        return false;
    }

    const u8 top_prio = RtBitmapHighestPriority(rq.bitmap);
    if (top_prio == kRtInvalidPriority)
    {
        return false;
    }

    if (current_class == RtClass::None || !RtIsValidPriority(current_priority))
    {
        return true;
    }

    return RtPreempts(top_prio, current_priority);
}

bool RtGetTaskSnapshot(const RtRunqueueState* rq, u32 task_id, RtTaskSnapshot* out)
{
    if (rq == nullptr || !rq->initialized || out == nullptr)
    {
        return false;
    }

    const u16 slot = FindTaskSlot(rq, task_id);
    if (slot == kRtInvalidSlot)
    {
        return false;
    }

    const RtTaskEntry& entry = rq->tasks[slot];
    out->task_id = entry.task_id;
    out->sched_class = entry.sched_class;
    out->priority = entry.priority;
    out->rr_quantum_ticks = entry.rr_quantum_ticks;
    out->rr_remaining_ticks = entry.rr_remaining_ticks;
    return true;
}

} // namespace duetos::sched::rt
