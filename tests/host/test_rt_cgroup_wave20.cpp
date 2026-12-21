// tests/host/test_rt_cgroup_wave20.cpp
//
// Wave 20 Track 5 host regression test suite covering:
//   1. Freestanding Real-Time Scheduler Policy (`kernel/sched/rt_policy.{h,cpp}`):
//      - O(1) 2-word priority bitmap spanning 1..99 (boundary bits 1, 63, 64, 99)
//      - SCHED_FIFO head-retention, yield, dequeue, strict higher-prio preemption
//      - SCHED_RR quantum countdown and tail rotation via RtOnTick
//      - RT bandwidth throttling (950ms/1000ms), saturation, and period replenish
//      - Invalid parameter, duplicate, and queue-capacity rejections
//   2. Hierarchical cgroup v2 Resource Controller (`kernel/proc/cgroup.{h,cpp}`):
//      - Fixed 32-node pool, depth <= 8 bound, cycle-free reparenting
//      - Hierarchical pids.max pre-check & LCA-aware cross-cgroup PID migration
//      - Hierarchical memory.high pressure & memory.max hard OOM enforcement
//      - cpu.weight (1..10000) sibling shares & hierarchical cpu.max + burst
//      - Telemetry counters (`CgroupStats`) and global spinlock facade
//   3. Combined `RtCgroupSelfTest()` emitting PASS in `g_crypto_serial` without
//      perturbing live global cgroup state.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "proc/cgroup.h"
#include "sched/rt_policy.h"

#include <cstdio>
#include <memory>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::sched::rt;
using namespace duetos::proc::cgroup;

// ===========================================================================
// 1. RT O(1) Priority 1..99 Bitmap & Strict Descending Pick Order
// ===========================================================================
void TestRtBitmapExhaustiveOrder()
{
    RtPriorityBitmap bm{};
    EXPECT_TRUE(RtBitmapEmpty(bm));
    EXPECT_EQ(RtBitmapHighestPriority(bm), kRtInvalidPriority);

    // Invalid priorities 0 and 100..255 must be ignored.
    RtBitmapSet(bm, 0u);
    RtBitmapSet(bm, 100u);
    RtBitmapSet(bm, 255u);
    EXPECT_TRUE(RtBitmapEmpty(bm));
    EXPECT_FALSE(RtBitmapTest(bm, 0u));
    EXPECT_FALSE(RtBitmapTest(bm, 100u));

    // Verify every priority 1..99 individually across lo (1..63) and hi (64..99).
    for (u8 p = kRtMinPriority; p <= kRtMaxPriority; ++p)
    {
        RtPriorityBitmap single{};
        RtBitmapSet(single, p);
        EXPECT_FALSE(RtBitmapEmpty(single));
        EXPECT_TRUE(RtBitmapTest(single, p));
        EXPECT_EQ(RtBitmapHighestPriority(single), p);
        if (p < 64u)
        {
            EXPECT_NE(single.lo, 0u);
            EXPECT_EQ(single.hi, 0u);
        }
        else
        {
            EXPECT_EQ(single.lo, 0u);
            EXPECT_NE(single.hi, 0u);
        }
        RtBitmapClear(single, p);
        EXPECT_TRUE(RtBitmapEmpty(single));
        EXPECT_EQ(RtBitmapHighestPriority(single), kRtInvalidPriority);
    }

    // Enqueue all 99 priorities in scrambled order (gcd(37, 99) == 1) and
    // verify strictly descending pick order 99 -> 1.
    auto rq = std::make_unique<RtRunqueueState>();
    RtRunqueueInit(rq.get(), 0u);

    for (u32 i = 0u; i < 99u; ++i)
    {
        const u8 prio = static_cast<u8>(((i * 37u) % 99u) + 1u);
        const u32 tid = 1000u + static_cast<u32>(prio);
        EXPECT_EQ(RtEnqueue(rq.get(), tid, RtClass::Fifo, prio), RtStatus::Ok);
    }
    EXPECT_EQ(rq->queued_count, 99u);

    for (u8 expected = kRtMaxPriority; expected >= kRtMinPriority; --expected)
    {
        const RtPickResult pick = RtPickNext(rq.get(), 100u);
        EXPECT_EQ(pick.status, RtStatus::Ok);
        EXPECT_EQ(pick.priority, expected);
        EXPECT_EQ(pick.task_id, 1000u + static_cast<u32>(expected));
        EXPECT_EQ(RtDequeue(rq.get(), pick.task_id), RtStatus::Ok);
    }

    EXPECT_EQ(rq->queued_count, 0u);
    EXPECT_TRUE(RtBitmapEmpty(rq->bitmap));
    EXPECT_EQ(RtPickNext(rq.get(), 200u).status, RtStatus::Empty);
}

// ===========================================================================
// 2. SCHED_FIFO Head-Retention vs SCHED_RR Quantum Rotation & Preemption
// ===========================================================================
void TestRtFifoVsRrSemantics()
{
    auto rq = std::make_unique<RtRunqueueState>();
    RtRunqueueInit(rq.get(), 0u);

    // Two FIFO tasks at priority 70: task 10 stays at front across ticks.
    EXPECT_EQ(RtEnqueue(rq.get(), 10u, RtClass::Fifo, 70u), RtStatus::Ok);
    EXPECT_EQ(RtEnqueue(rq.get(), 11u, RtClass::Fifo, 70u), RtStatus::Ok);

    EXPECT_TRUE(RtShouldPreempt(*rq, RtClass::None, 0u));
    EXPECT_TRUE(RtShouldPreempt(*rq, RtClass::Fifo, 69u));
    EXPECT_FALSE(RtShouldPreempt(*rq, RtClass::Fifo, 70u));
    EXPECT_FALSE(RtShouldPreempt(*rq, RtClass::Rr, 71u));

    for (u32 tick = 0u; tick < 20u; ++tick)
    {
        const RtPickResult p = RtPickNext(rq.get(), static_cast<u64>(tick) * 1000u);
        EXPECT_EQ(p.status, RtStatus::Ok);
        EXPECT_EQ(p.task_id, 10u);
        const RtTickResult tr = RtOnTick(rq.get(), 10u, 1000u, static_cast<u64>(tick + 1u) * 1000u);
        EXPECT_EQ(tr.status, RtStatus::Ok);
        EXPECT_FALSE(tr.quantum_expired);
        EXPECT_FALSE(tr.rotated);
        EXPECT_FALSE(tr.preempt_needed);
        EXPECT_EQ(tr.next_task_id, 10u);
    }

    // Strict higher-priority preemption: enqueue task 12 at prio 71.
    EXPECT_EQ(RtEnqueue(rq.get(), 12u, RtClass::Fifo, 71u), RtStatus::Ok);
    EXPECT_TRUE(RtShouldPreempt(*rq, RtClass::Fifo, 70u));
    EXPECT_EQ(RtPickNext(rq.get(), 21000u).task_id, 12u);
    EXPECT_EQ(RtDequeue(rq.get(), 12u), RtStatus::Ok);

    // Voluntary yield rotates FIFO task 10 behind 11.
    EXPECT_EQ(RtYield(rq.get(), 10u), RtStatus::Ok);
    EXPECT_EQ(RtPickNext(rq.get(), 22000u).task_id, 11u);
    EXPECT_EQ(RtDequeue(rq.get(), 11u), RtStatus::Ok);
    EXPECT_EQ(RtDequeue(rq.get(), 10u), RtStatus::Ok);

    // Three RR tasks at priority 64 (quantum = 3, 2, 3).
    EXPECT_EQ(RtEnqueue(rq.get(), 20u, RtClass::Rr, 64u, 3u), RtStatus::Ok);
    EXPECT_EQ(RtEnqueue(rq.get(), 21u, RtClass::Rr, 64u, 2u), RtStatus::Ok);
    EXPECT_EQ(RtEnqueue(rq.get(), 22u, RtClass::Rr, 64u, 3u), RtStatus::Ok);

    // Task 20 runs 2 ticks without rotation, rotates on 3rd tick -> task 21.
    EXPECT_EQ(RtPickNext(rq.get(), 30000u).task_id, 20u);
    RtTickResult t1 = RtOnTick(rq.get(), 20u, 1000u, 31000u);
    EXPECT_FALSE(t1.quantum_expired);
    EXPECT_FALSE(t1.rotated);
    RtTickResult t2 = RtOnTick(rq.get(), 20u, 1000u, 32000u);
    EXPECT_FALSE(t2.quantum_expired);
    EXPECT_FALSE(t2.rotated);
    RtTickResult t3 = RtOnTick(rq.get(), 20u, 1000u, 33000u);
    EXPECT_TRUE(t3.quantum_expired);
    EXPECT_TRUE(t3.rotated);
    EXPECT_TRUE(t3.preempt_needed);
    EXPECT_EQ(t3.next_task_id, 21u);

    // Task 20's quantum must be replenished back to 3.
    RtTaskSnapshot snap{};
    EXPECT_TRUE(RtGetTaskSnapshot(rq.get(), 20u, &snap));
    EXPECT_EQ(snap.rr_remaining_ticks, 3u);

    // Task 21 runs 2 ticks and rotates -> task 22.
    EXPECT_EQ(RtPickNext(rq.get(), 34000u).task_id, 21u);
    EXPECT_FALSE(RtOnTick(rq.get(), 21u, 1000u, 35000u).rotated);
    RtTickResult t5 = RtOnTick(rq.get(), 21u, 1000u, 36000u);
    EXPECT_TRUE(t5.quantum_expired);
    EXPECT_TRUE(t5.rotated);
    EXPECT_EQ(t5.next_task_id, 22u);
    EXPECT_EQ(rq->stats.rr_rotations, 2u);

    // Dequeue middle task (20 is at tail, 21 is after 22? Order is [22, 20, 21]).
    EXPECT_EQ(RtDequeue(rq.get(), 20u), RtStatus::Ok);
    EXPECT_EQ(RtPickNext(rq.get(), 37000u).task_id, 22u);
    EXPECT_EQ(RtDequeue(rq.get(), 22u), RtStatus::Ok);
    EXPECT_EQ(RtPickNext(rq.get(), 38000u).task_id, 21u);

    // Single RR task: quantum expires and resets, rotated == false.
    EXPECT_FALSE(RtOnTick(rq.get(), 21u, 1000u, 39000u).quantum_expired);
    RtTickResult solo = RtOnTick(rq.get(), 21u, 1000u, 40000u);
    EXPECT_TRUE(solo.quantum_expired);
    EXPECT_FALSE(solo.rotated);
    EXPECT_FALSE(solo.preempt_needed);
    EXPECT_EQ(solo.next_task_id, 21u);
}

// ===========================================================================
// 3. RT Bandwidth Throttling, Saturation, & Period Replenish
// ===========================================================================
void TestRtBandwidthThrottleAndReplenish()
{
    auto rq = std::make_unique<RtRunqueueState>();
    RtRunqueueInit(rq.get(), 0u);

    EXPECT_EQ(rq->bandwidth.config.rt_period_us, 1000000ULL);
    EXPECT_EQ(rq->bandwidth.config.rt_runtime_us, 950000ULL);
    EXPECT_EQ(RtBandwidthRemainingUs(*rq), 950000ULL);
    EXPECT_FALSE(RtIsThrottled(*rq));

    // Reject invalid bandwidth configs without changing current config.
    EXPECT_FALSE(RtValidateBandwidthConfig(RtBandwidthConfig{0u, 0u, true}));
    EXPECT_FALSE(RtValidateBandwidthConfig(RtBandwidthConfig{100000u, 100001u, true}));
    EXPECT_EQ(RtSetBandwidthConfig(rq.get(), RtBandwidthConfig{0u, 0u, true}, 10u), RtStatus::InvalidParam);
    EXPECT_EQ(RtSetBandwidthConfig(rq.get(), RtBandwidthConfig{100000u, 100001u, true}, 10u), RtStatus::InvalidParam);
    EXPECT_EQ(rq->bandwidth.config.rt_period_us, 1000000ULL);
    EXPECT_EQ(rq->bandwidth.config.rt_runtime_us, 950000ULL);

    EXPECT_EQ(RtEnqueue(rq.get(), 50u, RtClass::Fifo, 80u), RtStatus::Ok);

    // Charge 949,999 us -> 1 us remaining, not throttled.
    EXPECT_FALSE(RtBandwidthCharge(rq.get(), 949999ULL, 500000ULL));
    EXPECT_FALSE(RtIsThrottled(*rq));
    EXPECT_EQ(RtBandwidthRemainingUs(*rq), 1ULL);
    EXPECT_EQ(RtPickNext(rq.get(), 500001ULL).status, RtStatus::Ok);

    // Charge final 1 us -> throttled, RT picks blocked so MLFQ can run.
    EXPECT_TRUE(RtBandwidthCharge(rq.get(), 1ULL, 500002ULL));
    EXPECT_TRUE(RtIsThrottled(*rq));
    EXPECT_EQ(RtBandwidthRemainingUs(*rq), 0ULL);
    EXPECT_FALSE(RtShouldPreempt(*rq, RtClass::None, 0u));
    EXPECT_EQ(RtPickNext(rq.get(), 999999ULL).status, RtStatus::Throttled);
    EXPECT_EQ(rq->stats.throttled_picks, 1u);

    // Backward timestamp must not underflow or prematurely replenish.
    EXPECT_FALSE(RtBandwidthReplenishIfDue(rq.get(), 100ULL));
    EXPECT_TRUE(RtIsThrottled(*rq));

    // Period rollover at t = 1,000,000 us replenishes cleanly.
    const RtPickResult after = RtPickNext(rq.get(), 1000000ULL);
    EXPECT_EQ(after.status, RtStatus::Ok);
    EXPECT_EQ(after.task_id, 50u);
    EXPECT_FALSE(RtIsThrottled(*rq));
    EXPECT_EQ(RtBandwidthRemainingUs(*rq), 950000ULL);
    EXPECT_EQ(rq->bandwidth.replenish_events, 1u);

    // Saturating charge (UINT64_MAX) must throttle cleanly without wrap.
    EXPECT_TRUE(RtBandwidthCharge(rq.get(), 0xFFFFFFFFFFFFFFFFULL, 1100000ULL));
    EXPECT_TRUE(RtIsThrottled(*rq));
    EXPECT_EQ(RtBandwidthRemainingUs(*rq), 0ULL);

    // Multi-period jump (t = 6,500,000 us) advances cleanly by 5 periods.
    EXPECT_TRUE(RtBandwidthReplenishIfDue(rq.get(), 6500000ULL));
    EXPECT_FALSE(RtIsThrottled(*rq));
    EXPECT_EQ(rq->bandwidth.period_start_us, 6000000ULL);
    EXPECT_EQ(RtBandwidthRemainingUs(*rq), 950000ULL);

    // Valid zero-runtime cap (0 / 100ms) immediately throttles RT.
    EXPECT_EQ(RtSetBandwidthConfig(rq.get(), RtBandwidthConfig{100000ULL, 0ULL, true}, 6500000ULL), RtStatus::Ok);
    EXPECT_TRUE(RtIsThrottled(*rq));
    EXPECT_EQ(RtPickNext(rq.get(), 6600000ULL).status, RtStatus::Throttled);

    // Disabled throttling allows picks unconditionally.
    EXPECT_EQ(RtSetBandwidthConfig(rq.get(), RtBandwidthConfig{100000ULL, 50000ULL, false}, 6600000ULL), RtStatus::Ok);
    EXPECT_FALSE(RtBandwidthCharge(rq.get(), 999999ULL, 6610000ULL));
    EXPECT_EQ(RtPickNext(rq.get(), 6610000ULL).status, RtStatus::Ok);
}

// ===========================================================================
// 4. RT Capacity Bounds & Invalid Input Rejections
// ===========================================================================
void TestRtCapacityAndInvalidRejections()
{
    auto rq = std::make_unique<RtRunqueueState>();
    RtRunqueueInit(rq.get(), 0u);

    EXPECT_EQ(RtEnqueue(nullptr, 1u, RtClass::Fifo, 50u), RtStatus::InvalidParam);
    EXPECT_EQ(RtEnqueue(rq.get(), 1u, RtClass::None, 50u), RtStatus::InvalidParam);
    EXPECT_EQ(RtEnqueue(rq.get(), 1u, RtClass::Fifo, 0u), RtStatus::InvalidParam);
    EXPECT_EQ(RtEnqueue(rq.get(), 1u, RtClass::Fifo, 100u), RtStatus::InvalidParam);
    EXPECT_EQ(RtEnqueue(rq.get(), 1u, RtClass::Rr, 50u, 0u), RtStatus::InvalidParam);

    EXPECT_EQ(RtDequeue(rq.get(), 999u), RtStatus::NotFound);
    EXPECT_EQ(RtYield(rq.get(), 999u), RtStatus::NotFound);
    EXPECT_EQ(RtOnTick(rq.get(), 999u, 1000u, 1000u).status, RtStatus::NotFound);

    for (u32 i = 0u; i < kRtMaxTasks; ++i)
    {
        const u8 prio = static_cast<u8>((i % (kRtMaxPriority - 1u)) + 1u);
        EXPECT_EQ(RtEnqueue(rq.get(), 100u + i, RtClass::Rr, prio, 4u), RtStatus::Ok);
    }
    EXPECT_EQ(rq->queued_count, kRtMaxTasks);
    EXPECT_EQ(RtEnqueue(rq.get(), 100u, RtClass::Rr, 50u, 4u), RtStatus::AlreadyQueued);
    EXPECT_EQ(RtEnqueue(rq.get(), 9999u, RtClass::Fifo, 50u), RtStatus::QueueFull);

    // Free one slot -> new enqueue succeeds.
    EXPECT_EQ(RtDequeue(rq.get(), 100u), RtStatus::Ok);
    EXPECT_EQ(RtEnqueue(rq.get(), 9999u, RtClass::Fifo, 99u), RtStatus::Ok);
    EXPECT_EQ(RtPickNext(rq.get(), 1000u).task_id, 9999u);
}

// ===========================================================================
// 5. Cgroup v2 Hierarchy: Depth Bound, Cycle Rejection, Reparent, & Pool
// ===========================================================================
void TestCgroupHierarchyDepthCycleAndPool()
{
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());

    // Root protections.
    EXPECT_EQ(CgroupTableDestroy(tbl.get(), kCgroupRootId), CgroupStatus::ProtectedRoot);
    EXPECT_EQ(CgroupTableReparent(tbl.get(), kCgroupRootId, kCgroupRootId), CgroupStatus::ProtectedRoot);

    // Invalid names rejected.
    u32 bad_id = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, nullptr, &bad_id), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "", &bad_id), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "bad/name", &bad_id), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "bad\\name", &bad_id), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "01234567890123456789012345678901", &bad_id),
              CgroupStatus::InvalidArg);

    // Chain down to depth 8 (root is depth 0; 8 nested children reach depth 8).
    u32 chain[kCgroupMaxDepth + 1u] = {};
    chain[0] = kCgroupRootId;
    for (u32 d = 1u; d <= kCgroupMaxDepth; ++d)
    {
        char nm[16] = {};
        std::snprintf(nm, sizeof(nm), "lvl%u", d);
        EXPECT_EQ(CgroupTableCreate(tbl.get(), chain[d - 1u], nm, &chain[d]), CgroupStatus::Ok);
        CgroupNodeSnapshot snap{};
        EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), chain[d], &snap));
        EXPECT_EQ(snap.depth, d);
    }

    // Depth 9 must be rejected with DepthExceeded.
    u32 too_deep = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), chain[kCgroupMaxDepth], "lvl9", &too_deep), CgroupStatus::DepthExceeded);
    EXPECT_EQ(CgroupTableGetStats(tbl.get()).depth_rejects, 1u);

    // Cycle rejections: self, direct child, and deep descendant.
    EXPECT_TRUE(CgroupTableWouldCreateCycle(tbl.get(), chain[2], chain[2]));
    EXPECT_TRUE(CgroupTableWouldCreateCycle(tbl.get(), chain[2], chain[3]));
    EXPECT_TRUE(CgroupTableWouldCreateCycle(tbl.get(), chain[2], chain[8]));
    EXPECT_EQ(CgroupTableReparent(tbl.get(), chain[2], chain[2]), CgroupStatus::CycleDetected);
    EXPECT_EQ(CgroupTableReparent(tbl.get(), chain[2], chain[3]), CgroupStatus::CycleDetected);
    EXPECT_EQ(CgroupTableReparent(tbl.get(), chain[2], chain[8]), CgroupStatus::CycleDetected);
    EXPECT_EQ(CgroupTableGetStats(tbl.get()).cycle_rejects, 3u);

    // Subtree reparent exceeding depth bound: create a 2-node branch and try
    // moving its top under depth-7 node (7 + 1 + 1 = 9 > 8).
    u32 br_top = kCgroupInvalidId;
    u32 br_leaf = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "branch", &br_top), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), br_top, "leaf", &br_leaf), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableReparent(tbl.get(), br_top, chain[7]), CgroupStatus::DepthExceeded);

    // Valid reparent under depth-6 node succeeds (depths become 7 and 8) and
    // rolls attached PID + memory cleanly onto the new ancestor chain.
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), br_leaf, 777u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableChargePidMemory(tbl.get(), 777u, 2048u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableReparent(tbl.get(), br_top, chain[6]), CgroupStatus::Ok);

    CgroupNodeSnapshot s_top{};
    CgroupNodeSnapshot s_leaf{};
    CgroupNodeSnapshot s_c6{};
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), br_top, &s_top));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), br_leaf, &s_leaf));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), chain[6], &s_c6));
    EXPECT_EQ(s_top.depth, 7u);
    EXPECT_EQ(s_leaf.depth, 8u);
    EXPECT_EQ(s_c6.pids_current, 1u);
    EXPECT_EQ(s_c6.memory_current, 2048u);

    // Non-empty destroy rejected; clean up and destroy.
    EXPECT_EQ(CgroupTableDestroy(tbl.get(), br_leaf), CgroupStatus::NotEmpty);
    EXPECT_EQ(CgroupTableDetachPid(tbl.get(), 777u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableDestroy(tbl.get(), br_top), CgroupStatus::NotEmpty);
    EXPECT_EQ(CgroupTableDestroy(tbl.get(), br_leaf), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableDestroy(tbl.get(), br_top), CgroupStatus::Ok);

    // Fill remaining pool slots up to kCgroupMaxNodes (32) -> PoolExhausted.
    CgroupTableInit(tbl.get());
    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        char nm[16] = {};
        std::snprintf(nm, sizeof(nm), "n%u", i);
        u32 cid = kCgroupInvalidId;
        EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, nm, &cid), CgroupStatus::Ok);
    }
    EXPECT_EQ(CgroupTableGetStats(tbl.get()).active_nodes, kCgroupMaxNodes);
    u32 extra = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "overflow", &extra), CgroupStatus::PoolExhausted);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "n1", &extra), CgroupStatus::AlreadyExists);
}

// ===========================================================================
// 6. Hierarchical pids.max Enforcement & LCA Cross-Cgroup PID Migration
// ===========================================================================
void TestCgroupPidsMaxAndMigration()
{
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());

    u32 dept = kCgroupInvalidId;
    u32 grp_a = kCgroupInvalidId;
    u32 grp_b = kCgroupInvalidId;
    u32 leaf_a = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "dept", &dept), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), dept, "grp-a", &grp_a), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), dept, "grp-b", &grp_b), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), grp_a, "leaf-a", &leaf_a), CgroupStatus::Ok);

    // Cap dept at 3 PIDs, grp_a at 2 PIDs.
    EXPECT_EQ(CgroupTableSetPidsMax(tbl.get(), dept, 3u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetPidsMax(tbl.get(), grp_a, 2u), CgroupStatus::Ok);

    // Attach 101 and fork 102 in leaf_a -> grp_a reaches 2, dept reaches 2.
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), leaf_a, 101u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableForkPid(tbl.get(), 101u, 102u), CgroupStatus::Ok);
    // 3rd PID under leaf_a breaches grp_a's pids.max=2 (fail-closed!).
    EXPECT_EQ(CgroupTableForkPid(tbl.get(), 102u, 103u), CgroupStatus::PidsLimitExceeded);
    EXPECT_EQ(CgroupTableLookupPid(tbl.get(), 103u), kCgroupInvalidId);

    // Attach 103 in grp_b -> dept reaches 3 (at cap).
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), grp_b, 103u), CgroupStatus::Ok);
    // 4th PID anywhere under dept fails closed on dept's pids.max=3.
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), grp_b, 104u), CgroupStatus::PidsLimitExceeded);

    // Cross-cgroup migration under FULL ancestor dept (3/3):
    // Moving PID 101 from leaf_a -> grp_b has LCA = dept, so dept stays 3/3!
    EXPECT_EQ(CgroupTableMigratePid(tbl.get(), 101u, grp_b), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableLookupPid(tbl.get(), 101u), grp_b);

    CgroupNodeSnapshot s_root{};
    CgroupNodeSnapshot s_dept{};
    CgroupNodeSnapshot s_ga{};
    CgroupNodeSnapshot s_la{};
    CgroupNodeSnapshot s_gb{};
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), kCgroupRootId, &s_root));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), dept, &s_dept));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), grp_a, &s_ga));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), leaf_a, &s_la));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), grp_b, &s_gb));

    EXPECT_EQ(s_root.pids_current, 3u);
    EXPECT_EQ(s_dept.pids_current, 3u);
    EXPECT_EQ(s_ga.pids_current, 1u);
    EXPECT_EQ(s_la.pids_current, 1u);
    EXPECT_EQ(s_la.pids_local, 1u);
    EXPECT_EQ(s_gb.pids_current, 2u);
    EXPECT_EQ(s_gb.pids_local, 2u);

    // Tighten grp_a.pids.max = 1 -> migrating 101 back to leaf_a fails closed.
    EXPECT_EQ(CgroupTableSetPidsMax(tbl.get(), grp_a, 1u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableMigratePid(tbl.get(), 101u, leaf_a), CgroupStatus::PidsLimitExceeded);
    EXPECT_EQ(CgroupTableLookupPid(tbl.get(), 101u), grp_b);

    // PID table exhaustion (128 PIDs) and invalid PID 0 rejection.
    CgroupTableInit(tbl.get());
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), kCgroupRootId, 0u), CgroupStatus::InvalidArg);
    for (u32 p = 1u; p <= kCgroupMaxPids; ++p)
    {
        EXPECT_EQ(CgroupTableAttachPid(tbl.get(), kCgroupRootId, p), CgroupStatus::Ok);
    }
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), kCgroupRootId, 1u), CgroupStatus::AlreadyExists);
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), kCgroupRootId, kCgroupMaxPids + 1u), CgroupStatus::PoolExhausted);
    EXPECT_EQ(CgroupTableDetachPid(tbl.get(), 1u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), kCgroupRootId, kCgroupMaxPids + 1u), CgroupStatus::Ok);
}

// ===========================================================================
// 7. Hierarchical memory.high Pressure, memory.max OOM, & PID Memory Rollup
// ===========================================================================
void TestCgroupMemoryHighMaxAndMigration()
{
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());

    u32 parent = kCgroupInvalidId;
    u32 child_a = kCgroupInvalidId;
    u32 child_b = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "parent", &parent), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), parent, "child-a", &child_a), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), parent, "child-b", &child_b), CgroupStatus::Ok);

    // Parent soft high=8192, hard max=16384; child_b hard max=6144.
    EXPECT_EQ(CgroupTableSetMemoryLimits(tbl.get(), parent, 8192u, 16384u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetMemoryLimits(tbl.get(), child_b, 4096u, 6144u), CgroupStatus::Ok);

    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), child_a, 201u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), child_b, 202u), CgroupStatus::Ok);

    // Charge 4096 to PID 201 -> below memory.high, no pressure.
    bool high_p = true;
    EXPECT_EQ(CgroupTableChargePidMemory(tbl.get(), 201u, 4096u, &high_p), CgroupStatus::Ok);
    EXPECT_FALSE(high_p);

    // Charge 5120 more to PID 201 (total 9216 > parent.memory_high 8192) -> Ok + soft pressure!
    EXPECT_EQ(CgroupTableChargePidMemory(tbl.get(), 201u, 5120u, &high_p), CgroupStatus::Ok);
    EXPECT_TRUE(high_p);

    CgroupNodeSnapshot sp{};
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sp.memory_current, 9216u);
    EXPECT_EQ(sp.memory_peak, 9216u);
    EXPECT_TRUE(sp.memory_high_pressure);

    // Hard OOM fail-closed: charging 8192 to PID 202 would exceed parent.memory_max (9216+8192 > 16384).
    EXPECT_EQ(CgroupTableChargePidMemory(tbl.get(), 202u, 8192u, &high_p), CgroupStatus::MemoryLimitExceeded);
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sp.memory_current, 9216u);

    // Overflow & underflow rejection.
    EXPECT_EQ(CgroupTableChargeMemory(tbl.get(), child_a, 0xFFFFFFFFFFFFFFFFULL), CgroupStatus::MemoryLimitExceeded);
    EXPECT_EQ(CgroupTableUnchargeMemory(tbl.get(), child_a, 10000u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableUnchargePidMemory(tbl.get(), 201u, 10000u), CgroupStatus::InvalidArg);

    // Migrating PID 201 (9216 bytes) into child_b (max 6144) must fail closed!
    EXPECT_EQ(CgroupTableMigratePid(tbl.get(), 201u, child_b), CgroupStatus::MemoryLimitExceeded);
    EXPECT_EQ(CgroupTableLookupPid(tbl.get(), 201u), child_a);

    // Uncharge 4096 from PID 201 (now 5120 bytes) -> clears parent memory.high pressure.
    EXPECT_EQ(CgroupTableUnchargePidMemory(tbl.get(), 201u, 4096u), CgroupStatus::Ok);
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sp.memory_current, 5120u);
    EXPECT_EQ(sp.memory_peak, 9216u);
    EXPECT_FALSE(sp.memory_high_pressure);

    // Now migrate PID 201 (5120 bytes <= child_b.max 6144, > child_b.high 4096) -> succeeds!
    EXPECT_EQ(CgroupTableMigratePid(tbl.get(), 201u, child_b), CgroupStatus::Ok);

    CgroupNodeSnapshot sa{};
    CgroupNodeSnapshot sb{};
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), child_a, &sa));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), child_b, &sb));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sa.memory_current, 0u);
    EXPECT_EQ(sb.memory_current, 5120u);
    EXPECT_TRUE(sb.memory_high_pressure);
    EXPECT_EQ(sp.memory_current, 5120u);

    // Detaching PID 201 automatically uncharges its 5120 bytes up the entire chain.
    EXPECT_EQ(CgroupTableDetachPid(tbl.get(), 201u), CgroupStatus::Ok);
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), child_b, &sb));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sb.memory_current, 0u);
    EXPECT_FALSE(sb.memory_high_pressure);
    EXPECT_EQ(sp.memory_current, 0u);
}

// ===========================================================================
// 8. cpu.weight Sibling Shares & Hierarchical cpu.max Throttle + Burst
// ===========================================================================
void TestCgroupCpuWeightAndMaxBurst()
{
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());

    u32 parent = kCgroupInvalidId;
    u32 ca = kCgroupInvalidId;
    u32 cb = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "cpu-parent", &parent), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), parent, "cpu-a", &ca), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), parent, "cpu-b", &cb), CgroupStatus::Ok);

    // Weight validation: [1..10000].
    EXPECT_EQ(CgroupTableSetCpuWeight(tbl.get(), ca, 0u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuWeight(tbl.get(), ca, 10001u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuWeight(tbl.get(), ca, 1u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuWeight(tbl.get(), ca, 10000u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuWeight(tbl.get(), ca, 300u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuWeight(tbl.get(), cb, 100u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableEffectiveCpuSharePpm(tbl.get(), kCgroupRootId), 1000000u);
    EXPECT_EQ(CgroupTableEffectiveCpuSharePpm(tbl.get(), ca), 750000u);
    EXPECT_EQ(CgroupTableEffectiveCpuSharePpm(tbl.get(), cb), 250000u);

    // cpu.max validation: reject period == 0, burst > quota, burst with unlimited.
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), parent, 20000u, 0u, 0u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), parent, 20000u, 100000u, 20001u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), parent, kCgroupUnlimitedCpuQuota, 100000u, 1000u),
              CgroupStatus::InvalidArg);

    // Parent quota = 30ms / 100ms with 15ms burst; children unlimited.
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), parent, 30000u, 100000u, 15000u), CgroupStatus::Ok);

    // Period 1 (t=0): ca uses 15ms -> leaves 15ms unused for burst accumulation.
    EXPECT_EQ(CgroupTableChargeCpu(tbl.get(), ca, 15000u, 0u), CgroupStatus::Ok);
    EXPECT_FALSE(CgroupTableIsCpuThrottled(tbl.get(), ca, 15000u));
    EXPECT_FALSE(CgroupTableIsCpuThrottled(tbl.get(), cb, 15000u));

    // Period 2 (t=100ms): burst bucket replenishes to 15ms -> effective limit = 45ms.
    EXPECT_EQ(CgroupTableChargeCpu(tbl.get(), ca, 25000u, 100000u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableChargeCpu(tbl.get(), cb, 15000u, 125000u), CgroupStatus::Ok);
    CgroupNodeSnapshot sp{};
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sp.cpu_burst_bucket_us, 15000u);
    EXPECT_EQ(sp.cpu_consumed_us, 40000u);
    EXPECT_FALSE(sp.cpu_throttled);

    // Final 5ms hits 45ms -> parent throttles BOTH ca and cb hierarchically!
    EXPECT_EQ(CgroupTableChargeCpu(tbl.get(), ca, 5000u, 140000u), CgroupStatus::CpuThrottled);
    EXPECT_TRUE(CgroupTableIsCpuThrottled(tbl.get(), ca, 150000u));
    EXPECT_TRUE(CgroupTableIsCpuThrottled(tbl.get(), cb, 150000u));

    // Period 3 (t=200ms): replenishes cleanly, burst bucket consumed down to 0.
    EXPECT_TRUE(CgroupTableReplenishCpu(tbl.get(), cb, 200000u));
    EXPECT_FALSE(CgroupTableIsCpuThrottled(tbl.get(), ca, 200000u));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sp.cpu_burst_bucket_us, 0u);
    EXPECT_EQ(sp.cpu_consumed_us, 0u);
    EXPECT_EQ(sp.cpu_nr_throttled, 1u);

    // Now without burst, 30ms throttles immediately.
    EXPECT_EQ(CgroupTableChargeCpu(tbl.get(), cb, 30000u, 210000u), CgroupStatus::CpuThrottled);
    EXPECT_TRUE(CgroupTableIsCpuThrottled(tbl.get(), ca, 250000u));

    // Multi-period idle jump (t=10s) refills burst bucket up to 15ms without overflow.
    EXPECT_FALSE(CgroupTableIsCpuThrottled(tbl.get(), ca, 10000000ULL));
    EXPECT_TRUE(CgroupTableGetNodeSnapshot(tbl.get(), parent, &sp));
    EXPECT_EQ(sp.cpu_burst_bucket_us, 15000u);
}

// ===========================================================================
// 9. Global SpinLock Facade & Combined `RtCgroupSelfTest()` Verification
// ===========================================================================
void TestGlobalFacadeAndSelfTest()
{
    CgroupInit();

    u32 svc = kCgroupInvalidId;
    EXPECT_EQ(CgroupCreate(kCgroupRootId, "global-svc", &svc), CgroupStatus::Ok);
    EXPECT_EQ(CgroupAttachPid(svc, 500u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupChargePidMemory(500u, 4096u), CgroupStatus::Ok);

    const CgroupStats before_stats = CgroupGetStats();
    EXPECT_EQ(before_stats.active_nodes, 2u);
    EXPECT_EQ(before_stats.active_pids, 1u);

    g_crypto_serial.clear();
    RtCgroupSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[rt-cgroup-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);

    // Verify RtCgroupSelfTest() left live global cgroup state untouched.
    const CgroupStats after_stats = CgroupGetStats();
    EXPECT_EQ(after_stats.active_nodes, before_stats.active_nodes);
    EXPECT_EQ(after_stats.active_pids, before_stats.active_pids);
    EXPECT_EQ(CgroupLookupPid(500u), svc);

    CgroupNodeSnapshot snap{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(svc, &snap));
    EXPECT_EQ(snap.memory_current, 4096u);
}

// ===========================================================================
// 10. L11 Live Scheduler RT Ordering Rules (`RtOrderKey` / `RtOrderedInsert*`)
// ===========================================================================
void TestRtOrderKeyRules()
{
    EXPECT_EQ(RtOrderKey(true, 0u, 0u, false), kRtKernelOrderKey);
    EXPECT_EQ(RtOrderKey(true, 0u, 0u, true), kRtKernelOrderKey);
    EXPECT_TRUE(RtPreempts(RtOrderKey(true, 0u, 0u, false), RtOrderKey(false, 99u, 0u, false)));
    EXPECT_FALSE(RtPreempts(RtOrderKey(false, 99u, 0u, false), RtOrderKey(true, 0u, 0u, false)));
    EXPECT_EQ(RtOrderKey(false, 0u, 90u, false), 90u);
    EXPECT_EQ(RtOrderKey(false, 50u, 10u, false), 50u);
    EXPECT_EQ(RtOrderKey(false, 99u, 0u, true), 0u);
    EXPECT_FALSE(RtPreempts(RtOrderKey(false, 10u, 0u, false), RtOrderKey(false, 0u, 90u, false)));
    EXPECT_TRUE(RtPreempts(RtOrderKey(false, 0u, 90u, false), RtOrderKey(false, 10u, 0u, false)));
    EXPECT_FALSE(RtPreempts(RtOrderKey(false, 50u, 0u, false), RtOrderKey(false, 50u, 0u, false)));
}

} // namespace

int main()
{
    TestRtBitmapExhaustiveOrder();
    TestRtFifoVsRrSemantics();
    TestRtBandwidthThrottleAndReplenish();
    TestRtCapacityAndInvalidRejections();
    TestCgroupHierarchyDepthCycleAndPool();
    TestCgroupPidsMaxAndMigration();
    TestCgroupMemoryHighMaxAndMigration();
    TestCgroupCpuWeightAndMaxBurst();
    TestGlobalFacadeAndSelfTest();
    TestRtOrderKeyRules();
    return duetos_host_test::finish_main("rt_cgroup_wave20");
}
