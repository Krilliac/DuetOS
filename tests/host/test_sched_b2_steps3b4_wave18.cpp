// SPDX-License-Identifier: MIT
//
// Host unit tests for Wave 18: B2-followup Steps 3b & 4
//   1. `kernel/sched/sched_b2_policy.h` — 2-deep ctxsw lock handoff plan & LIFO
//      validation, inner-release IF masking, dynamic fresh/resumed task lockdep
//      held-set seeding & stripping, try-steal/balance probe budgets, and
//      per-CPU local fastpath vs global blocking handoff gate.
//   2. `kernel/cpu/percpu.h` — live `cpu::PerCpu` 2-deep `PerCpuPushCtxswLock`
//      / `PerCpuPopCtxswLock` LIFO ordering, scrubbing, overflow/underflow, and
//      handoff reconciliation with `sched_b2_policy.h`.
//   3. `kernel/diag/event_trace.h` — per-CPU lockless single-writer rings
//      (`kEventMaxCpus`), CPU slot clamping, ring wrap-around, truncated-tail
//      snapshot, and multi-thread (`std::thread`) per-CPU append + tick-sorted
//      K-way merge snapshot.
//   4. Multi-thread (`std::thread`) stress for writer-preference RwLock,
//      optimistic SeqLock, and non-blocking try-steal across 4 per-CPU queues
//      using `sched::b2::PeerTryBudget` (ASan/UBSan/TSan clean), plus a
//      deterministic handshake test of the ContendedBusy skip path.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "cpu/percpu.h"
#include "diag/event_trace.h"
#include "sched/sched_b2_policy.h"
#include "sync/lockdep.h"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
namespace b2 = duetos::sched::b2;

// =========================================================================
// 1. sched_b2_policy.h unit tests
// =========================================================================

void TestSchedB2Policy()
{
    static_assert(b2::kLockClassSchedId == sync::kLockClassSched);
    static_assert(b2::kLockClassSchedRunqId == sync::kLockClassSchedRunq);
    static_assert(b2::kCtxswMaxLocks == cpu::kCtxswLockStackMax);

    // Handoff plans for all 4 (global, local) combinations.
    {
        const b2::CtxswHandoffPlan p2 = b2::MakeCtxswHandoffPlan(true, true);
        EXPECT_EQ(p2.lock_count, 2u);
        EXPECT_EQ(p2.push_order[0], b2::CtxswLockRole::GlobalSched);
        EXPECT_EQ(p2.push_order[1], b2::CtxswLockRole::LocalRunq);
        EXPECT_EQ(p2.pop_order[0], b2::CtxswLockRole::LocalRunq);
        EXPECT_EQ(p2.pop_order[1], b2::CtxswLockRole::GlobalSched);
        EXPECT_EQ(p2.lockdep_classes[0], b2::kLockClassSchedId);
        EXPECT_EQ(p2.lockdep_classes[1], b2::kLockClassSchedRunqId);
        EXPECT_TRUE(b2::ValidateCtxswPushSequence(p2.push_order, p2.lock_count));
        EXPECT_TRUE(b2::ValidateCtxswLifoPopSequence(p2.push_order, p2.pop_order, p2.lock_count));

        // FIFO pop on 2-deep stack must be rejected.
        EXPECT_FALSE(b2::ValidateCtxswLifoPopSequence(p2.push_order, p2.push_order, p2.lock_count));

        const b2::CtxswHandoffPlan p1_global = b2::MakeCtxswHandoffPlan(true, false);
        EXPECT_EQ(p1_global.lock_count, 1u);
        EXPECT_EQ(p1_global.push_order[0], b2::CtxswLockRole::GlobalSched);
        EXPECT_TRUE(b2::ValidateCtxswPushSequence(p1_global.push_order, 1u));
        EXPECT_TRUE(b2::ValidateCtxswLifoPopSequence(p1_global.push_order, p1_global.pop_order, 1u));

        const b2::CtxswHandoffPlan p1_local = b2::MakeCtxswHandoffPlan(false, true);
        EXPECT_EQ(p1_local.lock_count, 1u);
        EXPECT_EQ(p1_local.push_order[0], b2::CtxswLockRole::LocalRunq);
        EXPECT_TRUE(b2::ValidateCtxswPushSequence(p1_local.push_order, 1u));

        const b2::CtxswHandoffPlan p0 = b2::MakeCtxswHandoffPlan(false, false);
        EXPECT_EQ(p0.lock_count, 0u);
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(p0.push_order, 0u));
    }

    // Reject inverted, duplicate, null, and over-deep push sequences.
    {
        const b2::CtxswLockRole inverted[2] = {b2::CtxswLockRole::LocalRunq, b2::CtxswLockRole::GlobalSched};
        const b2::CtxswLockRole dup_sched[2] = {b2::CtxswLockRole::GlobalSched, b2::CtxswLockRole::GlobalSched};
        const b2::CtxswLockRole dup_runq[2] = {b2::CtxswLockRole::LocalRunq, b2::CtxswLockRole::LocalRunq};
        const b2::CtxswLockRole none1[1] = {b2::CtxswLockRole::None};
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(inverted, 2u));
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(dup_sched, 2u));
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(dup_runq, 2u));
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(none1, 1u));
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(nullptr, 1u));
        EXPECT_FALSE(b2::ValidateCtxswPushSequence(inverted, 3u));
    }

    // RFLAGS IF masking across 1-deep and 2-deep releases + hard_irq_depth guard.
    {
        constexpr u64 kIfEnabled = 0x202ULL;
        constexpr u64 kIfDisabled = 0x002ULL;
        // 2-deep: inner release (idx 0) MUST mask IF; outer (idx 1) restores IF if hard_irq_depth == 0.
        EXPECT_EQ(b2::EffectiveReleaseRflags(kIfEnabled, 0u, 2u, 0u), kIfDisabled);
        EXPECT_EQ(b2::EffectiveReleaseRflags(kIfEnabled, 1u, 2u, 0u), kIfEnabled);
        // Nested hard IRQ: even outer release keeps IF masked.
        EXPECT_EQ(b2::EffectiveReleaseRflags(kIfEnabled, 1u, 2u, 1u), kIfDisabled);
        // 1-deep: index 0 is outermost.
        EXPECT_EQ(b2::EffectiveReleaseRflags(kIfEnabled, 0u, 1u, 0u), kIfEnabled);
        EXPECT_EQ(b2::EffectiveReleaseRflags(kIfEnabled, 0u, 1u, 2u), kIfDisabled);
        // Out-of-bounds index fails closed with IF masked.
        EXPECT_EQ(b2::EffectiveReleaseRflags(kIfEnabled, 2u, 2u, 0u), kIfDisabled);
    }

    // Fresh-task & resumed-task lockdep held-set seeding and cross-depth transitions.
    {
        EXPECT_EQ(b2::B2FreshTaskLockdepSeedCount(false, false), 0u);
        EXPECT_EQ(b2::B2FreshTaskLockdepSeedCount(true, false), 1u);
        EXPECT_EQ(b2::B2FreshTaskLockdepSeedCount(false, true), 1u);
        EXPECT_EQ(b2::B2FreshTaskLockdepSeedCount(true, true), 2u);

        u16 seed[4] = {};
        EXPECT_EQ(b2::SeedFreshTaskLockdepHeld(seed, 4u, true, true), 2u);
        EXPECT_EQ(seed[0], b2::kLockClassSchedId);
        EXPECT_EQ(seed[1], b2::kLockClassSchedRunqId);

        // Switch-out under 2-deep holding two sleeping mutexes, resume under 1-deep.
        u16 snap[8] = {sync::kLockClassCompositor, sync::kLockClassFat32, b2::kLockClassSchedId,
                       b2::kLockClassSchedRunqId};
        const u16 strip_two[2] = {b2::kLockClassSchedId, b2::kLockClassSchedRunqId};
        const u32 saved_depth = b2::StripTrailingLockClasses(snap, 4u, strip_two, 2u);
        EXPECT_EQ(saved_depth, 2u);
        EXPECT_EQ(snap[0], sync::kLockClassCompositor);
        EXPECT_EQ(snap[1], sync::kLockClassFat32);

        const u16 incoming_one[1] = {b2::kLockClassSchedId};
        u16 resumed[8] = {};
        const u32 resumed_depth = b2::BuildResumedTaskLockdepHeld(snap, saved_depth, incoming_one, 1u, resumed, 8u);
        EXPECT_EQ(resumed_depth, 3u);
        EXPECT_EQ(resumed[0], sync::kLockClassCompositor);
        EXPECT_EQ(resumed[1], sync::kLockClassFat32);
        EXPECT_EQ(resumed[2], b2::kLockClassSchedId);

        // Fresh task dynamically seeded for 2-deep incoming handoff.
        u16 fresh[4] = {};
        const u32 fresh_depth = b2::BuildFreshTaskLockdepHeld(strip_two, 2u, fresh, 4u);
        EXPECT_EQ(fresh_depth, 2u);
        EXPECT_EQ(fresh[0], b2::kLockClassSchedId);
        EXPECT_EQ(fresh[1], b2::kLockClassSchedRunqId);
    }

    // Try-lock peer probe budget helpers.
    {
        b2::PeerTryBudget bud = b2::MakePeerTryBudget(3u);
        EXPECT_TRUE(b2::PeerTryBudgetAllowsProbe(bud));
        b2::PeerTryBudgetRecord(bud, b2::PeerTryOutcome::ContendedBusy);
        EXPECT_EQ(bud.probes_used, 1u);
        EXPECT_EQ(bud.contended_skips, 1u);
        EXPECT_TRUE(b2::ShouldSkipPeerOnTryFailure(b2::PeerTryOutcome::ContendedBusy));
        EXPECT_TRUE(b2::ShouldSkipPeerOnTryFailure(b2::PeerTryOutcome::SelfDeadlock));
        EXPECT_FALSE(b2::ShouldSkipPeerOnTryFailure(b2::PeerTryOutcome::Acquired));

        b2::PeerTryBudgetRecord(bud, b2::PeerTryOutcome::SelfDeadlock);
        b2::PeerTryBudgetRecord(bud, b2::PeerTryOutcome::Acquired);
        EXPECT_EQ(bud.deadlock_skips, 1u);
        EXPECT_EQ(bud.acquired_count, 1u);
        EXPECT_FALSE(b2::PeerTryBudgetAllowsProbe(bud));
    }

    // Per-CPU local fastpath eligibility gate vs global blocking handoff.
    {
        b2::LocalFastpathInput in{};
        in.fastpath_enabled = true;
        in.caller_holds_global_sched = true;
        in.is_s3_ap_parking = false;
        in.current_is_running = true;
        in.current_no_requeue = false;
        in.current_suspended = false;
        in.local_runq_normal_len = 2u;
        in.has_local_idle = true;
        EXPECT_EQ(b2::EvaluateLocalFastpath(in), b2::FastpathDecision::EligibleLocalFastpath);

        // Each disqualifying condition forces global 1-deep handoff.
        {
            auto x = in;
            x.fastpath_enabled = false;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.caller_holds_global_sched = false;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.is_s3_ap_parking = true;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.current_is_running = false; // blocking WaitQueue/Sleep/Exit path
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.current_no_requeue = true;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.current_suspended = true;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.local_runq_normal_len = 0u;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
        {
            auto x = in;
            x.has_local_idle = false;
            EXPECT_EQ(b2::EvaluateLocalFastpath(x), b2::FastpathDecision::UseGlobalHandoff);
        }
    }
}

// =========================================================================
// 2. Live cpu::PerCpu 2-deep ctxsw lock-pass stack LIFO tests
// =========================================================================

void TestPerCpu2DeepCtxswLockStackLifo()
{
    EXPECT_EQ(cpu::kPerCpuKernelRsp, 32u);
    EXPECT_EQ(cpu::kPerCpuUserRspScratch, 40u);
    EXPECT_EQ(cpu::kCtxswLockStackMax, 2u);

    cpu::PerCpu pcpu{};
    int fake_sched_lock = 1;
    int fake_runq_lock = 2;
    int fake_extra_lock = 3;

    // 2-deep push (outer sched -> inner runq) and strict LIFO pop + scrub.
    EXPECT_TRUE(cpu::PerCpuPushCtxswLock(&pcpu, &fake_sched_lock, 0x202ULL));
    EXPECT_TRUE(cpu::PerCpuPushCtxswLock(&pcpu, &fake_runq_lock, 0x002ULL));
    EXPECT_FALSE(cpu::PerCpuPushCtxswLock(&pcpu, &fake_extra_lock, 0x246ULL));
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 2u);

    std::array<b2::CtxswLockRole, 2> pushed_roles = {b2::CtxswLockRole::GlobalSched, b2::CtxswLockRole::LocalRunq};
    std::array<b2::CtxswLockRole, 2> popped_roles = {};

    for (u32 i = 0; i < 2u; ++i)
    {
        void* lock = nullptr;
        u64 flags = 0u;
        EXPECT_TRUE(cpu::PerCpuPopCtxswLock(&pcpu, &lock, &flags));
        if (lock == &fake_runq_lock)
        {
            popped_roles[i] = b2::CtxswLockRole::LocalRunq;
            EXPECT_EQ(flags, 0x002ULL);
        }
        else if (lock == &fake_sched_lock)
        {
            popped_roles[i] = b2::CtxswLockRole::GlobalSched;
            EXPECT_EQ(flags, 0x202ULL);
        }
    }
    EXPECT_TRUE(b2::ValidateCtxswLifoPopSequence(pushed_roles.data(), popped_roles.data(), 2u));
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 0u);
    EXPECT_EQ(pcpu.ctxsw_lock_stack[0], nullptr);
    EXPECT_EQ(pcpu.ctxsw_lock_stack[1], nullptr);
    EXPECT_EQ(pcpu.ctxsw_lock_flags_stack[0], 0u);
    EXPECT_EQ(pcpu.ctxsw_lock_flags_stack[1], 0u);

    void* extra = reinterpret_cast<void*>(0xBEEF);
    EXPECT_FALSE(cpu::PerCpuPopCtxswLock(&pcpu, &extra, nullptr));
    EXPECT_EQ(extra, nullptr);
}

// =========================================================================
// 3. Per-CPU event_trace multi-CPU append + tick-sorted merge snapshot
// =========================================================================

void TestPerCpuEventTraceMultiCpuAppendAndSnapshotSort()
{
    EXPECT_EQ(diag::kEventMaxCpus, 32u);
    EXPECT_EQ(diag::kEventPerCpuRingCapacity, 128u);
    EXPECT_EQ(diag::EventTraceClampCpuSlot(0u), 0u);
    EXPECT_EQ(diag::EventTraceClampCpuSlot(31u), 31u);
    EXPECT_EQ(diag::EventTraceClampCpuSlot(32u), 0u);
    EXPECT_EQ(diag::EventTraceClampCpuSlot(0xFFFFFFFFu), 0u);

    auto rings = std::make_unique<diag::EventTraceRingSet>();
    rings->Reset();
    EXPECT_EQ(rings->TotalRecords(), 0ULL);
    EXPECT_EQ(rings->LiveCount(), 0u);

    // Sentinel rejection.
    rings->Append(0u, 10ULL, diag::kEventNone, 1u, 2u);
    EXPECT_EQ(rings->TotalRecords(), 0ULL);

    // Deterministic cross-CPU interleaved ticks + tie-breaking + out-of-range clamp.
    rings->Append(3u, 50ULL, diag::kEventSchedSwitch, 3u, 50u);
    rings->Append(1u, 20ULL, diag::kEventIrq, 1u, 20u);
    rings->Append(0u, 10ULL, diag::kEventSyscallEnter, 0u, 10u);
    rings->Append(2u, 20ULL, diag::kEventSyscallExit, 2u, 20u); // tie with CPU 1
    rings->Append(31u, 40ULL, diag::kEventCustom, 31u, 40u);
    rings->Append(123u, 60ULL, diag::kEventCustom, 0u, 60u); // clamps to CPU 0

    EXPECT_EQ(rings->TotalRecords(), 6ULL);
    EXPECT_EQ(rings->LiveCount(), 6u);
    EXPECT_EQ(rings->CpuLiveCount(0u), 2u);
    EXPECT_EQ(rings->CpuLiveCount(31u), 1u);

    std::array<diag::EventRecord, 8> snap{};
    const u32 got = rings->Snapshot(snap.data(), static_cast<u32>(snap.size()));
    EXPECT_EQ(got, 6u);
    const std::array<u64, 6> expected_ticks = {10ULL, 20ULL, 20ULL, 40ULL, 50ULL, 60ULL};
    const std::array<u32, 6> expected_cpus = {0u, 1u, 2u, 31u, 3u, 0u};
    for (u32 i = 0; i < 6u; ++i)
    {
        EXPECT_EQ(snap[i].tick, expected_ticks[i]);
        EXPECT_EQ(snap[i]._pad0, expected_cpus[i]);
    }

    // Truncated out_capacity returns the MOST RECENT records sorted oldest-first.
    std::array<diag::EventRecord, 3> tail{};
    const u32 tail_n = rings->Snapshot(tail.data(), 3u);
    EXPECT_EQ(tail_n, 3u);
    EXPECT_EQ(tail[0].tick, 40ULL);
    EXPECT_EQ(tail[1].tick, 50ULL);
    EXPECT_EQ(tail[2].tick, 60ULL);

    // Per-CPU wrap-around (> kEventPerCpuRingCapacity = 128 on CPU 2).
    rings->Reset();
    for (u64 t = 1ULL; t <= 200ULL; ++t)
    {
        rings->Append(2u, t * 10ULL, diag::kEventCustom, 2u, t);
    }
    EXPECT_EQ(rings->CpuTotalRecords(2u), 200ULL);
    EXPECT_EQ(rings->CpuLiveCount(2u), diag::kEventPerCpuRingCapacity);
    std::vector<diag::EventRecord> wrap_buf(diag::kEventPerCpuRingCapacity);
    const u32 wrap_n = rings->Snapshot(wrap_buf.data(), static_cast<u32>(wrap_buf.size()));
    EXPECT_EQ(wrap_n, diag::kEventPerCpuRingCapacity);
    EXPECT_EQ(wrap_buf[0].arg1, 73ULL); // 200 - 128 + 1
    EXPECT_EQ(wrap_buf[wrap_n - 1u].arg1, 200ULL);
    for (u32 i = 1u; i < wrap_n; ++i)
    {
        EXPECT_TRUE(wrap_buf[i].tick >= wrap_buf[i - 1u].tick);
    }

    // Concurrent multi-thread append across 4 disjoint CPUs + tick-sorted merge.
    rings->Reset();
    constexpr u32 kCpus = 4u;
    constexpr u32 kPerCpu = 64u;
    std::vector<std::thread> threads;
    threads.reserve(kCpus);
    for (u32 c = 0; c < kCpus; ++c)
    {
        threads.emplace_back(
            [&rings, c]()
            {
                for (u32 i = 0; i < kPerCpu; ++i)
                {
                    // Interleaved monotonic ticks per CPU: c + i * kCpus.
                    const u64 tick = static_cast<u64>(i) * kCpus + c + 1ULL;
                    rings->Append(c, tick, diag::kEventCustom, c, i);
                }
            });
    }
    for (auto& th : threads)
    {
        th.join();
    }

    EXPECT_EQ(rings->TotalRecords(), static_cast<u64>(kCpus * kPerCpu));
    EXPECT_EQ(rings->LiveCount(), kCpus * kPerCpu);
    std::vector<diag::EventRecord> merged(kCpus * kPerCpu);
    const u32 merged_n = rings->Snapshot(merged.data(), static_cast<u32>(merged.size()));
    EXPECT_EQ(merged_n, kCpus * kPerCpu);
    for (u32 i = 0; i < merged_n; ++i)
    {
        EXPECT_EQ(merged[i].tick, static_cast<u64>(i) + 1ULL);
        EXPECT_EQ(merged[i]._pad0, i % kCpus);
        EXPECT_EQ(merged[i].arg0, static_cast<u64>(i % kCpus));
        EXPECT_EQ(merged[i].arg1, static_cast<u64>(i / kCpus));
    }
}

// =========================================================================
// 4. Multi-thread std::thread RwLock / SeqLock / Try-Steal stress
// =========================================================================

// Writer-preference RwLock mirroring kernel/sync/rwlock.cpp state transitions.
class HostWriterPrefRwLock
{
  public:
    void LockShared()
    {
        std::unique_lock<std::mutex> lk(mu_);
        readers_cv_.wait(lk, [this]() { return !writer_active_ && waiting_writers_ == 0u; });
        ++active_readers_;
    }
    void UnlockShared()
    {
        std::unique_lock<std::mutex> lk(mu_);
        --active_readers_;
        if (active_readers_ == 0u && waiting_writers_ > 0u)
        {
            writers_cv_.notify_one();
        }
    }
    void LockExclusive()
    {
        std::unique_lock<std::mutex> lk(mu_);
        ++waiting_writers_;
        writers_cv_.wait(lk, [this]() { return !writer_active_ && active_readers_ == 0u; });
        --waiting_writers_;
        writer_active_ = true;
    }
    void UnlockExclusive()
    {
        std::unique_lock<std::mutex> lk(mu_);
        writer_active_ = false;
        if (waiting_writers_ > 0u)
        {
            writers_cv_.notify_one();
        }
        else
        {
            readers_cv_.notify_all();
        }
    }
    bool IsClean() const { return active_readers_ == 0u && !writer_active_ && waiting_writers_ == 0u; }

  private:
    std::mutex mu_;
    std::condition_variable readers_cv_;
    std::condition_variable writers_cv_;
    u32 active_readers_ = 0u;
    u32 waiting_writers_ = 0u;
    bool writer_active_ = false;
};

// Host ticket try-spinlock mirroring kernel/sync/spinlock.cpp TryAcquireImpl.
class HostTrySpinLock
{
  public:
    bool TryLock()
    {
        u32 expected = now_serving_.load(std::memory_order_acquire);
        if (next_ticket_.load(std::memory_order_relaxed) == expected &&
            next_ticket_.compare_exchange_strong(expected, expected + 1u, std::memory_order_acq_rel,
                                                 std::memory_order_relaxed))
        {
            return true;
        }
        return false;
    }
    void Lock()
    {
        const u32 ticket = next_ticket_.fetch_add(1u, std::memory_order_acquire);
        while (now_serving_.load(std::memory_order_acquire) != ticket)
        {
            std::this_thread::yield();
        }
    }
    void Unlock() { now_serving_.fetch_add(1u, std::memory_order_release); }
    bool IsUnlocked() const
    {
        return next_ticket_.load(std::memory_order_acquire) == now_serving_.load(std::memory_order_acquire);
    }

  private:
    std::atomic<u32> next_ticket_{0u};
    std::atomic<u32> now_serving_{0u};
};

// One simulated per-CPU runqueue: the ticket try-spinlock guards the deque.
struct SimRunq
{
    HostTrySpinLock lock;
    std::deque<u32> tasks;
};

// One non-blocking try-steal pass over the peers of `self` (the harness model of
// the kernel's cross-CPU steal path, shared by 4c and 4d). A failed TryLock is
// recorded as ContendedBusy and, per ShouldSkipPeerOnTryFailure, the peer is
// skipped: never escalated to a blocking Lock(). Each such peer gets its bit set
// in `contended_mask`. On the first acquired non-empty peer the back task is
// stolen into `task_id` and true is returned.
template <std::size_t N>
bool TryStealFromPeers(std::array<SimRunq, N>& runqs, u32 self, b2::PeerTryBudget& budget, u32& task_id,
                       u32& contended_mask)
{
    constexpr u32 kN = static_cast<u32>(N);
    for (u32 step = 1u; step < kN && b2::PeerTryBudgetAllowsProbe(budget); ++step)
    {
        const u32 peer = (self + step) % kN;
        if (!runqs[peer].lock.TryLock())
        {
            b2::PeerTryBudgetRecord(budget, b2::PeerTryOutcome::ContendedBusy);
            contended_mask |= 1u << peer;
            if (b2::ShouldSkipPeerOnTryFailure(b2::PeerTryOutcome::ContendedBusy))
            {
                continue;
            }
        }
        b2::PeerTryBudgetRecord(budget, b2::PeerTryOutcome::Acquired);
        bool got_task = false;
        if (!runqs[peer].tasks.empty())
        {
            task_id = runqs[peer].tasks.back();
            runqs[peer].tasks.pop_back();
            got_task = true;
        }
        runqs[peer].lock.Unlock();
        if (got_task)
        {
            return true;
        }
    }
    return false;
}

void TestMultiThreadRwLockSeqLockTryStealStress()
{
    // 4a. RwLock multi-reader / multi-writer invariant stress.
    {
        HostWriterPrefRwLock rwl;
        u64 field_a = 0ULL;
        u64 field_b = 0ULL;
        std::atomic<u32> mismatches{0u};
        constexpr u32 kWriters = 2u;
        constexpr u32 kReaders = 4u;
        constexpr u32 kIters = 1000u;

        std::vector<std::thread> workers;
        for (u32 w = 0; w < kWriters; ++w)
        {
            workers.emplace_back(
                [&]()
                {
                    for (u32 i = 0; i < kIters; ++i)
                    {
                        rwl.LockExclusive();
                        const u64 next = field_a + 1ULL;
                        field_a = next;
                        field_b = next;
                        rwl.UnlockExclusive();
                    }
                });
        }
        for (u32 r = 0; r < kReaders; ++r)
        {
            workers.emplace_back(
                [&]()
                {
                    for (u32 i = 0; i < kIters; ++i)
                    {
                        rwl.LockShared();
                        if (field_a != field_b)
                        {
                            mismatches.fetch_add(1u, std::memory_order_relaxed);
                        }
                        rwl.UnlockShared();
                    }
                });
        }
        for (auto& th : workers)
        {
            th.join();
        }
        EXPECT_EQ(mismatches.load(), 0u);
        EXPECT_EQ(field_a, static_cast<u64>(kWriters * kIters));
        EXPECT_EQ(field_b, static_cast<u64>(kWriters * kIters));
        EXPECT_TRUE(rwl.IsClean());
    }

    // 4b. SeqLock optimistic reader retry + coherence stress (TSan-clean atomics).
    {
        constexpr u64 kSalt = 0x5A5A5A5A5A5A5A5AULL;
        std::atomic<u32> seq{0u};
        std::atomic<u64> v0{0ULL};
        std::atomic<u64> v1{1ULL};
        std::atomic<u64> v2{kSalt};
        std::atomic<bool> writer_done{false};
        std::atomic<u32> torn{0u};
        std::atomic<u64> coherent_reads{0ULL};

        std::thread writer(
            [&]()
            {
                for (u64 i = 1ULL; i <= 4000ULL; ++i)
                {
                    const u32 s = seq.load(std::memory_order_relaxed);
                    seq.store(s + 1u, std::memory_order_release); // even -> odd
                    v0.store(i, std::memory_order_relaxed);
                    v1.store(i * 3ULL + 1ULL, std::memory_order_relaxed);
                    v2.store(i ^ kSalt, std::memory_order_relaxed);
                    seq.store(s + 2u, std::memory_order_release); // odd -> even
                }
                writer_done.store(true, std::memory_order_release);
            });

        std::vector<std::thread> readers;
        for (u32 r = 0; r < 3u; ++r)
        {
            readers.emplace_back(
                [&]()
                {
                    u64 local_reads = 0ULL;
                    while (!writer_done.load(std::memory_order_acquire) || local_reads < 1000ULL)
                    {
                        u64 a = 0ULL;
                        u64 b = 0ULL;
                        u64 c = 0ULL;
                        u32 s0 = 0u;
                        u32 s1 = 0u;
                        do
                        {
                            s0 = seq.load(std::memory_order_acquire);
                            if ((s0 & 1u) != 0u)
                            {
                                std::this_thread::yield();
                                continue;
                            }
                            a = v0.load(std::memory_order_relaxed);
                            b = v1.load(std::memory_order_relaxed);
                            c = v2.load(std::memory_order_relaxed);
                            std::atomic_thread_fence(std::memory_order_acquire);
                            s1 = seq.load(std::memory_order_relaxed);
                        } while ((s0 & 1u) != 0u || s0 != s1);

                        if (b != a * 3ULL + 1ULL || c != (a ^ kSalt))
                        {
                            torn.fetch_add(1u, std::memory_order_relaxed);
                        }
                        ++local_reads;
                        if (local_reads >= 6000ULL)
                        {
                            break;
                        }
                    }
                    coherent_reads.fetch_add(local_reads, std::memory_order_relaxed);
                });
        }
        writer.join();
        for (auto& th : readers)
        {
            th.join();
        }
        EXPECT_EQ(torn.load(), 0u);
        EXPECT_EQ(seq.load() & 1u, 0u);
        EXPECT_TRUE(coherent_reads.load() >= 3000ULL);
    }

    // 4c. 4-CPU try-steal stress using HostTrySpinLock + sched::b2::PeerTryBudget.
    {
        constexpr u32 kNumCpus = 4u;
        constexpr u32 kTotalTasks = 4000u;

        std::array<SimRunq, kNumCpus> runqs{};
        // Load all tasks unevenly onto CPU 0 so CPUs 1..3 must try-steal.
        for (u32 id = 0; id < kTotalTasks; ++id)
        {
            runqs[0].tasks.push_back(id);
        }

        std::vector<std::atomic<u32>> seen(kTotalTasks);
        for (auto& s : seen)
        {
            s.store(0u, std::memory_order_relaxed);
        }
        std::atomic<u32> remaining{kTotalTasks};
        std::atomic<u32> stolen_count{0u};
        std::atomic<u32> ready_threads{0u};
        std::atomic<bool> steal_wait_timed_out{false};

        std::vector<std::thread> cpus;
        for (u32 self = 0; self < kNumCpus; ++self)
        {
            cpus.emplace_back(
                [&, self]()
                {
                    ready_threads.fetch_add(1u, std::memory_order_acq_rel);
                    while (ready_threads.load(std::memory_order_acquire) < kNumCpus)
                    {
                        std::this_thread::yield();
                    }
                    u32 local_pops = 0u;
                    while (remaining.load(std::memory_order_acquire) > 0u)
                    {
                        u32 task_id = 0xFFFFFFFFu;
                        bool got_task = false;

                        // Once CPU 0 has popped 64 locally, hold it back until a peer has
                        // stolen at least once, so CPU 0 can never drain all 4000 items solo
                        // (ASan + parallel ctest starves the peers otherwise). Bounded by a
                        // deadline: on expiry record the failure and carry on, never hang.
                        if (self == 0u && local_pops >= 64u && stolen_count.load(std::memory_order_acquire) == 0u &&
                            !steal_wait_timed_out.load(std::memory_order_relaxed))
                        {
                            const auto steal_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                            while (stolen_count.load(std::memory_order_acquire) == 0u)
                            {
                                if (std::chrono::steady_clock::now() >= steal_deadline)
                                {
                                    steal_wait_timed_out.store(true, std::memory_order_relaxed);
                                    break;
                                }
                                std::this_thread::yield();
                            }
                        }

                        // Local pop first.
                        runqs[self].lock.Lock();
                        if (!runqs[self].tasks.empty())
                        {
                            task_id = runqs[self].tasks.front();
                            runqs[self].tasks.pop_front();
                            got_task = true;
                            ++local_pops;
                        }
                        runqs[self].lock.Unlock();

                        // Empty local queue -> non-blocking try-steal from peers.
                        if (!got_task)
                        {
                            b2::PeerTryBudget budget = b2::MakePeerTryBudget(kNumCpus);
                            u32 contended_mask = 0u;
                            if (TryStealFromPeers(runqs, self, budget, task_id, contended_mask))
                            {
                                got_task = true;
                                stolen_count.fetch_add(1u, std::memory_order_relaxed);
                            }
                        }

                        if (got_task)
                        {
                            seen[task_id].fetch_add(1u, std::memory_order_relaxed);
                            remaining.fetch_sub(1u, std::memory_order_release);
                        }
                        else
                        {
                            std::this_thread::yield();
                        }
                    }
                });
        }
        for (auto& th : cpus)
        {
            th.join();
        }

        if (steal_wait_timed_out.load())
        {
            std::fprintf(stderr, "4c: no peer CPU stole a task within 5s of CPU 0 holding back\n");
        }
        EXPECT_FALSE(steal_wait_timed_out.load());
        EXPECT_EQ(remaining.load(), 0u);
        EXPECT_TRUE(stolen_count.load() > 0u);
        for (u32 id = 0; id < kTotalTasks; ++id)
        {
            EXPECT_EQ(seen[id].load(), 1u);
        }
        for (u32 c = 0; c < kNumCpus; ++c)
        {
            EXPECT_TRUE(runqs[c].tasks.empty());
            EXPECT_TRUE(runqs[c].lock.IsUnlocked());
        }
    }
}

// 4d. Deterministic contended try-steal. 4c cannot prove the ContendedBusy path
// ran (CPU 0 parks off its lock until the first steal), so here an owner thread
// holds peer runqueue locks for windows bounded by an atomic phase handshake (no
// sleeps) while a stealer thread runs TryStealFromPeers against them:
//   A. peers 1 and 2 both held -> both TryLocks fail, both recorded ContendedBusy
//      and skipped, nothing stolen, held queues untouched;
//   B. peer 2 released, peer 1 held -> peer 1 skipped, peer 2's task stolen;
//   C. owner enqueues onto peer 1 under its lock, then releases -> the next steal
//      acquires peer 1 uncontended and takes the new back task.
// Afterwards every task is accounted for exactly once and both locks are free.
void TestContendedTryStealSkipsHeldPeer()
{
    constexpr u32 kNumCpus = 3u;
    constexpr u32 kStealer = 0u;
    constexpr u32 kTaskEnqueuedWhileHeld = 103u;

    std::array<SimRunq, kNumCpus> runqs{};
    runqs[1].tasks = {100u, 101u, 102u};
    runqs[2].tasks = {200u};

    struct Attempt
    {
        bool got = false;
        u32 task_id = 0xFFFFFFFFu;
        u32 contended_mask = 0u;
        b2::PeerTryBudget budget = b2::MakePeerTryBudget(kNumCpus);
    };
    std::array<Attempt, 3> attempts{};
    std::size_t peer1_len_after_a = 0u;
    std::size_t peer1_len_after_b = 0u;

    // 1: owner holds peers 1+2; 2: attempt A done; 3: peer 2 released;
    // 4: attempt B done; 5: peer 1 enqueued + released.
    std::atomic<u32> phase{0u};
    const auto wait_phase = [&phase](u32 want)
    {
        while (phase.load(std::memory_order_acquire) < want)
        {
            std::this_thread::yield();
        }
    };

    std::thread owner(
        [&]()
        {
            runqs[1].lock.Lock();
            runqs[2].lock.Lock();
            phase.store(1u, std::memory_order_release);

            wait_phase(2u);
            peer1_len_after_a = runqs[1].tasks.size(); // still under our lock
            runqs[2].lock.Unlock();
            phase.store(3u, std::memory_order_release);

            wait_phase(4u);
            peer1_len_after_b = runqs[1].tasks.size();
            runqs[1].tasks.push_back(kTaskEnqueuedWhileHeld);
            runqs[1].lock.Unlock();
            phase.store(5u, std::memory_order_release);
        });

    std::thread stealer(
        [&]()
        {
            for (u32 i = 0u; i < 3u; ++i)
            {
                wait_phase(2u * i + 1u);
                Attempt& a = attempts[i];
                a.got = TryStealFromPeers(runqs, kStealer, a.budget, a.task_id, a.contended_mask);
                phase.store(2u * i + 2u, std::memory_order_release);
            }
        });

    owner.join();
    stealer.join();

    // A: both peers held -> two ContendedBusy skips, no acquisition, no steal.
    EXPECT_FALSE(attempts[0].got);
    EXPECT_EQ(attempts[0].task_id, 0xFFFFFFFFu);
    EXPECT_EQ(attempts[0].contended_mask, 0b110u);
    EXPECT_EQ(attempts[0].budget.probes_used, 2u);
    EXPECT_EQ(attempts[0].budget.contended_skips, 2u);
    EXPECT_EQ(attempts[0].budget.acquired_count, 0u);
    EXPECT_EQ(attempts[0].budget.deadlock_skips, 0u);
    EXPECT_EQ(peer1_len_after_a, 3u);

    // B: peer 1 still held -> skipped; peer 2 free -> its task stolen.
    EXPECT_TRUE(attempts[1].got);
    EXPECT_EQ(attempts[1].task_id, 200u);
    EXPECT_EQ(attempts[1].contended_mask, 0b010u);
    EXPECT_EQ(attempts[1].budget.probes_used, 2u);
    EXPECT_EQ(attempts[1].budget.contended_skips, 1u);
    EXPECT_EQ(attempts[1].budget.acquired_count, 1u);
    EXPECT_EQ(peer1_len_after_b, 3u);

    // C: after release, peer 1 is acquired on the first probe; the back task is
    // the one the owner enqueued while holding the lock.
    EXPECT_TRUE(attempts[2].got);
    EXPECT_EQ(attempts[2].task_id, kTaskEnqueuedWhileHeld);
    EXPECT_EQ(attempts[2].contended_mask, 0u);
    EXPECT_EQ(attempts[2].budget.probes_used, 1u);
    EXPECT_EQ(attempts[2].budget.contended_skips, 0u);
    EXPECT_EQ(attempts[2].budget.acquired_count, 1u);

    // No task lost or duplicated: stolen + still queued == all five, once each.
    std::array<u32, 5> expected_ids = {100u, 101u, 102u, kTaskEnqueuedWhileHeld, 200u};
    std::array<u32, 5> seen_count{};
    const auto count_id = [&](u32 id)
    {
        for (std::size_t k = 0; k < expected_ids.size(); ++k)
        {
            if (expected_ids[k] == id)
            {
                ++seen_count[k];
                return;
            }
        }
        EXPECT_TRUE(false); // unknown task id surfaced
    };
    for (const Attempt& a : attempts)
    {
        if (a.got)
        {
            count_id(a.task_id);
        }
    }
    for (u32 c = 0; c < kNumCpus; ++c)
    {
        for (u32 id : runqs[c].tasks)
        {
            count_id(id);
        }
    }
    for (u32 n : seen_count)
    {
        EXPECT_EQ(n, 1u);
    }
    EXPECT_EQ(runqs[1].tasks.size(), 3u);
    EXPECT_TRUE(runqs[2].tasks.empty());
    for (u32 c = 0; c < kNumCpus; ++c)
    {
        EXPECT_TRUE(runqs[c].lock.IsUnlocked());
    }
}

} // namespace

int main()
{
    TestSchedB2Policy();
    TestPerCpu2DeepCtxswLockStackLifo();
    TestPerCpuEventTraceMultiCpuAppendAndSnapshotSort();
    TestMultiThreadRwLockSeqLockTryStealStress();
    TestContendedTryStealSkipsHeldPeer();
    return duetos_host_test::finish_main("test_sched_b2_steps3b4_wave18");
}
