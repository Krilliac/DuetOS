// SPDX-License-Identifier: MIT
//
// Host unit tests for Wave 22: `sched/reaper` `ReaperMain` `0xDEDEDEDE` race fix.
//   1. `kernel/sched/sched_b2_policy.h` — `EvaluateDyingSlotPublish`,
//      `EvaluateDyingSlotDrain`, `CtxswZombieHandoffCheck`, and `EffectiveReleaseRflags`
//      interaction across 1-deep and 2-deep context-switch lock handoffs.
//   2. Deterministic single-CPU IRQ-preemption reproduction of the pre-fix unlocked
//      `ctxsw_dying_task_to_zombie` drain bug (double-push + `0xDEDEDEDE` poison).
//   3. Multi-threaded (`std::thread`) SMP stress of the fixed protocol across 4 CPUs
//      (real `cpu::PerCpu` lock stacks + `ctxsw_dying_task_to_zombie`) and a
//      concurrent Reaper thread with 0xDE-poisoning and injected IRQ preemptions.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "cpu/percpu.h"
#include "sched/sched_b2_policy.h"
#include "sync/lockdep.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
namespace b2 = duetos::sched::b2;

constexpr u32 kHeapFreedPoison32 = 0xDEDEDEDEu;

// =========================================================================
// 1. Freestanding policy state-machine invariants (`sched_b2_policy.h`)
// =========================================================================

void TestDyingSlotPolicyInvariants()
{
    static_assert(b2::kLockClassSchedId == sync::kLockClassSched);
    static_assert(b2::kLockClassSchedRunqId == sync::kLockClassSchedRunq);
    static_assert(b2::kCtxswMaxLocks == cpu::kCtxswLockStackMax);

    // 1a. EvaluateDyingSlotPublish matrix.
    {
        const b2::DyingSlotPublishInput valid{
            .holds_global_sched = true,
            .irq_masked = true,
            .slot_occupied = false,
            .task_is_dead = true,
            .already_zombie_queued = false,
        };
        EXPECT_EQ(b2::EvaluateDyingSlotPublish(valid), b2::DyingSlotPublishVerdict::AllowPublish);

        {
            auto x = valid;
            x.holds_global_sched = false;
            EXPECT_EQ(b2::EvaluateDyingSlotPublish(x), b2::DyingSlotPublishVerdict::MissingSchedLock);
        }
        {
            auto x = valid;
            x.irq_masked = false;
            EXPECT_EQ(b2::EvaluateDyingSlotPublish(x), b2::DyingSlotPublishVerdict::IrqNotMasked);
        }
        {
            auto x = valid;
            x.slot_occupied = true;
            EXPECT_EQ(b2::EvaluateDyingSlotPublish(x), b2::DyingSlotPublishVerdict::SlotAlreadyOccupied);
        }
        {
            auto x = valid;
            x.task_is_dead = false;
            EXPECT_EQ(b2::EvaluateDyingSlotPublish(x), b2::DyingSlotPublishVerdict::TaskNotDead);
        }
        {
            auto x = valid;
            x.already_zombie_queued = true;
            EXPECT_EQ(b2::EvaluateDyingSlotPublish(x), b2::DyingSlotPublishVerdict::AlreadyZombieQueued);
        }
    }

    // 1b. EvaluateDyingSlotDrain matrix.
    {
        const b2::DyingSlotDrainInput valid_drain{
            .slot_occupied = true,
            .holds_global_sched = true,
            .inner_lock_held = false,
            .irq_masked = true,
            .dying_is_dead = true,
            .already_zombie_queued = false,
            .dying_is_current = false,
        };
        EXPECT_EQ(b2::EvaluateDyingSlotDrain(valid_drain), b2::DyingSlotDrainVerdict::DrainAndQueue);

        {
            auto x = valid_drain;
            x.slot_occupied = false;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::EmptyNoOp);
        }
        {
            // Exact pre-fix bug: g_sched_lock already released before drain.
            auto x = valid_drain;
            x.holds_global_sched = false;
            x.irq_masked = false;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::MissingSchedLock);
        }
        {
            // Inner local runqueue lock still held when attempting WaitQueueWakeOneLocked.
            auto x = valid_drain;
            x.inner_lock_held = true;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::InnerLockStillHeld);
        }
        {
            // IF=1 while draining ctxsw_dying_task_to_zombie.
            auto x = valid_drain;
            x.irq_masked = false;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::IrqNotMasked);
        }
        {
            auto x = valid_drain;
            x.dying_is_current = true;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::DyingStillCurrent);
        }
        {
            auto x = valid_drain;
            x.dying_is_dead = false;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::TaskNotDead);
        }
        {
            auto x = valid_drain;
            x.already_zombie_queued = true;
            EXPECT_EQ(b2::EvaluateDyingSlotDrain(x), b2::DyingSlotDrainVerdict::DuplicateZombieQueued);
        }
    }

    // 1c. End-to-end 3-stage CtxswZombieHandoffCheck.
    {
        const b2::DyingSlotPublishInput pub{
            .holds_global_sched = true,
            .irq_masked = true,
            .slot_occupied = false,
            .task_is_dead = true,
            .already_zombie_queued = false,
        };
        const b2::DyingSlotDrainInput drain{
            .slot_occupied = true,
            .holds_global_sched = true,
            .inner_lock_held = false,
            .irq_masked = true,
            .dying_is_dead = true,
            .already_zombie_queued = false,
            .dying_is_current = false,
        };
        const b2::ReaperTeardownInput reap{
            .task_is_dead = true,
            .zombie_queued = true,
            .owned_internal_mutexes_zero = true,
            .still_in_dying_slot = false,
            .still_current_or_on_runq = false,
        };
        EXPECT_TRUE(b2::CtxswZombieHandoffCheck(pub, drain, reap));

        {
            auto bad_pub = pub;
            bad_pub.holds_global_sched = false;
            EXPECT_FALSE(b2::CtxswZombieHandoffCheck(bad_pub, drain, reap));
        }
        {
            auto bad_drain = drain;
            bad_drain.irq_masked = false;
            EXPECT_FALSE(b2::CtxswZombieHandoffCheck(pub, bad_drain, reap));
        }
        {
            auto bad_reap = reap;
            bad_reap.zombie_queued = false;
            EXPECT_FALSE(b2::CtxswZombieHandoffCheck(pub, drain, bad_reap));
        }
        {
            auto bad_reap = reap;
            bad_reap.owned_internal_mutexes_zero = false;
            EXPECT_FALSE(b2::CtxswZombieHandoffCheck(pub, drain, bad_reap));
        }
        {
            auto bad_reap = reap;
            bad_reap.still_in_dying_slot = true;
            EXPECT_FALSE(b2::CtxswZombieHandoffCheck(pub, drain, bad_reap));
        }
        {
            auto bad_reap = reap;
            bad_reap.still_current_or_on_runq = true;
            EXPECT_FALSE(b2::CtxswZombieHandoffCheck(pub, drain, bad_reap));
        }
    }

    // 1d. Inner-lock release keeps IF=0 so dying-slot drain is always masked before outer release.
    {
        constexpr u64 kResumedIfOn = 0x202ULL;
        const u64 inner_rel = b2::EffectiveReleaseRflags(kResumedIfOn, 0u, 2u, 0u);
        const u64 outer_rel = b2::EffectiveReleaseRflags(kResumedIfOn, 1u, 2u, 0u);
        const u64 nested_irq_outer_rel = b2::EffectiveReleaseRflags(kResumedIfOn, 1u, 2u, 1u);
        EXPECT_EQ(inner_rel & b2::kRflagsIfBit, 0ULL);
        EXPECT_NE(outer_rel & b2::kRflagsIfBit, 0ULL);
        EXPECT_EQ(nested_irq_outer_rel & b2::kRflagsIfBit, 0ULL);
    }
}

// =========================================================================
// 2. Deterministic reproduction of pre-fix unlocked drain 0xDEDEDEDE race
// =========================================================================

void TestPreFixUnlockedDrainReproducesDoubleZombiePoison()
{
    struct SimTask
    {
        u64 id = 0u;
        bool is_dead = false;
        bool zombie_queued = false;
        u32 owned_internal_mutex_count = 0u;
        u32 reap_count = 0u;
        SimTask* next = nullptr;
    };

    cpu::PerCpu pcpu{};
    SimTask dying{};
    dying.id = 42u;
    dying.is_dead = true;
    dying.zombie_queued = false;
    dying.owned_internal_mutex_count = 0u;

    SimTask* g_zombies = nullptr;

    // Pre-fix `SchedExitTerminal` wrote the slot without holding `g_sched_lock`.
    pcpu.ctxsw_dying_task_to_zombie = &dying;

    // Pre-fix `SchedFinishTaskSwitch` (Task A) ALREADY released `g_sched_lock`
    // and restored `IF=1`, then read `pcpu.ctxsw_dying_task_to_zombie`.
    const b2::DyingSlotDrainVerdict pre_fix_verdict = b2::EvaluateDyingSlotDrain(b2::DyingSlotDrainInput{
        .slot_occupied = (pcpu.ctxsw_dying_task_to_zombie != nullptr),
        .holds_global_sched = false,
        .inner_lock_held = false,
        .irq_masked = false,
        .dying_is_dead = dying.is_dead,
        .already_zombie_queued = dying.zombie_queued,
        .dying_is_current = false,
    });
    EXPECT_EQ(pre_fix_verdict, b2::DyingSlotDrainVerdict::MissingSchedLock);

    // Task A reads `dying_a` BEFORE timer IRQ preempts between read and clear.
    SimTask* dying_a = static_cast<SimTask*>(pcpu.ctxsw_dying_task_to_zombie);
    EXPECT_EQ(dying_a, &dying);

    // --- Timer IRQ preempts Task A on the same CPU and switches to Task B ---
    // Task B runs pre-fix `SchedFinishTaskSwitch`, sees the SAME non-null slot,
    // clears it, and pushes `dying` onto `g_zombies`.
    SimTask* dying_b = static_cast<SimTask*>(pcpu.ctxsw_dying_task_to_zombie);
    EXPECT_EQ(dying_b, &dying);
    pcpu.ctxsw_dying_task_to_zombie = nullptr;
    dying_b->next = g_zombies;
    g_zombies = dying_b;

    // --- Peer CPU ReaperMain drains `g_zombies`, frees, and 0xDE-poisons `dying` ---
    SimTask* first_reap = g_zombies;
    g_zombies = nullptr;
    EXPECT_EQ(first_reap, &dying);
    EXPECT_EQ(first_reap->owned_internal_mutex_count, 0u);
    ++first_reap->reap_count;
    // Simulate `mm::KFree(dead)` poisoning the freed slab object with 0xDE.
    first_reap->owned_internal_mutex_count = kHeapFreedPoison32;
    first_reap->is_dead = false;

    // --- Task A resumes with stale `dying_a`, clears slot, and pushes a SECOND time ---
    pcpu.ctxsw_dying_task_to_zombie = nullptr;
    dying_a->next = g_zombies;
    g_zombies = dying_a;

    // ReaperMain drains `g_zombies` again and observes the exact 0xDEDEDEDE signature!
    SimTask* second_reap = g_zombies;
    g_zombies = nullptr;
    EXPECT_EQ(second_reap, &dying);
    EXPECT_EQ(second_reap->owned_internal_mutex_count, kHeapFreedPoison32);
    EXPECT_EQ(second_reap->reap_count, 1u);
}

// =========================================================================
// 3. Multi-threaded SMP simulation of the fixed atomic handoff protocol
// =========================================================================

void TestFixedAtomicDrainMultiThreadSmpStress()
{
    constexpr u32 kNumCpus = 4u;
    constexpr u32 kExitsPerCpu = 1000u;
    constexpr u32 kTotalTasks = kNumCpus * kExitsPerCpu;

    struct SimTask
    {
        u64 id = 0u;
        bool is_dead = false;
        bool zombie_queued = false;
        u32 owned_internal_mutex_count = 0u;
        u32 reap_count = 0u;
        SimTask* next = nullptr;
    };

    std::vector<SimTask> pool(kTotalTasks);
    for (u32 i = 0u; i < kTotalTasks; ++i)
    {
        pool[i].id = static_cast<u64>(i) + 1ULL;
    }

    // Heap-allocate PerCpu array to keep host stack frames well under 2 KiB.
    auto pcpus = std::make_unique<std::array<cpu::PerCpu, kNumCpus>>();
    for (u32 c = 0u; c < kNumCpus; ++c)
    {
        (*pcpus)[c] = cpu::PerCpu{};
        (*pcpus)[c].cpu_id = c;
    }

    std::mutex g_sched_lock;
    std::array<std::mutex, kNumCpus> g_runq_locks{};
    std::condition_variable g_reaper_cv;
    SimTask* g_zombies = nullptr;
    bool all_producers_done = false;

    std::atomic<u32> total_reaped{0u};
    std::atomic<u32> policy_errors{0u};
    std::atomic<u32> double_reap_errors{0u};
    std::atomic<u32> poison_errors{0u};
    std::atomic<u32> slot_dirty_errors{0u};
    std::atomic<u32> ready_cpus{0u};

    // Reaper thread mirrors `ReaperMain`: detaches `g_zombies` under
    // `g_sched_lock`, asserts invariants, checks every CPU's dying slot under
    // `g_sched_lock`, and 0xDE-poisons every reaped `SimTask`.
    std::thread reaper(
        [&]()
        {
            for (;;)
            {
                SimTask* drained = nullptr;
                {
                    std::unique_lock<std::mutex> lk(g_sched_lock);
                    g_reaper_cv.wait(lk, [&]() { return g_zombies != nullptr || all_producers_done; });
                    if (g_zombies == nullptr && all_producers_done)
                    {
                        break;
                    }
                    drained = g_zombies;
                    g_zombies = nullptr;
                }

                while (drained != nullptr)
                {
                    SimTask* dead = drained;
                    drained = dead->next;
                    dead->next = nullptr;

                    if (!dead->zombie_queued || !dead->is_dead)
                    {
                        policy_errors.fetch_add(1u, std::memory_order_relaxed);
                    }
                    if (dead->owned_internal_mutex_count != 0u)
                    {
                        poison_errors.fetch_add(1u, std::memory_order_relaxed);
                    }
                    if (dead->reap_count != 0u)
                    {
                        double_reap_errors.fetch_add(1u, std::memory_order_relaxed);
                    }

                    // Under `g_sched_lock`, no CPU may still hold `dead` in its
                    // `ctxsw_dying_task_to_zombie` slot (or any non-null slot).
                    {
                        std::lock_guard<std::mutex> lk(g_sched_lock);
                        for (u32 c = 0u; c < kNumCpus; ++c)
                        {
                            if ((*pcpus)[c].ctxsw_dying_task_to_zombie != nullptr)
                            {
                                slot_dirty_errors.fetch_add(1u, std::memory_order_relaxed);
                            }
                        }
                    }

                    // Poison just like `mm::KFree(dead)`.
                    ++dead->reap_count;
                    dead->owned_internal_mutex_count = kHeapFreedPoison32;
                    dead->is_dead = false;
                    total_reaped.fetch_add(1u, std::memory_order_release);
                }
            }
        });

    // Helper executing the fixed `SchedFinishTaskSwitch` lock-unwind + atomic
    // dying-slot drain sequence on `pcpu`.
    const auto finish_task_switch = [&](cpu::PerCpu& pcpu, std::unique_lock<std::mutex>& sched_lk,
                                        std::unique_lock<std::mutex>* local_rq_lk, u64 resumed_rflags)
    {
        void* locks_lifo[cpu::kCtxswLockStackMax] = {};
        u32 lock_count = 0u;
        while (lock_count < cpu::kCtxswLockStackMax)
        {
            void* popped = nullptr;
            u64 diag_flags = 0u;
            if (!cpu::PerCpuPopCtxswLock(&pcpu, &popped, &diag_flags))
            {
                break;
            }
            if (popped != nullptr)
            {
                locks_lifo[lock_count++] = popped;
            }
        }

        if (lock_count == 0u || locks_lifo[lock_count - 1u] != &g_sched_lock)
        {
            policy_errors.fetch_add(1u, std::memory_order_relaxed);
            if (local_rq_lk != nullptr && local_rq_lk->owns_lock())
            {
                local_rq_lk->unlock();
            }
            if (sched_lk.owns_lock())
            {
                sched_lk.unlock();
            }
            return;
        }

        // Release inner locks (`0 .. lock_count - 2`) with `IF=0` preserved.
        bool irq_masked = true;
        for (u32 i = 0u; i + 1u < lock_count; ++i)
        {
            const u64 rel = b2::EffectiveReleaseRflags(resumed_rflags, i, lock_count, 0u);
            if ((rel & b2::kRflagsIfBit) != 0ULL)
            {
                policy_errors.fetch_add(1u, std::memory_order_relaxed);
                irq_masked = false;
            }
            if (local_rq_lk != nullptr && locks_lifo[i] == &g_runq_locks[pcpu.cpu_id] && local_rq_lk->owns_lock())
            {
                local_rq_lk->unlock();
            }
        }

        // Atomically drain `ctxsw_dying_task_to_zombie` BEFORE releasing `g_sched_lock`.
        SimTask* dying = static_cast<SimTask*>(pcpu.ctxsw_dying_task_to_zombie);
        const b2::DyingSlotDrainInput drain_in{
            .slot_occupied = (dying != nullptr),
            .holds_global_sched = sched_lk.owns_lock() && (locks_lifo[lock_count - 1u] == &g_sched_lock),
            .inner_lock_held = (local_rq_lk != nullptr && local_rq_lk->owns_lock()),
            .irq_masked = irq_masked,
            .dying_is_dead = (dying != nullptr) ? dying->is_dead : false,
            .already_zombie_queued = (dying != nullptr) ? dying->zombie_queued : false,
            .dying_is_current = false,
        };
        const b2::DyingSlotDrainVerdict verdict = b2::EvaluateDyingSlotDrain(drain_in);
        if (dying != nullptr)
        {
            if (verdict != b2::DyingSlotDrainVerdict::DrainAndQueue)
            {
                policy_errors.fetch_add(1u, std::memory_order_relaxed);
            }
            pcpu.ctxsw_dying_task_to_zombie = nullptr;
            dying->zombie_queued = true;
            dying->next = g_zombies;
            g_zombies = dying;
            g_reaper_cv.notify_one();
        }
        else if (verdict != b2::DyingSlotDrainVerdict::EmptyNoOp)
        {
            policy_errors.fetch_add(1u, std::memory_order_relaxed);
        }

        // Finally release outermost `g_sched_lock` and restore `resumed_rflags`.
        const u64 outer_rel = b2::EffectiveReleaseRflags(resumed_rflags, lock_count - 1u, lock_count, 0u);
        if ((outer_rel & b2::kRflagsIfBit) != (resumed_rflags & b2::kRflagsIfBit))
        {
            policy_errors.fetch_add(1u, std::memory_order_relaxed);
        }
        sched_lk.unlock();

        // Simulate an immediate timer IRQ preemption firing the instant `IF=1`
        // is restored: a second task enters `SchedFinishTaskSwitch` on this CPU
        // and MUST observe `ctxsw_dying_task_to_zombie == nullptr` (`EmptyNoOp`).
        if ((outer_rel & b2::kRflagsIfBit) != 0ULL)
        {
            std::unique_lock<std::mutex> irq_sched_lk(g_sched_lock);
            if (pcpu.ctxsw_dying_task_to_zombie != nullptr)
            {
                slot_dirty_errors.fetch_add(1u, std::memory_order_relaxed);
            }
            const b2::DyingSlotDrainVerdict post_irq = b2::EvaluateDyingSlotDrain(b2::DyingSlotDrainInput{
                .slot_occupied = (pcpu.ctxsw_dying_task_to_zombie != nullptr),
                .holds_global_sched = irq_sched_lk.owns_lock(),
                .inner_lock_held = false,
                .irq_masked = true,
                .dying_is_dead = false,
                .already_zombie_queued = false,
                .dying_is_current = false,
            });
            if (post_irq != b2::DyingSlotDrainVerdict::EmptyNoOp)
            {
                policy_errors.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    };

    std::vector<std::thread> cpus;
    cpus.reserve(kNumCpus);
    for (u32 c = 0u; c < kNumCpus; ++c)
    {
        cpus.emplace_back(
            [&, c]()
            {
                ready_cpus.fetch_add(1u, std::memory_order_acq_rel);
                while (ready_cpus.load(std::memory_order_acquire) < kNumCpus)
                {
                    std::this_thread::yield();
                }

                cpu::PerCpu& pcpu = (*pcpus)[c];
                constexpr u64 kResumedIfOn = 0x202ULL;
                constexpr u64 kResumedIfOff = 0x002ULL;

                for (u32 i = 0u; i < kExitsPerCpu; ++i)
                {
                    SimTask& dying = pool[static_cast<std::size_t>(c) * kExitsPerCpu + i];
                    dying.is_dead = true;

                    // 1. Fixed `SchedExitTerminal`: acquire `g_sched_lock`, validate
                    //    publish invariants, write `ctxsw_dying_task_to_zombie`, and
                    //    hand `g_sched_lock` across `ScheduleLockedHandoff` (1-deep).
                    {
                        std::unique_lock<std::mutex> sched_lk(g_sched_lock);
                        const b2::DyingSlotPublishVerdict pub = b2::EvaluateDyingSlotPublish(b2::DyingSlotPublishInput{
                            .holds_global_sched = sched_lk.owns_lock(),
                            .irq_masked = true,
                            .slot_occupied = (pcpu.ctxsw_dying_task_to_zombie != nullptr),
                            .task_is_dead = dying.is_dead,
                            .already_zombie_queued = dying.zombie_queued,
                        });
                        if (pub != b2::DyingSlotPublishVerdict::AllowPublish)
                        {
                            policy_errors.fetch_add(1u, std::memory_order_relaxed);
                        }
                        pcpu.ctxsw_dying_task_to_zombie = &dying;
                        if (!cpu::PerCpuPushCtxswLock(&pcpu, &g_sched_lock, kResumedIfOff))
                        {
                            policy_errors.fetch_add(1u, std::memory_order_relaxed);
                        }
                        // Switch into resumed task (`IF=1` on alternating switches).
                        const u64 resumed_flags = ((i & 1u) == 0u) ? kResumedIfOn : kResumedIfOff;
                        finish_task_switch(pcpu, sched_lk, nullptr, resumed_flags);
                    }

                    // 2. Interleave a 2-deep `[g_sched_lock, g_runq_locks[c]]` local
                    //    fastpath switch to verify inner-lock release precedes drain
                    //    and keeps `IF=0` until outermost `g_sched_lock` release.
                    if ((i & 3u) == 0u)
                    {
                        std::unique_lock<std::mutex> sched_lk(g_sched_lock);
                        std::unique_lock<std::mutex> rq_lk(g_runq_locks[c]);
                        if (!cpu::PerCpuPushCtxswLock(&pcpu, &g_sched_lock, kResumedIfOn) ||
                            !cpu::PerCpuPushCtxswLock(&pcpu, &g_runq_locks[c], kResumedIfOff))
                        {
                            policy_errors.fetch_add(1u, std::memory_order_relaxed);
                        }
                        finish_task_switch(pcpu, sched_lk, &rq_lk, kResumedIfOn);
                    }
                }
            });
    }

    for (auto& th : cpus)
    {
        th.join();
    }
    {
        std::lock_guard<std::mutex> lk(g_sched_lock);
        all_producers_done = true;
    }
    g_reaper_cv.notify_all();
    reaper.join();

    EXPECT_EQ(total_reaped.load(), kTotalTasks);
    EXPECT_EQ(policy_errors.load(), 0u);
    EXPECT_EQ(double_reap_errors.load(), 0u);
    EXPECT_EQ(poison_errors.load(), 0u);
    EXPECT_EQ(slot_dirty_errors.load(), 0u);
    EXPECT_EQ(g_zombies, nullptr);

    for (u32 i = 0u; i < kTotalTasks; ++i)
    {
        EXPECT_EQ(pool[i].reap_count, 1u);
        EXPECT_TRUE(pool[i].zombie_queued);
        EXPECT_EQ(pool[i].owned_internal_mutex_count, kHeapFreedPoison32);
    }
    for (u32 c = 0u; c < kNumCpus; ++c)
    {
        EXPECT_EQ((*pcpus)[c].ctxsw_dying_task_to_zombie, nullptr);
        EXPECT_EQ((*pcpus)[c].ctxsw_lock_depth, 0u);
    }
}

} // namespace

int main()
{
    TestDyingSlotPolicyInvariants();
    TestPreFixUnlockedDrainReproducesDoubleZombiePoison();
    TestFixedAtomicDrainMultiThreadSmpStress();
    return duetos_host_test::finish_main("test_sched_reaper_race_wave22");
}
