#pragma once

#include "util/types.h"

#if defined(_MSC_VER)
#include <atomic>
#include <intrin.h>
#endif

/*
 * DuetOS — quiescent-state RCU, v0 (plan B1.4).
 *
 * WHAT
 *   Read-Copy-Update for read-mostly hot data. Readers run
 *   inside `RcuReadLock()` / `RcuReadUnlock()` brackets — both
 *   are no-ops on the read fast path (just a compiler barrier
 *   in v0). Writers update by publishing a new version; old
 *   versions are retired through `RcuCallback` once all CPUs
 *   have passed through a quiescent state.
 *
 *   QS detection in v0: each scheduler tick increments a
 *   per-CPU counter; reclamation walks pending callbacks and
 *   invokes any whose enqueue-grace was observed by every CPU
 *   at least once.
 *
 * WHY
 *   `sync::RwLock` works for read-mostly data with non-trivial
 *   read-side critical sections, but its mutex still serialises
 *   readers against writers. RCU's read fast path is literally
 *   zero overhead on x86 — readers walk the data structure
 *   without any atomic / fence / store. The cost is on the
 *   writer side: producing a fresh copy + grace-period waiting.
 *
 * SCOPE FOR v0
 *   - Readers: `RcuReadLock` / `RcuReadUnlock` (compiler
 *     barriers).
 *   - Writers: `RcuCall(callback, arg)` defers tear-down until
 *     a grace period elapses.
 *   - Quiescent-state polling tied to `OnTimerTick`.
 *   - Per-CPU callback queues — every CPU drains its own pending
 *     list without contending against peers; `RcuReclaim()` walks
 *     every queue, `RcuReclaimLocal()` walks just the caller's.
 *
 * NOT IN SCOPE
 *   - Synchronous wait (`synchronize_rcu`) — every consumer
 *     today uses async callbacks.
 *   - Sleepable RCU.
 *   - Tree-RCU / multi-level batching.
 */

namespace duetos::sync
{

using RcuCallback = void (*)(void* arg);

// Pure freestanding per-CPU quiescent-state grace-period tracker.
// Shared directly between the kernel RCU engine (rcu.cpp) and hosted SMP
// unit tests so grace-period semantics are tested on the exact production
// state machine.
//
// Invariant: a callback queued at epoch E is eligible for reclamation ONLY
// after EVERY CPU that was online when its grace period started has recorded
// at least one quiescent tick strictly after the GP start snapshot. A single
// CPU ticking rapidly can never prematurely reclaim callbacks while another
// online CPU is still inside an RCU read-side critical section.
template <u32 MaxCpus> struct RcuGraceTracker
{
    u64 cpu_qs_ticks[MaxCpus];
    u64 gp_start_qs[MaxCpus];
    bool gp_wait_cpu[MaxCpus];
    u32 gp_wait_limit;
    bool gp_active;
    u64 gp_completed;
    u64 gp_requested;

    // Lock-free per-CPU quiescent-state bump (safe from IRQ context).
    void RecordQuiescentTick(u32 cpu)
    {
        if (cpu < MaxCpus)
        {
#if defined(_MSC_VER)
            std::atomic_ref<u64>(cpu_qs_ticks[cpu]).fetch_add(1, std::memory_order_release);
#else
            __atomic_add_fetch(&cpu_qs_ticks[cpu], 1, __ATOMIC_RELEASE);
#endif
        }
    }

    // Caller holds the GP state lock. Returns the grace-period number that
    // must complete before a callback enqueued right now may be reclaimed.
    u64 RequestGracePeriodLocked(const bool* online_cpus, u32 cpu_limit)
    {
        const u32 limit = (cpu_limit == 0) ? 1u : (cpu_limit > MaxCpus ? MaxCpus : cpu_limit);
        if (!gp_active)
        {
            SnapshotOnlineLocked(online_cpus, limit);
            gp_active = true;
            const u64 next_gp = gp_completed + 1;
            if (gp_requested < next_gp)
                gp_requested = next_gp;
            return next_gp;
        }
        // A grace period was already in progress before this enqueue, so one
        // or more online CPUs may already have passed their QS for that GP
        // before the writer unpublished the pointer. Require the NEXT full GP.
        const u64 target_gp = gp_completed + 2;
        if (gp_requested < target_gp)
            gp_requested = target_gp;
        return target_gp;
    }

    // Caller holds the GP state lock. Completes the active grace period if
    // every snapshotted online CPU has advanced past its start QS tick.
    // Returns true if gp_completed advanced.
    bool AdvanceGracePeriodLocked(const bool* online_cpus, u32 cpu_limit)
    {
        if (!gp_active)
            return false;
        const u32 check_limit = gp_wait_limit > MaxCpus ? MaxCpus : gp_wait_limit;
        for (u32 c = 0; c < check_limit; ++c)
        {
            if (!gp_wait_cpu[c])
                continue;
#if defined(_MSC_VER)
            const u64 observed = std::atomic_ref<u64>(cpu_qs_ticks[c]).load(std::memory_order_acquire);
#else
            const u64 observed = __atomic_load_n(&cpu_qs_ticks[c], __ATOMIC_ACQUIRE);
#endif
            if (observed <= gp_start_qs[c])
                return false;
        }

        const u64 next_completed = gp_completed + 1;
#if defined(_MSC_VER)
        std::atomic_ref<u64>(gp_completed).store(next_completed, std::memory_order_release);
#else
        __atomic_store_n(&gp_completed, next_completed, __ATOMIC_RELEASE);
#endif

        if (gp_requested > next_completed)
        {
            const u32 limit = (cpu_limit == 0) ? 1u : (cpu_limit > MaxCpus ? MaxCpus : cpu_limit);
            SnapshotOnlineLocked(online_cpus, limit);
            gp_active = true;
        }
        else
        {
            gp_active = false;
        }
        return true;
    }

    bool IsGraceCompleted(u64 target_gp) const
    {
#if defined(_MSC_VER)
        return std::atomic_ref<u64>(*const_cast<u64*>(&gp_completed)).load(std::memory_order_acquire) >= target_gp;
#else
        return __atomic_load_n(&gp_completed, __ATOMIC_ACQUIRE) >= target_gp;
#endif
    }

  private:
    void SnapshotOnlineLocked(const bool* online_cpus, u32 limit)
    {
        gp_wait_limit = limit;
        bool any = false;
        for (u32 c = 0; c < limit; ++c)
        {
            const bool is_online = (online_cpus != nullptr) ? online_cpus[c] : (c == 0);
            gp_wait_cpu[c] = is_online;
#if defined(_MSC_VER)
            gp_start_qs[c] = is_online ? std::atomic_ref<u64>(cpu_qs_ticks[c]).load(std::memory_order_acquire) : 0;
#else
            gp_start_qs[c] = is_online ? __atomic_load_n(&cpu_qs_ticks[c], __ATOMIC_ACQUIRE) : 0;
#endif
            if (is_online)
                any = true;
        }
        if (!any)
        {
            gp_wait_cpu[0] = true;
#if defined(_MSC_VER)
            gp_start_qs[0] = std::atomic_ref<u64>(cpu_qs_ticks[0]).load(std::memory_order_acquire);
#else
            gp_start_qs[0] = __atomic_load_n(&cpu_qs_ticks[0], __ATOMIC_ACQUIRE);
#endif
        }
    }
};

#ifndef DUETOS_HOST_TEST

/// Read-side delimiter. v0: compiler barrier so reads of the
/// protected data don't get hoisted past the bracket. On x86
/// with `volatile`-loaded pointers the barrier is sufficient.
inline void RcuReadLock()
{
#if defined(_MSC_VER)
    _ReadWriteBarrier();
#else
    asm volatile("" ::: "memory");
#endif
}

inline void RcuReadUnlock()
{
#if defined(_MSC_VER)
    _ReadWriteBarrier();
#else
    asm volatile("" ::: "memory");
#endif
}

/// Defer `cb(arg)` until a grace period after this call. The
/// callback runs from a future `RcuTick` invocation; do NOT
/// rely on any specific timing beyond "at least one full
/// scheduler tick has elapsed". Returns false if the queue is
/// full (caller must retry or panic — losing a callback is a
/// memory leak).
// GAP: only the idle task drains a CPU's queue, so a CPU one task keeps for
// itself never does - drain from a kernel worker before RcuCall gets a user.
bool RcuCall(RcuCallback cb, void* arg);

/// Signal a quiescent state on the calling CPU. Called from
/// `OnTimerTick` once per scheduler tick. Cheap (single
/// counter bump). Eventually drives callback reclamation when
/// every CPU has signalled at least one QS since a callback
/// was queued.
void RcuTick();

/// Reclaim path. Walks every CPU's pending-callbacks queue and
/// invokes any whose grace period has elapsed. Called from the
/// boot task / a future RCU kthread; safe to call from any task
/// context but NOT from IRQ (callbacks may free memory).
u32 RcuReclaim();

/// Reclaim only the calling CPU's pending callbacks. Cheap, no
/// cross-CPU traffic — designed for the idle-thread drain hook
/// where each AP picks up its own queue between HALTs. Returns
/// the number of callbacks actually invoked.
u32 RcuReclaimLocal();

/// Diagnostic: total callbacks ever queued.
u64 RcuCallsQueued();

/// Diagnostic: total callbacks ever invoked.
u64 RcuCallsCompleted();

/// Boot-time self-test. Queues a callback that bumps a flag,
/// drives N ticks + a reclaim cycle, asserts the flag fired
/// exactly once. Panics on mismatch.
void RcuSelfTest();
#endif

} // namespace duetos::sync
