#pragma once

#include "util/types.h"

/*
 * DuetOS — B2-followup Steps 3b & 4 SMP scheduler lock-splitting policy.
 *
 * Pure, freestanding policy header with zero kernel runtime dependencies
 * beyond `util/types.h` (and zero `std::*`). Included directly by both
 * `kernel/sched/sched.cpp` and host unit tests
 * (`tests/host/test_sched_b2_steps3b4_wave18.cpp`).
 *
 * Design overview:
 *   1. 2-deep context-switch lock-pass ordering & validation:
 *      - Canonical acquire/push order: outer `g_sched_lock` (`GlobalSched`,
 *        class 0x01) -> inner local `g_runq_locks[cpu]` (`LocalRunq`,
 *        class 0x0A). Inverted or duplicate-role stacks are rejected.
 *      - Unwind in `SchedFinishTaskSwitch` MUST be strict LIFO (inner
 *        `LocalRunq` first, outer `GlobalSched` last).
 *      - Inner releases MUST keep RFLAGS.IF masked so an IRQ cannot fire
 *        while the outer lock is still held; only the outermost release
 *        restores `resumed_rflags` (and still masks IF when
 *        `hard_irq_depth != 0`, preserving the F-050 nested-IRQ contract).
 *   2. Fresh-task and resumed-task lockdep held-set reconciliation:
 *      - `StripTrailingLockClasses` removes the outgoing CPU's handed-off
 *        ctxsw spinlock classes from a switched-out task's lockdep snapshot
 *        so `Task::lockdep_held` stores strictly its sleeping-mutex set.
 *      - `BuildFreshTaskLockdepHeld` / `BuildResumedTaskLockdepHeld` seed
 *        the exact incoming ctxsw lock classes (1-deep or 2-deep) in push
 *        order before `SchedFinishTaskSwitch` performs LIFO releases,
 *        eliminating orphaned-release warnings and stale held entries even
 *        when switch-out and switch-in use different handoff depths.
 *   3. Try-lock peer steal / balance backoff budget:
 *      - Cross-CPU runqueue probes (`StealNormalFromPeer`, `BalancePullOnce`)
 *        use non-blocking `SpinLockTryGuard` and skip contended or self-held
 *        peer queues immediately rather than spinning inside lock order.
 *   4. Per-CPU local fastpath eligibility gate vs global blocking handoff:
 *      - Blocking WaitQueue/Sleep/Exit paths, S3 AP parking, suspended tasks,
 *        `no_requeue` boot sentinels, and empty local queues ALWAYS take the
 *        1-deep global handoff (`g_sched_lock`) to preserve the SMP no-gap
 *        blocking invariant.
 *      - Local Running preempt/yield switches with non-empty local Normal
 *        queues and the fastpath gate enabled qualify for the 2-deep local
 *        runqueue handoff (`[g_sched_lock, g_runq_locks[cpu]]`).
 */

namespace duetos::sched::b2
{

inline constexpr u32 kCtxswMaxLocks = 2u;
inline constexpr u16 kLockClassSchedId = 0x01u;
inline constexpr u16 kLockClassSchedRunqId = 0x0Au;
inline constexpr u64 kRflagsIfBit = 1ULL << 9;

inline constexpr u32 kDefaultPeerTryProbeBudget = 32u;
inline constexpr u32 kMaxPeerTryBackoffSpins = 0u;

enum class CtxswLockRole : u8
{
    None = 0,
    GlobalSched = 1,
    LocalRunq = 2,
};

struct CtxswHandoffPlan
{
    u32 lock_count;
    CtxswLockRole push_order[kCtxswMaxLocks];
    CtxswLockRole pop_order[kCtxswMaxLocks];
    u16 lockdep_classes[kCtxswMaxLocks];
};

/// Build the canonical push/pop handoff plan for a context switch holding
/// `g_sched_lock` and/or the local per-CPU runqueue lock.
constexpr CtxswHandoffPlan MakeCtxswHandoffPlan(bool hold_global_sched, bool hold_local_runq)
{
    CtxswHandoffPlan plan{};
    if (hold_global_sched && hold_local_runq)
    {
        plan.lock_count = 2u;
        plan.push_order[0] = CtxswLockRole::GlobalSched;
        plan.push_order[1] = CtxswLockRole::LocalRunq;
        plan.pop_order[0] = CtxswLockRole::LocalRunq;
        plan.pop_order[1] = CtxswLockRole::GlobalSched;
        plan.lockdep_classes[0] = kLockClassSchedId;
        plan.lockdep_classes[1] = kLockClassSchedRunqId;
    }
    else if (hold_global_sched)
    {
        plan.lock_count = 1u;
        plan.push_order[0] = CtxswLockRole::GlobalSched;
        plan.push_order[1] = CtxswLockRole::None;
        plan.pop_order[0] = CtxswLockRole::GlobalSched;
        plan.pop_order[1] = CtxswLockRole::None;
        plan.lockdep_classes[0] = kLockClassSchedId;
        plan.lockdep_classes[1] = 0u;
    }
    else if (hold_local_runq)
    {
        plan.lock_count = 1u;
        plan.push_order[0] = CtxswLockRole::LocalRunq;
        plan.push_order[1] = CtxswLockRole::None;
        plan.pop_order[0] = CtxswLockRole::LocalRunq;
        plan.pop_order[1] = CtxswLockRole::None;
        plan.lockdep_classes[0] = kLockClassSchedRunqId;
        plan.lockdep_classes[1] = 0u;
    }
    return plan;
}

/// Validate a context-switch lock push sequence against the canonical
/// `GlobalSched -> LocalRunq` lock hierarchy. Rejects empty, over-deep,
/// null-role, duplicate-role, and inverted (`LocalRunq -> GlobalSched`) stacks.
constexpr bool ValidateCtxswPushSequence(const CtxswLockRole* roles, u32 count)
{
    if (roles == nullptr || count == 0u || count > kCtxswMaxLocks)
    {
        return false;
    }
    if (count == 1u)
    {
        return roles[0] == CtxswLockRole::GlobalSched || roles[0] == CtxswLockRole::LocalRunq;
    }
    return roles[0] == CtxswLockRole::GlobalSched && roles[1] == CtxswLockRole::LocalRunq;
}

/// Validate that `popped[0..count)` unwinds `pushed[0..count)` in strict LIFO
/// order and that `pushed` obeys the canonical lock hierarchy.
constexpr bool ValidateCtxswLifoPopSequence(const CtxswLockRole* pushed, const CtxswLockRole* popped, u32 count)
{
    if (!ValidateCtxswPushSequence(pushed, count) || popped == nullptr)
    {
        return false;
    }
    for (u32 i = 0; i < count; ++i)
    {
        if (popped[i] != pushed[count - 1u - i])
        {
            return false;
        }
    }
    return true;
}

/// Compute the RFLAGS passed to `SpinLockRelease` for release step
/// `release_index_lifo` (0 = topmost/inner lock, `total_locks - 1` = outermost
/// lock). Inner releases ALWAYS keep IF masked so an interrupt cannot fire
/// while an outer scheduler lock is still held; the outermost release restores
/// `resumed_rflags` unless `hard_irq_depth != 0`.
constexpr u64 EffectiveReleaseRflags(u64 resumed_rflags, u32 release_index_lifo, u32 total_locks, u32 hard_irq_depth)
{
    if (total_locks == 0u || release_index_lifo >= total_locks)
    {
        return resumed_rflags & ~kRflagsIfBit;
    }
    const bool is_outermost = ((release_index_lifo + 1u) == total_locks);
    if (!is_outermost || hard_irq_depth != 0u)
    {
        return resumed_rflags & ~kRflagsIfBit;
    }
    return resumed_rflags;
}

/// Number of lockdep held-set entries needed to seed a fresh task for the given
/// context-switch lock handoff combination.
constexpr u32 B2FreshTaskLockdepSeedCount(bool hold_global_sched, bool hold_local_runq)
{
    return (hold_global_sched ? 1u : 0u) + (hold_local_runq ? 1u : 0u);
}

/// Static fresh-task lockdep held-set seed (push order: outer before inner).
constexpr u32 SeedFreshTaskLockdepHeld(u16* out_classes, u32 cap, bool hold_global_sched, bool hold_local_runq)
{
    if (out_classes == nullptr || cap == 0u)
    {
        return 0u;
    }
    u32 written = 0u;
    if (hold_global_sched && written < cap)
    {
        out_classes[written++] = kLockClassSchedId;
    }
    if (hold_local_runq && written < cap)
    {
        out_classes[written++] = kLockClassSchedRunqId;
    }
    return written;
}

/// Dynamically seed a fresh task's lockdep held-set from the actual incoming
/// `ctxsw_push_classes[0..ctxsw_count)` (in push order, skipping unclassified
/// zero entries). Returns depth written into `out_classes`.
constexpr u32 BuildFreshTaskLockdepHeld(const u16* ctxsw_push_classes, u32 ctxsw_count, u16* out_classes, u32 cap)
{
    if (ctxsw_push_classes == nullptr || out_classes == nullptr || cap == 0u)
    {
        return 0u;
    }
    u32 written = 0u;
    for (u32 i = 0; i < ctxsw_count && written < cap; ++i)
    {
        if (ctxsw_push_classes[i] != 0u)
        {
            out_classes[written++] = ctxsw_push_classes[i];
        }
    }
    return written;
}

/// Remove the topmost matching occurrence of each class in
/// `strip_classes[0..strip_count)` (processed in reverse/LIFO order) from
/// `held_classes[0..held_depth)` in place, preserving relative order of all
/// remaining sleeping-mutex classes. Returns the new depth.
constexpr u32 StripTrailingLockClasses(u16* held_classes, u32 held_depth, const u16* strip_classes, u32 strip_count)
{
    if (held_classes == nullptr || held_depth == 0u || strip_classes == nullptr || strip_count == 0u)
    {
        return held_depth;
    }
    u32 depth = held_depth;
    for (u32 s = strip_count; s > 0u; --s)
    {
        const u16 target = strip_classes[s - 1u];
        if (target == 0u)
        {
            continue;
        }
        for (u32 i = depth; i > 0u; --i)
        {
            const u32 idx = i - 1u;
            if (held_classes[idx] == target)
            {
                for (u32 j = idx; j + 1u < depth; ++j)
                {
                    held_classes[j] = held_classes[j + 1u];
                }
                held_classes[depth - 1u] = 0u;
                --depth;
                break;
            }
        }
    }
    return depth;
}

/// Reconstruct a resumed task's lockdep held-set by copying its saved
/// sleeping-mutex set `saved_classes[0..saved_depth)` and appending the actual
/// incoming `ctxsw_push_classes[0..ctxsw_count)` in push order.
constexpr u32 BuildResumedTaskLockdepHeld(const u16* saved_classes, u32 saved_depth, const u16* ctxsw_push_classes,
                                          u32 ctxsw_count, u16* out_classes, u32 cap)
{
    if (out_classes == nullptr || cap == 0u)
    {
        return 0u;
    }
    u32 written = 0u;
    if (saved_classes != nullptr)
    {
        for (u32 i = 0; i < saved_depth && written < cap; ++i)
        {
            if (saved_classes[i] != 0u)
            {
                out_classes[written++] = saved_classes[i];
            }
        }
    }
    if (ctxsw_push_classes != nullptr)
    {
        for (u32 i = 0; i < ctxsw_count && written < cap; ++i)
        {
            if (ctxsw_push_classes[i] != 0u)
            {
                out_classes[written++] = ctxsw_push_classes[i];
            }
        }
    }
    return written;
}

// ---------------------------------------------------------------------------
// Try-lock peer steal / balance backoff budget helpers
// ---------------------------------------------------------------------------

enum class PeerTryOutcome : u8
{
    Acquired = 0,
    ContendedBusy = 1,
    SelfDeadlock = 2,
    SkippedOffline = 3,
};

struct PeerTryBudget
{
    u32 max_probes;
    u32 probes_used;
    u32 acquired_count;
    u32 contended_skips;
    u32 deadlock_skips;
};

constexpr PeerTryBudget MakePeerTryBudget(u32 max_probes = kDefaultPeerTryProbeBudget)
{
    return PeerTryBudget{
        .max_probes = max_probes,
        .probes_used = 0u,
        .acquired_count = 0u,
        .contended_skips = 0u,
        .deadlock_skips = 0u,
    };
}

constexpr bool PeerTryBudgetAllowsProbe(const PeerTryBudget& b)
{
    return b.probes_used < b.max_probes;
}

constexpr void PeerTryBudgetRecord(PeerTryBudget& b, PeerTryOutcome outcome)
{
    if (b.probes_used < 0xFFFFFFFFu)
    {
        ++b.probes_used;
    }
    if (outcome == PeerTryOutcome::Acquired && b.acquired_count < 0xFFFFFFFFu)
    {
        ++b.acquired_count;
    }
    else if (outcome == PeerTryOutcome::ContendedBusy && b.contended_skips < 0xFFFFFFFFu)
    {
        ++b.contended_skips;
    }
    else if (outcome == PeerTryOutcome::SelfDeadlock && b.deadlock_skips < 0xFFFFFFFFu)
    {
        ++b.deadlock_skips;
    }
}

/// Cross-CPU runqueue steal/balance paths must NEVER escalate a failed try-lock
/// into a blocking acquire (prevents AB/BA deadlock and lock convoying).
constexpr bool ShouldSkipPeerOnTryFailure(PeerTryOutcome outcome)
{
    return outcome == PeerTryOutcome::ContendedBusy || outcome == PeerTryOutcome::SelfDeadlock ||
           outcome == PeerTryOutcome::SkippedOffline;
}

// ---------------------------------------------------------------------------
// Per-CPU local fastpath eligibility check vs global blocking handoff
// ---------------------------------------------------------------------------

struct LocalFastpathInput
{
    bool fastpath_enabled;
    bool caller_holds_global_sched;
    bool is_s3_ap_parking;
    bool current_is_running;
    bool current_no_requeue;
    bool current_suspended;
    u32 local_runq_normal_len;
    bool has_local_idle;
};

enum class FastpathDecision : u8
{
    UseGlobalHandoff = 0,
    EligibleLocalFastpath = 1,
};

/// Determine whether a reschedule may take the 2-deep per-CPU local handoff
/// (`[g_sched_lock, g_runq_locks[cpu]]`) or must stay on the 1-deep global
/// handoff (`[g_sched_lock]`).
///
/// Blocking paths (`!current_is_running`: WaitQueue/Sleep/Exit), suspended
/// tasks (`g_suspended_head`), S3 AP parking, one-shot `no_requeue` boot
/// sentinels, and empty local queues ALWAYS stay on the global handoff so the
/// SMP no-gap blocking invariant and S3 quiesce contract remain intact.
constexpr FastpathDecision EvaluateLocalFastpath(const LocalFastpathInput& in)
{
    if (!in.fastpath_enabled || !in.caller_holds_global_sched || in.is_s3_ap_parking)
    {
        return FastpathDecision::UseGlobalHandoff;
    }
    if (!in.current_is_running || in.current_no_requeue || in.current_suspended)
    {
        return FastpathDecision::UseGlobalHandoff;
    }
    if (in.local_runq_normal_len == 0u || !in.has_local_idle)
    {
        return FastpathDecision::UseGlobalHandoff;
    }
    return FastpathDecision::EligibleLocalFastpath;
}

// ---------------------------------------------------------------------------
// SMP-safe deferred-zombie handoff invariants (Wave 22 reaper-race fix)
// ---------------------------------------------------------------------------
//
// `SchedExitTerminal` publishes the outgoing Dead task into the per-CPU
// `ctxsw_dying_task_to_zombie` slot under `g_sched_lock` + `IF=0` and enters
// `ScheduleLockedHandoff` without releasing `g_sched_lock`.
//
// `SchedFinishTaskSwitch` releases any inner handed-off locks
// (`0 .. lock_count - 2`, keeping `IF=0`), then BEFORE releasing the outermost
// `g_sched_lock` (`locks_lifo[lock_count - 1]`), atomically drains
// `ctxsw_dying_task_to_zombie` under `IF=0` + `g_sched_lock`, marks
// `zombie_queued = true`, enqueues onto `g_zombies`, wakes `g_reaper_wq`, and
// ONLY THEN releases `g_sched_lock` (restoring `resumed_lock_rflags`).
//
// Closing the unlocked `IF=1` gap between lock release and slot drain prevents
// a timer IRQ preemption from double-draining the same `Task*` and feeding a
// freed, `0xDE`-poisoned `Task*` to `ReaperMain`.

enum class DyingSlotPublishVerdict : u8
{
    AllowPublish = 0,
    MissingSchedLock = 1,
    IrqNotMasked = 2,
    SlotAlreadyOccupied = 3,
    TaskNotDead = 4,
    AlreadyZombieQueued = 5,
};

struct DyingSlotPublishInput
{
    bool holds_global_sched;
    bool irq_masked;
    bool slot_occupied;
    bool task_is_dead;
    bool already_zombie_queued;
};

/// Validate `SchedExitTerminal`'s publication of a dying task into the per-CPU
/// `ctxsw_dying_task_to_zombie` slot prior to `ScheduleLockedHandoff`.
constexpr DyingSlotPublishVerdict EvaluateDyingSlotPublish(const DyingSlotPublishInput& in)
{
    if (!in.holds_global_sched)
    {
        return DyingSlotPublishVerdict::MissingSchedLock;
    }
    if (!in.irq_masked)
    {
        return DyingSlotPublishVerdict::IrqNotMasked;
    }
    if (in.slot_occupied)
    {
        return DyingSlotPublishVerdict::SlotAlreadyOccupied;
    }
    if (!in.task_is_dead)
    {
        return DyingSlotPublishVerdict::TaskNotDead;
    }
    if (in.already_zombie_queued)
    {
        return DyingSlotPublishVerdict::AlreadyZombieQueued;
    }
    return DyingSlotPublishVerdict::AllowPublish;
}

enum class DyingSlotDrainVerdict : u8
{
    EmptyNoOp = 0,
    DrainAndQueue = 1,
    MissingSchedLock = 2,
    InnerLockStillHeld = 3,
    IrqNotMasked = 4,
    DyingStillCurrent = 5,
    TaskNotDead = 6,
    DuplicateZombieQueued = 7,
};

struct DyingSlotDrainInput
{
    bool slot_occupied;
    bool holds_global_sched;
    bool inner_lock_held;
    bool irq_masked;
    bool dying_is_dead;
    bool already_zombie_queued;
    bool dying_is_current;
};

/// Validate `SchedFinishTaskSwitch`'s drain of `ctxsw_dying_task_to_zombie`.
/// Must execute after inner locks (`0 .. lock_count - 2`) are released and
/// BEFORE releasing the outermost `g_sched_lock`, with `IF=0` still masked.
constexpr DyingSlotDrainVerdict EvaluateDyingSlotDrain(const DyingSlotDrainInput& in)
{
    if (!in.holds_global_sched)
    {
        return DyingSlotDrainVerdict::MissingSchedLock;
    }
    if (in.inner_lock_held)
    {
        return DyingSlotDrainVerdict::InnerLockStillHeld;
    }
    if (!in.irq_masked)
    {
        return DyingSlotDrainVerdict::IrqNotMasked;
    }
    if (!in.slot_occupied)
    {
        return DyingSlotDrainVerdict::EmptyNoOp;
    }
    if (in.dying_is_current)
    {
        return DyingSlotDrainVerdict::DyingStillCurrent;
    }
    if (!in.dying_is_dead)
    {
        return DyingSlotDrainVerdict::TaskNotDead;
    }
    if (in.already_zombie_queued)
    {
        return DyingSlotDrainVerdict::DuplicateZombieQueued;
    }
    return DyingSlotDrainVerdict::DrainAndQueue;
}

struct ReaperTeardownInput
{
    bool task_is_dead;
    bool zombie_queued;
    bool owned_internal_mutexes_zero;
    bool still_in_dying_slot;
    bool still_current_or_on_runq;
};

/// Validate the complete 3-stage zombie handoff contract across
/// `SchedExitTerminal` -> `SchedFinishTaskSwitch` -> `ReaperMain`.
constexpr bool CtxswZombieHandoffCheck(const DyingSlotPublishInput& publish_in, const DyingSlotDrainInput& drain_in,
                                       const ReaperTeardownInput& reaper_in)
{
    if (EvaluateDyingSlotPublish(publish_in) != DyingSlotPublishVerdict::AllowPublish)
    {
        return false;
    }
    if (EvaluateDyingSlotDrain(drain_in) != DyingSlotDrainVerdict::DrainAndQueue)
    {
        return false;
    }
    return reaper_in.task_is_dead && reaper_in.zombie_queued && reaper_in.owned_internal_mutexes_zero &&
           !reaper_in.still_in_dying_slot && !reaper_in.still_current_or_on_runq;
}

// ---------------------------------------------------------------------------
// Hybrid P/E-core (Intel 12th-15th Gen) & AMD X3D V-Cache CCD placement
// ---------------------------------------------------------------------------
//
// Pure, freestanding, zero-lock CPU placement scorer shared by SMP wake/exec
// placement and host unit tests. Hard admissibility masks (`online_mask` and
// `affinity_mask`) are NEVER violated. Among admissible CPUs, scoring balances:
//   - AMD X3D dual-CCD affinity (3D V-Cache CCD preferred for cache-sensitive
//     / gaming / latency workloads; frequency CCD preferred for compute-heavy
//     workloads; background/idle steered off the V-Cache CCD).
//   - Intel Hybrid core class (P-cores preferred for RT / interactive /
//     compute workloads; E-cores preferred for background / idle-class tasks).
//   - ACPI SLIT NUMA distance penalty relative to `preferred_numa_node`.
//   - Idle CPU bonus, SMT-sibling busy avoidance, runqueue depth penalty,
//     and cache-warmth tie-break for `last_cpu`.

inline constexpr u32 kPlacementMaxCpus = 64u;
inline constexpr u32 kPlacementInvalidCpu = 0xFFFFFFFFu;
inline constexpr u8 kPlacementNumaLocalDistance = 10u;
inline constexpr u8 kPlacementNumaDefaultRemoteDistance = 20u;
inline constexpr u8 kPlacementNoPreferredNuma = 0xFFu;

enum class CpuCoreKind : u8
{
    Uniform = 0, // homogeneous / non-hybrid core
    PerfP = 1,   // Intel hybrid P-core (CPUID 0x1A core type 0x40)
    EffE = 2,    // Intel hybrid E-core (CPUID 0x1A core type 0x20)
};

enum class CcdCacheTier : u8
{
    Standard = 0,  // uniform / standard L3 CCD
    VCache3D = 1,  // AMD X3D 3D V-Cache CCD (large L3, latency/gaming preferred)
    FreqBoost = 2, // AMD dual-CCD high-frequency CCD (compute-heavy preferred)
};

enum class TaskPlacementClass : u8
{
    Normal = 0,         // balanced default workload
    Realtime = 1,       // SCHED_FIFO/RR or hard-RT: strongly prefers P-core
    Interactive = 2,    // GUI / audio / interactive: prefers P-core + low latency
    CacheSensitive = 3, // gaming / latency-sensitive: prefers V-Cache CCD + P-core
    ComputeHeavy = 4,   // throughput compute: prefers FreqBoost CCD + P-core
    Background = 5,     // batch / indexer: prefers E-core / non-VCache CCD
    IdleClass = 6,      // SCHED_IDLE / opportunistic: strongly prefers E-core
};

struct CpuPlacementDescriptor
{
    u32 cpu_id;
    CpuCoreKind core_kind;
    CcdCacheTier ccd_tier;
    u16 ccd_id;
    u8 numa_node;
    bool is_idle;
    bool smt_sibling_busy;
    u32 runq_depth;
    u32 freq_mhz_hint;
};

struct TaskPlacementRequest
{
    TaskPlacementClass workload_class;
    u64 online_mask;
    u64 affinity_mask;
    u32 last_cpu;
    u8 preferred_numa_node;
    const u8* numa_distances; // optional [numa_node_count * numa_node_count] SLIT matrix
    u32 numa_node_count;
};

struct PlacementScoreDetail
{
    u32 selected_cpu; // kPlacementInvalidCpu when no admissible CPU exists
    i32 best_score;
    u32 eligible_count;
};

/// Resolve the ACPI SLIT distance between `req.preferred_numa_node` and
/// `cpu_numa_node` (10 = local/same-node; >= 20 = remote).
constexpr u8 PlacementNumaDistance(const TaskPlacementRequest& req, u8 cpu_numa_node)
{
    if (req.preferred_numa_node == kPlacementNoPreferredNuma || cpu_numa_node == kPlacementNoPreferredNuma ||
        req.preferred_numa_node == cpu_numa_node)
    {
        return kPlacementNumaLocalDistance;
    }
    if (req.numa_distances != nullptr && static_cast<u32>(req.preferred_numa_node) < req.numa_node_count &&
        static_cast<u32>(cpu_numa_node) < req.numa_node_count)
    {
        const u32 idx =
            static_cast<u32>(req.preferred_numa_node) * req.numa_node_count + static_cast<u32>(cpu_numa_node);
        const u8 raw = req.numa_distances[idx];
        return (raw < kPlacementNumaLocalDistance) ? kPlacementNumaLocalDistance : raw;
    }
    return kPlacementNumaDefaultRemoteDistance;
}

/// True iff `cpu_id` is in-range and allowed by both `online_mask` and
/// `affinity_mask`.
constexpr bool CpuIsPlacementAdmissible(u32 cpu_id, u64 online_mask, u64 affinity_mask)
{
    if (cpu_id >= kPlacementMaxCpus)
    {
        return false;
    }
    const u64 bit = 1ULL << cpu_id;
    return (online_mask & bit) != 0ULL && (affinity_mask & bit) != 0ULL;
}

/// Pure, overflow-safe placement score for one admissible CPU. Higher is better.
constexpr i32 ScoreCpuForTask(const CpuPlacementDescriptor& cpu, const TaskPlacementRequest& req)
{
    i32 score = 0;

    switch (req.workload_class)
    {
    case TaskPlacementClass::CacheSensitive:
        if (cpu.ccd_tier == CcdCacheTier::VCache3D)
        {
            score += 260;
        }
        else if (cpu.ccd_tier == CcdCacheTier::FreqBoost)
        {
            score -= 60;
        }
        if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score += 120;
        }
        else if (cpu.core_kind == CpuCoreKind::EffE)
        {
            score -= 140;
        }
        break;

    case TaskPlacementClass::ComputeHeavy:
        if (cpu.ccd_tier == CcdCacheTier::FreqBoost)
        {
            score += 240;
        }
        else if (cpu.ccd_tier == CcdCacheTier::VCache3D)
        {
            score -= 40;
        }
        if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score += 140;
        }
        else if (cpu.core_kind == CpuCoreKind::EffE)
        {
            score -= 120;
        }
        if (cpu.freq_mhz_hint > 0u)
        {
            const u32 capped_mhz = (cpu.freq_mhz_hint > 8000u) ? 8000u : cpu.freq_mhz_hint;
            score += static_cast<i32>(capped_mhz / 100u);
        }
        break;

    case TaskPlacementClass::Realtime:
        if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score += 260;
        }
        else if (cpu.core_kind == CpuCoreKind::EffE)
        {
            score -= 260;
        }
        if (cpu.ccd_tier == CcdCacheTier::VCache3D)
        {
            score += 60;
        }
        else if (cpu.ccd_tier == CcdCacheTier::FreqBoost)
        {
            score += 40;
        }
        break;

    case TaskPlacementClass::Interactive:
        if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score += 200;
        }
        else if (cpu.core_kind == CpuCoreKind::EffE)
        {
            score -= 180;
        }
        if (cpu.ccd_tier == CcdCacheTier::VCache3D)
        {
            score += 80;
        }
        break;

    case TaskPlacementClass::Background:
        if (cpu.core_kind == CpuCoreKind::EffE)
        {
            score += 220;
        }
        else if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score -= 80;
        }
        if (cpu.ccd_tier == CcdCacheTier::VCache3D)
        {
            score -= 80;
        }
        else if (cpu.ccd_tier == CcdCacheTier::FreqBoost)
        {
            score += 20;
        }
        else
        {
            score += 40;
        }
        break;

    case TaskPlacementClass::IdleClass:
        if (cpu.core_kind == CpuCoreKind::EffE)
        {
            score += 300;
        }
        else if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score -= 150;
        }
        if (cpu.ccd_tier == CcdCacheTier::VCache3D)
        {
            score -= 100;
        }
        break;

    case TaskPlacementClass::Normal:
    default:
        if (cpu.core_kind == CpuCoreKind::PerfP)
        {
            score += 60;
        }
        if (cpu.ccd_tier == CcdCacheTier::VCache3D || cpu.ccd_tier == CcdCacheTier::FreqBoost)
        {
            score += 20;
        }
        break;
    }

    if (cpu.is_idle)
    {
        score += 150;
    }

    const u32 clamped_depth = (cpu.runq_depth > 1000u) ? 1000u : cpu.runq_depth;
    score -= static_cast<i32>(clamped_depth) * 45;

    if (cpu.smt_sibling_busy)
    {
        score -= (req.workload_class == TaskPlacementClass::IdleClass) ? 20 : 70;
    }

    if (req.last_cpu != kPlacementInvalidCpu && cpu.cpu_id == req.last_cpu)
    {
        score += 45;
    }

    const u8 numa_dist = PlacementNumaDistance(req, cpu.numa_node);
    if (numa_dist > kPlacementNumaLocalDistance)
    {
        score -= static_cast<i32>(numa_dist - kPlacementNumaLocalDistance) * 40;
    }

    return score;
}

/// Select the highest-scoring admissible CPU for `req` across `cpus[0..cpu_count)`.
/// Ties break deterministically in favor of lower `cpu_id`. Returns
/// `kPlacementInvalidCpu` if no CPU satisfies both `online_mask` and `affinity_mask`.
constexpr u32 SelectPreferredCpuForTask(const CpuPlacementDescriptor* cpus, u32 cpu_count,
                                        const TaskPlacementRequest& req, PlacementScoreDetail* out_detail = nullptr)
{
    PlacementScoreDetail detail{};
    detail.selected_cpu = kPlacementInvalidCpu;
    detail.best_score = -2147483647;
    detail.eligible_count = 0u;

    if (cpus != nullptr && cpu_count > 0u)
    {
        const u32 limit = (cpu_count > kPlacementMaxCpus) ? kPlacementMaxCpus : cpu_count;
        for (u32 i = 0u; i < limit; ++i)
        {
            const CpuPlacementDescriptor& cand = cpus[i];
            if (!CpuIsPlacementAdmissible(cand.cpu_id, req.online_mask, req.affinity_mask))
            {
                continue;
            }
            const i32 s = ScoreCpuForTask(cand, req);
            ++detail.eligible_count;
            if (detail.selected_cpu == kPlacementInvalidCpu || s > detail.best_score ||
                (s == detail.best_score && cand.cpu_id < detail.selected_cpu))
            {
                detail.selected_cpu = cand.cpu_id;
                detail.best_score = s;
            }
        }
    }

    if (out_detail != nullptr)
    {
        *out_detail = detail;
    }
    return detail.selected_cpu;
}

// ---------------------------------------------------------------------------
// Per-CPU lock-free local-runq transition validator
// ---------------------------------------------------------------------------
//
// Enforces the lock-splitting discipline across wake-to-idle, local preemption,
// and cross-CPU steal-victim selection with zero lock-order inversion against
// `g_sched_lock` (`GlobalSched` class 0x01 -> `LocalRunq` class 0x0A).

enum class LocalFastpathTransitionKind : u8
{
    WakeToIdle = 0,
    PreemptLocal = 1,
    StealVictim = 2,
};

enum class LocalTransitionVerdict : u8
{
    Allow = 0,
    LockOrderInversion = 1,
    BlockingPeerAcquire = 2,
    IrqNotMasked = 3,
    CpuOfflineOrParking = 4,
    InvalidTaskState = 5,
    AffinityDisallowed = 6,
    SelfSteal = 7,
    VictimUnderloaded = 8,
    ProbeBudgetExhausted = 9,
    EmptyLocalQueue = 10,
};

struct LocalFastpathTransitionInput
{
    LocalFastpathTransitionKind kind;
    bool irq_masked;
    bool holds_global_sched;
    bool holds_any_local_runq;
    bool acquires_global_sched;
    bool uses_nonblocking_trylock;
    u32 source_cpu;
    u32 target_cpu;
    bool target_cpu_online;
    bool target_cpu_s3_parking;
    bool task_is_runnable_or_waking;
    bool task_no_requeue_or_suspended;
    bool affinity_allows_dest;
    u32 target_runq_depth;
    u32 min_steal_depth;
    u32 probes_used;
    u32 max_probes;
};

/// Validate a per-CPU local-runq fastpath transition (`WakeToIdle`,
/// `PreemptLocal`, or `StealVictim`) against lock ordering, IRQ masking, CPU
/// online/S3 state, affinity, and peer try-lock discipline.
constexpr LocalTransitionVerdict ValidateLocalFastpathTransition(const LocalFastpathTransitionInput& in)
{
    // Canonical lock hierarchy is strictly GlobalSched (0x01) -> LocalRunq (0x0A).
    // Attempting to acquire g_sched_lock while holding any local runq lock is
    // an immediate AB/BA lock-order inversion.
    if (in.holds_any_local_runq && in.acquires_global_sched)
    {
        return LocalTransitionVerdict::LockOrderInversion;
    }
    if (!in.irq_masked)
    {
        return LocalTransitionVerdict::IrqNotMasked;
    }
    if (!in.target_cpu_online || in.target_cpu_s3_parking)
    {
        return LocalTransitionVerdict::CpuOfflineOrParking;
    }

    switch (in.kind)
    {
    case LocalFastpathTransitionKind::WakeToIdle:
        if (!in.task_is_runnable_or_waking || in.task_no_requeue_or_suspended)
        {
            return LocalTransitionVerdict::InvalidTaskState;
        }
        if (!in.affinity_allows_dest)
        {
            return LocalTransitionVerdict::AffinityDisallowed;
        }
        if (in.target_runq_depth != 0u)
        {
            return LocalTransitionVerdict::InvalidTaskState;
        }
        if (in.source_cpu != in.target_cpu && in.holds_any_local_runq && !in.uses_nonblocking_trylock)
        {
            return LocalTransitionVerdict::BlockingPeerAcquire;
        }
        return LocalTransitionVerdict::Allow;

    case LocalFastpathTransitionKind::PreemptLocal:
        if (!in.task_is_runnable_or_waking || in.task_no_requeue_or_suspended)
        {
            return LocalTransitionVerdict::InvalidTaskState;
        }
        if (in.target_runq_depth == 0u)
        {
            return LocalTransitionVerdict::EmptyLocalQueue;
        }
        if (!in.affinity_allows_dest)
        {
            return LocalTransitionVerdict::AffinityDisallowed;
        }
        return LocalTransitionVerdict::Allow;

    case LocalFastpathTransitionKind::StealVictim:
    {
        if (in.source_cpu == in.target_cpu)
        {
            return LocalTransitionVerdict::SelfSteal;
        }
        if (!in.uses_nonblocking_trylock)
        {
            return LocalTransitionVerdict::BlockingPeerAcquire;
        }
        if (in.max_probes > 0u && in.probes_used >= in.max_probes)
        {
            return LocalTransitionVerdict::ProbeBudgetExhausted;
        }
        const u32 min_depth = (in.min_steal_depth == 0u) ? 2u : in.min_steal_depth;
        if (in.target_runq_depth < min_depth)
        {
            return LocalTransitionVerdict::VictimUnderloaded;
        }
        if (!in.task_is_runnable_or_waking || in.task_no_requeue_or_suspended)
        {
            return LocalTransitionVerdict::InvalidTaskState;
        }
        if (!in.affinity_allows_dest)
        {
            return LocalTransitionVerdict::AffinityDisallowed;
        }
        return LocalTransitionVerdict::Allow;
    }
    }
    return LocalTransitionVerdict::InvalidTaskState;
}

} // namespace duetos::sched::b2
