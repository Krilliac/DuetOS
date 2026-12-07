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

} // namespace duetos::sched::b2
