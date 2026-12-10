#pragma once

#include "sched/mlfq_policy.h"
#include "util/types.h"

/*
 * DuetOS — Bounded Priority Inheritance (PI) policy for sched::Mutex.
 *
 * Pure, freestanding policy header with zero kernel runtime dependencies
 * beyond `util/types.h` and `sched/mlfq_policy.h`. Included directly by both
 * `kernel/sched/sched.cpp` and host unit tests (`tests/host/test_sched_pi.cpp`).
 *
 * Design overview:
 *   - Bands use the canonical MLFQ ordering [0..3], where numerically smaller
 *     band indices represent strictly higher dispatch priority (`kBandHigh = 0`
 *     highest, `kBandLow = 3` lowest).
 *   - `kPiNoBoostBand` (0xFF) denotes "no active PI boost". Any boost value
 *     `>= mlfq::kBandCount` is treated identically as unboosted, so PI can
 *     never demote a task below its own `mlfq::MlfqState::effective_band`.
 *   - `EffectiveDispatchBand(mlfq_effective_band, pi_boost_band)` resolves the
 *     task's active dispatch band: `min(clamped_mlfq, pi_boost_band)` when
 *     `pi_boost_band < mlfq::kBandCount`, else `clamped_mlfq`.
 *   - Transitive chain propagation walks at most `kPiMaxChainDepth` (8) lock
 *     ownership hops and terminates immediately on null owners, self-loops,
 *     cycles, or when an owner's dispatch band is not improved.
 *   - While `IsBoostActive(mlfq_effective_band, pi_boost_band)` holds, CPU-hog
 *     MLFQ decay (`mlfq::OnTickRunning`) is suppressed so a boosted owner
 *     executing a critical section on behalf of a high-priority waiter keeps
 *     its inherited boost until it releases the contended mutex(es).
 */

namespace duetos::sched::pi
{

// Sentinel indicating no active PI priority inheritance boost.
inline constexpr u8 kPiNoBoostBand = 0xFFu;
inline constexpr u8 kPiNoBoost = kPiNoBoostBand;

// Hard upper bound on transitive lock-chain propagation depth (`T0 -> M0 -> ...`).
inline constexpr u32 kPiMaxChainDepth = 8u;

static_assert(kPiNoBoostBand >= mlfq::kBandCount, "kPiNoBoostBand must sit outside valid MLFQ bands");
static_assert(kPiMaxChainDepth > 0u, "kPiMaxChainDepth must allow at least one hop");

/// True iff `pi_boost_band` lies within the valid MLFQ band range `[0, kBandCount)`.
constexpr bool IsValidBoostBand(u8 pi_boost_band)
{
    return pi_boost_band < mlfq::kBandCount;
}

/// Effective dispatch priority band for a Normal-class task.
/// Returns `min(clamped_mlfq, pi_boost_band)` when `pi_boost_band < mlfq::kBandCount`,
/// or `clamped_mlfq` otherwise. Never demotes a task below `clamped_mlfq`.
constexpr u8 EffectiveDispatchBand(u8 mlfq_effective_band, u8 pi_boost_band)
{
    const u8 clamped_mlfq = mlfq::ClampBand(mlfq_effective_band);
    if (pi_boost_band >= mlfq::kBandCount)
    {
        return clamped_mlfq;
    }
    return (pi_boost_band < clamped_mlfq) ? pi_boost_band : clamped_mlfq;
}

/// True iff PI currently elevates the task strictly above its MLFQ effective band.
constexpr bool IsBoostActive(u8 mlfq_effective_band, u8 pi_boost_band)
{
    return pi_boost_band < mlfq::kBandCount && pi_boost_band < mlfq::ClampBand(mlfq_effective_band);
}

/// True iff a waiter at `waiter_effective_band` strictly outranks an owner
/// currently dispatching at `owner_current_dispatch_band`.
constexpr bool CanBoostOwner(u8 waiter_effective_band, u8 owner_current_dispatch_band)
{
    return mlfq::ClampBand(waiter_effective_band) < mlfq::ClampBand(owner_current_dispatch_band);
}

/// Fold one waiter (or contended mutex) dispatch band into `current_best_band`.
/// Values `>= mlfq::kBandCount` (such as `kPiNoBoostBand`) represent "no boost"
/// and are ignored so uncontended mutexes never pollute the minimum.
constexpr u8 AccumulateWaiterBand(u8 current_best_band, u8 waiter_dispatch_band)
{
    if (waiter_dispatch_band >= mlfq::kBandCount)
    {
        return (current_best_band < mlfq::kBandCount) ? current_best_band : kPiNoBoostBand;
    }
    if (current_best_band >= mlfq::kBandCount || waiter_dispatch_band < current_best_band)
    {
        return waiter_dispatch_band;
    }
    return current_best_band;
}

/// Compute the highest-priority (numerically smallest) valid band across `count`
/// waiters or owned mutex summaries. Returns `kPiNoBoostBand` when `waiter_bands`
/// is null, `count == 0`, or no valid band `< mlfq::kBandCount` is present.
constexpr u8 ComputeOwnerBoostFromWaiters(const u8* waiter_bands, usize count)
{
    if (waiter_bands == nullptr || count == 0u)
    {
        return kPiNoBoostBand;
    }
    u8 best = kPiNoBoostBand;
    for (usize i = 0; i < count; ++i)
    {
        best = AccumulateWaiterBand(best, waiter_bands[i]);
    }
    return best;
}

/// Compute the bounded PI boost band for an owner whose current MLFQ band is
/// `owner_mlfq_effective_band`. Returns `best` iff `best < clamped_owner_mlfq`,
/// else `kPiNoBoostBand` — ensuring an owner is never marked boosted unless a
/// waiter strictly outranks it and is never demoted below its own MLFQ band.
constexpr u8 ComputeOwnerBoostFromWaiters(u8 owner_mlfq_effective_band, const u8* waiter_bands, usize count)
{
    const u8 best = ComputeOwnerBoostFromWaiters(waiter_bands, count);
    return IsBoostActive(owner_mlfq_effective_band, best) ? best : kPiNoBoostBand;
}

/// True iff CPU-hog MLFQ decay should be suppressed on this tick because PI is
/// actively elevating the task above its MLFQ effective band.
constexpr bool ShouldSuppressMlfqDecay(u8 mlfq_effective_band, u8 pi_boost_band)
{
    return IsBoostActive(mlfq_effective_band, pi_boost_band);
}

// Result of evaluating one transitive PI chain hop from a waiting task to a lock owner.
struct ChainStepResult
{
    u8 new_pi_boost_band;
    u8 new_effective_dispatch;
    bool boosted;
    bool continue_chain;
};

/// Evaluate one hop of bounded transitive PI propagation at `depth` (`0`-based).
/// Enforces:
///   - hard depth cap `depth < kPiMaxChainDepth`,
///   - immediate stop on `cycle_detected`,
///   - monotonicity while waiting (never weakens an existing higher boost),
///   - never demoting an owner below its MLFQ `effective_band`.
constexpr ChainStepResult StepChainBoost(u32 depth, u8 incoming_waiter_band, u8 owner_mlfq_band,
                                         u8 owner_current_pi_band, bool owner_is_waiting, bool cycle_detected = false)
{
    const u8 clamped_mlfq = mlfq::ClampBand(owner_mlfq_band);
    const u8 normalized_current =
        IsBoostActive(clamped_mlfq, owner_current_pi_band) ? owner_current_pi_band : kPiNoBoostBand;
    const u8 old_dispatch = EffectiveDispatchBand(clamped_mlfq, normalized_current);

    if (depth >= kPiMaxChainDepth || cycle_detected)
    {
        return ChainStepResult{
            .new_pi_boost_band = normalized_current,
            .new_effective_dispatch = old_dispatch,
            .boosted = false,
            .continue_chain = false,
        };
    }

    const u8 clamped_waiter = mlfq::ClampBand(incoming_waiter_band);
    const u8 new_pi = CanBoostOwner(clamped_waiter, old_dispatch) ? clamped_waiter : normalized_current;
    const u8 new_dispatch = EffectiveDispatchBand(clamped_mlfq, new_pi);
    const bool boosted = (new_dispatch < old_dispatch);
    const bool continue_chain = boosted && owner_is_waiting && ((depth + 1u) < kPiMaxChainDepth);

    return ChainStepResult{
        .new_pi_boost_band = new_pi,
        .new_effective_dispatch = new_dispatch,
        .boosted = boosted,
        .continue_chain = continue_chain,
    };
}

} // namespace duetos::sched::pi
