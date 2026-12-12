#pragma once

#include "util/types.h"

/*
 * Short-lived lease probe for self-tests that must watch a lease expire.
 *
 * Freestanding on purpose: no kernel state, no locks, no allocation. The
 * clock and the grant are injected so tests/host/test_authorization_context.cpp
 * can drive the real AuthorizationGrantLease with a scripted clock, and so
 * kernel/syscall/cap_gate.cpp can drive ProcessCapsGrantLease with
 * time::MonotonicNs.
 *
 * Why it exists: a probe picks `deadline = clock() + window` and then calls a
 * grant that samples the clock again. Anything that delays the second sample
 * by more than `window` (a host preempting the vCPU thread under QEMU/TCG, an
 * interrupt, first-execution translation) makes the grant see an already
 * expired deadline, and it correctly refuses. With a 1 ms window that refusal
 * is a timing accident, not an authorization fault. The probe therefore
 * separates the two cases:
 *   - grant refused and the clock is still before the deadline: the refusal
 *     cannot have been about time, so it is a real failure and the probe
 *     stops;
 *   - grant refused and the clock reached the deadline: retry with a doubled
 *     window and a fresh generation.
 *
 * Thread affinity: none; the probe is reentrant. Callers own the synchronisation
 * of whatever the grant touches.
 */

namespace duetos::core
{

struct AuthorizationLeaseProbeResult
{
    bool granted;      ///< A lease with `deadline_ns` / `generation` is now held.
    bool clock_failed; ///< The clock returned 0 or a value whose deadline overflows u64.
    u64 deadline_ns;   ///< Deadline of the granted lease (or of the last attempt).
    u64 generation;    ///< Generation of the granted lease (or of the last attempt).
    u32 attempts;      ///< Grants issued, 1-based.
};

/// Grant a lease that expires `first_window_ns` after now, retrying with a
/// doubled window while each refusal is explained by the clock passing the
/// deadline. `clock()` returns monotonic nanoseconds (0 means unavailable).
/// `grant(deadline_ns, generation)` returns whether the lease was granted.
/// Attempt `i` (0-based) uses generation `first_generation + i`; the caller must
/// leave that range unused. `max_attempts` of 0 is treated as 1.
template <typename ClockFn, typename GrantFn>
AuthorizationLeaseProbeResult AuthorizationGrantShortLease(ClockFn&& clock, GrantFn&& grant, u64 first_window_ns,
                                                           u32 max_attempts, u64 first_generation)
{
    AuthorizationLeaseProbeResult result{false, false, 0, 0, 0};
    const u32 attempts = max_attempts == 0 ? 1u : max_attempts;
    u64 window_ns = first_window_ns == 0 ? 1u : first_window_ns;
    for (u32 attempt = 0; attempt < attempts; ++attempt)
    {
        const u64 start_ns = clock();
        const u64 deadline_ns = start_ns + window_ns;
        if (start_ns == 0 || deadline_ns <= start_ns)
        {
            result.clock_failed = true;
            return result;
        }
        result.deadline_ns = deadline_ns;
        result.generation = first_generation + attempt;
        result.attempts = attempt + 1;
        if (grant(deadline_ns, result.generation))
        {
            result.granted = true;
            return result;
        }
        if (clock() < deadline_ns)
        {
            return result;
        }
        if (window_ns > (~0ULL >> 1))
        {
            return result;
        }
        window_ns <<= 1;
    }
    return result;
}

/// Spin until `clock()` is strictly past `deadline_ns`. Returns false if the
/// clock stops advancing for `max_stalled_reads` consecutive reads (a stuck
/// clocksource), true once the deadline has passed. The bound is on stalled
/// reads rather than total reads so a longer probe window cannot exhaust it
/// while the clock is healthy.
template <typename ClockFn> bool AuthorizationWaitPastDeadline(ClockFn&& clock, u64 deadline_ns, u32 max_stalled_reads)
{
    u64 last_ns = clock();
    u32 stalled = 0;
    while (last_ns <= deadline_ns)
    {
        const u64 now_ns = clock();
        if (now_ns > last_ns)
        {
            last_ns = now_ns;
            stalled = 0;
            continue;
        }
        if (++stalled >= max_stalled_reads)
        {
            return false;
        }
    }
    return true;
}

} // namespace duetos::core
