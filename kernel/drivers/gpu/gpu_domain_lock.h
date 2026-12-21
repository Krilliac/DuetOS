#pragma once

#include "util/types.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

/*
 * DuetOS -- drivers/gpu domain ownership word (freestanding, host-testable).
 *
 * Serialises the GPU driver-domain restart (GpuShutdown / GpuInit) against
 * every entry point that drives live device state or reads the GPU record
 * table: virtio-gpu flush, DPMS toggle, DisplaySetMode, GpuSnapshot.
 *
 * Ownership: `m_owner` is an opaque non-zero token naming the holding task
 * (0 = free). `m_depth` counts re-entries by that owner, so GpuInit, which
 * holds the word, can call public virtio-gpu entry points that also take
 * it. Only the owner touches m_depth; the acquire/release on m_owner
 * orders it across an owner hand-off.
 *
 * Lock order: CompositorLock (sleeping mutex) -> this word. No holder may
 * take CompositorLock. Every acquire is bounded (TryAcquireFor) or
 * immediate (TryAcquire), so even a holder that broke that rule degrades
 * to "the waiter gives up after its budget", never to a deadlock.
 *
 * Panic / BSOD and IRQ-context callers use TryAcquireNoRecurse: it refuses
 * even the owning task, whose command may be half-built on the
 * interrupted stack.
 *
 * Context: any. No allocation, no blocking primitive. The type is not
 * copyable in practice (one constinit instance in gpu_domain.cpp; tests
 * make their own).
 */

namespace duetos::drivers::gpu
{

class GpuDomainLockCore
{
  public:
    /// Immediate, recursive. False when another token owns the word.
    bool TryAcquire(u64 me)
    {
        if (me == 0)
            return false;
        if (LoadOwner() == me)
        {
            ++m_depth;
            return true;
        }
        if (!CasOwner(0, me))
            return false;
        m_depth = 1;
        return true;
    }

    /// Immediate, never re-enters: false when ANY token owns the word,
    /// including `me`.
    bool TryAcquireNoRecurse(u64 me)
    {
        if (me == 0 || LoadOwner() != 0)
            return false;
        if (!CasOwner(0, me))
            return false;
        m_depth = 1;
        return true;
    }

    /// Bounded, recursive. Retries until `budget_ns` of `now_ns()` time has
    /// passed, calling `relax()` between attempts. `now_ns()` returning 0
    /// means "no clock": the wait then ends after `iter_cap` attempts, so
    /// it can never spin forever on a clock stuck at 0. A budget of 0 is
    /// one attempt.
    template <typename NowFn, typename RelaxFn>
    bool TryAcquireFor(u64 me, u64 budget_ns, u32 iter_cap, NowFn now_ns, RelaxFn relax)
    {
        if (TryAcquire(me))
            return true;
        if (me == 0 || budget_ns == 0)
            return false;
        const u64 start = now_ns();
        for (u32 i = 0; i < iter_cap; ++i)
        {
            relax();
            if (TryAcquire(me))
                return true;
            if (start != 0)
            {
                const u64 now = now_ns();
                if (now < start || (now - start) >= budget_ns)
                    return false;
            }
        }
        return false;
    }

    /// False (and no state change) when `me` is not the owner.
    bool Release(u64 me)
    {
        if (me == 0 || LoadOwner() != me || m_depth == 0)
            return false;
        if (--m_depth == 0)
            StoreOwner(0);
        return true;
    }

    bool HeldBy(u64 me) const { return me != 0 && LoadOwner() == me; }

    bool Held() const { return LoadOwner() != 0; }

  private:
    u64 LoadOwner() const
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return static_cast<u64>(
            _InterlockedCompareExchange64(reinterpret_cast<volatile long long*>(const_cast<u64*>(&m_owner)), 0, 0));
#else
        return __atomic_load_n(&m_owner, __ATOMIC_ACQUIRE);
#endif
    }

    void StoreOwner(u64 v)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange64(reinterpret_cast<volatile long long*>(&m_owner), static_cast<long long>(v));
#else
        __atomic_store_n(&m_owner, v, __ATOMIC_RELEASE);
#endif
    }

    bool CasOwner(u64 expected, u64 desired)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return _InterlockedCompareExchange64(reinterpret_cast<volatile long long*>(&m_owner),
                                             static_cast<long long>(desired),
                                             static_cast<long long>(expected)) == static_cast<long long>(expected);
#else
        return __atomic_compare_exchange_n(&m_owner, &expected, desired, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
#endif
    }

    u64 m_owner = 0;
    u32 m_depth = 0;
};

} // namespace duetos::drivers::gpu
