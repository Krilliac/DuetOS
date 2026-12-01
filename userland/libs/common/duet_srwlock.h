#ifndef DUETOS_USERLAND_SRWLOCK_H
#define DUETOS_USERLAND_SRWLOCK_H

/*
 * userland/libs/common/duet_srwlock.h
 *
 * Freestanding Win32 SRWLOCK (true multi-reader / single-writer) and
 * CONDITION_VARIABLE state machine with injected wait/wake callbacks.
 *
 * Fits inside the 8-byte Win32 SRWLOCK (zero-initialized == unlocked,
 * matching SRWLOCK_INIT / InitializeSRWLock). Built so both the
 * freestanding kernel32.dll (backed by SYS_WAIT_ON_ADDRESS /
 * SYS_WAKE_BY_ADDRESS) and hosted C++ ASan+UBSan+TSan tests exercise
 * the exact same lock state machine.
 *
 * 64-bit state word layout (1 + 21 + 21 + 21 = 64 bits):
 *   bit  0      : EXCLUSIVE      (1 = writer holds lock; READER_COUNT must be 0)
 *   bits 1..21  : READER_COUNT   (active concurrent shared holders, max 2,097,151)
 *   bits 22..42 : WRITER_WAITERS (threads blocked in AcquireSRWLockExclusive)
 *   bits 43..63 : READER_WAITERS (threads blocked in AcquireSRWLockShared)
 *
 * Invariants & concurrency proofs:
 *   1. Mutual exclusion: EXCLUSIVE == 1 implies READER_COUNT == 0, and
 *      READER_COUNT > 0 implies EXCLUSIVE == 0.
 *   2. Concurrent readers: when EXCLUSIVE == 0 and WRITER_WAITERS == 0,
 *      any number of readers increment READER_COUNT atomically without
 *      blocking each other.
 *   3. Writer starvation prevention: while WRITER_WAITERS > 0, incoming
 *      readers park in READER_WAITERS instead of barging ahead of the
 *      waiting writer(s).
 *   4. No lost wakeups / ABA safety: a waiter registers its own +1 in
 *      WRITER_WAITERS (or READER_WAITERS) via CAS on the exact same
 *      64-bit word before calling wait_fn(&lock->state, &expected, 8).
 *      Every `expected` passed to wait_fn reflects an unacquirable state
 *      with that waiter's count included. If the lock becomes free before
 *      wait_fn enters the kernel queue, the state word differs from
 *      `expected` and wait_fn returns immediately; even under ABA where
 *      another holder re-acquires the lock and reproduces `expected`,
 *      the lock IS legitimately held and the waiter's count is still
 *      present so the new holder's release is guaranteed to wake it.
 *   5. No mixed-queue single-wake deadlock: when releasing and BOTH
 *      WRITER_WAITERS > 0 and READER_WAITERS > 0 exist on the same wait
 *      address, wake_all_fn is called so a blocked reader cannot consume
 *      a single wakeup meant for a writer. When ONLY writers wait
 *      (WRITER_WAITERS > 0 && READER_WAITERS == 0), wake_single_fn wakes
 *      a writer directly. When ONLY readers wait, wake_all_fn wakes all
 *      waiting readers simultaneously.
 */

#include <stddef.h>
#include <stdint.h>

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#if defined(__cplusplus)
#define DUET_SRW_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DUET_SRW_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#if defined(__clang__) || defined(__GNUC__)
#define DUET_SRW_INLINE static inline __attribute__((unused))
#else
#define DUET_SRW_INLINE static inline
#endif

#define DUET_SRW_EXCLUSIVE_BIT (1ULL << 0)

#define DUET_SRW_FIELD_MAX 0x1FFFFFULL /* 2^21 - 1 = 2,097,151 */

#define DUET_SRW_READER_SHIFT 1u
#define DUET_SRW_READER_UNIT (1ULL << DUET_SRW_READER_SHIFT)
#define DUET_SRW_READER_MASK (DUET_SRW_FIELD_MAX << DUET_SRW_READER_SHIFT)

#define DUET_SRW_WWAIT_SHIFT 22u
#define DUET_SRW_WWAIT_UNIT (1ULL << DUET_SRW_WWAIT_SHIFT)
#define DUET_SRW_WWAIT_MASK (DUET_SRW_FIELD_MAX << DUET_SRW_WWAIT_SHIFT)

#define DUET_SRW_RWAIT_SHIFT 43u
#define DUET_SRW_RWAIT_UNIT (1ULL << DUET_SRW_RWAIT_SHIFT)
#define DUET_SRW_RWAIT_MASK (DUET_SRW_FIELD_MAX << DUET_SRW_RWAIT_SHIFT)

#define DUET_SRW_INFINITE 0xFFFFFFFFu
#define DUET_CONDVAR_LOCKMODE_SHARED 0x1u

    DUET_SRW_STATIC_ASSERT((DUET_SRW_EXCLUSIVE_BIT & DUET_SRW_READER_MASK) == 0ULL,
                           "SRW exclusive/reader bits overlap");
    DUET_SRW_STATIC_ASSERT((DUET_SRW_READER_MASK & DUET_SRW_WWAIT_MASK) == 0ULL, "SRW reader/wwait bits overlap");
    DUET_SRW_STATIC_ASSERT((DUET_SRW_WWAIT_MASK & DUET_SRW_RWAIT_MASK) == 0ULL, "SRW wwait/rwait bits overlap");
    DUET_SRW_STATIC_ASSERT((DUET_SRW_EXCLUSIVE_BIT | DUET_SRW_READER_MASK | DUET_SRW_WWAIT_MASK |
                            DUET_SRW_RWAIT_MASK) == ~0ULL,
                           "SRW bit layout must cover all 64 bits");

    typedef struct DuetSrwLock
    {
        uint64_t state;
    } DuetSrwLock;
    DUET_SRW_STATIC_ASSERT(sizeof(DuetSrwLock) == 8, "DuetSrwLock must match 8-byte Win32 SRWLOCK");

    typedef struct DuetCondVar
    {
        uint32_t seq;
        uint32_t reserved;
    } DuetCondVar;
    DUET_SRW_STATIC_ASSERT(sizeof(DuetCondVar) == 8, "DuetCondVar must match 8-byte Win32 CONDITION_VARIABLE");

    /* Address-keyed wait/wake callbacks matching WaitOnAddress / WakeByAddress*. */
    typedef int (*DuetSrwWaitFn)(volatile void* address, const void* compare_address, size_t address_size,
                                 uint32_t timeout_ms, void* ctx);
    typedef void (*DuetSrwWakeFn)(void* address, void* ctx);

    typedef struct DuetSrwOps
    {
        DuetSrwWaitFn wait_fn;
        DuetSrwWakeFn wake_single_fn;
        DuetSrwWakeFn wake_all_fn;
        void* ctx;
    } DuetSrwOps;

    /* ------------------------------------------------------------------
 * Freestanding atomic helpers (Clang/GCC __atomic_* + MSVC fallback)
 * ------------------------------------------------------------------ */

    DUET_SRW_INLINE uint64_t duet_srw_load64_relaxed_(const uint64_t* p)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return (uint64_t)_InterlockedCompareExchange64((volatile long long*)p, 0, 0);
#else
    return __atomic_load_n(p, __ATOMIC_RELAXED);
#endif
    }

    DUET_SRW_INLINE void duet_srw_store64_relaxed_(uint64_t* p, uint64_t v)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        (void)_InterlockedExchange64((volatile long long*)p, (long long)v);
#else
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
#endif
    }

    DUET_SRW_INLINE int duet_srw_cas64_acqrel_(uint64_t* p, uint64_t* expected, uint64_t desired)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        long long exp = (long long)*expected;
        long long prev = _InterlockedCompareExchange64((volatile long long*)p, (long long)desired, exp);
        if (prev == exp)
            return 1;
        *expected = (uint64_t)prev;
        return 0;
#else
    return __atomic_compare_exchange_n(p, expected, desired, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) ? 1 : 0;
#endif
    }

    DUET_SRW_INLINE uint32_t duet_srw_load32_seqcst_(const uint32_t* p)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return (uint32_t)_InterlockedCompareExchange((volatile long*)p, 0, 0);
#else
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
#endif
    }

    DUET_SRW_INLINE void duet_srw_store32_relaxed_(uint32_t* p, uint32_t v)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        (void)_InterlockedExchange((volatile long*)p, (long)v);
#else
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
#endif
    }

    DUET_SRW_INLINE uint32_t duet_srw_add_fetch32_seqcst_(uint32_t* p, uint32_t delta)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return (uint32_t)(_InterlockedExchangeAdd((volatile long*)p, (long)delta) + (long)delta);
#else
    return __atomic_add_fetch(p, delta, __ATOMIC_SEQ_CST);
#endif
    }

    /* ------------------------------------------------------------------
 * Internal wakeup dispatch
 * ------------------------------------------------------------------ */

    DUET_SRW_INLINE void duet_srw_wake_waiters_(DuetSrwLock* lock, uint64_t state, const DuetSrwOps* ops)
    {
        if (!ops)
            return;
        const uint64_t wwait = (state & DUET_SRW_WWAIT_MASK) >> DUET_SRW_WWAIT_SHIFT;
        const uint64_t rwait = (state & DUET_SRW_RWAIT_MASK) >> DUET_SRW_RWAIT_SHIFT;
        if (wwait != 0ULL && rwait == 0ULL)
        {
            if (ops->wake_single_fn)
                ops->wake_single_fn(&lock->state, ops->ctx);
        }
        else if (wwait != 0ULL || rwait != 0ULL)
        {
            if (ops->wake_all_fn)
                ops->wake_all_fn(&lock->state, ops->ctx);
        }
    }

    /* ------------------------------------------------------------------
 * SRWLock public API
 * ------------------------------------------------------------------ */

    DUET_SRW_INLINE void duet_srw_init(DuetSrwLock* lock)
    {
        if (!lock)
            return;
        duet_srw_store64_relaxed_(&lock->state, 0ULL);
    }

    DUET_SRW_INLINE int duet_srw_try_acquire_exclusive(DuetSrwLock* lock)
    {
        if (!lock)
            return 0;
        uint64_t cur = duet_srw_load64_relaxed_(&lock->state);
        for (;;)
        {
            if ((cur & (DUET_SRW_EXCLUSIVE_BIT | DUET_SRW_READER_MASK)) != 0ULL)
                return 0;
            const uint64_t next = cur | DUET_SRW_EXCLUSIVE_BIT;
            if (duet_srw_cas64_acqrel_(&lock->state, &cur, next))
                return 1;
        }
    }

    DUET_SRW_INLINE int duet_srw_try_acquire_shared(DuetSrwLock* lock)
    {
        if (!lock)
            return 0;
        uint64_t cur = duet_srw_load64_relaxed_(&lock->state);
        for (;;)
        {
            if ((cur & (DUET_SRW_EXCLUSIVE_BIT | DUET_SRW_WWAIT_MASK)) != 0ULL)
                return 0;
            const uint64_t readers = (cur & DUET_SRW_READER_MASK) >> DUET_SRW_READER_SHIFT;
            if (readers >= DUET_SRW_FIELD_MAX)
                return 0;
            const uint64_t next = cur + DUET_SRW_READER_UNIT;
            if (duet_srw_cas64_acqrel_(&lock->state, &cur, next))
                return 1;
        }
    }

    DUET_SRW_INLINE void duet_srw_acquire_exclusive(DuetSrwLock* lock, const DuetSrwOps* ops)
    {
        if (!lock || !ops || !ops->wait_fn)
            return;

        uint64_t cur = duet_srw_load64_relaxed_(&lock->state);
        int registered = 0;

        for (;;)
        {
            if ((cur & (DUET_SRW_EXCLUSIVE_BIT | DUET_SRW_READER_MASK)) == 0ULL)
            {
                uint64_t next = cur | DUET_SRW_EXCLUSIVE_BIT;
                if (registered)
                    next -= DUET_SRW_WWAIT_UNIT;
                if (duet_srw_cas64_acqrel_(&lock->state, &cur, next))
                    return;
                continue;
            }

            if (!registered)
            {
                const uint64_t wwait = (cur & DUET_SRW_WWAIT_MASK) >> DUET_SRW_WWAIT_SHIFT;
                if (wwait < DUET_SRW_FIELD_MAX)
                {
                    const uint64_t next = cur + DUET_SRW_WWAIT_UNIT;
                    if (!duet_srw_cas64_acqrel_(&lock->state, &cur, next))
                        continue;
                    cur = next;
                    registered = 1;
                }
            }

            uint64_t expected = cur;
            (void)ops->wait_fn(&lock->state, &expected, sizeof(uint64_t), DUET_SRW_INFINITE, ops->ctx);
            cur = duet_srw_load64_relaxed_(&lock->state);
        }
    }

    DUET_SRW_INLINE void duet_srw_release_exclusive(DuetSrwLock* lock, const DuetSrwOps* ops)
    {
        if (!lock)
            return;

        uint64_t cur = duet_srw_load64_relaxed_(&lock->state);
        for (;;)
        {
            if ((cur & DUET_SRW_EXCLUSIVE_BIT) == 0ULL)
                return;
            const uint64_t next = cur & ~DUET_SRW_EXCLUSIVE_BIT;
            if (duet_srw_cas64_acqrel_(&lock->state, &cur, next))
            {
                duet_srw_wake_waiters_(lock, next, ops);
                return;
            }
        }
    }

    DUET_SRW_INLINE void duet_srw_acquire_shared(DuetSrwLock* lock, const DuetSrwOps* ops)
    {
        if (!lock || !ops || !ops->wait_fn)
            return;

        uint64_t cur = duet_srw_load64_relaxed_(&lock->state);
        int registered = 0;

        for (;;)
        {
            const uint64_t readers = (cur & DUET_SRW_READER_MASK) >> DUET_SRW_READER_SHIFT;
            if ((cur & (DUET_SRW_EXCLUSIVE_BIT | DUET_SRW_WWAIT_MASK)) == 0ULL && readers < DUET_SRW_FIELD_MAX)
            {
                uint64_t next = cur + DUET_SRW_READER_UNIT;
                if (registered)
                    next -= DUET_SRW_RWAIT_UNIT;
                if (duet_srw_cas64_acqrel_(&lock->state, &cur, next))
                    return;
                continue;
            }

            if (!registered)
            {
                const uint64_t rwait = (cur & DUET_SRW_RWAIT_MASK) >> DUET_SRW_RWAIT_SHIFT;
                if (rwait < DUET_SRW_FIELD_MAX)
                {
                    const uint64_t next = cur + DUET_SRW_RWAIT_UNIT;
                    if (!duet_srw_cas64_acqrel_(&lock->state, &cur, next))
                        continue;
                    cur = next;
                    registered = 1;
                }
            }

            uint64_t expected = cur;
            (void)ops->wait_fn(&lock->state, &expected, sizeof(uint64_t), DUET_SRW_INFINITE, ops->ctx);
            cur = duet_srw_load64_relaxed_(&lock->state);
        }
    }

    DUET_SRW_INLINE void duet_srw_release_shared(DuetSrwLock* lock, const DuetSrwOps* ops)
    {
        if (!lock)
            return;

        uint64_t cur = duet_srw_load64_relaxed_(&lock->state);
        for (;;)
        {
            const uint64_t readers = (cur & DUET_SRW_READER_MASK) >> DUET_SRW_READER_SHIFT;
            if (readers == 0ULL)
                return;
            const uint64_t next = cur - DUET_SRW_READER_UNIT;
            if (duet_srw_cas64_acqrel_(&lock->state, &cur, next))
            {
                const uint64_t new_readers = readers - 1ULL;
                if (new_readers == 0ULL)
                {
                    duet_srw_wake_waiters_(lock, next, ops);
                }
                else if (readers == DUET_SRW_FIELD_MAX)
                {
                    const uint64_t wwait = (next & DUET_SRW_WWAIT_MASK) >> DUET_SRW_WWAIT_SHIFT;
                    const uint64_t rwait = (next & DUET_SRW_RWAIT_MASK) >> DUET_SRW_RWAIT_SHIFT;
                    if (wwait == 0ULL && rwait != 0ULL && ops && ops->wake_all_fn)
                        ops->wake_all_fn(&lock->state, ops->ctx);
                }
                return;
            }
        }
    }

    /* ------------------------------------------------------------------
 * Condition variable helpers paired with SRWLock
 * ------------------------------------------------------------------ */

    DUET_SRW_INLINE void duet_condvar_init(DuetCondVar* cv)
    {
        if (!cv)
            return;
        duet_srw_store32_relaxed_(&cv->seq, 0u);
        cv->reserved = 0u;
    }

    DUET_SRW_INLINE void duet_condvar_wake(DuetCondVar* cv, const DuetSrwOps* ops)
    {
        if (!cv)
            return;
        (void)duet_srw_add_fetch32_seqcst_(&cv->seq, 1u);
        if (ops && ops->wake_single_fn)
            ops->wake_single_fn(&cv->seq, ops->ctx);
    }

    DUET_SRW_INLINE void duet_condvar_wake_all(DuetCondVar* cv, const DuetSrwOps* ops)
    {
        if (!cv)
            return;
        (void)duet_srw_add_fetch32_seqcst_(&cv->seq, 1u);
        if (ops && ops->wake_all_fn)
            ops->wake_all_fn(&cv->seq, ops->ctx);
    }

    DUET_SRW_INLINE int duet_condvar_sleep_srw(DuetCondVar* cv, DuetSrwLock* srw, uint32_t timeout_ms, uint32_t flags,
                                               const DuetSrwOps* ops)
    {
        if (!cv || !srw || !ops || !ops->wait_fn)
            return 0;

        uint32_t seq = duet_srw_load32_seqcst_(&cv->seq);
        const int shared = (flags & DUET_CONDVAR_LOCKMODE_SHARED) != 0u;

        if (shared)
            duet_srw_release_shared(srw, ops);
        else
            duet_srw_release_exclusive(srw, ops);

        const int woken = ops->wait_fn(&cv->seq, &seq, sizeof(uint32_t), timeout_ms, ops->ctx);

        if (shared)
            duet_srw_acquire_shared(srw, ops);
        else
            duet_srw_acquire_exclusive(srw, ops);

        return woken != 0 ? 1 : 0;
    }

#undef DUET_SRW_INLINE

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_USERLAND_SRWLOCK_H */
