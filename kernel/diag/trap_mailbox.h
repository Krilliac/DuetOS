#pragma once

#include "util/types.h"

/*
 * DuetOS — trap mailbox: one lock-free slot that trap / NMI context
 * on any CPU posts into and task context drains.
 *
 * Why it exists: several diag modules park a small record from a trap
 * handler (which must not take a lock, log or allocate) and promote it
 * later from the heartbeat. Doing that with plain stores plus a `valid`
 * flag tears under SMP: two CPUs trapping at once interleave their
 * fields, and a drain on another CPU can read half a record, then clear
 * `valid` over a record that landed after its reads (lost update).
 *
 * Protocol (a per-slot sequence lock):
 *   - `seq` is even when the slot is stable and odd while a poster
 *     writes. A completed post leaves seq = previous + 2, so each
 *     posted value has a distinct even seq.
 *   - `consumed` holds the seq of the last value a drain took.
 *     A value is pending iff seq is even and seq != consumed.
 *   - Post claims the slot with one CAS (even -> odd). If the slot is
 *     already odd, the poster interrupted another poster (an NMI on top
 *     of a trap on the same CPU, or a peer mid-post) and returns
 *     Collided without spinning: trap context never waits.
 *   - Take copies the payload, re-reads seq, and accepts the copy only
 *     if seq did not move (no torn read). It then claims the value by
 *     CAS on `consumed`, so two concurrent drains never both take it.
 *     A torn or lost race returns false; the newer value stays pending
 *     for the next drain.
 *
 * The payload is stored as u64 words accessed with relaxed atomics, so
 * the concurrent copy is a data-race-free read in the C++ memory model
 * rather than the classic "plain seqlock read".
 *
 * Context: Post is safe from any context (trap, NMI, IRQ, task): no
 * locks, no allocation, bounded work. Take / Pending are for task
 * context, but they never block either.
 *
 * Ownership: a TrapMailbox is a plain aggregate the owner declares
 * (constinit .bss is the intended home). It owns its payload words;
 * T is copied in and out by value. Not copyable in practice (it is a
 * shared slot); callers only pass it by reference.
 */

namespace duetos::diag
{

enum class TrapPostResult : u8
{
    Posted,    // slot was empty (or its value was already taken)
    Overwrote, // slot still held an untaken value; it was replaced (may also be
               // reported for a value a concurrent drain is taking that instant:
               // a diagnostic count, it can over-count by that race, never under)
    Collided,  // another poster held the slot; this value was dropped
};

template <typename T> struct TrapMailbox
{
    static_assert(__is_trivially_copyable(T), "TrapMailbox payload must be trivially copyable");
    static constexpr u64 kWords = (sizeof(T) + sizeof(u64) - 1) / sizeof(u64);

    u64 seq;
    u64 consumed;
    u64 words[kWords];
};

template <typename T> TrapPostResult TrapMailboxPost(TrapMailbox<T>& mb, const T& value)
{
    u64 seq = __atomic_load_n(&mb.seq, __ATOMIC_RELAXED);
    for (;;)
    {
        if ((seq & 1u) != 0)
        {
            return TrapPostResult::Collided;
        }
        if (__atomic_compare_exchange_n(&mb.seq, &seq, seq + 1u, /*weak=*/true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        {
            break;
        }
    }
    // A drain that reads any payload word below must then see seq odd
    // (or moved) on its re-check: release fence here pairs with the
    // acquire fence in TrapMailboxTake.
    __atomic_thread_fence(__ATOMIC_RELEASE);
    const bool had_untaken = seq != __atomic_load_n(&mb.consumed, __ATOMIC_RELAXED);

    u64 staged[TrapMailbox<T>::kWords] = {};
    __builtin_memcpy(staged, &value, sizeof(T));
    for (u64 i = 0; i < TrapMailbox<T>::kWords; ++i)
    {
        __atomic_store_n(&mb.words[i], staged[i], __ATOMIC_RELAXED);
    }
    __atomic_store_n(&mb.seq, seq + 2u, __ATOMIC_RELEASE);
    return had_untaken ? TrapPostResult::Overwrote : TrapPostResult::Posted;
}

template <typename T> bool TrapMailboxPending(const TrapMailbox<T>& mb)
{
    const u64 seq = __atomic_load_n(&mb.seq, __ATOMIC_ACQUIRE);
    return (seq & 1u) == 0 && seq != __atomic_load_n(&mb.consumed, __ATOMIC_ACQUIRE);
}

/// Non-consuming read of the latest completed post (ring walkers that
/// show history rather than drain it). False if nothing was ever posted,
/// a poster is mid-write, or the slot moved during the copy.
template <typename T> bool TrapMailboxPeek(const TrapMailbox<T>& mb, T* out)
{
    if (out == nullptr)
    {
        return false;
    }
    const u64 seq = __atomic_load_n(&mb.seq, __ATOMIC_ACQUIRE);
    if (seq == 0 || (seq & 1u) != 0)
    {
        return false;
    }
    u64 staged[TrapMailbox<T>::kWords] = {};
    for (u64 i = 0; i < TrapMailbox<T>::kWords; ++i)
    {
        staged[i] = __atomic_load_n(&mb.words[i], __ATOMIC_RELAXED);
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&mb.seq, __ATOMIC_RELAXED) != seq)
    {
        return false;
    }
    __builtin_memcpy(out, staged, sizeof(T));
    return true;
}

template <typename T> bool TrapMailboxTake(TrapMailbox<T>& mb, T* out)
{
    if (out == nullptr)
    {
        return false;
    }
    u64 consumed = __atomic_load_n(&mb.consumed, __ATOMIC_ACQUIRE);
    const u64 seq = __atomic_load_n(&mb.seq, __ATOMIC_ACQUIRE);
    if ((seq & 1u) != 0 || seq == consumed)
    {
        return false;
    }
    u64 staged[TrapMailbox<T>::kWords] = {};
    for (u64 i = 0; i < TrapMailbox<T>::kWords; ++i)
    {
        staged[i] = __atomic_load_n(&mb.words[i], __ATOMIC_RELAXED);
    }
    // Order the payload loads before the re-check of seq.
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&mb.seq, __ATOMIC_RELAXED) != seq)
    {
        return false; // a poster moved the slot under us: torn copy
    }
    if (!__atomic_compare_exchange_n(&mb.consumed, &consumed, seq, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        return false; // a concurrent drain took this value first
    }
    __builtin_memcpy(out, staged, sizeof(T));
    return true;
}

} // namespace duetos::diag
