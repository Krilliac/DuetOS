#pragma once

#include "util/types.h"

/*
 * DuetOS — SCM_RIGHTS in-flight descriptor queue, keyed by socket incarnation.
 *
 * sendmsg(SCM_RIGHTS) resolves its target socket before a send that can
 * block, and enqueues the exported descriptors afterwards. Keying the queue
 * on the raw pool index alone let a transfer land after the target's last
 * close had drained it — or after the slot was reused by a socket in another
 * process, which then received the descriptors. Every operation here names
 * the target by (slot, generation) (net::SocketRef), and a slot records the
 * incarnation it currently holds plus whether that incarnation has closed:
 *
 *   - Enqueue to a closed incarnation, or to one older than the slot's
 *     record, is refused (the transfers come back to the caller to release).
 *   - Close marks the incarnation closed and hands back everything queued, in
 *     the same lock transaction, so no later Enqueue can slip in between the
 *     drain and the socket release.
 *   - The first operation naming a newer incarnation evicts anything a
 *     previous incarnation left behind; it is never delivered.
 *
 * Generations come from net::Socket::generation: nonzero, unique and
 * monotonically increasing per slot, so "older" is a plain comparison.
 *
 * Header-only and lock-free by design: every member function must run under
 * the caller's lock (syscall_socket.cpp's g_scm_lock), and none of them
 * releases a transfer — refused, evicted and drained transfers are moved into
 * caller-provided arrays so the caller releases them after dropping the lock
 * (release can re-enter KObject teardown). `Transfer` must be trivially
 * copyable and value-initializable; a moved-from entry is reset to
 * `Transfer{}`.
 *
 * Ownership: the table owns every queued transfer until it is moved out.
 * Thread affinity: none; callers serialize. No allocation, no blocking.
 * The type is trivially default-constructible so a namespace-scope instance
 * is zero-initialized (generation 0 = no incarnation seen) with no dynamic
 * initializer.
 */

namespace duetos::subsystems::linux::internal
{

template <typename Transfer, u32 kSlots, u32 kPerSocket> struct ScmRightsTable
{
    struct Slot
    {
        u64 generation; // incarnation this record belongs to; 0 = none yet
        bool closed;    // that incarnation's last fd holder has closed
        u32 count;
        Transfer fds[kPerSocket];
    };

    /// Room a caller must provide for Enqueue's `refused` output: every
    /// offered transfer plus everything a stale incarnation left queued.
    static constexpr u32 kRefusedCap = 2 * kPerSocket;

    Slot slots[kSlots];

    /// Queue up to `count` transfers (at most kPerSocket) for incarnation
    /// `generation` of slot `idx`. Accepted transfers are moved into the
    /// queue; every other one (closed/stale target, queue full) and any
    /// evicted stale entry is moved into `refused`. Returns the number of
    /// entries written to `refused` (<= kRefusedCap).
    u32 Enqueue(u32 idx, u64 generation, Transfer* transfers, u32 count, Transfer* refused)
    {
        if (transfers == nullptr || refused == nullptr)
            return 0;
        if (count > kPerSocket)
            count = kPerSocket;
        u32 refused_count = 0;
        const bool accept = idx < kSlots && generation != 0 && Adopt(slots[idx], generation, refused, &refused_count) &&
                            !slots[idx].closed;
        for (u32 i = 0; i < count; ++i)
        {
            if (accept && slots[idx].count < kPerSocket)
                slots[idx].fds[slots[idx].count++] = transfers[i];
            else
                refused[refused_count++] = transfers[i];
            transfers[i] = Transfer{};
        }
        return refused_count;
    }

    /// Pop up to `max_count` transfers queued for incarnation `generation` of
    /// slot `idx` into `out`. Entries left by an older incarnation are moved
    /// into `stale` (cap kPerSocket) and counted in `*stale_count`; they are
    /// never returned in `out`. Returns the number written to `out`.
    u32 Dequeue(u32 idx, u64 generation, Transfer* out, u32 max_count, Transfer* stale, u32* stale_count)
    {
        if (stale_count != nullptr)
            *stale_count = 0;
        if (idx >= kSlots || generation == 0 || out == nullptr || stale == nullptr || stale_count == nullptr)
            return 0;
        Slot& slot = slots[idx];
        if (!Adopt(slot, generation, stale, stale_count) || slot.closed)
            return 0;
        const u32 n = (slot.count < max_count) ? slot.count : max_count;
        for (u32 i = 0; i < n; ++i)
        {
            out[i] = slot.fds[i];
            slot.fds[i] = Transfer{};
        }
        const u32 remain = slot.count - n;
        for (u32 i = 0; i < remain; ++i)
        {
            slot.fds[i] = slot.fds[i + n];
            slot.fds[i + n] = Transfer{};
        }
        slot.count = remain;
        return n;
    }

    /// The last fd holder of incarnation `generation` is closing: mark it
    /// closed and move everything queued for it (or left by an older
    /// incarnation) into `out` (cap kPerSocket). A close naming an
    /// incarnation older than the slot's record changes nothing. Returns the
    /// number written to `out`.
    u32 Close(u32 idx, u64 generation, Transfer* out)
    {
        if (idx >= kSlots || generation == 0 || out == nullptr)
            return 0;
        Slot& slot = slots[idx];
        u32 drained = 0;
        if (!Adopt(slot, generation, out, &drained))
            return 0;
        for (u32 i = 0; i < slot.count; ++i)
        {
            out[drained++] = slot.fds[i];
            slot.fds[i] = Transfer{};
        }
        slot.count = 0;
        slot.closed = true;
        return drained;
    }

    /// Number of transfers queued for incarnation `generation` (0 when the
    /// slot holds another incarnation or it is closed).
    u32 QueuedFor(u32 idx, u64 generation) const
    {
        if (idx >= kSlots || generation == 0)
            return 0;
        const Slot& slot = slots[idx];
        return (slot.generation == generation && !slot.closed) ? slot.count : 0;
    }

  private:
    /// Make `slot` describe `generation`. A newer generation evicts whatever
    /// an older incarnation left (moved into `evicted`, count bumped in
    /// `*evicted_count`) and starts an open, empty record. Returns false when
    /// `generation` is older than the record (a stale reference).
    static bool Adopt(Slot& slot, u64 generation, Transfer* evicted, u32* evicted_count)
    {
        if (generation < slot.generation)
            return false;
        if (generation == slot.generation)
            return true;
        for (u32 i = 0; i < slot.count && i < kPerSocket; ++i)
        {
            evicted[(*evicted_count)++] = slot.fds[i];
            slot.fds[i] = Transfer{};
        }
        slot.generation = generation;
        slot.closed = false;
        slot.count = 0;
        return true;
    }
};

} // namespace duetos::subsystems::linux::internal
