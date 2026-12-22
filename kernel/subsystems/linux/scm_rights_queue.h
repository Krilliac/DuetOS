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
 * A queued transfer owns a reference to what it carries, and that can be
 * another socket with a queue of its own. What follows from that is handled here:
 *
 *   - ScmReleaseScope makes release iterative. Letting go of one socket can
 *     let go of the ones queued in it; a nested release only notes the slot,
 *     and the outermost call on that task works the notes off in a loop.
 *   - FindUnreachable reports a queue nobody can ever read again: every
 *     reference to the socket sits in queues that are themselves unreachable
 *     (a socket sent to itself, a cycle), or the incarnation is gone.
 *   - `carried` counts, per socket, the queued transfers that carry it. A
 *     socket nobody queued cannot have become unreachable, so dropping one of
 *     its references needs no search.
 *   - NestedDeeperThan bounds how deep a sender may nest sockets.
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

/// Fixed-size set of socket slots.
template <u32 kSlots> struct ScmSlotSet
{
    static constexpr u32 kNone = ~u32{0};
    static constexpr u32 kWords = (kSlots + 63) / 64;
    u64 words[kWords];

    void Add(u32 slot) { words[slot / 64] |= u64{1} << (slot % 64); }
    bool Has(u32 slot) const { return ((words[slot / 64] >> (slot % 64)) & 1) != 0; }
    /// Remove and return one member, or kNone when the set is empty.
    u32 Pop()
    {
        for (u32 w = 0; w < kWords; ++w)
        {
            if (words[w] == 0)
                continue;
            const u32 bit = static_cast<u32>(__builtin_ctzll(words[w]));
            words[w] &= words[w] - 1;
            return w * 64 + bit;
        }
        return kNone;
    }
};

/// One outermost socket release in progress on `task`, linked into a list the
/// caller's lock guards. Lives on that task's stack. `pending` holds sockets
/// whose last holder went away meanwhile: each still owns its pool reference,
/// so the slot cannot be reused before the loop gets to it.
template <u32 kSlots> struct ScmReleaseScope
{
    ScmReleaseScope* next;
    const void* task;
    ScmSlotSet<kSlots> pending;

    static ScmReleaseScope* Find(ScmReleaseScope* head, const void* task)
    {
        while (head != nullptr && head->task != task)
            head = head->next;
        return head;
    }
    void Link(ScmReleaseScope** head)
    {
        next = *head;
        *head = this;
    }
    void Unlink(ScmReleaseScope** head)
    {
        while (*head != this)
            head = &(*head)->next;
        *head = next;
    }
};

/// Default for tables whose transfers never carry a socket.
struct ScmCarriesNoSocket
{
    template <typename Transfer> static u32 SocketOf(const Transfer&) { return ~u32{0}; }
};

/// `Carried::SocketOf(transfer)` names the slot of the socket a transfer
/// carries, or any value >= kSlots for none. It must give the same answer for
/// as long as the transfer is queued.
template <typename Transfer, u32 kSlots, u32 kPerSocket, typename Carried = ScmCarriesNoSocket> struct ScmRightsTable
{
    using SlotSet = ScmSlotSet<kSlots>;
    static constexpr u32 kNoSlot = SlotSet::kNone;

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
    u32 queued_total;    // transfers in all slots
    u16 carried[kSlots]; // queued transfers that carry this socket
    static_assert(kSlots * kPerSocket <= 0xFFFF);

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
                Put(slots[idx], transfers[i]);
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
            out[i] = Take(slot, i);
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
            out[drained++] = Take(slot, i);
        slot.count = 0;
        slot.closed = true;
        return drained;
    }

    /// Move everything queued in slot `idx`, whatever its incarnation, into
    /// `out` (cap kPerSocket) without closing it. Returns the number written.
    u32 TakeAll(u32 idx, Transfer* out)
    {
        if (idx >= kSlots || out == nullptr)
            return 0;
        Slot& slot = slots[idx];
        const u32 n = slot.count;
        for (u32 i = 0; i < n; ++i)
            out[i] = Take(slot, i);
        slot.count = 0;
        return n;
    }

    /// Find a slot whose queue can never be received, or kNoSlot.
    ///
    ///   references(transfer)         live references to that socket
    ///   alive(slot, generation)      the incarnation still exists
    ///   pending_connection_of(slot)  a listener's connection that has not been
    ///                                accepted yet, or kNoSlot
    ///
    /// A socket is held from outside when it has more references than there
    /// are queued transfers carrying it. When the counts match, every
    /// reference is in this table, and only a receive (which needs the
    /// caller's lock) can take one out, so the answer cannot go stale while
    /// the lock is held. Sockets that are in no queue count as held; the one
    /// exception is a pending connection, which is as reachable as its
    /// listener. Visits each queued transfer a fixed number of times.
    template <typename References, typename Alive, typename PendingConnectionOf>
    u32 FindUnreachable(References references, Alive alive, PendingConnectionOf pending_connection_of) const
    {
        if (queued_total == 0)
            return kNoSlot;
        SlotSet suspects{};
        ForEachQueued(
            [&](const Transfer& t)
            {
                const u32 s = Carried::SocketOf(t);
                if (s >= kSlots || suspects.Has(s) || references(t) > carried[s])
                    return;
                suspects.Add(s);
                if (const u32 pending = pending_connection_of(s); pending < kSlots)
                    suspects.Add(pending);
            });

        // Everything a held socket leads to is reachable.
        SlotSet reached{};
        SlotSet work{};
        const auto reach = [&](u32 s)
        {
            if (s < kSlots && !reached.Has(s))
            {
                reached.Add(s);
                work.Add(s);
            }
        };
        for (u32 s = 0; s < kSlots; ++s)
        {
            if (slots[s].count != 0 && !suspects.Has(s) && alive(s, slots[s].generation))
                reach(s);
        }
        for (u32 s = work.Pop(); s != kNoSlot; s = work.Pop())
        {
            for (u32 i = 0; i < slots[s].count; ++i)
                reach(Carried::SocketOf(slots[s].fds[i]));
            if (suspects.Has(s))
                reach(pending_connection_of(s));
        }
        for (u32 s = 0; s < kSlots; ++s)
        {
            if (slots[s].count != 0 && !reached.Has(s))
                return s;
        }
        return kNoSlot;
    }

    /// True when the queue of `slot` leads to sockets nested more than
    /// `limit` levels below it. A cycle is deeper than any limit.
    bool NestedDeeperThan(u32 slot, u32 limit) const
    {
        if (slot >= kSlots)
            return false;
        SlotSet level{};
        level.Add(slot);
        for (u32 depth = 0; depth <= limit; ++depth)
        {
            SlotSet below{};
            bool any = false;
            for (u32 s = level.Pop(); s != kNoSlot; s = level.Pop())
            {
                for (u32 i = 0; i < slots[s].count; ++i)
                {
                    if (const u32 child = Carried::SocketOf(slots[s].fds[i]); child < kSlots)
                    {
                        below.Add(child);
                        any = true;
                    }
                }
            }
            if (!any)
                return false;
            level = below;
        }
        return true;
    }

    /// Is this socket queued somewhere? Needs no lock: whoever dropped a
    /// reference to it sees the count of every Put that had counted that
    /// reference as still held (the reference count's own lock orders them).
    bool IsCarried(u32 slot) const { return slot < kSlots && __atomic_load_n(&carried[slot], __ATOMIC_RELAXED) != 0; }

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
    // The only two ways in and out of a queue, so the counts cannot drift.
    void Put(Slot& slot, const Transfer& t)
    {
        slot.fds[slot.count++] = t;
        ++queued_total;
        if (const u32 s = Carried::SocketOf(t); s < kSlots)
            __atomic_store_n(&carried[s], static_cast<u16>(carried[s] + 1), __ATOMIC_RELAXED);
    }
    // The caller closes the gap this leaves or resets the count.
    Transfer Take(Slot& slot, u32 i)
    {
        const Transfer t = slot.fds[i];
        slot.fds[i] = Transfer{};
        --queued_total;
        if (const u32 s = Carried::SocketOf(t); s < kSlots)
            __atomic_store_n(&carried[s], static_cast<u16>(carried[s] - 1), __ATOMIC_RELAXED);
        return t;
    }

    template <typename Visit> void ForEachQueued(Visit visit) const
    {
        for (const Slot& slot : slots)
        {
            for (u32 i = 0; i < slot.count; ++i)
                visit(slot.fds[i]);
        }
    }

    /// Make `slot` describe `generation`. A newer generation evicts whatever
    /// an older incarnation left (moved into `evicted`, count bumped in
    /// `*evicted_count`) and starts an open, empty record. Returns false when
    /// `generation` is older than the record (a stale reference).
    bool Adopt(Slot& slot, u64 generation, Transfer* evicted, u32* evicted_count)
    {
        if (generation < slot.generation)
            return false;
        if (generation == slot.generation)
            return true;
        for (u32 i = 0; i < slot.count; ++i)
            evicted[(*evicted_count)++] = Take(slot, i);
        slot.generation = generation;
        slot.closed = false;
        slot.count = 0;
        return true;
    }
};

} // namespace duetos::subsystems::linux::internal
