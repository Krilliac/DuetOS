/*
 * DuetOS browser - overall deadline and cancellation of a running fetch.
 *
 * The transport callbacks (plain socket, TLS, DNS polling) run synchronously
 * on the task that fetches, and pooled connections outlive the fetch that
 * opened them, so a transport cannot hold a pointer to "its" fetch. The table
 * is keyed by task instead: a fetch arms an entry, and every wait asks Check()
 * for the calling task. A task with no entry is never stopped.
 *
 * Pure and clock-free; the caller supplies time and serialises access.
 */

#pragma once

#include "util/types.h"

namespace duetos::apps::browser
{

enum class FetchStop : u8
{
    None,
    Cancelled, // Stop button, logout or session replacement
    TimedOut,  // the whole fetch took longer than its budget
};

class FetchGuardTable
{
  public:
    static constexpr u32 kSlots = 8; // navigation, image, assistant and brokered workers, with room
    static constexpr u32 kNoSlot = 0xFFFFFFFFu;

    struct Entry
    {
        bool used;
        u64 task;
        u64 deadline;
        u32 cancel_seq; // cancel counter when the fetch began
        u64 idle_ticks; // longest silence of the peer; 0 = the transport's own limit
    };

    /// What Leave needs to restore. slot == kNoSlot: table full, not armed.
    struct Armed
    {
        u32 slot;
        Entry previous;
    };

    /// Arm the calling task's fetch. Nested (a favicon inside a navigation):
    /// the earlier deadline and the outer cancel counter stay in force.
    constexpr Armed Enter(u64 task, u64 now, u64 budget_ticks, u32 cancel_seq)
    {
        const u32 slot = Find(task);
        if (slot != kNoSlot)
        {
            const Armed armed{slot, m_entries[slot]};
            if (now + budget_ticks < m_entries[slot].deadline)
                m_entries[slot].deadline = now + budget_ticks;
            return armed;
        }
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (m_entries[i].used)
                continue;
            m_entries[i] = Entry{true, task, now + budget_ticks, cancel_seq, 0};
            return Armed{i, Entry{}};
        }
        return Armed{kNoSlot, Entry{}};
    }

    constexpr void Leave(const Armed& armed)
    {
        if (armed.slot < kSlots)
            m_entries[armed.slot] = armed.previous;
    }

    constexpr FetchStop Check(u64 task, u64 now, u32 cancel_seq) const
    {
        const u32 slot = Find(task);
        if (slot == kNoSlot)
            return FetchStop::None;
        if (m_entries[slot].cancel_seq != cancel_seq)
            return FetchStop::Cancelled;
        return (now >= m_entries[slot].deadline) ? FetchStop::TimedOut : FetchStop::None;
    }

    /// Let the peer of the task's running fetch stay silent for `idle_ticks`.
    /// The deadline still holds. Ends with the scope that armed the entry.
    constexpr void AllowSilence(u64 task, u64 idle_ticks)
    {
        const u32 slot = Find(task);
        if (slot != kNoSlot)
            m_entries[slot].idle_ticks = idle_ticks;
    }

    /// 0: the task has no limit of its own.
    constexpr u64 IdleTicks(u64 task) const
    {
        const u32 slot = Find(task);
        return (slot != kNoSlot) ? m_entries[slot].idle_ticks : 0;
    }

  private:
    constexpr u32 Find(u64 task) const
    {
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (m_entries[i].used && m_entries[i].task == task)
                return i;
        }
        return kNoSlot;
    }

    Entry m_entries[kSlots] = {};
};

} // namespace duetos::apps::browser
