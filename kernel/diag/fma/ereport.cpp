#include "diag/fma/ereport.h"

#include "cpu/percpu.h"
#include "diag/trap_mailbox.h"
#include "sched/sched.h"

namespace duetos::diag::fma
{

namespace
{

// The ring itself. Fixed BSS. Slot indexed by `(ticket - 1) % kEreportRingSize`
// where `ticket` is the post's unique value of the head counter.
//
// Each slot is a TrapMailbox (diag/trap_mailbox.h): a poster claims the
// slot's sequence word before writing and publishes it after, and the
// walker copies a slot only when its sequence is stable across the copy.
// The entry carries its ticket, so the walker also rejects a slot that
// is still empty, being written, or already reused by a later lap. The
// head bump alone (the old scheme) published the slot index before the
// payload was written, so a concurrent walk read half-written events
// (B44).
struct RingEntry
{
    u64 ticket; // head value claimed by the post that wrote this entry
    Ereport ev;
};
constinit diag::TrapMailbox<RingEntry> g_ring[kEreportRingSize] = {};

// Monotonic head counter. Bumped via __atomic_add_fetch(..., ACQ_REL)
// so posters race-free claim distinct tickets. The walker snapshots it
// to know which tickets to look for; publication of each slot's payload
// is the slot's own sequence word, not the head.
constinit u64 g_head = 0;

// Lifetime stats.
constinit u64 g_events_total = 0;
constinit u64 g_events_dropped = 0;
constinit u64 g_diagnoses_total = 0;
constinit u64 g_suspects_identified = 0;

// Copy at most `cap-1` chars from `src` into `dst`, NUL-terminating.
// Returns nothing — the slot's detector field has a fixed size and a
// truncated label is fine.
void CopyDetector(char* dst, u32 cap, const char* src)
{
    if (cap == 0)
    {
        return;
    }
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < cap && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

} // namespace

void EreportPost(EreportClass cls, EreportSeverity sev, u64 target_id, u64 aux0, u64 aux1, const char* detector)
{
    // Claim a unique ticket. The atomic returns the NEW head — the
    // slot WE write to is at (new_head - 1) % ring_size.
    const u64 new_head = __atomic_add_fetch(&g_head, 1, __ATOMIC_ACQ_REL);
    const u64 slot_idx = (new_head - 1) % kEreportRingSize;

    // Once head exceeds the ring size, every post overwrites a slot
    // that was previously valid. Bump the drop count so consumers
    // know how many older events fell out the back.
    if (new_head > kEreportRingSize)
    {
        __atomic_add_fetch(&g_events_dropped, 1, __ATOMIC_RELAXED);
    }

    // Build the event privately, then publish it in one mailbox post.
    RingEntry entry = {};
    entry.ticket = new_head;
    entry.ev.timestamp_ticks = sched::SchedNowTicks();
    entry.ev.cls = cls;
    entry.ev.severity = sev;
    entry.ev._pad0 = 0;
    entry.ev.source_cpu = cpu::CurrentCpuIdOrBsp();
    entry.ev.target_id = target_id;
    entry.ev.aux0 = aux0;
    entry.ev.aux1 = aux1;
    CopyDetector(entry.ev.detector, sizeof(entry.ev.detector), detector);

    // Collided: another poster is mid-write on this slot (the ring
    // lapped while it ran, or an interrupt posted over it on this CPU).
    // Never wait from here; this event is dropped and counted.
    if (diag::TrapMailboxPost(g_ring[slot_idx], entry) == diag::TrapPostResult::Collided)
    {
        __atomic_add_fetch(&g_events_dropped, 1, __ATOMIC_RELAXED);
    }

    __atomic_add_fetch(&g_events_total, 1, __ATOMIC_RELAXED);
}

EreportStats EreportStatsRead()
{
    return EreportStats{
        .events_total = __atomic_load_n(&g_events_total, __ATOMIC_RELAXED),
        .events_dropped = __atomic_load_n(&g_events_dropped, __ATOMIC_RELAXED),
        .diagnoses_total = __atomic_load_n(&g_diagnoses_total, __ATOMIC_RELAXED),
        .suspects_identified = __atomic_load_n(&g_suspects_identified, __ATOMIC_RELAXED),
    };
}

void EreportWalk(u32 max, EreportWalkCb cb, void* cookie)
{
    if (cb == nullptr || max == 0)
    {
        return;
    }

    // Snapshot the head. The slot at index (head-1) is the newest;
    // we walk backwards from there for up to `max` entries or until
    // we run out of valid history (head < ring size means we haven't
    // wrapped yet; only walk what was actually written).
    const u64 head = __atomic_load_n(&g_head, __ATOMIC_ACQUIRE);
    if (head == 0)
    {
        return;
    }

    const u64 available = (head < kEreportRingSize) ? head : kEreportRingSize;
    const u64 to_walk = (max < available) ? max : available;

    for (u64 i = 0; i < to_walk; ++i)
    {
        // Ticket `head - i` lives in slot (head - i - 1) % size. Skip a
        // slot that is unwritten, mid-write, or reused by a later lap:
        // the callback only ever sees a complete event.
        const u64 ticket = head - i;
        const u64 slot_idx = (ticket - 1) % kEreportRingSize;
        RingEntry entry = {};
        if (!diag::TrapMailboxPeek(g_ring[slot_idx], &entry) || entry.ticket != ticket)
        {
            continue;
        }
        cb(entry.ev, cookie);
    }
}

// ---------------------------------------------------------------------------
// Internal helpers exposed to the diagnosis engine via diagnose.cpp inclusion.
// Kept here so the counters live in one TU; `diagnose.cpp` declares the
// extern visibility of these helpers.
// ---------------------------------------------------------------------------

void EreportNoteDiagnosisRun()
{
    __atomic_add_fetch(&g_diagnoses_total, 1, __ATOMIC_RELAXED);
}

void EreportNoteSuspectIdentified()
{
    __atomic_add_fetch(&g_suspects_identified, 1, __ATOMIC_RELAXED);
}

} // namespace duetos::diag::fma
