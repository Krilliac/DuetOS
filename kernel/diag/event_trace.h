#pragma once

#include "util/types.h"

#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
#include <atomic>
#endif

/*
 * DuetOS — dynamic event tracer, v1 (plan D2 + B2-followup Step 3b/4).
 *
 * WHAT
 *   Lockless per-CPU single-writer rings (`kEventMaxCpus` cache-line-aligned
 *   rings) of fixed-size trace events. Instrumentation points anywhere in the
 *   kernel call `EventTrace(kind, a, b)`, which routes to the calling CPU's
 *   own ring (`cpu::CurrentCpu()->cpu_id`, clamped `< kEventMaxCpus`) with a
 *   `time::TickCount()` timestamp and zero cross-CPU cache-line contention.
 *   `EventTraceSnapshot` merges all per-CPU rings in ascending `tick` order
 *   without taking any spinlock or allocating heap memory (panic-safe).
 *
 * SCOPE
 *   - `kEventMaxCpus` (32) cache-line-isolated per-CPU rings, each holding
 *     `kEventPerCpuRingCapacity` (128) records so the aggregate live window
 *     matches `kEventRingCapacity` (4096) with ~162 KiB total BSS (records
 *     plus one u64 sequence word per slot).
 *   - Each event carries `kind` (caller-defined u32), `arg0`, `arg1` (u64s),
 *     CPU slot attribution in `_pad0`, and an automatically-stamped tick count.
 *   - Lockless append via atomic fetch-add on the calling CPU's `total` index
 *     (safe across nested IRQs on the same CPU) and a per-slot sequence lock
 *     (`seq[]`, odd while written, even = ticket published) as the torn-slot
 *     publication gate: a snapshot copies a slot only if its sequence names
 *     the expected ticket before and after the copy.
 *   - Stack-bounded K-way merge in `EventTraceSnapshot` returning up to
 *     `out_capacity` most-recent records sorted oldest-first by `tick`.
 *
 * USAGE PATTERN
 *
 *     // From any kernel code, hot or cold:
 *     duetos::diag::EventTrace(kEventSyscallEnter, syscall_nr, arg0);
 *
 *     // Operator: `tracer dump` shell command walks the merged rings
 *     // and prints `[trace] tick=N kind=K arg0=A0 arg1=A1`.
 */

namespace duetos::diag
{

/// Aggregate observable event-ring window across all CPUs. Kept at 4096 so
/// existing callers allocating `EventRecord[kEventRingCapacity]` remain valid.
inline constexpr u32 kEventRingCapacity = 4096;

/// Maximum per-CPU event-trace ring slots (matches `acpi::kMaxCpus`).
inline constexpr u32 kEventMaxCpus = 32;

/// Per-CPU ring capacity. `kEventMaxCpus * kEventPerCpuRingCapacity ==
/// kEventRingCapacity` (32 * 128 == 4096), keeping total BSS ~162 KiB and
/// guaranteeing `EventTraceLiveCount() <= kEventRingCapacity`.
inline constexpr u32 kEventPerCpuRingCapacity = kEventRingCapacity / kEventMaxCpus;

static_assert(kEventMaxCpus > 0u, "kEventMaxCpus must be non-zero");
static_assert(kEventPerCpuRingCapacity > 0u, "kEventPerCpuRingCapacity must be non-zero");
static_assert(kEventMaxCpus * kEventPerCpuRingCapacity == kEventRingCapacity,
              "Per-CPU ring capacities must sum to kEventRingCapacity");

/// Caller-defined event kind. The kernel reserves the low 256
/// values for canonical call sites (see `EventKind` below);
/// drivers / subsystems pick u32s outside that range.
inline constexpr u32 kEventKindReserved = 0x00FF'FFFFu;

/// Canonical event kinds. Stable u32 values — instrumentation
/// data may persist across kernel rebuilds (e.g. an operator
/// captures + ships a trace; the post-hoc analyser must
/// recognise the kind).
enum EventKind : u32
{
    kEventNone = 0,         ///< Reserved sentinel; never recorded.
    kEventSyscallEnter = 1, ///< arg0=nr, arg1=arg0 to the syscall.
    kEventSyscallExit = 2,  ///< arg0=nr, arg1=rax return.
    kEventSchedSwitch = 3,  ///< arg0=prev_tid, arg1=next_tid.
    kEventIrq = 4,          ///< arg0=vector, arg1=cpu.
    kEventPageFault = 5,    ///< arg0=cr2, arg1=error_code.
    kEventMutexAcquire = 6, ///< arg0=mutex_addr, arg1=tid.
    kEventMutexRelease = 7, ///< arg0=mutex_addr, arg1=tid.
    kEventCustom = 8,       ///< arg0/arg1 entirely caller-defined.

    kEventKindCount,
};

struct EventRecord
{
    u64 tick;  ///< `time::TickCount()` at the moment of recording.
    u32 kind;  ///< EventKind or a u32 outside the reserved range.
    u32 _pad0; ///< Align arg0 to 8; stores originating CPU slot on append.
    u64 arg0;
    u64 arg1;
};

static_assert(sizeof(EventRecord) == 32, "EventRecord must remain 32 bytes");

/// Clamp a raw CPU id into a valid per-CPU trace ring slot `[0, max_cpus)`.
/// Out-of-range IDs fail safe to slot 0 (BSP).
inline constexpr u32 EventTraceClampCpuSlot(u32 cpu_id, u32 max_cpus = kEventMaxCpus)
{
    return (max_cpus > 0u && cpu_id < max_cpus) ? cpu_id : 0u;
}

namespace detail
{

inline u64 EventAtomicLoadAcquireU64(const u64* ptr)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    return std::atomic_ref<u64>(*const_cast<u64*>(ptr)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

inline void EventAtomicStoreReleaseU64(u64* ptr, u64 value)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_ref<u64>(*ptr).store(value, std::memory_order_release);
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELEASE);
#endif
}

inline u64 EventAtomicFetchAddAcqRelU64(u64* ptr, u64 delta)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    return std::atomic_ref<u64>(*ptr).fetch_add(delta, std::memory_order_acq_rel);
#else
    return __atomic_fetch_add(ptr, delta, __ATOMIC_ACQ_REL);
#endif
}

inline u32 EventAtomicLoadAcquireU32(const u32* ptr)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    return std::atomic_ref<u32>(*const_cast<u32*>(ptr)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

inline void EventAtomicStoreReleaseU32(u32* ptr, u32 value)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_ref<u32>(*ptr).store(value, std::memory_order_release);
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELEASE);
#endif
}

inline void EventAtomicFenceAcqRel()
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_thread_fence(std::memory_order_acq_rel);
#else
    __atomic_thread_fence(__ATOMIC_ACQ_REL);
#endif
}

inline void EventAtomicFenceAcquire()
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_thread_fence(std::memory_order_acquire);
#else
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
#endif
}

inline void EventAtomicFenceRelease()
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_thread_fence(std::memory_order_release);
#else
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
}

inline u64 EventAtomicLoadRelaxedU64(const u64* ptr)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    return std::atomic_ref<u64>(*const_cast<u64*>(ptr)).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
#endif
}

inline void EventAtomicStoreRelaxedU64(u64* ptr, u64 value)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_ref<u64>(*ptr).store(value, std::memory_order_relaxed);
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELAXED);
#endif
}

inline u32 EventAtomicLoadRelaxedU32(const u32* ptr)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    return std::atomic_ref<u32>(*const_cast<u32*>(ptr)).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
#endif
}

inline void EventAtomicStoreRelaxedU32(u32* ptr, u32 value)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    std::atomic_ref<u32>(*ptr).store(value, std::memory_order_relaxed);
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELAXED);
#endif
}

/// Strong CAS; on failure `*expected` receives the current value.
inline bool EventAtomicCasAcqRelU64(u64* ptr, u64* expected, u64 desired)
{
#if defined(DUETOS_HOST_TEST) || defined(_MSC_VER)
    return std::atomic_ref<u64>(*ptr).compare_exchange_strong(*expected, desired, std::memory_order_acq_rel,
                                                              std::memory_order_relaxed);
#else
    return __atomic_compare_exchange_n(ptr, expected, desired, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
#endif
}

} // namespace detail

/// Per-slot sequence word for record ticket `t` (the value `total` had when
/// the writer claimed the slot): odd = being written, even = published.
/// Ticket 0 publishes as 2, so a zeroed slot (seq 0) never matches a ticket.
inline constexpr u64 EventSlotSeqWriting(u64 ticket)
{
    return 2ULL * ticket + 1ULL;
}
inline constexpr u64 EventSlotSeqPublished(u64 ticket)
{
    return 2ULL * ticket + 2ULL;
}

/// Cache-line-aligned single-CPU event ring. Each CPU writes only to its own
/// slot so concurrent tracing across CPUs incurs zero cross-CPU head-counter
/// cache-line bouncing.
///
/// `seq[i]` is ring[i]'s sequence lock (see EventSlotSeq*): a reader accepts
/// a copy only if the slot held exactly the ticket it expected, published,
/// both before and after the copy. That rejects a slot a writer is filling,
/// one already overwritten by a newer lap, and a copy torn by a wrapping
/// writer, instead of pairing one record's kind with another's payload.
///
/// `total` only ever grows: tickets are never reused. A reset records
/// `base` = total instead of rewinding it (w3s-e4 reset race), so the records
/// visible after it are tickets [base, total).
struct alignas(64) EventTracePerCpuRing
{
    EventRecord ring[kEventPerCpuRingCapacity];
    u64 seq[kEventPerCpuRingCapacity];
    u64 total;
    u64 base;
    u8 _pad[48];
};
static_assert(sizeof(EventTracePerCpuRing) % 64 == 0,
              "EventTracePerCpuRing must occupy whole 64-byte cache lines to prevent false sharing");

/// Per-CPU lockless event-trace ring bank + tick-sorted K-way merge snapshot.
/// Zero-initializable (`constinit EventTraceRingSet g_rings{};`) and usable in
/// both kernel BSS and host unit tests.
struct EventTraceRingSet
{
    EventTracePerCpuRing cpus[kEventMaxCpus];

    /// Logical reset, safe against live writers and readers (NMI tracers
    /// included). Rewinding `total` and zeroing the seq words, as this once
    /// did, raced a writer that had claimed ticket T before the reset: its
    /// late publish (2T+2) left the slot dead to post-reset writers until
    /// `total` passed T again, the reader of post-reset ticket T accepted the
    /// stale record, and a reused ticket let a reader's before/after seq check
    /// match across the reset. Now tickets keep growing and the reset only
    /// moves `base` up to `total`: records claimed before it become invisible,
    /// slots stay claimable, and no seq value is ever reused.
    void Reset()
    {
        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            const u64 t = detail::EventAtomicLoadAcquireU64(&cpus[c].total);
            detail::EventAtomicStoreReleaseU64(&cpus[c].base, t);
        }
    }

    /// Zero every ring, counter and seq word. For storage no writer or reader
    /// can reach yet (uninitialised heap memory, a test fixture); a live ring
    /// is reset with Reset().
    void Clear()
    {
        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            detail::EventAtomicStoreReleaseU64(&cpus[c].base, 0ULL);
            detail::EventAtomicStoreReleaseU64(&cpus[c].total, 0ULL);
            for (u32 i = 0; i < kEventPerCpuRingCapacity; ++i)
            {
                detail::EventAtomicStoreReleaseU64(&cpus[c].seq[i], 0ULL);
                EventRecord& slot = cpus[c].ring[i];
                detail::EventAtomicStoreRelaxedU32(&slot.kind, kEventNone);
                detail::EventAtomicStoreRelaxedU64(&slot.tick, 0ULL);
                detail::EventAtomicStoreRelaxedU32(&slot._pad0, 0u);
                detail::EventAtomicStoreRelaxedU64(&slot.arg0, 0ULL);
                detail::EventAtomicStoreRelaxedU64(&slot.arg1, 0ULL);
            }
        }
    }

    void Append(u32 raw_cpu_id, u64 tick, u32 kind, u64 arg0, u64 arg1)
    {
        if (kind == kEventNone)
        {
            return;
        }
        const u32 cpu = EventTraceClampCpuSlot(raw_cpu_id, kEventMaxCpus);
        EventTracePerCpuRing& r = cpus[cpu];
        const u64 ticket = detail::EventAtomicFetchAddAcqRelU64(&r.total, 1ULL);
        const u32 idx = static_cast<u32>(ticket % kEventPerCpuRingCapacity);
        EventRecord& slot = r.ring[idx];
        u64* seq = &r.seq[idx];
        // Claim the slot (even -> odd) only from an older published ticket.
        // A writer that finds it odd interrupted another writer of this slot
        // a whole lap behind (or ahead) - possible only when a nested IRQ /
        // NMI traced kEventPerCpuRingCapacity events on top of it - and one
        // that finds a newer ticket would roll the slot back a lap. Either
        // way this record is dropped (it still counts in `total`): a tracer
        // that can run in NMI context never waits.
        u64 cur = detail::EventAtomicLoadRelaxedU64(seq);
        for (;;)
        {
            if ((cur & 1ULL) != 0ULL || cur >= EventSlotSeqPublished(ticket))
            {
                return;
            }
            if (detail::EventAtomicCasAcqRelU64(seq, &cur, EventSlotSeqWriting(ticket)))
            {
                break;
            }
        }
        // The odd seq must be visible before any payload store (pairs with
        // the reader's acquire fence before its second seq load).
        detail::EventAtomicFenceRelease();
        detail::EventAtomicStoreRelaxedU64(&slot.tick, tick);
        detail::EventAtomicStoreRelaxedU32(&slot.kind, kind);
        detail::EventAtomicStoreRelaxedU32(&slot._pad0, cpu);
        detail::EventAtomicStoreRelaxedU64(&slot.arg0, arg0);
        detail::EventAtomicStoreRelaxedU64(&slot.arg1, arg1);
        detail::EventAtomicStoreReleaseU64(seq, EventSlotSeqPublished(ticket));
    }

    /// Records appended to `r` since its last Reset; `*out_total` gets the
    /// raw ticket counter. `base` is read first: it is a past value of the
    /// monotonic `total`, so the difference never wraps.
    static u64 SinceReset(const EventTracePerCpuRing& r, u64* out_total)
    {
        const u64 b = detail::EventAtomicLoadAcquireU64(&r.base);
        const u64 t = detail::EventAtomicLoadAcquireU64(&r.total);
        *out_total = t;
        return (t > b) ? (t - b) : 0ULL;
    }

    /// Records traced on one CPU slot since the last Reset (overwritten ones
    /// included).
    u64 CpuTotalRecords(u32 raw_cpu_id) const
    {
        const u32 cpu = EventTraceClampCpuSlot(raw_cpu_id, kEventMaxCpus);
        u64 t = 0ULL;
        return SinceReset(cpus[cpu], &t);
    }

    u32 CpuLiveCount(u32 raw_cpu_id) const
    {
        const u64 t = CpuTotalRecords(raw_cpu_id);
        return (t < kEventPerCpuRingCapacity) ? static_cast<u32>(t) : kEventPerCpuRingCapacity;
    }

    u64 TotalRecords() const
    {
        u64 sum = 0ULL;
        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            u64 t = 0ULL;
            sum += SinceReset(cpus[c], &t);
        }
        return sum;
    }

    u32 LiveCount() const
    {
        u32 sum = 0u;
        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            u64 raw = 0ULL;
            const u64 t = SinceReset(cpus[c], &raw);
            const u32 live = (t < kEventPerCpuRingCapacity) ? static_cast<u32>(t) : kEventPerCpuRingCapacity;
            sum += live;
        }
        return (sum <= kEventRingCapacity) ? sum : kEventRingCapacity;
    }

    /// Lockless, zero-allocation K-way merge across all `kEventMaxCpus` rings
    /// returning up to `out_capacity` most-recent valid records sorted
    /// oldest-first by `tick` (ties broken deterministically by CPU id).
    u32 Snapshot(EventRecord* out, u32 out_capacity) const
    {
        if (out == nullptr || out_capacity == 0u)
        {
            return 0u;
        }
        u64 oldest[kEventMaxCpus] = {};
        u32 live[kEventMaxCpus] = {};
        u32 pos[kEventMaxCpus] = {};
        EventRecord head[kEventMaxCpus] = {};
        bool head_valid[kEventMaxCpus] = {};
        u32 total_live = 0u;

        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            u64 raw_total = 0ULL;
            const u64 t = SinceReset(cpus[c], &raw_total);
            if (t == 0ULL)
            {
                continue;
            }
            // Only tickets claimed since the last Reset: [raw_total - live, raw_total).
            live[c] = (t < kEventPerCpuRingCapacity) ? static_cast<u32>(t) : kEventPerCpuRingCapacity;
            oldest[c] = raw_total - live[c];
            total_live += live[c];
        }
        if (total_live == 0u)
        {
            return 0u;
        }

        auto load_next = [&](u32 c)
        {
            head_valid[c] = false;
            while (pos[c] < live[c])
            {
                const u64 ticket = oldest[c] + pos[c];
                const u32 idx = static_cast<u32>(ticket % kEventPerCpuRingCapacity);
                ++pos[c];
                // Sequence-lock read: the slot must hold exactly `ticket`,
                // published, before and after the copy. Anything else is a
                // slot being written, overwritten by a newer lap, or torn by
                // a wrapping writer mid-copy; skip it rather than return a
                // record stitched from two events.
                const u64* seq = &cpus[c].seq[idx];
                const u64 before = detail::EventAtomicLoadAcquireU64(seq);
                if (before != EventSlotSeqPublished(ticket))
                {
                    continue;
                }
                const EventRecord& src = cpus[c].ring[idx];
                EventRecord copy{};
                copy.tick = detail::EventAtomicLoadRelaxedU64(&src.tick);
                copy.kind = detail::EventAtomicLoadRelaxedU32(&src.kind);
                copy._pad0 = detail::EventAtomicLoadRelaxedU32(&src._pad0);
                copy.arg0 = detail::EventAtomicLoadRelaxedU64(&src.arg0);
                copy.arg1 = detail::EventAtomicLoadRelaxedU64(&src.arg1);
                detail::EventAtomicFenceAcquire();
                if (detail::EventAtomicLoadRelaxedU64(seq) != before || copy.kind == kEventNone)
                {
                    continue;
                }
                head[c] = copy;
                head_valid[c] = true;
                return;
            }
        };

        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            if (live[c] > 0u)
            {
                load_next(c);
            }
        }

        const u32 skip = (total_live > out_capacity) ? (total_live - out_capacity) : 0u;
        u32 skipped = 0u;
        u32 copied = 0u;
        while (copied < out_capacity)
        {
            u32 best_cpu = kEventMaxCpus;
            u64 best_tick = 0ULL;
            for (u32 c = 0; c < kEventMaxCpus; ++c)
            {
                if (!head_valid[c])
                {
                    continue;
                }
                if (best_cpu == kEventMaxCpus || head[c].tick < best_tick)
                {
                    best_cpu = c;
                    best_tick = head[c].tick;
                }
            }
            if (best_cpu == kEventMaxCpus)
            {
                break;
            }
            if (skipped < skip)
            {
                ++skipped;
            }
            else
            {
                out[copied++] = head[best_cpu];
            }
            load_next(best_cpu);
        }
        return copied;
    }
};

/// Append one event to the calling CPU's lockless per-CPU ring.
/// Safe from any context (IRQ, NMI, task). Discards the oldest record in this
/// CPU's ring on overflow — a steady-state writer never blocks.
void EventTrace(u32 kind, u64 arg0, u64 arg1);

/// Total events recorded across all CPUs since boot or the last
/// EventTraceReset (including overwritten ones).
u64 EventTraceTotalRecords();

/// Number of events currently observable across all per-CPU rings (bounded by
/// `kEventRingCapacity`).
u32 EventTraceLiveCount();

/// Total events recorded on a specific CPU slot (clamped `< kEventMaxCpus`)
/// since boot or the last EventTraceReset.
u64 EventTraceCpuTotalRecords(u32 cpu_id);

/// Number of events currently observable in a specific CPU slot's ring
/// (clamped `< kEventMaxCpus`, bounded by `kEventPerCpuRingCapacity`).
u32 EventTraceCpuLiveCount(u32 cpu_id);

/// Logically empty every CPU's ring (counters read 0 again). Safe while
/// tracers run on other CPUs or in NMI context: record tickets are never
/// reused, the reset moves each ring's base up to its counter (see
/// EventTraceRingSet::Reset). Pairs with no-op init for fault-domain
/// registration: `RestartDriverDomain("event-trace")` re-baselines the ring.
void EventTraceReset();

/// Merge all per-CPU rings oldest-first (sorted by `tick`) into `out`
/// (caller-owned buffer). Copies up to `out_capacity` most-recent records;
/// returns the number actually copied. Lockless and zero-allocation.
u32 EventTraceSnapshot(EventRecord* out, u32 out_capacity);

/// Stable human-readable name for a kind. Returns "?" for
/// unknown kinds. Used by the shell `tracer dump` printer.
const char* EventKindName(u32 kind);

/// Boot-time self-test. Exercises per-CPU append, sentinel rejection, snapshot
/// ordering, kind-name resolution, and cross-CPU tick-sorted merge. Panics on
/// mismatch.
void EventTraceSelfTest();

} // namespace duetos::diag
