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
 *     matches `kEventRingCapacity` (4096) with ~130 KiB total BSS.
 *   - Each event carries `kind` (caller-defined u32), `arg0`, `arg1` (u64s),
 *     CPU slot attribution in `_pad0`, and an automatically-stamped tick count.
 *   - Lockless append via atomic fetch-add on the calling CPU's `total` index
 *     (safe across nested IRQs on the same CPU) and release-store on `kind`
 *     last as the torn-slot publication gate.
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
/// kEventRingCapacity` (32 * 128 == 4096), keeping total BSS ~130 KiB and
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

} // namespace detail

/// Cache-line-aligned single-CPU event ring. Each CPU writes only to its own
/// slot so concurrent tracing across CPUs incurs zero cross-CPU head-counter
/// cache-line bouncing.
struct alignas(64) EventTracePerCpuRing
{
    EventRecord ring[kEventPerCpuRingCapacity];
    u64 total;
    u8 _pad[56];
};
static_assert(sizeof(EventTracePerCpuRing) % 64 == 0,
              "EventTracePerCpuRing must occupy whole 64-byte cache lines to prevent false sharing");

/// Per-CPU lockless event-trace ring bank + tick-sorted K-way merge snapshot.
/// Zero-initializable (`constinit EventTraceRingSet g_rings{};`) and usable in
/// both kernel BSS and host unit tests.
struct EventTraceRingSet
{
    EventTracePerCpuRing cpus[kEventMaxCpus];

    void Reset()
    {
        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            detail::EventAtomicStoreReleaseU64(&cpus[c].total, 0ULL);
            for (u32 i = 0; i < kEventPerCpuRingCapacity; ++i)
            {
                detail::EventAtomicStoreReleaseU32(&cpus[c].ring[i].kind, kEventNone);
                cpus[c].ring[i].tick = 0ULL;
                cpus[c].ring[i]._pad0 = 0u;
                cpus[c].ring[i].arg0 = 0ULL;
                cpus[c].ring[i].arg1 = 0ULL;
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
        const u64 idx = detail::EventAtomicFetchAddAcqRelU64(&r.total, 1ULL);
        EventRecord& slot = r.ring[static_cast<u32>(idx % kEventPerCpuRingCapacity)];
        // Clear `kind` first + barrier so subsequent payload stores cannot hoist
        // above resetting `kind = kEventNone`.
        detail::EventAtomicStoreReleaseU32(&slot.kind, kEventNone);
        detail::EventAtomicFenceAcqRel();
        slot.tick = tick;
        slot._pad0 = cpu;
        slot.arg0 = arg0;
        slot.arg1 = arg1;
        detail::EventAtomicStoreReleaseU32(&slot.kind, kind);
    }

    u64 CpuTotalRecords(u32 raw_cpu_id) const
    {
        const u32 cpu = EventTraceClampCpuSlot(raw_cpu_id, kEventMaxCpus);
        return detail::EventAtomicLoadAcquireU64(&cpus[cpu].total);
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
            sum += detail::EventAtomicLoadAcquireU64(&cpus[c].total);
        }
        return sum;
    }

    u32 LiveCount() const
    {
        u32 sum = 0u;
        for (u32 c = 0; c < kEventMaxCpus; ++c)
        {
            const u64 t = detail::EventAtomicLoadAcquireU64(&cpus[c].total);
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
            const u64 t = detail::EventAtomicLoadAcquireU64(&cpus[c].total);
            if (t == 0ULL)
            {
                continue;
            }
            live[c] = (t < kEventPerCpuRingCapacity) ? static_cast<u32>(t) : kEventPerCpuRingCapacity;
            oldest[c] = (t < kEventPerCpuRingCapacity) ? 0ULL : (t - kEventPerCpuRingCapacity);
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
                const u32 idx = static_cast<u32>((oldest[c] + pos[c]) % kEventPerCpuRingCapacity);
                ++pos[c];
                const u32 k = detail::EventAtomicLoadAcquireU32(&cpus[c].ring[idx].kind);
                if (k == kEventNone)
                {
                    continue;
                }
                const EventRecord& src = cpus[c].ring[idx];
                head[c].tick = src.tick;
                head[c].kind = k;
                head[c]._pad0 = src._pad0;
                head[c].arg0 = src.arg0;
                head[c].arg1 = src.arg1;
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

/// Total events ever recorded since boot across all CPUs (including overwritten
/// ones).
u64 EventTraceTotalRecords();

/// Number of events currently observable across all per-CPU rings (bounded by
/// `kEventRingCapacity`).
u32 EventTraceLiveCount();

/// Total events ever recorded on a specific CPU slot (clamped `< kEventMaxCpus`).
u64 EventTraceCpuTotalRecords(u32 cpu_id);

/// Number of events currently observable in a specific CPU slot's ring
/// (clamped `< kEventMaxCpus`, bounded by `kEventPerCpuRingCapacity`).
u32 EventTraceCpuLiveCount(u32 cpu_id);

/// Reset every CPU's ring + total counter back to fresh-boot
/// state. Pairs with no-op init for fault-domain registration:
/// `RestartDriverDomain("event-trace")` re-baselines the ring.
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
