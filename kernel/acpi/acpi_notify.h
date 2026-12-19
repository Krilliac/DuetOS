#pragma once

#include "util/compiler.h"
#include "util/types.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <atomic>
#endif

/*
 * DuetOS -- ACPI device Notify() queue.
 *
 * The AML interpreter executes `Notify(Object, Value)` (opcode 0x86) while
 * evaluating firmware methods -- GPE `_Lxx`/`_Exx`, EC `_Qxx`, but also
 * methods the backlight / battery / thermal drivers evaluate while holding
 * their own I/O locks. Dispatching a Notify synchronously from inside the
 * interpreter would re-enter those drivers (e.g. `_BCM` -> Notify(LCD, 0x86)
 * -> BacklightAcpiNotify -> backlight I/O mutex already held), so the op only
 * enqueues `(canonical device path, value)` here and a process-context
 * consumer (`AcpiNotifyDrain`, run by the `env-monitor` task after every GPE
 * dispatch and on every poll period) delivers it.
 *
 * QUEUE:
 *   Bounded MPMC ring (Dmitry Vyukov's per-slot sequence algorithm, the same
 *   protocol as `log/klog_pending_ring.h`). Producers never wait: a full ring
 *   drops the event and bumps `dropped`. Enqueue is a bounded CAS loop plus a
 *   64-byte copy -- no locks, no allocation -- so it is safe from IRQ
 *   context, any CPU, and with any kernel lock held. The zero-initialised
 *   ring is valid: each slot stores `sequence - slot_index` (`seq_bias`), so
 *   a `constinit` all-zero ring has sequence[i] == i, exactly Vyukov's
 *   initial state, and no init call can be forgotten.
 *
 * OWNERSHIP / THREADING:
 *   `g_acpi_notify_ring` is a single global (C++17 inline variable so the
 *   header-only enqueue path links into hosted aml_eval tests without
 *   kernel-only TUs). Events are copied by value in and out; nothing points
 *   into the ring after a call returns.
 *
 * Reference: ACPI 6.5 §19.6.95 (Notify), §5.6.6 (device object
 * notifications; 0x80-0xBF are device-specific, e.g. ACPI video 0x80-0x89
 * per Appendix B.6).
 */

namespace duetos::acpi
{

inline constexpr u32 kAcpiNotifyQueueCapacity = 32u; // power of two
inline constexpr u32 kAcpiNotifyPathCap = 64u;       // == AmlNamespaceEntry::path
inline constexpr u32 kAcpiNotifyClaimAttempts = 8u;
static_assert((kAcpiNotifyQueueCapacity & (kAcpiNotifyQueueCapacity - 1u)) == 0u,
              "ACPI notify queue capacity must be a power of two");

// ACPI video Notify codes (Appendix B.6): 0x80 cycle output, 0x81 output
// change, 0x82 cycle display, 0x83 next display, 0x84 previous display,
// 0x85..0x89 brightness. All of them are delivered to the backlight consumer
// (which ignores the non-brightness ones itself).
inline constexpr u32 kAcpiNotifyVideoFirst = 0x80u;
inline constexpr u32 kAcpiNotifyVideoLast = 0x89u;

constexpr bool AcpiNotifyIsVideoRange(u32 value)
{
    return value >= kAcpiNotifyVideoFirst && value <= kAcpiNotifyVideoLast;
}

struct AcpiNotifyEvent
{
    char path[kAcpiNotifyPathCap]; // canonical "\_SB.PCI0.GFX0.DD1F", NUL-terminated
    u32 value;
};

struct AcpiNotifySlot
{
    u64 seq_bias; // published sequence == slot index + seq_bias (zero-init valid)
    AcpiNotifyEvent ev;
};

struct AcpiNotifyRing
{
    AcpiNotifySlot slots[kAcpiNotifyQueueCapacity];
    u64 enqueue_pos;
    u64 dequeue_pos;
    u64 enqueued; // statistics, relaxed
    u64 dropped;  // ring full / claim contention / invalid input
};

namespace notify_detail
{
inline u64 LoadRelaxed(u64* p)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*p).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(p, __ATOMIC_RELAXED);
#endif
}

inline u64 LoadAcquire(u64* p)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*p).load(std::memory_order_acquire);
#else
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

inline void StoreRelease(u64* p, u64 v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    std::atomic_ref<u64>(*p).store(v, std::memory_order_release);
#else
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
#endif
}

inline bool CasRelaxed(u64* p, u64* expected, u64 desired)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*p).compare_exchange_strong(*expected, desired, std::memory_order_relaxed,
                                                            std::memory_order_relaxed);
#else
    return __atomic_compare_exchange_n(p, expected, desired, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
#endif
}

inline void AddRelaxed(u64* p, u64 v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    (void)std::atomic_ref<u64>(*p).fetch_add(v, std::memory_order_relaxed);
#else
    (void)__atomic_fetch_add(p, v, __ATOMIC_RELAXED);
#endif
}

// Positions and sequences never drift more than the capacity apart; decode
// the modular delta without implementation-defined unsigned->signed casts.
DUETOS_NO_SANITIZE_WRAP constexpr i64 SeqDiff(u64 sequence, u64 expected)
{
    const u64 delta = sequence - expected;
    if ((delta >> 63) == 0u)
        return static_cast<i64>(delta);
    const u64 magnitude = (~delta) + 1u;
    return (magnitude >> 63) != 0u ? (-static_cast<i64>((u64{1} << 63) - 1u) - 1) : -static_cast<i64>(magnitude);
}
} // namespace notify_detail

/// Producer: publish one (path, value) event. Returns false (and counts a
/// drop) when the ring is full, the claim loop loses `kAcpiNotifyClaimAttempts`
/// races, or `path` is null/empty. Paths longer than 63 chars are truncated.
/// IRQ-safe, lock-free, never waits.
inline bool AcpiNotifyRingPush(AcpiNotifyRing* ring, const char* path, u32 value)
{
    if (ring == nullptr)
        return false;
    if (path == nullptr || path[0] == '\0')
    {
        notify_detail::AddRelaxed(&ring->dropped, 1u);
        return false;
    }
    u64 pos = notify_detail::LoadRelaxed(&ring->enqueue_pos);
    AcpiNotifySlot* slot = nullptr;
    bool claimed = false;
    for (u32 attempt = 0; attempt < kAcpiNotifyClaimAttempts; ++attempt)
    {
        const u32 idx = static_cast<u32>(pos & (kAcpiNotifyQueueCapacity - 1u));
        slot = &ring->slots[idx];
        const u64 seq = notify_detail::LoadAcquire(&slot->seq_bias) + idx;
        const i64 diff = notify_detail::SeqDiff(seq, pos);
        if (diff == 0)
        {
            u64 expected = pos;
            if (notify_detail::CasRelaxed(&ring->enqueue_pos, &expected, pos + 1u))
            {
                claimed = true;
                break;
            }
            pos = expected;
            continue;
        }
        if (diff < 0)
            break; // full: the consumer has not freed this lap's slot yet
        pos = notify_detail::LoadRelaxed(&ring->enqueue_pos);
    }
    if (!claimed)
    {
        notify_detail::AddRelaxed(&ring->dropped, 1u);
        return false;
    }
    u32 n = 0;
    while (path[n] != '\0' && n + 1u < kAcpiNotifyPathCap)
    {
        slot->ev.path[n] = path[n];
        ++n;
    }
    slot->ev.path[n] = '\0';
    slot->ev.value = value;
    const u32 idx = static_cast<u32>(pos & (kAcpiNotifyQueueCapacity - 1u));
    notify_detail::StoreRelease(&slot->seq_bias, (pos + 1u) - idx);
    notify_detail::AddRelaxed(&ring->enqueued, 1u);
    return true;
}

/// Consumer: pop the oldest published event into `*out`. Returns false when
/// the ring is empty (or the head slot is still being written by a producer;
/// the event becomes visible on the next call). Multi-consumer safe.
inline bool AcpiNotifyRingPop(AcpiNotifyRing* ring, AcpiNotifyEvent* out)
{
    if (ring == nullptr || out == nullptr)
        return false;
    u64 pos = notify_detail::LoadRelaxed(&ring->dequeue_pos);
    for (u32 attempt = 0; attempt < kAcpiNotifyClaimAttempts; ++attempt)
    {
        const u32 idx = static_cast<u32>(pos & (kAcpiNotifyQueueCapacity - 1u));
        AcpiNotifySlot* slot = &ring->slots[idx];
        const u64 seq = notify_detail::LoadAcquire(&slot->seq_bias) + idx;
        const i64 diff = notify_detail::SeqDiff(seq, pos + 1u);
        if (diff == 0)
        {
            u64 expected = pos;
            if (notify_detail::CasRelaxed(&ring->dequeue_pos, &expected, pos + 1u))
            {
                *out = slot->ev;
                notify_detail::StoreRelease(&slot->seq_bias, (pos + kAcpiNotifyQueueCapacity) - idx);
                return true;
            }
            pos = expected;
            continue;
        }
        if (diff < 0)
            return false; // empty (or producer mid-publish)
        pos = notify_detail::LoadRelaxed(&ring->dequeue_pos);
    }
    return false;
}

/// Pop up to `max_events` events and hand each to `fn` (by const ref; the
/// event is a stack copy, already released from the ring). Returns the number
/// delivered. `fn` may enqueue new events; they are picked up by this loop
/// only while `max_events` lasts, which bounds a Notify storm.
using AcpiNotifyEventFn = void (*)(const AcpiNotifyEvent& ev, void* ctx);
inline u32 AcpiNotifyRingDrain(AcpiNotifyRing* ring, u32 max_events, AcpiNotifyEventFn fn, void* ctx)
{
    u32 delivered = 0;
    AcpiNotifyEvent ev{};
    while (delivered < max_events && AcpiNotifyRingPop(ring, &ev))
    {
        if (fn != nullptr)
            fn(ev, ctx);
        ++delivered;
    }
    return delivered;
}

// The single system queue the AML interpreter feeds.
inline constinit AcpiNotifyRing g_acpi_notify_ring{};

/// AML Notify sink: enqueue into the system queue. IRQ-safe.
inline bool AcpiNotifyEnqueue(const char* path, u32 value)
{
    return AcpiNotifyRingPush(&g_acpi_notify_ring, path, value);
}

/// Process-context consumer handler. Return value is informational
/// (true = consumed); every registered handler sees every event.
using AcpiNotifyHandler = bool (*)(const char* path, u32 value, void* ctx);
inline constexpr u32 kAcpiNotifyMaxHandlers = 8u;

struct AcpiNotifyStats
{
    u64 enqueued;
    u64 dropped;
    u64 dispatched;
    u64 backlight_consumed;
};

#if !defined(DUETOS_HOST_TEST)
/// Register a consumer (idempotent per fn+ctx). False when the table is full
/// or `fn` is null. Any context; handlers run in process context only.
bool AcpiNotifyAddHandler(AcpiNotifyHandler fn, void* ctx);
/// Process context only; may sleep. On return (fn, ctx) is not running and
/// will never be called again, so `ctx` may be freed: waits for an
/// in-flight AcpiNotifyDrain unless called from inside a handler. Never call
/// it while holding a lock a handler may take (backlight I/O mutex, AML).
void AcpiNotifyRemoveHandler(AcpiNotifyHandler fn, void* ctx);

/// Process context only (handlers may take mutexes and evaluate AML): pop
/// up to `max_events` events; values 0x80..0x89 go to
/// `drivers::power::BacklightAcpiNotify`, then every registered handler is
/// called. Returns the number of events dispatched.
u32 AcpiNotifyDrain(u32 max_events = kAcpiNotifyQueueCapacity * 2u);

AcpiNotifyStats AcpiNotifyStatsRead();
#endif

} // namespace duetos::acpi
