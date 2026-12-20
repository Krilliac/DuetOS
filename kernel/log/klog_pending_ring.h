#pragma once

#include "util/types.h"
#include "util/wrap_arith.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <atomic>
#endif

/*
 * Fixed-size MPMC handoff for persistent klog records.
 *
 * A klog producer can run on any CPU, in an interrupt, or while kernel locks
 * make sleeping and filesystem entry illegal.  It therefore performs only a
 * bounded payload copy plus atomic publication.  The periodic process-context
 * persistence task is the normal single consumer, although the sequence-slot
 * protocol is safe for multiple consumers and is exercised that way by the
 * hosted ThreadSanitizer test.
 *
 * This is the bounded queue described by Dmitry Vyukov's per-slot sequence
 * algorithm.  A producer owns a slot only after advancing enqueue_position;
 * its release-store of sequence publishes the copied record.  A consumer's
 * acquire-load observes that payload, and its final release-store makes the
 * slot reusable by the next lap.  Full/empty paths never wait.
 */

namespace duetos::core::klog_pending
{

// Sized for a whole boot with no drain at all: across the 11 x86 CI smoke rows
// the persistence sink receives at most ~813 Info+ records between install and
// the end of the boot self-tests (peak ~241 per second). 256 slots overflowed
// whenever the 1 Hz UI-ticker drain slipped behind the reaper-race self-test
// burst. 1024 slots (~400 KiB BSS) absorb that full boot volume; the drain
// worker is additionally woken at kDrainHighWater (klog_persist_policy.h).
inline constexpr u32 kCapacity = 1024;
inline constexpr u32 kLineBytes = 384;
inline constexpr u32 kClaimAttempts = 8;
static_assert((kCapacity & (kCapacity - 1U)) == 0U, "klog pending capacity must be a power of two");

struct Record
{
    u32 area_bits;
    u32 length;
    char bytes[kLineBytes];
};

struct Slot
{
    u64 sequence;
    Record record;
};

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct Ring
{
    alignas(64) Slot slots[kCapacity];
    alignas(64) u64 enqueue_position;
    alignas(64) u64 dequeue_position;
};
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#endif

namespace detail
{
inline u64 AtomicLoadRelaxed(u64* ptr)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*ptr).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
#endif
}

inline u64 AtomicLoadAcquire(u64* ptr)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*ptr).load(std::memory_order_acquire);
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

inline void AtomicStoreRelease(u64* ptr, u64 val)
{
#if defined(_MSC_VER) && !defined(__clang__)
    std::atomic_ref<u64>(*ptr).store(val, std::memory_order_release);
#else
    __atomic_store_n(ptr, val, __ATOMIC_RELEASE);
#endif
}

inline bool AtomicCasRelaxed(u64* ptr, u64* expected, u64 desired)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*ptr).compare_exchange_strong(*expected, desired, std::memory_order_relaxed,
                                                              std::memory_order_relaxed);
#else
    return __atomic_compare_exchange_n(ptr, expected, desired, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
#endif
}
} // namespace detail

// Queue positions and slot sequences stay within kCapacity of each other. The
// queue is initialized once per boot and cannot approach a 2^63 separation,
// so decode the modular unsigned delta without relying on implementation-
// defined unsigned-to-signed conversion.
inline i64 SequenceDifference(u64 sequence, u64 expected)
{
    constexpr u64 kSignBit = u64{1} << 63U;
    constexpr u64 kSignedMax = kSignBit - 1U;
    const u64 delta = util::WrapSub64(sequence, expected);
    if ((delta & kSignBit) == 0)
    {
        return static_cast<i64>(delta);
    }
    const u64 magnitude = (~delta) + 1U;
    if (magnitude > kSignedMax)
    {
        return -static_cast<i64>(kSignedMax) - 1;
    }
    return -static_cast<i64>(magnitude);
}

/// Initialize before publishing the ring to producers. Not safe to race with
/// Enqueue or Dequeue; the persistence installer calls it before registering
/// the line sink.
inline void Initialize(Ring* ring)
{
    if (ring == nullptr)
    {
        return;
    }
    for (u32 i = 0; i < kCapacity; ++i)
    {
        ring->slots[i].sequence = i;
        ring->slots[i].record.area_bits = 0;
        ring->slots[i].record.length = 0;
    }
    ring->enqueue_position = 0;
    ring->dequeue_position = 0;
}

/// Outcome of TryEnqueue.
enum class EnqueueStatus : u8
{
    Ok,        // record published
    Full,      // every slot holds an unconsumed record
    Contended, // kClaimAttempts claim attempts lost to other producers / a
               // stale position; the ring may have had free slots
    Invalid,   // null ring / line or empty line; nothing attempted
};

/// Try to publish one record. Never waits: returns Full when the queue is
/// full and Contended when the bounded claim loop gave up. Oversized lines are
/// deterministically truncated to the same 384-byte ceiling used by klog's
/// line sink.
inline EnqueueStatus TryEnqueue(Ring* ring, u32 area_bits, const char* line, u32 line_length)
{
    if (ring == nullptr || line == nullptr || line_length == 0)
    {
        return EnqueueStatus::Invalid;
    }

    u64 position = detail::AtomicLoadRelaxed(&ring->enqueue_position);
    Slot* slot = nullptr;
    bool claimed = false;
    for (u32 attempt = 0; attempt < kClaimAttempts; ++attempt)
    {
        slot = &ring->slots[position & (kCapacity - 1U)];
        const u64 sequence = detail::AtomicLoadAcquire(&slot->sequence);
        const i64 difference = SequenceDifference(sequence, position);
        if (difference == 0)
        {
            u64 expected = position;
            if (detail::AtomicCasRelaxed(&ring->enqueue_position, &expected, position + 1U))
            {
                claimed = true;
                break;
            }
            position = expected;
            continue;
        }
        if (difference < 0)
        {
            return EnqueueStatus::Full;
        }
        position = detail::AtomicLoadRelaxed(&ring->enqueue_position);
    }

    if (!claimed)
    {
        return EnqueueStatus::Contended;
    }

    const u32 copy_length = line_length < kLineBytes ? line_length : kLineBytes;
    slot->record.area_bits = area_bits;
    slot->record.length = copy_length;
    for (u32 i = 0; i < copy_length; ++i)
    {
        slot->record.bytes[i] = line[i];
    }
    detail::AtomicStoreRelease(&slot->sequence, position + 1U);
    return EnqueueStatus::Ok;
}

/// TryEnqueue, true iff the record was published (full, contended or invalid:
/// false).
inline bool Enqueue(Ring* ring, u32 area_bits, const char* line, u32 line_length)
{
    return TryEnqueue(ring, area_bits, line, line_length) == EnqueueStatus::Ok;
}

/// Try to consume one record. The payload is copied out before the slot is
/// released, so a slow filesystem consumer never pins ring capacity.
inline bool Dequeue(Ring* ring, Record* record_out)
{
    if (ring == nullptr || record_out == nullptr)
    {
        return false;
    }

    u64 position = detail::AtomicLoadRelaxed(&ring->dequeue_position);
    Slot* slot = nullptr;
    bool claimed = false;
    for (u32 attempt = 0; attempt < kClaimAttempts; ++attempt)
    {
        slot = &ring->slots[position & (kCapacity - 1U)];
        const u64 sequence = detail::AtomicLoadAcquire(&slot->sequence);
        const i64 difference = SequenceDifference(sequence, position + 1U);
        if (difference == 0)
        {
            u64 expected = position;
            if (detail::AtomicCasRelaxed(&ring->dequeue_position, &expected, position + 1U))
            {
                claimed = true;
                break;
            }
            position = expected;
            continue;
        }
        if (difference < 0)
        {
            return false;
        }
        position = detail::AtomicLoadRelaxed(&ring->dequeue_position);
    }

    if (!claimed)
    {
        return false;
    }

    record_out->area_bits = slot->record.area_bits;
    record_out->length = slot->record.length;
    for (u32 i = 0; i < slot->record.length; ++i)
    {
        record_out->bytes[i] = slot->record.bytes[i];
    }
    detail::AtomicStoreRelease(&slot->sequence, position + kCapacity);
    return true;
}

} // namespace duetos::core::klog_pending
