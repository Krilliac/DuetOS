#pragma once

#include "log/klog_pending_ring.h"
#include "util/compiler.h"
#include "util/types.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <atomic>
#endif

/*
 * Producer-side policy for the klog persistence queue.
 *
 * `klog_pending::Ring` is the raw bounded handoff. This header owns what a
 * producer does around it, so the same freestanding code runs in the kernel
 * line sink and in the hosted flood/TSan tests:
 *
 *   1. Coalesce consecutive identical lines (same area + same payload) into
 *      one record followed by a "previous line repeated N more times" record,
 *      the classic syslog behaviour. Bursts such as 32 back-to-back
 *      "SchedExitTerminal" lines cost one queue slot instead of 32.
 *   2. Count genuine loss, by cause. An enqueue that found the ring full adds
 *      one to `dropped_lines`; one that gave up after kClaimAttempts lost
 *      claims (producer contention; the ring may have had room) adds one to
 *      `contended_lines`. A failed repeat-summary enqueue adds the repeat count
 *      it represented to the matching counter. Coalesced lines are accounted
 *      for, never counted as loss. The consumer reports the two causes with
 *      different serial signatures ("pending queue full" / "pending queue
 *      contention"); both are loss and both are fatal in the boot gates.
 *   3. Ring a doorbell once queue depth reaches kDrainHighWater (or on any
 *      drop). The doorbell is a single atomic store: producers can run in an
 *      IRQ, on any CPU, or with the scheduler lock held (the scheduler itself
 *      logs under g_sched_lock), so they must not call into the scheduler or
 *      FAT32. A timer callback watches the doorbell on a short tick cadence
 *      and wakes a process-context drain worker, which performs the drain.
 *
 * COALESCING STATE (`ProducerState::coalesce`, one u64, lock-free):
 *   bit 63      valid (0 only before the first line of a boot)
 *   bits 62..20 43-bit FNV-1a hash of (area index, payload length, payload)
 *   bits 19..15 area slot index of the line that owns the run (0..31)
 *   bits 14..0  repeats counted since that line was enqueued
 *   A duplicate CASes count+1 and returns without touching the ring. A new
 *   line CASes the whole word to its own identity with count 0; the winner
 *   owns the previous run's count and enqueues its summary before its own
 *   line, so every submitted line is either enqueued verbatim, folded into
 *   exactly one reported count, or counted in `dropped_lines` /
 *   `contended_lines` (conservation;
 *   the hosted test proves it under concurrency). The CAS loop is bounded by
 *   kClaimAttempts; when exhausted the line is enqueued verbatim without
 *   coalescing, so contention on the coalescing word never loses a line.
 *
 *   Ordering: across CPUs "consecutive" means consecutive in the order the
 *   coalescing word was updated. A summary can land after a line another CPU
 *   enqueued concurrently. A summary can also land BEFORE the line it counts:
 *   a run's owner publishes its line after winning the coalescing CAS, so if
 *   duplicates arrive and a different line (another CPU, an IRQ on the
 *   owner's CPU, or the consumer's FlushRepeatSummary) closes the run inside
 *   that window, the closer enqueues the run's summary ahead of the owner's
 *   line. The counts stay exact (conservation holds); only the position of
 *   the summary in the on-disk copy is affected. Making the order strict
 *   would need the owner to hold the word across its enqueue (other
 *   producers then could not close the run and would have to publish
 *   unrelated lines inside it), so it is left as is. The serial log keeps
 *   exact ordering and timestamps.
 *   Hash collision: two different lines with equal 43-bit hash, area and
 *   length submitted back to back fold together (probability ~2^-43 per
 *   adjacent pair). Only the on-disk copy is affected; serial is untouched.
 *
 * THREADING: every function here is lock-free, allocation-free and safe in
 * IRQ context except FlushRepeatSummary/TakeDrainRequest/TakeNewDrops, which
 * are consumer calls (also lock-free; the kernel invokes them only under the
 * persistence single-consumer gate). `ProducerState` is zero-initialisable
 * (`constinit ProducerState x{}` is the valid empty state).
 */

namespace duetos::core::klog_pending
{

// Wake the drain worker once a quarter of the ring is occupied. With the
// 1024-slot ring this leaves 768 records of headroom for the worker's poll
// latency, which is far more than the measured peak burst rate (~241 lines
// per second) can produce in any plausible scheduling delay.
inline constexpr u32 kDrainHighWater = kCapacity / 4U;
inline constexpr u64 kRepeatCountMax = (u64{1} << 15U) - 1U;
static_assert(kDrainHighWater > 0U && kDrainHighWater < kCapacity, "high-water mark must be inside the ring");

struct ProducerState
{
    u64 coalesce;        // packed coalescing word, see header comment
    u64 dropped_lines;   // monotonic count of lines lost to a full ring
    u64 contended_lines; // monotonic count of lines lost to claim contention
    u32 drain_doorbell;  // 1 = a producer asked the worker to drain
};

enum class SubmitResult : u8
{
    Enqueued,  // record published to the ring
    Coalesced, // counted as a repeat of the previous line (not lost)
    Dropped,   // lost; counted in dropped_lines (full) or contended_lines
    Rejected,  // invalid arguments; nothing counted
};

namespace policy_detail
{
inline constexpr u64 kValidBit = u64{1} << 63U;
inline constexpr u32 kHashShift = 20U;
inline constexpr u64 kHashMask = ((u64{1} << 43U) - 1U) << kHashShift;
inline constexpr u32 kAreaShift = 15U;
inline constexpr u64 kAreaMask = u64{0x1F} << kAreaShift;
inline constexpr u64 kCountMask = kRepeatCountMax;
inline constexpr u64 kIdentityMask = kValidBit | kHashMask | kAreaMask;

inline u64 LoadRelaxed(u64* ptr)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*ptr).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
#endif
}

inline u64 LoadAcquire(u64* ptr)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*ptr).load(std::memory_order_acquire);
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

inline bool CasAcqRel(u64* ptr, u64* expected, u64 desired)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u64>(*ptr).compare_exchange_strong(*expected, desired, std::memory_order_acq_rel,
                                                              std::memory_order_relaxed);
#else
    return __atomic_compare_exchange_n(ptr, expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
#endif
}

inline void FetchAddRelaxed(u64* ptr, u64 delta)
{
#if defined(_MSC_VER) && !defined(__clang__)
    std::atomic_ref<u64>(*ptr).fetch_add(delta, std::memory_order_relaxed);
#else
    __atomic_fetch_add(ptr, delta, __ATOMIC_RELAXED);
#endif
}

inline u32 LoadU32Relaxed(u32* ptr)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u32>(*ptr).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
#endif
}

inline void StoreU32Release(u32* ptr, u32 val)
{
#if defined(_MSC_VER) && !defined(__clang__)
    std::atomic_ref<u32>(*ptr).store(val, std::memory_order_release);
#else
    __atomic_store_n(ptr, val, __ATOMIC_RELEASE);
#endif
}

inline u32 ExchangeU32AcqRel(u32* ptr, u32 val)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return std::atomic_ref<u32>(*ptr).exchange(val, std::memory_order_acq_rel);
#else
    return __atomic_exchange_n(ptr, val, __ATOMIC_ACQ_REL);
#endif
}

// Writes `value` in decimal; returns the number of characters written
// (at most 20, never more than `cap`).
inline u32 AppendDecimal(char* out, u32 cap, u64 value)
{
    char digits[20];
    u32 n = 0;
    do
    {
        digits[n++] = static_cast<char>('0' + (value % 10U));
        value /= 10U;
    } while (value != 0 && n < sizeof(digits));
    u32 written = 0;
    while (n > 0 && written < cap)
    {
        out[written++] = digits[--n];
    }
    return written;
}

inline u32 AppendText(char* out, u32 cap, u32 used, const char* text)
{
    while (*text != '\0' && used < cap)
    {
        out[used++] = *text++;
    }
    return used;
}
} // namespace policy_detail

/// Slot index (0..31) used for routing: the bit position of a single-bit area,
/// 0 (General) for zero or multi-bit masks. Mirrors the routing fallback of
/// the persistence consumer.
inline u32 AreaIndex(u32 area_bits)
{
    if (area_bits == 0U || (area_bits & (area_bits - 1U)) != 0U)
    {
        return 0U;
    }
    u32 index = 0;
    while ((area_bits & 1U) == 0U)
    {
        area_bits >>= 1U;
        ++index;
    }
    return index;
}

/// Coalescing identity for one line: valid bit, 43-bit hash, area index; the
/// count field is zero. Hashes the same (truncated) bytes the ring persists.
DUETOS_NO_SANITIZE_WRAP inline u64 CoalesceIdentity(u32 area_index, const char* line, u32 line_length)
{
    using namespace policy_detail;
    const u32 length = line_length < kLineBytes ? line_length : kLineBytes;
    u64 hash = 0xCBF29CE484222325ULL;
    constexpr u64 kPrime = 0x100000001B3ULL;
    hash = (hash ^ static_cast<u64>(area_index & 0x1FU)) * kPrime;
    hash = (hash ^ static_cast<u64>(length)) * kPrime;
    for (u32 i = 0; i < length; ++i)
    {
        hash = (hash ^ static_cast<u64>(static_cast<unsigned char>(line[i]))) * kPrime;
    }
    // Fold the top bits in so the 43 kept bits depend on the whole hash.
    hash ^= hash >> 43U;
    return kValidBit | ((hash << kHashShift) & kHashMask) | (static_cast<u64>(area_index & 0x1FU) << kAreaShift);
}

/// Current ring occupancy. Loads dequeue first so the difference cannot go
/// negative; the result may be stale by the time the caller acts on it.
inline u64 Depth(Ring* ring)
{
    const u64 dequeued = detail::AtomicLoadRelaxed(&ring->dequeue_position);
    const u64 enqueued = detail::AtomicLoadRelaxed(&ring->enqueue_position);
    return enqueued >= dequeued ? enqueued - dequeued : 0U;
}

/// Ask the drain worker to run. Idempotent; one atomic load + at most one
/// release store. IRQ-safe.
inline void RequestDrain(ProducerState* state)
{
    if (policy_detail::LoadU32Relaxed(&state->drain_doorbell) == 0U)
    {
        policy_detail::StoreU32Release(&state->drain_doorbell, 1U);
    }
}

/// Any context: is a drain request pending? Consumes nothing.
inline bool DrainRequested(ProducerState* state)
{
    return policy_detail::LoadU32Relaxed(&state->drain_doorbell) != 0U;
}

/// Consumer: consume a pending drain request. True iff one was pending.
inline bool TakeDrainRequest(ProducerState* state)
{
    return policy_detail::ExchangeU32AcqRel(&state->drain_doorbell, 0U) != 0U;
}

/// Format "[klog-persist] previous line repeated N more time(s)\n". Returns the
/// length (bounded by `cap`, which must be >= 64 for an untruncated record).
inline u32 FormatRepeatSummary(char* out, u32 cap, u64 repeats)
{
    using namespace policy_detail;
    u32 used = AppendText(out, cap, 0, "[klog-persist] previous line repeated ");
    used += AppendDecimal(out + used, cap - used, repeats);
    used = AppendText(out, cap, used, repeats == 1U ? " more time\n" : " more times\n");
    return used;
}

/// Account `lines` lost to a failed enqueue with status `status` (Full or
/// Contended) and ring the doorbell.
inline void CountLoss(ProducerState* state, EnqueueStatus status, u64 lines)
{
    policy_detail::FetchAddRelaxed(status == EnqueueStatus::Contended ? &state->contended_lines : &state->dropped_lines,
                                   lines);
    RequestDrain(state);
}

/// Enqueue one record, account a drop on failure and ring the doorbell at the
/// high-water mark. Never blocks.
inline SubmitResult EnqueueCounted(Ring* ring, ProducerState* state, u32 area_bits, const char* line, u32 line_length)
{
    const EnqueueStatus status = TryEnqueue(ring, area_bits, line, line_length);
    if (status != EnqueueStatus::Ok)
    {
        CountLoss(state, status, 1U);
        return SubmitResult::Dropped;
    }
    if (Depth(ring) >= kDrainHighWater)
    {
        RequestDrain(state);
    }
    return SubmitResult::Enqueued;
}

/// Publish the repeat summary for a finished run that belonged to area slot
/// `area_index`. If it cannot be enqueued the `repeats` lines it stood for are
/// lost and are added to the counter of the failure's cause.
inline void EmitRepeatSummary(Ring* ring, ProducerState* state, u32 area_index, u64 repeats)
{
    char text[64];
    const u32 length = FormatRepeatSummary(text, sizeof(text), repeats);
    const EnqueueStatus status = TryEnqueue(ring, u32{1} << (area_index & 0x1FU), text, length);
    if (status != EnqueueStatus::Ok)
    {
        CountLoss(state, status, repeats);
        return;
    }
    if (Depth(ring) >= kDrainHighWater)
    {
        RequestDrain(state);
    }
}

/// Producer entry point. Bounded work: one hash over <= kLineBytes bytes, at
/// most kClaimAttempts CAS attempts on the coalescing word, at most two ring
/// enqueues. No locks, allocation, scheduler or filesystem calls.
inline SubmitResult Submit(Ring* ring, ProducerState* state, u32 area_bits, const char* line, u32 line_length)
{
    using namespace policy_detail;
    if (ring == nullptr || state == nullptr || line == nullptr || line_length == 0)
    {
        return SubmitResult::Rejected;
    }
    const u32 area_index = AreaIndex(area_bits);
    const u64 identity = CoalesceIdentity(area_index, line, line_length);
    u64 observed = LoadRelaxed(&state->coalesce);
    for (u32 attempt = 0; attempt < kClaimAttempts; ++attempt)
    {
        if ((observed & kIdentityMask) == identity && (observed & kCountMask) < kRepeatCountMax)
        {
            if (CasAcqRel(&state->coalesce, &observed, observed + 1U))
            {
                return SubmitResult::Coalesced;
            }
            continue;
        }
        if (CasAcqRel(&state->coalesce, &observed, identity))
        {
            const u64 previous_repeats = observed & kCountMask;
            if (previous_repeats != 0U)
            {
                EmitRepeatSummary(ring, state, static_cast<u32>((observed & kAreaMask) >> kAreaShift),
                                  previous_repeats);
            }
            return EnqueueCounted(ring, state, area_bits, line, line_length);
        }
    }
    // Coalescing word too contended: publish verbatim, leaving the word alone.
    return EnqueueCounted(ring, state, area_bits, line, line_length);
}

/// Consumer: report a run that is still open (no different line has arrived
/// since) so the drained log is complete up to now. Returns true iff a summary
/// was emitted (or its loss accounted). Later duplicates of the same line keep
/// counting from zero.
inline bool FlushRepeatSummary(Ring* ring, ProducerState* state)
{
    using namespace policy_detail;
    if (ring == nullptr || state == nullptr)
    {
        return false;
    }
    u64 observed = LoadAcquire(&state->coalesce);
    for (u32 attempt = 0; attempt < kClaimAttempts; ++attempt)
    {
        const u64 repeats = observed & kCountMask;
        if (repeats == 0U)
        {
            return false;
        }
        if (CasAcqRel(&state->coalesce, &observed, observed & ~kCountMask))
        {
            EmitRepeatSummary(ring, state, static_cast<u32>((observed & kAreaMask) >> kAreaShift), repeats);
            return true;
        }
    }
    return false;
}

namespace policy_detail
{
inline u64 TakeNew(u64* counter, u64* reported)
{
    const u64 total = LoadAcquire(counter);
    if (total == *reported)
    {
        return 0U;
    }
    const u64 delta = total - *reported;
    *reported = total;
    return delta;
}
} // namespace policy_detail

/// Consumer: lines lost to a FULL ring since the last call (`*reported` is
/// consumer-owned). Zero means nothing was lost that way; callers must emit
/// the "pending queue full" signature only for a non-zero result.
inline u64 TakeNewDrops(ProducerState* state, u64* reported)
{
    return policy_detail::TakeNew(&state->dropped_lines, reported);
}

/// Consumer: lines lost to claim contention since the last call (the ring
/// was not necessarily full). Reported as "pending queue contention".
inline u64 TakeNewContentionDrops(ProducerState* state, u64* reported)
{
    return policy_detail::TakeNew(&state->contended_lines, reported);
}

} // namespace duetos::core::klog_pending
