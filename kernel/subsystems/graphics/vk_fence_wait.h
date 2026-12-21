#pragma once

#include "util/types.h"

/*
 * DuetOS -- Vulkan ICD fence-wait core (freestanding, host-testable).
 *
 * VkWaitForFences polls fence state under g_vk_lock, drops the lock, and
 * yields until the wait condition holds or the timeout elapses. The poll,
 * clock and yield are injected so tests/host/test_vk_fence_wait.cpp can
 * drive the loop with a fake clock and a fake signalling thread.
 *
 * SYS_VK_CALL VkOp_WaitForFences ABI (mirrored in
 * userland/libs/vulkan_1/vulkan_1.c; tools/test/test-vk-wait-fences-abi.py
 * pins both copies):
 *   rdx = device, r10 = count[31:0] | kVkWaitAnyFlag (bit 32; the other
 *   upper bits are reserved and must be 0), r8 = user VkFence array,
 *   r9 = timeout in ns.
 *   Returns 1 Success, 2 Timeout, 0 error, or a non-negative value whose
 *   low 2 bits equal 3 (kVkWaitRetSliceExpired): re-issue with
 *   spent = raw >> 2 deducted from a finite timeout (never deducts from
 *   UINT64_MAX; raw == 3 is a zero-charge retry for infinite waits across
 *   clock stalls). One syscall never blocks longer than one slice or
 *   kVkFenceWaitIterCap yields, so an infinite wait keeps returning to
 *   ring 3 and stays killable.
 *
 * Context: pure functions, no state, no locks. Thread-safe by construction.
 */

namespace duetos::subsystems::graphics
{

inline constexpr u64 kVkFenceWaitInfinite = ~0ull;
// Backstop when no clock source is selected yet: a finite wait ends after
// this many poll passes instead of spinning forever on a clock stuck at 0.
inline constexpr u32 kVkFenceWaitIterCap = 1u << 20;
inline constexpr u64 kVkFenceWaitSliceNs = 10ull * 1000ull * 1000ull;
inline constexpr u32 kVkWaitMaxFences = 16;

inline constexpr u64 kVkWaitAnyFlag = 1ull << 32;
inline constexpr u64 kVkWaitReservedMask = ~((1ull << 33) - 1ull);
inline constexpr u64 kVkWaitRetError = 0;
inline constexpr u64 kVkWaitRetSuccess = 1;
inline constexpr u64 kVkWaitRetTimeout = 2;
inline constexpr u64 kVkWaitRetSliceExpired = 3;
inline constexpr u64 kVkWaitRetCodeMask = 0x3ull;
inline constexpr u32 kVkWaitRetElapsedShift = 2u;
// Keep bit 63 clear so negative syscall failures (-1 / -ENOSYS) never alias
// a packed SliceExpired code whose low 2 bits happen to be 3.
inline constexpr u64 kVkWaitMaxEncodedElapsedNs = (1ull << 60) - 1ull;

enum class FencePoll : u8
{
    Invalid,  // a handle was bad or not owned by the caller
    NotReady, // wait condition not met yet
    Ready,    // wait condition met
};

enum class FenceWaitOutcome : u8
{
    Satisfied,
    TimedOut,
    Invalid,
};

/// any/all aggregation of one poll pass. `count == 0` is vacuously ready.
constexpr FencePoll VkFencePollAggregate(u32 count, u32 signalled, bool wait_all)
{
    if (count == 0)
        return FencePoll::Ready;
    const bool ready = wait_all ? (signalled == count) : (signalled != 0);
    return ready ? FencePoll::Ready : FencePoll::NotReady;
}

/// Kernel-side budget for one syscall: never more than one slice.
constexpr u64 VkFenceWaitSliceBudget(u64 timeout_ns)
{
    return (timeout_ns < kVkFenceWaitSliceNs) ? timeout_ns : kVkFenceWaitSliceNs;
}

/// Poll-then-yield wait. `poll()` must not hold any lock across its return;
/// `yield()` is only called with no lock held. For any finite `timeout_ns`,
/// forward clock deltas accumulate into `elapsed_ns` (resilient to clocks
/// that start at 0, freeze, regress, disappear, or recover mid-wait), AND
/// `kVkFenceWaitIterCap` unconditionally bounds the pass count independent
/// of clock progress. `elapsed_ns_out` (when non-null) receives the forward
/// nanoseconds measured across the loop.
template <typename PollFn, typename NowFn, typename YieldFn>
FenceWaitOutcome VkFenceWaitLoop(u64 timeout_ns, PollFn poll, NowFn now_ns, YieldFn yield,
                                 u64* elapsed_ns_out = nullptr)
{
    u64 prev_ns = now_ns();
    u64 elapsed_ns = 0;
    auto finish = [&](FenceWaitOutcome o)
    {
        if (elapsed_ns_out != nullptr)
            *elapsed_ns_out = elapsed_ns;
        return o;
    };
    for (u32 iter = 0;; ++iter)
    {
        const FencePoll p = poll();
        if (p == FencePoll::Invalid)
            return finish(FenceWaitOutcome::Invalid);
        if (p == FencePoll::Ready)
            return finish(FenceWaitOutcome::Satisfied);
        if (timeout_ns == 0)
            return finish(FenceWaitOutcome::TimedOut);
        if (timeout_ns != kVkFenceWaitInfinite)
        {
            const u64 now = now_ns();
            if (now != 0)
            {
                if (prev_ns != 0 && now > prev_ns)
                {
                    const u64 delta = now - prev_ns;
                    elapsed_ns = (delta > ~0ull - elapsed_ns) ? ~0ull : (elapsed_ns + delta);
                }
                prev_ns = now;
            }
            else
            {
                prev_ns = 0;
            }
            if (elapsed_ns >= timeout_ns || iter >= kVkFenceWaitIterCap)
                return finish(FenceWaitOutcome::TimedOut);
        }
        yield();
    }
}

struct VkWaitArgs
{
    u32 count;
    bool wait_all;
    bool valid;
};

/// Decode SYS_VK_CALL WaitForFences r10. Reserved bits, count 0 and
/// count > max_count are invalid.
constexpr VkWaitArgs VkDecodeWaitArgs(u64 r10, u32 max_count)
{
    if ((r10 & kVkWaitReservedMask) != 0)
        return VkWaitArgs{0u, true, false};
    const u32 count = static_cast<u32>(r10 & 0xFFFFFFFFull);
    if (count == 0 || count > max_count)
        return VkWaitArgs{count, true, false};
    return VkWaitArgs{count, (r10 & kVkWaitAnyFlag) == 0, true};
}

/// Pack actual elapsed nanoseconds into a SliceExpired syscall return code.
constexpr u64 VkEncodeSliceExpired(u64 elapsed_ns)
{
    const u64 clamped = (elapsed_ns > kVkWaitMaxEncodedElapsedNs) ? kVkWaitMaxEncodedElapsedNs : elapsed_ns;
    return (clamped << kVkWaitRetElapsedShift) | kVkWaitRetSliceExpired;
}

constexpr bool VkWaitRetIsSliceExpired(u64 raw)
{
    return (raw & (1ull << 63)) == 0 && (raw & kVkWaitRetCodeMask) == kVkWaitRetSliceExpired;
}

constexpr u64 VkWaitRetSliceElapsedNs(u64 raw)
{
    return raw >> kVkWaitRetElapsedShift;
}

/// Map one sliced kernel wait to the syscall return code. `elapsed_ns` is
/// the actual measured forward wait (0 when the clock is dead/frozen).
/// - Infinite waits NEVER return Timeout: even when the clock is absent
///   they return kVkWaitRetSliceExpired (zero-charge retry) so ring 3
///   stays killable without falsely turning UINT64_MAX into VK_TIMEOUT.
/// - Finite waits that fit in one slice, exhausted their full timeout via
///   scheduler overshoot, or hit the no-clock backstop return Timeout.
/// - Finite waits with remaining time encode the actual `elapsed_ns` so
///   scheduler overshoot is deducted instead of accumulating across slices.
constexpr u64 VkWaitSyscallCode(FenceWaitOutcome o, u64 user_timeout_ns, u64 budget_ns, u64 elapsed_ns)
{
    if (o == FenceWaitOutcome::Satisfied)
        return kVkWaitRetSuccess;
    if (o == FenceWaitOutcome::Invalid)
        return kVkWaitRetError;
    if (user_timeout_ns == kVkFenceWaitInfinite)
        return kVkWaitRetSliceExpired;
    if (user_timeout_ns <= budget_ns || elapsed_ns == 0 || elapsed_ns >= user_timeout_ns)
        return kVkWaitRetTimeout;
    return VkEncodeSliceExpired(elapsed_ns);
}

} // namespace duetos::subsystems::graphics
