// test_vk_fence_wait.cpp -- hosted ASan+UBSan tests for the Vulkan ICD
// fence-wait core (kernel/subsystems/graphics/vk_fence_wait.h): the
// poll/yield loop, the any/all aggregator, the per-syscall slice budget,
// and the SYS_VK_CALL WaitForFences argument decode and return-code choice.

#include "host_test_helper.h"

#include "subsystems/graphics/vk_fence_wait.h"
#include "syscall/syscall.h"

#include <cstddef>
#include <cstdint>
#include <vector>

using namespace duetos::subsystems::graphics;
using duetos::u32;
using duetos::u64;

// Isolated execution harness for the verbatim ring-3 vkWaitForFences thunk
// extracted from userland/libs/vulkan_1/vulkan_1.c.
namespace ring3_thunk_harness
{
using UINT32 = uint32_t;
using UINT64 = uint64_t;
using SIZE_T = uintptr_t;
using VkDevice = uint64_t;
using VkQueue = uint64_t;
using VkFence = uint64_t;
using VkSemaphore = uint64_t;
using VkSwapchainKHR = uint64_t;
using VkResult = int32_t;
constexpr VkResult VK_SUCCESS = 0;
constexpr VkResult VK_NOT_READY = 1;
constexpr VkResult VK_TIMEOUT = 2;
constexpr VkResult VK_ERROR_INITIALIZATION_FAILED = -3;

struct dv_swapchain_rec
{
    VkDevice device;
    UINT32 image_count;
    UINT32 next_index;
};

dv_swapchain_rec g_swapchain{};
VkSwapchainKHR g_swapchain_handle = 0x50001ull;
VkQueue g_fake_queue = 0x40001ull;

dv_swapchain_rec* dv_resolve_swapchain(VkSwapchainKHR sc)
{
    return (sc == g_swapchain_handle && g_swapchain.image_count != 0u) ? &g_swapchain : nullptr;
}

struct RecordedCall
{
    long long op;
    long long a1;
    long long dev;
    long long count_arg;
    long long fences_ptr;
    long long timeout_arg;
};

std::vector<RecordedCall> g_calls;
std::vector<long long> g_replies;
std::size_t g_reply_idx = 0;

void ResetStub(std::vector<long long> replies)
{
    g_calls.clear();
    g_replies = std::move(replies);
    g_reply_idx = 0;
}

long long vk_syscall3(long long op, long long a1, long long a2, long long a3)
{
    g_calls.push_back(RecordedCall{op, a1, a2, a3, 0, 0});
    if (op == 5 /* VkOp_GetDeviceQueue */ && a3 != 0)
    {
        auto* out_q = reinterpret_cast<VkQueue*>(static_cast<uintptr_t>(a3));
        *out_q = g_fake_queue;
    }
    if (g_reply_idx < g_replies.size())
        return g_replies[g_reply_idx++];
    return -1;
}

long long vk_syscall5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    g_calls.push_back(RecordedCall{op, a1, a2, a3, a4, a5});
    if (g_reply_idx < g_replies.size())
        return g_replies[g_reply_idx++];
    return -1;
}

#include "gen_vk_wait_thunk.inc"

} // namespace ring3_thunk_harness

namespace
{

constexpr u64 kMs = 1000ull * 1000ull;

// Fake world: a clock that advances `step_ns` per yield, and a "second
// thread" that signals the fence once `signal_after` yields have happened.
struct FakeWorld
{
    u64 clock_ns = 1;
    u64 step_ns = kMs;
    u32 yields = 0;
    u32 signal_after = ~0u;
    bool clock_dead = false;
};

FenceWaitOutcome Run(FakeWorld& w, u64 timeout_ns)
{
    return VkFenceWaitLoop(
        timeout_ns, [&]() { return (w.yields >= w.signal_after) ? FencePoll::Ready : FencePoll::NotReady; },
        [&]() -> u64 { return w.clock_dead ? 0ull : w.clock_ns; },
        [&]()
        {
            ++w.yields;
            w.clock_ns += w.step_ns;
        });
}

void TestImmediate()
{
    FakeWorld w{};
    w.signal_after = 0;
    EXPECT_TRUE(Run(w, 100 * kMs) == FenceWaitOutcome::Satisfied);
    EXPECT_EQ(w.yields, 0u);

    // Timeout 0 is one non-blocking poll (vkGetFenceStatus-shaped).
    FakeWorld z{};
    EXPECT_TRUE(Run(z, 0) == FenceWaitOutcome::TimedOut);
    EXPECT_EQ(z.yields, 0u);
}

// The reported bug: a fence signalled by another thread inside the timeout
// window must satisfy the wait. The pre-fix single-pass check timed out.
void TestSignalledByOtherThreadWithinTimeout()
{
    FakeWorld w{};
    w.signal_after = 10; // "another task signals after 10 ms"
    EXPECT_TRUE(Run(w, 100 * kMs) == FenceWaitOutcome::Satisfied);
    EXPECT_EQ(w.yields, 10u);
}

void TestTimesOutAfterBudget()
{
    FakeWorld w{};
    w.signal_after = 10;
    EXPECT_TRUE(Run(w, 5 * kMs) == FenceWaitOutcome::TimedOut);
    EXPECT_EQ(w.yields, 5u);
    EXPECT_TRUE(w.clock_ns - 1 >= 5 * kMs);
}

void TestInfinite()
{
    FakeWorld w{};
    w.signal_after = 1000;
    EXPECT_TRUE(Run(w, kVkFenceWaitInfinite) == FenceWaitOutcome::Satisfied);
    EXPECT_EQ(w.yields, 1000u);
}

void TestNoClockBackstop()
{
    FakeWorld w{};
    w.clock_dead = true;
    u64 elapsed = 999;
    EXPECT_TRUE(VkFenceWaitLoop(
                    5 * kMs, [&]() { return FencePoll::NotReady; }, []() -> u64 { return 0; }, [&]() { ++w.yields; },
                    &elapsed) == FenceWaitOutcome::TimedOut);
    EXPECT_EQ(w.yields, kVkFenceWaitIterCap);
    EXPECT_EQ(elapsed, 0ull);

    FakeWorld s{};
    s.clock_dead = true;
    s.signal_after = 3;
    EXPECT_TRUE(Run(s, kVkFenceWaitInfinite) == FenceWaitOutcome::Satisfied);
    EXPECT_EQ(s.yields, 3u);
}

// Frozen nonzero, regressing, disappearing, and recovering clocks must ALL
// remain strictly bounded for finite waits and measure accurate forward deltas.
void TestClockAnomalies()
{
    // 1. Frozen nonzero clock: finite wait still stops at kVkFenceWaitIterCap.
    {
        u32 yields = 0;
        u64 elapsed = 999;
        const FenceWaitOutcome o = VkFenceWaitLoop(
            5 * kMs, []() { return FencePoll::NotReady; }, []() -> u64 { return 123456789ull; }, [&]() { ++yields; },
            &elapsed);
        EXPECT_TRUE(o == FenceWaitOutcome::TimedOut);
        EXPECT_EQ(yields, kVkFenceWaitIterCap);
        EXPECT_EQ(elapsed, 0ull);
    }

    // 2. Regressing clock: never underflows or loops forever.
    {
        u64 clk = 1000 * kMs;
        u32 yields = 0;
        u64 elapsed = 999;
        const FenceWaitOutcome o = VkFenceWaitLoop(
            5 * kMs, []() { return FencePoll::NotReady; }, [&]() -> u64 { return clk; },
            [&]()
            {
                ++yields;
                clk = (clk >= kMs) ? (clk - kMs) : 1;
            },
            &elapsed);
        EXPECT_TRUE(o == FenceWaitOutcome::TimedOut);
        EXPECT_EQ(yields, kVkFenceWaitIterCap);
        EXPECT_EQ(elapsed, 0ull);
    }

    // 3. Disappearing clock (nonzero -> 0 mid-wait): bounded by iter cap.
    {
        u32 yields = 0;
        u64 elapsed = 0;
        const FenceWaitOutcome o = VkFenceWaitLoop(
            5 * kMs, []() { return FencePoll::NotReady; },
            [&]() -> u64 { return (yields < 2) ? (10 * kMs + yields * kMs) : 0ull; }, [&]() { ++yields; }, &elapsed);
        EXPECT_TRUE(o == FenceWaitOutcome::TimedOut);
        EXPECT_EQ(yields, kVkFenceWaitIterCap);
        EXPECT_EQ(elapsed, 1 * kMs); // only the one forward delta before disappearing
    }

    // 4. Recovering clock (starts at 0, comes alive at yield 3 and advances 1ms/yield):
    //    finishes cleanly in 3 + 5 = 8 yields without spinning to iter cap.
    {
        u32 yields = 0;
        u64 elapsed = 0;
        const FenceWaitOutcome o = VkFenceWaitLoop(
            5 * kMs, []() { return FencePoll::NotReady; }, [&]() -> u64
            { return (yields < 3) ? 0ull : (500 * kMs + (yields - 3) * kMs); }, [&]() { ++yields; }, &elapsed);
        EXPECT_TRUE(o == FenceWaitOutcome::TimedOut);
        EXPECT_EQ(yields, 8u);
        EXPECT_EQ(elapsed, 5 * kMs);
    }
}

// A fence destroyed mid-wait (or a foreign-PID handle) turns a later poll
// Invalid; the loop must stop at once rather than wait out the timeout.
void TestInvalid()
{
    const FenceWaitOutcome o =
        VkFenceWaitLoop(100 * kMs, []() { return FencePoll::Invalid; }, []() -> u64 { return 1; }, []() {});
    EXPECT_TRUE(o == FenceWaitOutcome::Invalid);

    FakeWorld w{};
    const FenceWaitOutcome mid = VkFenceWaitLoop(
        kVkFenceWaitInfinite, [&]() { return (w.yields >= 4) ? FencePoll::Invalid : FencePoll::NotReady; },
        [&]() -> u64 { return w.clock_ns; },
        [&]()
        {
            ++w.yields;
            w.clock_ns += w.step_ns;
        });
    EXPECT_TRUE(mid == FenceWaitOutcome::Invalid);
    EXPECT_EQ(w.yields, 4u);
}

void TestAggregateAndBudget()
{
    EXPECT_TRUE(VkFencePollAggregate(0, 0, true) == FencePoll::Ready);
    EXPECT_TRUE(VkFencePollAggregate(2, 1, true) == FencePoll::NotReady);
    EXPECT_TRUE(VkFencePollAggregate(2, 2, true) == FencePoll::Ready);
    EXPECT_TRUE(VkFencePollAggregate(2, 1, false) == FencePoll::Ready);
    EXPECT_TRUE(VkFencePollAggregate(2, 0, false) == FencePoll::NotReady);

    EXPECT_EQ(VkFenceWaitSliceBudget(0), 0ull);
    EXPECT_EQ(VkFenceWaitSliceBudget(5 * kMs), 5 * kMs);
    EXPECT_EQ(VkFenceWaitSliceBudget(kVkFenceWaitInfinite), kVkFenceWaitSliceNs);
    EXPECT_EQ(kVkWaitAnyFlag & kVkWaitReservedMask, 0ull);
    EXPECT_EQ((0xFFFFFFFFull | kVkWaitAnyFlag) & kVkWaitReservedMask, 0ull);
    EXPECT_TRUE(((1ull << 33) & kVkWaitReservedMask) != 0ull);
}

// SYS_VK_CALL WaitForFences: r10 decode and the 0/1/2/3 return-code choice.
void TestSyscallAbi()
{
    const VkWaitArgs all = VkDecodeWaitArgs(3u, 16u);
    EXPECT_TRUE(all.valid && all.wait_all && all.count == 3u);
    const VkWaitArgs any = VkDecodeWaitArgs(3u | kVkWaitAnyFlag, 16u);
    EXPECT_TRUE(any.valid && !any.wait_all && any.count == 3u);
    EXPECT_TRUE(!VkDecodeWaitArgs(3u | (1ull << 40), 16u).valid);
    EXPECT_TRUE(!VkDecodeWaitArgs(3u | (1ull << 33), 16u).valid);
    EXPECT_TRUE(!VkDecodeWaitArgs(0u, 16u).valid);
    EXPECT_TRUE(!VkDecodeWaitArgs(kVkWaitAnyFlag, 16u).valid);
    EXPECT_TRUE(!VkDecodeWaitArgs(17u, 16u).valid);
    EXPECT_TRUE(VkDecodeWaitArgs(16u, 16u).valid);

    const u64 slice = kVkFenceWaitSliceNs;
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::Satisfied, kVkFenceWaitInfinite, slice, 0), kVkWaitRetSuccess);
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::Invalid, 0, 0, 0), kVkWaitRetError);
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::Invalid, kVkFenceWaitInfinite, slice, slice), kVkWaitRetError);
    // A poll (timeout 0) or a timeout that fits one slice is a final Timeout.
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, 0, 0, 0), kVkWaitRetTimeout);
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, 5 * kMs, 5 * kMs, 5 * kMs), kVkWaitRetTimeout);
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, slice, slice, slice), kVkWaitRetTimeout);
    // A deadline beyond the slice, with actual elapsed time: encodes exact
    // elapsed time so scheduler overshoot (e.g. 40ms on a 10ms slice) is
    // deducted instead of accumulating across re-issues.
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, kVkFenceWaitInfinite, slice, slice),
              kVkWaitRetSliceExpired);
    const u64 overshoot_code = VkWaitSyscallCode(FenceWaitOutcome::TimedOut, 100 * kMs, slice, 40 * kMs);
    EXPECT_TRUE(VkWaitRetIsSliceExpired(overshoot_code));
    EXPECT_EQ(VkWaitRetSliceElapsedNs(overshoot_code), 40 * kMs);
    // Overshoot past the user's entire finite timeout finishes as Timeout immediately.
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, 35 * kMs, slice, 40 * kMs), kVkWaitRetTimeout);
    // Infinite wait across a dead/zero clock MUST still return SliceExpired
    // (zero-charge retry), NEVER VK_TIMEOUT!
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, kVkFenceWaitInfinite, slice, 0), kVkWaitRetSliceExpired);
    // Finite wait on a dead/zero clock stops as Timeout (no infinite ring-3 retry).
    EXPECT_EQ(VkWaitSyscallCode(FenceWaitOutcome::TimedOut, 100 * kMs, slice, 0), kVkWaitRetTimeout);
    // Negative syscall errors (-1) must NEVER decode as SliceExpired despite low bits == 3.
    EXPECT_FALSE(VkWaitRetIsSliceExpired(~0ull));
    EXPECT_EQ(kVkWaitRetError, 0ull);
    EXPECT_EQ(kVkWaitRetSuccess, 1ull);
    EXPECT_EQ(kVkWaitRetTimeout, 2ull);
    EXPECT_EQ(kVkWaitRetSliceExpired, 3ull);
}

// Direct execution of the production ring-3 vkWaitForFences thunk against a
// recording vk_syscall5 stub: verifies opcode parity, waitAll/count_arg
// forwarding, actual-elapsed overshoot subtraction, infinite-wait retry on
// zero-charge slice expiry, and negative syscall error rejection.
void TestProductionRing3Thunk()
{
    static_assert(static_cast<u64>(ring3_thunk_harness::VkOp_WaitForFences) == ::duetos::core::kVkOpWaitForFences,
                  "userland VkOp_WaitForFences must match kernel kVkOpWaitForFences");
    const ring3_thunk_harness::VkFence fences[2] = {0x100001ull, 0x100002ull};

    // 1. waitAll=0 sets DUET_VK_WAIT_ANY_FLAG and forwards count_arg, device, pFences, remaining.
    ring3_thunk_harness::ResetStub({
        static_cast<long long>(VkEncodeSliceExpired(40 * kMs)), // 10ms slice overshot to 40ms
        static_cast<long long>(VkEncodeSliceExpired(35 * kMs)), // next slice took 35ms -> 25ms left
        static_cast<long long>(kVkWaitRetSuccess),
    });
    EXPECT_EQ(ring3_thunk_harness::vkWaitForFences(0x30001ull, 2u, fences, /*waitAll=*/0u, 100 * kMs),
              ring3_thunk_harness::VK_SUCCESS);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 3u);
    EXPECT_EQ(ring3_thunk_harness::g_calls[0].op, static_cast<long long>(::duetos::core::kVkOpWaitForFences));
    EXPECT_EQ(ring3_thunk_harness::g_calls[0].a1, 0LL);
    EXPECT_EQ(ring3_thunk_harness::g_calls[0].dev, static_cast<long long>(0x30001ull));
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[0].count_arg), 2ull | kVkWaitAnyFlag);
    EXPECT_EQ(static_cast<uintptr_t>(ring3_thunk_harness::g_calls[0].fences_ptr), reinterpret_cast<uintptr_t>(fences));
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[0].timeout_arg), 100 * kMs);
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[1].timeout_arg), 60 * kMs);
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[2].timeout_arg), 25 * kMs);

    // 2. waitAll=1 clears DUET_VK_WAIT_ANY_FLAG; overshoot >= remaining finishes as VK_TIMEOUT.
    ring3_thunk_harness::ResetStub({static_cast<long long>(VkEncodeSliceExpired(50 * kMs))});
    EXPECT_EQ(ring3_thunk_harness::vkWaitForFences(0x30001ull, 2u, fences, /*waitAll=*/1u, 30 * kMs),
              ring3_thunk_harness::VK_TIMEOUT);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 1u);
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[0].count_arg), 2ull);

    // 3. Infinite wait on zero-charge SliceExpired (r == 3) retries with UINT64_MAX intact.
    ring3_thunk_harness::ResetStub({
        static_cast<long long>(kVkWaitRetSliceExpired),
        static_cast<long long>(kVkWaitRetSliceExpired),
        static_cast<long long>(kVkWaitRetSuccess),
    });
    EXPECT_EQ(ring3_thunk_harness::vkWaitForFences(0x30001ull, 1u, fences, /*waitAll=*/1u, kVkFenceWaitInfinite),
              ring3_thunk_harness::VK_SUCCESS);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 3u);
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[1].timeout_arg), kVkFenceWaitInfinite);
    EXPECT_EQ(static_cast<u64>(ring3_thunk_harness::g_calls[2].timeout_arg), kVkFenceWaitInfinite);

    // 4. Negative syscall failure (-1, low bits == 3) fails closed as VK_ERROR_INITIALIZATION_FAILED.
    ring3_thunk_harness::ResetStub({-1LL});
    EXPECT_EQ(ring3_thunk_harness::vkWaitForFences(0x30001ull, 1u, fences, /*waitAll=*/1u, kVkFenceWaitInfinite),
              ring3_thunk_harness::VK_ERROR_INITIALIZATION_FAILED);
}

// Direct execution of the verbatim ring-3 vkAcquireNextImageKHR thunk (L17 r4
// I2): rejects mismatched swapchain device, rejects already-signalled fences
// (VK_SUCCESS), rejects invalid/cross-device fences, and accepts unsignalled
// (VK_NOT_READY) fences without advancing next_index on failure.
void TestProductionAcquireNextImageThunk()
{
    constexpr ring3_thunk_harness::VkDevice kDev1 = 0x30001ull;
    constexpr ring3_thunk_harness::VkDevice kDev2 = 0x30002ull;
    constexpr ring3_thunk_harness::VkFence kFence = 0x100001ull;
    ring3_thunk_harness::g_swapchain = {kDev1, 3u, 0u};

    // 1. Mismatched device (sc->device != device): fail closed before any syscall.
    ring3_thunk_harness::ResetStub({});
    uint32_t idx = 77u;
    EXPECT_EQ(ring3_thunk_harness::vkAcquireNextImageKHR(kDev2, ring3_thunk_harness::g_swapchain_handle, 0u, 0u, kFence,
                                                         &idx),
              ring3_thunk_harness::VK_ERROR_INITIALIZATION_FAILED);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 0u);
    EXPECT_EQ(idx, 77u);
    EXPECT_EQ(ring3_thunk_harness::g_swapchain.next_index, 0u);

    // 2. Already-signalled fence (GetFenceStatus == VK_SUCCESS): MUST fail closed
    //    without fetching queue, submitting, or advancing next_index.
    ring3_thunk_harness::ResetStub({ring3_thunk_harness::VK_SUCCESS});
    EXPECT_EQ(ring3_thunk_harness::vkAcquireNextImageKHR(kDev1, ring3_thunk_harness::g_swapchain_handle, 0u, 0u, kFence,
                                                         &idx),
              ring3_thunk_harness::VK_ERROR_INITIALIZATION_FAILED);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 1u);
    EXPECT_EQ(ring3_thunk_harness::g_calls[0].op, static_cast<long long>(ring3_thunk_harness::VkOp_GetFenceStatus));
    EXPECT_EQ(idx, 77u);
    EXPECT_EQ(ring3_thunk_harness::g_swapchain.next_index, 0u);

    // 3. Invalid / cross-device fence (GetFenceStatus == VK_ERROR_INITIALIZATION_FAILED): fail closed.
    ring3_thunk_harness::ResetStub({ring3_thunk_harness::VK_ERROR_INITIALIZATION_FAILED});
    EXPECT_EQ(ring3_thunk_harness::vkAcquireNextImageKHR(kDev1, ring3_thunk_harness::g_swapchain_handle, 0u, 0u, kFence,
                                                         &idx),
              ring3_thunk_harness::VK_ERROR_INITIALIZATION_FAILED);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 1u);
    EXPECT_EQ(ring3_thunk_harness::g_swapchain.next_index, 0u);

    // 4. Unsignalled fence on matching device (VK_NOT_READY): fetches canonical
    //    queue, signals via zero-cb submit, and advances next_index.
    ring3_thunk_harness::ResetStub({ring3_thunk_harness::VK_NOT_READY, 1LL, 1LL});
    EXPECT_EQ(ring3_thunk_harness::vkAcquireNextImageKHR(kDev1, ring3_thunk_harness::g_swapchain_handle, 0u, 0u, kFence,
                                                         &idx),
              ring3_thunk_harness::VK_SUCCESS);
    EXPECT_EQ(ring3_thunk_harness::g_calls.size(), 3u);
    EXPECT_EQ(ring3_thunk_harness::g_calls[0].op, static_cast<long long>(ring3_thunk_harness::VkOp_GetFenceStatus));
    EXPECT_EQ(ring3_thunk_harness::g_calls[1].op, static_cast<long long>(ring3_thunk_harness::VkOp_GetDeviceQueue));
    EXPECT_EQ(ring3_thunk_harness::g_calls[2].op,
              static_cast<long long>(ring3_thunk_harness::VkOp_QueueSubmitWithFence));
    EXPECT_EQ(idx, 0u);
    EXPECT_EQ(ring3_thunk_harness::g_swapchain.next_index, 1u);
}

} // namespace

int main()
{
    TestImmediate();
    TestSignalledByOtherThreadWithinTimeout();
    TestTimesOutAfterBudget();
    TestInfinite();
    TestNoClockBackstop();
    TestClockAnomalies();
    TestInvalid();
    TestAggregateAndBudget();
    TestSyscallAbi();
    TestProductionRing3Thunk();
    TestProductionAcquireNextImageThunk();
    return ::duetos_host_test::finish_main("vk_fence_wait");
}
