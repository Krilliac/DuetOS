// tests/host/test_vk_command_pools.cpp
//
// A command pool owns its command buffers (Vulkan specification,
// vkResetCommandPool and vkDestroyCommandPool):
//   1. resetting a pool resets the buffers of that pool and no others;
//   2. destroying a pool frees its buffers, so that pools can come and go
//      without using up the slots all programs share;
//   3. a buffer that is not executable cannot be submitted: the program hears
//      it instead of getting an empty frame and VK_SUCCESS;
//   4. handles that are not this program's pool change nothing;
//   5. a pool destroyed by one thread while another submits its buffers.
//
// Hosts the real graphics_vk*.cpp files.

#include "vk_icd_harness.h"

#include <thread>

namespace
{

constexpr u32 kBlack = 0xFF000000u;
constexpr u32 kRed = 0xFFFF0000u;
constexpr u32 kGreen = 0xFF00FF00u;

struct Fixture
{
    std::unique_ptr<duetos::core::Process> proc = std::make_unique<duetos::core::Process>();
    VkTestEnv env;
    OffscreenTarget rt;

    explicit Fixture(u64 pid = 7u)
    {
        proc->pid = pid;
        g_host_current_process = proc.get();
        env.Init();
        rt.Create(env.dev, 4u, 4u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    }
    ~Fixture()
    {
        g_host_current_process = proc.get();
        rt.Destroy(env.dev);
        env.Destroy();
        g_host_current_process = nullptr;
    }
    gfx::VkCommandPool Pool()
    {
        gfx::VkCommandPool pool = 0;
        EXPECT_TRUE(gfx::VkCreateCommandPool(env.dev, &pool) == gfx::VkResult::Success);
        return pool;
    }
    gfx::VkCommandBuffer Buffer(gfx::VkCommandPool pool)
    {
        gfx::VkCommandBuffer cb = 0;
        EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, pool, 1u, &cb) == gfx::VkResult::Success);
        return cb;
    }
    // Record "clear the target to `argb`" and make the buffer executable.
    void RecordClear(gfx::VkCommandBuffer cb, u32 argb)
    {
        // The in-kernel call takes the colour as four 8-bit lanes.
        gfx::VkClearColorValue c{};
        c.uint32[0] = (argb >> 16) & 0xFFu;
        c.uint32[1] = (argb >> 8) & 0xFFu;
        c.uint32[2] = argb & 0xFFu;
        c.uint32[3] = 0xFFu;
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdClearColorImage(cb, rt.img, c) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    }
    gfx::VkResult Submit(gfx::VkCommandBuffer cb) { return gfx::VkQueueSubmit(env.queue, 1u, &cb, 0); }
    u32 Pixel() const { return rt.ReadPixelArgb(1u, 1u); }
};

// ===========================================================================
// 1. Reset reaches the buffers of that pool only
// ===========================================================================
void TestResetIsPerPool()
{
    Fixture f;
    const gfx::VkCommandPool p1 = f.Pool();
    const gfx::VkCommandPool p2 = f.Pool();
    const gfx::VkCommandBuffer c1 = f.Buffer(p1);
    const gfx::VkCommandBuffer c2 = f.Buffer(p2);
    f.RecordClear(c1, kRed);   // recorded once, as a program does for static work
    f.RecordClear(c2, kGreen); // the per-frame buffer

    // The per-frame pool is reset: the other pool's buffer still draws.
    EXPECT_TRUE(gfx::VkResetCommandPool(f.env.dev, p2, 0u) == gfx::VkResult::Success);
    f.rt.FillArgb(kBlack);
    EXPECT_TRUE(f.Submit(c1) == gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kRed);
    // And the reset pool's buffer is back in the initial state.
    f.rt.FillArgb(kBlack);
    EXPECT_TRUE(f.Submit(c2) != gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kBlack);
    // It records again.
    f.RecordClear(c2, kGreen);
    EXPECT_TRUE(f.Submit(c2) == gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kGreen);
    // A pool without buffers, and the default pool of the environment.
    const gfx::VkCommandPool empty = f.Pool();
    EXPECT_TRUE(gfx::VkResetCommandPool(f.env.dev, empty, 0u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkResetCommandPool(f.env.dev, f.env.pool, 0xFFFFFFFFu) == gfx::VkResult::Success);
    EXPECT_TRUE(f.Submit(c1) == gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kRed);
    EXPECT_TRUE(f.Submit(c2) == gfx::VkResult::Success);

    gfx::VkDestroyCommandPool(f.env.dev, empty);
    gfx::VkDestroyCommandPool(f.env.dev, p2);
    gfx::VkDestroyCommandPool(f.env.dev, p1);
}

// ===========================================================================
// 2. Destroy frees the pool's buffers
// ===========================================================================
void TestDestroyFreesBuffers()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    {
        Fixture f;
        // More rounds than there are command-buffer slots in the machine.
        u32 failed = 0;
        for (u32 round = 0; round < 300u; ++round)
        {
            gfx::VkCommandPool pool = 0;
            gfx::VkCommandBuffer cbs[3]{};
            if (gfx::VkCreateCommandPool(f.env.dev, &pool) != gfx::VkResult::Success ||
                gfx::VkAllocateCommandBuffers(f.env.dev, pool, 3u, cbs) != gfx::VkResult::Success)
            {
                if (failed++ == 0)
                    std::fprintf(stderr, "round %u: no pool or buffer left\n", round);
                gfx::VkDestroyCommandPool(f.env.dev, pool);
                continue;
            }
            f.RecordClear(cbs[1], kRed); // one with a tape, two without
            gfx::VkDestroyCommandPool(f.env.dev, pool);
        }
        EXPECT_EQ(failed, 0u);

        // The buffers of a destroyed pool are gone: no call takes their handles.
        const gfx::VkCommandPool pool = f.Pool();
        const gfx::VkCommandBuffer cb = f.Buffer(pool);
        f.RecordClear(cb, kRed);
        const gfx::VkCommandPool other = f.Pool();
        const gfx::VkCommandBuffer kept = f.Buffer(other);
        f.RecordClear(kept, kGreen);
        gfx::VkDestroyCommandPool(f.env.dev, pool);
        f.rt.FillArgb(kBlack);
        EXPECT_TRUE(f.Submit(cb) != gfx::VkResult::Success);
        EXPECT_EQ(f.Pixel(), kBlack);
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) != gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkResetCommandBuffer(cb) != gfx::VkResult::Success);
        // The other pool's buffer is untouched.
        EXPECT_TRUE(f.Submit(kept) == gfx::VkResult::Success);
        EXPECT_EQ(f.Pixel(), kGreen);
        // A new pool in the freed slot does not inherit anything: resetting it
        // leaves `kept` alone, and it starts without buffers.
        const gfx::VkCommandPool again = f.Pool();
        EXPECT_TRUE(gfx::VkResetCommandPool(f.env.dev, again, 0u) == gfx::VkResult::Success);
        EXPECT_TRUE(f.Submit(kept) == gfx::VkResult::Success);
        gfx::VkDestroyCommandPool(f.env.dev, again);
        // Destroying twice, and freeing a buffer of a destroyed pool, do nothing.
        gfx::VkDestroyCommandPool(f.env.dev, pool);
        (void)gfx::VkFreeCommandBuffers(f.env.dev, other, 1u, &cb);
        EXPECT_TRUE(f.Submit(kept) == gfx::VkResult::Success);
        gfx::VkDestroyCommandPool(f.env.dev, other);
    }
    gfx::internal::DepthSurfaceFreeAll();
    gfx::internal::StencilSurfaceFreeAll();
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ===========================================================================
// 3. Only an executable buffer is submitted
// ===========================================================================
void TestSubmitNeedsAnExecutableBuffer()
{
    Fixture f;
    const gfx::VkCommandBuffer good = f.Buffer(f.env.pool);
    const gfx::VkCommandBuffer cb = f.Buffer(f.env.pool);
    f.RecordClear(good, kRed);
    f.rt.FillArgb(kBlack);
    // Never begun.
    EXPECT_TRUE(f.Submit(cb) != gfx::VkResult::Success);
    // Still recording.
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(f.Submit(cb) != gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    // Recorded and empty: fine.
    EXPECT_TRUE(f.Submit(cb) == gfx::VkResult::Success);
    // Reset.
    EXPECT_TRUE(gfx::VkResetCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(f.Submit(cb) != gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kBlack);
    // One bad buffer in a submit of two: nothing of the submit runs, and the
    // fence is not signalled.
    gfx::VkFence fence = 0;
    EXPECT_TRUE(gfx::VkCreateFence(f.env.dev, false, &fence) == gfx::VkResult::Success);
    const gfx::VkCommandBuffer both[2] = {good, cb};
    EXPECT_TRUE(gfx::VkQueueSubmit(f.env.queue, 2u, both, fence) != gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kBlack);
    EXPECT_TRUE(gfx::VkGetFenceStatus(f.env.dev, fence) != gfx::VkResult::Success);
    // The same buffer twice is one executable buffer twice.
    const gfx::VkCommandBuffer twice[2] = {good, good};
    EXPECT_TRUE(gfx::VkQueueSubmit(f.env.queue, 2u, twice, fence) == gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kRed);
    EXPECT_TRUE(gfx::VkGetFenceStatus(f.env.dev, fence) == gfx::VkResult::Success);
    gfx::VkDestroyFence(f.env.dev, fence);
    // No buffers at all still signals.
    EXPECT_TRUE(gfx::VkQueueSubmit(f.env.queue, 0u, nullptr, 0) == gfx::VkResult::Success);
}

// ===========================================================================
// 4. Handles that are not this program's pool
// ===========================================================================
void TestForeignAndBrokenHandles()
{
    Fixture f;
    const gfx::VkCommandPool pool = f.Pool();
    const gfx::VkCommandBuffer cb = f.Buffer(pool);
    f.RecordClear(cb, kRed);
    for (const u64 h : {u64{0}, u64{1}, pool + 1u, pool + 0x10000u, f.env.dev, f.rt.img, cb, ~u64{0}})
    {
        (void)gfx::VkResetCommandPool(f.env.dev, h, 0u);
        gfx::VkDestroyCommandPool(f.env.dev, h);
    }
    f.rt.FillArgb(kBlack);
    EXPECT_TRUE(f.Submit(cb) == gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kRed);

    // Another program cannot reset or destroy this pool, or use its buffer.
    {
        auto other = std::make_unique<duetos::core::Process>();
        other->pid = 8u;
        g_host_current_process = other.get();
        EXPECT_TRUE(gfx::VkResetCommandPool(f.env.dev, pool, 0u) != gfx::VkResult::Success);
        gfx::VkDestroyCommandPool(f.env.dev, pool);
        gfx::VkCommandBuffer theirs = 0;
        EXPECT_TRUE(gfx::VkAllocateCommandBuffers(f.env.dev, pool, 1u, &theirs) != gfx::VkResult::Success);
        g_host_current_process = f.proc.get();
    }
    f.rt.FillArgb(kBlack);
    EXPECT_TRUE(f.Submit(cb) == gfx::VkResult::Success);
    EXPECT_EQ(f.Pixel(), kRed);

    // Counts of an allocation: none, all the slots there are, one more.
    gfx::VkCommandBuffer none = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(f.env.dev, pool, 0u, &none) != gfx::VkResult::Success);
    std::vector<gfx::VkCommandBuffer> many(gfx::internal::kPoolCapacity + 1u, 0);
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(f.env.dev, pool, gfx::internal::kPoolCapacity + 1u, many.data()) !=
                gfx::VkResult::Success);
    // The failed call left no buffer behind: the pool can still fill every slot
    // that is free.
    u32 got = 0;
    while (got < gfx::internal::kPoolCapacity &&
           gfx::VkAllocateCommandBuffers(f.env.dev, pool, 1u, &many[got]) == gfx::VkResult::Success)
        ++got;
    EXPECT_EQ(got, gfx::internal::kPoolCapacity - 1u); // all but `cb`
    // Destroying the pool gives all of them back at once.
    gfx::VkDestroyCommandPool(f.env.dev, pool);
    const gfx::VkCommandPool fresh = f.Pool();
    got = 0;
    while (got < gfx::internal::kPoolCapacity &&
           gfx::VkAllocateCommandBuffers(f.env.dev, fresh, 1u, &many[got]) == gfx::VkResult::Success)
        ++got;
    EXPECT_EQ(got, gfx::internal::kPoolCapacity);
    gfx::VkDestroyCommandPool(f.env.dev, fresh);
}

// ===========================================================================
// 5. Two threads: one submits, one destroys the pool
// ===========================================================================
void TestDestroyWhileSubmitting()
{
    Fixture f;
    duetos::core::Process* const proc = f.proc.get();
    std::atomic<bool> stop{false};
    std::atomic<gfx::VkCommandBuffer> shared{0};
    std::thread submitter(
        [&]()
        {
            g_host_current_process = proc;
            while (!stop.load())
            {
                const gfx::VkCommandBuffer cb = shared.load();
                if (cb != 0)
                    (void)gfx::VkQueueSubmit(f.env.queue, 1u, &cb, 0); // fails or clears; both are fine
            }
            g_host_current_process = nullptr;
        });
    for (u32 round = 0; round < 200u; ++round)
    {
        const gfx::VkCommandPool pool = f.Pool();
        const gfx::VkCommandBuffer cb = f.Buffer(pool);
        f.RecordClear(cb, kRed);
        shared.store(cb);
        std::this_thread::yield();
        gfx::VkDestroyCommandPool(f.env.dev, pool);
    }
    stop.store(true);
    submitter.join();
}

} // namespace

int main()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    TestResetIsPerPool();
    TestDestroyFreesBuffers();
    TestSubmitNeedsAnExecutableBuffer();
    TestForeignAndBrokenHandles();
    TestDestroyWhileSubmitting();
    CheckZeroLeaks(live_before);
    return duetos_host_test::finish_main("vk_command_pools");
}
