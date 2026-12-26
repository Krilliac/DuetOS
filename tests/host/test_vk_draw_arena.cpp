// tests/host/test_vk_draw_arena.cpp
//
// What a shaded draw costs besides its pixels. The executor's scratch memory is
// taken once per draw, not once per vertex and pixel, and a sampled image is
// looked up once per draw, not once per sample under the ICD lock:
//   1. kernel-heap allocations of a draw do not grow with its pixels or vertices;
//   2. the same for a fragment shader with derivatives (2x2 quads);
//   3. a textured draw takes the ICD lock a fixed number of times;
//   4. each of those allocations failing, and two threads sharing one pipeline;
//   5. nothing that the heap held before reaches the image;
//   6. a triangle is paid for also when its vertices come from the cache.
// The pictures are checked in every case: reuse must not carry state from one
// pixel to the next.
//
// Hosts the real graphics_vk*.cpp files.

#include "vk_icd_harness.h"

#include <chrono>
#include <thread>

namespace
{

constexpr u16 kOpTypeImage = 25;
constexpr u16 kOpTypeSampledImage = 27;
constexpr u16 kOpVectorShuffle = 79;
constexpr u16 kOpImageSampleImplicitLod = 87;
constexpr u16 kOpFAdd = 129;
constexpr u16 kOpDPdx = 207;
constexpr u32 kScUniformConstant = 0;
constexpr u32 kDecBinding = 33;
constexpr u32 kDecDescriptorSet = 34;

constexpr u32 kWhite = 0xFFFFFFFFu;
constexpr u32 kRed = 0xFFFF0000u;

// Colour = texture(set 0, binding 0) at the .xy of Input Location 0. No vertex
// shader here writes that Location, so every pixel samples texel (0, 0).
SpirvBuilder BuildTextureFS()
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, 0u, 20u, 21u});
    b.Op(kOpDecorate, {14u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {14u, kDecBinding, 0u});
    b.Op(kOpDecorate, {20u, kDecLocation, 0u});
    b.Op(kOpDecorate, {21u, kDecLocation, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeVector, {7u, 5u, 2u});
    b.Op(kOpTypeImage, {10u, 5u, 1u, 0u, 0u, 0u, 1u, 0u});
    b.Op(kOpTypeSampledImage, {11u, 10u});
    b.Op(kOpTypePointer, {12u, kScUniformConstant, 11u});
    b.Op(kOpVariable, {12u, 14u, kScUniformConstant});
    b.Op(kOpTypePointer, {15u, kScInput, 6u});
    b.Op(kOpTypePointer, {16u, kScOutput, 6u});
    b.Op(kOpVariable, {15u, 20u, kScInput});
    b.Op(kOpVariable, {16u, 21u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {30u});
    b.Op(kOpLoad, {11u, 31u, 14u});
    b.Op(kOpLoad, {6u, 32u, 20u});
    b.Op(kOpVectorShuffle, {7u, 33u, 32u, 32u, 0u, 1u});
    b.Op(kOpImageSampleImplicitLod, {6u, 34u, 31u, 33u});
    b.Op(kOpStore, {21u, 34u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Colour = white + dFdx(Input Location 0): white, by way of the 2x2 quad path.
// With `on_input` it is Input Location 0 + its dFdx.
SpirvBuilder BuildDerivativeFS(bool on_input = false)
{
    SpirvBuilder b(48);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, 0u, 20u, 21u});
    b.Op(kOpDecorate, {20u, kDecLocation, 0u});
    b.Op(kOpDecorate, {21u, kDecLocation, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {15u, kScInput, 6u});
    b.Op(kOpTypePointer, {16u, kScOutput, 6u});
    b.Op(kOpConstant, {5u, 8u, kBitsOne});
    b.Op(kOpVariable, {15u, 20u, kScInput});
    b.Op(kOpVariable, {16u, 21u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {30u});
    b.Op(kOpLoad, {6u, 32u, 20u});
    b.Op(kOpDPdx, {6u, 33u, 32u});
    b.Op(kOpCompositeConstruct, {6u, 34u, 8u, 8u, 8u, 8u});
    b.Op(kOpFAdd, {6u, 35u, on_input ? 32u : 34u, 33u});
    b.Op(kOpStore, {21u, 35u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// A pipeline of the test's own shaders; the harness vertex shader by default.
struct Pipe
{
    gfx::VkShaderModule vs = 0;
    gfx::VkShaderModule fs = 0;
    gfx::VkPipelineLayout layout = 0;
    gfx::VkPipeline pipe = 0;

    void Create(gfx::VkDevice dev, const SpirvBuilder& f) { Create(dev, BuildVS(/*with_input=*/true), f); }
    void Create(gfx::VkDevice dev, const SpirvBuilder& v, const SpirvBuilder& f)
    {
        EXPECT_TRUE(gfx::VkCreateShaderModule(dev, v.Data(), v.ByteSize(), &vs) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateShaderModule(dev, f.Data(), f.ByteSize(), &fs) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreatePipelineLayout(dev, &layout) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(dev, layout, vs, fs, &pipe) == gfx::VkResult::Success);
    }
    void Destroy(gfx::VkDevice dev)
    {
        gfx::VkDestroyPipeline(dev, pipe);
        gfx::VkDestroyPipelineLayout(dev, layout);
        gfx::VkDestroyShaderModule(dev, fs);
        gfx::VkDestroyShaderModule(dev, vs);
    }
};

struct Cost
{
    gfx::VkResult result;
    u64 allocations;
    u64 lock_acquires;
    u32 shader_runs;
};

// One submit: a render pass over `rt` with one draw of `vertex_count` vertices.
Cost DrawOnce(VkTestEnv& env, const OffscreenTarget& rt, gfx::VkPipeline pipe, gfx::VkPipelineLayout layout,
              gfx::VkDescriptorSet dset, const HostBuffer& vb, u32 vertex_count)
{
    const u64 allocations = g_kmalloc_calls.load();
    const u32 runs = gfx::internal::g_spirv_entry_point_executions;
    g_vk_lock_acquires = 0;
    Cost c{};
    c.result =
        SubmitOne(env, 0,
                  [&](gfx::VkCommandBuffer cb)
                  {
                      const gfx::VkRect2D area{{0, 0}, {rt.w, rt.h}};
                      const gfx::VkClearColorValue black{};
                      const u64 off = 0;
                      gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, black);
                      gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe);
                      if (dset != 0)
                          gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Graphics, layout, 0u, 1u, &dset);
                      gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
                      gfx::VkCmdDraw(cb, vertex_count, 1u, 0u, 0u);
                      gfx::VkCmdEndRenderPass(cb);
                  });
    c.allocations = g_kmalloc_calls.load() - allocations;
    c.lock_acquires = g_vk_lock_acquires;
    c.shader_runs = gfx::internal::g_spirv_entry_point_executions - runs;
    return c;
}

u32 PixelsNot(const OffscreenTarget& rt, u32 argb)
{
    u32 n = 0;
    for (u32 y = 0; y < rt.h; ++y)
        for (u32 x = 0; x < rt.w; ++x)
            n += rt.ReadPixelArgb(x, y) != argb;
    return n;
}

// A handful, whatever the draw: the command tape, the draw's own scratch and
// one block per shader.
constexpr u64 kMaxAllocationsPerDraw = 6;

// ===========================================================================
// 1. and 2. Allocations do not follow pixels or vertices
// ===========================================================================
void TestAllocationsPerDraw(const char* what, const SpirvBuilder& fs)
{
    VkTestEnv env;
    env.Init();
    Pipe pipe;
    pipe.Create(env.dev, fs);
    HostBuffer vb;
    UploadFullTriangle(vb, env.dev);
    // 100 triangles, each the full one.
    HostBuffer many;
    {
        std::vector<float> v;
        const float tri[12] = {-1.0f, -1.0f, 0.0f, 1.0f, 3.0f, -1.0f, 0.0f, 1.0f, -1.0f, 3.0f, 0.0f, 1.0f};
        for (u32 t = 0; t < 100; ++t)
            v.insert(v.end(), tri, tri + 12);
        many.Create(env.dev, v.size() * sizeof(float));
        many.Upload(v.data(), v.size() * sizeof(float));
    }
    u64 allocations[3]{};
    u32 i = 0;
    for (const u32 size : {1u, 16u, 64u})
    {
        OffscreenTarget rt;
        rt.Create(env.dev, size, size, gfx::internal::kVkFormatB8G8R8A8Unorm);
        const Cost c = DrawOnce(env, rt, pipe.pipe, pipe.layout, 0, vb, 3u);
        EXPECT_TRUE(c.result == gfx::VkResult::Success);
        EXPECT_EQ(PixelsNot(rt, kWhite), 0u);
        // Every pixel ran the fragment shader.
        EXPECT_TRUE(c.shader_runs >= size * size);
        if (c.allocations > kMaxAllocationsPerDraw)
            std::fprintf(stderr, "%s: %ux%u pixels, %llu allocations\n", what, size, size,
                         static_cast<unsigned long long>(c.allocations));
        EXPECT_TRUE(c.allocations <= kMaxAllocationsPerDraw);
        allocations[i++] = c.allocations;
        if (size == 16u)
        {
            const Cost m = DrawOnce(env, rt, pipe.pipe, pipe.layout, 0, many, 300u);
            EXPECT_TRUE(m.result == gfx::VkResult::Success);
            EXPECT_EQ(PixelsNot(rt, kWhite), 0u);
            if (m.allocations > kMaxAllocationsPerDraw)
                std::fprintf(stderr, "%s: 300 vertices, %llu allocations\n", what,
                             static_cast<unsigned long long>(m.allocations));
            EXPECT_TRUE(m.allocations <= kMaxAllocationsPerDraw);
        }
        rt.Destroy(env.dev);
    }
    EXPECT_EQ(allocations[0], allocations[1]);
    EXPECT_EQ(allocations[1], allocations[2]);
    many.Destroy(env.dev);
    vb.Destroy(env.dev);
    pipe.Destroy(env.dev);
    env.Destroy();
}

// ===========================================================================
// 3. A textured draw does not take the ICD lock per sample
// ===========================================================================
struct TexturedScene
{
    VkTestEnv env;
    Pipe pipe;
    HostBuffer vb;
    OffscreenTarget tex;
    gfx::VkDescriptorSetLayout dsl = 0;
    gfx::VkDescriptorPool dpool = 0;
    gfx::VkDescriptorSet dset = 0;

    TexturedScene()
    {
        env.Init();
        pipe.Create(env.dev, BuildTextureFS());
        UploadFullTriangle(vb, env.dev);
        tex.Create(env.dev, 2u, 2u, gfx::internal::kVkFormatB8G8R8A8Unorm);
        tex.FillArgb(kRed);
        const gfx::VkDescriptorSetLayoutBinding bind{0u, gfx::VkDescriptorType::CombinedImageSampler, 1u, 0xFFu};
        EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 1u, &bind, &dsl) == gfx::VkResult::Success);
        const gfx::VkDescriptorPoolSize psz{gfx::VkDescriptorType::CombinedImageSampler, 1u};
        EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 1u, 1u, &psz, &dpool) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 1u, &dsl, &dset) == gfx::VkResult::Success);
        const gfx::VkWriteDescriptorSet w{dset, 0u, gfx::VkDescriptorType::CombinedImageSampler, tex.view, 0u};
        EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 1u, &w, 0u, nullptr) == gfx::VkResult::Success);
    }
    ~TexturedScene()
    {
        gfx::VkFreeDescriptorSets(env.dev, dpool, 1u, &dset);
        gfx::VkDestroyDescriptorPool(env.dev, dpool);
        gfx::VkDestroyDescriptorSetLayout(env.dev, dsl);
        tex.Destroy(env.dev);
        vb.Destroy(env.dev);
        pipe.Destroy(env.dev);
        env.Destroy();
    }
    Cost Draw(const OffscreenTarget& rt) { return DrawOnce(env, rt, pipe.pipe, pipe.layout, dset, vb, 3u); }
};

void TestTexturedDrawLocks()
{
    TexturedScene s;
    u64 locks[2]{};
    u32 i = 0;
    for (const u32 size : {8u, 64u})
    {
        OffscreenTarget rt;
        rt.Create(s.env.dev, size, size, gfx::internal::kVkFormatB8G8R8A8Unorm);
        const Cost c = s.Draw(rt);
        EXPECT_TRUE(c.result == gfx::VkResult::Success);
        EXPECT_EQ(PixelsNot(rt, kRed), 0u);
        EXPECT_TRUE(c.allocations <= kMaxAllocationsPerDraw);
        if (c.lock_acquires >= 200u)
            std::fprintf(stderr, "%ux%u textured pixels: the ICD lock was taken %llu times\n", size, size,
                         static_cast<unsigned long long>(c.lock_acquires));
        EXPECT_TRUE(c.lock_acquires < 200u);
        locks[i++] = c.lock_acquires;
        rt.Destroy(s.env.dev);
    }
    EXPECT_EQ(locks[0], locks[1]);

    // The texture changes between two draws: the second draw sees the new texels
    // (nothing is kept from one draw to the next).
    OffscreenTarget rt;
    rt.Create(s.env.dev, 8u, 8u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    s.tex.FillArgb(kWhite);
    EXPECT_TRUE(s.Draw(rt).result == gfx::VkResult::Success);
    EXPECT_EQ(PixelsNot(rt, kWhite), 0u);
    // The image view is destroyed: the draw samples opaque black, as before.
    gfx::VkDestroyImageView(s.env.dev, s.tex.view);
    s.tex.view = 0;
    EXPECT_TRUE(s.Draw(rt).result == gfx::VkResult::Success);
    EXPECT_EQ(PixelsNot(rt, 0xFF000000u), 0u);
    rt.Destroy(s.env.dev);

    // For the record: one textured draw, as milliseconds per 1280x720 pixels
    // (320x180 drawn; this build carries a sanitizer, so compare like with like).
    OffscreenTarget big;
    big.Create(s.env.dev, 320u, 180u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    const auto t0 = std::chrono::steady_clock::now();
    const Cost c = s.Draw(big);
    const auto ms = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0);
    std::printf("TIMING textured draw: %lld ms per 1280x720 (result %d, %u shader runs, %llu allocations)\n",
                static_cast<long long>(ms.count() * 16 / 1000), static_cast<int>(c.result), c.shader_runs,
                static_cast<unsigned long long>(c.allocations));
    big.Destroy(s.env.dev);
}

// ===========================================================================
// 4. Each allocation failing in turn; two threads with one pipeline
// ===========================================================================
void TestAllocationFailures(const SpirvBuilder& fs)
{
    VkTestEnv env;
    env.Init();
    Pipe pipe;
    pipe.Create(env.dev, fs);
    HostBuffer vb;
    UploadFullTriangle(vb, env.dev);
    OffscreenTarget rt;
    rt.Create(env.dev, 8u, 8u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    auto draw = [&]()
    {
        gfx::VkCommandBuffer cb = 0;
        if (gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) != gfx::VkResult::Success)
            return;
        const gfx::VkRect2D area{{0, 0}, {8u, 8u}};
        const gfx::VkClearColorValue black{};
        const u64 off = 0;
        (void)gfx::VkBeginCommandBuffer(cb);
        (void)gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, black);
        (void)gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe.pipe);
        (void)gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
        (void)gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u);
        (void)gfx::VkCmdEndRenderPass(cb);
        (void)gfx::VkEndCommandBuffer(cb);
        (void)gfx::VkQueueSubmit(env.queue, 1u, &cb, 0);
        gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);
    };
    const u64 before = g_kmalloc_calls.load();
    draw();
    const u64 allocations = g_kmalloc_calls.load() - before;
    EXPECT_EQ(PixelsNot(rt, kWhite), 0u);
    // A picture is whole or untouched by the failed part: never garbage.
    for (u64 n = 1; n <= allocations; ++n)
    {
        g_kmalloc_fail_at.store(g_kmalloc_calls.load() + n);
        draw();
        g_kmalloc_fail_at.store(0);
        u32 other = 0;
        for (u32 y = 0; y < 8u; ++y)
            for (u32 x = 0; x < 8u; ++x)
            {
                const u32 p = rt.ReadPixelArgb(x, y);
                other += (p != kWhite && p != 0xFF000000u && p != 0u);
            }
        EXPECT_EQ(other, 0u);
    }
    draw();
    EXPECT_EQ(PixelsNot(rt, kWhite), 0u);
    rt.Destroy(env.dev);
    vb.Destroy(env.dev);
    pipe.Destroy(env.dev);
    env.Destroy();
}

void TestTwoThreadsOnePipeline()
{
    duetos::core::Process* const proc = g_host_current_process;
    TexturedScene s;
    OffscreenTarget rts[2];
    for (OffscreenTarget& rt : rts)
        rt.Create(s.env.dev, 16u, 16u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    std::atomic<u32> wrong{0};
    auto work = [&](u32 which)
    {
        g_host_current_process = proc;
        for (u32 round = 0; round < 30; ++round)
        {
            gfx::VkCommandBuffer cb = 0;
            if (gfx::VkAllocateCommandBuffers(s.env.dev, s.env.pool, 1u, &cb) != gfx::VkResult::Success)
            {
                wrong.fetch_add(1);
                continue;
            }
            const gfx::VkRect2D area{{0, 0}, {16u, 16u}};
            const gfx::VkClearColorValue black{};
            const u64 off = 0;
            (void)gfx::VkBeginCommandBuffer(cb);
            (void)gfx::VkCmdBeginRenderPass(cb, rts[which].rp, rts[which].fb, area, black);
            (void)gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, s.pipe.pipe);
            (void)gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Graphics, s.pipe.layout, 0u, 1u, &s.dset);
            (void)gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &s.vb.buf, &off);
            (void)gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u);
            (void)gfx::VkCmdEndRenderPass(cb);
            (void)gfx::VkEndCommandBuffer(cb);
            if (gfx::VkQueueSubmit(s.env.queue, 1u, &cb, 0) != gfx::VkResult::Success ||
                PixelsNot(rts[which], kRed) != 0u)
                wrong.fetch_add(1);
            gfx::VkFreeCommandBuffers(s.env.dev, s.env.pool, 1u, &cb);
        }
        g_host_current_process = nullptr;
    };
    std::thread a(work, 0u);
    std::thread b(work, 1u);
    a.join();
    b.join();
    EXPECT_EQ(wrong.load(), 0u);
    for (OffscreenTarget& rt : rts)
        rt.Destroy(s.env.dev);
}

// ===========================================================================
// 5. What a shader does not write is zero, not what the heap block held
// ===========================================================================

// Position = the first `position_size` components of Input Location 0. With
// `split_location`, two more Outputs at Location 0, a float and a vec3: a
// reader that takes the first one has three components left over.
SpirvBuilder BuildPartialVS(u32 position_size, bool split_location)
{
    SpirvBuilder b(40);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    if (split_location)
        b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, 0u, 10u, 12u, 13u, 14u});
    else
        b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, 0u, 10u, 12u});
    b.Op(kOpDecorate, {10u, kDecLocation, 0u});
    b.Op(kOpDecorate, {12u, kDecBuiltIn, 0u});
    if (split_location)
    {
        b.Op(kOpDecorate, {13u, kDecLocation, 0u});
        b.Op(kOpDecorate, {14u, kDecLocation, 0u});
        b.Op(kOpDecorate, {14u, 31u /* Component */, 1u});
    }
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeVector, {9u, 5u, 3u});
    const u32 position_type = (position_size == 4u) ? 6u : 9u;
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, position_type});
    b.Op(kOpTypePointer, {16u, kScOutput, 5u});
    b.Op(kOpTypePointer, {17u, kScOutput, 9u});
    b.Op(kOpVariable, {7u, 10u, kScInput});
    b.Op(kOpVariable, {8u, 12u, kScOutput});
    if (split_location)
    {
        b.Op(kOpVariable, {16u, 13u, kScOutput});
        b.Op(kOpVariable, {17u, 14u, kScOutput});
    }
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    b.Op(kOpLoad, {6u, 21u, 10u});
    if (position_size == 4u)
    {
        b.Op(kOpStore, {12u, 21u});
    }
    else
    {
        b.Op(kOpVectorShuffle, {9u, 22u, 21u, 21u, 0u, 1u, 2u});
        b.Op(kOpStore, {12u, 22u});
    }
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Colour = Input Location 0.
SpirvBuilder BuildPassFS()
{
    SpirvBuilder b(40);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, 0u, 20u, 21u});
    b.Op(kOpDecorate, {20u, kDecLocation, 0u});
    b.Op(kOpDecorate, {21u, kDecLocation, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {15u, kScInput, 6u});
    b.Op(kOpTypePointer, {16u, kScOutput, 6u});
    b.Op(kOpVariable, {15u, 20u, kScInput});
    b.Op(kOpVariable, {16u, 21u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {30u});
    b.Op(kOpLoad, {6u, 32u, 20u});
    b.Op(kOpStore, {21u, 32u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// The render pass clears to 0 and the shaders write nothing but 0, or a position
// without a w: every pixel must stay 0.
void TestNoHeapBytesInImage(const char* what, const SpirvBuilder& vs, const SpirvBuilder& fs)
{
    VkTestEnv env;
    env.Init();
    Pipe pipe;
    pipe.Create(env.dev, vs, fs);
    HostBuffer vb;
    UploadFullTriangle(vb, env.dev);
    OffscreenTarget rt;
    rt.Create(env.dev, 4u, 4u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    rt.FillArgb(kRed);
    const Cost c = DrawOnce(env, rt, pipe.pipe, pipe.layout, 0, vb, 3u);
    EXPECT_TRUE(c.result == gfx::VkResult::Success);
    if (PixelsNot(rt, 0u) != 0u)
        std::fprintf(stderr, "%s: pixel (0,0) is %08x, (3,3) is %08x\n", what, rt.ReadPixelArgb(0, 0),
                     rt.ReadPixelArgb(3, 3));
    EXPECT_EQ(PixelsNot(rt, 0u), 0u);
    rt.Destroy(env.dev);
    vb.Destroy(env.dev);
    pipe.Destroy(env.dev);
    env.Destroy();
}

// ===========================================================================
// 6. The work budget counts triangles, not only vertices
// ===========================================================================
void TestCachedTrianglesArePaidFor()
{
    VkTestEnv env;
    env.Init();
    Pipe pipe;
    pipe.Create(env.dev, BuildWhiteFS());
    // Off the target: such a triangle costs its set-up and no pixel.
    const float corners[12] = {5.0f, 5.0f, 0.0f, 1.0f, 6.0f, 5.0f, 0.0f, 1.0f, 5.0f, 6.0f, 0.0f, 1.0f};
    HostBuffer vb;
    vb.Create(env.dev, sizeof(corners));
    vb.Upload(corners, sizeof(corners));
    constexpr u32 kTriangles = 50000;
    std::vector<u16> indices;
    for (u32 t = 0; t < kTriangles; ++t)
        indices.insert(indices.end(), {u16{0}, u16{1}, u16{2}});
    HostBuffer ib;
    ib.Create(env.dev, indices.size() * sizeof(u16));
    ib.Upload(indices.data(), indices.size() * sizeof(u16));
    OffscreenTarget rt;
    rt.Create(env.dev, 4u, 4u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    const u32 runs = gfx::internal::g_spirv_entry_point_executions;
    g_kill_checks = 0;
    const gfx::VkResult r = SubmitOne(env, 0,
                                      [&](gfx::VkCommandBuffer cb)
                                      {
                                          const gfx::VkRect2D area{{0, 0}, {rt.w, rt.h}};
                                          const u64 off = 0;
                                          gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, gfx::VkClearColorValue{});
                                          gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe.pipe);
                                          gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
                                          gfx::VkCmdBindIndexBuffer(cb, ib.buf, 0u, gfx::VkIndexType::Uint16);
                                          gfx::VkCmdDrawIndexed(cb, kTriangles * 3u, 1u, 0u, 0, 0u);
                                          gfx::VkCmdEndRenderPass(cb);
                                      });
    EXPECT_TRUE(r == gfx::VkResult::Success);
    EXPECT_EQ(PixelsNot(rt, 0u), 0u);
    EXPECT_EQ(gfx::internal::g_spirv_entry_point_executions - runs, 3u); // the other vertices were cached
    // The kill flag is looked at every 65536 units of work.
    const u64 checks = g_kill_checks.load();
    const u64 wanted = static_cast<u64>(kTriangles) * 64u / gfx::internal::kReplayWorkPerKillCheck;
    if (checks < wanted)
        std::fprintf(stderr, "%u triangles: %llu kill checks, %llu wanted\n", kTriangles,
                     static_cast<unsigned long long>(checks), static_cast<unsigned long long>(wanted));
    EXPECT_TRUE(checks >= wanted);
    rt.Destroy(env.dev);
    ib.Destroy(env.dev);
    vb.Destroy(env.dev);
    pipe.Destroy(env.dev);
    env.Destroy();
}

} // namespace

int main()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto proc = std::make_unique<duetos::core::Process>();
    proc->pid = 7u;
    g_host_current_process = proc.get();
    TestAllocationsPerDraw("plain", BuildWhiteFS());
    TestAllocationsPerDraw("derivative", BuildDerivativeFS());
    TestTexturedDrawLocks();
    TestAllocationFailures(BuildWhiteFS());
    TestAllocationFailures(BuildDerivativeFS());
    TestTwoThreadsOnePipeline();
    TestNoHeapBytesInImage("two outputs at one Location", BuildPartialVS(4u, true), BuildPassFS());
    TestNoHeapBytesInImage("two outputs at one Location, 2x2 quads", BuildPartialVS(4u, true), BuildDerivativeFS(true));
    TestNoHeapBytesInImage("a position without w", BuildPartialVS(3u, false), BuildWhiteFS());
    TestCachedTrianglesArePaidFor();
    g_host_current_process = nullptr;
    CheckZeroLeaks(live_before);
    return duetos_host_test::finish_main("vk_draw_arena");
}
