// tests/host/test_vulkan_program_pixels.cpp
//
// An ordinary Vulkan 1.0 program, drawn end to end: the shipping vulkan-1.dll
// source (vulkan_1_host.c) -> SYS_VK_CALL dispatch (syscall_vk.cpp) -> the
// in-kernel ICD. Each picture is a few pixels large and every pixel is checked.
//
// The structures below are written from the Vulkan specification (x86-64
// layout), not from the DLL, so an offset the DLL reads wrongly shows.

#include "vk_icd_harness.h"

#include "arch/x86_64/traps.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "subsystems/win32/window_syscall.h"
#include "syscall/syscall.h"
#include "syscall/syscall_vk.h"

#include <atomic>
#include <string>
#include <thread>

namespace duetos::core
{
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::drivers::video
{
void CompositorLock() {}
void CompositorUnlock() {}
bool DesktopOwnsScreen()
{
    return false;
}
void DesktopCompose(u32, const char*) {}
void FramebufferDropSnapshot() {}
u32* WindowSwapPresentBuffer(WindowHandle, u32* new_pixels, u32, u32, u32*, u32*)
{
    return new_pixels;
}
const Theme& ThemeCurrent()
{
    static const Theme theme{};
    return theme;
}
} // namespace duetos::drivers::video

namespace duetos::subsystems::win32
{
u32 HwndToCompositorHandleForCaller(u64, u64)
{
    return drivers::video::kWindowInvalid;
}
} // namespace duetos::subsystems::win32

namespace duetos::subsystems::graphics
{
GraphicsStats GraphicsStatsRead()
{
    return GraphicsStats{};
}
} // namespace duetos::subsystems::graphics

extern "C" long long duet_vk_host_call(long long op, long long rdx, long long r10, long long r8, long long r9)
{
    duetos::arch::TrapFrame frame{};
    frame.rdi = static_cast<duetos::u64>(op);
    frame.rdx = static_cast<duetos::u64>(rdx);
    frame.r10 = static_cast<duetos::u64>(r10);
    frame.r8 = static_cast<duetos::u64>(r8);
    frame.r9 = static_cast<duetos::u64>(r9);
    duetos::syscall::DoVkCall(&frame);
    return static_cast<long long>(frame.rax);
}

// ---------------------------------------------------------------------------
// What a program sees: vulkan.h, reduced to what is used here.
// ---------------------------------------------------------------------------
namespace app
{
using duetos::i32;
using duetos::u32;
using duetos::u64;
using H = unsigned long long; // every handle
struct Rect
{
    i32 x, y;
    u32 w, h;
};
struct Viewport
{
    float x, y, w, h, z0, z1;
};
struct StageInfo
{
    u32 sType;
    const void* pNext;
    u32 flags, stage;
    H module;
    const char* name;
    const void* spec;
};
struct VertexBinding
{
    u32 binding, stride, rate;
};
struct VertexAttribute
{
    u32 location, binding, format, offset;
};
struct VertexInput
{
    u32 sType;
    const void* pNext;
    u32 flags, bindingCount;
    const VertexBinding* bindings;
    u32 attributeCount;
    const VertexAttribute* attributes;
};
struct InputAssembly
{
    u32 sType;
    const void* pNext;
    u32 flags, topology, restart;
};
struct ViewportState
{
    u32 sType;
    const void* pNext;
    u32 flags, viewportCount;
    const Viewport* viewports;
    u32 scissorCount;
    const Rect* scissors;
};
struct Rasterization
{
    u32 sType;
    const void* pNext;
    u32 flags, depthClamp, discard, polygonMode, cull, frontFace, depthBias;
    float biasConstant, biasClamp, biasSlope, lineWidth;
};
struct Multisample
{
    u32 sType;
    const void* pNext;
    u32 flags, samples, sampleShading;
    float minSampleShading;
    const u32* mask;
    u32 alphaToCoverage, alphaToOne;
};
struct StencilFace
{
    u32 failOp, passOp, depthFailOp, compareOp, compareMask, writeMask, reference;
};
struct DepthStencil
{
    u32 sType;
    const void* pNext;
    u32 flags, depthTest, depthWrite, compareOp, boundsTest, stencilTest;
    StencilFace front, back;
    float minBounds, maxBounds;
};
struct BlendAttachment
{
    u32 enable, srcColor, dstColor, colorOp, srcAlpha, dstAlpha, alphaOp, writeMask;
};
struct ColorBlend
{
    u32 sType;
    const void* pNext;
    u32 flags, logicOpEnable, logicOp, attachmentCount;
    const BlendAttachment* attachments;
    float constants[4];
};
struct Dynamic
{
    u32 sType;
    const void* pNext;
    u32 flags, count;
    const u32* states;
};
struct GraphicsPipelineInfo
{
    u32 sType;
    const void* pNext;
    u32 flags, stageCount;
    const StageInfo* stages;
    const VertexInput* vertexInput;
    const InputAssembly* inputAssembly;
    const void* tessellation;
    const ViewportState* viewport;
    const Rasterization* rasterization;
    const Multisample* multisample;
    const DepthStencil* depthStencil;
    const ColorBlend* colorBlend;
    const Dynamic* dynamic;
    H layout, renderPass;
    u32 subpass;
    H basePipeline;
    i32 baseIndex;
};
static_assert(sizeof(GraphicsPipelineInfo) == 144);
static_assert(sizeof(DepthStencil) == 104);
static_assert(sizeof(BlendAttachment) == 32);
struct RenderPassBegin
{
    u32 sType;
    const void* pNext;
    H renderPass, framebuffer;
    Rect area;
    u32 clearCount;
    const float* clears;
};
struct BufferImageCopy
{
    u64 bufferOffset;
    u32 bufferRowLength, bufferImageHeight;
    u32 aspect, mipLevel, baseLayer, layerCount;
    i32 x, y, z;
    u32 w, h, d;
};
static_assert(sizeof(BufferImageCopy) == 56);
struct SubmitInfo
{
    u32 sType;
    const void* pNext;
    u32 waitCount;
    const void *waits, *waitStages;
    u32 cbCount;
    const H* cbs;
    u32 signalCount;
    const void* signals;
};
static_assert(sizeof(SubmitInfo) == 72);
} // namespace app

extern "C"
{
    using app::H;
    int vkCreateInstance(const void*, const void*, H*);
    void vkDestroyInstance(H, const void*);
    int vkEnumeratePhysicalDevices(H, unsigned*, H*);
    int vkCreateDevice(H, const void*, const void*, H*);
    void vkDestroyDevice(H, const void*);
    void vkGetDeviceQueue(H, unsigned, unsigned, H*);
    int vkCreateShaderModule(H, const void*, const void*, H*);
    void vkDestroyShaderModule(H, H, const void*);
    int vkCreatePipelineLayout(H, const void*, const void*, H*);
    void vkDestroyPipelineLayout(H, H, const void*);
    int vkCreateGraphicsPipelines(H, H, unsigned, const void*, const void*, H*);
    void vkDestroyPipeline(H, H, const void*);
    int vkCreateCommandPool(H, const void*, const void*, H*);
    void vkDestroyCommandPool(H, H, const void*);
    int vkAllocateCommandBuffers(H, const void*, H*);
    void vkFreeCommandBuffers(H, H, unsigned, const H*);
    int vkBeginCommandBuffer(H, const void*);
    int vkEndCommandBuffer(H);
    int vkQueueSubmit(H, unsigned, const void*, H);
    void vkCmdBeginRenderPass(H, const void*, unsigned);
    void vkCmdEndRenderPass(H);
    void vkCmdBindPipeline(H, unsigned, H);
    void vkCmdBindVertexBuffers(H, unsigned, unsigned, const H*, const unsigned long long*);
    void vkCmdBindIndexBuffer(H, H, unsigned long long, unsigned);
    void vkCmdDraw(H, unsigned, unsigned, unsigned, unsigned);
    void vkCmdDrawIndexed(H, unsigned, unsigned, unsigned, int, unsigned);
    void vkCmdSetViewport(H, unsigned, unsigned, const void*);
    void vkCmdSetScissor(H, unsigned, unsigned, const void*);
    void vkCmdCopyBufferToImage(H, H, H, unsigned, unsigned, const void*);
}

namespace
{

constexpr u16 kOpConvertSToF = 111;
constexpr u16 kOpFAdd = 129;
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpCompositeExtract = 81;
constexpr u32 kBuiltInInstanceIndex = 43;

constexpr u32 kFmtRgba8Unorm = 37;
constexpr u32 kFmtR32Uint = 98;
constexpr u32 kFmtRg32f = 103;
constexpr u32 kFmtRgb32f = 106;
constexpr u32 kFmtRgba32f = 109;

constexpr u32 kRed = 0xFFFF0000u;
constexpr u32 kGreen = 0xFF00FF00u;
constexpr u32 kBlue = 0xFF0000FFu;
constexpr u32 kWhite = 0xFFFFFFFFu;
constexpr u32 kBlack = 0xFF000000u;

// Position = Location 0 (vec4), Location 0 out = Location 1 in (vec4).
// With `move_by_instance`, x += float(gl_InstanceIndex).
SpirvBuilder BuildColorVS(bool move_by_instance)
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, 0u, 10u, 11u, 12u, 13u, 16u});
    b.Op(kOpDecorate, {10u, kDecLocation, 0u});
    b.Op(kOpDecorate, {11u, kDecLocation, 1u});
    b.Op(kOpDecorate, {12u, kDecBuiltIn, 0u});
    b.Op(kOpDecorate, {13u, kDecLocation, 0u});
    b.Op(kOpDecorate, {16u, kDecBuiltIn, kBuiltInInstanceIndex});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeInt, {9u, 32u, 1u});
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    b.Op(kOpTypePointer, {17u, kScInput, 9u});
    b.Op(kOpVariable, {7u, 10u, kScInput});
    b.Op(kOpVariable, {7u, 11u, kScInput});
    b.Op(kOpVariable, {8u, 12u, kScOutput});
    b.Op(kOpVariable, {8u, 13u, kScOutput});
    b.Op(kOpVariable, {17u, 16u, kScInput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    b.Op(kOpLoad, {6u, 21u, 10u});
    b.Op(kOpLoad, {6u, 22u, 11u});
    if (move_by_instance)
    {
        b.Op(kOpLoad, {9u, 23u, 16u});
        b.Op(kOpConvertSToF, {5u, 24u, 23u});
        b.Op(kOpCompositeExtract, {5u, 25u, 21u, 0u});
        b.Op(kOpCompositeExtract, {5u, 26u, 21u, 1u});
        b.Op(kOpCompositeExtract, {5u, 27u, 21u, 2u});
        b.Op(kOpCompositeExtract, {5u, 28u, 21u, 3u});
        b.Op(kOpFAdd, {5u, 29u, 25u, 24u});
        b.Op(kOpCompositeConstruct, {6u, 30u, 29u, 26u, 27u, 28u});
        b.Op(kOpStore, {12u, 30u});
    }
    else
    {
        b.Op(kOpStore, {12u, 21u});
    }
    b.Op(kOpStore, {13u, 22u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Colour = Location 0 in.
SpirvBuilder BuildColorFS()
{
    SpirvBuilder b(32);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, 0u, 10u, 11u});
    b.Op(kOpDecorate, {10u, kDecLocation, 0u});
    b.Op(kOpDecorate, {11u, kDecLocation, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    b.Op(kOpVariable, {7u, 10u, kScInput});
    b.Op(kOpVariable, {8u, 11u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    b.Op(kOpLoad, {6u, 21u, 10u});
    b.Op(kOpStore, {11u, 21u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

struct Vertex
{
    float x, y, z, w;
    float r, g, b, a;
};

struct Rgba
{
    float r, g, b, a;
};
constexpr Rgba kR{1, 0, 0, 1}, kG{0, 1, 0, 1}, kB{0, 0, 1, 1}, kW{1, 1, 1, 1};

Vertex V(float x, float y, float z, Rgba c)
{
    return Vertex{x, y, z, 1.0f, c.r, c.g, c.b, c.a};
}

// The four corners of a clip-space rectangle: top-left, top-right, bottom-left,
// bottom-right (Vulkan's y points down).
std::vector<Vertex> Corners(float x0, float y0, float x1, float y1, float z, Rgba c)
{
    return {V(x0, y0, z, c), V(x1, y0, z, c), V(x0, y1, z, c), V(x1, y1, z, c)};
}

// Everything a pipeline is made of, with the values most programs use.
struct PipeDesc
{
    std::vector<app::VertexBinding> bindings{{0u, sizeof(Vertex), 0u}};
    std::vector<app::VertexAttribute> attributes{{0u, 0u, kFmtRgba32f, 0u}, {1u, 0u, kFmtRgba32f, 16u}};
    app::InputAssembly ia{20u, nullptr, 0u, 3u, 0u};
    app::Viewport viewport{0, 0, 0, 0, 0, 1};
    app::Rect scissor{0, 0, 0, 0};
    app::Rasterization rs{23u, nullptr, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0, 0, 0, 1};
    app::Multisample ms{24u, nullptr, 0u, 1u, 0u, 0, nullptr, 0u, 0u};
    app::DepthStencil ds{25u, nullptr, 0u, 0u, 0u, 1u, 0u, 0u, {0, 0, 0, 7, 255, 255, 0}, {0, 0, 0, 7, 255, 255, 0},
                         0,   1};
    std::vector<app::BlendAttachment> blend{{0u, 1u, 0u, 0u, 1u, 0u, 0u, 0xFu}};
    app::ColorBlend cb{26u, nullptr, 0u, 0u, 0u, 1u, nullptr, {0, 0, 0, 0}};
    std::vector<u32> dynamic;
    bool with_depth_stencil = true;
};

struct Scene
{
    H inst = 0, phys = 0, dev = 0, queue = 0, pool = 0, layout = 0, vs = 0, vs_inst = 0, fs = 0;
    OffscreenTarget rt;
    std::vector<HostBuffer> buffers;
    std::vector<H> pipes;
    u32 size = 0;

    explicit Scene(u32 n) : size(n)
    {
        EXPECT_EQ(vkCreateInstance(nullptr, nullptr, &inst), 0);
        unsigned one = 1;
        EXPECT_EQ(vkEnumeratePhysicalDevices(inst, &one, &phys), 0);
        EXPECT_EQ(vkCreateDevice(phys, nullptr, nullptr, &dev), 0);
        vkGetDeviceQueue(dev, 0, 0, &queue);
        EXPECT_EQ(vkCreateCommandPool(dev, nullptr, nullptr, &pool), 0);
        EXPECT_EQ(vkCreatePipelineLayout(dev, nullptr, nullptr, &layout), 0);
        vs = Module(BuildColorVS(false));
        vs_inst = Module(BuildColorVS(true));
        fs = Module(BuildColorFS());
        rt.Create(dev, n, n, gfx::internal::kVkFormatB8G8R8A8Unorm);
    }
    ~Scene()
    {
        for (HostBuffer& b : buffers)
            b.Destroy(dev);
        for (H p : pipes)
            vkDestroyPipeline(dev, p, nullptr);
        rt.Destroy(dev);
        for (H m : {vs, vs_inst, fs})
            vkDestroyShaderModule(dev, m, nullptr);
        vkDestroyPipelineLayout(dev, layout, nullptr);
        vkDestroyCommandPool(dev, pool, nullptr);
        vkDestroyDevice(dev, nullptr);
        vkDestroyInstance(inst, nullptr);
    }
    H Module(const SpirvBuilder& b)
    {
        struct
        {
            u32 sType;
            const void* pNext;
            u32 flags;
            u64 codeSize;
            const u32* code;
        } ci{16u, nullptr, 0u, b.ByteSize(), b.Data()};
        H out = 0;
        EXPECT_EQ(vkCreateShaderModule(dev, &ci, nullptr, &out), 0);
        return out;
    }
    template <typename T> H Buffer(const std::vector<T>& data)
    {
        HostBuffer b;
        b.Create(dev, data.size() * sizeof(T));
        b.Upload(data.data(), data.size() * sizeof(T));
        buffers.push_back(b);
        return b.buf;
    }
    // A VkGraphicsPipelineCreateInfo and everything it points to.
    struct Built
    {
        app::StageInfo stages[2];
        app::VertexInput vi;
        app::Viewport vp;
        app::Rect sc;
        app::ViewportState vp_state;
        app::ColorBlend cb;
        app::Dynamic dyn;
    };
    app::GraphicsPipelineInfo Build(const PipeDesc& d, bool by_instance, Built* b) const
    {
        b->stages[0] = {18u, nullptr, 0u, 0x01u, by_instance ? vs_inst : vs, "main", nullptr};
        b->stages[1] = {18u, nullptr, 0u, 0x10u, fs, "main", nullptr};
        b->vi = {19u,
                 nullptr,
                 0u,
                 static_cast<u32>(d.bindings.size()),
                 d.bindings.data(),
                 static_cast<u32>(d.attributes.size()),
                 d.attributes.data()};
        b->vp = d.viewport;
        if (b->vp.w == 0.0f)
            b->vp.w = b->vp.h = static_cast<float>(size);
        b->sc = d.scissor;
        if (b->sc.w == 0u)
            b->sc.w = b->sc.h = size;
        b->vp_state = {22u, nullptr, 0u, 1u, &b->vp, 1u, &b->sc};
        b->cb = d.cb;
        b->cb.attachments = d.blend.data();
        b->cb.attachmentCount = static_cast<u32>(d.blend.size());
        b->dyn = {27u, nullptr, 0u, static_cast<u32>(d.dynamic.size()), d.dynamic.data()};
        return app::GraphicsPipelineInfo{28u,
                                         nullptr,
                                         0u,
                                         2u,
                                         b->stages,
                                         &b->vi,
                                         &d.ia,
                                         nullptr,
                                         &b->vp_state,
                                         &d.rs,
                                         &d.ms,
                                         d.with_depth_stencil ? &d.ds : nullptr,
                                         &b->cb,
                                         d.dynamic.empty() ? nullptr : &b->dyn,
                                         layout,
                                         rt.rp,
                                         0u,
                                         0u,
                                         -1};
    }
    // Returns the DLL's VkResult; a pipeline that was made is kept until the end.
    int TryPipeline(const PipeDesc& d, H* out, bool by_instance = false)
    {
        Built built;
        const app::GraphicsPipelineInfo info = Build(d, by_instance, &built);
        *out = 0;
        const int r = vkCreateGraphicsPipelines(dev, 0, 1u, &info, nullptr, out);
        if (*out != 0)
            pipes.push_back(*out);
        return r;
    }
    H Pipeline(const PipeDesc& d, bool by_instance = false)
    {
        H out = 0;
        EXPECT_EQ(TryPipeline(d, &out, by_instance), 0);
        return out;
    }
    // One render pass over a black target; then the target holds the picture.
    template <typename Record> int Frame(Record record)
    {
        return Commands(
            [&](H cb)
            {
                const float black[4] = {0, 0, 0, 1};
                const app::RenderPassBegin bi{43u, nullptr, rt.rp, rt.fb, {0, 0, size, size}, 1u, black};
                vkCmdBeginRenderPass(cb, &bi, 0);
                record(cb);
                vkCmdEndRenderPass(cb);
            });
    }
    template <typename Record> int Commands(Record record)
    {
        struct
        {
            u32 sType;
            const void* pNext;
            H pool;
            u32 level, count;
        } ai{40u, nullptr, pool, 0u, 1u};
        H cb = 0;
        EXPECT_EQ(vkAllocateCommandBuffers(dev, &ai, &cb), 0);
        EXPECT_EQ(vkBeginCommandBuffer(cb, nullptr), 0);
        record(cb);
        EXPECT_EQ(vkEndCommandBuffer(cb), 0);
        app::SubmitInfo si{};
        si.sType = 4u;
        si.cbCount = 1u;
        si.cbs = &cb;
        const int r = vkQueueSubmit(queue, 1u, &si, 0);
        vkFreeCommandBuffers(dev, pool, 1u, &cb);
        return r;
    }
    // The picture as rows of letters: '.' black, R G B W, '?' anything else.
    std::string Picture() const
    {
        std::string s;
        for (u32 y = 0; y < size; ++y)
        {
            for (u32 x = 0; x < size; ++x)
            {
                const u32 p = rt.ReadPixelArgb(x, y);
                s += p == kBlack   ? '.'
                     : p == kRed   ? 'R'
                     : p == kGreen ? 'G'
                     : p == kBlue  ? 'B'
                     : p == kWhite ? 'W'
                                   : '?';
            }
            s += y + 1u < size ? "/" : "";
        }
        return s;
    }
};

#define EXPECT_PICTURE(scene, want)                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        const std::string got_ = (scene).Picture();                                                                    \
        if (got_ != (want))                                                                                            \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FAIL: picture %s, want %s\n", __FILE__, __LINE__, got_.c_str(), want);        \
            ++::duetos_host_test::failure_count();                                                                     \
        }                                                                                                              \
    } while (0)

const unsigned long long kZeroOffset[4] = {};

// ===========================================================================
// 1. Indexed draws run the shaders
// ===========================================================================
void TestIndexedQuad()
{
    Scene s(4);
    const H pipe = s.Pipeline(PipeDesc{});
    // Vertex 0 is a decoy, so an ignored vertexOffset or index shows.
    std::vector<Vertex> verts = Corners(-1, -1, 1, 1, 0.5f, kG);
    verts.insert(verts.begin(), V(0, 0, 0, kR));
    const H vb = s.Buffer(verts);
    // Index 0 of each buffer is a decoy for firstIndex.
    const H ib16 = s.Buffer(std::vector<u16>{0xFFFFu, 0u, 1u, 2u, 2u, 1u, 3u});
    const H ib32 = s.Buffer(std::vector<u32>{0xFFFFFFFFu, 0u, 1u, 2u, 2u, 1u, 3u});
    for (const bool wide : {false, true})
    {
        for (const bool by_offset : {false, true})
        {
            const u32 painted = gfx::internal::g_shader_raster_draws_painted;
            EXPECT_EQ(s.Frame(
                          [&](H cb)
                          {
                              vkCmdBindPipeline(cb, 0, pipe);
                              vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                              vkCmdBindIndexBuffer(cb, wide ? ib32 : ib16, by_offset ? (wide ? 4u : 2u) : 0u, wide);
                              vkCmdDrawIndexed(cb, 6, 1, by_offset ? 0u : 1u, 1, 0);
                          }),
                      0);
            EXPECT_EQ(gfx::internal::g_shader_raster_draws_painted, painted + 1u);
            EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
        }
    }
    // Two colours show which corner is which.
    std::vector<Vertex> two = Corners(-1, -1, 0, 1, 0.5f, kR);
    const std::vector<Vertex> right = Corners(0, -1, 1, 1, 0.5f, kB);
    two.insert(two.end(), right.begin(), right.end());
    const H vb2 = s.Buffer(two);
    const H ib2 = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, pipe);
                      vkCmdBindVertexBuffers(cb, 0, 1, &vb2, kZeroOffset);
                      vkCmdBindIndexBuffer(cb, ib2, 0u, 0u);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 4, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "RRBB/RRBB/RRBB/RRBB");
}

// Counts, starts and offsets a program may pass whatever its buffers hold.
void TestIndexedDrawHostileNumbers()
{
    Scene s(4);
    const H pipe = s.Pipeline(PipeDesc{});
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    const H odd = s.Buffer(std::vector<u8>{0, 0, 0, 1, 0, 2, 0, 2, 0, 1, 0, 3, 0});
    auto draw = [&](H indices, u64 offset, u32 type, u32 count, u32 first, i32 voff)
    {
        return s.Frame(
            [&](H cb)
            {
                vkCmdBindPipeline(cb, 0, pipe);
                vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                vkCmdBindIndexBuffer(cb, indices, offset, type);
                vkCmdDrawIndexed(cb, count, 1, first, voff, 0);
            });
    };
    // Nothing to draw.
    for (const u32 count : {0u, 1u, 2u})
    {
        EXPECT_EQ(draw(ib, 0, 0, count, 0, 0), 0);
        EXPECT_PICTURE(s, "..../..../..../....");
    }
    // A count beyond the buffer draws what the buffer holds.
    for (const u32 count : {6u, 7u, 0x7FFFFFFFu, 0xFFFFFFFFu})
    {
        EXPECT_EQ(draw(ib, 0, 0, count, 0, 0), 0);
        EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
    }
    // Starts at, past and far past the end; first + count wraps.
    for (const u32 first : {6u, 7u, 0x80000000u, 0xFFFFFFFFu})
    {
        EXPECT_EQ(draw(ib, 0, 0, 6, first, 0), 0);
        EXPECT_PICTURE(s, "..../..../..../....");
    }
    for (const u64 offset : {12ull, 13ull, 0xFFFFFFFFFFFFFFFFull})
    {
        EXPECT_EQ(draw(ib, offset, 0, 6, 0, 0), 0);
        EXPECT_PICTURE(s, "..../..../..../....");
    }
    // Vertices outside the buffer read as zero: no pixel, and no read past it.
    for (const i32 voff : {-1, 1000000, static_cast<i32>(0x80000000u), 0x7FFFFFFF})
        EXPECT_EQ(draw(ib, 0, 0, 6, 0, voff), 0);
    EXPECT_PICTURE(s, "..../..../..../....");
    // An odd byte offset.
    EXPECT_EQ(draw(odd, 1, 0, 6, 0, 0), 0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
}

// ===========================================================================
// 2. Depth test, culling, blending
// ===========================================================================
void DrawTwoQuads(Scene& s, H pipe, H first, H second, H ib)
{
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, pipe);
                      vkCmdBindIndexBuffer(cb, ib, 0, 0);
                      vkCmdBindVertexBuffers(cb, 0, 1, &first, kZeroOffset);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      vkCmdBindVertexBuffers(cb, 0, 1, &second, kZeroOffset);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                  }),
              0);
}

void TestDepthTest()
{
    Scene s(4);
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    const H near_red = s.Buffer(Corners(-1, -1, 1, 1, 0.2f, kR));
    const H far_green = s.Buffer(Corners(-1, -1, 1, 1, 0.8f, kG));
    PipeDesc d;
    d.ds.depthTest = 1;
    d.ds.depthWrite = 1;
    const H less = s.Pipeline(d);
    DrawTwoQuads(s, less, near_red, far_green, ib);
    EXPECT_PICTURE(s, "RRRR/RRRR/RRRR/RRRR");
    DrawTwoQuads(s, less, far_green, near_red, ib);
    EXPECT_PICTURE(s, "RRRR/RRRR/RRRR/RRRR");
    // Tested, not written.
    d.ds.depthWrite = 0;
    DrawTwoQuads(s, s.Pipeline(d), near_red, far_green, ib);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
    // The pipeline that is bound last decides.
    const H off = s.Pipeline(PipeDesc{});
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindIndexBuffer(cb, ib, 0, 0);
                      vkCmdBindPipeline(cb, 0, less);
                      vkCmdBindVertexBuffers(cb, 0, 1, &near_red, kZeroOffset);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      vkCmdBindPipeline(cb, 0, off);
                      vkCmdBindVertexBuffers(cb, 0, 1, &far_green, kZeroOffset);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
}

void TestCulling()
{
    Scene s(4);
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    // Top-left, bottom-left, top-right: counter-clockwise as seen on screen.
    const H ccw = s.Buffer(std::vector<u16>{0, 2, 1, 1, 2, 3});
    const H cw = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    struct Case
    {
        u32 cull, front;
        bool ccw_shows, cw_shows;
    };
    for (const Case& c : {Case{0, 0, true, true}, Case{2, 0, true, false}, Case{2, 1, false, true},
                          Case{1, 0, false, true}, Case{1, 1, true, false}, Case{3, 0, false, false}})
    {
        PipeDesc d;
        d.rs.cull = c.cull;
        d.rs.frontFace = c.front;
        const H pipe = s.Pipeline(d);
        for (const bool is_ccw : {true, false})
        {
            EXPECT_EQ(s.Frame(
                          [&](H cb)
                          {
                              vkCmdBindPipeline(cb, 0, pipe);
                              vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                              vkCmdBindIndexBuffer(cb, is_ccw ? ccw : cw, 0, 0);
                              vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                          }),
                      0);
            const bool shows = is_ccw ? c.ccw_shows : c.cw_shows;
            EXPECT_PICTURE(s, shows ? "GGGG/GGGG/GGGG/GGGG" : "..../..../..../....");
        }
    }
}

void TestBlending()
{
    Scene s(4);
    PipeDesc d;
    d.blend[0] = {1u, 6u, 7u, 0u, 1u, 7u, 0u, 0xFu}; // src-alpha, one-minus-src-alpha
    const H pipe = s.Pipeline(d);
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, Rgba{1, 1, 1, 0.5f}));
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, pipe);
                      vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                      vkCmdBindIndexBuffer(cb, ib, 0, 0);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                  }),
              0);
    // Half white over black, once per pixel: the shared edge is drawn once too.
    for (u32 y = 0; y < 4; ++y)
        for (u32 x = 0; x < 4; ++x)
        {
            const u32 r = (s.rt.ReadPixelArgb(x, y) >> 16) & 0xFFu;
            if (r < 126u || r > 129u)
                std::fprintf(stderr, "pixel %u,%u red %u\n", x, y, r);
            EXPECT_TRUE(r >= 126u && r <= 129u);
        }
    // Only the green channel is written.
    PipeDesc mask;
    mask.blend[0].writeMask = 0x2u;
    const H white = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kW));
    const H mask_pipe = s.Pipeline(mask);
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, mask_pipe);
                      vkCmdBindVertexBuffers(cb, 0, 1, &white, kZeroOffset);
                      vkCmdBindIndexBuffer(cb, ib, 0, 0);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
}

// ===========================================================================
// 3. Strips, fans, restart, instances
// ===========================================================================
void TestStripsAndFans()
{
    Scene s(4);
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    PipeDesc d;
    d.ia.topology = 4u; // strip
    d.rs.cull = 2u;     // both triangles of the strip face the same way
    d.rs.frontFace = 1u;
    const H strip = s.Pipeline(d);
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, strip);
                      vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                      vkCmdDraw(cb, 4, 1, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
    d.ia.topology = 5u; // fan: around the first vertex, clockwise
    const H fan = s.Pipeline(d);
    const H ib = s.Buffer(std::vector<u32>{0, 1, 3, 2});
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, fan);
                      vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                      vkCmdBindIndexBuffer(cb, ib, 0, 1);
                      vkCmdDrawIndexed(cb, 4, 1, 0, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");

    // 0xFFFF ends a strip: two separate columns, nothing between them.
    std::vector<Vertex> cols = Corners(-1, -1, -0.5f, 1, 0.5f, kR);
    const std::vector<Vertex> last = Corners(0.5f, -1, 1, 1, 0.5f, kB);
    cols.insert(cols.end(), last.begin(), last.end());
    const H cols_vb = s.Buffer(cols);
    PipeDesc r;
    r.ia.topology = 4u;
    r.ia.restart = 1u;
    const H restart = s.Pipeline(r);
    const H rib16 = s.Buffer(std::vector<u16>{0, 1, 2, 3, 0xFFFF, 4, 5, 6, 7});
    const H rib32 = s.Buffer(std::vector<u32>{0, 1, 2, 3, 0xFFFFFFFFu, 4, 5, 6, 7});
    for (const bool wide : {false, true})
    {
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          vkCmdBindPipeline(cb, 0, restart);
                          vkCmdBindVertexBuffers(cb, 0, 1, &cols_vb, kZeroOffset);
                          vkCmdBindIndexBuffer(cb, wide ? rib32 : rib16, 0, wide);
                          vkCmdDrawIndexed(cb, 9, 1, 0, 0, 0);
                      }),
                  0);
        EXPECT_PICTURE(s, "R..B/R..B/R..B/R..B");
    }
}

void TestInstances()
{
    Scene s(4);
    // One unit of clip space per instance: two columns of pixels.
    const H by_index = s.Pipeline(PipeDesc{}, /*by_instance=*/true);
    const H vb = s.Buffer(Corners(-1, -1, -0.5f, 1, 0.5f, kG));
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    auto frame = [&](u32 instances, u32 first, bool indexed)
    {
        return s.Frame(
            [&](H cb)
            {
                vkCmdBindPipeline(cb, 0, by_index);
                vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                vkCmdBindIndexBuffer(cb, ib, 0, 0);
                if (indexed)
                    vkCmdDrawIndexed(cb, 6, instances, 0, 0, first);
                else
                    vkCmdDraw(cb, 3, instances, 0, first);
            });
    };
    EXPECT_EQ(frame(2, 0, true), 0);
    EXPECT_PICTURE(s, "G.G./G.G./G.G./G.G.");
    EXPECT_EQ(frame(1, 1, true), 0);
    EXPECT_PICTURE(s, "..G./..G./..G./..G.");
    EXPECT_EQ(frame(0, 0, true), 0);
    EXPECT_PICTURE(s, "..../..../..../....");
    EXPECT_EQ(frame(0, 0, false), 0);
    EXPECT_PICTURE(s, "..../..../..../....");
    EXPECT_EQ(frame(2, 0, false), 0);
    EXPECT_EQ(s.rt.ReadPixelArgb(0, 0), kGreen);
    EXPECT_EQ(s.rt.ReadPixelArgb(2, 0), kGreen);
    // The kernel op itself reads 0 instances as none, whoever calls it.
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, by_index);
                      vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                      vkCmdBindIndexBuffer(cb, ib, 0, 0);
                      EXPECT_EQ(duet_vk_host_call(duetos::core::kVkOpCmdDrawIndexed, static_cast<long long>(cb),
                                                  6ll << 32, 0, 0),
                                1);
                  }),
              0);
    EXPECT_PICTURE(s, "..../..../..../....");
    // No limit on the instance count but the work budget of the submit.
    EXPECT_EQ(frame(0xFFFFFFFFu, 0, true), -4); // VK_ERROR_DEVICE_LOST

    // A binding that advances per instance, in a second buffer, as bytes.
    PipeDesc d;
    d.bindings = {{0u, sizeof(Vertex), 0u}, {1u, 4u, 1u}};
    d.attributes = {{0u, 0u, kFmtRgb32f, 0u}, {1u, 1u, kFmtRgba8Unorm, 0u}};
    const H per_instance = s.Pipeline(d, /*by_instance=*/true);
    const H colours = s.Buffer(std::vector<u8>{9, 9, 9, 9, 255, 0, 0, 255, 0, 0, 255, 255});
    const H both[2] = {vb, colours};
    const unsigned long long offsets[2] = {0, 4};
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, per_instance);
                      vkCmdBindVertexBuffers(cb, 0, 2, both, offsets);
                      vkCmdBindIndexBuffer(cb, ib, 0, 0);
                      vkCmdDrawIndexed(cb, 6, 2, 0, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "R.B./R.B./R.B./R.B.");
}

// ===========================================================================
// 4. Viewport and scissor
// ===========================================================================
void TestViewportAndScissor()
{
    Scene s(4);
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    // The triangle covers the corner at the top left.
    const H corner = s.Buffer(std::vector<Vertex>{V(-1, -1, 0.5f, kR), V(0, -1, 0.5f, kR), V(-1, 0, 0.5f, kR),
                                                  V(0, -1, 0.5f, kR), V(-1, 0, 0.5f, kR), V(0, 0, 0.5f, kR)});
    // Larger than clip space: must not leave the viewport.
    const H huge = s.Buffer(Corners(-3, -3, 3, 3, 0.5f, kB));
    PipeDesc d;
    d.viewport = {0, 0, 2, 4, 0, 1};
    const H left = s.Pipeline(d);
    PipeDesc dyn;
    dyn.dynamic = {0u, 1u};
    const H dynamic = s.Pipeline(dyn);
    auto quad = [&](H cb, H pipe, H buffer)
    {
        vkCmdBindPipeline(cb, 0, pipe);
        vkCmdBindVertexBuffers(cb, 0, 1, &buffer, kZeroOffset);
        vkCmdBindIndexBuffer(cb, ib, 0, 0);
    };
    for (const H buffer : {vb, huge})
    {
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          quad(cb, left, buffer);
                          vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      }),
                  0);
        EXPECT_PICTURE(s, buffer == vb ? "GG../GG../GG../GG.." : "BB../BB../BB../BB..");
    }
    auto with = [&](app::Viewport vp, app::Rect sc, H buffer, bool indexed)
    {
        return s.Frame(
            [&](H cb)
            {
                vkCmdSetViewport(cb, 0, 1, &vp);
                vkCmdSetScissor(cb, 0, 1, &sc);
                quad(cb, dynamic, buffer);
                if (indexed)
                    vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                else
                    vkCmdDraw(cb, 6, 1, 0, 0);
            });
    };
    const app::Rect all{0, 0, 4, 4};
    EXPECT_EQ(with({2, 1, 2, 2, 0, 1}, all, vb, true), 0);
    EXPECT_PICTURE(s, "..../..GG/..GG/....");
    EXPECT_EQ(with({0, 0, 4, 4, 0, 1}, all, corner, false), 0);
    EXPECT_PICTURE(s, "RR../RR../..../....");
    // Negative height: y points up.
    EXPECT_EQ(with({0, 4, 4, -4, 0, 1}, all, corner, false), 0);
    EXPECT_PICTURE(s, "..../..../RR../RR..");
    // Scissors: inside, "no limit", empty, off the target.
    EXPECT_EQ(with({0, 0, 4, 4, 0, 1}, {1, 1, 2, 1}, vb, true), 0);
    EXPECT_PICTURE(s, "..../.GG./..../....");
    EXPECT_EQ(with({0, 0, 4, 4, 0, 1}, {1, 0, 0x7FFFFFFFu, 0x7FFFFFFFu}, vb, true), 0);
    EXPECT_PICTURE(s, ".GGG/.GGG/.GGG/.GGG");
    EXPECT_EQ(with({0, 0, 4, 4, 0, 1}, {0, 0, 0xFFFFFFFFu, 0xFFFFFFFFu}, vb, true), 0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
    EXPECT_EQ(with({0, 0, 4, 4, 0, 1}, {0, 0, 0, 0}, vb, true), 0);
    EXPECT_PICTURE(s, "..../..../..../....");
    EXPECT_EQ(with({0, 0, 4, 4, 0, 1}, {0x7FFFFFFF, 0, 4, 4}, vb, true), 0);
    EXPECT_PICTURE(s, "..../..../..../....");
    // Numbers no display has: nothing is drawn, nothing breaks.
    const float inf = __builtin_inff();
    const float nan = __builtin_nanf("");
    for (const app::Viewport vp :
         {app::Viewport{nan, 0, 4, 4, 0, 1}, app::Viewport{0, 0, inf, 4, 0, 1}, app::Viewport{0, 0, 4, 4, nan, 1},
          app::Viewport{-3e38f, 0, 3e38f, 4, 0, 1}, app::Viewport{0, 0, 0, 4, 0, 1}, app::Viewport{0, 0, -4, 4, 0, 1}})
        EXPECT_EQ(with(vp, all, huge, true), 0);
    // The depth range of the viewport reaches the depth buffer.
    PipeDesc z = dyn;
    z.ds.depthTest = 1;
    z.ds.depthWrite = 1;
    const H zpipe = s.Pipeline(z);
    const H green = s.Buffer(Corners(-1, -1, 1, 1, 0.9f, kG));
    const H red = s.Buffer(Corners(-1, -1, 1, 1, 0.1f, kR));
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      const app::Viewport front{0, 0, 4, 4, 0.0f, 0.1f};
                      const app::Viewport back{0, 0, 4, 4, 0.5f, 1.0f};
                      vkCmdSetScissor(cb, 0, 1, &all);
                      vkCmdSetViewport(cb, 0, 1, &front);
                      quad(cb, zpipe, green);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      vkCmdSetViewport(cb, 0, 1, &back);
                      quad(cb, zpipe, red);
                      vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
}

// ===========================================================================
// 5. Uploads into a part of an image
// ===========================================================================
void TestCopyIntoRectangle()
{
    Scene s(4);
    const H tight = s.Buffer(std::vector<u32>{kRed, kGreen, kBlue, kWhite});
    // Rows of three texels, one texel of padding at the start.
    const H padded = s.Buffer(std::vector<u32>{0x12345678u, kRed, kGreen, 0x12345678u, kBlue, kWhite});
    auto copy = [&](H src, app::BufferImageCopy r)
    {
        s.rt.FillArgb(kBlack);
        return s.Commands([&](H cb) { vkCmdCopyBufferToImage(cb, src, s.rt.img, 7u, 1u, &r); });
    };
    EXPECT_EQ(copy(tight, {0, 0, 0, 1, 0, 0, 1, 2, 2, 0, 2, 2, 1}), 0);
    EXPECT_PICTURE(s, "..../..../..RG/..BW");
    EXPECT_EQ(copy(tight, {0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 2, 2, 1}), 0);
    EXPECT_PICTURE(s, "RG../BW../..../....");
    EXPECT_EQ(copy(padded, {4, 3, 0, 1, 0, 0, 1, 1, 2, 0, 2, 2, 1}), 0);
    EXPECT_PICTURE(s, "..../..../.RG./.BW.");
    // Regions outside the image or the buffer, mip levels and layers that the
    // image does not have, and products that wrap: no pixel changes.
    for (const app::BufferImageCopy& r : {app::BufferImageCopy{0, 0, 0, 1, 0, 0, 1, 3, 3, 0, 2, 2, 1},
                                          {0, 0, 0, 1, 0, 0, 1, -1, 0, 0, 2, 2, 1},
                                          {0, 0, 0, 1, 0, 0, 1, 0x7FFFFFFF, 0x7FFFFFFF, 0, 2, 2, 1},
                                          {0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, 1},
                                          {0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0x80000000u, 0x80000000u, 1},
                                          {0, 0xFFFFFFFFu, 0, 1, 0, 0, 1, 0, 0, 0, 2, 2, 1},
                                          {0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 2, 2, 1},
                                          {4, 0, 0, 1, 0, 0, 1, 0, 0, 0, 2, 2, 1},
                                          {0xFFFFFFFFFFFFFFFCull, 0, 0, 1, 0, 0, 1, 0, 0, 0, 2, 2, 1},
                                          {0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 2, 2, 1},
                                          {0, 0, 0, 1, 0, 1, 1, 0, 0, 0, 2, 2, 1},
                                          {0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 2, 1}})
    {
        EXPECT_EQ(copy(tight, r), 0);
        EXPECT_PICTURE(s, "..../..../..../....");
    }
}

// ===========================================================================
// 6. State the ICD cannot draw fails at creation, not on the screen
// ===========================================================================
void TestUnsupportedStateIsRefused()
{
    Scene s(4);
    H out = 0;
    auto refused = [&](const char* what, auto change)
    {
        PipeDesc d;
        change(d);
        const int r = s.TryPipeline(d, &out);
        if (r >= 0 || out != 0)
            std::fprintf(stderr, "accepted: %s\n", what);
        EXPECT_TRUE(r < 0);
        EXPECT_EQ(out, 0ull);
    };
    refused("points", [](PipeDesc& d) { d.ia.topology = 0; });
    refused("lines", [](PipeDesc& d) { d.ia.topology = 1; });
    refused("adjacency", [](PipeDesc& d) { d.ia.topology = 6; });
    refused("patches", [](PipeDesc& d) { d.ia.topology = 10; });
    refused("topology out of range", [](PipeDesc& d) { d.ia.topology = 0xFFFFFFFFu; });
    refused("restart in a list", [](PipeDesc& d) { d.ia.restart = 1; });
    refused("wireframe", [](PipeDesc& d) { d.rs.polygonMode = 1; });
    refused("depth clamp", [](PipeDesc& d) { d.rs.depthClamp = 1; });
    refused("depth bias", [](PipeDesc& d) { d.rs.depthBias = 1; });
    refused("cull mode out of range", [](PipeDesc& d) { d.rs.cull = 4; });
    refused("front face out of range", [](PipeDesc& d) { d.rs.frontFace = 2; });
    refused("4 samples", [](PipeDesc& d) { d.ms.samples = 4; });
    refused("depth compare out of range",
            [](PipeDesc& d)
            {
                d.ds.depthTest = 1;
                d.ds.compareOp = 8;
            });
    refused("depth bounds", [](PipeDesc& d) { d.ds.boundsTest = 1; });
    refused("stencil op out of range",
            [](PipeDesc& d)
            {
                d.ds.stencilTest = 1;
                d.ds.back.passOp = 8;
            });
    refused("logic op", [](PipeDesc& d) { d.cb.logicOpEnable = 1; });
    refused("constant blend factor", [](PipeDesc& d) { d.blend[0] = {1u, 10u, 0u, 0u, 1u, 0u, 0u, 0xFu}; });
    refused("blend op out of range", [](PipeDesc& d) { d.blend[0] = {1u, 1u, 0u, 5u, 1u, 0u, 0u, 0xFu}; });
    refused("two colour attachments", [](PipeDesc& d) { d.blend.push_back(d.blend[0]); });
    refused("16-bit vertex format", [](PipeDesc& d) { d.attributes[1].format = 97; });
    refused("9 attributes", [](PipeDesc& d) { d.attributes.resize(9, d.attributes[0]); });
    refused("5 bindings", [](PipeDesc& d) { d.bindings.resize(5, d.bindings[0]); });
    refused("input rate out of range", [](PipeDesc& d) { d.bindings[0].rate = 2; });
    refused("dynamic stencil reference",
            [](PipeDesc& d)
            {
                d.ds.stencilTest = 1;
                d.dynamic = {8u};
            });
    // The neighbours of those limits are fine, and so is state that is ignored
    // because its test is off.
    auto accepted = [&](auto change)
    {
        PipeDesc d;
        change(d);
        EXPECT_EQ(s.TryPipeline(d, &out), 0);
        EXPECT_TRUE(out != 0ull);
    };
    accepted([](PipeDesc& d) { d.attributes.resize(8, d.attributes[0]); });
    accepted([](PipeDesc& d) { d.bindings.resize(4, d.bindings[0]); });
    accepted([](PipeDesc& d) { d.ds.compareOp = 8; });
    accepted([](PipeDesc& d) { d.blend[0] = {0u, 10u, 18u, 9u, 10u, 0u, 0u, 0xFu}; });
    accepted([](PipeDesc& d) { d.with_depth_stencil = false; });
    accepted([](PipeDesc& d) { d.dynamic = {2u, 3u, 4u, 5u, 6u, 7u, 8u}; });
    accepted([](PipeDesc& d) { d.attributes = {{0u, 0u, kFmtRg32f, 0u}, {1u, 0u, kFmtR32Uint, 8u}}; });
}

// ===========================================================================
// 7. The argument blocks, as any program may fill them
// ===========================================================================
long long Call(u64 op, u64 rdx, u64 r10 = 0, u64 r8 = 0, u64 r9 = 0)
{
    return duet_vk_host_call(static_cast<long long>(op), static_cast<long long>(rdx), static_cast<long long>(r10),
                             static_cast<long long>(r8), static_cast<long long>(r9));
}

u32 Bits(float f)
{
    u32 out;
    std::memcpy(&out, &f, sizeof(out));
    return out;
}

void TestStateBlockNumbers()
{
    using duetos::core::kVkOpCmdDrawInstanced;
    using duetos::core::kVkOpCmdSetViewportScissor;
    using duetos::core::kVkOpCreateComputePipeline;
    using duetos::core::kVkOpCreateGraphicsPipeline;
    using duetos::core::kVkOpDestroyPipeline;
    using duetos::core::kVkOpSetPipelineState;
    Scene s(4);
    const H pipe = static_cast<H>(Call(kVkOpCreateGraphicsPipeline, s.dev, s.layout, s.vs, s.fs));
    EXPECT_TRUE(pipe != 0ull);
    gfx::VkPipelineStateDuet good{};
    good.size = sizeof(good);
    good.topology = 3u;
    good.color_write_mask = 0xFu;
    good.viewport = {Bits(0), Bits(0), Bits(4), Bits(4), Bits(0), Bits(1)};
    good.scissor_width = good.scissor_height = 4u;
    good.binding_count = 1u;
    good.bindings[0] = {0u, sizeof(Vertex), 0u};
    good.attribute_count = 2u;
    good.attributes[0] = {0u, 0u, kFmtRgba32f, 0u};
    good.attributes[1] = {1u, 0u, kFmtRgba32f, 16u};
    auto set = [&](const gfx::VkPipelineStateDuet& st, H to = 0)
    { return Call(kVkOpSetPipelineState, to != 0 ? to : pipe, reinterpret_cast<u64>(&st)); };
    EXPECT_EQ(set(good), 1);
    // The size is the first thing read, and the only one that is accepted is ours.
    for (const u32 size : {0u, 4u, 331u, 333u, 0x7FFFFFFFu, 0xFFFFFFFFu})
    {
        gfx::VkPipelineStateDuet st = good;
        st.size = size;
        EXPECT_EQ(set(st), 0);
    }
    EXPECT_EQ(Call(kVkOpSetPipelineState, pipe, 0), 0);
    // Not a graphics pipeline of this program.
    const H compute = static_cast<H>(Call(kVkOpCreateComputePipeline, s.dev, s.layout, s.fs));
    for (const H other : {H{1}, s.vs, s.rt.img, pipe + 1u, compute, ~H{0}})
    {
        if (other != 0)
            EXPECT_EQ(set(good, other), 0);
    }
    if (compute != 0)
        Call(kVkOpDestroyPipeline, s.dev, compute);
    // One number out of range at a time.
    auto refused = [&](const char* what, auto change)
    {
        gfx::VkPipelineStateDuet st = good;
        change(st);
        if (set(st) != 0)
        {
            std::fprintf(stderr, "accepted: %s\n", what);
            ++::duetos_host_test::failure_count();
        }
    };
    refused("unknown flag", [](auto& st) { st.flags = 0x100u; });
    refused("all flags", [](auto& st) { st.flags = 0xFFFFFFFFu; });
    refused("topology 2", [](auto& st) { st.topology = 2u; });
    refused("topology 6", [](auto& st) { st.topology = 6u; });
    refused("5 bindings", [](auto& st) { st.binding_count = 5u; });
    refused("all bindings", [](auto& st) { st.binding_count = 0xFFFFFFFFu; });
    refused("9 attributes", [](auto& st) { st.attribute_count = 9u; });
    refused("all attributes", [](auto& st) { st.attribute_count = 0xFFFFFFFFu; });
    refused("binding number 4", [](auto& st) { st.bindings[0].binding = 4u; });
    refused("attribute of binding 4", [](auto& st) { st.attributes[1].binding = 4u; });
    refused("format 0", [](auto& st) { st.attributes[0].format = 0u; });
    refused("format 110", [](auto& st) { st.attributes[0].format = 110u; });
    refused("write mask 0x10", [](auto& st) { st.color_write_mask = 0x10u; });
    refused("viewport without width", [](auto& st) { st.viewport.width = 0u; });
    refused("viewport 16385 wide", [](auto& st) { st.viewport.width = Bits(16385.0f); });
    refused("viewport at NaN", [](auto& st) { st.viewport.y = 0x7FC00000u; });
    refused("depth range above 1", [](auto& st) { st.viewport.max_depth = Bits(1.5f); });
    // The same viewport does not count while it is dynamic or nothing is drawn.
    for (const u32 flag : {gfx::kPipelineDynamicViewport, gfx::kPipelineRasterDiscard})
    {
        gfx::VkPipelineStateDuet st = good;
        st.flags = flag;
        st.viewport.y = 0x7FC00000u;
        EXPECT_EQ(set(st), 1);
    }
    // Limits that are fine: 4 bindings, 8 attributes, the largest viewport.
    gfx::VkPipelineStateDuet most = good;
    most.binding_count = 4u;
    most.attribute_count = 8u;
    for (u32 i = 0; i < 4; ++i)
        most.bindings[i] = {3u - i, 0xFFFFFFFFu, 1u};
    for (u32 i = 0; i < 8; ++i)
        most.attributes[i] = {0xFFFFFFFFu - i, 3u, 109u, 0xFFFFFFFFu};
    most.viewport = {Bits(-32768.0f), Bits(32768.0f), Bits(16384.0f), Bits(-16384.0f), Bits(1), Bits(0)};
    EXPECT_EQ(set(most), 1);
    // A refused block leaves the pipeline as it was: it still draws.
    EXPECT_EQ(set(good), 1);
    refused("again", [](auto& st) { st.topology = 0u; });
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    EXPECT_EQ(s.Frame(
                  [&](H cb)
                  {
                      vkCmdBindPipeline(cb, 0, pipe);
                      vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                      // Without a viewport pointer nothing is recorded.
                      EXPECT_EQ(Call(kVkOpCmdSetViewportScissor, cb, 0, 0, 0), 0);
                      // No instances, straight to the kernel: nothing is drawn.
                      EXPECT_EQ(Call(kVkOpCmdDrawInstanced, cb, (4ull << 32), 0), 1);
                      vkCmdDraw(cb, 3, 1, 0, 0);
                  }),
              0);
    EXPECT_PICTURE(s, "GGG./GG../G.../....");
    Call(kVkOpDestroyPipeline, s.dev, pipe);
    EXPECT_EQ(set(good), 0);
}

// ===========================================================================
// 8. Shapes of create-info and draws that the pictures above leave out
// ===========================================================================
void TestCreateInfoShapes()
{
    Scene s(4);
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    auto draws = [&](H pipe)
    {
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          vkCmdBindPipeline(cb, 0, pipe);
                          vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                          vkCmdBindIndexBuffer(cb, ib, 0, 0);
                          vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      }),
                  0);
        return s.Picture();
    };
    const std::string full = "GGGG/GGGG/GGGG/GGGG";
    const std::string none = "..../..../..../....";
    // Two infos in one call: the first is made, the second refused.
    {
        PipeDesc ok, bad;
        bad.rs.polygonMode = 1;
        Scene::Built b0, b1;
        const app::GraphicsPipelineInfo infos[2] = {s.Build(ok, false, &b0), s.Build(bad, false, &b1)};
        H out[2] = {7, 7};
        EXPECT_TRUE(vkCreateGraphicsPipelines(s.dev, 0, 2u, infos, nullptr, out) < 0);
        EXPECT_TRUE(out[0] != 0ull);
        EXPECT_EQ(out[1], 0ull);
        if (out[0] != 0)
        {
            EXPECT_EQ(draws(out[0]), full);
            vkDestroyPipeline(s.dev, out[0], nullptr);
        }
        const app::GraphicsPipelineInfo swapped[2] = {infos[1], infos[0]};
        EXPECT_TRUE(vkCreateGraphicsPipelines(s.dev, 0, 2u, swapped, nullptr, out) < 0);
        EXPECT_EQ(out[0], 0ull);
        EXPECT_EQ(out[1], 0ull);
    }
    // Parts a program may leave out.
    {
        Scene::Built b;
        PipeDesc d;
        H out = 0;
        auto create = [&](auto change)
        {
            app::GraphicsPipelineInfo info = s.Build(d, false, &b);
            change(info);
            out = 0;
            const int r = vkCreateGraphicsPipelines(s.dev, 0, 1u, &info, nullptr, &out);
            if (out != 0)
                s.pipes.push_back(out);
            return r;
        };
        EXPECT_TRUE(create([](auto& i) { i.inputAssembly = nullptr; }) < 0);
        EXPECT_TRUE(create([](auto& i) { i.rasterization = nullptr; }) < 0);
        EXPECT_TRUE(create([](auto& i) { i.viewport = nullptr; }) < 0);
        EXPECT_TRUE(create([&](auto&) { b.vp_state.viewports = nullptr; }) < 0);
        EXPECT_TRUE(create([&](auto&) { b.vp_state.scissorCount = 0; }) < 0);
        EXPECT_TRUE(create([&](auto&) { b.vp_state.viewportCount = 2; }) < 0);
        EXPECT_TRUE(create([&](auto&) { b.vi.bindings = nullptr; }) < 0);
        EXPECT_TRUE(create([&](auto&) { b.cb.attachments = nullptr; }) < 0);
        // No vertex input at all: the shader's inputs stay at their defaults.
        EXPECT_EQ(create([](auto& i) { i.vertexInput = nullptr; }), 0);
        // No multisample or blend state: one sample, all channels written.
        EXPECT_EQ(create(
                      [](auto& i)
                      {
                          i.multisample = nullptr;
                          i.colorBlend = nullptr;
                      }),
                  0);
        EXPECT_EQ(draws(out), full);
        // Dynamic viewport and scissor need no fixed ones.
        d.dynamic = {0u, 1u};
        EXPECT_EQ(create([](auto& i) { i.viewport = nullptr; }), 0);
        // Neither was set, and viewports other than 0 are not ours: the whole target.
        const H dynamic = out;
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          const app::Viewport small{0, 0, 1, 1, 0, 1};
                          const app::Rect none_rect{0, 0, 0, 0};
                          vkCmdSetViewport(cb, 1, 1, &small);
                          vkCmdSetViewport(cb, 0, 0, &small);
                          vkCmdSetViewport(cb, 0, 1, nullptr);
                          vkCmdSetScissor(cb, 1, 1, &none_rect);
                          vkCmdBindPipeline(cb, 0, dynamic);
                          vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                          vkCmdDraw(cb, 3, 1, 0, 0);
                      }),
                  0);
        EXPECT_PICTURE(s, "GGG./GG../G.../....");
    }
    // Rasterizer discard: no viewport, sample or blend state is read, nothing is drawn.
    {
        Scene::Built b;
        PipeDesc d;
        d.rs.discard = 1;
        app::GraphicsPipelineInfo info = s.Build(d, false, &b);
        info.viewport = nullptr;
        info.multisample = nullptr;
        info.depthStencil = nullptr;
        info.colorBlend = nullptr;
        H out = 0;
        EXPECT_EQ(vkCreateGraphicsPipelines(s.dev, 0, 1u, &info, nullptr, &out), 0);
        EXPECT_EQ(draws(out), none);
        vkDestroyPipeline(s.dev, out, nullptr);
    }
    // Strides and offsets: stride 0 reads one vertex for all corners; an offset or
    // a stride past any buffer reads nothing.
    for (const u32 stride : {0u, 0xFFFFFFFFu, 1u})
    {
        PipeDesc d;
        d.bindings[0].stride = stride;
        const std::string picture = draws(s.Pipeline(d));
        if (stride != 1u) // stride 1 reads floats that straddle the real ones: any picture
            EXPECT_EQ(picture, none);
    }
    {
        PipeDesc d;
        d.attributes[0].offset = 0xFFFFFFFFu;
        EXPECT_EQ(draws(s.Pipeline(d)), none);
        // An attribute whose binding has no description and no buffer.
        PipeDesc lone;
        lone.attributes[1].binding = 3u;
        const H pipe = s.Pipeline(lone);
        // Location 1 stays at its default, (0, 0, 0, 0): every pixel is written
        // with that, and nothing is read from binding 0 in its place.
        (void)draws(pipe);
        for (u32 y = 0; y < 4; ++y)
            for (u32 x = 0; x < 4; ++x)
                EXPECT_EQ(s.rt.ReadPixelArgb(x, y), 0u);
        // The same pipeline with a buffer at binding 3 after all.
        const H colours = s.Buffer(std::vector<Rgba>(8, kB));
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          vkCmdBindPipeline(cb, 0, pipe);
                          vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                          vkCmdBindVertexBuffers(cb, 3, 1, &colours, kZeroOffset);
                          vkCmdBindIndexBuffer(cb, ib, 0, 0);
                          vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      }),
                  0);
        EXPECT_PICTURE(s, "BBBB/BBBB/BBBB/BBBB");
    }
    // Binding numbers and counts of vkCmdBindVertexBuffers.
    {
        const H pipe = s.Pipeline(PipeDesc{});
        const H two[2] = {vb, vb};
        const unsigned long long offs[2] = {0, 0};
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          vkCmdBindPipeline(cb, 0, pipe);
                          vkCmdBindVertexBuffers(cb, 0, 1, &vb, nullptr); // no offsets: 0
                          vkCmdBindVertexBuffers(cb, 3, 2, two, offs);    // binding 4 does not exist
                          vkCmdBindVertexBuffers(cb, 0xFFFFFFFFu, 2, two, offs);
                          vkCmdBindVertexBuffers(cb, 1, 0, two, offs);
                          vkCmdBindVertexBuffers(cb, 0, 0xFFFFFFFFu, nullptr, nullptr);
                          vkCmdBindIndexBuffer(cb, ib, 0, 0);
                          vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      }),
                  0);
        EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
        // Index types that do not exist leave the last valid binding.
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          vkCmdBindPipeline(cb, 0, pipe);
                          vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                          vkCmdBindIndexBuffer(cb, ib, 0, 0);
                          vkCmdBindIndexBuffer(cb, ib, 0, 2);
                          vkCmdBindIndexBuffer(cb, ib, 0, 1000265000u);
                          vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
                      }),
                  0);
        EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
        // A direct draw has no buffer that bounds its count: the work budget does.
        EXPECT_EQ(s.Frame(
                      [&](H cb)
                      {
                          vkCmdBindPipeline(cb, 0, pipe);
                          vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                          vkCmdDraw(cb, 0xFFFFFFFFu, 1, 0, 0);
                      }),
                  -4);
        // First vertex at, and far past, the end of the buffer.
        for (const u32 first : {4u, 0x7FFFFFFFu, 0xFFFFFFFEu})
        {
            EXPECT_EQ(s.Frame(
                          [&](H cb)
                          {
                              vkCmdBindPipeline(cb, 0, pipe);
                              vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                              vkCmdDraw(cb, 3, 1, first, 0);
                          }),
                      0);
            EXPECT_PICTURE(s, "..../..../..../....");
        }
    }
}

// Targets of 1, 5 and 64 pixels, and viewports that reach past them.
void TestTargetSizesAndLargeViewports()
{
    for (const u32 n : {1u, 5u, 64u})
    {
        Scene s(n);
        PipeDesc d;
        d.dynamic = {0u};
        const H pipe = s.Pipeline(d);
        const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
        const float size = static_cast<float>(n);
        struct Case
        {
            app::Viewport vp;
            u32 x0, y0, x1, y1; // green box, far sides exclusive
        };
        const Case cases[] = {
            {{0, 0, size, size, 0, 1}, 0, 0, n, n},
            {{-size, -size, 3 * size, 3 * size, 0, 1}, 0, 0, n, n},
            {{0, 0, 16384, 16384, 0, 1}, 0, 0, n, n},
            {{-32768, -32768, 16384, 16384, 0, 1}, 0, 0, 0, 0},
            {{32768, 0, 16384, 16384, 0, 1}, 0, 0, 0, 0},
            {{0, 0, 16385, size, 0, 1}, 0, 0, 0, 0},
            // Parts of a pixel: only pixels whose centre is inside. A centre on the
            // left or top edge is inside, one on the right or bottom edge is not.
            {{0.5f, 0.5f, size, size, 0, 1}, 0, 0, n, n},
            {{0.75f, 0, size, size, 0, 1}, 1, 0, n, n},
            {{0, 0.75f, size, size, 0, 1}, 0, 1, n, n},
            {{0, 0, 0.5f, size, 0, 1}, 0, 0, 0, 0},
            {{0, 0, 0.75f, size, 0, 1}, 0, 0, 1, n},
        };
        for (const Case& c : cases)
        {
            EXPECT_EQ(s.Frame(
                          [&](H cb)
                          {
                              vkCmdSetViewport(cb, 0, 1, &c.vp);
                              vkCmdBindPipeline(cb, 0, pipe);
                              vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
                              vkCmdDraw(cb, 4, 1, 0, 0); // a list: one triangle, top left half
                              vkCmdDraw(cb, 3, 1, 1, 0); // and the other half
                          }),
                      0);
            u32 wrong = 0;
            for (u32 y = 0; y < n; ++y)
                for (u32 x = 0; x < n; ++x)
                {
                    const bool in = x >= c.x0 && x < c.x1 && y >= c.y0 && y < c.y1;
                    wrong += s.rt.ReadPixelArgb(x, y) != (in ? kGreen : kBlack);
                }
            if (wrong != 0)
                std::fprintf(stderr, "target %u viewport %g,%g %gx%g: %u wrong pixels\n", n, c.vp.x, c.vp.y, c.vp.w,
                             c.vp.h, wrong);
            EXPECT_EQ(wrong, 0u);
        }
    }
}

// ===========================================================================
// 9. Each allocation of a frame failing in turn, and two threads at once
// ===========================================================================
void TestAllocationFailures()
{
    Scene s(4);
    PipeDesc d;
    d.ds.depthTest = 1;
    d.ds.depthWrite = 1;
    const H vb = s.Buffer(Corners(-1, -1, 1, 1, 0.5f, kG));
    const H ib = s.Buffer(std::vector<u16>{0, 1, 2, 2, 1, 3});
    // Nothing here is checked but the end: no crash, no leak, and afterwards a
    // frame draws as before.
    auto frame = [&]()
    {
        Scene::Built b;
        const app::GraphicsPipelineInfo info = s.Build(d, false, &b);
        H pipe = 0;
        (void)vkCreateGraphicsPipelines(s.dev, 0, 1u, &info, nullptr, &pipe);
        struct
        {
            u32 sType;
            const void* pNext;
            H pool;
            u32 level, count;
        } ai{40u, nullptr, s.pool, 0u, 1u};
        H cb = 0;
        if (vkAllocateCommandBuffers(s.dev, &ai, &cb) == 0 && cb != 0)
        {
            const float black[4] = {0, 0, 0, 1};
            const app::RenderPassBegin bi{43u, nullptr, s.rt.rp, s.rt.fb, {0, 0, 4, 4}, 1u, black};
            (void)vkBeginCommandBuffer(cb, nullptr);
            vkCmdBeginRenderPass(cb, &bi, 0);
            vkCmdBindPipeline(cb, 0, pipe);
            vkCmdBindVertexBuffers(cb, 0, 1, &vb, kZeroOffset);
            vkCmdBindIndexBuffer(cb, ib, 0, 0);
            vkCmdDrawIndexed(cb, 6, 1, 0, 0, 0);
            vkCmdEndRenderPass(cb);
            (void)vkEndCommandBuffer(cb);
            app::SubmitInfo si{};
            si.sType = 4u;
            si.cbCount = 1u;
            si.cbs = &cb;
            (void)vkQueueSubmit(s.queue, 1u, &si, 0);
            vkFreeCommandBuffers(s.dev, s.pool, 1u, &cb);
        }
        if (pipe != 0)
            vkDestroyPipeline(s.dev, pipe, nullptr);
    };
    gfx::internal::DepthSurfaceFreeAll(); // so that the depth surface is allocated inside the frame
    const u64 before = g_kmalloc_calls.load();
    frame();
    const u64 allocations = g_kmalloc_calls.load() - before;
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
    EXPECT_TRUE(allocations >= 2u); // the command tape and the draw's scratch at least
    for (u64 n = 1; n <= allocations; ++n)
    {
        gfx::internal::DepthSurfaceFreeAll();
        g_kmalloc_fail_at.store(g_kmalloc_calls.load() + n);
        frame();
    }
    g_kmalloc_fail_at.store(0);
    frame();
    EXPECT_PICTURE(s, "GGGG/GGGG/GGGG/GGGG");
}

void TestTwoThreads()
{
    duetos::core::Process* const proc = g_host_current_process;
    std::atomic<u32> wrong{0};
    auto work = [&](Rgba colour, const char* want)
    {
        g_host_current_process = proc;
        {
            Scene s(4);
            PipeDesc d;
            d.ds.depthTest = 1;
            d.ds.depthWrite = 1;
            d.ia.topology = 4u;
            const H pipe = s.Pipeline(d);
            const H far_quad = s.Buffer(Corners(-1, -1, 1, 1, 0.9f, kW));
            const H near_quad = s.Buffer(Corners(-1, -1, 1, 1, 0.1f, colour));
            for (u32 round = 0; round < 40; ++round)
            {
                const int r = s.Frame(
                    [&](H cb)
                    {
                        vkCmdBindPipeline(cb, 0, pipe);
                        vkCmdBindVertexBuffers(cb, 0, 1, &near_quad, kZeroOffset);
                        vkCmdDraw(cb, 4, 1, 0, 0);
                        vkCmdBindVertexBuffers(cb, 0, 1, &far_quad, kZeroOffset);
                        vkCmdDraw(cb, 4, 1, 0, 0);
                    });
                if (r != 0 || s.Picture() != want)
                    wrong.fetch_add(1);
            }
        } // the scene goes while this thread still is the program
        g_host_current_process = nullptr;
    };
    std::thread a(work, kR, "RRRR/RRRR/RRRR/RRRR");
    std::thread b(work, kB, "BBBB/BBBB/BBBB/BBBB");
    a.join();
    b.join();
    EXPECT_EQ(wrong.load(), 0u);
}

} // namespace

int main()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto proc = std::make_unique<duetos::core::Process>();
    proc->pid = 7u;
    g_host_current_process = proc.get();
    TestIndexedQuad();
    TestIndexedDrawHostileNumbers();
    TestDepthTest();
    TestCulling();
    TestBlending();
    TestStripsAndFans();
    TestInstances();
    TestViewportAndScissor();
    TestCopyIntoRectangle();
    TestUnsupportedStateIsRefused();
    TestStateBlockNumbers();
    TestCreateInfoShapes();
    TestTargetSizesAndLargeViewports();
    TestAllocationFailures();
    TestTwoThreads();
    g_host_current_process = nullptr;
    CheckZeroLeaks(live_before);
    return duetos_host_test::finish_main("vulkan_program_pixels");
}
