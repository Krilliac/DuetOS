// tests/host/test_vk_draw_scope.cpp
//
// What a command buffer submitted by a program may do:
//   1. draw into its own images, never into the live screen, with or without a
//      render pass (only an in-kernel owner may target the scanout);
//   2. use a bounded amount of work per submit, and stop when its task has a
//      pending kill;
//   3. run shader instructions whose cost follows their length.
//
// Built with a small DUETOS_VK_REPLAY_WORK_PER_SUBMIT so the bound is reached
// quickly. Hosts the real graphics_vk*.cpp files.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/gpu/gpu.h"
#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"
#include "subsystems/graphics/graphics_vk_spirv.h"
#include "subsystems/graphics/vk_depth_rt.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <new>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kHostFbW = 32;
constexpr duetos::u32 kHostFbH = 32;

std::mutex g_host_vk_mutex;
std::atomic<int64_t> g_live_kmallocs{0};
std::atomic<duetos::u64> g_monotonic_ns{1000};
duetos::u32 g_host_fb[kHostFbW * kHostFbH]{};

thread_local duetos::core::Process* g_host_current_process = nullptr;
duetos::u64 g_screen_writes = 0;
duetos::u64 g_vk_lock_acquires = 0;
duetos::u64 g_kill_checks = 0;
duetos::u64 g_kill_after_checks = 0;

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel-surface shims for hosting real graphics_vk*.cpp TUs.
// ---------------------------------------------------------------------------

namespace duetos::mm
{

void* KMalloc(u64 size)
{
    const std::size_t n = (size == 0u) ? 1u : static_cast<std::size_t>(size);
    void* p = std::malloc(n);
    if (p != nullptr)
        g_live_kmallocs.fetch_add(1, std::memory_order_relaxed);
    return p;
}

void KFree(void* ptr)
{
    if (ptr != nullptr)
    {
        g_live_kmallocs.fetch_sub(1, std::memory_order_relaxed);
        std::free(ptr);
    }
}

// Frames are host pages; a physical address is the host address.
void* PhysToVirt(PhysAddr phys)
{
    return reinterpret_cast<void*>(phys);
}

bool IsUserAddressRange(u64, u64)
{
    return false;
}

core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    void* p = ::operator new(static_cast<std::size_t>(count * kPageSize), std::align_val_t{kPageSize}, std::nothrow);
    if (p == nullptr)
        return core::Err{core::ErrorCode::OutOfMemory};
    g_live_kmallocs.fetch_add(1, std::memory_order_relaxed);
    return reinterpret_cast<PhysAddr>(p);
}

void FreeContiguousFrames(PhysAddr phys, u64)
{
    g_live_kmallocs.fetch_sub(1, std::memory_order_relaxed);
    ::operator delete(reinterpret_cast<void*>(phys), std::align_val_t{kPageSize});
}

bool AddressSpaceMapBorrowedRange(AddressSpace*, u64, const PhysAddr*, u64, u64)
{
    return false;
}

bool AddressSpaceUnmapBorrowedRangeExpected(AddressSpace*, u64, const PhysAddr*, u64)
{
    return false;
}

} // namespace duetos::mm

namespace
{
char g_serial_tail[512]{};
std::size_t g_serial_len = 0;

void AppendSerial(const char* s)
{
    if (s == nullptr)
        return;
    while (*s != '\0' && g_serial_len + 1 < sizeof(g_serial_tail))
        g_serial_tail[g_serial_len++] = *s++;
    g_serial_tail[g_serial_len] = '\0';
}
} // namespace

namespace duetos::arch
{

void SerialWrite(const char* s)
{
    AppendSerial(s);
}

void SerialWriteHex(u64 v)
{
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    AppendSerial(buf);
}

SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}

SerialLineGuard::~SerialLineGuard() {}

} // namespace duetos::arch

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}

void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

[[noreturn]] void Panic(const char* subsys, const char* msg)
{
    std::fprintf(stderr, "HOST PANIC [%s]: %s\nSerial:\n%s\n", subsys ? subsys : "", msg ? msg : "", g_serial_tail);
    std::abort();
}

Process* CurrentProcess()
{
    return g_host_current_process;
}

bool ProcessReserveMmapRange(Process*, u64, u64*)
{
    return false;
}

ScopedProcessVmTransaction::ScopedProcessVmTransaction(Process* process) : m_process(process) {}

ScopedProcessVmTransaction::~ScopedProcessVmTransaction() {}

} // namespace duetos::core

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_vk_lock_acquires;
    g_host_vk_mutex.lock();
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_vk_mutex.unlock();
}

} // namespace duetos::sync

namespace duetos::time
{

u64 MonotonicNs()
{
    return g_monotonic_ns.fetch_add(1000, std::memory_order_relaxed);
}

} // namespace duetos::time

// VkWaitForFences yields between polls.
namespace duetos::sched
{

void SchedYield()
{
    std::this_thread::yield();
}

// The kill of the submitting task arrives after a number of checks.
bool SchedCurrentTaskKillPending()
{
    ++g_kill_checks;
    return g_kill_after_checks != 0u && g_kill_checks > g_kill_after_checks;
}

} // namespace duetos::sched

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return 0;
}

const GpuInfo& Gpu(u64)
{
    static const GpuInfo kEmpty{};
    return kEmpty;
}

// GpuSnapshot is the lock-checked reader the kernel uses outside GpuInit;
// here it reads the same fake table.
bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = GpuCount();
    if (out == nullptr || index >= GpuCount())
        return false;
    *out = Gpu(index);
    return true;
}

} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{

DisplayInfo Query()
{
    DisplayInfo info{};
    info.available = true;
    info.width = kHostFbW;
    info.height = kHostFbH;
    info.pitch = kHostFbW * 4u;
    info.bpp = 32u;
    info.backend = PresentBackend::Direct;
    return info;
}

void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    ++g_screen_writes;
    if (x < kHostFbW && y < kHostFbH)
        g_host_fb[y * kHostFbW + x] = rgb;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    if (x < kHostFbW && y < kHostFbH)
        g_host_fb[y * kHostFbW + x] = argb & 0x00FFFFFFu;
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 dy = 0; dy < h; ++dy)
    {
        for (u32 dx = 0; dx < w; ++dx)
        {
            if (x + dx < kHostFbW && y + dy < kHostFbH)
                g_host_fb[(y + dy) * kHostFbW + (x + dx)] = rgb;
        }
    }
}

void FramebufferBlit(u32, u32, const u32*, u32, u32, u32) {}

void FramebufferAddDamage(u32, u32, u32, u32) {}

void FramebufferFlush() {}

void FramebufferPresent() {}

} // namespace duetos::drivers::video

// ---------------------------------------------------------------------------
// Helpers & SPIR-V Builder
// ---------------------------------------------------------------------------

namespace
{

using duetos::i16;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace gfx = duetos::subsystems::graphics;
namespace spirv = duetos::subsystems::graphics::spirv;
namespace vkd = duetos::subsystems::graphics::vk_depth;

void CheckZeroLeaks(int64_t live_before)
{
    gfx::internal::DepthSurfaceFreeAll();
    gfx::internal::StencilSurfaceFreeAll();
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_EQ(gfx::internal::StencilSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

class SpirvBuilder
{
  public:
    explicit SpirvBuilder(u32 id_bound)
    {
        m_words.push_back(0x07230203u);
        m_words.push_back(0x00010300u);
        m_words.push_back(0u);
        m_words.push_back(id_bound);
        m_words.push_back(0u);
    }

    void Op(u16 opcode, std::initializer_list<u32> operands)
    {
        const u32 wc = static_cast<u32>(operands.size()) + 1u;
        m_words.push_back((wc << 16u) | static_cast<u32>(opcode));
        for (u32 w : operands)
            m_words.push_back(w);
    }

    void OpWords(u16 opcode, const std::vector<u32>& operands)
    {
        const u32 wc = static_cast<u32>(operands.size()) + 1u;
        m_words.push_back((wc << 16u) | static_cast<u32>(opcode));
        m_words.insert(m_words.end(), operands.begin(), operands.end());
    }

    const u32* Data() const { return m_words.data(); }
    u32 WordCount() const { return static_cast<u32>(m_words.size()); }
    u64 ByteSize() const { return static_cast<u64>(m_words.size()) * sizeof(u32); }

  private:
    std::vector<u32> m_words;
};

struct VkTestEnv
{
    gfx::VkInstance inst = 0;
    gfx::VkPhysicalDevice phys = 0;
    gfx::VkDevice dev = 0;
    gfx::VkQueue queue = 0;
    gfx::VkCommandPool pool = 0;

    void Init()
    {
        EXPECT_TRUE(gfx::VkCreateInstance(&inst) == gfx::VkResult::Success);
        u32 n = 1;
        EXPECT_TRUE(gfx::VkEnumeratePhysicalDevices(inst, &n, &phys) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateDevice(phys, &dev) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkGetDeviceQueue(dev, &queue) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateCommandPool(dev, &pool) == gfx::VkResult::Success);
    }

    void Destroy()
    {
        if (pool)
            gfx::VkDestroyCommandPool(dev, pool);
        if (dev)
            gfx::VkDestroyDevice(dev);
        if (inst)
            gfx::VkDestroyInstance(inst);
        pool = 0;
        dev = 0;
        inst = 0;
    }
};

struct HostBuffer
{
    gfx::VkBuffer buf = 0;
    gfx::VkDeviceMemory mem = 0;
    u64 size = 0;

    void Create(gfx::VkDevice dev, u64 sz)
    {
        size = sz;
        const u64 alloc_sz = (sz < 64u) ? 64u : sz;
        EXPECT_TRUE(gfx::VkCreateBuffer(dev, sz, &buf) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateMemory(dev, alloc_sz, 1, &mem) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBindBufferMemory(dev, buf, mem, 0) == gfx::VkResult::Success);
    }

    // The backing the replay sees, whoever owns the buffer.
    u8* Bytes() const
    {
        gfx::internal::BufferRecord rec{};
        const bool ok = gfx::internal::SnapshotBufferRecord(buf, gfx::internal::CurrentOwnerPid(), &rec);
        if (!ok || rec.backing == nullptr)
        {
            std::fprintf(stderr, "buffer has no backing\n");
            std::abort();
        }
        return static_cast<u8*>(rec.backing);
    }

    void Upload(const void* src, u64 nbytes) { std::memcpy(Bytes(), src, static_cast<std::size_t>(nbytes)); }

    void Destroy(gfx::VkDevice dev)
    {
        if (buf)
            gfx::VkDestroyBuffer(dev, buf);
        if (mem)
            gfx::VkFreeMemory(dev, mem);
        buf = 0;
        mem = 0;
    }
};

struct OffscreenTarget
{
    gfx::VkImage img = 0;
    gfx::VkDeviceMemory mem = 0;
    gfx::VkImageView view = 0;
    gfx::VkRenderPass rp = 0;
    gfx::VkFramebuffer fb = 0;
    u32 w = 0;
    u32 h = 0;
    u32 format = 0;
    u64 bytes = 0;

    void Create(gfx::VkDevice dev, u32 width, u32 height, u32 fmt)
    {
        w = width;
        h = height;
        format = fmt;
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(fmt);
        bytes = static_cast<u64>(w) * h * bpt;
        const u64 alloc_sz = (bytes < 256u) ? 256u : bytes;
        EXPECT_TRUE(gfx::VkCreateImageWithFormat(dev, gfx::VkExtent3D{w, h, 1}, fmt, 0, &img) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateMemory(dev, alloc_sz, 1, &mem) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBindImageMemory(dev, img, mem, 0) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateImageView(dev, img, &view) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateRenderPass(dev, &rp) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateFramebuffer(dev, rp, view, gfx::VkExtent2D{w, h}, &fb) == gfx::VkResult::Success);
    }

    void FillArgb(u32 argb)
    {
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(format);
        std::vector<u8> tmp(static_cast<std::size_t>(bytes), 0u);
        for (u32 i = 0; i < w * h; ++i)
            gfx::internal::PackPixelArgbToFormat(format, argb, tmp.data() + static_cast<std::size_t>(i) * bpt);
        std::memcpy(Bytes(), tmp.data(), static_cast<std::size_t>(bytes));
    }

    u8* Bytes() const
    {
        gfx::internal::ImageRecord rec{};
        const bool ok = gfx::internal::SnapshotImageRecord(img, gfx::internal::CurrentOwnerPid(), &rec);
        if (!ok || rec.backing == nullptr)
        {
            std::fprintf(stderr, "image has no backing\n");
            std::abort();
        }
        return static_cast<u8*>(rec.backing);
    }

    u32 ReadPixelArgb(u32 px, u32 py) const
    {
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(format);
        const std::size_t off = (static_cast<std::size_t>(py) * w + px) * bpt;
        return gfx::internal::UnpackPixelFormatToArgb(format, Bytes() + off);
    }

    void Destroy(gfx::VkDevice dev)
    {
        if (img)
        {
            gfx::internal::DepthSurfaceFreeForTarget(img);
            gfx::internal::StencilSurfaceFreeForTarget(img);
        }
        if (fb)
            gfx::VkDestroyFramebuffer(dev, fb);
        if (rp)
            gfx::VkDestroyRenderPass(dev, rp);
        if (view)
            gfx::VkDestroyImageView(dev, view);
        if (img)
            gfx::VkDestroyImage(dev, img);
        if (mem)
            gfx::VkFreeMemory(dev, mem);
        fb = 0;
        rp = 0;
        view = 0;
        img = 0;
        mem = 0;
    }
};

constexpr u16 kOpMemoryModel = 14;
constexpr u16 kOpEntryPoint = 15;
constexpr u16 kOpCapability = 17;
constexpr u16 kOpTypeVoid = 19;
constexpr u16 kOpTypeFloat = 22;
constexpr u16 kOpTypeVector = 23;
constexpr u16 kOpTypePointer = 32;
constexpr u16 kOpTypeFunction = 33;
constexpr u16 kOpConstant = 43;
constexpr u16 kOpFunction = 54;
constexpr u16 kOpFunctionEnd = 56;
constexpr u16 kOpVariable = 59;
constexpr u16 kOpLoad = 61;
constexpr u16 kOpStore = 62;
constexpr u16 kOpDecorate = 71;
constexpr u16 kOpCompositeConstruct = 80;
constexpr u16 kOpLabel = 248;
constexpr u16 kOpReturn = 253;

constexpr u32 kScInput = 1;
constexpr u32 kScOutput = 3;
constexpr u32 kDecBuiltIn = 11;
constexpr u32 kDecLocation = 30;
constexpr u32 kMainWord0 = 0x6E69616Du; // "main"
constexpr u32 kBitsOne = 0x3F800000u;
constexpr u32 kBitsNaN = 0x7FC00000u;

// Vertex shader. With an input: Position = Location 0. Without one:
// Position = (NaN, 1, 1, 1), so no pixel is ever covered.
SpirvBuilder BuildVS(bool with_input)
{
    SpirvBuilder b(32);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, 0u, 12u});
    if (with_input)
        b.Op(kOpDecorate, {10u, kDecLocation, 0u});
    b.Op(kOpDecorate, {12u, kDecBuiltIn, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    b.Op(kOpConstant, {5u, 14u, kBitsNaN});
    b.Op(kOpConstant, {5u, 15u, kBitsOne});
    if (with_input)
        b.Op(kOpVariable, {7u, 10u, kScInput});
    b.Op(kOpVariable, {8u, 12u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    if (with_input)
        b.Op(kOpLoad, {6u, 21u, 10u});
    else
        b.Op(kOpCompositeConstruct, {6u, 21u, 14u, 15u, 15u, 15u});
    b.Op(kOpStore, {12u, 21u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Fragment shader: opaque white.
SpirvBuilder BuildWhiteFS()
{
    SpirvBuilder b(32);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, 0u, 11u});
    b.Op(kOpDecorate, {11u, kDecLocation, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    b.Op(kOpConstant, {5u, 15u, kBitsOne});
    b.Op(kOpVariable, {8u, 11u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    b.Op(kOpCompositeConstruct, {6u, 21u, 15u, 15u, 15u, 15u});
    b.Op(kOpStore, {11u, 21u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

struct ShaderPipe
{
    gfx::VkShaderModule vs = 0;
    gfx::VkShaderModule fs = 0;
    gfx::VkPipelineLayout layout = 0;
    gfx::VkPipeline pipe = 0;

    void Create(gfx::VkDevice dev, bool vs_with_input)
    {
        const auto v = BuildVS(vs_with_input);
        const auto f = BuildWhiteFS();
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

// One triangle that covers every target: clip-space (-1,-1) (3,-1) (-1,3).
void UploadFullTriangle(HostBuffer& vb, gfx::VkDevice dev)
{
    const float v[12] = {-1.0f, -1.0f, 0.0f, 1.0f, 3.0f, -1.0f, 0.0f, 1.0f, -1.0f, 3.0f, 0.0f, 1.0f};
    vb.Create(dev, sizeof(v));
    vb.Upload(v, sizeof(v));
}

template <typename Record> gfx::VkResult SubmitOne(VkTestEnv& env, gfx::VkFence fence, Record record)
{
    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    record(cb);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    const gfx::VkResult r = gfx::VkQueueSubmit(env.queue, 1u, &cb, fence);
    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);
    return r;
}

u64 ScreenWritesOf(VkTestEnv& env, const ShaderPipe& pipe, const HostBuffer& vb)
{
    g_screen_writes = 0;
    EXPECT_TRUE(SubmitOne(env, 0,
                          [&](gfx::VkCommandBuffer cb)
                          {
                              const u64 off = 0;
                              gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe.pipe);
                              gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
                              gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u);
                          }) == gfx::VkResult::Success);
    return g_screen_writes;
}

// ===========================================================================
// 1. Only an in-kernel owner draws into the live screen
// ===========================================================================
void TestProgramNeverDrawsIntoTheScreen()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto proc = std::make_unique<duetos::core::Process>();
    proc->pid = 7u;
    for (const bool kernel_owner : {false, true})
    {
        g_host_current_process = kernel_owner ? nullptr : proc.get();
        VkTestEnv env;
        env.Init();
        ShaderPipe pipe;
        pipe.Create(env.dev, /*vs_with_input=*/true);
        HostBuffer vb;
        UploadFullTriangle(vb, env.dev);

        // No render pass at all.
        const u64 bare = ScreenWritesOf(env, pipe, vb);
        if (kernel_owner)
            EXPECT_TRUE(bare > 0u);
        else
            EXPECT_EQ(bare, 0u);

        // A render pass whose framebuffer is gone by the time of the submit.
        OffscreenTarget rt;
        rt.Create(env.dev, 8u, 8u, gfx::internal::kVkFormatB8G8R8A8Unorm);
        const u64 off = 0;
        const gfx::VkRect2D area{{0, 0}, {8u, 8u}};
        const gfx::VkClearColorValue clear{};
        gfx::VkCommandBuffer cb = 0;
        EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear) == gfx::VkResult::Success);
        gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe.pipe);
        gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
        gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u);
        gfx::VkCmdEndRenderPass(cb);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        // While the framebuffer lives, the draw lands in the program's image.
        rt.FillArgb(0xFF102030u);
        g_screen_writes = 0;
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);
        EXPECT_EQ(g_screen_writes, 0u);
        EXPECT_EQ(rt.ReadPixelArgb(4u, 4u), 0xFFFFFFFFu);
        gfx::VkDestroyFramebuffer(env.dev, rt.fb);
        rt.fb = 0;
        (void)gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u);
        if (!kernel_owner)
            EXPECT_EQ(g_screen_writes, 0u);
        gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);

        // An image that carries the scanout flag, in both rasterizers.
        gfx::VkImage scan = 0;
        EXPECT_TRUE(gfx::VkCreateImage(env.dev, gfx::VkExtent3D{16u, 16u, 1u}, gfx::kImageScanoutBacked, &scan) ==
                    gfx::VkResult::Success);
        // VkCreateImage drops the flag for a program; the rasterizers must not
        // depend on that.
        gfx::internal::g_image_data[gfx::internal::SlotOf(scan, gfx::internal::kImageBase)].flags =
            gfx::kImageScanoutBacked;
        gfx::internal::RasterState st{};
        st.rt_image = scan;
        st.vertex_buffer = vb.buf;
        st.bound_pipeline = pipe.pipe;
        st.topology = 3u;
        st.fb_w = 64u;
        st.fb_h = 64u;
        g_screen_writes = 0;
        EXPECT_EQ(gfx::internal::ShaderRasterizeDraw(st, 0u, 3u), kernel_owner);
        EXPECT_EQ(g_screen_writes > 0u, kernel_owner);
        // Fixed function: {i16 x, i16 y, u32 argb} per vertex.
        const u32 tri[6] = {0u, 0xFFFFFFFFu, 15u, 0xFFFFFFFFu, 15u << 16, 0xFFFFFFFFu};
        HostBuffer fixed_vb;
        fixed_vb.Create(env.dev, sizeof(tri));
        fixed_vb.Upload(tri, sizeof(tri));
        st.vertex_buffer = fixed_vb.buf;
        g_screen_writes = 0;
        gfx::internal::RasterizeDuetDraw(st, 0u, 3u);
        EXPECT_EQ(g_screen_writes > 0u, kernel_owner);

        gfx::VkDestroyImage(env.dev, scan);
        fixed_vb.Destroy(env.dev);
        rt.Destroy(env.dev);
        vb.Destroy(env.dev);
        pipe.Destroy(env.dev);
        env.Destroy();
    }
    g_host_current_process = nullptr;
    CheckZeroLeaks(live_before);
}

// ===========================================================================
// 2. One submit does a bounded amount of work
// ===========================================================================
void TestSubmitWorkIsBounded()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto proc = std::make_unique<duetos::core::Process>();
    proc->pid = 7u;
    g_host_current_process = proc.get();
    g_kill_after_checks = 0;
    VkTestEnv env;
    env.Init();
    ShaderPipe pipe;
    pipe.Create(env.dev, /*vs_with_input=*/false);
    OffscreenTarget rt;
    rt.Create(env.dev, 64u, 64u, gfx::internal::kVkFormatB8G8R8A8Unorm);
    const gfx::VkRect2D area{{0, 0}, {64u, 64u}};
    const gfx::VkClearColorValue clear{};
    const u64 off = 0;

    // Vertex shader runs: the count is the program's, no buffer limits it.
    auto big_draw = [&](gfx::VkCommandBuffer cb)
    {
        gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear);
        gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe.pipe);
        gfx::VkCmdDraw(cb, 300000u, 1u, 0u, 0u);
        gfx::VkCmdDraw(cb, 300000u, 1u, 0u, 0u);
        gfx::VkCmdEndRenderPass(cb);
    };
    const u32 before_runs = gfx::internal::g_spirv_entry_point_executions;
    EXPECT_TRUE(SubmitOne(env, 0, big_draw) == gfx::VkResult::ErrorDeviceLost);
    const u32 runs = gfx::internal::g_spirv_entry_point_executions - before_runs;
    EXPECT_TRUE(runs > 0u);
    EXPECT_TRUE(runs <= 65536u);

    // A pending kill of the submitting task ends the replay much earlier.
    g_kill_checks = 0;
    g_kill_after_checks = 1;
    const u32 before_kill = gfx::internal::g_spirv_entry_point_executions;
    (void)SubmitOne(env, 0, big_draw);
    EXPECT_TRUE(g_kill_checks > 1u);
    EXPECT_TRUE(gfx::internal::g_spirv_entry_point_executions - before_kill <= 4096u);
    g_kill_after_checks = 0;

    // Fixed function, many covering triangles: the last one is another colour
    // and must not be reached. Then the same list, short enough, is complete.
    constexpr u32 kTriangles = 3000u;
    std::vector<u32> verts;
    for (u32 t = 0; t < kTriangles; ++t)
    {
        const u32 argb = (t + 1u == kTriangles) ? 0xFFFF0000u : 0xFF00FF00u;
        for (const u32 xy : {0u, 200u, 200u << 16})
        {
            verts.push_back(xy);
            verts.push_back(argb);
        }
    }
    HostBuffer vb;
    vb.Create(env.dev, verts.size() * 4u);
    vb.Upload(verts.data(), verts.size() * 4u);
    auto draw_from = [&](u32 first, u32 count)
    {
        return SubmitOne(env, 0,
                         [&](gfx::VkCommandBuffer cb)
                         {
                             gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear);
                             gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
                             gfx::VkCmdDraw(cb, count, 1u, first, 0u);
                             gfx::VkCmdEndRenderPass(cb);
                         });
    };
    EXPECT_TRUE(draw_from(0u, kTriangles * 3u) == gfx::VkResult::ErrorDeviceLost);
    EXPECT_EQ(rt.ReadPixelArgb(4u, 4u), 0xFF00FF00u);
    EXPECT_TRUE(draw_from((kTriangles - 10u) * 3u, 30u) == gfx::VkResult::Success);
    EXPECT_EQ(rt.ReadPixelArgb(4u, 4u), 0xFFFF0000u);

    // An index count far past the index buffer: the list ends with the buffer
    // and no lock is taken per index.
    const duetos::u16 idx[3] = {0u, 1u, 2u};
    HostBuffer ib;
    ib.Create(env.dev, sizeof(idx));
    ib.Upload(idx, sizeof(idx));
    for (const u32 topology : {0u, 1u, 2u, 3u, 4u, 5u})
    {
        g_vk_lock_acquires = 0;
        EXPECT_TRUE(SubmitOne(env, 0,
                              [&](gfx::VkCommandBuffer cb)
                              {
                                  gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear);
                                  gfx::VkCmdSetPrimitiveTopology(cb, topology);
                                  gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &off);
                                  gfx::VkCmdBindIndexBuffer(cb, ib.buf, 0u, gfx::VkIndexType::Uint16);
                                  gfx::VkCmdDrawIndexed(cb, 300000u, 1u, 0u, 0, 0u);
                                  gfx::VkCmdEndRenderPass(cb);
                              }) == gfx::VkResult::Success);
        EXPECT_TRUE(g_vk_lock_acquires < 1000u);
        EXPECT_EQ(rt.ReadPixelArgb(0u, 0u), 0xFF00FF00u);
    }

    // Transfers and clears count as well: the small fill at the end is not
    // reached behind a long list of large ones.
    HostBuffer large;
    large.Create(env.dev, 1024u * 1024u);
    HostBuffer small;
    small.Create(env.dev, 64u);
    const u32 zero[16] = {};
    for (const bool copy : {false, true})
    {
        small.Upload(zero, sizeof(zero));
        auto transfers = [&](u32 count)
        {
            return SubmitOne(env, 0,
                             [&](gfx::VkCommandBuffer cb)
                             {
                                 for (u32 i = 0; i < count; ++i)
                                 {
                                     if (copy)
                                         gfx::VkCmdCopyBuffer(cb, large.buf, large.buf, 0u, 64u, 1024u * 1024u - 64u);
                                     else
                                         gfx::VkCmdFillBuffer(cb, large.buf, 0u, 1024u * 1024u, i);
                                 }
                                 gfx::VkCmdFillBuffer(cb, small.buf, 0u, 64u, 0x5A5A5A5Au);
                             });
        };
        auto small_word = [&]() -> u32
        {
            u32 v = 0;
            std::memcpy(&v, small.Bytes(), sizeof(v));
            return v;
        };
        EXPECT_TRUE(transfers(200u) == gfx::VkResult::ErrorDeviceLost);
        EXPECT_EQ(small_word(), 0u);
        EXPECT_TRUE(transfers(2u) == gfx::VkResult::Success);
        EXPECT_EQ(small_word(), 0x5A5A5A5Au);
    }

    // The fence of a stopped submit is signalled: nobody waits forever.
    gfx::VkFence fence = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, false, &fence) == gfx::VkResult::Success);
    EXPECT_TRUE(SubmitOne(env, fence, big_draw) == gfx::VkResult::ErrorDeviceLost);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, fence) == gfx::VkResult::Success);
    gfx::VkDestroyFence(env.dev, fence);

    // A secondary buffer cannot execute buffers itself, so replay does not nest.
    gfx::VkCommandBuffer sec = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers2(env.dev, env.pool, gfx::VkCommandBufferLevel::Secondary, 1u, &sec) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(sec) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdExecuteCommands(sec, 1u, &sec) == gfx::VkResult::ErrorInitializationFailed);
    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &sec);

    // The replay refuses nesting by itself. A buffer that recorded its list as
    // a primary and is a secondary by the time it is executed (the two are set
    // under separate lock holds) does not reach a second level.
    gfx::VkCommandBuffer leaf = 0;
    gfx::VkCommandBuffer middle = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers2(env.dev, env.pool, gfx::VkCommandBufferLevel::Secondary, 1u, &leaf) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &middle) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(leaf) == gfx::VkResult::Success);
    gfx::VkCmdFillBuffer(leaf, small.buf, 0u, 64u, 0x11111111u);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(leaf) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(middle) == gfx::VkResult::Success);
    gfx::VkCmdFillBuffer(middle, small.buf, 0u, 64u, 0x22222222u);
    EXPECT_TRUE(gfx::VkCmdExecuteCommands(middle, 1u, &leaf) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(middle) == gfx::VkResult::Success);
    auto word_after = [&](gfx::VkCommandBuffer executed) -> u32
    {
        small.Upload(zero, sizeof(zero));
        EXPECT_TRUE(SubmitOne(env, 0,
                              [&](gfx::VkCommandBuffer cb)
                              {
                                  EXPECT_TRUE(gfx::VkCmdExecuteCommands(cb, 1u, &executed) == gfx::VkResult::Success);
                              }) == gfx::VkResult::Success);
        u32 v = 0;
        std::memcpy(&v, small.Bytes(), sizeof(v));
        return v;
    };
    EXPECT_EQ(word_after(leaf), 0x11111111u);
    gfx::internal::g_cmdbuf_data[gfx::internal::SlotOf(middle, gfx::internal::kCmdBufBase)].is_secondary = true;
    EXPECT_EQ(word_after(middle), 0x22222222u);
    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &middle);
    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &leaf);

    small.Destroy(env.dev);
    large.Destroy(env.dev);
    ib.Destroy(env.dev);
    vb.Destroy(env.dev);
    rt.Destroy(env.dev);
    pipe.Destroy(env.dev);
    env.Destroy();
    g_host_current_process = nullptr;
    CheckZeroLeaks(live_before);
}

// ===========================================================================
// 3. A shader instruction costs what its length makes it cost
// ===========================================================================
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpIAdd = 128;
constexpr u16 kOpPhi = 245;
constexpr u16 kOpBranch = 249;

// An endless loop that counts its passes in the output variable. Each pass
// also runs one instruction of `long_words` words (0 = none).
u32 PassesUntilTheBudgetEnds(u16 long_op, u32 long_words)
{
    SpirvBuilder b(32);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, 0u, 12u});
    b.Op(kOpDecorate, {12u, kDecLocation, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeInt, {5u, 32u, 0u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {8u, kScOutput, 5u});
    b.Op(kOpConstant, {5u, 15u, 1u});
    b.Op(kOpVariable, {8u, 12u, kScOutput});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    b.Op(kOpBranch, {21u});
    b.Op(kOpLabel, {21u});
    if (long_words != 0u)
    {
        // Operands that name nothing: value id 0, parent label id 0.
        std::vector<u32> words(long_words - 1u, 0u);
        words[0] = (long_op == kOpPhi) ? 5u : 6u;
        words[1] = 24u;
        b.OpWords(long_op, words);
    }
    b.Op(kOpLoad, {5u, 22u, 12u});
    b.Op(kOpIAdd, {5u, 23u, 22u, 15u});
    b.Op(kOpStore, {12u, 23u});
    b.Op(kOpBranch, {21u});
    b.Op(kOpFunctionEnd, {});

    auto prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(b.Data(), b.WordCount(), prog.get()));
    spirv::ResetIO(prog.get());
    const u32 exhausted = gfx::internal::g_spirv_step_budget_exhausted;
    EXPECT_FALSE(spirv::ExecuteEntryPoint(prog.get(), "main"));
    EXPECT_EQ(gfx::internal::g_spirv_step_budget_exhausted, exhausted + 1u);
    u32 passes = 0;
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, &passes, sizeof(passes)));
    return passes;
}

void TestLongInstructionsUseUpTheBudget()
{
    constexpr u32 kLongest = 65535u;
    // Short instructions keep the whole budget: 4 steps per pass.
    EXPECT_TRUE(PassesUntilTheBudgetEnds(0u, 0u) >= 8000u);
    for (const u16 op : {kOpCompositeConstruct, kOpPhi})
    {
        const u32 passes = PassesUntilTheBudgetEnds(op, kLongest);
        EXPECT_TRUE(passes >= 1u);
        EXPECT_TRUE(static_cast<u64>(passes) * kLongest <= 1000000u);
        // A vec4 built from four operands costs one step as before.
        if (op == kOpCompositeConstruct)
            EXPECT_TRUE(PassesUntilTheBudgetEnds(op, 7u) >= 6000u);
    }
}

} // namespace

int main()
{
    TestProgramNeverDrawsIntoTheScreen();
    TestSubmitWorkIsBounded();
    TestLongInstructionsUseUpTheBudget();
    return duetos_host_test::finish_main("vk_draw_scope");
}
