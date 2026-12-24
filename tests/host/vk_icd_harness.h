#pragma once

// tests/host/vk_icd_harness.h
//
// Host surface for tests that link the real graphics_vk*.cpp files: the kernel
// functions those files call, a SPIR-V builder, and small owners for the Vulkan
// objects a picture test needs. Include it from exactly one .cpp of a test.
//
// Pixels are read from the image's own backing, so a test can state the colour
// of every pixel. Counters: g_live_kmallocs (balance), g_kmalloc_calls (every
// allocation), g_vk_lock_acquires, g_screen_writes, g_kill_checks.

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
std::atomic<duetos::u64> g_kmalloc_calls{0};
// When not 0, the KMalloc call with this number (counted from g_kmalloc_calls)
// fails.
std::atomic<duetos::u64> g_kmalloc_fail_at{0};
// Every fresh block and frame is full of this byte, as the kernel heap is full
// of what its last owner left: 0x3F3F3F3F is 0.747f, which shows in a picture.
constexpr int kStaleByte = 0x3F;
std::atomic<duetos::u64> g_monotonic_ns{1000};
duetos::u32 g_host_fb[kHostFbW * kHostFbH]{};

thread_local duetos::core::Process* g_host_current_process = nullptr;
duetos::u64 g_screen_writes = 0;
// Written by every thread that draws: the first under the host mutex, the
// second atomically.
duetos::u64 g_vk_lock_acquires = 0;
std::atomic<duetos::u64> g_kill_checks{0};
duetos::u64 g_kill_after_checks = 0;

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel-surface shims for hosting real graphics_vk*.cpp TUs.
// ---------------------------------------------------------------------------

namespace duetos::mm
{

void* KMalloc(u64 size)
{
    if (g_kmalloc_calls.fetch_add(1, std::memory_order_relaxed) + 1u == g_kmalloc_fail_at.load())
        return nullptr;
    const std::size_t n = (size == 0u) ? 1u : static_cast<std::size_t>(size);
    void* p = std::malloc(n);
    if (p != nullptr)
    {
        std::memset(p, kStaleByte, n);
        g_live_kmallocs.fetch_add(1, std::memory_order_relaxed);
    }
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
    std::memset(p, kStaleByte, static_cast<std::size_t>(count * kPageSize));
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
    g_host_vk_mutex.lock();
    ++g_vk_lock_acquires;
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

inline void CheckZeroLeaks(int64_t live_before)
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

inline constexpr u16 kOpMemoryModel = 14;
inline constexpr u16 kOpEntryPoint = 15;
inline constexpr u16 kOpCapability = 17;
inline constexpr u16 kOpTypeVoid = 19;
inline constexpr u16 kOpTypeFloat = 22;
inline constexpr u16 kOpTypeVector = 23;
inline constexpr u16 kOpTypePointer = 32;
inline constexpr u16 kOpTypeFunction = 33;
inline constexpr u16 kOpConstant = 43;
inline constexpr u16 kOpFunction = 54;
inline constexpr u16 kOpFunctionEnd = 56;
inline constexpr u16 kOpVariable = 59;
inline constexpr u16 kOpLoad = 61;
inline constexpr u16 kOpStore = 62;
inline constexpr u16 kOpDecorate = 71;
inline constexpr u16 kOpCompositeConstruct = 80;
inline constexpr u16 kOpLabel = 248;
inline constexpr u16 kOpReturn = 253;

inline constexpr u32 kScInput = 1;
inline constexpr u32 kScOutput = 3;
inline constexpr u32 kDecBuiltIn = 11;
inline constexpr u32 kDecLocation = 30;
inline constexpr u32 kMainWord0 = 0x6E69616Du; // "main"
inline constexpr u32 kBitsOne = 0x3F800000u;
inline constexpr u32 kBitsNaN = 0x7FC00000u;

// Vertex shader. With an input: Position = Location 0. Without one:
// Position = (NaN, 1, 1, 1), so no pixel is ever covered.
inline SpirvBuilder BuildVS(bool with_input)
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
inline SpirvBuilder BuildWhiteFS()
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
inline void UploadFullTriangle(HostBuffer& vb, gfx::VkDevice dev)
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

} // namespace
