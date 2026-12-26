// tests/host/test_vulkan_spirv_wave13.cpp
//
// Wave 13 Slice 2 (Track 7) hosted regression tests for the real kernel
// Vulkan ICD, rasterizer, depth-surface manager, format table, and SPIR-V
// interpreter (`graphics_vk*.cpp` + `kernel/util/soft_float.cpp`):
//   1. Kernel boot self-tests (`spirv::SelfTest()` + `GraphicsIcdSelfTest()`)
//      executed end-to-end with zero handle, depth-surface, or KMalloc leaks.
//   2. Per-render-target 16-bit depth attachments: multiple independent
//      off-screen images of differing extents, Less/Greater/Always/Never,
//      depth-write toggling, fractional `VkCmdClearDepthStencilImage`,
//      `VkCmdClearAttachments`, shader-rasterized Z-buffer + `OpKill`,
//      OOM fail-closed safety, and reclamation on `VkDestroyImage` /
//      `VkReapByOwner` / `DepthSurfaceFreeAll`.
//   3. Multi-format rasterization, clear, copy, blit (Nearest & Linear),
//      image-to-buffer copy, and texel sampling across all 8 recognised
//      formats (`BGRA8`, `RGBA8`, `R8`, `R8G8`, `R16`, `RGBA32F` HDR,
//      `RGB8`, `BGR8`).
//   4. Multi-invocation SPIR-V compute workgroups: `OpControlBarrier`
//      producer->consumer ordering, two-phase barrier reduction, cross-
//      workgroup `Workgroup` memory isolation, end-to-end `VkCmdDispatch`
//      with writable SSBOs, and OOM fail-closed safety.
//   5. Real SPIR-V atomics (`OpAtomicIAdd`, `ISub`, `IIncrement`,
//      `IDecrement`, `UMax`, `UMin`, `SMax`, `SMin`, `And`, `Or`, `Xor`,
//      `Exchange`, `CompareExchange`, `Load`, `Store`) across 16
//      invocations on both `Workgroup` and `StorageBuffer` memory.
//   6. 2x2-quad finite-difference derivatives (`OpDPdx`/`OpDPdy`/`OpFwidth`
//      Fine & Coarse) on nonlinear computed intermediates via both direct
//      `ExecuteFragmentQuad` and end-to-end `VkCmdDraw` into `RGBA32F`.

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
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kHostFbW = 32;
constexpr duetos::u32 kHostFbH = 32;

std::mutex g_host_vk_mutex;
std::atomic<int64_t> g_live_kmallocs{0};
std::atomic<bool> g_fail_kmallocs{false};
std::atomic<duetos::u64> g_monotonic_ns{1000};
duetos::u32 g_host_fb[kHostFbW * kHostFbH]{};

thread_local duetos::core::Process* g_host_current_process = nullptr;

duetos::u32 FloatBits(float f)
{
    duetos::u32 bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    return bits;
}

float BitsToFloat(duetos::u32 bits)
{
    float f = 0.0f;
    std::memcpy(&f, &bits, sizeof(f));
    return f;
}

duetos::u32 ReadLe32(const duetos::u8* p)
{
    return static_cast<duetos::u32>(p[0]) | (static_cast<duetos::u32>(p[1]) << 8) |
           (static_cast<duetos::u32>(p[2]) << 16) | (static_cast<duetos::u32>(p[3]) << 24);
}

duetos::u16 ReadLe16(const duetos::u8* p)
{
    return static_cast<duetos::u16>(static_cast<duetos::u32>(p[0]) | (static_cast<duetos::u32>(p[1]) << 8));
}

void WriteV1(duetos::u8* dst, duetos::i16 x, duetos::i16 y, duetos::i16 z, duetos::u32 argb)
{
    const auto ux = static_cast<duetos::u16>(x);
    const auto uy = static_cast<duetos::u16>(y);
    const auto uz = static_cast<duetos::u16>(z);
    dst[0] = static_cast<duetos::u8>(ux & 0xFFu);
    dst[1] = static_cast<duetos::u8>((ux >> 8) & 0xFFu);
    dst[2] = static_cast<duetos::u8>(uy & 0xFFu);
    dst[3] = static_cast<duetos::u8>((uy >> 8) & 0xFFu);
    dst[4] = static_cast<duetos::u8>(uz & 0xFFu);
    dst[5] = static_cast<duetos::u8>((uz >> 8) & 0xFFu);
    dst[6] = 0;
    dst[7] = 0;
    dst[8] = static_cast<duetos::u8>(argb & 0xFFu);
    dst[9] = static_cast<duetos::u8>((argb >> 8) & 0xFFu);
    dst[10] = static_cast<duetos::u8>((argb >> 16) & 0xFFu);
    dst[11] = static_cast<duetos::u8>((argb >> 24) & 0xFFu);
}

void WriteFloatLe(duetos::u8* dst, float f)
{
    const duetos::u32 bits = FloatBits(f);
    dst[0] = static_cast<duetos::u8>(bits & 0xFFu);
    dst[1] = static_cast<duetos::u8>((bits >> 8) & 0xFFu);
    dst[2] = static_cast<duetos::u8>((bits >> 16) & 0xFFu);
    dst[3] = static_cast<duetos::u8>((bits >> 24) & 0xFFu);
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel-surface shims for hosting all real graphics_vk*.cpp TUs.
// ---------------------------------------------------------------------------

namespace duetos::mm
{

void* KMalloc(u64 size)
{
    if (g_fail_kmallocs.load(std::memory_order_relaxed))
        return nullptr;
    const std::size_t n = (size == 0) ? 1u : static_cast<std::size_t>(size);
    void* p = std::malloc(n);
    if (p != nullptr)
    {
        std::memset(p, 0x3F, n); // what the last owner of the block left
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

void* PhysToVirt(PhysAddr)
{
    return nullptr;
}

bool IsUserAddressRange(u64, u64)
{
    return false;
}

core::Result<PhysAddr> AllocateContiguousFrames(u64)
{
    return core::Err{core::ErrorCode::OutOfMemory};
}

void FreeContiguousFrames(PhysAddr, u64) {}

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

// VkWaitForFences yields between polls, and GraphicsIcdSelfTest's cross-thread
// fence leg spawns a worker: back both with real host threads.
namespace
{
thread_local void (*g_on_sched_yield)() = nullptr;
} // namespace

namespace duetos::sched
{

bool SchedCurrentTaskKillPending()
{
    return false;
}

void SchedYield()
{
    if (g_on_sched_yield != nullptr)
    {
        auto fn = g_on_sched_yield;
        g_on_sched_yield = nullptr;
        fn();
    }
    std::this_thread::yield();
}

void SchedSleepTicks(u64)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char*, TaskPriority)
{
    std::thread(entry, arg).detach();
    return TaskCreateResult{true, 1};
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
    if (x < kHostFbW && y < kHostFbH)
        g_host_fb[y * kHostFbW + x] = rgb;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    if (x >= kHostFbW || y >= kHostFbH)
        return;
    const u32 a = (argb >> 24) & 0xFFu;
    if (a == 0xFFu)
    {
        g_host_fb[y * kHostFbW + x] = argb & 0x00FFFFFFu;
        return;
    }
    if (a == 0u)
        return;
    const u32 dst = g_host_fb[y * kHostFbW + x];
    const u32 inv = 255u - a;
    const u32 r = (((argb >> 16) & 0xFFu) * a + ((dst >> 16) & 0xFFu) * inv + 127u) / 255u;
    const u32 g = (((argb >> 8) & 0xFFu) * a + ((dst >> 8) & 0xFFu) * inv + 127u) / 255u;
    const u32 b = ((argb & 0xFFu) * a + (dst & 0xFFu) * inv + 127u) / 255u;
    g_host_fb[y * kHostFbW + x] = (r << 16) | (g << 8) | b;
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
// Compact SPIR-V word-stream builder & test helpers.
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
        m_words.push_back((wc << 16) | static_cast<u32>(opcode));
        for (u32 w : operands)
            m_words.push_back(w);
    }

    const u32* Data() const { return m_words.data(); }
    u32 WordCount() const { return static_cast<u32>(m_words.size()); }
    u64 ByteSize() const { return static_cast<u64>(m_words.size()) * sizeof(u32); }

  private:
    std::vector<u32> m_words;
};

constexpr u16 kOpMemoryModel = 14;
constexpr u16 kOpEntryPoint = 15;
constexpr u16 kOpExecutionMode = 16;
constexpr u16 kOpCapability = 17;
constexpr u16 kOpTypeVoid = 19;
constexpr u16 kOpTypeBool = 20;
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpTypeFloat = 22;
constexpr u16 kOpTypeVector = 23;
constexpr u16 kOpTypeArray = 28;
constexpr u16 kOpTypeRuntimeArray = 29;
constexpr u16 kOpTypeStruct = 30;
constexpr u16 kOpTypePointer = 32;
constexpr u16 kOpTypeFunction = 33;
constexpr u16 kOpConstant = 43;
constexpr u16 kOpFunction = 54;
constexpr u16 kOpFunctionEnd = 56;
constexpr u16 kOpVariable = 59;
constexpr u16 kOpLoad = 61;
constexpr u16 kOpStore = 62;
constexpr u16 kOpAccessChain = 65;
constexpr u16 kOpDecorate = 71;
constexpr u16 kOpMemberDecorate = 72;
constexpr u16 kOpCompositeConstruct = 80;
constexpr u16 kOpCompositeExtract = 81;
constexpr u16 kOpIAdd = 128;
constexpr u16 kOpISub = 130;
constexpr u16 kOpIMul = 132;
constexpr u16 kOpFMul = 133;
constexpr u16 kOpShiftLeftLogical = 196;
constexpr u16 kOpBitwiseOr = 197;
constexpr u16 kOpBitwiseAnd = 199;
constexpr u16 kOpNot = 200;
constexpr u16 kOpDPdx = 207;
constexpr u16 kOpDPdy = 208;
constexpr u16 kOpDPdxFine = 210;
constexpr u16 kOpDPdyFine = 211;
constexpr u16 kOpFwidthFine = 212;
constexpr u16 kOpDPdxCoarse = 213;
constexpr u16 kOpDPdyCoarse = 214;
constexpr u16 kOpFwidthCoarse = 215;
constexpr u16 kOpControlBarrier = 224;
constexpr u16 kOpMemoryBarrier = 225;
constexpr u16 kOpAtomicLoad = 227;
constexpr u16 kOpAtomicStore = 228;
constexpr u16 kOpAtomicExchange = 229;
constexpr u16 kOpAtomicCompareExchange = 230;
constexpr u16 kOpAtomicIIncrement = 232;
constexpr u16 kOpAtomicIDecrement = 233;
constexpr u16 kOpAtomicIAdd = 234;
constexpr u16 kOpAtomicISub = 235;
constexpr u16 kOpAtomicSMin = 236;
constexpr u16 kOpAtomicUMin = 237;
constexpr u16 kOpAtomicSMax = 238;
constexpr u16 kOpAtomicUMax = 239;
constexpr u16 kOpAtomicAnd = 240;
constexpr u16 kOpAtomicOr = 241;
constexpr u16 kOpAtomicXor = 242;
constexpr u16 kOpSelectionMerge = 247;
constexpr u16 kOpLabel = 248;
constexpr u16 kOpBranch = 249;
constexpr u16 kOpBranchConditional = 250;
constexpr u16 kOpKill = 252;
constexpr u16 kOpReturn = 253;
constexpr u16 kOpULessThan = 176;
constexpr u16 kOpFOrdGreaterThan = 186;
constexpr u16 kOpIEqual = 170;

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
        bytes = static_cast<u64>(w) * h * (bpt == 0 ? 4u : bpt);
        const u64 alloc_sz = bytes < 256u ? 256u : bytes;
        EXPECT_TRUE(gfx::VkCreateImageWithFormat(dev, gfx::VkExtent3D{w, h, 1}, fmt, 0, &img) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateMemory(dev, alloc_sz, /*host-visible=*/1, &mem) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBindImageMemory(dev, img, mem, 0) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateImageView(dev, img, &view) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateRenderPass(dev, &rp) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateFramebuffer(dev, rp, view, gfx::VkExtent2D{w, h}, &fb) == gfx::VkResult::Success);
    }

    void Destroy(gfx::VkDevice dev)
    {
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

    std::vector<u8> ReadBytes(gfx::VkDevice dev) const
    {
        std::vector<u8> out(static_cast<std::size_t>(bytes), 0u);
        void* p = nullptr;
        EXPECT_TRUE(gfx::VkMapMemory(dev, mem, 0, bytes, &p) == gfx::VkResult::Success);
        EXPECT_TRUE(p != nullptr);
        std::memcpy(out.data(), p, static_cast<std::size_t>(bytes));
        gfx::VkUnmapMemory(dev, mem);
        return out;
    }
};

// ---------------------------------------------------------------------------
// 1. Kernel boot self-tests (SPIR-V + Vulkan ICD) run cleanly with zero leaks.
// ---------------------------------------------------------------------------
void TestBootSelftestsPassZeroLeak()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    spirv::SelfTest();
    EXPECT_TRUE(gfx::GraphicsIcdSelfTest() == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 2. Per-render-target depth attachments, ops, clears, OOM, and reclamation.
// ---------------------------------------------------------------------------
void TestOffscreenPerTargetDepthAndReclaim()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt_a;
    rt_a.Create(env.dev, 16, 16, gfx::internal::kVkFormatR8G8B8A8Unorm);
    OffscreenTarget rt_b;
    rt_b.Create(env.dev, 24, 12, gfx::internal::kVkFormatB8G8R8A8Unorm);

    // Vertex buffer with 5 overlapping v1 triangles at different Z depths:
    //   0..2: near red     (z = -20000 -> unorm 12768)
    //   3..5: far blue     (z = +20000 -> unorm 52768)
    //   6..8: closer green (z = -30000 -> unorm 2768)
    //   9..11: mid orange  (z =  -1000 -> unorm 31768)
    //  12..14: mid+1 cyan  (z =  +1000 -> unorm 33768)
    gfx::VkBuffer vb = 0;
    gfx::VkDeviceMemory vb_mem = 0;
    EXPECT_TRUE(gfx::VkCreateBuffer(env.dev, 256, &vb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateMemory(env.dev, 256, 1, &vb_mem) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBindBufferMemory(env.dev, vb, vb_mem, 0) == gfx::VkResult::Success);
    void* vb_map = nullptr;
    EXPECT_TRUE(gfx::VkMapMemory(env.dev, vb_mem, 0, 256, &vb_map) == gfx::VkResult::Success);
    auto* vp = static_cast<u8*>(vb_map);
    auto put_tri = [&](u32 idx, i16 z, u32 argb)
    {
        WriteV1(vp + (idx + 0) * 12, 0, 0, z, argb);
        WriteV1(vp + (idx + 1) * 12, 15, 0, z, argb);
        WriteV1(vp + (idx + 2) * 12, 0, 11, z, argb);
    };
    put_tri(0, -20000, 0xFFFF0000u); // near red
    put_tri(3, 20000, 0xFF0000FFu);  // far blue
    put_tri(6, -30000, 0xFF00FF00u); // closest green
    put_tri(9, -1000, 0xFFFF8000u);  // slightly < 0.5 orange
    put_tri(12, 1000, 0xFF00FFFFu);  // slightly > 0.5 cyan
    gfx::VkUnmapMemory(env.dev, vb_mem);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1, &cb) == gfx::VkResult::Success);
    const u64 vb_off = 0;
    gfx::VkClearColorValue black_clear{};
    black_clear.uint32[0] = 0u;
    black_clear.uint32[1] = 0u;
    black_clear.uint32[2] = 0u;
    black_clear.uint32[3] = 0xFFu;
    const gfx::VkRect2D area_a{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{rt_a.w, rt_a.h}};
    const gfx::VkRect2D area_b{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{rt_b.w, rt_b.h}};

    // Pass 1: Render near red then far blue to rt_a (Less) -> red wins;
    // render far blue then near red to rt_b (Less) -> red wins; then draw
    // closest green to rt_a -> green wins on rt_a while rt_b stays red!
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt_a.rp, rt_a.fb, area_a, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success); // Less
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success); // near red
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 3, 0) == gfx::VkResult::Success); // far blue (occluded)
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);

    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt_b.rp, rt_b.fb, area_b, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 3, 0) == gfx::VkResult::Success); // far blue
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success); // near red (overwrites)
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueWaitIdle(env.queue) == gfx::VkResult::Success);

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 2u);

    auto a_px = rt_a.ReadBytes(env.dev);
    auto b_px = rt_b.ReadBytes(env.dev);
    // Pixel (2, 2) in RGBA8 on rt_a: red [0xFF, 0x00, 0x00, 0xFF].
    const u64 a_off = (2u * rt_a.w + 2u) * 4u;
    EXPECT_EQ(a_px[a_off + 0], 0xFFu);
    EXPECT_EQ(a_px[a_off + 1], 0x00u);
    EXPECT_EQ(a_px[a_off + 2], 0x00u);
    EXPECT_EQ(a_px[a_off + 3], 0xFFu);
    // Pixel (2, 2) in BGRA8 on rt_b: red [0x00, 0x00, 0xFF, 0xFF].
    const u64 b_off = (2u * rt_b.w + 2u) * 4u;
    EXPECT_EQ(b_px[b_off + 0], 0x00u);
    EXPECT_EQ(b_px[b_off + 1], 0x00u);
    EXPECT_EQ(b_px[b_off + 2], 0xFFu);
    EXPECT_EQ(b_px[b_off + 3], 0xFFu);

    // Pass 2: Test depth_write=false, fractional ClearDepthStencilImage(0.5f),
    // CompareOp Greater/Never, and ClearAttachments(depth).
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt_a.rp, rt_a.fb, area_a, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success); // Less
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    // Draw closest green with depth_write = 0 -> paints green, leaves Z = 0xFFFF!
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 6, 0) == gfx::VkResult::Success);
    // Draw far blue with depth_write = 1 -> MUST pass because Z is still 0xFFFF!
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 3, 0) == gfx::VkResult::Success);
    // Never (0) must NOT overwrite even with closest green.
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 6, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    a_px = rt_a.ReadBytes(env.dev);
    EXPECT_EQ(a_px[a_off + 0], 0x00u);
    EXPECT_EQ(a_px[a_off + 1], 0x00u);
    EXPECT_EQ(a_px[a_off + 2], 0xFFu); // blue survived!

    // Pass 3: Fractional ClearDepthStencilImage(0.5f) -> Z = 32767/32768.
    // Cyan (z=+1000 -> 33768) FAILS Less; Orange (z=-1000 -> 31768) PASSES Less.
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt_a.rp, rt_a.fb, area_a, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdClearDepthStencilImage(cb, rt_a.img, 0.5f, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success); // Less
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 12, 0) == gfx::VkResult::Success); // cyan > 0.5 -> rejected
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 9, 0) == gfx::VkResult::Success);  // orange < 0.5 -> accepted
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    a_px = rt_a.ReadBytes(env.dev);
    EXPECT_EQ(a_px[a_off + 0], 0xFFu);
    EXPECT_EQ(a_px[a_off + 1], 0x80u);
    EXPECT_EQ(a_px[a_off + 2], 0x00u); // orange!

    // Pass 4: VkCmdClearAttachments clearing depth back to 1.0f lets
    // far blue pass after closest green was drawn!
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt_a.rp, rt_a.fb, area_a, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 6, 0) == gfx::VkResult::Success); // closest green
    EXPECT_TRUE(gfx::VkCmdClearAttachments(cb, 1, 1, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 3, 0) == gfx::VkResult::Success); // far blue now passes!
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    a_px = rt_a.ReadBytes(env.dev);
    EXPECT_EQ(a_px[a_off + 0], 0x00u);
    EXPECT_EQ(a_px[a_off + 1], 0x00u);
    EXPECT_EQ(a_px[a_off + 2], 0xFFu); // far blue passed after depth clear!

    // OOM fail-closed test: new off-screen target with KMalloc failing.
    OffscreenTarget rt_oom;
    rt_oom.Create(env.dev, 12, 12, gfx::internal::kVkFormatR8G8B8A8Unorm);
    const gfx::VkRect2D area_oom{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{12, 12}};
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt_oom.rp, rt_oom.fb, area_oom, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);

    g_fail_kmallocs.store(true, std::memory_order_relaxed);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    g_fail_kmallocs.store(false, std::memory_order_relaxed);
    // Surface count stayed at 2 (failed allocation did not corrupt or leak a slot).
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 2u);
    // Retry once OOM clears -> allocates depth surface cleanly!
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 3u);

    // Reclamation checks: destroying rt_a drops count to 2; destroying rt_b and rt_oom drops to 0.
    rt_a.Destroy(env.dev);
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 2u);
    rt_b.Destroy(env.dev);
    rt_oom.Destroy(env.dev);
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);

    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1, &cb);
    gfx::VkDestroyBuffer(env.dev, vb);
    gfx::VkFreeMemory(env.dev, vb_mem);
    env.Destroy();
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 3. Shader-rasterized off-screen Z-buffer occlusion + OpKill non-Z-write.
// ---------------------------------------------------------------------------
SpirvBuilder BuildPassthroughPosColorVS()
{
    // layout(location=0) in vec4 inPos;
    // layout(location=1) in vec4 inCol;
    // layout(location=0) out vec4 outCol;
    // out gl_PerVertex { vec4 gl_Position; };
    SpirvBuilder b(30);
    b.Op(kOpCapability, {1});
    b.Op(kOpMemoryModel, {0, 1});
    b.Op(kOpEntryPoint, {0, 4, 0x6E69616Du, 0u, 10, 11, 12, 13});
    b.Op(kOpDecorate, {10, 30, 0}); // inPos Location 0
    b.Op(kOpDecorate, {11, 30, 1}); // inCol Location 1
    b.Op(kOpDecorate, {12, 30, 0}); // outCol Location 0
    b.Op(kOpDecorate, {13, 11, 0}); // gl_Position BuiltIn Position (0)
    b.Op(kOpTypeVoid, {2});
    b.Op(kOpTypeFunction, {3, 2});
    b.Op(kOpTypeFloat, {5, 32});
    b.Op(kOpTypeVector, {6, 5, 4});
    b.Op(kOpTypePointer, {7, 1, 6}); // Input vec4
    b.Op(kOpTypePointer, {8, 3, 6}); // Output vec4
    b.Op(kOpVariable, {7, 10, 1});
    b.Op(kOpVariable, {7, 11, 1});
    b.Op(kOpVariable, {8, 12, 3});
    b.Op(kOpVariable, {8, 13, 3});
    b.Op(kOpFunction, {2, 4, 0, 3});
    b.Op(kOpLabel, {20});
    b.Op(kOpLoad, {6, 21, 10});
    b.Op(kOpLoad, {6, 22, 11});
    b.Op(kOpStore, {13, 21});
    b.Op(kOpStore, {12, 22});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

SpirvBuilder BuildPassthroughColorFS(bool kill_left_half)
{
    // layout(location=0) in vec4 inCol;
    // layout(location=0) out vec4 outCol;
    // If kill_left_half: if (gl_FragCoord.x < 4.0) discard; (checked as 4.0 > x)
    SpirvBuilder b(40);
    b.Op(kOpCapability, {1});
    b.Op(kOpMemoryModel, {0, 1});
    if (kill_left_half)
        b.Op(kOpEntryPoint, {4, 4, 0x6E69616Du, 0u, 10, 11, 12});
    else
        b.Op(kOpEntryPoint, {4, 4, 0x6E69616Du, 0u, 10, 11});
    b.Op(kOpDecorate, {10, 30, 0}); // inCol Location 0
    b.Op(kOpDecorate, {11, 30, 0}); // outCol Location 0
    if (kill_left_half)
        b.Op(kOpDecorate, {12, 11, 15}); // gl_FragCoord BuiltIn FragCoord (15)
    b.Op(kOpTypeVoid, {2});
    b.Op(kOpTypeFunction, {3, 2});
    b.Op(kOpTypeFloat, {5, 32});
    b.Op(kOpTypeVector, {6, 5, 4});
    b.Op(kOpTypeBool, {14});
    b.Op(kOpTypePointer, {7, 1, 6});
    b.Op(kOpTypePointer, {8, 3, 6});
    b.Op(kOpConstant, {5, 15, FloatBits(4.0f)});
    b.Op(kOpVariable, {7, 10, 1});
    b.Op(kOpVariable, {8, 11, 3});
    if (kill_left_half)
        b.Op(kOpVariable, {7, 12, 1});
    b.Op(kOpFunction, {2, 4, 0, 3});
    b.Op(kOpLabel, {20});
    if (kill_left_half)
    {
        b.Op(kOpLoad, {6, 21, 12});
        b.Op(kOpCompositeExtract, {5, 22, 21, 0});
        b.Op(kOpFOrdGreaterThan, {14, 23, 15, 22}); // 4.0 > frag_x
        b.Op(kOpSelectionMerge, {25, 0});
        b.Op(kOpBranchConditional, {23, 24, 25});
        b.Op(kOpLabel, {24});
        b.Op(kOpKill, {});
        b.Op(kOpLabel, {25});
    }
    b.Op(kOpLoad, {6, 26, 10});
    b.Op(kOpStore, {11, 26});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void TestShaderRasterOffscreenDepthAndKill()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt;
    rt.Create(env.dev, 8, 8, gfx::internal::kVkFormatR8G8B8A8Unorm);

    auto vs_b = BuildPassthroughPosColorVS();
    auto fs_ok_b = BuildPassthroughColorFS(false);
    auto fs_kill_b = BuildPassthroughColorFS(true);

    gfx::VkShaderModule vs_mod = 0, fs_ok_mod = 0, fs_kill_mod = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_b.Data(), vs_b.ByteSize(), &vs_mod) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_ok_b.Data(), fs_ok_b.ByteSize(), &fs_ok_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_kill_b.Data(), fs_kill_b.ByteSize(), &fs_kill_mod) ==
                gfx::VkResult::Success);

    gfx::VkPipelineLayout pl_layout = 0;
    gfx::VkPipeline pipe_ok = 0, pipe_kill = 0;
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl_layout) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl_layout, vs_mod, fs_ok_mod, &pipe_ok) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl_layout, vs_mod, fs_kill_mod, &pipe_kill) ==
                gfx::VkResult::Success);
    const gfx::VkVertexBindingDuet vbind{0, 32};
    const gfx::VkVertexAttributeDuet vattrs[2] = {
        {0, 0, 0, 16},
        {1, 0, 16, 16},
    };
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_ok, &vbind, 1, vattrs, 2) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_kill, &vbind, 1, vattrs, 2) == gfx::VkResult::Success);

    // Full-screen triangle vertex data: 2 attributes (loc 0 vec4 pos, loc 1 vec4 color) = 32 bytes/vertex.
    // Triangle 0 (verts 0..2): near z=0.2, red (1, 0, 0, 1)
    // Triangle 1 (verts 3..5): far  z=0.8, blue (0, 0, 1, 1)
    gfx::VkBuffer vb = 0;
    gfx::VkDeviceMemory vb_mem = 0;
    EXPECT_TRUE(gfx::VkCreateBuffer(env.dev, 512, &vb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateMemory(env.dev, 512, 1, &vb_mem) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBindBufferMemory(env.dev, vb, vb_mem, 0) == gfx::VkResult::Success);
    void* vb_map = nullptr;
    EXPECT_TRUE(gfx::VkMapMemory(env.dev, vb_mem, 0, 512, &vb_map) == gfx::VkResult::Success);
    auto* vp = static_cast<u8*>(vb_map);
    auto write_v = [&](u32 i, float x, float y, float z, float r, float g, float bl)
    {
        u8* p = vp + i * 32u;
        WriteFloatLe(p + 0, x);
        WriteFloatLe(p + 4, y);
        WriteFloatLe(p + 8, z);
        WriteFloatLe(p + 12, 1.0f);
        WriteFloatLe(p + 16, r);
        WriteFloatLe(p + 20, g);
        WriteFloatLe(p + 24, bl);
        WriteFloatLe(p + 28, 1.0f);
    };
    write_v(0, -1.0f, -1.0f, 0.2f, 1.0f, 0.0f, 0.0f);
    write_v(1, 3.0f, -1.0f, 0.2f, 1.0f, 0.0f, 0.0f);
    write_v(2, -1.0f, 3.0f, 0.2f, 1.0f, 0.0f, 0.0f);

    write_v(3, -1.0f, -1.0f, 0.8f, 0.0f, 0.0f, 1.0f);
    write_v(4, 3.0f, -1.0f, 0.8f, 0.0f, 0.0f, 1.0f);
    write_v(5, -1.0f, 3.0f, 0.8f, 0.0f, 0.0f, 1.0f);
    gfx::VkUnmapMemory(env.dev, vb_mem);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1, &cb) == gfx::VkResult::Success);
    const u64 vb_off = 0;
    gfx::VkClearColorValue black_clear{};
    black_clear.uint32[0] = 0u;
    black_clear.uint32[1] = 0u;
    black_clear.uint32[2] = 0u;
    black_clear.uint32[3] = 0xFFu;
    const gfx::VkRect2D area{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{8, 8}};

    // Draw near red with `pipe_kill` (kills x < 4, keeps x >= 4) then far blue with `pipe_ok`:
    //   - For x >= 4: near red passed and wrote z=0.2 -> far blue occluded -> RED!
    //   - For x <  4: near red was killed (must NOT write z=0.2!) -> far blue passes -> BLUE!
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, black_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthTestEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthWriteEnable(cb, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetDepthCompareOp(cb, 1) == gfx::VkResult::Success); // Less
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe_kill) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe_ok) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 3, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);

    auto px = rt.ReadBytes(env.dev);
    // Left half (x=1, y=4): killed near red did not write Z -> far blue won!
    const u64 left_off = (4u * 8u + 1u) * 4u;
    EXPECT_EQ(px[left_off + 0], 0x00u);
    EXPECT_EQ(px[left_off + 1], 0x00u);
    EXPECT_EQ(px[left_off + 2], 0xFFu);
    // Right half (x=6, y=4): near red wrote Z=0.2 -> far blue occluded -> red survived!
    const u64 right_off = (4u * 8u + 6u) * 4u;
    EXPECT_EQ(px[right_off + 0], 0xFFu);
    EXPECT_EQ(px[right_off + 1], 0x00u);
    EXPECT_EQ(px[right_off + 2], 0x00u);

    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1, &cb);
    gfx::VkDestroyBuffer(env.dev, vb);
    gfx::VkFreeMemory(env.dev, vb_mem);
    gfx::VkDestroyPipeline(env.dev, pipe_ok);
    gfx::VkDestroyPipeline(env.dev, pipe_kill);
    gfx::VkDestroyPipelineLayout(env.dev, pl_layout);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    gfx::VkDestroyShaderModule(env.dev, fs_ok_mod);
    gfx::VkDestroyShaderModule(env.dev, fs_kill_mod);
    rt.Destroy(env.dev);
    env.Destroy();

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 4. Multi-format rasterization, clear, blend, copy, blit, copy-to-buf, sample.
// ---------------------------------------------------------------------------
void TestMultiFormatRasterClearCopyBlitAndSample()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    gfx::VkBuffer vb = 0;
    gfx::VkDeviceMemory vb_mem = 0;
    EXPECT_TRUE(gfx::VkCreateBuffer(env.dev, 256, &vb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateMemory(env.dev, 256, 1, &vb_mem) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBindBufferMemory(env.dev, vb, vb_mem, 0) == gfx::VkResult::Success);
    void* vb_map = nullptr;
    EXPECT_TRUE(gfx::VkMapMemory(env.dev, vb_mem, 0, 256, &vb_map) == gfx::VkResult::Success);
    auto* vp = static_cast<u8*>(vb_map);
    // Opaque triangle: ARGB = 0xFFCC8040 (R=0xCC, G=0x80, B=0x40, A=0xFF)
    WriteV1(vp + 0 * 12, 0, 0, 0, 0xFFCC8040u);
    WriteV1(vp + 1 * 12, 7, 0, 0, 0xFFCC8040u);
    WriteV1(vp + 2 * 12, 0, 7, 0, 0xFFCC8040u);
    // Alpha-blended triangle: ARGB = 0x8000FF00 (50% green over existing color)
    WriteV1(vp + 3 * 12, 0, 0, 0, 0x8000FF00u);
    WriteV1(vp + 4 * 12, 7, 0, 0, 0x8000FF00u);
    WriteV1(vp + 5 * 12, 0, 7, 0, 0x8000FF00u);
    gfx::VkUnmapMemory(env.dev, vb_mem);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1, &cb) == gfx::VkResult::Success);
    const u64 vb_off = 0;

    // Test every recognised format 0..7 for clear + opaque draw + alpha blend + SampleImageRgba8.
    for (u32 fmt = 0; fmt <= gfx::internal::kVkFormatB8G8R8Unorm; ++fmt)
    {
        OffscreenTarget rt;
        rt.Create(env.dev, 8, 8, fmt);

        gfx::VkClearColorValue clear_v{};
        clear_v.uint32[0] = 0x10u;
        clear_v.uint32[1] = 0x20u;
        clear_v.uint32[2] = 0x30u;
        clear_v.uint32[3] = 0xFFu;
        const gfx::VkRect2D rt_area{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{8, 8}};
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdClearColorImage(cb, rt.img, clear_v) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, rt_area, clear_v) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success); // opaque R=0xCC, G=0x80, B=0x40
        EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);

        auto bytes = rt.ReadBytes(env.dev);
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(fmt);
        const u64 p_off = (1u * 8u + 1u) * bpt;
        switch (fmt)
        {
        case gfx::internal::kVkFormatB8G8R8A8Unorm:
            EXPECT_EQ(bytes[p_off + 0], 0x40u);
            EXPECT_EQ(bytes[p_off + 1], 0x80u);
            EXPECT_EQ(bytes[p_off + 2], 0xCCu);
            EXPECT_EQ(bytes[p_off + 3], 0xFFu);
            break;
        case gfx::internal::kVkFormatR8G8B8A8Unorm:
            EXPECT_EQ(bytes[p_off + 0], 0xCCu);
            EXPECT_EQ(bytes[p_off + 1], 0x80u);
            EXPECT_EQ(bytes[p_off + 2], 0x40u);
            EXPECT_EQ(bytes[p_off + 3], 0xFFu);
            break;
        case gfx::internal::kVkFormatR8Unorm:
            EXPECT_EQ(bytes[p_off + 0], 0xCCu);
            break;
        case gfx::internal::kVkFormatR8G8Unorm:
            EXPECT_EQ(bytes[p_off + 0], 0xCCu);
            EXPECT_EQ(bytes[p_off + 1], 0x80u);
            break;
        case gfx::internal::kVkFormatR16Unorm:
            EXPECT_EQ(ReadLe16(bytes.data() + p_off), static_cast<u16>(0xCCu * 257u));
            break;
        case gfx::internal::kVkFormatR32G32B32A32Sfloat:
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + p_off + 0)) - (204.0f / 255.0f)) < 0.01f);
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + p_off + 4)) - (128.0f / 255.0f)) < 0.01f);
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + p_off + 8)) - (64.0f / 255.0f)) < 0.01f);
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + p_off + 12)) - 1.0f) < 0.01f);
            break;
        case gfx::internal::kVkFormatR8G8B8Unorm:
            EXPECT_EQ(bytes[p_off + 0], 0xCCu);
            EXPECT_EQ(bytes[p_off + 1], 0x80u);
            EXPECT_EQ(bytes[p_off + 2], 0x40u);
            break;
        case gfx::internal::kVkFormatB8G8R8Unorm:
            EXPECT_EQ(bytes[p_off + 0], 0x40u);
            EXPECT_EQ(bytes[p_off + 1], 0x80u);
            EXPECT_EQ(bytes[p_off + 2], 0xCCu);
            break;
        default:
            break;
        }

        // Verify SampleImageRgba8 reads back the red channel on ALL 8 formats!
        const u32 argb_sample = gfx::internal::SampleImageRgba8(rt.img, FloatBits(1.5f / 8.0f), FloatBits(1.5f / 8.0f));
        const u32 sampled_r = (argb_sample >> 16) & 0xFFu;
        EXPECT_TRUE(sampled_r >= 0xC8u && sampled_r <= 0xD0u);

        // Alpha-blend 50% green on top of opaque triangle (without re-clearing).
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, rt_area, clear_v) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdSetVertexFormatDuet(cb, 1) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 3, 0) == gfx::VkResult::Success); // 50% green blend
        EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);

        u32 fetched[4]{};
        gfx::internal::FetchTexel(rt.img, 1, 1, fetched);
        // Red blended down from ~0.8 to ~0.4 across every format!
        EXPECT_TRUE(BitsToFloat(fetched[0]) > 0.35f && BitsToFloat(fetched[0]) < 0.45f);

        rt.Destroy(env.dev);
    }

    // HDR RGBA32F clear + CopyImage cross-format + BlitImage (Linear) + CopyImageToBuffer.
    OffscreenTarget hdr_rt, rgba_src, bgra_dst, blit_dst;
    hdr_rt.Create(env.dev, 4, 4, gfx::internal::kVkFormatR32G32B32A32Sfloat);
    rgba_src.Create(env.dev, 2, 2, gfx::internal::kVkFormatR8G8B8A8Unorm);
    bgra_dst.Create(env.dev, 2, 2, gfx::internal::kVkFormatB8G8R8A8Unorm);
    blit_dst.Create(env.dev, 4, 4, gfx::internal::kVkFormatR8G8B8Unorm);

    // Seed 2x2 rgba_src: left col black (0,0,0,255), right col white (255,255,255,255).
    {
        void* p = nullptr;
        EXPECT_TRUE(gfx::VkMapMemory(env.dev, rgba_src.mem, 0, rgba_src.bytes, &p) == gfx::VkResult::Success);
        auto* b = static_cast<u8*>(p);
        // (0,0)=black, (1,0)=white, (0,1)=black, (1,1)=white
        const u8 init_px[16] = {
            0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        };
        std::memcpy(b, init_px, sizeof(init_px));
        gfx::VkUnmapMemory(env.dev, rgba_src.mem);
    }

    gfx::VkBuffer readback_buf = 0;
    gfx::VkDeviceMemory readback_mem = 0;
    EXPECT_TRUE(gfx::VkCreateBuffer(env.dev, 512, &readback_buf) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateMemory(env.dev, 512, 1, &readback_mem) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBindBufferMemory(env.dev, readback_buf, readback_mem, 0) == gfx::VkResult::Success);

    gfx::VkClearColorValue hdr_clear{};
    hdr_clear.uint32[0] = FloatBits(2.5f);
    hdr_clear.uint32[1] = FloatBits(0.5f);
    hdr_clear.uint32[2] = FloatBits(0.25f);
    hdr_clear.uint32[3] = FloatBits(1.0f);

    const gfx::VkRect2D src_r{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{2, 2}};
    const gfx::VkRect2D dst_r{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{4, 4}};
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdClearColorImage(cb, hdr_rt.img, hdr_clear) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdCopyImage(cb, rgba_src.img, bgra_dst.img, 2, 2) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBlitImage(cb, rgba_src.img, blit_dst.img, src_r, dst_r, gfx::VkFilter::Linear) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdCopyImageToBuffer(cb, hdr_rt.img, readback_buf, 0, 4, 4) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);

    // HDR clear survived unclipped in both image and CopyImageToBuffer readback!
    void* rb_map = nullptr;
    EXPECT_TRUE(gfx::VkMapMemory(env.dev, readback_mem, 0, 256, &rb_map) == gfx::VkResult::Success);
    const auto* rbp = static_cast<const u8*>(rb_map);
    EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(rbp + 0)) - 2.5f) < 1e-5f);
    EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(rbp + 4)) - 0.5f) < 1e-5f);
    EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(rbp + 8)) - 0.25f) < 1e-5f);
    EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(rbp + 12)) - 1.0f) < 1e-5f);
    gfx::VkUnmapMemory(env.dev, readback_mem);

    // Cross-format CopyImage RGBA8->BGRA8 copied white pixel at (1, 0).
    auto bgra_bytes = bgra_dst.ReadBytes(env.dev);
    EXPECT_EQ(bgra_bytes[4], 0xFFu);
    EXPECT_EQ(bgra_bytes[5], 0xFFu);
    EXPECT_EQ(bgra_bytes[6], 0xFFu);
    EXPECT_EQ(bgra_bytes[7], 0xFFu);

    // Linear BlitImage 2x2->4x4 into RGB8 interpolated mid columns (x=1 -> ~64, x=2 -> ~191).
    auto blit_bytes = blit_dst.ReadBytes(env.dev);
    const u8 mid_left_r = blit_bytes[(1u * 4u + 1u) * 3u + 0u];
    const u8 mid_right_r = blit_bytes[(1u * 4u + 2u) * 3u + 0u];
    EXPECT_TRUE(mid_left_r > 30u && mid_left_r < 110u);
    EXPECT_TRUE(mid_right_r > 150u && mid_right_r < 230u);

    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1, &cb);
    gfx::VkDestroyBuffer(env.dev, readback_buf);
    gfx::VkFreeMemory(env.dev, readback_mem);
    gfx::VkDestroyBuffer(env.dev, vb);
    gfx::VkFreeMemory(env.dev, vb_mem);
    hdr_rt.Destroy(env.dev);
    rgba_src.Destroy(env.dev);
    bgra_dst.Destroy(env.dev);
    blit_dst.Destroy(env.dev);
    env.Destroy();

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 5. SPIR-V compute workgroup barriers, reduction, isolation, and OOM safety.
// ---------------------------------------------------------------------------
SpirvBuilder BuildWorkgroupNeighborCompute()
{
    // LocalSize(4, 2, 1) -> 8 invocations per workgroup.
    // shared uint s_data[8];
    // layout(set=0, binding=0) buffer Out { uint out_vals[]; };
    // uint lid = gl_LocalInvocationIndex;
    // uint wgx = gl_WorkGroupID.x;
    // s_data[lid] = (wgx + 1u) * 100u + lid;
    // barrier();
    // out_vals[wgx * 8u + lid] = s_data[(lid + 1u) & 7u];
    SpirvBuilder b(60);
    b.Op(kOpCapability, {1});
    b.Op(kOpMemoryModel, {0, 1});
    b.Op(kOpEntryPoint, {5, 4, 0x6E69616Du, 0u, 20, 21});
    b.Op(kOpExecutionMode, {4, 17, 4, 2, 1}); // LocalSize 4 2 1
    b.Op(kOpDecorate, {20, 11, 29});          // BuiltIn LocalInvocationIndex
    b.Op(kOpDecorate, {21, 11, 26});          // BuiltIn WorkgroupId
    b.Op(kOpDecorate, {11, 6, 4});            // ArrayStride 4 on u32[8]
    b.Op(kOpDecorate, {12, 6, 4});            // ArrayStride 4 on runtime u32[]
    b.Op(kOpDecorate, {13, 2});               // Block on Out
    b.Op(kOpMemberDecorate, {13, 0, 35, 0});  // Offset 0
    b.Op(kOpDecorate, {23, 34, 0});           // DescriptorSet 0
    b.Op(kOpDecorate, {23, 33, 0});           // Binding 0

    b.Op(kOpTypeVoid, {2});
    b.Op(kOpTypeFunction, {3, 2});
    b.Op(kOpTypeInt, {6, 32, 0});       // u32
    b.Op(kOpTypeVector, {7, 6, 3});     // uvec3
    b.Op(kOpConstant, {6, 8, 8u});      // 8
    b.Op(kOpConstant, {6, 9, 0u});      // 0
    b.Op(kOpConstant, {6, 10, 1u});     // 1
    b.Op(kOpConstant, {6, 14, 100u});   // 100
    b.Op(kOpConstant, {6, 15, 7u});     // 7
    b.Op(kOpConstant, {6, 16, 2u});     // Scope Workgroup
    b.Op(kOpConstant, {6, 17, 0x108u}); // AcquireRelease | WorkgroupMemory
    b.Op(kOpTypeArray, {11, 6, 8});     // u32[8]
    b.Op(kOpTypeRuntimeArray, {12, 6}); // u32[]
    b.Op(kOpTypeStruct, {13, 12});      // struct Out { u32[]; }
    b.Op(kOpTypePointer, {18, 1, 6});   // Input u32
    b.Op(kOpTypePointer, {19, 1, 7});   // Input uvec3
    b.Op(kOpTypePointer, {24, 4, 11});  // Workgroup u32[8]
    b.Op(kOpTypePointer, {25, 4, 6});   // Workgroup u32
    b.Op(kOpTypePointer, {26, 12, 13}); // StorageBuffer Out
    b.Op(kOpTypePointer, {27, 12, 6});  // StorageBuffer u32
    b.Op(kOpVariable, {18, 20, 1});     // lid
    b.Op(kOpVariable, {19, 21, 1});     // wgid
    b.Op(kOpVariable, {24, 22, 4});     // s_data[8]
    b.Op(kOpVariable, {26, 23, 12});    // Out

    b.Op(kOpFunction, {2, 4, 0, 3});
    b.Op(kOpLabel, {30});
    b.Op(kOpLoad, {6, 31, 20});                // lid
    b.Op(kOpLoad, {7, 32, 21});                // wgid
    b.Op(kOpCompositeExtract, {6, 33, 32, 0}); // wgx
    b.Op(kOpIAdd, {6, 34, 33, 10});            // wgx + 1
    b.Op(kOpIMul, {6, 35, 34, 14});            // (wgx + 1) * 100
    b.Op(kOpIAdd, {6, 36, 35, 31});            // val = (wgx + 1) * 100 + lid
    b.Op(kOpAccessChain, {25, 37, 22, 31});    // &s_data[lid]
    b.Op(kOpStore, {37, 36});
    b.Op(kOpControlBarrier, {16, 16, 17});
    b.Op(kOpIAdd, {6, 38, 31, 10});            // lid + 1
    b.Op(kOpBitwiseAnd, {6, 39, 38, 15});      // neighbor = (lid + 1) & 7
    b.Op(kOpAccessChain, {25, 40, 22, 39});    // &s_data[neighbor]
    b.Op(kOpLoad, {6, 41, 40});                // nval
    b.Op(kOpIMul, {6, 42, 33, 8});             // wgx * 8
    b.Op(kOpIAdd, {6, 43, 42, 31});            // out_idx
    b.Op(kOpAccessChain, {27, 44, 23, 9, 43}); // &out_vals[out_idx]
    b.Op(kOpStore, {44, 41});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

SpirvBuilder BuildTwoPhaseReductionCompute()
{
    // LocalSize(8, 1, 1): parallel tree reduction summing 0+1+...+7 = 28
    // across 3 barriers (stride 4, stride 2, stride 1).
    SpirvBuilder b(75);
    b.Op(kOpCapability, {1});
    b.Op(kOpMemoryModel, {0, 1});
    b.Op(kOpEntryPoint, {5, 4, 0x6E69616Du, 0u, 20});
    b.Op(kOpExecutionMode, {4, 17, 8, 1, 1});
    b.Op(kOpDecorate, {20, 11, 29}); // LocalInvocationIndex
    b.Op(kOpDecorate, {11, 6, 4});   // ArrayStride 4
    b.Op(kOpDecorate, {13, 2});      // Block
    b.Op(kOpMemberDecorate, {13, 0, 35, 0});
    b.Op(kOpDecorate, {23, 34, 0});
    b.Op(kOpDecorate, {23, 33, 0});

    b.Op(kOpTypeVoid, {2});
    b.Op(kOpTypeFunction, {3, 2});
    b.Op(kOpTypeBool, {5});
    b.Op(kOpTypeInt, {6, 32, 0});
    b.Op(kOpConstant, {6, 7, 8u});
    b.Op(kOpConstant, {6, 8, 4u});
    b.Op(kOpConstant, {6, 9, 2u}); // also Scope Workgroup
    b.Op(kOpConstant, {6, 10, 1u});
    b.Op(kOpConstant, {6, 14, 0u});
    b.Op(kOpConstant, {6, 15, 0x108u});
    b.Op(kOpTypeArray, {11, 6, 7});
    b.Op(kOpTypeStruct, {13, 6});       // struct Out { u32 sum; }
    b.Op(kOpTypePointer, {18, 1, 6});   // Input u32
    b.Op(kOpTypePointer, {24, 4, 11});  // Workgroup u32[8]
    b.Op(kOpTypePointer, {25, 4, 6});   // Workgroup u32
    b.Op(kOpTypePointer, {26, 12, 13}); // StorageBuffer Out
    b.Op(kOpTypePointer, {27, 12, 6});  // StorageBuffer u32
    b.Op(kOpVariable, {18, 20, 1});
    b.Op(kOpVariable, {24, 22, 4});
    b.Op(kOpVariable, {26, 23, 12});

    b.Op(kOpFunction, {2, 4, 0, 3});
    b.Op(kOpLabel, {30});
    b.Op(kOpLoad, {6, 31, 20});             // lid
    b.Op(kOpAccessChain, {25, 32, 22, 31}); // &s[lid]
    b.Op(kOpStore, {32, 31});               // s[lid] = lid
    b.Op(kOpControlBarrier, {9, 9, 15});
    // Phase 1: if (lid < 4) s[lid] += s[lid + 4]
    b.Op(kOpULessThan, {5, 33, 31, 8});
    b.Op(kOpSelectionMerge, {35, 0});
    b.Op(kOpBranchConditional, {33, 34, 35});
    b.Op(kOpLabel, {34});
    b.Op(kOpIAdd, {6, 36, 31, 8});
    b.Op(kOpAccessChain, {25, 37, 22, 36});
    b.Op(kOpLoad, {6, 38, 32});
    b.Op(kOpLoad, {6, 39, 37});
    b.Op(kOpIAdd, {6, 40, 38, 39});
    b.Op(kOpStore, {32, 40});
    b.Op(kOpBranch, {35});
    b.Op(kOpLabel, {35});
    b.Op(kOpControlBarrier, {9, 9, 15});
    // Phase 2: if (lid < 2) s[lid] += s[lid + 2]
    b.Op(kOpULessThan, {5, 41, 31, 9});
    b.Op(kOpSelectionMerge, {43, 0});
    b.Op(kOpBranchConditional, {41, 42, 43});
    b.Op(kOpLabel, {42});
    b.Op(kOpIAdd, {6, 44, 31, 9});
    b.Op(kOpAccessChain, {25, 45, 22, 44});
    b.Op(kOpLoad, {6, 46, 32});
    b.Op(kOpLoad, {6, 47, 45});
    b.Op(kOpIAdd, {6, 48, 46, 47});
    b.Op(kOpStore, {32, 48});
    b.Op(kOpBranch, {43});
    b.Op(kOpLabel, {43});
    b.Op(kOpControlBarrier, {9, 9, 15});
    // Phase 3: if (lid == 0) out.sum = s[0] + s[1]
    b.Op(kOpIEqual, {5, 49, 31, 14});
    b.Op(kOpSelectionMerge, {51, 0});
    b.Op(kOpBranchConditional, {49, 50, 51});
    b.Op(kOpLabel, {50});
    b.Op(kOpAccessChain, {25, 52, 22, 14});
    b.Op(kOpAccessChain, {25, 53, 22, 10});
    b.Op(kOpLoad, {6, 54, 52});
    b.Op(kOpLoad, {6, 55, 53});
    b.Op(kOpIAdd, {6, 56, 54, 55});
    b.Op(kOpAccessChain, {27, 57, 23, 14});
    b.Op(kOpStore, {57, 56});
    b.Op(kOpBranch, {51});
    b.Op(kOpLabel, {51});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void TestComputeWorkgroupBarrierAndIsolation()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    auto cs_b = BuildWorkgroupNeighborCompute();
    gfx::VkShaderModule cs_mod = 0;
    gfx::VkPipelineLayout pl_layout = 0;
    gfx::VkPipeline pipe = 0;
    gfx::VkDescriptorSetLayout dsl = 0;
    gfx::VkDescriptorPool dpool = 0;
    gfx::VkDescriptorSet dset = 0;
    gfx::VkBuffer ssbo = 0;
    gfx::VkDeviceMemory ssbo_mem = 0;

    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, cs_b.Data(), cs_b.ByteSize(), &cs_mod) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl_layout) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateComputePipeline(env.dev, pl_layout, cs_mod, &pipe) == gfx::VkResult::Success);
    const gfx::VkDescriptorSetLayoutBinding dsl_bind{0, gfx::VkDescriptorType::StorageBuffer, 1, 0x20u};
    const gfx::VkDescriptorPoolSize pool_sz{gfx::VkDescriptorType::StorageBuffer, 4};
    EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 1, &dsl_bind, &dsl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 4, 1, &pool_sz, &dpool) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 1, &dsl, &dset) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateBuffer(env.dev, 256, &ssbo) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAllocateMemory(env.dev, 256, 1, &ssbo_mem) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBindBufferMemory(env.dev, ssbo, ssbo_mem, 0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkUpdateDescriptorSet(dset, 0, gfx::VkDescriptorType::StorageBuffer, ssbo) ==
                gfx::VkResult::Success);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1, &cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, pipe) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Compute, pl_layout, 0, 1, &dset) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDispatch(cb, 2, 1, 1) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);

    void* map = nullptr;
    EXPECT_TRUE(gfx::VkMapMemory(env.dev, ssbo_mem, 0, 256, &map) == gfx::VkResult::Success);
    const auto* out_u32 = static_cast<const u32*>(map);
    for (u32 wg = 0; wg < 2u; ++wg)
    {
        for (u32 lid = 0; lid < 8u; ++lid)
        {
            const u32 expected = (wg + 1u) * 100u + ((lid + 1u) & 7u);
            EXPECT_EQ(out_u32[wg * 8u + lid], expected);
        }
    }
    gfx::VkUnmapMemory(env.dev, ssbo_mem);

    // Two-phase tree reduction via ExecuteComputeWorkgroup directly + OOM check.
    auto red_b = BuildTwoPhaseReductionCompute();
    auto* prog = static_cast<spirv::Program*>(duetos::mm::KMalloc(sizeof(spirv::Program)));
    EXPECT_TRUE(prog != nullptr);
    EXPECT_TRUE(spirv::Parse(red_b.Data(), red_b.WordCount(), prog));
    u32 sum_out = 0;
    spirv::BindDescriptorBufferRW(prog, 0, 0, reinterpret_cast<u8*>(&sum_out), sizeof(sum_out));
    const u32 num_wg[3] = {1, 1, 1};
    const u32 wg_id[3] = {0, 0, 0};
    const u32 local_sz[3] = {8, 1, 1};
    EXPECT_TRUE(spirv::ExecuteComputeWorkgroup(prog, "main", num_wg, wg_id, local_sz));
    EXPECT_EQ(sum_out, 28u);

    // OOM check during ExecuteComputeWorkgroup: returns false cleanly, zero leaks.
    g_fail_kmallocs.store(true, std::memory_order_relaxed);
    EXPECT_TRUE(!spirv::ExecuteComputeWorkgroup(prog, "main", num_wg, wg_id, local_sz));
    g_fail_kmallocs.store(false, std::memory_order_relaxed);
    duetos::mm::KFree(prog);

    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1, &cb);
    gfx::VkDestroyBuffer(env.dev, ssbo);
    gfx::VkFreeMemory(env.dev, ssbo_mem);
    gfx::VkFreeDescriptorSets(env.dev, dpool, 1, &dset);
    gfx::VkDestroyDescriptorPool(env.dev, dpool);
    gfx::VkDestroyDescriptorSetLayout(env.dev, dsl);
    gfx::VkDestroyPipeline(env.dev, pipe);
    gfx::VkDestroyPipelineLayout(env.dev, pl_layout);
    gfx::VkDestroyShaderModule(env.dev, cs_mod);
    env.Destroy();

    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 6. Real SPIR-V atomics across 16 invocations (Workgroup + StorageBuffer).
// ---------------------------------------------------------------------------
SpirvBuilder BuildAllAtomicsCompute()
{
    // LocalSize(4, 4, 1) -> 16 invocations.
    // SSBO layout (u32 slots[32]):
    //   [0]  = AtomicIAdd accumulator (init 0 -> 136)
    //   [1]  = AtomicISub accumulator (init 1000 -> 864)
    //   [2]  = AtomicIIncrement (init 0 -> 16)
    //   [3]  = AtomicIDecrement (init 50 -> 34)
    //   [4]  = AtomicUMax (init 0 -> 45, vals = lid*3)
    //   [5]  = AtomicUMin (init 999 -> 100, vals = 100+lid)
    //   [6]  = AtomicSMax (init -100 -> 7, vals = lid-8)
    //   [7]  = AtomicSMin (init 100 -> -8, vals = lid-8)
    //   [8]  = AtomicOr   (init 0 -> 0xFFFF)
    //   [9]  = AtomicAnd  (init 0xFFFFFFFF -> 0xFFFF0000)
    //   [10] = AtomicXor  (init 0 -> 0x0000FFFF)
    //   [11] = AtomicCompareExchange winner cell (init 0 -> one of 1..16)
    //   [12] = CAS winner count (incremented via AtomicIAdd iff CAS saw 0 -> must be 1!)
    //   [13] = AtomicExchange target -> final AtomicLoad stored to [14]
    //   [15] = Workgroup AtomicIAdd mirrored after barrier -> 136
    //   [16..31] = per-invocation old value returned by AtomicIAdd on [0]
    SpirvBuilder b(120);
    b.Op(kOpCapability, {1});
    b.Op(kOpMemoryModel, {0, 1});
    b.Op(kOpEntryPoint, {5, 4, 0x6E69616Du, 0u, 20});
    b.Op(kOpExecutionMode, {4, 17, 4, 4, 1});
    b.Op(kOpDecorate, {20, 11, 29}); // LocalInvocationIndex
    b.Op(kOpDecorate, {11, 6, 4});   // ArrayStride 4
    b.Op(kOpDecorate, {12, 2});      // Block
    b.Op(kOpMemberDecorate, {12, 0, 35, 0});
    b.Op(kOpDecorate, {22, 34, 0});
    b.Op(kOpDecorate, {22, 33, 0});

    b.Op(kOpTypeVoid, {2});
    b.Op(kOpTypeFunction, {3, 2});
    b.Op(kOpTypeBool, {5});
    b.Op(kOpTypeInt, {6, 32, 0});  // u32
    b.Op(kOpTypeInt, {13, 32, 1}); // i32
    // Constants (u32):
    b.Op(kOpConstant, {6, 30, 0u});
    b.Op(kOpConstant, {6, 31, 1u});
    b.Op(kOpConstant, {6, 32, 2u}); // also Scope Workgroup
    b.Op(kOpConstant, {6, 33, 3u});
    b.Op(kOpConstant, {6, 34, 4u});
    b.Op(kOpConstant, {6, 35, 5u});
    b.Op(kOpConstant, {6, 36, 6u});
    b.Op(kOpConstant, {6, 37, 7u});
    b.Op(kOpConstant, {6, 38, 8u});
    b.Op(kOpConstant, {6, 39, 9u});
    b.Op(kOpConstant, {6, 40, 10u});
    b.Op(kOpConstant, {6, 41, 11u});
    b.Op(kOpConstant, {6, 42, 12u});
    b.Op(kOpConstant, {6, 43, 13u});
    b.Op(kOpConstant, {6, 44, 14u});
    b.Op(kOpConstant, {6, 45, 15u});
    b.Op(kOpConstant, {6, 46, 16u});
    b.Op(kOpConstant, {6, 47, 100u});
    b.Op(kOpConstant, {6, 48, 0x55550000u});
    b.Op(kOpConstant, {6, 49, 0x108u}); // AcquireRelease | WorkgroupMemory
    b.Op(kOpConstant, {6, 50, 32u});

    b.Op(kOpTypeArray, {11, 6, 50});    // u32[32]
    b.Op(kOpTypeStruct, {12, 11});      // struct Buf { u32[32]; }
    b.Op(kOpTypePointer, {16, 1, 6});   // Input u32
    b.Op(kOpTypePointer, {17, 4, 6});   // Workgroup u32
    b.Op(kOpTypePointer, {18, 12, 12}); // StorageBuffer Buf
    b.Op(kOpTypePointer, {19, 12, 6});  // StorageBuffer u32
    b.Op(kOpVariable, {16, 20, 1});     // lid
    b.Op(kOpVariable, {17, 21, 4});     // wg_sum
    b.Op(kOpVariable, {18, 22, 12});    // ssbo

    b.Op(kOpFunction, {2, 4, 0, 3});
    b.Op(kOpLabel, {60});
    b.Op(kOpLoad, {6, 61, 20});     // lid
    b.Op(kOpIAdd, {6, 62, 61, 31}); // lid + 1

    // [0] AtomicIAdd + record old in [16 + lid]
    b.Op(kOpAccessChain, {19, 63, 22, 30, 30});
    b.Op(kOpAtomicIAdd, {6, 64, 63, 32, 30, 62});
    b.Op(kOpIAdd, {6, 65, 46, 61});
    b.Op(kOpAccessChain, {19, 66, 22, 30, 65});
    b.Op(kOpStore, {66, 64});

    // [1] AtomicISub
    b.Op(kOpAccessChain, {19, 67, 22, 30, 31});
    b.Op(kOpAtomicISub, {6, 68, 67, 32, 30, 62});

    // [2] AtomicIIncrement, [3] AtomicIDecrement
    b.Op(kOpAccessChain, {19, 69, 22, 30, 32});
    b.Op(kOpAtomicIIncrement, {6, 70, 69, 32, 30});
    b.Op(kOpAccessChain, {19, 71, 22, 30, 33});
    b.Op(kOpAtomicIDecrement, {6, 72, 71, 32, 30});

    // [4] AtomicUMax (lid * 3), [5] AtomicUMin (100 + lid)
    b.Op(kOpIMul, {6, 73, 61, 33});
    b.Op(kOpAccessChain, {19, 74, 22, 30, 34});
    b.Op(kOpAtomicUMax, {6, 75, 74, 32, 30, 73});
    b.Op(kOpIAdd, {6, 76, 47, 61});
    b.Op(kOpAccessChain, {19, 77, 22, 30, 35});
    b.Op(kOpAtomicUMin, {6, 78, 77, 32, 30, 76});

    // [6] AtomicSMax (lid - 8), [7] AtomicSMin (lid - 8)
    b.Op(kOpISub, {6, 79, 61, 38});
    b.Op(kOpAccessChain, {19, 80, 22, 30, 36});
    b.Op(kOpAtomicSMax, {6, 81, 80, 32, 30, 79});
    b.Op(kOpAccessChain, {19, 82, 22, 30, 37});
    b.Op(kOpAtomicSMin, {6, 83, 82, 32, 30, 79});

    // [8] AtomicOr (1 << lid), [9] AtomicAnd (~(1 << lid)), [10] AtomicXor (0x55550000 | (1 << lid))
    b.Op(kOpShiftLeftLogical, {6, 84, 31, 61});
    b.Op(kOpAccessChain, {19, 85, 22, 30, 38});
    b.Op(kOpAtomicOr, {6, 86, 85, 32, 30, 84});
    b.Op(kOpNot, {6, 87, 84});
    b.Op(kOpAccessChain, {19, 88, 22, 30, 39});
    b.Op(kOpAtomicAnd, {6, 89, 88, 32, 30, 87});
    b.Op(kOpBitwiseOr, {6, 90, 48, 84});
    b.Op(kOpAccessChain, {19, 91, 22, 30, 40});
    b.Op(kOpAtomicXor, {6, 92, 91, 32, 30, 90});

    // [11] AtomicCompareExchange (0 -> lid+1); if old == 0 increment [12].
    b.Op(kOpAccessChain, {19, 93, 22, 30, 41});
    b.Op(kOpAtomicCompareExchange, {6, 94, 93, 32, 30, 30, 62, 30});
    b.Op(kOpIEqual, {5, 95, 94, 30});
    b.Op(kOpSelectionMerge, {97, 0});
    b.Op(kOpBranchConditional, {95, 96, 97});
    b.Op(kOpLabel, {96});
    b.Op(kOpAccessChain, {19, 98, 22, 30, 42});
    b.Op(kOpAtomicIAdd, {6, 99, 98, 32, 30, 31});
    b.Op(kOpBranch, {97});
    b.Op(kOpLabel, {97});

    // [13] AtomicExchange with (100 + lid), plus Workgroup AtomicIAdd on wg_sum.
    b.Op(kOpAccessChain, {19, 100, 22, 30, 43});
    b.Op(kOpAtomicExchange, {6, 101, 100, 32, 30, 76});
    b.Op(kOpAtomicIAdd, {6, 102, 21, 32, 30, 62});

    // MemoryBarrier + ControlBarrier then AtomicLoad [13] -> AtomicStore [14] and wg_sum -> [15].
    b.Op(kOpMemoryBarrier, {32, 49});
    b.Op(kOpControlBarrier, {32, 32, 49});
    b.Op(kOpAtomicLoad, {6, 103, 100, 32, 30});
    b.Op(kOpAccessChain, {19, 104, 22, 30, 44});
    b.Op(kOpAtomicStore, {104, 32, 30, 103});
    b.Op(kOpAtomicLoad, {6, 105, 21, 32, 30});
    b.Op(kOpAccessChain, {19, 106, 22, 30, 45});
    b.Op(kOpAtomicStore, {106, 32, 30, 105});

    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void TestComputeWorkgroupRealAtomics()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto b = BuildAllAtomicsCompute();
    auto* prog = static_cast<spirv::Program*>(duetos::mm::KMalloc(sizeof(spirv::Program)));
    EXPECT_TRUE(prog != nullptr);
    EXPECT_TRUE(spirv::Parse(b.Data(), b.WordCount(), prog));

    u32 slots[32]{};
    slots[0] = 0u;
    slots[1] = 1000u;
    slots[2] = 0u;
    slots[3] = 50u;
    slots[4] = 0u;
    slots[5] = 999u;
    slots[6] = static_cast<u32>(static_cast<i32>(-100));
    slots[7] = 100u;
    slots[8] = 0u;
    slots[9] = 0xFFFFFFFFu;
    slots[10] = 0u;
    slots[11] = 0u;
    slots[12] = 0u;
    slots[13] = 0u;

    spirv::BindDescriptorBufferRW(prog, 0, 0, reinterpret_cast<u8*>(slots), sizeof(slots));
    const u32 num_wg[3] = {1, 1, 1};
    const u32 wg_id[3] = {0, 0, 0};
    const u32 local_sz[3] = {4, 4, 1};
    EXPECT_TRUE(spirv::ExecuteComputeWorkgroup(prog, "main", num_wg, wg_id, local_sz));

    EXPECT_EQ(slots[0], 136u);
    EXPECT_EQ(slots[1], 864u);
    EXPECT_EQ(slots[2], 16u);
    EXPECT_EQ(slots[3], 34u);
    EXPECT_EQ(slots[4], 45u);
    EXPECT_EQ(slots[5], 100u);
    EXPECT_EQ(static_cast<i32>(slots[6]), 7);
    EXPECT_EQ(static_cast<i32>(slots[7]), -8);
    EXPECT_EQ(slots[8], 0x0000FFFFu);
    EXPECT_EQ(slots[9], 0xFFFF0000u);
    EXPECT_EQ(slots[10], 0x0000FFFFu);
    EXPECT_TRUE(slots[11] >= 1u && slots[11] <= 16u);
    EXPECT_EQ(slots[12], 1u); // exactly ONE CAS winner!
    EXPECT_TRUE(slots[13] >= 100u && slots[13] <= 115u);
    EXPECT_EQ(slots[14], slots[13]);
    EXPECT_EQ(slots[15], 136u); // Workgroup shared AtomicIAdd

    // Verify every AtomicIAdd return value in slots[16..31] was distinct!
    for (u32 i = 0; i < 16u; ++i)
    {
        for (u32 j = i + 1u; j < 16u; ++j)
            EXPECT_TRUE(slots[16u + i] != slots[16u + j]);
    }

    duetos::mm::KFree(prog);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 7. 2x2-quad finite-difference derivatives on computed intermediate f(x, y) = x * y.
// ---------------------------------------------------------------------------
SpirvBuilder BuildNonlinearDerivFS(bool emit_fwidth)
{
    // Compute v = gl_FragCoord.x * gl_FragCoord.y (nonlinear intermediate!).
    // If !emit_fwidth:
    //   outColor = vec4(dFdxFine(v), dFdyFine(v), dFdxCoarse(v), dFdyCoarse(v));
    // If emit_fwidth:
    //   outColor = vec4(fwidthFine(v), fwidthCoarse(v), dFdx(v), dFdy(v));
    SpirvBuilder b(40);
    b.Op(kOpCapability, {1});
    b.Op(kOpMemoryModel, {0, 1});
    b.Op(kOpEntryPoint, {4, 4, 0x6E69616Du, 0u, 10, 11});
    b.Op(kOpDecorate, {10, 11, 15}); // BuiltIn FragCoord (15)
    b.Op(kOpDecorate, {11, 30, 0});  // Location 0
    b.Op(kOpTypeVoid, {2});
    b.Op(kOpTypeFunction, {3, 2});
    b.Op(kOpTypeFloat, {5, 32});
    b.Op(kOpTypeVector, {6, 5, 4});
    b.Op(kOpTypePointer, {7, 1, 6});
    b.Op(kOpTypePointer, {8, 3, 6});
    b.Op(kOpVariable, {7, 10, 1});
    b.Op(kOpVariable, {8, 11, 3});

    b.Op(kOpFunction, {2, 4, 0, 3});
    b.Op(kOpLabel, {20});
    b.Op(kOpLoad, {6, 21, 10});
    b.Op(kOpCompositeExtract, {5, 22, 21, 0}); // x
    b.Op(kOpCompositeExtract, {5, 23, 21, 1}); // y
    b.Op(kOpFMul, {5, 24, 22, 23});            // v = x * y
    if (!emit_fwidth)
    {
        b.Op(kOpDPdxFine, {5, 25, 24});
        b.Op(kOpDPdyFine, {5, 26, 24});
        b.Op(kOpDPdxCoarse, {5, 27, 24});
        b.Op(kOpDPdyCoarse, {5, 28, 24});
    }
    else
    {
        b.Op(kOpFwidthFine, {5, 25, 24});
        b.Op(kOpFwidthCoarse, {5, 26, 24});
        b.Op(kOpDPdx, {5, 27, 24});
        b.Op(kOpDPdy, {5, 28, 24});
    }
    b.Op(kOpCompositeConstruct, {6, 29, 25, 26, 27, 28});
    b.Op(kOpStore, {11, 29});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void TestQuadDerivativesComputedExpressions()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);

    // Part A: Direct ExecuteFragmentQuad with coords (2,3),(3,3),(2,4),(3,4) -> v = {6, 9, 8, 12}.
    {
        auto fs_b = BuildNonlinearDerivFS(false);
        auto fw_b = BuildNonlinearDerivFS(true);
        auto* p_d = static_cast<spirv::Program*>(duetos::mm::KMalloc(sizeof(spirv::Program)));
        auto* p_f = static_cast<spirv::Program*>(duetos::mm::KMalloc(sizeof(spirv::Program)));
        EXPECT_TRUE(spirv::Parse(fs_b.Data(), fs_b.WordCount(), p_d));
        EXPECT_TRUE(spirv::Parse(fw_b.Data(), fw_b.WordCount(), p_f));
        EXPECT_TRUE(p_d->has_derivatives);
        EXPECT_TRUE(p_f->has_derivatives);

        spirv::QuadFragmentInputs qin[4]{};
        const float xs[4] = {2.0f, 3.0f, 2.0f, 3.0f};
        const float ys[4] = {3.0f, 3.0f, 4.0f, 4.0f};
        for (u32 l = 0; l < 4u; ++l)
        {
            qin[l].frag_coord[0] = FloatBits(xs[l]);
            qin[l].frag_coord[1] = FloatBits(ys[l]);
            qin[l].frag_coord[2] = FloatBits(0.5f);
            qin[l].frag_coord[3] = FloatBits(1.0f);
        }

        spirv::QuadFragmentOutputs qout[4]{};
        EXPECT_TRUE(spirv::ExecuteFragmentQuad(p_d, "main", qin, qout));
        const float exp_dxf[4] = {3.0f, 3.0f, 4.0f, 4.0f};
        const float exp_dyf[4] = {2.0f, 3.0f, 2.0f, 3.0f};
        const float exp_dxc[4] = {3.0f, 3.0f, 3.0f, 3.0f};
        const float exp_dyc[4] = {2.0f, 2.0f, 2.0f, 2.0f};
        for (u32 l = 0; l < 4u; ++l)
        {
            EXPECT_TRUE(qout[l].ok && !qout[l].killed);
            EXPECT_TRUE(std::fabs(BitsToFloat(qout[l].color_bits[0]) - exp_dxf[l]) < 1e-5f);
            EXPECT_TRUE(std::fabs(BitsToFloat(qout[l].color_bits[1]) - exp_dyf[l]) < 1e-5f);
            EXPECT_TRUE(std::fabs(BitsToFloat(qout[l].color_bits[2]) - exp_dxc[l]) < 1e-5f);
            EXPECT_TRUE(std::fabs(BitsToFloat(qout[l].color_bits[3]) - exp_dyc[l]) < 1e-5f);
        }

        spirv::QuadFragmentOutputs fwout[4]{};
        EXPECT_TRUE(spirv::ExecuteFragmentQuad(p_f, "main", qin, fwout));
        const float exp_fwf[4] = {5.0f, 6.0f, 6.0f, 7.0f};
        const float exp_fwc[4] = {5.0f, 5.0f, 5.0f, 5.0f};
        for (u32 l = 0; l < 4u; ++l)
        {
            EXPECT_TRUE(fwout[l].ok);
            EXPECT_TRUE(std::fabs(BitsToFloat(fwout[l].color_bits[0]) - exp_fwf[l]) < 1e-5f);
            EXPECT_TRUE(std::fabs(BitsToFloat(fwout[l].color_bits[1]) - exp_fwc[l]) < 1e-5f);
            EXPECT_TRUE(std::fabs(BitsToFloat(fwout[l].color_bits[2]) - exp_dxf[l]) < 1e-5f);
            EXPECT_TRUE(std::fabs(BitsToFloat(fwout[l].color_bits[3]) - exp_dyf[l]) < 1e-5f);
        }

        duetos::mm::KFree(p_d);
        duetos::mm::KFree(p_f);
    }

    // Part B: End-to-end VkCmdDraw shader rasterization into an 8x8 RGBA32F
    // off-screen image verifying PaintTriangleQuad emits exact Fine & Coarse
    // derivatives for f(x, y) = gl_FragCoord.x * gl_FragCoord.y!
    {
        VkTestEnv env;
        env.Init();

        OffscreenTarget rt;
        rt.Create(env.dev, 8, 8, gfx::internal::kVkFormatR32G32B32A32Sfloat);

        auto vs_b = BuildPassthroughPosColorVS();
        auto fs_b = BuildNonlinearDerivFS(false);
        gfx::VkShaderModule vs_mod = 0, fs_mod = 0;
        gfx::VkPipelineLayout pl_layout = 0;
        gfx::VkPipeline pipe = 0;
        EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_b.Data(), vs_b.ByteSize(), &vs_mod) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_b.Data(), fs_b.ByteSize(), &fs_mod) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl_layout) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl_layout, vs_mod, fs_mod, &pipe) == gfx::VkResult::Success);
        const gfx::VkVertexBindingDuet vbind{0, 32};
        const gfx::VkVertexAttributeDuet vattrs[2] = {
            {0, 0, 0, 16},
            {1, 0, 16, 16},
        };
        EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe, &vbind, 1, vattrs, 2) == gfx::VkResult::Success);

        gfx::VkBuffer vb = 0;
        gfx::VkDeviceMemory vb_mem = 0;
        EXPECT_TRUE(gfx::VkCreateBuffer(env.dev, 256, &vb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateMemory(env.dev, 256, 1, &vb_mem) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBindBufferMemory(env.dev, vb, vb_mem, 0) == gfx::VkResult::Success);
        void* vb_map = nullptr;
        EXPECT_TRUE(gfx::VkMapMemory(env.dev, vb_mem, 0, 256, &vb_map) == gfx::VkResult::Success);
        auto* vp = static_cast<u8*>(vb_map);
        auto write_v = [&](u32 i, float x, float y)
        {
            u8* p = vp + i * 32u;
            WriteFloatLe(p + 0, x);
            WriteFloatLe(p + 4, y);
            WriteFloatLe(p + 8, 0.5f);
            WriteFloatLe(p + 12, 1.0f);
            WriteFloatLe(p + 16, 1.0f);
            WriteFloatLe(p + 20, 1.0f);
            WriteFloatLe(p + 24, 1.0f);
            WriteFloatLe(p + 28, 1.0f);
        };
        write_v(0, -1.0f, -1.0f);
        write_v(1, 3.0f, -1.0f);
        write_v(2, -1.0f, 3.0f);
        gfx::VkUnmapMemory(env.dev, vb_mem);

        gfx::VkCommandBuffer cb = 0;
        EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1, &cb) == gfx::VkResult::Success);
        const u64 vb_off = 0;
        gfx::VkClearColorValue zclear{};
        const gfx::VkRect2D zarea{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{8, 8}};
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, zarea, zclear) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0, 1, &vb, &vb_off) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDraw(cb, 3, 1, 0, 0) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1, &cb, 0) == gfx::VkResult::Success);

        auto bytes = rt.ReadBytes(env.dev);
        // Inspect quad (2,2), (3,2), (2,3), (3,3).
        // DuetOS gl_FragCoord.xy = (px, py), so f(x, y) = x * y gives {4, 6, 6, 9}:
        //   row y=2 -> dFdxFine = 2.0, row y=3 -> dFdxFine = 3.0
        //   col x=2 -> dFdyFine = 2.0, col x=3 -> dFdyFine = 3.0
        //   Coarse across all 4 pixels in this quad: dFdxCoarse = 2.0, dFdyCoarse = 2.0!
        auto check_px = [&](u32 px, u32 py, float dxf, float dyf, float dxc, float dyc)
        {
            const u64 off = (static_cast<u64>(py) * 8u + px) * 16u;
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + off + 0)) - dxf) < 1e-4f);
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + off + 4)) - dyf) < 1e-4f);
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + off + 8)) - dxc) < 1e-4f);
            EXPECT_TRUE(std::fabs(BitsToFloat(ReadLe32(bytes.data() + off + 12)) - dyc) < 1e-4f);
        };
        check_px(2, 2, 2.0f, 2.0f, 2.0f, 2.0f);
        check_px(3, 2, 2.0f, 3.0f, 2.0f, 2.0f);
        check_px(2, 3, 3.0f, 2.0f, 2.0f, 2.0f);
        check_px(3, 3, 3.0f, 3.0f, 2.0f, 2.0f);

        gfx::VkFreeCommandBuffers(env.dev, env.pool, 1, &cb);
        gfx::VkDestroyBuffer(env.dev, vb);
        gfx::VkFreeMemory(env.dev, vb_mem);
        gfx::VkDestroyPipeline(env.dev, pipe);
        gfx::VkDestroyPipelineLayout(env.dev, pl_layout);
        gfx::VkDestroyShaderModule(env.dev, vs_mod);
        gfx::VkDestroyShaderModule(env.dev, fs_mod);
        rt.Destroy(env.dev);
        env.Destroy();
    }

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 8. Blocking #2 regression: ring-3 (owner_pid != 0) cannot allocate or clear
//    the global kernel scanout depth buffer (`image == 0`).
// ---------------------------------------------------------------------------
void TestRing3CannotAllocateOrClearScanoutDepth()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto proc_r3 = std::make_unique<duetos::core::Process>();
    proc_r3->pid = 42u;

    // Step 1: As ring-3 (pid 42), VkCmdClearDepthStencilImage(cb, 0, ...) is
    // rejected at record time, and VkCmdBeginRendering(imageView=0, Clear) must
    // NOT allocate kScanoutDepthKey.
    g_host_current_process = proc_r3.get();
    VkTestEnv r3_env;
    r3_env.Init();
    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(r3_env.dev, r3_env.pool, 1, &cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdClearDepthStencilImage(cb, 0, 0.25f, 0) == gfx::VkResult::ErrorInitializationFailed);
    gfx::VkRenderingAttachmentInfo att{};
    att.imageView = 0;
    att.loadOp = 1u; // Clear
    EXPECT_TRUE(gfx::VkCmdBeginRendering(cb, gfx::VkRect2D{gfx::VkOffset2D{0, 0}, gfx::VkExtent2D{16, 16}}, 1u, &att) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRendering(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(r3_env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);

    // Direct acquire of kScanoutDepthKey with owner_pid != 0 must fail closed.
    {
        const gfx::internal::DepthSurfaceLease denied =
            gfx::internal::DepthSurfaceAcquireForTarget(gfx::internal::kScanoutDepthKey, 42u, 16u, 16u);
        EXPECT_FALSE(static_cast<bool>(denied));
    }
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);

    // Step 2: Kernel (pid 0) allocates kScanoutDepthKey and seeds a sentinel.
    g_host_current_process = nullptr;
    {
        const gfx::internal::DepthSurfaceLease k_lease =
            gfx::internal::DepthSurfaceAcquireForTarget(gfx::internal::kScanoutDepthKey, 0u, 16u, 16u);
        EXPECT_TRUE(static_cast<bool>(k_lease));
        k_lease.Get()->data[0] = 0x1234u;
        k_lease.Get()->data[17] = 0x5678u;
    }
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 1u);

    // Step 3: Ring-3 (pid 42) tries to clear image == 0 -> kernel scanout
    // depth buffer MUST remain completely untouched!
    g_host_current_process = proc_r3.get();
    EXPECT_TRUE(gfx::VkQueueSubmit(r3_env.queue, 1, &cb, 0) == gfx::VkResult::Success);
    gfx::internal::DepthSurfaceClearForTarget(gfx::internal::kScanoutDepthKey, 42u, 0x0000u);

    g_host_current_process = nullptr;
    {
        const gfx::internal::DepthSurfaceLease k_check =
            gfx::internal::DepthSurfaceAcquireForTarget(gfx::internal::kScanoutDepthKey, 0u, 16u, 16u);
        EXPECT_TRUE(static_cast<bool>(k_check));
        EXPECT_EQ(k_check.Get()->data[0], 0x1234u);
        EXPECT_EQ(k_check.Get()->data[17], 0x5678u);
    }

    // Cleanup both ring-3 and kernel state.
    g_host_current_process = proc_r3.get();
    gfx::VkFreeCommandBuffers(r3_env.dev, r3_env.pool, 1, &cb);
    r3_env.Destroy();
    g_host_current_process = nullptr;
    gfx::internal::DepthSurfaceFreeAll();

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 9. Blocking #1 regression: atomic depth detach before PoolFree + pinned
//    DepthSurfaceLease immunity against concurrent destroy & slot reuse.
// ---------------------------------------------------------------------------
void TestDepthLeasePinnedAgainstDestroyAndSlotReuse()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    auto proc_a = std::make_unique<duetos::core::Process>();
    auto proc_b = std::make_unique<duetos::core::Process>();
    proc_a->pid = 100u;
    proc_b->pid = 200u;

    // Part A: Deterministic pinned-lease + destroy + immediate cross-process
    // VkImage slot reuse.
    g_host_current_process = proc_a.get();
    VkTestEnv env_a;
    env_a.Init();
    gfx::VkImage img_a = 0;
    EXPECT_TRUE(gfx::VkCreateImageWithFormat(env_a.dev, gfx::VkExtent3D{16, 16, 1}, 0u, 0u, &img_a) ==
                gfx::VkResult::Success);

    g_host_current_process = proc_b.get();
    VkTestEnv env_b;
    env_b.Init();

    {
        // Process A pins its depth surface (simulating an in-flight rasterizer).
        g_host_current_process = proc_a.get();
        const gfx::internal::DepthSurfaceLease lease_a =
            gfx::internal::DepthSurfaceAcquireForTarget(img_a, proc_a->pid, 16u, 16u);
        EXPECT_TRUE(static_cast<bool>(lease_a));
        lease_a.Get()->data[0] = 0xAAAAu;
        EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 1u);

        // Process A destroys img_a while lease_a is STILL held: entry detaches
        // atomically before PoolFree and stays alive as retiring until lease_a drops.
        gfx::VkDestroyImage(env_a.dev, img_a);
        EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 1u);
        EXPECT_EQ(lease_a.Get()->data[0], 0xAAAAu);

        // Process B immediately allocates a VkImage (recycling the same slot/handle!)
        // and acquires its own independent depth surface.
        g_host_current_process = proc_b.get();
        gfx::VkImage img_b = 0;
        EXPECT_TRUE(gfx::VkCreateImageWithFormat(env_b.dev, gfx::VkExtent3D{16, 16, 1}, 0u, 0u, &img_b) ==
                    gfx::VkResult::Success);
        EXPECT_EQ(img_b, img_a); // proves slot reuse actually occurred!

        {
            const gfx::internal::DepthSurfaceLease lease_b =
                gfx::internal::DepthSurfaceAcquireForTarget(img_b, proc_b->pid, 16u, 16u);
            EXPECT_TRUE(static_cast<bool>(lease_b));
            EXPECT_NE(lease_b.Get()->data, lease_a.Get()->data);
            lease_b.Get()->data[0] = 0xBBBBu;
            EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 2u);
            // Process A's pinned retiring buffer was NOT corrupted or freed!
            EXPECT_EQ(lease_a.Get()->data[0], 0xAAAAu);
        }

        // Process A cannot acquire or clear Process B's recycled handle.
        {
            const gfx::internal::DepthSurfaceLease cross_denied =
                gfx::internal::DepthSurfaceAcquireForTarget(img_b, proc_a->pid, 16u, 16u);
            EXPECT_FALSE(static_cast<bool>(cross_denied));
            gfx::internal::DepthSurfaceClearForTarget(img_b, proc_a->pid, 0x0000u);
        }

        // Verify Process B's buffer is still 0xBBBB.
        {
            const gfx::internal::DepthSurfaceLease check_b =
                gfx::internal::DepthSurfaceAcquireForTarget(img_b, proc_b->pid, 16u, 16u);
            EXPECT_TRUE(static_cast<bool>(check_b));
            EXPECT_EQ(check_b.Get()->data[0], 0xBBBBu);
        }

        // Destroy Process B's image while Process A's retiring lease_a is still held.
        gfx::VkDestroyImage(env_b.dev, img_b);
        EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 1u);
        EXPECT_EQ(lease_a.Get()->data[0], 0xAAAAu);
    }
    // Dropping lease_a immediately reclaims the retiring entry!
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);

    g_host_current_process = proc_b.get();
    env_b.Destroy();
    g_host_current_process = proc_a.get();
    env_a.Destroy();
    g_host_current_process = nullptr;
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);

    // Part B: Concurrent multi-threaded stress (cross-process slot reuse +
    // same-process raster/clear vs destroy) under ASan/UBSan/TSan.
    std::atomic<bool> stop{false};
    std::atomic<u64> shared_img_a{0};

    g_host_current_process = proc_a.get();
    VkTestEnv mt_a;
    mt_a.Init();
    g_host_current_process = proc_b.get();
    VkTestEnv mt_b;
    mt_b.Init();
    g_host_current_process = nullptr;

    // Thread 1 (Process A): rapidly creates, allocates depth (initialized to
    // 0xFFFF before publication under g_vk_lock), and destroys images.
    std::thread t_creator_a(
        [&]()
        {
            g_host_current_process = proc_a.get();
            for (u32 i = 0; i < 64u; ++i)
            {
                gfx::VkImage img = 0;
                if (gfx::VkCreateImageWithFormat(mt_a.dev, gfx::VkExtent3D{8, 8, 1}, 0u, 0u, &img) ==
                    gfx::VkResult::Success)
                {
                    {
                        const gfx::internal::DepthSurfaceLease l =
                            gfx::internal::DepthSurfaceAcquireForTarget(img, proc_a->pid, 8u, 8u);
                        EXPECT_TRUE(static_cast<bool>(l));
                    }
                    shared_img_a.store(img, std::memory_order_release);
                    gfx::VkDestroyImage(mt_a.dev, img);
                }
            }
            stop.store(true, std::memory_order_release);
            g_host_current_process = nullptr;
        });

    // Thread 2 (Process A sibling): races Acquire+read against Thread 1's Destroy.
    std::thread t_racer_a(
        [&]()
        {
            g_host_current_process = proc_a.get();
            while (!stop.load(std::memory_order_acquire))
            {
                const gfx::VkImage img = shared_img_a.load(std::memory_order_acquire);
                if (img != 0)
                {
                    const gfx::internal::DepthSurfaceLease l =
                        gfx::internal::DepthSurfaceAcquireForTarget(img, proc_a->pid, 8u, 8u);
                    if (l)
                    {
                        // Both ASan (UAF) and value check (never sees Process B's 0x55AA/0xAA55)!
                        EXPECT_EQ(l.Get()->data[0], 0xFFFFu);
                        EXPECT_EQ(l.Get()->data[63], 0xFFFFu);
                    }
                }
            }
            g_host_current_process = nullptr;
        });

    // Thread 3 (Process B): concurrently recycles freed VkImage slots & owns its own depth buffers.
    std::thread t_proc_b(
        [&]()
        {
            g_host_current_process = proc_b.get();
            for (u32 i = 0; i < 64u; ++i)
            {
                gfx::VkImage img = 0;
                if (gfx::VkCreateImageWithFormat(mt_b.dev, gfx::VkExtent3D{12, 12, 1}, 0u, 0u, &img) ==
                    gfx::VkResult::Success)
                {
                    {
                        const gfx::internal::DepthSurfaceLease l =
                            gfx::internal::DepthSurfaceAcquireForTarget(img, proc_b->pid, 12u, 12u);
                        if (l)
                        {
                            l.Get()->data[0] = 0x55AAu;
                            l.Get()->data[143] = 0xAA55u;
                        }
                    }
                    gfx::internal::DepthSurfaceClearForTarget(img, proc_b->pid, 0xFFFFu);
                    gfx::VkDestroyImage(mt_b.dev, img);
                }
            }
            g_host_current_process = nullptr;
        });

    t_creator_a.join();
    t_racer_a.join();
    t_proc_b.join();

    g_host_current_process = proc_a.get();
    mt_a.Destroy();
    g_host_current_process = proc_b.get();
    mt_b.Destroy();
    g_host_current_process = nullptr;

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 10. L17: Destroying a waited-on fence and immediately reallocating the same
//     slot as a signalled fence must NOT satisfy the stale wait handle.
// ---------------------------------------------------------------------------
void TestFenceSameSlotReuseInvalidatesWait()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    gfx::VkFence stale = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, /*signalled=*/false, &stale) == gfx::VkResult::Success);
    EXPECT_NE(stale, 0ull);

    static gfx::VkDevice s_dev = 0;
    static gfx::VkFence s_old = 0;
    static gfx::VkFence s_replacement = 0;
    s_dev = env.dev;
    s_old = stale;
    s_replacement = 0;

    // On the first yield inside VkWaitForFences, destroy `stale` and
    // immediately allocate a signalled fence in the same pool slot.
    g_on_sched_yield = []()
    {
        gfx::VkDestroyFence(s_dev, s_old);
        (void)gfx::VkCreateFence(s_dev, /*signalled=*/true, &s_replacement);
    };

    const gfx::VkResult wait_res =
        gfx::VkWaitForFences(env.dev, 1, &stale, /*timeout_ns=*/100'000'000ull, /*wait_all=*/true);
    g_on_sched_yield = nullptr;

    EXPECT_NE(s_replacement, 0ull);
    EXPECT_EQ(stale & 0xFFFFFFFFull, s_replacement & 0xFFFFFFFFull); // same slot reused
    EXPECT_NE(stale, s_replacement);                                 // distinct generation
    EXPECT_TRUE(wait_res == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, stale) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, s_replacement) == gfx::VkResult::Success);

    // Destroying the stale handle must NOT destroy the replacement fence.
    gfx::VkDestroyFence(env.dev, stale);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, s_replacement) == gfx::VkResult::Success);

    gfx::VkDestroyFence(env.dev, s_replacement);
    env.Destroy();

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 11. L17 r3 (I7): Exhausting a fence slot's 31-bit generation retires that
//     slot permanently instead of wrapping back to generation 1 and reviving
//     a surviving stale handle.
// ---------------------------------------------------------------------------
void TestFenceGenerationExhaustionRetiresSlot()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    u32 saved_gen[gfx::internal::kPoolCapacity]{};
    for (u32 i = 0; i < gfx::internal::kPoolCapacity; ++i)
    {
        saved_gen[i] = gfx::internal::g_fence_slot_gen[i];
        gfx::internal::g_fence_slot_gen[i] = 0u;
    }

    // Create a generation-1 fence in slot 0 and destroy it, keeping its handle.
    gfx::VkFence gen1_stale = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, /*signalled=*/false, &gen1_stale) == gfx::VkResult::Success);
    u32 slot0 = 0u;
    u32 gen0 = 0u;
    EXPECT_TRUE(gfx::internal::FenceHandleDecode(gen1_stale, &slot0, &gen0));
    EXPECT_EQ(slot0, 0u);
    EXPECT_EQ(gen0, 1u);
    gfx::VkDestroyFence(env.dev, gen1_stale);

    // Advance slot 0 right up to its final valid generation (kFenceGenMask).
    gfx::internal::g_fence_slot_gen[0] = gfx::internal::kFenceGenMask - 1u;
    gfx::VkFence last_valid = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, /*signalled=*/true, &last_valid) == gfx::VkResult::Success);
    u32 last_slot = 0u;
    u32 last_gen = 0u;
    EXPECT_TRUE(gfx::internal::FenceHandleDecode(last_valid, &last_slot, &last_gen));
    EXPECT_EQ(last_slot, 0u);
    EXPECT_EQ(last_gen, gfx::internal::kFenceGenMask);
    gfx::VkDestroyFence(env.dev, last_valid);

    // Next allocation MUST skip retired slot 0 (no wrap back to gen 1!) and
    // land on slot 1; gen1_stale must remain invalid.
    gfx::VkFence after_retire = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, /*signalled=*/true, &after_retire) == gfx::VkResult::Success);
    u32 next_slot = 0u;
    u32 next_gen = 0u;
    EXPECT_TRUE(gfx::internal::FenceHandleDecode(after_retire, &next_slot, &next_gen));
    EXPECT_EQ(next_slot, 1u);
    EXPECT_NE(after_retire, gen1_stale);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, gen1_stale) == gfx::VkResult::ErrorInitializationFailed);
    gfx::VkDestroyFence(env.dev, after_retire);

    // When every slot has exhausted its generation, VkCreateFence fails cleanly
    // with ErrorOutOfHostMemory rather than wrapping any handle.
    for (u32 i = 0; i < gfx::internal::kPoolCapacity; ++i)
        gfx::internal::g_fence_slot_gen[i] = gfx::internal::kFenceGenMask;
    gfx::VkFence exhausted = 0xDEADBEEFull;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, /*signalled=*/true, &exhausted) == gfx::VkResult::ErrorOutOfHostMemory);
    EXPECT_EQ(exhausted, 0xDEADBEEFull);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, gen1_stale) == gfx::VkResult::ErrorInitializationFailed);

    for (u32 i = 0; i < gfx::internal::kPoolCapacity; ++i)
        gfx::internal::g_fence_slot_gen[i] = saved_gen[i];
    env.Destroy();

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 12. L17 r4 (B1 + I2): VkGetDeviceQueue reuses one canonical queue per
//     device (never exhausting the 256-slot global queue pool over >256
//     fenced acquire cycles), and fences/swapchains enforce owning-device
//     isolation plus unsignalled acquire-fence validation.
// ---------------------------------------------------------------------------
void TestCanonicalDeviceQueueBoundedAndCrossDeviceFenceIsolation()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    // 1. B1: >256 fenced-acquire cycles (VkGetFenceStatus -> VkGetDeviceQueue
    //    -> zero-cb VkQueueSubmit -> VkResetFences) must reuse the exact same
    //    canonical queue handle and keep g_queue_pool.live == 1.
    gfx::VkFence acq_fence = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, /*signalled=*/false, &acq_fence) == gfx::VkResult::Success);
    EXPECT_EQ(gfx::internal::g_queue_pool.live, 1u);

    constexpr u32 kCycles = gfx::internal::kPoolCapacity + 64u; // 320 > 256
    for (u32 i = 0; i < kCycles; ++i)
    {
        EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::NotReady);
        gfx::VkQueue q = 0;
        EXPECT_TRUE(gfx::VkGetDeviceQueue(env.dev, &q) == gfx::VkResult::Success);
        EXPECT_EQ(q, env.queue);
        EXPECT_EQ(gfx::internal::g_queue_pool.live, 1u);
        EXPECT_TRUE(gfx::VkQueueSubmit(q, 0u, nullptr, acq_fence) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkResetFences(env.dev, 1u, &acq_fence) == gfx::VkResult::Success);
    }
    EXPECT_EQ(gfx::internal::g_queue_pool.live, 1u);

    // 2. I2: Create a second live device on the same process; verify distinct
    //    canonical queues and strict cross-device fence & swapchain isolation.
    gfx::VkDevice dev2 = 0;
    gfx::VkQueue queue2 = 0;
    EXPECT_TRUE(gfx::VkCreateDevice(env.phys, &dev2) == gfx::VkResult::Success);
    EXPECT_NE(dev2, env.dev);
    EXPECT_TRUE(gfx::VkGetDeviceQueue(dev2, &queue2) == gfx::VkResult::Success);
    EXPECT_NE(queue2, env.queue);
    EXPECT_EQ(gfx::internal::g_queue_pool.live, 2u);
    gfx::VkQueue queue2_again = 0;
    EXPECT_TRUE(gfx::VkGetDeviceQueue(dev2, &queue2_again) == gfx::VkResult::Success);
    EXPECT_EQ(queue2_again, queue2);
    EXPECT_EQ(gfx::internal::g_queue_pool.live, 2u);

    gfx::VkFence dev2_fence = 0;
    EXPECT_TRUE(gfx::VkCreateFence(dev2, /*signalled=*/false, &dev2_fence) == gfx::VkResult::Success);

    // Cross-device fence queries, waits, resets, submits, and destroys fail closed.
    EXPECT_TRUE(gfx::VkGetFenceStatus(dev2, acq_fence) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, dev2_fence) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkWaitForFences(dev2, 1u, &acq_fence, 0u, true) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkQueueSubmit(queue2, 0u, nullptr, acq_fence) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::NotReady);

    // Signal acq_fence on its owning device, then attempt cross-device reset and destroy.
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 0u, nullptr, acq_fence) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkResetFences(dev2, 1u, &acq_fence) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::Success);
    gfx::VkDestroyFence(dev2, acq_fence); // wrong device: must NOT destroy acq_fence
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::Success);

    // Kernel WSI VkAcquireNextImageKHR rejects mismatched device, cross-device
    // fence, and already-signalled fence without advancing the swapchain index.
    gfx::VkSurfaceKHR surf = 0;
    gfx::VkSwapchainKHR sc = 0;
    EXPECT_TRUE(gfx::VkCreateDuetSurfaceKHR(env.inst, &surf) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateSwapchainKHR(env.dev, surf, 2u, gfx::VkExtent2D{8u, 8u}, &sc) == gfx::VkResult::Success);
    u32 idx = 99u;
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(dev2, sc, 0u, 0u, 0u, &idx) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, dev2_fence, &idx) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, acq_fence, &idx) ==
                gfx::VkResult::ErrorInitializationFailed); // acq_fence is already signalled!
    EXPECT_EQ(idx, 99u);
    EXPECT_TRUE(gfx::VkResetFences(env.dev, 1u, &acq_fence) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, acq_fence, &idx) == gfx::VkResult::Success);
    EXPECT_EQ(idx, 0u);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::Success);

    // WSI device-ownership symmetry: cross-device GetSwapchainImages, QueuePresent,
    // and DestroySwapchain fail closed while owning device/queue operations succeed.
    u32 sc_img_count = 0u;
    EXPECT_TRUE(gfx::VkGetSwapchainImagesKHR(dev2, sc, &sc_img_count, nullptr) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkGetSwapchainImagesKHR(env.dev, sc, &sc_img_count, nullptr) == gfx::VkResult::Success);
    EXPECT_EQ(sc_img_count, 2u);
    EXPECT_TRUE(gfx::VkQueuePresentKHR(queue2, sc, idx) == gfx::VkResult::ErrorInitializationFailed);
    gfx::VkDestroySwapchainKHR(dev2, sc); // wrong device: must NOT destroy sc
    sc_img_count = 0u;
    EXPECT_TRUE(gfx::VkGetSwapchainImagesKHR(env.dev, sc, &sc_img_count, nullptr) == gfx::VkResult::Success);
    EXPECT_EQ(sc_img_count, 2u);

    // Acquire the remaining second image so the swapchain is completely exhausted.
    // Fence/semaphore validation MUST precede exhaustion NotReady/Timeout:
    // invalid, cross-device, or already-signalled fences return ErrorInitializationFailed
    // even when 0 images are free; a valid unsignalled fence still reports NotReady/Timeout.
    u32 idx2 = 99u;
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, 0u, &idx2) == gfx::VkResult::Success);
    EXPECT_EQ(idx2, 1u);
    u32 full_idx = 77u;
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, dev2_fence, &full_idx) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, acq_fence, &full_idx) ==
                gfx::VkResult::ErrorInitializationFailed); // acq_fence is still signalled
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 1000u, 0xDEADBEEFull, 0u, &full_idx) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_EQ(full_idx, 77u);
    EXPECT_TRUE(gfx::VkResetFences(env.dev, 1u, &acq_fence) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0u, 0u, acq_fence, &full_idx) == gfx::VkResult::NotReady);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 1000u, 0u, acq_fence, &full_idx) == gfx::VkResult::Timeout);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, acq_fence) == gfx::VkResult::NotReady);
    EXPECT_TRUE(gfx::VkQueuePresentKHR(env.queue, sc, idx) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueuePresentKHR(env.queue, sc, idx2) == gfx::VkResult::Success);

    gfx::VkDestroySwapchainKHR(env.dev, sc);
    gfx::VkDestroySurfaceKHR(env.inst, surf);
    gfx::VkDestroyFence(dev2, dev2_fence);
    gfx::VkDestroyDevice(dev2);
    EXPECT_EQ(gfx::internal::g_queue_pool.live, 1u);
    gfx::VkDestroyFence(env.dev, acq_fence);
    env.Destroy();

    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

} // namespace

int main()
{
    TestBootSelftestsPassZeroLeak();
    TestOffscreenPerTargetDepthAndReclaim();
    TestShaderRasterOffscreenDepthAndKill();
    TestMultiFormatRasterClearCopyBlitAndSample();
    TestComputeWorkgroupBarrierAndIsolation();
    TestComputeWorkgroupRealAtomics();
    TestQuadDerivativesComputedExpressions();
    TestRing3CannotAllocateOrClearScanoutDepth();
    TestDepthLeasePinnedAgainstDestroyAndSlotReuse();
    TestFenceSameSlotReuseInvalidatesWait();
    TestFenceGenerationExhaustionRetiresSlot();
    TestCanonicalDeviceQueueBoundedAndCrossDeviceFenceIsolation();
    return duetos_host_test::finish_main("vulkan_spirv_wave13");
}
