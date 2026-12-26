// tests/host/test_vulkan_depth_compute_wave25.cpp
//
// Wave 25 Track 10 hosted regression tests for Vulkan Rasterizer & SPIR-V Depth:
//   1. All 8 VkCompareOp modes (Never..Always) + depthWriteEnable across
//      VkDepthTargetPool, graphics_vk_depth, graphics_vk_raster, and
//      graphics_vk_shaderraster.
//   2. Full Vulkan stencil test & all 8 VkStencilOp transitions (Keep, Zero,
//      Replace, IncrementAndClamp, DecrementAndClamp, Invert, IncrementAndWrap,
//      DecrementAndWrap) with compare/write masks & reference, combined
//      depth+stencil fail/depth_fail/pass interactions, front/back face
//      selection, and OpKill discard preservation.
//   3. Configurable color-blend pipeline ops (Add, Subtract, ReverseSubtract,
//      Min, Max) and blend factors (Zero, One, SrcAlpha, OneMinusSrcAlpha,
//      DstAlpha, OneMinusDstAlpha, SrcColor, OneMinusSrcColor) in both
//      freestanding integer math and SoftFloat HDR math, plus color_write_mask.
//   4. Freestanding IEEE-754 half-float R16G16B16A16_SFLOAT encode/decode
//      (exhaustive 63,488 non-NaN round-trip, subnormals, rounding ties, Inf/NaN,
//      HDR render-target read/write & sampling) alongside B8G8R8A8_UNORM,
//      R8G8B8A8_UNORM, R8G8B8A8_SRGB, and R5G6B5_UNORM_PACK16.
//   5. SPIR-V compute OpControlBarrier cooperative workgroups, StorageClass::
//      Workgroup arrays, and integer atomics (OpAtomicIAdd, OpAtomicISub,
//      OpAtomicExchange, OpAtomicCompareExchange, OpAtomicUMin, OpAtomicUMax,
//      OpAtomicAnd, OpAtomicOr, OpAtomicXor) via histogram & tree-reduction
//      compute shaders plus strict bounds/parse rejection checks.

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

duetos::u32 FloatBits(float f)
{
    duetos::u32 bits = 0u;
    std::memcpy(&bits, &f, sizeof(bits));
    return bits;
}

float BitsToFloat(duetos::u32 bits)
{
    float f = 0.0f;
    std::memcpy(&f, &bits, sizeof(f));
    return f;
}

void WriteLe16(duetos::u8* p, duetos::u16 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(duetos::u8* p, duetos::u32 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<duetos::u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<duetos::u8>((v >> 24u) & 0xFFu);
}

void WriteFloatLe(duetos::u8* dst, float f)
{
    WriteLe32(dst, FloatBits(f));
}

void WriteVec4Le(duetos::u8* dst, float x, float y, float z, float w)
{
    WriteFloatLe(dst + 0, x);
    WriteFloatLe(dst + 4, y);
    WriteFloatLe(dst + 8, z);
    WriteFloatLe(dst + 12, w);
}

bool Near(float a, float b, float eps = 0.01f)
{
    return std::fabs(a - b) <= eps;
}

duetos::u32 AbsDiffU32(duetos::u32 a, duetos::u32 b)
{
    return (a >= b) ? (a - b) : (b - a);
}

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

// VkWaitForFences yields between polls.
namespace duetos::sched
{

bool SchedCurrentTaskKillPending()
{
    return false;
}

void SchedYield()
{
    std::this_thread::yield();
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
constexpr u16 kOpCompositeExtract = 81;
constexpr u16 kOpIAdd = 128;
constexpr u16 kOpIMul = 132;
constexpr u16 kOpIEqual = 170;
constexpr u16 kOpULessThan = 176;
constexpr u16 kOpUGreaterThan = 172;
constexpr u16 kOpShiftRightLogical = 194;
constexpr u16 kOpShiftLeftLogical = 196;
constexpr u16 kOpBitwiseOr = 197;
constexpr u16 kOpBitwiseAnd = 199;
constexpr u16 kOpNot = 200;
constexpr u16 kOpDPdx = 207;
constexpr u16 kOpControlBarrier = 224;
constexpr u16 kOpAtomicLoad = 227;
constexpr u16 kOpAtomicStore = 228;
constexpr u16 kOpAtomicExchange = 229;
constexpr u16 kOpAtomicCompareExchange = 230;
constexpr u16 kOpAtomicIAdd = 234;
constexpr u16 kOpAtomicISub = 235;
constexpr u16 kOpAtomicUMin = 237;
constexpr u16 kOpAtomicUMax = 239;
constexpr u16 kOpAtomicAnd = 240;
constexpr u16 kOpAtomicOr = 241;
constexpr u16 kOpAtomicXor = 242;
constexpr u16 kOpPhi = 245;
constexpr u16 kOpLoopMerge = 246;
constexpr u16 kOpSelectionMerge = 247;
constexpr u16 kOpLabel = 248;
constexpr u16 kOpBranch = 249;
constexpr u16 kOpBranchConditional = 250;
constexpr u16 kOpKill = 252;
constexpr u16 kOpReturn = 253;

constexpr u32 kScInput = 1;
constexpr u32 kScOutput = 3;
constexpr u32 kScWorkgroup = 4;
constexpr u32 kScStorageBuffer = 12;

constexpr u32 kDecBlock = 2;
constexpr u32 kDecArrayStride = 6;
constexpr u32 kDecBuiltIn = 11;
constexpr u32 kDecLocation = 30;
constexpr u32 kDecBinding = 33;
constexpr u32 kDecDescriptorSet = 34;
constexpr u32 kDecOffset = 35;

constexpr u32 kExecModeLocalSize = 17;

constexpr u32 kMainWord0 = 0x6E69616Du; // "main"
constexpr u32 kMainWord1 = 0x00000000u;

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

    void Upload(gfx::VkDevice dev, const void* src, u64 nbytes)
    {
        void* p = nullptr;
        EXPECT_TRUE(gfx::VkMapMemory(dev, mem, 0, nbytes, &p) == gfx::VkResult::Success);
        EXPECT_TRUE(p != nullptr);
        std::memcpy(p, src, static_cast<std::size_t>(nbytes));
        gfx::VkUnmapMemory(dev, mem);
    }

    void Download(gfx::VkDevice dev, void* dst, u64 nbytes) const
    {
        void* p = nullptr;
        EXPECT_TRUE(gfx::VkMapMemory(dev, mem, 0, nbytes, &p) == gfx::VkResult::Success);
        EXPECT_TRUE(p != nullptr);
        std::memcpy(dst, p, static_cast<std::size_t>(nbytes));
        gfx::VkUnmapMemory(dev, mem);
    }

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

    void FillArgb(gfx::VkDevice dev, u32 argb)
    {
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(format);
        std::vector<u8> tmp(static_cast<std::size_t>(bytes), 0u);
        for (u32 i = 0; i < w * h; ++i)
            gfx::internal::PackPixelArgbToFormat(format, argb, tmp.data() + static_cast<std::size_t>(i) * bpt);
        Upload(dev, tmp.data(), bytes);
    }

    void FillSf32(gfx::VkDevice dev, float r, float g, float b, float a)
    {
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(format);
        const u32 f32[4] = {FloatBits(r), FloatBits(g), FloatBits(b), FloatBits(a)};
        std::vector<u8> tmp(static_cast<std::size_t>(bytes), 0u);
        for (u32 i = 0; i < w * h; ++i)
            gfx::internal::PackPixelSf32ToFormat(format, f32, tmp.data() + static_cast<std::size_t>(i) * bpt);
        Upload(dev, tmp.data(), bytes);
    }

    void Upload(gfx::VkDevice dev, const void* src, u64 nbytes)
    {
        void* p = nullptr;
        EXPECT_TRUE(gfx::VkMapMemory(dev, mem, 0, nbytes, &p) == gfx::VkResult::Success);
        EXPECT_TRUE(p != nullptr);
        std::memcpy(p, src, static_cast<std::size_t>(nbytes));
        gfx::VkUnmapMemory(dev, mem);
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

    u32 ReadPixelArgb(gfx::VkDevice dev, u32 px, u32 py) const
    {
        const auto raw = ReadBytes(dev);
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(format);
        const std::size_t off = (static_cast<std::size_t>(py) * w + px) * bpt;
        return gfx::internal::UnpackPixelFormatToArgb(format, raw.data() + off);
    }

    void ReadPixelSf32(gfx::VkDevice dev, u32 px, u32 py, float out_rgba[4]) const
    {
        const auto raw = ReadBytes(dev);
        const u32 bpt = gfx::internal::BytesPerTexelForFormat(format);
        const std::size_t off = (static_cast<std::size_t>(py) * w + px) * bpt;
        u32 bits[4]{};
        gfx::internal::UnpackPixelFormatToSf32(format, raw.data() + off, bits);
        for (u32 c = 0; c < 4u; ++c)
            out_rgba[c] = BitsToFloat(bits[c]);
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

// Write a 12-byte DuetOS v1 vertex: {i16 x, i16 y, i16 z, u16 res, u32 argb}.
void WriteV1Vertex(u8* dst, i16 x, i16 y, i16 z, u32 argb)
{
    WriteLe16(dst + 0, static_cast<u16>(x));
    WriteLe16(dst + 2, static_cast<u16>(y));
    WriteLe16(dst + 4, static_cast<u16>(z));
    WriteLe16(dst + 6, 0u);
    WriteLe32(dst + 8, argb);
}

// Simple pass-through VS: Location 0 vec4 -> BuiltIn Position; Location 1 vec4 -> Output Location 0.
SpirvBuilder BuildPassVS()
{
    SpirvBuilder b(32);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, kMainWord1, 10u, 11u, 12u, 13u});
    b.Op(kOpDecorate, {10u, kDecLocation, 0u});
    b.Op(kOpDecorate, {11u, kDecLocation, 1u});
    b.Op(kOpDecorate, {12u, kDecBuiltIn, 0u});
    b.Op(kOpDecorate, {13u, kDecLocation, 0u});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    b.Op(kOpVariable, {7u, 10u, kScInput});
    b.Op(kOpVariable, {7u, 11u, kScInput});
    b.Op(kOpVariable, {8u, 12u, kScOutput});
    b.Op(kOpVariable, {8u, 13u, kScOutput});

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {20u});
    b.Op(kOpLoad, {6u, 21u, 10u});
    b.Op(kOpStore, {12u, 21u});
    b.Op(kOpLoad, {6u, 22u, 11u});
    b.Op(kOpStore, {13u, 22u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// FS: Output Location 0 = Input Location 0. Optional OpDPdx trigger (quad mode) or OpKill discard.
SpirvBuilder BuildPassFS(bool use_deriv, bool always_kill)
{
    SpirvBuilder b(32);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, kMainWord1, 10u, 11u});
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
    if (use_deriv)
        b.Op(kOpDPdx, {6u, 22u, 21u});
    if (always_kill)
    {
        b.Op(kOpKill, {});
    }
    else
    {
        b.Op(kOpStore, {11u, 21u});
        b.Op(kOpReturn, {});
    }
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Fill 3 vertices (each 32 bytes: vec4 pos, vec4 color) covering the entire RT at NDC depth `z_ndc`.
void FillFullscreenShaderTri(u8* dst, float z_ndc, float r, float g, float b, float a)
{
    WriteVec4Le(dst + 0, -1.0f, -1.0f, z_ndc, 1.0f);
    WriteVec4Le(dst + 16, r, g, b, a);
    WriteVec4Le(dst + 32, 3.0f, -1.0f, z_ndc, 1.0f);
    WriteVec4Le(dst + 48, r, g, b, a);
    WriteVec4Le(dst + 64, -1.0f, 3.0f, z_ndc, 1.0f);
    WriteVec4Le(dst + 80, r, g, b, a);
}

// ===========================================================================
// 1. All 8 VkCompareOp Modes + depthWriteEnable (Pool, Depth TU, Fixed & Shader Raster)
// ===========================================================================
void TestAllEightDepthCompareOpsAndWriteEnable()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt;
    rt.Create(env.dev, 8u, 8u, gfx::internal::kVkFormatR8G8B8A8Unorm);

    // Fixed-function v1 vertex buffer covering the entire 8x8 RT.
    HostBuffer vb;
    vb.Create(env.dev, 3u * 12u);

    auto draw_fixed_z = [&](i16 z_raw, u32 argb, u32 compare_op, bool write_en)
    {
        u8 vdata[3u * 12u]{};
        WriteV1Vertex(vdata + 0, 0, 0, z_raw, argb);
        WriteV1Vertex(vdata + 12, 8, 0, z_raw, argb);
        WriteV1Vertex(vdata + 24, 0, 8, z_raw, argb);
        vb.Upload(env.dev, vdata, sizeof(vdata));

        gfx::internal::RasterState st{};
        st.rt_image = rt.img;
        st.vertex_buffer = vb.buf;
        st.topology = 3u;
        st.vertex_format = 1u;
        st.depth_test = true;
        st.depth_compare = compare_op;
        st.depth_write = write_en;
        gfx::internal::RasterizeDuetDraw(st, 0u, 3u);
    };

    struct CompareTruth
    {
        u32 op;
        bool pass_less;
        bool pass_equal;
        bool pass_greater;
    };
    const CompareTruth truth[8] = {
        {0u, false, false, false}, // Never
        {1u, true, false, false},  // Less
        {2u, false, true, false},  // Equal
        {3u, true, true, false},   // LessOrEqual
        {4u, false, false, true},  // Greater
        {5u, true, false, true},   // NotEqual
        {6u, false, true, true},   // GreaterOrEqual
        {7u, true, true, true},    // Always
    };

    constexpr u32 kBg = 0xFF102030u;
    constexpr u32 kFg = 0xFFE0A040u;
    // z_raw = 0 -> EncodeDepthU16(0) == 32768.
    constexpr i16 kZMid = 0;
    constexpr i16 kZNear = -10000; // 22768 < 32768
    constexpr i16 kZFar = 10000;   // 42768 > 32768
    constexpr u16 kU16Mid = 32768u;
    constexpr u16 kU16Near = 22768u;
    constexpr u16 kU16Far = 42768u;

    for (u32 i = 0; i < 8u; ++i)
    {
        const CompareTruth& t = truth[i];

        // A) depth_write = false: color changes iff compare passes, stored Z stays kU16Mid.
        const i16 z_cases[3] = {kZNear, kZMid, kZFar};
        const bool exp_cases[3] = {t.pass_less, t.pass_equal, t.pass_greater};
        for (u32 c = 0; c < 3u; ++c)
        {
            rt.FillArgb(env.dev, kBg);
            {
                auto lease = gfx::internal::DepthSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
                EXPECT_TRUE(static_cast<bool>(lease));
            }
            gfx::internal::DepthSurfaceClearForTarget(rt.img, 0u, kU16Mid);
            draw_fixed_z(z_cases[c], kFg, t.op, /*write_en=*/false);
            EXPECT_EQ(rt.ReadPixelArgb(env.dev, 2u, 2u), exp_cases[c] ? kFg : kBg);
            auto lease = gfx::internal::DepthSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
            EXPECT_EQ(lease.Get()->data[2u * 8u + 2u], kU16Mid);
        }

        // B) depth_write = true: stored Z updates iff compare passes.
        const u16 u16_cases[3] = {kU16Near, kU16Mid, kU16Far};
        for (u32 c = 0; c < 3u; ++c)
        {
            rt.FillArgb(env.dev, kBg);
            gfx::internal::DepthSurfaceClearForTarget(rt.img, 0u, kU16Mid);
            draw_fixed_z(z_cases[c], kFg, t.op, /*write_en=*/true);
            EXPECT_EQ(rt.ReadPixelArgb(env.dev, 2u, 2u), exp_cases[c] ? kFg : kBg);
            auto lease = gfx::internal::DepthSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
            EXPECT_EQ(lease.Get()->data[2u * 8u + 2u], exp_cases[c] ? u16_cases[c] : kU16Mid);
        }
    }

    // Invalid compare_op = 8 must fail closed on fixed-function rasterizer.
    rt.FillArgb(env.dev, kBg);
    gfx::internal::DepthSurfaceClearForTarget(rt.img, 0u, kU16Mid);
    draw_fixed_z(kZNear, kFg, 8u, true);
    EXPECT_EQ(rt.ReadPixelArgb(env.dev, 2u, 2u), kBg);

    // Also test all 8 compare ops + depthWriteEnable via ShaderRasterizeDraw.
    const auto vs_spv = BuildPassVS();
    const auto fs_spv = BuildPassFS(false, false);
    gfx::VkShaderModule vs_mod = 0, fs_mod = 0;
    gfx::VkPipelineLayout pl = 0;
    gfx::VkPipeline pipe = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_spv.Data(), vs_spv.ByteSize(), &vs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_spv.Data(), fs_spv.ByteSize(), &fs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_mod, &pipe) == gfx::VkResult::Success);
    const gfx::VkVertexBindingDuet vbind{0u, 32u};
    const gfx::VkVertexAttributeDuet vattrs[2] = {{0u, 0u, 0u, 16u}, {1u, 0u, 16u, 16u}};
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    HostBuffer svb;
    svb.Create(env.dev, 3u * 32u);

    auto draw_shader_z = [&](float z_ndc, float r, float g, float b, u32 compare_op, bool write_en)
    {
        u8 vdata[3u * 32u]{};
        FillFullscreenShaderTri(vdata, z_ndc, r, g, b, 1.0f);
        svb.Upload(env.dev, vdata, sizeof(vdata));

        gfx::internal::RasterState st{};
        st.rt_image = rt.img;
        st.vertex_buffer = svb.buf;
        st.vb_per_binding[0] = svb.buf;
        st.bound_pipeline = pipe;
        st.topology = 3u;
        st.depth_test = true;
        st.depth_compare = compare_op;
        st.depth_write = write_en;
        EXPECT_TRUE(gfx::internal::ShaderRasterizeDraw(st, 0u, 3u));
    };

    // NDC z = 0.0 -> EncodeNdcDepthU16(0.0) == 32767.
    constexpr u16 kNdcMid = 32767u;
    for (u32 i = 0; i < 8u; ++i)
    {
        const CompareTruth& t = truth[i];
        rt.FillArgb(env.dev, kBg);
        gfx::internal::DepthSurfaceClearForTarget(rt.img, 0u, kNdcMid);
        draw_shader_z(-0.5f, 1.0f, 0.0f, 0.0f, t.op, /*write_en=*/false);
        EXPECT_EQ(rt.ReadPixelArgb(env.dev, 2u, 2u) == 0xFFFF0000u, t.pass_less);
        {
            auto lease = gfx::internal::DepthSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
            EXPECT_EQ(lease.Get()->data[2u * 8u + 2u], kNdcMid);
        }

        rt.FillArgb(env.dev, kBg);
        gfx::internal::DepthSurfaceClearForTarget(rt.img, 0u, kNdcMid);
        draw_shader_z(0.5f, 0.0f, 1.0f, 0.0f, t.op, /*write_en=*/true);
        EXPECT_EQ(rt.ReadPixelArgb(env.dev, 2u, 2u) == 0xFF00FF00u, t.pass_greater);
        {
            auto lease = gfx::internal::DepthSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
            if (t.pass_greater)
                EXPECT_TRUE(lease.Get()->data[2u * 8u + 2u] > kNdcMid);
            else
                EXPECT_EQ(lease.Get()->data[2u * 8u + 2u], kNdcMid);
        }
    }

    svb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe);
    gfx::VkDestroyPipelineLayout(env.dev, pl);
    gfx::VkDestroyShaderModule(env.dev, fs_mod);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    vb.Destroy(env.dev);
    rt.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ===========================================================================
// 2. Stencil Test, All 8 VkStencilOp Modes, Masks, Reference & Depth+Stencil
// ===========================================================================
void TestStencilOpsMaskingAndDepthInteraction()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);

    // 2A. Direct unit checks on all 8 VkStencilOp transitions + write mask + compare mask.
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x5Au, vkd::VkStencilOp::Keep, 0xCCu), static_cast<u8>(0x5Au));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x5Au, vkd::VkStencilOp::Zero, 0xCCu), static_cast<u8>(0x00u));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x5Au, vkd::VkStencilOp::Replace, 0xCCu), static_cast<u8>(0xCCu));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0xFEu, vkd::VkStencilOp::IncrementAndClamp, 0u), static_cast<u8>(0xFFu));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0xFFu, vkd::VkStencilOp::IncrementAndClamp, 0u), static_cast<u8>(0xFFu));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x01u, vkd::VkStencilOp::DecrementAndClamp, 0u), static_cast<u8>(0x00u));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x00u, vkd::VkStencilOp::DecrementAndClamp, 0u), static_cast<u8>(0x00u));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x5Au, vkd::VkStencilOp::Invert, 0u), static_cast<u8>(0xA5u));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0xFFu, vkd::VkStencilOp::IncrementAndWrap, 0u), static_cast<u8>(0x00u));
    EXPECT_EQ(vkd::ApplyStencilOpValue(0x00u, vkd::VkStencilOp::DecrementAndWrap, 0u), static_cast<u8>(0xFFu));

    // Write mask preserves high nibble while replacing low nibble.
    EXPECT_EQ(vkd::UpdateStencilByte(0xA5u, vkd::VkStencilOp::Replace, 0x3Cu, 0x0Fu), static_cast<u8>(0xACu));

    // Compare mask ignores unmasked high bits.
    vkd::StencilOpState cm{};
    cm.compare_op = vkd::VkCompareOp::Equal;
    cm.compare_mask = 0x0Fu;
    cm.reference = 0xF5u;
    EXPECT_TRUE(vkd::EvaluateStencilCompare(0x25u, cm));
    EXPECT_FALSE(vkd::EvaluateStencilCompare(0x26u, cm));

    // 2B. VkDepthTargetPool: inline & external D24S8 + separate u8* stencil plane.
    auto pool = std::make_unique<vkd::VkDepthTargetPool>();
    pool->Reset();
    constexpr u64 kFbInline = 0xD1001ULL;
    constexpr u64 kFbD24S8 = 0xD1002ULL;
    constexpr u64 kFbSepStencil = 0xD1003ULL;

    EXPECT_TRUE(pool->BindTargetDepth(kFbInline, 16u, 16u, vkd::DepthFormat::D24S8));
    std::vector<u32> ext_d24s8_buf(16u * 16u, 0u);
    const auto ext_d24s8 = vkd::ExternalDepthBuffer::FromD24S8(ext_d24s8_buf.data(), ext_d24s8_buf.size(), 16u);
    EXPECT_TRUE(pool->BindTargetDepth(kFbD24S8, 16u, 16u, vkd::DepthFormat::D24S8, &ext_d24s8));

    std::vector<u16> ext_d16_buf(16u * 16u, 0u);
    std::vector<u8> ext_s8_buf(16u * 16u, 0xEEu);
    const auto ext_sep = vkd::ExternalDepthBuffer::FromU16(ext_d16_buf.data(), ext_d16_buf.size(), 16u)
                             .WithStencil(ext_s8_buf.data(), ext_s8_buf.size(), 16u);
    EXPECT_TRUE(pool->BindTargetDepth(kFbSepStencil, 16u, 16u, vkd::DepthFormat::D16Unorm, &ext_sep));

    for (u64 fb : {kFbInline, kFbD24S8, kFbSepStencil})
    {
        EXPECT_TRUE(pool->ClearDepthStencil(fb, 1000u, 0xA0u));
        u32 z = 0u;
        u8 s = 0u;
        EXPECT_TRUE(pool->ReadDepth(fb, 3u, 4u, &z));
        EXPECT_TRUE(pool->ReadStencil(fb, 3u, 4u, &s));
        EXPECT_EQ(z, 1000u);
        EXPECT_EQ(s, static_cast<u8>(0xA0u));

        // ClearDepth must preserve the stencil byte!
        EXPECT_TRUE(pool->ClearDepth(fb, 500u));
        EXPECT_TRUE(pool->ReadDepth(fb, 3u, 4u, &z));
        EXPECT_TRUE(pool->ReadStencil(fb, 3u, 4u, &s));
        EXPECT_EQ(z, 500u);
        EXPECT_EQ(s, static_cast<u8>(0xA0u));

        // Stencil fail -> fail_op (IncrementAndWrap under write_mask 0x0F -> 0xA1), depth untouched!
        vkd::StencilOpState st{};
        st.compare_op = vkd::VkCompareOp::Equal;
        st.compare_mask = 0xFFu;
        st.write_mask = 0x0Fu;
        st.reference = 0x55u;
        st.fail_op = vkd::VkStencilOp::IncrementAndWrap;
        st.depth_fail_op = vkd::VkStencilOp::Invert;
        st.pass_op = vkd::VkStencilOp::Replace;
        EXPECT_FALSE(pool->TestAndWriteDepthStencil(fb, 3u, 4u, 100u, true, 1u, true, true, st));
        EXPECT_TRUE(pool->ReadDepth(fb, 3u, 4u, &z));
        EXPECT_TRUE(pool->ReadStencil(fb, 3u, 4u, &s));
        EXPECT_EQ(z, 500u);
        EXPECT_EQ(s, static_cast<u8>(0xA1u));

        // Stencil pass + depth fail (600 < 500 is false) -> depth_fail_op (Invert under 0x0F -> 0xAE), depth untouched!
        st.compare_mask = 0xF0u;
        st.reference = 0xA0u;
        EXPECT_FALSE(pool->TestAndWriteDepthStencil(fb, 3u, 4u, 600u, true, 1u, true, true, st));
        EXPECT_TRUE(pool->ReadDepth(fb, 3u, 4u, &z));
        EXPECT_TRUE(pool->ReadStencil(fb, 3u, 4u, &s));
        EXPECT_EQ(z, 500u);
        EXPECT_EQ(s, static_cast<u8>(0xAEu));

        // Stencil pass + depth pass (200 < 500 is true) -> pass_op (Replace with 0xA3 under 0xFF -> 0xA3), depth = 200!
        st.write_mask = 0xFFu;
        st.reference = 0xA3u;
        EXPECT_TRUE(pool->TestAndWriteDepthStencil(fb, 3u, 4u, 200u, true, 1u, true, true, st));
        EXPECT_TRUE(pool->ReadDepth(fb, 3u, 4u, &z));
        EXPECT_TRUE(pool->ReadStencil(fb, 3u, 4u, &s));
        EXPECT_EQ(z, 200u);
        EXPECT_EQ(s, static_cast<u8>(0xA3u));
    }

    // 2C. Per-target Vulkan rasterizer stencil masking + wrap + front/back + OpKill discard.
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt;
    rt.Create(env.dev, 8u, 8u, gfx::internal::kVkFormatR8G8B8A8Unorm);

    // Exercise graphics_vk_depth.cpp DepthStencilTestAndWriteForTarget directly.
    {
        auto d_lease = gfx::internal::DepthSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
        auto s_lease = gfx::internal::StencilSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
        EXPECT_TRUE(static_cast<bool>(d_lease) && static_cast<bool>(s_lease));
    }
    gfx::internal::DepthStencilClearForTarget(rt.img, 0u, 1000u, 0xFFu);
    {
        vkd::StencilOpState wrap_st{};
        wrap_st.compare_op = vkd::VkCompareOp::Always;
        wrap_st.pass_op = vkd::VkStencilOp::IncrementAndWrap;
        EXPECT_TRUE(gfx::internal::DepthStencilTestAndWriteForTarget(rt.img, 0u, 8u, 8u, 1u, 1u, 500u, true, 1u, true,
                                                                     true, wrap_st));
        auto s_lease = gfx::internal::StencilSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
        EXPECT_EQ(s_lease.Get()->data[1u * 8u + 1u], static_cast<u8>(0x00u)); // 0xFF wrapped to 0x00

        wrap_st.pass_op = vkd::VkStencilOp::DecrementAndWrap;
        EXPECT_TRUE(gfx::internal::DepthStencilTestAndWriteForTarget(rt.img, 0u, 8u, 8u, 1u, 1u, 400u, true, 1u, true,
                                                                     true, wrap_st));
        EXPECT_EQ(s_lease.Get()->data[1u * 8u + 1u], static_cast<u8>(0xFFu)); // 0x00 wrapped to 0xFF
    }

    // Two-pass stencil mask test in graphics_vk_raster.cpp:
    // Pass 1 paints a small triangle [0..4, 0..4] writing stencil = 0x55 (Replace).
    // Pass 2 paints fullscreen green ONLY where stencil == 0x55 (Equal, compare_mask 0xFF).
    HostBuffer vb;
    vb.Create(env.dev, 6u * 12u);
    u8 vdata[6u * 12u]{};
    // Tri 0: CCW small corner triangle (front face when front_face == 0 CCW)
    WriteV1Vertex(vdata + 0, 0, 0, 0, 0xFF112233u);
    WriteV1Vertex(vdata + 12, 4, 0, 0, 0xFF112233u);
    WriteV1Vertex(vdata + 24, 0, 4, 0, 0xFF112233u);
    // Tri 1: CCW fullscreen triangle
    WriteV1Vertex(vdata + 36, 0, 0, 0, 0xFF00FF00u);
    WriteV1Vertex(vdata + 48, 16, 0, 0, 0xFF00FF00u);
    WriteV1Vertex(vdata + 60, 0, 16, 0, 0xFF00FF00u);
    vb.Upload(env.dev, vdata, sizeof(vdata));

    rt.FillArgb(env.dev, 0xFF000000u);
    gfx::internal::StencilSurfaceClearForTarget(rt.img, 0u, 0x00u);

    gfx::internal::RasterState st1{};
    st1.rt_image = rt.img;
    st1.vertex_buffer = vb.buf;
    st1.topology = 3u;
    st1.vertex_format = 1u;
    st1.stencil_test = true;
    st1.stencil_front.compare_op = vkd::VkCompareOp::Always;
    st1.stencil_front.pass_op = vkd::VkStencilOp::Replace;
    st1.stencil_front.reference = 0x55u;
    st1.stencil_front.write_mask = 0xFFu;
    st1.color_blend.color_write_mask = 0x00u; // stencil-only write pass!
    gfx::internal::RasterizeDuetDraw(st1, 0u, 3u);

    // Color must still be black everywhere because color_write_mask == 0!
    EXPECT_EQ(rt.ReadPixelArgb(env.dev, 1u, 1u), 0xFF000000u);

    // Pass 2: draw fullscreen green where stencil == 0x55.
    gfx::internal::RasterState st2{};
    st2.rt_image = rt.img;
    st2.vertex_buffer = vb.buf;
    st2.topology = 3u;
    st2.vertex_format = 1u;
    st2.stencil_test = true;
    st2.stencil_front.compare_op = vkd::VkCompareOp::Equal;
    st2.stencil_front.compare_mask = 0xFFu;
    st2.stencil_front.reference = 0x55u;
    st2.stencil_front.pass_op = vkd::VkStencilOp::Keep;
    gfx::internal::RasterizeDuetDraw(st2, 3u, 3u);

    EXPECT_EQ(rt.ReadPixelArgb(env.dev, 1u, 1u), 0xFF00FF00u); // inside stencil mask -> green
    EXPECT_EQ(rt.ReadPixelArgb(env.dev, 6u, 6u), 0xFF000000u); // outside stencil mask -> untouched black

    // Shader rasterizer stencil test (both single-pixel AND quad-derivative path) + OpKill preservation.
    const auto vs_spv = BuildPassVS();
    const auto fs_quad_spv = BuildPassFS(/*use_deriv=*/true, /*always_kill=*/false);
    const auto fs_kill_spv = BuildPassFS(/*use_deriv=*/false, /*always_kill=*/true);
    gfx::VkShaderModule vs_mod = 0, fs_quad = 0, fs_kill = 0;
    gfx::VkPipelineLayout pl = 0;
    gfx::VkPipeline pipe_quad = 0, pipe_kill = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_spv.Data(), vs_spv.ByteSize(), &vs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_quad_spv.Data(), fs_quad_spv.ByteSize(), &fs_quad) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_kill_spv.Data(), fs_kill_spv.ByteSize(), &fs_kill) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_quad, &pipe_quad) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_kill, &pipe_kill) == gfx::VkResult::Success);
    const gfx::VkVertexBindingDuet vbind{0u, 32u};
    const gfx::VkVertexAttributeDuet vattrs[2] = {{0u, 0u, 0u, 16u}, {1u, 0u, 16u, 16u}};
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_quad, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_kill, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    HostBuffer svb;
    svb.Create(env.dev, 3u * 32u);
    u8 svdata[3u * 32u]{};
    FillFullscreenShaderTri(svdata, 0.0f, 0.0f, 0.0f, 1.0f, 1.0f);
    svb.Upload(env.dev, svdata, sizeof(svdata));

    // Quad-derivative FS paints blue ONLY inside the 0x55 stencil mask and increments it to 0x56.
    gfx::internal::RasterState sq{};
    sq.rt_image = rt.img;
    sq.vertex_buffer = svb.buf;
    sq.vb_per_binding[0] = svb.buf;
    sq.bound_pipeline = pipe_quad;
    sq.topology = 3u;
    sq.stencil_test = true;
    sq.stencil_front.compare_op = vkd::VkCompareOp::Equal;
    sq.stencil_front.reference = 0x55u;
    sq.stencil_front.pass_op = vkd::VkStencilOp::IncrementAndClamp;
    EXPECT_TRUE(gfx::internal::ShaderRasterizeDraw(sq, 0u, 3u));
    EXPECT_EQ(rt.ReadPixelArgb(env.dev, 1u, 1u), 0xFF0000FFu);
    EXPECT_EQ(rt.ReadPixelArgb(env.dev, 6u, 6u), 0xFF000000u);
    {
        auto s_lease = gfx::internal::StencilSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
        EXPECT_EQ(s_lease.Get()->data[1u * 8u + 1u], static_cast<u8>(0x56u));
        EXPECT_EQ(s_lease.Get()->data[6u * 8u + 6u], static_cast<u8>(0x00u));
    }

    // OpKill FS must NOT apply stencil pass_op (0x56 must remain 0x56, NOT become 0x00).
    gfx::internal::RasterState sk = sq;
    sk.bound_pipeline = pipe_kill;
    sk.stencil_front.compare_op = vkd::VkCompareOp::Always;
    sk.stencil_front.pass_op = vkd::VkStencilOp::Zero;
    EXPECT_TRUE(gfx::internal::ShaderRasterizeDraw(sk, 0u, 3u));
    {
        auto s_lease = gfx::internal::StencilSurfaceAcquireForTarget(rt.img, 0u, 8u, 8u);
        EXPECT_EQ(s_lease.Get()->data[1u * 8u + 1u], static_cast<u8>(0x56u));
    }

    svb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe_kill);
    gfx::VkDestroyPipeline(env.dev, pipe_quad);
    gfx::VkDestroyPipelineLayout(env.dev, pl);
    gfx::VkDestroyShaderModule(env.dev, fs_kill);
    gfx::VkDestroyShaderModule(env.dev, fs_quad);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    vb.Destroy(env.dev);
    rt.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ===========================================================================
// 3. Configurable Color-Blend Pipeline Ops & Blend Factors (Integer + Sf32)
// ===========================================================================
void TestColorBlendOpsAndFactors()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);

    // 3A. Integer BlendArgbPixel across all 5 ops and all required blend factors.
    // src = (R=200, G=100, B=50, A=128), dst = (R=100, G=200, B=150, A=64)
    constexpr u32 kSrc = 0x80C86432u;
    constexpr u32 kDst = 0x4064C896u;

    // Add: SrcAlpha + OneMinusSrcAlpha (alpha = 128/255 ~ 0.502)
    {
        vkd::ColorBlendState b{};
        b.enable = true;
        b.color_blend_op = vkd::VkBlendOp::Add;
        b.src_color_factor = vkd::VkBlendFactor::SrcAlpha;
        b.dst_color_factor = vkd::VkBlendFactor::OneMinusSrcAlpha;
        b.alpha_blend_op = vkd::VkBlendOp::Add;
        b.src_alpha_factor = vkd::VkBlendFactor::One;
        b.dst_alpha_factor = vkd::VkBlendFactor::Zero;
        const u32 out = vkd::BlendArgbPixel(kSrc, kDst, b);
        EXPECT_TRUE(AbsDiffU32((out >> 16u) & 0xFFu, 150u) <= 1u);
        EXPECT_TRUE(AbsDiffU32((out >> 8u) & 0xFFu, 150u) <= 1u);
        EXPECT_TRUE(AbsDiffU32(out & 0xFFu, 100u) <= 1u);
        EXPECT_EQ((out >> 24u) & 0xFFu, 128u);
    }

    // Add: DstAlpha + OneMinusDstAlpha (dst alpha = 64/255 ~ 0.251)
    {
        vkd::ColorBlendState b{};
        b.enable = true;
        b.color_blend_op = vkd::VkBlendOp::Add;
        b.src_color_factor = vkd::VkBlendFactor::DstAlpha;
        b.dst_color_factor = vkd::VkBlendFactor::OneMinusDstAlpha;
        b.src_alpha_factor = vkd::VkBlendFactor::DstAlpha;
        b.dst_alpha_factor = vkd::VkBlendFactor::OneMinusDstAlpha;
        const u32 out = vkd::BlendArgbPixel(kSrc, kDst, b);
        // R: (200*64 + 100*191)/255 = 125
        EXPECT_TRUE(AbsDiffU32((out >> 16u) & 0xFFu, 125u) <= 1u);
        // G: (100*64 + 200*191)/255 = 175
        EXPECT_TRUE(AbsDiffU32((out >> 8u) & 0xFFu, 175u) <= 1u);
    }

    // Add: SrcColor + OneMinusSrcColor
    {
        vkd::ColorBlendState b{};
        b.enable = true;
        b.color_blend_op = vkd::VkBlendOp::Add;
        b.src_color_factor = vkd::VkBlendFactor::SrcColor;
        b.dst_color_factor = vkd::VkBlendFactor::OneMinusSrcColor;
        const u32 out = vkd::BlendArgbPixel(kSrc, kDst, b);
        // R: (200*200 + 100*55)/255 = 178
        EXPECT_TRUE(AbsDiffU32((out >> 16u) & 0xFFu, 178u) <= 1u);
    }

    // Subtract: One * src - One * dst (clamped at 0 for UNORM8)
    {
        vkd::ColorBlendState b{};
        b.enable = true;
        b.color_blend_op = vkd::VkBlendOp::Subtract;
        b.src_color_factor = vkd::VkBlendFactor::One;
        b.dst_color_factor = vkd::VkBlendFactor::One;
        b.alpha_blend_op = vkd::VkBlendOp::Subtract;
        b.src_alpha_factor = vkd::VkBlendFactor::One;
        b.dst_alpha_factor = vkd::VkBlendFactor::One;
        const u32 out = vkd::BlendArgbPixel(kSrc, kDst, b);
        EXPECT_EQ((out >> 16u) & 0xFFu, 100u); // 200 - 100
        EXPECT_EQ((out >> 8u) & 0xFFu, 0u);    // 100 - 200 -> 0
        EXPECT_EQ(out & 0xFFu, 0u);            // 50 - 150 -> 0
        EXPECT_EQ((out >> 24u) & 0xFFu, 64u);  // 128 - 64
    }

    // ReverseSubtract: One * dst - One * src
    {
        vkd::ColorBlendState b{};
        b.enable = true;
        b.color_blend_op = vkd::VkBlendOp::ReverseSubtract;
        b.src_color_factor = vkd::VkBlendFactor::One;
        b.dst_color_factor = vkd::VkBlendFactor::One;
        b.alpha_blend_op = vkd::VkBlendOp::ReverseSubtract;
        b.src_alpha_factor = vkd::VkBlendFactor::One;
        b.dst_alpha_factor = vkd::VkBlendFactor::One;
        const u32 out = vkd::BlendArgbPixel(kSrc, kDst, b);
        EXPECT_EQ((out >> 16u) & 0xFFu, 0u);  // 100 - 200 -> 0
        EXPECT_EQ((out >> 8u) & 0xFFu, 100u); // 200 - 100
        EXPECT_EQ(out & 0xFFu, 100u);         // 150 - 50
        EXPECT_EQ((out >> 24u) & 0xFFu, 0u);  // 64 - 128 -> 0
    }

    // Min & Max (per Vulkan spec, compare src vs dst directly independent of factors)
    {
        vkd::ColorBlendState bmin{};
        bmin.enable = true;
        bmin.color_blend_op = vkd::VkBlendOp::Min;
        bmin.alpha_blend_op = vkd::VkBlendOp::Min;
        bmin.src_color_factor = vkd::VkBlendFactor::Zero;
        bmin.dst_color_factor = vkd::VkBlendFactor::Zero;
        const u32 omin = vkd::BlendArgbPixel(kSrc, kDst, bmin);
        EXPECT_EQ(omin, 0x40646432u);

        vkd::ColorBlendState bmax = bmin;
        bmax.color_blend_op = vkd::VkBlendOp::Max;
        bmax.alpha_blend_op = vkd::VkBlendOp::Max;
        const u32 omax = vkd::BlendArgbPixel(kSrc, kDst, bmax);
        EXPECT_EQ(omax, 0x80C8C896u);
    }

    // 3B. Live Vulkan rasterizer & shader-rasterizer blending on RGBA8 and HDR R16G16B16A16_SFLOAT.
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt_hdr;
    rt_hdr.Create(env.dev, 4u, 4u, gfx::internal::kVkFormatR16G16B16A16Sfloat);

    const auto vs_spv = BuildPassVS();
    const auto fs_spv = BuildPassFS(false, false);
    gfx::VkShaderModule vs_mod = 0, fs_mod = 0;
    gfx::VkPipelineLayout pl = 0;
    gfx::VkPipeline pipe = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_spv.Data(), vs_spv.ByteSize(), &vs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_spv.Data(), fs_spv.ByteSize(), &fs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_mod, &pipe) == gfx::VkResult::Success);
    const gfx::VkVertexBindingDuet vbind{0u, 32u};
    const gfx::VkVertexAttributeDuet vattrs[2] = {{0u, 0u, 0u, 16u}, {1u, 0u, 16u, 16u}};
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    HostBuffer svb;
    svb.Create(env.dev, 3u * 32u);
    u8 svdata[3u * 32u]{};
    FillFullscreenShaderTri(svdata, 0.0f, 1.5f, 0.25f, 2.0f, 0.5f);
    svb.Upload(env.dev, svdata, sizeof(svdata));

    // Additive HDR blend on R16G16B16A16_SFLOAT: dst (2.0, 1.0, 0.5, 1.0) + src (1.5, 0.25, 2.0, 0.5)
    // = (3.5, 1.25, 2.5, 1.5) -> HDR values > 1.0 preserved!
    rt_hdr.FillSf32(env.dev, 2.0f, 1.0f, 0.5f, 1.0f);
    gfx::internal::RasterState sh{};
    sh.rt_image = rt_hdr.img;
    sh.vertex_buffer = svb.buf;
    sh.vb_per_binding[0] = svb.buf;
    sh.bound_pipeline = pipe;
    sh.topology = 3u;
    sh.blend_enable = true;
    sh.color_blend.enable = true;
    sh.color_blend.color_blend_op = vkd::VkBlendOp::Add;
    sh.color_blend.src_color_factor = vkd::VkBlendFactor::One;
    sh.color_blend.dst_color_factor = vkd::VkBlendFactor::One;
    sh.color_blend.alpha_blend_op = vkd::VkBlendOp::Add;
    sh.color_blend.src_alpha_factor = vkd::VkBlendFactor::One;
    sh.color_blend.dst_alpha_factor = vkd::VkBlendFactor::One;
    EXPECT_TRUE(gfx::internal::ShaderRasterizeDraw(sh, 0u, 3u));

    float hdr_px[4]{};
    rt_hdr.ReadPixelSf32(env.dev, 1u, 1u, hdr_px);
    EXPECT_TRUE(Near(hdr_px[0], 3.5f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[1], 1.25f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[2], 2.5f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[3], 1.5f, 0.01f));

    // Subtract on HDR target preserves signed negative values (0.25 - 1.0 = -0.75)!
    rt_hdr.FillSf32(env.dev, 2.0f, 1.0f, 0.5f, 1.0f);
    sh.color_blend.color_blend_op = vkd::VkBlendOp::Subtract;
    sh.color_blend.alpha_blend_op = vkd::VkBlendOp::ReverseSubtract;
    EXPECT_TRUE(gfx::internal::ShaderRasterizeDraw(sh, 0u, 3u));
    rt_hdr.ReadPixelSf32(env.dev, 1u, 1u, hdr_px);
    EXPECT_TRUE(Near(hdr_px[0], -0.5f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[1], -0.75f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[2], 1.5f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[3], 0.5f, 0.01f)); // dst(1.0) - src(0.5)

    // Min & Max on HDR target
    rt_hdr.FillSf32(env.dev, 2.0f, 1.0f, 0.5f, 1.0f);
    sh.color_blend.color_blend_op = vkd::VkBlendOp::Min;
    sh.color_blend.alpha_blend_op = vkd::VkBlendOp::Max;
    EXPECT_TRUE(gfx::internal::ShaderRasterizeDraw(sh, 0u, 3u));
    rt_hdr.ReadPixelSf32(env.dev, 1u, 1u, hdr_px);
    EXPECT_TRUE(Near(hdr_px[0], 1.5f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[1], 0.25f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[2], 0.5f, 0.01f));
    EXPECT_TRUE(Near(hdr_px[3], 1.0f, 0.01f));

    // Fixed-function RasterizeDuetDraw with ReverseSubtract on RGBA8_UNORM.
    OffscreenTarget rt_rgba;
    rt_rgba.Create(env.dev, 4u, 4u, gfx::internal::kVkFormatR8G8B8A8Unorm);
    rt_rgba.FillArgb(env.dev, 0xFF64C896u); // R=100, G=200, B=150, A=255
    HostBuffer fvb;
    fvb.Create(env.dev, 3u * 12u);
    u8 fvdata[3u * 12u]{};
    WriteV1Vertex(fvdata + 0, 0, 0, 0, 0xFF323232u); // (50, 50, 50)
    WriteV1Vertex(fvdata + 12, 8, 0, 0, 0xFF323232u);
    WriteV1Vertex(fvdata + 24, 0, 8, 0, 0xFF323232u);
    fvb.Upload(env.dev, fvdata, sizeof(fvdata));

    gfx::internal::RasterState fr{};
    fr.rt_image = rt_rgba.img;
    fr.vertex_buffer = fvb.buf;
    fr.topology = 3u;
    fr.vertex_format = 1u;
    fr.blend_enable = true;
    fr.color_blend.enable = true;
    fr.color_blend.color_blend_op = vkd::VkBlendOp::ReverseSubtract;
    fr.color_blend.src_color_factor = vkd::VkBlendFactor::One;
    fr.color_blend.dst_color_factor = vkd::VkBlendFactor::One;
    fr.color_blend.alpha_blend_op = vkd::VkBlendOp::Max;
    gfx::internal::RasterizeDuetDraw(fr, 0u, 3u);
    EXPECT_EQ(rt_rgba.ReadPixelArgb(env.dev, 1u, 1u), 0xFF329664u); // (50, 150, 100)

    fvb.Destroy(env.dev);
    rt_rgba.Destroy(env.dev);
    svb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe);
    gfx::VkDestroyPipelineLayout(env.dev, pl);
    gfx::VkDestroyShaderModule(env.dev, fs_mod);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    rt_hdr.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ===========================================================================
// 4. Freestanding IEEE-754 Half-Float R16G16B16A16_SFLOAT & Multi-Format RT
// ===========================================================================
void TestHalfFloatAndMultiFormatRT()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);

    // 4A. Exhaustive round-trip over ALL 63,488 non-NaN IEEE-754 binary16 bit patterns!
    for (u32 h = 0u; h <= 0xFFFFu; ++h)
    {
        const u32 exp = (h >> 10u) & 0x1Fu;
        const u32 frac = h & 0x03FFu;
        const u32 f32 = vkd::Float16ToFloat32Bits(static_cast<u16>(h));
        if (exp == 0x1Fu && frac != 0u)
        {
            // NaN stays NaN in both directions.
            EXPECT_TRUE((f32 & 0x7F800000u) == 0x7F800000u && (f32 & 0x007FFFFFu) != 0u);
            const u16 h2 = vkd::Float32BitsToFloat16(f32);
            EXPECT_TRUE(((h2 >> 10u) & 0x1Fu) == 0x1Fu && (h2 & 0x03FFu) != 0u);
        }
        else
        {
            const u16 h2 = vkd::Float32BitsToFloat16(f32);
            EXPECT_EQ(h2, static_cast<u16>(h));
        }
    }

    // Known IEEE-754 binary16 reference values + rounding/overflow/underflow edge cases.
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(0.0f)), static_cast<u16>(0x0000u));
    EXPECT_EQ(vkd::Float32BitsToFloat16(0x80000000u), static_cast<u16>(0x8000u)); // -0.0
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(1.0f)), static_cast<u16>(0x3C00u));
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(-1.0f)), static_cast<u16>(0xBC00u));
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(0.5f)), static_cast<u16>(0x3800u));
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(-2.5f)), static_cast<u16>(0xC100u));
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(65504.0f)), static_cast<u16>(0x7BFFu));
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(65536.0f)), static_cast<u16>(0x7C00u));  // overflow -> +Inf
    EXPECT_EQ(vkd::Float32BitsToFloat16(FloatBits(-65536.0f)), static_cast<u16>(0xFC00u)); // overflow -> -Inf
    EXPECT_EQ(vkd::Float32BitsToFloat16(0x33000000u), static_cast<u16>(0x0000u));          // 2^-25 tie-to-even -> 0
    EXPECT_EQ(vkd::Float32BitsToFloat16(0x33000001u), static_cast<u16>(0x0001u));          // > 2^-25 -> min subnormal
    EXPECT_EQ(vkd::Float16ToFloat32Bits(0x3C00u), FloatBits(1.0f));
    EXPECT_EQ(vkd::Float16ToFloat32Bits(0x7BFFu), FloatBits(65504.0f));
    EXPECT_EQ(vkd::Float16ToFloat32Bits(0x0400u), 0x38800000u); // 2^-14 min normal
    EXPECT_EQ(vkd::Float16ToFloat32Bits(0x0001u), 0x33800000u); // 2^-24 min subnormal

    // Exhaustive UNORM8 [0..255] -> RGBA16F -> UNORM8 round-trip must be exact!
    for (u32 v = 0u; v < 256u; ++v)
    {
        const u16 h = vkd::U8UnormToFloat16(static_cast<u8>(v));
        const u8 back = vkd::Float16ToU8Unorm(h);
        EXPECT_EQ(static_cast<u32>(back), v);
    }

    // 4B. Surface conversion across BGRA8, RGBA8, RGBA8_SRGB, RGB565, RGBA16F.
    EXPECT_EQ(vkd::BytesPerPixel(vkd::PixelFormat::RGBA8_SRGB), 4u);
    EXPECT_EQ(vkd::BytesPerPixel(vkd::PixelFormat::RGBA16F), 8u);
    EXPECT_EQ(gfx::internal::BytesPerTexelForFormat(gfx::internal::kVkFormatR16G16B16A16Sfloat), 8u);

    constexpr u32 kW = 4u;
    constexpr u32 kH = 2u;
    std::vector<u8> bgra(kW * kH * 4u, 0u);
    std::vector<u8> f16(kW * kH * 8u, 0u);
    std::vector<u8> rgba_back(kW * kH * 4u, 0u);
    for (u32 i = 0; i < kW * kH; ++i)
    {
        const u32 argb = 0xFF000000u | ((i * 31u) << 16u) | ((255u - i * 29u) << 8u) | (i * 19u + 10u);
        EXPECT_TRUE(vkd::PackArgbPixel(vkd::PixelFormat::BGRA8, argb, bgra.data() + i * 4u));
    }
    EXPECT_TRUE(vkd::ConvertImageSurfaceChecked(vkd::PixelFormat::BGRA8, bgra.data(), bgra.size(),
                                                vkd::PixelFormat::RGBA16F, f16.data(), f16.size(), kW, kH, kW * 4u,
                                                kW * 8u));
    EXPECT_TRUE(vkd::ConvertImageSurfaceChecked(vkd::PixelFormat::RGBA16F, f16.data(), f16.size(),
                                                vkd::PixelFormat::RGBA8, rgba_back.data(), rgba_back.size(), kW, kH,
                                                kW * 8u, kW * 4u));
    for (u32 i = 0; i < kW * kH; ++i)
    {
        const u32 orig = vkd::UnpackPixelToArgb(vkd::PixelFormat::BGRA8, bgra.data() + i * 4u);
        const u32 got = vkd::UnpackPixelToArgb(vkd::PixelFormat::RGBA8, rgba_back.data() + i * 4u);
        EXPECT_EQ(got, orig);
    }

    // 4C. Live Vulkan multi-format RT round-trip across BGRA8, RGBA8, RGBA8_SRGB, RGB565, RGBA16F.
    VkTestEnv env;
    env.Init();

    const u32 formats[5] = {
        gfx::internal::kVkFormatB8G8R8A8Unorm,      gfx::internal::kVkFormatR8G8B8A8Unorm,
        gfx::internal::kVkFormatR8G8B8A8Srgb,       gfx::internal::kVkFormatR5G6B5UnormPack16,
        gfx::internal::kVkFormatR16G16B16A16Sfloat,
    };

    for (u32 fmt : formats)
    {
        OffscreenTarget rt;
        rt.Create(env.dev, 4u, 4u, fmt);
        rt.FillSf32(env.dev, 0.5f, 0.25f, 1.0f, 1.0f);
        float px[4]{};
        rt.ReadPixelSf32(env.dev, 2u, 2u, px);
        EXPECT_TRUE(Near(px[0], 0.5f, 0.03f));
        EXPECT_TRUE(Near(px[1], 0.25f, 0.03f));
        EXPECT_TRUE(Near(px[2], 1.0f, 0.02f));
        EXPECT_TRUE(Near(px[3], 1.0f, 0.02f));

        // Sample back via SampleImageSf32 (verifies full texture sampler support for every format!).
        u32 sampled[4]{};
        EXPECT_TRUE(gfx::internal::SampleImageSf32(rt.view, FloatBits(0.5f), FloatBits(0.5f), sampled,
                                                   gfx::internal::SamplerAddressMode::ClampToEdge,
                                                   gfx::internal::SamplerAddressMode::ClampToEdge, 0u));
        EXPECT_TRUE(Near(BitsToFloat(sampled[0]), 0.5f, 0.03f));
        EXPECT_TRUE(Near(BitsToFloat(sampled[1]), 0.25f, 0.03f));
        EXPECT_TRUE(Near(BitsToFloat(sampled[2]), 1.0f, 0.02f));
        rt.Destroy(env.dev);
    }

    // HDR precision check on R16G16B16A16_SFLOAT (values > 1.0 and < 0.0 preserved through SampleImageSf32!).
    OffscreenTarget hdr_tex;
    hdr_tex.Create(env.dev, 2u, 2u, gfx::internal::kVkFormatR16G16B16A16Sfloat);
    hdr_tex.FillSf32(env.dev, 12.5f, -3.25f, 0.125f, 4.0f);
    u32 h_samp[4]{};
    EXPECT_TRUE(gfx::internal::SampleImageSf32(hdr_tex.view, FloatBits(0.5f), FloatBits(0.5f), h_samp,
                                               gfx::internal::SamplerAddressMode::ClampToEdge,
                                               gfx::internal::SamplerAddressMode::ClampToEdge, 1u));
    EXPECT_TRUE(Near(BitsToFloat(h_samp[0]), 12.5f, 0.01f));
    EXPECT_TRUE(Near(BitsToFloat(h_samp[1]), -3.25f, 0.01f));
    EXPECT_TRUE(Near(BitsToFloat(h_samp[2]), 0.125f, 0.001f));
    EXPECT_TRUE(Near(BitsToFloat(h_samp[3]), 4.0f, 0.01f));

    hdr_tex.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ===========================================================================
// 5. SPIR-V Compute Workgroup Barriers, Workgroup Arrays & Integer Atomics
// ===========================================================================

// Compute shader 1: Cooperative Workgroup 8-bin Histogram.
//   LocalSize = (8, 2, 1) -> 16 invocations per workgroup.
//   Binding 0 (SSBO): input array of 32 u32 values.
//   Binding 1 (SSBO): global histogram array of 8 u32 bins.
//   Workgroup storage: u32 local_bins[8].
//   Phase 1: lid < 8 zeroes local_bins[lid]; OpControlBarrier.
//   Phase 2: each invocation reads input[gid.x] (where gid = wg.x*16 + lid),
//            computes bin = val & 7, OpAtomicIAdd(&local_bins[bin], 1); OpControlBarrier.
//   Phase 3: lid < 8 atomically merges local_bins[lid] into global_bins[lid].
SpirvBuilder BuildWorkgroupHistogramCompute()
{
    SpirvBuilder b(128);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1, 20u, 21u, 22u, 23u, 24u});
    b.Op(kOpExecutionMode, {4u, kExecModeLocalSize, 8u, 2u, 1u});

    // Decorations
    b.Op(kOpDecorate, {10u, kDecArrayStride, 4u}); // RuntimeArray u32
    b.Op(kOpDecorate, {11u, kDecBlock});           // SSBO struct
    b.Op(kOpMemberDecorate, {11u, 0u, kDecOffset, 0u});
    b.Op(kOpDecorate, {20u, kDecBuiltIn, spirv::builtins::kLocalInvocationIndex});
    b.Op(kOpDecorate, {21u, kDecBuiltIn, spirv::builtins::kWorkgroupId});
    b.Op(kOpDecorate, {23u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {23u, kDecBinding, 0u});
    b.Op(kOpDecorate, {24u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {24u, kDecBinding, 1u});

    // Types
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeBool, {5u});
    b.Op(kOpTypeInt, {6u, 32u, 0u});    // u32
    b.Op(kOpTypeVector, {7u, 6u, 3u});  // uvec3
    b.Op(kOpConstant, {6u, 30u, 0u});   // 0
    b.Op(kOpConstant, {6u, 31u, 1u});   // 1
    b.Op(kOpConstant, {6u, 32u, 2u});   // Scope::Workgroup
    b.Op(kOpConstant, {6u, 33u, 7u});   // mask 7
    b.Op(kOpConstant, {6u, 34u, 8u});   // 8 bins
    b.Op(kOpConstant, {6u, 35u, 16u});  // 16 invocations per wg
    b.Op(kOpConstant, {6u, 36u, 264u}); // AcqRel | WorkgroupMemory

    b.Op(kOpTypeArray, {8u, 6u, 34u});                  // u32[8]
    b.Op(kOpTypePointer, {9u, kScWorkgroup, 8u});       // ptr<Workgroup, u32[8]>
    b.Op(kOpTypeRuntimeArray, {10u, 6u});               // u32[]
    b.Op(kOpTypeStruct, {11u, 10u});                    // struct { u32[] }
    b.Op(kOpTypePointer, {12u, kScStorageBuffer, 11u}); // ptr<SSBO, struct>
    b.Op(kOpTypePointer, {13u, kScStorageBuffer, 6u});  // ptr<SSBO, u32>
    b.Op(kOpTypePointer, {14u, kScWorkgroup, 6u});      // ptr<Workgroup, u32>
    b.Op(kOpTypePointer, {15u, kScInput, 6u});          // ptr<Input, u32>
    b.Op(kOpTypePointer, {16u, kScInput, 7u});          // ptr<Input, uvec3>

    // Variables
    b.Op(kOpVariable, {15u, 20u, kScInput});         // gl_LocalInvocationIndex
    b.Op(kOpVariable, {16u, 21u, kScInput});         // gl_WorkGroupID
    b.Op(kOpVariable, {9u, 22u, kScWorkgroup});      // shared u32 local_bins[8]
    b.Op(kOpVariable, {12u, 23u, kScStorageBuffer}); // input SSBO
    b.Op(kOpVariable, {12u, 24u, kScStorageBuffer}); // output histogram SSBO

    // Function main
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {40u});
    b.Op(kOpLoad, {6u, 41u, 20u});                 // lid
    b.Op(kOpLoad, {7u, 42u, 21u});                 // wg_id
    b.Op(kOpCompositeExtract, {6u, 43u, 42u, 0u}); // wg_x

    // Phase 1: if (lid < 8) local_bins[lid] = 0;
    b.Op(kOpULessThan, {5u, 44u, 41u, 34u});
    b.Op(kOpSelectionMerge, {46u, 0u});
    b.Op(kOpBranchConditional, {44u, 45u, 46u});
    b.Op(kOpLabel, {45u});
    b.Op(kOpAccessChain, {14u, 47u, 22u, 41u});
    b.Op(kOpStore, {47u, 30u});
    b.Op(kOpBranch, {46u});
    b.Op(kOpLabel, {46u});
    b.Op(kOpControlBarrier, {32u, 32u, 36u});

    // Phase 2: idx = wg_x * 16 + lid; val = input[idx]; bin = val & 7; atomicAdd(local_bins[bin], 1);
    b.Op(kOpIMul, {6u, 48u, 43u, 35u});
    b.Op(kOpIAdd, {6u, 49u, 48u, 41u});
    b.Op(kOpAccessChain, {13u, 50u, 23u, 30u, 49u});
    b.Op(kOpLoad, {6u, 51u, 50u});
    b.Op(kOpBitwiseAnd, {6u, 52u, 51u, 33u});
    b.Op(kOpAccessChain, {14u, 53u, 22u, 52u});
    b.Op(kOpAtomicIAdd, {6u, 54u, 53u, 32u, 30u, 31u});
    b.Op(kOpControlBarrier, {32u, 32u, 36u});

    // Phase 3: if (lid < 8) atomicAdd(global_bins[lid], local_bins[lid]);
    b.Op(kOpULessThan, {5u, 55u, 41u, 34u});
    b.Op(kOpSelectionMerge, {57u, 0u});
    b.Op(kOpBranchConditional, {55u, 56u, 57u});
    b.Op(kOpLabel, {56u});
    b.Op(kOpAccessChain, {14u, 58u, 22u, 41u});
    b.Op(kOpLoad, {6u, 59u, 58u});
    b.Op(kOpAccessChain, {13u, 60u, 24u, 30u, 41u});
    b.Op(kOpAtomicIAdd, {6u, 61u, 60u, 32u, 30u, 59u});
    b.Op(kOpBranch, {57u});
    b.Op(kOpLabel, {57u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Compute shader 2: Iterative Tree Reduction with OpControlBarrier inside a loop
// plus all 9 required integer atomics against Workgroup array & SSBO.
//   LocalSize = (16, 1, 1)
//   Binding 0 (SSBO): u32 data[32]:
//     [0..15]  = input values for tree reduction (sum written to [16])
//     [17..25] = targets for AtomicIAdd, AtomicISub, AtomicExchange,
//                AtomicCompareExchange, AtomicUMin, AtomicUMax,
//                AtomicAnd, AtomicOr, AtomicXor
//     [26]     = CAS winner count (must be 1)
//     [27]     = Workgroup array OOB write canary (from adjacent workgroup variable)
SpirvBuilder BuildTreeReductionAndAtomicsCompute()
{
    SpirvBuilder b(160);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1, 20u, 21u, 22u, 23u});
    b.Op(kOpExecutionMode, {4u, kExecModeLocalSize, 16u, 1u, 1u});

    b.Op(kOpDecorate, {10u, kDecArrayStride, 4u});
    b.Op(kOpDecorate, {11u, kDecBlock});
    b.Op(kOpMemberDecorate, {11u, 0u, kDecOffset, 0u});
    b.Op(kOpDecorate, {20u, kDecBuiltIn, spirv::builtins::kLocalInvocationIndex});
    b.Op(kOpDecorate, {23u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {23u, kDecBinding, 0u});

    // Types
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeBool, {5u});
    b.Op(kOpTypeInt, {6u, 32u, 0u});

    // Constants
    b.Op(kOpConstant, {6u, 30u, 0u});
    b.Op(kOpConstant, {6u, 31u, 1u});
    b.Op(kOpConstant, {6u, 32u, 2u}); // Workgroup scope
    b.Op(kOpConstant, {6u, 33u, 8u}); // initial reduction stride
    b.Op(kOpConstant, {6u, 34u, 16u});
    b.Op(kOpConstant, {6u, 35u, 17u});
    b.Op(kOpConstant, {6u, 36u, 18u});
    b.Op(kOpConstant, {6u, 37u, 19u});
    b.Op(kOpConstant, {6u, 38u, 20u});
    b.Op(kOpConstant, {6u, 39u, 21u});
    b.Op(kOpConstant, {6u, 40u, 22u});
    b.Op(kOpConstant, {6u, 41u, 23u});
    b.Op(kOpConstant, {6u, 42u, 24u});
    b.Op(kOpConstant, {6u, 43u, 25u});
    b.Op(kOpConstant, {6u, 44u, 26u});
    b.Op(kOpConstant, {6u, 45u, 27u});
    b.Op(kOpConstant, {6u, 46u, 264u});        // AcqRel | WorkgroupMemory
    b.Op(kOpConstant, {6u, 47u, 100u});        // base for UMin/UMax/Exchange
    b.Op(kOpConstant, {6u, 48u, 0xA5A50000u}); // XOR pattern
    b.Op(kOpConstant, {6u, 49u, 0xCAFEBABEu}); // canary value for wg_guard

    b.Op(kOpTypeArray, {8u, 6u, 34u}); // u32[16]
    b.Op(kOpTypePointer, {9u, kScWorkgroup, 8u});
    b.Op(kOpTypeRuntimeArray, {10u, 6u});
    b.Op(kOpTypeStruct, {11u, 10u});
    b.Op(kOpTypePointer, {12u, kScStorageBuffer, 11u});
    b.Op(kOpTypePointer, {13u, kScStorageBuffer, 6u});
    b.Op(kOpTypePointer, {14u, kScWorkgroup, 6u});
    b.Op(kOpTypePointer, {15u, kScInput, 6u});

    // Variables: sdata[16] followed immediately by scalar wg_guard in Workgroup storage!
    b.Op(kOpVariable, {15u, 20u, kScInput});
    b.Op(kOpVariable, {9u, 21u, kScWorkgroup});      // u32 sdata[16]
    b.Op(kOpVariable, {14u, 22u, kScWorkgroup});     // u32 wg_guard (adjacent!)
    b.Op(kOpVariable, {12u, 23u, kScStorageBuffer}); // SSBO

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {50u});
    b.Op(kOpLoad, {6u, 51u, 20u});      // lid
    b.Op(kOpIAdd, {6u, 52u, 51u, 31u}); // lid + 1

    // Load data[lid] -> sdata[lid]; lid 0 sets wg_guard = 0xCAFEBABE.
    b.Op(kOpAccessChain, {13u, 53u, 23u, 30u, 51u});
    b.Op(kOpLoad, {6u, 54u, 53u});
    b.Op(kOpAccessChain, {14u, 55u, 21u, 51u});
    b.Op(kOpStore, {55u, 54u});
    b.Op(kOpIEqual, {5u, 56u, 51u, 30u});
    b.Op(kOpSelectionMerge, {58u, 0u});
    b.Op(kOpBranchConditional, {56u, 57u, 58u});
    b.Op(kOpLabel, {57u});
    b.Op(kOpStore, {22u, 49u}); // wg_guard = 0xCAFEBABE
    b.Op(kOpBranch, {58u});
    b.Op(kOpLabel, {58u});
    b.Op(kOpControlBarrier, {32u, 32u, 46u});

    // Attempt OOB write to sdata[16] (which sits right at wg_guard's offset in raw heap!):
    // Strict per-variable Workgroup bounds MUST drop this without touching wg_guard!
    b.Op(kOpAccessChain, {14u, 59u, 21u, 34u});
    b.Op(kOpAtomicExchange, {6u, 60u, 59u, 32u, 30u, 30u});
    b.Op(kOpControlBarrier, {32u, 32u, 46u});

    // Tree reduction loop: stride = 8, 4, 2, 1.
    b.Op(kOpBranch, {61u});
    b.Op(kOpLabel, {61u});
    b.Op(kOpPhi, {6u, 62u, 33u, 58u, 73u, 72u}); // stride
    b.Op(kOpUGreaterThan, {5u, 63u, 62u, 30u});
    b.Op(kOpLoopMerge, {74u, 72u, 0u});
    b.Op(kOpBranchConditional, {63u, 64u, 74u});

    b.Op(kOpLabel, {64u});
    b.Op(kOpULessThan, {5u, 65u, 51u, 62u});
    b.Op(kOpSelectionMerge, {71u, 0u});
    b.Op(kOpBranchConditional, {65u, 66u, 71u});

    b.Op(kOpLabel, {66u});
    b.Op(kOpIAdd, {6u, 67u, 51u, 62u});
    b.Op(kOpAccessChain, {14u, 68u, 21u, 67u});
    b.Op(kOpLoad, {6u, 69u, 68u});
    b.Op(kOpAtomicIAdd, {6u, 70u, 55u, 32u, 30u, 69u}); // sdata[lid] += sdata[lid + stride]
    b.Op(kOpBranch, {71u});

    b.Op(kOpLabel, {71u});
    b.Op(kOpControlBarrier, {32u, 32u, 46u});
    b.Op(kOpBranch, {72u});

    b.Op(kOpLabel, {72u});
    b.Op(kOpShiftRightLogical, {6u, 73u, 62u, 31u}); // stride >>= 1
    b.Op(kOpBranch, {61u});

    b.Op(kOpLabel, {74u});
    // All 9 integer atomics on SSBO [17..25]:
    // [17] AtomicIAdd(lid + 1) -> 136
    b.Op(kOpAccessChain, {13u, 80u, 23u, 30u, 35u});
    b.Op(kOpAtomicIAdd, {6u, 81u, 80u, 32u, 30u, 52u});
    // [18] AtomicISub(lid + 1) from 1000 -> 864
    b.Op(kOpAccessChain, {13u, 82u, 23u, 30u, 36u});
    b.Op(kOpAtomicISub, {6u, 83u, 82u, 32u, 30u, 52u});
    // [19] AtomicExchange(100 + lid)
    b.Op(kOpIAdd, {6u, 84u, 47u, 51u});
    b.Op(kOpAccessChain, {13u, 85u, 23u, 30u, 37u});
    b.Op(kOpAtomicExchange, {6u, 86u, 85u, 32u, 30u, 84u});
    // [20] AtomicCompareExchange(0 -> lid+1); winner increments [26]
    b.Op(kOpAccessChain, {13u, 87u, 23u, 30u, 38u});
    b.Op(kOpAtomicCompareExchange, {6u, 88u, 87u, 32u, 30u, 30u, 52u, 30u});
    b.Op(kOpIEqual, {5u, 89u, 88u, 30u});
    b.Op(kOpSelectionMerge, {92u, 0u});
    b.Op(kOpBranchConditional, {89u, 90u, 92u});
    b.Op(kOpLabel, {90u});
    b.Op(kOpAccessChain, {13u, 91u, 23u, 30u, 44u});
    b.Op(kOpAtomicIAdd, {6u, 93u, 91u, 32u, 30u, 31u});
    b.Op(kOpBranch, {92u});
    b.Op(kOpLabel, {92u});
    // [21] AtomicUMin(100 + lid) from 999 -> 100
    b.Op(kOpAccessChain, {13u, 94u, 23u, 30u, 39u});
    b.Op(kOpAtomicUMin, {6u, 95u, 94u, 32u, 30u, 84u});
    // [22] AtomicUMax(100 + lid) from 0 -> 115
    b.Op(kOpAccessChain, {13u, 96u, 23u, 30u, 40u});
    b.Op(kOpAtomicUMax, {6u, 97u, 96u, 32u, 30u, 84u});
    // [23] AtomicAnd(~(1 << lid)) from 0xFFFFFFFF -> 0xFFFF0000
    b.Op(kOpShiftLeftLogical, {6u, 98u, 31u, 51u});
    b.Op(kOpNot, {6u, 99u, 98u});
    b.Op(kOpAccessChain, {13u, 100u, 23u, 30u, 41u});
    b.Op(kOpAtomicAnd, {6u, 101u, 100u, 32u, 30u, 99u});
    // [24] AtomicOr(1 << lid) from 0 -> 0x0000FFFF
    b.Op(kOpAccessChain, {13u, 102u, 23u, 30u, 42u});
    b.Op(kOpAtomicOr, {6u, 103u, 102u, 32u, 30u, 98u});
    // [25] AtomicXor(0xA5A50000 | (1 << lid)) (16 times -> high half cancels to 0, low half = 0xFFFF)
    b.Op(kOpBitwiseOr, {6u, 104u, 48u, 98u});
    b.Op(kOpAccessChain, {13u, 105u, 23u, 30u, 43u});
    b.Op(kOpAtomicXor, {6u, 106u, 105u, 32u, 30u, 104u});

    // Lid 0 stores reduced sdata[0] -> [16] and wg_guard -> [27].
    b.Op(kOpControlBarrier, {32u, 32u, 46u});
    b.Op(kOpIEqual, {5u, 107u, 51u, 30u});
    b.Op(kOpSelectionMerge, {115u, 0u});
    b.Op(kOpBranchConditional, {107u, 108u, 115u});
    b.Op(kOpLabel, {108u});
    b.Op(kOpAccessChain, {14u, 109u, 21u, 30u});
    b.Op(kOpAtomicLoad, {6u, 110u, 109u, 32u, 30u});
    b.Op(kOpAccessChain, {13u, 111u, 23u, 30u, 34u});
    b.Op(kOpAtomicStore, {111u, 32u, 30u, 110u});
    b.Op(kOpAtomicLoad, {6u, 112u, 22u, 32u, 30u});
    b.Op(kOpAccessChain, {13u, 113u, 23u, 30u, 45u});
    b.Op(kOpAtomicStore, {113u, 32u, 30u, 112u});
    b.Op(kOpBranch, {115u});
    b.Op(kOpLabel, {115u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void TestSpirvComputeBarriersWorkgroupAndAtomics()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);

    // 5A. Cooperative workgroup histogram dispatched via real Vulkan VkCmdDispatch + VkQueueSubmit!
    {
        VkTestEnv env;
        env.Init();

        const auto cs_spv = BuildWorkgroupHistogramCompute();
        auto parsed_check = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(cs_spv.Data(), cs_spv.WordCount(), parsed_check.get()));
        EXPECT_TRUE(parsed_check->has_barriers);
        EXPECT_TRUE(parsed_check->has_atomics);
        EXPECT_TRUE(parsed_check->has_workgroup_storage);

        gfx::VkShaderModule cs_mod = 0;
        gfx::VkPipelineLayout pl = 0;
        gfx::VkPipeline cpipe = 0;
        EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, cs_spv.Data(), cs_spv.ByteSize(), &cs_mod) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateComputePipeline(env.dev, pl, cs_mod, &cpipe) == gfx::VkResult::Success);

        HostBuffer in_buf, hist_buf;
        in_buf.Create(env.dev, 32u * sizeof(u32));
        hist_buf.Create(env.dev, 8u * sizeof(u32));

        // 32 input values with known bin distribution across 2 workgroups (16 invocations each):
        // bin 0: 2, bin 1: 6, bin 2: 3, bin 3: 5, bin 4: 4, bin 5: 1, bin 6: 7, bin 7: 4 (total = 32).
        const u32 inputs[32] = {
            0, 1, 1, 2, 3, 4, 6, 6, 7, 1, 3, 4, 6, 7, 2, 1, 0, 1, 3, 3, 4, 5, 6, 6, 6, 6, 7, 7, 2, 3, 4, 1,
        };
        const u32 zero_hist[8]{};
        in_buf.Upload(env.dev, inputs, sizeof(inputs));
        hist_buf.Upload(env.dev, zero_hist, sizeof(zero_hist));

        gfx::VkDescriptorSetLayout dsl = 0;
        gfx::VkDescriptorPool dpool = 0;
        gfx::VkDescriptorSet dset = 0;
        const gfx::VkDescriptorSetLayoutBinding bindings[2] = {
            {0u, gfx::VkDescriptorType::StorageBuffer, 1u, 0x20u},
            {1u, gfx::VkDescriptorType::StorageBuffer, 1u, 0x20u},
        };
        const gfx::VkDescriptorPoolSize pool_size{gfx::VkDescriptorType::StorageBuffer, 2u};
        EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 2u, bindings, &dsl) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 2u, 1u, &pool_size, &dpool) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 1u, &dsl, &dset) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkUpdateDescriptorSet(dset, 0u, gfx::VkDescriptorType::StorageBuffer, in_buf.buf) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkUpdateDescriptorSet(dset, 1u, gfx::VkDescriptorType::StorageBuffer, hist_buf.buf) ==
                    gfx::VkResult::Success);

        gfx::VkCommandBuffer cb = 0;
        EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, cpipe) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Compute, pl, 0u, 1u, &dset) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDispatch(cb, 2u, 1u, 1u) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);

        u32 got_hist[8]{};
        hist_buf.Download(env.dev, got_hist, sizeof(got_hist));
        const u32 exp_hist[8] = {2u, 6u, 3u, 5u, 4u, 1u, 7u, 4u};
        for (u32 bin = 0; bin < 8u; ++bin)
            EXPECT_EQ(got_hist[bin], exp_hist[bin]);

        gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);
        EXPECT_TRUE(gfx::VkFreeDescriptorSets(env.dev, dpool, 1u, &dset) == gfx::VkResult::Success);
        gfx::VkDestroyDescriptorPool(env.dev, dpool);
        gfx::VkDestroyDescriptorSetLayout(env.dev, dsl);
        hist_buf.Destroy(env.dev);
        in_buf.Destroy(env.dev);
        gfx::VkDestroyPipeline(env.dev, cpipe);
        gfx::VkDestroyPipelineLayout(env.dev, pl);
        gfx::VkDestroyShaderModule(env.dev, cs_mod);
        env.Destroy();
    }

    // 5B. Iterative Tree Reduction (loop + multi-round OpControlBarrier) + all 9 atomics + Workgroup OOB isolation.
    {
        const auto red_spv = BuildTreeReductionAndAtomicsCompute();
        auto prog = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(red_spv.Data(), red_spv.WordCount(), prog.get()));
        EXPECT_TRUE(prog->has_barriers);
        EXPECT_TRUE(prog->has_atomics);
        EXPECT_TRUE(prog->has_workgroup_storage);

        u32 ssbo[32]{};
        u32 expected_sum = 0u;
        for (u32 i = 0; i < 16u; ++i)
        {
            ssbo[i] = (i + 1u) * 10u; // 10, 20, ..., 160 -> sum = 1360
            expected_sum += ssbo[i];
        }
        ssbo[16] = 0u;
        ssbo[17] = 0u;          // AtomicIAdd -> 136
        ssbo[18] = 1000u;       // AtomicISub -> 864
        ssbo[19] = 0u;          // AtomicExchange -> 115 (deterministic last lane)
        ssbo[20] = 0u;          // AtomicCompareExchange -> 1 (deterministic first lane)
        ssbo[21] = 999u;        // AtomicUMin -> 100
        ssbo[22] = 0u;          // AtomicUMax -> 115
        ssbo[23] = 0xFFFFFFFFu; // AtomicAnd -> 0xFFFF0000
        ssbo[24] = 0u;          // AtomicOr -> 0x0000FFFF
        ssbo[25] = 0u;          // AtomicXor -> 0x0000FFFF
        ssbo[26] = 0u;          // CAS winner count -> 1
        ssbo[27] = 0u;          // wg_guard canary -> 0xCAFEBABE

        spirv::BindDescriptorBufferRW(prog.get(), 0u, 0u, ssbo, sizeof(ssbo));
        const u32 num_wg[3] = {1u, 1u, 1u};
        const u32 wg_id[3] = {0u, 0u, 0u};
        const u32 local_sz[3] = {16u, 1u, 1u};
        EXPECT_TRUE(spirv::ExecuteComputeWorkgroup(prog.get(), "main", num_wg, wg_id, local_sz));

        EXPECT_EQ(ssbo[16], expected_sum);
        EXPECT_EQ(ssbo[17], 136u);
        EXPECT_EQ(ssbo[18], 864u);
        EXPECT_EQ(ssbo[19], 115u);
        EXPECT_EQ(ssbo[20], 1u);
        EXPECT_EQ(ssbo[21], 100u);
        EXPECT_EQ(ssbo[22], 115u);
        EXPECT_EQ(ssbo[23], 0xFFFF0000u);
        EXPECT_EQ(ssbo[24], 0x0000FFFFu);
        EXPECT_EQ(ssbo[25], 0x0000FFFFu);
        EXPECT_EQ(ssbo[26], 1u);
        EXPECT_EQ(ssbo[27], 0xCAFEBABEu); // Adjacent workgroup variable untouched by OOB sdata[16]!

        // Read-only UBO binding must reject atomic mutation cleanly (fail-safe).
        u32 ro_buf[32]{};
        ro_buf[17] = 777u;
        spirv::BindDescriptorBuffer(prog.get(), 0u, 0u, ro_buf, sizeof(ro_buf));
        EXPECT_TRUE(spirv::ExecuteComputeWorkgroup(prog.get(), "main", num_wg, wg_id, local_sz));
        EXPECT_EQ(ro_buf[17], 777u);
    }

    // 5C. Parser rejection of malformed barriers, atomics, zero-length & overflowing Workgroup arrays.
    {
        auto prog = std::make_unique<spirv::Program>();

        // Truncated OpControlBarrier (wc = 3 instead of >= 4) -> Parse fails.
        SpirvBuilder bad_bar(16);
        bad_bar.Op(kOpCapability, {1u});
        bad_bar.Op(kOpMemoryModel, {0u, 1u});
        bad_bar.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1});
        bad_bar.Op(kOpTypeVoid, {1u});
        bad_bar.Op(kOpTypeFunction, {2u, 1u});
        bad_bar.Op(kOpFunction, {1u, 4u, 0u, 2u});
        bad_bar.Op(kOpLabel, {5u});
        bad_bar.Op(kOpControlBarrier, {1u, 1u}); // only 3 words!
        bad_bar.Op(kOpReturn, {});
        bad_bar.Op(kOpFunctionEnd, {});
        EXPECT_FALSE(spirv::Parse(bad_bar.Data(), bad_bar.WordCount(), prog.get()));

        // Truncated OpAtomicIAdd (wc = 6 instead of >= 7) -> Parse fails.
        SpirvBuilder bad_atom(16);
        bad_atom.Op(kOpCapability, {1u});
        bad_atom.Op(kOpMemoryModel, {0u, 1u});
        bad_atom.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1});
        bad_atom.Op(kOpTypeVoid, {1u});
        bad_atom.Op(kOpTypeFunction, {2u, 1u});
        bad_atom.Op(kOpTypeInt, {3u, 32u, 0u});
        bad_atom.Op(kOpFunction, {1u, 4u, 0u, 2u});
        bad_atom.Op(kOpLabel, {5u});
        bad_atom.Op(kOpAtomicIAdd, {3u, 6u, 7u, 8u, 9u}); // missing Value operand!
        bad_atom.Op(kOpReturn, {});
        bad_atom.Op(kOpFunctionEnd, {});
        EXPECT_FALSE(spirv::Parse(bad_atom.Data(), bad_atom.WordCount(), prog.get()));

        // Overflowing Workgroup array (0x40000001 * 4 wraps u32 to 4!) -> Parse fails!
        SpirvBuilder bad_arr(16);
        bad_arr.Op(kOpCapability, {1u});
        bad_arr.Op(kOpMemoryModel, {0u, 1u});
        bad_arr.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1, 10u});
        bad_arr.Op(kOpTypeVoid, {1u});
        bad_arr.Op(kOpTypeFunction, {2u, 1u});
        bad_arr.Op(kOpTypeInt, {3u, 32u, 0u});
        bad_arr.Op(kOpConstant, {3u, 6u, 0x40000001u});
        bad_arr.Op(kOpTypeArray, {7u, 3u, 6u});
        bad_arr.Op(kOpTypePointer, {8u, kScWorkgroup, 7u});
        bad_arr.Op(kOpVariable, {8u, 10u, kScWorkgroup});
        bad_arr.Op(kOpFunction, {1u, 4u, 0u, 2u});
        bad_arr.Op(kOpLabel, {5u});
        bad_arr.Op(kOpReturn, {});
        bad_arr.Op(kOpFunctionEnd, {});
        EXPECT_FALSE(spirv::Parse(bad_arr.Data(), bad_arr.WordCount(), prog.get()));

        // Zero-length OpTypeArray -> Parse fails!
        SpirvBuilder zero_arr(16);
        zero_arr.Op(kOpCapability, {1u});
        zero_arr.Op(kOpMemoryModel, {0u, 1u});
        zero_arr.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1, 10u});
        zero_arr.Op(kOpTypeVoid, {1u});
        zero_arr.Op(kOpTypeFunction, {2u, 1u});
        zero_arr.Op(kOpTypeInt, {3u, 32u, 0u});
        zero_arr.Op(kOpConstant, {3u, 6u, 0u});
        zero_arr.Op(kOpTypeArray, {7u, 3u, 6u});
        zero_arr.Op(kOpTypePointer, {8u, kScWorkgroup, 7u});
        zero_arr.Op(kOpVariable, {8u, 10u, kScWorkgroup});
        zero_arr.Op(kOpFunction, {1u, 4u, 0u, 2u});
        zero_arr.Op(kOpLabel, {5u});
        zero_arr.Op(kOpReturn, {});
        zero_arr.Op(kOpFunctionEnd, {});
        EXPECT_FALSE(spirv::Parse(zero_arr.Data(), zero_arr.WordCount(), prog.get()));
    }

    CheckZeroLeaks(live_before);
}

// ShaderDispatchCompute group-count saturation. LocalSize 64x1x1; every
// invocation atomically adds 1 to ssbo[0]. A dispatch whose group-count
// product wraps u64 (2^31 * 2^31 * 2 * 64 == 0 mod 2^64) used to size the
// invocation cap from the wrapped value; the saturating clamp keeps it at the
// 65536-invocation cap, so exactly 65536 invocations must have run.
SpirvBuilder BuildInvocationCounterCompute()
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {5u, 4u, kMainWord0, kMainWord1});
    b.Op(kOpExecutionMode, {4u, kExecModeLocalSize, 64u, 1u, 1u});
    b.Op(kOpDecorate, {10u, kDecArrayStride, 4u});
    b.Op(kOpDecorate, {11u, kDecBlock});
    b.Op(kOpMemberDecorate, {11u, 0u, kDecOffset, 0u});
    b.Op(kOpDecorate, {23u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {23u, kDecBinding, 0u});
    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeInt, {6u, 32u, 0u});
    b.Op(kOpConstant, {6u, 30u, 0u});
    b.Op(kOpConstant, {6u, 31u, 1u});
    b.Op(kOpConstant, {6u, 32u, 2u}); // Workgroup scope
    b.Op(kOpTypeRuntimeArray, {10u, 6u});
    b.Op(kOpTypeStruct, {11u, 10u});
    b.Op(kOpTypePointer, {12u, kScStorageBuffer, 11u});
    b.Op(kOpTypePointer, {13u, kScStorageBuffer, 6u});
    b.Op(kOpVariable, {12u, 23u, kScStorageBuffer});
    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {40u});
    b.Op(kOpAccessChain, {13u, 50u, 23u, 30u, 30u});
    b.Op(kOpAtomicIAdd, {6u, 54u, 50u, 32u, 30u, 31u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void TestComputeDispatchGroupCountSaturates()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    constexpr u32 kInvocationCap = 65536u; // kMaxInvocationsPerDispatch
    {
        VkTestEnv env;
        env.Init();

        const auto cs_spv = BuildInvocationCounterCompute();
        gfx::VkShaderModule cs_mod = 0;
        gfx::VkPipelineLayout pl = 0;
        gfx::VkPipeline cpipe = 0;
        EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, cs_spv.Data(), cs_spv.ByteSize(), &cs_mod) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateComputePipeline(env.dev, pl, cs_mod, &cpipe) == gfx::VkResult::Success);

        HostBuffer counter;
        counter.Create(env.dev, 64u);

        gfx::VkDescriptorSetLayout dsl = 0;
        gfx::VkDescriptorPool dpool = 0;
        gfx::VkDescriptorSet dset = 0;
        const gfx::VkDescriptorSetLayoutBinding binding = {0u, gfx::VkDescriptorType::StorageBuffer, 1u, 0x20u};
        const gfx::VkDescriptorPoolSize pool_size{gfx::VkDescriptorType::StorageBuffer, 1u};
        EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 1u, &binding, &dsl) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 1u, 1u, &pool_size, &dpool) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 1u, &dsl, &dset) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkUpdateDescriptorSet(dset, 0u, gfx::VkDescriptorType::StorageBuffer, counter.buf) ==
                    gfx::VkResult::Success);

        // {gx, gy, gz}: the first wraps the u64 invocation product to 0; the
        // second is the u32 maximum in every dimension.
        const u32 dispatches[2][3] = {{0x80000000u, 0x80000000u, 2u}, {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu}};
        for (const auto& d : dispatches)
        {
            const u32 zero[16]{};
            counter.Upload(env.dev, zero, sizeof(zero));

            gfx::VkCommandBuffer cb = 0;
            EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) == gfx::VkResult::Success);
            EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
            EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, cpipe) == gfx::VkResult::Success);
            EXPECT_TRUE(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Compute, pl, 0u, 1u, &dset) ==
                        gfx::VkResult::Success);
            EXPECT_TRUE(gfx::VkCmdDispatch(cb, d[0], d[1], d[2]) == gfx::VkResult::Success);
            EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
            EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);

            u32 got[16]{};
            counter.Download(env.dev, got, sizeof(got));
            // Bounded (never above the cap) and not zeroed by a wrapped cap.
            EXPECT_EQ(got[0], kInvocationCap);
            gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);
        }

        EXPECT_TRUE(gfx::VkFreeDescriptorSets(env.dev, dpool, 1u, &dset) == gfx::VkResult::Success);
        gfx::VkDestroyDescriptorPool(env.dev, dpool);
        gfx::VkDestroyDescriptorSetLayout(env.dev, dsl);
        counter.Destroy(env.dev);
        gfx::VkDestroyPipeline(env.dev, cpipe);
        gfx::VkDestroyPipelineLayout(env.dev, pl);
        gfx::VkDestroyShaderModule(env.dev, cs_mod);
        env.Destroy();
    }
    CheckZeroLeaks(live_before);
}

// vk-submit-unbounded-unkillable: a draw may only walk the vertices or indices its
// bound buffer holds, whatever count the program passed.
void TestDrawCountsClampToBoundBuffers()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();
    OffscreenTarget rt;
    rt.Create(env.dev, 8u, 8u, gfx::internal::kVkFormatR8G8B8A8Unorm);

    HostBuffer vb;
    vb.Create(env.dev, 3u * 12u);
    u8 vdata[3u * 12u]{};
    WriteV1Vertex(vdata + 0, 0, 0, 0, 0xFFE0A040u);
    WriteV1Vertex(vdata + 12, 8, 0, 0, 0xFFE0A040u);
    WriteV1Vertex(vdata + 24, 0, 8, 0, 0xFFE0A040u);
    vb.Upload(env.dev, vdata, sizeof(vdata));
    HostBuffer ib;
    ib.Create(env.dev, 8u);
    const u8 idata[8] = {0u, 0u, 1u, 0u, 2u, 0u, 0u, 0u}; // four u16 indices, one triangle
    ib.Upload(env.dev, idata, sizeof(idata));

    gfx::internal::RasterState st{};
    st.rt_image = rt.img;
    st.vertex_buffer = vb.buf;
    st.topology = 3u;
    st.vertex_format = 1u;
    st.index_buffer = ib.buf;
    st.index_type = gfx::VkIndexType::Uint16;
    st.has_index_buffer = true;

    // g_triangles_drawn counts the triangles the rasteriser walks.
    u32 before = gfx::internal::TrianglesDrawnCount();
    gfx::internal::RasterizeDuetDraw(st, 0u, 3000000u);
    EXPECT_EQ(gfx::internal::TrianglesDrawnCount() - before, 1u);
    before = gfx::internal::TrianglesDrawnCount();
    gfx::internal::RasterizeDuetDrawIndexed(st, 0u, 3000000u, 0);
    EXPECT_EQ(gfx::internal::TrianglesDrawnCount() - before, 1u);
    // A start past the end draws nothing and must not wrap round to vertex 0.
    before = gfx::internal::TrianglesDrawnCount();
    gfx::internal::RasterizeDuetDraw(st, 0xFFFFFFFFu, 3000000u);
    gfx::internal::RasterizeDuetDrawIndexed(st, 0xFFFFFFFFu, 3000000u, 0);
    EXPECT_EQ(gfx::internal::TrianglesDrawnCount() - before, 0u);

    ib.Destroy(env.dev);
    vb.Destroy(env.dev);
    rt.Destroy(env.dev);
    env.Destroy();
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

} // namespace

int main()
{
    TestDrawCountsClampToBoundBuffers();
    TestAllEightDepthCompareOpsAndWriteEnable();
    TestStencilOpsMaskingAndDepthInteraction();
    TestColorBlendOpsAndFactors();
    TestHalfFloatAndMultiFormatRT();
    TestSpirvComputeBarriersWorkgroupAndAtomics();
    TestComputeDispatchGroupCountSaturates();
    return duetos_host_test::finish_main("test_vulkan_depth_compute_wave25");
}
