// tests/host/test_vulkan_varying_tex_wave24.cpp
//
// Wave 24 hosted regression tests for the real kernel Vulkan ICD, format
// table, shader rasterizer, and SPIR-V interpreter (`graphics_vk*.cpp` +
// `kernel/util/soft_float.cpp`):
//   1. Perspective-correct varying interpolation (VS Output -> FS Input)
//      with perspective-divergent `w` proving exact divergence from affine
//      interpolation, 8 simultaneous `vec4` varying Locations, and
//      degenerate `w == 0` guard safety.
//   2. Live descriptor-set UBO reads inside SPIR-V execution: `mat4`
//      vertex transforms (`OpMatrixTimesVector`), multiple UBOs within one
//      descriptor set, multi-set binding (`first_set = 0` + `first_set = 1`),
//      and live UBO updates between submissions.
//   3. 2D texture sampling (`OpImageSampleImplicitLod` and
//      `OpImageSampleExplicitLod`) with Nearest & Bilinear filtering and
//      `REPEAT`, `CLAMP_TO_EDGE`, and `MIRRORED_REPEAT` wrap modes across
//      `RGBA8`, `BGRA8`, `RGBA8_SRGB` (sRGB<->linear transfer), `RGB565`,
//      and `R8` formats, plus render-target encoding for `RGBA8_SRGB` and
//      `RGB565`.
//   4. Out-of-bounds UBO (truncated buffer, fixed-array OOB, overflowing
//      `OpAccessChain` index, OOB `DescriptorSet`/`Binding`) and sampler
//      (unbound, OOB `Binding = 256`, destroyed image, unbound memory,
//      NaN/Inf UV) fail-safe handling.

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

void WriteFloatLe(duetos::u8* dst, float f)
{
    const duetos::u32 bits = FloatBits(f);
    dst[0] = static_cast<duetos::u8>(bits & 0xFFu);
    dst[1] = static_cast<duetos::u8>((bits >> 8) & 0xFFu);
    dst[2] = static_cast<duetos::u8>((bits >> 16) & 0xFFu);
    dst[3] = static_cast<duetos::u8>((bits >> 24) & 0xFFu);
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

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel-surface shims for hosting all real graphics_vk*.cpp TUs.
// ---------------------------------------------------------------------------

namespace duetos::mm
{

void* KMalloc(u64 size)
{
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
// Compact SPIR-V builder & Vulkan test fixtures.
// ---------------------------------------------------------------------------

namespace
{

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
constexpr u16 kOpCapability = 17;
constexpr u16 kOpTypeVoid = 19;
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpTypeFloat = 22;
constexpr u16 kOpTypeVector = 23;
constexpr u16 kOpTypeMatrix = 24;
constexpr u16 kOpTypeImage = 25;
constexpr u16 kOpTypeSampledImage = 27;
constexpr u16 kOpTypeArray = 28;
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
constexpr u16 kOpVectorShuffle = 79;
constexpr u16 kOpCompositeConstruct = 80;
constexpr u16 kOpImageSampleImplicitLod = 87;
constexpr u16 kOpImageSampleExplicitLod = 88;
constexpr u16 kOpFAdd = 129;
constexpr u16 kOpFMul = 133;
constexpr u16 kOpVectorTimesScalar = 142;
constexpr u16 kOpMatrixTimesVector = 145;
constexpr u16 kOpLabel = 248;
constexpr u16 kOpReturn = 253;

constexpr u32 kScUniformConstant = 0;
constexpr u32 kScInput = 1;
constexpr u32 kScUniform = 2;
constexpr u32 kScOutput = 3;

constexpr u32 kDecBlock = 2;
constexpr u32 kDecArrayStride = 6;
constexpr u32 kDecBuiltIn = 11;
constexpr u32 kDecLocation = 30;
constexpr u32 kDecBinding = 33;
constexpr u32 kDecDescriptorSet = 34;
constexpr u32 kDecOffset = 35;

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

    void ReadRgba32f(gfx::VkDevice dev, u32 px, u32 py, float out_rgba[4]) const
    {
        const auto raw = ReadBytes(dev);
        const std::size_t off = (static_cast<std::size_t>(py) * w + px) * 16u;
        out_rgba[0] = BitsToFloat(ReadLe32(raw.data() + off + 0));
        out_rgba[1] = BitsToFloat(ReadLe32(raw.data() + off + 4));
        out_rgba[2] = BitsToFloat(ReadLe32(raw.data() + off + 8));
        out_rgba[3] = BitsToFloat(ReadLe32(raw.data() + off + 12));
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
};

// VS: Location 0 vec4 -> BuiltIn Position; Location 1 vec4 -> Output Location 0.
SpirvBuilder BuildPerspVaryingVS()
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

// FS: Input Location 0 vec4 -> Output Location 0 vec4.
SpirvBuilder BuildVaryingPassFS()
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
    b.Op(kOpStore, {11u, 21u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// VS emitting 8 distinct vec4 varying Outputs (Locations 0..7) derived from
// Location 1 input scaled by (loc + 1).
SpirvBuilder BuildEightVaryingVS()
{
    SpirvBuilder b(96);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, kMainWord1, 10u, 11u, 12u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u});
    b.Op(kOpDecorate, {10u, kDecLocation, 0u});
    b.Op(kOpDecorate, {11u, kDecLocation, 1u});
    b.Op(kOpDecorate, {12u, kDecBuiltIn, 0u});
    for (u32 loc = 0; loc < 8u; ++loc)
        b.Op(kOpDecorate, {20u + loc, kDecLocation, loc});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    for (u32 loc = 0; loc < 8u; ++loc)
        b.Op(kOpConstant, {5u, 30u + loc, FloatBits(static_cast<float>(loc + 1u))});

    b.Op(kOpVariable, {7u, 10u, kScInput});
    b.Op(kOpVariable, {7u, 11u, kScInput});
    b.Op(kOpVariable, {8u, 12u, kScOutput});
    for (u32 loc = 0; loc < 8u; ++loc)
        b.Op(kOpVariable, {8u, 20u + loc, kScOutput});

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {40u});
    b.Op(kOpLoad, {6u, 41u, 10u});
    b.Op(kOpStore, {12u, 41u});
    b.Op(kOpLoad, {6u, 42u, 11u});
    for (u32 loc = 0; loc < 8u; ++loc)
    {
        b.Op(kOpVectorTimesScalar, {6u, 50u + loc, 42u, 30u + loc});
        b.Op(kOpStore, {20u + loc, 50u + loc});
    }
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// FS summing all 8 vec4 varying Inputs (Locations 0..7) into Output Location 0.
SpirvBuilder BuildEightVaryingFS()
{
    SpirvBuilder b(96);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, kMainWord1, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u, 11u});
    for (u32 loc = 0; loc < 8u; ++loc)
        b.Op(kOpDecorate, {20u + loc, kDecLocation, loc});
    b.Op(kOpDecorate, {11u, kDecLocation, 0u});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypePointer, {7u, kScInput, 6u});
    b.Op(kOpTypePointer, {8u, kScOutput, 6u});
    for (u32 loc = 0; loc < 8u; ++loc)
        b.Op(kOpVariable, {7u, 20u + loc, kScInput});
    b.Op(kOpVariable, {8u, 11u, kScOutput});

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {40u});
    for (u32 loc = 0; loc < 8u; ++loc)
        b.Op(kOpLoad, {6u, 50u + loc, 20u + loc});
    u32 acc = 50u;
    for (u32 loc = 1; loc < 8u; ++loc)
    {
        const u32 dst = 60u + loc;
        b.Op(kOpFAdd, {6u, dst, acc, 50u + loc});
        acc = dst;
    }
    b.Op(kOpStore, {11u, acc});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// VS reading TWO Uniform UBOs in set 0:
//   set 0, binding 0: struct { mat4 mvp; }   -> gl_Position = mvp * in_pos
//   set 0, binding 1: struct { vec4 scale; } -> out_attr = in_attr * scale
SpirvBuilder BuildMultiUboTransformVS()
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {0u, 4u, kMainWord0, kMainWord1, 20u, 21u, 22u, 23u});

    b.Op(kOpDecorate, {10u, kDecBlock});
    b.Op(kOpMemberDecorate, {10u, 0u, kDecOffset, 0u});
    b.Op(kOpDecorate, {12u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {12u, kDecBinding, 0u});

    b.Op(kOpDecorate, {13u, kDecBlock});
    b.Op(kOpMemberDecorate, {13u, 0u, kDecOffset, 0u});
    b.Op(kOpDecorate, {15u, kDecDescriptorSet, 0u});
    b.Op(kOpDecorate, {15u, kDecBinding, 1u});

    b.Op(kOpDecorate, {20u, kDecLocation, 0u});
    b.Op(kOpDecorate, {21u, kDecLocation, 1u});
    b.Op(kOpDecorate, {22u, kDecBuiltIn, 0u});
    b.Op(kOpDecorate, {23u, kDecLocation, 0u});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeMatrix, {7u, 6u, 4u});
    b.Op(kOpTypeInt, {8u, 32u, 1u});
    b.Op(kOpConstant, {8u, 9u, 0u});

    b.Op(kOpTypeStruct, {10u, 7u});
    b.Op(kOpTypePointer, {11u, kScUniform, 10u});
    b.Op(kOpVariable, {11u, 12u, kScUniform});

    b.Op(kOpTypeStruct, {13u, 6u});
    b.Op(kOpTypePointer, {14u, kScUniform, 13u});
    b.Op(kOpVariable, {14u, 15u, kScUniform});

    b.Op(kOpTypePointer, {16u, kScUniform, 7u});
    b.Op(kOpTypePointer, {17u, kScUniform, 6u});
    b.Op(kOpTypePointer, {18u, kScInput, 6u});
    b.Op(kOpTypePointer, {19u, kScOutput, 6u});

    b.Op(kOpVariable, {18u, 20u, kScInput});
    b.Op(kOpVariable, {18u, 21u, kScInput});
    b.Op(kOpVariable, {19u, 22u, kScOutput});
    b.Op(kOpVariable, {19u, 23u, kScOutput});

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {30u});
    b.Op(kOpAccessChain, {16u, 31u, 12u, 9u});
    b.Op(kOpLoad, {7u, 32u, 31u});
    b.Op(kOpLoad, {6u, 33u, 20u});
    b.Op(kOpMatrixTimesVector, {6u, 34u, 32u, 33u});
    b.Op(kOpStore, {22u, 34u});

    b.Op(kOpAccessChain, {17u, 35u, 15u, 9u});
    b.Op(kOpLoad, {6u, 36u, 35u});
    b.Op(kOpLoad, {6u, 37u, 21u});
    b.Op(kOpFMul, {6u, 38u, 37u, 36u});
    b.Op(kOpStore, {23u, 38u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// FS reading Uniform UBO from (set, binding):
//   struct { vec4 tint; float gain; } (offsets 0, 16)
//   out_color = (in_varying * tint) * gain
SpirvBuilder BuildTintUboFS(u32 desc_set, u32 desc_binding)
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, kMainWord1, 20u, 21u});

    b.Op(kOpDecorate, {10u, kDecBlock});
    b.Op(kOpMemberDecorate, {10u, 0u, kDecOffset, 0u});
    b.Op(kOpMemberDecorate, {10u, 1u, kDecOffset, 16u});
    b.Op(kOpDecorate, {12u, kDecDescriptorSet, desc_set});
    b.Op(kOpDecorate, {12u, kDecBinding, desc_binding});
    b.Op(kOpDecorate, {20u, kDecLocation, 0u});
    b.Op(kOpDecorate, {21u, kDecLocation, 0u});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeInt, {7u, 32u, 1u});
    b.Op(kOpConstant, {7u, 8u, 0u});
    b.Op(kOpConstant, {7u, 9u, 1u});

    b.Op(kOpTypeStruct, {10u, 6u, 5u});
    b.Op(kOpTypePointer, {11u, kScUniform, 10u});
    b.Op(kOpVariable, {11u, 12u, kScUniform});

    b.Op(kOpTypePointer, {13u, kScUniform, 6u});
    b.Op(kOpTypePointer, {14u, kScUniform, 5u});
    b.Op(kOpTypePointer, {15u, kScInput, 6u});
    b.Op(kOpTypePointer, {16u, kScOutput, 6u});
    b.Op(kOpVariable, {15u, 20u, kScInput});
    b.Op(kOpVariable, {16u, 21u, kScOutput});

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {30u});
    b.Op(kOpLoad, {6u, 31u, 20u});
    b.Op(kOpAccessChain, {13u, 32u, 12u, 8u});
    b.Op(kOpLoad, {6u, 33u, 32u});
    b.Op(kOpAccessChain, {14u, 34u, 12u, 9u});
    b.Op(kOpLoad, {5u, 35u, 34u});
    b.Op(kOpFMul, {6u, 36u, 31u, 33u});
    b.Op(kOpVectorTimesScalar, {6u, 37u, 36u, 35u});
    b.Op(kOpStore, {21u, 37u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// FS sampling 2D CombinedImageSampler at (desc_set, desc_binding) using
// Input Location 0 vec4's .xy coordinates.
SpirvBuilder BuildTextureSampleFS(u32 desc_set, u32 desc_binding, bool explicit_lod)
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, kMainWord1, 20u, 21u});

    b.Op(kOpDecorate, {14u, kDecDescriptorSet, desc_set});
    b.Op(kOpDecorate, {14u, kDecBinding, desc_binding});
    b.Op(kOpDecorate, {20u, kDecLocation, 0u});
    b.Op(kOpDecorate, {21u, kDecLocation, 0u});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeVector, {7u, 5u, 2u});
    b.Op(kOpConstant, {5u, 8u, FloatBits(0.0f)});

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
    if (explicit_lod)
        b.Op(kOpImageSampleExplicitLod, {6u, 34u, 31u, 33u, 2u, 8u});
    else
        b.Op(kOpImageSampleImplicitLod, {6u, 34u, 31u, 33u});
    b.Op(kOpStore, {21u, 34u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

// Standalone compute/fragment-like module testing OOB UBO AccessChain reads:
//   Uniform struct { float arr[4]; } (ArrayStride 16) at (desc_set, desc_binding)
//   Reads arr[index_const] and writes vec4(val, 0, 0, 1) to Output Location 0.
SpirvBuilder BuildOobUboArrayFS(u32 desc_set, u32 desc_binding, u32 index_const)
{
    SpirvBuilder b(64);
    b.Op(kOpCapability, {1u});
    b.Op(kOpMemoryModel, {0u, 1u});
    b.Op(kOpEntryPoint, {4u, 4u, kMainWord0, kMainWord1, 21u});

    b.Op(kOpDecorate, {11u, kDecArrayStride, 16u});
    b.Op(kOpDecorate, {12u, kDecBlock});
    b.Op(kOpMemberDecorate, {12u, 0u, kDecOffset, 0u});
    b.Op(kOpDecorate, {14u, kDecDescriptorSet, desc_set});
    b.Op(kOpDecorate, {14u, kDecBinding, desc_binding});
    b.Op(kOpDecorate, {21u, kDecLocation, 0u});

    b.Op(kOpTypeVoid, {1u});
    b.Op(kOpTypeFunction, {2u, 1u});
    b.Op(kOpTypeFloat, {5u, 32u});
    b.Op(kOpTypeVector, {6u, 5u, 4u});
    b.Op(kOpTypeInt, {7u, 32u, 0u});
    b.Op(kOpConstant, {7u, 8u, 4u});           // array length = 4
    b.Op(kOpConstant, {7u, 9u, 0u});           // member 0
    b.Op(kOpConstant, {7u, 10u, index_const}); // element index
    b.Op(kOpConstant, {5u, 18u, FloatBits(0.0f)});
    b.Op(kOpConstant, {5u, 19u, FloatBits(1.0f)});

    b.Op(kOpTypeArray, {11u, 5u, 8u});
    b.Op(kOpTypeStruct, {12u, 11u});
    b.Op(kOpTypePointer, {13u, kScUniform, 12u});
    b.Op(kOpVariable, {13u, 14u, kScUniform});
    b.Op(kOpTypePointer, {15u, kScUniform, 5u});
    b.Op(kOpTypePointer, {16u, kScOutput, 6u});
    b.Op(kOpVariable, {16u, 21u, kScOutput});

    b.Op(kOpFunction, {1u, 4u, 0u, 2u});
    b.Op(kOpLabel, {30u});
    b.Op(kOpAccessChain, {15u, 31u, 14u, 9u, 10u});
    b.Op(kOpLoad, {5u, 32u, 31u});
    b.Op(kOpCompositeConstruct, {6u, 33u, 32u, 18u, 18u, 19u});
    b.Op(kOpStore, {21u, 33u});
    b.Op(kOpReturn, {});
    b.Op(kOpFunctionEnd, {});
    return b;
}

void FillFullscreenTriWithConstantAttr(u8* dst, float a0, float a1, float a2, float a3)
{
    // Oversized triangle covering all of [-1, 1] x [-1, 1] with w = 1.
    WriteVec4Le(dst + 0, -1.0f, -1.0f, 0.0f, 1.0f);
    WriteVec4Le(dst + 16, a0, a1, a2, a3);
    WriteVec4Le(dst + 32, 3.0f, -1.0f, 0.0f, 1.0f);
    WriteVec4Le(dst + 48, a0, a1, a2, a3);
    WriteVec4Le(dst + 64, -1.0f, 3.0f, 0.0f, 1.0f);
    WriteVec4Le(dst + 80, a0, a1, a2, a3);
}

void CheckZeroLeaks(int64_t live_before)
{
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    EXPECT_EQ(gfx::internal::DepthSurfaceLiveCount(), 0u);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), live_before);
}

// ---------------------------------------------------------------------------
// 1. Perspective-correct varying interpolation, 8 varyings, and w == 0 guard.
// ---------------------------------------------------------------------------
void TestPerspectiveCorrectVaryingInterpolation()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt;
    rt.Create(env.dev, 16, 16, gfx::internal::kVkFormatR32G32B32A32Sfloat);

    const auto vs_spv = BuildPerspVaryingVS();
    const auto fs_spv = BuildVaryingPassFS();
    gfx::VkShaderModule vs_mod = 0, fs_mod = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_spv.Data(), vs_spv.ByteSize(), &vs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_spv.Data(), fs_spv.ByteSize(), &fs_mod) ==
                gfx::VkResult::Success);

    gfx::VkPipelineLayout pl = 0;
    gfx::VkPipeline pipe = 0;
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_mod, &pipe) == gfx::VkResult::Success);

    const gfx::VkVertexBindingDuet vbind{0u, 32u};
    const gfx::VkVertexAttributeDuet vattrs[2] = {
        {0u, 0u, 0u, 16u},
        {1u, 0u, 16u, 16u},
    };
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    // 6 vertices (2 triangles):
    //   Tri 0: perspective-divergent w (w0=1, w1=4, w2=1).
    //          V0 ndc=(-1,-1)->(0,0), attr=(0.0, 0.25, 1.0, 1.0)
    //          V1 ndc=(+1,-1)->(16,0), clip=(4,-4,0,4), attr=(1.0, 0.75, 0.0, 1.0)
    //          V2 ndc=(-1,+1)->(0,16), attr=(0.0, 0.25, 1.0, 1.0)
    //   Tri 1: degenerate w == 0 triangle (must be safely skipped without corrupting Tri 0).
    u8 vdata[6 * 32]{};
    WriteVec4Le(vdata + 0 * 32 + 0, -1.0f, -1.0f, 0.0f, 1.0f);
    WriteVec4Le(vdata + 0 * 32 + 16, 0.0f, 0.25f, 1.0f, 1.0f);
    WriteVec4Le(vdata + 1 * 32 + 0, 4.0f, -4.0f, 0.0f, 4.0f);
    WriteVec4Le(vdata + 1 * 32 + 16, 1.0f, 0.75f, 0.0f, 1.0f);
    WriteVec4Le(vdata + 2 * 32 + 0, -1.0f, 1.0f, 0.0f, 1.0f);
    WriteVec4Le(vdata + 2 * 32 + 16, 0.0f, 0.25f, 1.0f, 1.0f);

    WriteVec4Le(vdata + 3 * 32 + 0, -1.0f, -1.0f, 0.0f, 0.0f);
    WriteVec4Le(vdata + 3 * 32 + 16, 9.0f, 9.0f, 9.0f, 1.0f);
    WriteVec4Le(vdata + 4 * 32 + 0, 1.0f, -1.0f, 0.0f, 1.0f);
    WriteVec4Le(vdata + 4 * 32 + 16, 9.0f, 9.0f, 9.0f, 1.0f);
    WriteVec4Le(vdata + 5 * 32 + 0, -1.0f, 1.0f, 0.0f, 1.0f);
    WriteVec4Le(vdata + 5 * 32 + 16, 9.0f, 9.0f, 9.0f, 1.0f);

    HostBuffer vb;
    vb.Create(env.dev, sizeof(vdata));
    vb.Upload(env.dev, vdata, sizeof(vdata));

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1, &cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    const gfx::VkRect2D area{{0, 0}, {16, 16}};
    const gfx::VkClearColorValue clear_zero{};
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear_zero) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetPrimitiveTopology(cb, 3u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe) == gfx::VkResult::Success);
    const u64 vb_off = 0u;
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 6u, 1u, 0u, 0u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);

    // At (8, 0): bw0 = 0.5, bw1 = 0.5, bw2 = 0.0.
    // Affine would give attr.x = 0.50, attr.y = 0.50.
    // Perspective-correct gives inv_w = 0.625 -> attr.x = 0.20, attr.y = 0.35, attr.z = 0.80.
    float mid_edge[4]{};
    rt.ReadRgba32f(env.dev, 8u, 0u, mid_edge);
    EXPECT_TRUE(Near(mid_edge[0], 0.20f, 0.005f));
    EXPECT_TRUE(Near(mid_edge[1], 0.35f, 0.005f));
    EXPECT_TRUE(Near(mid_edge[2], 0.80f, 0.005f));
    EXPECT_TRUE(std::fabs(mid_edge[0] - 0.50f) > 0.25f);

    // At interior pixel (4, 4): bw0 = 0.5, bw1 = 0.25, bw2 = 0.25.
    // inv_w = 0.8125 -> attr.x = 0.0625 / 0.8125 = 0.076923 (vs affine 0.25).
    float interior[4]{};
    rt.ReadRgba32f(env.dev, 4u, 4u, interior);
    EXPECT_TRUE(Near(interior[0], 1.0f / 13.0f, 0.005f));
    EXPECT_TRUE(std::fabs(interior[0] - 0.25f) > 0.15f);

    // Subtest: 8 simultaneous vec4 varyings (Locations 0..7) summed by FS.
    const auto vs8_spv = BuildEightVaryingVS();
    const auto fs8_spv = BuildEightVaryingFS();
    gfx::VkShaderModule vs8_mod = 0, fs8_mod = 0;
    gfx::VkPipeline pipe8 = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs8_spv.Data(), vs8_spv.ByteSize(), &vs8_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs8_spv.Data(), fs8_spv.ByteSize(), &fs8_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs8_mod, fs8_mod, &pipe8) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe8, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    u8 tri8[3 * 32]{};
    FillFullscreenTriWithConstantAttr(tri8, 0.01f, 0.02f, 0.03f, 0.025f);
    vb.Upload(env.dev, tri8, sizeof(tri8));

    EXPECT_TRUE(gfx::VkResetCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear_zero) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetPrimitiveTopology(cb, 3u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe8) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);

    // Sum_{k=1..8} k = 36 -> (0.36, 0.72, 1.08, 0.90).
    float sum8[4]{};
    rt.ReadRgba32f(env.dev, 5u, 5u, sum8);
    EXPECT_TRUE(Near(sum8[0], 0.36f, 0.005f));
    EXPECT_TRUE(Near(sum8[1], 0.72f, 0.005f));
    EXPECT_TRUE(Near(sum8[2], 1.08f, 0.005f));
    EXPECT_TRUE(Near(sum8[3], 0.90f, 0.005f));

    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1, &cb);
    vb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe8);
    gfx::VkDestroyPipeline(env.dev, pipe);
    gfx::VkDestroyPipelineLayout(env.dev, pl);
    gfx::VkDestroyShaderModule(env.dev, fs8_mod);
    gfx::VkDestroyShaderModule(env.dev, vs8_mod);
    gfx::VkDestroyShaderModule(env.dev, fs_mod);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    rt.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ---------------------------------------------------------------------------
// 2. Descriptor-set UBO reads: mat4 transform, multi-UBO, multi-set, updates.
// ---------------------------------------------------------------------------
void TestDescriptorSetUboTransformsAndMultiSet()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    OffscreenTarget rt;
    rt.Create(env.dev, 16, 16, gfx::internal::kVkFormatR32G32B32A32Sfloat);

    const auto vs_spv = BuildMultiUboTransformVS();
    const auto fs_spv = BuildTintUboFS(1u, 0u);
    gfx::VkShaderModule vs_mod = 0, fs_mod = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_spv.Data(), vs_spv.ByteSize(), &vs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_spv.Data(), fs_spv.ByteSize(), &fs_mod) ==
                gfx::VkResult::Success);

    gfx::VkPipelineLayout pl = 0;
    gfx::VkPipeline pipe = 0;
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_mod, &pipe) == gfx::VkResult::Success);

    const gfx::VkVertexBindingDuet vbind{0u, 32u};
    const gfx::VkVertexAttributeDuet vattrs[2] = {
        {0u, 0u, 0u, 16u},
        {1u, 0u, 16u, 16u},
    };
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    // Vertex buffer: two triangles covering [-1, 1] x [-1, 1], attr = (0.8, 0.4, 0.8, 1.0).
    u8 vdata[6 * 32]{};
    const float quad_xy[6][2] = {
        {-1.0f, -1.0f}, {1.0f, -1.0f}, {1.0f, 1.0f}, {-1.0f, -1.0f}, {1.0f, 1.0f}, {-1.0f, 1.0f},
    };
    for (u32 i = 0; i < 6u; ++i)
    {
        WriteVec4Le(vdata + i * 32 + 0, quad_xy[i][0], quad_xy[i][1], 0.0f, 1.0f);
        WriteVec4Le(vdata + i * 32 + 16, 0.8f, 0.4f, 0.8f, 1.0f);
    }
    HostBuffer vb;
    vb.Create(env.dev, sizeof(vdata));
    vb.Upload(env.dev, vdata, sizeof(vdata));

    // UBO 0 (set 0, binding 0): column-major mat4 scaling by 0.5 + translating (+0.5, +0.5).
    // Maps [-1, 1]^2 -> [0, 1]^2 NDC = pixel quadrant [8..15] x [8..15].
    u8 mvp_bytes[64]{};
    WriteVec4Le(mvp_bytes + 0, 0.5f, 0.0f, 0.0f, 0.0f);
    WriteVec4Le(mvp_bytes + 16, 0.0f, 0.5f, 0.0f, 0.0f);
    WriteVec4Le(mvp_bytes + 32, 0.0f, 0.0f, 1.0f, 0.0f);
    WriteVec4Le(mvp_bytes + 48, 0.5f, 0.5f, 0.0f, 1.0f);
    HostBuffer ubo_mvp;
    ubo_mvp.Create(env.dev, sizeof(mvp_bytes));
    ubo_mvp.Upload(env.dev, mvp_bytes, sizeof(mvp_bytes));

    // UBO 1 (set 0, binding 1): scale = (0.5, 1.0, 0.25, 1.0).
    u8 scale_bytes[16]{};
    WriteVec4Le(scale_bytes, 0.5f, 1.0f, 0.25f, 1.0f);
    HostBuffer ubo_scale;
    ubo_scale.Create(env.dev, sizeof(scale_bytes));
    ubo_scale.Upload(env.dev, scale_bytes, sizeof(scale_bytes));

    // UBO 2 (set 1, binding 0): tint = (0.5, 0.75, 1.0, 1.0), gain = 2.0.
    u8 tint_bytes[32]{};
    WriteVec4Le(tint_bytes + 0, 0.5f, 0.75f, 1.0f, 1.0f);
    WriteFloatLe(tint_bytes + 16, 2.0f);
    HostBuffer ubo_tint;
    ubo_tint.Create(env.dev, sizeof(tint_bytes));
    ubo_tint.Upload(env.dev, tint_bytes, sizeof(tint_bytes));

    const gfx::VkDescriptorSetLayoutBinding dsl0_bindings[2] = {
        {0u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
        {1u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
    };
    const gfx::VkDescriptorSetLayoutBinding dsl1_bindings[1] = {
        {0u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
    };
    gfx::VkDescriptorSetLayout dsl0 = 0, dsl1 = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 2u, dsl0_bindings, &dsl0) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 1u, dsl1_bindings, &dsl1) == gfx::VkResult::Success);

    const gfx::VkDescriptorPoolSize pool_sz{gfx::VkDescriptorType::UniformBuffer, 4u};
    gfx::VkDescriptorPool dpool = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 4u, 1u, &pool_sz, &dpool) == gfx::VkResult::Success);

    const gfx::VkDescriptorSetLayout layouts[2] = {dsl0, dsl1};
    gfx::VkDescriptorSet dsets[2]{};
    EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 2u, layouts, dsets) == gfx::VkResult::Success);

    const gfx::VkWriteDescriptorSet writes[3] = {
        {dsets[0], 0u, gfx::VkDescriptorType::UniformBuffer, ubo_mvp.buf, 0u},
        {dsets[0], 1u, gfx::VkDescriptorType::UniformBuffer, ubo_scale.buf, 0u},
        {dsets[1], 0u, gfx::VkDescriptorType::UniformBuffer, ubo_tint.buf, 0u},
    };
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 3u, writes, 0u, nullptr) == gfx::VkResult::Success);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
    const gfx::VkRect2D area{{0, 0}, {16, 16}};
    const gfx::VkClearColorValue clear_zero{};
    EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, clear_zero) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdSetPrimitiveTopology(cb, 3u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Graphics, pl, 0u, 1u, &dsets[0]) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Graphics, pl, 1u, 1u, &dsets[1]) ==
                gfx::VkResult::Success);
    const u64 vb_off = 0u;
    EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &vb_off) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdDraw(cb, 6u, 1u, 0u, 0u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);

    // Top-left quadrant (2, 2) must remain cleared (0, 0, 0, 0) thanks to mvp transform.
    float tl[4]{};
    rt.ReadRgba32f(env.dev, 2u, 2u, tl);
    EXPECT_TRUE(Near(tl[0], 0.0f, 0.001f));
    EXPECT_TRUE(Near(tl[3], 0.0f, 0.001f));

    // Bottom-right quadrant (12, 12):
    //   v_data = (0.8*0.5, 0.4*1.0, 0.8*0.25, 1.0) = (0.4, 0.4, 0.2, 1.0)
    //   out    = v_data * (0.5, 0.75, 1.0, 1.0) * 2.0 = (0.4, 0.6, 0.4, 2.0)
    float br[4]{};
    rt.ReadRgba32f(env.dev, 12u, 12u, br);
    EXPECT_TRUE(Near(br[0], 0.40f, 0.005f));
    EXPECT_TRUE(Near(br[1], 0.60f, 0.005f));
    EXPECT_TRUE(Near(br[2], 0.40f, 0.005f));
    EXPECT_TRUE(Near(br[3], 2.00f, 0.005f));

    // Live UBO update between submissions: change tint=(1.0, 0.25, 0.5, 1.0), gain=1.0.
    WriteVec4Le(tint_bytes + 0, 1.0f, 0.25f, 0.5f, 1.0f);
    WriteFloatLe(tint_bytes + 16, 1.0f);
    ubo_tint.Upload(env.dev, tint_bytes, sizeof(tint_bytes));
    EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);

    rt.ReadRgba32f(env.dev, 12u, 12u, br);
    EXPECT_TRUE(Near(br[0], 0.40f, 0.005f));
    EXPECT_TRUE(Near(br[1], 0.10f, 0.005f));
    EXPECT_TRUE(Near(br[2], 0.10f, 0.005f));
    EXPECT_TRUE(Near(br[3], 1.00f, 0.005f));

    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);
    EXPECT_TRUE(gfx::VkFreeDescriptorSets(env.dev, dpool, 2u, dsets) == gfx::VkResult::Success);
    gfx::VkDestroyDescriptorPool(env.dev, dpool);
    gfx::VkDestroyDescriptorSetLayout(env.dev, dsl1);
    gfx::VkDestroyDescriptorSetLayout(env.dev, dsl0);
    ubo_tint.Destroy(env.dev);
    ubo_scale.Destroy(env.dev);
    ubo_mvp.Destroy(env.dev);
    vb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe);
    gfx::VkDestroyPipelineLayout(env.dev, pl);
    gfx::VkDestroyShaderModule(env.dev, fs_mod);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    rt.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ---------------------------------------------------------------------------
// 3. 2D texture sampling (Nearest & Bilinear, wrap modes) + pixel formats.
// ---------------------------------------------------------------------------
void TestTextureSamplingAndFormats()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    // Verify new formats advertise SampledImage | ColorAttachment | BlitSrc | BlitDst.
    gfx::VkFormatProperties fp_srgb{};
    gfx::VkFormatProperties fp_565{};
    EXPECT_TRUE(gfx::VkGetPhysicalDeviceFormatProperties(env.phys, gfx::internal::kVkFormatR8G8B8A8Srgb, &fp_srgb) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkGetPhysicalDeviceFormatProperties(env.phys, gfx::internal::kVkFormatR5G6B5UnormPack16,
                                                         &fp_565) == gfx::VkResult::Success);
    const duetos::u32 kExpectedFeatures = gfx::kFormatFeatureSampledImage | gfx::kFormatFeatureColorAttachment |
                                          gfx::kFormatFeatureTransferSrc | gfx::kFormatFeatureTransferDst;
    EXPECT_TRUE((fp_srgb.optimalTilingFeatures & kExpectedFeatures) == kExpectedFeatures);
    EXPECT_TRUE((fp_565.optimalTilingFeatures & kExpectedFeatures) == kExpectedFeatures);

    OffscreenTarget rt;
    rt.Create(env.dev, 4, 4, gfx::internal::kVkFormatR32G32B32A32Sfloat);

    const auto vs_spv = BuildPerspVaryingVS();
    const auto fs_imp_spv = BuildTextureSampleFS(0u, 0u, false);
    const auto fs_exp_spv = BuildTextureSampleFS(0u, 0u, true);
    gfx::VkShaderModule vs_mod = 0, fs_imp = 0, fs_exp = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, vs_spv.Data(), vs_spv.ByteSize(), &vs_mod) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_imp_spv.Data(), fs_imp_spv.ByteSize(), &fs_imp) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_exp_spv.Data(), fs_exp_spv.ByteSize(), &fs_exp) ==
                gfx::VkResult::Success);

    gfx::VkPipelineLayout pl = 0;
    gfx::VkPipeline pipe_imp = 0, pipe_exp = 0;
    EXPECT_TRUE(gfx::VkCreatePipelineLayout(env.dev, &pl) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_imp, &pipe_imp) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_exp, &pipe_exp) == gfx::VkResult::Success);

    const gfx::VkVertexBindingDuet vbind{0u, 32u};
    const gfx::VkVertexAttributeDuet vattrs[2] = {
        {0u, 0u, 0u, 16u},
        {1u, 0u, 16u, 16u},
    };
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_imp, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_exp, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    HostBuffer vb;
    vb.Create(env.dev, 3 * 32);

    // 2x2 RGBA8 texture: (0,0)=Red, (1,0)=Green, (0,1)=Blue, (1,1)=Yellow.
    OffscreenTarget tex_rgba;
    tex_rgba.Create(env.dev, 2, 2, gfx::internal::kVkFormatR8G8B8A8Unorm);
    const u8 rgba_px[16] = {
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
    };
    tex_rgba.Upload(env.dev, rgba_px, sizeof(rgba_px));

    // Samplers covering Nearest/Linear + ClampToEdge/Repeat/MirroredRepeat.
    gfx::VkSampler smp_near_clamp = 0, smp_near_repeat = 0, smp_near_mirror = 0;
    gfx::VkSampler smp_lin_clamp = 0, smp_lin_repeat = 0;
    const gfx::VkSamplerCreateInfo ci_nc{gfx::VkFilter::Nearest, gfx::VkFilter::Nearest,
                                         gfx::VkSamplerAddressMode::ClampToEdge, gfx::VkSamplerAddressMode::ClampToEdge,
                                         gfx::VkSamplerAddressMode::ClampToEdge};
    const gfx::VkSamplerCreateInfo ci_nr{gfx::VkFilter::Nearest, gfx::VkFilter::Nearest,
                                         gfx::VkSamplerAddressMode::Repeat, gfx::VkSamplerAddressMode::Repeat,
                                         gfx::VkSamplerAddressMode::Repeat};
    const gfx::VkSamplerCreateInfo ci_nm{
        gfx::VkFilter::Nearest, gfx::VkFilter::Nearest, gfx::VkSamplerAddressMode::MirroredRepeat,
        gfx::VkSamplerAddressMode::MirroredRepeat, gfx::VkSamplerAddressMode::MirroredRepeat};
    const gfx::VkSamplerCreateInfo ci_lc{gfx::VkFilter::Linear, gfx::VkFilter::Linear,
                                         gfx::VkSamplerAddressMode::ClampToEdge, gfx::VkSamplerAddressMode::ClampToEdge,
                                         gfx::VkSamplerAddressMode::ClampToEdge};
    const gfx::VkSamplerCreateInfo ci_lr{gfx::VkFilter::Linear, gfx::VkFilter::Linear,
                                         gfx::VkSamplerAddressMode::Repeat, gfx::VkSamplerAddressMode::Repeat,
                                         gfx::VkSamplerAddressMode::Repeat};
    EXPECT_TRUE(gfx::VkCreateSampler(env.dev, &ci_nc, &smp_near_clamp) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateSampler(env.dev, &ci_nr, &smp_near_repeat) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateSampler(env.dev, &ci_nm, &smp_near_mirror) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateSampler(env.dev, &ci_lc, &smp_lin_clamp) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateSampler(env.dev, &ci_lr, &smp_lin_repeat) == gfx::VkResult::Success);

    const gfx::VkDescriptorSetLayoutBinding dsl_bind{0u, gfx::VkDescriptorType::CombinedImageSampler, 1u, 0xFFu};
    gfx::VkDescriptorSetLayout dsl = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 1u, &dsl_bind, &dsl) == gfx::VkResult::Success);
    const gfx::VkDescriptorPoolSize psz{gfx::VkDescriptorType::CombinedImageSampler, 2u};
    gfx::VkDescriptorPool dpool = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 2u, 1u, &psz, &dpool) == gfx::VkResult::Success);
    gfx::VkDescriptorSet dset = 0;
    EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 1u, &dsl, &dset) == gfx::VkResult::Success);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_TRUE(gfx::VkAllocateCommandBuffers(env.dev, env.pool, 1u, &cb) == gfx::VkResult::Success);

    auto draw_sample = [&](gfx::VkPipeline p, gfx::VkImageView view, gfx::VkSampler smp, float u, float v, float out[4])
    {
        const gfx::VkWriteDescriptorSet w{dset, 0u, gfx::VkDescriptorType::CombinedImageSampler, view, smp};
        EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 1u, &w, 0u, nullptr) == gfx::VkResult::Success);
        u8 tri[3 * 32]{};
        FillFullscreenTriWithConstantAttr(tri, u, v, 0.0f, 1.0f);
        vb.Upload(env.dev, tri, sizeof(tri));
        EXPECT_TRUE(gfx::VkResetCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        const gfx::VkRect2D area{{0, 0}, {4, 4}};
        const gfx::VkClearColorValue cz{};
        EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, rt.rp, rt.fb, area, cz) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdSetPrimitiveTopology(cb, 3u) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, p) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Graphics, pl, 0u, 1u, &dset) ==
                    gfx::VkResult::Success);
        const u64 vb_off = 0u;
        EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &vb_off) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);
        rt.ReadRgba32f(env.dev, 1u, 1u, out);
    };

    float px[4]{};
    // Nearest + ClampToEdge
    draw_sample(pipe_imp, tex_rgba.view, smp_near_clamp, 0.25f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 1.0f) && Near(px[1], 0.0f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_near_clamp, 0.75f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 0.0f) && Near(px[1], 1.0f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_near_clamp, 1.25f, 0.25f, px); // clamps to right edge = Green
    EXPECT_TRUE(Near(px[0], 0.0f) && Near(px[1], 1.0f) && Near(px[2], 0.0f));

    // Nearest + Repeat
    draw_sample(pipe_imp, tex_rgba.view, smp_near_repeat, 1.25f, 0.25f, px); // wraps to 0.25 = Red
    EXPECT_TRUE(Near(px[0], 1.0f) && Near(px[1], 0.0f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_near_repeat, -0.25f, 0.25f, px); // wraps to 0.75 = Green
    EXPECT_TRUE(Near(px[0], 0.0f) && Near(px[1], 1.0f) && Near(px[2], 0.0f));

    // Nearest + MirroredRepeat
    draw_sample(pipe_imp, tex_rgba.view, smp_near_mirror, 0.25f, 0.25f, px); // 0.25 -> Red
    EXPECT_TRUE(Near(px[0], 1.0f) && Near(px[1], 0.0f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_near_mirror, 1.25f, 0.25f, px); // reflects to 0.75 -> Green
    EXPECT_TRUE(Near(px[0], 0.0f) && Near(px[1], 1.0f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_near_mirror, 1.75f, 0.25f, px); // reflects to 0.25 -> Red
    EXPECT_TRUE(Near(px[0], 1.0f) && Near(px[1], 0.0f) && Near(px[2], 0.0f));

    // Bilinear + ClampToEdge vs Bilinear + Repeat
    draw_sample(pipe_imp, tex_rgba.view, smp_lin_clamp, 0.50f, 0.25f, px); // 50% Red + 50% Green
    EXPECT_TRUE(Near(px[0], 0.5f) && Near(px[1], 0.5f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_lin_clamp, 0.00f, 0.25f, px); // ClampToEdge at u=0 -> pure Red
    EXPECT_TRUE(Near(px[0], 1.0f) && Near(px[1], 0.0f) && Near(px[2], 0.0f));
    draw_sample(pipe_imp, tex_rgba.view, smp_lin_repeat, 0.00f, 0.25f, px); // Repeat at seam u=0 -> 50% Red + 50% Green
    EXPECT_TRUE(Near(px[0], 0.5f) && Near(px[1], 0.5f) && Near(px[2], 0.0f));

    // Explicit LOD sampling at center (0.5, 0.5) -> average of Red, Green, Blue, Yellow = (0.5, 0.5, 0.25, 1.0)
    draw_sample(pipe_exp, tex_rgba.view, smp_lin_clamp, 0.50f, 0.50f, px);
    EXPECT_TRUE(Near(px[0], 0.5f) && Near(px[1], 0.5f) && Near(px[2], 0.25f) && Near(px[3], 1.0f));

    // BGRA8 format sampling: byte order [B, G, R, A]
    OffscreenTarget tex_bgra;
    tex_bgra.Create(env.dev, 2, 2, gfx::internal::kVkFormatB8G8R8A8Unorm);
    const u8 bgra_px[16] = {
        255, 0, 64, 255, 0, 128, 255, 255, 0, 0, 0, 255, 0, 0, 0, 255,
    };
    tex_bgra.Upload(env.dev, bgra_px, sizeof(bgra_px));
    draw_sample(pipe_imp, tex_bgra.view, smp_near_clamp, 0.25f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 64.0f / 255.0f) && Near(px[1], 0.0f) && Near(px[2], 1.0f));

    // RGBA8_SRGB format sampling: sRGB 188 decodes to ~0.5029 linear; alpha stays linear 128/255.
    OffscreenTarget tex_srgb;
    tex_srgb.Create(env.dev, 2, 2, gfx::internal::kVkFormatR8G8B8A8Srgb);
    const u8 srgb_px[16] = {
        188, 0, 255, 128, 0, 188, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255,
    };
    tex_srgb.Upload(env.dev, srgb_px, sizeof(srgb_px));
    draw_sample(pipe_imp, tex_srgb.view, smp_near_clamp, 0.25f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 0.5029f, 0.01f));
    EXPECT_TRUE(Near(px[1], 0.0f, 0.005f));
    EXPECT_TRUE(Near(px[2], 1.0f, 0.005f));
    EXPECT_TRUE(Near(px[3], 128.0f / 255.0f, 0.01f));
    // Bilinear filtering in linear space between (188,0,255) and (0,188,0) -> (~0.2514, ~0.2514, 0.5)
    draw_sample(pipe_imp, tex_srgb.view, smp_lin_clamp, 0.50f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 0.2514f, 0.01f));
    EXPECT_TRUE(Near(px[1], 0.2514f, 0.01f));
    EXPECT_TRUE(Near(px[2], 0.50f, 0.01f));

    // RGB565 format sampling: packed LE (r5=31, g6=32, b5=0) = 0xFC00, (r5=0, g6=63, b5=31) = 0x07FF.
    OffscreenTarget tex_565;
    tex_565.Create(env.dev, 2, 2, gfx::internal::kVkFormatR5G6B5UnormPack16);
    const u8 px_565[8] = {
        0x00u, 0xFCu, 0xFFu, 0x07u, 0x00u, 0x00u, 0xFFu, 0xFFu,
    };
    tex_565.Upload(env.dev, px_565, sizeof(px_565));
    draw_sample(pipe_imp, tex_565.view, smp_near_clamp, 0.25f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 1.0f, 0.01f));
    EXPECT_TRUE(Near(px[1], 32.0f / 63.0f, 0.01f));
    EXPECT_TRUE(Near(px[2], 0.0f, 0.01f));
    EXPECT_TRUE(Near(px[3], 1.0f, 0.01f));

    // R8 format sampling: 1 byte per texel, G=0, B=0, A=1.
    OffscreenTarget tex_r8;
    tex_r8.Create(env.dev, 2, 2, gfx::internal::kVkFormatR8Unorm);
    const u8 px_r8[4] = {0x40u, 0xC0u, 0x00u, 0xFFu};
    tex_r8.Upload(env.dev, px_r8, sizeof(px_r8));
    draw_sample(pipe_imp, tex_r8.view, smp_near_clamp, 0.75f, 0.25f, px);
    EXPECT_TRUE(Near(px[0], 192.0f / 255.0f, 0.01f));
    EXPECT_TRUE(Near(px[1], 0.0f, 0.005f));
    EXPECT_TRUE(Near(px[2], 0.0f, 0.005f));
    EXPECT_TRUE(Near(px[3], 1.0f, 0.005f));
    draw_sample(pipe_imp, tex_r8.view, smp_lin_clamp, 0.50f, 0.25f, px); // (64+192)/(2*255) = 128/255
    EXPECT_TRUE(Near(px[0], 128.0f / 255.0f, 0.01f));

    // Render-target encode verification for RGBA8_SRGB and RGB565.
    const auto fs_pass_spv = BuildVaryingPassFS();
    gfx::VkShaderModule fs_pass = 0;
    gfx::VkPipeline pipe_pass = 0;
    EXPECT_TRUE(gfx::VkCreateShaderModule(env.dev, fs_pass_spv.Data(), fs_pass_spv.ByteSize(), &fs_pass) ==
                gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateGraphicsPipeline(env.dev, pl, vs_mod, fs_pass, &pipe_pass) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkSetVertexInputDuet(pipe_pass, &vbind, 1u, vattrs, 2u) == gfx::VkResult::Success);

    OffscreenTarget rt_srgb;
    rt_srgb.Create(env.dev, 4, 4, gfx::internal::kVkFormatR8G8B8A8Srgb);
    OffscreenTarget rt_565;
    rt_565.Create(env.dev, 4, 4, gfx::internal::kVkFormatR5G6B5UnormPack16);

    u8 tri_lin[3 * 32]{};
    FillFullscreenTriWithConstantAttr(tri_lin, 0.5f, 0.25f, 1.0f, 1.0f);
    vb.Upload(env.dev, tri_lin, sizeof(tri_lin));

    const gfx::VkRect2D area4{{0, 0}, {4, 4}};
    const gfx::VkClearColorValue cz{};
    const u64 vb_off = 0u;
    for (OffscreenTarget* dst_rt : {&rt_srgb, &rt_565})
    {
        EXPECT_TRUE(gfx::VkResetCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkBeginCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBeginRenderPass(cb, dst_rt->rp, dst_rt->fb, area4, cz) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdSetPrimitiveTopology(cb, 3u) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe_pass) ==
                    gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb.buf, &vb_off) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkCmdEndRenderPass(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkEndCommandBuffer(cb) == gfx::VkResult::Success);
        EXPECT_TRUE(gfx::VkQueueSubmit(env.queue, 1u, &cb, 0u) == gfx::VkResult::Success);
    }

    const auto srgb_out = rt_srgb.ReadBytes(env.dev);
    const std::size_t p11_4 = (1u * 4u + 1u) * 4u;
    EXPECT_EQ(srgb_out[p11_4 + 0], static_cast<u8>(188u));
    EXPECT_EQ(srgb_out[p11_4 + 1], static_cast<u8>(137u));
    EXPECT_EQ(srgb_out[p11_4 + 2], static_cast<u8>(255u));
    EXPECT_EQ(srgb_out[p11_4 + 3], static_cast<u8>(255u));

    const auto out_565 = rt_565.ReadBytes(env.dev);
    const std::size_t p11_2 = (1u * 4u + 1u) * 2u;
    EXPECT_EQ(ReadLe16(out_565.data() + p11_2), static_cast<u16>(0x821Fu));

    rt_565.Destroy(env.dev);
    rt_srgb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe_pass);
    gfx::VkDestroyShaderModule(env.dev, fs_pass);
    tex_r8.Destroy(env.dev);
    tex_565.Destroy(env.dev);
    tex_srgb.Destroy(env.dev);
    tex_bgra.Destroy(env.dev);
    tex_rgba.Destroy(env.dev);
    gfx::VkFreeCommandBuffers(env.dev, env.pool, 1u, &cb);
    EXPECT_TRUE(gfx::VkFreeDescriptorSets(env.dev, dpool, 1u, &dset) == gfx::VkResult::Success);
    gfx::VkDestroyDescriptorPool(env.dev, dpool);
    gfx::VkDestroyDescriptorSetLayout(env.dev, dsl);
    gfx::VkDestroySampler(env.dev, smp_lin_repeat);
    gfx::VkDestroySampler(env.dev, smp_lin_clamp);
    gfx::VkDestroySampler(env.dev, smp_near_mirror);
    gfx::VkDestroySampler(env.dev, smp_near_repeat);
    gfx::VkDestroySampler(env.dev, smp_near_clamp);
    vb.Destroy(env.dev);
    gfx::VkDestroyPipeline(env.dev, pipe_exp);
    gfx::VkDestroyPipeline(env.dev, pipe_imp);
    gfx::VkDestroyPipelineLayout(env.dev, pl);
    gfx::VkDestroyShaderModule(env.dev, fs_exp);
    gfx::VkDestroyShaderModule(env.dev, fs_imp);
    gfx::VkDestroyShaderModule(env.dev, vs_mod);
    rt.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

// ---------------------------------------------------------------------------
// 4. Out-of-bounds UBO and sampler fail-safe handling.
// ---------------------------------------------------------------------------
void TestOutOfBoundsUboAndSamplerFailSafe()
{
    const int64_t live_before = g_live_kmallocs.load(std::memory_order_relaxed);
    VkTestEnv env;
    env.Init();

    // Direct SPIR-V UBO OOB checks:
    //   a) Fixed-size array OOB (idx=5 on float[4]) must read 0.0f, NOT arr[0].
    //   b) Huge overflowing index (0x40000001u) must read 0.0f, NOT wrap to arr[0].
    //   c) Truncated UBO buffer (16 B bound, reading idx=2 at offset 32) must read 0.0f.
    //   d) Out-of-range DescriptorSet=9 / Binding=256 must read 0.0f, NOT alias (0, 0).
    u8 ubo_data[64]{};
    WriteFloatLe(ubo_data + 0, 42.0f);
    WriteFloatLe(ubo_data + 16, 13.0f);
    WriteFloatLe(ubo_data + 32, 99.0f);
    WriteFloatLe(ubo_data + 48, 7.0f);

    auto run_ubo_case = [&](u32 dset, u32 dbind, u32 idx, const u8* buf, u32 buf_sz) -> float
    {
        const auto spv = BuildOobUboArrayFS(dset, dbind, idx);
        auto prog = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(spv.Data(), spv.WordCount(), prog.get()));
        spirv::BindDescriptorBuffer(prog.get(), 0u, 0u, buf, buf_sz);
        spirv::ResetIO(prog.get());
        EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));
        u32 out_bits[4]{};
        EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, out_bits, sizeof(out_bits)));
        return BitsToFloat(out_bits[0]);
    };

    // Sanity: in-bounds index 2 reads 99.0f.
    EXPECT_TRUE(Near(run_ubo_case(0u, 0u, 2u, ubo_data, sizeof(ubo_data)), 99.0f, 0.001f));
    // OOB fixed-size array index 5 -> 0.0f (must not alias arr[0] == 42.0f).
    EXPECT_TRUE(Near(run_ubo_case(0u, 0u, 5u, ubo_data, sizeof(ubo_data)), 0.0f, 0.001f));
    // Overflowing index 0x40000001u (0x40000001 * 16 wraps u32 to 16) -> 0.0f.
    EXPECT_TRUE(Near(run_ubo_case(0u, 0u, 0x40000001u, ubo_data, sizeof(ubo_data)), 0.0f, 0.001f));
    // Truncated 16-byte buffer reading offset 32 (idx=2) -> 0.0f.
    EXPECT_TRUE(Near(run_ubo_case(0u, 0u, 2u, ubo_data, 16u), 0.0f, 0.001f));
    // Out-of-range DescriptorSet=9 and Binding=256 -> 0.0f (must not alias (0, 0)).
    EXPECT_TRUE(Near(run_ubo_case(9u, 0u, 0u, ubo_data, sizeof(ubo_data)), 0.0f, 0.001f));
    EXPECT_TRUE(Near(run_ubo_case(0u, 256u, 0u, ubo_data, sizeof(ubo_data)), 0.0f, 0.001f));

    // Sampler fail-safe cases:
    //   a) Unbound sampler -> opaque black (0, 0, 0, 1).
    //   b) OOB binding=256 while binding=0 holds a live red texture -> opaque black (0, 0, 0, 1).
    //   c) Destroyed image handle -> opaque black (0, 0, 0, 1).
    //   d) Unbound-memory image handle -> opaque black (0, 0, 0, 1).
    //   e) NaN / +Inf UV coordinates -> finite result, no crash.
    OffscreenTarget live_red;
    live_red.Create(env.dev, 2, 2, gfx::internal::kVkFormatR8G8B8A8Unorm);
    const u8 red_px[16] = {255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255};
    live_red.Upload(env.dev, red_px, sizeof(red_px));

    auto run_sampler_case = [&](u32 dset, u32 dbind, u64 bound_handle, float u, float v, float out[4])
    {
        const auto spv = BuildTextureSampleFS(dset, dbind, false);
        auto prog = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(spv.Data(), spv.WordCount(), prog.get()));
        spirv::BindDescriptor(prog.get(), 0u, 0u, bound_handle);
        spirv::ResetIO(prog.get());
        const u32 uv_in[4] = {FloatBits(u), FloatBits(v), 0u, FloatBits(1.0f)};
        EXPECT_TRUE(spirv::WriteInputLocation(prog.get(), 0u, uv_in, sizeof(uv_in)));
        EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));
        u32 out_bits[4]{};
        EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, out_bits, sizeof(out_bits)));
        for (u32 c = 0; c < 4u; ++c)
            out[c] = BitsToFloat(out_bits[c]);
    };

    float res[4]{};
    // Sanity: bound live red texture at (0, 0) returns Red (1, 0, 0, 1).
    run_sampler_case(0u, 0u, live_red.view, 0.5f, 0.5f, res);
    EXPECT_TRUE(Near(res[0], 1.0f) && Near(res[3], 1.0f));

    // Unbound descriptor -> (0, 0, 0, 1).
    run_sampler_case(0u, 0u, 0u, 0.5f, 0.5f, res);
    EXPECT_TRUE(Near(res[0], 0.0f) && Near(res[1], 0.0f) && Near(res[2], 0.0f) && Near(res[3], 1.0f));

    // Binding 256 (must NOT wrap 256 & 0xFF == 0 onto live_red!) -> (0, 0, 0, 1).
    run_sampler_case(0u, 256u, live_red.view, 0.5f, 0.5f, res);
    EXPECT_TRUE(Near(res[0], 0.0f) && Near(res[1], 0.0f) && Near(res[2], 0.0f) && Near(res[3], 1.0f));

    // Image with no memory bound -> (0, 0, 0, 1).
    gfx::VkImage noback_img = 0;
    EXPECT_TRUE(gfx::VkCreateImageWithFormat(env.dev, gfx::VkExtent3D{2, 2, 1}, gfx::internal::kVkFormatR8G8B8A8Unorm,
                                             0u, &noback_img) == gfx::VkResult::Success);
    run_sampler_case(0u, 0u, noback_img, 0.5f, 0.5f, res);
    EXPECT_TRUE(Near(res[0], 0.0f) && Near(res[1], 0.0f) && Near(res[2], 0.0f) && Near(res[3], 1.0f));
    gfx::VkDestroyImage(env.dev, noback_img);

    // Destroyed image handle -> (0, 0, 0, 1).
    run_sampler_case(0u, 0u, noback_img, 0.5f, 0.5f, res);
    EXPECT_TRUE(Near(res[0], 0.0f) && Near(res[1], 0.0f) && Near(res[2], 0.0f) && Near(res[3], 1.0f));

    // NaN / +Inf UV coordinates -> finite texel from (0, 0) without NaN propagation.
    u32 nan_rgba[4]{};
    EXPECT_TRUE(gfx::internal::SampleImageSf32(live_red.view, 0x7FC00000u, 0x7F800000u, nan_rgba,
                                               gfx::internal::SamplerAddressMode::Repeat,
                                               gfx::internal::SamplerAddressMode::MirroredRepeat, 1u));
    EXPECT_TRUE(Near(BitsToFloat(nan_rgba[0]), 1.0f) && Near(BitsToFloat(nan_rgba[3]), 1.0f));

    live_red.Destroy(env.dev);
    env.Destroy();
    CheckZeroLeaks(live_before);
}


// ---------------------------------------------------------------------------
// LG-vulkan-d2d: swapchain tracks every acquired image (B56) and
// VkUpdateDescriptorSets applies descriptor copies (B57).
// ---------------------------------------------------------------------------
void TestSwapchainMultiAcquire()
{
    const int64_t live_before = g_live_kmallocs.load();
    VkTestEnv env;
    env.Init();
    gfx::VkSurfaceKHR surface = 0;
    EXPECT_TRUE(gfx::VkCreateDuetSurfaceKHR(env.inst, &surface) == gfx::VkResult::Success);
    gfx::VkSwapchainKHR sc = 0;
    EXPECT_TRUE(gfx::VkCreateSwapchainKHR(env.dev, surface, 3u, gfx::VkExtent2D{1, 1}, &sc) == gfx::VkResult::Success);

    // Invalid sync handles must fail BEFORE committing acquired_mask or counters.
    gfx::VkFence fence = 0;
    gfx::VkSemaphore sem = 0;
    EXPECT_TRUE(gfx::VkCreateFence(env.dev, false, &fence) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkCreateSemaphore(env.dev, &sem) == gfx::VkResult::Success);
    const u32 acq_before_bad = gfx::internal::g_swapchain_acquires;
    u32 bad_idx = 77u;
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, 0, 0xDEADBEEFull, &bad_idx) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, 0xDEADBEEFull, 0, &bad_idx) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_EQ(bad_idx, 77u);
    EXPECT_EQ(gfx::internal::g_swapchain_acquires, acq_before_bad);

    // Acquire A, acquire B, present A, present B: both must succeed.
    u32 a = 99, b = 99, c = 99;
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, sem, fence, &a) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, fence) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::internal::ConsumeSemaphoreInternal(sem));
    EXPECT_TRUE(gfx::VkResetFences(env.dev, 1u, &fence) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, 0, 0, &b) == gfx::VkResult::Success);
    EXPECT_TRUE(a != b);
    EXPECT_TRUE(gfx::VkQueuePresentKHR(env.queue, sc, a) == gfx::VkResult::Success);
    // A is released; presenting it again without a new acquire must fail.
    EXPECT_TRUE(gfx::VkQueuePresentKHR(env.queue, sc, a) == gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkQueuePresentKHR(env.queue, sc, b) == gfx::VkResult::Success);

    // Hold all three images: a fourth acquire has nothing to hand out and must
    // leave output, fence, semaphore, and acquire counter unchanged.
    u32 held[3] = {};
    for (u32 i = 0; i < 3u; ++i)
        EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, 0, 0, &held[i]) == gfx::VkResult::Success);
    EXPECT_TRUE(held[0] != held[1] && held[1] != held[2] && held[0] != held[2]);
    const u32 acq_before_full = gfx::internal::g_swapchain_acquires;
    c = 88u;
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, sem, fence, &c) == gfx::VkResult::NotReady);
    EXPECT_EQ(c, 88u);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, fence) == gfx::VkResult::NotReady);
    EXPECT_FALSE(gfx::internal::SemaphoreIsSignalled(sem));
    EXPECT_EQ(gfx::internal::g_swapchain_acquires, acq_before_full);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 1000000u, sem, fence, &c) == gfx::VkResult::Timeout);
    EXPECT_EQ(c, 88u);
    EXPECT_TRUE(gfx::VkGetFenceStatus(env.dev, fence) == gfx::VkResult::NotReady);
    EXPECT_FALSE(gfx::internal::SemaphoreIsSignalled(sem));
    EXPECT_EQ(gfx::internal::g_swapchain_acquires, acq_before_full);

    // Presenting one frees exactly that image for the next acquire.
    EXPECT_TRUE(gfx::VkQueuePresentKHR(env.queue, sc, held[1]) == gfx::VkResult::Success);
    EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc, 0, 0, 0, &c) == gfx::VkResult::Success);
    EXPECT_EQ(c, held[1]);

    // Destroying a swapchain while all 3 images are held and recreating it must
    // start with a clean acquired_mask (all 3 images acquirable again).
    gfx::VkDestroySwapchainKHR(env.dev, sc);
    gfx::VkSwapchainKHR sc2 = 0;
    EXPECT_TRUE(gfx::VkCreateSwapchainKHR(env.dev, surface, 3u, gfx::VkExtent2D{1, 1}, &sc2) == gfx::VkResult::Success);
    for (u32 i = 0; i < 3u; ++i)
        EXPECT_TRUE(gfx::VkAcquireNextImageKHR(env.dev, sc2, 0, 0, 0, &held[i]) == gfx::VkResult::Success);
    EXPECT_TRUE(held[0] != held[1] && held[1] != held[2] && held[0] != held[2]);
    gfx::VkDestroySwapchainKHR(env.dev, sc2);

    gfx::VkDestroySemaphore(env.dev, sem);
    gfx::VkDestroyFence(env.dev, fence);
    gfx::VkDestroySurfaceKHR(env.inst, surface);
    env.Destroy();
    CheckZeroLeaks(live_before);
}

void TestDescriptorCopies()
{
    const int64_t live_before = g_live_kmallocs.load();
    auto proc_a = std::make_unique<duetos::core::Process>();
    auto proc_b = std::make_unique<duetos::core::Process>();
    proc_a->pid = 41u;
    proc_b->pid = 42u;
    g_host_current_process = proc_a.get();

    VkTestEnv env;
    env.Init();
    // Compatible layout: bindings 0,2 = UniformBuffer; bindings 1,3 = CombinedImageSampler.
    const gfx::VkDescriptorSetLayoutBinding bind[4] = {
        {0u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
        {1u, gfx::VkDescriptorType::CombinedImageSampler, 1u, 0xFFu},
        {2u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
        {3u, gfx::VkDescriptorType::CombinedImageSampler, 1u, 0xFFu},
    };
    gfx::VkDescriptorSetLayout dsl = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 4u, bind, &dsl) == gfx::VkResult::Success);
    // Homogeneous UBO layout for overlapping self-copy (forward & backward).
    const gfx::VkDescriptorSetLayoutBinding ubo_bind[3] = {
        {0u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
        {1u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
        {2u, gfx::VkDescriptorType::UniformBuffer, 1u, 0xFFu},
    };
    gfx::VkDescriptorSetLayout ubo_dsl = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorSetLayout(env.dev, 3u, ubo_bind, &ubo_dsl) == gfx::VkResult::Success);

    const gfx::VkDescriptorPoolSize psz[2] = {{gfx::VkDescriptorType::UniformBuffer, 8u},
                                              {gfx::VkDescriptorType::CombinedImageSampler, 8u}};
    gfx::VkDescriptorPool dpool = 0;
    EXPECT_TRUE(gfx::VkCreateDescriptorPool(env.dev, 4u, 2u, psz, &dpool) == gfx::VkResult::Success);
    gfx::VkDescriptorSetLayout layouts[4] = {dsl, dsl, ubo_dsl, dsl};
    gfx::VkDescriptorSet sets[4]{};
    EXPECT_TRUE(gfx::VkAllocateDescriptorSets(env.dev, dpool, 4u, layouts, sets) == gfx::VkResult::Success);

    // Destroy layouts after allocating sets: snapshotted metadata must remain valid.
    gfx::VkDestroyDescriptorSetLayout(env.dev, dsl);
    gfx::VkDestroyDescriptorSetLayout(env.dev, ubo_dsl);

    // Combined writes + copies in ONE VkUpdateDescriptorSets call (writes run first):
    // write bindings 0..1 of set 0, then copy 0..1 -> 2..3 of set 1 (matching types).
    const gfx::VkWriteDescriptorSet writes[2] = {
        {sets[0], 0u, gfx::VkDescriptorType::UniformBuffer, 0x111u, 0u},
        {sets[0], 1u, gfx::VkDescriptorType::CombinedImageSampler, 0x222u, 0x333u},
    };
    const gfx::VkCopyDescriptorSet copy_ok{sets[0], 0u, sets[1], 2u, 2u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 2u, writes, 1u, &copy_ok) == gfx::VkResult::Success);
    const auto& dst = gfx::internal::g_desc_set_data[gfx::internal::SlotOf(sets[1], gfx::internal::kDescSetBase)];
    EXPECT_EQ(dst.bindings[2].handle, 0x111u);
    EXPECT_EQ(dst.bindings[2].type, static_cast<u32>(gfx::VkDescriptorType::UniformBuffer));
    EXPECT_EQ(dst.bindings[3].handle, 0x222u);
    EXPECT_EQ(dst.bindings[3].sampler_handle, 0x333u);
    EXPECT_EQ(dst.bindings[3].type, static_cast<u32>(gfx::VkDescriptorType::CombinedImageSampler));
    EXPECT_EQ(dst.bindings[0].handle, 0u);

    // descriptorCount == 0 succeeds without bumping write counters.
    const u32 set_writes_before = dst.writes;
    const u32 global_writes_before = gfx::internal::g_descriptor_writes;
    const gfx::VkCopyDescriptorSet zero_copy{sets[0], 0u, sets[1], 0u, 0u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &zero_copy) == gfx::VkResult::Success);
    EXPECT_EQ(dst.writes, set_writes_before);
    EXPECT_EQ(gfx::internal::g_descriptor_writes, global_writes_before);

    // Type mismatch (0..1 [UBO, CIS] -> 1..2 [CIS, UBO]) must fail and leave
    // destination bindings and write counters completely untouched.
    const gfx::VkCopyDescriptorSet bad_type{sets[0], 0u, sets[1], 1u, 2u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &bad_type) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_EQ(dst.bindings[1].handle, 0u);
    EXPECT_EQ(dst.bindings[1].type, static_cast<u32>(gfx::VkDescriptorType::CombinedImageSampler));
    EXPECT_EQ(dst.declared_types[1], static_cast<u32>(gfx::VkDescriptorType::CombinedImageSampler));
    EXPECT_EQ(dst.bindings[2].handle, 0x111u);
    EXPECT_EQ(dst.writes, set_writes_before);
    EXPECT_EQ(gfx::internal::g_descriptor_writes, global_writes_before);

    // Undeclared binding (binding 4 is not in layout) must fail and leave dst untouched.
    const gfx::VkCopyDescriptorSet undeclared{sets[0], 0u, sets[1], 4u, 1u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &undeclared) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_EQ(dst.bindings[4].handle, 0u);
    EXPECT_EQ(dst.writes, set_writes_before);

    // Overlapping self-copy (forward 0..1 -> 1..2, then backward 1..2 -> 0..1).
    const gfx::VkWriteDescriptorSet ubo_w[3] = {
        {sets[2], 0u, gfx::VkDescriptorType::UniformBuffer, 0xA0u, 0u},
        {sets[2], 1u, gfx::VkDescriptorType::UniformBuffer, 0xB0u, 0u},
        {sets[2], 2u, gfx::VkDescriptorType::UniformBuffer, 0xC0u, 0u},
    };
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 3u, ubo_w, 0u, nullptr) == gfx::VkResult::Success);
    const gfx::VkCopyDescriptorSet self_fwd{sets[2], 0u, sets[2], 1u, 2u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &self_fwd) == gfx::VkResult::Success);
    const auto& self_rec = gfx::internal::g_desc_set_data[gfx::internal::SlotOf(sets[2], gfx::internal::kDescSetBase)];
    EXPECT_EQ(self_rec.bindings[0].handle, 0xA0u);
    EXPECT_EQ(self_rec.bindings[1].handle, 0xA0u);
    EXPECT_EQ(self_rec.bindings[2].handle, 0xB0u);
    const gfx::VkWriteDescriptorSet ubo_w2{sets[2], 2u, gfx::VkDescriptorType::UniformBuffer, 0xD0u, 0u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 1u, &ubo_w2, 0u, nullptr) == gfx::VkResult::Success);
    const gfx::VkCopyDescriptorSet self_bwd{sets[2], 1u, sets[2], 0u, 2u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &self_bwd) == gfx::VkResult::Success);
    EXPECT_EQ(self_rec.bindings[0].handle, 0xA0u);
    EXPECT_EQ(self_rec.bindings[1].handle, 0xD0u);
    EXPECT_EQ(self_rec.bindings[2].handle, 0xD0u);

    // Out-of-bounds, UINT32_MAX overflow, null copies pointer, freed in-range
    // handle, and cross-PID caller isolation must all fail closed.
    const gfx::VkCopyDescriptorSet too_far{sets[0], 0u, sets[1], gfx::kMaxDescriptorBindings - 1u, 2u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &too_far) ==
                gfx::VkResult::ErrorInitializationFailed);
    const gfx::VkCopyDescriptorSet ovf_src{sets[0], 0xFFFFFFFFu, sets[1], 0u, 1u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &ovf_src) ==
                gfx::VkResult::ErrorInitializationFailed);
    const gfx::VkCopyDescriptorSet ovf_cnt{sets[0], 1u, sets[1], 1u, 0xFFFFFFFFu};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &ovf_cnt) ==
                gfx::VkResult::ErrorInitializationFailed);
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, nullptr) ==
                gfx::VkResult::ErrorInitializationFailed);

    const gfx::VkDescriptorSet freed_set = sets[3];
    EXPECT_TRUE(gfx::VkFreeDescriptorSets(env.dev, dpool, 1u, &freed_set) == gfx::VkResult::Success);
    const gfx::VkCopyDescriptorSet from_freed{freed_set, 0u, sets[1], 0u, 1u};
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &from_freed) ==
                gfx::VkResult::ErrorInitializationFailed);

    // Foreign PID cannot copy from or into proc_a's descriptor sets.
    g_host_current_process = proc_b.get();
    EXPECT_TRUE(gfx::VkUpdateDescriptorSets(env.dev, 0u, nullptr, 1u, &copy_ok) ==
                gfx::VkResult::ErrorInitializationFailed);
    g_host_current_process = proc_a.get();

    gfx::VkDestroyDescriptorPool(env.dev, dpool);
    env.Destroy();
    g_host_current_process = nullptr;
    CheckZeroLeaks(live_before);
}
} // namespace

int main()
{
    TestPerspectiveCorrectVaryingInterpolation();
    TestDescriptorSetUboTransformsAndMultiSet();
    TestTextureSamplingAndFormats();
    TestOutOfBoundsUboAndSamplerFailSafe();
    TestSwapchainMultiAcquire();
    TestDescriptorCopies();
    return duetos_host_test::finish_main("test_vulkan_varying_tex_wave24");
}
