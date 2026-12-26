// tests/host/test_dp_vk_concurrency_uaf.cpp
//
// Deep Pass regression tests for Vulkan ICD UAF and SPIR-V descriptor races:
//   - gm:s39:00: Reject rebinding already-bound buffer/image; defer freeing
//                newly-allocated VkDeviceMemory while any owner submit is active.
//   - gm:s39:01: Generation-tagged VkPipeline and VkShaderModule handles; defer
//                shader teardown across active submits + RAII shader execution pin.
//   - gm:s39:02: Per-shader execution serialization so concurrent VkQueueSubmit
//                cannot tear (descriptor_data, descriptor_rw_data, descriptor_data_size)
//                and cause OOB heap writes past a small RW StorageBuffer.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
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
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace duetos_host_test;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

constexpr u32 kHostFbW = 16u;
constexpr u32 kHostFbH = 16u;

std::mutex g_host_vk_mutex;
std::atomic<int64_t> g_live_kmallocs{0};
std::atomic<u64> g_monotonic_ns{1000u};
u32 g_host_fb[kHostFbW * kHostFbH]{};
thread_local duetos::core::Process* g_host_current_process = nullptr;
thread_local duetos::core::Process* g_host_vm_tx_process = nullptr;

struct ContigAlloc
{
    duetos::mm::PhysAddr phys;
    void* virt;
    u64 pages;
    bool freed;
};

std::mutex g_contig_mutex;
std::vector<ContigAlloc> g_contig_allocs;
u64 g_next_contig_phys = 0x20000000ULL;
u64 g_next_user_va = 0x10000000ULL;

std::atomic<u32> g_unmap_calls{0u};
// While set, every borrowed-range unmap is refused, as the kernel does while a
// write lease (a GUI send packet) covers the range.
std::atomic<bool> g_refuse_unmap{false};
// SchedCurrentTaskKillPending reports a pending kill from this call on (0 = never).
std::atomic<u32> g_kill_from_call{0u};
std::atomic<u32> g_kill_polls{0u};
// Live kernel-heap bytes, so a test can bound what one process pins.
std::mutex g_kmalloc_size_mutex;
std::unordered_map<void*, std::size_t> g_kmalloc_sizes;
u64 g_live_kmalloc_bytes = 0u;
std::atomic<u32> g_unmap_without_owner_tx{0u};
duetos::mm::AddressSpace* g_last_unmap_as = nullptr;

} // namespace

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
        std::lock_guard<std::mutex> lk(g_kmalloc_size_mutex);
        g_kmalloc_sizes[p] = n;
        g_live_kmalloc_bytes += n;
    }
    return p;
}

void KFree(void* ptr)
{
    if (ptr != nullptr)
    {
        g_live_kmallocs.fetch_sub(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(g_kmalloc_size_mutex);
            const auto it = g_kmalloc_sizes.find(ptr);
            if (it != g_kmalloc_sizes.end())
            {
                g_live_kmalloc_bytes -= it->second;
                g_kmalloc_sizes.erase(it);
            }
        }
        std::free(ptr);
    }
}

void* PhysToVirt(PhysAddr phys)
{
    std::lock_guard<std::mutex> lk(g_contig_mutex);
    for (const ContigAlloc& a : g_contig_allocs)
    {
        if (!a.freed && a.phys == phys)
            return a.virt;
    }
    return nullptr;
}

bool IsUserAddressRange(u64 va, u64 bytes)
{
    return va >= 0x100000ULL && bytes > 0u && va <= (0x00007FFFFFFFFFFFULL - bytes);
}

core::Result<PhysAddr> AllocateContiguousFrames(u64 pages)
{
    if (pages == 0u)
        return core::Err{core::ErrorCode::InvalidArgument};
    void* mem = std::calloc(static_cast<std::size_t>(pages), static_cast<std::size_t>(kPageSize));
    if (mem == nullptr)
        return core::Err{core::ErrorCode::OutOfMemory};
    std::lock_guard<std::mutex> lk(g_contig_mutex);
    const PhysAddr phys = g_next_contig_phys;
    g_next_contig_phys += pages * kPageSize;
    g_contig_allocs.push_back(ContigAlloc{phys, mem, pages, false});
    return phys;
}

void FreeContiguousFrames(PhysAddr phys, u64)
{
    std::lock_guard<std::mutex> lk(g_contig_mutex);
    for (ContigAlloc& a : g_contig_allocs)
    {
        if (!a.freed && a.phys == phys)
        {
            std::free(a.virt);
            a.virt = nullptr;
            a.freed = true;
            return;
        }
    }
}

bool AddressSpaceMapBorrowedRange(AddressSpace* as, u64 va, const PhysAddr* frames, u64 page_count, u64)
{
    return as != nullptr && va != 0u && frames != nullptr && page_count > 0u;
}

bool AddressSpaceUnmapBorrowedRangeExpected(AddressSpace* as, u64 va, const PhysAddr* frames, u64 page_count)
{
    g_unmap_calls.fetch_add(1u, std::memory_order_relaxed);
    g_last_unmap_as = as;
    if (g_host_vm_tx_process == nullptr || g_host_vm_tx_process->as != as)
        g_unmap_without_owner_tx.fetch_add(1u, std::memory_order_relaxed);
    if (g_refuse_unmap.load(std::memory_order_relaxed))
        return false;
    return as != nullptr && va != 0u && frames != nullptr && page_count > 0u;
}

} // namespace duetos::mm

namespace duetos::arch
{

void SerialWrite(const char*) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}

} // namespace duetos::arch

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return g_host_current_process;
}
bool ProcessReserveMmapRange(Process* proc, u64 bytes, u64* out_va)
{
    if (proc == nullptr || out_va == nullptr || bytes == 0u)
        return false;
    std::lock_guard<std::mutex> lk(g_contig_mutex);
    *out_va = g_next_user_va;
    g_next_user_va += ((bytes + 0xFFFULL) & ~0xFFFULL) + 0x1000ULL;
    return true;
}
ScopedProcessVmTransaction::ScopedProcessVmTransaction(Process* process) : m_process(process)
{
    g_host_vm_tx_process = process;
}
ScopedProcessVmTransaction::~ScopedProcessVmTransaction()
{
    g_host_vm_tx_process = nullptr;
}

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
    return g_monotonic_ns.fetch_add(1000u, std::memory_order_relaxed);
}

} // namespace duetos::time

namespace duetos::sched
{

void SchedYield()
{
    std::this_thread::yield();
}

bool SchedCurrentTaskKillPending()
{
    const u32 from = g_kill_from_call.load(std::memory_order_relaxed);
    const u32 call = g_kill_polls.fetch_add(1u, std::memory_order_relaxed) + 1u;
    return from != 0u && call >= from;
}

} // namespace duetos::sched

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return 0u;
}
const GpuInfo& Gpu(u64)
{
    static const GpuInfo kEmpty{};
    return kEmpty;
}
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
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferBlit(u32, u32, const u32*, u32, u32, u32) {}
void FramebufferAddDamage(u32, u32, u32, u32) {}

} // namespace duetos::drivers::video

namespace duetos::subsystems::graphics::internal
{

DepthSurface* DepthSurfaceGetOrAlloc()
{
    return nullptr;
}
void DepthSurfaceClear(u16) {}
void RasterizeDuetDraw(const RasterState&, u32, u32) {}
void RasterizeDuetDrawIndexed(const RasterState&, u32, u32, i32) {}
SamplerAddressMode SamplerAddressModeFor(u64)
{
    return SamplerAddressMode::ClampToEdge;
}
SamplerAddressMode SamplerAddressModeVFor(u64)
{
    return SamplerAddressMode::ClampToEdge;
}
u8 SamplerMagFilterFor(u64)
{
    return 1u;
}

} // namespace duetos::subsystems::graphics::internal

namespace
{

namespace gfx = duetos::subsystems::graphics;
namespace spirv = duetos::subsystems::graphics::spirv;

constexpr u16 kOpMemoryModel = 14u;
constexpr u16 kOpEntryPoint = 15u;
constexpr u16 kOpExecutionMode = 16u;
constexpr u16 kOpCapability = 17u;
constexpr u16 kOpTypeVoid = 19u;
constexpr u16 kOpTypeInt = 21u;
constexpr u16 kOpTypeArray = 28u;
constexpr u16 kOpTypeStruct = 30u;
constexpr u16 kOpTypePointer = 32u;
constexpr u16 kOpTypeFunction = 33u;
constexpr u16 kOpConstant = 43u;
constexpr u16 kOpFunction = 54u;
constexpr u16 kOpFunctionEnd = 56u;
constexpr u16 kOpVariable = 59u;
constexpr u16 kOpStore = 62u;
constexpr u16 kOpAccessChain = 65u;
constexpr u16 kOpDecorate = 71u;
constexpr u16 kOpMemberDecorate = 72u;
constexpr u16 kOpLabel = 248u;
constexpr u16 kOpReturn = 253u;

constexpr u32 kDecArrayStride = 6u;
constexpr u32 kDecBinding = 33u;
constexpr u32 kDecDescriptorSet = 34u;
constexpr u32 kDecOffset = 35u;
constexpr u32 kScStorageBuffer = 12u;

struct SpvBuilder
{
    std::vector<u32> words;

    explicit SpvBuilder(u32 bound)
    {
        words.push_back(0x07230203u);
        words.push_back(0x00010300u);
        words.push_back(0u);
        words.push_back(bound);
        words.push_back(0u);
    }

    void Emit(u16 opcode, std::initializer_list<u32> ops)
    {
        const u32 wc = static_cast<u32>(1u + ops.size());
        words.push_back((wc << 16u) | opcode);
        for (u32 w : ops)
            words.push_back(w);
    }

    void EmitEntryMain(u32 exec_model, u32 func_id)
    {
        // "main\0\0\0\0" = 2 words (0x6E69616D, 0).
        const u32 wc = 5u;
        words.push_back((wc << 16u) | kOpEntryPoint);
        words.push_back(exec_model);
        words.push_back(func_id);
        words.push_back(0x6E69616Du);
        words.push_back(0u);
    }
};

// Compute shader with StorageBuffer at (set=0, binding=0) containing u32 arr[256].
// Stores 0x11111111 at arr[0] (offset 0) and 0x22222222 at arr[128] (offset 512).
// For a 16-byte buffer, offset 512 is OOB and must be skipped by ResolvePointer;
// under torn (small ptr, large size 4096) this writes 496 bytes past the 16-byte heap alloc!
std::vector<u32> BuildSsboWriteComputeShader()
{
    SpvBuilder spv(24u);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kGLCompute, 15u);
    spv.Emit(kOpExecutionMode, {15u, 17u, 2u, 1u, 1u}); // LocalSize(2, 1, 1)

    spv.Emit(kOpDecorate, {5u, kDecArrayStride, 4u});
    spv.Emit(kOpMemberDecorate, {6u, 0u, kDecOffset, 0u});
    spv.Emit(kOpDecorate, {9u, kDecDescriptorSet, 0u});
    spv.Emit(kOpDecorate, {9u, kDecBinding, 0u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeInt, {3u, 32u, 0u});
    spv.Emit(kOpConstant, {3u, 4u, 256u});
    spv.Emit(kOpTypeArray, {5u, 3u, 4u});
    spv.Emit(kOpTypeStruct, {6u, 5u});
    spv.Emit(kOpTypePointer, {7u, kScStorageBuffer, 6u});
    spv.Emit(kOpTypePointer, {8u, kScStorageBuffer, 3u});
    spv.Emit(kOpVariable, {7u, 9u, kScStorageBuffer});

    spv.Emit(kOpConstant, {3u, 10u, 0u});          // member 0 / idx 0
    spv.Emit(kOpConstant, {3u, 11u, 128u});        // idx 128 (byte offset 512)
    spv.Emit(kOpConstant, {3u, 12u, 0x11111111u}); // val0
    spv.Emit(kOpConstant, {3u, 13u, 0x22222222u}); // val128

    spv.Emit(kOpFunction, {1u, 15u, 0u, 2u});
    spv.Emit(kOpLabel, {16u});
    spv.Emit(kOpAccessChain, {8u, 17u, 9u, 10u, 10u});
    spv.Emit(kOpStore, {17u, 12u});
    spv.Emit(kOpAccessChain, {8u, 18u, 9u, 10u, 11u});
    spv.Emit(kOpStore, {18u, 13u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

struct VkFixture
{
    gfx::VkInstance inst = 0;
    gfx::VkPhysicalDevice phys = 0;
    gfx::VkDevice dev = 0;
    gfx::VkQueue queue = 0;
    gfx::VkCommandPool cpool = 0;
    gfx::VkPipelineLayout layout = 0;

    void Init()
    {
        u32 cnt = 1u;
        EXPECT_EQ(gfx::VkCreateInstance(&inst), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkEnumeratePhysicalDevices(inst, &cnt, &phys), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCreateDevice(phys, &dev), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkGetDeviceQueue(dev, &queue), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCreateCommandPool(dev, &cpool), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCreatePipelineLayout(dev, &layout), gfx::VkResult::Success);
    }

    void Teardown()
    {
        gfx::VkDestroyPipelineLayout(dev, layout);
        gfx::VkDestroyCommandPool(dev, cpool);
        gfx::VkDestroyDevice(dev);
        gfx::VkDestroyInstance(inst);
        EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    }
};

// gm:s39:00: Reject rebinding already-bound buffers/images + safe concurrent
// allocate/bind/free during active VkQueueSubmit.
void TestVkRebindRejectionAndConcurrentMemory()
{
    VkFixture fx{};
    fx.Init();

    gfx::VkBuffer buf = 0;
    gfx::VkImage img = 0;
    gfx::VkDeviceMemory mem1 = 0;
    gfx::VkDeviceMemory mem2 = 0;
    EXPECT_EQ(gfx::VkCreateBuffer(fx.dev, 256u, &buf), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateImage(fx.dev, gfx::VkExtent3D{8u, 8u, 1u}, 0u, &img), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, 1024u, 1u, &mem1), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, 1024u, 1u, &mem2), gfx::VkResult::Success);

    // First bind succeeds; rebinding an already-bound buffer or image must be rejected.
    EXPECT_EQ(gfx::VkBindBufferMemory(fx.dev, buf, mem1, 0u), gfx::VkResult::Success);
    EXPECT_NE(gfx::VkBindBufferMemory(fx.dev, buf, mem2, 0u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBindImageMemory(fx.dev, img, mem1, 0u), gfx::VkResult::Success);
    EXPECT_NE(gfx::VkBindImageMemory(fx.dev, img, mem2, 0u), gfx::VkResult::Success);

    // Concurrent submit + fresh buffer bind/free stress (tests active-submit memory deferral).
    gfx::VkBuffer dst_buf = 0;
    gfx::VkDeviceMemory dst_mem = 0;
    EXPECT_EQ(gfx::VkCreateBuffer(fx.dev, 256u, &dst_buf), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, 256u, 1u, &dst_mem), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBindBufferMemory(fx.dev, dst_buf, dst_mem, 0u), gfx::VkResult::Success);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdFillBuffer(cb, dst_buf, 0u, 256u, 0xA5A5A5A5u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdCopyBuffer(cb, buf, dst_buf, 0u, 0u, 256u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);

    std::atomic<bool> stop{false};
    std::thread submitter(
        [&]()
        {
            for (int i = 0; i < 300; ++i)
                (void)gfx::VkQueueSubmit(fx.queue, 1u, &cb, 0u);
            stop.store(true, std::memory_order_release);
        });
    std::thread churn(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                gfx::VkBuffer tmp_b = 0;
                gfx::VkDeviceMemory tmp_m = 0;
                if (gfx::VkCreateBuffer(fx.dev, 128u, &tmp_b) == gfx::VkResult::Success)
                {
                    if (gfx::VkAllocateMemory(fx.dev, 128u, 1u, &tmp_m) == gfx::VkResult::Success)
                    {
                        (void)gfx::VkBindBufferMemory(fx.dev, tmp_b, tmp_m, 0u);
                        gfx::VkFreeMemory(fx.dev, tmp_m);
                    }
                    gfx::VkDestroyBuffer(fx.dev, tmp_b);
                }
            }
        });
    submitter.join();
    churn.join();

    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    gfx::VkDestroyBuffer(fx.dev, dst_buf);
    gfx::VkFreeMemory(fx.dev, dst_mem);
    gfx::VkDestroyBuffer(fx.dev, buf);
    gfx::VkDestroyImage(fx.dev, img);
    gfx::VkFreeMemory(fx.dev, mem1);
    gfx::VkFreeMemory(fx.dev, mem2);
    fx.Teardown();
}

// gm:s39:01: Generation-tagged pipeline/shader handles + safe concurrent pipeline
// slot recycling and shader destruction during active VkQueueSubmit.
void TestVkPipelineShaderGenAndConcurrentRecycle()
{
    VkFixture fx{};
    fx.Init();

    const std::vector<u32> cs_words = BuildSsboWriteComputeShader();

    // Deterministic generation check: destroying and recreating a shader or pipeline
    // must never hand back the same handle value.
    gfx::VkShaderModule s1 = 0;
    gfx::VkShaderModule s2 = 0;
    EXPECT_EQ(gfx::VkCreateShaderModule(fx.dev, cs_words.data(), cs_words.size() * 4u, &s1), gfx::VkResult::Success);
    gfx::VkPipeline p1 = 0;
    gfx::VkPipeline p2 = 0;
    EXPECT_EQ(gfx::VkCreateComputePipeline(fx.dev, fx.layout, s1, &p1), gfx::VkResult::Success);
    gfx::VkDestroyPipeline(fx.dev, p1);
    EXPECT_EQ(gfx::VkCreateComputePipeline(fx.dev, fx.layout, s1, &p2), gfx::VkResult::Success);
    EXPECT_NE(p2, p1);

    gfx::VkDestroyPipeline(fx.dev, p2);
    gfx::VkDestroyShaderModule(fx.dev, s1);
    EXPECT_EQ(gfx::VkCreateShaderModule(fx.dev, cs_words.data(), cs_words.size() * 4u, &s2), gfx::VkResult::Success);
    EXPECT_NE(s2, s1);

    // Concurrent stress: Thread 1 submits a CB referencing pipe_live while Thread 2
    // destroys/recreates pipelines with fresh shaders in a tight loop.
    gfx::VkPipeline pipe_live = 0;
    EXPECT_EQ(gfx::VkCreateComputePipeline(fx.dev, fx.layout, s2, &pipe_live), gfx::VkResult::Success);

    gfx::VkCommandBuffer cb = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, pipe_live), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdDispatch(cb, 2u, 1u, 1u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);

    std::atomic<bool> stop{false};
    std::thread t_submit(
        [&]()
        {
            for (int i = 0; i < 200; ++i)
                (void)gfx::VkQueueSubmit(fx.queue, 1u, &cb, 0u);
            stop.store(true, std::memory_order_release);
        });
    std::thread t_recycle(
        [&]()
        {
            gfx::VkDestroyPipeline(fx.dev, pipe_live);
            while (!stop.load(std::memory_order_acquire))
            {
                gfx::VkShaderModule sh = 0;
                gfx::VkPipeline pl = 0;
                if (gfx::VkCreateShaderModule(fx.dev, cs_words.data(), cs_words.size() * 4u, &sh) ==
                    gfx::VkResult::Success)
                {
                    if (gfx::VkCreateComputePipeline(fx.dev, fx.layout, sh, &pl) == gfx::VkResult::Success)
                    {
                        std::this_thread::yield();
                        gfx::VkDestroyPipeline(fx.dev, pl);
                    }
                    gfx::VkDestroyShaderModule(fx.dev, sh);
                }
            }
        });
    t_submit.join();
    t_recycle.join();

    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    gfx::VkDestroyShaderModule(fx.dev, s2);
    fx.Teardown();
}

// gm:s39:02: Concurrent VkQueueSubmit on the same shared spirv::Program binding
// a 16-byte RW SSBO vs a 4096-byte RW SSBO must serialize cleanly with zero
// ASan heap-buffer-overflow and zero TSan data races.
void TestVkConcurrentShaderDescriptorSerialization()
{
    VkFixture fx{};
    fx.Init();

    const std::vector<u32> cs_words = BuildSsboWriteComputeShader();
    gfx::VkShaderModule cs = 0;
    gfx::VkPipeline cpipe = 0;
    EXPECT_EQ(gfx::VkCreateShaderModule(fx.dev, cs_words.data(), cs_words.size() * 4u, &cs), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateComputePipeline(fx.dev, fx.layout, cs, &cpipe), gfx::VkResult::Success);

    gfx::VkBuffer buf_small = 0;
    gfx::VkDeviceMemory mem_small = 0;
    EXPECT_EQ(gfx::VkCreateBuffer(fx.dev, 16u, &buf_small), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, 16u, 1u, &mem_small), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBindBufferMemory(fx.dev, buf_small, mem_small, 0u), gfx::VkResult::Success);

    gfx::VkBuffer buf_large = 0;
    gfx::VkDeviceMemory mem_large = 0;
    EXPECT_EQ(gfx::VkCreateBuffer(fx.dev, 4096u, &buf_large), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, 4096u, 1u, &mem_large), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBindBufferMemory(fx.dev, buf_large, mem_large, 0u), gfx::VkResult::Success);

    gfx::VkDescriptorSetLayoutBinding bind0{};
    bind0.binding = 0u;
    bind0.type = gfx::VkDescriptorType::StorageBuffer;
    bind0.count = 1u;
    bind0.stage_flags = 0u;
    gfx::VkDescriptorPoolSize pool_sz{gfx::VkDescriptorType::StorageBuffer, 4u};
    gfx::VkDescriptorSetLayout dsl = 0;
    gfx::VkDescriptorPool dpool = 0;
    gfx::VkDescriptorSet ds_small = 0;
    gfx::VkDescriptorSet ds_large = 0;
    EXPECT_EQ(gfx::VkCreateDescriptorSetLayout(fx.dev, 1u, &bind0, &dsl), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateDescriptorPool(fx.dev, 4u, 1u, &pool_sz, &dpool), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateDescriptorSets(fx.dev, dpool, 1u, &dsl, &ds_small), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateDescriptorSets(fx.dev, dpool, 1u, &dsl, &ds_large), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkUpdateDescriptorSet(ds_small, 0u, gfx::VkDescriptorType::StorageBuffer, buf_small),
              gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkUpdateDescriptorSet(ds_large, 0u, gfx::VkDescriptorType::StorageBuffer, buf_large),
              gfx::VkResult::Success);

    gfx::VkCommandBuffer cb_small = 0;
    gfx::VkCommandBuffer cb_large = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, 1u, &cb_small), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, 1u, &cb_large), gfx::VkResult::Success);

    auto record_cb = [&](gfx::VkCommandBuffer cb, gfx::VkDescriptorSet ds)
    {
        EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, cpipe), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCmdBindDescriptorSets(cb, gfx::VkPipelineBindPoint::Compute, fx.layout, 0u, 1u, &ds),
                  gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCmdDispatch(cb, 4u, 1u, 1u), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);
    };
    record_cb(cb_small, ds_small);
    record_cb(cb_large, ds_large);

    std::thread t_small(
        [&]()
        {
            for (int i = 0; i < 120; ++i)
                EXPECT_EQ(gfx::VkQueueSubmit(fx.queue, 1u, &cb_small, 0u), gfx::VkResult::Success);
        });
    std::thread t_large(
        [&]()
        {
            for (int i = 0; i < 120; ++i)
                EXPECT_EQ(gfx::VkQueueSubmit(fx.queue, 1u, &cb_large, 0u), gfx::VkResult::Success);
        });
    t_small.join();
    t_large.join();

    // Verify expected writes landed in both buffers without cross-contamination or OOB.
    void* small_ptr = nullptr;
    void* large_ptr = nullptr;
    EXPECT_EQ(gfx::VkMapMemory(fx.dev, mem_small, 0u, 16u, &small_ptr), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkMapMemory(fx.dev, mem_large, 0u, 4096u, &large_ptr), gfx::VkResult::Success);
    EXPECT_EQ(static_cast<const u32*>(small_ptr)[0], 0x11111111u);
    EXPECT_EQ(static_cast<const u32*>(large_ptr)[0], 0x11111111u);
    EXPECT_EQ(static_cast<const u32*>(large_ptr)[128], 0x22222222u);
    gfx::VkUnmapMemory(fx.dev, mem_small);
    gfx::VkUnmapMemory(fx.dev, mem_large);

    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, 1u, &cb_small), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, 1u, &cb_large), gfx::VkResult::Success);
    gfx::VkDestroyDescriptorPool(fx.dev, dpool);
    gfx::VkDestroyDescriptorSetLayout(fx.dev, dsl);
    gfx::VkDestroyBuffer(fx.dev, buf_small);
    gfx::VkFreeMemory(fx.dev, mem_small);
    gfx::VkDestroyBuffer(fx.dev, buf_large);
    gfx::VkFreeMemory(fx.dev, mem_large);
    gfx::VkDestroyPipeline(fx.dev, cpipe);
    gfx::VkDestroyShaderModule(fx.dev, cs);
    fx.Teardown();
}

// Cycle 1 BLOCKING #1: Process A's VkQueueSubmit teardown loop must NEVER
// extract or unmap Process B's retiring user-mapped DeviceMemoryRecord
// (which would run without Process B's ScopedProcessVmTransaction and clear
// VkHasBorrowedUserMappings(proc_b) prematurely).
void TestVkCrossProcessRetiringMemoryIsolation()
{
    auto as_a = std::make_unique<duetos::mm::AddressSpace>();
    auto as_b = std::make_unique<duetos::mm::AddressSpace>();
    auto proc_a = std::make_unique<duetos::core::Process>();
    auto proc_b = std::make_unique<duetos::core::Process>();
    proc_a->pid = 101u;
    proc_a->as = as_a.get();
    proc_b->pid = 202u;
    proc_b->as = as_b.get();

    g_unmap_calls.store(0u, std::memory_order_relaxed);
    g_unmap_without_owner_tx.store(0u, std::memory_order_relaxed);
    g_last_unmap_as = nullptr;

    // Set up Process B with a user-mapped DeviceMemoryRecord.
    g_host_current_process = proc_b.get();
    VkFixture fx_b{};
    fx_b.Init();
    gfx::VkDeviceMemory mem_b = 0;
    u64 user_va_b = 0u;
    EXPECT_EQ(gfx::VkAllocateMemory(fx_b.dev, 4096u, 1u, &mem_b), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkMapMemoryUser(fx_b.dev, mem_b, &user_va_b), gfx::VkResult::Success);
    EXPECT_TRUE(user_va_b != 0u);
    EXPECT_TRUE(gfx::VkHasBorrowedUserMappings(proc_b.get()));

    // Set up Process A.
    g_host_current_process = proc_a.get();
    VkFixture fx_a{};
    fx_a.Init();

    // Put Process B's user-mapped memory into retiring state (as occurs when
    // VkFreeMemory runs during an active submit / map_in_flight window) and then
    // release its replay pin so it sits retiring with replay_pins == 0.
    g_host_current_process = proc_b.get();
    const u32 slot_b = gfx::internal::SlotOf(mem_b, gfx::internal::kMemoryBase);
    gfx::internal::g_memory_data[slot_b].replay_pins = 1u;
    gfx::VkFreeMemory(fx_b.dev, mem_b);
    gfx::internal::g_memory_data[slot_b].replay_pins = 0u;
    EXPECT_TRUE(gfx::internal::g_memory_data[slot_b].retiring);
    EXPECT_TRUE(gfx::VkHasBorrowedUserMappings(proc_b.get()));

    // Process A runs VkQueueSubmit: it must NOT touch Process B's retiring mapped_as.
    g_host_current_process = proc_a.get();
    EXPECT_EQ(gfx::VkQueueSubmit(fx_a.queue, 0u, nullptr, 0u), gfx::VkResult::Success);
    EXPECT_EQ(g_unmap_calls.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(g_unmap_without_owner_tx.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(gfx::VkHasBorrowedUserMappings(proc_b.get()));

    // Process B's own VkQueueSubmit drains its retiring user-mapped memory inside
    // Process B's ScopedProcessVmTransaction.
    g_host_current_process = proc_b.get();
    EXPECT_EQ(gfx::VkQueueSubmit(fx_b.queue, 0u, nullptr, 0u), gfx::VkResult::Success);
    EXPECT_EQ(g_unmap_calls.load(std::memory_order_relaxed), 1u);
    EXPECT_EQ(g_unmap_without_owner_tx.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(g_last_unmap_as, as_b.get());
    EXPECT_FALSE(gfx::VkHasBorrowedUserMappings(proc_b.get()));

    // Tear down both processes and verify zero handle leaks.
    g_host_current_process = proc_a.get();
    gfx::VkDestroyPipelineLayout(fx_a.dev, fx_a.layout);
    gfx::VkDestroyCommandPool(fx_a.dev, fx_a.cpool);
    gfx::VkDestroyDevice(fx_a.dev);
    gfx::VkDestroyInstance(fx_a.inst);

    g_host_current_process = proc_b.get();
    gfx::VkDestroyPipelineLayout(fx_b.dev, fx_b.layout);
    gfx::VkDestroyCommandPool(fx_b.dev, fx_b.cpool);
    gfx::VkDestroyDevice(fx_b.dev);
    gfx::VkDestroyInstance(fx_b.inst);

    g_host_current_process = nullptr;
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
}

struct HostProcess
{
    std::unique_ptr<duetos::mm::AddressSpace> as = std::make_unique<duetos::mm::AddressSpace>();
    std::unique_ptr<duetos::core::Process> proc = std::make_unique<duetos::core::Process>();

    explicit HostProcess(u64 pid)
    {
        proc->pid = pid;
        proc->as = as.get();
        g_host_current_process = proc.get();
    }
    ~HostProcess() { g_host_current_process = nullptr; }
    HostProcess(const HostProcess&) = delete;
    HostProcess& operator=(const HostProcess&) = delete;
};

u64 LiveContigPages()
{
    std::lock_guard<std::mutex> lk(g_contig_mutex);
    u64 pages = 0u;
    for (const ContigAlloc& a : g_contig_allocs)
        pages += a.freed ? 0u : a.pages;
    return pages;
}

// vk-free-lease-race-leaks-frames: a write lease over the mapping makes the
// kernel refuse the unmap. The record, its charge and its frames must survive
// the refusal and be released by the owner's next allocation or by the reap.
void TestVkFreeWithRefusedUnmapIsRetried()
{
    constexpr u64 kMem = 16ull * 1024 * 1024; // largest user allocation; four fill the process quota
    const u64 pages_before = LiveContigPages();

    // 1. Reap retries what the free could not unmap.
    {
        HostProcess p(303u);
        VkFixture fx{};
        fx.Init();
        gfx::VkDeviceMemory leased = 0;
        u64 va = 0u;
        EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, kMem, 1u, &leased), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkMapMemoryUser(fx.dev, leased, &va), gfx::VkResult::Success);

        g_refuse_unmap.store(true, std::memory_order_relaxed);
        gfx::VkFreeMemory(fx.dev, leased);
        EXPECT_EQ(LiveContigPages() - pages_before, kMem / duetos::mm::kPageSize);
        EXPECT_TRUE(gfx::VkHasBorrowedUserMappings(p.proc.get()));

        // Still charged: three more fit into the 64 MiB, the fourth does not.
        gfx::VkDeviceMemory more[4]{};
        for (u32 i = 0u; i < 3u; ++i)
            EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, kMem, 1u, &more[i]), gfx::VkResult::Success);
        EXPECT_NE(gfx::VkAllocateMemory(fx.dev, kMem, 1u, &more[3]), gfx::VkResult::Success);

        g_refuse_unmap.store(false, std::memory_order_relaxed);
        (void)gfx::VkReapByOwner(p.proc->pid);
        EXPECT_EQ(LiveContigPages(), pages_before);
        EXPECT_FALSE(gfx::VkHasBorrowedUserMappings(p.proc.get()));
        EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
    }

    // 2. The owner's next allocation retries, so a running program gets its quota back.
    {
        HostProcess p(304u);
        VkFixture fx{};
        fx.Init();
        gfx::VkDeviceMemory mem[4]{};
        u64 va = 0u;
        for (gfx::VkDeviceMemory& m : mem)
        {
            EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, kMem, 1u, &m), gfx::VkResult::Success);
            EXPECT_EQ(gfx::VkMapMemoryUser(fx.dev, m, &va), gfx::VkResult::Success);
        }
        g_refuse_unmap.store(true, std::memory_order_relaxed);
        for (const gfx::VkDeviceMemory m : mem)
            gfx::VkFreeMemory(fx.dev, m);
        g_refuse_unmap.store(false, std::memory_order_relaxed);

        gfx::VkDeviceMemory next = 0;
        EXPECT_EQ(gfx::VkAllocateMemory(fx.dev, kMem, 1u, &next), gfx::VkResult::Success);
        EXPECT_EQ(LiveContigPages() - pages_before, kMem / duetos::mm::kPageSize);
        gfx::VkFreeMemory(fx.dev, next);
        EXPECT_EQ(LiveContigPages(), pages_before);
        fx.Teardown();
    }
}

// vk-submit-unbounded-unkillable: a submit replays on the calling thread inside
// the syscall, so it has to notice that its task is being killed.
void TestVkSubmitStopsForPendingKill()
{
    VkFixture fx{};
    fx.Init();

    gfx::VkCommandBuffer cb = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    for (u32 i = 0u; i < 1024u; ++i)
        EXPECT_EQ(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);

    const u32 replayed_before = gfx::internal::CommandReplayedCount();
    g_kill_polls.store(0u, std::memory_order_relaxed);
    g_kill_from_call.store(3u, std::memory_order_relaxed);
    EXPECT_NE(gfx::VkQueueSubmit(fx.queue, 1u, &cb, 0u), gfx::VkResult::Success);
    g_kill_from_call.store(0u, std::memory_order_relaxed);
    EXPECT_TRUE(g_kill_polls.load(std::memory_order_relaxed) >= 3u);
    EXPECT_TRUE(gfx::internal::CommandReplayedCount() - replayed_before < 10u);

    // Not killed: the same buffer still replays in full.
    const u32 replayed_full = gfx::internal::CommandReplayedCount();
    EXPECT_EQ(gfx::VkQueueSubmit(fx.queue, 1u, &cb, 0u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::internal::CommandReplayedCount() - replayed_full, 1024u);

    // A dispatch is one tape op with up to 65536 invocations: polled per workgroup.
    const std::vector<u32> cs_words = BuildSsboWriteComputeShader();
    gfx::VkShaderModule cs = 0;
    gfx::VkPipeline cpipe = 0;
    EXPECT_EQ(gfx::VkCreateShaderModule(fx.dev, cs_words.data(), cs_words.size() * 4u, &cs), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateComputePipeline(fx.dev, fx.layout, cs, &cpipe), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, cpipe), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdDispatch(cb, 1024u, 1u, 1u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);
    g_kill_polls.store(0u, std::memory_order_relaxed);
    g_kill_from_call.store(20u, std::memory_order_relaxed);
    EXPECT_NE(gfx::VkQueueSubmit(fx.queue, 1u, &cb, 0u), gfx::VkResult::Success);
    g_kill_from_call.store(0u, std::memory_order_relaxed);
    EXPECT_TRUE(g_kill_polls.load(std::memory_order_relaxed) >= 20u);
    EXPECT_TRUE(g_kill_polls.load(std::memory_order_relaxed) < 40u);

    // A secondary may not execute command buffers: one that names itself would
    // recurse in the replay until the kernel stack runs out.
    gfx::VkCommandBuffer sec = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers2(fx.dev, fx.cpool, gfx::VkCommandBufferLevel::Secondary, 1u, &sec),
              gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(sec), gfx::VkResult::Success);
    EXPECT_NE(gfx::VkCmdExecuteCommands(sec, 1u, &sec), gfx::VkResult::Success);

    // The aborted submits released every pin: teardown leaves nothing behind.
    const gfx::VkCommandBuffer both[2] = {cb, sec};
    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, 2u, both), gfx::VkResult::Success);
    gfx::VkDestroyPipeline(fx.dev, cpipe);
    gfx::VkDestroyShaderModule(fx.dev, cs);
    fx.Teardown();
}

// vk-command-tape-charge-and-error (a): command tapes are kernel heap that one
// process can pin, so they carry a per-process bound that is refunded on free.
void TestVkCommandTapesAreCharged()
{
    HostProcess p(404u);
    VkFixture fx{};
    fx.Init();
    constexpr u32 kBuffers = 256u;
    constexpr u64 kProcessCap = 16ull * 1024 * 1024;

    std::vector<gfx::VkCommandBuffer> cbs(kBuffers, 0);
    const auto record_until_refused = [&]() -> u32
    {
        EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, kBuffers, cbs.data()), gfx::VkResult::Success);
        u32 recorded = 0u;
        for (const gfx::VkCommandBuffer cb : cbs)
        {
            EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
            for (u32 i = 0u; i < 1024u; ++i)
            {
                const gfx::VkResult r = gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u);
                if (r != gfx::VkResult::Success)
                {
                    EXPECT_EQ(r, gfx::VkResult::ErrorOutOfHostMemory);
                    return recorded;
                }
                ++recorded;
            }
        }
        return recorded;
    };

    const u64 bytes_before = g_live_kmalloc_bytes;
    const u32 first = record_until_refused();
    EXPECT_TRUE(first < kBuffers * 1024u);
    EXPECT_TRUE(first >= 1024u);
    EXPECT_TRUE(g_live_kmalloc_bytes - bytes_before <= kProcessCap);

    // Freeing refunds the charge: the same amount fits again.
    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, kBuffers, cbs.data()), gfx::VkResult::Success);
    EXPECT_EQ(g_live_kmalloc_bytes, bytes_before);
    EXPECT_EQ(record_until_refused(), first);

    // So does the reap of an exited process.
    (void)gfx::VkReapByOwner(p.proc->pid);
    EXPECT_EQ(g_live_kmalloc_bytes, bytes_before);
    fx = VkFixture{};
    fx.Init();
    EXPECT_EQ(record_until_refused(), first);
    (void)gfx::VkReapByOwner(p.proc->pid);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
}

// vk-command-tape-charge-and-error (b): vkCmd* returns void to the program, so a
// refused command has to surface in vkEndCommandBuffer.
void TestVkEndReportsRefusedCommand()
{
    VkFixture fx{};
    fx.Init();
    gfx::VkCommandBuffer cb = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    for (u32 i = 0u; i < 1024u; ++i)
        EXPECT_EQ(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u), gfx::VkResult::ErrorOutOfHostMemory);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::ErrorOutOfHostMemory);

    // An incomplete buffer is not executable.
    const u32 replayed = gfx::internal::CommandReplayedCount();
    (void)gfx::VkQueueSubmit(fx.queue, 1u, &cb, 0u);
    EXPECT_EQ(gfx::internal::CommandReplayedCount(), replayed);

    // Begin and Reset both forget the error.
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkFreeCommandBuffers(fx.dev, fx.cpool, 1u, &cb), gfx::VkResult::Success);
    fx.Teardown();
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [only](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("rebind_mem"))
        TestVkRebindRejectionAndConcurrentMemory();
    if (want("pipe_gen"))
        TestVkPipelineShaderGenAndConcurrentRecycle();
    if (want("shader_race"))
        TestVkConcurrentShaderDescriptorSerialization();
    if (want("cross_proc_retire"))
        TestVkCrossProcessRetiringMemoryIsolation();
    if (want("free_refused_unmap"))
        TestVkFreeWithRefusedUnmapIsRetried();
    if (want("submit_kill"))
        TestVkSubmitStopsForPendingKill();
    if (want("tape_charge"))
        TestVkCommandTapesAreCharged();
    if (want("end_error"))
        TestVkEndReportsRefusedCommand();

    return duetos_host_test::finish_main("dp_vk_concurrency_uaf");
}
