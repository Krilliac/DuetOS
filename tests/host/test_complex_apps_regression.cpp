// tests/host/test_complex_apps_regression.cpp
//
// Hosted ASan+UBSan and TSan regression tests for the real kernel Vulkan ICD
// and SPIR-V interpreter (`graphics_vk.cpp`, `graphics_vk_commands.cpp`,
// `graphics_vk_shaderraster.cpp`, `graphics_vk_spirv_parse.cpp`,
// `graphics_vk_spirv_exec.cpp`):
//   1. SPIR-V `ArrayStride` + `StorageClass::Uniform` UBO reads from
//      `BindDescriptorBuffer` (`descriptor_data`), including large (>4 KiB)
//      UBOs and truncated buffer bounds clamping.
//   2. `ReadOutputBuiltin` matching `Struct` member `BuiltIn::Position` (and
//      `BuiltIn::PointSize` / non-zero member offset) when `Location 0`
//      precedes `gl_PerVertex`.
//   3. `OpAccessChain` on `OpFunctionParameter` (`IdKind::Param`) and chained
//      `OpAccessChain` pointers across both Uniform UBO loads and Private
//      in/out stores.
//   4. `OpDPdx` / `OpDPdyFine` / `OpFwidthCoarse` finite-difference
//      derivatives (plus `OpVectorShuffle` input-location propagation,
//      constant zero-derivative floor, and `ResetIO` clearing).
//   5. Vulkan shader `pipeline_pins` retention: `VkDestroyShaderModule` while
//      graphics or compute `VkPipeline`s are alive keeps shader execution and
//      `VkQueueSubmit` working (zero UAF) and frees all allocations cleanly on
//      final `VkDestroyPipeline` or `VkReapByOwner` (zero leaks).
//   6. Multi-threaded Vulkan shader/pipeline lifecycle under TSan.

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
#include <vector>

namespace
{

constexpr duetos::u32 kHostFbW = 16;
constexpr duetos::u32 kHostFbH = 16;

std::mutex g_host_vk_mutex;
std::atomic<int64_t> g_live_kmallocs{0};
std::atomic<int64_t> g_total_kmallocs{0};
std::atomic<int64_t> g_total_kfrees{0};
std::atomic<duetos::u64> g_monotonic_ns{1000};
std::atomic<duetos::u32> g_fb_pixels_written{0};
std::atomic<duetos::u32> g_fixed_fn_fallback_draws{0};
duetos::u32 g_host_fb[kHostFbW * kHostFbH]{};

thread_local duetos::core::Process* g_host_current_process = nullptr;

duetos::u32 FloatBits(float f)
{
    duetos::u32 bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    return bits;
}

void WriteLeFloat(std::vector<duetos::u8>& buf, duetos::u64 offset, float f)
{
    const duetos::u32 bits = FloatBits(f);
    buf[offset + 0] = static_cast<duetos::u8>(bits & 0xFFu);
    buf[offset + 1] = static_cast<duetos::u8>((bits >> 8) & 0xFFu);
    buf[offset + 2] = static_cast<duetos::u8>((bits >> 16) & 0xFFu);
    buf[offset + 3] = static_cast<duetos::u8>((bits >> 24) & 0xFFu);
}

void ResetHostFb()
{
    std::memset(g_host_fb, 0, sizeof(g_host_fb));
    g_fb_pixels_written.store(0, std::memory_order_relaxed);
    g_fixed_fn_fallback_draws.store(0, std::memory_order_relaxed);
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel-surface shims for hosting the real graphics_vk TUs.
// ---------------------------------------------------------------------------

namespace duetos::mm
{

void* KMalloc(u64 size)
{
    const std::size_t n = (size == 0) ? 1u : static_cast<std::size_t>(size);
    void* p = std::malloc(n);
    if (p != nullptr)
    {
        g_live_kmallocs.fetch_add(1, std::memory_order_relaxed);
        g_total_kmallocs.fetch_add(1, std::memory_order_relaxed);
    }
    return p;
}

void KFree(void* ptr)
{
    if (ptr != nullptr)
    {
        g_live_kmallocs.fetch_sub(1, std::memory_order_relaxed);
        g_total_kfrees.fetch_add(1, std::memory_order_relaxed);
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

void SchedYield()
{
    std::this_thread::yield();
}

// Replay and rasteriser loops poll this; nothing kills a host test's task.
bool SchedCurrentTaskKillPending()
{
    return false;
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
    {
        g_host_fb[y * kHostFbW + x] = rgb;
        g_fb_pixels_written.fetch_add(1, std::memory_order_relaxed);
    }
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

} // namespace duetos::drivers::video

namespace duetos::subsystems::graphics::internal
{

DepthSurface* DepthSurfaceGetOrAlloc()
{
    return nullptr;
}

void DepthSurfaceClear(u16) {}

void RasterizeDuetDraw(const RasterState&, u32, u32)
{
    g_fixed_fn_fallback_draws.fetch_add(1, std::memory_order_relaxed);
}

void RasterizeDuetDrawIndexed(const RasterState&, u32, u32, i32)
{
    g_fixed_fn_fallback_draws.fetch_add(1, std::memory_order_relaxed);
}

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

// ---------------------------------------------------------------------------
// Compact SPIR-V word-stream builder + test shaders.
// ---------------------------------------------------------------------------

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace gfx = duetos::subsystems::graphics;
namespace spirv = duetos::subsystems::graphics::spirv;

// Canonical Khronos SPIR-V opcodes & decorations used by the test modules.
constexpr u16 kOpMemoryModel = 14;
constexpr u16 kOpEntryPoint = 15;
constexpr u16 kOpExecutionMode = 16;
constexpr u16 kOpCapability = 17;
constexpr u16 kOpTypeVoid = 19;
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpTypeFloat = 22;
constexpr u16 kOpTypeVector = 23;
constexpr u16 kOpTypeArray = 28;
constexpr u16 kOpTypeStruct = 30;
constexpr u16 kOpTypePointer = 32;
constexpr u16 kOpTypeFunction = 33;
constexpr u16 kOpConstant = 43;
constexpr u16 kOpConstantComposite = 44;
constexpr u16 kOpFunction = 54;
constexpr u16 kOpFunctionParameter = 55;
constexpr u16 kOpFunctionEnd = 56;
constexpr u16 kOpFunctionCall = 57;
constexpr u16 kOpVariable = 59;
constexpr u16 kOpLoad = 61;
constexpr u16 kOpStore = 62;
constexpr u16 kOpAccessChain = 65;
constexpr u16 kOpDecorate = 71;
constexpr u16 kOpMemberDecorate = 72;
constexpr u16 kOpVectorShuffle = 79;
constexpr u16 kOpFAdd = 129;
constexpr u16 kOpVectorTimesScalar = 142;
constexpr u16 kOpDPdx = 207;
constexpr u16 kOpDPdyFine = 211;
constexpr u16 kOpFwidthCoarse = 215;
constexpr u16 kOpLabel = 248;
constexpr u16 kOpReturn = 253;
constexpr u16 kOpReturnValue = 254;

constexpr u32 kDecBlock = 2;
constexpr u32 kDecArrayStride = 6;
constexpr u32 kDecBuiltIn = 11;
constexpr u32 kDecLocation = 30;
constexpr u32 kDecBinding = 33;
constexpr u32 kDecDescriptorSet = 34;
constexpr u32 kDecOffset = 35;

constexpr u32 kScInput = 1;
constexpr u32 kScUniform = 2;
constexpr u32 kScOutput = 3;
constexpr u32 kScPrivate = 6;

struct SpvBuilder
{
    std::vector<u32> words;

    explicit SpvBuilder(u32 bound)
    {
        words.push_back(0x07230203u);
        words.push_back(0x00010000u);
        words.push_back(0u);
        words.push_back(bound);
        words.push_back(0u);
    }

    void Emit(u16 op, std::initializer_list<u32> ops)
    {
        const u32 wc = static_cast<u32>(ops.size() + 1u);
        words.push_back((wc << 16) | op);
        for (u32 w : ops)
            words.push_back(w);
    }

    void EmitEntryMain(u32 exec_model, u32 fn_id, std::initializer_list<u32> ifaces)
    {
        const u32 wc = static_cast<u32>(5u + ifaces.size());
        words.push_back((wc << 16) | kOpEntryPoint);
        words.push_back(exec_model);
        words.push_back(fn_id);
        words.push_back(0x6E69616Du); // "main"
        words.push_back(0u);
        for (u32 id : ifaces)
            words.push_back(id);
    }
};

// Module 1: Uniform UBO with std140 ArrayStride (16 for float[4], 32 for
// vec4[320] > 4096 B). Output loc 0 = ubo.vecs[150] * ubo.scalars[2].
std::vector<u32> BuildArrayStrideUboShader()
{
    SpvBuilder spv(32);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kFragment, 21u, {16u});
    spv.Emit(kOpExecutionMode, {21u, 7u}); // OriginUpperLeft

    spv.Emit(kOpDecorate, {8u, kDecArrayStride, 16u});
    spv.Emit(kOpDecorate, {9u, kDecArrayStride, 32u});
    spv.Emit(kOpDecorate, {10u, kDecBlock});
    spv.Emit(kOpMemberDecorate, {10u, 0u, kDecOffset, 0u});
    spv.Emit(kOpMemberDecorate, {10u, 1u, kDecOffset, 64u});
    spv.Emit(kOpDecorate, {12u, kDecDescriptorSet, 0u});
    spv.Emit(kOpDecorate, {12u, kDecBinding, 1u});
    spv.Emit(kOpDecorate, {16u, kDecLocation, 0u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeVector, {4u, 3u, 4u});
    spv.Emit(kOpTypeInt, {5u, 32u, 0u});
    spv.Emit(kOpConstant, {5u, 6u, 4u});
    spv.Emit(kOpConstant, {5u, 7u, 320u});
    spv.Emit(kOpTypeArray, {8u, 3u, 6u});
    spv.Emit(kOpTypeArray, {9u, 4u, 7u});
    spv.Emit(kOpTypeStruct, {10u, 8u, 9u});
    spv.Emit(kOpTypePointer, {11u, kScUniform, 10u});
    spv.Emit(kOpVariable, {11u, 12u, kScUniform});
    spv.Emit(kOpTypePointer, {13u, kScUniform, 3u});
    spv.Emit(kOpTypePointer, {14u, kScUniform, 4u});
    spv.Emit(kOpTypePointer, {15u, kScOutput, 4u});
    spv.Emit(kOpVariable, {15u, 16u, kScOutput});
    spv.Emit(kOpConstant, {5u, 17u, 0u});
    spv.Emit(kOpConstant, {5u, 18u, 1u});
    spv.Emit(kOpConstant, {5u, 19u, 2u});
    spv.Emit(kOpConstant, {5u, 20u, 150u});

    spv.Emit(kOpFunction, {1u, 21u, 0u, 2u});
    spv.Emit(kOpLabel, {22u});
    spv.Emit(kOpAccessChain, {13u, 23u, 12u, 17u, 19u});
    spv.Emit(kOpLoad, {3u, 24u, 23u});
    spv.Emit(kOpAccessChain, {14u, 25u, 12u, 18u, 20u});
    spv.Emit(kOpLoad, {4u, 26u, 25u});
    spv.Emit(kOpVectorTimesScalar, {4u, 27u, 26u, 24u});
    spv.Emit(kOpStore, {16u, 27u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// Module 2: Vertex shader where Output `Location 0` is declared BEFORE
// `gl_PerVertex { BuiltIn Position, BuiltIn PointSize }`.
std::vector<u32> BuildLeadingLocation0VertexShader()
{
    SpvBuilder spv(32);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kVertex, 22u, {7u, 9u, 12u});

    spv.Emit(kOpDecorate, {7u, kDecLocation, 0u});
    spv.Emit(kOpDecorate, {9u, kDecLocation, 0u});
    spv.Emit(kOpDecorate, {10u, kDecBlock});
    spv.Emit(kOpMemberDecorate, {10u, 0u, kDecBuiltIn, spirv::builtins::kPosition});
    spv.Emit(kOpMemberDecorate, {10u, 0u, kDecOffset, 0u});
    spv.Emit(kOpMemberDecorate, {10u, 1u, kDecBuiltIn, spirv::builtins::kPointSize});
    spv.Emit(kOpMemberDecorate, {10u, 1u, kDecOffset, 16u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeVector, {4u, 3u, 4u});
    spv.Emit(kOpTypeInt, {5u, 32u, 0u});
    spv.Emit(kOpTypePointer, {6u, kScInput, 4u});
    spv.Emit(kOpVariable, {6u, 7u, kScInput});
    spv.Emit(kOpTypePointer, {8u, kScOutput, 4u});
    spv.Emit(kOpVariable, {8u, 9u, kScOutput}); // Location 0 FIRST
    spv.Emit(kOpTypeStruct, {10u, 4u, 3u});
    spv.Emit(kOpTypePointer, {11u, kScOutput, 10u});
    spv.Emit(kOpVariable, {11u, 12u, kScOutput}); // gl_PerVertex SECOND
    spv.Emit(kOpTypePointer, {13u, kScOutput, 3u});
    spv.Emit(kOpConstant, {5u, 14u, 0u});
    spv.Emit(kOpConstant, {5u, 15u, 1u});
    spv.Emit(kOpConstant, {3u, 16u, FloatBits(0.125f)});
    spv.Emit(kOpConstant, {3u, 17u, FloatBits(0.25f)});
    spv.Emit(kOpConstant, {3u, 18u, FloatBits(0.5f)});
    spv.Emit(kOpConstant, {3u, 19u, FloatBits(1.0f)});
    spv.Emit(kOpConstantComposite, {4u, 20u, 16u, 17u, 18u, 19u});
    spv.Emit(kOpConstant, {3u, 21u, FloatBits(8.0f)});

    spv.Emit(kOpFunction, {1u, 22u, 0u, 2u});
    spv.Emit(kOpLabel, {23u});
    spv.Emit(kOpStore, {9u, 20u});
    spv.Emit(kOpLoad, {4u, 24u, 7u});
    spv.Emit(kOpAccessChain, {8u, 25u, 12u, 14u});
    spv.Emit(kOpStore, {25u, 24u});
    spv.Emit(kOpAccessChain, {13u, 26u, 12u, 15u});
    spv.Emit(kOpStore, {26u, 21u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// Module 2b: Vertex shader where `gl_PerVertex` places `BuiltIn::PointSize` at
// member 0 (Offset 0) and `BuiltIn::Position` at member 1 (Offset 16).
std::vector<u32> BuildOffsetPositionVertexShader()
{
    SpvBuilder spv(28);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kVertex, 20u, {10u});

    spv.Emit(kOpDecorate, {8u, kDecBlock});
    spv.Emit(kOpMemberDecorate, {8u, 0u, kDecBuiltIn, spirv::builtins::kPointSize});
    spv.Emit(kOpMemberDecorate, {8u, 0u, kDecOffset, 0u});
    spv.Emit(kOpMemberDecorate, {8u, 1u, kDecBuiltIn, spirv::builtins::kPosition});
    spv.Emit(kOpMemberDecorate, {8u, 1u, kDecOffset, 16u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeVector, {4u, 3u, 4u});
    spv.Emit(kOpTypeInt, {5u, 32u, 0u});
    spv.Emit(kOpTypePointer, {6u, kScOutput, 4u});
    spv.Emit(kOpTypePointer, {7u, kScOutput, 3u});
    spv.Emit(kOpTypeStruct, {8u, 3u, 4u});
    spv.Emit(kOpTypePointer, {9u, kScOutput, 8u});
    spv.Emit(kOpVariable, {9u, 10u, kScOutput});
    spv.Emit(kOpConstant, {5u, 11u, 0u});
    spv.Emit(kOpConstant, {5u, 12u, 1u});
    spv.Emit(kOpConstant, {3u, 13u, FloatBits(12.0f)});
    spv.Emit(kOpConstant, {3u, 15u, FloatBits(-0.5f)});
    spv.Emit(kOpConstant, {3u, 16u, FloatBits(0.75f)});
    spv.Emit(kOpConstant, {3u, 17u, FloatBits(0.25f)});
    spv.Emit(kOpConstant, {3u, 18u, FloatBits(1.0f)});
    spv.Emit(kOpConstantComposite, {4u, 19u, 15u, 16u, 17u, 18u});

    spv.Emit(kOpFunction, {1u, 20u, 0u, 2u});
    spv.Emit(kOpLabel, {21u});
    spv.Emit(kOpAccessChain, {7u, 22u, 10u, 11u});
    spv.Emit(kOpStore, {22u, 13u});
    spv.Emit(kOpAccessChain, {6u, 23u, 10u, 12u});
    spv.Emit(kOpStore, {23u, 19u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// Module 3: Helper function taking `Uniform*` and `Private*` pointer
// parameters, applying `OpAccessChain` on each `Param` followed by a second
// chained `OpAccessChain` on the resulting pointer.
std::vector<u32> BuildAccessChainParamAndChainedShader()
{
    SpvBuilder spv(44);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kFragment, 35u, {18u, 19u});
    spv.Emit(kOpExecutionMode, {35u, 7u});

    spv.Emit(kOpDecorate, {6u, kDecArrayStride, 16u});
    spv.Emit(kOpDecorate, {7u, kDecBlock});
    spv.Emit(kOpMemberDecorate, {7u, 0u, kDecOffset, 0u});
    spv.Emit(kOpMemberDecorate, {11u, 0u, kDecOffset, 0u});
    spv.Emit(kOpMemberDecorate, {11u, 1u, kDecOffset, 16u});
    spv.Emit(kOpDecorate, {16u, kDecDescriptorSet, 0u});
    spv.Emit(kOpDecorate, {16u, kDecBinding, 2u});
    spv.Emit(kOpDecorate, {18u, kDecLocation, 0u});
    spv.Emit(kOpDecorate, {19u, kDecLocation, 1u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeInt, {4u, 32u, 0u});
    spv.Emit(kOpConstant, {4u, 5u, 4u});
    spv.Emit(kOpTypeArray, {6u, 3u, 5u});
    spv.Emit(kOpTypeStruct, {7u, 6u});
    spv.Emit(kOpTypePointer, {8u, kScUniform, 7u});
    spv.Emit(kOpTypePointer, {9u, kScUniform, 6u});
    spv.Emit(kOpTypePointer, {10u, kScUniform, 3u});
    spv.Emit(kOpTypeStruct, {11u, 3u, 6u});
    spv.Emit(kOpTypePointer, {12u, kScPrivate, 11u});
    spv.Emit(kOpTypePointer, {13u, kScPrivate, 6u});
    spv.Emit(kOpTypePointer, {14u, kScPrivate, 3u});
    spv.Emit(kOpTypePointer, {15u, kScOutput, 3u});
    spv.Emit(kOpVariable, {8u, 16u, kScUniform});
    spv.Emit(kOpVariable, {12u, 17u, kScPrivate});
    spv.Emit(kOpVariable, {15u, 18u, kScOutput});
    spv.Emit(kOpVariable, {15u, 19u, kScOutput});
    spv.Emit(kOpConstant, {4u, 20u, 0u});
    spv.Emit(kOpConstant, {4u, 21u, 1u});
    spv.Emit(kOpConstant, {4u, 22u, 3u});
    spv.Emit(kOpConstant, {3u, 23u, FloatBits(10.0f)});
    spv.Emit(kOpTypeFunction, {24u, 3u, 8u, 12u});

    // Helper: float helper(Uniform* ubo_param, Private* priv_param)
    spv.Emit(kOpFunction, {3u, 25u, 0u, 24u});
    spv.Emit(kOpFunctionParameter, {8u, 26u});
    spv.Emit(kOpFunctionParameter, {12u, 27u});
    spv.Emit(kOpLabel, {28u});
    spv.Emit(kOpAccessChain, {9u, 29u, 26u, 20u});  // Param -> array ptr
    spv.Emit(kOpAccessChain, {10u, 30u, 29u, 22u}); // Chained -> ubo.arr[3]
    spv.Emit(kOpLoad, {3u, 31u, 30u});
    spv.Emit(kOpFAdd, {3u, 32u, 31u, 23u});
    spv.Emit(kOpAccessChain, {13u, 33u, 27u, 21u}); // Param -> priv.arr ptr
    spv.Emit(kOpAccessChain, {14u, 34u, 33u, 21u}); // Chained -> priv.arr[1]
    spv.Emit(kOpStore, {34u, 32u});
    spv.Emit(kOpReturnValue, {31u});
    spv.Emit(kOpFunctionEnd, {});

    // main()
    spv.Emit(kOpFunction, {1u, 35u, 0u, 2u});
    spv.Emit(kOpLabel, {36u});
    spv.Emit(kOpFunctionCall, {3u, 37u, 25u, 16u, 17u});
    spv.Emit(kOpStore, {18u, 37u});
    spv.Emit(kOpAccessChain, {14u, 38u, 17u, 21u, 21u});
    spv.Emit(kOpLoad, {3u, 39u, 38u});
    spv.Emit(kOpStore, {19u, 39u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// Module 4: Fragment shader testing OpDPdx, OpDPdyFine, OpFwidthCoarse on an
// Input location forwarded through single-source OpVectorShuffle, plus
// zero-derivative floor on a constant.
std::vector<u32> BuildDerivativesFragShader()
{
    SpvBuilder spv(26);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kFragment, 14u, {7u, 8u, 9u, 10u, 11u});
    spv.Emit(kOpExecutionMode, {14u, 7u});

    spv.Emit(kOpDecorate, {7u, kDecLocation, 1u});
    spv.Emit(kOpDecorate, {8u, kDecLocation, 0u});
    spv.Emit(kOpDecorate, {9u, kDecLocation, 1u});
    spv.Emit(kOpDecorate, {10u, kDecLocation, 2u});
    spv.Emit(kOpDecorate, {11u, kDecLocation, 3u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeVector, {4u, 3u, 4u});
    spv.Emit(kOpTypePointer, {5u, kScInput, 4u});
    spv.Emit(kOpTypePointer, {6u, kScOutput, 4u});
    spv.Emit(kOpVariable, {5u, 7u, kScInput});
    spv.Emit(kOpVariable, {6u, 8u, kScOutput});
    spv.Emit(kOpVariable, {6u, 9u, kScOutput});
    spv.Emit(kOpVariable, {6u, 10u, kScOutput});
    spv.Emit(kOpVariable, {6u, 11u, kScOutput});
    spv.Emit(kOpConstant, {3u, 12u, FloatBits(3.0f)});
    spv.Emit(kOpConstantComposite, {4u, 13u, 12u, 12u, 12u, 12u});

    spv.Emit(kOpFunction, {1u, 14u, 0u, 2u});
    spv.Emit(kOpLabel, {15u});
    spv.Emit(kOpLoad, {4u, 16u, 7u});
    spv.Emit(kOpVectorShuffle, {4u, 17u, 16u, 16u, 0u, 1u, 2u, 3u});
    spv.Emit(kOpDPdx, {4u, 18u, 17u});
    spv.Emit(kOpDPdyFine, {4u, 19u, 17u});
    spv.Emit(kOpFwidthCoarse, {4u, 20u, 17u});
    spv.Emit(kOpDPdx, {4u, 21u, 13u});
    spv.Emit(kOpStore, {8u, 18u});
    spv.Emit(kOpStore, {9u, 19u});
    spv.Emit(kOpStore, {10u, 20u});
    spv.Emit(kOpStore, {11u, 21u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// Module 5: Constant-color fragment shader emitting vec4(0.25, 0.5, 0.75, 1.0).
std::vector<u32> BuildConstColorFragShader()
{
    SpvBuilder spv(20);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kFragment, 14u, {7u});
    spv.Emit(kOpExecutionMode, {14u, 7u});
    spv.Emit(kOpDecorate, {7u, kDecLocation, 0u});

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeVector, {4u, 3u, 4u});
    spv.Emit(kOpTypePointer, {6u, kScOutput, 4u});
    spv.Emit(kOpVariable, {6u, 7u, kScOutput});
    spv.Emit(kOpConstant, {3u, 8u, FloatBits(0.25f)});
    spv.Emit(kOpConstant, {3u, 9u, FloatBits(0.5f)});
    spv.Emit(kOpConstant, {3u, 10u, FloatBits(0.75f)});
    spv.Emit(kOpConstant, {3u, 11u, FloatBits(1.0f)});
    spv.Emit(kOpConstantComposite, {4u, 12u, 8u, 9u, 10u, 11u});

    spv.Emit(kOpFunction, {1u, 14u, 0u, 2u});
    spv.Emit(kOpLabel, {15u});
    spv.Emit(kOpStore, {7u, 12u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// Module 6: Minimal GLCompute shader with LocalSize(2, 1, 1).
std::vector<u32> BuildSimpleComputeShader()
{
    SpvBuilder spv(10);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kGLCompute, 4u, {});
    spv.Emit(kOpExecutionMode, {4u, 17u, 2u, 1u, 1u}); // LocalSize 2x1x1

    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpFunction, {1u, 4u, 0u, 2u});
    spv.Emit(kOpLabel, {5u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

// ---------------------------------------------------------------------------
// Regression test suites
// ---------------------------------------------------------------------------

void TestSpirvArrayStrideAndUniformUbo()
{
    const std::vector<u32> words = BuildArrayStrideUboShader();
    auto prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));
    EXPECT_TRUE(prog->parse_ok);

    // UBO buffer larger than kMaxStorageBytes (4096 B).
    std::vector<u8> ubo(64u + 320u * 32u, 0u);
    // Poison tightly packed offsets (8 and 64 + 150*16 = 2464) to catch any
    // regression that ignores OpDecorate ArrayStride.
    WriteLeFloat(ubo, 8u, 999.0f);
    WriteLeFloat(ubo, 64u + 150u * 16u, 777.0f);

    // True ArrayStride offsets: scalars[2] @ 32, vecs[150] @ 64 + 150*32 = 4864.
    WriteLeFloat(ubo, 32u, 2.5f);
    const u64 vec_off = 64u + 150u * 32u;
    WriteLeFloat(ubo, vec_off + 0u, 1.0f);
    WriteLeFloat(ubo, vec_off + 4u, -2.0f);
    WriteLeFloat(ubo, vec_off + 8u, 3.0f);
    WriteLeFloat(ubo, vec_off + 12u, 4.0f);

    spirv::ResetIO(prog.get());
    spirv::BindDescriptorBuffer(prog.get(), 0u, 1u, ubo.data(), static_cast<u32>(ubo.size()));
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));

    u32 out[4]{};
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, out, sizeof(out)));
    EXPECT_EQ(out[0], FloatBits(2.5f));
    EXPECT_EQ(out[1], FloatBits(-5.0f));
    EXPECT_EQ(out[2], FloatBits(7.5f));
    EXPECT_EQ(out[3], FloatBits(10.0f));

    // Truncated descriptor buffer: offset 4864 exceeds 128 B -> must clamp to 0
    // without reading past the allocation (ASan guards the exact 128 B slice).
    std::vector<u8> small_ubo(128u, 0u);
    WriteLeFloat(small_ubo, 32u, 2.5f);
    spirv::ResetIO(prog.get());
    spirv::BindDescriptorBuffer(prog.get(), 0u, 1u, small_ubo.data(), static_cast<u32>(small_ubo.size()));
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));

    u32 trunc_out[4]{1u, 1u, 1u, 1u};
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, trunc_out, sizeof(trunc_out)));
    EXPECT_EQ(trunc_out[0], FloatBits(0.0f));
    EXPECT_EQ(trunc_out[1], FloatBits(0.0f));
    EXPECT_EQ(trunc_out[2], FloatBits(0.0f));
    EXPECT_EQ(trunc_out[3], FloatBits(0.0f));

    // Unbound descriptor buffer safely falls back to zeroed uniform storage.
    spirv::BindDescriptorBuffer(prog.get(), 0u, 1u, nullptr, 0u);
    spirv::ResetIO(prog.get());
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));
}

void TestSpirvReadOutputBuiltinWithLeadingLocation0()
{
    {
        const std::vector<u32> words = BuildLeadingLocation0VertexShader();
        auto prog = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));

        spirv::ResetIO(prog.get());
        const u32 in_pos[4] = {FloatBits(1.0f), FloatBits(-2.0f), FloatBits(0.5f), FloatBits(4.0f)};
        EXPECT_TRUE(spirv::WriteInputLocation(prog.get(), 0u, in_pos, sizeof(in_pos)));
        EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));

        u32 pos[4]{};
        EXPECT_TRUE(spirv::ReadOutputBuiltin(prog.get(), spirv::builtins::kPosition, pos, sizeof(pos)));
        EXPECT_EQ(pos[0], FloatBits(1.0f));
        EXPECT_EQ(pos[1], FloatBits(-2.0f));
        EXPECT_EQ(pos[2], FloatBits(0.5f));
        EXPECT_EQ(pos[3], FloatBits(4.0f));

        u32 psize = 0u;
        EXPECT_TRUE(spirv::ReadOutputBuiltin(prog.get(), spirv::builtins::kPointSize, &psize, sizeof(psize)));
        EXPECT_EQ(psize, FloatBits(8.0f));

        u32 color[4]{};
        EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, color, sizeof(color)));
        EXPECT_EQ(color[0], FloatBits(0.125f));
        EXPECT_EQ(color[1], FloatBits(0.25f));
        EXPECT_EQ(color[2], FloatBits(0.5f));
        EXPECT_EQ(color[3], FloatBits(1.0f));
    }

    // Non-zero member index & byte offset for BuiltIn::Position inside Struct.
    {
        const std::vector<u32> words = BuildOffsetPositionVertexShader();
        auto prog = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));

        spirv::ResetIO(prog.get());
        EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));

        u32 psize = 0u;
        EXPECT_TRUE(spirv::ReadOutputBuiltin(prog.get(), spirv::builtins::kPointSize, &psize, sizeof(psize)));
        EXPECT_EQ(psize, FloatBits(12.0f));

        u32 pos[4]{};
        EXPECT_TRUE(spirv::ReadOutputBuiltin(prog.get(), spirv::builtins::kPosition, pos, sizeof(pos)));
        EXPECT_EQ(pos[0], FloatBits(-0.5f));
        EXPECT_EQ(pos[1], FloatBits(0.75f));
        EXPECT_EQ(pos[2], FloatBits(0.25f));
        EXPECT_EQ(pos[3], FloatBits(1.0f));
    }
}

void TestSpirvAccessChainOnParamAndChainedPointers()
{
    const std::vector<u32> words = BuildAccessChainParamAndChainedShader();
    auto prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));

    // UBO holds float[4] with ArrayStride 16 -> element [3] sits at byte 48.
    std::vector<u8> ubo(64u, 0u);
    WriteLeFloat(ubo, 12u, -999.0f); // poison tightly packed index 3
    WriteLeFloat(ubo, 48u, 7.25f);   // true ArrayStride=16 index 3

    spirv::ResetIO(prog.get());
    spirv::BindDescriptorBuffer(prog.get(), 0u, 2u, ubo.data(), static_cast<u32>(ubo.size()));
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));

    u32 out0 = 0u;
    u32 out1 = 0u;
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, &out0, sizeof(out0)));
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 1u, &out1, sizeof(out1)));
    EXPECT_EQ(out0, FloatBits(7.25f));
    EXPECT_EQ(out1, FloatBits(17.25f));
}

void TestSpirvFiniteDifferenceDerivatives()
{
    const std::vector<u32> words = BuildDerivativesFragShader();
    auto prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));

    const u32 uv[4] = {FloatBits(0.25f), FloatBits(0.5f), FloatBits(0.75f), FloatBits(1.0f)};
    const u32 ddx[4] = {FloatBits(0.5f), FloatBits(-0.25f), FloatBits(1.0f), FloatBits(-2.0f)};
    const u32 ddy[4] = {FloatBits(-0.125f), FloatBits(0.75f), FloatBits(0.0f), FloatBits(0.5f)};

    spirv::ResetIO(prog.get());
    EXPECT_TRUE(spirv::WriteInputLocation(prog.get(), 1u, uv, sizeof(uv)));
    spirv::WriteInputLocationDerivatives(prog.get(), 1u, ddx, ddy);
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));

    u32 out_dx[4]{};
    u32 out_dy[4]{};
    u32 out_fw[4]{};
    u32 out_const_dx[4]{1u, 1u, 1u, 1u};
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, out_dx, sizeof(out_dx)));
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 1u, out_dy, sizeof(out_dy)));
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 2u, out_fw, sizeof(out_fw)));
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 3u, out_const_dx, sizeof(out_const_dx)));

    for (u32 c = 0; c < 4u; ++c)
    {
        EXPECT_EQ(out_dx[c], ddx[c]);
        EXPECT_EQ(out_dy[c], ddy[c]);
        EXPECT_EQ(out_const_dx[c], 0u);
    }
    EXPECT_EQ(out_fw[0], FloatBits(0.625f)); // |0.5| + |-0.125|
    EXPECT_EQ(out_fw[1], FloatBits(1.0f));   // |-0.25| + |0.75|
    EXPECT_EQ(out_fw[2], FloatBits(1.0f));   // |1.0| + |0.0|
    EXPECT_EQ(out_fw[3], FloatBits(2.5f));   // |-2.0| + |0.5|

    // ResetIO must clear derivatives back to 0.
    spirv::ResetIO(prog.get());
    EXPECT_TRUE(spirv::WriteInputLocation(prog.get(), 1u, uv, sizeof(uv)));
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, out_dx, sizeof(out_dx)));
    EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 1u, out_dy, sizeof(out_dy)));
    for (u32 c = 0; c < 4u; ++c)
    {
        EXPECT_EQ(out_dx[c], 0u);
        EXPECT_EQ(out_dy[c], 0u);
    }
}

void TestVkShaderPipelinePinRetentionAndZeroLeak()
{
    g_host_current_process = nullptr;
    ResetHostFb();

    const int64_t baseline_allocs = g_live_kmallocs.load(std::memory_order_relaxed);
    const std::vector<u32> vs_words = BuildLeadingLocation0VertexShader();
    const std::vector<u32> fs_words = BuildConstColorFragShader();
    const std::vector<u32> cs_words = BuildSimpleComputeShader();

    gfx::VkInstance inst = 0;
    EXPECT_EQ(gfx::VkCreateInstance(&inst), gfx::VkResult::Success);
    u32 pcount = 1;
    gfx::VkPhysicalDevice phys = 0;
    EXPECT_EQ(gfx::VkEnumeratePhysicalDevices(inst, &pcount, &phys), gfx::VkResult::Success);
    EXPECT_EQ(pcount, 1u);

    gfx::VkDevice dev = 0;
    EXPECT_EQ(gfx::VkCreateDevice(phys, &dev), gfx::VkResult::Success);
    gfx::VkQueue queue = 0;
    EXPECT_EQ(gfx::VkGetDeviceQueue(dev, &queue), gfx::VkResult::Success);
    gfx::VkCommandPool cpool = 0;
    EXPECT_EQ(gfx::VkCreateCommandPool(dev, &cpool), gfx::VkResult::Success);
    gfx::VkPipelineLayout layout = 0;
    EXPECT_EQ(gfx::VkCreatePipelineLayout(dev, &layout), gfx::VkResult::Success);

    // Scanout render target + fullscreen triangle vertex buffer.
    gfx::VkImage rt_img = 0;
    EXPECT_EQ(gfx::VkCreateImage(dev, gfx::VkExtent3D{kHostFbW, kHostFbH, 1u}, gfx::kImageScanoutBacked, &rt_img),
              gfx::VkResult::Success);
    gfx::VkImageView rt_view = 0;
    EXPECT_EQ(gfx::VkCreateImageView(dev, rt_img, &rt_view), gfx::VkResult::Success);
    gfx::VkRenderPass rp = 0;
    EXPECT_EQ(gfx::VkCreateRenderPass(dev, &rp), gfx::VkResult::Success);
    gfx::VkFramebuffer fb = 0;
    EXPECT_EQ(gfx::VkCreateFramebuffer(dev, rp, rt_view, gfx::VkExtent2D{kHostFbW, kHostFbH}, &fb),
              gfx::VkResult::Success);

    constexpr u64 kVbBytes = 3u * 16u;
    gfx::VkBuffer vb = 0;
    EXPECT_EQ(gfx::VkCreateBuffer(dev, kVbBytes, &vb), gfx::VkResult::Success);
    gfx::VkDeviceMemory vb_mem = 0;
    EXPECT_EQ(gfx::VkAllocateMemory(dev, kVbBytes, 1u, &vb_mem), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBindBufferMemory(dev, vb, vb_mem, 0u), gfx::VkResult::Success);
    void* mapped_vb = nullptr;
    EXPECT_EQ(gfx::VkMapMemory(dev, vb_mem, 0u, kVbBytes, &mapped_vb), gfx::VkResult::Success);
    EXPECT_NE(mapped_vb, nullptr);
    if (mapped_vb != nullptr)
    {
        const u32 verts[12] = {
            FloatBits(-1.0f), FloatBits(-1.0f), FloatBits(0.0f),  FloatBits(1.0f), FloatBits(3.0f), FloatBits(-1.0f),
            FloatBits(0.0f),  FloatBits(1.0f),  FloatBits(-1.0f), FloatBits(3.0f), FloatBits(0.0f), FloatBits(1.0f),
        };
        std::memcpy(mapped_vb, verts, sizeof(verts));
    }
    gfx::VkUnmapMemory(dev, vb_mem);

    const int64_t pre_shader_allocs = g_live_kmallocs.load(std::memory_order_relaxed);

    gfx::VkShaderModule vs = 0;
    gfx::VkShaderModule fs = 0;
    EXPECT_EQ(gfx::VkCreateShaderModule(dev, vs_words.data(), vs_words.size() * 4u, &vs), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateShaderModule(dev, fs_words.data(), fs_words.size() * 4u, &fs), gfx::VkResult::Success);
    // Each parsed shader module allocates code_copy + spirv::Program.
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + 4);

    // Two graphics pipelines share both shader modules (pipeline_pins == 2).
    gfx::VkPipeline pipe1 = 0;
    gfx::VkPipeline pipe2 = 0;
    EXPECT_EQ(gfx::VkCreateGraphicsPipeline(dev, layout, vs, fs, &pipe1), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateGraphicsPipeline(dev, layout, vs, fs, &pipe2), gfx::VkResult::Success);

    // Destroy both VkShaderModules while pipe1 and pipe2 are still live.
    gfx::VkDestroyShaderModule(dev, vs);
    gfx::VkDestroyShaderModule(dev, fs);
    // Double-destroy must be an idempotent no-op.
    gfx::VkDestroyShaderModule(dev, vs);

    // Public module queries and new pipeline creation must reject pending-destroy modules.
    gfx::ShaderModuleInfo sinfo{};
    EXPECT_EQ(gfx::VkGetShaderModuleInfoDuet(vs, &sinfo), gfx::VkResult::ErrorInitializationFailed);
    gfx::VkPipeline rejected_pipe = 0;
    EXPECT_EQ(gfx::VkCreateGraphicsPipeline(dev, layout, vs, fs, &rejected_pipe),
              gfx::VkResult::ErrorInitializationFailed);

    // Shaders must remain pinned and executable while pipelines live.
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + 4);
    EXPECT_NE(gfx::internal::ShaderProgram(vs), nullptr);
    EXPECT_NE(gfx::internal::ShaderProgram(fs), nullptr);

    // Record and submit a real shader-rasterized draw via pipe1 AFTER shader destroy.
    gfx::VkCommandBuffer cb = 0;
    EXPECT_EQ(gfx::VkAllocateCommandBuffers(dev, cpool, 1u, &cb), gfx::VkResult::Success);
    auto submit_draw = [&](gfx::VkPipeline pipe)
    {
        ResetHostFb();
        EXPECT_EQ(gfx::VkResetCommandBuffer(cb), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
        gfx::VkClearColorValue clear{};
        const gfx::VkRect2D area{{0, 0}, {kHostFbW, kHostFbH}};
        EXPECT_EQ(gfx::VkCmdBeginRenderPass(cb, rp, fb, area, clear), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Graphics, pipe), gfx::VkResult::Success);
        const u64 vb_off = 0u;
        EXPECT_EQ(gfx::VkCmdBindVertexBuffers(cb, 0u, 1u, &vb, &vb_off), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCmdDraw(cb, 3u, 1u, 0u, 0u), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCmdEndRenderPass(cb), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkQueueSubmit(queue, 1u, &cb, 0u), gfx::VkResult::Success);
    };

    submit_draw(pipe1);
    // First command recording lazily allocates cb's growable heap command tape (1 KMalloc),
    // retained across VkResetCommandBuffer/VkBeginCommandBuffer and freed in VkFreeCommandBuffers.
    const int64_t cb_allocs = g_live_kmallocs.load(std::memory_order_relaxed) - (pre_shader_allocs + 4);
    EXPECT_EQ(cb_allocs, 1);
    EXPECT_EQ(g_fixed_fn_fallback_draws.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(g_fb_pixels_written.load(std::memory_order_relaxed) > 0u);
    // Center pixel painted by BuildConstColorFragShader (0.25, 0.5, 0.75, 1.0).
    const u32 center_px = g_host_fb[(kHostFbH / 2u) * kHostFbW + (kHostFbW / 2u)];
    EXPECT_NE(center_px, 0u);
    const u32 r = (center_px >> 16) & 0xFFu;
    const u32 g = (center_px >> 8) & 0xFFu;
    const u32 b = center_px & 0xFFu;
    EXPECT_TRUE(r >= 62u && r <= 65u);
    EXPECT_TRUE(g >= 126u && g <= 129u);
    EXPECT_TRUE(b >= 190u && b <= 193u);

    // Destroy pipe1 (pipeline_pins: 2 -> 1): shaders STILL pinned & executable via pipe2!
    gfx::VkDestroyPipeline(dev, pipe1);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + cb_allocs + 4);
    EXPECT_NE(gfx::internal::ShaderProgram(vs), nullptr);
    EXPECT_NE(gfx::internal::ShaderProgram(fs), nullptr);

    submit_draw(pipe2);
    EXPECT_EQ(g_fixed_fn_fallback_draws.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(g_fb_pixels_written.load(std::memory_order_relaxed) > 0u);

    // Destroy pipe2 (pipeline_pins: 1 -> 0): deferred teardown frees all 4 shader allocations.
    gfx::VkDestroyPipeline(dev, pipe2);
    EXPECT_EQ(gfx::internal::ShaderProgram(vs), nullptr);
    EXPECT_EQ(gfx::internal::ShaderProgram(fs), nullptr);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + cb_allocs);

    // Compute pipeline retention: destroy CS before VkCmdDispatch + VkQueueSubmit.
    gfx::VkShaderModule cs = 0;
    EXPECT_EQ(gfx::VkCreateShaderModule(dev, cs_words.data(), cs_words.size() * 4u, &cs), gfx::VkResult::Success);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + cb_allocs + 2);
    gfx::VkPipeline cpipe = 0;
    EXPECT_EQ(gfx::VkCreateComputePipeline(dev, layout, cs, &cpipe), gfx::VkResult::Success);
    gfx::VkDestroyShaderModule(dev, cs);
    EXPECT_NE(gfx::internal::ShaderProgram(cs), nullptr);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + cb_allocs + 2);

    const u32 exec_before = gfx::internal::g_spirv_entry_point_executions;
    EXPECT_EQ(gfx::VkResetCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkBeginCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdBindPipeline(cb, gfx::VkPipelineBindPoint::Compute, cpipe), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCmdDispatch(cb, 2u, 1u, 1u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEndCommandBuffer(cb), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkQueueSubmit(queue, 1u, &cb, 0u), gfx::VkResult::Success);
    EXPECT_EQ(gfx::internal::g_spirv_entry_point_executions, exec_before + 4u); // 2 workgroups * LocalSize(2,1,1)

    gfx::VkDestroyPipeline(dev, cpipe);
    EXPECT_EQ(gfx::internal::ShaderProgram(cs), nullptr);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs + cb_allocs);

    // Clean up all handles and verify zero handle/memory leaks.
    EXPECT_EQ(gfx::VkFreeCommandBuffers(dev, cpool, 1u, &cb), gfx::VkResult::Success);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), pre_shader_allocs);
    gfx::VkDestroyBuffer(dev, vb);
    gfx::VkFreeMemory(dev, vb_mem);
    gfx::VkDestroyFramebuffer(dev, fb);
    gfx::VkDestroyRenderPass(dev, rp);
    gfx::VkDestroyImageView(dev, rt_view);
    gfx::VkDestroyImage(dev, rt_img);
    gfx::VkDestroyPipelineLayout(dev, layout);
    gfx::VkDestroyCommandPool(dev, cpool);
    gfx::VkDestroyDevice(dev);
    gfx::VkDestroyInstance(inst);

    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), baseline_allocs);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());

    // Process exit reap (`VkReapByOwner`) while a pipeline pins pending-destroy shaders.
    auto fake_proc = std::make_unique<duetos::core::Process>();
    fake_proc->pid = 77u;
    g_host_current_process = fake_proc.get();

    gfx::VkInstance p_inst = 0;
    gfx::VkPhysicalDevice p_phys = 0;
    gfx::VkDevice p_dev = 0;
    gfx::VkPipelineLayout p_layout = 0;
    gfx::VkShaderModule p_vs = 0;
    gfx::VkShaderModule p_fs = 0;
    gfx::VkPipeline p_pipe = 0;
    u32 p_cnt = 1;
    EXPECT_EQ(gfx::VkCreateInstance(&p_inst), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEnumeratePhysicalDevices(p_inst, &p_cnt, &p_phys), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateDevice(p_phys, &p_dev), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreatePipelineLayout(p_dev, &p_layout), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateShaderModule(p_dev, vs_words.data(), vs_words.size() * 4u, &p_vs), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateShaderModule(p_dev, fs_words.data(), fs_words.size() * 4u, &p_fs), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateGraphicsPipeline(p_dev, p_layout, p_vs, p_fs, &p_pipe), gfx::VkResult::Success);
    gfx::VkDestroyShaderModule(p_dev, p_vs);
    gfx::VkDestroyShaderModule(p_dev, p_fs);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), baseline_allocs + 4);

    g_host_current_process = nullptr;
    const u32 reaped = gfx::VkReapByOwner(77u);
    EXPECT_TRUE(reaped >= 6u);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), baseline_allocs);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
}

void TestConcurrentVkPipelinePinLifecycle()
{
    g_host_current_process = nullptr;
    const int64_t baseline_allocs = g_live_kmallocs.load(std::memory_order_relaxed);
    const std::vector<u32> vs_words = BuildLeadingLocation0VertexShader();
    const std::vector<u32> fs_words = BuildConstColorFragShader();

    gfx::VkInstance inst = 0;
    gfx::VkPhysicalDevice phys = 0;
    gfx::VkDevice dev = 0;
    gfx::VkPipelineLayout layout = 0;
    u32 pcnt = 1;
    EXPECT_EQ(gfx::VkCreateInstance(&inst), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEnumeratePhysicalDevices(inst, &pcnt, &phys), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateDevice(phys, &dev), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreatePipelineLayout(dev, &layout), gfx::VkResult::Success);

    std::atomic<bool> any_error{false};
    auto worker = [&]()
    {
        g_host_current_process = nullptr;
        for (int iter = 0; iter < 16; ++iter)
        {
            gfx::VkShaderModule vs = 0;
            gfx::VkShaderModule fs = 0;
            gfx::VkPipeline pipe = 0;
            if (gfx::VkCreateShaderModule(dev, vs_words.data(), vs_words.size() * 4u, &vs) != gfx::VkResult::Success ||
                gfx::VkCreateShaderModule(dev, fs_words.data(), fs_words.size() * 4u, &fs) != gfx::VkResult::Success)
            {
                any_error.store(true, std::memory_order_relaxed);
                return;
            }
            if (gfx::VkCreateGraphicsPipeline(dev, layout, vs, fs, &pipe) != gfx::VkResult::Success)
            {
                gfx::VkDestroyShaderModule(dev, vs);
                gfx::VkDestroyShaderModule(dev, fs);
                any_error.store(true, std::memory_order_relaxed);
                return;
            }
            gfx::VkDestroyShaderModule(dev, vs);
            gfx::VkDestroyShaderModule(dev, fs);
            if (gfx::internal::ShaderProgram(vs) == nullptr || gfx::internal::ShaderProgram(fs) == nullptr)
            {
                any_error.store(true, std::memory_order_relaxed);
            }
            gfx::VkDestroyPipeline(dev, pipe);
        }
    };

    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();

    EXPECT_FALSE(any_error.load(std::memory_order_relaxed));
    gfx::VkDestroyPipelineLayout(dev, layout);
    gfx::VkDestroyDevice(dev);
    gfx::VkDestroyInstance(inst);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), baseline_allocs);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
}

} // namespace

int main()
{
    TestSpirvArrayStrideAndUniformUbo();
    TestSpirvReadOutputBuiltinWithLeadingLocation0();
    TestSpirvAccessChainOnParamAndChainedPointers();
    TestSpirvFiniteDifferenceDerivatives();
    TestVkShaderPipelinePinRetentionAndZeroLeak();
    TestConcurrentVkPipelinePinLifecycle();
    return ::duetos_host_test::finish_main("complex_apps_regression");
}
