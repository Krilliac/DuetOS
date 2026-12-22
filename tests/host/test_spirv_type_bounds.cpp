// tests/host/test_spirv_type_bounds.cpp
//
// Deep-pass lane L1 (security triage B-G1) regressions for the kernel SPIR-V
// parser / interpreter and the Vulkan shader-module quota, run against the
// real `graphics_vk*.cpp` + `graphics_vk_spirv_*.cpp` TUs under ASan+UBSan:
//   S1  OpTypeVector / OpTypeMatrix component counts outside 2..4 are
//       rejected, and a huge OpTypeArray count can no longer wrap the
//       interpreter's u32 composite sizing (`n * 4u`) into a 4-byte SSA heap
//       slot that a later store overruns at the end of the heap block.
//   S2  Self-referential, mutually recursive and forward type references are
//       rejected (they sent ComputeByteSize into unbounded recursion), as are
//       type graphs nested deeper than 16 or whose unmemoised walk exceeds
//       4096 nodes; duplicate result-id definitions are rejected.
//   S3  Shader modules are charged to their owning pid: a per-process
//       module-count and byte cap, a global user cap, refund on destroy and
//       reap, and no code copy retained when the Program does not build.
//   S25 The OpKill result is reported per call (ExecuteEntryPointReportKill),
//       not through a global shared by concurrent shader runs.
//   F1  OpVectorShuffle component literals past the two source vectors'
//       combined width read as 0 instead of indexing past the interpreter's
//       16-word operand buffer (fuzz-all crash: stack overread / SEGV).
//   F2  A compute LocalSize whose x*y*z wraps u64 (4294836226 * 17362 *
//       247385 == 4 mod 2^64) is rejected by Parse() and by
//       ExecuteComputeWorkgroup; it used to size 4 exec contexts and then
//       seed x*y*z of them (heap-buffer-overflow write).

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
// SPIR-V word-stream builder.
// ---------------------------------------------------------------------------

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace gfx = duetos::subsystems::graphics;
namespace spirv = duetos::subsystems::graphics::spirv;

constexpr u16 kOpNop = 0;
constexpr u16 kOpMemoryModel = 14;
constexpr u16 kOpEntryPoint = 15;
constexpr u16 kOpExecutionMode = 16;
constexpr u16 kOpCapability = 17;
constexpr u16 kOpTypeVoid = 19;
constexpr u16 kOpTypeBool = 20;
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpTypeFloat = 22;
constexpr u16 kOpTypeVector = 23;
constexpr u16 kOpTypeMatrix = 24;
constexpr u16 kOpTypeArray = 28;
constexpr u16 kOpTypeStruct = 30;
constexpr u16 kOpTypePointer = 32;
constexpr u16 kOpTypeFunction = 33;
constexpr u16 kOpConstant = 43;
constexpr u16 kOpConstantComposite = 44;
constexpr u16 kOpFunction = 54;
constexpr u16 kOpFunctionEnd = 56;
constexpr u16 kOpVariable = 59;
constexpr u16 kOpStore = 62;
constexpr u16 kOpDecorate = 71;
constexpr u16 kOpVectorShuffle = 79;
constexpr u16 kOpCompositeConstruct = 80;
constexpr u16 kOpLabel = 248;
constexpr u16 kOpKill = 252;
constexpr u16 kOpReturn = 253;

constexpr u32 kScOutput = 3;
constexpr u32 kScPrivate = 6;
constexpr u32 kDecorationLocation = 30;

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

    void EmitWords(u16 op, const std::vector<u32>& ops)
    {
        const u32 wc = static_cast<u32>(ops.size() + 1u);
        words.push_back((wc << 16) | op);
        for (u32 w : ops)
            words.push_back(w);
    }

    void EmitEntryMain(u32 exec_model, u32 fn_id)
    {
        words.push_back((5u << 16) | kOpEntryPoint);
        words.push_back(exec_model);
        words.push_back(fn_id);
        words.push_back(0x6E69616Du); // "main"
        words.push_back(0u);
    }

    void Prologue(u32 fn_id)
    {
        Emit(kOpCapability, {1u});
        Emit(kOpMemoryModel, {0u, 1u});
        EmitEntryMain(spirv::execution_models::kFragment, fn_id);
        Emit(kOpExecutionMode, {fn_id, 7u});
    }
};

// Ids used by the type-graph modules below: 1 void, 2 fn-void, 3 f32,
// 4 u32, then the type under test from 10 up; main is fn 90 / label 91.
constexpr u32 kFnMain = 90;
constexpr u32 kLabelMain = 91;

void EmitScalarPrelude(SpvBuilder& spv)
{
    spv.Emit(kOpTypeVoid, {1u});
    spv.Emit(kOpTypeFunction, {2u, 1u});
    spv.Emit(kOpTypeFloat, {3u, 32u});
    spv.Emit(kOpTypeInt, {4u, 32u, 0u});
}

void EmitEmptyMain(SpvBuilder& spv)
{
    spv.Emit(kOpFunction, {1u, kFnMain, 0u, 2u});
    spv.Emit(kOpLabel, {kLabelMain});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
}

// Wrap `body` (type declarations after the scalar prelude) in a module with
// a Private variable of type `var_type` (0 = no variable) and an empty main.
std::vector<u32> TypeModule(void (*body)(SpvBuilder&), u32 var_type)
{
    SpvBuilder spv(128);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    body(spv);
    if (var_type != 0)
    {
        spv.Emit(kOpTypePointer, {120u, kScPrivate, var_type});
        spv.Emit(kOpVariable, {120u, 121u, kScPrivate});
    }
    EmitEmptyMain(spv);
    return spv.words;
}

bool ParseWords(const std::vector<u32>& words)
{
    auto prog = std::make_unique<spirv::Program>();
    return spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get());
}

// ---------------------------------------------------------------------------
// S1: vector / matrix component counts.
// ---------------------------------------------------------------------------

std::vector<u32> VectorModule(u32 component_type, u32 count)
{
    SpvBuilder spv(128);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    spv.Emit(kOpTypeBool, {5u});
    spv.Emit(kOpTypeVector, {10u, component_type, count});
    spv.Emit(kOpTypePointer, {120u, kScPrivate, 10u});
    spv.Emit(kOpVariable, {120u, 121u, kScPrivate});
    EmitEmptyMain(spv);
    return spv.words;
}

std::vector<u32> MatrixModule(u32 rows, u32 cols, bool column_is_vector)
{
    SpvBuilder spv(128);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    spv.Emit(kOpTypeVector, {10u, 3u, rows});
    spv.Emit(kOpTypeVector, {11u, 4u, rows}); // integer column (invalid for a matrix)
    spv.Emit(kOpTypeMatrix, {12u, column_is_vector ? 10u : 3u, cols});
    spv.Emit(kOpTypeMatrix, {13u, 10u, 2u});
    spv.Emit(kOpTypePointer, {120u, kScPrivate, 12u});
    spv.Emit(kOpVariable, {120u, 121u, kScPrivate});
    EmitEmptyMain(spv);
    return spv.words;
}

void TestVectorAndMatrixCounts()
{
    for (u32 n = 2; n <= 4; ++n)
    {
        EXPECT_TRUE(ParseWords(VectorModule(3u, n)));
        EXPECT_TRUE(ParseWords(VectorModule(4u, n)));
        EXPECT_TRUE(ParseWords(VectorModule(5u, n)));
    }
    // 0x40000001 * 4 wraps a u32 to 4: the original S1 trigger.
    for (u32 bad : {0u, 1u, 5u, 8u, 16u, 0x40000001u, 0xFFFFFFFFu})
        EXPECT_FALSE(ParseWords(VectorModule(3u, bad)));
    // Vector of a non-scalar (void, a function type, an undeclared id).
    EXPECT_FALSE(ParseWords(VectorModule(1u, 4u)));
    EXPECT_FALSE(ParseWords(VectorModule(2u, 4u)));
    EXPECT_FALSE(ParseWords(VectorModule(77u, 4u)));

    EXPECT_TRUE(ParseWords(MatrixModule(4u, 4u, true)));
    EXPECT_TRUE(ParseWords(MatrixModule(2u, 3u, true)));
    for (u32 bad : {0u, 1u, 5u, 0x40000001u})
        EXPECT_FALSE(ParseWords(MatrixModule(4u, bad, true)));
    EXPECT_FALSE(ParseWords(MatrixModule(4u, 4u, false)));

    // Matrix whose column type is an integer vector.
    {
        SpvBuilder spv(128);
        spv.Prologue(kFnMain);
        EmitScalarPrelude(spv);
        spv.Emit(kOpTypeVector, {11u, 4u, 4u});
        spv.Emit(kOpTypeMatrix, {12u, 11u, 4u});
        EmitEmptyMain(spv);
        EXPECT_FALSE(ParseWords(spv.words));
    }
}

// Interpreter side of S1: a legal OpTypeArray whose component count is
// 0x40000001 used to size its SSA composite as `n * 4u` in u32 (= 4 bytes)
// while reporting `n` components. Filling the 16 KiB SSA heap to 8 bytes
// below its end first puts that 4-byte slot at the very end of the exec
// arena, so the 4-word store from OpCompositeConstruct ran past the KMalloc
// block (ASan heap-buffer-overflow before the fix).
std::vector<u32> HugeArrayCompositeModule()
{
    SpvBuilder spv(64);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    spv.Emit(kOpConstant, {4u, 5u, 1023u});
    spv.Emit(kOpTypeArray, {6u, 3u, 5u}); // float[1023] = 4092 bytes
    spv.Emit(kOpConstant, {4u, 7u, 0x40000001u});
    spv.Emit(kOpTypeArray, {8u, 3u, 7u}); // float[0x40000001]
    spv.Emit(kOpTypeVector, {9u, 3u, 2u});
    spv.Emit(kOpConstant, {3u, 10u, FloatBits(1.0f)});
    spv.Emit(kOpFunction, {1u, kFnMain, 0u, 2u});
    spv.Emit(kOpLabel, {kLabelMain});
    for (u32 id = 30; id < 34; ++id)
        spv.Emit(kOpCompositeConstruct, {6u, id, 10u, 10u}); // 4 x 4092 = 16368 bytes
    spv.Emit(kOpCompositeConstruct, {9u, 34u, 10u, 10u});    // + 8 = 16376 bytes
    spv.Emit(kOpCompositeConstruct, {8u, 35u, 10u, 10u, 10u, 10u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

void TestHugeArrayCompositeDoesNotWrap()
{
    const std::vector<u32> words = HugeArrayCompositeModule();
    auto prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));
    // Must not write past the SSA heap. The oversized composite is refused,
    // so the run itself still completes.
    EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));
}

// ---------------------------------------------------------------------------
// S2: recursive / forward / oversized type graphs, duplicate ids.
// ---------------------------------------------------------------------------

void TestRecursiveAndForwardTypes()
{
    // %10 = OpTypeVector %10 4 (self reference) + a variable that sizes it.
    EXPECT_FALSE(ParseWords(TypeModule([](SpvBuilder& s) { s.Emit(kOpTypeVector, {10u, 10u, 4u}); }, 10u)));
    // %10 = OpTypeStruct %3 %10.
    EXPECT_FALSE(ParseWords(TypeModule([](SpvBuilder& s) { s.Emit(kOpTypeStruct, {10u, 3u, 10u}); }, 10u)));
    // %10 = OpTypeStruct %11 ; %11 = OpTypeStruct %10 (mutual recursion).
    EXPECT_FALSE(ParseWords(TypeModule(
        [](SpvBuilder& s)
        {
            s.Emit(kOpTypeStruct, {10u, 11u});
            s.Emit(kOpTypeStruct, {11u, 10u});
        },
        11u)));
    // %10 = OpTypeArray %10 %len.
    EXPECT_FALSE(ParseWords(TypeModule(
        [](SpvBuilder& s)
        {
            s.Emit(kOpConstant, {4u, 9u, 4u});
            s.Emit(kOpTypeArray, {10u, 10u, 9u});
        },
        10u)));
    // Forward reference: vector of a float declared after it.
    EXPECT_FALSE(ParseWords(TypeModule(
        [](SpvBuilder& s)
        {
            s.Emit(kOpTypeVector, {10u, 11u, 4u});
            s.Emit(kOpTypeFloat, {11u, 32u});
        },
        10u)));
    // Struct member declared later.
    EXPECT_FALSE(ParseWords(TypeModule(
        [](SpvBuilder& s)
        {
            s.Emit(kOpTypeStruct, {10u, 3u, 11u});
            s.Emit(kOpTypeFloat, {11u, 32u});
        },
        0u)));
    // A Pointer may still name a later type (no size walk follows it).
    EXPECT_TRUE(ParseWords(TypeModule(
        [](SpvBuilder& s)
        {
            s.Emit(kOpTypePointer, {10u, kScPrivate, 11u});
            s.Emit(kOpTypeStruct, {11u, 3u, 10u});
        },
        11u)));
    // Duplicate result id (type then constant).
    EXPECT_FALSE(ParseWords(TypeModule([](SpvBuilder& s) { s.Emit(kOpConstant, {4u, 3u, 7u}); }, 0u)));
    // Duplicate result id (two types).
    EXPECT_FALSE(ParseWords(TypeModule([](SpvBuilder& s) { s.Emit(kOpTypeFloat, {3u, 32u}); }, 0u)));
}

// Chain of `levels` nested single-member structs starting at id 10.
std::vector<u32> NestedStructModule(u32 levels)
{
    SpvBuilder spv(128);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    u32 prev = 3u;
    for (u32 l = 0; l < levels; ++l)
    {
        spv.Emit(kOpTypeStruct, {10u + l, prev});
        prev = 10u + l;
    }
    spv.Emit(kOpTypePointer, {120u, kScPrivate, prev});
    spv.Emit(kOpVariable, {120u, 121u, kScPrivate});
    EmitEmptyMain(spv);
    return spv.words;
}

// `levels` structs, each holding 16 copies of the previous one: a DAG with
// a 16^levels unmemoised walk.
std::vector<u32> WideStructModule(u32 levels)
{
    SpvBuilder spv(128);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    u32 prev = 3u;
    for (u32 l = 0; l < levels; ++l)
    {
        std::vector<u32> ops{10u + l};
        for (u32 m = 0; m < 16; ++m)
            ops.push_back(prev);
        spv.EmitWords(kOpTypeStruct, ops);
        prev = 10u + l;
    }
    EmitEmptyMain(spv);
    return spv.words;
}

void TestTypeDepthAndWalkBounds()
{
    // float = depth 1, so 15 nested structs reach the cap of 16.
    EXPECT_TRUE(ParseWords(NestedStructModule(15u)));
    EXPECT_FALSE(ParseWords(NestedStructModule(16u)));
    EXPECT_FALSE(ParseWords(NestedStructModule(60u)));
    // 1 + 16 * (1 + 16) = 273 nodes: fine. Three levels: 4369 > 4096.
    EXPECT_TRUE(ParseWords(WideStructModule(2u)));
    EXPECT_FALSE(ParseWords(WideStructModule(3u)));
    EXPECT_FALSE(ParseWords(WideStructModule(12u)));
}

// ---------------------------------------------------------------------------
// S25: OpKill result is per call.
// ---------------------------------------------------------------------------

std::vector<u32> FragModule(bool kill)
{
    SpvBuilder spv(100);
    spv.Prologue(kFnMain);
    EmitScalarPrelude(spv);
    spv.Emit(kOpFunction, {1u, kFnMain, 0u, 2u});
    spv.Emit(kOpLabel, {kLabelMain});
    spv.Emit(kill ? kOpKill : kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

void TestKillFlagIsPerCall()
{
    const std::vector<u32> kill_words = FragModule(true);
    const std::vector<u32> live_words = FragModule(false);
    auto kill_prog = std::make_unique<spirv::Program>();
    auto live_prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(kill_words.data(), static_cast<u32>(kill_words.size()), kill_prog.get()));
    EXPECT_TRUE(spirv::Parse(live_words.data(), static_cast<u32>(live_words.size()), live_prog.get()));

    bool killed = false;
    EXPECT_TRUE(spirv::ExecuteEntryPointReportKill(kill_prog.get(), "main", &killed));
    EXPECT_TRUE(killed);
    EXPECT_TRUE(spirv::ExecuteEntryPointReportKill(live_prog.get(), "main", &killed));
    EXPECT_FALSE(killed);
    killed = true;
    EXPECT_FALSE(spirv::ExecuteEntryPointReportKill(live_prog.get(), "no_such_entry", &killed));
    EXPECT_FALSE(killed);
    EXPECT_TRUE(spirv::ExecuteEntryPointReportKill(kill_prog.get(), "main", nullptr));

    // Two threads, each with its own module, interleaving runs: each must
    // see only its own result.
    std::atomic<u32> wrong{0};
    auto worker = [&](spirv::Program* prog, bool expect_kill)
    {
        for (int i = 0; i < 4000; ++i)
        {
            bool k = !expect_kill;
            if (!spirv::ExecuteEntryPointReportKill(prog, "main", &k) || k != expect_kill)
                wrong.fetch_add(1, std::memory_order_relaxed);
        }
    };
    std::thread t1(worker, kill_prog.get(), true);
    std::thread t2(worker, live_prog.get(), false);
    t1.join();
    t2.join();
    EXPECT_EQ(wrong.load(), 0u);
}

// ---------------------------------------------------------------------------
// S3: shader-module kheap quota per owner.
// ---------------------------------------------------------------------------

constexpr u32 kQuotaModulesPerProcess = 64;
constexpr u64 kQuotaBytesPerProcess = 16ull * 1024 * 1024;
constexpr u64 kQuotaBytesGlobal = 48ull * 1024 * 1024;

// A valid module padded with OpNop to `total_words` words.
std::vector<u32> PaddedModule(u32 total_words)
{
    std::vector<u32> words = FragModule(false);
    std::vector<u32> out(words.begin(), words.begin() + 5);
    while (out.size() + (words.size() - 5u) < total_words)
        out.push_back((1u << 16) | kOpNop);
    out.insert(out.end(), words.begin() + 5, words.end());
    return out;
}

struct FakeOwner
{
    std::unique_ptr<duetos::core::Process> proc;
    gfx::VkInstance inst = 0;
    gfx::VkPhysicalDevice phys = 0;
    gfx::VkDevice dev = 0;
    std::vector<gfx::VkShaderModule> modules;

    explicit FakeOwner(u64 pid) : proc(std::make_unique<duetos::core::Process>())
    {
        proc->pid = pid;
        OpenDevice();
    }

    void OpenDevice()
    {
        g_host_current_process = proc.get();
        u32 n = 1;
        EXPECT_EQ(gfx::VkCreateInstance(&inst), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkEnumeratePhysicalDevices(inst, &n, &phys), gfx::VkResult::Success);
        EXPECT_EQ(gfx::VkCreateDevice(phys, &dev), gfx::VkResult::Success);
    }

    void Enter() { g_host_current_process = proc.get(); }

    // Create modules from `words` until refused; returns how many succeeded.
    u32 Fill(const std::vector<u32>& words, u32 limit)
    {
        Enter();
        u32 made = 0;
        for (u32 i = 0; i < limit; ++i)
        {
            gfx::VkShaderModule m = 0;
            const gfx::VkResult r = gfx::VkCreateShaderModule(dev, words.data(), words.size() * 4u, &m);
            if (r != gfx::VkResult::Success)
            {
                EXPECT_TRUE(r == gfx::VkResult::ErrorOutOfHostMemory);
                break;
            }
            modules.push_back(m);
            ++made;
        }
        return made;
    }

    void DestroyModules()
    {
        Enter();
        for (gfx::VkShaderModule m : modules)
            gfx::VkDestroyShaderModule(dev, m);
        modules.clear();
    }
};

void TestShaderModuleQuota()
{
    g_host_current_process = nullptr;
    const int64_t baseline = g_live_kmallocs.load(std::memory_order_relaxed);
    const std::vector<u32> small = FragModule(false);
    const u64 small_charge = small.size() * 4u + sizeof(spirv::Program);
    const u32 expect_small = (kQuotaBytesPerProcess / small_charge < kQuotaModulesPerProcess)
                                 ? static_cast<u32>(kQuotaBytesPerProcess / small_charge)
                                 : kQuotaModulesPerProcess;

    {
        FakeOwner a(501u);
        FakeOwner b(502u);
        // Owner A hits its quota well before the 256-slot pool is gone ...
        EXPECT_EQ(a.Fill(small, 300u), expect_small);
        // ... and owner B is unaffected.
        EXPECT_EQ(b.Fill(small, 1u), 1u);
        // Destroying A's modules refunds A.
        a.DestroyModules();
        EXPECT_EQ(a.Fill(small, 1u), 1u);
        a.DestroyModules();
        b.DestroyModules();

        // Byte cap with ~1 MiB modules.
        const std::vector<u32> big = PaddedModule(256u * 1024u - 64u);
        const u64 big_charge = big.size() * 4u + sizeof(spirv::Program);
        const u32 expect_big = static_cast<u32>(kQuotaBytesPerProcess / big_charge);
        EXPECT_TRUE(expect_big < kQuotaModulesPerProcess);
        EXPECT_EQ(a.Fill(big, 300u), expect_big);
        EXPECT_EQ(b.Fill(big, 300u), expect_big);
        // Global cap across user owners.
        FakeOwner c(503u);
        FakeOwner d(504u);
        const u32 c_made = c.Fill(big, 300u);
        const u64 used = static_cast<u64>(expect_big) * 2u * big_charge + static_cast<u64>(c_made) * big_charge;
        EXPECT_TRUE(used <= kQuotaBytesGlobal);
        const u32 d_made = d.Fill(big, 300u);
        EXPECT_TRUE(used + d_made * big_charge <= kQuotaBytesGlobal);
        EXPECT_TRUE(used + (d_made + 1u) * big_charge > kQuotaBytesGlobal || d_made == expect_big);

        // Process-exit reap refunds everything the owner held.
        g_host_current_process = nullptr;
        EXPECT_TRUE(gfx::VkReapByOwner(501u) >= expect_big);
        a.modules.clear(); // reaped together with A's device + instance
        a.OpenDevice();
        EXPECT_EQ(a.Fill(big, 1u), 1u);
        for (FakeOwner* o : {&a, &b, &c, &d})
        {
            o->DestroyModules();
            o->Enter();
            gfx::VkDestroyDevice(o->dev);
            gfx::VkDestroyInstance(o->inst);
        }
    }
    g_host_current_process = nullptr;
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), baseline);
    EXPECT_TRUE(gfx::internal::LeakCheckHandlePools());
}

// A module that passes the structural pre-scan but not Parse() must not keep
// its (up to 1 MiB) code copy in the kernel heap.
void TestUnbuildableModuleKeepsNoCodeCopy()
{
    g_host_current_process = nullptr;
    gfx::VkInstance inst = 0;
    gfx::VkPhysicalDevice phys = 0;
    gfx::VkDevice dev = 0;
    u32 n = 1;
    EXPECT_EQ(gfx::VkCreateInstance(&inst), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkEnumeratePhysicalDevices(inst, &n, &phys), gfx::VkResult::Success);
    EXPECT_EQ(gfx::VkCreateDevice(phys, &dev), gfx::VkResult::Success);

    const std::vector<u32> words = TypeModule([](SpvBuilder& s) { s.Emit(kOpTypeVector, {10u, 10u, 4u}); }, 10u);
    const int64_t before = g_live_kmallocs.load(std::memory_order_relaxed);
    gfx::VkShaderModule m = 0;
    EXPECT_EQ(gfx::VkCreateShaderModule(dev, words.data(), words.size() * 4u, &m), gfx::VkResult::Success);
    EXPECT_EQ(gfx::internal::ShaderProgram(m), nullptr);
    EXPECT_EQ(g_live_kmallocs.load(std::memory_order_relaxed), before);
    gfx::VkDestroyShaderModule(dev, m);
    gfx::VkDestroyDevice(dev);
    gfx::VkDestroyInstance(inst);
}

// ---------------------------------------------------------------------------
// F1: OpVectorShuffle component literals.
// ---------------------------------------------------------------------------

// v1 = (1, 2), v2 = (3, 4); the vec4 Output at Location 0 receives
// OpVectorShuffle v1 v2 {1, 2, lit2, 0xFFFFFFFF}. `lit2` indexes past
// n1 + n2 = 4: 18 read b[16], the first word past the interpreter's u32[16] `b`,
// and 0x3E000036 (the fuzzer's value) faulted far outside it.
std::vector<u32> ShuffleModule(u32 lit2)
{
    SpvBuilder spv(64);
    spv.Prologue(kFnMain);
    spv.Emit(kOpDecorate, {20u, kDecorationLocation, 0u});
    EmitScalarPrelude(spv);
    spv.Emit(kOpTypeVector, {10u, 3u, 2u});
    spv.Emit(kOpTypeVector, {11u, 3u, 4u});
    spv.Emit(kOpTypePointer, {12u, kScOutput, 11u});
    spv.Emit(kOpVariable, {12u, 20u, kScOutput});
    for (u32 i = 0; i < 4; ++i)
        spv.Emit(kOpConstant, {3u, 30u + i, FloatBits(1.0f + static_cast<float>(i))});
    spv.Emit(kOpConstantComposite, {10u, 34u, 30u, 31u});
    spv.Emit(kOpConstantComposite, {10u, 35u, 32u, 33u});
    spv.Emit(kOpFunction, {1u, kFnMain, 0u, 2u});
    spv.Emit(kOpLabel, {kLabelMain});
    spv.Emit(kOpVectorShuffle, {11u, 40u, 34u, 35u, 1u, 2u, lit2, 0xFFFFFFFFu});
    spv.Emit(kOpStore, {20u, 40u});
    spv.Emit(kOpReturn, {});
    spv.Emit(kOpFunctionEnd, {});
    return spv.words;
}

void TestVectorShuffleIndexBounds()
{
    for (u32 lit2 : {3u, 4u, 18u, 0x3E000036u})
    {
        const std::vector<u32> words = ShuffleModule(lit2);
        auto prog = std::make_unique<spirv::Program>();
        EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));
        EXPECT_TRUE(spirv::ExecuteEntryPoint(prog.get(), "main"));
        u32 out[4] = {0xDEADBEEFu, 0xDEADBEEFu, 0xDEADBEEFu, 0xDEADBEEFu};
        EXPECT_TRUE(spirv::ReadOutputLocation(prog.get(), 0u, out, sizeof(out)));
        EXPECT_EQ(out[0], FloatBits(2.0f));
        EXPECT_EQ(out[1], FloatBits(3.0f));
        // Literal 3 selects v2[1]; anything at or past n1 + n2 reads as 0.
        EXPECT_EQ(out[2], (lit2 == 3u) ? FloatBits(4.0f) : 0u);
        EXPECT_EQ(out[3], 0u);
    }
}

// ---------------------------------------------------------------------------
// F2: compute LocalSize bounds.
// ---------------------------------------------------------------------------

constexpr u32 kWrapX = 4294836226u;
constexpr u32 kWrapY = 17362u;
constexpr u32 kWrapZ = 247385u;

std::vector<u32> ComputeModule(u32 lx, u32 ly, u32 lz)
{
    SpvBuilder spv(100);
    spv.Emit(kOpCapability, {1u});
    spv.Emit(kOpMemoryModel, {0u, 1u});
    spv.EmitEntryMain(spirv::execution_models::kGLCompute, kFnMain);
    spv.Emit(kOpExecutionMode, {kFnMain, 17u, lx, ly, lz}); // LocalSize
    EmitScalarPrelude(spv);
    EmitEmptyMain(spv);
    return spv.words;
}

bool RunWorkgroup(spirv::Program* prog, const u32 local[3])
{
    const u32 groups[3] = {1u, 1u, 1u};
    const u32 group_id[3] = {0u, 0u, 0u};
    return spirv::ExecuteComputeWorkgroup(prog, "main", groups, group_id, local);
}

void TestComputeLocalSizeBounds()
{
    // Parse: every dimension must be 1..kMaxWorkgroupInvocations.
    EXPECT_TRUE(ParseWords(ComputeModule(4u, 2u, 1u)));
    EXPECT_TRUE(ParseWords(ComputeModule(spirv::kMaxWorkgroupInvocations, 1u, 1u)));
    const u32 bad_sizes[][3] = {{kWrapX, kWrapY, kWrapZ}, {0u, 1u, 1u}, {1u, 65u, 1u}, {1u, 1u, 0xFFFFFFFFu}};
    for (const auto& b : bad_sizes)
    {
        const std::vector<u32> words = ComputeModule(b[0], b[1], b[2]);
        auto prog = std::make_unique<spirv::Program>();
        const bool parsed = spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get());
        EXPECT_FALSE(parsed);
        // Before the fix Parse() accepted these; drive the real dispatch
        // shape so the old code's overflow shows up under ASan.
        if (parsed && prog->entry_point_count > 0)
        {
            const spirv::EntryPointRecord& ep = prog->entry_points[0];
            const u32 local[3] = {ep.local_size_x, ep.local_size_y, ep.local_size_z};
            EXPECT_FALSE(RunWorkgroup(prog.get(), local));
        }
    }

    // ExecuteComputeWorkgroup on its own: a valid module, a hostile size.
    const std::vector<u32> words = ComputeModule(2u, 1u, 1u);
    auto prog = std::make_unique<spirv::Program>();
    EXPECT_TRUE(spirv::Parse(words.data(), static_cast<u32>(words.size()), prog.get()));
    const u32 ok_local[3] = {2u, 1u, 1u};
    EXPECT_TRUE(RunWorkgroup(prog.get(), ok_local));
    const u32 wrap_local[3] = {kWrapX, kWrapY, kWrapZ};
    EXPECT_FALSE(RunWorkgroup(prog.get(), wrap_local));
    const u32 big_local[3] = {65u, 1u, 1u};
    EXPECT_FALSE(RunWorkgroup(prog.get(), big_local));
}

} // namespace

int main()
{
    TestVectorAndMatrixCounts();
    TestHugeArrayCompositeDoesNotWrap();
    TestRecursiveAndForwardTypes();
    TestTypeDepthAndWalkBounds();
    TestKillFlagIsPerCall();
    TestShaderModuleQuota();
    TestUnbuildableModuleKeepsNoCodeCopy();
    TestVectorShuffleIndexBounds();
    TestComputeLocalSizeBounds();
    return ::duetos_host_test::finish_main("spirv_type_bounds");
}
