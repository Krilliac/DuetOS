// test_intel_ring_live.cpp -- the Intel render ring against a fake Gen9 GT.
//
// Links the real intel_gpu.cpp, intel_forcewake.cpp, intel_ggtt.cpp and
// intel_guc.cpp. The fake GT is a 16 MiB BAR0 in host memory. It is
// single-threaded: every MonotonicNs call (the driver makes one per poll) runs
// one step of the hardware. A step answers the forcewake requests, parks the
// ring when STOP_RING is set, and executes the ring from HEAD to TAIL.
//
// The fake follows the register rules of the Linux v6.12 i915 headers. It is
// not a proof that a real GPU runs these commands.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "core/boot_cmdline.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "time/timekeeper.h"

#include <cstdlib>
#include <cstring>
#include <vector>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::uptr;
using duetos::usize;
using namespace duetos::drivers::gpu;

namespace
{

// Register offsets as the hardware has them, not as the driver spells them.
constexpr u64 kHwTail = 0x2030;
constexpr u64 kHwHead = 0x2034;
constexpr u64 kHwStart = 0x2038;
constexpr u64 kHwCtl = 0x203C;
constexpr u64 kHwMiMode = 0x209C;
constexpr u64 kHwFwRenderReq = 0xA278;
constexpr u64 kHwFwRenderAck = 0x0D84;
constexpr u64 kHwFwGtReq = 0xA188;
constexpr u64 kHwFwGtAck = 0x130044;
constexpr u64 kHwGgttFlush = 0x101008;     // GFX_FLSH_CNTL_GEN6
constexpr u32 kHwUseGgtt = 1u << 22;       // MI_STORE_DWORD_IMM: the address is a GGTT address
constexpr u32 kHwHeadWrapOne = 0x00200000; // RING_HEAD bits 31:21 count the wraps
constexpr u32 kHwHeadAddr = 0x001FFFFC;
constexpr u32 kHwFwRelease = 0x00010000; // mask bit 16 set, KERNEL bit 0 clear
constexpr u32 kStopRing = 1u << 8;
constexpr u32 kModeIdle = 1u << 9;
constexpr u32 kRingBytes = 4096;

struct FakeDma
{
    u64 phys;
    void* virt;
    u64 bytes;
};

std::vector<FakeDma> g_dma;
u64 g_next_phys = 0x10000000ull;
std::vector<u8> g_bar;
GpuInfo g_gpu{};
u64 g_now = 0;
u64 g_ns_step = 1000;
bool g_stall = false;       // HEAD never moves
bool g_drop_stores = false; // HEAD moves, MI_STORE_DWORD_IMM does nothing
bool g_drop_2d = false;     // HEAD moves, the 2D commands do nothing

u32 Reg(u64 offset)
{
    u32 v = 0;
    std::memcpy(&v, g_bar.data() + offset, sizeof(v));
    return v;
}

void SetReg(u64 offset, u32 v)
{
    std::memcpy(g_bar.data() + offset, &v, sizeof(v));
}

void* DmaVirt(u64 phys)
{
    for (const FakeDma& d : g_dma)
        if (phys >= d.phys && phys < d.phys + d.bytes)
            return static_cast<u8*>(d.virt) + (phys - d.phys);
    return nullptr;
}

// Dword at a GGTT address, or nullptr for a fault. The engine never sees a
// physical address: the page table in the upper half of BAR0 translates it.
u32* GpuDword(u64 ggtt)
{
    const u64 table = g_bar.size() / 2u;
    const u64 slot = table + (ggtt >> 12) * 8u;
    if (slot + 8u > g_bar.size())
        return nullptr;
    u64 pte = 0;
    std::memcpy(&pte, g_bar.data() + slot, sizeof(pte));
    if ((pte & 1u) == 0)
        return nullptr;
    return static_cast<u32*>(DmaVirt((pte & 0x00003FFFFFFFF000ull) | (ggtt & 0xFFFu)));
}

// Masked register: the high half says which low bits the write changes.
void ApplyMasked(u64 request, u64 ack)
{
    const u32 req = Reg(request);
    const u32 mask = req >> 16;
    SetReg(ack, (Reg(ack) & ~mask) | (req & mask));
}

u32 CommandDwords(u32 dw0)
{
    if ((dw0 >> 29) == 2u) // 2D client
        return (dw0 & 0xFFu) + 2u;
    const u32 op = (dw0 >> 23) & 0x3Fu;
    return op < 0x10u ? 1u : (dw0 & 0x3Fu) + 2u;
}

void ExecStore(const u32* c)
{
    // Without the GGTT bit the address goes through a per-process table that
    // nobody set up.
    if (g_drop_stores || (c[0] & kHwUseGgtt) == 0)
        return;
    if (u32* dst = GpuDword(c[1] | (static_cast<u64>(c[2]) << 32)); dst != nullptr)
        *dst = c[3];
}

void ExecBatch(u64 addr)
{
    for (u32 guard = 0; guard < 64u; ++guard)
    {
        const u32* c = GpuDword(addr);
        if (c == nullptr || ((c[0] >> 23) & 0x3Fu) == 0x0Au) // MI_BATCH_BUFFER_END
            return;
        if (((c[0] >> 23) & 0x3Fu) == 0x20u)
            ExecStore(c);
        addr += CommandDwords(c[0]) * 4ull;
    }
}

void ExecColorBlt(const u32* c)
{
    if (g_drop_2d)
        return;
    const u32 pitch = c[1] & 0xFFFFu;
    const u64 base = c[4] | (static_cast<u64>(c[5]) << 32);
    for (u32 y = c[2] >> 16; y < c[3] >> 16; ++y)
        for (u32 x = c[2] & 0xFFFFu; x < (c[3] & 0xFFFFu); ++x)
            if (u32* px = GpuDword(base + static_cast<u64>(y) * pitch + x * 4ull); px != nullptr)
                *px = c[6];
}

void RunRing()
{
    const u32 tail = Reg(kHwTail);
    const u32 head = Reg(kHwHead);
    u32 wraps = head & ~(kHwHeadAddr | 3u);
    if (g_stall || (Reg(kHwCtl) & 1u) == 0 || (head & kHwHeadAddr) == tail)
        return;
    const u32* ring = GpuDword(Reg(kHwStart));
    if (ring == nullptr)
        return;
    u32 dw = (head & kHwHeadAddr) / 4u;
    while (dw != tail / 4u)
    {
        const u32* c = ring + dw;
        const u32 op = (c[0] >> 23) & 0x3Fu;
        if ((c[0] >> 29) == 2u)
            ExecColorBlt(c);
        else if (op == 0x20u)
            ExecStore(c);
        else if (op == 0x31u)
            ExecBatch(c[1] | (static_cast<u64>(c[2]) << 32));
        dw += CommandDwords(c[0]);
        if (dw >= kRingBytes / 4u)
        {
            dw = 0;
            wraps += kHwHeadWrapOne;
        }
    }
    SetReg(kHwHead, wraps | tail);
}

void HardwareStep()
{
    if (g_bar.empty())
        return;
    ApplyMasked(kHwFwRenderReq, kHwFwRenderAck);
    ApplyMasked(kHwFwGtReq, kHwFwGtAck);
    const u32 mode = Reg(kHwMiMode);
    if ((mode & kStopRing) != 0)
        SetReg(kHwMiMode, mode | kModeIdle);
    else
        RunRing();
}

// A powered-up Gen9 GT with nothing programmed, and a driver that never ran.
void ResetWorld(usize bar_bytes)
{
    intel::ResetStateForTest();
    intel::GgttResetForTest();
    for (const FakeDma& d : g_dma)
        std::free(d.virt);
    g_dma.clear();
    g_bar.assign(bar_bytes, 0);
    g_ns_step = 1000;
    g_stall = false;
    g_drop_stores = false;
    g_drop_2d = false;
    g_gpu = {};
    g_gpu.vendor_id = kVendorIntel;
    g_gpu.device_id = 0x1916; // Skylake GT2
    g_gpu.mmio_phys = 0xF0000000ull;
    g_gpu.mmio_size = bar_bytes;
    g_gpu.mmio_virt = g_bar.data();
    g_gpu.mmio_live = true;
}

constexpr usize kFullBar = 16u * 1024u * 1024u;

// Nobody can use the ring any more: it is stopped and the GT may sleep.
void ExpectRingGivenUp()
{
    EXPECT_FALSE(intel::IsBroughtUp());
    EXPECT_FALSE(intel::IntelBltColorFillVerified());
    EXPECT_EQ(Reg(kHwCtl) & 1u, 0u);
    EXPECT_EQ(Reg(kHwFwRenderReq), kHwFwRelease);
    EXPECT_EQ(Reg(kHwFwGtReq), kHwFwRelease);
}

// A GT held awake with a dead ring never enters RC6: a warm laptop with an
// idle GPU. Every path that gives the ring up has to let go.
void TestForcewakeReleasedWhenTheRingIsGivenUp()
{
    // The bring-up itself fails.
    ResetWorld(kFullBar);
    g_stall = true;
    g_ns_step = 60ull * 1000 * 1000;
    EXPECT_FALSE(intel::Bringup(g_gpu).has_value());
    ExpectRingGivenUp();

    // A ring whose fills work keeps the GT awake. Only Bringup ran here: a
    // release build has no boot self-test.
    ResetWorld(kFullBar);
    EXPECT_TRUE(intel::Bringup(g_gpu).has_value());
    EXPECT_TRUE(intel::IsBroughtUp());
    EXPECT_TRUE(intel::IntelBltColorFillVerified());
    EXPECT_EQ(intel::QuarantinedDmaCountForTest(), 0u);
    EXPECT_EQ(g_dma.size(), 3u); // ring, GGTT filler page, store target; the probes' pages went back
    EXPECT_EQ(Reg(kHwFwRenderAck) & 1u, 1u);
    EXPECT_EQ(Reg(kHwFwGtAck) & 1u, 1u);

    // It moves HEAD, but the store never lands.
    ResetWorld(kFullBar);
    g_drop_stores = true;
    EXPECT_FALSE(intel::Bringup(g_gpu).has_value());
    ExpectRingGivenUp();

    // The store lands, but the ring drops 2D commands: no fill can use it.
    ResetWorld(kFullBar);
    g_drop_2d = true;
    EXPECT_FALSE(intel::Bringup(g_gpu).has_value());
    ExpectRingGivenUp();
    // The fill may still land: its page must not go back to the allocator.
    EXPECT_EQ(intel::QuarantinedDmaCountForTest(), 1u);
    EXPECT_EQ(g_dma.size(), 4u);   // ring, GGTT filler page, store target, fill target
    intel::IntelRcsRingSelfTest(); // it reports, it does not start the ring again
    ExpectRingGivenUp();

    // A later probe times out.
    ResetWorld(kFullBar);
    EXPECT_TRUE(intel::Bringup(g_gpu).has_value());
    g_stall = true;
    g_ns_step = 60ull * 1000 * 1000;
    EXPECT_EQ(intel::IntelBatchExecProbe(0xBA7C0DE5u), 0xFFFFFFFFu);
    ExpectRingGivenUp();
}

// A drivers/gpu restart runs GpuInit, and so Bringup, again. A ring that was
// given up stays given up: no register write, no forcewake, no new ring page.
void TestRingGivenUpStaysGivenUpAfterARestart()
{
    enum class Failure
    {
        NeverAnswers, // HEAD does not reach TAIL during bring-up
        DropsFills,
        TimesOutLater,
    };
    for (const Failure failure : {Failure::NeverAnswers, Failure::DropsFills, Failure::TimesOutLater})
    {
        ResetWorld(kFullBar);
        g_drop_2d = failure == Failure::DropsFills;
        if (failure == Failure::NeverAnswers)
        {
            g_stall = true;
            g_ns_step = 60ull * 1000 * 1000;
        }
        (void)intel::Bringup(g_gpu);
        if (failure == Failure::TimesOutLater)
        {
            // Verified at boot, then a submission times out.
            EXPECT_TRUE(intel::IsBroughtUp());
            g_stall = true;
            g_ns_step = 60ull * 1000 * 1000;
            EXPECT_EQ(intel::IntelBatchExecProbe(0xBA7C0DE5u), 0xFFFFFFFFu);
        }
        ExpectRingGivenUp();

        // The GPU works now, so only the driver's own memory can refuse.
        g_stall = false;
        g_drop_2d = false;
        g_ns_step = 1000;
        const std::vector<u8> bar_before = g_bar;
        const usize pages_before = g_dma.size();
        const auto again = intel::Bringup(g_gpu);
        EXPECT_FALSE(again.has_value());
        EXPECT_TRUE(!again.has_value() && again.error() == duetos::core::ErrorCode::Unsupported);
        ExpectRingGivenUp();
        EXPECT_TRUE(g_bar == bar_before);
        EXPECT_EQ(g_dma.size(), pages_before);
    }
}

// The ring, the store target and the batch are all found through the GGTT.
void TestRingRunsThroughTheGgtt()
{
    ResetWorld(kFullBar);
    EXPECT_TRUE(intel::Bringup(g_gpu).has_value());
    // The engine keeps translations; only this write drops them.
    EXPECT_EQ(Reg(kHwGgttFlush), 1u);
    // The firmware picture lives in the low slots.
    EXPECT_TRUE((Reg(kHwStart) >> 12) >= (kFullBar / 2u / 8u) * 7u / 8u);
    EXPECT_EQ(intel::IntelRcsStoreImmProbe(0xC0DEFACEu), 0xC0DEFACEu);
    EXPECT_EQ(intel::IntelBatchExecProbe(0xBA7C0DE5u), 0xBA7C0DE5u);
    EXPECT_EQ(intel::IntelBltColorFillProbe(0xFF00FF00u), 0xFF00FF00u);
    EXPECT_TRUE(intel::IntelBltColorFillVerified());
}

// RING_HEAD carries a wrap count above the offset, so it stops being equal to
// RING_TAIL after the first trip around the ring. A fill takes 40 bytes of a
// 4 KiB ring: the 200 fills wrap it once or more.
void TestFillsSurviveTheRingWrapping()
{
    ResetWorld(kFullBar);
    EXPECT_TRUE(intel::Bringup(g_gpu).has_value());
    EXPECT_EQ(intel::IntelBltColorFillProbe(0xFF00FF00u), 0xFF00FF00u);

    auto surface = duetos::mm::AllocDmaCoherent(4096, duetos::mm::Zone::Normal);
    EXPECT_TRUE(surface.has_value());
    const intel::BltSurfaceDescriptor desc{surface.value().phys, surface.value().virt, {4096, 32, 32, 128, 32}};
    const auto* pixels = static_cast<const u32*>(surface.value().virt);
    u32 failed = 0;
    for (u32 i = 0; i < 200u; ++i)
        if (!intel::IntelBltColorFill(desc, 0, 0, 32, 32, 0xFF000000u | i) || pixels[1023] != (0xFF000000u | i))
            ++failed;
    EXPECT_EQ(failed, 0u);
    EXPECT_TRUE((Reg(kHwHead) & ~(kHwHeadAddr | 3u)) != 0); // it did wrap
    EXPECT_TRUE(intel::IntelBltColorFillVerified());
    // The other submitters read the same register.
    EXPECT_EQ(intel::IntelRcsStoreImmProbe(0xC0DEFACEu), 0xC0DEFACEu);
    EXPECT_EQ(intel::IntelBatchExecProbe(0xBA7C0DE5u), 0xBA7C0DE5u);
    EXPECT_EQ(intel::IntelBltColorFillProbe(0xFF00FF00u), 0xFF00FF00u);

    // A GPU that fell off the bus reads all ones, which is not an idle ring.
    SetReg(kHwHead, 0xFFFFFFFFu);
    SetReg(kHwTail, 0xFFFFFFFFu);
    EXPECT_FALSE(intel::IntelBltColorFill(desc, 0, 0, 32, 32, 0xFF123456u));
}

// No page table, no ring: a physical RING_START would make the engine fetch
// commands from wherever the firmware's table points.
void TestRingIsNotTouchedWithoutTheGgtt()
{
    ResetWorld(2u * 1024u * 1024u); // too small for the page table
    constexpr u32 kSentinel = 0x5A5A5A5A;
    for (const u64 reg : {kHwTail, kHwHead, kHwStart, kHwCtl})
        SetReg(reg, kSentinel);
    EXPECT_FALSE(intel::Bringup(g_gpu).has_value());
    EXPECT_FALSE(intel::IsBroughtUp());
    for (const u64 reg : {kHwTail, kHwHead, kHwStart, kHwCtl})
        EXPECT_EQ(Reg(reg), kSentinel);
    EXPECT_EQ((Reg(kHwFwRenderAck) | Reg(kHwFwGtAck)) & 1u, 0u);
    EXPECT_EQ(g_dma.size(), 0u); // the ring page went back
}

} // namespace

namespace duetos::core
{

const char* FindBootCmdline(uptr)
{
    return "";
}

bool CmdlineMatches(const char*, const char*, const char*)
{
    return false;
}

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}

Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}

void FwRelease(const FwBlob&) {}

} // namespace duetos::core

namespace duetos::mm
{

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    void* v = std::calloc(1, static_cast<usize>(bytes));
    if (v == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    DmaBuffer b{};
    b.virt = v;
    b.phys = g_next_phys;
    b.bytes = bytes;
    b.zone = zone;
    g_dma.push_back(FakeDma{g_next_phys, v, bytes});
    g_next_phys += (bytes + 0xFFFull) & ~0xFFFull;
    return b;
}

void FreeDmaCoherent(const DmaBuffer& b)
{
    for (usize i = 0; i < g_dma.size(); ++i)
    {
        if (g_dma[i].phys == b.phys)
        {
            std::free(g_dma[i].virt);
            g_dma.erase(g_dma.begin() + static_cast<std::ptrdiff_t>(i));
            return;
        }
    }
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}

} // namespace duetos::mm

namespace duetos::time
{

u64 MonotonicNs()
{
    HardwareStep();
    g_now += g_ns_step;
    return g_now;
}

} // namespace duetos::time

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return 1;
}

bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = GpuCount();
    if (out == nullptr || index >= GpuCount())
        return false;
    *out = g_gpu;
    return true;
}

void ProbeFirmwareBlob(const char*, const char*, const char*) {}

namespace intel
{

void IntelDisplayProbe(const GpuInfo&) {}

::duetos::core::Result<void> IntelGscFwParse(const u8*, u32, IntelGscFwParsed*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}

void IntelGscFwLog(const IntelGscFwParsed&) {}

} // namespace intel
} // namespace duetos::drivers::gpu

int main()
{
    TestForcewakeReleasedWhenTheRingIsGivenUp();
    TestRingGivenUpStaysGivenUpAfterARestart();
    TestRingRunsThroughTheGgtt();
    TestRingIsNotTouchedWithoutTheGgtt();
    TestFillsSurviveTheRingWrapping();
    ResetWorld(0);
    return finish_main("intel_ring_live");
}
