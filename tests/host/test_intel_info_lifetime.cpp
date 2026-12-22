// test_intel_info_lifetime.cpp -- hosted regression test for the lifetime
// of the GpuInfo record the Intel RCS ring consumers dereference
// (kernel/drivers/gpu/intel_gpu.cpp, C-S1).
//
// GpuInit builds each GpuInfo on its stack, runs the vendor probe against
// it (intel::Bringup), copies it into the GPU table, and lets the stack
// record die. Bringup used to retain `&g`, so every later ring submission
// (IntelRcsStoreImmProbe, the batch/BLT probes, IntelBltColorFill) read
// `mmio_virt` out of a dead frame. This test hands Bringup a heap record,
// frees it, then drives a ring submission: under ASan the pre-fix code is a
// heap-use-after-free; with the fix the driver reads its own copy.
//
// The fake device is single-threaded: the MonotonicNs stub (called inside
// every HEAD poll) plays the engine, moving HEAD to TAIL and executing any
// MI_STORE_DWORD_IMM it finds between them.
//
// Linked production kernel TUs (DUETOS_HOST_TEST=1):
//   - kernel/drivers/gpu/intel_gpu.cpp
//   - kernel/drivers/gpu/intel_guc.cpp

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "core/boot_cmdline.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "drivers/gpu/intel_guc.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/framebuffer.h"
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

namespace
{

struct FakeDma
{
    u64 phys;
    void* virt;
    u64 bytes;
};

std::vector<FakeDma> g_dma;
u64 g_next_phys = 0x10000000ull;
u8* g_engine_bar = nullptr; // BAR the fake engine services; nullptr = idle
u64 g_fake_ns = 0;
u32 g_stores_executed = 0;

u32 LoadLe32(const u8* p)
{
    u32 v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void StoreLe32(u8* p, u32 v)
{
    std::memcpy(p, &v, sizeof(v));
}

void* DmaVirtForPhys(u64 phys)
{
    for (const FakeDma& d : g_dma)
    {
        if (phys >= d.phys && phys < d.phys + d.bytes)
            return static_cast<u8*>(d.virt) + (phys - d.phys);
    }
    return nullptr;
}

// One engine step: execute the ring from HEAD to TAIL and retire it.
void RunFakeEngine()
{
    using namespace duetos::drivers::gpu::intel;
    if (g_engine_bar == nullptr || g_dma.empty())
        return;
    const u32 head = LoadLe32(g_engine_bar + kIntelRcsHead);
    const u32 tail = LoadLe32(g_engine_bar + kIntelRcsTail);
    if (head == tail)
        return;
    const u64 start = LoadLe32(g_engine_bar + kIntelRcsStart);
    auto* ring = static_cast<const u32*>(DmaVirtForPhys(start));
    if (ring != nullptr)
    {
        const u32 ring_dw = static_cast<u32>(kIntelRingBytes / 4u);
        u32 dw = (head / 4u) % ring_dw;
        const u32 end_dw = (tail / 4u) % ring_dw;
        while (dw != end_dw)
        {
            if (ring[dw] == kIntelMiStoreDwordImm && dw + 3u < ring_dw)
            {
                const u64 addr = static_cast<u64>(ring[dw + 1u]) | (static_cast<u64>(ring[dw + 2u]) << 32);
                if (auto* dst = static_cast<u32*>(DmaVirtForPhys(addr)); dst != nullptr)
                {
                    *dst = ring[dw + 3u];
                    ++g_stores_executed;
                }
                dw = (dw + 4u) % ring_dw;
                continue;
            }
            // Bringup keeps the ring only if a 2D fill lands: paint its one row.
            if ((ring[dw] & 0xFFC00000u) == kXyFastColorBltCmd && dw + kXyFastColorBltDwords <= ring_dw)
            {
                const u64 addr = static_cast<u64>(ring[dw + 4u]) | (static_cast<u64>(ring[dw + 5u]) << 32);
                auto* px = static_cast<u32*>(DmaVirtForPhys(addr));
                for (u32 x = 0; px != nullptr && x < (ring[dw + 3u] & 0xFFFFu); ++x)
                    px[x] = ring[dw + 7u];
                dw = (dw + kXyFastColorBltDwords) % ring_dw;
                continue;
            }
            dw = (dw + 1u) % ring_dw;
        }
    }
    StoreLe32(g_engine_bar + kIntelRcsHead, tail);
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
    RunFakeEngine();
    return ++g_fake_ns; // never 0, never advances past the 100 ms timeout
}

} // namespace duetos::time

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return 0u;
}

const GpuInfo& Gpu(u64)
{
    static GpuInfo none{};
    return none;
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

void ProbeFirmwareBlob(const char*, const char*, const char*) {}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    static VirtioScanoutInfo none{};
    return none;
}

bool VirtioGpuResetScanout(u32, u32)
{
    return false;
}

namespace intel
{

void IntelDisplayProbe(const GpuInfo&) {}

bool ForcewakeGetForRing(const GpuInfo&)
{
    return true;
}

void ForcewakePutForRing(const GpuInfo&) {}
void IntelRingUnstop(const GpuInfo&) {}

// Identity page table: this test is about the GpuInfo record, not translation
// (test_intel_ring_live.cpp).
u64 GgttInit(const GpuInfo&)
{
    return 1ull;
}

bool GgttReady()
{
    return true;
}

u64 GgttMapPage(const GpuInfo&, u64 phys)
{
    return phys;
}

::duetos::core::Result<void> IntelGscFwParse(const u8*, u32, IntelGscFwParsed*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}

void IntelGscFwLog(const IntelGscFwParsed&) {}

} // namespace intel
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{

FramebufferInfo FramebufferGet()
{
    return FramebufferInfo{};
}

bool FramebufferRebindExternal(void*, u64, u32, u32, u32, u8)
{
    return false;
}

void FramebufferDropComposeBuffers() {}

} // namespace duetos::drivers::video

int main()
{
    using namespace duetos::drivers::gpu;

    // Gen12 Tiger Lake: a verified forcewake generation, so Bringup programs
    // the ring instead of bailing out as Unsupported.
    std::vector<u8> bar0(512u * 1024u, 0u);
    g_engine_bar = bar0.data();

    // The caller-owned record GpuInit hands to the vendor probe. Heap, not
    // stack, so ASan reports a retained pointer deterministically.
    auto* caller_record = new GpuInfo{};
    caller_record->vendor_id = kVendorIntel;
    caller_record->device_id = 0x9A49u;
    caller_record->mmio_phys = 0xF0000000ull;
    caller_record->mmio_size = static_cast<u64>(bar0.size());
    caller_record->mmio_virt = bar0.data();
    caller_record->mmio_live = true;

    const auto br = intel::Bringup(*caller_record);
    EXPECT_TRUE(br.has_value());
    EXPECT_TRUE(intel::IsBroughtUp());

    // GpuInit's record goes away once the probe returns.
    delete caller_record;
    caller_record = nullptr;

    // A later ring submission must not touch the dead record: the store
    // executes through the driver's own copy of the BAR mapping.
    const u32 stores_before = g_stores_executed;
    const u32 stored = intel::IntelRcsStoreImmProbe(0x5EED1234u);
    EXPECT_EQ(stored, 0x5EED1234u);
    EXPECT_EQ(g_stores_executed, stores_before + 1u);

    // A second Bringup is refused (ring already owned) and keeps the copy.
    GpuInfo again{};
    again.vendor_id = kVendorIntel;
    again.device_id = 0x9A49u;
    again.mmio_virt = bar0.data();
    again.mmio_size = static_cast<u64>(bar0.size());
    again.mmio_live = true;
    const auto br2 = intel::Bringup(again);
    EXPECT_FALSE(br2.has_value());
    EXPECT_EQ(intel::IntelRcsStoreImmProbe(0x0BADF00Du), 0x0BADF00Du);

    g_engine_bar = nullptr;
    return finish_main("intel_info_lifetime");
}
