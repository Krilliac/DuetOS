// tests/host/test_dp_gpu_dma_mmio_bounds.cpp
//
// Deep Pass regression tests for GPU DMA timeout quarantine and MMIO/GGTT bounds:
//   - dual:s12:0+0: Intel IntelBatchExecProbe / IntelBltColorFillProbe / Bringup
//                   must not free DMA pages while timed-out GPU work or GGTT PTEs
//                   remain live.
//   - gm:s11:01:    AMD AmdCpWriteDataProbe must not free scratch DMA on RPTR
//                   poll timeout and must halt/disarm CP; ring/MMIO state locked.
//   - gm:s11:03:    AMD AmdReg32/AmdReg32Write and AmdCpLoadMicrocode must enforce
//                   the actual mapped BAR5 byte size rather than 1 MiB kAmdMmioCap.
//   - gm:s11:04:    Intel IntelReg32/64{,Write} and GgttInit must enforce
//                   BoundedBar0MapSize (16 MiB cap) with overflow-safe bounds.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "core/boot_cmdline.h"
#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "drivers/gpu/intel_guc.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "time/timekeeper.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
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

struct DmaEntry
{
    u64 phys;
    void* virt;
    u64 bytes;
    bool freed;
};

std::vector<DmaEntry> g_dma_log;
u64 g_next_phys = 0x10000000ULL;

constexpr u64 kIntelBarBytes = 4u * 1024u * 1024u;
u8* g_intel_bar = nullptr;
bool g_intel_stall_head = false;
u64 g_fake_ns = 1000ULL;
u64 g_ns_step = 1000ULL;

u8* g_amd_bar5 = nullptr;
u64 g_amd_bar5_phys = 0xE0000000ULL;
u64 g_amd_bar5_size = 0u;
std::vector<u8> g_mock_ucode_blob;
bool g_serve_mock_ucode = false;
bool g_serve_mock_rlc = false;

void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

std::vector<u8> BuildValidAmdGfxV1Ucode()
{
    // 44-byte gfx_firmware_header_v1_0 + 4 dwords (16 bytes) of microcode payload = 60 bytes.
    std::vector<u8> b(60u, 0u);
    StoreLe32(b.data() + 0x00u, 60u); // size_bytes
    StoreLe32(b.data() + 0x04u, 44u); // header_size_bytes
    StoreLe16(b.data() + 0x08u, 1u);  // header_version_major
    StoreLe16(b.data() + 0x0Au, 0u);  // header_version_minor
    StoreLe16(b.data() + 0x0Cu, 10u); // ip_version_major
    StoreLe16(b.data() + 0x0Eu, 3u);  // ip_version_minor
    StoreLe32(b.data() + 0x10u, 7u);  // ucode_version
    StoreLe32(b.data() + 0x14u, 16u); // ucode_size_bytes
    StoreLe32(b.data() + 0x18u, 44u); // ucode_array_offset_bytes
    StoreLe32(b.data() + 0x1Cu, 0u);  // crc32
    StoreLe32(b.data() + 44u, 0x11223344u);
    StoreLe32(b.data() + 48u, 0x55667788u);
    StoreLe32(b.data() + 52u, 0x99AABBCCu);
    StoreLe32(b.data() + 56u, 0xDDEEFF00u);
    return b;
}

// A CP that follows the ring the way the hardware registers describe it. The
// offsets are literals from Linux v6.12 gc_9_0_offset.h (seg0 = 0x2000), not the
// driver's constants. It executes PACKET3(WRITE_DATA) and publishes RPTR.
u8* g_amd_cp_bar = nullptr;

u8* DmaBytesAt(u64 phys)
{
    for (const DmaEntry& e : g_dma_log)
    {
        if (!e.freed && phys >= e.phys && phys - e.phys < e.bytes)
            return static_cast<u8*>(e.virt) + (phys - e.phys);
    }
    return nullptr;
}

void RunFakeCp(u8* bar)
{
    const u64 ring_phys =
        (static_cast<u64>(LoadLe32(bar + 0xC100u)) << 8u) | (static_cast<u64>(LoadLe32(bar + 0xC2C4u) & 0xFFu) << 40u);
    const u8* ring = DmaBytesAt(ring_phys);
    const u32 wptr = LoadLe32(bar + 0xC150u);
    u32 rptr = LoadLe32(bar + 0x8700u);
    if (ring == nullptr)
        return;
    while (rptr != wptr)
    {
        const u32 header = LoadLe32(ring + rptr * 4u);
        const u32 total = ((header >> 16u) & 0x3FFFu) + 2u;
        if ((header >> 30u) != 3u || rptr + total > 1024u)
            return; // not a packet this model knows: hang, as a CP would
        if (((header >> 8u) & 0xFFu) == 0x37u)
        {
            const u64 dst = static_cast<u64>(LoadLe32(ring + (rptr + 2u) * 4u)) |
                            (static_cast<u64>(LoadLe32(ring + (rptr + 3u) * 4u)) << 32u);
            u8* target = DmaBytesAt(dst);
            if (target != nullptr)
                StoreLe32(target, LoadLe32(ring + (rptr + 4u) * 4u));
        }
        rptr = (rptr + total) % 1024u;
    }
    StoreLe32(bar + 0x8700u, rptr);
}

// Dword at a GGTT address: the page table fills the upper half of BAR0.
u32* IntelGpuDword(u64 ggtt)
{
    const u64 pte_offset = kIntelBarBytes / 2u + (ggtt >> 12u) * 8u;
    if (pte_offset + 8u > kIntelBarBytes)
        return nullptr;
    const u64 pte =
        LoadLe32(g_intel_bar + pte_offset) | (static_cast<u64>(LoadLe32(g_intel_bar + pte_offset + 4u)) << 32u);
    if ((pte & 1u) == 0u)
        return nullptr;
    return reinterpret_cast<u32*>(DmaBytesAt((pte & 0x00003FFFFFFFF000ull) | (ggtt & 0xFFFu)));
}

// Bringup keeps the ring only when a store and a 2D fill land, so the fake
// executes those two (the fill's one row) and steps over everything else.
void RunFakeIntelRing()
{
    using namespace duetos::drivers::gpu::intel;
    u32 dw = LoadLe32(g_intel_bar + kIntelRcsHead) / 4u;
    const u32 tail = LoadLe32(g_intel_bar + kIntelRcsTail);
    const u32* ring = IntelGpuDword(LoadLe32(g_intel_bar + kIntelRcsStart));
    while (ring != nullptr && dw < tail / 4u)
    {
        const u32* c = ring + dw;
        const u32 op = (c[0] >> 23u) & 0x3Fu;
        const bool is_2d = (c[0] >> 29u) == 2u;
        if (is_2d || op == 0x20u)
        {
            const u32 at = is_2d ? 4u : 1u; // first address dword
            u32* dst = IntelGpuDword(c[at] | (static_cast<u64>(c[at + 1u]) << 32u));
            for (u32 x = 0u; dst != nullptr && x < (is_2d ? c[3] & 0xFFFFu : 1u); ++x)
                dst[x] = is_2d ? c[7] : c[3];
        }
        dw += is_2d ? (c[0] & 0xFFu) + 2u : (op < 0x10u ? 1u : (c[0] & 0x3Fu) + 2u);
    }
    StoreLe32(g_intel_bar + kIntelRcsHead, tail);
}

void ResetDmaLog()
{
    for (DmaEntry& e : g_dma_log)
    {
        if (!e.freed && e.virt != nullptr)
        {
            std::free(e.virt);
            e.virt = nullptr;
            e.freed = true;
        }
    }
    g_dma_log.clear();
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

Result<FwBlob> FwLoad(const FwLoadRequest& req)
{
    if (!g_serve_mock_ucode || req.vendor == nullptr || req.basename == nullptr)
        return Err{ErrorCode::NotFound};
    if (std::strcmp(req.vendor, "amd-gpu") != 0)
        return Err{ErrorCode::NotFound};
    if (std::strcmp(req.basename, "gfx_pfp.bin") == 0 || std::strcmp(req.basename, "gfx_ce.bin") == 0 ||
        std::strcmp(req.basename, "gfx_me.bin") == 0)
    {
        FwBlob blob{};
        blob.data = g_mock_ucode_blob.data();
        blob.size = static_cast<u32>(g_mock_ucode_blob.size());
        blob.verified = true;
        return blob;
    }
    if (g_serve_mock_rlc && std::strcmp(req.basename, "gfx_rlc.bin") == 0)
    {
        FwBlob blob{};
        blob.data = g_mock_ucode_blob.data();
        blob.size = static_cast<u32>(g_mock_ucode_blob.size());
        blob.verified = true;
        return blob;
    }
    return Err{ErrorCode::NotFound};
}

void FwRelease(const FwBlob&) {}

} // namespace duetos::core

namespace duetos::mm
{

void* MapMmio(PhysAddr phys, u64 bytes)
{
    if (g_amd_bar5 != nullptr && phys == g_amd_bar5_phys && bytes <= g_amd_bar5_size)
        return g_amd_bar5;
    return nullptr;
}

void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    return MapMmio(phys, bytes);
}

void UnmapMmio(void*, u64) {}

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    void* v = std::calloc(1u, static_cast<usize>(bytes));
    if (v == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    DmaBuffer b{};
    b.phys = g_next_phys;
    b.virt = v;
    b.bytes = bytes;
    b.zone = zone;
    g_dma_log.push_back(DmaEntry{b.phys, v, bytes, false});
    g_next_phys += (bytes + 0xFFFULL) & ~0xFFFULL;
    return b;
}

void FreeDmaCoherent(const DmaBuffer& b)
{
    for (DmaEntry& e : g_dma_log)
    {
        if (e.phys == b.phys && !e.freed)
        {
            std::free(e.virt);
            e.virt = nullptr;
            e.freed = true;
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
    if (g_amd_cp_bar != nullptr)
        RunFakeCp(g_amd_cp_bar);
    using namespace duetos::drivers::gpu::intel;
    if (g_intel_bar != nullptr && !g_intel_stall_head)
        RunFakeIntelRing();
    g_fake_ns += g_ns_step;
    return g_fake_ns;
}

} // namespace duetos::time

namespace duetos::drivers::pci
{

u64 PciDeviceCount()
{
    return 0u;
}

const Device& PciDevice(u64)
{
    static Device d{};
    return d;
}

Bar PciReadBar(DeviceAddress, u8 index)
{
    Bar b{};
    if (index == 5u && g_amd_bar5 != nullptr)
    {
        b.address = g_amd_bar5_phys;
        b.size = g_amd_bar5_size;
        b.is_io = false;
    }
    return b;
}

} // namespace duetos::drivers::pci

namespace duetos::drivers::gpu
{

bool IsSafeMode()
{
    return false;
}

const char* AmdGenTag(u16)
{
    return "gfx10.3-navi21";
}

u64 GpuCount()
{
    return 0u;
}

const GpuInfo& Gpu(u64)
{
    static GpuInfo none{};
    return none;
}

bool GpuSnapshot(u64, GpuInfo*, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = 0u;
    return false;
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

namespace
{

// gm:s11:04: IntelReg32/64 and GgttInit must bound against 16 MiB BoundedBar0MapSize
// and reject wrapping offsets near UINT64_MAX.
void TestIntelMmioAndGgttBounds()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::intel;

    // Allocate exactly the 16 MiB mapped cap, while advertising a 32 MiB BAR0.
    std::vector<u8> bar0_16m(static_cast<usize>(kDefaultBar0MmioCap), 0u);
    GpuInfo g{};
    g.vendor_id = kVendorIntel;
    g.device_id = 0x9A49u; // Gen12 Tiger Lake (verified_gen == true)
    g.mmio_phys = 0xF0000000ULL;
    g.mmio_size = 32ULL * 1024ULL * 1024ULL; // 32 MiB > 16 MiB mapped window
    g.mmio_virt = bar0_16m.data();
    g.mmio_live = true;

    // Subtraction-safe wraparound checks (offset + 4 / offset + 8 must never wrap).
    EXPECT_EQ(IntelReg32(g, ~0ULL), 0xFFFFFFFFu);
    EXPECT_EQ(IntelReg32(g, ~0ULL - 2ULL), 0xFFFFFFFFu);
    EXPECT_EQ(IntelReg64(g, ~0ULL), ~0ULL);
    EXPECT_EQ(IntelReg64(g, ~0ULL - 4ULL), ~0ULL);
    IntelReg32Write(g, ~0ULL - 2ULL, 0xCAFEBABEu);
    IntelReg64Write(g, ~0ULL - 4ULL, 0xCAFEBABE12345678ULL);

    // Offsets at or beyond the 16 MiB mapped cap must fail closed (never OOB into bar0_16m).
    EXPECT_EQ(IntelReg32(g, kDefaultBar0MmioCap), 0xFFFFFFFFu);
    EXPECT_EQ(IntelReg32(g, kDefaultBar0MmioCap - 2u), 0xFFFFFFFFu);
    EXPECT_EQ(IntelReg64(g, kDefaultBar0MmioCap), ~0ULL);
    EXPECT_EQ(IntelReg64(g, kDefaultBar0MmioCap - 4u), ~0ULL);
    IntelReg32Write(g, kDefaultBar0MmioCap, 0xDEADBEEFu);
    IntelReg64Write(g, kDefaultBar0MmioCap, 0xDEADBEEFCAFEBABEULL);

    // GgttInit must fail closed when BAR0's upper-half GGTT exceeds the 16 MiB mapped window.
    EXPECT_EQ(GgttInit(g), 0ULL);
    EXPECT_FALSE(GgttReady());
}

// dual:s12:0+0: IntelBatchExecProbe, IntelBltColorFillProbe, and Bringup must
// quarantine timed-out DMA pages instead of calling FreeDmaCoherent while
// GPU/GGTT may still reference them.
void TestIntelProbeTimeoutQuarantine()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::intel;

    // 1. Bringup timeout when RCS does not confirm MODE_IDLE: ring DMA must be quarantined.
    ResetDmaLog();
    intel::ResetStateForTest();
    GgttResetForTest();
    std::vector<u8> bar0_4m(kIntelBarBytes, 0u);
    g_intel_bar = bar0_4m.data();
    g_intel_stall_head = true;
    g_ns_step = 60ULL * 1000ULL * 1000ULL;

    GpuInfo g{};
    g.vendor_id = kVendorIntel;
    g.device_id = 0x9A49u; // Gen12 Tiger Lake
    g.mmio_phys = 0xF0000000ULL;
    g.mmio_size = static_cast<u64>(bar0_4m.size());
    g.mmio_virt = bar0_4m.data();
    g.mmio_live = true;

    const auto br_fail = intel::Bringup(g);
    EXPECT_FALSE(br_fail.has_value());
    EXPECT_FALSE(intel::IsBroughtUp());
    // Bringup allocates the RCS ring (entry 0) and GgttInit may allocate its scratch page (entry 1);
    // the ring DMA buffer (entry 0) must stay live/quarantined on unquiesced timeout.
    EXPECT_TRUE(g_dma_log.size() >= 1u);
    EXPECT_FALSE(g_dma_log[0].freed);
    if (!g_dma_log[0].freed && g_dma_log[0].virt != nullptr)
        static_cast<volatile u32*>(g_dma_log[0].virt)[0] = 0xCAFE0001u;
    EXPECT_EQ(intel::QuarantinedDmaCountForTest(), 1u);

    // 2. Normal bringup, then stalled IntelBatchExecProbe + IntelBltColorFillProbe.
    intel::ResetStateForTest();
    GgttResetForTest();
    ResetDmaLog();
    std::memset(bar0_4m.data(), 0, bar0_4m.size());
    g_intel_stall_head = false;
    g_ns_step = 1000ULL;

    const auto br = intel::Bringup(g);
    EXPECT_TRUE(br.has_value());
    EXPECT_TRUE(intel::IsBroughtUp());
    EXPECT_TRUE(GgttReady());

    // Stall the fake RCS engine and advance the clock past 100 ms per poll so
    // IntelBatchExecProbe times out quickly.
    g_intel_stall_head = true;
    g_ns_step = 60ULL * 1000ULL * 1000ULL; // 60 ms per MonotonicNs call

    const usize dma_before_batch = g_dma_log.size();
    const u32 batch_rb = IntelBatchExecProbe(0xBA7C0DE5u);
    EXPECT_EQ(batch_rb, 0xFFFFFFFFu);
    EXPECT_TRUE(g_dma_log.size() > dma_before_batch);
    // The batch DMA buffer allocated during IntelBatchExecProbe must NOT be freed on timeout.
    const DmaEntry& batch_dma = g_dma_log.back();
    EXPECT_FALSE(batch_dma.freed);
    if (!batch_dma.freed && batch_dma.virt != nullptr)
    {
        // Simulate late GPU DMA touching the page; under ASan this proves the page stayed live.
        static_cast<volatile u32*>(batch_dma.virt)[0] = 0x12345678u;
    }
    EXPECT_FALSE(intel::IsBroughtUp());
    EXPECT_TRUE(intel::QuarantinedDmaCountForTest() >= 1u);

    // 3. Bring up again and verify IntelBltColorFillProbe timeout quarantines BOTH surface & batch DMA.
    intel::ResetStateForTest();
    GgttResetForTest();
    ResetDmaLog();
    std::memset(bar0_4m.data(), 0, bar0_4m.size());
    g_intel_stall_head = false;
    g_ns_step = 1000ULL;

    const auto br2 = intel::Bringup(g);
    EXPECT_TRUE(br2.has_value());
    // This GPU reaches TAIL without running anything: the batch probe of the
    // bring-up never saw its cookie, so its page is not given back either.
    EXPECT_EQ(intel::QuarantinedDmaCountForTest(), 1u);
    g_intel_stall_head = true;
    g_ns_step = 60ULL * 1000ULL * 1000ULL;

    const usize dma_before_blt = g_dma_log.size();
    const u32 blt_rb = IntelBltColorFillProbe(0x11223344u);
    EXPECT_EQ(blt_rb, 0xFFFFFFFFu);
    EXPECT_EQ(g_dma_log.size(), dma_before_blt + 1u);
    const DmaEntry& blt_surf_dma = g_dma_log.back();
    EXPECT_FALSE(blt_surf_dma.freed);
    if (!blt_surf_dma.freed && blt_surf_dma.virt != nullptr)
        static_cast<volatile u32*>(blt_surf_dma.virt)[0] = 0x55AA55AAu;
    EXPECT_FALSE(intel::IsBroughtUp());
    EXPECT_EQ(intel::QuarantinedDmaCountForTest(), 2u);

    g_intel_bar = nullptr;
    g_intel_stall_head = false;
    intel::ResetStateForTest();
    GgttResetForTest();
    ResetDmaLog();
}

// gm:s11:01: AMD AmdCpWriteDataProbe must quarantine scratch DMA on RPTR timeout
// instead of calling FreeDmaCoherent while PM4_WRITE_DATA remains queued in CP_RB0.
void TestAmdProbeTimeoutQuarantine()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::amd;

    ResetDmaLog();
    amd::ResetStateForTest();
    g_mock_ucode_blob = BuildValidAmdGfxV1Ucode();
    g_serve_mock_ucode = true;

    // 512 KiB BAR5 covers all CP/RLC microcode registers (up to 0x3E0F4).
    std::vector<u8> bar5(512u * 1024u, 0u);
    StoreLe32(bar5.data() + kAmdRegGrbmStatus, 0x40000000u); // idle, live
    g_amd_bar5 = bar5.data();
    g_amd_bar5_size = static_cast<u64>(bar5.size());
    g_ns_step = 1000ULL;

    GpuInfo g{};
    g.vendor_id = kVendorAmd;
    g.device_id = 0x687Fu; // Vega 10, GFX9: the one generation with a direct upload
    g.family = "gfx9-vega";
    g.bus = 1u;
    g.device = 0u;
    g.function = 0u;

    amd::Probe(g);
    EXPECT_TRUE(g.mmio_live);
    const auto br = amd::Bringup(g);
    EXPECT_TRUE(br.has_value());
    EXPECT_TRUE(amd::IsBroughtUp());
    EXPECT_TRUE(amd::GetCommandRingState().microcode_loaded);

    // Leave RPTR stuck at 0 while clock steps 60 ms per poll -> timeout.
    StoreLe32(bar5.data() + kAmdRegCpRb0Rptr, 0u);
    StoreLe32(bar5.data() + kAmdRegCpRb0Wptr, 0u);
    g_ns_step = 60ULL * 1000ULL * 1000ULL;

    const usize dma_before = g_dma_log.size();
    const u32 rb = amd::AmdCpWriteDataProbe(0xC0DEC0DEu);
    EXPECT_EQ(rb, 0xFFFFFFFFu);
    EXPECT_TRUE(g_dma_log.size() > dma_before);

    // Scratch DMA buffer must NOT be freed on RPTR timeout.
    const DmaEntry& scratch_dma = g_dma_log.back();
    EXPECT_FALSE(scratch_dma.freed);
    if (!scratch_dma.freed && scratch_dma.virt != nullptr)
    {
        // Simulate late GPU PM4_WRITE_DATA completing after timeout.
        static_cast<volatile u32*>(scratch_dma.virt)[0] = 0xC0DEC0DEu;
    }
    // CP must be halted and ring disarmed after timeout, with BOTH the halted
    // CP ring buffer and the timed-out scratch page quarantined.
    EXPECT_EQ(LoadLe32(bar5.data() + kAmdRegCpMeCntl), kAmdCpHaltAll);
    EXPECT_EQ(LoadLe32(bar5.data() + kAmdRegCpRb0Cntl), 0u);
    EXPECT_FALSE(amd::IsBroughtUp());
    EXPECT_FALSE(g_dma_log[0].freed);
    EXPECT_EQ(amd::QuarantinedDmaCountForTest(), 2u);

    g_amd_bar5 = nullptr;
    g_amd_bar5_size = 0u;
    g_serve_mock_ucode = false;
    amd::ResetStateForTest();
    ResetDmaLog();

    // Also exercise concurrent SubmitPm4Fence + GetCommandRingState (TSan locking check for gm:s11:01).
    std::vector<u8> bar5_conc(512u * 1024u, 0u);
    StoreLe32(bar5_conc.data() + kAmdRegGrbmStatus, 0x40000000u);
    g_amd_bar5 = bar5_conc.data();
    g_amd_bar5_size = static_cast<u64>(bar5_conc.size());
    g_ns_step = 1000ULL;

    GpuInfo gc{};
    gc.vendor_id = kVendorAmd;
    gc.device_id = 0x73BFu;
    gc.family = "gfx10.3-navi21";
    gc.bus = 3u;
    amd::Probe(gc);
    EXPECT_TRUE(amd::Bringup(gc).has_value());

    std::atomic<bool> stop_conc{false};
    std::thread submitter(
        [&]()
        {
            for (u64 i = 1u; i <= 64u; ++i)
            {
                u64 seq = 0u;
                (void)amd::SubmitPm4Fence(gc, 0x200000ULL, i, &seq);
            }
            stop_conc.store(true, std::memory_order_release);
        });
    std::thread reader(
        [&]()
        {
            while (!stop_conc.load(std::memory_order_acquire))
            {
                const AmdCommandRingState st = amd::GetCommandRingState();
                (void)st.submitted_fence_seq;
                (void)amd::IsBroughtUp();
            }
        });
    submitter.join();
    reader.join();
    EXPECT_EQ(amd::GetCommandRingState().submitted_fence_seq, 64u);

    g_amd_bar5 = nullptr;
    g_amd_bar5_size = 0u;
    amd::ResetStateForTest();
    ResetDmaLog();
}

// gm:s11:03: AmdReg32/AmdReg32Write and AmdCpLoadMicrocode must reject offsets
// beyond the mapped BAR5 size instead of trusting 1 MiB kAmdMmioCap.
void TestAmdSmallBar5Bounds()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::amd;

    ResetDmaLog();
    amd::ResetStateForTest();
    g_mock_ucode_blob = BuildValidAmdGfxV1Ucode();
    g_serve_mock_ucode = true;

    // 4096-byte BAR5: smaller than kAmdRegCpMeCntl (0x86D8) and kAmdRegCpPfpUcodeAddr (0x3E050).
    std::vector<u8> small_bar5(4096u, 0u);
    g_amd_bar5 = small_bar5.data();
    g_amd_bar5_size = static_cast<u64>(small_bar5.size());

    // Probe maps the 4 KiB BAR5 as g_mmio_regs (GRBM_STATUS is at 0x8010 > 4 KiB -> returns 0xFFFFFFFF).
    GpuInfo g{};
    g.vendor_id = kVendorAmd;
    g.device_id = 0x73BFu;
    g.family = "gfx10.3-navi21";
    g.bus = 2u;
    amd::Probe(g);
    EXPECT_EQ(amd::MmioRegs(), static_cast<void*>(small_bar5.data()));
    EXPECT_EQ(amd::MmioBytes(), static_cast<u64>(small_bar5.size()));

    // Legacy 2-arg AmdReg32 on MmioRegs() must enforce actual mapped size (4096), not 1 MiB.
    EXPECT_EQ(AmdReg32(amd::MmioRegs(), kAmdRegCpMeCntl), 0xFFFFFFFFu);
    AmdReg32Write(amd::MmioRegs(), kAmdRegCpMeCntl, 0x12345678u);

    // Explicit 3-arg/4-arg bounded helpers must also reject out-of-range and wrapping offsets.
    EXPECT_EQ(AmdReg32(small_bar5.data(), small_bar5.size(), small_bar5.size()), 0xFFFFFFFFu);
    EXPECT_EQ(AmdReg32(small_bar5.data(), small_bar5.size(), small_bar5.size() - 2u), 0xFFFFFFFFu);
    EXPECT_EQ(AmdReg32(small_bar5.data(), small_bar5.size(), ~0ULL), 0xFFFFFFFFu);
    AmdReg32Write(small_bar5.data(), small_bar5.size(), small_bar5.size() - 2u, 0xDEADBEEFu);

    // Calling AmdCpLoadMicrocode with a 4 KiB BAR5 must fail closed with zero OOB accesses.
    const auto res = AmdCpLoadMicrocode(small_bar5.data(), small_bar5.size());
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), duetos::core::ErrorCode::BufferTooSmall);

    g_amd_bar5 = nullptr;
    g_amd_bar5_size = 0u;
    g_serve_mock_ucode = false;
    amd::ResetStateForTest();
    ResetDmaLog();
}

// Literal BAR5 byte offsets, (segment base + dword) * 4 with GC seg0 = 0x2000 and
// seg1 = 0xA000 (Linux v6.12 gc_9_0_offset.h, vega10_ip_offset.h). Deliberately
// not the driver's constants: a fake that uses those agrees with any mistake.
constexpr usize kHwCpMeCntl = 0x86D8u;
constexpr usize kHwRlcCntl = 0x3B000u;
constexpr usize kHwPfpData = 0x3E054u;
constexpr usize kHwMeData = 0x3E05Cu;
constexpr usize kHwCeData = 0x3E064u;
constexpr usize kHwRlcGpmData = 0x3E0F4u;
constexpr u8 kBarPattern = 0xA5u;
constexpr u32 kBarPattern32 = 0xA5A5A5A5u;
constexpr u32 kLastUcodeDword = 0xDDEEFF00u;

usize CountChangedBytes(const std::vector<u8>& bar, usize first, usize end)
{
    usize changed = 0u;
    for (usize i = first; i < end; ++i)
        changed += (bar[i] != kBarPattern) ? 1u : 0u;
    return changed;
}

// Without the firmware files, the loader must not write a single register: the
// CP stays as the platform firmware left it, and so does the RLC.
void TestAmdUcodeMissingWritesNothing()
{
    using namespace duetos::drivers::gpu::amd;

    g_serve_mock_ucode = false;
    std::vector<u8> bar(512u * 1024u, kBarPattern);
    const auto res = AmdCpLoadMicrocode(bar.data(), bar.size());
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), duetos::core::ErrorCode::NotFound);
    EXPECT_EQ(CountChangedBytes(bar, 0u, bar.size()), 0u);
}

// The images land in the GC block, not in the UMC / CLK ranges above it.
void TestAmdUcodeLandsInGcBlock()
{
    using namespace duetos::drivers::gpu::amd;

    g_mock_ucode_blob = BuildValidAmdGfxV1Ucode();
    g_serve_mock_ucode = true;
    g_serve_mock_rlc = true;
    std::vector<u8> bar(512u * 1024u, kBarPattern);
    EXPECT_TRUE(AmdCpLoadMicrocode(bar.data(), bar.size()).has_value());
    EXPECT_EQ(LoadLe32(bar.data() + kHwPfpData), kLastUcodeDword);
    EXPECT_EQ(LoadLe32(bar.data() + kHwCeData), kLastUcodeDword);
    EXPECT_EQ(LoadLe32(bar.data() + kHwMeData), kLastUcodeDword);
    EXPECT_EQ(LoadLe32(bar.data() + kHwRlcGpmData), kLastUcodeDword);
    EXPECT_EQ(LoadLe32(bar.data() + kHwCpMeCntl), 0u);
    EXPECT_EQ(LoadLe32(bar.data() + kHwRlcCntl), kBarPattern32 | 1u);
    // Everything from the UMC segment (dword 0x14000) up keeps its contents.
    EXPECT_EQ(CountChangedBytes(bar, 0x14000u * 4u, bar.size()), 0u);

    // Without an RLC image the RLC is not touched at all.
    g_serve_mock_rlc = false;
    std::vector<u8> no_rlc(512u * 1024u, kBarPattern);
    EXPECT_TRUE(AmdCpLoadMicrocode(no_rlc.data(), no_rlc.size()).has_value());
    EXPECT_EQ(LoadLe32(no_rlc.data() + kHwPfpData), kLastUcodeDword);
    EXPECT_EQ(LoadLe32(no_rlc.data() + kHwRlcCntl), kBarPattern32);
    EXPECT_EQ(CountChangedBytes(no_rlc, 0x14000u * 4u, no_rlc.size()), 0u);
    g_serve_mock_ucode = false;
}

// A working CP: the ring test must see the read pointer move and the cookie land.
void TestAmdRingProbeFollowsReadPointer()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::amd;

    ResetDmaLog();
    amd::ResetStateForTest();
    g_mock_ucode_blob = BuildValidAmdGfxV1Ucode();
    g_serve_mock_ucode = true;
    std::vector<u8> bar(512u * 1024u, 0u);
    // Stale firmware state above bit 39 of the ring base: Bringup must clear it.
    StoreLe32(bar.data() + 0xC2C4u, 0x7Fu);
    StoreLe32(bar.data() + 0x3B100u, 0x00C0FFEEu); // RLC_GPM_STAT, GFX9
    g_amd_bar5 = bar.data();
    g_amd_bar5_size = static_cast<u64>(bar.size());
    g_ns_step = 1000ULL;

    GpuInfo g{};
    g.vendor_id = kVendorAmd;
    g.device_id = 0x687Fu;
    g.family = "gfx9-vega";
    g.bus = 5u;
    g_crypto_serial.clear();
    amd::Probe(g);
    EXPECT_TRUE(g_crypto_serial.find("C0FFEE") != std::string::npos ||
                g_crypto_serial.find("c0ffee") != std::string::npos);
    EXPECT_TRUE(amd::Bringup(g).has_value());
    EXPECT_TRUE(amd::GetCommandRingState().microcode_loaded);

    g_amd_cp_bar = bar.data();
    EXPECT_EQ(amd::AmdCpWriteDataProbe(0xC0DEC0DEu), 0xC0DEC0DEu);
    EXPECT_TRUE(amd::IsBroughtUp());
    EXPECT_EQ(amd::QuarantinedDmaCountForTest(), 0u);
    g_amd_cp_bar = nullptr;

    g_amd_bar5 = nullptr;
    g_amd_bar5_size = 0u;
    g_serve_mock_ucode = false;
    amd::ResetStateForTest();
    ResetDmaLog();
}

// GFX10 / GFX10.3 fetch CP microcode from memory (CP_*_IC_BASE). Streaming a
// whole image into the data ports is the GFX9 protocol and must not happen.
void TestAmdGfx10DirectUploadRefused()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::amd;

    ResetDmaLog();
    amd::ResetStateForTest();
    g_mock_ucode_blob = BuildValidAmdGfxV1Ucode();
    g_serve_mock_ucode = true;
    std::vector<u8> bar(512u * 1024u, 0u);
    StoreLe32(bar.data() + kHwCpMeCntl, 0x15000000u);
    g_amd_bar5 = bar.data();
    g_amd_bar5_size = static_cast<u64>(bar.size());

    GpuInfo g{};
    g.vendor_id = kVendorAmd;
    g.device_id = 0x73BFu;
    g.family = "gfx10.3-navi21";
    g.bus = 4u;
    amd::Probe(g);
    EXPECT_TRUE(amd::Bringup(g).has_value());
    EXPECT_FALSE(amd::GetCommandRingState().microcode_loaded);
    EXPECT_EQ(LoadLe32(bar.data() + kHwCpMeCntl), 0x15000000u);
    EXPECT_EQ(LoadLe32(bar.data() + kHwPfpData), 0u);

    g_amd_bar5 = nullptr;
    g_amd_bar5_size = 0u;
    g_serve_mock_ucode = false;
    amd::ResetStateForTest();
    ResetDmaLog();
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [only](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("intel_mmio_ggtt"))
        TestIntelMmioAndGgttBounds();
    if (want("intel_timeout"))
        TestIntelProbeTimeoutQuarantine();
    if (want("amd_timeout"))
        TestAmdProbeTimeoutQuarantine();
    if (want("amd_bar5"))
        TestAmdSmallBar5Bounds();
    if (want("amd_ucode_missing"))
        TestAmdUcodeMissingWritesNothing();
    if (want("amd_ucode_offsets"))
        TestAmdUcodeLandsInGcBlock();
    if (want("amd_ring_rptr"))
        TestAmdRingProbeFollowsReadPointer();
    if (want("amd_ucode_gfx10"))
        TestAmdGfx10DirectUploadRefused();

    return duetos_host_test::finish_main("dp_gpu_dma_mmio_bounds");
}
