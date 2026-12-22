// tests/host/test_amd_pm4_sdma_live_wave25.cpp
//
// Wave 25 Track 03 host regression test suite (Clang-18 ASan+UBSan + MSVC /W4 /WX) covering:
//   - kernel/drivers/gpu/amd_gpu.{h,cpp}
//   - kernel/drivers/gpu/amd_gpu_cmds.{h,cpp}
//   - kernel/drivers/gpu/amd_cp_ucode.{h,cpp}
//
// Test sections:
//   1. GFX9 / GFX10 / GFX10.3 Live CP Bringup + `SubmitPm4WriteCookie` + `SubmitPm4Fence`:
//      verifies exact `amd_gpu_cmds` PM4 packets in DMA ring memory, exact `mmCP_RB0_WPTR`
//      MMIO writes via fake `MmioOps`, RPTR shadow & completed fence sequence updates,
//      full 1024-dword ring wraparound with PM4 NOP tail padding, and atomic `Busy`
//      backpressure when the ring fills up.
//   2. Strict P0 Fail-Closed Safety Gate:
//      verifies GFX11, GFX12 (RX 9060 XT 0x7590, RX 9070 0x7550), PreGfx9, Unknown, and
//      SafeMode (`amd::SetSafeMode` / `gpu::SetSafeMode`) ALL return `ErrorCode::Unsupported`
//      with ZERO MMIO writes and ZERO DMA allocations from `Bringup`, `SubmitPm4Fence`,
//      and `SubmitPm4WriteCookie` (even when a legacy GFX10.3 ring is already live).
//   3. SDMA v5 (GFX10/GFX10.3) vs SDMA v6 (GFX11/GFX12) Linear-Copy + Fence Plan Generation:
//      verifies 22-bit 4 MiB chunk splitting on V5 vs 30-bit single-packet encoding on V6,
//      32-bit & 64-bit SDMA fence emission, overflow/bounds rejection, and zero MMIO/DMA.
//   4. IP-Discovery Ring-Plan Summary (`QueryRingPlanFromIpDiscovery`) & Post-Ucode PM4 Wiring:
//      verifies dynamic GC/SDMA base resolution + LegacyCpRb0 vs PspGatedIpDiscovery vs
//      SafeModeBlocked vs Unsupported classification, plus `AmdCpEmitPostUcodeInitPackets`
//      and `AmdCpUcodeSelfTest()`.

#include "host_test_helper.h"

#include "arch/x86_64/hypervisor.h"
#include "crypto_host_shims.h"
#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/amd_gpu_cmds.h"
#include "drivers/gpu/amd_ip_discovery.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "time/timekeeper.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

struct MockPciDeviceEntry
{
    duetos::drivers::pci::Device dev{};
    duetos::drivers::pci::Bar bars[6] = {};
};

struct MapRecord
{
    duetos::u64 phys = 0u;
    duetos::u64 bytes = 0u;
};

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct HostAmdMockState
{
    std::vector<MockPciDeviceEntry> pci_devices;
    std::vector<MapRecord> map_calls;
    std::vector<MapRecord> unmap_calls;

    duetos::u64 bar5_phys = 0u;
    alignas(16) duetos::u8 bar5_mem[duetos::drivers::gpu::amd::kAmdMmioCap] = {};

    duetos::u64 vram_tail_phys = 0u;
    bool vram_tail_present = false;
    alignas(16) duetos::u8 vram_tail_mem[duetos::drivers::gpu::amd::kAmdIpDiscoveryMaxBytes] = {};

    duetos::u32 dma_alloc_calls = 0u;
    duetos::u32 dma_free_calls = 0u;
    duetos::u64 next_dma_phys = 0x10000000ULL;
    alignas(4096) duetos::u8 dma_backing[4][4096] = {};
    duetos::u32 dma_slot = 0u;

    void Reset()
    {
        pci_devices.clear();
        map_calls.clear();
        unmap_calls.clear();
        bar5_phys = 0u;
        std::memset(bar5_mem, 0, sizeof(bar5_mem));
        vram_tail_phys = 0u;
        vram_tail_present = false;
        std::memset(vram_tail_mem, 0xFF, sizeof(vram_tail_mem));
        dma_alloc_calls = 0u;
        dma_free_calls = 0u;
        next_dma_phys = 0x10000000ULL;
        dma_slot = 0u;
    }
};
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#endif

HostAmdMockState g_mock{};

void StoreLe16(duetos::u8* p, duetos::u16 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(duetos::u8* p, duetos::u32 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<duetos::u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<duetos::u8>((v >> 24u) & 0xFFu);
}

void StoreLe64(duetos::u8* p, duetos::u64 v)
{
    StoreLe32(p, static_cast<duetos::u32>(v & 0xFFFFFFFFULL));
    StoreLe32(p + 4u, static_cast<duetos::u32>((v >> 32u) & 0xFFFFFFFFULL));
}

} // namespace

// =========================================================================
// Host link shims for kernel symbols referenced by gpu.cpp, amd_gpu.cpp,
// amd_gpu_cmds.cpp, and amd_cp_ucode.cpp
// =========================================================================

namespace duetos::arch
{
bool IsEmulator()
{
    return true;
}
} // namespace duetos::arch

namespace duetos::core
{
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
void* MapMmio(PhysAddr phys, u64 bytes)
{
    g_mock.map_calls.push_back(MapRecord{phys, bytes});
    if (g_mock.bar5_phys != 0u && phys == g_mock.bar5_phys && bytes <= sizeof(g_mock.bar5_mem))
        return g_mock.bar5_mem;
    if (g_mock.vram_tail_present && phys == g_mock.vram_tail_phys && bytes <= sizeof(g_mock.vram_tail_mem))
        return g_mock.vram_tail_mem;
    return nullptr;
}

// gpu.cpp maps BAR0 through the shared table; the mock has no arena, so a
// shared map is just a recorded map.
void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    return MapMmio(phys, bytes);
}

void UnmapMmio(void* virt, u64 bytes)
{
    g_mock.unmap_calls.push_back(MapRecord{reinterpret_cast<u64>(virt), bytes});
}

core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    ++g_mock.dma_alloc_calls;
    const u32 slot = g_mock.dma_slot % 4u;
    ++g_mock.dma_slot;
    std::memset(g_mock.dma_backing[slot], 0, sizeof(g_mock.dma_backing[slot]));
    DmaBuffer buf{};
    buf.phys = g_mock.next_dma_phys;
    g_mock.next_dma_phys += 4096ULL;
    buf.virt = g_mock.dma_backing[slot];
    buf.bytes = (bytes <= 4096u) ? 4096u : bytes;
    buf.zone = zone;
    return buf;
}

void FreeDmaCoherent(const DmaBuffer&)
{
    ++g_mock.dma_free_calls;
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}
} // namespace duetos::mm

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1000ULL;
}
} // namespace duetos::time

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return static_cast<u64>(g_mock.pci_devices.size());
}

const Device& PciDevice(u64 index)
{
    return g_mock.pci_devices[static_cast<size_t>(index)].dev;
}

Bar PciReadBar(DeviceAddress addr, u8 index)
{
    if (index >= 6u)
        return Bar{};
    for (const auto& entry : g_mock.pci_devices)
    {
        if (entry.dev.addr.bus == addr.bus && entry.dev.addr.device == addr.device &&
            entry.dev.addr.function == addr.function)
        {
            return entry.bars[index];
        }
    }
    return Bar{};
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::gpu
{
void VbeSelfTest() {}

VirtioGpuLayout VirtioGpuProbe(u8, u8, u8)
{
    return VirtioGpuLayout{};
}

bool VirtioGpuBringUp()
{
    return false;
}

const VirtioDisplayInfo& VirtioGpuGetDisplayInfo()
{
    static VirtioDisplayInfo info{};
    return info;
}

bool VirtioGpuSetupScanout(u32, u32, bool)
{
    return false;
}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    static VirtioScanoutInfo sc{};
    return sc;
}

bool VirtioGpuFlushScanout(u32, u32, u32, u32)
{
    return false;
}

bool VirtioGpuShutdown()
{
    return true;
}

VirtioGpuRestoreResult VirtioGpuRestoreScanout(bool)
{
    return VirtioGpuRestoreResult::kNothingPreserved;
}

DpmsState DpmsGet()
{
    return DpmsState::On;
}

namespace intel
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&)
{
    return {};
}
} // namespace intel

namespace nvidia
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
} // namespace nvidia

namespace amd
{
::duetos::core::Result<void> AmdGfxFwParse(const u8*, u32, AmdGfxFwParsed*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

void AmdGfxFwLog(const char*, const AmdGfxFwParsed&) {}
} // namespace amd
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{
bool FramebufferRebindExternal(void*, u64, u32, u32, u32, u8)
{
    return true;
}

void FramebufferSetPresentHook(FramebufferPresentFn) {}

FramebufferInfo FramebufferGet()
{
    return FramebufferInfo{};
}

bool FramebufferAvailable()
{
    return false;
}
} // namespace duetos::drivers::video

// =========================================================================
// Test Helpers
// =========================================================================

namespace
{

using namespace duetos;
using namespace duetos::core;
using namespace duetos::drivers::gpu;
using namespace duetos::drivers::gpu::amd;
namespace gpu = duetos::drivers::gpu;
namespace pci = duetos::drivers::pci;

struct MmioWriteEvent
{
    u64 offset = 0u;
    u32 value = 0u;
};

// Literal BAR5 byte offsets, (GC seg0 + dword) * 4, the same on GFX9 and GFX10
// (Linux v6.12 gc_9_0_offset.h, gc_10_1_0_offset.h). Not the driver's constants:
// a fake keyed on those agrees with any mistake in them.
constexpr u64 kHwCpRb0Base = 0xC100u;
constexpr u64 kHwCpRb0Cntl = 0xC104u;
constexpr u64 kHwCpRb0BaseHi = 0xC2C4u;
constexpr u64 kHwCpRb0Rptr = 0x8700u;
constexpr u64 kHwCpRb0Wptr = 0xC150u;

struct RecordingMmioBank
{
    u32 read_count = 0u;
    u32 write_count = 0u;
    u32 cp_rb0_base = 0u;
    u32 cp_rb0_base_hi = 0u;
    u32 cp_rb0_cntl = 0u;
    u32 cp_rb0_rptr = 0u;
    u32 cp_rb0_wptr = 0u;
    std::vector<MmioWriteEvent> writes;

    static u32 Read32(void* ctx, u64 offset)
    {
        auto* self = static_cast<RecordingMmioBank*>(ctx);
        ++self->read_count;
        switch (offset)
        {
        case kHwCpRb0Base:
            return self->cp_rb0_base;
        case kHwCpRb0BaseHi:
            return self->cp_rb0_base_hi;
        case kHwCpRb0Cntl:
            return self->cp_rb0_cntl;
        case kHwCpRb0Rptr:
            return self->cp_rb0_rptr;
        case kHwCpRb0Wptr:
            return self->cp_rb0_wptr;
        default:
            return 0u;
        }
    }

    static void Write32(void* ctx, u64 offset, u32 value)
    {
        auto* self = static_cast<RecordingMmioBank*>(ctx);
        ++self->write_count;
        self->writes.push_back(MmioWriteEvent{offset, value});
        switch (offset)
        {
        case kHwCpRb0Base:
            self->cp_rb0_base = value;
            break;
        case kHwCpRb0BaseHi:
            self->cp_rb0_base_hi = value;
            break;
        case kHwCpRb0Cntl:
            self->cp_rb0_cntl = value;
            break;
        case kHwCpRb0Rptr:
            self->cp_rb0_rptr = value;
            break;
        case kHwCpRb0Wptr:
            self->cp_rb0_wptr = value;
            break;
        default:
            break;
        }
    }

    MmioOps Ops() { return MmioOps{Read32, Write32, this}; }
};

struct SyntheticIpSpec
{
    u16 hw_id = 0u;
    u8 instance = 0u;
    u8 major = 0u;
    u8 minor = 0u;
    u8 revision = 0u;
    u8 sub_rev = 0u;
    u8 variant = 0u;
    std::vector<u64> base_addrs;
};

struct SyntheticDieSpec
{
    u16 die_id = 0u;
    std::vector<SyntheticIpSpec> ips;
};

std::vector<u8> BuildSyntheticIpDiscoveryBlob(u32 bin_sig, u32 tbl_sig, bool addr_64bit, u32 chip_id,
                                              const std::vector<SyntheticDieSpec>& dies)
{
    constexpr u16 kTblOffset = 20u;
    constexpr u16 kHdrSize = static_cast<u16>(kAmdIpDiscoveryHeaderFullBytes);
    const u32 addr_bytes = addr_64bit ? 8u : 4u;

    std::vector<u8> blob(static_cast<size_t>(kTblOffset) + static_cast<size_t>(kHdrSize), 0u);
    std::vector<u16> die_offsets;

    for (const auto& die : dies)
    {
        die_offsets.push_back(static_cast<u16>(blob.size()));
        const size_t dh_pos = blob.size();
        blob.resize(dh_pos + kAmdIpDiscoveryDieHeaderBytes, 0u);
        StoreLe16(blob.data() + dh_pos + 0u, die.die_id);
        StoreLe16(blob.data() + dh_pos + 2u, static_cast<u16>(die.ips.size()));

        for (const auto& ip : die.ips)
        {
            const size_t ip_pos = blob.size();
            const size_t ip_len = kAmdIpDiscoveryIpV4HeaderBytes + ip.base_addrs.size() * addr_bytes;
            blob.resize(ip_pos + ip_len, 0u);
            StoreLe16(blob.data() + ip_pos + 0u, ip.hw_id);
            blob[ip_pos + 2u] = ip.instance;
            blob[ip_pos + 3u] = static_cast<u8>(ip.base_addrs.size());
            blob[ip_pos + 4u] = ip.major;
            blob[ip_pos + 5u] = ip.minor;
            blob[ip_pos + 6u] = ip.revision;
            blob[ip_pos + 7u] = static_cast<u8>((ip.sub_rev & 0x0Fu) | ((ip.variant & 0x0Fu) << 4u));
            for (size_t b = 0u; b < ip.base_addrs.size(); ++b)
            {
                u8* dst = blob.data() + ip_pos + kAmdIpDiscoveryIpV4HeaderBytes + b * addr_bytes;
                if (addr_64bit)
                    StoreLe64(dst, ip.base_addrs[b]);
                else
                    StoreLe32(dst, static_cast<u32>(ip.base_addrs[b]));
            }
        }
    }

    const u16 bin_size = static_cast<u16>(blob.size());
    const u16 tbl_size = static_cast<u16>(static_cast<u32>(bin_size) - static_cast<u32>(kTblOffset));

    u8* hdr = blob.data() + kTblOffset;
    StoreLe32(hdr + 0u, tbl_sig);
    StoreLe16(hdr + 4u, 4u);
    StoreLe16(hdr + 6u, kHdrSize);
    StoreLe32(hdr + 8u, chip_id);
    StoreLe16(hdr + 12u, static_cast<u16>(dies.size()));
    for (size_t d = 0u; d < dies.size(); ++d)
    {
        StoreLe16(hdr + 14u + d * 4u + 0u, dies[d].die_id);
        StoreLe16(hdr + 14u + d * 4u + 2u, die_offsets[d]);
    }
    if (addr_64bit)
        hdr[78u] = 0x01u;

    const u16 tbl_checksum = ComputeIpDiscoveryChecksum16(blob.data() + kTblOffset, tbl_size);

    StoreLe32(blob.data() + 0u, bin_sig);
    StoreLe16(blob.data() + 4u, 1u);
    StoreLe16(blob.data() + 6u, 0u);
    StoreLe16(blob.data() + 10u, bin_size);
    StoreLe16(blob.data() + 12u, kTblOffset);
    StoreLe16(blob.data() + 14u, tbl_checksum);
    StoreLe16(blob.data() + 16u, tbl_size);
    StoreLe16(blob.data() + 18u, 0u);

    const u16 bin_checksum =
        ComputeIpDiscoveryChecksum16(blob.data() + kAmdIpDiscoveryChecksumStartOffset,
                                     static_cast<u32>(bin_size) - kAmdIpDiscoveryChecksumStartOffset);
    StoreLe16(blob.data() + 8u, bin_checksum);
    return blob;
}

GpuInfo MakeAmdGpuInfo(u16 device_id)
{
    GpuInfo g{};
    g.vendor_id = kVendorAmd;
    g.device_id = device_id;
    g.vendor = "AMD";
    g.tier = "tier1-amd-radeon";
    g.family = AmdGenTag(device_id);
    g.mmio_live = true;
    return g;
}

// =========================================================================
// 1. GFX9 / GFX10 / GFX10.3 Bringup + Live PM4 Submit + Ring Wraparound
// =========================================================================

void TestGfx9Gfx10Gfx103LivePm4SubmitAndWraparound()
{
    struct LegacyCase
    {
        u16 device_id;
        AmdAsicGen expected_asic;
        AmdIpGfxGen expected_ip_gen;
        u32 expected_rel_mem_event_cntl;
    };

    const LegacyCase cases[] = {
        {0x687Fu, AmdAsicGen::Gfx9, AmdIpGfxGen::Gfx9, 0x00038514u},
        {0x731Fu, AmdAsicGen::Gfx10, AmdIpGfxGen::Gfx10, 0x0C3C0514u},
        {0x73BFu, AmdAsicGen::Gfx10_3, AmdIpGfxGen::Gfx10_3, 0x0C3C0514u},
    };

    for (const LegacyCase& tc : cases)
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        GpuInfo g = MakeAmdGpuInfo(tc.device_id);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();

        // Pre-bringup state is inactive and submissions fail with NotReady.
        EXPECT_FALSE(amd::GetCommandRingState().active);
        u64 pre_seq = 99u;
        EXPECT_EQ(amd::SubmitPm4Fence(g, 0x20008000ULL, 1ULL, &pre_seq, &ops).error(), ErrorCode::NotReady);
        EXPECT_EQ(pre_seq, 0u);
        EXPECT_EQ(amd::SubmitPm4WriteCookie(g, 0x20004000ULL, 0xC0DEC0DEu, &ops).error(), ErrorCode::NotReady);
        EXPECT_EQ(bank.write_count, 0u);

        // Bringup verified legacy-CP ASIC.
        EXPECT_TRUE(amd::Bringup(g, &ops).has_value());
        EXPECT_TRUE(amd::IsBroughtUp());
        EXPECT_EQ(bank.write_count, 4u);

        const AmdCommandRingState st0 = amd::GetCommandRingState();
        EXPECT_TRUE(st0.active);
        EXPECT_EQ(st0.asic_gen, tc.expected_asic);
        EXPECT_EQ(st0.device_id, tc.device_id);
        EXPECT_EQ(st0.cp_ring_phys, 0x10000000ULL);
        EXPECT_EQ(st0.cp_ring_dwords, static_cast<u32>(kAmdCpRingDwords));
        EXPECT_EQ(st0.wptr_shadow, 0u);
        EXPECT_EQ(st0.rptr_shadow, 0u);
        EXPECT_EQ(st0.submitted_fence_seq, 0u);
        EXPECT_EQ(st0.completed_fence_seq, 0u);
        EXPECT_TRUE(st0.sdma_plan.valid);
        EXPECT_TRUE(st0.sdma_plan.doorbell_live_allowed);
        EXPECT_EQ(st0.sdma_plan.version, AmdSdmaVersion::V5);
        EXPECT_EQ(st0.sdma_plan.max_copy_bytes, kSdmaV5CopyMaxBytes);

        const auto* ring = reinterpret_cast<const u32*>(g_mock.dma_backing[0]);

        // 1a. SubmitPm4WriteCookie -> exact 5-dword PM4_WRITE_DATA + WPTR MMIO write = 5.
        EXPECT_TRUE(amd::SubmitPm4WriteCookie(g, 0x0000000120004000ULL, 0xC0DEC0DEu, &ops).has_value());
        const WriteDataPacket expected_wd = EncodePm4WriteData(0x0000000120004000ULL, 0xC0DEC0DEu);
        for (u32 i = 0u; i < 5u; ++i)
            EXPECT_EQ(ring[i], expected_wd.dw[i]);
        EXPECT_EQ(bank.cp_rb0_wptr, 5u);
        EXPECT_EQ(bank.writes.back().offset, kHwCpRb0Wptr);
        EXPECT_EQ(bank.writes.back().value, 5u);
        EXPECT_EQ(amd::GetCommandRingState().wptr_shadow, 5u);

        // 1b. SubmitPm4Fence -> exact 7-dword PM4_RELEASE_MEM + 1-dword PM4_NOP + WPTR = 13.
        u64 seq1 = 0u;
        EXPECT_TRUE(amd::SubmitPm4Fence(g, 0x0000000220008000ULL, 0x1122334455667788ULL, &seq1, &ops).has_value());
        EXPECT_EQ(seq1, 1u);
        const Pm4ReleaseMemPacket expected_rel =
            EncodePm4ReleaseMem(tc.expected_ip_gen, 0x0000000220008000ULL, 0x1122334455667788ULL, true, true);
        EXPECT_EQ(expected_rel.dw[1], tc.expected_rel_mem_event_cntl);
        for (u32 i = 0u; i < 7u; ++i)
            EXPECT_EQ(ring[5u + i], expected_rel.dw[i]);
        EXPECT_EQ(ring[12], EncodePm4Nop());
        EXPECT_EQ(bank.cp_rb0_wptr, 13u);
        EXPECT_EQ(bank.writes.back().offset, kHwCpRb0Wptr);
        EXPECT_EQ(bank.writes.back().value, 13u);

        const AmdCommandRingState st1 = amd::GetCommandRingState();
        EXPECT_EQ(st1.wptr_shadow, 13u);
        EXPECT_EQ(st1.submitted_fence_seq, 1u);
        EXPECT_EQ(st1.completed_fence_seq, 0u);

        // 1c. Simulate GPU consuming up to RPTR=13, then submit fence #2 -> fence #1 retires.
        bank.cp_rb0_rptr = 13u;
        u64 seq2 = 0u;
        EXPECT_TRUE(amd::SubmitPm4Fence(g, 0x0000000220008008ULL, 0x2ULL, &seq2, &ops).has_value());
        EXPECT_EQ(seq2, 2u);
        EXPECT_EQ(bank.cp_rb0_wptr, 21u);
        const AmdCommandRingState st2 = amd::GetCommandRingState();
        EXPECT_EQ(st2.rptr_shadow, 13u);
        EXPECT_EQ(st2.wptr_shadow, 21u);
        EXPECT_EQ(st2.submitted_fence_seq, 2u);
        EXPECT_EQ(st2.completed_fence_seq, 1u);

        // 1d. Drive the 1024-dword ring to wptr=1021 (3 tail slots left: 1021, 1022, 1023),
        //     then submit an 8-dword fence to prove wraparound NOP tail padding + wrapped WPTR!
        //     Currently wptr = 21. 125 * 8 = 1000 -> 21 + 1000 = 1021.
        u64 last_seq = seq2;
        for (u32 iter = 0u; iter < 125u; ++iter)
        {
            bank.cp_rb0_rptr = bank.cp_rb0_wptr;
            u64 cur_seq = 0u;
            EXPECT_TRUE(amd::SubmitPm4Fence(g, 0x20008000ULL, last_seq + 1ULL, &cur_seq, &ops).has_value());
            EXPECT_EQ(cur_seq, last_seq + 1ULL);
            last_seq = cur_seq;
        }
        EXPECT_EQ(bank.cp_rb0_wptr, 1021u);
        EXPECT_EQ(amd::GetCommandRingState().wrap_pad_dwords, 0u);

        // Consumer catches up to 1021; next 8-dword fence MUST pad [1021..1023] with PM4 NOP
        // and emit RELEASE_MEM + NOP at [0..7], writing WPTR=8 to MMIO!
        bank.cp_rb0_rptr = 1021u;
        u64 wrap_seq = 0u;
        EXPECT_TRUE(amd::SubmitPm4Fence(g, 0x0000000330001000ULL, 0xDEADC0DECAFEBABEULL, &wrap_seq, &ops).has_value());
        EXPECT_EQ(wrap_seq, last_seq + 1ULL);
        EXPECT_EQ(ring[1021], kPm4NopSingleDword);
        EXPECT_EQ(ring[1022], kPm4NopSingleDword);
        EXPECT_EQ(ring[1023], kPm4NopSingleDword);
        const Pm4ReleaseMemPacket wrap_rel =
            EncodePm4ReleaseMem(tc.expected_ip_gen, 0x0000000330001000ULL, 0xDEADC0DECAFEBABEULL, true, true);
        for (u32 i = 0u; i < 7u; ++i)
            EXPECT_EQ(ring[i], wrap_rel.dw[i]);
        EXPECT_EQ(ring[7], EncodePm4Nop());
        EXPECT_EQ(bank.cp_rb0_wptr, 8u);
        EXPECT_EQ(bank.writes.back().offset, kHwCpRb0Wptr);
        EXPECT_EQ(bank.writes.back().value, 8u);

        const AmdCommandRingState st_wrap = amd::GetCommandRingState();
        EXPECT_EQ(st_wrap.wptr_shadow, 8u);
        EXPECT_EQ(st_wrap.wrap_pad_dwords, 3u);
        EXPECT_EQ(st_wrap.submitted_fence_seq, wrap_seq);
        EXPECT_EQ(st_wrap.completed_fence_seq, last_seq);

        // 1e. Verify ring-full atomic Busy rejection (zero MMIO WPTR writes when full).
        bank.cp_rb0_rptr = 8u; // drain ring (used = 0, free = 1023)
        // 127 * 8 = 1016 dwords -> free = 7 < 8.
        for (u32 fill = 0u; fill < 127u; ++fill)
        {
            u64 fill_seq = 0u;
            EXPECT_TRUE(amd::SubmitPm4Fence(g, 0x20008000ULL, fill + 1ULL, &fill_seq, &ops).has_value());
        }
        const u32 writes_before_full = bank.write_count;
        const AmdCommandRingState st_before_full = amd::GetCommandRingState();
        u64 busy_seq = 777u;
        const auto busy_res = amd::SubmitPm4Fence(g, 0x20008000ULL, 999ULL, &busy_seq, &ops);
        EXPECT_FALSE(busy_res.has_value());
        EXPECT_EQ(busy_res.error(), ErrorCode::Busy);
        EXPECT_EQ(busy_seq, 0u);
        EXPECT_EQ(bank.write_count, writes_before_full);
        EXPECT_EQ(amd::GetCommandRingState().submitted_fence_seq, st_before_full.submitted_fence_seq);
        EXPECT_EQ(amd::GetCommandRingState().wptr_shadow, st_before_full.wptr_shadow);

        // 1f. Invalid address/alignment arguments fail with InvalidArgument & zero MMIO writes.
        const u32 writes_before_inv = bank.write_count;
        EXPECT_EQ(amd::SubmitPm4Fence(g, 0u, 1ULL, &busy_seq, &ops).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(amd::SubmitPm4Fence(g, 0x20004004ULL, 1ULL, &busy_seq, &ops).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(amd::SubmitPm4WriteCookie(g, 0u, 0x1234u, &ops).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(amd::SubmitPm4WriteCookie(g, 0x20004002ULL, 0x1234u, &ops).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(bank.write_count, writes_before_inv);
    }
}

// =========================================================================
// 2. Strict P0 Fail-Closed Safety Gate (GFX11 / GFX12 / Unknown / SafeMode)
// =========================================================================

void TestStrictP0FailClosedSafetyGate()
{
    const u16 blocked_ids[] = {
        0x7590u, // GFX12 Navi 44 RX 9060 XT (Node1)
        0x7550u, // GFX12 Navi 48 RX 9070 / XT
        0x744Cu, // GFX11 Navi 31 RX 7900 XTX
        0x15BFu, // GFX11 Phoenix
        0x150Eu, // GFX11.5 Strix
        0x67DFu, // PreGfx9 Polaris
        0xFFFFu, // Unknown
    };

    // 2a. Blocked ASICs fail closed with Unsupported and ZERO MMIO/DMA touches on ALL paths.
    for (u16 did : blocked_ids)
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        GpuInfo g = MakeAmdGpuInfo(did);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();

        const auto br = amd::Bringup(g, &ops);
        EXPECT_FALSE(br.has_value());
        EXPECT_EQ(br.error(), ErrorCode::Unsupported);

        u64 seq = 123u;
        const auto sf = amd::SubmitPm4Fence(g, 0x20008000ULL, 1ULL, &seq, &ops);
        EXPECT_FALSE(sf.has_value());
        EXPECT_EQ(sf.error(), ErrorCode::Unsupported);
        EXPECT_EQ(seq, 0u);

        const auto sw = amd::SubmitPm4WriteCookie(g, 0x20004000ULL, 0xCAFEBABEu, &ops);
        EXPECT_FALSE(sw.has_value());
        EXPECT_EQ(sw.error(), ErrorCode::Unsupported);

        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_EQ(bank.read_count, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        EXPECT_FALSE(amd::IsBroughtUp());
        EXPECT_FALSE(amd::GetCommandRingState().active);
    }

    // 2b. Even AFTER bringing up a verified GFX10.3 ring (dual-GPU AM5 scenario:
    //     Raphael GFX10.3 iGPU + RX 9060 XT GFX12 dGPU), calling SubmitPm4Fence or
    //     SubmitPm4WriteCookie for GFX12 / GFX11 / Unknown MUST still fail closed with
    //     ErrorCode::Unsupported and ZERO MMIO writes!
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        GpuInfo legacy = MakeAmdGpuInfo(0x73BFu);
        RecordingMmioBank legacy_bank{};
        const MmioOps legacy_ops = legacy_bank.Ops();
        EXPECT_TRUE(amd::Bringup(legacy, &legacy_ops).has_value());
        EXPECT_TRUE(amd::IsBroughtUp());

        const u16 cross_blocked[] = {0x7590u, 0x7550u, 0x744Cu, 0xFFFFu};
        for (u16 did : cross_blocked)
        {
            GpuInfo gated = MakeAmdGpuInfo(did);
            RecordingMmioBank gated_bank{};
            const MmioOps gated_ops = gated_bank.Ops();
            u64 seq = 55u;

            EXPECT_EQ(amd::SubmitPm4Fence(gated, 0x20008000ULL, 1ULL, &seq, &gated_ops).error(),
                      ErrorCode::Unsupported);
            EXPECT_EQ(seq, 0u);
            EXPECT_EQ(amd::SubmitPm4WriteCookie(gated, 0x20004000ULL, 0xDEADBEEFu, &gated_ops).error(),
                      ErrorCode::Unsupported);
            EXPECT_EQ(gated_bank.write_count, 0u);
            EXPECT_EQ(gated_bank.read_count, 0u);
        }

        // 2c. Flipping SafeMode ON after bringup also immediately fails closed with ZERO MMIO writes!
        const u32 writes_before_safe = legacy_bank.write_count;
        const u32 reads_before_safe = legacy_bank.read_count;
        amd::SetSafeMode(true);
        u64 safe_seq = 42u;
        EXPECT_EQ(amd::SubmitPm4Fence(legacy, 0x20008000ULL, 1ULL, &safe_seq, &legacy_ops).error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(safe_seq, 0u);
        EXPECT_EQ(amd::SubmitPm4WriteCookie(legacy, 0x20004000ULL, 0x11111111u, &legacy_ops).error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(legacy_bank.write_count, writes_before_safe);
        EXPECT_EQ(legacy_bank.read_count, reads_before_safe);
        amd::SetSafeMode(false);
    }

    // 2d. Global `gpu::SetSafeMode(true)` blocks Bringup + SubmitPm4Fence + SubmitPm4WriteCookie
    //     on verified GFX10.3 with ZERO MMIO writes and ZERO DMA allocations.
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(true);

        GpuInfo g = MakeAmdGpuInfo(0x73BFu);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();
        u64 seq = 9u;

        EXPECT_EQ(amd::Bringup(g, &ops).error(), ErrorCode::Unsupported);
        EXPECT_EQ(amd::SubmitPm4Fence(g, 0x20008000ULL, 1ULL, &seq, &ops).error(), ErrorCode::Unsupported);
        EXPECT_EQ(seq, 0u);
        EXPECT_EQ(amd::SubmitPm4WriteCookie(g, 0x20004000ULL, 0x22222222u, &ops).error(), ErrorCode::Unsupported);
        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_EQ(bank.read_count, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        EXPECT_FALSE(amd::IsBroughtUp());

        gpu::SetSafeMode(false);
    }
}

// =========================================================================
// 3. SDMA v5 (GFX10/10.3) vs SDMA v6 (GFX11/12) Linear-Copy + Fence Plans
// =========================================================================

void TestSdmaLinearCopyPlansV5VsV6()
{
    amd::ResetStateForTest();
    g_mock.Reset();
    gpu::SetSafeMode(false);

    // 3a. GFX10 / GFX10.3 -> SDMA v5 (4 MiB per COPY_LINEAR packet).
    {
        const GpuInfo gfx10 = MakeAmdGpuInfo(0x731Fu);
        const GpuInfo gfx103 = MakeAmdGpuInfo(0x73BFu);

        // Single-chunk 4 KiB copy + 32-bit fence = 7 + 4 = 11 dwords.
        u32 buf[32] = {};
        u32 count = 0u;
        EXPECT_TRUE(amd::BuildSdmaLinearCopyPlan(gfx10, 0x0000000100100000ULL, 0x0000000200200000ULL, 4096u,
                                                 0x0000000300008000ULL, 0xCAFEBABEULL, buf, 32u, &count)
                        .has_value());
        EXPECT_EQ(count, 11u);
        EXPECT_EQ(buf[0], 0x00000001u); // SDMA COPY_LINEAR header
        EXPECT_EQ(buf[1], 4095u);       // byte_count - 1
        EXPECT_EQ(buf[3], 0x00100000u);
        EXPECT_EQ(buf[4], 0x00000001u);
        EXPECT_EQ(buf[5], 0x00200000u);
        EXPECT_EQ(buf[6], 0x00000002u);
        EXPECT_EQ(buf[7], 0x00000005u); // SDMA FENCE header
        EXPECT_EQ(buf[8], 0x00008000u);
        EXPECT_EQ(buf[9], 0x00000003u);
        EXPECT_EQ(buf[10], 0xCAFEBABEu);

        // 6 MiB copy on GFX10.3 (V5 max 4 MiB) splits into 2 COPY_LINEAR packets + 1 FENCE = 18 dwords!
        constexpr u32 k6MiB = 6u * 1024u * 1024u;
        EXPECT_TRUE(amd::BuildSdmaLinearCopyPlan(gfx103, 0x10000000ULL, 0x20000000ULL, k6MiB, 0x30000000ULL, 77ULL, buf,
                                                 32u, &count)
                        .has_value());
        EXPECT_EQ(count, 18u);
        // Chunk 0: 4 MiB
        EXPECT_EQ(buf[0], 0x00000001u);
        EXPECT_EQ(buf[1], kSdmaV5CopyMaxBytes - 1u);
        EXPECT_EQ(buf[3], 0x10000000u);
        EXPECT_EQ(buf[5], 0x20000000u);
        // Chunk 1: remaining 2 MiB at +4 MiB offset
        EXPECT_EQ(buf[7], 0x00000001u);
        EXPECT_EQ(buf[8], (2u * 1024u * 1024u) - 1u);
        EXPECT_EQ(buf[10], 0x10400000u);
        EXPECT_EQ(buf[12], 0x20400000u);
        // Trailing FENCE
        EXPECT_EQ(buf[14], 0x00000005u);
        EXPECT_EQ(buf[15], 0x30000000u);
        EXPECT_EQ(buf[17], 77u);

        // BufferTooSmall when cap < 18 for V5 6 MiB split plan.
        u32 small_count = 99u;
        EXPECT_EQ(amd::BuildSdmaLinearCopyPlan(gfx103, 0x10000000ULL, 0x20000000ULL, k6MiB, 0x30000000ULL, 77ULL, buf,
                                               17u, &small_count)
                      .error(),
                  ErrorCode::BufferTooSmall);
        EXPECT_EQ(small_count, 0u);
    }

    // 3b. GFX11 / GFX12 -> SDMA v6 (30-bit / 1 GiB single packet).
    {
        const GpuInfo gfx11 = MakeAmdGpuInfo(0x744Cu);
        const GpuInfo gfx12_9060 = MakeAmdGpuInfo(0x7590u);
        const GpuInfo gfx12_9070 = MakeAmdGpuInfo(0x7550u);

        constexpr u32 k6MiB = 6u * 1024u * 1024u;
        u32 buf[32] = {};
        u32 count = 0u;

        // Same 6 MiB copy on GFX11 fits in ONE SDMA v6 COPY_LINEAR + 1 FENCE = 11 dwords!
        EXPECT_TRUE(amd::BuildSdmaLinearCopyPlan(gfx11, 0x10000000ULL, 0x20000000ULL, k6MiB, 0x30000000ULL, 88ULL, buf,
                                                 32u, &count)
                        .has_value());
        EXPECT_EQ(count, 11u);
        EXPECT_EQ(buf[0], 0x00000001u);
        EXPECT_EQ(buf[1], k6MiB - 1u);
        EXPECT_EQ(buf[7], 0x00000005u);
        EXPECT_EQ(buf[10], 88u);

        // GFX12 RX 9060 XT (0x7590) with 64-bit fence value emits COPY_LINEAR (7dw) + HI FENCE (4dw) + LO FENCE (4dw) = 15dw.
        EXPECT_TRUE(amd::BuildSdmaLinearCopyPlan(gfx12_9060, 0x10000000ULL, 0x20000000ULL, k6MiB, 0x40000000ULL,
                                                 0x1122334455667788ULL, buf, 32u, &count)
                        .has_value());
        EXPECT_EQ(count, 15u);
        EXPECT_EQ(buf[1], k6MiB - 1u);
        EXPECT_EQ(buf[7], 0x00000005u);
        EXPECT_EQ(buf[8], 0x40000004u); // fence_va + 4 (hi dword first)
        EXPECT_EQ(buf[10], 0x11223344u);
        EXPECT_EQ(buf[11], 0x00000005u);
        EXPECT_EQ(buf[12], 0x40000000u); // fence_va (lo dword signals completion)
        EXPECT_EQ(buf[14], 0x55667788u);

        // GFX12 RX 9070 (0x7550) also selects SDMA v6.
        EXPECT_TRUE(amd::BuildSdmaLinearCopyPlan(gfx12_9070, 0x10000000ULL, 0x20000000ULL, k6MiB, 0x40000000ULL, 1ULL,
                                                 buf, 32u, &count)
                        .has_value());
        EXPECT_EQ(count, 11u);
        EXPECT_EQ(buf[1], k6MiB - 1u);
    }

    // 3c. Validation & unsupported ASIC checks (zero DMA allocs, zero MMIO).
    {
        u32 buf[16] = {};
        u32 count = 0u;
        const GpuInfo polaris = MakeAmdGpuInfo(0x67DFu);
        const GpuInfo unknown = MakeAmdGpuInfo(0xFFFFu);
        const GpuInfo gfx12 = MakeAmdGpuInfo(0x7590u);

        EXPECT_EQ(amd::BuildSdmaLinearCopyPlan(polaris, 0x1000ULL, 0x2000ULL, 4096u, 0x3000ULL, 1ULL, buf, 16u, &count)
                      .error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(amd::BuildSdmaLinearCopyPlan(unknown, 0x1000ULL, 0x2000ULL, 4096u, 0x3000ULL, 1ULL, buf, 16u, &count)
                      .error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(
            amd::BuildSdmaLinearCopyPlan(gfx12, 0x1000ULL, 0x2000ULL, 0u, 0x3000ULL, 1ULL, buf, 16u, &count).error(),
            ErrorCode::InvalidArgument);
        EXPECT_EQ(amd::BuildSdmaLinearCopyPlan(gfx12, 0x1000ULL, 0x2000ULL, 4096u, 0u, 1ULL, buf, 16u, &count).error(),
                  ErrorCode::InvalidArgument);
        EXPECT_EQ(
            amd::BuildSdmaLinearCopyPlan(gfx12, 0x1000ULL, 0x2000ULL, 4096u, 0x3002ULL, 1ULL, buf, 16u, &count).error(),
            ErrorCode::InvalidArgument);
        EXPECT_EQ(
            amd::BuildSdmaLinearCopyPlan(gfx12, 0x1000ULL, 0x2000ULL, 4096u, 0x3000ULL, 1ULL, nullptr, 16u, &count)
                .error(),
            ErrorCode::InvalidArgument);
        EXPECT_EQ(amd::BuildSdmaLinearCopyPlan(gfx12, 0x1000ULL, 0x2000ULL, 4096u, 0x3000ULL, 1ULL, buf, 16u, nullptr)
                      .error(),
                  ErrorCode::InvalidArgument);
        EXPECT_EQ(amd::BuildSdmaLinearCopyPlan(gfx12, ~0ULL - 16ULL, 0x2000ULL, 64u, 0x3000ULL, 1ULL, buf, 16u, &count)
                      .error(),
                  ErrorCode::Overflow);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
    }
}

// =========================================================================
// 4. IP-Discovery Ring-Plan Summary & Post-Ucode PM4 Ring Wiring
// =========================================================================

void TestIpDiscoveryRingPlanSummaryAndUcodePostInit()
{
    // 4a. GFX12 RX 9060 XT (0x7590) read-only Probe + QueryRingPlanFromIpDiscovery.
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);
        g_crypto_serial.clear();

        constexpr u64 k16GiB = 16ULL * (1ULL << 30u);
        constexpr u64 kBar0Phys = 0xFC00000000ULL;
        constexpr u64 kBar5Size = 512ULL * 1024ULL;
        g_mock.bar5_phys = 0xFCA00000ULL;
        StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);
        StoreLe32(g_mock.bar5_mem + AmdRlcGpmStatOffset(AmdAsicGen::Gfx10_3), 0x00000001u);

        const std::vector<SyntheticDieSpec> rx9060_dies = {
            SyntheticDieSpec{0u,
                             {
                                 SyntheticIpSpec{kAmdHwIdGc, 0u, 12u, 0u, 0u, 0u, 0u, {0x00001260u, 0x0000A000u}},
                                 SyntheticIpSpec{kAmdHwIdSdma0, 0u, 7u, 0u, 0u, 0u, 0u, {0x00004980u}},
                                 SyntheticIpSpec{kAmdHwIdSdma0, 1u, 7u, 0u, 0u, 0u, 0u, {0x00005180u}},
                                 SyntheticIpSpec{kAmdHwIdPsp, 0u, 14u, 0u, 2u, 0u, 0u, {0x00016000u}},
                             }},
        };
        const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignatureHw, kAmdIpDiscoveryTableSignature, false, 0x7590u, rx9060_dies);
        g_mock.vram_tail_phys = kBar0Phys + (k16GiB - kAmdIpDiscoveryVramOffsetFromTop);
        g_mock.vram_tail_present = true;
        std::memset(g_mock.vram_tail_mem, 0, sizeof(g_mock.vram_tail_mem));
        std::memcpy(g_mock.vram_tail_mem, blob.data(), blob.size());

        MockPciDeviceEntry entry{};
        entry.dev.addr = pci::DeviceAddress{1u, 0u, 0u, 0u};
        entry.dev.vendor_id = kVendorAmd;
        entry.dev.device_id = 0x7590u;
        entry.dev.class_code = kPciClassDisplay;
        entry.bars[0] = pci::Bar{kBar0Phys, k16GiB, false, true, true, false};
        entry.bars[5] = pci::Bar{g_mock.bar5_phys, kBar5Size, false, false, false, false};
        g_mock.pci_devices.push_back(entry);

        GpuInfo g = MakeAmdGpuInfo(0x7590u);
        g.bus = 1u;
        g.mmio_phys = kBar0Phys;
        g.mmio_size = k16GiB;
        g.mmio_live = false;
        amd::Probe(g);

        AmdRingPlanSummary summary{};
        EXPECT_EQ(amd::QueryRingPlanFromIpDiscovery(g, nullptr).error(), ErrorCode::InvalidArgument);
        EXPECT_TRUE(amd::QueryRingPlanFromIpDiscovery(g, &summary).has_value());
        EXPECT_EQ(summary.asic_gen, AmdAsicGen::Gfx12);
        EXPECT_EQ(summary.ip_gfx_gen, AmdIpGfxGen::Gfx12);
        EXPECT_EQ(summary.bringup_mode, AmdRingBringupMode::PspGatedIpDiscovery);
        EXPECT_EQ(summary.firmware_path, AmdCpFirmwarePath::kPspMediated);
        EXPECT_EQ(summary.sdma_version, AmdSdmaVersion::V6);
        EXPECT_FALSE(summary.safe_mode_active);
        EXPECT_FALSE(summary.legacy_cp_rb0_allowed);
        EXPECT_TRUE(summary.psp_gated_ip_discovery);
        EXPECT_TRUE(summary.ip_discovery_valid);
        EXPECT_TRUE(summary.gc_base_valid);
        EXPECT_TRUE(summary.sdma_base_valid);
        EXPECT_EQ(summary.gc_major, 12u);
        EXPECT_EQ(summary.gc_minor, 0u);
        EXPECT_EQ(summary.gc_seg0_byte_offset, 0x00001260ULL * 4ULL);
        EXPECT_EQ(summary.sdma_major, 7u);
        EXPECT_EQ(summary.sdma_count, 2u);
        EXPECT_EQ(summary.sdma0_seg0_byte_offset, 0x00004980ULL * 4ULL);

        // Querying a different ASIC (GFX10.3) while GFX12 IP Discovery is cached must NOT alias GFX12 bases!
        const GpuInfo gfx103 = MakeAmdGpuInfo(0x73BFu);
        AmdRingPlanSummary legacy_summary{};
        EXPECT_TRUE(amd::QueryRingPlanFromIpDiscovery(gfx103, &legacy_summary).has_value());
        EXPECT_EQ(legacy_summary.asic_gen, AmdAsicGen::Gfx10_3);
        EXPECT_EQ(legacy_summary.bringup_mode, AmdRingBringupMode::LegacyCpRb0);
        EXPECT_TRUE(legacy_summary.legacy_cp_rb0_allowed);
        EXPECT_FALSE(legacy_summary.psp_gated_ip_discovery);
        EXPECT_FALSE(legacy_summary.ip_discovery_valid);
        EXPECT_FALSE(legacy_summary.gc_base_valid);
        EXPECT_FALSE(legacy_summary.sdma_base_valid);
        EXPECT_EQ(legacy_summary.sdma_version, AmdSdmaVersion::V5);
    }

    // 4b. GFX10.3 Navi 21 (0x73BF) read-only Probe + QueryRingPlanFromIpDiscovery + Bringup SDMA plan.
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        constexpr u64 k16GiB = 16ULL * (1ULL << 30u);
        constexpr u64 kBar0Phys = 0xFA00000000ULL;
        constexpr u64 kBar5Size = 1024ULL * 1024ULL;
        g_mock.bar5_phys = 0xFAA00000ULL;
        StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);
        StoreLe32(g_mock.bar5_mem + AmdRlcGpmStatOffset(AmdAsicGen::Gfx10_3), 0x00000001u);

        const std::vector<SyntheticDieSpec> navi21_dies = {
            SyntheticDieSpec{0u,
                             {
                                 SyntheticIpSpec{kAmdHwIdGc, 0u, 10u, 3u, 0u, 0u, 0u, {0x00001260u, 0x0000A000u}},
                                 SyntheticIpSpec{kAmdHwIdSdma0, 0u, 5u, 2u, 0u, 0u, 0u, {0x00004980u}},
                                 SyntheticIpSpec{kAmdHwIdSdma1, 0u, 5u, 2u, 0u, 0u, 0u, {0x00005180u}},
                                 SyntheticIpSpec{kAmdHwIdSdma2, 0u, 5u, 2u, 0u, 0u, 0u, {0x00005980u}},
                                 SyntheticIpSpec{kAmdHwIdSdma3, 0u, 5u, 2u, 0u, 0u, 0u, {0x00006180u}},
                             }},
        };
        const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignature, kAmdIpDiscoveryTableSignature, false, 0x73BFu, navi21_dies);
        g_mock.vram_tail_phys = kBar0Phys + (k16GiB - kAmdIpDiscoveryVramOffsetFromTop);
        g_mock.vram_tail_present = true;
        std::memset(g_mock.vram_tail_mem, 0, sizeof(g_mock.vram_tail_mem));
        std::memcpy(g_mock.vram_tail_mem, blob.data(), blob.size());

        MockPciDeviceEntry entry{};
        entry.dev.addr = pci::DeviceAddress{2u, 0u, 0u, 0u};
        entry.dev.vendor_id = kVendorAmd;
        entry.dev.device_id = 0x73BFu;
        entry.dev.class_code = kPciClassDisplay;
        entry.bars[0] = pci::Bar{kBar0Phys, k16GiB, false, true, true, false};
        entry.bars[5] = pci::Bar{g_mock.bar5_phys, kBar5Size, false, false, false, false};
        g_mock.pci_devices.push_back(entry);

        GpuInfo g = MakeAmdGpuInfo(0x73BFu);
        g.bus = 2u;
        g.mmio_phys = kBar0Phys;
        g.mmio_size = k16GiB;
        g.mmio_live = false;
        amd::Probe(g);

        AmdRingPlanSummary summary{};
        EXPECT_TRUE(amd::QueryRingPlanFromIpDiscovery(g, &summary).has_value());
        EXPECT_EQ(summary.bringup_mode, AmdRingBringupMode::LegacyCpRb0);
        EXPECT_TRUE(summary.legacy_cp_rb0_allowed);
        EXPECT_FALSE(summary.psp_gated_ip_discovery);
        EXPECT_TRUE(summary.ip_discovery_valid);
        EXPECT_TRUE(summary.gc_base_valid);
        EXPECT_TRUE(summary.sdma_base_valid);
        EXPECT_EQ(summary.gc_major, 10u);
        EXPECT_EQ(summary.gc_minor, 3u);
        EXPECT_EQ(summary.sdma_major, 5u);
        EXPECT_EQ(summary.sdma_minor, 2u);
        EXPECT_EQ(summary.sdma_count, 4u);
        EXPECT_EQ(summary.sdma_version, AmdSdmaVersion::V5);
        EXPECT_EQ(summary.sdma0_seg0_byte_offset, 0x00004980ULL * 4ULL);

        // Bringup populates active SDMA staging plan from IP Discovery.
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();
        EXPECT_TRUE(amd::Bringup(g, &ops).has_value());
        const AmdCommandRingState st = amd::GetCommandRingState();
        EXPECT_TRUE(st.sdma_plan.valid);
        EXPECT_TRUE(st.sdma_plan.doorbell_live_allowed);
        EXPECT_EQ(st.sdma_plan.version, AmdSdmaVersion::V5);
        EXPECT_EQ(st.sdma_plan.instance_count, 4u);
        EXPECT_EQ(st.sdma_plan.sdma0_base_dword, 0x00004980ULL);

        // SafeMode & Unknown classification in QueryRingPlanFromIpDiscovery.
        amd::SetSafeMode(true);
        AmdRingPlanSummary safe_summary{};
        EXPECT_TRUE(amd::QueryRingPlanFromIpDiscovery(g, &safe_summary).has_value());
        EXPECT_EQ(safe_summary.bringup_mode, AmdRingBringupMode::SafeModeBlocked);
        EXPECT_TRUE(safe_summary.safe_mode_active);
        EXPECT_FALSE(safe_summary.legacy_cp_rb0_allowed);
        amd::SetSafeMode(false);

        AmdRingPlanSummary unk_summary{};
        EXPECT_TRUE(amd::QueryRingPlanFromIpDiscovery(MakeAmdGpuInfo(0xFFFFu), &unk_summary).has_value());
        EXPECT_EQ(unk_summary.bringup_mode, AmdRingBringupMode::Unsupported);
        EXPECT_EQ(unk_summary.firmware_path, AmdCpFirmwarePath::kUnsupported);
        EXPECT_FALSE(unk_summary.legacy_cp_rb0_allowed);
        EXPECT_FALSE(unk_summary.psp_gated_ip_discovery);
    }

    // 4c. `AmdCpEmitPostUcodeInitPackets` & `AmdCpUcodeSelfTest()` live PM4 encoder wiring.
    {
        u32 storage[32] = {};
        Pm4RingBuffer ring{};
        EXPECT_TRUE(ring.Init(storage, 32u).has_value());

        // GFX11 / GFX12 / Unknown fail closed with Unsupported and zero ring mutation.
        EXPECT_EQ(amd::AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx11, 0x4000ULL, 1ULL).error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(amd::AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx12, 0x4000ULL, 1ULL).error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(amd::AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Unknown, 0x4000ULL, 1ULL).error(),
                  ErrorCode::Unsupported);
        EXPECT_EQ(ring.Wptr(), 0u);

        // GFX10.3 with IB emits NOP (1) + IB (4) + RELEASE_MEM (7) = 12 dwords.
        const auto res_ib =
            amd::AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx10_3, 0x8000ULL, 0x55ULL, 0x20000ULL, 32u);
        EXPECT_TRUE(res_ib.has_value());
        EXPECT_EQ(res_ib.value(), 12u);
        EXPECT_EQ(storage[0], EncodePm4Nop());
        const Pm4IndirectBufferPacket exp_ib = EncodePm4IndirectBuffer(0x20000ULL, 32u, 0u, false, true);
        for (u32 i = 0u; i < 4u; ++i)
            EXPECT_EQ(storage[1u + i], exp_ib.dw[i]);
        const Pm4ReleaseMemPacket exp_rel = EncodePm4ReleaseMem(AmdIpGfxGen::Gfx10_3, 0x8000ULL, 0x55ULL, true, true);
        for (u32 i = 0u; i < 7u; ++i)
            EXPECT_EQ(storage[5u + i], exp_rel.dw[i]);

        // GFX9 without IB emits NOP (1) + RELEASE_MEM (7) = 8 dwords.
        const auto res_no_ib = amd::AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx9, 0x9000ULL, 0x77ULL);
        EXPECT_TRUE(res_no_ib.has_value());
        EXPECT_EQ(res_no_ib.value(), 8u);
        EXPECT_EQ(ring.Wptr(), 20u);
        EXPECT_EQ(storage[12], EncodePm4Nop());
        EXPECT_EQ(storage[14], 0x00038514u); // GFX9 TC cache flush flags

        g_crypto_serial.clear();
        amd::AmdCpUcodeSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/ucode] selftest PASS") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    }

    amd::ResetStateForTest();
    g_mock.Reset();
}

} // namespace

int main()
{
    TestGfx9Gfx10Gfx103LivePm4SubmitAndWraparound();
    TestStrictP0FailClosedSafetyGate();
    TestSdmaLinearCopyPlansV5VsV6();
    TestIpDiscoveryRingPlanSummaryAndUcodePostInit();
    return ::duetos_host_test::finish_main("test_amd_pm4_sdma_live_wave25");
}
