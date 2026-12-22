// tests/host/test_amd_ip_pm4_sdma_wave24.cpp
//
// Wave 24 Track 6 host regression test suite (Clang-18 ASan+UBSan + MSVC /W4 /WX) covering:
//   - kernel/drivers/gpu/amd_ip_discovery.h
//   - kernel/drivers/gpu/amd_gpu.{h,cpp}
//   - kernel/drivers/gpu/amd_gpu_cmds.{h,cpp}
//
// Test sections:
//   1. Dynamic IP Discovery GC/SDMA0..3/DCN/PSP/NBIO/SMUIO Base & Offset Resolution:
//      synthetic GFX10.3 (Navi 21), GFX11 (Navi 31), and GFX12 (Navi 44 RX 9060 XT)
//      tables (32-bit & 64-bit, single-die & multi-die, separate & unified SDMA HWIDs),
//      plus exhaustive BAR5 arithmetic-overflow and out-of-bounds rejection.
//   2. Read-Only `amd::Probe` `[hw-probe]` IP Base Logging on GFX12 RX 9060 XT:
//      verifies resolved bases + `[hw-probe] amd_ip` output with ZERO BAR5 MMIO writes.
//   3. PM4 Type-3 Encoders & Wrap-Safe `AmdPm4RingBuffer`:
//      NOP, WRITE_DATA, INDIRECT_BUFFER (IB1/IB2/VMID/CHAIN), RELEASE_MEM (GFX9..12),
//      ACQUIRE_MEM (GFX9 7dw vs GFX10..12 8dw GCR), WAIT_REG_MEM, COPY_DATA,
//      SET_UCONFIG_REG, SET_SH_REG, wrap NOP tail padding, and atomic ring-full rejection.
//   4. SDMA v5/v6 Encoders & Wrap-Safe `AmdSdmaRingBuffer`:
//      NOP, COPY_LINEAR (22-bit V5 vs 30-bit V6 count limits), CONST_FILL, FENCE,
//      TRAP, POLL_REGMEM, wrap NOP tail padding, ring-full rejection, & AmdGpuCmdsSelfTest().
//   5. P0 Fail-Closed Safety Invariant Verification:
//      confirms `amd::Bringup` returns `ErrorCode::Unsupported` with ZERO `mmCP_RB0_*`
//      MMIO writes and ZERO DMA allocations on GFX11, GFX12 (RX 9060 XT / RX 9070),
//      PreGfx9, Unknown, and SafeMode — even after GFX12 IP Discovery resolution.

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
// Host link shims for kernel symbols referenced by gpu.cpp & amd_gpu.cpp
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

AmdCpFirmwarePath AmdCpFirmwarePathForFamily(const char* family)
{
    if (family == nullptr)
        return AmdCpFirmwarePath::kUnsupported;
    if (std::strncmp(family, "gfx9", 4u) == 0 || std::strncmp(family, "gfx10", 5u) == 0)
        return AmdCpFirmwarePath::kDirectHostUpload;
    if (std::strncmp(family, "gfx11", 5u) == 0 || std::strncmp(family, "gfx12", 5u) == 0)
        return AmdCpFirmwarePath::kPspMediated;
    return AmdCpFirmwarePath::kUnsupported;
}

const char* AmdCpFirmwarePathName(AmdCpFirmwarePath path)
{
    switch (path)
    {
    case AmdCpFirmwarePath::kDirectHostUpload:
        return "direct-host-upload";
    case AmdCpFirmwarePath::kPspMediated:
        return "psp-mediated";
    case AmdCpFirmwarePath::kUnsupported:
    default:
        return "unsupported";
    }
}

::duetos::core::Result<void> AmdCpLoadMicrocode(void*, u64)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}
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

struct RecordingMmioBank
{
    u32 read_count = 0u;
    u32 write_count = 0u;
    u32 cp_rb0_base = 0u;
    u32 cp_rb0_base_hi = 0u;
    u32 cp_rb0_cntl = 0u;

    static u32 Read32(void* ctx, u64 offset)
    {
        auto* self = static_cast<RecordingMmioBank*>(ctx);
        ++self->read_count;
        switch (offset)
        {
        case kAmdRegCpRb0Base:
            return self->cp_rb0_base;
        case kAmdRegCpRb0BaseHi:
            return self->cp_rb0_base_hi;
        case kAmdRegCpRb0Cntl:
            return self->cp_rb0_cntl;
        default:
            return 0u;
        }
    }

    static void Write32(void* ctx, u64 offset, u32 value)
    {
        auto* self = static_cast<RecordingMmioBank*>(ctx);
        ++self->write_count;
        switch (offset)
        {
        case kAmdRegCpRb0Base:
            self->cp_rb0_base = value;
            break;
        case kAmdRegCpRb0BaseHi:
            self->cp_rb0_base_hi = value;
            break;
        case kAmdRegCpRb0Cntl:
            self->cp_rb0_cntl = value;
            break;
        default:
            break;
        }
    }

    MmioOps Ops() { return MmioOps{Read32, Write32, this}; }
};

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
// 1. Dynamic IP Discovery Base & Offset Resolution (GFX10.3 / GFX11 / GFX12)
// =========================================================================

void TestDynamicIpDiscoveryResolution()
{
    constexpr u64 kBar5_512KiB = 512ULL * 1024ULL;
    constexpr u64 kBar5_1MiB = 1024ULL * 1024ULL;

    // 1a. Classification sanity across GFX9..GFX12.
    EXPECT_EQ(ClassifyIpGfxGen(9u, 0u), AmdIpGfxGen::Gfx9);
    EXPECT_EQ(ClassifyIpGfxGen(10u, 1u), AmdIpGfxGen::Gfx10);
    EXPECT_EQ(ClassifyIpGfxGen(10u, 3u), AmdIpGfxGen::Gfx10_3);
    EXPECT_EQ(ClassifyIpGfxGen(11u, 0u), AmdIpGfxGen::Gfx11);
    EXPECT_EQ(ClassifyIpGfxGen(11u, 5u), AmdIpGfxGen::Gfx11);
    EXPECT_EQ(ClassifyIpGfxGen(12u, 0u), AmdIpGfxGen::Gfx12);
    EXPECT_EQ(ClassifyIpGfxGen(8u, 0u), AmdIpGfxGen::Unknown);
    EXPECT_EQ(ClassifyIpGfxGen(13u, 0u), AmdIpGfxGen::Unknown);
    EXPECT_STREQ(AmdIpGfxGenName(AmdIpGfxGen::Gfx10_3), "gfx10.3");
    EXPECT_STREQ(AmdIpGfxGenName(AmdIpGfxGen::Gfx11), "gfx11");
    EXPECT_STREQ(AmdIpGfxGenName(AmdIpGfxGen::Gfx12), "gfx12");
    EXPECT_STREQ(AmdHwIdName(kAmdHwIdSdma2), "SDMA2");
    EXPECT_STREQ(AmdHwIdName(kAmdHwIdSdma3), "SDMA3");
    EXPECT_STREQ(AmdHwIdName(kAmdHwIdSmuio), "SMUIO");

    // 1b. Synthetic GFX10.3 (Navi 21 RX 6800 XT) with separate SDMA0..SDMA3 HWIDs.
    {
        const std::vector<SyntheticDieSpec> gfx103_dies = {
            SyntheticDieSpec{
                0u,
                {
                    SyntheticIpSpec{kAmdHwIdGc,
                                    0u,
                                    10u,
                                    3u,
                                    0u,
                                    0u,
                                    0u,
                                    {0x00001260u, 0x0000A000u, 0x0001C000u, 0x00024000u, 0x00028000u}},
                    SyntheticIpSpec{kAmdHwIdSdma0, 0u, 5u, 2u, 0u, 0u, 0u, {0x00004980u, 0x00013000u}},
                    SyntheticIpSpec{kAmdHwIdSdma1, 0u, 5u, 2u, 0u, 0u, 0u, {0x00005180u}},
                    SyntheticIpSpec{kAmdHwIdSdma2, 0u, 5u, 2u, 0u, 0u, 0u, {0x00005980u}},
                    SyntheticIpSpec{kAmdHwIdSdma3, 0u, 5u, 2u, 0u, 0u, 0u, {0x00006180u}},
                    SyntheticIpSpec{kAmdHwIdDcn, 0u, 3u, 0u, 0u, 0u, 0u, {0x00000012u, 0x000000C0u, 0x000034C0u}},
                    SyntheticIpSpec{kAmdHwIdPsp, 0u, 11u, 0u, 7u, 0u, 0u, {0x00016000u}},
                    SyntheticIpSpec{kAmdHwIdNbio, 0u, 3u, 3u, 0u, 0u, 0u, {0x00000000u, 0x00000E00u}},
                    SyntheticIpSpec{kAmdHwIdSmuio, 0u, 11u, 0u, 7u, 0u, 0u, {0x00016800u}},
                }},
        };
        const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignature, kAmdIpDiscoveryTableSignature, false, 0x73BFu, gfx103_dies);
        AmdIpDiscoveryTable tbl{};
        EXPECT_TRUE(ParseIpDiscovery(blob.data(), static_cast<u32>(blob.size()), &tbl).has_value());

        AmdIpResolvedBases bases{};
        EXPECT_TRUE(ResolveAmdIpBases(tbl, kBar5_1MiB, &bases).has_value());
        EXPECT_TRUE(bases.valid);
        EXPECT_EQ(bases.gfx_gen, AmdIpGfxGen::Gfx10_3);
        EXPECT_EQ(bases.chip_id, 0x73BFu);
        EXPECT_EQ(bases.sdma_count, 4u);
        EXPECT_TRUE(bases.gc.present);
        EXPECT_EQ(bases.gc.num_segments, 5u);
        EXPECT_EQ(bases.gc.base_addr[0], 0x00001260ULL);
        EXPECT_EQ(bases.gc.base_addr[1], 0x0000A000ULL);
        EXPECT_EQ(bases.gc.base_addr[4], 0x00028000ULL);
        EXPECT_TRUE(bases.sdma[0].present);
        EXPECT_TRUE(bases.sdma[1].present);
        EXPECT_TRUE(bases.sdma[2].present);
        EXPECT_TRUE(bases.sdma[3].present);
        EXPECT_EQ(bases.sdma[2].base_addr[0], 0x00005980ULL);
        EXPECT_EQ(bases.sdma[3].base_addr[0], 0x00006180ULL);
        EXPECT_TRUE(bases.dcn.present);
        EXPECT_TRUE(bases.psp.present);
        EXPECT_TRUE(bases.nbio.present);
        EXPECT_TRUE(bases.smuio.present);
        EXPECT_EQ(bases.smuio.base_addr[0], 0x00016800ULL);

        // Verify exact BAR5 byte offset calculation: (base_addr[seg] + reg_dword) * 4.
        u64 byte_off = 0u;
        EXPECT_TRUE(ResolveIpRegisterByteOffset(bases.gc, 1u, 0x1040u, kBar5_1MiB, &byte_off).has_value());
        EXPECT_EQ(byte_off, (0x0000A000ULL + 0x1040ULL) * 4ULL); // 0x2C100

        EXPECT_TRUE(ResolveIpRegisterByteOffset(bases.sdma[3], 0u, 0x10u, kBar5_1MiB, &byte_off).has_value());
        EXPECT_EQ(byte_off, (0x00006180ULL + 0x10ULL) * 4ULL);

        const AmdIpBlockEntry* psp_entry = FindFirstIpBlock(tbl, kAmdHwIdPsp);
        EXPECT_TRUE(psp_entry != nullptr);
        if (psp_entry != nullptr)
        {
            EXPECT_TRUE(ResolveIpRegisterByteOffset(*psp_entry, 0u, 0x0070u, kBar5_1MiB, &byte_off).has_value());
            EXPECT_EQ(byte_off, (0x00016000ULL + 0x0070ULL) * 4ULL);
        }
    }

    // 1c. Synthetic GFX11 (Navi 31 RX 7900 XTX) with unified SDMA0 HWID instances 0 & 1.
    {
        const std::vector<SyntheticDieSpec> gfx11_dies = {
            SyntheticDieSpec{
                0u,
                {
                    SyntheticIpSpec{kAmdHwIdGc, 0u, 11u, 0u, 0u, 0u, 0u, {0x00001260u, 0x0000A000u, 0x0001C000u}},
                    SyntheticIpSpec{kAmdHwIdSdma0, 0u, 6u, 0u, 0u, 0u, 0u, {0x00004980u}},
                    SyntheticIpSpec{kAmdHwIdSdma0, 1u, 6u, 0u, 0u, 0u, 0u, {0x00005180u}},
                    SyntheticIpSpec{kAmdHwIdDcn, 0u, 3u, 2u, 0u, 0u, 0u, {0x00000012u, 0x000000C0u, 0x000034C0u}},
                    SyntheticIpSpec{kAmdHwIdPsp, 0u, 13u, 0u, 0u, 0u, 0u, {0x00016000u}},
                    SyntheticIpSpec{kAmdHwIdNbio, 0u, 4u, 3u, 0u, 0u, 0u, {0x00000000u, 0x00000E00u}},
                    SyntheticIpSpec{kAmdHwIdSmuio, 0u, 13u, 0u, 6u, 0u, 0u, {0x00016800u}},
                }},
        };
        const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignatureHw, kAmdIpDiscoveryTableSignature, false, 0x744Cu, gfx11_dies);
        AmdIpDiscoveryTable tbl{};
        EXPECT_TRUE(ParseIpDiscovery(blob.data(), static_cast<u32>(blob.size()), &tbl).has_value());

        AmdIpResolvedBases bases{};
        EXPECT_TRUE(ResolveAmdIpBases(tbl, kBar5_512KiB, &bases).has_value());
        EXPECT_TRUE(bases.valid);
        EXPECT_EQ(bases.gfx_gen, AmdIpGfxGen::Gfx11);
        EXPECT_EQ(bases.sdma_count, 2u);
        EXPECT_TRUE(bases.sdma[0].present);
        EXPECT_TRUE(bases.sdma[1].present);
        EXPECT_FALSE(bases.sdma[2].present);
        EXPECT_EQ(bases.sdma[0].major, 6u);
        EXPECT_EQ(bases.sdma[1].base_addr[0], 0x00005180ULL);
    }

    // 1d. Synthetic GFX12 (Node1 Navi 44 RX 9060 XT, 0x7590), multi-die, 64-bit base addrs.
    {
        const std::vector<SyntheticDieSpec> gfx12_dies = {
            SyntheticDieSpec{
                0u,
                {
                    SyntheticIpSpec{kAmdHwIdGc, 0u, 12u, 0u, 0u, 2u, 1u, {0x00001260ULL, 0x0000A000ULL, 0x0001C000ULL}},
                    SyntheticIpSpec{kAmdHwIdSdma0, 0u, 7u, 0u, 0u, 0u, 0u, {0x00004980ULL}},
                    SyntheticIpSpec{kAmdHwIdSdma0, 1u, 7u, 0u, 0u, 0u, 0u, {0x00005180ULL}},
                    SyntheticIpSpec{kAmdHwIdDcn, 0u, 4u, 0u, 1u, 3u, 0u, {0x00000012ULL, 0x000000C0ULL, 0x000034C0ULL}},
                }},
            SyntheticDieSpec{1u,
                             {
                                 SyntheticIpSpec{kAmdHwIdPsp, 0u, 14u, 0u, 2u, 1u, 0u, {0x00016000ULL}},
                                 SyntheticIpSpec{kAmdHwIdNbio, 0u, 6u, 3u, 1u, 0u, 0u, {0x00000000ULL, 0x00000E00ULL}},
                                 SyntheticIpSpec{kAmdHwIdSmuio, 0u, 14u, 0u, 2u, 0u, 0u, {0x00016800ULL}},
                             }},
        };
        const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignatureHw, kAmdIpDiscoveryTableSignature, /*addr_64bit=*/true, 0x7590u, gfx12_dies);
        AmdIpDiscoveryTable tbl{};
        EXPECT_TRUE(ParseIpDiscovery(blob.data(), static_cast<u32>(blob.size()), &tbl).has_value());

        AmdIpResolvedBases bases{};
        EXPECT_TRUE(ResolveAmdIpBases(tbl, kBar5_512KiB, &bases).has_value());
        EXPECT_TRUE(bases.valid);
        EXPECT_EQ(bases.gfx_gen, AmdIpGfxGen::Gfx12);
        EXPECT_EQ(bases.gc.major, 12u);
        EXPECT_EQ(bases.gc.minor, 0u);
        EXPECT_EQ(bases.gc.rev, 0u);
        EXPECT_EQ(bases.sdma_count, 2u);
        EXPECT_EQ(bases.sdma[0].major, 7u);
        EXPECT_EQ(bases.dcn.major, 4u);
        EXPECT_EQ(bases.dcn.rev, 1u);
        EXPECT_EQ(bases.psp.major, 14u);
        EXPECT_EQ(bases.psp.rev, 2u);
        EXPECT_EQ(bases.psp.die_id, 1u);
        EXPECT_EQ(bases.nbio.major, 6u);
        EXPECT_EQ(bases.smuio.major, 14u);

        u64 dcn_off = 0u;
        EXPECT_TRUE(ResolveIpRegisterByteOffset(bases.dcn, 2u, 0x0040u, kBar5_512KiB, &dcn_off).has_value());
        EXPECT_EQ(dcn_off, (0x000034C0ULL + 0x0040ULL) * 4ULL);
    }

    // 1e. Exhaustive BAR5 overflow, 32-bit/64-bit wraparound, and out-of-bounds rejection.
    {
        AmdIpBlockEntry blk{};
        blk.hw_id = kAmdHwIdGc;
        blk.num_base_address = 2u;
        blk.base_address[0] = 0x00001000ULL;
        blk.base_address[1] = 0xFFFFF000ULL;

        u64 out_off = 0xDEADu;
        // Null out pointer.
        EXPECT_EQ(ResolveIpRegisterByteOffset(blk, 0u, 0u, kBar5_512KiB, nullptr).error(), ErrorCode::InvalidArgument);

        // Segment >= num_base_address.
        EXPECT_EQ(ResolveIpRegisterByteOffset(blk, 2u, 0u, kBar5_512KiB, &out_off).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(out_off, 0u);

        // Corrupt num_base_address > kAmdIpMaxBaseAddresses.
        AmdIpBlockEntry corrupt_blk = blk;
        corrupt_blk.num_base_address = static_cast<u8>(kAmdIpMaxBaseAddresses + 1u);
        EXPECT_EQ(ResolveIpRegisterByteOffset(corrupt_blk, 0u, 0u, kBar5_512KiB, &out_off).error(),
                  ErrorCode::InvalidArgument);

        // 32-bit dword wraparound hazard: 0xFFFFF000 + 0x2000 > 0xFFFFFFFF.
        EXPECT_EQ(ResolveIpRegisterByteOffset(blk, 1u, 0x2000u, 64ULL * (1ULL << 30u), &out_off).error(),
                  ErrorCode::Overflow);
        EXPECT_EQ(out_off, 0u);

        // 64-bit addition overflow.
        AmdIpBlockEntry ovf64{};
        ovf64.num_base_address = 2u;
        ovf64.base_address[0] = ~0ULL - 4ULL;
        ovf64.base_address[1] = (1ULL << 62u); // overflows `* 4`
        EXPECT_EQ(ResolveIpRegisterByteOffset(ovf64, 0u, 8u, ~0ULL, &out_off).error(), ErrorCode::Overflow);
        EXPECT_EQ(ResolveIpRegisterByteOffset(ovf64, 1u, 0u, ~0ULL, &out_off).error(), ErrorCode::Overflow);

        // Exact BAR5 aperture boundary: [byte_off, byte_off + 4) inside mmio_size.
        constexpr u64 kTinyBar5 = 0x4008ULL; // last valid dword sits at 0x4004 (dword 0x1001)
        EXPECT_TRUE(ResolveIpRegisterByteOffset(blk, 0u, 1u, kTinyBar5, &out_off).has_value());
        EXPECT_EQ(out_off, 0x4004ULL);
        // Next dword (0x4008) is outside [0, 0x4008).
        EXPECT_EQ(ResolveIpRegisterByteOffset(blk, 0u, 2u, kTinyBar5, &out_off).error(), ErrorCode::Overflow);
        // Unaligned partial tail (mmio_size = 0x4006 cannot fit 4 bytes at 0x4004).
        EXPECT_EQ(ResolveIpRegisterByteOffset(blk, 0u, 1u, 0x4006ULL, &out_off).error(), ErrorCode::Overflow);
        // Tiny mmio_size < 4.
        AmdIpBlockEntry zero_base{};
        zero_base.num_base_address = 1u;
        zero_base.base_address[0] = 0u;
        EXPECT_EQ(ResolveIpRegisterByteOffset(zero_base, 0u, 0u, 3u, &out_off).error(), ErrorCode::Overflow);
        EXPECT_TRUE(ResolveIpRegisterByteOffset(zero_base, 0u, 0u, 4u, &out_off).has_value());
        EXPECT_EQ(out_off, 0u);

        // ResolveAmdIpBases fail-closed tests.
        AmdIpDiscoveryTable invalid_tbl{};
        AmdIpResolvedBases out_bases{};
        out_bases.valid = true;
        EXPECT_EQ(ResolveAmdIpBases(invalid_tbl, kBar5_512KiB, &out_bases).error(), ErrorCode::InvalidArgument);
        EXPECT_FALSE(out_bases.valid);
        EXPECT_EQ(ResolveAmdIpBases(invalid_tbl, kBar5_512KiB, nullptr).error(), ErrorCode::InvalidArgument);

        // Table with PSP at 0x16000 (byte 0x58000 = 352 KiB) MUST fail closed against a 256 KiB BAR5.
        const std::vector<SyntheticDieSpec> oob_dies = {
            SyntheticDieSpec{0u,
                             {
                                 SyntheticIpSpec{kAmdHwIdGc, 0u, 12u, 0u, 0u, 0u, 0u, {0x00001260u}},
                                 SyntheticIpSpec{kAmdHwIdPsp, 0u, 14u, 0u, 2u, 0u, 0u, {0x00016000u}},
                             }},
        };
        const std::vector<u8> oob_blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignature, kAmdIpDiscoveryTableSignature, false, 0x7590u, oob_dies);
        AmdIpDiscoveryTable oob_tbl{};
        EXPECT_TRUE(ParseIpDiscovery(oob_blob.data(), static_cast<u32>(oob_blob.size()), &oob_tbl).has_value());
        EXPECT_EQ(ResolveAmdIpBases(oob_tbl, 256ULL * 1024ULL, &out_bases).error(), ErrorCode::Overflow);
        EXPECT_FALSE(out_bases.valid);
        EXPECT_FALSE(out_bases.gc.present); // zeroed fail-closed, no partial residue!

        // Table containing only unrecognized HWIDs returns NotFound.
        const std::vector<SyntheticDieSpec> unknown_ip_dies = {
            SyntheticDieSpec{0u, {SyntheticIpSpec{kAmdHwIdVcn, 0u, 5u, 0u, 0u, 0u, 0u, {0x00008000u}}}},
        };
        const std::vector<u8> unk_blob = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignature, kAmdIpDiscoveryTableSignature, false, 0x7590u, unknown_ip_dies);
        AmdIpDiscoveryTable unk_tbl{};
        EXPECT_TRUE(ParseIpDiscovery(unk_blob.data(), static_cast<u32>(unk_blob.size()), &unk_tbl).has_value());
        EXPECT_EQ(ResolveAmdIpBases(unk_tbl, kBar5_512KiB, &out_bases).error(), ErrorCode::NotFound);
        EXPECT_FALSE(out_bases.valid);
    }
}

// =========================================================================
// 2. Read-Only `amd::Probe` `[hw-probe]` IP Base Logging (ZERO MMIO Writes)
// =========================================================================

void TestReadOnlyProbeHwProbeLogging()
{
    amd::ResetStateForTest();
    g_mock.Reset();
    gpu::SetSafeMode(false);
    g_crypto_serial.clear();

    constexpr u64 k16GiB = 16ULL * (1ULL << 30u);
    constexpr u64 kBar0Phys = 0xFC00000000ULL;
    constexpr u64 kBar5Size = 512ULL * 1024ULL;
    g_mock.bar5_phys = 0xFCA00000ULL;

    // Fill BAR5 with a known pattern + idle GRBM_STATUS, then snapshot it to prove ZERO writes!
    std::memset(g_mock.bar5_mem, 0xA5, sizeof(g_mock.bar5_mem));
    StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);
    StoreLe32(g_mock.bar5_mem + AmdRlcGpmStatOffset(AmdAsicGen::Gfx10_3), 0x00000001u);
    std::vector<u8> bar5_snapshot(g_mock.bar5_mem, g_mock.bar5_mem + kBar5Size);

    // Build RX 9060 XT (GFX12) IP Discovery blob in the VRAM-tail 4 KiB window.
    const std::vector<SyntheticDieSpec> rx9060xt_dies = {
        SyntheticDieSpec{0u,
                         {
                             SyntheticIpSpec{kAmdHwIdGc, 0u, 12u, 0u, 0u, 0u, 0u, {0x00001260u, 0x0000A000u}},
                             SyntheticIpSpec{kAmdHwIdSdma0, 0u, 7u, 0u, 0u, 0u, 0u, {0x00004980u}},
                             SyntheticIpSpec{kAmdHwIdSdma0, 1u, 7u, 0u, 0u, 0u, 0u, {0x00005180u}},
                             SyntheticIpSpec{kAmdHwIdDcn, 0u, 4u, 0u, 1u, 0u, 0u, {0x00000012u, 0x000000C0u}},
                             SyntheticIpSpec{kAmdHwIdPsp, 0u, 14u, 0u, 2u, 0u, 0u, {0x00016000u}},
                             SyntheticIpSpec{kAmdHwIdNbio, 0u, 6u, 3u, 1u, 0u, 0u, {0x00000000u}},
                             SyntheticIpSpec{kAmdHwIdSmuio, 0u, 14u, 0u, 2u, 0u, 0u, {0x00016800u}},
                         }},
    };
    const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
        kAmdIpDiscoveryBinarySignatureHw, kAmdIpDiscoveryTableSignature, false, 0x7590u, rx9060xt_dies);

    g_mock.vram_tail_phys = kBar0Phys + (k16GiB - kAmdIpDiscoveryVramOffsetFromTop);
    g_mock.vram_tail_present = true;
    std::memset(g_mock.vram_tail_mem, 0, sizeof(g_mock.vram_tail_mem));
    std::memcpy(g_mock.vram_tail_mem, blob.data(), blob.size());

    MockPciDeviceEntry rx9060xt{};
    rx9060xt.dev.addr = pci::DeviceAddress{1u, 0u, 0u, 0u};
    rx9060xt.dev.vendor_id = kVendorAmd;
    rx9060xt.dev.device_id = 0x7590u;
    rx9060xt.dev.class_code = kPciClassDisplay;
    rx9060xt.bars[0] = pci::Bar{kBar0Phys, k16GiB, false, true, true, false};
    rx9060xt.bars[5] = pci::Bar{g_mock.bar5_phys, kBar5Size, false, false, false, false};
    g_mock.pci_devices.push_back(rx9060xt);

    GpuInfo g = MakeAmdGpuInfo(0x7590u);
    g.bus = 1u;
    g.device = 0u;
    g.function = 0u;
    g.mmio_phys = kBar0Phys;
    g.mmio_size = k16GiB;
    g.mmio_live = false;

    amd::Probe(g);

    EXPECT_TRUE(g.mmio_live);
    // Ephemeral BAR5 map for GFX12 MUST NOT be retained in `MmioRegs()`.
    EXPECT_EQ(amd::MmioRegs(), nullptr);
    // Prove ZERO bytes of BAR5 were modified during Probe!
    EXPECT_EQ(std::memcmp(g_mock.bar5_mem, bar5_snapshot.data(), bar5_snapshot.size()), 0);
    EXPECT_EQ(g_mock.dma_alloc_calls, 0u);

    // Verify resolved bases captured & `[hw-probe] amd_ip` line emitted.
    EXPECT_TRUE(amd::LastIpDiscovery().valid);
    EXPECT_TRUE(amd::LastResolvedIpBases().valid);
    EXPECT_EQ(amd::LastResolvedIpBases().gfx_gen, AmdIpGfxGen::Gfx12);
    EXPECT_EQ(amd::LastResolvedIpBases().sdma_count, 2u);
    EXPECT_TRUE(g_crypto_serial.find("[hw-probe] amd_ip gen=gfx12") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("gc=c.0.0@4980") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("sdma0=7.0.0@12600") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("sdma1=7.0.0@14600") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("psp=e.0.2@58000") != std::string::npos);

    amd::ResetStateForTest();
    g_mock.Reset();
}

// =========================================================================
// 3. PM4 Type-3 Encoders & Wrap-Safe `AmdPm4RingBuffer`
// =========================================================================

void TestPm4EncodersAndRingBuffer()
{
    // 3a. Multi-dword NOP encoding & bounds checks.
    {
        EXPECT_EQ(EncodePm4Nop(), 0xFFFF1000u);
        u32 nop_buf[6] = {0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu};
        const auto r1 = EncodePm4Nop(nop_buf, 6u, 1u);
        EXPECT_TRUE(r1.has_value());
        EXPECT_EQ(r1.value(), 1u);
        EXPECT_EQ(nop_buf[0], 0xFFFF1000u);

        const auto r4 = EncodePm4Nop(nop_buf, 6u, 4u);
        EXPECT_TRUE(r4.has_value());
        EXPECT_EQ(r4.value(), 4u);
        EXPECT_EQ(nop_buf[0], 0xC0021000u);
        EXPECT_EQ(nop_buf[1], 0u);
        EXPECT_EQ(nop_buf[2], 0u);
        EXPECT_EQ(nop_buf[3], 0u);

        EXPECT_EQ(EncodePm4Nop(nullptr, 4u, 2u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4Nop(nop_buf, 4u, 0u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4Nop(nop_buf, 4u, kPm4NopMaxTotalDwords + 1u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4Nop(nop_buf, 3u, 4u).error(), ErrorCode::BufferTooSmall);
    }

    // 3b. INDIRECT_BUFFER (IB1 unchained vs IB2 chained with VMID).
    {
        const Pm4IndirectBufferPacket ib1 =
            EncodePm4IndirectBuffer(0x0000000412345678ULL, 0x100u, 5u, /*chain=*/false, /*valid=*/false);
        EXPECT_EQ(ib1.dw[0], 0xC0023F00u);
        EXPECT_EQ(ib1.dw[1], 0x12345678u);
        EXPECT_EQ(ib1.dw[2], 0x00000004u);
        EXPECT_EQ(ib1.dw[3], 0x05000100u);

        const Pm4IndirectBufferPacket ib2 =
            EncodePm4IndirectBuffer(0x0000000800001003ULL, 0x000FFFFFu, 15u, /*chain=*/true, /*valid=*/true);
        EXPECT_EQ(ib2.dw[1], 0x00001000u); // 4B alignment masked
        EXPECT_EQ(ib2.dw[2], 0x00000008u);
        EXPECT_EQ(ib2.dw[3], 0x0F9FFFFFu);
    }

    // 3c. RELEASE_MEM across GFX9, GFX10.3, GFX11, GFX12 (32b vs 64b, IRQ on/off).
    {
        const Pm4ReleaseMemPacket r32_noirq =
            EncodePm4ReleaseMem(AmdIpGfxGen::Gfx10_3, 0x0000000100004004ULL, 0xDEADBEEFULL, false, false);
        EXPECT_EQ(r32_noirq.dw[0], 0xC0054900u);
        EXPECT_EQ(r32_noirq.dw[1], 0x0C3C0514u);
        EXPECT_EQ(r32_noirq.dw[2], 0x20000000u); // DATA_SEL=1 (32-bit), INT_SEL=0
        EXPECT_EQ(r32_noirq.dw[3], 0x00004004u); // 4B-aligned for 32-bit
        EXPECT_EQ(r32_noirq.dw[4], 0x00000001u);
        EXPECT_EQ(r32_noirq.dw[5], 0xDEADBEEFu);
        EXPECT_EQ(r32_noirq.dw[6], 0u);

        const Pm4ReleaseMemPacket r64_irq =
            EncodePm4ReleaseMem(AmdIpGfxGen::Gfx11, 0x000000020000400Cu, 0x0123456789ABCDEFULL, true, true);
        EXPECT_EQ(r64_irq.dw[2], 0x42000000u); // DATA_SEL=2 (64-bit), INT_SEL=2 (after write confirm)
        EXPECT_EQ(r64_irq.dw[3], 0x00004008u); // 8B-aligned for 64-bit
        EXPECT_EQ(r64_irq.dw[5], 0x89ABCDEFu);
        EXPECT_EQ(r64_irq.dw[6], 0x01234567u);
    }

    // 3d. ACQUIRE_MEM ranged vs full-space across GFX9 (7dw) and GFX12 (8dw).
    {
        const Pm4AcquireMemPacket acq_ranged =
            EncodePm4AcquireMem(AmdIpGfxGen::Gfx12, 0x0000000100020000ULL, 0x1001ULL, true, true, false, false, 0x20u);
        EXPECT_EQ(acq_ranged.dword_count, 8u);
        EXPECT_EQ(acq_ranged.dw[0], 0xC0065800u);
        EXPECT_EQ(acq_ranged.dw[1], 0u);
        EXPECT_EQ(acq_ranged.dw[2], 0x11u); // ceil(0x1001 / 256) = 0x11
        EXPECT_EQ(acq_ranged.dw[3], 0u);
        EXPECT_EQ(acq_ranged.dw[4], 0x01000200u); // 0x1_0002_0000 >> 8 = 0x1000200
        EXPECT_EQ(acq_ranged.dw[5], 0u);
        EXPECT_EQ(acq_ranged.dw[6], 0x20u);
        EXPECT_EQ(acq_ranged.dw[7], kPm4GcrGlvInv | kPm4GcrGl1Inv | kPm4GcrGl2Inv);

        const Pm4AcquireMemPacket acq_gfx9 =
            EncodePm4AcquireMem(AmdIpGfxGen::Gfx9, 0u, 0u, true, false, true, false, 0x10u);
        EXPECT_EQ(acq_gfx9.dword_count, 7u);
        EXPECT_EQ(acq_gfx9.dw[0], 0xC0055800u);
        EXPECT_EQ(acq_gfx9.dw[1], kPm4CoherGfx9TcWb | kPm4CoherGfx9Tcl1Action);
        EXPECT_EQ(acq_gfx9.dw[6], 0x10u);
    }

    // 3e. WAIT_REG_MEM (register space + PFP engine) & COPY_DATA.
    {
        const Pm4WaitRegMemPacket w_reg =
            EncodePm4WaitRegMem(kPm4WaitFuncEqual, /*mem_space=*/false, /*pfp_engine=*/true, 0x8010u, 0x0u, 0xFFu, 8u);
        EXPECT_EQ(w_reg.dw[0], 0xC0053C00u);
        EXPECT_EQ(w_reg.dw[1], 0x00000103u); // PFP (1<<8) | EQUAL (3)
        EXPECT_EQ(w_reg.dw[2], 0x00008010u);
        EXPECT_EQ(w_reg.dw[3], 0u);
        EXPECT_EQ(w_reg.dw[4], 0u);
        EXPECT_EQ(w_reg.dw[5], 0xFFu);
        EXPECT_EQ(w_reg.dw[6], 8u);

        const Pm4CopyDataPacket cp = EncodePm4CopyData(kPm4CopyDataSrcImm, kPm4CopyDataDstMemSync, false, true, true,
                                                       0x55AAu, 0x200000004000ULL);
        EXPECT_EQ(cp.dw[0], 0xC0044000u);
        EXPECT_EQ(cp.dw[1], 0x40100104u); // PFP(1<<30) | WR_CONFIRM(1<<20) | DST(1<<8) | SRC(4)
        EXPECT_EQ(cp.dw[2], 0x55AAu);
        EXPECT_EQ(cp.dw[4], 0x00004000u);
        EXPECT_EQ(cp.dw[5], 0x00002000u);
    }

    // 3f. SET_UCONFIG_REG & SET_SH_REG (single & multi-register + bounds checks).
    {
        const u32 vals[3] = {0x11u, 0x22u, 0x33u};
        u32 out[8] = {};
        const auto ru = EncodePm4SetUconfigReg(0xC100u, vals, 3u, out, 8u);
        EXPECT_TRUE(ru.has_value());
        EXPECT_EQ(ru.value(), 5u);
        EXPECT_EQ(out[0], EncodePacket3(kPacket3SetUconfigReg, 3u));
        EXPECT_EQ(out[1], 0x0100u);
        EXPECT_EQ(out[2], 0x11u);
        EXPECT_EQ(out[3], 0x22u);
        EXPECT_EQ(out[4], 0x33u);

        EXPECT_EQ(EncodePm4SetUconfigReg(0xBFFFu, vals, 1u, out, 8u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4SetUconfigReg(0x10000u, vals, 1u, out, 8u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4SetUconfigReg(0xFFFFu, vals, 2u, out, 8u).error(), ErrorCode::Overflow);
        EXPECT_EQ(EncodePm4SetUconfigReg(0xC100u, vals, 3u, out, 4u).error(), ErrorCode::BufferTooSmall);

        const auto rs = EncodePm4SetShReg(0x2C40u, vals, 2u, out, 8u);
        EXPECT_TRUE(rs.has_value());
        EXPECT_EQ(rs.value(), 4u);
        EXPECT_EQ(out[0], EncodePacket3(kPacket3SetShReg, 2u));
        EXPECT_EQ(out[1], 0x0040u);
        EXPECT_EQ(out[2], 0x11u);
        EXPECT_EQ(out[3], 0x22u);

        EXPECT_EQ(EncodePm4SetShReg(0x2BFFu, vals, 1u, out, 8u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4SetShReg(0x3000u, vals, 1u, out, 8u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodePm4SetShReg(0x2FFFu, vals, 2u, out, 8u).error(), ErrorCode::Overflow);
    }

    // 3g. Wrap-safe `AmdPm4RingBuffer`: init checks, wrap NOP padding, atomic ring-full rejection.
    {
        u32 storage[16] = {};
        AmdPm4RingBuffer ring{};

        // Uninitialized emits fail with NotReady.
        EXPECT_EQ(ring.EmitNop().error(), ErrorCode::NotReady);

        // Invalid Init parameters rejected.
        EXPECT_EQ(ring.Init(nullptr, 16u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(ring.Init(storage, 8u).error(), ErrorCode::InvalidArgument);  // < min
        EXPECT_EQ(ring.Init(storage, 24u).error(), ErrorCode::InvalidArgument); // non-pow2

        EXPECT_TRUE(ring.Init(storage, 16u).has_value());
        EXPECT_EQ(ring.RingMask(), 15u);
        EXPECT_EQ(ring.UsedDwords(), 0u);
        EXPECT_EQ(ring.FreeDwords(), 15u);

        // Packet >= ring size rejected with BufferTooSmall.
        u32 big[16] = {};
        EXPECT_EQ(ring.EmitRaw(big, 16u).error(), ErrorCode::BufferTooSmall);

        // Invalid register apertures rejected by typed ring emitters.
        EXPECT_EQ(ring.EmitSetUconfigReg(0x1000u, 1u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(ring.EmitSetShReg(0x1000u, 1u).error(), ErrorCode::InvalidArgument);

        // Emit 8dw ACQUIRE_MEM (GFX12) + 4dw IB + 3dw SET_SH_REG = 15 dwords -> exactly full!
        EXPECT_TRUE(ring.EmitAcquireMem(AmdIpGfxGen::Gfx12, 0u, 0u, true, true, true).has_value());
        EXPECT_TRUE(ring.EmitIndirectBuffer(0x20000ULL, 0x20u, 1u, false).has_value());
        EXPECT_TRUE(ring.EmitSetShReg(0x2C04u, 0xCAFEu).has_value());
        EXPECT_EQ(ring.Wptr(), 15u);
        EXPECT_EQ(ring.UsedDwords(), 15u);
        EXPECT_EQ(ring.FreeDwords(), 0u);

        // Snapshot storage; any emit while full MUST fail with Busy and ZERO mutations!
        u32 snap[16] = {};
        std::memcpy(snap, storage, sizeof(storage));
        EXPECT_EQ(ring.EmitNop().error(), ErrorCode::Busy);
        EXPECT_EQ(ring.EmitWriteData(0x8000ULL, 1u).error(), ErrorCode::Busy);
        EXPECT_EQ(ring.Wptr(), 15u);
        EXPECT_EQ(ring.WrapPadDwords(), 0u);
        EXPECT_EQ(std::memcmp(snap, storage, sizeof(storage)), 0);

        // Advance rptr to 4 (free = 4); emitting a 5dw WRITE_DATA needs 1 tail NOP + 5 = 6 > 4 -> Busy!
        ring.SetRptr(4u);
        EXPECT_EQ(ring.FreeDwords(), 4u);
        EXPECT_EQ(ring.EmitWriteData(0x8000ULL, 0x7777u).error(), ErrorCode::Busy);
        EXPECT_EQ(ring.Wptr(), 15u);
        EXPECT_EQ(std::memcmp(snap, storage, sizeof(storage)), 0);

        // Advance rptr to 6 (free = 6); now 1 tail NOP + 5dw WRITE_DATA = 6 <= 6 -> wraps cleanly!
        ring.SetRptr(6u);
        const auto wrap_res = ring.EmitWriteData(0x8000ULL, 0x7777u);
        EXPECT_TRUE(wrap_res.has_value());
        EXPECT_EQ(wrap_res.value(), 6u);
        EXPECT_EQ(ring.Wptr(), 5u);
        EXPECT_EQ(ring.WrapPadDwords(), 1u);
        EXPECT_EQ(ring.FreeDwords(), 0u);
        EXPECT_EQ(storage[15], kPm4NopSingleDword);
        EXPECT_EQ(storage[0], EncodePacket3(kPacket3WriteData, 3u));
        EXPECT_EQ(storage[4], 0x7777u);

        // Second wrap cycle after consumer catches up to 5 (ring empty).
        ring.SetRptr(5u);
        EXPECT_EQ(ring.UsedDwords(), 0u);
        EXPECT_EQ(ring.FreeDwords(), 15u);
        EXPECT_TRUE(ring.EmitWaitRegMem(kPm4WaitFuncEqual, true, false, 0x9000ULL, 1u, 0xFFFFFFFFu).has_value());
        EXPECT_EQ(ring.Wptr(), 12u);
        // Now 4 tail slots left (12..15); emit 7dw RELEASE_MEM -> needs 4 NOPs + 7 = 11 <= 8? No, free is 8 -> Busy!
        EXPECT_EQ(ring.EmitReleaseMem(AmdIpGfxGen::Gfx12, 0xA000ULL, 99ULL, true, true).error(), ErrorCode::Busy);
        // Consume first 7 dwords (rptr -> 12): free=15 -> 4 NOPs + 7 = 11 <= 15 -> succeeds!
        ring.SetRptr(12u);
        const auto wrap2 = ring.EmitReleaseMem(AmdIpGfxGen::Gfx12, 0xA000ULL, 99ULL, true, true);
        EXPECT_TRUE(wrap2.has_value());
        EXPECT_EQ(wrap2.value(), 11u);
        EXPECT_EQ(ring.Wptr(), 7u);
        EXPECT_EQ(ring.WrapPadDwords(), 5u);
        for (u32 slot = 12u; slot < 16u; ++slot)
            EXPECT_EQ(storage[slot], kPm4NopSingleDword);
        EXPECT_EQ(storage[0], EncodePacket3(kPacket3ReleaseMem, 5u));
        EXPECT_EQ(storage[5], 99u);
    }
}

// =========================================================================
// 4. SDMA v5/v6 Encoders, Wrap-Safe `AmdSdmaRingBuffer`, & SelfTest
// =========================================================================

void TestSdmaEncodersAndRingBuffer()
{
    // 4a. SDMA NOP (1dw & multi-dw + error cases).
    {
        EXPECT_EQ(EncodeSdmaNop(0u), 0x00000000u);
        EXPECT_EQ(EncodeSdmaNop(5u), 0x00050000u);
        u32 buf[6] = {1u, 1u, 1u, 1u, 1u, 1u};
        const auto r = EncodeSdmaNop(buf, 6u, 4u);
        EXPECT_TRUE(r.has_value());
        EXPECT_EQ(r.value(), 4u);
        EXPECT_EQ(buf[0], 0x00030000u);
        EXPECT_EQ(buf[1], 0u);
        EXPECT_EQ(buf[2], 0u);
        EXPECT_EQ(buf[3], 0u);

        EXPECT_EQ(EncodeSdmaNop(nullptr, 4u, 1u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodeSdmaNop(buf, 4u, 0u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodeSdmaNop(buf, 4u, kSdmaNopMaxTotalDwords + 1u).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodeSdmaNop(buf, 2u, 3u).error(), ErrorCode::BufferTooSmall);
    }

    // 4b. SDMA COPY_LINEAR: 22-bit V5 vs 30-bit V6 exact boundary tests.
    {
        // Zero bytes rejected.
        EXPECT_EQ(EncodeSdmaCopyLinear(AmdSdmaVersion::V5, 0x1000ULL, 0x2000ULL, 0u).error(),
                  ErrorCode::InvalidArgument);
        EXPECT_EQ(EncodeSdmaCopyLinear(AmdSdmaVersion::V6, 0x1000ULL, 0x2000ULL, 0u).error(),
                  ErrorCode::InvalidArgument);

        // V5 exact max (4 MiB = 1 << 22) succeeds with count = 0x3FFFFF.
        const auto v5_max =
            EncodeSdmaCopyLinear(AmdSdmaVersion::V5, 0x0000000100100000ULL, 0x0000000200200000ULL, kSdmaV5CopyMaxBytes);
        EXPECT_TRUE(v5_max.has_value());
        EXPECT_EQ(v5_max.value().dw[0], 0x00000001u);
        EXPECT_EQ(v5_max.value().dw[1], 0x003FFFFFu);
        EXPECT_EQ(v5_max.value().dw[2], 0u);
        EXPECT_EQ(v5_max.value().dw[3], 0x00100000u);
        EXPECT_EQ(v5_max.value().dw[4], 0x00000001u);
        EXPECT_EQ(v5_max.value().dw[5], 0x00200000u);
        EXPECT_EQ(v5_max.value().dw[6], 0x00000002u);

        // V5 max + 1 fails with Overflow!
        EXPECT_EQ(EncodeSdmaCopyLinear(AmdSdmaVersion::V5, 0x1000ULL, 0x2000ULL, kSdmaV5CopyMaxBytes + 1u).error(),
                  ErrorCode::Overflow);

        // V6 accepts > 4 MiB up to 1 GiB (1 << 30), count = 0x3FFFFFFF.
        const auto v6_big = EncodeSdmaCopyLinear(AmdSdmaVersion::V6, 0x1000ULL, 0x2000ULL, kSdmaV5CopyMaxBytes + 1u);
        EXPECT_TRUE(v6_big.has_value());
        EXPECT_EQ(v6_big.value().dw[1], kSdmaV5CopyMaxBytes);

        const auto v6_max = EncodeSdmaCopyLinear(AmdSdmaVersion::V6, 0x1000ULL, 0x2000ULL, kSdmaV6CopyMaxBytes);
        EXPECT_TRUE(v6_max.has_value());
        EXPECT_EQ(v6_max.value().dw[1], 0x3FFFFFFFu);

        // V6 max + 1 fails with Overflow!
        EXPECT_EQ(EncodeSdmaCopyLinear(AmdSdmaVersion::V6, 0x1000ULL, 0x2000ULL, kSdmaV6CopyMaxBytes + 1u).error(),
                  ErrorCode::Overflow);
    }

    // 4c. SDMA CONST_FILL, FENCE, TRAP, POLL_REGMEM.
    {
        const auto cf =
            EncodeSdmaConstFill(AmdSdmaVersion::V6, 0x0000000500004000ULL, 0xA5A55A5Au, 65536u, kSdmaFillSize4Bytes);
        EXPECT_TRUE(cf.has_value());
        EXPECT_EQ(cf.value().dw[0], 0x8000000Bu); // fillsize=2 << 30 | op=0x0B
        EXPECT_EQ(cf.value().dw[1], 0x00004000u);
        EXPECT_EQ(cf.value().dw[2], 0x00000005u);
        EXPECT_EQ(cf.value().dw[3], 0xA5A55A5Au);
        EXPECT_EQ(cf.value().dw[4], 65535u);

        EXPECT_EQ(EncodeSdmaConstFill(AmdSdmaVersion::V5, 0x1000ULL, 0u, kSdmaV5CopyMaxBytes + 1u).error(),
                  ErrorCode::Overflow);
        EXPECT_EQ(EncodeSdmaConstFill(AmdSdmaVersion::V6, 0x1000ULL, 0u, 64u, 3u).error(), ErrorCode::InvalidArgument);

        const SdmaFencePacket fn = EncodeSdmaFence(0x0000000700010000ULL, 42u, 2u);
        EXPECT_EQ(fn.dw[0], 0x00020005u);
        EXPECT_EQ(fn.dw[1], 0x00010000u);
        EXPECT_EQ(fn.dw[2], 0x00000007u);
        EXPECT_EQ(fn.dw[3], 42u);

        const SdmaTrapPacket tr = EncodeSdmaTrap(0xFFFFFFFFu);
        EXPECT_EQ(tr.dw[0], 0x00000006u);
        EXPECT_EQ(tr.dw[1], 0x0FFFFFFFu); // masked to 28 bits

        const SdmaPollRegMemPacket pl =
            EncodeSdmaPollRegMem(false, kPm4WaitFuncEqual, false, 0x1234u, 0x80u, 0xF0u, 0x000Au, 0x0100u);
        EXPECT_EQ(pl.dw[0], 0x30000008u); // reg poll (bit31=0), func=3 (<<28), op=8
        EXPECT_EQ(pl.dw[1], 0x00001234u);
        EXPECT_EQ(pl.dw[2], 0u);
        EXPECT_EQ(pl.dw[3], 0x80u);
        EXPECT_EQ(pl.dw[4], 0xF0u);
        EXPECT_EQ(pl.dw[5], 0x0100000Au);
    }

    // 4d. Wrap-safe `AmdSdmaRingBuffer` (V5 & V6): wrap NOPs + ring-full atomic rejection.
    {
        u32 storage[16] = {};
        std::memset(storage, 0xEE, sizeof(storage));

        AmdSdmaRingBuffer ring{};
        EXPECT_EQ(ring.EmitNop().error(), ErrorCode::NotReady);
        EXPECT_EQ(ring.Init(nullptr, 16u, AmdSdmaVersion::V5).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(ring.Init(storage, 12u, AmdSdmaVersion::V5).error(), ErrorCode::InvalidArgument);

        EXPECT_TRUE(ring.Init(storage, 16u, AmdSdmaVersion::V5).has_value());
        EXPECT_EQ(ring.Version(), AmdSdmaVersion::V5);
        EXPECT_EQ(ring.WptrBytes(), 0u);

        // V5 ring rejects >4 MiB copy before touching ring!
        EXPECT_EQ(ring.EmitCopyLinear(0x1000ULL, 0x2000ULL, kSdmaV5CopyMaxBytes + 1u).error(), ErrorCode::Overflow);
        EXPECT_EQ(ring.WptrDwords(), 0u);

        // Emit 7dw COPY_LINEAR + 6dw POLL_REGMEM + 2dw TRAP = 15 dwords -> full!
        EXPECT_TRUE(ring.EmitCopyLinear(0x1000ULL, 0x2000ULL, 4096u).has_value());
        EXPECT_TRUE(ring.EmitPollRegMem(true, kPm4WaitFuncGreaterEqual, true, 0x3000ULL, 1u, 0xFFFFFFFFu).has_value());
        EXPECT_TRUE(ring.EmitTrap(7u).has_value());
        EXPECT_EQ(ring.WptrDwords(), 15u);
        EXPECT_EQ(ring.WptrBytes(), 60u);
        EXPECT_EQ(ring.FreeDwords(), 0u);

        u32 snap[16] = {};
        std::memcpy(snap, storage, sizeof(storage));
        EXPECT_EQ(ring.EmitFence(0x4000ULL, 1u).error(), ErrorCode::Busy);
        EXPECT_EQ(std::memcmp(snap, storage, sizeof(storage)), 0);

        // Advance rptr to 5 -> 1 tail NOP + 4dw FENCE = 5 <= 5 -> wraps cleanly!
        ring.SetRptrDwords(5u);
        EXPECT_EQ(ring.RptrBytes(), 20u);
        const auto wres = ring.EmitFence(0x4000ULL, 0x1234u, 3u);
        EXPECT_TRUE(wres.has_value());
        EXPECT_EQ(wres.value(), 5u);
        EXPECT_EQ(ring.WptrDwords(), 4u);
        EXPECT_EQ(ring.WrapPadDwords(), 1u);
        EXPECT_EQ(storage[15], kSdmaNopSingleDword);
        EXPECT_EQ(storage[0], 0x00030005u);
        EXPECT_EQ(storage[3], 0x1234u);
    }

    // 4e. Boot self-test `AmdGpuCmdsSelfTest()` emits PASS line cleanly.
    {
        g_crypto_serial.clear();
        AmdGpuCmdsSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/cmds] selftest PASS") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    }
}

// =========================================================================
// 5. P0 Fail-Closed Safety Invariant (GFX11 / GFX12 / PreGfx9 / Unknown / SafeMode)
// =========================================================================

void TestP0FailClosedSafetyInvariant()
{
    const u16 blocked_ids[] = {
        0x7590u, // GFX12 Navi 44 RX 9060 XT (Node1)
        0x7550u, // GFX12 Navi 48 RX 9070 XT
        0x744Cu, // GFX11 Navi 31 RX 7900 XTX
        0x15BFu, // GFX11 Phoenix
        0x150Eu, // GFX11.5 Strix
        0x67DFu, // PreGfx9 Polaris
        0xFFFFu, // Unknown
    };

    for (u16 did : blocked_ids)
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        GpuInfo g = MakeAmdGpuInfo(did);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();

        const auto res = amd::Bringup(g, &ops);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), ErrorCode::Unsupported);
        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_EQ(bank.read_count, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        EXPECT_FALSE(amd::IsBroughtUp());
    }

    // SafeMode blocks even legacy-CP-eligible GFX10.3 with zero MMIO writes and zero DMA allocs.
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(true);

        GpuInfo g = MakeAmdGpuInfo(0x73BFu);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();

        const auto res = amd::Bringup(g, &ops);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), ErrorCode::Unsupported);
        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_EQ(bank.read_count, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        EXPECT_FALSE(amd::IsBroughtUp());

        gpu::SetSafeMode(false);
    }

    amd::ResetStateForTest();
    g_mock.Reset();
}

} // namespace

int main()
{
    TestDynamicIpDiscoveryResolution();
    TestReadOnlyProbeHwProbeLogging();
    TestPm4EncodersAndRingBuffer();
    TestSdmaEncodersAndRingBuffer();
    TestP0FailClosedSafetyInvariant();
    return ::duetos_host_test::finish_main("test_amd_ip_pm4_sdma_wave24");
}
