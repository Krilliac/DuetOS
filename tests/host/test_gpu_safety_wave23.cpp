// tests/host/test_gpu_safety_wave23.cpp
//
// Wave 23 Track 1 host regression test suite (ASan+UBSan + MSVC /W4 /WX) covering:
//   - kernel/drivers/gpu/gpu.{h,cpp}
//   - kernel/drivers/gpu/amd_gpu.{h,cpp}
//   - kernel/drivers/gpu/amd_ip_discovery.h
//
// Test sections:
//   1. P0 AMD Safety Gate: fail-closed `AmdAsicGen` / `AmdClassifyAsic` and
//      ZERO `mmCP_RB0_*` MMIO writes (plus zero reads, zero DMA allocs) on
//      GFX11 (RDNA 3), GFX12 (RDNA 4 / Node1 RX 9060 XT 0x7590 & RX 9070 XT
//      0x7550), PreGfx9 (Polaris), Unknown, and SafeMode (`amd::SetSafeMode` /
//      `gpu::SetSafeMode`), plus positive control on GFX9 / GFX10 / GFX10.3.
//   2. Global SafeMode (`nomodeset`/`hw-safe=1`) & >4 GiB BAR0 mapping guards:
//      drives real `GpuInit()` on a mock PCI bus including a 16 GiB ReBAR AMD
//      RX 9060 XT, RTX 5070 Ti, Intel Arc B580, and virtio-gpu. Verifies zero
//      vendor Bringup/VirtioGpuBringUp/VbeSelfTest calls under SafeMode, zero
//      eager MapMmio on >4 GiB BAR0, and clean PASS from `AmdCpRingSelfTest()`.
//   3. Freestanding AMD IP Discovery Binary Parser & Read-Only VRAM-Tail Probe:
//      valid multi-die 32-bit (`0x52495044`) & 64-bit (`0x28211407`/`IPDS`)
//      tables extracting GC/SDMA/DCN/PSP versions + base_address[] apertures,
//      every corrupt/truncated/checksum-fail/bounds/overrun rejection, and
//      safe bounded 4 KiB tail probing on giant 16 GiB BAR0 + unmapped BAR0.
//   4. Comprehensive 2016-2026 AMD / NVIDIA / Intel GPU PCI Classification &
//      NVIDIA `PMC_BOOT_0`/`PMC_BOOT_42` `NvidiaArchName` decoding (including
//      the fixed `2180..21DF` Turing GTX 1600 vs `2200..25AF` Ampere boundary).

#include "host_test_helper.h"

#include "arch/x86_64/hypervisor.h"
#include "crypto_host_shims.h"
#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/dpms.h"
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
struct HostGpuMockState
{
    bool is_emulator = false;
    std::vector<MockPciDeviceEntry> pci_devices;
    std::vector<MapRecord> map_calls;
    std::vector<MapRecord> unmap_calls;

    // Synthetic backing windows returned by `MapMmio`.
    duetos::u64 bar5_phys = 0u;
    alignas(16) duetos::u8 bar5_mem[duetos::drivers::gpu::amd::kAmdMmioCap] = {};

    duetos::u64 bar5_phys_secondary = 0u;
    alignas(16) duetos::u8 bar5_mem_secondary[duetos::drivers::gpu::amd::kAmdMmioCap] = {};

    duetos::u64 vram_tail_phys = 0u;
    bool vram_tail_present = false;
    alignas(16) duetos::u8 vram_tail_mem[duetos::drivers::gpu::amd::kAmdIpDiscoveryMaxBytes] = {};

    duetos::u64 nvidia_bar0_phys = 0u;
    alignas(16) duetos::u8 nvidia_bar0_mem[0x10000] = {};

    duetos::u32 dma_alloc_calls = 0u;
    duetos::u32 dma_free_calls = 0u;
    duetos::u64 next_dma_phys = 0x10000000ULL;
    alignas(4096) duetos::u8 dma_backing[8][4096] = {};
    duetos::u32 dma_slot = 0u;

    duetos::u32 intel_probe_calls = 0u;
    duetos::u32 intel_bringup_calls = 0u;
    duetos::u32 nvidia_probe_calls = 0u;
    duetos::u32 nvidia_bringup_calls = 0u;
    duetos::u32 vbe_selftest_calls = 0u;
    duetos::u32 virtio_probe_calls = 0u;
    duetos::u32 virtio_bringup_calls = 0u;
    duetos::u32 virtio_shutdown_calls = 0u;
    bool virtio_shutdown_ok = true;
    duetos::u32 amd_ucode_load_calls = 0u;

    duetos::u32 mock_nvidia_boot0 = 0x1B3000A1u;
    const char* mock_nvidia_arch = nullptr;
    bool force_map_mmio_fail = false;

    void Reset()
    {
        is_emulator = false;
        pci_devices.clear();
        map_calls.clear();
        unmap_calls.clear();
        bar5_phys = 0u;
        std::memset(bar5_mem, 0, sizeof(bar5_mem));
        bar5_phys_secondary = 0u;
        std::memset(bar5_mem_secondary, 0, sizeof(bar5_mem_secondary));
        vram_tail_phys = 0u;
        vram_tail_present = false;
        std::memset(vram_tail_mem, 0xFF, sizeof(vram_tail_mem));
        nvidia_bar0_phys = 0u;
        std::memset(nvidia_bar0_mem, 0, sizeof(nvidia_bar0_mem));
        dma_alloc_calls = 0u;
        dma_free_calls = 0u;
        next_dma_phys = 0x10000000ULL;
        dma_slot = 0u;
        intel_probe_calls = 0u;
        intel_bringup_calls = 0u;
        nvidia_probe_calls = 0u;
        nvidia_bringup_calls = 0u;
        vbe_selftest_calls = 0u;
        virtio_probe_calls = 0u;
        virtio_bringup_calls = 0u;
        virtio_shutdown_calls = 0u;
        virtio_shutdown_ok = true;
        amd_ucode_load_calls = 0u;
        mock_nvidia_boot0 = 0x1B3000A1u;
        mock_nvidia_arch = nullptr;
        force_map_mmio_fail = false;
    }
};
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#endif

HostGpuMockState g_mock{};

// w3s-cc (C-S17): virtio-gpu display model for the restart tests. A fake
// scanout and CPU framebuffer, plus the compose shadow framebuffer.cpp
// sizes at its first compose (width * 4 pitch, height rows) and drops only
// in DisplaySetMode: a rebind past its size is the overflow under test.
struct VirtioDisplayMock
{
    bool bringup_ok = false;
    duetos::drivers::gpu::VirtioDisplayInfo display{};
    duetos::drivers::gpu::VirtioScanoutInfo scanout{};
    duetos::drivers::gpu::VirtioGpuRestoreResult restore =
        duetos::drivers::gpu::VirtioGpuRestoreResult::kNothingPreserved;
    std::vector<std::vector<duetos::u32>> backings;
    duetos::u32 setup_calls = 0u;
    duetos::u32 setup_w = 0u;
    duetos::u32 setup_h = 0u;
    duetos::u32 restore_calls = 0u;
    duetos::u32 rebind_calls = 0u;
    duetos::u32 flush_calls = 0u;
    duetos::u32 hook_sets = 0u;
    bool fb_available = false;
    duetos::drivers::video::FramebufferInfo fb{};
    duetos::u32 shadow_w = 0u; // 0: no shadow allocated
    duetos::u32 shadow_h = 0u;
    bool shadow_overrun = false;

    void Reset() { *this = VirtioDisplayMock{}; }
    void ResetCounters()
    {
        setup_calls = 0u;
        setup_w = 0u;
        setup_h = 0u;
        restore_calls = 0u;
        rebind_calls = 0u;
        flush_calls = 0u;
        hook_sets = 0u;
    }
};

VirtioDisplayMock g_vd{};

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
    return g_mock.is_emulator;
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
    if (g_mock.force_map_mmio_fail)
        return nullptr;
    if (g_mock.bar5_phys != 0u && phys == g_mock.bar5_phys && bytes <= sizeof(g_mock.bar5_mem))
        return g_mock.bar5_mem;
    if (g_mock.bar5_phys_secondary != 0u && phys == g_mock.bar5_phys_secondary &&
        bytes <= sizeof(g_mock.bar5_mem_secondary))
    {
        return g_mock.bar5_mem_secondary;
    }
    if (g_mock.vram_tail_present && phys == g_mock.vram_tail_phys && bytes <= sizeof(g_mock.vram_tail_mem))
        return g_mock.vram_tail_mem;
    if (g_mock.nvidia_bar0_phys != 0u && phys == g_mock.nvidia_bar0_phys)
        return g_mock.nvidia_bar0_mem;
    if (phys == 0xF4000000ULL)
        return g_mock.nvidia_bar0_mem;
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
    const u32 slot = g_mock.dma_slot % 8u;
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
void VbeSelfTest()
{
    ++g_mock.vbe_selftest_calls;
}

VirtioGpuLayout VirtioGpuProbe(u8, u8, u8)
{
    ++g_mock.virtio_probe_calls;
    VirtioGpuLayout layout{};
    layout.present = true;
    return layout;
}

bool VirtioGpuBringUp()
{
    ++g_mock.virtio_bringup_calls;
    return g_vd.bringup_ok;
}

const VirtioDisplayInfo& VirtioGpuGetDisplayInfo()
{
    return g_vd.display;
}

bool VirtioGpuSetupScanout(u32 width, u32 height, bool)
{
    ++g_vd.setup_calls;
    g_vd.setup_w = width;
    g_vd.setup_h = height;
    if (!g_vd.bringup_ok)
        return false;
    g_vd.backings.emplace_back(static_cast<usize>(width) * height, 0u);
    g_vd.scanout = VirtioScanoutInfo{};
    g_vd.scanout.ready = true;
    g_vd.scanout.width = width;
    g_vd.scanout.height = height;
    g_vd.scanout.pitch = width * 4u;
    g_vd.scanout.backing_va = g_vd.backings.back().data();
    g_vd.scanout.backing_phys = 0x50000000ull + g_vd.backings.size() * 0x01000000ull;
    g_vd.scanout.backing_bytes = static_cast<u64>(width) * height * 4u;
    return true;
}

VirtioGpuRestoreResult VirtioGpuRestoreScanout(bool)
{
    ++g_vd.restore_calls;
    if (g_vd.restore == VirtioGpuRestoreResult::kRestored)
    {
        // The driver re-creates the scanout on the run the framebuffer maps.
        g_vd.scanout = VirtioScanoutInfo{};
        g_vd.scanout.ready = true;
        g_vd.scanout.width = g_vd.fb.width;
        g_vd.scanout.height = g_vd.fb.height;
        g_vd.scanout.pitch = g_vd.fb.pitch;
        g_vd.scanout.backing_va = g_vd.fb.virt;
        g_vd.scanout.backing_phys = g_vd.fb.phys;
        g_vd.scanout.backing_bytes = static_cast<u64>(g_vd.fb.pitch) * g_vd.fb.height;
    }
    return g_vd.restore;
}

DpmsState DpmsGet()
{
    return DpmsState::On;
}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    return g_vd.scanout;
}

bool VirtioGpuFlushScanout(u32, u32, u32, u32)
{
    ++g_vd.flush_calls;
    return g_vd.scanout.ready;
}

bool VirtioGpuShutdown()
{
    ++g_mock.virtio_shutdown_calls;
    if (g_mock.virtio_shutdown_ok)
        g_vd.scanout = VirtioScanoutInfo{};
    return g_mock.virtio_shutdown_ok;
}

namespace intel
{
void Probe(GpuInfo& g)
{
    ++g_mock.intel_probe_calls;
    g.probe_reg = 0x12345678u;
    g.mmio_live = true;
}

::duetos::core::Result<void> Bringup(GpuInfo&)
{
    ++g_mock.intel_bringup_calls;
    return {};
}
} // namespace intel

namespace nvidia
{
void Probe(GpuInfo& g)
{
    ++g_mock.nvidia_probe_calls;
    g.probe_reg = g_mock.mock_nvidia_boot0;
    g.mmio_live = (g.probe_reg != 0xFFFFFFFFu);
    if (g_mock.mock_nvidia_arch != nullptr)
        g.arch = g_mock.mock_nvidia_arch;
}

::duetos::core::Result<void> Bringup(GpuInfo&)
{
    ++g_mock.nvidia_bringup_calls;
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
    if (std::strncmp(family, "gfx11", 5u) == 0)
        return AmdCpFirmwarePath::kPspRequired;
    return AmdCpFirmwarePath::kUnsupported;
}

const char* AmdCpFirmwarePathName(AmdCpFirmwarePath path)
{
    switch (path)
    {
    case AmdCpFirmwarePath::kDirectHostUpload:
        return "direct-host-upload";
    case AmdCpFirmwarePath::kPspRequired:
        return "psp-required";
    case AmdCpFirmwarePath::kUnsupported:
    default:
        return "unsupported";
    }
}

::duetos::core::Result<void> AmdCpLoadMicrocode(void*, u64)
{
    ++g_mock.amd_ucode_load_calls;
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}
} // namespace amd
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{
bool FramebufferRebindExternal(void* virt, u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    ++g_vd.rebind_calls;
    // framebuffer.cpp keeps the compose shadow across a rebind: primitives
    // then write rows < height at the shadow's width*4 pitch.
    if (g_vd.shadow_w != 0u && (width > g_vd.shadow_w || height > g_vd.shadow_h))
        g_vd.shadow_overrun = true;
    g_vd.fb.virt = virt;
    g_vd.fb.phys = phys;
    g_vd.fb.width = width;
    g_vd.fb.height = height;
    g_vd.fb.pitch = pitch;
    g_vd.fb.bpp = bpp;
    g_vd.fb_available = true;
    return true;
}

void FramebufferSetPresentHook(FramebufferPresentFn)
{
    ++g_vd.hook_sets;
}

FramebufferInfo FramebufferGet()
{
    return g_vd.fb;
}

bool FramebufferAvailable()
{
    return g_vd.fb_available;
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

struct RecordingMmioBank
{
    u32 cp_rb0_base = 0u;
    u32 cp_rb0_base_hi = 0u;
    u32 cp_rb0_cntl = 0u;
    u32 cp_rb0_rptr = 0u;
    bool inject_readback_mismatch = false;

    u32 read_count = 0u;
    u32 write_count = 0u;
    std::vector<MmioWriteEvent> writes;

    static u32 Read32(void* ctx, u64 offset)
    {
        auto* self = static_cast<RecordingMmioBank*>(ctx);
        ++self->read_count;
        if (self->inject_readback_mismatch && offset == kHwCpRb0Base)
            return self->cp_rb0_base ^ 0xFFFFu;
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

// Build a valid AMD IP Discovery binary blob with accurate 16-bit checksums.
std::vector<u8> BuildSyntheticIpDiscoveryBlob(u32 bin_sig, u32 tbl_sig, bool addr_64bit, u32 chip_id,
                                              const std::vector<SyntheticDieSpec>& dies)
{
    // Layout:
    //   [0..19]   binary_header (12B prefix + 8B table_list[0])
    //   [20..99]  ip_discovery_header (full 80B header)
    //   [100..]   die_headers + ip_v4 records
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

    // Fill ip_discovery_header.
    u8* hdr = blob.data() + kTblOffset;
    StoreLe32(hdr + 0u, tbl_sig);
    StoreLe16(hdr + 4u, 4u); // version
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

    // Fill binary_header.
    StoreLe32(blob.data() + 0u, bin_sig);
    StoreLe16(blob.data() + 4u, 1u); // version_major
    StoreLe16(blob.data() + 6u, 0u); // version_minor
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
// 1. P0 AMD Safety Gate: Zero-MMIO-Write Guarantee on GFX11/GFX12/Unknown/SafeMode
// =========================================================================

void TestAmdSafetyGateZeroMmioWrites()
{
    // 1a. Verify fail-closed AmdClassifyAsic + AmdAsicSupportsLegacyCpRb0 truth table.
    EXPECT_EQ(AmdClassifyAsic(0x7590u), AmdAsicGen::Gfx12); // RX 9060 XT (Navi 44, Node1!)
    EXPECT_EQ(AmdClassifyAsic(0x759Fu), AmdAsicGen::Gfx12);
    EXPECT_EQ(AmdClassifyAsic(0x7550u), AmdAsicGen::Gfx12); // RX 9070 XT (Navi 48)
    EXPECT_EQ(AmdClassifyAsic(0x755Fu), AmdAsicGen::Gfx12);
    EXPECT_EQ(AmdClassifyAsic(0x744Cu), AmdAsicGen::Gfx11);   // RX 7900 XTX (Navi 31)
    EXPECT_EQ(AmdClassifyAsic(0x7480u), AmdAsicGen::Gfx11);   // RX 7600 (Navi 33)
    EXPECT_EQ(AmdClassifyAsic(0x15BFu), AmdAsicGen::Gfx11);   // Phoenix
    EXPECT_EQ(AmdClassifyAsic(0x15C8u), AmdAsicGen::Gfx11);   // Hawk Point
    EXPECT_EQ(AmdClassifyAsic(0x1900u), AmdAsicGen::Gfx11);   // Hawk Point alt
    EXPECT_EQ(AmdClassifyAsic(0x150Eu), AmdAsicGen::Gfx11);   // Strix Point
    EXPECT_EQ(AmdClassifyAsic(0x67DFu), AmdAsicGen::PreGfx9); // Polaris RX 580
    EXPECT_EQ(AmdClassifyAsic(0x699Fu), AmdAsicGen::PreGfx9); // Polaris 12 RX 550
    EXPECT_EQ(AmdClassifyAsic(0x687Fu), AmdAsicGen::Gfx9);    // Vega 10
    EXPECT_EQ(AmdClassifyAsic(0x15DDu), AmdAsicGen::Gfx9);    // Raven
    EXPECT_EQ(AmdClassifyAsic(0x1636u), AmdAsicGen::Gfx9);    // Renoir
    EXPECT_EQ(AmdClassifyAsic(0x1638u), AmdAsicGen::Gfx9);    // Cezanne
    EXPECT_EQ(AmdClassifyAsic(0x15E7u), AmdAsicGen::Gfx9);    // Barcelo
    EXPECT_EQ(AmdClassifyAsic(0x731Fu), AmdAsicGen::Gfx10);   // Navi 10
    EXPECT_EQ(AmdClassifyAsic(0x73BFu), AmdAsicGen::Gfx10_3); // Navi 21
    EXPECT_EQ(AmdClassifyAsic(0x164Eu), AmdAsicGen::Gfx10_3); // Raphael
    EXPECT_EQ(AmdClassifyAsic(0x1681u), AmdAsicGen::Gfx10_3); // Rembrandt
    EXPECT_EQ(AmdClassifyAsic(0x0000u), AmdAsicGen::Unknown);
    EXPECT_EQ(AmdClassifyAsic(0xFFFFu), AmdAsicGen::Unknown);
    EXPECT_EQ(AmdClassifyAsic(0x7600u), AmdAsicGen::Unknown); // Future unverified ASIC

    EXPECT_FALSE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::PreGfx9));
    EXPECT_TRUE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::Gfx9));
    EXPECT_TRUE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::Gfx10));
    EXPECT_TRUE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::Gfx10_3));
    EXPECT_FALSE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::Gfx11));
    EXPECT_FALSE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::Gfx12));
    EXPECT_FALSE(AmdAsicSupportsLegacyCpRb0(AmdAsicGen::Unknown));

    // 1b. Every blocked device ID MUST return ErrorCode::Unsupported with ZERO MMIO writes,
    //     ZERO MMIO reads, and ZERO DMA allocations.
    const u16 blocked_ids[] = {
        0x7590u, // RX 9060 XT (Node1 GFX12 Navi 44)
        0x759Fu, // Navi 44 range upper edge
        0x7550u, // RX 9070 XT (GFX12 Navi 48)
        0x755Fu, // Navi 48 range upper edge
        0x744Cu, // RX 7900 XTX (GFX11 Navi 31)
        0x747Eu, // RX 7800 XT (GFX11 Navi 32)
        0x7480u, // RX 7600 (GFX11 Navi 33)
        0x15BFu, // Phoenix (GFX11)
        0x15C8u, // Hawk Point (GFX11)
        0x1900u, // Hawk Point (GFX11)
        0x150Eu, // Strix Point (GFX11.5)
        0x67DFu, // Polaris RX 580 (PreGfx9)
        0x699Fu, // Polaris 12 RX 550 (PreGfx9)
        0x0000u, // Unknown
        0x9999u, // Unknown
        0xFFFFu, // Unknown
    };

    for (u16 did : blocked_ids)
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);
        g_crypto_serial.clear();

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

        const std::string expected_log = std::string("[gpu/amd] ") + AmdGenTag(did) +
                                         " safety-gated (read-only GOP fallback; no legacy CP_RB0 MMIO)";
        EXPECT_TRUE(g_crypto_serial.find(expected_log) != std::string::npos);
    }

    // 1c. Even with g.family == nullptr, GFX12 still resolves its family tag and emits the gate line.
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);
        g_crypto_serial.clear();

        GpuInfo g = MakeAmdGpuInfo(0x7590u);
        g.family = nullptr;
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();
        const auto res = amd::Bringup(g, &ops);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), ErrorCode::Unsupported);
        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd] gfx12-navi4x safety-gated (read-only GOP fallback; "
                                         "no legacy CP_RB0 MMIO)") != std::string::npos);
    }

    // 1d. SafeMode (`amd::SetSafeMode(true)` AND `gpu::SetSafeMode(true)`) blocks even verified
    //     GFX9 / GFX10 / GFX10.3 with ZERO MMIO writes and ZERO DMA allocations.
    const u16 allowed_ids[] = {0x687Fu, 0x731Fu, 0x73BFu};
    for (u16 did : allowed_ids)
    {
        // Via amd::SetSafeMode(true).
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);
        amd::SetSafeMode(true);
        g_crypto_serial.clear();

        GpuInfo g = MakeAmdGpuInfo(did);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();
        const auto res1 = amd::Bringup(g, &ops);
        EXPECT_FALSE(res1.has_value());
        EXPECT_EQ(res1.error(), ErrorCode::Unsupported);
        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_EQ(bank.read_count, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        EXPECT_FALSE(amd::IsBroughtUp());

        // Via global gpu::SetSafeMode(true).
        amd::SetSafeMode(false);
        gpu::SetSafeMode(true);
        EXPECT_TRUE(amd::IsSafeMode());
        const auto res2 = amd::Bringup(g, &ops);
        EXPECT_FALSE(res2.has_value());
        EXPECT_EQ(res2.error(), ErrorCode::Unsupported);
        EXPECT_EQ(bank.write_count, 0u);
        EXPECT_EQ(bank.read_count, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        gpu::SetSafeMode(false);
        EXPECT_FALSE(amd::IsSafeMode());
    }

    // 1e. Positive control: verified GFX9 / GFX10 / GFX10.3 with SafeMode OFF DO program
    //     CP_RB0_CNTL(0) -> CP_RB0_BASE_HI -> CP_RB0_BASE -> CP_RB0_CNTL(cntl) and verify readback.
    for (u16 did : allowed_ids)
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        GpuInfo g = MakeAmdGpuInfo(did);
        RecordingMmioBank bank{};
        const MmioOps ops = bank.Ops();

        const auto res = amd::Bringup(g, &ops);
        EXPECT_TRUE(res.has_value());
        EXPECT_TRUE(amd::IsBroughtUp());
        EXPECT_EQ(g_mock.dma_alloc_calls, 1u);
        EXPECT_EQ(g_mock.dma_free_calls, 0u);
        EXPECT_EQ(bank.write_count, 4u);
        EXPECT_EQ(bank.writes[0].offset, kHwCpRb0Cntl);
        EXPECT_EQ(bank.writes[0].value, 0u);
        EXPECT_EQ(bank.writes[1].offset, kHwCpRb0BaseHi);
        EXPECT_EQ(bank.writes[2].offset, kHwCpRb0Base);
        EXPECT_EQ(bank.writes[3].offset, kHwCpRb0Cntl);
        EXPECT_EQ(bank.writes[3].value, kAmdCpRbCntlSizeFor4KiB | kAmdCpRbCntlBlkszFor16Dw);

        // Idempotent second call returns AlreadyExists with no extra MMIO writes.
        const auto res_dup = amd::Bringup(g, &ops);
        EXPECT_FALSE(res_dup.has_value());
        EXPECT_EQ(res_dup.error(), ErrorCode::AlreadyExists);
        EXPECT_EQ(bank.write_count, 4u);
    }

    // 1f. Readback mismatch rollback: writes CNTL=0, frees DMA buffer, returns Unsupported.
    {
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        GpuInfo g = MakeAmdGpuInfo(0x73BFu);
        RecordingMmioBank bank{};
        bank.inject_readback_mismatch = true;
        const MmioOps ops = bank.Ops();

        const auto res = amd::Bringup(g, &ops);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), ErrorCode::Unsupported);
        EXPECT_FALSE(amd::IsBroughtUp());
        EXPECT_EQ(g_mock.dma_alloc_calls, 1u);
        EXPECT_EQ(g_mock.dma_free_calls, 1u);
        EXPECT_EQ(bank.write_count, 5u);
        EXPECT_EQ(bank.writes[4].offset, kHwCpRb0Cntl);
        EXPECT_EQ(bank.writes[4].value, 0u);
    }

    g_mock.Reset();
    amd::ResetStateForTest();
    g_mock.Reset();
    gpu::SetSafeMode(false);
}

// =========================================================================
// 2. Global SafeMode (`nomodeset`/`hw-safe=1`) & >4 GiB BAR0 Mapping Guards
// =========================================================================

void TestSafeModeAndBar0Guards()
{
    // 2a. Pure `BoundedBar0MapSize` checks across 0 .. 24 GiB.
    constexpr u64 k1MiB = 1ULL << 20u;
    constexpr u64 k1GiB = 1ULL << 30u;
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 0u), 0u);
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 64ULL * 1024ULL), 64ULL * 1024ULL);
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 256ULL * k1MiB), kAmdBar0ProbeCap);
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 4ULL * k1GiB), 0u);
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 8ULL * k1GiB), 0u);
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 16ULL * k1GiB), 0u); // Node1 RX 9060 XT 16 GiB ReBAR
    EXPECT_EQ(BoundedBar0MapSize(kVendorAmd, 24ULL * k1GiB), 0u); // RX 7900 XTX 24 GiB ReBAR

    EXPECT_EQ(BoundedBar0MapSize(kVendorNvidia, 0u), 0u);
    EXPECT_EQ(BoundedBar0MapSize(kVendorNvidia, 16ULL * k1MiB), 16ULL * k1MiB);
    EXPECT_EQ(BoundedBar0MapSize(kVendorNvidia, 32ULL * k1MiB), kDefaultBar0MmioCap);
    EXPECT_EQ(BoundedBar0MapSize(kVendorNvidia, 16ULL * k1GiB), 0u);

    EXPECT_EQ(BoundedBar0MapSize(kVendorIntel, 2ULL * k1MiB), 2ULL * k1MiB);
    EXPECT_EQ(BoundedBar0MapSize(kVendorIntel, 16ULL * k1MiB), 16ULL * k1MiB);
    EXPECT_EQ(BoundedBar0MapSize(kVendorQemuBochs, 16ULL * k1MiB), 16ULL * k1MiB);

    // Build mock PCI bus: Node1 RX 9060 XT (16 GiB BAR0, 256 KiB BAR5), RTX 5070 Ti,
    // Intel Arc B580, and virtio-gpu.
    auto setup_mock_bus = [&]()
    {
        g_mock.Reset();
        g_mock.is_emulator = true;
        g_mock.bar5_phys = 0xFCA00000ULL;
        g_mock.nvidia_bar0_phys = 0xF8000000ULL;
        // Write PMC_BOOT_0 = 0 and PMC_BOOT_42 = arch 0x1B (Blackwell GB20x) to exercise fallback decode!
        g_mock.mock_nvidia_boot0 = 0x00000000u;
        StoreLe32(g_mock.nvidia_bar0_mem + nvidia::kNvidiaRegPmcBoot42, (0x1Bu << 24u) | 0x000003A1u);
        // Set BAR5 GRBM_STATUS = 0x40000000 (idle, live).
        StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);

        // Device 0: AMD RX 9060 XT (16 GiB BAR0 above 4 GiB, 256 KiB BAR5).
        MockPciDeviceEntry amd_dev{};
        amd_dev.dev.addr = pci::DeviceAddress{0u, 1u, 0u, 0u};
        amd_dev.dev.vendor_id = kVendorAmd;
        amd_dev.dev.device_id = 0x7590u;
        amd_dev.dev.class_code = kPciClassDisplay;
        amd_dev.dev.subclass = 0x00u;
        amd_dev.bars[0] = pci::Bar{0xFC00000000ULL, 16ULL * k1GiB, false, true, true, false};
        amd_dev.bars[5] = pci::Bar{g_mock.bar5_phys, 256ULL * 1024ULL, false, false, false, false};
        g_mock.pci_devices.push_back(amd_dev);

        // Device 1: NVIDIA RTX 5070 Ti (GB203, 0x2C05, 16 MiB BAR0).
        MockPciDeviceEntry nv_dev{};
        nv_dev.dev.addr = pci::DeviceAddress{0u, 2u, 0u, 0u};
        nv_dev.dev.vendor_id = kVendorNvidia;
        nv_dev.dev.device_id = 0x2C05u;
        nv_dev.dev.class_code = kPciClassDisplay;
        nv_dev.dev.subclass = 0x00u;
        nv_dev.bars[0] = pci::Bar{g_mock.nvidia_bar0_phys, 16ULL * k1MiB, false, false, false, false};
        g_mock.pci_devices.push_back(nv_dev);

        // Device 2: Intel Arc Battlemage B580 (0xE20B, 16 MiB BAR0).
        MockPciDeviceEntry intel_dev{};
        intel_dev.dev.addr = pci::DeviceAddress{0u, 3u, 0u, 0u};
        intel_dev.dev.vendor_id = kVendorIntel;
        intel_dev.dev.device_id = 0xE20Bu;
        intel_dev.dev.class_code = kPciClassDisplay;
        intel_dev.dev.subclass = 0x00u;
        intel_dev.bars[0] = pci::Bar{0xF4000000ULL, 16ULL * k1MiB, false, true, false, false};
        g_mock.pci_devices.push_back(intel_dev);

        // Device 3: virtio-gpu (1AF4:1050).
        MockPciDeviceEntry virtio_dev{};
        virtio_dev.dev.addr = pci::DeviceAddress{0u, 4u, 0u, 0u};
        virtio_dev.dev.vendor_id = kVendorRedHatVirt;
        virtio_dev.dev.device_id = 0x1050u;
        virtio_dev.dev.class_code = kPciClassDisplay;
        virtio_dev.dev.subclass = 0x00u;
        g_mock.pci_devices.push_back(virtio_dev);
    };

    // 2b. GpuInit() under SafeMode: all 4 GPUs discovered, ZERO Bringup / VirtioGpuBringUp / VBE,
    //     and ZERO MapMmio calls for the 16 GiB AMD BAR0.
    {
        (void)GpuShutdown();
        amd::ResetStateForTest();
        setup_mock_bus();
        gpu::SetSafeMode(true);
        g_crypto_serial.clear();

        GpuInit();
        EXPECT_EQ(GpuCount(), 4u);
        EXPECT_STREQ(Gpu(0u).family, "gfx12-navi4x");
        EXPECT_EQ(Gpu(0u).mmio_virt, nullptr); // 16 GiB BAR0 skipped!
        EXPECT_EQ(Gpu(0u).mmio_size, 16ULL * k1GiB);
        EXPECT_STREQ(Gpu(1u).family, "blackwell-rtx-5000");
        EXPECT_STREQ(Gpu(1u).arch, "GB20x-blackwell"); // decoded via PMC_BOOT_42 fallback!
        EXPECT_STREQ(Gpu(2u).family, "xe2-hpg-battlemage");
        EXPECT_STREQ(Gpu(3u).family, "virtio-gpu");

        EXPECT_EQ(g_mock.intel_bringup_calls, 0u);
        EXPECT_EQ(g_mock.nvidia_bringup_calls, 0u); // GSP staging is skipped under SafeMode too
        EXPECT_EQ(g_mock.virtio_bringup_calls, 0u);
        EXPECT_EQ(g_mock.vbe_selftest_calls, 0u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        EXPECT_FALSE(amd::IsBroughtUp());

        // Verify no MapMmio call ever targeted the 16 GiB AMD BAR0 base or AMD BAR5
        // (under SafeMode, amd::Probe must early-return with zero BAR5 map / MMIO reads!).
        for (const auto& m : g_mock.map_calls)
        {
            EXPECT_NE(m.phys, 0xFC00000000ULL);
            EXPECT_NE(m.phys, g_mock.bar5_phys);
            EXPECT_TRUE(m.bytes <= kDefaultBar0MmioCap);
        }

        // Verify AmdCpRingSelfTest() reports PASS under SafeMode (never FAIL).
        g_crypto_serial.clear();
        AmdCpRingSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/cp] selftest PASS") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    }

    // 2c. GpuInit() with SafeMode OFF on Node1 RX 9060 XT:
    //     Intel & virtio bringup run, 16 GiB AMD BAR0 is STILL not mapped, AMD GFX12
    //     Bringup fails closed with zero CP_RB0 writes, and AmdCpRingSelfTest() emits PASS!
    {
        (void)GpuShutdown();
        amd::ResetStateForTest();
        setup_mock_bus();
        gpu::SetSafeMode(false);
        g_crypto_serial.clear();

        GpuInit();
        EXPECT_EQ(GpuCount(), 4u);
        EXPECT_EQ(g_mock.intel_bringup_calls, 1u);
        EXPECT_EQ(g_mock.nvidia_bringup_calls, 1u); // U32: GSP staging scaffold is reached
        EXPECT_EQ(g_mock.virtio_bringup_calls, 1u);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u); // GFX12 safety-gated before DMA alloc!
        EXPECT_FALSE(amd::IsBroughtUp());
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd] gfx12-navi4x safety-gated (read-only GOP fallback; "
                                         "no legacy CP_RB0 MMIO)") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("(vram-bar0 deferred)") != std::string::npos);

        // Verify BAR5 CP_RB0 register area was untouched (remained all-zero).
        u32 cp_cntl = 1u;
        u32 cp_base = 1u;
        std::memcpy(&cp_cntl, g_mock.bar5_mem + kHwCpRb0Cntl, sizeof(cp_cntl));
        std::memcpy(&cp_base, g_mock.bar5_mem + kHwCpRb0Base, sizeof(cp_base));
        EXPECT_EQ(cp_cntl, 0u);
        EXPECT_EQ(cp_base, 0u);

        // Self-test on GFX12 emits PASS (safety-gated), NOT FAIL!
        g_crypto_serial.clear();
        AmdCpRingSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/cp] selftest PASS (gfx12-navi4x safety-gated") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    }

    (void)GpuShutdown();
    g_mock.Reset();
    amd::ResetStateForTest();
    g_mock.Reset();
    gpu::SetSafeMode(false);
}

// =========================================================================
// 3. Freestanding AMD IP Discovery Parser & VRAM-Tail Probe
// =========================================================================

void TestAmdIpDiscoveryParserAndProbe()
{
    // 3a. Valid multi-die 32-bit IP Discovery blob with primary signature 0x52495044
    //     containing GC 12.0.0, SDMA0 7.0.0, DCN/DMU 4.0.1, PSP/MP0 14.0.2.
    const std::vector<SyntheticDieSpec> valid_dies = {
        SyntheticDieSpec{
            0u,
            {
                SyntheticIpSpec{kAmdHwIdGc, 0u, 12u, 0u, 0u, 2u, 1u, {0x00001260u, 0x0000A000u}},
                SyntheticIpSpec{kAmdHwIdSdma0, 0u, 7u, 0u, 0u, 0u, 0u, {0x00004980u}},
                SyntheticIpSpec{kAmdHwIdDmu, 0u, 4u, 0u, 1u, 3u, 0u, {0x00000012u, 0x000000C0u, 0x000034C0u}},
            }},
        SyntheticDieSpec{1u,
                         {
                             SyntheticIpSpec{kAmdHwIdMp0, 0u, 14u, 0u, 2u, 1u, 0u, {0x00016000u}},
                             SyntheticIpSpec{kAmdHwIdSdma1, 1u, 7u, 0u, 0u, 0u, 0u, {0x00005180u}},
                         }},
    };

    const std::vector<u8> blob = BuildSyntheticIpDiscoveryBlob(
        kAmdIpDiscoveryBinarySignature, kAmdIpDiscoveryTableSignature, /*addr_64bit=*/false, 0x00007590u, valid_dies);

    AmdIpDiscoveryTable tbl{};
    const auto r_ok = ParseIpDiscovery(blob.data(), static_cast<u32>(blob.size()), &tbl);
    EXPECT_TRUE(r_ok.has_value());
    EXPECT_TRUE(tbl.valid);
    EXPECT_FALSE(tbl.base_addr_64_bit);
    EXPECT_EQ(tbl.chip_id, 0x00007590u);
    EXPECT_EQ(tbl.num_dies, 2u);
    EXPECT_EQ(tbl.ip_count, 5u);
    EXPECT_EQ(tbl.reject_reason, kAmdIpRejectNone);

    EXPECT_NE(tbl.gc_index, kAmdIpNotPresent);
    EXPECT_NE(tbl.sdma_index, kAmdIpNotPresent);
    EXPECT_NE(tbl.dcn_index, kAmdIpNotPresent);
    EXPECT_NE(tbl.psp_index, kAmdIpNotPresent);

    const AmdIpBlockEntry* gc = FindIpBlock(tbl, kAmdHwIdGc, 0u);
    EXPECT_TRUE(gc != nullptr);
    if (gc != nullptr)
    {
        EXPECT_EQ(gc->die_id, 0u);
        EXPECT_EQ(gc->major, 12u);
        EXPECT_EQ(gc->minor, 0u);
        EXPECT_EQ(gc->revision, 0u);
        EXPECT_EQ(gc->sub_revision, 2u);
        EXPECT_EQ(gc->variant, 1u);
        EXPECT_EQ(gc->num_base_address, 2u);
        EXPECT_EQ(gc->base_address[0], 0x00001260ULL);
        EXPECT_EQ(gc->base_address[1], 0x0000A000ULL);
        EXPECT_STREQ(AmdHwIdName(gc->hw_id), "GC");
    }

    const AmdIpBlockEntry* sdma = FindFirstIpBlock(tbl, kAmdHwIdSdma0);
    EXPECT_TRUE(sdma != nullptr);
    if (sdma != nullptr)
    {
        EXPECT_EQ(sdma->major, 7u);
        EXPECT_EQ(sdma->base_address[0], 0x00004980ULL);
    }

    const AmdIpBlockEntry* dcn = FindFirstIpBlock(tbl, kAmdHwIdDcn);
    EXPECT_TRUE(dcn != nullptr);
    if (dcn != nullptr)
    {
        EXPECT_EQ(dcn->major, 4u);
        EXPECT_EQ(dcn->minor, 0u);
        EXPECT_EQ(dcn->revision, 1u);
        EXPECT_EQ(dcn->num_base_address, 3u);
        EXPECT_EQ(dcn->base_address[2], 0x000034C0ULL);
    }

    const AmdIpBlockEntry* psp = FindFirstIpBlock(tbl, kAmdHwIdPsp);
    EXPECT_TRUE(psp != nullptr);
    if (psp != nullptr)
    {
        EXPECT_EQ(psp->die_id, 1u);
        EXPECT_EQ(psp->major, 14u);
        EXPECT_EQ(psp->minor, 0u);
        EXPECT_EQ(psp->revision, 2u);
        EXPECT_EQ(psp->base_address[0], 0x00016000ULL);
    }

    // 3b. Real-silicon binary signature (0x28211407) + 64-bit base addresses.
    {
        const std::vector<SyntheticDieSpec> dies64 = {
            SyntheticDieSpec{0u, {SyntheticIpSpec{kAmdHwIdGc, 0u, 12u, 0u, 1u, 0u, 0u, {0x0000000100001260ULL}}}},
        };
        const std::vector<u8> blob64 = BuildSyntheticIpDiscoveryBlob(
            kAmdIpDiscoveryBinarySignatureHw, kAmdIpDiscoveryBinarySignature, /*addr_64bit=*/true, 0x7550u, dies64);
        AmdIpDiscoveryTable t64{};
        EXPECT_TRUE(ParseIpDiscovery(blob64.data(), static_cast<u32>(blob64.size()), &t64).has_value());
        EXPECT_TRUE(t64.valid);
        EXPECT_TRUE(t64.base_addr_64_bit);
        const AmdIpBlockEntry* gc64 = FindFirstIpBlock(t64, kAmdHwIdGc);
        EXPECT_TRUE(gc64 != nullptr);
        if (gc64 != nullptr)
        {
            EXPECT_EQ(gc64->base_address[0], 0x0000000100001260ULL);
        }
    }

    // 3c. Corrupt / truncated / hostile inputs MUST fail closed with zero stale fields.
    {
        // Null / short inputs.
        EXPECT_EQ(ParseIpDiscovery(blob.data(), static_cast<u32>(blob.size()), nullptr).error(),
                  ErrorCode::InvalidArgument);
        AmdIpDiscoveryTable bad{};
        EXPECT_EQ(ParseIpDiscovery(nullptr, 100u, &bad).error(), ErrorCode::InvalidArgument);
        EXPECT_FALSE(bad.valid);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectNullOrShort);

        EXPECT_EQ(ParseIpDiscovery(blob.data(), 19u, &bad).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectNullOrShort);

        // Bad binary signature (all 0xFF like unmapped/dead BAR0).
        std::vector<u8> dead_ff(4096u, 0xFFu);
        EXPECT_EQ(ParseIpDiscovery(dead_ff.data(), 4096u, &bad).error(), ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectBadBinarySig);

        // Truncated blob (blob_size < binary_size).
        EXPECT_EQ(ParseIpDiscovery(blob.data(), static_cast<u32>(blob.size()) - 1u, &bad).error(), ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectBadBinarySize);

        // 1-bit flip in payload -> binary checksum mismatch.
        std::vector<u8> bad_ck = blob;
        bad_ck.back() ^= 0x01u;
        EXPECT_EQ(ParseIpDiscovery(bad_ck.data(), static_cast<u32>(bad_ck.size()), &bad).error(), ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectBinaryChecksum);

        // Recompute binary checksum after corrupting IP Discovery table -> sub-table checksum mismatch.
        std::vector<u8> bad_tbl_ck = blob;
        bad_tbl_ck[20u + 8u] ^= 0x04u; // flip chip_id bit
        const u16 new_bin_ck =
            ComputeIpDiscoveryChecksum16(bad_tbl_ck.data() + kAmdIpDiscoveryChecksumStartOffset,
                                         static_cast<u32>(bad_tbl_ck.size()) - kAmdIpDiscoveryChecksumStartOffset);
        StoreLe16(bad_tbl_ck.data() + 8u, new_bin_ck);
        EXPECT_EQ(ParseIpDiscovery(bad_tbl_ck.data(), static_cast<u32>(bad_tbl_ck.size()), &bad).error(),
                  ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectTableChecksum);

        // Hostile table_offset overlapping binary_header (< 20).
        std::vector<u8> bad_tbl_off = blob;
        StoreLe16(bad_tbl_off.data() + 12u, 4u);
        StoreLe16(bad_tbl_off.data() + 8u,
                  ComputeIpDiscoveryChecksum16(bad_tbl_off.data() + 10u, static_cast<u32>(bad_tbl_off.size()) - 10u));
        EXPECT_EQ(ParseIpDiscovery(bad_tbl_off.data(), static_cast<u32>(bad_tbl_off.size()), &bad).error(),
                  ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectTableBounds);

        // Hostile die_offset pointing backwards into header.
        std::vector<u8> bad_die_off = blob;
        StoreLe16(bad_die_off.data() + 20u + 16u, 20u); // die[0].die_offset = 20 (overlaps ip_discovery_header!)
        const u16 tsz = static_cast<u16>(bad_die_off.size() - 20u);
        StoreLe16(bad_die_off.data() + 14u, ComputeIpDiscoveryChecksum16(bad_die_off.data() + 20u, tsz));
        StoreLe16(bad_die_off.data() + 8u,
                  ComputeIpDiscoveryChecksum16(bad_die_off.data() + 10u, static_cast<u32>(bad_die_off.size()) - 10u));
        EXPECT_EQ(ParseIpDiscovery(bad_die_off.data(), static_cast<u32>(bad_die_off.size()), &bad).error(),
                  ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectDieBounds);

        // Hostile ip_v4 num_base_address > kAmdIpMaxBaseAddresses.
        std::vector<u8> bad_bases = blob;
        // die[0] starts at offset 100 (4B die_header), first ip_v4 at 104, num_base at 107.
        bad_bases[107u] = static_cast<u8>(kAmdIpMaxBaseAddresses + 1u);
        StoreLe16(bad_bases.data() + 14u, ComputeIpDiscoveryChecksum16(bad_bases.data() + 20u, tsz));
        StoreLe16(bad_bases.data() + 8u,
                  ComputeIpDiscoveryChecksum16(bad_bases.data() + 10u, static_cast<u32>(bad_bases.size()) - 10u));
        EXPECT_EQ(ParseIpDiscovery(bad_bases.data(), static_cast<u32>(bad_bases.size()), &bad).error(),
                  ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectTooManyBaseAddrs);

        // Hostile ip_v4 truncated base_address[] (CVE Class L length overrun inside table).
        // The last IP entry (SDMA1, 12B total) sits at [blob.size() - 12, blob.size());
        // its num_base_address byte is at (blob.size() - 9). Claiming 8 base addresses
        // requires 8 + 32 = 40B where only 12B remain -> guaranteed kAmdIpRejectIpBounds.
        std::vector<u8> bad_overrun = blob;
        bad_overrun[bad_overrun.size() - 9u] = static_cast<u8>(kAmdIpMaxBaseAddresses);
        StoreLe16(bad_overrun.data() + 14u, ComputeIpDiscoveryChecksum16(bad_overrun.data() + 20u, tsz));
        StoreLe16(bad_overrun.data() + 8u,
                  ComputeIpDiscoveryChecksum16(bad_overrun.data() + 10u, static_cast<u32>(bad_overrun.size()) - 10u));
        EXPECT_EQ(ParseIpDiscovery(bad_overrun.data(), static_cast<u32>(bad_overrun.size()), &bad).error(),
                  ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectIpBounds);

        // Zero dies rejected.
        std::vector<u8> bad_dies = blob;
        StoreLe16(bad_dies.data() + 20u + 12u, 0u);
        StoreLe16(bad_dies.data() + 14u, ComputeIpDiscoveryChecksum16(bad_dies.data() + 20u, tsz));
        StoreLe16(bad_dies.data() + 8u,
                  ComputeIpDiscoveryChecksum16(bad_dies.data() + 10u, static_cast<u32>(bad_dies.size()) - 10u));
        EXPECT_EQ(ParseIpDiscovery(bad_dies.data(), static_cast<u32>(bad_dies.size()), &bad).error(),
                  ErrorCode::Corrupt);
        EXPECT_EQ(bad.reject_reason, kAmdIpRejectBadDieCount);
    }

    // 3d. Read-only VRAM-tail probe helper `amd::ProbeIpDiscovery`:
    //     - Seam path (`mapped_tail_4k != nullptr`).
    //     - Giant 16 GiB BAR0 maps ONLY 4 KiB at (phys + 16 GiB - 64 KiB) and unmaps it cleanly.
    //     - Unmapped / <64 KiB / 52-bit overflow BAR0 fails cleanly without crashing.
    {
        g_mock.Reset();
        u8 tail_buf[kAmdIpDiscoveryMaxBytes] = {};
        std::memcpy(tail_buf, blob.data(), blob.size());

        // Seam path succeeds when BAR0 >= 64 KiB.
        GpuInfo g = MakeAmdGpuInfo(0x7590u);
        g.mmio_size = 16ULL * (1ULL << 30u); // 16 GiB
        AmdIpDiscoveryTable out{};
        EXPECT_TRUE(ProbeIpDiscovery(g, &out, tail_buf).has_value());
        EXPECT_TRUE(out.valid);
        EXPECT_EQ(out.ip_count, 5u);
        EXPECT_EQ(g_mock.map_calls.size(), 0u);

        // BAR0 < 64 KiB rejected.
        g.mmio_size = 32ULL * 1024ULL;
        EXPECT_EQ(ProbeIpDiscovery(g, &out, tail_buf).error(), ErrorCode::NotReady);
        EXPECT_FALSE(out.valid);

        // Live 16 GiB BAR0 probe maps ONLY 4 KiB at tail_phys and unmaps 4 KiB immediately.
        g_mock.Reset();
        constexpr u64 k16GiB = 16ULL * (1ULL << 30u);
        constexpr u64 kBar0Phys = 0xFC00000000ULL;
        const u64 expected_tail_phys = kBar0Phys + (k16GiB - kAmdIpDiscoveryVramOffsetFromTop);
        g_mock.vram_tail_phys = expected_tail_phys;
        g_mock.vram_tail_present = true;
        std::memset(g_mock.vram_tail_mem, 0, sizeof(g_mock.vram_tail_mem));
        std::memcpy(g_mock.vram_tail_mem, blob.data(), blob.size());

        g.mmio_phys = kBar0Phys;
        g.mmio_size = k16GiB;
        g.mmio_virt = nullptr; // BAR0 not eagerly mapped!
        g.mmio_live = true;
        EXPECT_TRUE(ProbeIpDiscovery(g, &out).has_value());
        EXPECT_TRUE(out.valid);
        EXPECT_EQ(g_mock.map_calls.size(), 1u);
        EXPECT_EQ(g_mock.map_calls[0].phys, expected_tail_phys);
        EXPECT_EQ(g_mock.map_calls[0].bytes, kAmdIpDiscoveryMaxBytes);
        EXPECT_EQ(g_mock.unmap_calls.size(), 1u);
        EXPECT_EQ(g_mock.unmap_calls[0].bytes, kAmdIpDiscoveryMaxBytes);

        // MapMmio failure (arena exhausted) returns NotReady safely.
        g_mock.Reset();
        g_mock.force_map_mmio_fail = true;
        EXPECT_EQ(ProbeIpDiscovery(g, &out).error(), ErrorCode::NotReady);
        EXPECT_FALSE(out.valid);

        // Physical address > 52 bits rejected with Overflow (zero MapMmio calls).
        g_mock.Reset();
        g.mmio_phys = (1ULL << 52u) - 4096ULL;
        g.mmio_size = k16GiB;
        EXPECT_EQ(ProbeIpDiscovery(g, &out).error(), ErrorCode::Overflow);
        EXPECT_EQ(g_mock.map_calls.size(), 0u);

        // Unmapped BAR0 (mmio_phys == 0) rejected with NotReady (zero MapMmio calls).
        g.mmio_phys = 0u;
        EXPECT_EQ(ProbeIpDiscovery(g, &out).error(), ErrorCode::NotReady);
        EXPECT_EQ(g_mock.map_calls.size(), 0u);
    }
}

// =========================================================================
// 4. Comprehensive 2016-2026 GPU PCI Classification & NVIDIA Arch Decoding
// =========================================================================

void TestGpuPciClassification2016To2026()
{
    // 4a. AMD 2016-2026 (GCN4 Polaris -> Vega/GFX9 -> RDNA1 -> RDNA2 -> RDNA3 -> RDNA4).
    EXPECT_STREQ(AmdGenTag(0x67DFu), "gcn4-polaris"); // RX 480/580
    EXPECT_STREQ(AmdGenTag(0x67EFu), "gcn4-polaris"); // RX 460/560
    EXPECT_STREQ(AmdGenTag(0x699Fu), "gcn4-polaris"); // RX 550
    EXPECT_STREQ(AmdGenTag(0x687Fu), "gfx9-vega");    // RX Vega 56/64
    EXPECT_STREQ(AmdGenTag(0x66AFu), "gfx9-vega");    // Radeon VII (Vega 20)
    EXPECT_STREQ(AmdGenTag(0x15DDu), "gfx9-raven");
    EXPECT_STREQ(AmdGenTag(0x15D8u), "gfx9-raven");
    EXPECT_STREQ(AmdGenTag(0x1636u), "gfx9-renoir/cezanne");
    EXPECT_STREQ(AmdGenTag(0x1638u), "gfx9-renoir/cezanne");
    EXPECT_STREQ(AmdGenTag(0x15E7u), "gfx9-renoir/cezanne");
    EXPECT_STREQ(AmdGenTag(0x731Fu), "gfx10-navi1x");   // RX 5700 XT
    EXPECT_STREQ(AmdGenTag(0x7340u), "gfx10-navi1x");   // RX 5500 XT
    EXPECT_STREQ(AmdGenTag(0x73BFu), "gfx10.3-navi2x"); // RX 6900/6800 XT
    EXPECT_STREQ(AmdGenTag(0x73FFu), "gfx10.3-navi2x"); // RX 6600 XT
    EXPECT_STREQ(AmdGenTag(0x743Fu), "gfx10.3-navi2x"); // RX 6500 XT / 6400
    EXPECT_STREQ(AmdGenTag(0x164Eu), "gfx10.3-raphael");
    EXPECT_STREQ(AmdGenTag(0x1681u), "gfx10.3-rembrandt");
    EXPECT_STREQ(AmdGenTag(0x744Cu), "gfx11-navi3x"); // RX 7900 XTX
    EXPECT_STREQ(AmdGenTag(0x747Eu), "gfx11-navi3x"); // RX 7800 XT
    EXPECT_STREQ(AmdGenTag(0x7480u), "gfx11-navi3x"); // RX 7600
    EXPECT_STREQ(AmdGenTag(0x15BFu), "gfx11-phoenix");
    EXPECT_STREQ(AmdGenTag(0x15C8u), "gfx11-hawkpoint");
    EXPECT_STREQ(AmdGenTag(0x1900u), "gfx11-hawkpoint");
    EXPECT_STREQ(AmdGenTag(0x150Eu), "gfx11.5-strix");
    EXPECT_STREQ(AmdGenTag(0x7550u), "gfx12-navi4x"); // RX 9070 / 9070 XT (Navi 48)
    EXPECT_STREQ(AmdGenTag(0x755Fu), "gfx12-navi4x");
    EXPECT_STREQ(AmdGenTag(0x7590u), "gfx12-navi4x"); // RX 9060 / 9060 XT (Navi 44, Node1!)
    EXPECT_STREQ(AmdGenTag(0x759Fu), "gfx12-navi4x");
    EXPECT_STREQ(AmdGenTag(0x1234u), "amd-pre-gfx9-or-unknown");

    // 4b. NVIDIA 2016-2026 (Pascal -> Turing [incl. fixed 2180..21DF GTX 16xx] -> Ampere -> Ada -> Blackwell).
    EXPECT_STREQ(NvidiaGenTag(0x1B06u), "pascal-gtx-1000"); // GTX 1080 Ti
    EXPECT_STREQ(NvidiaGenTag(0x1B80u), "pascal-gtx-1000"); // GTX 1080
    EXPECT_STREQ(NvidiaGenTag(0x1C03u), "pascal-gtx-1000"); // GTX 1060
    EXPECT_STREQ(NvidiaGenTag(0x1D01u), "pascal-gtx-1000"); // GT 1030
    EXPECT_STREQ(NvidiaGenTag(0x1E07u), "turing-rtx-2000"); // RTX 2080 Ti
    EXPECT_STREQ(NvidiaGenTag(0x1F08u), "turing-rtx-2000"); // RTX 2060
    // Regression check: 2180..21DF MUST be Turing GTX 1600, NOT Ampere!
    EXPECT_STREQ(NvidiaGenTag(0x2180u), "turing-gtx-1600");
    EXPECT_STREQ(NvidiaGenTag(0x2182u), "turing-gtx-1600"); // GTX 1660 Ti
    EXPECT_STREQ(NvidiaGenTag(0x21C4u), "turing-gtx-1600"); // GTX 1660 Super
    EXPECT_STREQ(NvidiaGenTag(0x21DFu), "turing-gtx-1600");
    // Ampere starts cleanly at 0x2200.
    EXPECT_STREQ(NvidiaGenTag(0x2204u), "ampere-rtx-3000"); // RTX 3090
    EXPECT_STREQ(NvidiaGenTag(0x2206u), "ampere-rtx-3000"); // RTX 3080
    EXPECT_STREQ(NvidiaGenTag(0x2484u), "ampere-ga10x");    // RTX 3070
    EXPECT_STREQ(NvidiaGenTag(0x2504u), "ampere-ga10x");    // RTX 3060
    EXPECT_STREQ(NvidiaGenTag(0x2684u), "ada-rtx-4000");    // RTX 4090
    EXPECT_STREQ(NvidiaGenTag(0x2704u), "ada-rtx-4000");    // RTX 4080
    EXPECT_STREQ(NvidiaGenTag(0x2782u), "ada-rtx-4000");    // RTX 4070 Ti
    EXPECT_STREQ(NvidiaGenTag(0x2860u), "ada-rtx-4000");    // RTX 4070 Mobile
    // Blackwell RTX 5000 series (incl. RTX 5070 Ti GB203 0x2C05).
    EXPECT_STREQ(NvidiaGenTag(0x2B85u), "blackwell-rtx-5000"); // RTX 5090
    EXPECT_STREQ(NvidiaGenTag(0x2C02u), "blackwell-rtx-5000"); // RTX 5080
    EXPECT_STREQ(NvidiaGenTag(0x2C05u), "blackwell-rtx-5000"); // RTX 5070 Ti (GB203)
    EXPECT_STREQ(NvidiaGenTag(0x2F04u), "blackwell-rtx-5000"); // RTX 5070
    EXPECT_STREQ(NvidiaGenTag(0x2D04u), "blackwell-rtx-5000"); // RTX 5060 Ti
    EXPECT_STREQ(NvidiaGenTag(0x2D05u), "blackwell-rtx-5000"); // RTX 5060
    EXPECT_STREQ(NvidiaGenTag(0x0100u), "nvidia-pre-pascal-or-unknown");

    // NVIDIA PMC_BOOT_0 / PMC_BOOT_42 architecture decoding (`(reg >> 24) & 0x1F`),
    // reconciled with `nvidia::NvidiaDecodeBootId` in `nvidia_gpu.cpp`.
    EXPECT_STREQ(NvidiaArchName(0x11u), "GM10x-maxwell");
    EXPECT_STREQ(NvidiaArchName(0x12u), "GM20x-maxwell");
    EXPECT_STREQ(NvidiaArchName(0x13u), "GP10x-pascal");
    EXPECT_STREQ(NvidiaArchName(0x14u), "GV10x-volta");
    EXPECT_STREQ(NvidiaArchName(0x16u), "TU10x-turing");
    EXPECT_STREQ(NvidiaArchName(0x17u), "GA10x-ampere");
    EXPECT_STREQ(NvidiaArchName(0x18u), "GB10x-blackwell");
    EXPECT_STREQ(NvidiaArchName(0x19u), "AD10x-ada");
    EXPECT_STREQ(NvidiaArchName(0x1Au), "GB10x-blackwell");
    EXPECT_STREQ(NvidiaArchName(0x1Bu), "GB20x-blackwell");
    EXPECT_TRUE(NvidiaArchName(0xFFu) == nullptr);

    // 4c. Intel 2016-2026 (Gen9 Skylake/Kaby -> Gen9.5 Coffee/Comet -> Gen11 Ice ->
    //     Gen12 Xe-LP Tiger/Rocket/Alder/Raptor -> Arc DG2 -> Meteor/Arrow -> Lunar -> Battlemage).
    EXPECT_STREQ(IntelGenTag(0x1912u), "gen9-skylake/kabylake");
    EXPECT_STREQ(IntelGenTag(0x5912u), "gen9-skylake/kabylake");
    EXPECT_STREQ(IntelGenTag(0x3E92u), "gen9.5-coffeelake");
    EXPECT_STREQ(IntelGenTag(0x9BC5u), "gen9.5-cometlake");
    EXPECT_STREQ(IntelGenTag(0x8A52u), "gen11-icelake");
    EXPECT_STREQ(IntelGenTag(0x9A49u), "gen12-xe-lp-tigerlake/rocketlake");
    EXPECT_STREQ(IntelGenTag(0x4C8Au), "gen12-xe-lp-tigerlake/rocketlake");
    EXPECT_STREQ(IntelGenTag(0x4680u), "gen12-xe-lp-alderlake");
    EXPECT_STREQ(IntelGenTag(0xA780u), "gen12-xe-lp-raptorlake");
    EXPECT_STREQ(IntelGenTag(0xA7ABu), "gen12-xe-lp-raptorlake");
    EXPECT_STREQ(IntelGenTag(0x56A0u), "gen12.7-dg2-arc"); // Arc A770
    EXPECT_STREQ(IntelGenTag(0x56A5u), "gen12.7-dg2-arc"); // Arc A380
    EXPECT_STREQ(IntelGenTag(0x7D40u), "xe-lpg-meteorlake/arrowlake");
    EXPECT_STREQ(IntelGenTag(0x7D55u), "xe-lpg-meteorlake/arrowlake");
    EXPECT_STREQ(IntelGenTag(0x7DD5u), "xe-lpg-meteorlake/arrowlake");
    EXPECT_STREQ(IntelGenTag(0x6420u), "xe2-lunarlake");
    EXPECT_STREQ(IntelGenTag(0x64A0u), "xe2-lunarlake");
    EXPECT_STREQ(IntelGenTag(0xE20Bu), "xe2-hpg-battlemage"); // Arc B580
    EXPECT_STREQ(IntelGenTag(0xE20Cu), "xe2-hpg-battlemage"); // Arc B570
    EXPECT_STREQ(IntelGenTag(0xE22Fu), "xe2-hpg-battlemage");
    EXPECT_STREQ(IntelGenTag(0x0042u), "intel-unknown");
}

// =========================================================================
// 5. Dual-AMD-GPU BAR5 Isolation, SafeMode Probe Guard, SelfTest Multi-GPU,
//    NVIDIA g.arch Preservation, and Overflow-Safe AmdReg32 Bounds
// =========================================================================

void TestDualAmdGpuBar5IsolationAndReviewInvariants()
{
    constexpr u64 k1MiB = 1ULL << 20u;
    constexpr u64 k1GiB = 1ULL << 30u;

    // 5a. SafeMode amd::Probe(g) must perform ZERO MapMmio calls (no BAR5 map, no MMIO reads).
    {
        g_mock.Reset();
        amd::ResetStateForTest();
        gpu::SetSafeMode(true);
        g_mock.bar5_phys = 0xFCA00000ULL;
        GpuInfo g = MakeAmdGpuInfo(0x7590u);
        g.bus = 1u;
        g.device = 0u;
        g.function = 0u;
        g.mmio_phys = 0xFC00000000ULL;
        g.mmio_size = 16ULL * k1GiB;
        g.mmio_live = false;

        amd::Probe(g);
        EXPECT_EQ(g_mock.map_calls.size(), 0u);
        EXPECT_EQ(amd::MmioRegs(), nullptr);
        EXPECT_FALSE(g.mmio_live);
        gpu::SetSafeMode(false);
    }

    // 5b. Dual-AMD-GPU AM5 scenario: GFX12 RX 9060 XT dGPU (0x7590, BDF 01:00.0)
    //     probed BEFORE Raphael GFX10.3 iGPU (0x164E, BDF 00:08.0).
    //     MUST NOT alias GFX12's BAR5 into `g_mmio_regs` or write CP_RB0 to GFX12 BAR5!
    {
        (void)GpuShutdown();
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);
        g_crypto_serial.clear();

        g_mock.bar5_phys = 0xFCA00000ULL;           // GFX12 RX 9060 XT BAR5
        g_mock.bar5_phys_secondary = 0xFCB00000ULL; // GFX10.3 Raphael iGPU BAR5
        StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);
        StoreLe32(g_mock.bar5_mem_secondary + kAmdRegGrbmStatus, 0x40000000u);

        // Device 0: RX 9060 XT GFX12 dGPU (BDF 01:00.0).
        MockPciDeviceEntry dgpu{};
        dgpu.dev.addr = pci::DeviceAddress{1u, 0u, 0u, 0u};
        dgpu.dev.vendor_id = kVendorAmd;
        dgpu.dev.device_id = 0x7590u;
        dgpu.dev.class_code = kPciClassDisplay;
        dgpu.dev.subclass = 0x00u;
        dgpu.bars[0] = pci::Bar{0xFC00000000ULL, 16ULL * k1GiB, false, true, true, false};
        dgpu.bars[5] = pci::Bar{g_mock.bar5_phys, 256ULL * 1024ULL, false, false, false, false};
        g_mock.pci_devices.push_back(dgpu);

        // Device 1: Raphael GFX10.3 iGPU (BDF 00:08.0).
        MockPciDeviceEntry igpu{};
        igpu.dev.addr = pci::DeviceAddress{0u, 8u, 0u, 0u};
        igpu.dev.vendor_id = kVendorAmd;
        igpu.dev.device_id = 0x164Eu;
        igpu.dev.class_code = kPciClassDisplay;
        igpu.dev.subclass = 0x00u;
        igpu.bars[0] = pci::Bar{0xE0000000ULL, 256ULL * k1MiB, false, true, true, false};
        igpu.bars[5] = pci::Bar{g_mock.bar5_phys_secondary, 256ULL * 1024ULL, false, false, false, false};
        g_mock.pci_devices.push_back(igpu);

        GpuInit();
        EXPECT_EQ(GpuCount(), 2u);
        EXPECT_STREQ(Gpu(0u).family, "gfx12-navi4x");
        EXPECT_STREQ(Gpu(1u).family, "gfx10.3-raphael");

        // `g_mmio_regs` MUST point to Raphael's BAR5 (`bar5_mem_secondary`), NEVER GFX12's BAR5!
        EXPECT_EQ(amd::MmioRegs(), static_cast<void*>(g_mock.bar5_mem_secondary));
        EXPECT_TRUE(amd::IsBroughtUp());

        // Verify GFX12 BAR5 received ZERO writes to CP_RB0_* (all remain 0).
        u32 dgpu_cntl = 1u;
        u32 dgpu_base = 1u;
        u32 dgpu_base_hi = 1u;
        std::memcpy(&dgpu_cntl, g_mock.bar5_mem + kHwCpRb0Cntl, sizeof(dgpu_cntl));
        std::memcpy(&dgpu_base, g_mock.bar5_mem + kHwCpRb0Base, sizeof(dgpu_base));
        std::memcpy(&dgpu_base_hi, g_mock.bar5_mem + kHwCpRb0BaseHi, sizeof(dgpu_base_hi));
        EXPECT_EQ(dgpu_cntl, 0u);
        EXPECT_EQ(dgpu_base, 0u);
        EXPECT_EQ(dgpu_base_hi, 0u);

        // Verify Raphael iGPU BAR5 DID receive its own CP_RB0 programming.
        u32 igpu_cntl = 0u;
        u32 igpu_base = 0u;
        std::memcpy(&igpu_cntl, g_mock.bar5_mem_secondary + kHwCpRb0Cntl, sizeof(igpu_cntl));
        std::memcpy(&igpu_base, g_mock.bar5_mem_secondary + kHwCpRb0Base, sizeof(igpu_base));
        EXPECT_EQ(igpu_cntl, kAmdCpRbCntlSizeFor4KiB | kAmdCpRbCntlBlkszFor16Dw);
        EXPECT_NE(igpu_base, 0u);

        // Self-test passes cleanly because Raphael came up.
        g_crypto_serial.clear();
        AmdCpRingSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/cp] selftest PASS (registers programmed") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    }

    // 5c. BDF ownership guard in `amd::Bringup` (without MmioOps seam): a second
    //     legacy-CP-capable GPU at a different BDF MUST NOT alias the first GPU's BAR5!
    {
        (void)GpuShutdown();
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        g_mock.bar5_phys = 0xFCB00000ULL;
        StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);

        MockPciDeviceEntry gpu_a{};
        gpu_a.dev.addr = pci::DeviceAddress{0u, 8u, 0u, 0u};
        gpu_a.dev.vendor_id = kVendorAmd;
        gpu_a.dev.device_id = 0x164Eu;
        gpu_a.dev.class_code = kPciClassDisplay;
        gpu_a.bars[5] = pci::Bar{g_mock.bar5_phys, 256ULL * 1024ULL, false, false, false, false};
        g_mock.pci_devices.push_back(gpu_a);

        GpuInfo ga = MakeAmdGpuInfo(0x164Eu);
        ga.bus = 0u;
        ga.device = 8u;
        ga.function = 0u;
        amd::Probe(ga);
        EXPECT_EQ(amd::MmioRegs(), static_cast<void*>(g_mock.bar5_mem));

        // Now try calling `Bringup` for a DIFFERENT BDF (02:00.0) without ops seam -> NotReady!
        GpuInfo gb = MakeAmdGpuInfo(0x73BFu);
        gb.bus = 2u;
        gb.device = 0u;
        gb.function = 0u;
        gb.mmio_live = true;
        const auto res = amd::Bringup(gb);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), ErrorCode::NotReady);
        EXPECT_EQ(g_mock.dma_alloc_calls, 0u);
        u32 cntl = 1u;
        std::memcpy(&cntl, g_mock.bar5_mem + kHwCpRb0Cntl, sizeof(cntl));
        EXPECT_EQ(cntl, 0u);
    }

    // 5d. `AmdCpRingSelfTest()` walks ALL AMD GPUs: when GFX12 dGPU is device 0 and
    //     Raphael GFX10.3 iGPU (device 1) has NO BAR5 (failed to bring up), device 0
    //     MUST NOT mask device 1's failure — self-test MUST report FAIL!
    {
        (void)GpuShutdown();
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(false);

        g_mock.bar5_phys = 0xFCA00000ULL;
        StoreLe32(g_mock.bar5_mem + kAmdRegGrbmStatus, 0x40000000u);

        MockPciDeviceEntry dgpu{};
        dgpu.dev.addr = pci::DeviceAddress{1u, 0u, 0u, 0u};
        dgpu.dev.vendor_id = kVendorAmd;
        dgpu.dev.device_id = 0x7590u;
        dgpu.dev.class_code = kPciClassDisplay;
        dgpu.bars[0] = pci::Bar{0xFC00000000ULL, 16ULL * k1GiB, false, true, true, false};
        dgpu.bars[5] = pci::Bar{g_mock.bar5_phys, 256ULL * 1024ULL, false, false, false, false};
        g_mock.pci_devices.push_back(dgpu);

        // Raphael iGPU with missing BAR5 -> cannot bring up.
        MockPciDeviceEntry igpu{};
        igpu.dev.addr = pci::DeviceAddress{0u, 8u, 0u, 0u};
        igpu.dev.vendor_id = kVendorAmd;
        igpu.dev.device_id = 0x164Eu;
        igpu.dev.class_code = kPciClassDisplay;
        g_mock.pci_devices.push_back(igpu);

        GpuInit();
        EXPECT_EQ(GpuCount(), 2u);
        EXPECT_FALSE(amd::IsBroughtUp());

        g_crypto_serial.clear();
        AmdCpRingSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/cp] selftest FAIL") != std::string::npos);
    }

    // 5e. NVIDIA `g.arch` preservation + `(probe_reg >> 24) & 0x1F` fallback decode.
    {
        (void)GpuShutdown();
        amd::ResetStateForTest();
        g_mock.Reset();
        gpu::SetSafeMode(true);
        g_mock.nvidia_bar0_phys = 0xF8000000ULL;
        // When `nvidia::Probe` already sets `g.arch = "GB203-blackwell"`, `gpu.cpp` MUST NOT clobber it!
        g_mock.mock_nvidia_boot0 = 0x190000A1u; // different arch in boot0 to prove no clobber
        g_mock.mock_nvidia_arch = "GB203-blackwell";

        MockPciDeviceEntry nv0{};
        nv0.dev.addr = pci::DeviceAddress{0u, 2u, 0u, 0u};
        nv0.dev.vendor_id = kVendorNvidia;
        nv0.dev.device_id = 0x2C05u;
        nv0.dev.class_code = kPciClassDisplay;
        nv0.bars[0] = pci::Bar{g_mock.nvidia_bar0_phys, 16ULL * k1MiB, false, false, false, false};
        g_mock.pci_devices.push_back(nv0);

        GpuInit();
        EXPECT_EQ(GpuCount(), 1u);
        EXPECT_STREQ(Gpu(0u).arch, "GB203-blackwell");

        // When `nvidia::Probe` leaves `g.arch == nullptr`, `gpu.cpp` decodes `(probe_reg >> 24) & 0x1F`.
        (void)GpuShutdown();
        g_mock.mock_nvidia_arch = nullptr;
        g_mock.mock_nvidia_boot0 = (0x19u << 24u) | (0x02u << 20u) | 0xA1u; // AD102 (Ada)
        GpuInit();
        EXPECT_EQ(GpuCount(), 1u);
        EXPECT_STREQ(Gpu(0u).arch, "AD10x-ada");
    }

    // 5f. Overflow-safe `AmdReg32` / `AmdReg32Write` bounds (no `off + 4` u64 wraparound).
    {
        alignas(4) u8 dummy[16] = {};
        EXPECT_EQ(AmdReg32(dummy, ~0ULL), 0xFFFFFFFFu);
        EXPECT_EQ(AmdReg32(dummy, ~0ULL - 2ULL), 0xFFFFFFFFu);
        EXPECT_EQ(AmdReg32(dummy, kAmdMmioCap), 0xFFFFFFFFu);
        EXPECT_EQ(AmdReg32(dummy, kAmdMmioCap - 2u), 0xFFFFFFFFu);
        AmdReg32Write(dummy, ~0ULL, 0x12345678u);
        AmdReg32Write(dummy, kAmdMmioCap - 2u, 0x12345678u);
        EXPECT_EQ(dummy[0], 0u);
    }

    (void)GpuShutdown();
    amd::ResetStateForTest();
    gpu::SetSafeMode(false);
}

// w3s-cc (C-S17): the driver-domain teardown must quiesce virtio-gpu
// (VirtioGpuShutdown resets the device and drops its controlq / scanout
// state) and must fail, keeping the GPU records, when that reset does not
// complete. GpuShutdown used to only zero the record count, so a restart's
// GpuInit re-probed (reset) the device while BringUp still saw g_cq.up.
void TestShutdownQuiescesVirtioGpu()
{
    using namespace duetos::drivers::gpu;
    (void)GpuShutdown();
    amd::ResetStateForTest();
    g_mock.Reset();
    gpu::SetSafeMode(true);

    MockPciDeviceEntry vg{};
    vg.dev.addr = pci::DeviceAddress{0u, 3u, 0u, 0u};
    vg.dev.vendor_id = kVendorRedHatVirt;
    vg.dev.device_id = 0x1050u;
    vg.dev.class_code = kPciClassDisplay;
    g_mock.pci_devices.push_back(vg);

    GpuInit();
    EXPECT_EQ(GpuCount(), 1u);

    // Reset completes: teardown succeeds and the next GpuInit re-walks PCI.
    EXPECT_TRUE(GpuShutdown().has_value());
    EXPECT_EQ(g_mock.virtio_shutdown_calls, 1u);
    EXPECT_EQ(GpuCount(), 0u);
    GpuInit();
    EXPECT_EQ(GpuCount(), 1u);

    // Reset never completes: teardown fails, records and the init latch stay.
    g_mock.virtio_shutdown_ok = false;
    const auto failed = GpuShutdown();
    EXPECT_FALSE(failed.has_value());
    if (!failed.has_value())
        EXPECT_TRUE(failed.error() == duetos::core::ErrorCode::Timeout);
    EXPECT_EQ(g_mock.virtio_shutdown_calls, 2u);
    EXPECT_EQ(GpuCount(), 1u);
    GpuInit(); // still latched: no second walk, no duplicate record
    EXPECT_EQ(GpuCount(), 1u);

    g_mock.virtio_shutdown_ok = true;
    EXPECT_TRUE(GpuShutdown().has_value());
    gpu::SetSafeMode(false);
}

// w3s-cc (C-S17 review): GpuInit binds the CPU framebuffer to virtio-gpu
// without CompositorLock, both at boot (the desktop has already composed
// at the firmware geometry) and on a driver-domain restart (after a
// modeset the framebuffer runs at the mode's geometry). The compose shadow
// is sized to that geometry, so GpuInit must never rebind the framebuffer
// to a larger size: before the fix it set the scanout up at the device's
// GET_DISPLAY_INFO size (1024x768 here) and rebound onto it, and the
// compositor wrote rows 600..767 past an 800x600 shadow. A restart with a
// preserved backing re-creates the scanout on it and does not rebind.
void TestVirtioBindKeepsFramebufferGeometry()
{
    using namespace duetos::drivers::gpu;
    (void)GpuShutdown();
    amd::ResetStateForTest();
    g_mock.Reset();
    g_vd.Reset();
    gpu::SetSafeMode(false);

    MockPciDeviceEntry vg{};
    vg.dev.addr = pci::DeviceAddress{0u, 3u, 0u, 0u};
    vg.dev.vendor_id = kVendorRedHatVirt;
    vg.dev.device_id = 0x1050u;
    vg.dev.class_code = kPciClassDisplay;
    g_mock.pci_devices.push_back(vg);

    g_vd.bringup_ok = true;
    g_vd.display.valid = true;
    g_vd.display.active_scanouts = 1u;
    g_vd.display.rects[0].width = 1024u;
    g_vd.display.rects[0].height = 768u;

    // Boot: the firmware framebuffer is 800x600 and the desktop composed.
    static u32 firmware_fb[800u * 600u] = {};
    g_vd.fb_available = true;
    g_vd.fb.virt = firmware_fb;
    g_vd.fb.phys = 0x80000000ull;
    g_vd.fb.width = 800u;
    g_vd.fb.height = 600u;
    g_vd.fb.pitch = 800u * 4u;
    g_vd.fb.bpp = 32u;
    g_vd.shadow_w = 800u;
    g_vd.shadow_h = 600u;

    GpuInit();
    EXPECT_EQ(g_vd.restore_calls, 1u);
    EXPECT_EQ(g_vd.setup_calls, 1u);
    EXPECT_EQ(g_vd.setup_w, 800u);
    EXPECT_EQ(g_vd.setup_h, 600u);
    EXPECT_EQ(g_vd.rebind_calls, 1u);
    EXPECT_FALSE(g_vd.shadow_overrun);
    EXPECT_TRUE(g_vd.fb.virt == g_vd.scanout.backing_va);
    EXPECT_EQ(g_vd.hook_sets, 1u);
    EXPECT_EQ(g_vd.flush_calls, 1u);

    // Restart with the framebuffer's backing preserved: restored in place,
    // nothing set up at another size, the framebuffer is not rebound.
    void* const live_backing = g_vd.fb.virt;
    EXPECT_TRUE(GpuShutdown().has_value());
    g_vd.ResetCounters();
    g_vd.restore = VirtioGpuRestoreResult::kRestored;
    GpuInit();
    EXPECT_EQ(g_vd.restore_calls, 1u);
    EXPECT_EQ(g_vd.setup_calls, 0u);
    EXPECT_EQ(g_vd.rebind_calls, 0u);
    EXPECT_TRUE(g_vd.fb.virt == live_backing);
    EXPECT_TRUE(g_vd.scanout.ready);
    EXPECT_EQ(g_vd.flush_calls, 1u);
    EXPECT_FALSE(g_vd.shadow_overrun);

    // Restore fails: no scanout at any other geometry, no rebind.
    EXPECT_TRUE(GpuShutdown().has_value());
    g_vd.ResetCounters();
    g_vd.restore = VirtioGpuRestoreResult::kFailed;
    GpuInit();
    EXPECT_EQ(g_vd.setup_calls, 0u);
    EXPECT_EQ(g_vd.rebind_calls, 0u);
    EXPECT_EQ(g_vd.flush_calls, 0u);
    EXPECT_TRUE(g_vd.fb.virt == live_backing);

    // Nothing preserved (the framebuffer was elsewhere): a fresh scanout,
    // still at the framebuffer's 800x600.
    EXPECT_TRUE(GpuShutdown().has_value());
    g_vd.ResetCounters();
    g_vd.restore = VirtioGpuRestoreResult::kNothingPreserved;
    GpuInit();
    EXPECT_EQ(g_vd.setup_calls, 1u);
    EXPECT_EQ(g_vd.setup_w, 800u);
    EXPECT_EQ(g_vd.setup_h, 600u);
    EXPECT_FALSE(g_vd.shadow_overrun);

    // No live framebuffer (so no shadow): the device size, capped.
    EXPECT_TRUE(GpuShutdown().has_value());
    g_vd.ResetCounters();
    g_vd.fb_available = false;
    g_vd.fb = duetos::drivers::video::FramebufferInfo{};
    g_vd.shadow_w = 0u;
    g_vd.shadow_h = 0u;
    g_vd.display.rects[0].width = 1280u;
    g_vd.display.rects[0].height = 800u;
    GpuInit();
    EXPECT_EQ(g_vd.setup_w, 1024u);
    EXPECT_EQ(g_vd.setup_h, 768u);
    EXPECT_EQ(g_vd.rebind_calls, 1u);

    EXPECT_TRUE(GpuShutdown().has_value());
    g_vd.Reset();
    g_mock.Reset();
}

} // namespace

int main()
{
    TestAmdSafetyGateZeroMmioWrites();
    TestSafeModeAndBar0Guards();
    TestAmdIpDiscoveryParserAndProbe();
    TestGpuPciClassification2016To2026();
    TestDualAmdGpuBar5IsolationAndReviewInvariants();
    TestShutdownQuiescesVirtioGpu();
    TestVirtioBindKeepsFramebufferGeometry();
    return ::duetos_host_test::finish_main("test_gpu_safety_wave23");
}
