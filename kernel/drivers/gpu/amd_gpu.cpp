/*
 * DuetOS — AMD Radeon (GFX9+) driver: implementation.
 *
 * See `amd_gpu.h` for v0 scope. This TU owns the BAR5 mapping
 * for AMD parts — the shared `gpu.cpp` discovery layer maps BAR0
 * (VRAM) but the register file lives at BAR5 on GFX9 onwards.
 */

#include "drivers/gpu/amd_gpu.h"

#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gpu_cmds.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/pci/pci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "mm/zone.h"
#include "time/timekeeper.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#else
#include "sync/spinlock.h"
#endif

namespace duetos::drivers::gpu::amd
{

namespace
{

#if defined(DUETOS_HOST_TEST)
std::mutex g_amd_lock;

class AmdLockGuard
{
  public:
    AmdLockGuard() : lock_(g_amd_lock) {}

    AmdLockGuard(const AmdLockGuard&) = delete;
    AmdLockGuard& operator=(const AmdLockGuard&) = delete;

  private:
    std::unique_lock<std::mutex> lock_;
};
#else
constinit ::duetos::sync::SpinLock g_amd_lock{};

class AmdLockGuard
{
  public:
    AmdLockGuard() : guard_(g_amd_lock) {}

    AmdLockGuard(const AmdLockGuard&) = delete;
    AmdLockGuard& operator=(const AmdLockGuard&) = delete;

  private:
    ::duetos::sync::SpinLockGuard guard_;
};
#endif

struct AmdBar5Owner
{
    bool valid;
    u8 bus;
    u8 device;
    u8 function;
    u16 device_id;
};

constexpr u32 kMaxQuarantinedAmdDma = 16u;

void* g_mmio_regs = nullptr;
u64 g_mmio_phys = 0;
u64 g_mmio_bytes = 0;
AmdBar5Owner g_mmio_owner = {};
AmdBar5Owner g_bringup_owner = {};
bool g_brought_up = false;
bool g_cp_microcode_loaded = false;
bool g_cp_probe_in_flight = false;
bool g_amd_safe_mode = false;
AmdIpDiscoveryTable g_ip_discovery = {};
AmdIpResolvedBases g_ip_resolved = {};

// The CP ring buffer is owned for the lifetime of the boot on
// success. On failure the buffer is freed before this slot is
// touched and `.virt == nullptr` remains the live state.
mm::DmaBuffer g_cp_ring = {};
Pm4RingBuffer g_pm4_ring = {};
AmdCommandRingState g_cmd_ring_state = {};
u32 g_last_fence_wptr = 0u;

// Timed-out probe DMA buffers are quarantined for boot lifetime instead of
// returned to the allocator while CP_RB0 could still execute an in-flight
// PM4_WRITE_DATA against the physical address.
mm::DmaBuffer g_quarantined_dma[kMaxQuarantinedAmdDma] = {};
u32 g_quarantined_dma_count = 0u;
u32 g_quarantined_dma_overflow = 0u;

void QuarantineDmaLocked(const mm::DmaBuffer& buf)
{
    if (buf.virt == nullptr && buf.phys == 0u)
        return;
    if (g_quarantined_dma_count < kMaxQuarantinedAmdDma)
        g_quarantined_dma[g_quarantined_dma_count++] = buf;
    else
        ++g_quarantined_dma_overflow;
}

bool CpRb0RegsInRange(u64 bar5_bytes)
{
    return AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpRb0Base, 4u) &&
           AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpRb0Cntl, 4u) &&
           AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpRb0BaseHi, 4u) &&
           AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpRb0Rptr, 4u) &&
           AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpRb0Wptr, 4u);
}

constexpr u64 kAmdMaxPhysAddr = 1ULL << 52u;

constexpr u32 kAmdCpProbeFailure = 0xFFFFFFFFu;
constexpr u32 kAmdCpProbeSentinel = 0xDEADBEEFu;
constexpr u32 kAmdCpProbeCookie = 0xC0DEC0DEu;
constexpr u64 kAmdCpProbeTimeoutNs = 100ull * 1000ull * 1000ull;
constexpr u32 kAmdCpProbeIterationCap = 1u << 20;

bool MatchesBar5Owner(const GpuInfo& g)
{
    return g_mmio_owner.valid && g_mmio_owner.bus == g.bus && g_mmio_owner.device == g.device &&
           g_mmio_owner.function == g.function && g_mmio_owner.device_id == g.device_id;
}

bool MatchesBringupOwner(const GpuInfo& g)
{
    return g_bringup_owner.valid && g_bringup_owner.bus == g.bus && g_bringup_owner.device == g.device &&
           g_bringup_owner.function == g.function && g_bringup_owner.device_id == g.device_id;
}

bool IpBasesMatchDevice(const AmdIpResolvedBases& bases, const GpuInfo& g, AmdAsicGen asic)
{
    if (!bases.valid)
        return false;
    if (bases.chip_id == g.device_id)
        return true;
    const AmdIpGfxGen asic_ip_gen = AmdIpGfxGenFromAsicGen(asic);
    return asic_ip_gen != AmdIpGfxGen::Unknown && bases.gfx_gen == asic_ip_gen;
}

void SyncRingRptrAndFence(u32 hw_rptr)
{
    if (!g_pm4_ring.IsInitialized() || hw_rptr == 0xFFFFFFFFu)
        return;

    const u32 mask = g_pm4_ring.RingMask();
    const u32 old_rptr = g_pm4_ring.Rptr();
    const u32 old_used = g_pm4_ring.UsedDwords();
    const u32 new_rptr = hw_rptr & mask;
    const u32 advance = (new_rptr - old_rptr) & mask;

    g_pm4_ring.SetRptr(new_rptr);
    g_cmd_ring_state.rptr_shadow = new_rptr;

    if (g_cmd_ring_state.submitted_fence_seq > g_cmd_ring_state.completed_fence_seq)
    {
        const u32 dist_to_fence = (g_last_fence_wptr - old_rptr) & mask;
        if ((old_used > 0u && advance <= old_used && advance >= dist_to_fence) || g_pm4_ring.UsedDwords() == 0u)
        {
            g_cmd_ring_state.completed_fence_seq = g_cmd_ring_state.submitted_fence_seq;
        }
    }
}

::duetos::core::Result<AmdAsicGen> ValidateLiveCpSubmitGateLocked(const GpuInfo& g, const MmioOps* ops)
{
    // P0 CRITICAL SAFETY GATE #1: hardware safe mode (`nomodeset` / `hw-safe=1`).
    if (IsSafeMode())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    // P0 CRITICAL SAFETY GATE #2: fail-closed vendor & ASIC generation gate.
    // ONLY verified GFX9 / GFX10 / GFX10.3 parts may ever touch CP_RB0 MMIO.
    if (g.vendor_id != 0u && g.vendor_id != kVendorAmd)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    const AmdAsicGen asic = AmdClassifyAsic(g.device_id);
    if (!AmdAsicSupportsLegacyCpRb0(asic))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    if (g_cp_probe_in_flight)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

    if (!g_brought_up || g_cp_ring.virt == nullptr || !g_pm4_ring.IsInitialized() || !MatchesBringupOwner(g))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    if (ops != nullptr)
    {
        if (ops->read32 == nullptr || ops->write32 == nullptr || !g.mmio_live)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    }
    else
    {
        if (g_mmio_regs == nullptr || !CpRb0RegsInRange(g_mmio_bytes) || !g.mmio_live || !MatchesBar5Owner(g))
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    }

    return asic;
}

u32 Mmio32Window(void* base, u64 bytes, u64 offset)
{
    return AmdReg32(base, bytes, offset);
}

u32 Mmio32Locked(u64 offset)
{
    return AmdReg32(g_mmio_regs, g_mmio_bytes, offset);
}

void Mmio32WriteLocked(u64 offset, u32 value)
{
    AmdReg32Write(g_mmio_regs, g_mmio_bytes, offset, value);
}

const char* GrbmStatusTag(u32 grbm)
{
    if (grbm == 0xFFFFFFFFu)
        return "decode-failed";
    // RDNA2 reports 0x40000000 when idle; older parts report 0.
    if (grbm == 0 || grbm == 0x40000000u)
        return "idle";
    if ((grbm & (1u << 31)) != 0)
        return "gui-busy";
    return "active";
}

// Probe the firmware loader for the standard AMD GFX microcode
// blobs. AMD ships per-asic-named files (e.g. `vega10_pfp.bin`,
// `navi10_mec.bin`); a real MEC firmware loader will resolve the
// asic-specific filename from the device-id. For the v0 advisory
// probe we look up the generic basenames an operator might drop
// in — every hit is recorded in the boot log + `fwtrace show`.
//
// The five GFX-pipeline microcodes plus SDMA. Any real bring-up
// needs PFP + ME + CE (or, on newer ASICs, a single PFP + ME
// pair with the CE merged) before the CP can fetch a single
// PM4 packet. RLC owns power management; SDMA is the side-band
// DMA copy engine. None of these are loaded today — the probes
// exist so an operator dropping a blob into
// /lib/firmware/duetos/open/amd-gpu/ sees their image in the
// boot log.
// Run the shared "is it there?" probe AND the gfx-header parser
// on each blob the loader returns. The parser is freestanding and
// the FwLoad / FwRelease bracketing keeps the blob alive only for
// the parse + log window — the actual upload-time consumer (in the
// follow-on slice) will re-acquire via its own FwLoad.
void ProbeAndParseAmdBlob(const char* basename)
{
    // The shared helper logs presence and size — keep it for parity
    // with the other vendor probes.
    ProbeFirmwareBlob("amd-gpu", "[gpu/amd]", basename);

    ::duetos::core::FwLoadRequest req{};
    req.vendor = "amd-gpu";
    req.basename = basename;
    req.min_bytes = kAmdCommonFwHeaderBytes;
    req.max_bytes = kAmdMaxFwSizeBytes;
    auto fw = ::duetos::core::FwLoad(req);
    if (!fw.has_value())
        return;
    AmdGfxFwParsed parsed{};
    auto r = AmdGfxFwParse(fw.value().data, fw.value().size, &parsed);
    if (r.has_value())
    {
        AmdGfxFwLog(basename, parsed);
    }
    else
    {
        arch::SerialWrite("[gpu/amd-fw] ");
        arch::SerialWrite(basename);
        arch::SerialWrite(" rejected (reason=");
        arch::SerialWriteHex(parsed.reject_reason);
        arch::SerialWrite(")\n");
    }
    ::duetos::core::FwRelease(fw.value());
}

void ProbeFirmwareBlobs()
{
    ProbeAndParseAmdBlob("gfx_pfp.bin");
    ProbeAndParseAmdBlob("gfx_me.bin");
    ProbeAndParseAmdBlob("gfx_ce.bin");
    ProbeAndParseAmdBlob("gfx_mec.bin");
    ProbeAndParseAmdBlob("gfx_rlc.bin");
    ProbeAndParseAmdBlob("sdma.bin");
}

void LogIpBlockVersion(const char* label, const AmdIpDiscoveryTable& tbl, u16 index)
{
    if (index == kAmdIpNotPresent || index >= tbl.ip_count)
        return;
    const AmdIpBlockEntry& e = tbl.ips[index];
    arch::SerialWrite(" ");
    arch::SerialWrite(label);
    arch::SerialWrite("=");
    arch::SerialWriteHex(e.major);
    arch::SerialWrite(".");
    arch::SerialWriteHex(e.minor);
    arch::SerialWrite(".");
    arch::SerialWriteHex(e.revision);
}

void LogResolvedIpBase(const char* label, const AmdIpResolvedBlock& blk, u64 mmio_size)
{
    if (!blk.present)
        return;
    arch::SerialWrite(" ");
    arch::SerialWrite(label);
    arch::SerialWrite("=");
    arch::SerialWriteHex(blk.major);
    arch::SerialWrite(".");
    arch::SerialWriteHex(blk.minor);
    arch::SerialWrite(".");
    arch::SerialWriteHex(blk.rev);
    if (blk.num_segments > 0u)
    {
        u64 seg0_byte_off = 0u;
        if (ResolveIpRegisterByteOffset(blk, 0u, 0u, mmio_size, &seg0_byte_off).has_value())
        {
            arch::SerialWrite("@");
            arch::SerialWriteHex(seg0_byte_off);
        }
    }
}

} // namespace

void SetSafeMode(bool enabled)
{
    __atomic_store_n(&g_amd_safe_mode, enabled, __ATOMIC_RELEASE);
}

bool IsSafeMode()
{
    return __atomic_load_n(&g_amd_safe_mode, __ATOMIC_ACQUIRE) || ::duetos::drivers::gpu::IsSafeMode();
}

::duetos::core::Result<void> ProbeIpDiscovery(const GpuInfo& g, AmdIpDiscoveryTable* out, const void* mapped_tail_4k)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out = {};
    out->gc_index = kAmdIpNotPresent;
    out->sdma_index = kAmdIpNotPresent;
    out->dcn_index = kAmdIpNotPresent;
    out->psp_index = kAmdIpNotPresent;

    if (g.mmio_size < kAmdIpDiscoveryVramOffsetFromTop)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    u8 raw[kAmdIpDiscoveryMaxBytes] = {};

    if (mapped_tail_4k != nullptr)
    {
        const auto* src = static_cast<const u8*>(mapped_tail_4k);
        for (u32 i = 0u; i < kAmdIpDiscoveryMaxBytes; ++i)
            raw[i] = src[i];
        return ParseIpDiscovery(raw, kAmdIpDiscoveryMaxBytes, out);
    }

    if (!g.mmio_live || g.mmio_phys == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    const u64 tail_offset = g.mmio_size - kAmdIpDiscoveryVramOffsetFromTop;
    if (g.mmio_phys >= kAmdMaxPhysAddr || kAmdIpDiscoveryMaxBytes > (kAmdMaxPhysAddr - g.mmio_phys) ||
        tail_offset > (kAmdMaxPhysAddr - g.mmio_phys - kAmdIpDiscoveryMaxBytes))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    }

    const u64 tail_phys = g.mmio_phys + tail_offset;
    void* tail_virt = mm::MapMmio(tail_phys, kAmdIpDiscoveryMaxBytes);
    if (tail_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    // Pure read-only copy of the 4 KiB VRAM-tail window via 32-bit volatile reads.
    const auto* dwords = reinterpret_cast<const volatile u32*>(tail_virt);
    constexpr u32 kDwords = kAmdIpDiscoveryMaxBytes / 4u;
    for (u32 i = 0u; i < kDwords; ++i)
    {
        const u32 w = dwords[i];
        raw[i * 4u + 0u] = static_cast<u8>(w & 0xFFu);
        raw[i * 4u + 1u] = static_cast<u8>((w >> 8u) & 0xFFu);
        raw[i * 4u + 2u] = static_cast<u8>((w >> 16u) & 0xFFu);
        raw[i * 4u + 3u] = static_cast<u8>((w >> 24u) & 0xFFu);
    }
    mm::UnmapMmio(tail_virt, kAmdIpDiscoveryMaxBytes);

    return ParseIpDiscovery(raw, kAmdIpDiscoveryMaxBytes, out);
}

const AmdIpDiscoveryTable& LastIpDiscovery()
{
    return g_ip_discovery;
}

const AmdIpResolvedBases& LastResolvedIpBases()
{
    return g_ip_resolved;
}

void Probe(GpuInfo& g)
{
    // Safe mode (`nomodeset` / `hw-safe=1`): zero BAR5 mapping, zero MMIO
    // reads, zero VRAM-tail mapping — leave UEFI GOP untouched.
    if (IsSafeMode())
    {
        const char* family = (g.family != nullptr && g.family[0] != '\0') ? g.family : AmdGenTag(g.device_id);
        arch::SerialWrite("[gpu/amd] ");
        arch::SerialWrite(family);
        arch::SerialWrite(" safe-mode active: probe skipped (read-only GOP fallback)\n");
        return;
    }

    const bool legacy_cp_eligible = AmdAsicSupportsLegacyCpRb0(AmdClassifyAsic(g.device_id));
    void* probe_regs = nullptr;
    u64 probe_bytes = 0u;
    bool ephemeral_map = false;

    // Bind `g_mmio_regs` strictly to one verified legacy-CP-capable PCI BDF.
    // NEVER store a safety-gated ASIC (GFX11/GFX12/PreGfx9/Unknown) into
    // `g_mmio_regs` and NEVER reuse `g_mmio_regs` across differing BDFs --
    // prevents a dual-AMD AM5 system (e.g. RX 9060 XT dGPU + Raphael iGPU)
    // from aliasing legacy CP_RB0 writes into the GFX12 BAR5.
    {
        AmdLockGuard guard;
        if (legacy_cp_eligible && g_mmio_regs != nullptr && MatchesBar5Owner(g))
        {
            probe_regs = g_mmio_regs;
            probe_bytes = g_mmio_bytes;
        }
    }
    if (probe_regs == nullptr)
    {
        pci::DeviceAddress addr = {};
        addr.bus = g.bus;
        addr.device = g.device;
        addr.function = g.function;
        const pci::Bar bar5 = pci::PciReadBar(addr, 5);
        if (bar5.size == 0 || bar5.is_io)
        {
            arch::SerialWrite("[gpu/amd] BAR5 not present or I/O — driver scaffold inactive\n");
            return;
        }
        const u64 map_bytes = (bar5.size > kAmdMmioCap) ? kAmdMmioCap : bar5.size;
        void* mapped = mm::MapMmio(bar5.address, map_bytes);
        if (mapped == nullptr)
        {
            arch::SerialWrite("[gpu/amd] BAR5 map failed (MMIO arena exhausted?)\n");
            return;
        }
        probe_regs = mapped;
        probe_bytes = map_bytes;

        bool installed_primary = false;
        {
            AmdLockGuard guard;
            if (legacy_cp_eligible && g_mmio_regs == nullptr)
            {
                g_mmio_regs = mapped;
                g_mmio_phys = bar5.address;
                g_mmio_bytes = map_bytes;
                g_mmio_owner = AmdBar5Owner{true, g.bus, g.device, g.function, g.device_id};
                installed_primary = true;
            }
            else
            {
                // Safety-gated ASIC, secondary AMD controller, or concurrent Probe loser:
                // read-only ephemeral BAR5 probe, never retained in `g_mmio_regs`.
                ephemeral_map = true;
            }
        }
        if (installed_primary)
        {
            arch::SerialWrite("[gpu/amd] BAR5 mapped: phys=");
            arch::SerialWriteHex(bar5.address);
            arch::SerialWrite(" bytes=");
            arch::SerialWriteHex(map_bytes);
            arch::SerialWrite("\n");
        }
    }

    const u32 grbm = Mmio32Window(probe_regs, probe_bytes, kAmdRegGrbmStatus);
    const u64 rlc_stat_off = AmdRlcGpmStatOffset(AmdClassifyAsic(g.device_id));
    const u32 rlc = (rlc_stat_off != 0u) ? Mmio32Window(probe_regs, probe_bytes, rlc_stat_off) : 0u;
    if (ephemeral_map)
        mm::UnmapMmio(probe_regs, probe_bytes);

    arch::SerialWrite("[gpu/amd] GRBM_STATUS=");
    arch::SerialWriteHex(grbm);
    arch::SerialWrite(" (");
    arch::SerialWrite(GrbmStatusTag(grbm));
    arch::SerialWrite(")");
    if (rlc_stat_off != 0u)
    {
        arch::SerialWrite(" RLC_GPM_STAT=");
        arch::SerialWriteHex(rlc);
    }
    arch::SerialWrite("\n");

    // Stash the GRBM read so the cross-vendor diagnostic can show
    // it next to Intel's BAR0[0] and NVIDIA's PMC_BOOT_0.
    g.probe_reg = grbm;
    g.mmio_live = (grbm != 0xFFFFFFFFu);

    // Opportunistic read-only VRAM-tail IP Discovery probe.
    // Maps only a single 4 KiB page at BAR0 + BAR0_size - 64 KiB and immediately
    // unmaps it, so giant >4 GiB VRAM BARs stay completely safe.
    if (g.mmio_live && g.mmio_phys != 0u && g.mmio_size >= kAmdIpDiscoveryVramOffsetFromTop)
    {
        AmdIpDiscoveryTable local_disc = {};
        AmdIpResolvedBases local_resolved = {};
        auto disc = ProbeIpDiscovery(g, &local_disc);
        if (disc.has_value())
        {
            const auto resolved = ResolveAmdIpBases(local_disc, probe_bytes, &local_resolved);
            {
                AmdLockGuard guard;
                g_ip_discovery = local_disc;
                g_ip_resolved = resolved.has_value() ? local_resolved : AmdIpResolvedBases{};
            }

            arch::SerialWrite("[gpu/amd/ip] discovery valid dies=");
            arch::SerialWriteHex(local_disc.num_dies);
            arch::SerialWrite(" ips=");
            arch::SerialWriteHex(local_disc.ip_count);
            LogIpBlockVersion("gc", local_disc, local_disc.gc_index);
            LogIpBlockVersion("sdma", local_disc, local_disc.sdma_index);
            LogIpBlockVersion("dcn", local_disc, local_disc.dcn_index);
            LogIpBlockVersion("psp", local_disc, local_disc.psp_index);
            arch::SerialWrite("\n");

            if (resolved.has_value())
            {
                static constexpr const char* kSdmaLabels[kAmdIpMaxSdmaInstances] = {"sdma0", "sdma1", "sdma2", "sdma3"};
                arch::SerialWrite("[hw-probe] amd_ip gen=");
                arch::SerialWrite(AmdIpGfxGenName(local_resolved.gfx_gen));
                arch::SerialWrite(" bar5=");
                arch::SerialWriteHex(probe_bytes);
                LogResolvedIpBase("gc", local_resolved.gc, probe_bytes);
                for (u8 s = 0u; s < static_cast<u8>(kAmdIpMaxSdmaInstances); ++s)
                    LogResolvedIpBase(kSdmaLabels[s], local_resolved.sdma[s], probe_bytes);
                LogResolvedIpBase("dcn", local_resolved.dcn, probe_bytes);
                LogResolvedIpBase("psp", local_resolved.psp, probe_bytes);
                LogResolvedIpBase("nbio", local_resolved.nbio, probe_bytes);
                LogResolvedIpBase("smuio", local_resolved.smuio, probe_bytes);
                arch::SerialWrite("\n");
            }
        }
        else
        {
            AmdLockGuard guard;
            g_ip_discovery = local_disc;
            g_ip_resolved = {};
        }
    }

    // Firmware probes are advisory. Run them unconditionally — even
    // if the live-register read came back all-ones we still want
    // the operator to know whether they have AMD ucode files in
    // place, because the same files apply to a follow-on slice
    // that does the real firmware push.
    ProbeFirmwareBlobs();
}

::duetos::core::Result<void> Bringup(GpuInfo& g, const MmioOps* ops)
{
    KLOG_TRACE_SCOPE("drivers/gpu/amd", "Bringup");

    const char* family = (g.family != nullptr && g.family[0] != '\0') ? g.family : AmdGenTag(g.device_id);

    // P0 CRITICAL SAFETY GATE #1: hardware safe mode (`nomodeset` / `hw-safe=1`).
    // Fail closed BEFORE any DMA allocation or MMIO touch.
    if (IsSafeMode())
    {
        arch::SerialWrite("[gpu/amd] ");
        arch::SerialWrite(family);
        arch::SerialWrite(" safety-gated (read-only GOP fallback; no legacy CP_RB0 MMIO)\n");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    // P0 CRITICAL SAFETY GATE #2: fail-closed ASIC generation gate.
    // ONLY verified GFX9 / GFX10 / GFX10.3 parts may ever touch legacy SOC15
    // `mmCP_RB0_*` BAR5 offsets. RDNA 3 (GFX11), RDNA 4 (GFX12 / RX 9060 XT /
    // RX 9070), PreGfx9, and Unknown MUST fail closed with ZERO MMIO writes.
    const AmdAsicGen asic = AmdClassifyAsic(g.device_id);
    if (!AmdAsicSupportsLegacyCpRb0(asic))
    {
        arch::SerialWrite("[gpu/amd] ");
        arch::SerialWrite(family);
        arch::SerialWrite(" safety-gated (read-only GOP fallback; no legacy CP_RB0 MMIO)\n");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    const bool use_ops = (ops != nullptr);
    {
        AmdLockGuard guard;
        if (g_brought_up)
            return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};

        if (use_ops)
        {
            if (ops->read32 == nullptr || ops->write32 == nullptr || !g.mmio_live)
                return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        }
        else
        {
            if (g_mmio_regs == nullptr || !CpRb0RegsInRange(g_mmio_bytes) || !g.mmio_live || !MatchesBar5Owner(g))
                return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        }
    }

    auto reg_read = [ops, use_ops](u64 offset) -> u32
    {
        if (use_ops)
            return ops->read32(ops->ctx, offset);
        return Mmio32Locked(offset);
    };
    auto reg_write = [ops, use_ops](u64 offset, u32 value)
    {
        if (use_ops)
        {
            ops->write32(ops->ctx, offset, value);
            return;
        }
        Mmio32WriteLocked(offset, value);
    };

    // Allocate the CP ring backing outside g_amd_lock. Zone::Dma32 because
    // mmCP_RB0_BASE/_BASE_HI on GFX9..GFX10.3 can carry a 48-bit physical
    // address; staying inside Dma32 keeps the readback comparison cheap.
    auto r = mm::AllocDmaCoherent(kAmdCpRingBytes, mm::Zone::Dma32);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    const mm::DmaBuffer ring_buf = r.value();

    arch::SerialWrite("[gpu/amd] cp_ring_phys=");
    arch::SerialWriteHex(ring_buf.phys);
    arch::SerialWrite(" bytes=");
    arch::SerialWriteHex(kAmdCpRingBytes);
    arch::SerialWrite("\n");

    const u32 ring_base_lo = static_cast<u32>(ring_buf.phys >> 8u);
    const u32 ring_base_hi = static_cast<u32>(ring_buf.phys >> 40u);
    const u32 cntl = kAmdCpRbCntlSizeFor4KiB | kAmdCpRbCntlBlkszFor16Dw;
    static_assert(((kAmdCpRbCntlSizeFor4KiB | kAmdCpRbCntlBlkszFor16Dw) & kAmdCpRbCntlRptrWrEna) == 0u);

    u32 rb_base = 0u;
    u32 rb_base_hi = 0u;
    u32 rb_cntl = 0u;
    u32 rb_rptr = 0u;
    bool base_ok = false;
    bool base_hi_ok = false;
    bool cntl_ok = false;
    void* ucode_bar5 = nullptr;
    u64 ucode_bytes = 0u;
    ::duetos::core::ErrorCode init_err = ::duetos::core::ErrorCode::Ok;
    bool readback_mismatch = false;

    {
        AmdLockGuard guard;
        if (g_brought_up)
        {
            init_err = ::duetos::core::ErrorCode::AlreadyExists;
        }
        else if (!use_ops &&
                 (g_mmio_regs == nullptr || !CpRb0RegsInRange(g_mmio_bytes) || !g.mmio_live || !MatchesBar5Owner(g)))
        {
            init_err = ::duetos::core::ErrorCode::NotReady;
        }
        else
        {
            // Program CP_RB0. Sequence borrowed from amdgpu's
            // `gfx_v9_0_cp_gfx_resume`:
            //   1) Drain the ring control word before changing base.
            //   2) Program BASE_HI / BASE (bits [47:40] / [39:8] of phys addr).
            //   3) Re-enable with encoded size + block.
            // GAP: the ring base is a system physical address, while amdgpu
            // programs a GPU virtual address here -- revisit with a live GPUVM.
            reg_write(kAmdRegCpRb0Cntl, 0u);
            reg_write(kAmdRegCpRb0BaseHi, ring_base_hi);
            reg_write(kAmdRegCpRb0Base, ring_base_lo);
            reg_write(kAmdRegCpRb0Cntl, cntl);

            rb_base = reg_read(kAmdRegCpRb0Base);
            rb_base_hi = reg_read(kAmdRegCpRb0BaseHi);
            rb_cntl = reg_read(kAmdRegCpRb0Cntl);
            rb_rptr = reg_read(kAmdRegCpRb0Rptr);

            base_ok = (rb_base == ring_base_lo);
            base_hi_ok = (rb_base_hi == ring_base_hi);
            cntl_ok = (rb_cntl == cntl);

            if (!(base_ok && base_hi_ok && cntl_ok))
            {
                reg_write(kAmdRegCpRb0Cntl, 0u);
                readback_mismatch = true;
                init_err = ::duetos::core::ErrorCode::Unsupported;
            }
            else
            {
                const auto ring_init =
                    g_pm4_ring.Init(static_cast<u32*>(ring_buf.virt), static_cast<u32>(kAmdCpRingDwords));
                if (!ring_init.has_value())
                {
                    reg_write(kAmdRegCpRb0Cntl, 0u);
                    init_err = ring_init.error();
                }
                else
                {
                    g_cp_ring = ring_buf;
                    g_brought_up = true;
                    g_bringup_owner = AmdBar5Owner{true, g.bus, g.device, g.function, g.device_id};
                    g_last_fence_wptr = 0u;
                    g_cmd_ring_state = {};
                    g_cmd_ring_state.active = true;
                    g_cmd_ring_state.asic_gen = asic;
                    g_cmd_ring_state.device_id = g.device_id;
                    g_cmd_ring_state.cp_ring_phys = g_cp_ring.phys;
                    g_cmd_ring_state.cp_ring_dwords = static_cast<u32>(kAmdCpRingDwords);
                    g_cmd_ring_state.wptr_shadow = 0u;
                    g_cmd_ring_state.rptr_shadow = (rb_rptr != 0xFFFFFFFFu) ? (rb_rptr & g_pm4_ring.RingMask()) : 0u;
                    g_cmd_ring_state.sdma_plan.valid = true;
                    g_cmd_ring_state.sdma_plan.doorbell_live_allowed = true;
                    g_cmd_ring_state.sdma_plan.version = AmdSdmaVersionForAsic(asic);
                    g_cmd_ring_state.sdma_plan.instance_count = 1u;
                    g_cmd_ring_state.sdma_plan.max_copy_bytes = SdmaMaxCopyBytes(g_cmd_ring_state.sdma_plan.version);
                    g_cmd_ring_state.sdma_plan.sdma0_base_dword = 0u;
                    if (IpBasesMatchDevice(g_ip_resolved, g, asic) && g_ip_resolved.sdma_count > 0u &&
                        g_ip_resolved.sdma[0].present)
                    {
                        g_cmd_ring_state.sdma_plan.instance_count = g_ip_resolved.sdma_count;
                        g_cmd_ring_state.sdma_plan.sdma0_base_dword = g_ip_resolved.sdma[0].base_addr[0];
                        if (g_ip_resolved.sdma[0].major >= 6u)
                        {
                            g_cmd_ring_state.sdma_plan.version = AmdSdmaVersion::V6;
                            g_cmd_ring_state.sdma_plan.max_copy_bytes = kSdmaV6CopyMaxBytes;
                        }
                    }
                    ucode_bar5 = g_mmio_regs;
                    ucode_bytes = g_mmio_bytes;
                }
            }
        }
    }

    if (init_err != ::duetos::core::ErrorCode::Ok)
    {
        if (readback_mismatch)
        {
            const u32 packed_diff = (base_ok ? 0u : 0x4u) | (base_hi_ok ? 0u : 0x2u) | (cntl_ok ? 0u : 0x1u);
            KBP_PROBE_V(::duetos::debug::ProbeId::kGpuRingBringupFail, packed_diff);
            KLOG_WARN_V("drivers/gpu/amd", "CP_RB0 readback mismatch (bits: 4=base 2=base_hi 1=cntl)", packed_diff);
            KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE     wrote", ring_base_lo);
            KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE     read ", rb_base);
            KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE_HI  wrote", ring_base_hi);
            KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE_HI  read ", rb_base_hi);
            KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_CNTL     wrote", cntl);
            KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_CNTL     read ", rb_cntl);
        }
        mm::FreeDmaCoherent(ring_buf);
        return ::duetos::core::Err{init_err};
    }

    arch::SerialWrite("[gpu/amd/cp] registers programmed phys=");
    arch::SerialWriteHex(ring_buf.phys);
    arch::SerialWrite(" cntl=");
    arch::SerialWriteHex(rb_cntl);
    arch::SerialWrite(" rptr=");
    arch::SerialWriteHex(rb_rptr);
    arch::SerialWrite(" -- attempting CP microcode upload\n");
    // Direct CP microcode upload is valid for GFX9 only. Real-HW needs
    // gfx_*.bin under the open-firmware path; an incomplete set writes
    // nothing and therefore cannot reach the PM4 probe.
    const AmdCpFirmwarePath firmware_path = AmdCpFirmwarePathForFamily(family);
    if (firmware_path == AmdCpFirmwarePath::kDirectHostUpload)
    {
        if (!use_ops)
        {
            const auto ucode = AmdCpLoadMicrocode(ucode_bar5, ucode_bytes);
            AmdLockGuard guard;
            if (g_brought_up && g_mmio_regs == ucode_bar5)
            {
                g_cp_microcode_loaded = ucode.has_value();
                g_cmd_ring_state.microcode_loaded = g_cp_microcode_loaded;
            }
        }
    }
    else
    {
        arch::SerialWrite("[gpu/amd/cp] direct microcode upload gated (path=");
        arch::SerialWrite(AmdCpFirmwarePathName(firmware_path));
        arch::SerialWrite(", CP stays inert)\n");
    }
    return {};
}

bool IsBroughtUp()
{
    AmdLockGuard guard;
    return g_brought_up;
}

void* MmioRegs()
{
    AmdLockGuard guard;
    return g_mmio_regs;
}

u64 MmioBytes()
{
    AmdLockGuard guard;
    return g_mmio_bytes;
}

u64 MmioBoundFor(void* bar5)
{
    if (bar5 == nullptr)
        return 0u;
    AmdLockGuard guard;
    return (bar5 == g_mmio_regs) ? g_mmio_bytes : kAmdMmioCap;
}

AmdCommandRingState GetCommandRingState()
{
    AmdLockGuard guard;
    return g_cmd_ring_state;
}

::duetos::core::Result<void> SubmitPm4Fence(const GpuInfo& g, u64 fence_gpu_va, u64 fence_value, u64* out_seq,
                                            const MmioOps* ops)
{
    if (out_seq != nullptr)
        *out_seq = 0u;

    if (fence_gpu_va == 0u || (fence_gpu_va & 0x7ULL) != 0u)
    {
        // Preserve P0 safety-gate error precedence (Unsupported before InvalidArgument).
        AmdLockGuard guard;
        const auto gate = ValidateLiveCpSubmitGateLocked(g, ops);
        if (!gate.has_value())
            return ::duetos::core::Err{gate.error()};
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    AmdLockGuard guard;
    const auto gate = ValidateLiveCpSubmitGateLocked(g, ops);
    if (!gate.has_value())
        return ::duetos::core::Err{gate.error()};

    const bool use_ops = (ops != nullptr);
    auto reg_read = [ops, use_ops](u64 offset) -> u32
    {
        if (use_ops)
            return ops->read32(ops->ctx, offset);
        return Mmio32Locked(offset);
    };
    auto reg_write = [ops, use_ops](u64 offset, u32 value)
    {
        if (use_ops)
        {
            ops->write32(ops->ctx, offset, value);
            return;
        }
        Mmio32WriteLocked(offset, value);
    };

    SyncRingRptrAndFence(reg_read(kAmdRegCpRb0Rptr));

    // Encode 7-dword 64-bit EOP PM4_RELEASE_MEM + 1-dword PM4_NOP alignment pad
    // atomically into the wrap-safe CP ring buffer.
    const Pm4ReleaseMemPacket rel = EncodePm4ReleaseMem(AmdIpGfxGenFromAsicGen(gate.value()), fence_gpu_va, fence_value,
                                                        /*is_64bit=*/true, /*send_eop_irq=*/true);
    u32 bundle[8] = {};
    for (u32 i = 0u; i < 7u; ++i)
        bundle[i] = rel.dw[i];
    bundle[7] = EncodePm4Nop();

    const auto emit_res = g_pm4_ring.EmitRaw(bundle, 8u);
    if (!emit_res.has_value())
        return ::duetos::core::Err{emit_res.error()};

    const u32 new_wptr = g_pm4_ring.Wptr();
    mm::DmaSyncForDevice(g_cp_ring, 0u, kAmdCpRingBytes);
    reg_write(kAmdRegCpRb0Wptr, new_wptr);

    ++g_cmd_ring_state.submitted_fence_seq;
    g_last_fence_wptr = new_wptr;
    g_cmd_ring_state.wptr_shadow = new_wptr;
    g_cmd_ring_state.wrap_pad_dwords = g_pm4_ring.WrapPadDwords();
    if (out_seq != nullptr)
        *out_seq = g_cmd_ring_state.submitted_fence_seq;
    return {};
}

::duetos::core::Result<void> SubmitPm4WriteCookie(const GpuInfo& g, u64 dst_gpu_va, u32 cookie, const MmioOps* ops)
{
    AmdLockGuard guard;
    const auto gate = ValidateLiveCpSubmitGateLocked(g, ops);
    if (!gate.has_value())
        return ::duetos::core::Err{gate.error()};

    if (dst_gpu_va == 0u || (dst_gpu_va & 0x3ULL) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const bool use_ops = (ops != nullptr);
    auto reg_read = [ops, use_ops](u64 offset) -> u32
    {
        if (use_ops)
            return ops->read32(ops->ctx, offset);
        return Mmio32Locked(offset);
    };
    auto reg_write = [ops, use_ops](u64 offset, u32 value)
    {
        if (use_ops)
        {
            ops->write32(ops->ctx, offset, value);
            return;
        }
        Mmio32WriteLocked(offset, value);
    };

    SyncRingRptrAndFence(reg_read(kAmdRegCpRb0Rptr));

    const WriteDataPacket pkt = EncodePm4WriteData(dst_gpu_va, cookie);
    const auto emit_res = g_pm4_ring.EmitRaw(pkt.dw, 5u);
    if (!emit_res.has_value())
        return ::duetos::core::Err{emit_res.error()};

    const u32 new_wptr = g_pm4_ring.Wptr();
    mm::DmaSyncForDevice(g_cp_ring, 0u, kAmdCpRingBytes);
    reg_write(kAmdRegCpRb0Wptr, new_wptr);

    g_cmd_ring_state.wptr_shadow = new_wptr;
    g_cmd_ring_state.wrap_pad_dwords = g_pm4_ring.WrapPadDwords();
    return {};
}

::duetos::core::Result<void> BuildSdmaLinearCopyPlan(const GpuInfo& g, u64 src_va, u64 dst_va, u32 bytes, u64 fence_va,
                                                     u64 fence_val, u32* out_dwords, u32 cap, u32* out_count)
{
    if (out_count != nullptr)
        *out_count = 0u;
    if (out_dwords == nullptr || out_count == nullptr || bytes == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (fence_va == 0u || (fence_va & 0x3ULL) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const bool fence_64 = (fence_val > 0xFFFFFFFFULL);
    if (fence_64 && fence_va > (~0ULL - 4ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u64 bytes64 = static_cast<u64>(bytes);
    if (bytes64 > (~0ULL - src_va) || bytes64 > (~0ULL - dst_va))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    if (g.vendor_id != 0u && g.vendor_id != kVendorAmd)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    const AmdAsicGen asic = AmdClassifyAsic(g.device_id);
    AmdIpResolvedBases ip_resolved_snap = {};
    {
        AmdLockGuard guard;
        ip_resolved_snap = g_ip_resolved;
    }
    AmdSdmaVersion ver = AmdSdmaVersion::V5;
    if (IpBasesMatchDevice(ip_resolved_snap, g, asic) && ip_resolved_snap.sdma_count > 0u &&
        ip_resolved_snap.sdma[0].present)
    {
        if (ip_resolved_snap.sdma[0].major >= 6u)
            ver = AmdSdmaVersion::V6;
        else if (ip_resolved_snap.sdma[0].major >= 4u)
            ver = AmdSdmaVersion::V5;
        else
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }
    else if (asic == AmdAsicGen::Gfx11 || asic == AmdAsicGen::Gfx12)
    {
        ver = AmdSdmaVersion::V6;
    }
    else if (asic == AmdAsicGen::Gfx9 || asic == AmdAsicGen::Gfx10 || asic == AmdAsicGen::Gfx10_3)
    {
        ver = AmdSdmaVersion::V5;
    }
    else
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    const u32 max_chunk = SdmaMaxCopyBytes(ver);
    const u32 copy_chunks = ((bytes - 1u) / max_chunk) + 1u;
    const u32 fence_dwords = fence_64 ? 8u : 4u;
    const u32 needed_dwords = (copy_chunks * 7u) + fence_dwords;
    if (needed_dwords > cap)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    u32 pos = 0u;
    u32 remaining = bytes;
    u64 cur_src = src_va;
    u64 cur_dst = dst_va;
    while (remaining > 0u)
    {
        const u32 chunk = (remaining > max_chunk) ? max_chunk : remaining;
        const auto copy_pkt = EncodeSdmaCopyLinear(ver, cur_src, cur_dst, chunk);
        if (!copy_pkt.has_value())
            return ::duetos::core::Err{copy_pkt.error()};
        for (u32 i = 0u; i < 7u; ++i)
            out_dwords[pos++] = copy_pkt.value().dw[i];
        cur_src += static_cast<u64>(chunk);
        cur_dst += static_cast<u64>(chunk);
        remaining -= chunk;
    }

    if (fence_64)
    {
        const SdmaFencePacket hi_pkt =
            EncodeSdmaFence(fence_va + 4ULL, static_cast<u32>((fence_val >> 32u) & 0xFFFFFFFFULL));
        for (u32 i = 0u; i < 4u; ++i)
            out_dwords[pos++] = hi_pkt.dw[i];
    }
    const SdmaFencePacket lo_pkt = EncodeSdmaFence(fence_va, static_cast<u32>(fence_val & 0xFFFFFFFFULL));
    for (u32 i = 0u; i < 4u; ++i)
        out_dwords[pos++] = lo_pkt.dw[i];

    *out_count = pos;
    return {};
}

::duetos::core::Result<void> QueryRingPlanFromIpDiscovery(const GpuInfo& g, AmdRingPlanSummary* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out = {};
    const bool is_amd = (g.vendor_id == 0u || g.vendor_id == kVendorAmd);
    const AmdAsicGen asic = is_amd ? AmdClassifyAsic(g.device_id) : AmdAsicGen::Unknown;

    out->asic_gen = asic;
    out->ip_gfx_gen = AmdIpGfxGenFromAsicGen(asic);
    out->firmware_path = AmdCpFirmwarePathForAsic(asic);
    out->sdma_version = AmdSdmaVersionForAsic(asic);
    out->safe_mode_active = IsSafeMode();

    const bool is_psp_gen = (asic == AmdAsicGen::Gfx11 || asic == AmdAsicGen::Gfx12);
    if (out->safe_mode_active)
    {
        out->bringup_mode = AmdRingBringupMode::SafeModeBlocked;
        out->legacy_cp_rb0_allowed = false;
        out->psp_gated_ip_discovery = is_psp_gen;
    }
    else if (AmdAsicSupportsLegacyCpRb0(asic))
    {
        out->bringup_mode = AmdRingBringupMode::LegacyCpRb0;
        out->legacy_cp_rb0_allowed = true;
        out->psp_gated_ip_discovery = false;
    }
    else if (is_psp_gen)
    {
        out->bringup_mode = AmdRingBringupMode::PspGatedIpDiscovery;
        out->legacy_cp_rb0_allowed = false;
        out->psp_gated_ip_discovery = true;
    }
    else
    {
        out->bringup_mode = AmdRingBringupMode::Unsupported;
        out->legacy_cp_rb0_allowed = false;
        out->psp_gated_ip_discovery = false;
    }

    AmdIpResolvedBases ip_resolved_snap = {};
    {
        AmdLockGuard guard;
        ip_resolved_snap = g_ip_resolved;
    }
    if (IpBasesMatchDevice(ip_resolved_snap, g, asic))
    {
        out->ip_discovery_valid = true;
        if (ip_resolved_snap.gfx_gen != AmdIpGfxGen::Unknown)
            out->ip_gfx_gen = ip_resolved_snap.gfx_gen;

        if (ip_resolved_snap.gc.present)
        {
            out->gc_major = ip_resolved_snap.gc.major;
            out->gc_minor = ip_resolved_snap.gc.minor;
            out->gc_rev = ip_resolved_snap.gc.rev;
            u64 gc_off = 0u;
            if (ResolveIpRegisterByteOffset(ip_resolved_snap.gc, 0u, 0u, ip_resolved_snap.mmio_size, &gc_off)
                    .has_value())
            {
                out->gc_base_valid = true;
                out->gc_seg0_byte_offset = gc_off;
            }
        }

        if (ip_resolved_snap.sdma_count > 0u && ip_resolved_snap.sdma[0].present)
        {
            out->sdma_count = ip_resolved_snap.sdma_count;
            out->sdma_major = ip_resolved_snap.sdma[0].major;
            out->sdma_minor = ip_resolved_snap.sdma[0].minor;
            out->sdma_version = (ip_resolved_snap.sdma[0].major >= 6u) ? AmdSdmaVersion::V6 : AmdSdmaVersion::V5;
            u64 sdma_off = 0u;
            if (ResolveIpRegisterByteOffset(ip_resolved_snap.sdma[0], 0u, 0u, ip_resolved_snap.mmio_size, &sdma_off)
                    .has_value())
            {
                out->sdma_base_valid = true;
                out->sdma0_seg0_byte_offset = sdma_off;
            }
        }
    }

    return {};
}

u32 AmdCpWriteDataProbe(u32 cookie)
{
    {
        AmdLockGuard guard;
        if (IsSafeMode() || g_cp_probe_in_flight || !g_brought_up || !g_cp_microcode_loaded ||
            g_cp_ring.virt == nullptr || !g_pm4_ring.IsInitialized() || g_mmio_regs == nullptr ||
            !CpRb0RegsInRange(g_mmio_bytes) || !AmdAsicSupportsLegacyCpRb0(g_cmd_ring_state.asic_gen))
        {
            return kAmdCpProbeFailure;
        }
    }

    auto scratch_result = mm::AllocDmaCoherent(mm::kPageSize, mm::Zone::Dma32);
    if (!scratch_result.has_value())
    {
        KLOG_WARN("drivers/gpu/amd", "CP PM4 WRITE_DATA scratch allocation failed");
        return kAmdCpProbeFailure;
    }
    const mm::DmaBuffer scratch = scratch_result.value();
    auto* scratch_word = static_cast<volatile u32*>(scratch.virt);
    *scratch_word = kAmdCpProbeSentinel;
    // Publish the scratch sentinel before queuing the ring packet.
    mm::DmaSyncForDevice(scratch, 0u, sizeof(u32));

    u32 ring_mask = 0u;
    u32 new_wptr = 0u;
    bool wptr_read_failed = false;
    bool emit_failed = false;
    bool ready_to_poll = false;
    {
        AmdLockGuard guard;
        if (!IsSafeMode() && !g_cp_probe_in_flight && g_brought_up && g_cp_microcode_loaded &&
            g_cp_ring.virt != nullptr && g_pm4_ring.IsInitialized() && g_mmio_regs != nullptr &&
            CpRb0RegsInRange(g_mmio_bytes) && AmdAsicSupportsLegacyCpRb0(g_cmd_ring_state.asic_gen))
        {
            ring_mask = g_pm4_ring.RingMask();
            const u32 current_wptr_raw = Mmio32Locked(kAmdRegCpRb0Wptr);
            if (current_wptr_raw == kAmdCpProbeFailure)
            {
                wptr_read_failed = true;
            }
            else
            {
                g_pm4_ring.SetWptr(current_wptr_raw & ring_mask);
                SyncRingRptrAndFence(Mmio32Locked(kAmdRegCpRb0Rptr));

                const WriteDataPacket packet = EncodePm4WriteData(scratch.phys, cookie);
                const auto emit_res = g_pm4_ring.EmitRaw(packet.dw, 5u);
                if (!emit_res.has_value())
                {
                    emit_failed = true;
                }
                else
                {
                    new_wptr = g_pm4_ring.Wptr();
                    g_cmd_ring_state.wptr_shadow = new_wptr;
                    g_cmd_ring_state.wrap_pad_dwords = g_pm4_ring.WrapPadDwords();
                    g_cp_probe_in_flight = true;
                    mm::DmaSyncForDevice(g_cp_ring, 0u, kAmdCpRingBytes);
                    Mmio32WriteLocked(kAmdRegCpRb0Wptr, new_wptr);
                    ready_to_poll = true;
                }
            }
        }
    }

    if (!ready_to_poll)
    {
        if (wptr_read_failed)
            KLOG_WARN("drivers/gpu/amd", "CP PM4 WRITE_DATA WPTR read failed");
        else if (emit_failed)
            KLOG_WARN("drivers/gpu/amd", "CP PM4 WRITE_DATA ring emit failed");
        mm::FreeDmaCoherent(scratch);
        return kAmdCpProbeFailure;
    }

    const u64 start_ns = ::duetos::time::MonotonicNs();
    bool ring_advanced = false;
    u32 observed_rptr = kAmdCpProbeFailure;
    for (u32 iter = 0; iter < kAmdCpProbeIterationCap; ++iter)
    {
        {
            AmdLockGuard guard;
            if (!g_brought_up || g_mmio_regs == nullptr)
                break;
            const u32 rptr_raw = Mmio32Locked(kAmdRegCpRb0Rptr);
            if (rptr_raw != kAmdCpProbeFailure)
            {
                observed_rptr = rptr_raw & ring_mask;
                SyncRingRptrAndFence(observed_rptr);
                if (observed_rptr == new_wptr)
                {
                    ring_advanced = true;
                    break;
                }
            }
        }
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" ::: "memory");
#endif
        if (start_ns != 0)
        {
            const u64 now_ns = ::duetos::time::MonotonicNs();
            if (now_ns > start_ns && (now_ns - start_ns) > kAmdCpProbeTimeoutNs)
                break;
        }
    }

    if (!ring_advanced)
    {
        {
            AmdLockGuard guard;
            g_cp_probe_in_flight = false;
            // Halt the CP and disarm CP_RB0 before quarantining the scratch page.
            // Never free `scratch`: the PM4_WRITE_DATA command may still complete
            // asynchronously if the engine un-stalls, so returning the page to
            // the allocator would expose a DMA use-after-free.
            Mmio32WriteLocked(kAmdRegCpMeCntl, kAmdCpHaltAll);
            Mmio32WriteLocked(kAmdRegCpRb0Cntl, 0u);
            g_brought_up = false;
            g_cp_microcode_loaded = false;
            g_cmd_ring_state.active = false;
            g_cmd_ring_state.microcode_loaded = false;
            g_cmd_ring_state.sdma_plan.doorbell_live_allowed = false;
            g_pm4_ring.Reset();
            QuarantineDmaLocked(g_cp_ring);
            g_cp_ring = {};
            QuarantineDmaLocked(scratch);
        }
        KLOG_WARN_V("drivers/gpu/amd", "CP PM4 WRITE_DATA timeout (RPTR); CP halted, scratch quarantined",
                    observed_rptr);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP PM4 WRITE_DATA target WPTR", new_wptr);
        return kAmdCpProbeFailure;
    }

    {
        AmdLockGuard guard;
        g_cp_probe_in_flight = false;
    }

    mm::DmaSyncForCpu(scratch, 0u, sizeof(u32));
    const u32 readback = *scratch_word;
    mm::FreeDmaCoherent(scratch);
    return readback;
}

void AmdCpRingSelfTest()
{
    // Walk ALL discovered GPU records so a dual-AMD-GPU system (e.g. RX 9060 XT
    // GFX12 dGPU + Raphael GFX10.3 iGPU) evaluates every AMD device rather than
    // stopping after the first match.
    const u64 n = GpuCount();
    u64 amd_count = 0u;
    u64 legacy_count = 0u;
    const char* last_gated_family = nullptr;
    for (u64 i = 0; i < n; ++i)
    {
        // Snapshot, not Gpu(i): a driver-domain restart may drop the table mid-walk.
        GpuInfo info{};
        if (!GpuSnapshot(i, &info))
            break;
        if (info.vendor_id != kVendorAmd)
            continue;
        ++amd_count;
        if (AmdAsicSupportsLegacyCpRb0(AmdClassifyAsic(info.device_id)))
        {
            ++legacy_count;
        }
        else
        {
            last_gated_family =
                (info.family != nullptr && info.family[0] != '\0') ? info.family : AmdGenTag(info.device_id);
        }
    }
    if (amd_count == 0u)
    {
        // Typical QEMU `-vga std` / `-vga virtio` boot. Not a
        // failure — the structural sentinel CI greps for says so
        // explicitly so a regression that loses the AMD record is
        // distinguishable from a host that never had one.
        arch::SerialWrite("[gpu/amd/cp] no AMD device — skipped\n");
        return;
    }

    if (IsSafeMode())
    {
        arch::SerialWrite("[gpu/amd/cp] selftest PASS (safe-mode active; CP bringup skipped)\n");
        return;
    }

    if (legacy_count == 0u)
    {
        const char* fam = (last_gated_family != nullptr) ? last_gated_family : "amd-gated";
        arch::SerialWrite("[gpu/amd/cp] selftest PASS (");
        arch::SerialWrite(fam);
        arch::SerialWrite(" safety-gated; read-only GOP fallback)\n");
        return;
    }

    const AmdCommandRingState ring_snap = GetCommandRingState();
    if (ring_snap.active)
    {
        if (!ring_snap.microcode_loaded)
        {
            arch::SerialWrite("[gpu/amd/cp] selftest PASS (registers programmed, firmware-pending)\n");
            return;
        }

        const u32 readback = AmdCpWriteDataProbe(kAmdCpProbeCookie);
        if (readback == kAmdCpProbeCookie)
        {
            arch::SerialWrite("[gpu/amd/cp] selftest PASS (ring online, PM4 WRITE_DATA verified, "
                              "scratch=0xC0DEC0DE)\n");
            return;
        }
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, readback);
        arch::SerialWrite("[gpu/amd/cp] selftest FAIL (PM4 WRITE_DATA readback=");
        arch::SerialWriteHex(readback);
        arch::SerialWrite(")\n");
        return;
    }

    // At least one legacy-CP-eligible AMD device is present, but bring-up did
    // not converge. Fire `kBootSelftestFail` with the AMD sub-check tag.
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, /*sub-check tag*/ 0xA5Du);
    arch::SerialWrite("[gpu/amd/cp] selftest FAIL (AMD device present, CP not programmed)\n");
}

#if defined(DUETOS_HOST_TEST)
void ResetStateForTest()
{
    mm::DmaBuffer old_ring = {};
    {
        AmdLockGuard guard;
        old_ring = g_cp_ring;
        g_cp_ring = {};
        g_mmio_regs = nullptr;
        g_mmio_phys = 0u;
        g_mmio_bytes = 0u;
        g_mmio_owner = {};
        g_bringup_owner = {};
        g_pm4_ring.Reset();
        g_cmd_ring_state = {};
        g_last_fence_wptr = 0u;
        g_brought_up = false;
        g_cp_microcode_loaded = false;
        g_cp_probe_in_flight = false;
        g_ip_discovery = {};
        g_ip_resolved = {};
        for (u32 i = 0u; i < kMaxQuarantinedAmdDma; ++i)
            g_quarantined_dma[i] = {};
        g_quarantined_dma_count = 0u;
        g_quarantined_dma_overflow = 0u;
    }
    SetSafeMode(false);
    if (old_ring.virt != nullptr)
        mm::FreeDmaCoherent(old_ring);
}

u32 QuarantinedDmaCountForTest()
{
    AmdLockGuard guard;
    return g_quarantined_dma_count + g_quarantined_dma_overflow;
}
#endif

} // namespace duetos::drivers::gpu::amd
