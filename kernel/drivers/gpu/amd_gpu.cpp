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

namespace duetos::drivers::gpu::amd
{

namespace
{

struct AmdBar5Owner
{
    bool valid;
    u8 bus;
    u8 device;
    u8 function;
    u16 device_id;
};

void* g_mmio_regs = nullptr;
u64 g_mmio_phys = 0;
u64 g_mmio_bytes = 0;
AmdBar5Owner g_mmio_owner = {};
bool g_brought_up = false;
bool g_cp_microcode_loaded = false;
bool g_amd_safe_mode = false;
AmdIpDiscoveryTable g_ip_discovery = {};
AmdIpResolvedBases g_ip_resolved = {};

// The CP ring buffer is owned for the lifetime of the boot on
// success. On failure the buffer is freed before this slot is
// touched and `.virt == nullptr` remains the live state.
mm::DmaBuffer g_cp_ring = {};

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

u32 Mmio32Window(void* base, u64 bytes, u64 offset)
{
    if (base == nullptr || offset > bytes || (bytes - offset) < 4u)
        return 0xFFFFFFFFu;
    auto* p = reinterpret_cast<volatile u32*>(static_cast<u8*>(base) + offset);
    return *p;
}

u32 Mmio32(u64 offset)
{
    return Mmio32Window(g_mmio_regs, g_mmio_bytes, offset);
}

void Mmio32Write(u64 offset, u32 value)
{
    if (g_mmio_regs == nullptr || offset > g_mmio_bytes || (g_mmio_bytes - offset) < 4u)
        return;
    auto* p = reinterpret_cast<volatile u32*>(static_cast<u8*>(g_mmio_regs) + offset);
    *p = value;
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
    g_amd_safe_mode = enabled;
}

bool IsSafeMode()
{
    return g_amd_safe_mode || ::duetos::drivers::gpu::IsSafeMode();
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
    // `g_mmio_regs` and NEVER reuse `g_mmio_regs` across differing BDFs —
    // prevents a dual-AMD AM5 system (e.g. RX 9060 XT dGPU + Raphael iGPU)
    // from aliasing legacy CP_RB0 writes into the GFX12 BAR5.
    if (legacy_cp_eligible && g_mmio_regs != nullptr && MatchesBar5Owner(g))
    {
        probe_regs = g_mmio_regs;
        probe_bytes = g_mmio_bytes;
    }
    else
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

        if (legacy_cp_eligible && g_mmio_regs == nullptr)
        {
            g_mmio_regs = mapped;
            g_mmio_phys = bar5.address;
            g_mmio_bytes = map_bytes;
            g_mmio_owner = AmdBar5Owner{true, g.bus, g.device, g.function, g.device_id};
            arch::SerialWrite("[gpu/amd] BAR5 mapped: phys=");
            arch::SerialWriteHex(g_mmio_phys);
            arch::SerialWrite(" bytes=");
            arch::SerialWriteHex(g_mmio_bytes);
            arch::SerialWrite("\n");
        }
        else
        {
            // Safety-gated ASIC or secondary AMD controller: read-only
            // ephemeral BAR5 probe, never retained in `g_mmio_regs`.
            ephemeral_map = true;
        }
    }

    const u32 grbm = Mmio32Window(probe_regs, probe_bytes, kAmdRegGrbmStatus);
    const u32 rlc = Mmio32Window(probe_regs, probe_bytes, kAmdRegRlcGpmStat);
    if (ephemeral_map)
        mm::UnmapMmio(probe_regs, probe_bytes);

    arch::SerialWrite("[gpu/amd] GRBM_STATUS=");
    arch::SerialWriteHex(grbm);
    arch::SerialWrite(" (");
    arch::SerialWrite(GrbmStatusTag(grbm));
    arch::SerialWrite(") RLC_GPM_STAT=");
    arch::SerialWriteHex(rlc);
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
        g_ip_resolved = {};
        auto disc = ProbeIpDiscovery(g, &g_ip_discovery);
        if (disc.has_value())
        {
            arch::SerialWrite("[gpu/amd/ip] discovery valid dies=");
            arch::SerialWriteHex(g_ip_discovery.num_dies);
            arch::SerialWrite(" ips=");
            arch::SerialWriteHex(g_ip_discovery.ip_count);
            LogIpBlockVersion("gc", g_ip_discovery, g_ip_discovery.gc_index);
            LogIpBlockVersion("sdma", g_ip_discovery, g_ip_discovery.sdma_index);
            LogIpBlockVersion("dcn", g_ip_discovery, g_ip_discovery.dcn_index);
            LogIpBlockVersion("psp", g_ip_discovery, g_ip_discovery.psp_index);
            arch::SerialWrite("\n");

            // Pure read-only dynamic IP register base resolution (ZERO MMIO writes).
            auto resolved = ResolveAmdIpBases(g_ip_discovery, probe_bytes, &g_ip_resolved);
            if (resolved.has_value())
            {
                static constexpr const char* kSdmaLabels[kAmdIpMaxSdmaInstances] = {"sdma0", "sdma1", "sdma2", "sdma3"};
                arch::SerialWrite("[hw-probe] amd_ip gen=");
                arch::SerialWrite(AmdIpGfxGenName(g_ip_resolved.gfx_gen));
                arch::SerialWrite(" bar5=");
                arch::SerialWriteHex(probe_bytes);
                LogResolvedIpBase("gc", g_ip_resolved.gc, probe_bytes);
                for (u8 s = 0u; s < static_cast<u8>(kAmdIpMaxSdmaInstances); ++s)
                    LogResolvedIpBase(kSdmaLabels[s], g_ip_resolved.sdma[s], probe_bytes);
                LogResolvedIpBase("dcn", g_ip_resolved.dcn, probe_bytes);
                LogResolvedIpBase("psp", g_ip_resolved.psp, probe_bytes);
                LogResolvedIpBase("nbio", g_ip_resolved.nbio, probe_bytes);
                LogResolvedIpBase("smuio", g_ip_resolved.smuio, probe_bytes);
                arch::SerialWrite("\n");
            }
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

    if (g_brought_up)
        return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};

    const bool use_ops = (ops != nullptr);
    if (use_ops)
    {
        if (ops->read32 == nullptr || ops->write32 == nullptr || !g.mmio_live)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    }
    else
    {
        if (g_mmio_regs == nullptr || !g.mmio_live || !MatchesBar5Owner(g))
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    }

    auto reg_read = [ops, use_ops](u64 offset) -> u32
    {
        if (use_ops)
            return ops->read32(ops->ctx, offset);
        return Mmio32(offset);
    };
    auto reg_write = [ops, use_ops](u64 offset, u32 value)
    {
        if (use_ops)
        {
            ops->write32(ops->ctx, offset, value);
            return;
        }
        Mmio32Write(offset, value);
    };

    // Allocate the CP ring backing. Zone::Dma32 because mmCP_RB0_BASE
    // / _BASE_HI on GFX9..GFX10.3 can carry a 48-bit physical address;
    // staying inside Dma32 keeps the readback comparison cheap (the
    // high register reads 0). The frame allocator zeroes the buffer
    // so any future PM4 fetch sees `PACKET3(NOP, 0)`-style padding
    // until a real submitter overwrites it.
    auto r = mm::AllocDmaCoherent(kAmdCpRingBytes, mm::Zone::Dma32);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    g_cp_ring = r.value();

    arch::SerialWrite("[gpu/amd] cp_ring_phys=");
    arch::SerialWriteHex(g_cp_ring.phys);
    arch::SerialWrite(" bytes=");
    arch::SerialWriteHex(kAmdCpRingBytes);
    arch::SerialWrite("\n");

    // Program CP_RB0. Sequence borrowed from amdgpu's
    // `gfx_v9_0_cp_gfx_resume`:
    //   1) Drain the ring control word before changing base.
    //   2) Program BASE_HI / BASE (bits [47:40] / [39:8] of phys addr).
    //   3) Re-enable with encoded size + block + RPTR_WR_ENA.
    const u32 ring_base_lo = static_cast<u32>(g_cp_ring.phys >> 8u);
    const u32 ring_base_hi = static_cast<u32>(g_cp_ring.phys >> 40u);
    const u32 cntl = kAmdCpRbCntlSizeFor4KiB | kAmdCpRbCntlBlkszFor16Dw | kAmdCpRbCntlRptrWrEna;

    reg_write(kAmdRegCpRb0Cntl, 0u);
    reg_write(kAmdRegCpRb0BaseHi, ring_base_hi);
    reg_write(kAmdRegCpRb0Base, ring_base_lo);
    reg_write(kAmdRegCpRb0Cntl, cntl);

    // Read each register back to verify the writes stuck.
    const u32 rb_base = reg_read(kAmdRegCpRb0Base);
    const u32 rb_base_hi = reg_read(kAmdRegCpRb0BaseHi);
    const u32 rb_cntl = reg_read(kAmdRegCpRb0Cntl);
    const u32 rb_rptr = reg_read(kAmdRegCpRb0Rptr);

    const bool base_ok = (rb_base == ring_base_lo);
    const bool base_hi_ok = (rb_base_hi == ring_base_hi);
    const bool cntl_ok = (rb_cntl == cntl);

    if (!(base_ok && base_hi_ok && cntl_ok))
    {
        // Register decode failed. Disable the ring (CNTL=0) so the
        // controller isn't left half-programmed, fire the probe,
        // drop a single WARN sentinel, and free the buffer.
        reg_write(kAmdRegCpRb0Cntl, 0u);
        const u32 packed_diff = (base_ok ? 0u : 0x4u) | (base_hi_ok ? 0u : 0x2u) | (cntl_ok ? 0u : 0x1u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kGpuRingBringupFail, packed_diff);
        KLOG_WARN_V("drivers/gpu/amd", "CP_RB0 readback mismatch (bits: 4=base 2=base_hi 1=cntl)", packed_diff);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE     wrote", ring_base_lo);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE     read ", rb_base);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE_HI  wrote", ring_base_hi);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_BASE_HI  read ", rb_base_hi);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_CNTL     wrote", cntl);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP_RB0_CNTL     read ", rb_cntl);
        mm::FreeDmaCoherent(g_cp_ring);
        g_cp_ring = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    g_brought_up = true;
    arch::SerialWrite("[gpu/amd/cp] registers programmed phys=");
    arch::SerialWriteHex(g_cp_ring.phys);
    arch::SerialWrite(" cntl=");
    arch::SerialWriteHex(rb_cntl);
    arch::SerialWrite(" rptr=");
    arch::SerialWriteHex(rb_rptr);
    arch::SerialWrite(" — attempting CP microcode upload\n");
    // Direct CP microcode upload is valid for GFX9/GFX10 only. Real-HW
    // needs gfx_*.bin under the open-firmware path; an incomplete load
    // leaves CP_ME_CNTL halted and therefore cannot reach the PM4 probe.
    const AmdCpFirmwarePath firmware_path = AmdCpFirmwarePathForFamily(family);
    if (firmware_path == AmdCpFirmwarePath::kDirectHostUpload)
    {
        if (!use_ops)
        {
            const auto ucode = AmdCpLoadMicrocode(MmioRegs());
            g_cp_microcode_loaded = ucode.has_value();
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
    return g_brought_up;
}

void* MmioRegs()
{
    return g_mmio_regs;
}

u32 AmdCpWriteDataProbe(u32 cookie)
{
    if (!g_brought_up || !g_cp_microcode_loaded || g_cp_ring.virt == nullptr || g_mmio_regs == nullptr)
        return kAmdCpProbeFailure;

    auto scratch_result = mm::AllocDmaCoherent(mm::kPageSize, mm::Zone::Dma32);
    if (!scratch_result.has_value())
    {
        KLOG_WARN("drivers/gpu/amd", "CP PM4 WRITE_DATA scratch allocation failed");
        return kAmdCpProbeFailure;
    }
    const mm::DmaBuffer scratch = scratch_result.value();
    auto* scratch_word = static_cast<volatile u32*>(scratch.virt);
    *scratch_word = kAmdCpProbeSentinel;

    u32* ring = static_cast<u32*>(g_cp_ring.virt);
    const u32 ring_dwords = static_cast<u32>(kAmdCpRingDwords);
    const u32 ring_mask = ring_dwords - 1u;
    const u32 current_wptr_raw = Mmio32(kAmdRegCpRb0Wptr);
    if (current_wptr_raw == kAmdCpProbeFailure)
    {
        KLOG_WARN("drivers/gpu/amd", "CP PM4 WRITE_DATA WPTR read failed");
        mm::FreeDmaCoherent(scratch);
        return kAmdCpProbeFailure;
    }
    const u32 current_wptr = current_wptr_raw & ring_mask;
    u32 packet_offset = current_wptr;
    constexpr u32 kPacketDwords = sizeof(WriteDataPacket) / sizeof(u32);
    static_assert(kPacketDwords == 5, "WRITE_DATA probe packet size");

    if (packet_offset + kPacketDwords > ring_dwords)
    {
        // A type-3 NOP is one dword. Pad to the end so the CP can wrap
        // without decoding the tail of a split WRITE_DATA packet.
        while (packet_offset < ring_dwords)
            ring[packet_offset++] = EncodePacket3(kPacket3Nop, 0);
        packet_offset = 0;
    }

    const WriteDataPacket packet = EncodeWriteData(scratch.phys, cookie);
    for (u32 i = 0; i < kPacketDwords; ++i)
        ring[packet_offset + i] = packet.dw[i];
    const u32 new_wptr = (packet_offset + kPacketDwords) & ring_mask;

    // Publish the scratch sentinel before the ring packet, then publish
    // the packet before the MMIO doorbell. The ring and scratch are both
    // DMA-coherent, but retain the barriers for non-coherent future ports.
    mm::DmaSyncForDevice(scratch, 0, sizeof(u32));
    mm::DmaSyncForDevice(g_cp_ring, 0, kAmdCpRingBytes);
    Mmio32Write(kAmdRegCpRb0Wptr, new_wptr);

    const u64 start_ns = ::duetos::time::MonotonicNs();
    bool ring_advanced = false;
    u32 observed_rptr = kAmdCpProbeFailure;
    for (u32 iter = 0; iter < kAmdCpProbeIterationCap; ++iter)
    {
        observed_rptr = Mmio32(kAmdRegCpRb0Rptr) & ring_mask;
        if (observed_rptr == new_wptr)
        {
            ring_advanced = true;
            break;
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
        KLOG_WARN_V("drivers/gpu/amd", "CP PM4 WRITE_DATA timeout (RPTR)", observed_rptr);
        KLOG_DEBUG_V("drivers/gpu/amd", "CP PM4 WRITE_DATA target WPTR", new_wptr);
        mm::FreeDmaCoherent(scratch);
        return kAmdCpProbeFailure;
    }

    mm::DmaSyncForCpu(scratch, 0, sizeof(u32));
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
        const GpuInfo& info = Gpu(i);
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

    if (IsBroughtUp())
    {
        if (!g_cp_microcode_loaded)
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
    if (g_cp_ring.virt != nullptr)
    {
        mm::FreeDmaCoherent(g_cp_ring);
        g_cp_ring = {};
    }
    g_mmio_regs = nullptr;
    g_mmio_phys = 0u;
    g_mmio_bytes = 0u;
    g_mmio_owner = {};
    g_brought_up = false;
    g_cp_microcode_loaded = false;
    g_amd_safe_mode = false;
    g_ip_discovery = {};
    g_ip_resolved = {};
}
#endif

} // namespace duetos::drivers::gpu::amd
