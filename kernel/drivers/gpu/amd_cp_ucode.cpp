/*
 * DuetOS — AMD GFX9/GFX10 CP microcode upload & GFX11/GFX12 PSP
 * mediation gate. See amd_cp_ucode.h.
 *
 * Halt-mask constants proven at COMPILE time. The upload sequence is
 * gated on a live AMD BAR5 and unverified on silicon (no AMD model in
 * QEMU) — needs a real Vega/Navi card with the gfx_*.bin firmware
 * present under the open-firmware path.
 */

#include "drivers/gpu/amd_cp_ucode.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/gpu/amd_gpu.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"

namespace duetos::drivers::gpu::amd
{

static_assert(kAmdCeHalt == 0x01000000u, "CE_HALT");
static_assert(kAmdPfpHalt == 0x04000000u, "PFP_HALT");
static_assert(kAmdMeHalt == 0x10000000u, "ME_HALT");
static_assert(kAmdCpHaltAll == 0x15000000u, "CP halt-all (ME|PFP|CE)");
static_assert(AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx9) == AmdCpFirmwarePath::kDirectHostUpload, "GFX9 direct ucode");
static_assert(AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx10_3) == AmdCpFirmwarePath::kDirectHostUpload,
              "GFX10.3 direct ucode");
static_assert(AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx11) == AmdCpFirmwarePath::kPspMediated, "GFX11 PSP-gated");
static_assert(AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx12) == AmdCpFirmwarePath::kPspMediated, "GFX12 PSP-gated");
static_assert(AmdCpFirmwarePathForAsic(AmdAsicGen::Unknown) == AmdCpFirmwarePath::kUnsupported, "Unknown unsupported");

namespace
{

// Match a literal prefix without indexing beyond a short C string. The
// generation tags are supplied by the PCI classifier, but this helper keeps
// the public gate safe for malformed or synthetic callers too.
bool HasPrefix(const char* value, const char* prefix)
{
    if (value == nullptr || prefix == nullptr)
        return false;
    while (*prefix != '\0')
    {
        if (*value == '\0' || *value != *prefix)
            return false;
        ++value;
        ++prefix;
    }
    return true;
}

} // namespace

AmdCpFirmwarePath AmdCpFirmwarePathForFamily(const char* family)
{
    // The family tags are deliberately coarse strings from AmdGenTag:
    // gfx9-*, gfx10-* / gfx10.3-*, gfx11-* (RDNA 3), and gfx12-* /
    // gfx1200 / gfx1201 (RDNA 4 / RX 9060 XT). Keep this parser narrow
    // so a future GFX generation cannot silently enter an old direct
    // host MMIO upload path.
    if (HasPrefix(family, "gfx9") || HasPrefix(family, "gfx10"))
        return AmdCpFirmwarePath::kDirectHostUpload;
    if (HasPrefix(family, "gfx11") || HasPrefix(family, "gfx12"))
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

namespace
{

// Load one engine's microcode: FwLoad + AmdGfxFwParse, then stream the
// payload dwords into `data_reg` (the ADDR register auto-increments
// from 0), and write the trailing ucode version to `addr_reg`.
bool LoadEngine(void* bar5, u64 bar5_bytes, const char* basename, u64 addr_reg, u64 data_reg)
{
    if (!AmdMmioOffsetInRange(bar5_bytes, addr_reg, 4u) || !AmdMmioOffsetInRange(bar5_bytes, data_reg, 4u))
        return false;

    ::duetos::core::FwLoadRequest req{};
    req.vendor = "amd-gpu";
    req.basename = basename;
    req.min_bytes = kAmdCommonFwHeaderBytes;
    req.max_bytes = 0;
    auto fw = ::duetos::core::FwLoad(req);
    if (!fw.has_value())
        return false;

    AmdGfxFwParsed parsed{};
    auto pr = AmdGfxFwParse(fw.value().data, static_cast<u32>(fw.value().size), &parsed);
    if (!pr.has_value() || !parsed.valid || parsed.ucode == nullptr)
    {
        ::duetos::core::FwRelease(fw.value());
        return false;
    }

    AmdReg32Write(bar5, bar5_bytes, addr_reg, 0u);
    for (u32 i = 0; i < parsed.ucode_dword_count; ++i)
        AmdReg32Write(bar5, bar5_bytes, data_reg, parsed.ucode[i]);
    AmdReg32Write(bar5, bar5_bytes, addr_reg, parsed.ucode_version); // documented trailing version write

    arch::SerialWrite("[gpu/amd/ucode] loaded ");
    arch::SerialWrite(basename);
    arch::SerialWrite(" dwords=");
    arch::SerialWriteHex(parsed.ucode_dword_count);
    arch::SerialWrite("\n");
    ::duetos::core::FwRelease(fw.value());
    return true;
}

} // namespace

::duetos::core::Result<void> AmdCpLoadMicrocode(void* bar5, u64 bar5_bytes)
{
    if (bar5 == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    // Fail closed before any MMIO access if the mapped BAR5 aperture does not
    // cover every required CP microcode control/upload register.
    const bool required_regs_in_range = AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpMeCntl, 4u) &&
                                        AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpPfpUcodeAddr, 4u) &&
                                        AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpPfpUcodeData, 4u) &&
                                        AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpCeUcodeAddr, 4u) &&
                                        AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpCeUcodeData, 4u) &&
                                        AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpMeRamWaddr, 4u) &&
                                        AmdMmioOffsetInRange(bar5_bytes, kAmdRegCpMeRamData, 4u);
    if (!required_regs_in_range)
    {
        KLOG_WARN_V("drivers/gpu/amd", "BAR5 too small for CP microcode upload (bytes)", bar5_bytes);
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
    }

    // Halt PFP/CE/ME before touching ucode RAM.
    AmdReg32Write(bar5, bar5_bytes, kAmdRegCpMeCntl, kAmdCpHaltAll);

    const bool pfp = LoadEngine(bar5, bar5_bytes, "gfx_pfp.bin", kAmdRegCpPfpUcodeAddr, kAmdRegCpPfpUcodeData);
    const bool ce = LoadEngine(bar5, bar5_bytes, "gfx_ce.bin", kAmdRegCpCeUcodeAddr, kAmdRegCpCeUcodeData);
    const bool me = LoadEngine(bar5, bar5_bytes, "gfx_me.bin", kAmdRegCpMeRamWaddr, kAmdRegCpMeRamData);

    // RLC (optional for the CP-alive gate): disable F32, load, and only
    // re-enable it after all required CP images are present. Skip cleanly if
    // the RLC register range falls outside the mapped BAR5 window.
    const bool rlc_regs_in_range = AmdMmioOffsetInRange(bar5_bytes, kAmdRegRlcCntl, 4u) &&
                                   AmdMmioOffsetInRange(bar5_bytes, kAmdRegRlcGpmUcodeAddr, 4u) &&
                                   AmdMmioOffsetInRange(bar5_bytes, kAmdRegRlcGpmUcodeData, 4u);
    u32 rlc_cntl = 0u;
    bool rlc = false;
    if (rlc_regs_in_range)
    {
        rlc_cntl = AmdReg32(bar5, bar5_bytes, kAmdRegRlcCntl);
        AmdReg32Write(bar5, bar5_bytes, kAmdRegRlcCntl, rlc_cntl & ~kAmdRlcEnableF32);
        rlc = LoadEngine(bar5, bar5_bytes, "gfx_rlc.bin", kAmdRegRlcGpmUcodeAddr, kAmdRegRlcGpmUcodeData);
    }

    if (pfp && ce && me)
    {
        if (rlc && rlc_regs_in_range)
            AmdReg32Write(bar5, bar5_bytes, kAmdRegRlcCntl, rlc_cntl | kAmdRlcEnableF32);
        // Un-halt only after every required CP image is resident so the
        // engine can never fetch a partially initialized instruction RAM.
        AmdReg32Write(bar5, bar5_bytes, kAmdRegCpMeCntl, 0u);
        arch::SerialWrite("[gpu/amd/ucode] CP microcode loaded (pfp+ce+me), CP un-halted\n");
        return {};
    }
    KLOG_WARN("drivers/gpu/amd", "CP microcode incomplete (missing gfx_pfp/ce/me.bin) -- CP stays inert");
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}

::duetos::core::Result<u32> AmdCpEmitPostUcodeInitPackets(Pm4RingBuffer* ring, AmdIpGfxGen gen, u64 fence_gpu_va,
                                                          u64 fence_value, u64 ib_gpu_va, u32 ib_dwords)
{
    // Fail-closed generation gate: ONLY direct-host-upload generations
    // (GFX9 / GFX10 / GFX10.3) may emit direct CP_RB0 post-ucode init packets.
    // GFX11 / GFX12 remain PSP-gated until [hw-probe] recon validates offsets.
    if (gen != AmdIpGfxGen::Gfx9 && gen != AmdIpGfxGen::Gfx10 && gen != AmdIpGfxGen::Gfx10_3)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    if (ring == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!ring->IsInitialized())
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (fence_gpu_va == 0u || (fence_gpu_va & 0x7ULL) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const bool has_ib = (ib_gpu_va != 0u || ib_dwords != 0u);
    if (has_ib)
    {
        if (ib_gpu_va == 0u || ib_dwords == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (ib_dwords > kPm4IbSizeMask)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    }

    u32 bundle[12] = {};
    u32 count = 0u;

    // Leading single-dword PM4 NOP marker.
    bundle[count++] = EncodePm4Nop();

    // Optional IB1 kick for post-ucode constant/state initialization.
    if (has_ib)
    {
        const Pm4IndirectBufferPacket ib =
            EncodePm4IndirectBuffer(ib_gpu_va, ib_dwords, /*vmid=*/0u, /*chain=*/false, /*valid=*/true);
        for (u32 i = 0u; i < 4u; ++i)
            bundle[count++] = ib.dw[i];
    }

    // 64-bit EOP RELEASE_MEM fence with generation-appropriate cache flush/inv.
    const Pm4ReleaseMemPacket rel =
        EncodePm4ReleaseMem(gen, fence_gpu_va, fence_value, /*is_64bit=*/true, /*send_eop_irq=*/true);
    for (u32 i = 0u; i < 7u; ++i)
        bundle[count++] = rel.dw[i];

    return ring->EmitRaw(bundle, count);
}

void AmdCpUcodeSelfTest()
{
    const bool halt_masks_ok = kAmdCpHaltAll == 0x15000000u && kAmdCeHalt == 0x01000000u &&
                               kAmdPfpHalt == 0x04000000u && kAmdMeHalt == 0x10000000u;
    const bool generation_gate_ok =
        AmdCpFirmwarePathForFamily("gfx9-raven") == AmdCpFirmwarePath::kDirectHostUpload &&
        AmdCpFirmwarePathForFamily("gfx10-navi1x") == AmdCpFirmwarePath::kDirectHostUpload &&
        AmdCpFirmwarePathForFamily("gfx10.3-navi2x") == AmdCpFirmwarePath::kDirectHostUpload &&
        AmdCpFirmwarePathForFamily("gfx11-navi3x") == AmdCpFirmwarePath::kPspMediated &&
        AmdCpFirmwarePathForFamily("gfx12-navi4x") == AmdCpFirmwarePath::kPspMediated &&
        AmdCpFirmwarePathForFamily("gfx12-rdna4") == AmdCpFirmwarePath::kPspMediated &&
        AmdCpFirmwarePathForFamily("gfx1200") == AmdCpFirmwarePath::kPspMediated &&
        AmdCpFirmwarePathForFamily("amd-pre-gfx9-or-unknown") == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForFamily(nullptr) == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForFamily("") == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForFamily("g") == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForFamily("gf") == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForFamily("gfx") == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForFamily("gfx1") == AmdCpFirmwarePath::kUnsupported &&
        AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx10_3) == AmdCpFirmwarePath::kDirectHostUpload &&
        AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx11) == AmdCpFirmwarePath::kPspMediated &&
        AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx12) == AmdCpFirmwarePath::kPspMediated &&
        AmdCpFirmwarePathForAsic(AmdAsicGen::Unknown) == AmdCpFirmwarePath::kUnsupported;

    // Verify post-ucode PM4 ring packet wiring (NOP + IB + RELEASE_MEM) and
    // strict fail-closed rejection on GFX11/GFX12.
    u32 ring_storage[32] = {};
    Pm4RingBuffer ring{};
    bool pm4_wiring_ok = ring.Init(ring_storage, 32u).has_value();
    const auto g12_rej = AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx12, 0x1000ULL, 1ULL);
    const auto g11_rej = AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx11, 0x1000ULL, 1ULL);
    pm4_wiring_ok = pm4_wiring_ok && !g12_rej.has_value() &&
                    g12_rej.error() == ::duetos::core::ErrorCode::Unsupported && !g11_rej.has_value() &&
                    g11_rej.error() == ::duetos::core::ErrorCode::Unsupported && ring.Wptr() == 0u;
    const auto emit_ok = AmdCpEmitPostUcodeInitPackets(&ring, AmdIpGfxGen::Gfx10_3, 0x2000ULL, 0x42ULL, 0x8000ULL, 16u);
    pm4_wiring_ok = pm4_wiring_ok && emit_ok.has_value() && emit_ok.value() == 12u && ring.Wptr() == 12u &&
                    ring_storage[0] == EncodePm4Nop() && ring_storage[1] == EncodePacket3(kPacket3IndirectBuffer, 2u) &&
                    ring_storage[5] == EncodePacket3(kPacket3ReleaseMem, 5u);

    if (halt_masks_ok && generation_gate_ok && pm4_wiring_ok)
    {
        arch::SerialWrite("[gpu/amd/ucode] selftest PASS (CP halt masks + generation firmware gate)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4155u /* 'AU' */);
    arch::SerialWrite("[gpu/amd/ucode] selftest FAIL (halt masks or generation firmware gate)\n");
}

} // namespace duetos::drivers::gpu::amd
