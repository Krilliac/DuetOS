/*
 * DuetOS — AMD GFX9 CP microcode upload & the GFX10 / GFX11 / GFX12
 * generation gate. See amd_cp_ucode.h.
 *
 * Halt-mask constants proven at COMPILE time. The upload sequence is
 * gated on a live AMD BAR5 and unverified on silicon (no AMD model in
 * QEMU) — needs a real Vega card with the gfx_*.bin firmware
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
static_assert(AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx10_3) == AmdCpFirmwarePath::kMemoryIcBase,
              "GFX10.3 fetches CP ucode from memory");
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
    if (HasPrefix(family, "gfx9"))
        return AmdCpFirmwarePath::kDirectHostUpload;
    if (HasPrefix(family, "gfx10"))
        return AmdCpFirmwarePath::kMemoryIcBase;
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
    case AmdCpFirmwarePath::kMemoryIcBase:
        return "memory-ic-base";
    case AmdCpFirmwarePath::kUnsupported:
    default:
        return "unsupported";
    }
}

namespace
{

// One engine's loaded and parsed microcode image. Owns the firmware blob from
// a successful Load() until it goes out of scope; `parsed.ucode` points into it.
class EngineImage
{
  public:
    EngineImage() = default;
    ~EngineImage()
    {
        if (m_loaded)
            ::duetos::core::FwRelease(m_blob);
    }
    EngineImage(const EngineImage&) = delete;
    EngineImage& operator=(const EngineImage&) = delete;

    // Touches no hardware. False when the file is absent or malformed.
    bool Load(const char* basename)
    {
        ::duetos::core::FwLoadRequest req{};
        req.vendor = "amd-gpu";
        req.basename = basename;
        req.min_bytes = kAmdCommonFwHeaderBytes;
        req.max_bytes = 0;
        auto fw = ::duetos::core::FwLoad(req);
        if (!fw.has_value())
            return false;
        m_blob = fw.value();
        m_loaded = true;
        m_basename = basename;

        auto pr = AmdGfxFwParse(m_blob.data, static_cast<u32>(m_blob.size), &m_parsed);
        return pr.has_value() && m_parsed.valid && m_parsed.ucode != nullptr;
    }

    // Stream the payload dwords into `data_reg` (the ADDR register
    // auto-increments from `start`), then write the ucode version to
    // `addr_reg`, as amdgpu does.
    void Upload(void* bar5, u64 bar5_bytes, u64 addr_reg, u64 data_reg, u32 start) const
    {
        AmdReg32Write(bar5, bar5_bytes, addr_reg, start);
        for (u32 i = 0; i < m_parsed.ucode_dword_count; ++i)
            AmdReg32Write(bar5, bar5_bytes, data_reg, m_parsed.ucode[i]);
        AmdReg32Write(bar5, bar5_bytes, addr_reg, m_parsed.ucode_version);

        arch::SerialWrite("[gpu/amd/ucode] loaded ");
        arch::SerialWrite(m_basename);
        arch::SerialWrite(" dwords=");
        arch::SerialWriteHex(m_parsed.ucode_dword_count);
        arch::SerialWrite("\n");
    }

  private:
    ::duetos::core::FwBlob m_blob{};
    AmdGfxFwParsed m_parsed{};
    const char* m_basename = "";
    bool m_loaded = false;
};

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

    // Phase 1: have every required image in hand before the first register
    // write, as gfx_v9_0_cp_gfx_load_microcode does.
    EngineImage pfp;
    EngineImage ce;
    EngineImage me;
    if (!pfp.Load("gfx_pfp.bin") || !ce.Load("gfx_ce.bin") || !me.Load("gfx_me.bin"))
    {
        KLOG_WARN("drivers/gpu/amd", "CP microcode incomplete (need gfx_pfp/ce/me.bin) -- CP left untouched");
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    }

    // The RLC image is optional. Without it, or when its registers fall outside
    // the mapped window, the RLC keeps running whatever the platform started.
    const bool rlc_regs_in_range = AmdMmioOffsetInRange(bar5_bytes, kAmdRegRlcCntl, 4u) &&
                                   AmdMmioOffsetInRange(bar5_bytes, kAmdRegRlcGpmUcodeAddr, 4u) &&
                                   AmdMmioOffsetInRange(bar5_bytes, kAmdRegRlcGpmUcodeData, 4u);
    EngineImage rlc;
    const bool have_rlc = rlc_regs_in_range && rlc.Load("gfx_rlc.bin");

    // Phase 2: nothing below can fail, so every engine stopped here is started
    // again. Halt PFP/CE/ME before touching ucode RAM.
    AmdReg32Write(bar5, bar5_bytes, kAmdRegCpMeCntl, kAmdCpHaltAll);
    pfp.Upload(bar5, bar5_bytes, kAmdRegCpPfpUcodeAddr, kAmdRegCpPfpUcodeData, 0u);
    ce.Upload(bar5, bar5_bytes, kAmdRegCpCeUcodeAddr, kAmdRegCpCeUcodeData, 0u);
    me.Upload(bar5, bar5_bytes, kAmdRegCpMeRamWaddr, kAmdRegCpMeRamData, 0u);

    if (have_rlc)
    {
        const u32 rlc_cntl = AmdReg32(bar5, bar5_bytes, kAmdRegRlcCntl);
        AmdReg32Write(bar5, bar5_bytes, kAmdRegRlcCntl, rlc_cntl & ~kAmdRlcEnableF32);
        rlc.Upload(bar5, bar5_bytes, kAmdRegRlcGpmUcodeAddr, kAmdRegRlcGpmUcodeData, kAmdRlcGpmUcodeStart);
        AmdReg32Write(bar5, bar5_bytes, kAmdRegRlcCntl, rlc_cntl | kAmdRlcEnableF32);
    }

    // Un-halt only after every CP image is resident so the engine can never
    // fetch a partially initialized instruction RAM.
    AmdReg32Write(bar5, bar5_bytes, kAmdRegCpMeCntl, 0u);
    arch::SerialWrite("[gpu/amd/ucode] CP microcode loaded (pfp+ce+me), CP un-halted\n");
    return {};
}

::duetos::core::Result<u32> AmdCpEmitPostUcodeInitPackets(Pm4RingBuffer* ring, AmdIpGfxGen gen, u64 fence_gpu_va,
                                                          u64 fence_value, u64 ib_gpu_va, u32 ib_dwords)
{
    // Fail-closed generation gate: ONLY legacy CP_RB0 generations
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
        AmdCpFirmwarePathForFamily("gfx10-navi1x") == AmdCpFirmwarePath::kMemoryIcBase &&
        AmdCpFirmwarePathForFamily("gfx10.3-navi2x") == AmdCpFirmwarePath::kMemoryIcBase &&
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
        AmdCpFirmwarePathForAsic(AmdAsicGen::Gfx10_3) == AmdCpFirmwarePath::kMemoryIcBase &&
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
