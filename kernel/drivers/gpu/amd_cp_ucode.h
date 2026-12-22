#pragma once

#include "drivers/gpu/amd_gpu_cmds.h"
#include "drivers/gpu/gpu.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD GFX9 CP microcode upload, and the generation gate that
 * refuses it on GFX10 (no CP_*_IC_BASE path yet) and GFX11/GFX12
 * (PSP-mediated only). The amd_gpu CP ring is programmed
 * but inert until PFP/CE/ME microcode is loaded; a partial image set
 * remains halted rather than being released into the ring.
 *
 * GFX9 parts take host-streamed microcode through the mmCP_*_UCODE_DATA
 * register pairs -- no PSP. GFX10 / GFX10.3 keep the CP images in memory
 * (mmCP_*_IC_BASE) and stream only the jump table, so the GFX9 stream is
 * refused there until that path exists. GFX11 (RDNA 3) and GFX12 (RDNA 4 /
 * RX 9060 XT) ship signed RS64 microcode and MUST take the PSP-mediated
 * firmware path -- this gate guarantees direct host MMIO upload is NEVER
 * attempted on them.
 *
 * Register byte offsets come from Soc15Byte below, checked against Linux
 * v6.12 gc_9_0_offset.h and vega10_ip_offset.h. The halt-mask constants are
 * proven at compile time; the upload itself is gated on a live AMD BAR5 and
 * is UNVERIFIED on silicon (no AMD model in QEMU) -- it needs a real Vega
 * card.
 */

namespace duetos::drivers::gpu::amd
{

/// SOC15 register address: BAR5 byte offset of dword register `dword` in the
/// IP-block segment that starts at dword `segment_base`.
constexpr u64 Soc15Byte(u64 segment_base, u64 dword)
{
    return (segment_base + dword) * 4u;
}

// GC segment bases in dwords (vega10_ip_offset.h / navi10_ip_offset.h /
// sienna_cichlid_ip_offset.h). Segment 1 is the same on all three.
inline constexpr u64 kAmdGcSeg0Gfx9 = 0x2000;
inline constexpr u64 kAmdGcSeg0Gfx10 = 0x1260;
inline constexpr u64 kAmdGcSeg1 = 0xA000;

// Ucode-upload registers (BAR5 byte offsets). The CP and RLC_CNTL ones are the
// same on GFX9 and GFX10. RLC_GPM_UCODE_* is GFX9 only: GFX10 moved the pair to
// dwords 0x5B61 / 0x5B62.
inline constexpr u64 kAmdRegCpPfpUcodeAddr = Soc15Byte(kAmdGcSeg1, 0x5814);
inline constexpr u64 kAmdRegCpPfpUcodeData = Soc15Byte(kAmdGcSeg1, 0x5815);
inline constexpr u64 kAmdRegCpMeRamWaddr = Soc15Byte(kAmdGcSeg1, 0x5816);
inline constexpr u64 kAmdRegCpMeRamData = Soc15Byte(kAmdGcSeg1, 0x5817);
inline constexpr u64 kAmdRegCpCeUcodeAddr = Soc15Byte(kAmdGcSeg1, 0x5818);
inline constexpr u64 kAmdRegCpCeUcodeData = Soc15Byte(kAmdGcSeg1, 0x5819);
inline constexpr u64 kAmdRegCpMeCntl = Soc15Byte(kAmdGcSeg0Gfx9, 0x01B6);
inline constexpr u64 kAmdRegRlcCntl = Soc15Byte(kAmdGcSeg1, 0x4C00);
inline constexpr u64 kAmdRegRlcGpmUcodeAddr = Soc15Byte(kAmdGcSeg1, 0x583C);
inline constexpr u64 kAmdRegRlcGpmUcodeData = Soc15Byte(kAmdGcSeg1, 0x583D);

static_assert(kAmdRegCpMeCntl == 0x86D8 && kAmdRegCpMeCntl == Soc15Byte(kAmdGcSeg0Gfx10, 0x0F56),
              "CP_ME_CNTL has one address on GFX9 and GFX10");
static_assert(kAmdRegCpPfpUcodeAddr == 0x3E050 && kAmdRegCpMeRamWaddr == 0x3E058 && kAmdRegCpCeUcodeAddr == 0x3E060);
static_assert(kAmdRegRlcCntl == 0x3B000 && kAmdRegRlcGpmUcodeAddr == 0x3E0F0);

// amdgpu RLCG_UCODE_LOADING_START_ADDRESS: the RLC image does not start at 0.
inline constexpr u32 kAmdRlcGpmUcodeStart = 0x2000u;

// CP_ME_CNTL halt bits (gc_9_0_sh_mask.h). Halt = set the bit; the CP
// must be halted (all three) before microcode upload, un-halted after.
inline constexpr u32 kAmdCeHalt = 1u << 24;                                 // 0x01000000
inline constexpr u32 kAmdPfpHalt = 1u << 26;                                // 0x04000000
inline constexpr u32 kAmdMeHalt = 1u << 28;                                 // 0x10000000
inline constexpr u32 kAmdCpHaltAll = kAmdCeHalt | kAmdPfpHalt | kAmdMeHalt; // 0x15000000
inline constexpr u32 kAmdRlcEnableF32 = 1u << 0;                            // RLC_CNTL.RLC_ENABLE_F32

// Generation-specific CP firmware policy. GFX9 exposes the images that this
// driver can stream directly. GFX10.x fetches them from memory. GFX11 (RDNA 3)
// and GFX12 (RDNA 4 / RX 9060 XT) images are signed and require
// PSP-mediated loading (never direct host MMIO upload). Unknown
// families stay explicitly unsupported rather than being treated as
// direct-upload or PSP-capable by accident.
enum class AmdCpFirmwarePath : u8
{
    kDirectHostUpload = 0,
    kPspMediated = 1,
    kPspRequired = kPspMediated, // backwards-compatible alias
    kUnsupported = 2,
    // GAP: CP_*_IC_BASE loading (images in GPU-visible memory plus a streamed
    // jump table) is not implemented -- revisit with a live GPUVM and a Navi card.
    kMemoryIcBase = 3,
};

/// Classify the CP firmware path without touching hardware or parsing
/// an image. This is the single generation gate used by Bringup and
/// the boot self-test.
AmdCpFirmwarePath AmdCpFirmwarePathForFamily(const char* family);

/// Classify the CP firmware path directly from `AmdAsicGen`.
/// Fail-closed: only GFX9 takes direct host upload; GFX10/GFX10.3 need the
/// memory (IC_BASE) path; GFX11/GFX12 require PSP mediation; PreGfx9/Unknown
/// stay unsupported.
constexpr AmdCpFirmwarePath AmdCpFirmwarePathForAsic(AmdAsicGen asic)
{
    switch (asic)
    {
    case AmdAsicGen::Gfx9:
        return AmdCpFirmwarePath::kDirectHostUpload;
    case AmdAsicGen::Gfx10:
    case AmdAsicGen::Gfx10_3:
        return AmdCpFirmwarePath::kMemoryIcBase;
    case AmdAsicGen::Gfx11:
    case AmdAsicGen::Gfx12:
        return AmdCpFirmwarePath::kPspMediated;
    case AmdAsicGen::PreGfx9:
    case AmdAsicGen::Unknown:
    default:
        return AmdCpFirmwarePath::kUnsupported;
    }
}

/// Stable diagnostic label for the generation gate.
const char* AmdCpFirmwarePathName(AmdCpFirmwarePath path);

/// Encode and atomically emit the post-microcode-upload CP ring initialization
/// packet sequence (leading `PM4_NOP` + optional `PM4_INDIRECT_BUFFER` +
/// 64-bit EOP `PM4_RELEASE_MEM`) into `ring` via `amd_gpu_cmds` encoders.
///
/// Fail-closed: ONLY legacy CP_RB0 generations (`Gfx9`, `Gfx10`, `Gfx10_3`)
/// are accepted; `Gfx11`, `Gfx12`, and `Unknown` return `ErrorCode::Unsupported`
/// with zero ring mutations. Returns total dwords written (including any wrap
/// NOP padding) on success.
::duetos::core::Result<u32> AmdCpEmitPostUcodeInitPackets(Pm4RingBuffer* ring, AmdIpGfxGen gen, u64 fence_gpu_va,
                                                          u64 fence_value, u64 ib_gpu_va = 0u, u32 ib_dwords = 0u);

// Load and parse PFP/CE/ME (+ RLC if present) first, and only then halt the
// CP, stream the images through the *_UCODE_DATA registers (ADDR
// auto-increments; trailing version write per engine) and un-halt. If a
// required image is missing or malformed nothing is written at all, so the CP
// and the RLC stay as the platform firmware left them.
// `bar5_bytes` is the actual mapped byte size of `bar5`; every required
// register offset is validated before any MMIO write (fail-closed with
// `ErrorCode::BufferTooSmall` if the BAR5 window is too small).
// Returns Ok iff PFP+CE+ME loaded; Err{NotFound} if a required image
// is missing. GFX9 only: the caller gates on `AmdCpFirmwarePath`.
::duetos::core::Result<void> AmdCpLoadMicrocode(void* bar5, u64 bar5_bytes);

// Pure boot self-test of the halt-mask constants and generation gate.
// Device-independent; PASSes under QEMU. Emits `[gpu/amd/ucode] selftest PASS`.
void AmdCpUcodeSelfTest();

} // namespace duetos::drivers::gpu::amd
