#pragma once

#include "drivers/gpu/amd_gpu_cmds.h"
#include "drivers/gpu/gpu.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD GFX9/GFX10 CP microcode upload (and GFX11/GFX12
 * PSP-mediation generation gate). The amd_gpu CP ring is programmed
 * but inert until PFP/CE/ME microcode is loaded; a partial image set
 * remains halted rather than being released into the ring.
 *
 * GFX9 / GFX10 / GFX10.3 ship UNSIGNED microcode that the host streams
 * directly through the mmCP_*_UCODE_DATA register pairs — no PSP.
 * GFX11 (RDNA 3) and GFX12 (RDNA 4 / RX 9060 XT) ship signed RS64
 * microcode and MUST take the PSP-mediated firmware path — this gate
 * guarantees direct host MMIO upload is NEVER attempted on GFX11/GFX12.
 *
 * Register byte offsets are BAR5 = (GC_seg_base + dword_offset) * 4
 * (SOC15; Vega10 seg0=0x2000, seg1=0xA000), verified against
 * gc_9_0_offset.h (2026-05-29). The halt-mask constants are proven at
 * compile time; the upload itself is gated on a live AMD BAR5 and is
 * UNVERIFIED on silicon (no AMD model in QEMU) — it needs a real
 * Vega/Navi card.
 */

namespace duetos::drivers::gpu::amd
{

// Ucode-upload registers (BAR5 byte offsets, GFX9).
inline constexpr u64 kAmdRegCpPfpUcodeAddr = 0x5C050;  // dword 0x5814, seg1
inline constexpr u64 kAmdRegCpPfpUcodeData = 0x5C054;  // dword 0x5815
inline constexpr u64 kAmdRegCpCeUcodeAddr = 0x5C060;   // dword 0x5818
inline constexpr u64 kAmdRegCpCeUcodeData = 0x5C064;   // dword 0x5819
inline constexpr u64 kAmdRegCpMeRamWaddr = 0x5C058;    // dword 0x5816
inline constexpr u64 kAmdRegCpMeRamData = 0x5C05C;     // dword 0x5817
inline constexpr u64 kAmdRegCpMeCntl = 0x86D8;         // dword 0x01B6, seg0
inline constexpr u64 kAmdRegRlcCntl = 0x53000;         // dword 0x4C00, seg1
inline constexpr u64 kAmdRegRlcGpmUcodeAddr = 0x5C0F0; // dword 0x583C
inline constexpr u64 kAmdRegRlcGpmUcodeData = 0x5C0F4; // dword 0x583D

// CP_ME_CNTL halt bits (gc_9_0_sh_mask.h). Halt = set the bit; the CP
// must be halted (all three) before microcode upload, un-halted after.
inline constexpr u32 kAmdCeHalt = 1u << 24;                                 // 0x01000000
inline constexpr u32 kAmdPfpHalt = 1u << 26;                                // 0x04000000
inline constexpr u32 kAmdMeHalt = 1u << 28;                                 // 0x10000000
inline constexpr u32 kAmdCpHaltAll = kAmdCeHalt | kAmdPfpHalt | kAmdMeHalt; // 0x15000000
inline constexpr u32 kAmdRlcEnableF32 = 1u << 0;                            // RLC_CNTL.RLC_ENABLE_F32

// Generation-specific CP firmware policy. GFX9/GFX10.x expose the
// unsigned images that this driver can stream directly. GFX11 (RDNA 3)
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
};

/// Classify the CP firmware path without touching hardware or parsing
/// an image. This is the single generation gate used by Bringup and
/// the boot self-test.
AmdCpFirmwarePath AmdCpFirmwarePathForFamily(const char* family);

/// Classify the CP firmware path directly from `AmdAsicGen`.
/// Fail-closed: GFX9/GFX10/GFX10.3 take direct host upload; GFX11/GFX12
/// require PSP mediation; PreGfx9/Unknown stay unsupported.
constexpr AmdCpFirmwarePath AmdCpFirmwarePathForAsic(AmdAsicGen asic)
{
    switch (asic)
    {
    case AmdAsicGen::Gfx9:
    case AmdAsicGen::Gfx10:
    case AmdAsicGen::Gfx10_3:
        return AmdCpFirmwarePath::kDirectHostUpload;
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
/// Fail-closed: ONLY direct-host-upload generations (`Gfx9`, `Gfx10`, `Gfx10_3`)
/// are accepted; `Gfx11`, `Gfx12`, and `Unknown` return `ErrorCode::Unsupported`
/// with zero ring mutations. Returns total dwords written (including any wrap
/// NOP padding) on success.
::duetos::core::Result<u32> AmdCpEmitPostUcodeInitPackets(Pm4RingBuffer* ring, AmdIpGfxGen gen, u64 fence_gpu_va,
                                                          u64 fence_value, u64 ib_gpu_va = 0u, u32 ib_dwords = 0u);

// Halt the CP, stream PFP/CE/ME (+ RLC if present) microcode through
// the *_UCODE_DATA registers (ADDR auto-increments from 0; trailing
// version write per engine), then un-halt only on a complete required
// set. Each engine's image is loaded via FwLoad + AmdGfxFwParse.
// `bar5_bytes` is the actual mapped byte size of `bar5`; every required
// register offset is validated before any MMIO write (fail-closed with
// `ErrorCode::BufferTooSmall` if the BAR5 window is too small).
// Returns Ok iff PFP+CE+ME loaded; Err{NotFound} if a required image
// is missing. The caller generation-gates this path to GFX9/GFX10.
::duetos::core::Result<void> AmdCpLoadMicrocode(void* bar5, u64 bar5_bytes);

// Pure boot self-test of the halt-mask constants and generation gate.
// Device-independent; PASSes under QEMU. Emits `[gpu/amd/ucode] selftest PASS`.
void AmdCpUcodeSelfTest();

} // namespace duetos::drivers::gpu::amd
