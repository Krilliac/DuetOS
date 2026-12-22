#pragma once

#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gpu_cmds.h"
#include "drivers/gpu/amd_ip_discovery.h"
#include "drivers/gpu/gpu.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD Radeon (GFX9+) driver scaffold, v0.
 *
 * AMD's GFX9 family (Vega, 2017) and later (RDNA 1/2/3) share a
 * MMIO register layout where the bulk of the registers live at
 * BAR5 — *not* BAR0 like Intel. BAR0 on these parts is the VRAM
 * framebuffer (multi-GiB), BAR2 is the doorbell aperture, and
 * BAR5 is the register file.
 *
 * BAR layout (GFX9..GFX11):
 *   BAR0  VRAM     — graphics framebuffer (size depends on SKU)
 *   BAR2  DOORBELL — kernel-driver→GPU doorbells (~2 MiB)
 *   BAR5  MMIO     — register file (~256 KiB)
 *
 * Because `gpu.cpp` only maps BAR0 in v0, this driver maps BAR5
 * itself the first time `Probe` runs against an AMD device.
 *
 * Current scope:
 *   - `Probe(GpuInfo&)` — opportunistically map BAR5, read
 *     `mmGRBM_STATUS` (0x8010, dword) and `mmRLC_GPM_STAT`
 *     (0xC400 / 4) to confirm the GFX engine is alive, log
 *     the architecture identifier, and store the BAR5 pointer
 *     in a per-driver record so a future Bringup can reuse it.
 *     Also probes for the AMD GFX microcode files
 *     (`gfx_pfp.bin` / `gfx_me.bin` / `gfx_ce.bin` / `gfx_mec.bin`
 *     / `gfx_rlc.bin` / `sdma.bin`) under the open-firmware path
 *     policy so the boot log records which blobs the operator
 *     has dropped in; loads are advisory until a MEC firmware
 *     loader lands.
 *   - `Bringup(GpuInfo&)` — allocate a 4 KiB DMA-coherent CP
 *     (Command Processor) ring buffer in Zone::Dma32, program
 *     `mmCP_RB0_BASE` / `mmCP_RB0_BASE_HI` (split the 4 KiB-
 *     aligned ring base >> 8) and `mmCP_RB0_CNTL` (encodes
 *     log2(ring_dwords)-1 + RPTR_WR_ENA so software can manage
 *     RPTR without firmware), then read every register back to
 *     verify the writes stuck. On success the ring buffer is
 *     retained for the lifetime of the boot and `g_brought_up`
 *     flips to true; GFX9 parts then attempt the direct
 *     PFP/CE/ME microcode path. A complete upload enables a bounded
 *     PM4 WRITE_DATA cookie probe; incomplete firmware leaves the CP
 *     untouched. GFX10 needs the memory (IC_BASE) path, and GFX11+
 *     remains PSP-gated.
 *
 * Out of scope:
 *   - PSP-mediated GFX11+ firmware, compute MEC submission, and SDMA.
 *   - VM PageTables / GART programming.
 *   - SMU (power-management coprocessor) interaction.
 *   - SMC interface for clock + voltage scaling.
 *   - DCN / DCE display pipe programming.
 *
 * Context: kernel. `Probe` is called from `gpu::RunVendorProbe`.
 * `Bringup` runs immediately after `Probe` when `mmio_live` is
 * true, mirroring the Intel path.
 */

namespace duetos::drivers::gpu::amd
{

using ::duetos::drivers::gpu::AmdAsicGen;
using ::duetos::drivers::gpu::AmdAsicGenName;
using ::duetos::drivers::gpu::AmdAsicSupportsLegacyCpRb0;
using ::duetos::drivers::gpu::AmdClassifyAsic;

/// Injectable BAR5 MMIO register access seam for `Bringup`.
/// Production callers pass `nullptr` (the default) to route through the
/// mapped BAR5 aperture; host unit tests pass a recording `MmioOps` to
/// prove zero `mmCP_RB0_*` writes on safety-gated ASICs and SafeMode.
struct MmioOps
{
    u32 (*read32)(void* ctx, u64 offset);
    void (*write32)(void* ctx, u64 offset, u32 value);
    void* ctx;
};

/// Toggle AMD GPU safe mode (`nomodeset` / `hw-safe=1`). When active
/// (either directly via `amd::SetSafeMode(true)` or globally via
/// `gpu::SetSafeMode(true)`), `amd::Bringup` fails closed immediately
/// with `ErrorCode::Unsupported` and ZERO MMIO writes.
void SetSafeMode(bool enabled);

/// True iff AMD-local or global GPU safe mode is active.
bool IsSafeMode();

// AMD GFX9+ MMIO register offsets (byte addressing, BAR5 base).
//
//   mmGRBM_STATUS     0x8010 — GRaphics Block Manager status
//                              (CP_BUSY, GFX_BUSY, etc.). 0x40000000
//                              when idle on RDNA2.
//   mmRLC_GPM_STAT    0xC400 — RLC graphics-power-management state
//   mmCP_RB0_CNTL     0xC100 — CP ring buffer 0 control
//                              (size, block, RPTR_WR_ENA)
//   mmCP_RB0_BASE     0xC104 — ring base, bits [39:8] of phys addr
//   mmCP_RB0_BASE_HI  0xC108 — ring base, bits [47:40]
//   mmCP_RB0_RPTR     0xC10C — ring read pointer (advanced by PFP
//                              when firmware is loaded; software-
//                              writable when RPTR_WR_ENA is set)
//   mmCP_RB0_WPTR     0xC114 — ring write pointer (host bumps this
//                              past each submitted packet)
// BAR5 byte offset = (GC_segment_base_dword + reg_dword_offset) * 4
// (SOC15 addressing; Vega10 GC seg0=0x2000, seg1=0xA000). Verified
// against gc_9_0_offset.h on 2026-05-29.
//
// CORRECTION (2026-05-29): the original CNTL/BASE pair below was
// SWAPPED and WPTR was wrong. gc_9_0_offset.h: CP_RB0_BASE=dword 0x1040
// → 0xC100, CP_RB0_CNTL=dword 0x1041 → 0xC104, CP_RB0_WPTR=dword 0x1054
// → 0xC150 (the old 0xC114 = dword 0x1045 is the RPTR_ADDR region, not
// WPTR). GRBM_STATUS=0x8010 and BASE_HI=0xC108 already matched.
// All unverified on silicon (no AMD model in QEMU) but now spec-correct.
inline constexpr u64 kAmdRegGrbmStatus = 0x8010;
inline constexpr u64 kAmdRegRlcGpmStat = 0xC400;
inline constexpr u64 kAmdRegCpRb0Base = 0xC100;   // dword 0x1040
inline constexpr u64 kAmdRegCpRb0Cntl = 0xC104;   // dword 0x1041
inline constexpr u64 kAmdRegCpRb0BaseHi = 0xC108; // dword 0x1042
inline constexpr u64 kAmdRegCpRb0Rptr = 0xC10C;   // dword 0x1043
inline constexpr u64 kAmdRegCpRb0Wptr = 0xC150;   // dword 0x1054

// CP_RB0_CNTL bitfields (GFX9..GFX11 stable layout).
//   RB_SIZE         [5:0]   log2(ring_size_in_dwords) - 1
//                           1024 dwords → 9
//   RB_BLKSZ        [13:8]  log2(block_size_in_dwords) - 1
//                           16 dwords block → 3
//   RB_RPTR_WR_ENA  [16]    1 = software writes to RPTR succeed;
//                           required when no PFP firmware is loaded
//                           or the ring is being inspected by a
//                           non-microcode owner.
inline constexpr u32 kAmdCpRbCntlSizeFor4KiB = 9u; // log2(1024) - 1
inline constexpr u32 kAmdCpRbCntlBlkszFor16Dw = 3u << 8;
inline constexpr u32 kAmdCpRbCntlRptrWrEna = 1u << 16;

// Cap the BAR5 map at 1 MiB. Real register files on GFX9+ are
// ~256 KiB; 1 MiB is plenty of headroom and keeps MMIO arena
// usage modest.
inline constexpr u64 kAmdMmioCap = 1ULL * 1024 * 1024;

inline constexpr u64 kAmdCpRingBytes = 4096;
inline constexpr u64 kAmdCpRingDwords = kAmdCpRingBytes / 4;

// Forward declarations for the legacy BAR5-bound convenience overloads below.
void* MmioRegs();
u64 MmioBytes();
u64 MmioBoundFor(void* bar5);

/// Overflow-safe bounds check for a register access of `width` bytes at byte
/// offset `off` inside a BAR5 mapping of size `bar5_bytes` (capped at `kAmdMmioCap`).
inline constexpr bool AmdMmioOffsetInRange(u64 bar5_bytes, u64 off, u64 width = 4u)
{
    const u64 effective_bytes = (bar5_bytes > kAmdMmioCap) ? kAmdMmioCap : bar5_bytes;
    return width != 0u && off <= effective_bytes && (effective_bytes - off) >= width;
}

// Shared BAR5 register accessors (the AMD driver maps BAR5 itself; pass
// `MmioRegs()` and `MmioBytes()`). Bounds-checked against the actual mapped
// byte length (capped at `kAmdMmioCap`). Used by amd_gpu and amd_cp_ucode.
inline u32 AmdReg32(void* bar5, u64 bar5_bytes, u64 off)
{
    if (bar5 == nullptr || !AmdMmioOffsetInRange(bar5_bytes, off, 4u))
        return 0xFFFFFFFFu;
    return *reinterpret_cast<volatile u32*>(static_cast<u8*>(bar5) + off);
}

inline void AmdReg32Write(void* bar5, u64 bar5_bytes, u64 off, u32 value)
{
    if (bar5 == nullptr || !AmdMmioOffsetInRange(bar5_bytes, off, 4u))
        return;
    *reinterpret_cast<volatile u32*>(static_cast<u8*>(bar5) + off) = value;
}

// Legacy convenience overloads: when `bar5` matches the driver's mapped BAR5
// aperture, enforce its actual mapped byte length (`MmioBytes()`); otherwise
// enforce the conservative `kAmdMmioCap` ceiling with overflow-safe checks.
inline u32 AmdReg32(void* bar5, u64 off)
{
    if (bar5 == nullptr)
        return 0xFFFFFFFFu;
    return AmdReg32(bar5, MmioBoundFor(bar5), off);
}

inline void AmdReg32Write(void* bar5, u64 off, u32 value)
{
    if (bar5 == nullptr)
        return;
    AmdReg32Write(bar5, MmioBoundFor(bar5), off, value);
}

/// Run the v0 probe: map BAR5, read GRBM_STATUS + RLC_GPM_STAT,
/// log a one-line summary, run the read-only VRAM-tail IP Discovery
/// probe when BAR0 is safely bounded, and probe the firmware-loader
/// for standard AMD GFX microcode blobs. Pure read-only observation —
/// ZERO register writes. Idempotent (subsequent calls reuse BAR5).
void Probe(GpuInfo& g);

/// Read-only VRAM-tail IP Discovery probe helper.
/// Reads the 4 KiB discovery table at `BAR0 + BAR0_size - 64 KiB` and
/// validates it through `ParseIpDiscovery`. Gated on `g.mmio_size >=
/// 64 KiB` and safe non-overflowing physical bounds; maps only a single
/// 4 KiB window and immediately unmaps it, so giant >4 GiB VRAM BARs
/// never exhaust the MMIO arena and unmapped BAR0s never crash.
/// If `mapped_tail_4k != nullptr`, reads directly from that 4 KiB
/// caller-owned buffer instead of mapping physical VRAM (test seam).
::duetos::core::Result<void> ProbeIpDiscovery(const GpuInfo& g, AmdIpDiscoveryTable* out,
                                              const void* mapped_tail_4k = nullptr);

/// Most recent IP Discovery table parsed during `Probe` (or invalid if
/// absent / not yet probed).
const AmdIpDiscoveryTable& LastIpDiscovery();

/// Most recent resolved IP Discovery register bases from `Probe` (or
/// invalid if absent / not yet probed / out-of-bounds for BAR5).
const AmdIpResolvedBases& LastResolvedIpBases();

/// Bring the CP ring online (ONLY on verified GFX9 / GFX10 / GFX10.3).
///
/// P0 SAFETY GATE (fail-closed):
///   - If `IsSafeMode()` is true, or `AmdClassifyAsic(g.device_id)` is
///     NOT `Gfx9` / `Gfx10` / `Gfx10_3` (including `Gfx11` RDNA 3,
///     `Gfx12` RDNA 4 / RX 9060 XT / RX 9070, `PreGfx9`, and `Unknown`),
///     `Bringup` logs `[gpu/amd] <family> safety-gated (read-only GOP
///     fallback; no legacy CP_RB0 MMIO)` and returns
///     `ErrorCode::Unsupported` immediately with ZERO DMA allocations
///     and ZERO writes to `kAmdRegCpRb0*`.
///
/// On verified GFX9/GFX10/GFX10.3: allocates a 4 KiB DMA-coherent ring
/// buffer in Zone::Dma32, programs `mmCP_RB0_BASE` / `_BASE_HI` /
/// `_CNTL` (via `ops` if provided, else BAR5), and reads each register
/// back. Idempotent — a second call after success returns
/// `AlreadyExists`.
::duetos::core::Result<void> Bringup(GpuInfo& g, const MmioOps* ops = nullptr);

#if defined(DUETOS_HOST_TEST)
/// Reset module-scope driver state between host unit test cases.
void ResetStateForTest();

/// Count of timed-out DMA buffers currently quarantined instead of freed.
u32 QuarantinedDmaCountForTest();
#endif

/// True iff a successful Bringup has run on at least one AMD
/// device this boot. This means the CP register file is programmed
/// and read-back-verified; PM4 execution additionally requires a
/// complete, generation-supported microcode upload.
bool IsBroughtUp();

/// Diagnostic: kernel pointer to the mapped BAR5 register file,
/// or nullptr if Probe didn't map it. Used by the CP firmware and
/// PM4 probe paths without re-running PCI BAR queries.
void* MmioRegs();

/// Diagnostic: mapped byte length of the BAR5 register file returned by
/// `MmioRegs()`, or 0 if Probe didn't map it.
u64 MmioBytes();

/// Active SDMA staging ring plan derived from ASIC classification and
/// (when present) IP Discovery. Live SDMA MMIO doorbell kicks stay gated
/// on brought-up verified GFX9/GFX10/GFX10.3.
struct AmdSdmaStagingPlan
{
    bool valid;
    bool doorbell_live_allowed; // true ONLY on brought-up verified GFX9/GFX10/GFX10.3
    AmdSdmaVersion version;     // V5 (GFX9/GFX10/GFX10.3) or V6 (GFX11/GFX12)
    u8 instance_count;          // SDMA engine count (IP Discovery or 1 default on verified legacy)
    u32 max_copy_bytes;         // kSdmaV5CopyMaxBytes (4 MiB) or kSdmaV6CopyMaxBytes (1 GiB)
    u64 sdma0_base_dword;       // IP Discovery SDMA0 segment 0 dword base (0 if unavailable)
};

/// Live driver-level CP command ring, fence sequence, and SDMA staging state.
struct AmdCommandRingState
{
    bool active;                  // true iff Bringup succeeded and CP ring is live
    bool microcode_loaded;        // true iff direct PFP/CE/ME ucode upload succeeded
    AmdAsicGen asic_gen;          // brought-up ASIC generation (Unknown if inactive)
    u16 device_id;                // brought-up PCI device ID
    u64 cp_ring_phys;             // DMA physical base of CP_RB0 ring (0 if inactive)
    u32 cp_ring_dwords;           // ring capacity in dwords (kAmdCpRingDwords when active)
    u32 wptr_shadow;              // last submitted WPTR (dword index within ring)
    u32 rptr_shadow;              // last observed RPTR (dword index within ring)
    u32 wrap_pad_dwords;          // cumulative PM4 NOP dwords inserted on ring wrap
    u64 submitted_fence_seq;      // monotonic fence sequence last submitted via SubmitPm4Fence
    u64 completed_fence_seq;      // last observed completed fence sequence
    AmdSdmaStagingPlan sdma_plan; // active SDMA staging ring plan
};

/// Bring-up policy classification returned by `QueryRingPlanFromIpDiscovery`.
enum class AmdRingBringupMode : u8
{
    Unsupported = 0,     // PreGfx9 / Unknown / non-AMD
    SafeModeBlocked,     // SafeMode (`nomodeset`/`hw-safe=1`) active
    LegacyCpRb0,         // Verified GFX9 / GFX10 / GFX10.3 direct CP_RB0 bring-up
    PspGatedIpDiscovery, // GFX11 / GFX12: PSP-mediated, fail-closed until [hw-probe] recon
};

/// Read-only diagnostic summary combining `LastResolvedIpBases()` with ASIC
/// classification.
struct AmdRingPlanSummary
{
    AmdAsicGen asic_gen;
    AmdIpGfxGen ip_gfx_gen;
    AmdRingBringupMode bringup_mode;
    AmdCpFirmwarePath firmware_path;
    AmdSdmaVersion sdma_version;
    bool safe_mode_active;
    bool legacy_cp_rb0_allowed;
    bool psp_gated_ip_discovery;
    bool ip_discovery_valid;
    bool gc_base_valid;
    bool sdma_base_valid;
    u8 gc_major;
    u8 gc_minor;
    u8 gc_rev;
    u8 sdma_major;
    u8 sdma_minor;
    u8 sdma_count;
    u64 gc_seg0_byte_offset;
    u64 sdma0_seg0_byte_offset;
};

/// Return a snapshot of the live CP command ring state, WPTR/RPTR shadow,
/// monotonic fence sequences, and active SDMA staging ring plan.
AmdCommandRingState GetCommandRingState();

/// Encode a 64-bit EOP `PM4_RELEASE_MEM` + trailing `PM4_NOP` padding into the
/// brought-up CP ring via `amd_gpu_cmds`, advance `mmCP_RB0_WPTR` through
/// `ops` (or BAR5), and return the monotonic fence sequence in `*out_seq`.
///
/// P0 SAFETY GATE (fail-closed): returns `ErrorCode::Unsupported` with ZERO
/// DMA allocations and ZERO MMIO reads/writes on GFX11, GFX12 (RX 9060 XT /
/// RX 9070), PreGfx9, Unknown, and SafeMode.
::duetos::core::Result<void> SubmitPm4Fence(const GpuInfo& g, u64 fence_gpu_va, u64 fence_value, u64* out_seq,
                                            const MmioOps* ops = nullptr);

/// Encode a `PM4_WRITE_DATA` packet via `amd_gpu_cmds` and submit it through
/// the brought-up CP ring, advancing `mmCP_RB0_WPTR` through `ops` (or BAR5).
///
/// P0 SAFETY GATE (fail-closed): returns `ErrorCode::Unsupported` with ZERO
/// DMA allocations and ZERO MMIO reads/writes on GFX11, GFX12 (RX 9060 XT /
/// RX 9070), PreGfx9, Unknown, and SafeMode.
::duetos::core::Result<void> SubmitPm4WriteCookie(const GpuInfo& g, u64 dst_gpu_va, u32 cookie,
                                                  const MmioOps* ops = nullptr);

/// Build a pure, validated SDMA linear-copy + SDMA fence command plan in
/// `out_dwords[0..cap-1]`, selecting SDMA v5 (22-bit / 4 MiB chunk limit on
/// GFX9/GFX10/GFX10.3) vs SDMA v6 (30-bit / 1 GiB chunk limit on GFX11/GFX12)
/// from ASIC classification and (when matching) IP Discovery.
///
/// Pure encoding + validation: ZERO MMIO reads/writes and ZERO DMA allocations.
/// Live SDMA MMIO doorbell kicks stay gated on brought-up verified
/// GFX9/GFX10/GFX10.3.
::duetos::core::Result<void> BuildSdmaLinearCopyPlan(const GpuInfo& g, u64 src_va, u64 dst_va, u32 bytes, u64 fence_va,
                                                     u64 fence_val, u32* out_dwords, u32 cap, u32* out_count);

/// Read-only diagnostic combining `LastResolvedIpBases()` with ASIC
/// classification to report whether dynamic GC/SDMA bases are valid and
/// whether legacy CP_RB0 or PSP-gated IP-Discovery bring-up applies.
/// Pure read-only: ZERO MMIO reads/writes and ZERO DMA allocations.
::duetos::core::Result<void> QueryRingPlanFromIpDiscovery(const GpuInfo& g, AmdRingPlanSummary* out);

/// Submit one PM4 PACKET3(WRITE_DATA) through CP_RB0 and read the
/// cookie back from a temporary Zone::Dma32 scratch page. Returns
/// the read-back value, or 0xFFFFFFFF when the direct CP microcode
/// gate is not satisfied or the bounded RPTR poll times out.
/// Real-hardware-only; no user-mode submission surface is exposed.
u32 AmdCpWriteDataProbe(u32 cookie);

/// Boot self-test. Walks the GPU records discovered by
/// `gpu::GpuInit`; if an AMD display controller is present and
/// `IsBroughtUp()` returned true, emits a structural PASS. With
/// complete direct microcode it also verifies a PM4 WRITE_DATA cookie;
/// with missing or PSP-gated firmware it preserves the structural
/// `firmware-pending` PASS. If no AMD controller is present (typical
/// QEMU smoke), emits `no AMD device — skipped`. A failed ring or PM4
/// read-back emits a FAIL probe but never panics.
void AmdCpRingSelfTest();

} // namespace duetos::drivers::gpu::amd
