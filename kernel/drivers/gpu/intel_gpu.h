#pragma once

#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_guc.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Intel iGPU (Gen9+) driver scaffold, v0.
 *
 * Intel integrated graphics from Skylake (Gen9, 2015) through
 * Alder Lake (Gen13, 2021) share a register-MMIO layout that's
 * stable enough to scaffold one driver against. The DG2 / Arc
 * discrete cards (Gen12.7) reuse the same register file with a
 * superset of features.
 *
 * BAR layout (Gen9 onwards):
 *   BAR0  GTTMMADR — registers (low 2 MiB) + GTT page-table
 *                    (rest, typically 8 MiB)
 *   BAR2  GMADR    — graphics memory aperture (128 MiB–1 GiB)
 *   BAR4  IOBAR    — VGA I/O backwards-compat (legacy port range)
 *
 * v0 scope:
 *   - `Probe(GpuInfo&)` — register-level identification: read a
 *     handful of dwords from BAR0 to confirm the device is alive
 *     and decode the architecture stepping. Pure observation.
 *   - `Bringup(GpuInfo&)` — allocate a 4 KiB DMA-coherent ring
 *     buffer for the Render Command Streamer (RCS, MMIO 0x2000),
 *     program the ring head/tail/start, fire a NOOP MI command
 *     into the ring as a sanity check, then prove a store, a batch and
 *     an offscreen 2D fill. The ring stays armed only when the fill is
 *     verified; otherwise it is stopped and forcewake is released.
 *   - `IntelBltColorFill(...)` — after the offscreen BLT probe has
 *     verified execution, synchronously fill a validated, kernel-owned
 *     contiguous compose surface. The compositor keeps its CPU path as
 *     the fallback; firmware scanout and unowned BitBlt sources remain
 *     outside this slice.
 *
 * Out of scope (v0):
 *   - Modeset (DDI / display-pipe programming, EDID consumption
 *     beyond what `drivers/gpu/edid.h` already does).
 *   - Per-process GTT (the driver uses the global table only, see
 *     intel_ggtt.h).
 *   - Power management (RC6, freq scaling, package C-states).
 *   - Per-engine scheduler classes (RCS, BCS, VCS, VECS), direct
 *     firmware-scanout writes, and source-surface BitBlt submission.
 *
 * Context: kernel. `Probe` is called from `gpu::RunVendorProbe`
 * during `GpuInit`. `Bringup` is gated.
 */

namespace duetos::drivers::gpu::intel
{

/// Kernel-owned linear surface handed to the BLT submission path. The
/// physical run and CPU alias must describe the same allocation; callers
/// must keep it alive until the synchronous operation returns. The first
/// consumer is the compositor's physically-contiguous compose shadow, not
/// the firmware scanout aperture.
struct BltSurfaceDescriptor
{
    u64 phys;
    void* cpu_virt;
    BltSurfaceGeometry geometry;
};

// Shared BAR0 MMIO accessors used by every Intel GPU TU (intel_gpu,
// intel_forcewake, ...). Bounds-checked against BoundedBar0MapSize
// (the actual mapped aperture cap, <= 16 MiB) using overflow-safe
// subtraction; a read past the map returns all-ones (the dead-decode
// sentinel), a write past it is dropped. `volatile` so the compiler
// never reorders or elides register touches.
inline u32 IntelReg32(const GpuInfo& g, u64 offset)
{
    const u64 mapped = BoundedBar0MapSize(g.vendor_id, g.mmio_size);
    if (g.mmio_virt == nullptr || offset > mapped || (mapped - offset) < sizeof(u32))
        return 0xFFFFFFFFu;
    return *reinterpret_cast<volatile u32*>(static_cast<u8*>(g.mmio_virt) + offset);
}

inline void IntelReg32Write(const GpuInfo& g, u64 offset, u32 value)
{
    const u64 mapped = BoundedBar0MapSize(g.vendor_id, g.mmio_size);
    if (g.mmio_virt == nullptr || offset > mapped || (mapped - offset) < sizeof(u32))
        return;
    *reinterpret_cast<volatile u32*>(static_cast<u8*>(g.mmio_virt) + offset) = value;
}

// 64-bit variants -- the GGTT page-table (upper half of BAR0) holds
// 64-bit PTEs, written through this same BAR alias.
inline u64 IntelReg64(const GpuInfo& g, u64 offset)
{
    const u64 mapped = BoundedBar0MapSize(g.vendor_id, g.mmio_size);
    if (g.mmio_virt == nullptr || offset > mapped || (mapped - offset) < sizeof(u64))
        return ~0ull;
    return *reinterpret_cast<volatile u64*>(static_cast<u8*>(g.mmio_virt) + offset);
}

inline void IntelReg64Write(const GpuInfo& g, u64 offset, u64 value)
{
    const u64 mapped = BoundedBar0MapSize(g.vendor_id, g.mmio_size);
    if (g.mmio_virt == nullptr || offset > mapped || (mapped - offset) < sizeof(u64))
        return;
    *reinterpret_cast<volatile u64*>(static_cast<u8*>(g.mmio_virt) + offset) = value;
}

// Register offsets we read in v0. All are stable across Gen9..Gen13.
//
//   GEN_INFO        BAR0 + 0x0   — first liveness dword
//   GFX_MODE        BAR0 + 0x229C — RCS engine mode bits
//   PWR_WELL_CTL2   BAR0 + 0x45404 — power-well status
//   FUSE_STRAP      BAR0 + 0x42014 — display fuse + display version
inline constexpr u64 kIntelRegGenInfo = 0x0000;
inline constexpr u64 kIntelRegGfxMode = 0x229C;
inline constexpr u64 kIntelRegFuseStrap = 0x42014;
inline constexpr u64 kIntelRegPwrWellCtl2 = 0x45404;

// Render Command Streamer ring registers (Gen9+ canonical layout).
inline constexpr u64 kIntelRcsTail = 0x2030;  // RCS_TAIL
inline constexpr u64 kIntelRcsHead = 0x2034;  // RCS_HEAD
inline constexpr u64 kIntelRcsStart = 0x2038; // RCS_START (GGTT address)
inline constexpr u64 kIntelRcsCtl = 0x203C;   // RCS_CTL
inline constexpr u32 kIntelRingEnable = 1u << 0;
inline constexpr u32 kIntelRingLengthMask = 0x1FF000u;
inline constexpr u32 kIntelRingHeadAddrMask = 0x001FFFFCu; // RCS_HEAD offset; bits 31:21 count the wraps

// RCS RING_MI_MODE (ring base 0x2000 + 0x9C). STOP_RING (bit 8) parks
// the command streamer; it must be cleared (un-stopped) before the
// ring will execute. MODE_IDLE (bit 9) reads back the parked state.
// Written through the masked-bit form (upper 16 bits = write-mask).
inline constexpr u64 kIntelRcsMiMode = 0x209C;
inline constexpr u32 kIntelStopRing = 1u << 8;
inline constexpr u32 kIntelModeIdle = 1u << 9;

inline constexpr u64 kIntelRingBytes = 4096; // single-page ring

// MI (Memory Interface) instruction opcodes. The Render Command
// Streamer fetches these from the ring at HEAD and advances HEAD
// one dword at a time as each instruction completes.
//   MI_NOOP            — 1 dword, side-effect-free
//   MI_STORE_DWORD_IMM — 4 dwords on Gen9+ (variant we use):
//                        opcode | (length=2), address (lo), address (hi), data
//                        Stores the literal `data` at the address. Bit 22
//                        makes that a GGTT address; without it the engine uses
//                        the per-process table, which this driver never sets up.
inline constexpr u32 kIntelMiNoop = 0x00000000u;
inline constexpr u32 kIntelMiUseGgtt = 1u << 22;
inline constexpr u32 kIntelMiStoreDwordImm = (0x20u << 23) | kIntelMiUseGgtt | (4u - 2u); // opcode 0x20, length=2

/// Fire one MI_STORE_DWORD_IMM through the RCS that writes
/// `value` to a DMA-coherent scratch dword the driver owns, then
/// bounded-poll HEAD until it catches the new TAIL. On success
/// the scratch dword reads back `value` — concrete proof that
/// the engine is executing real opcodes (not just bumping HEAD
/// for MI_NOOPs, which a wedged engine could also do).
/// Returns the read-back value (or 0xFFFFFFFF on bring-up
/// failure / scratch unavailable / poll timeout).
///
/// Idempotent — the scratch buffer is allocated on first call
/// and retained for the boot. Bringup's first verification step.
u32 IntelRcsStoreImmProbe(u32 value);

/// True iff the operator passed `intel_safe` or `intel_safe=1` on the
/// kernel command line, suppressing all Intel iGPU MMIO writes (forcewake,
/// GGTT, RCS ring bring-up, display AUX/GMBUS probes, and PCH PWM writes)
/// so UEFI GOP scanout remains untouched on untried silicon.
bool IntelSafeModeEnabled();

/// Synchronously submit one validated solid color BLT (legacy XY_COLOR_BLT
/// on Gen9–Gen11 or XY_FAST_COLOR_BLT on Gen12+/Xe/Arc/Xe2) into a
/// kernel-owned surface. Returns true only after the RCS head catches the
/// submitted tail and the destination has been ordered for CPU readers.
/// Gated by `IntelBltColorFillVerified()`, owns a serialized ring critical
/// section, and returns false for invalid/unavailable/timed-out hardware so
/// the caller can take its unchanged CPU fallback.
bool IntelBltColorFill(const BltSurfaceDescriptor& surface, u32 x, u32 y, u32 width, u32 height, u32 argb);

/// Read-only query of GuC submission capabilities and ADS layout for `g`.
/// Performs zero MMIO writes and always respects `IntelSafeModeEnabled()`.
/// Returns true iff `g` is a verified Gen12+/Xe/Xe2 Intel GPU with GuC
/// submission support.
bool IntelQueryGucCaps(const GpuInfo& g, GucArchProfile* out_profile, GucAdsLayout* out_ads);

/// Read-only GuC runtime status populated during `intel::Probe(GpuInfo&)`.
/// Captures architecture profile, ADS layout, CTB descriptor/ring sizing, and
/// a validated LRC descriptor template with zero MMIO writes.
struct IntelGucRuntimeState
{
    bool probed = false;
    bool supported = false;
    bool safe_mode = false;
    bool mmio_live = false;
    bool doorbell_armed = false; // strictly false until silicon GuC upload is verified
    u16 device_id = 0u;
    GucArchProfile profile{};
    GucAdsLayout ads{};
    u32 ctb_desc_bytes = static_cast<u32>(sizeof(GucCtbDesc));
    u32 h2g_ring_dwords = 0u;
    u32 g2h_ring_dwords = 0u;
    GucLrcDescriptor lrc_template{};
    u64 lrc_desc64_template = 0ull;
    u32 prepared_plans = 0u;
};

/// Formatted GuC submission plan for one GGTT batch buffer on context `lrc_id`.
/// Contains the validated `GucLrcDescriptor`, `MI_BATCH_BUFFER_START` packet,
/// and H2G CTB `SCHED_CONTEXT_MODE_SET` + `CONTEXT_SUBMIT` (`H2G_SUBMIT`)
/// wire packets. Real-silicon GuC doorbell MMIO writes remain fail-closed.
struct GucSubmissionPlan
{
    bool valid = false;
    bool doorbell_mmio_written = false;
    u16 device_id = 0u;
    GucArchProfile profile{};
    GucAdsLayout ads{};
    GucLrcDescriptor lrc{};
    u64 lrc_desc64 = 0ull;
    u64 batch_buffer_ggtt = 0ull;
    BatchStartPacket batch_start{};
    u32 ring_tail_bytes = 0u;

    GucCtbHeader sched_mode_hdr{};
    u32 sched_mode_transport_dw = 0u;
    u32 sched_mode_hxg_dw = 0u;
    u32 sched_mode_payload[kGucSchedContextModePayloadDwords]{};

    GucCtbHeader submit_hdr{};
    u32 submit_transport_dw = 0u;
    u32 submit_hxg_dw = 0u;
    u32 submit_payload[kGucContextSubmitPayloadDwords]{};
};

/// Return the live read-only GuC runtime state captured by `intel::Probe`.
const IntelGucRuntimeState& IntelGetGucRuntimeState();

/// Validate GuC capability on `g` and format a `GucSubmissionPlan` carrying
/// a validated `GucLrcDescriptor` plus H2G `SCHED_CONTEXT_MODE_SET` and
/// `CONTEXT_SUBMIT` (`H2G_SUBMIT`) CTB command packets for `bb_ggtt_addr` on
/// `lrc_id`. Performs zero MMIO writes and fails closed with `Unsupported`
/// when `IntelSafeModeEnabled()` is active, `g` is unverified silicon, or `g`
/// lacks Gen12+/Xe/Xe2 GuC submission support (e.g. Gen9/Gen11).
::duetos::core::Result<void> IntelPrepareGucBatchPlan(const GpuInfo& g, u64 bb_ggtt_addr, u32 lrc_id,
                                                      GucSubmissionPlan* out);

/// Fail-closed GuC doorbell gate. Performs zero MMIO writes and returns
/// `Unsupported` until real-silicon GuC firmware upload is verified.
::duetos::core::Result<void> IntelRingGucDoorbell(const GpuInfo& g, const GucSubmissionPlan& plan);

/// Run the v0 probe: liveness reads + arch decode. Populates
/// `g.probe_reg`, `g.mmio_live`, and `g.arch` in-place. Safe even
/// when the BAR map failed (skips the actual read).
void Probe(GpuInfo& g);

/// Bring the Render Command Streamer ring online. Allocates a
/// 4 KiB DMA-coherent ring buffer, maps it into the GGTT (without a
/// mapping it returns `Unsupported` and leaves the ring alone), programs
/// RCS_HEAD / RCS_TAIL / RCS_START / RCS_CTL, writes a short
/// stream of `MI_NOOP` instructions, and bounded-polls RCS_HEAD
/// until it catches up to RCS_TAIL, then logs
/// `[gpu/intel/rcs] ring online …`. A live ring is verified on the
/// spot, in every build: store, batch and offscreen 2D fill. Only a
/// verified fill keeps it; otherwise the ring is stopped, forcewake
/// is released and `Unsupported` is returned. A ring given up here or
/// by a later timeout stays given up for the boot: every later call
/// returns `Unsupported` without a register write.
/// On timeout the ring is stopped and quiesced; if MODE_IDLE is not
/// confirmed, the ring buffer is quarantined for the boot instead of
/// freed. A `kGpuRingBringupFail` probe fires (carrying the last-seen
/// RCS_HEAD value as `value`), one `KLOG_WARN` line is emitted,
/// and `Unsupported` is returned. Idempotent -- a second call
/// after success returns `AlreadyExists` without poking the
/// engine again.
::duetos::core::Result<void> Bringup(GpuInfo& g);

/// True while a ring that Bringup verified is live. A submission
/// that times out gives the ring up and clears it. It survives a
/// drivers/gpu restart, as the ring does.
bool IsBroughtUp();

/// Boot self-test. Reports what Bringup's verification read back; it
/// submits nothing itself. Walks the GPU records discovered by
/// `gpu::GpuInit`; if an Intel display controller is present and the
/// store landed, emits the structural sentinel
/// `[gpu/intel/rcs] selftest PASS (...)`, then one line each for the
/// batch and the 2D fill. If no Intel controller is present (typical
/// QEMU smoke), emits `[gpu/intel/rcs] no Intel device — skipped`. If
/// an Intel controller IS present but the ring never came online or
/// dropped the store, emits a FAIL line + fires `kBootSelftestFail` so
/// a regression gets caught on the next clean-boot grep. Never panics —
/// hardware that doesn't expose a working RCS today is a
/// documented limitation, not a kernel bug.
void IntelRcsRingSelfTest();

#if defined(DUETOS_HOST_TEST)
/// Reset module-scope Intel GPU driver state between host unit test cases.
void ResetStateForTest();
/// Number of timed-out DMA buffers quarantined instead of freed.
u32 QuarantinedDmaCountForTest();
#endif

} // namespace duetos::drivers::gpu::intel
