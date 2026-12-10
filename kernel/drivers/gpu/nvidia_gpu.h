#pragma once

#include "drivers/gpu/gpu.h"
#include "drivers/gpu/nvidia_gsp_rpc.h"
#include "mm/dma.h" // GspRpcRing embeds mm::DmaBuffer
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — NVIDIA GeForce (Turing+ through Blackwell GB20x) driver
 * scaffold.
 *
 * NVIDIA's modern open-kernel-modules path covers Turing (TU10x,
 * 2018), Ampere (GA10x), Ada Lovelace (AD10x), Hopper (GH10x), and
 * Blackwell (GB10x / GB20x, e.g. RTX 5070 Ti GB203). PMC_BOOT_0 at
 * BAR0+0 and PMC_BOOT_42 at BAR0+0xA100 provide read-only chip /
 * architecture identification across Turing through Blackwell.
 *
 * BAR layout (Turing+):
 *   BAR0  REGS    — register file (16 MiB)
 *   BAR1  FB      — VRAM framebuffer aperture (256 MiB–32 GiB, 64-bit)
 *   BAR3  USERD   — user-mode doorbell pages (256 MiB)
 *
 * HARDWARE-SAFETY CONTRACT:
 *   This driver remains strictly read-only / display-safe on real
 *   silicon until a signed GSP booter lands. `Probe` only reads MMIO
 *   and PCI BAR1 sizing; `Bringup` stops cleanly at `RingsAllocated`
 *   and NEVER writes SEC2, GSP, PFIFO, clock, voltage, or fan
 *   registers.
 *
 * Context: kernel. `Probe` is called from `gpu::RunVendorProbe`.
 */

namespace duetos::drivers::gpu::nvidia
{

// Read-only MMIO offsets stable across Turing+ through Blackwell.
//
//   PMC_BOOT_0                   0x000000 — legacy chipset / arch / rev
//   PMC_BOOT_42                  0x00A100 — chip arch / impl / rev
//                                           (Pascal..Blackwell)
//   PMC_BOOT_8                   0x000280 — secondary revision dword
//   PMC_INTR_EN_0                0x000140 — top-level interrupt enable
//   PBUS_INTR_0                  0x001100 — bus-controller interrupt status
//   PFIFO_INTR                   0x002100 — host-channel scheduler intr
//   NV_THERM_TEMP                0x020400 — read-only die temperature sensor
//   PFB_PRI_RD                   0x100000 — framebuffer subsystem read reg
//   PFB_PRI_MMU_LOCAL_MEM_RANGE  0x100CE0 — physical local VRAM range
inline constexpr u64 kNvidiaRegPmcBoot0 = 0x000000;
inline constexpr u64 kNvidiaRegPmcBoot42 = 0x00A100;
inline constexpr u64 kNvidiaRegPmcBoot8 = 0x000280;
inline constexpr u64 kNvidiaRegPmcIntrEn0 = 0x000140;
inline constexpr u64 kNvidiaRegPbusIntr0 = 0x001100;
inline constexpr u64 kNvidiaRegPfifoIntr = 0x002100;
inline constexpr u64 kNvidiaRegThermTemp = 0x020400;
inline constexpr u64 kNvidiaRegPfbPriRd = 0x100000;
inline constexpr u64 kNvidiaRegPfbMmuLocalMemoryRange = 0x100CE0;

inline constexpr u64 kNvidiaPushbufBytes = 4096;

/// Coarse NVIDIA silicon architecture family decoded from PMC_BOOT_42
/// (or PMC_BOOT_0 fallback on pre-Pascal silicon).
enum class NvidiaArchFamily : u8
{
    Unknown = 0,
    PreTuring,
    Turing,    // TU10x (arch 0x16)
    Ampere,    // GA10x (arch 0x17)
    Ada,       // AD10x (arch 0x19)
    Hopper,    // GH10x
    Blackwell, // GB10x / GB20x (arch 0x1B / 0x18 / 0x1A)
};

/// Decoded chip identity from PMC_BOOT_42 (preferred) / PMC_BOOT_0.
struct NvidiaBootId
{
    bool valid;
    bool from_boot42;
    u8 arch;      // bits [28:24]
    u8 impl;      // bits [23:20]
    u8 major_rev; // bits [19:16] on BOOT_42, [7:4] on BOOT_0
    u8 minor_rev; // bits [15:12] on BOOT_42, [3:0] on BOOT_0
    NvidiaArchFamily family;
    const char* arch_name;       // e.g. "GB203-blackwell", "AD10x-ada", ...
    const char* gsp_fw_basename; // e.g. "gsp_gb20x.bin", "gsp_ad10x.bin", ...
};

/// Top-level GSP bring-up phases. The state machine advances one
/// phase at a time; a phase that needs hardware/firmware we do not
/// have stops here and the bring-up returns the matching error.
enum class GspBringupPhase : u8
{
    Idle = 0,          // nothing attempted yet
    FirmwareValidated, // gsp_*.bin found + NvidiaGspFwParse accepted it
    WprLaidOut,        // WPR base/size/sub-region offsets computed
    RingsAllocated,    // host-side command/message rings allocated + zeroed
    GspBooted,         // GSP RISC-V core released + reported boot-complete
    RpcChannelOpen,    // init RPC exchanged; ring GPAs handed to GSP
    Submitted,         // at least one RPC accepted on the command ring
};

/// WPR (Write-Protected Region) layout, computed top-down from the
/// end of VRAM. Pure arithmetic — no register touch. Mirrors the
/// `GspFwWprMeta` carve-up in open-gpu-kernel-modules: the RM
/// firmware ELF, its radix-3 page-table image, a boot-args page,
/// and a heap, all 4 KiB-aligned, packed below `vram_end`. WPR2 is
/// `[wpr_base, vram_end)`; FRTS locks it before GSP release.
struct GspWprLayout
{
    u64 vram_end;     // exclusive top-of-VRAM (local VRAM or BAR1 size)
    u64 wpr_base;     // inclusive base of the locked region
    u64 fw_image_off; // RM firmware ELF image (within WPR)
    u64 fw_image_size;
    u64 radix3_off; // radix-3 page-table image for the RM ELF
    u64 radix3_size;
    u64 boot_args_off; // GSP boot-arguments page
    u64 heap_off;      // RM heap base
    u64 heap_size;
};

inline constexpr u64 kGspWprAlign = 4096;             // every sub-region is page-aligned
inline constexpr u64 kGspBootArgsBytes = 4096;        // single boot-args page
inline constexpr u64 kGspDefaultHeapBytes = 0x800000; // 8 MiB RM heap (open-gpu default class)

/// Host-side bounded ring model for a GSP command or message queue.
/// The real GSP queue header/doorbell contract is deliberately not
/// guessed here. This model only owns a power-of-two slot array and
/// single-producer/single-consumer indices; one slot remains unused so
/// full and empty are unambiguous. `dma` is the backing storage when a
/// later hardware path connects it to a real GSP queue.
struct GspRpcRing
{
    mm::DmaBuffer dma; // backing host-system DMA region (Dma32)
    u32 slot_count;    // power of two
    u32 slot_bytes;    // fixed slot size (RPC header + payload)
    u32 tx;            // producer index (host writes, GSP reads)
    u32 rx;            // consumer index (host reads, GSP writes)
};

inline constexpr u32 kGspRpcSlotCount = 16;  // power of two
inline constexpr u32 kGspRpcSlotBytes = 256; // header + small payload
inline constexpr u32 kGspRpcRingBytes = kGspRpcSlotCount * kGspRpcSlotBytes;

/// Per-message RPC header. Little-endian on the wire.
struct GspRpcHeader
{
    u32 function; // RPC function id (e.g. kGspRpcFn*)
    u32 length;   // total bytes: kGspRpcHeaderBytes + payload
    u32 sequence; // monotonically increasing per ring
    u32 checksum; // additive sum of payload bytes
};

inline constexpr u32 kGspRpcHeaderBytes = 16; // wire size of GspRpcHeader

inline constexpr u32 kGspRpcFnNop = 0x0000'0000u;          // ping, no payload
inline constexpr u32 kGspRpcFnAllocChannel = 0x0000'1001u; // PFIFO channel alloc

/// Pure decode of `PMC_BOOT_42` (preferred) / `PMC_BOOT_0` (fallback).
/// Recognises Turing (0x16), Ampere (0x17), Ada (0x19), and Blackwell
/// (0x1B GB20x incl. GB203 RTX 5070 Ti, plus 0x18 / 0x1A GB10x/GB20x).
NvidiaBootId NvidiaDecodeBootId(u32 pmc_boot_0, u32 pmc_boot_42);

/// Pure read-only decode of `PFB_PRI_MMU_LOCAL_MEMORY_RANGE` (0x100CE0).
/// Encodes `LOWER_MAG` [9:4] << (`LOWER_SCALE` [3:0] + 20) bytes, with
/// 1/16th ECC reservation deducted when `ECC_MODE` [30] is set.
/// Returns 0 on dead/zero/invalid encodings.
u64 NvidiaDecodeLocalMemoryRangeBytes(u32 pfb_local_mem_range);

/// Same as `NvidiaDecodeLocalMemoryRangeBytes`, converted to MiB.
u64 NvidiaDecodeLocalMemoryRangeMb(u32 pfb_local_mem_range);

/// Choose the best hardware top-of-VRAM bound for `GspComputeWprLayout`.
/// Prefers `local_mem_bytes` (actual physical VRAM, even when Resizable
/// BAR is off and BAR1 is only 256 MiB), falling back to `bar1_size_bytes`.
/// Returns 0 when neither hardware source is populated.
u64 NvidiaSelectVramEndBytes(u64 local_mem_bytes, u64 bar1_size_bytes);

/// Cached BAR1 64-bit VRAM aperture physical base and size discovered by
/// `Probe`. Returns 0 if no NVIDIA GPU has been probed or BAR1 was absent.
u64 Bar1PhysAddr();
u64 Bar1SizeBytes();

/// Cached physical VRAM size decoded from `PFB_PRI_MMU_LOCAL_MEMORY_RANGE`
/// during `Probe`, in bytes. Returns 0 if unavailable.
u64 VramSizeBytes();

/// Cached `NvidiaBootId` decoded during the most recent `Probe`.
NvidiaBootId LastBootId();

/// Map a decoded `NvidiaArchFamily` to the corresponding WPR2 policy arch.
constexpr GspWpr2Arch GspWpr2ArchFromFamily(NvidiaArchFamily family)
{
    switch (family)
    {
    case NvidiaArchFamily::Turing:
        return GspWpr2Arch::Turing;
    case NvidiaArchFamily::Ampere:
        return GspWpr2Arch::Ampere;
    case NvidiaArchFamily::Ada:
        return GspWpr2Arch::Ada;
    case NvidiaArchFamily::Hopper:
        return GspWpr2Arch::Hopper;
    case NvidiaArchFamily::Blackwell:
        return GspWpr2Arch::Blackwell;
    case NvidiaArchFamily::PreTuring:
    case NvidiaArchFamily::Unknown:
    default:
        return GspWpr2Arch::Unknown;
    }
}

/// True iff `Probe` computed a valid read-only WPR2 layout summary for a
/// Turing/Ampere/Ada/Hopper/Blackwell GPU.
bool HasWpr2Summary();

/// Cached read-only `GspWpr2Meta` layout summary computed during the most
/// recent `Probe`. Zeroed if unavailable.
GspWpr2Meta LastWpr2Summary();

/// Compute and emit a read-only `[hw-probe]` WPR2 layout summary line for
/// Turing/Ampere/Ada/Hopper/Blackwell silicon using only decoded chip identity
/// and VRAM size. Zero MMIO access.
bool LogWpr2HwProbeSummary(const NvidiaBootId& boot_id, u64 vram_bytes, GspWpr2Meta* out_meta = nullptr);

/// Encode an RPC header + payload into a ring slot. Pure; no hardware.
::duetos::core::Result<void> GspRpcEncode(u8* slot, u32 slot_bytes, u32 function, const u8* payload, u32 payload_len,
                                          u32 sequence);

/// Decode an RPC header out of a ring slot and validate its
/// self-consistency. Pure; no hardware.
::duetos::core::Result<void> GspRpcDecode(const u8* slot, u32 slot_bytes, GspRpcHeader* out);

/// Advance a valid ring index by one slot, wrapping at `slot_count`.
::duetos::core::Result<u32> GspRingAdvance(u32 index, u32 slot_count);

/// Validate and clear a host-side ring model.
::duetos::core::Result<void> GspRpcRingReset(GspRpcRing* ring);

/// Enqueue one encoded message into the host-side bounded ring model.
::duetos::core::Result<void> GspRpcRingEnqueue(GspRpcRing* ring, u32 function, const u8* payload, u32 payload_len,
                                               u32 sequence);

/// Dequeue one message into a caller-owned payload buffer.
::duetos::core::Result<void> GspRpcRingDequeue(GspRpcRing* ring, GspRpcHeader* out, u8* payload, u32 payload_capacity,
                                               u32* payload_len);

/// Compute the WPR layout for a firmware image of `fw_image_size`
/// bytes (RM ELF) needing `radix3_size` bytes of page tables, packed
/// top-down below `vram_end`. Pure; no register access.
::duetos::core::Result<GspWprLayout> GspComputeWprLayout(u64 vram_end, u64 fw_image_size, u64 radix3_size);

/// Run the read-only probe: read PMC_BOOT_0 / _42 / _8, PFIFO + PFB +
/// PBUS + PFB_PRI_MMU_LOCAL_MEMORY_RANGE diagnostics, size-probe BAR1,
/// log a summary, and walk the firmware-loader for per-arch & generic
/// GSP blobs. Zero GPU MMIO writes.
void Probe(GpuInfo& g);

/// GSP bring-up scaffold. Validates firmware, computes WPR layout
/// against real VRAM/BAR1 when probed, allocates + zeroes host DMA
/// rings, then stops cleanly at `RingsAllocated`, frees the rings,
/// and returns `Unsupported`. Zero GPU MMIO writes.
::duetos::core::Result<void> Bringup(GpuInfo& g);

/// True iff a successful Bringup has run. Always false today.
bool IsBroughtUp();

/// Boot self-test (structural helpers + device presence sentinel).
void NvidiaGspSelfTest();

} // namespace duetos::drivers::gpu::nvidia
