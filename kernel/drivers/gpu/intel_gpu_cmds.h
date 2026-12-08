#pragma once

#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_forcewake.h"
#include "util/types.h"

/*
 * DuetOS — Intel iGPU command encoders + batch dispatch (Gen9–Gen12).
 *
 * The Render Command Streamer executes a stream of MI (Memory
 * Interface) instructions. Beyond the MI_NOOP / MI_STORE_DWORD_IMM the
 * existing scaffold proves, the next primitive is indirect execution:
 * the ring holds an MI_BATCH_BUFFER_START that points the engine at a
 * separate (GGTT-mapped) batch buffer, runs it to MI_BATCH_BUFFER_END,
 * and returns. A PIPE_CONTROL post-sync write is the completion
 * breadcrumb.
 *
 * The ENCODERS here are pure functions proven at compile time
 * (static_assert) + a device-independent boot self-test — a wrong
 * opcode/bit fails the build. The dispatch (IntelBatchExecProbe, in
 * intel_gpu.cpp where the ring lives) is gated on a live Intel device
 * and unverified on silicon (no Intel model in QEMU).
 */

namespace duetos::drivers::gpu::intel
{

// ---- MI_BATCH_BUFFER_START (Gen8+, 3 DWORDs) ----------------------
// MI_INSTR(0x31, flags=1) → opcode 0x31<<23 with length field 1 (the
// length field is total_dwords - 2). Bit 8 = address-space indicator:
// 0 = GGTT (the kernel-friendly path), 1 = PPGTT. The address is a
// full 48-bit value split lo/hi across DW1/DW2.
inline constexpr u32 kMiBatchBufferStart = (0x31u << 23) | 1u;
inline constexpr u32 kMiBatchPpgtt = 1u << 8;
inline constexpr u32 kMiBatchBufferEnd = 0x0Au << 23;
inline constexpr u32 kMiNoop = 0u;

struct BatchStartPacket
{
    u32 dw[3];
};

constexpr BatchStartPacket EncodeBatchBufferStart(u64 gpu_va, bool ggtt)
{
    return {{kMiBatchBufferStart | (ggtt ? 0u : kMiBatchPpgtt), static_cast<u32>(gpu_va & 0xFFFFFFFFu),
             static_cast<u32>((gpu_va >> 32) & 0xFFFFFFFFu)}};
}

// ---- PIPE_CONTROL post-sync QW write (Gen8+, 6 DWORDs) ------------
// The canonical RCS breadcrumb: write a monotonic seqno to a GGTT
// status address after the pipeline drains, so the CPU can poll it.
// GFX_OP_PIPE_CONTROL(len) = (3<<29)|(3<<27)|(2<<24)|(len-2).
inline constexpr u32 kGfxOpPipeControl6 = (0x3u << 29) | (0x3u << 27) | (0x2u << 24) | (6u - 2u);
inline constexpr u32 kPcQwWrite = 1u << 14;      // post-sync op = write QW
inline constexpr u32 kPcGlobalGttIvb = 1u << 24; // address is a GGTT address
inline constexpr u32 kPcCsStall = 1u << 20;      // stall the CS so the write is ordered

struct PipeControlPacket
{
    u32 dw[6];
};

constexpr PipeControlPacket EncodePipeControlQwWrite(u64 gpu_gtt_addr, u64 value)
{
    return {{kGfxOpPipeControl6, kPcQwWrite | kPcGlobalGttIvb | kPcCsStall,
             static_cast<u32>(gpu_gtt_addr & 0xFFFFFFFFu), static_cast<u32>((gpu_gtt_addr >> 32) & 0xFFFFFFFFu),
             static_cast<u32>(value & 0xFFFFFFFFu), static_cast<u32>((value >> 32) & 0xFFFFFFFFu)}};
}

// ---- 2D BLT engine (legacy blitter, present Gen9–Gen12) -----------
// The cheapest accelerated workload: solid fills + surface copies for
// GDI paint. 2D client = bits 31:29 = 0x2; opcode in bits 28:22. The
// XY_* macros do NOT bake in the DWORD-length field — the caller ORs
// (total_dwords - 2). On Gen8+ the surface base addresses are 48-bit,
// emitted as two DWORDs (lo, hi), so XY_COLOR_BLT is 7 DWORDs and
// XY_SRC_COPY_BLT is 10. (Computed constants below are derived from
// the i915 macro expressions, NOT a third party's hand-arithmetic.)
inline constexpr u32 kXyColorBltCmd = (2u << 29) | (0x50u << 22);   // 0x54000000
inline constexpr u32 kXySrcCopyBltCmd = (2u << 29) | (0x53u << 22); // 0x54C00000
inline constexpr u32 kBltDepth32 = 3u << 24;                        // 0x03000000 (32 bpp)
inline constexpr u32 kBltWriteRgba = 3u << 20;                      // 0x00300000 (write A+RGB)
inline constexpr u32 kBltRopFill = 0xF0u << 16;                     // 0x00F00000 (PATCOPY/solid)
inline constexpr u32 kBltRopSrcCopy = 0xCCu << 16;                  // 0x00CC0000 (SRCCOPY)

// Geometry contract shared by the command encoder and the first live
// consumer. The hardware packet carries the pitch and both rectangle
// edges in 16-bit fields, so validation belongs next to the encoder rather
// than being rediscovered by each caller.
struct BltSurfaceGeometry
{
    u64 bytes;
    u32 width;
    u32 height;
    u32 pitch_bytes;
    u8 bpp;
};

constexpr bool IsBltSurfaceGeometryValid(const BltSurfaceGeometry& surface)
{
    const u64 row_bytes = static_cast<u64>(surface.width) * 4u;
    const u64 surface_bytes = static_cast<u64>(surface.pitch_bytes) * surface.height;
    return surface.bytes != 0 && surface.width != 0 && surface.height != 0 && surface.width <= 0xFFFFu &&
           surface.height <= 0xFFFFu && surface.bpp == 32 && surface.pitch_bytes >= row_bytes &&
           (surface.pitch_bytes & 3u) == 0 && surface.pitch_bytes <= 0xFFFFu && surface_bytes <= surface.bytes;
}

constexpr bool IsBltRectValid(const BltSurfaceGeometry& surface, u32 x, u32 y, u32 width, u32 height)
{
    if (!IsBltSurfaceGeometryValid(surface) || width == 0 || height == 0)
        return false;
    const u64 x_end = static_cast<u64>(x) + width;
    const u64 y_end = static_cast<u64>(y) + height;
    return x_end <= surface.width && y_end <= surface.height && x_end <= 0xFFFFu && y_end <= 0xFFFFu;
}

struct ColorBltPacket
{
    u32 dw[7];
};

// Solid-fill `argb` into the rect [x1,y1)..[x2,y2) of a 32-bpp linear
// surface at GPU VA `dst_va`, `pitch_bytes` stride. (x2,y2) exclusive.
constexpr ColorBltPacket EncodeColorBlt(u64 dst_va, u32 pitch_bytes, u32 x1, u32 y1, u32 x2, u32 y2, u32 argb)
{
    return {{kXyColorBltCmd | kBltWriteRgba | (7u - 2u), kBltDepth32 | kBltRopFill | (pitch_bytes & 0xFFFFu),
             (y1 << 16) | (x1 & 0xFFFFu), (y2 << 16) | (x2 & 0xFFFFu), static_cast<u32>(dst_va & 0xFFFFFFFFu),
             static_cast<u32>((dst_va >> 32) & 0xFFFFFFFFu), argb}};
}

// ---- Gen12+ / Xe / Arc / Xe2 XY_FAST_COLOR_BLT (16 DWORDs) --------
// Replaces legacy XY_COLOR_BLT on Gen12+ (Tiger Lake, Alder Lake,
// Raptor Lake, Arc Alchemist DG2, Meteor Lake, Lunar Lake, Battlemage).
// 2D client (0x2 << 29) | opcode 0x44 << 22 = 0x51000000.
// Color depth 32-bpp is encoded in DW0[21:19] = 2 (0x00100000).
// Linear destination pitch is encoded as (pitch_bytes - 1) in DW1[15:0].
// DW6 bit 31 selects System Memory (1) vs Local VRAM (0) on discrete parts.
inline constexpr u32 kXyFastColorBltCmd = (2u << 29) | (0x44u << 22); // 0x51000000
inline constexpr u32 kXyFastColorBltDepth32 = 2u << 19;               // 0x00100000 (32 bpp)
inline constexpr u32 kXyFastColorBltDwords = 16u;
inline constexpr u32 kXyFastColorBltTargetSysMem = 1u << 31;

enum class IntelBltKind : u8
{
    LegacyColorBlt = 0, // Gen9–Gen11: XY_COLOR_BLT (7 DWORDs)
    FastColorBlt = 1,   // Gen12+ / Xe / Arc / Xe2: XY_FAST_COLOR_BLT (16 DWORDs)
};

constexpr IntelBltKind IntelSelectBltKind(u16 device_id)
{
    switch (IntelClassifyGen(device_id))
    {
    case IntelGpuGen::Gen12XeLp:
    case IntelGpuGen::XeHpgAlchemist:
    case IntelGpuGen::XeLpgMeteorLake:
    case IntelGpuGen::Xe2Battlemage:
        return IntelBltKind::FastColorBlt;
    case IntelGpuGen::Gen9:
    case IntelGpuGen::Gen11:
    case IntelGpuGen::Unknown:
        break;
    }
    return IntelBltKind::LegacyColorBlt;
}

struct FastColorBltPacket
{
    u32 dw[kXyFastColorBltDwords];
};

// Solid-fill `argb` into the rect [x1,y1)..[x2,y2) of a 32-bpp linear
// surface at GPU VA `dst_va` on Gen12+/Xe/Xe2 parts. Set `target_sysmem`
// true on discrete GPUs (DG2/BMG) when filling GGTT-mapped host DRAM.
constexpr FastColorBltPacket EncodeFastColorBlt(u64 dst_va, u32 pitch_bytes, u32 x1, u32 y1, u32 x2, u32 y2, u32 argb,
                                                bool target_sysmem = false)
{
    const u32 encoded_pitch = (pitch_bytes > 0u) ? ((pitch_bytes - 1u) & 0xFFFFu) : 0u;
    return {{kXyFastColorBltCmd | kXyFastColorBltDepth32 | (kXyFastColorBltDwords - 2u), encoded_pitch,
             (y1 << 16) | (x1 & 0xFFFFu), (y2 << 16) | (x2 & 0xFFFFu), static_cast<u32>(dst_va & 0xFFFFFFFFu),
             static_cast<u32>((dst_va >> 32) & 0xFFFFFFFFu), target_sysmem ? kXyFastColorBltTargetSysMem : 0u, argb, 0u,
             0u, 0u, 0u, 0u, 0u, 0u, 0u}};
}

struct SrcCopyBltPacket
{
    u32 dw[10];
};

// Copy the rect at dst (dx1,dy1)..(dx2,dy2) from src (sx1,sy1), both
// 32-bpp linear surfaces (GPU VAs + byte pitches). Write-channel +
// ROP=SRCCOPY; confirm the exact write-mask on first-HW bring-up.
constexpr SrcCopyBltPacket EncodeSrcCopyBlt(u64 dst_va, u32 dst_pitch, u32 dx1, u32 dy1, u32 dx2, u32 dy2, u64 src_va,
                                            u32 src_pitch, u32 sx1, u32 sy1)
{
    return {{kXySrcCopyBltCmd | kBltWriteRgba | (10u - 2u), kBltDepth32 | kBltRopSrcCopy | (dst_pitch & 0xFFFFu),
             (dy1 << 16) | (dx1 & 0xFFFFu), (dy2 << 16) | (dx2 & 0xFFFFu), static_cast<u32>(dst_va & 0xFFFFFFFFu),
             static_cast<u32>((dst_va >> 32) & 0xFFFFFFFFu), (sy1 << 16) | (sx1 & 0xFFFFu), (src_pitch & 0xFFFFu),
             static_cast<u32>(src_va & 0xFFFFFFFFu), static_cast<u32>((src_va >> 32) & 0xFFFFFFFFu)}};
}

// MI_FLUSH_DW (MI_INSTR 0x26, len 1) — the legacy blitter is cached, so
// a flush is required after a blit before the CPU / scanout reads the
// destination.
inline constexpr u32 kMiFlushDw = (0x26u << 23) | 1u;

// ---- Gen12+ / Xe / Xe2 XY_FAST_COPY_BLT (10 DWORDs) ---------------
// High-throughput surface copy supporting Linear, TileX, and Tile4
// layouts across Gen12/Xe-LP, DG2/Alchemist, Meteor/Arrow Lake, and
// Xe2 Lunar Lake / Battlemage.
//   DW0: Client=2 (bits 31:29), Opcode=0x42 (bits 28:22) = 0x50800000,
//        SrcTiling[21:20], DstTiling[14:13], Length=8 (10-2).
//   DW1: SrcTile4(bit 31), DstTile4(bit 30), ColorDepth32[26:24]=3,
//        DstPitch[15:0] (bytes for Linear, dwords for TileX/Tile4).
//   DW2..DW5: Dst (x1,y1), (x2,y2), 48-bit Dst VA (lo, hi).
//   DW6..DW9: Src (x1,y1), SrcPitch[15:0], 48-bit Src VA (lo, hi).
inline constexpr u32 kXyFastCopyBltCmd = (2u << 29) | (0x42u << 22); // 0x50800000
inline constexpr u32 kXyFastCopyBltDwords = 10u;
inline constexpr u32 kXyFastCopySrcTileShift = 20u;
inline constexpr u32 kXyFastCopyDstTileShift = 13u;
inline constexpr u32 kXyFastCopyBr13Depth32 = 3u << 24;
inline constexpr u32 kXyFastCopyBr13DstTile4 = 1u << 30;
inline constexpr u32 kXyFastCopyBr13SrcTile4 = 1u << 31;

enum class IntelBltTiling : u8
{
    Linear = 0u,
    TileX = 1u,
    Tile4 = 2u,
};

struct FastCopyBltParams
{
    u64 dst_va;
    u32 dst_pitch_bytes;
    u32 dst_x1;
    u32 dst_y1;
    u32 dst_x2;
    u32 dst_y2;
    IntelBltTiling dst_tiling;
    u64 src_va;
    u32 src_pitch_bytes;
    u32 src_x1;
    u32 src_y1;
    IntelBltTiling src_tiling;
};

struct FastCopyBltPacket
{
    u32 dw[kXyFastCopyBltDwords];
};

constexpr bool IsFastCopyPitchValid(u32 pitch_bytes, IntelBltTiling tiling)
{
    if (pitch_bytes == 0u)
        return false;
    switch (tiling)
    {
    case IntelBltTiling::Linear:
        return (pitch_bytes & 3u) == 0u && pitch_bytes <= 0xFFFFu;
    case IntelBltTiling::TileX:
        return (pitch_bytes & 511u) == 0u && (pitch_bytes / 4u) <= 0xFFFFu;
    case IntelBltTiling::Tile4:
        return (pitch_bytes & 127u) == 0u && (pitch_bytes / 4u) <= 0xFFFFu;
    }
    return false;
}

constexpr u32 EncodeFastCopyPitch(u32 pitch_bytes, IntelBltTiling tiling)
{
    if (tiling == IntelBltTiling::Linear)
        return pitch_bytes & 0xFFFFu;
    return (pitch_bytes / 4u) & 0xFFFFu;
}

constexpr bool IsFastCopyBltValid(const FastCopyBltParams& p)
{
    if (p.dst_va == 0u || p.src_va == 0u)
        return false;
    if ((p.dst_va >> 48u) != 0u || (p.src_va >> 48u) != 0u)
        return false;
    if (p.dst_x2 <= p.dst_x1 || p.dst_y2 <= p.dst_y1)
        return false;
    if (p.dst_x2 > 0xFFFFu || p.dst_y2 > 0xFFFFu)
        return false;
    const u64 width = static_cast<u64>(p.dst_x2 - p.dst_x1);
    const u64 height = static_cast<u64>(p.dst_y2 - p.dst_y1);
    if (static_cast<u64>(p.src_x1) + width > 0xFFFFu || static_cast<u64>(p.src_y1) + height > 0xFFFFu)
        return false;
    return IsFastCopyPitchValid(p.dst_pitch_bytes, p.dst_tiling) &&
           IsFastCopyPitchValid(p.src_pitch_bytes, p.src_tiling);
}

constexpr FastCopyBltPacket EncodeFastCopyBlt(const FastCopyBltParams& p)
{
    const u32 src_tile = static_cast<u32>(p.src_tiling) & 0x3u;
    const u32 dst_tile = static_cast<u32>(p.dst_tiling) & 0x3u;
    const u32 dw0 = kXyFastCopyBltCmd | (src_tile << kXyFastCopySrcTileShift) | (dst_tile << kXyFastCopyDstTileShift) |
                    (kXyFastCopyBltDwords - 2u);
    const u32 tile4_bits = ((p.src_tiling == IntelBltTiling::Tile4) ? kXyFastCopyBr13SrcTile4 : 0u) |
                           ((p.dst_tiling == IntelBltTiling::Tile4) ? kXyFastCopyBr13DstTile4 : 0u);
    const u32 dw1 = tile4_bits | kXyFastCopyBr13Depth32 | EncodeFastCopyPitch(p.dst_pitch_bytes, p.dst_tiling);
    const u32 dw7 = EncodeFastCopyPitch(p.src_pitch_bytes, p.src_tiling);
    return {{dw0, dw1, ((p.dst_y1 & 0xFFFFu) << 16u) | (p.dst_x1 & 0xFFFFu),
             ((p.dst_y2 & 0xFFFFu) << 16u) | (p.dst_x2 & 0xFFFFu), static_cast<u32>(p.dst_va & 0xFFFFFFFFu),
             static_cast<u32>((p.dst_va >> 32u) & 0xFFFFu), ((p.src_y1 & 0xFFFFu) << 16u) | (p.src_x1 & 0xFFFFu), dw7,
             static_cast<u32>(p.src_va & 0xFFFFFFFFu), static_cast<u32>((p.src_va >> 32u) & 0xFFFFu)}};
}

// ---- MI_FLUSH_DW 64-bit QWord Post-Sync Fence Writer (5 DWORDs) ---
// Used on BCS / VCS / VECS / RCS command streamers to flush caches and
// atomically write a 64-bit monotonic fence sequence number to a
// QWord-aligned GGTT or PPGTT address.
inline constexpr u32 kMiFlushDwOpcode = 0x26u << 23;
inline constexpr u32 kMiFlushDwPostSyncImm = 1u << 14;
inline constexpr u32 kMiFlushDwTlbInvalidate = 1u << 18;
inline constexpr u32 kMiFlushDwNotifyEnable = 1u << 8;
inline constexpr u32 kMiFlushDwUseGgtt = 1u << 2; // DW1 bit 2
inline constexpr u32 kMiFlushDwQwDwords = 5u;

struct MiFlushDwPacket
{
    u32 dw[kMiFlushDwQwDwords];
};

constexpr bool IsMiFlushDwAddrValid(u64 gpu_addr)
{
    return gpu_addr != 0u && (gpu_addr & 7u) == 0u && (gpu_addr >> 48u) == 0u;
}

constexpr MiFlushDwPacket EncodeMiFlushDwFence(u64 gpu_addr, u64 fence_seq, bool use_ggtt = true,
                                               bool invalidate_tlb = false, bool notify = false)
{
    const u32 dw0 = kMiFlushDwOpcode | kMiFlushDwPostSyncImm | (invalidate_tlb ? kMiFlushDwTlbInvalidate : 0u) |
                    (notify ? kMiFlushDwNotifyEnable : 0u) | (kMiFlushDwQwDwords - 2u);
    const u32 addr_lo = static_cast<u32>(gpu_addr & 0xFFFFFFF8u) | (use_ggtt ? kMiFlushDwUseGgtt : 0u);
    const u32 addr_hi = static_cast<u32>((gpu_addr >> 32u) & 0xFFFFu);
    return {{dw0, addr_lo, addr_hi, static_cast<u32>(fence_seq & 0xFFFFFFFFu),
             static_cast<u32>((fence_seq >> 32u) & 0xFFFFFFFFu)}};
}

// ---- MI_SEMAPHORE_WAIT (Gen8–Xe2, 4 DWORDs) -----------------------
// Stalls the command streamer until the 32-bit dword at `gpu_addr`
// satisfies the requested comparison against `compare_value`.
inline constexpr u32 kMiSemaphoreWaitCmd = 0x1Cu << 23; // 0x0E000000
inline constexpr u32 kMiSemaphoreUseGgtt = 1u << 22;
inline constexpr u32 kMiSemaphorePollMode = 1u << 15;
inline constexpr u32 kMiSemaphoreCompareShift = 12u;
inline constexpr u32 kMiSemaphoreWaitDwords = 4u;

enum class MiSemaphoreCompareOp : u8
{
    GreaterThan = 0u,
    GreaterOrEqual = 1u,
    LessThan = 2u,
    LessOrEqual = 3u,
    Equal = 4u,
    NotEqual = 5u,
};

struct MiSemaphoreWaitPacket
{
    u32 dw[kMiSemaphoreWaitDwords];
};

constexpr bool IsMiSemaphoreAddrValid(u64 gpu_addr)
{
    return gpu_addr != 0u && (gpu_addr & 3u) == 0u && (gpu_addr >> 48u) == 0u;
}

constexpr MiSemaphoreWaitPacket EncodeMiSemaphoreWait(u64 gpu_addr, u32 compare_value,
                                                      MiSemaphoreCompareOp cmp = MiSemaphoreCompareOp::GreaterOrEqual,
                                                      bool use_ggtt = true, bool poll_mode = true)
{
    const u32 cmp_bits = (static_cast<u32>(cmp) & 0x7u) << kMiSemaphoreCompareShift;
    const u32 dw0 = kMiSemaphoreWaitCmd | (use_ggtt ? kMiSemaphoreUseGgtt : 0u) |
                    (poll_mode ? kMiSemaphorePollMode : 0u) | cmp_bits | (kMiSemaphoreWaitDwords - 2u);
    return {
        {dw0, compare_value, static_cast<u32>(gpu_addr & 0xFFFFFFFCu), static_cast<u32>((gpu_addr >> 32u) & 0xFFFFu)}};
}

// ---- MI_ARB_CHECK (Gen8–Xe2, 1 DWORD) -----------------------------
// Preemption arbitration boundary placed between ring/batch packets.
inline constexpr u32 kMiArbCheck = 0x05u << 23; // 0x02800000
inline constexpr u32 kMiArbCheckPreParserDisable = 1u << 0;

constexpr u32 EncodeMiArbCheck(bool disable_preparser = false)
{
    return kMiArbCheck | (disable_preparser ? kMiArbCheckPreParserDisable : 0u);
}

// Real-hardware escalation rung 4: GGTT-map an OFFSCREEN 32-bpp
// surface, XY_COLOR_BLT a solid colour into it, MI_FLUSH_DW, then read
// a pixel back over the CPU mapping. Returns the read-back pixel (or
// 0xFFFFFFFF on not-ready / failure). Offscreen — never touches the
// live framebuffer. Gated; real-HW only.
u32 IntelBltColorFillProbe(u32 argb);

/// True after the offscreen XY_COLOR_BLT probe has completed and read
/// back the requested colour on this boot. This is a capability
/// observation only: it does not authorize a caller to submit work or
/// to use the live framebuffer until a consumer supplies surface
/// mapping and ring-serialization ownership.
bool IntelBltColorFillVerified();

// Real-hardware escalation rung 3: allocate a batch page, GGTT-map it,
// fill it with [MI_STORE_DWORD_IMM(cookie) ; MI_BATCH_BUFFER_END],
// dispatch it from the ring via MI_BATCH_BUFFER_START (GGTT), poll, and
// return the cookie read back from the (physical) scratch — proving
// GGTT translation + batch dispatch + execution together. Returns
// 0xFFFFFFFF on any failure / not-ready. Gated; real-HW only.
u32 IntelBatchExecProbe(u32 cookie);

// Pure boot self-test of the command encoders. Device-independent;
// PASSes under QEMU. Emits `[gpu/intel/cmds] selftest PASS`.
void IntelGpuCmdsSelfTest();

} // namespace duetos::drivers::gpu::intel
