/*
 * DuetOS — Intel iGPU command encoders. See intel_gpu_cmds.h.
 *
 * Every encoder is proven at COMPILE time by the static_asserts below
 * — a wrong opcode, shift, or bit fails the build. IntelBatchExecProbe
 * (the dispatch) lives in intel_gpu.cpp with the ring statics and is
 * gated / silicon-unverified.
 */

#include "drivers/gpu/intel_gpu_cmds.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/intel_guc.h"

namespace duetos::drivers::gpu::intel
{

// MI_BATCH_BUFFER_START: opcode 0x31, len field 1 (3 dwords).
static_assert(kMiBatchBufferStart == 0x18800001u, "MI_BATCH_BUFFER_START header");
static_assert(EncodeBatchBufferStart(0x01234000ull, /*ggtt=*/true).dw[0] == 0x18800001u, "bb_start ggtt header");
static_assert(EncodeBatchBufferStart(0x01234000ull, /*ggtt=*/true).dw[1] == 0x01234000u, "bb_start addr lo");
static_assert(EncodeBatchBufferStart(((1ull << 32) | 0x01234000ull), true).dw[2] == 0x1u, "bb_start addr hi (48-bit)");
static_assert(EncodeBatchBufferStart(0x01234000ull, /*ggtt=*/false).dw[0] == 0x18800101u, "bb_start ppgtt bit8");
static_assert(kMiBatchBufferEnd == 0x05000000u, "MI_BATCH_BUFFER_END header");

// PIPE_CONTROL post-sync QW write.
static_assert(kGfxOpPipeControl6 == 0x7A000004u, "GFX_OP_PIPE_CONTROL(6) header");
static_assert(EncodePipeControlQwWrite(0x0ABCD000ull, 0x42ull).dw[0] == 0x7A000004u, "pipe_control header");
static_assert(EncodePipeControlQwWrite(0x0ABCD000ull, 0x42ull).dw[1] == 0x01104000u,
              "pipe_control flags (qw|gtt|stall)");
static_assert(EncodePipeControlQwWrite(0x0ABCD000ull, 0x42ull).dw[2] == 0x0ABCD000u, "pipe_control addr lo");
static_assert(EncodePipeControlQwWrite(0x0ABCD000ull, 0x42ull).dw[4] == 0x42u, "pipe_control value lo");

// 2D BLT. Constants derived from the i915 macro EXPRESSIONS
// (client 0x2<<29, opcode 0x50/0x53<<22, depth 3<<24, ROP 0xF0/0xCC<<16,
// write A+RGB 3<<20) and computed here — a wrong shift fails the build.
static_assert(kXyColorBltCmd == 0x54000000u, "XY_COLOR_BLT client+opcode");
static_assert(kXySrcCopyBltCmd == 0x54C00000u, "XY_SRC_COPY_BLT client+opcode");
static_assert(kMiFlushDw == 0x13000001u, "MI_FLUSH_DW header");
constexpr BltSurfaceGeometry kBltSurfaceTest{0x4000u, 64u, 64u, 256u, 32u};
static_assert(IsBltSurfaceGeometryValid(kBltSurfaceTest), "valid 32-bpp BLT surface geometry");
static_assert(IsBltRectValid(kBltSurfaceTest, 4u, 8u, 32u, 16u), "in-bounds BLT rect");
static_assert(!IsBltRectValid(kBltSurfaceTest, 48u, 0u, 32u, 1u), "out-of-bounds BLT rect rejected");
constexpr ColorBltPacket kCbTest = EncodeColorBlt(0x800000ull, 7680u, 10u, 20u, 110u, 70u, 0xFF3366CCu);
static_assert(kCbTest.dw[0] == 0x54300005u, "color_blt BR00 (cmd|rgba|len5)");
static_assert(kCbTest.dw[1] == 0x03F01E00u, "color_blt BR13 (depth32|fill|pitch7680)");
static_assert(kCbTest.dw[2] == 0x0014000Au, "color_blt dst top-left (20,10)");
static_assert(kCbTest.dw[3] == 0x0046006Eu, "color_blt dst bot-right (70,110)");
static_assert(kCbTest.dw[6] == 0xFF3366CCu, "color_blt fill colour");
constexpr SrcCopyBltPacket kScTest =
    EncodeSrcCopyBlt(0x900000ull, 7680u, 100u, 100u, 164u, 164u, 0xA00000ull, 256u, 0u, 0u);
static_assert(kScTest.dw[0] == 0x54F00008u, "src_copy BR00 (cmd|rgba|len8)");
static_assert(kScTest.dw[1] == 0x03CC1E00u, "src_copy BR13 (depth32|srccopy|pitch)");
static_assert(kScTest.dw[7] == 0x100u, "src_copy src pitch");

// Gen12+ / Xe / Xe2 XY_FAST_COLOR_BLT (16 DWORDs).
static_assert(kXyFastColorBltCmd == 0x51000000u, "XY_FAST_COLOR_BLT client+opcode");
static_assert(kXyFastColorBltDepth32 == 0x00100000u, "XY_FAST_COLOR_BLT 32-bpp depth");
static_assert(IntelSelectBltKind(0x1916u) == IntelBltKind::LegacyColorBlt, "SKL uses XY_COLOR_BLT");
static_assert(IntelSelectBltKind(0x8A52u) == IntelBltKind::LegacyColorBlt, "ICL uses XY_COLOR_BLT");
static_assert(IntelSelectBltKind(0x9A49u) == IntelBltKind::FastColorBlt, "TGL uses XY_FAST_COLOR_BLT");
static_assert(IntelSelectBltKind(0x4680u) == IntelBltKind::FastColorBlt, "ADL uses XY_FAST_COLOR_BLT");
static_assert(IntelSelectBltKind(0x56A0u) == IntelBltKind::FastColorBlt, "DG2 uses XY_FAST_COLOR_BLT");
static_assert(IntelSelectBltKind(0x7D55u) == IntelBltKind::FastColorBlt, "MTL uses XY_FAST_COLOR_BLT");
static_assert(IntelSelectBltKind(0xE20Bu) == IntelBltKind::FastColorBlt, "BMG uses XY_FAST_COLOR_BLT");
constexpr FastColorBltPacket kFastCbTest =
    EncodeFastColorBlt(0x0000000180000000ull, 7680u, 10u, 20u, 110u, 70u, 0xFF3366CCu, true);
static_assert(kFastCbTest.dw[0] == 0x5110000Eu, "fast_color_blt DW0 (cmd|depth32|len14)");
static_assert(kFastCbTest.dw[1] == 0x00001DFFu, "fast_color_blt DW1 (linear pitch-1)");
static_assert(kFastCbTest.dw[2] == 0x0014000Au, "fast_color_blt DW2 top-left (20,10)");
static_assert(kFastCbTest.dw[3] == 0x0046006Eu, "fast_color_blt DW3 bot-right (70,110)");
static_assert(kFastCbTest.dw[4] == 0x80000000u, "fast_color_blt DW4 dst lo");
static_assert(kFastCbTest.dw[5] == 0x00000001u, "fast_color_blt DW5 dst hi");
static_assert(kFastCbTest.dw[6] == 0x80000000u, "fast_color_blt DW6 sysmem target");
static_assert(kFastCbTest.dw[7] == 0xFF3366CCu, "fast_color_blt DW7 fill colour");
static_assert(kFastCbTest.dw[15] == 0u, "fast_color_blt DW15 reserved zero");

// Gen12+ / Xe / Xe2 XY_FAST_COPY_BLT (10 DWORDs), MI_FLUSH_DW fence, MI_SEMAPHORE_WAIT, MI_ARB_CHECK.
static_assert(kXyFastCopyBltCmd == 0x50800000u, "XY_FAST_COPY_BLT client+opcode");
constexpr FastCopyBltParams kFastCopyTestParams{
    0x0000000180000000ull,  4096u, 0u, 0u, 128u, 64u, IntelBltTiling::Tile4, 0x0000000190000000ull, 512u, 0u, 0u,
    IntelBltTiling::Linear,
};
static_assert(IsFastCopyBltValid(kFastCopyTestParams), "valid XY_FAST_COPY_BLT Tile4<-Linear params");
constexpr FastCopyBltPacket kFastCopyTest = EncodeFastCopyBlt(kFastCopyTestParams);
static_assert(kFastCopyTest.dw[0] == 0x50804008u, "fast_copy_blt DW0 (dst Tile4, src Linear, len 8)");
static_assert(kFastCopyTest.dw[1] == (kXyFastCopyBr13DstTile4 | kXyFastCopyBr13Depth32 | 1024u),
              "fast_copy_blt DW1 (dst Tile4 bit, 32-bpp, pitch in dwords)");
static_assert(kFastCopyTest.dw[7] == 512u, "fast_copy_blt DW7 linear src pitch in bytes");

constexpr MiFlushDwPacket kFlushFenceTest =
    EncodeMiFlushDwFence(0x0000000180001000ull, 0x0123456789ABCDEFull, true, true, true);
static_assert(IsMiFlushDwAddrValid(0x0000000180001000ull), "valid 8-byte aligned MI_FLUSH_DW addr");
static_assert(!IsMiFlushDwAddrValid(0x0000000180001004ull), "unaligned MI_FLUSH_DW addr rejected");
static_assert(kFlushFenceTest.dw[0] == 0x13044103u, "MI_FLUSH_DW fence DW0 (post-sync|tlb|notify|len3)");
static_assert(kFlushFenceTest.dw[1] == 0x80001004u, "MI_FLUSH_DW fence DW1 (addr lo | GGTT)");
static_assert(kFlushFenceTest.dw[2] == 0x00000001u, "MI_FLUSH_DW fence DW2 (addr hi)");
static_assert(kFlushFenceTest.dw[3] == 0x89ABCDEFu, "MI_FLUSH_DW fence DW3 (seq lo)");
static_assert(kFlushFenceTest.dw[4] == 0x01234567u, "MI_FLUSH_DW fence DW4 (seq hi)");

constexpr MiSemaphoreWaitPacket kSemWaitTest =
    EncodeMiSemaphoreWait(0x0000000240002000ull, 0x42u, MiSemaphoreCompareOp::GreaterOrEqual, true, true);
static_assert(IsMiSemaphoreAddrValid(0x0000000240002000ull), "valid 4-byte aligned MI_SEMAPHORE_WAIT addr");
static_assert(!IsMiSemaphoreAddrValid(0x0000000240002002ull), "unaligned MI_SEMAPHORE_WAIT addr rejected");
static_assert(kSemWaitTest.dw[0] == 0x0E409002u, "MI_SEMAPHORE_WAIT DW0 (ggtt|poll|ge|len2)");
static_assert(kSemWaitTest.dw[1] == 0x42u, "MI_SEMAPHORE_WAIT DW1 compare value");
static_assert(kSemWaitTest.dw[2] == 0x40002000u, "MI_SEMAPHORE_WAIT DW2 addr lo");
static_assert(kSemWaitTest.dw[3] == 0x00000002u, "MI_SEMAPHORE_WAIT DW3 addr hi");

static_assert(EncodeMiArbCheck(false) == 0x02800000u, "MI_ARB_CHECK default");
static_assert(EncodeMiArbCheck(true) == 0x02800001u, "MI_ARB_CHECK pre-parser disable");

void IntelGpuCmdsSelfTest()
{
    // Encoders are compile-proven above; emit the grep-able sentinel
    // (and re-check at runtime for completeness).
    const BatchStartPacket bb = EncodeBatchBufferStart(0x01234000ull, /*ggtt=*/true);
    const PipeControlPacket pc = EncodePipeControlQwWrite(0x0ABCD000ull, 0x42ull);
    const ColorBltPacket cb = EncodeColorBlt(0x800000ull, 7680u, 10u, 20u, 110u, 70u, 0xFF3366CCu);
    const FastColorBltPacket fcb =
        EncodeFastColorBlt(0x0000000180000000ull, 7680u, 10u, 20u, 110u, 70u, 0xFF3366CCu, true);
    const FastCopyBltPacket fcp = EncodeFastCopyBlt(kFastCopyTestParams);
    const MiFlushDwPacket mfd = EncodeMiFlushDwFence(0x0000000180001000ull, 0x0123456789ABCDEFull, true, true, true);
    const MiSemaphoreWaitPacket msw =
        EncodeMiSemaphoreWait(0x0000000240002000ull, 0x42u, MiSemaphoreCompareOp::GreaterOrEqual, true, true);
    // bytes must cover pitch_bytes * height = 256 * 64 = 0x4000. This read
    // 0x1000, which is 4x undersized, so IsBltSurfaceGeometryValid rejected
    // it and this self-test printed FAIL on every single boot since it was
    // written — silently, because it only logs and never panics. The
    // compile-time kBltSurfaceTest above uses the correct 0x4000; only the
    // runtime copy carried the typo.
    //
    // constexpr + static_assert so a future edit to these numbers fails the
    // build instead of quietly re-introducing a per-boot FAIL line that
    // nobody reads.
    constexpr BltSurfaceGeometry surface{0x4000u, 64u, 64u, 256u, 32u};
    static_assert(IsBltSurfaceGeometryValid(surface), "runtime self-test surface must be valid");
    static_assert(IsBltRectValid(surface, 4u, 8u, 32u, 16u), "runtime self-test in-bounds rect");
    static_assert(!IsBltRectValid(surface, 48u, 0u, 32u, 1u), "runtime self-test out-of-bounds rect rejected");
    const bool ok = bb.dw[0] == 0x18800001u && bb.dw[1] == 0x01234000u && kMiBatchBufferEnd == 0x05000000u &&
                    pc.dw[0] == 0x7A000004u && pc.dw[1] == 0x01104000u && cb.dw[0] == 0x54300005u &&
                    cb.dw[1] == 0x03F01E00u && fcb.dw[0] == 0x5110000Eu && fcb.dw[1] == 0x00001DFFu &&
                    fcb.dw[7] == 0xFF3366CCu && fcp.dw[0] == 0x50804008u && mfd.dw[0] == 0x13044103u &&
                    msw.dw[0] == 0x0E409002u && EncodeMiArbCheck(false) == 0x02800000u && kMiFlushDw == 0x13000001u &&
                    IsBltSurfaceGeometryValid(surface) && IsBltRectValid(surface, 4u, 8u, 32u, 16u) &&
                    !IsBltRectValid(surface, 48u, 0u, 32u, 1u);
    if (ok)
    {
        arch::SerialWrite("[gpu/intel/cmds] selftest PASS (MI_BATCH_BUFFER_START + PIPE_CONTROL + XY_COLOR_BLT + "
                          "XY_FAST_COLOR_BLT + surface gate)\n");
        IntelGucSelfTest();
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x434Du /* 'CM' */);
    arch::SerialWrite("[gpu/intel/cmds] selftest FAIL (command encoders)\n");
}

} // namespace duetos::drivers::gpu::intel
