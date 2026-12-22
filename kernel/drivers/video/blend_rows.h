#pragma once

/*
 * DuetOS - row loops of the compositor over RAM surfaces: constant-colour
 * blend, per-pixel-alpha blend, row copy and backdrop blur.
 *
 * RAM only. The compose shadow, the presented snapshot and heap bitmaps
 * qualify; the live framebuffer may be device memory in a foreign pixel
 * layout, so apart from `SurfaceCopyToLive` its loops stay in
 * framebuffer.cpp.
 *
 * The plain names use SSE2 or AVX2 rows inside kernel vector sections
 * (arch/x86_64/fpu.h) of at most `kSurfaceBandPixels` pixels each, because a
 * section holds off preemption. Where no section can be had (interrupt
 * context, no vector unit) and on small areas they run the scalar loops.
 * Either way every pixel equals `BlendOver` (blend_math.h) and
 * `BackdropBlurScalarEngine` bit for bit; tests/host/test_blend.cpp checks
 * that. The caller clips and owns both buffers. Pitches of a surface are in
 * bytes, of a source bitmap in pixels, as in framebuffer.h.
 *
 * Context: any. No allocation, no lock.
 */

#include "util/types.h"

namespace duetos::drivers::video
{

/// Most pixels handled in one vector section by a blend or a copy, unless a
/// single row is longer. The blur does more work per pixel and takes a
/// quarter of it; down the columns a section ends with the block of up to 8
/// columns that reaches the quarter.
inline constexpr u32 kSurfaceBandPixels = 32768;

/// Smaller areas, or rows narrower than `kSurfaceVectorMinWidth`, stay
/// scalar. A section costs about 0.6 us (release kernel under KVM, the
/// 64x1 row of `bench blend`), which vector rows win back after some 150
/// blended or 3000 copied pixels.
inline constexpr u32 kSurfaceBlendMinPixels = 256;
inline constexpr u32 kSurfaceCopyMinPixels = 4096;
inline constexpr u32 kSurfaceVectorMinWidth = 8;

/// Blend `src_rgb` (0x00RRGGBB) at alpha `src_a` over `w` x `h` pixels.
void SurfaceBlendFill(u32* dst, u64 dst_pitch, u32 w, u32 h, u32 src_rgb, u8 src_a);

/// Blend straight-alpha 0xAARRGGBB pixels over `dst`. A source pixel with
/// alpha 0 leaves its destination untouched, unused top byte included.
/// Returns the number of source pixels whose alpha is not 0.
u64 SurfaceBlendRgba(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h);

/// Copy `w` x `h` pixels. Both pitches are in bytes; the areas must not overlap.
void SurfaceCopy(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h);

/// `SurfaceCopy` onto the live framebuffer in the native BGRX layout. Never
/// wider than 16-byte stores: a hypervisor that traps the access has to
/// emulate the instruction, and an emulator may not know VEX encodings.
void SurfaceCopyToLive(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h);

/// Pixel loops for `BackdropBlurAndTintRect` (backdrop_blur.h).
struct SurfaceBlurEngine
{
    static void Blur(u32* roi, u64 stride, u32 w, u32 h, u32 r, u32 passes, u32* line_scratch);
    static void Tint(u32* roi, u64 stride, u32 w, u32 h, u32 tint_rgb, u8 tint_a);
};

// One pixel at a time: the reference the vector rows must match, and what
// runs when no vector unit may be used.
void SurfaceBlendFillScalar(u32* dst, u64 dst_pitch, u32 w, u32 h, u32 src_rgb, u8 src_a);
u64 SurfaceBlendRgbaScalar(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h);
void SurfaceCopyScalar(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h);

} // namespace duetos::drivers::video
