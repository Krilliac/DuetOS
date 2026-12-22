#pragma once

/*
 * DuetOS - row loops of the compositor over RAM surfaces: constant-colour
 * blend, per-pixel-alpha blend and row copy.
 *
 * RAM only. The compose shadow, the presented snapshot and heap bitmaps
 * qualify; the live framebuffer may be device memory in a foreign pixel
 * layout, so its loops stay in framebuffer.cpp.
 *
 * Every pixel equals `BlendOver` (blend_math.h) bit for bit;
 * tests/host/test_blend.cpp checks that. The caller clips and owns both
 * buffers. Pitches of a surface are in bytes, of a source bitmap in pixels,
 * as in framebuffer.h.
 *
 * Context: any. No allocation, no lock.
 */

#include "util/types.h"

namespace duetos::drivers::video
{

/// Blend `src_rgb` (0x00RRGGBB) at alpha `src_a` over `w` x `h` pixels.
void SurfaceBlendFill(u32* dst, u64 dst_pitch, u32 w, u32 h, u32 src_rgb, u8 src_a);

/// Blend straight-alpha 0xAARRGGBB pixels over `dst`. A source pixel with
/// alpha 0 leaves its destination untouched, unused top byte included.
/// Returns the number of source pixels whose alpha is not 0.
u64 SurfaceBlendRgba(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h);

/// Copy `w` x `h` pixels. Both pitches are in bytes; the areas must not overlap.
void SurfaceCopy(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h);

// One pixel at a time: the reference the vector rows must match, and what
// runs when no vector unit may be used.
void SurfaceBlendFillScalar(u32* dst, u64 dst_pitch, u32 w, u32 h, u32 src_rgb, u8 src_a);
u64 SurfaceBlendRgbaScalar(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h);
void SurfaceCopyScalar(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h);

} // namespace duetos::drivers::video
