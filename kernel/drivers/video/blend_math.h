#pragma once

// DuetOS — Porter-Duff "over" blend math.
//
// Pure constexpr arithmetic with no kernel dependencies, so the hosted
// unit test (tests/host/test_blend.cpp) can include this header
// directly and exercise the math in milliseconds rather than booting
// QEMU. The framebuffer alpha primitives (FramebufferBlendFill,
// FramebufferBlendPixel, FramebufferBlendRgba) all funnel their
// inner loop through `BlendOver` so the math has exactly one source
// of truth — if the test passes, every blend path in the chrome uses
// the same rounding, the same fast paths, and the same channel layout
// (0x00RRGGBB).

#include "util/types.h"

namespace duetos::drivers::video
{

// Porter-Duff "src over dst" blend.
//
//   dst_rgb / src_rgb : 0x00RRGGBB (low 24 bits used; high byte ignored)
//   src_a             : 0..255 source alpha
//   returns           : 0x00RRGGBB blended result
//
// Fast paths: src_a == 0 returns dst unchanged (the no-op case the
// per-pixel loop in BlendRgba relies on for sparse atlases); src_a ==
// 255 returns src unchanged (saves the divide on opaque pixels).
//
// Intermediate channel math uses the (n + 127) / 255 rounding form so
// 0x80 over a black background lands on 0x80 (±1) instead of 0x7F —
// matches what the inline math in `FramebufferBlendFill` was doing
// before blend_math.h existed.
constexpr u32 BlendOver(u32 dst_rgb, u32 src_rgb, u8 src_a)
{
    if (src_a == 0)
    {
        return dst_rgb;
    }
    if (src_a == 255)
    {
        return src_rgb & 0x00FFFFFFU;
    }
    const u32 ia = 255U - src_a;
    const u32 dr = (dst_rgb >> 16) & 0xFFU;
    const u32 dg = (dst_rgb >> 8) & 0xFFU;
    const u32 db = dst_rgb & 0xFFU;
    const u32 sr = (src_rgb >> 16) & 0xFFU;
    const u32 sg = (src_rgb >> 8) & 0xFFU;
    const u32 sb = src_rgb & 0xFFU;
    const u32 r = (sr * src_a + dr * ia + 127U) / 255U;
    const u32 g = (sg * src_a + dg * ia + 127U) / 255U;
    const u32 b = (sb * src_a + db * ia + 127U) / 255U;
    return (r << 16) | (g << 8) | b;
}

// Multiply the alpha byte of an ARGB by a 0..255 scale. RGB channels
// pass through unchanged. Used by the theme system so a single base
// ARGB (e.g. 0x1AFFFFFF for a hover wash) gets per-theme intensity
// modulation without redefining the colour itself.
constexpr u32 ScaleAlpha(u32 argb, u8 scale)
{
    const u32 a = (argb >> 24) & 0xFFU;
    const u32 na = (a * scale + 127U) / 255U;
    return (na << 24) | (argb & 0x00FFFFFFU);
}

// Convenience wrapper: unpack straight-alpha 0xAARRGGBB and blend over
// `dst_rgb` (0x00RRGGBB) through `BlendOver`. Keeps frosted-glass tinting
// and hover-wash paths on the single source of truth.
constexpr u32 BlendOverArgb(u32 dst_rgb, u32 src_argb)
{
    return BlendOver(dst_rgb, src_argb & 0x00FFFFFFU, static_cast<u8>((src_argb >> 24) & 0xFFU));
}

// Composite a frosted-glass tint over a pre-blurred wallpaper pixel.
//
//   blurred_rgb : 0x00RRGGBB sampled from the pre-blurred backdrop cache
//   tint_argb   : 0x00RRGGBB (uses `tint_alpha` directly) or 0xAARRGGBB
//                 (modulates the ARGB alpha byte by `tint_alpha / 255`)
//   tint_alpha  : 0..255 glass opacity / modulation factor (0 = pure backdrop)
//   returns     : 0x00RRGGBB composited pixel
constexpr u32 BlendPreblurredTintPixel(u32 blurred_rgb, u32 tint_argb, u8 tint_alpha) noexcept
{
    if (tint_alpha == 0U)
    {
        return blurred_rgb & 0x00FFFFFFU;
    }
    const u32 argb_a = (tint_argb >> 24) & 0xFFU;
    const u8 eff_a = (argb_a == 0U || argb_a == 255U)
                         ? tint_alpha
                         : static_cast<u8>((argb_a * static_cast<u32>(tint_alpha) + 127U) / 255U);
    return BlendOver(blurred_rgb & 0x00FFFFFFU, tint_argb & 0x00FFFFFFU, eff_a);
}

// Blend one scanline of `count` pre-blurred backdrop pixels with a frosted
// glass tint (`tint_argb`, `tint_alpha`) into `dst_row`.
// O(count), zero heap allocation, safe on null pointers or count == 0.
constexpr void AeroGlassBlendRow(u32* dst_row, const u32* blurred_row, u32 count, u32 tint_argb, u8 tint_alpha) noexcept
{
    if (dst_row == nullptr || blurred_row == nullptr || count == 0U)
    {
        return;
    }
    for (u32 i = 0U; i < count; ++i)
    {
        dst_row[i] = BlendPreblurredTintPixel(blurred_row[i], tint_argb, tint_alpha);
    }
}

} // namespace duetos::drivers::video
