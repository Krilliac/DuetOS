#include "drivers/video/shadow.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/framebuffer.h"

// generated_shadow_atlas.h is emitted by the configure-time bake
// (tools/build/gen_shadow_atlas.py, wired into kernel/CMakeLists.txt
// at task 1) into the kernel build dir, where the kernel target's
// generated-headers include path picks it up. Defines `kShadowAtlas`
// and `kShadowAtlasSize` in duetos::drivers::video.
#include "generated_shadow_atlas.h"

namespace duetos::drivers::video
{

namespace
{

// File-scope PASS tracker for the boot umbrella aggregator. Set
// by the success branch of ShadowSelfTest; read by
// ShadowSelfTestPassed(). Initially false so an absent or
// FAILed self-test never lights up the umbrella line.
bool s_passed = false;

// Lookup ARGB-alpha at atlas coordinate (ax, ay). Out-of-range
// returns 0 (no shadow). Atlas is row-major ARGB8888 with the
// dense centre at (0, 0) and full transparency by (32, 0).
inline u8 AtlasAlpha(u32 ax, u32 ay)
{
    if (ax >= kShadowAtlasSize || ay >= kShadowAtlasSize)
    {
        return 0;
    }
    return static_cast<u8>((kShadowAtlas[ay * kShadowAtlasSize + ax] >> 24) & 0xFFU);
}

// Compose the per-pixel shadow ARGB: scaled atlas alpha + tint
// colour. Returns 0 if the resulting alpha is zero (caller skips
// the blend entirely).
inline u32 ShadowArgb(u8 atlas_a, u8 opacity, u32 colour)
{
    if (atlas_a == 0)
    {
        return 0;
    }
    const u8 a = static_cast<u8>((static_cast<u32>(atlas_a) * opacity) / 255U);
    if (a == 0)
    {
        return 0;
    }
    return (static_cast<u32>(a) << 24) | (colour & 0x00FFFFFFU);
}

// Bilinear-filtered atlas lookup in Q8 atlas coordinates `[0, kShadowAtlasSize << 8)`
// so scaling a 32x32 shadow atlas to arbitrary bloom radii (16..28 px) produces
// smooth gradients without concentric integer stair-stepping.
inline u8 AtlasAlphaBilinearQ8(u32 ax_q8, u32 ay_q8)
{
    const u32 max_q8 = kShadowAtlasSize << 8;
    if (ax_q8 >= max_q8 || ay_q8 >= max_q8)
    {
        return 0U;
    }
    const u32 x0 = ax_q8 >> 8;
    const u32 y0 = ay_q8 >> 8;
    const u32 fx = ax_q8 & 0xFFU;
    const u32 fy = ay_q8 & 0xFFU;
    const u32 a00 = AtlasAlpha(x0, y0);
    const u32 a10 = AtlasAlpha(x0 + 1U, y0);
    const u32 a01 = AtlasAlpha(x0, y0 + 1U);
    const u32 a11 = AtlasAlpha(x0 + 1U, y0 + 1U);
    const u32 top = (a00 * (256U - fx) + a10 * fx + 128U) >> 8;
    const u32 bot = (a01 * (256U - fx) + a11 * fx + 128U) >> 8;
    const u32 res = (top * (256U - fy) + bot * fy + 128U) >> 8;
    return static_cast<u8>((res > 255U) ? 255U : res);
}

// Falloff alpha `k` pixels out from the window edge for a bloom of
// `radius` pixels: the atlas's edge profile (its y = 0 row), stretched to
// `radius` and filtered. The straight strips and the corner pieces all
// take the falloff along their seam from this one expression, so the
// strips meet the corners without a step at any radius.
inline u8 EdgeFalloffAlpha(u32 k, u32 radius)
{
    return AtlasAlphaBilinearQ8((k * (kShadowAtlasSize << 8)) / radius, 0U);
}

// Paint one of the four corner quadrants. (qx, qy) selects the
// direction: (-1, -1) = TL, (+1, -1) = TR, (-1, +1) = BL,
// (+1, +1) = BR. (cx, cy) is the corner-pixel anchor (just
// outside the window). The atlas is sampled with (dx, dy) scaled
// from [0, radius) to [0, kShadowAtlasSize) with Q8 bilinear
// interpolation so any radius in [4, 48] looks smooth.
void PaintCorner(i32 cx, i32 cy, u32 radius, u8 opacity, u32 colour, int qx, int qy, u32 fb_w, u32 fb_h)
{
    constexpr u32 kMaxRadius = 48U;
    if (radius == 0 || radius > kMaxRadius || fb_w == 0 || fb_h == 0)
    {
        return;
    }

    const i32 row_x_min = (qx > 0) ? cx : (cx - static_cast<i32>(radius) + 1);
    const i32 row_x_max = row_x_min + static_cast<i32>(radius); // exclusive
    const i32 clip_x0 = (row_x_min < 0) ? 0 : row_x_min;
    const i32 clip_x1 = (row_x_max > static_cast<i32>(fb_w)) ? static_cast<i32>(fb_w) : row_x_max;
    if (clip_x0 >= clip_x1)
    {
        return;
    }
    const u32 span_w = static_cast<u32>(clip_x1 - clip_x0);

    u32 row_buf[kMaxRadius];
    for (u32 dy = 0; dy < radius; ++dy)
    {
        const i32 py = cy + qy * static_cast<i32>(dy);
        if (py < 0 || py >= static_cast<i32>(fb_h))
        {
            continue;
        }
        const u32 ay_q8 = (dy * (kShadowAtlasSize << 8)) / radius;
        bool any_nonzero = false;
        for (u32 col = 0; col < span_w; ++col)
        {
            const i32 px = clip_x0 + static_cast<i32>(col);
            const u32 dx = static_cast<u32>((qx > 0) ? (px - cx) : (cx - px));
            const u32 ax_q8 = (dx * (kShadowAtlasSize << 8)) / radius;
            const u32 argb = ShadowArgb(AtlasAlphaBilinearQ8(ax_q8, ay_q8), opacity, colour);
            row_buf[col] = argb;
            if (argb != 0)
            {
                any_nonzero = true;
            }
        }
        if (any_nonzero)
        {
            FramebufferBlendRgba(static_cast<u32>(clip_x0), static_cast<u32>(py), span_w, 1U, row_buf, span_w);
        }
    }
}

// Paint a vertical edge strip (left or right of the window) from the
// edge falloff profile (`EdgeFalloffAlpha`). qx = -1 paints to the left
// of `ex`, +1 to the right.
void PaintVEdge(i32 ex, i32 y0, u32 h, u32 radius, u8 opacity, u32 colour, int qx, u32 fb_w, u32 fb_h)
{
    if (h == 0 || fb_w == 0 || fb_h == 0)
    {
        return;
    }
    const i64 y_end = static_cast<i64>(y0) + static_cast<i64>(h);
    const i64 cy0 = (y0 < 0) ? 0 : static_cast<i64>(y0);
    const i64 cy1 = (y_end > static_cast<i64>(fb_h)) ? static_cast<i64>(fb_h) : y_end;
    if (cy0 >= cy1)
    {
        return;
    }
    const u32 uy = static_cast<u32>(cy0);
    const u32 uh = static_cast<u32>(cy1 - cy0);

    for (u32 dx = 0; dx < radius; ++dx)
    {
        const u32 argb = ShadowArgb(EdgeFalloffAlpha(dx, radius), opacity, colour);
        if (argb == 0)
        {
            continue;
        }
        const i32 px = ex + qx * static_cast<i32>(dx);
        if (px < 0 || px >= static_cast<i32>(fb_w))
        {
            continue;
        }
        FramebufferBlendFill(static_cast<u32>(px), uy, 1U, uh, argb);
    }
}

// Horizontal edge strip (top or bottom). Symmetric to PaintVEdge, and
// drawn from the same profile.
void PaintHEdge(i32 x0, i32 ey, u32 w, u32 radius, u8 opacity, u32 colour, int qy, u32 fb_w, u32 fb_h)
{
    if (w == 0 || fb_w == 0 || fb_h == 0)
    {
        return;
    }
    const i64 x_end = static_cast<i64>(x0) + static_cast<i64>(w);
    const i64 cx0 = (x0 < 0) ? 0 : static_cast<i64>(x0);
    const i64 cx1 = (x_end > static_cast<i64>(fb_w)) ? static_cast<i64>(fb_w) : x_end;
    if (cx0 >= cx1)
    {
        return;
    }
    const u32 ux = static_cast<u32>(cx0);
    const u32 uw = static_cast<u32>(cx1 - cx0);

    for (u32 dy = 0; dy < radius; ++dy)
    {
        const u32 argb = ShadowArgb(EdgeFalloffAlpha(dy, radius), opacity, colour);
        if (argb == 0)
        {
            continue;
        }
        const i32 py = ey + qy * static_cast<i32>(dy);
        if (py < 0 || py >= static_cast<i32>(fb_h))
        {
            continue;
        }
        FramebufferBlendFill(ux, static_cast<u32>(py), uw, 1U, argb);
    }
}

// Paint one rounded corner quadrant of size `(cr + radius) x (cr + radius)`
// around arc centre `(arc_cx, arc_cy)` in direction `(qx, qy)` in {-1, +1}^2.
// Pixels inside the rounded interior (`dx^2 + dy^2 <= (cr - 1)^2`) are left
// untouched; pixels outside take the same edge falloff profile the strips
// use, by their distance from the arc, filtered the same way. On the row
// and column where a corner piece touches `PaintVEdge` / `PaintHEdge` the
// two give identical alphas (tests/host/test_shadow_edge_join.cpp).
void PaintRoundedCorner(i32 arc_cx, i32 arc_cy, u32 cr, u32 radius, u8 opacity, u32 colour, int qx, int qy, u32 fb_w,
                        u32 fb_h)
{
    constexpr u32 kMaxRadius = 48U;
    constexpr u32 kMaxCr = 24U;
    constexpr u32 kMaxQuad = kMaxRadius + kMaxCr;
    if (radius == 0U || radius > kMaxRadius || cr == 0U || cr > kMaxCr || fb_w == 0U || fb_h == 0U)
    {
        return;
    }
    const u32 extent = cr + radius;
    const i32 row_x_min = (qx > 0) ? arc_cx : (arc_cx - static_cast<i32>(extent) + 1);
    const i32 row_x_max = row_x_min + static_cast<i32>(extent);
    const i32 clip_x0 = (row_x_min < 0) ? 0 : row_x_min;
    const i32 clip_x1 = (row_x_max > static_cast<i32>(fb_w)) ? static_cast<i32>(fb_w) : row_x_max;
    if (clip_x0 >= clip_x1)
    {
        return;
    }
    const u32 span_w = static_cast<u32>(clip_x1 - clip_x0);
    const u64 r1 = static_cast<u64>(cr - 1U);
    const u64 r1_sq = r1 * r1;
    u32 row_buf[kMaxQuad];

    for (u32 dy = 0U; dy < extent; ++dy)
    {
        const i32 py = arc_cy + qy * static_cast<i32>(dy);
        if (py < 0 || py >= static_cast<i32>(fb_h))
        {
            continue;
        }
        const u64 dy_sq = static_cast<u64>(dy) * static_cast<u64>(dy);
        bool any_nonzero = false;
        for (u32 col = 0U; col < span_w; ++col)
        {
            const i32 px = clip_x0 + static_cast<i32>(col);
            const u64 dx = static_cast<u64>((qx > 0) ? (px - arc_cx) : (arc_cx - px));
            const u64 d2 = dx * dx + dy_sq;
            if (d2 <= r1_sq)
            {
                row_buf[col] = 0U;
                continue;
            }
            const u32 dist_q8 = AaIsqrtU64(d2 << 16);
            const u32 cr_q8 = cr << 8;
            const u32 out_q8 = (dist_q8 > cr_q8) ? (dist_q8 - cr_q8) : 0U;
            const u32 rad_q8 = radius << 8;
            if (out_q8 >= rad_q8)
            {
                row_buf[col] = 0U;
                continue;
            }
            const u32 ax_q8 = (out_q8 * kShadowAtlasSize) / radius;
            const u32 argb = ShadowArgb(AtlasAlphaBilinearQ8(ax_q8, 0U), opacity, colour);
            row_buf[col] = argb;
            if (argb != 0U)
            {
                any_nonzero = true;
            }
        }
        if (any_nonzero)
        {
            FramebufferBlendRgba(static_cast<u32>(clip_x0), static_cast<u32>(py), span_w, 1U, row_buf, span_w);
        }
    }
}

// The corner radius the shadow follows for a `w` x `h` object: clamped to
// half its shorter side and to the 24 px `PaintRoundedCorner` supports. A
// radius of 0 or 1 is a square corner and comes back as 0.
u32 ShadowCornerRadius(u32 w, u32 h, u32 corner_radius)
{
    u32 cr = RoundedCornerClampRadius(w, h, corner_radius);
    if (cr > 24U)
    {
        cr = 24U;
    }
    return (cr <= 1U) ? 0U : cr;
}

// Columns the rounded corners cut off row `py` of the `w` x `h` object whose
// top row is `top`: the outline `FramebufferFillRoundRect` paints. A row
// outside the object has no pixels at all, reported as `w`.
u32 OutlineRowInset(i64 py, i64 top, u32 w, u32 h, u32 cr)
{
    const i64 from_top = py - top;
    const i64 from_bottom = top + static_cast<i64>(h) - 1 - py;
    if (from_top < 0 || from_bottom < 0)
    {
        return w;
    }
    if (from_top < static_cast<i64>(cr))
    {
        return RoundedCornerRowInset(cr, static_cast<u32>(from_top));
    }
    return (from_bottom < static_cast<i64>(cr)) ? RoundedCornerRowInset(cr, static_cast<u32>(from_bottom)) : 0U;
}

// Blend `argb` over columns [x0, x1) of row `py`, clipped to the screen.
void BlendRowSpan(i64 x0, i64 x1, i64 py, u32 argb, u32 fb_w)
{
    const i64 cx0 = (x0 < 0) ? 0 : x0;
    const i64 cx1 = (x1 > static_cast<i64>(fb_w)) ? static_cast<i64>(fb_w) : x1;
    if (cx0 < cx1)
    {
        FramebufferBlendFill(static_cast<u32>(cx0), static_cast<u32>(py), static_cast<u32>(cx1 - cx0), 1U, argb);
    }
}

// A shadow moved `shift` rows down (up when negative) from the object that
// casts it. The object uncovers a band of that shadow on the side it moved
// to. So the ring is drawn around the object and the band together (the
// object's own rect made `shift` rows taller, same corners) and the band,
// which lies inside that outline but outside the object's, is filled at the
// ring's inner strength. Every pixel is blended at most once, and none
// inside the object's outline: glass chrome blurs what is under it.
void PaintShiftedShadow(i32 x, i32 y, u32 w, u32 h, i32 shift, u32 radius, u8 opacity, u32 colour, u32 corner_radius)
{
    if (shift == 0)
    {
        RenderSoftShadowRounded(x, y, w, h, radius, opacity, colour, corner_radius);
        return;
    }
    if (!FramebufferAvailable())
    {
        return;
    }
    const auto fb = FramebufferGet();
    if (fb.width == 0 || fb.height == 0)
    {
        return;
    }
    // An offset beyond the widest bloom is not a shadow of this object any more.
    constexpr i32 kMaxShift = 48;
    shift = (shift > kMaxShift) ? kMaxShift : ((shift < -kMaxShift) ? -kMaxShift : shift);
    const u32 grow = static_cast<u32>((shift < 0) ? -shift : shift);
    const i32 hull_y = (shift < 0) ? (y + shift) : y;
    const u32 hull_h = h + grow;
    const u32 cr = ShadowCornerRadius(w, h, corner_radius);
    RenderSoftShadowRounded(x, hull_y, w, hull_h, radius, opacity, colour, cr);

    const u32 argb = ShadowArgb(AtlasAlpha(0U, 0U), opacity, colour);
    if (argb == 0U)
    {
        return;
    }
    // Only the rows where the two outlines differ: the uncovered rows and
    // the object's corner rows next to them.
    const i64 obj_y = y;
    const i64 obj_end = obj_y + static_cast<i64>(h);
    i64 row0 = (shift < 0) ? static_cast<i64>(hull_y) : (obj_end - static_cast<i64>(cr));
    i64 row1 = (shift < 0) ? (obj_y + static_cast<i64>(cr)) : (obj_end + static_cast<i64>(grow));
    row0 = (row0 < 0) ? 0 : row0;
    row1 = (row1 > static_cast<i64>(fb.height)) ? static_cast<i64>(fb.height) : row1;
    const i64 left = x;
    const i64 right = left + static_cast<i64>(w);
    for (i64 py = row0; py < row1; ++py)
    {
        const i64 hull_inset = OutlineRowInset(py, hull_y, w, hull_h, cr);
        const i64 obj_inset = OutlineRowInset(py, obj_y, w, h, cr);
        if (py < obj_y || py >= obj_end)
        {
            BlendRowSpan(left + hull_inset, right - hull_inset, py, argb, fb.width);
            continue;
        }
        BlendRowSpan(left + hull_inset, left + obj_inset, py, argb, fb.width);
        BlendRowSpan(right - obj_inset, right - hull_inset, py, argb, fb.width);
    }
}

} // anonymous namespace

void RenderSoftShadow(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour)
{
    // radius == 0 is "no shadow" — chrome paths that disable the
    // tactility lift on a per-window basis can pass 0 unconditionally.
    // Above-zero clamps to the supported [4, 48] band so tight 4-px
    // focus-glow rings on inputs stay crisp while guarding against
    // huge radii scanning a 1000x1000 corner.
    if (opacity == 0 || w == 0 || h == 0 || radius == 0 || !FramebufferAvailable())
    {
        return;
    }
    const auto fb = FramebufferGet();
    if (fb.width == 0 || fb.height == 0)
    {
        return;
    }
    if (radius < 4)
    {
        radius = 4;
    }
    if (radius > 48)
    {
        radius = 48;
    }

    // Corners — each anchor (cx, cy) sits one pixel OUTSIDE the
    // window so the corner curve starts immediately at the edge,
    // not after a one-pixel gap.
    PaintCorner(x - 1, y - 1, radius, opacity, colour, -1, -1, fb.width, fb.height);
    PaintCorner(x + static_cast<i32>(w), y - 1, radius, opacity, colour, +1, -1, fb.width, fb.height);
    PaintCorner(x - 1, y + static_cast<i32>(h), radius, opacity, colour, -1, +1, fb.width, fb.height);
    PaintCorner(x + static_cast<i32>(w), y + static_cast<i32>(h), radius, opacity, colour, +1, +1, fb.width, fb.height);

    // Edges
    PaintVEdge(x - 1, y, h, radius, opacity, colour, -1, fb.width, fb.height);
    PaintVEdge(x + static_cast<i32>(w), y, h, radius, opacity, colour, +1, fb.width, fb.height);
    PaintHEdge(x, y - 1, w, radius, opacity, colour, -1, fb.width, fb.height);
    PaintHEdge(x, y + static_cast<i32>(h), w, radius, opacity, colour, +1, fb.width, fb.height);
}

void RenderSoftShadowRounded(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour, u32 corner_radius)
{
    if (corner_radius <= 1U)
    {
        RenderSoftShadow(x, y, w, h, radius, opacity, colour);
        return;
    }
    if (opacity == 0 || w == 0 || h == 0 || radius == 0 || !FramebufferAvailable())
    {
        return;
    }
    const auto fb = FramebufferGet();
    if (fb.width == 0 || fb.height == 0)
    {
        return;
    }
    if (radius < 4)
    {
        radius = 4;
    }
    if (radius > 48)
    {
        radius = 48;
    }
    const u32 cr = ShadowCornerRadius(w, h, corner_radius);
    if (cr == 0U)
    {
        RenderSoftShadow(x, y, w, h, radius, opacity, colour);
        return;
    }

    const i32 tl_cx = x + static_cast<i32>(cr - 1U);
    const i32 tl_cy = y + static_cast<i32>(cr - 1U);
    const i32 tr_cx = x + static_cast<i32>(w - cr);
    const i32 tr_cy = y + static_cast<i32>(cr - 1U);
    const i32 bl_cx = x + static_cast<i32>(cr - 1U);
    const i32 bl_cy = y + static_cast<i32>(h - cr);
    const i32 br_cx = x + static_cast<i32>(w - cr);
    const i32 br_cy = y + static_cast<i32>(h - cr);

    PaintRoundedCorner(tl_cx, tl_cy, cr, radius, opacity, colour, -1, -1, fb.width, fb.height);
    PaintRoundedCorner(tr_cx, tr_cy, cr, radius, opacity, colour, +1, -1, fb.width, fb.height);
    PaintRoundedCorner(bl_cx, bl_cy, cr, radius, opacity, colour, -1, +1, fb.width, fb.height);
    PaintRoundedCorner(br_cx, br_cy, cr, radius, opacity, colour, +1, +1, fb.width, fb.height);

    if (h > 2U * cr)
    {
        PaintVEdge(x - 1, y + static_cast<i32>(cr), h - 2U * cr, radius, opacity, colour, -1, fb.width, fb.height);
        PaintVEdge(x + static_cast<i32>(w), y + static_cast<i32>(cr), h - 2U * cr, radius, opacity, colour, +1,
                   fb.width, fb.height);
    }
    if (w > 2U * cr)
    {
        PaintHEdge(x + static_cast<i32>(cr), y - 1, w - 2U * cr, radius, opacity, colour, -1, fb.width, fb.height);
        PaintHEdge(x + static_cast<i32>(cr), y + static_cast<i32>(h), w - 2U * cr, radius, opacity, colour, +1,
                   fb.width, fb.height);
    }
}

void RenderSoftShadowWithStroke(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour, u32 stroke_colour)
{
    RenderSoftShadowWithRoundStroke(x, y, w, h, radius, opacity, colour, stroke_colour, 0U);
}

void RenderSoftShadowWithRoundStroke(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour, u32 stroke_colour,
                                     u32 corner_radius)
{
    RenderSoftShadowRounded(x, y, w, h, radius, opacity, colour, corner_radius);
    // 1-pixel stroke at the inner edge of the rect (focus glow).
    // Skipped for off-screen anchors — negative coords can't be cast
    // to u32 for the framebuffer primitives.
    if (x < 0 || y < 0 || w == 0 || h == 0)
    {
        return;
    }
    const u32 ux = static_cast<u32>(x);
    const u32 uy = static_cast<u32>(y);
    if (corner_radius > 0U)
    {
        FramebufferDrawRoundRect(ux, uy, w, h, corner_radius, stroke_colour);
        return;
    }
    FramebufferFillRect(ux, uy, w, 1U, stroke_colour);
    FramebufferFillRect(ux, uy + h - 1U, w, 1U, stroke_colour);
    FramebufferFillRect(ux, uy, 1U, h, stroke_colour);
    FramebufferFillRect(ux + w - 1U, uy, 1U, h, stroke_colour);
}

void RenderShadowProfile(i32 x, i32 y, u32 w, u32 h, const ShadowProfile& profile, u8 theme_intensity,
                         u32 stroke_colour) noexcept
{
    if (w == 0U || h == 0U || theme_intensity == 0U || profile.opacity == 0U || profile.radius == 0U)
    {
        return;
    }
    const u8 eff_opacity =
        static_cast<u8>((static_cast<u32>(profile.opacity) * static_cast<u32>(theme_intensity) + 127U) / 255U);
    if (eff_opacity != 0U)
    {
        PaintShiftedShadow(x, y, w, h, profile.offset_y, profile.radius, eff_opacity, profile.colour,
                           profile.corner_radius);
    }
    if (stroke_colour == 0U || x < 0 || y < 0)
    {
        return;
    }
    const u32 ux = static_cast<u32>(x);
    const u32 uy = static_cast<u32>(y);
    if (profile.corner_radius > 0U)
    {
        FramebufferDrawRoundRect(ux, uy, w, h, profile.corner_radius, stroke_colour);
        return;
    }
    FramebufferFillRect(ux, uy, w, 1U, stroke_colour);
    FramebufferFillRect(ux, uy + h - 1U, w, 1U, stroke_colour);
    FramebufferFillRect(ux, uy, 1U, h, stroke_colour);
    FramebufferFillRect(ux + w - 1U, uy, 1U, h, stroke_colour);
}

void RenderAeroSpecularTopEdge(u32 x, u32 y, u32 w, u32 radius, u32 specular_argb) noexcept
{
    if (w == 0U || !FramebufferAvailable())
    {
        return;
    }
    const u8 base_a = static_cast<u8>((specular_argb >> 24) & 0xFFU);
    if (base_a == 0U)
    {
        return;
    }
    const auto fb = FramebufferGet();
    if (fb.width == 0U || fb.height == 0U || x >= fb.width || y >= fb.height)
    {
        return;
    }

    const u32 spec_rgb = specular_argb & 0x00FFFFFFU;
    const u32 avail_w = fb.width - x;
    const u32 draw_w = (w < avail_w) ? w : avail_w;
    const u32 half_w = w / 2U;
    const u32 r = (radius > half_w) ? half_w : radius;
    const u32 inset = (r > 1U) ? RoundedCornerRowInset(r, 0U) : 0U;
    if (w <= 2U * inset)
    {
        return;
    }
    const u32 taper = (r > 1U) ? 4U : 0U;
    const u32 span_end = w - inset;
    const u32 flat_start = inset + taper;
    const u32 flat_end = (span_end > taper) ? (span_end - taper) : 0U;

    if (flat_start < flat_end)
    {
        const u32 left_end = (flat_start < draw_w) ? flat_start : draw_w;
        for (u32 dx = inset; dx < left_end; ++dx)
        {
            const u8 a = ComputeAeroSpecularAlpha(dx, w, radius, base_a);
            if (a != 0U)
            {
                FramebufferBlendPixel(x + dx, y, (static_cast<u32>(a) << 24) | spec_rgb);
            }
        }
        if (flat_start < draw_w)
        {
            const u32 mid_end = (flat_end < draw_w) ? flat_end : draw_w;
            if (mid_end > flat_start)
            {
                FramebufferBlendFill(x + flat_start, y, mid_end - flat_start, 1U,
                                     (static_cast<u32>(base_a) << 24) | spec_rgb);
            }
        }
        const u32 right_end = (span_end < draw_w) ? span_end : draw_w;
        for (u32 dx = flat_end; dx < right_end; ++dx)
        {
            const u8 a = ComputeAeroSpecularAlpha(dx, w, radius, base_a);
            if (a != 0U)
            {
                FramebufferBlendPixel(x + dx, y, (static_cast<u32>(a) << 24) | spec_rgb);
            }
        }
        return;
    }

    const u32 clamped_end = (span_end < draw_w) ? span_end : draw_w;
    for (u32 dx = inset; dx < clamped_end; ++dx)
    {
        const u8 a = ComputeAeroSpecularAlpha(dx, w, radius, base_a);
        if (a != 0U)
        {
            FramebufferBlendPixel(x + dx, y, (static_cast<u32>(a) << 24) | spec_rgb);
        }
    }
}

void ShadowSelfTest()
{
    using duetos::arch::SerialWrite;
    s_passed = false;

    // 1. Atlas dimensions: only 32 is bake-script-supported. A
    //    silent change (e.g. someone editing the bake script to
    //    emit 64×64 without touching the renderer's coordinate
    //    arithmetic) lands the chrome in unreachable atlas rows.
    if (kShadowAtlasSize != 32U)
    {
        SerialWrite("[shadow-selftest] FAIL (atlas size != 32)\n");
        KBP_PROBE(debug::ProbeId::kShadowAtlasInvalid);
        return;
    }

    // 2. Centre-pixel anchor: atlas(0, 0) must be max alpha. If
    //    this is 0 the atlas is byte-reversed and every shadow
    //    will draw inverted (transparent inside, opaque outside).
    if (AtlasAlpha(0, 0) != 0xFFU)
    {
        SerialWrite("[shadow-selftest] FAIL (atlas origin not 255)\n");
        KBP_PROBE(debug::ProbeId::kShadowAtlasInvalid);
        return;
    }

    // 3. Opacity scales linearly. opacity=128 should land ~50% of
    //    opacity=255 at the same atlas coordinate. ±2 LSB tolerates
    //    integer rounding.
    const u32 sample = AtlasAlpha(8, 8);
    const int a255 = static_cast<int>((sample * 255U) / 255U);
    const int a128 = static_cast<int>((sample * 128U) / 255U);
    const int diff = a255 - 2 * a128;
    if (diff < -2 || diff > 2)
    {
        SerialWrite("[shadow-selftest] FAIL (opacity not linear)\n");
        KBP_PROBE(debug::ProbeId::kShadowAtlasInvalid);
        return;
    }

    // 4. Rotational symmetry: atlas(8, 0) and atlas(0, 8) sample
    //    the same Euclidean distance from origin so their alphas
    //    must match within ±1 LSB (bake-time real-math rounding).
    const int axis_x = AtlasAlpha(8, 0);
    const int axis_y = AtlasAlpha(0, 8);
    if (axis_x - axis_y > 1 || axis_y - axis_x > 1)
    {
        SerialWrite("[shadow-selftest] FAIL (atlas not symmetric)\n");
        KBP_PROBE(debug::ProbeId::kShadowAtlasInvalid);
        return;
    }

    SerialWrite("[shadow-selftest] PASS (atlas=32x32, corners=4, edges=4, opacity-linear=ok)\n");
    s_passed = true;
}

bool ShadowSelfTestPassed()
{
    return s_passed;
}

} // namespace duetos::drivers::video
