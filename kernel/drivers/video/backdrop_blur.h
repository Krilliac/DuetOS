#pragma once

/*
 * DuetOS — integer frosted-glass backdrop blur, rounded-corner underlay
 * preservation, and Aurora titlebar button hover visuals.
 *
 * Pure freestanding C++23 with zero kernel or heap dependencies so both
 * the kernel compositor (`framebuffer.cpp`, `widget.cpp`,
 * `wallpaper_aurora.cpp`) and ASan+UBSan host unit tests
 * (`tests/host/test_backdrop_blur.cpp`) exercise the exact same code.
 *
 * Design invariants:
 *   - Integer-only, zero floating-point, zero heap allocation.
 *   - Strictly bounded: every coordinate clip uses subtraction-based
 *     overflow-safe bounds; blur radius clamps to [0, kBackdropBlurMaxRadius];
 *     corner radius clamps to min(w, h) / 2 and kCornerUnderlayMaxRadius.
 *   - O(1) per pixel per axis via sliding-window running sums (independent
 *     of blur radius) using a caller-supplied 1-D line scratch buffer.
 *   - Rounded-corner inset math (`RoundedCornerRowInset`) is identical to
 *     `FramebufferFillRoundRect` / `FramebufferDrawRoundRect` (`r1 = r - 1`,
 *     `(r1 - dx)^2 + (r1 - dy)^2 <= r1^2`), ensuring zero border clipping or
 *     notches when restoring lower-window pixels outside rounded corners.
 */

#include "drivers/video/blend_math.h"
#include "util/types.h"

namespace duetos::drivers::video
{

inline constexpr u32 kBackdropBlurMaxRadius = 16u;
inline constexpr u32 kBackdropBlurMaxPasses = 3u;
inline constexpr u32 kBackdropBlurMaxLine = 4096u;
inline constexpr u32 kCornerUnderlayMaxRadius = 24u;
// Max pixels outside all four corner arcs at radius == 24 is <= 644; 1024
// gives ample headroom while keeping the static/BSS struct to ~4 KiB.
inline constexpr u32 kCornerUnderlayMaxPixels = 1024u;

struct BackdropBlurRectResult
{
    bool applied;
    u32 clipped_x;
    u32 clipped_y;
    u32 clipped_w;
    u32 clipped_h;
};

/// Overflow-safe clip of `(x, y, w, h)` against `[0, surf_w) x [0, surf_h)`.
/// Never computes `x + w` or `y + h` before bounding against the surface.
constexpr bool BackdropBlurClipRect(u32 surf_w, u32 surf_h, u32 x, u32 y, u32 w, u32 h, u32* out_x, u32* out_y,
                                    u32* out_w, u32* out_h)
{
    if (surf_w == 0u || surf_h == 0u || w == 0u || h == 0u || x >= surf_w || y >= surf_h)
    {
        if (out_x != nullptr)
        {
            *out_x = 0u;
        }
        if (out_y != nullptr)
        {
            *out_y = 0u;
        }
        if (out_w != nullptr)
        {
            *out_w = 0u;
        }
        if (out_h != nullptr)
        {
            *out_h = 0u;
        }
        return false;
    }

    const u32 avail_w = surf_w - x;
    const u32 avail_h = surf_h - y;
    const u32 cw = (w < avail_w) ? w : avail_w;
    const u32 ch = (h < avail_h) ? h : avail_h;

    if (out_x != nullptr)
    {
        *out_x = x;
    }
    if (out_y != nullptr)
    {
        *out_y = y;
    }
    if (out_w != nullptr)
    {
        *out_w = cw;
    }
    if (out_h != nullptr)
    {
        *out_h = ch;
    }
    return cw > 0u && ch > 0u;
}

/// Exact integer rounded division `round(sum / denom)` via a 24-bit fixed-point
/// reciprocal. Valid for all `denom` in `[1, 2 * kBackdropBlurMaxRadius + 1]`
/// and `sum` in `[0, 255 * denom]`: maps `c * denom` to `c` with zero drift.
constexpr u32 BackdropBlurDivRound(u32 sum, u32 denom)
{
    if (denom <= 1u)
    {
        return (sum > 255u) ? 255u : sum;
    }
    const u64 recip = ((1ULL << 24) + static_cast<u64>(denom) - 1ULL) / static_cast<u64>(denom);
    const u32 half = denom / 2u;
    const u32 val = static_cast<u32>((static_cast<u64>(sum + half) * recip) >> 24);
    return (val > 255u) ? 255u : val;
}

/// Clamp a rounded-corner radius to half the shorter dimension.
constexpr u32 RoundedCornerClampRadius(u32 w, u32 h, u32 radius)
{
    const u32 shortest = (w < h) ? w : h;
    const u32 max_r = shortest / 2u;
    return (radius > max_r) ? max_r : radius;
}

/// Number of pixels strictly OUTSIDE the rounded corner arc on row `dy`
/// (`0 <= dy < radius`). Matches `FramebufferFillRoundRect` and
/// `FramebufferDrawRoundRect` bit-for-bit (`r1 = radius - 1`,
/// `(r1 - dx)^2 + (r1 - dy)^2 <= r1^2`).
constexpr u32 RoundedCornerRowInset(u32 radius, u32 dy)
{
    if (radius <= 1u || dy >= radius)
    {
        return 0u;
    }
    const u64 r1 = static_cast<u64>(radius - 1u);
    const u64 r1_sq = r1 * r1;
    const u64 vy = r1 - static_cast<u64>(dy);
    const u64 vy_sq = vy * vy;
    u32 dx = 0u;
    while (dx < radius)
    {
        const u64 vx = r1 - static_cast<u64>(dx);
        if (vx * vx + vy_sq <= r1_sq)
        {
            break;
        }
        ++dx;
    }
    return dx;
}

/// Saved underlay pixels outside the four rounded corner arcs of a rectangle.
/// Captured from the in-progress compose surface BEFORE a window or floating
/// panel paints, then restored AFTER its content and dim overlays finish so
/// lower windows, desktop icons, gadgets, and drop shadows show cleanly behind
/// rounded corners instead of bare wallpaper or a flat punch colour.
struct RoundedCornerUnderlay
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
    u32 radius;
    u32 count;
    bool active;
    u32 pixels[kCornerUnderlayMaxPixels];
};

/// Capture the real underlying compose pixels outside the four rounded corner
/// arcs of `(x, y, w, h)` with radius `radius`. Safe on clipped, off-screen,
/// or zero-sized rectangles; returns false if nothing was captured.
inline bool CaptureRoundedCornerUnderlay(const u32* surface, u32 surf_w, u32 surf_h, u32 pitch_px, u32 x, u32 y, u32 w,
                                         u32 h, u32 radius, RoundedCornerUnderlay* out)
{
    if (out == nullptr)
    {
        return false;
    }
    out->active = false;
    out->count = 0u;
    out->radius = 0u;

    if (surface == nullptr || surf_w == 0u || surf_h == 0u || pitch_px < surf_w || w == 0u || h == 0u || radius == 0u)
    {
        return false;
    }

    u32 r = RoundedCornerClampRadius(w, h, radius);
    if (r > kCornerUnderlayMaxRadius)
    {
        r = kCornerUnderlayMaxRadius;
    }
    if (r <= 1u)
    {
        return false;
    }

    out->x = x;
    out->y = y;
    out->w = w;
    out->h = h;
    out->radius = r;

    u32 idx = 0u;
    const u64 sw = static_cast<u64>(surf_w);
    const u64 sh = static_cast<u64>(surf_h);
    const u64 stride = static_cast<u64>(pitch_px);

    auto save_pixel = [&](u64 px, u64 py) -> bool
    {
        if (idx >= kCornerUnderlayMaxPixels)
        {
            return false;
        }
        if (px < sw && py < sh)
        {
            out->pixels[idx++] = surface[py * stride + px];
        }
        return true;
    };

    for (u32 dy = 0u; dy < r; ++dy)
    {
        const u32 inset = RoundedCornerRowInset(r, dy);
        if (inset == 0u)
        {
            continue;
        }
        const u64 top_y = static_cast<u64>(y) + static_cast<u64>(dy);
        const u64 bot_y = static_cast<u64>(y) + static_cast<u64>(h - 1u - dy);
        for (u32 i = 0u; i < inset; ++i)
        {
            const u64 lx = static_cast<u64>(x) + static_cast<u64>(i);
            const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - 1u - i);
            if (!save_pixel(lx, top_y) || !save_pixel(rx, top_y) || !save_pixel(lx, bot_y) || !save_pixel(rx, bot_y))
            {
                out->active = false;
                out->count = 0u;
                return false;
            }
        }
    }

    out->count = idx;
    out->active = (idx > 0u);
    return out->active;
}

/// Restore previously-captured underlay pixels outside the four rounded corner
/// arcs back onto `surface`. Never touches pixels inside or on the rounded
/// corner boundary.
inline bool RestoreRoundedCornerUnderlay(u32* surface, u32 surf_w, u32 surf_h, u32 pitch_px,
                                         const RoundedCornerUnderlay& saved)
{
    if (!saved.active || saved.count == 0u || saved.count > kCornerUnderlayMaxPixels || saved.radius <= 1u ||
        saved.radius > kCornerUnderlayMaxRadius || surface == nullptr || surf_w == 0u || surf_h == 0u ||
        pitch_px < surf_w || saved.w < 2u * saved.radius || saved.h < 2u * saved.radius)
    {
        return false;
    }

    u32 idx = 0u;
    const u64 sw = static_cast<u64>(surf_w);
    const u64 sh = static_cast<u64>(surf_h);
    const u64 stride = static_cast<u64>(pitch_px);

    auto restore_pixel = [&](u64 px, u64 py)
    {
        if (px < sw && py < sh && idx < saved.count)
        {
            surface[py * stride + px] = saved.pixels[idx++];
        }
    };

    for (u32 dy = 0u; dy < saved.radius; ++dy)
    {
        const u32 inset = RoundedCornerRowInset(saved.radius, dy);
        if (inset == 0u)
        {
            continue;
        }
        const u64 top_y = static_cast<u64>(saved.y) + static_cast<u64>(dy);
        const u64 bot_y = static_cast<u64>(saved.y) + static_cast<u64>(saved.h - 1u - dy);
        for (u32 i = 0u; i < inset; ++i)
        {
            const u64 lx = static_cast<u64>(saved.x) + static_cast<u64>(i);
            const u64 rx = static_cast<u64>(saved.x) + static_cast<u64>(saved.w - 1u - i);
            restore_pixel(lx, top_y);
            restore_pixel(rx, top_y);
            restore_pixel(lx, bot_y);
            restore_pixel(rx, bot_y);
        }
    }
    return idx > 0u;
}

/// Apply a bounded, overflow-safe, zero-allocation separable integer box blur
/// plus optional Porter-Duff glass tint (`tint_argb`) to `[x, x+w) x [y, y+h)`
/// in-place on `surface` (0x00RRGGBB pixels, stride `pitch_px`).
///
/// - Strictly isolated to the clipped ROI: never reads or writes pixels outside
///   the clipped rect (preventing exterior drop-shadow bleed into glass).
/// - Uses a 1-D sliding-window running sum (O(1) per pixel per pass).
/// - When `corner_radius > 0` and `corner_scratch != nullptr`, snapshots the
///   pre-blur pixels outside the four rounded corners and restores them after
///   the blur+tint completes so the frosted surface stays cleanly rounded.
/// - Returns `{applied, clipped_x, clipped_y, clipped_w, clipped_h}`.
inline BackdropBlurRectResult BackdropBlurAndTintRect(u32* surface, u32 surf_w, u32 surf_h, u32 pitch_px, u32 x, u32 y,
                                                      u32 w, u32 h, u32 radius, u32 passes, u32 tint_argb,
                                                      u32* line_scratch, usize scratch_len, u32 corner_radius = 0u,
                                                      RoundedCornerUnderlay* corner_scratch = nullptr)
{
    BackdropBlurRectResult res{false, 0u, 0u, 0u, 0u};
    if (surface == nullptr || pitch_px < surf_w)
    {
        return res;
    }

    u32 cx = 0u;
    u32 cy = 0u;
    u32 cw = 0u;
    u32 ch = 0u;
    if (!BackdropBlurClipRect(surf_w, surf_h, x, y, w, h, &cx, &cy, &cw, &ch))
    {
        return res;
    }

    const u32 r = (radius > kBackdropBlurMaxRadius) ? kBackdropBlurMaxRadius : radius;
    const u32 p_count = (passes > kBackdropBlurMaxPasses) ? kBackdropBlurMaxPasses : passes;
    const u8 tint_a = static_cast<u8>((tint_argb >> 24) & 0xFFu);
    const u32 tint_rgb = tint_argb & 0x00FFFFFFu;

    const bool do_blur = (r > 0u && p_count > 0u);
    if (!do_blur && tint_a == 0u)
    {
        return res;
    }

    if (do_blur)
    {
        if (line_scratch == nullptr || static_cast<usize>(cw) > scratch_len || static_cast<usize>(ch) > scratch_len)
        {
            return res;
        }
    }

    bool corners_saved = false;
    if (corner_radius > 1u && corner_scratch != nullptr)
    {
        corners_saved =
            CaptureRoundedCornerUnderlay(surface, surf_w, surf_h, pitch_px, x, y, w, h, corner_radius, corner_scratch);
    }

    const u64 stride = static_cast<u64>(pitch_px);

    if (do_blur)
    {
        const u32 d = 2u * r + 1u;
        const u32 half = d / 2u;
        const u64 recip = ((1ULL << 24) + static_cast<u64>(d) - 1ULL) / static_cast<u64>(d);

        for (u32 pass = 0u; pass < p_count; ++pass)
        {
            const bool final_pass = (pass + 1u == p_count);

            // 1. Horizontal 1-D sliding-window box blur over each scanline.
            for (u32 ry = 0u; ry < ch; ++ry)
            {
                u32* row = surface + (static_cast<u64>(cy + ry) * stride) + cx;
                const u32 p0 = row[0];
                u32 sr = ((p0 >> 16) & 0xFFu) * (r + 1u);
                u32 sg = ((p0 >> 8) & 0xFFu) * (r + 1u);
                u32 sb = (p0 & 0xFFu) * (r + 1u);
                for (u32 k = 1u; k <= r; ++k)
                {
                    const u32 pk = row[(k < cw) ? k : (cw - 1u)];
                    sr += (pk >> 16) & 0xFFu;
                    sg += (pk >> 8) & 0xFFu;
                    sb += pk & 0xFFu;
                }
                for (u32 rx = 0u; rx < cw; ++rx)
                {
                    const u32 out_r = static_cast<u32>((static_cast<u64>(sr + half) * recip) >> 24);
                    const u32 out_g = static_cast<u32>((static_cast<u64>(sg + half) * recip) >> 24);
                    const u32 out_b = static_cast<u32>((static_cast<u64>(sb + half) * recip) >> 24);
                    line_scratch[rx] = (out_r << 16) | (out_g << 8) | out_b;

                    const u32 rem_idx = (rx >= r) ? (rx - r) : 0u;
                    const u32 add_idx = (rx + r + 1u < cw) ? (rx + r + 1u) : (cw - 1u);
                    const u32 p_rem = row[rem_idx];
                    const u32 p_add = row[add_idx];
                    sr = sr + ((p_add >> 16) & 0xFFu) - ((p_rem >> 16) & 0xFFu);
                    sg = sg + ((p_add >> 8) & 0xFFu) - ((p_rem >> 8) & 0xFFu);
                    sb = sb + (p_add & 0xFFu) - (p_rem & 0xFFu);
                }
                for (u32 rx = 0u; rx < cw; ++rx)
                {
                    row[rx] = line_scratch[rx];
                }
            }

            // 2. Vertical 1-D sliding-window box blur over each column,
            //    fusing the glass tint blend into the final pass write-back.
            for (u32 rx = 0u; rx < cw; ++rx)
            {
                const u64 col_base = static_cast<u64>(cy) * stride + static_cast<u64>(cx + rx);
                const u32 p0 = surface[col_base];
                u32 sr = ((p0 >> 16) & 0xFFu) * (r + 1u);
                u32 sg = ((p0 >> 8) & 0xFFu) * (r + 1u);
                u32 sb = (p0 & 0xFFu) * (r + 1u);
                for (u32 k = 1u; k <= r; ++k)
                {
                    const u32 idx_y = (k < ch) ? k : (ch - 1u);
                    const u32 pk = surface[col_base + static_cast<u64>(idx_y) * stride];
                    sr += (pk >> 16) & 0xFFu;
                    sg += (pk >> 8) & 0xFFu;
                    sb += pk & 0xFFu;
                }
                for (u32 ry = 0u; ry < ch; ++ry)
                {
                    const u32 out_r = static_cast<u32>((static_cast<u64>(sr + half) * recip) >> 24);
                    const u32 out_g = static_cast<u32>((static_cast<u64>(sg + half) * recip) >> 24);
                    const u32 out_b = static_cast<u32>((static_cast<u64>(sb + half) * recip) >> 24);
                    u32 px = (out_r << 16) | (out_g << 8) | out_b;
                    if (final_pass && tint_a != 0u)
                    {
                        px = BlendOver(px, tint_rgb, tint_a);
                    }
                    line_scratch[ry] = px;

                    const u32 rem_idx = (ry >= r) ? (ry - r) : 0u;
                    const u32 add_idx = (ry + r + 1u < ch) ? (ry + r + 1u) : (ch - 1u);
                    const u32 p_rem = surface[col_base + static_cast<u64>(rem_idx) * stride];
                    const u32 p_add = surface[col_base + static_cast<u64>(add_idx) * stride];
                    sr = sr + ((p_add >> 16) & 0xFFu) - ((p_rem >> 16) & 0xFFu);
                    sg = sg + ((p_add >> 8) & 0xFFu) - ((p_rem >> 8) & 0xFFu);
                    sb = sb + (p_add & 0xFFu) - (p_rem & 0xFFu);
                }
                for (u32 ry = 0u; ry < ch; ++ry)
                {
                    surface[col_base + static_cast<u64>(ry) * stride] = line_scratch[ry];
                }
            }
        }
    }
    else if (tint_a != 0u)
    {
        for (u32 ry = 0u; ry < ch; ++ry)
        {
            u32* row = surface + (static_cast<u64>(cy + ry) * stride) + cx;
            for (u32 rx = 0u; rx < cw; ++rx)
            {
                row[rx] = BlendOver(row[rx], tint_rgb, tint_a);
            }
        }
    }

    if (corners_saved)
    {
        RestoreRoundedCornerUnderlay(surface, surf_w, surf_h, pitch_px, *corner_scratch);
    }

    res.applied = true;
    res.clipped_x = cx;
    res.clipped_y = cy;
    res.clipped_w = cw;
    res.clipped_h = ch;
    return res;
}

// ---------------------------------------------------------------------------
// Aurora titlebar control button visual states (min / max / close).
// ---------------------------------------------------------------------------

enum class TitlebarButtonKind : u8
{
    Minimize = 0,
    Maximize = 1,
    Close = 2,
};

struct TitlebarButtonVisual
{
    bool paint_fill;       // false on idle Aurora glass so frosted titlebar shows through
    bool alpha_blend_fill; // true for Aurora hover washes; false for opaque flat themes
    bool paint_border;     // true for flat themes; false for Aurora glass
    bool paint_top_sheen;  // true on Aurora hover for subtle glass rim highlight
    u32 fill_color;        // 0xAARRGGBB when alpha_blend_fill, else 0x00RRGGBB
    u32 glyph_rgb;         // 0x00RRGGBB glyph ink
    u32 hover_radius;      // 4 px rounded wash on Aurora, 0 on flat themes
};

/// Rec. 601 perceived luma (0..255) for choosing dark vs light chrome ink.
constexpr u32 ChromeRgbLuma(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFu;
    const u32 g = (rgb >> 8) & 0xFFu;
    const u32 b = rgb & 0xFFu;
    return (r * 77u + g * 150u + b * 29u) >> 8;
}

constexpr u32 SaturatingLightenRgb(u32 rgb, u32 amount)
{
    u32 r = ((rgb >> 16) & 0xFFu) + amount;
    u32 g = ((rgb >> 8) & 0xFFu) + amount;
    u32 b = (rgb & 0xFFu) + amount;
    if (r > 0xFFu)
    {
        r = 0xFFu;
    }
    if (g > 0xFFu)
    {
        g = 0xFFu;
    }
    if (b > 0xFFu)
    {
        b = 0xFFu;
    }
    return (r << 16) | (g << 8) | b;
}

/// Resolve titlebar button fill, blend mode, border, sheen, and glyph colour.
///
/// - Aurora glass (`aurora_glass == true`):
///     - Idle: transparent (no opaque rectangle over frosted glass + specular),
///       clean luma-matched glyph ink (`#D4DCE6` on dark glass, `#2B3745` on
///       light glass).
///     - Hover on Close: vivid translucent `--danger` red wash (`0xDC` alpha)
///       with crisp pure-white `×` glyph and top sheen.
///     - Hover on Min/Max: sheer glass highlight wash (scaled by
///       `hover_lift_alpha`) with high-contrast glyph and top sheen.
/// - Flat palettes (`aurora_glass == false`):
///     - Preserves historical opaque `title_rgb` / `close_btn_rgb` fill +
///       48-step hover lighten + 1-px border + white glyph bit-for-bit.
constexpr TitlebarButtonVisual ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind kind, bool aurora_glass,
                                                                 bool hovered, u32 title_rgb, u32 close_btn_rgb,
                                                                 u8 hover_lift_alpha)
{
    if (!aurora_glass)
    {
        const u32 base =
            (kind == TitlebarButtonKind::Close) ? (close_btn_rgb & 0x00FFFFFFu) : (title_rgb & 0x00FFFFFFu);
        const u32 fill = hovered ? SaturatingLightenRgb(base, 48u) : base;
        return {true, false, true, false, fill, 0x00FFFFFFu, 0u};
    }

    const bool light_glass = ChromeRgbLuma(title_rgb) > 128u;
    if (!hovered)
    {
        const u32 idle_glyph = light_glass ? 0x002B3745u : 0x00D4DCE6u;
        return {false, false, false, false, 0u, idle_glyph, 4u};
    }

    if (kind == TitlebarButtonKind::Close)
    {
        const u32 danger = (close_btn_rgb != 0u) ? (close_btn_rgb & 0x00FFFFFFu) : 0x00FF5F57u;
        // Vivid red highlight wash (86% alpha) so frosted backdrop breathes
        // faintly underneath while unmistakably signalling close/danger.
        const u32 red_wash = (0xDCu << 24) | danger;
        return {true, true, false, true, red_wash, 0x00FFFFFFu, 4u};
    }

    // Sheer glass highlight wash for Minimize / Maximize.
    const u32 base_wash = light_glass ? 0x24091426u : 0x2EFFFFFFu;
    u32 wash = ScaleAlpha(base_wash, hover_lift_alpha);
    if (hover_lift_alpha > 0u && ((wash >> 24) & 0xFFu) < 0x14u)
    {
        wash = (0x14u << 24) | (base_wash & 0x00FFFFFFu);
    }
    const u32 hot_glyph = light_glass ? 0x00111A24u : 0x00FFFFFFu;
    return {true, true, false, true, wash, hot_glyph, 4u};
}

// ---------------------------------------------------------------------------
// Overflow-safe compositor geometry, caret clipping, cursor clamping & quotas
// (Audit #2 C3 / H3 / M1 hardening — shared by widget.cpp and host tests).
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxWindowsPerProcess = 8u;
inline constexpr u32 kReservedKernelWindowSlots = 4u;
inline constexpr u32 kMaxTimersPerProcess = 8u;
inline constexpr u32 kMaxTimerIntervalTicks = 0x7FFFFFFFu;
inline constexpr u32 kMaxCompositorEllipseRadius = 4096u;
inline constexpr u32 kMaxCompositorLineSteps = 4096u;
inline constexpr u32 kMaxCompositorEllipseSteps = 16384u;

/// Compute 100 Hz timer ticks from `interval_ms` in u64 without u32 wraparound.
/// Clamps to `[1, kMaxTimerIntervalTicks]` (prevents `interval_ms >= 0xFFFFFFF7`
/// from wrapping `(interval_ms + 9) / 10` to `0` and wedging a timer).
constexpr u32 ComputeTimerIntervalTicks(u32 interval_ms)
{
    if (interval_ms == 0u)
    {
        return 1u;
    }
    const u64 ticks64 = (static_cast<u64>(interval_ms) + 9ULL) / 10ULL;
    if (ticks64 == 0ULL)
    {
        return 1u;
    }
    return (ticks64 > static_cast<u64>(kMaxTimerIntervalTicks)) ? kMaxTimerIntervalTicks : static_cast<u32>(ticks64);
}

/// Overflow-safe u64 intersection of `[x, x+w) x [y, y+h)` against
/// `[bound_x, bound_x+bound_w) x [bound_y, bound_y+bound_h)`. Used to clip the
/// global Win32 caret strictly to its owning window's client rect.
constexpr bool ClipRectToBoundsU32(u32 bound_x, u32 bound_y, u32 bound_w, u32 bound_h, u32 x, u32 y, u32 w, u32 h,
                                   u32* out_x, u32* out_y, u32* out_w, u32* out_h)
{
    if (bound_w == 0u || bound_h == 0u || w == 0u || h == 0u)
    {
        if (out_x != nullptr)
            *out_x = 0u;
        if (out_y != nullptr)
            *out_y = 0u;
        if (out_w != nullptr)
            *out_w = 0u;
        if (out_h != nullptr)
            *out_h = 0u;
        return false;
    }

    const u64 bx0 = static_cast<u64>(bound_x);
    const u64 by0 = static_cast<u64>(bound_y);
    const u64 bx1 = bx0 + static_cast<u64>(bound_w);
    const u64 by1 = by0 + static_cast<u64>(bound_h);
    const u64 rx0 = static_cast<u64>(x);
    const u64 ry0 = static_cast<u64>(y);
    const u64 rx1 = rx0 + static_cast<u64>(w);
    const u64 ry1 = ry0 + static_cast<u64>(h);

    const u64 ix0 = (rx0 > bx0) ? rx0 : bx0;
    const u64 iy0 = (ry0 > by0) ? ry0 : by0;
    const u64 ix1 = (rx1 < bx1) ? rx1 : bx1;
    const u64 iy1 = (ry1 < by1) ? ry1 : by1;
    if (ix0 >= ix1 || iy0 >= iy1)
    {
        if (out_x != nullptr)
            *out_x = 0u;
        if (out_y != nullptr)
            *out_y = 0u;
        if (out_w != nullptr)
            *out_w = 0u;
        if (out_h != nullptr)
            *out_h = 0u;
        return false;
    }

    if (out_x != nullptr)
        *out_x = static_cast<u32>(ix0);
    if (out_y != nullptr)
        *out_y = static_cast<u32>(iy0);
    if (out_w != nullptr)
        *out_w = static_cast<u32>(ix1 - ix0);
    if (out_h != nullptr)
        *out_h = static_cast<u32>(iy1 - iy0);
    return true;
}

/// Overflow-safe i64 intersection of a client-local signed rect
/// `(local_x, local_y, local_w, local_h)` against `[client_x, client_x+client_w)
/// x [client_y, client_y+client_h)`. Safe for `INT32_MIN` / `INT32_MAX`.
constexpr bool ClipClientRectI64(u32 client_x, u32 client_y, u32 client_w, u32 client_h, i32 local_x, i32 local_y,
                                 i32 local_w, i32 local_h, u32* out_x, u32* out_y, u32* out_w, u32* out_h)
{
    if (client_w == 0u || client_h == 0u || local_w <= 0 || local_h <= 0)
    {
        if (out_x != nullptr)
            *out_x = 0u;
        if (out_y != nullptr)
            *out_y = 0u;
        if (out_w != nullptr)
            *out_w = 0u;
        if (out_h != nullptr)
            *out_h = 0u;
        return false;
    }

    const i64 cx0 = static_cast<i64>(client_x);
    const i64 cy0 = static_cast<i64>(client_y);
    const i64 cx1 = cx0 + static_cast<i64>(client_w);
    const i64 cy1 = cy0 + static_cast<i64>(client_h);

    const i64 rx0 = cx0 + static_cast<i64>(local_x);
    const i64 ry0 = cy0 + static_cast<i64>(local_y);
    const i64 rx1 = rx0 + static_cast<i64>(local_w);
    const i64 ry1 = ry0 + static_cast<i64>(local_h);

    const i64 ix0 = (rx0 > cx0) ? rx0 : cx0;
    const i64 iy0 = (ry0 > cy0) ? ry0 : cy0;
    const i64 ix1 = (rx1 < cx1) ? rx1 : cx1;
    const i64 iy1 = (ry1 < cy1) ? ry1 : cy1;
    if (ix0 >= ix1 || iy0 >= iy1)
    {
        if (out_x != nullptr)
            *out_x = 0u;
        if (out_y != nullptr)
            *out_y = 0u;
        if (out_w != nullptr)
            *out_w = 0u;
        if (out_h != nullptr)
            *out_h = 0u;
        return false;
    }

    if (out_x != nullptr)
        *out_x = static_cast<u32>(ix0);
    if (out_y != nullptr)
        *out_y = static_cast<u32>(iy0);
    if (out_w != nullptr)
        *out_w = static_cast<u32>(ix1 - ix0);
    if (out_h != nullptr)
        *out_h = static_cast<u32>(iy1 - iy0);
    return true;
}

/// Overflow-safe signed `(num1 * num2) / den` without `__int128`. Exact for
/// all i32 coordinate differences (`|num1|, |num2| <= 2^32 - 1`).
constexpr i64 MulDivSignedI64(i64 num1, i64 num2, i64 den)
{
    if (den == 0 || num1 == 0 || num2 == 0)
    {
        return 0;
    }
    const bool neg = ((num1 < 0) != (num2 < 0)) != (den < 0);
    auto abs_u64 = [](i64 v) -> u64
    {
        if (v >= 0)
        {
            return static_cast<u64>(v);
        }
        return static_cast<u64>(-(v + 1)) + 1ULL;
    };
    u64 a = abs_u64(num1);
    u64 b = abs_u64(num2);
    u64 d = abs_u64(den);
    while ((a > 0xFFFFFFFFULL || b > 0xFFFFFFFFULL) && d > 1ULL)
    {
        if (a >= b)
        {
            a >>= 1;
        }
        else
        {
            b >>= 1;
        }
        d >>= 1;
    }
    if (d == 0ULL)
    {
        d = 1ULL;
    }
    const u64 q = (a <= 0xFFFFFFFFULL && b <= 0xFFFFFFFFULL) ? ((a * b) / d) : ((a / d) * b);
    const u64 clamped = (q > 0x7FFFFFFFFFFFFFFFULL) ? 0x7FFFFFFFFFFFFFFFULL : q;
    return neg ? -static_cast<i64>(clamped) : static_cast<i64>(clamped);
}

/// Cohen-Sutherland integer line-segment clipper in `i64` against the inclusive
/// pixel box `[min_x, max_x_excl - 1] x [min_y, max_y_excl - 1]`. Safe for
/// extreme `INT32_MIN`..`INT32_MAX` endpoints with guaranteed O(1) termination.
constexpr bool ClipSegmentToRectI64(i64 x0, i64 y0, i64 x1, i64 y1, i64 min_x, i64 min_y, i64 max_x_excl,
                                    i64 max_y_excl, i64* out_x0, i64* out_y0, i64* out_x1, i64* out_y1)
{
    if (min_x >= max_x_excl || min_y >= max_y_excl)
    {
        return false;
    }
    const i64 max_x = max_x_excl - 1;
    const i64 max_y = max_y_excl - 1;

    constexpr u32 kLeft = 1u;
    constexpr u32 kRight = 2u;
    constexpr u32 kBottom = 4u;
    constexpr u32 kTop = 8u;

    auto outcode = [&](i64 px, i64 py) -> u32
    {
        u32 code = 0u;
        if (px < min_x)
            code |= kLeft;
        else if (px > max_x)
            code |= kRight;
        if (py < min_y)
            code |= kTop;
        else if (py > max_y)
            code |= kBottom;
        return code;
    };

    u32 c0 = outcode(x0, y0);
    u32 c1 = outcode(x1, y1);

    for (u32 iter = 0u; iter < 8u; ++iter)
    {
        if ((c0 | c1) == 0u)
        {
            if (out_x0 != nullptr)
                *out_x0 = x0;
            if (out_y0 != nullptr)
                *out_y0 = y0;
            if (out_x1 != nullptr)
                *out_x1 = x1;
            if (out_y1 != nullptr)
                *out_y1 = y1;
            return true;
        }
        if ((c0 & c1) != 0u)
        {
            return false;
        }

        const u32 c_out = (c0 != 0u) ? c0 : c1;
        i64 nx = x0;
        i64 ny = y0;
        if ((c_out & kTop) != 0u)
        {
            ny = min_y;
            nx = x0 + MulDivSignedI64(x1 - x0, min_y - y0, y1 - y0);
        }
        else if ((c_out & kBottom) != 0u)
        {
            ny = max_y;
            nx = x0 + MulDivSignedI64(x1 - x0, max_y - y0, y1 - y0);
        }
        else if ((c_out & kRight) != 0u)
        {
            nx = max_x;
            ny = y0 + MulDivSignedI64(y1 - y0, max_x - x0, x1 - x0);
        }
        else if ((c_out & kLeft) != 0u)
        {
            nx = min_x;
            ny = y0 + MulDivSignedI64(y1 - y0, min_x - x0, x1 - x0);
        }

        if (c_out == c0)
        {
            x0 = nx;
            y0 = ny;
            c0 = outcode(x0, y0);
        }
        else
        {
            x1 = nx;
            y1 = ny;
            c1 = outcode(x1, y1);
        }
    }
    return false;
}

/// Overflow-safe cursor step delta in `[-128, +127]` computed in `i64` after
/// clamping `target` to `[0, bound_limit - 1]` (when `bound_limit > 0`).
/// Prevents `static_cast<i32>(0x80000000u) - cx` signed overflow.
constexpr i8 ClampCursorDeltaI64(u32 target, u32 current, u32 bound_limit)
{
    u32 clamped = target;
    if (bound_limit > 0u && clamped >= bound_limit)
    {
        clamped = bound_limit - 1u;
    }
    const i64 d = static_cast<i64>(clamped) - static_cast<i64>(current);
    if (d > 127)
    {
        return static_cast<i8>(127);
    }
    if (d < -128)
    {
        return static_cast<i8>(-128);
    }
    return static_cast<i8>(d);
}

// ---------------------------------------------------------------------------
// Duet Aero Studio — 1-px top specular highlight helpers (Wave 17).
// ---------------------------------------------------------------------------

/// Compute per-pixel alpha along a 1-px Aero top specular edge of width `w`
/// and rounded corner `radius`.
///   - `dx`         : horizontal offset [0, w) from the surface left edge
///   - `w`          : surface width in pixels
///   - `radius`     : corner radius in pixels (0 = square, constant base_alpha)
///   - `base_alpha` : peak specular alpha (e.g. 0x38 dark / 0xF2 light)
///
/// Pixels outside the top rounded corner inset (`dx < inset` or `dx >= w - inset`)
/// return 0; pixels within the 4-px corner feather band ramp smoothly from ~50%
/// to 100% of `base_alpha`; flat interior pixels return `base_alpha`.
[[nodiscard]] constexpr u8 ComputeAeroSpecularAlpha(u32 dx, u32 w, u32 radius, u8 base_alpha) noexcept
{
    if (w == 0U || dx >= w || base_alpha == 0U)
    {
        return 0U;
    }
    const u32 half_w = w / 2U;
    const u32 r = (radius > half_w) ? half_w : radius;
    const u32 inset = (r > 1U) ? RoundedCornerRowInset(r, 0U) : 0U;
    if (dx < inset || dx >= w - inset)
    {
        return 0U;
    }
    if (r <= 1U)
    {
        return base_alpha;
    }
    const u32 dist_left = dx - inset;
    const u32 dist_right = (w - 1U - inset) - dx;
    const u32 edge_dist = (dist_left < dist_right) ? dist_left : dist_right;
    if (edge_dist < 4U)
    {
        const u32 scale = 128U + (edge_dist * 127U) / 4U;
        return static_cast<u8>((static_cast<u32>(base_alpha) * scale + 127U) / 255U);
    }
    return base_alpha;
}

/// Blend a 1-px Aero top specular highlight onto an in-memory 0x00RRGGBB
/// pixel surface at `(x, y)` with width `w`, rounded corner `radius`, and
/// straight-alpha `specular_argb` (`0xAARRGGBB`). Overflow-safe and pure
/// freestanding so host unit tests exercise the exact same math as the kernel.
inline bool RenderAeroSpecularTopEdge(u32* surface, u32 surf_w, u32 surf_h, u32 pitch_px, u32 x, u32 y, u32 w,
                                      u32 radius, u32 specular_argb) noexcept
{
    if (surface == nullptr || surf_w == 0U || surf_h == 0U || pitch_px < surf_w || w == 0U || x >= surf_w ||
        y >= surf_h)
    {
        return false;
    }
    const u8 base_a = static_cast<u8>((specular_argb >> 24) & 0xFFU);
    if (base_a == 0U)
    {
        return false;
    }
    const u32 spec_rgb = specular_argb & 0x00FFFFFFU;
    const u32 avail_w = surf_w - x;
    const u32 draw_w = (w < avail_w) ? w : avail_w;
    u32* row = surface + static_cast<u64>(y) * static_cast<u64>(pitch_px) + static_cast<u64>(x);
    bool painted = false;
    for (u32 dx = 0U; dx < draw_w; ++dx)
    {
        const u8 a = ComputeAeroSpecularAlpha(dx, w, radius, base_a);
        if (a != 0U)
        {
            row[dx] = BlendOver(row[dx], spec_rgb, a);
            painted = true;
        }
    }
    return painted;
}

/// Kernel framebuffer sibling of `RenderAeroSpecularTopEdge`: blends the 1-px
/// top specular highlight directly into the active framebuffer / compose shadow.
/// Defined in `shadow.cpp`.
void RenderAeroSpecularTopEdge(u32 x, u32 y, u32 w, u32 radius, u32 specular_argb) noexcept;

} // namespace duetos::drivers::video
