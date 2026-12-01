#pragma once

#include "util/types.h"

/*
 * Single-source-of-truth geometry and style helper for the taskbar
 * START button.
 *
 * Shared by `TaskbarRedraw`, `TaskbarStartBounds`, and host unit tests
 * (`tests/host/test_taskbar_start.cpp`).
 *
 * On Aurora island themes (`is_duet_family && is_island`), START paints
 * as a sheer rounded 44x36 cell carrying the dual-accent (teal + amber)
 * Duet arcs mark with distinct idle, hovered, and open states (per
 * docs/aurora-theme/README.md §10) instead of a solid `taskbar_accent`
 * tile. Non-island palettes (`Classic`, `Slate10`, `Amber`,
 * `DuetClassic`, `HighContrast`, or `tactility=off`) retain their solid
 * accent fill, top ridge highlight, and text label.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kTaskbarEdgePad = 4u;
inline constexpr u32 kTaskbarStartClassicW = 88u;
inline constexpr u32 kTaskbarStartIslandW = 44u;
inline constexpr u32 kTaskbarStartClassicRadius = 4u;
inline constexpr u32 kTaskbarStartIslandRadius = 10u;
inline constexpr u32 kTaskbarStartVerticalInset = 4u;

inline constexpr u32 kTaskbarStartIdleWellAlpha = 48u;         // ~19% dark sheer well
inline constexpr u32 kTaskbarStartOpenFillAlpha = 56u;         // 22% of 255 (design §10 `.start-btn.open`)
inline constexpr u32 kTaskbarStartOpenBorderAlpha = 112u;      // 44% of 255 (design §10 `.start-btn.open`)
inline constexpr u32 kTaskbarStartHoverBaseArgb = 0x1AFFFFFFu; // 10% white lift (`--hover`)
inline constexpr u32 kTaskbarStartDefaultPeerAmber = 0x00F0B040u;

struct TaskbarStartRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
    u32 radius;
    i32 mark_cx;
    i32 mark_cy;
    i32 arc_left_cx;
    i32 arc_right_cx;
    u32 arc_radius;
    i32 arc_sweep_deg;
    u32 arc_stroke;

    constexpr bool Contains(u32 px, u32 py) const
    {
        if (w == 0 || h == 0)
        {
            return false;
        }
        const u64 x1 = static_cast<u64>(x) + static_cast<u64>(w);
        const u64 y1 = static_cast<u64>(y) + static_cast<u64>(h);
        return static_cast<u64>(px) >= static_cast<u64>(x) && static_cast<u64>(px) < x1 &&
               static_cast<u64>(py) >= static_cast<u64>(y) && static_cast<u64>(py) < y1;
    }
};

struct TaskbarStartStyle
{
    bool sheer_cell;
    bool show_top_ridge;
    bool icon_only_arcs;
    u32 solid_fill_rgb;
    u32 blend_argb;
    u32 border_rgb;
    u32 ridge_rgb;
    u32 primary_arc_rgb;
    u32 peer_arc_rgb;
};

constexpr u32 LightenStartRgb(u32 rgb, u32 amount)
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

constexpr u32 ScaleStartAlpha(u32 argb, u8 factor)
{
    const u32 a = (argb >> 24) & 0xFFu;
    const u32 scaled = (a * static_cast<u32>(factor)) / 255u;
    return (scaled << 24) | (argb & 0x00FFFFFFu);
}

constexpr u32 BlendStartRgbOver(u32 dst_rgb, u32 src_rgb, u32 alpha)
{
    const u32 inv = 255u - (alpha & 0xFFu);
    const u32 dr = (dst_rgb >> 16) & 0xFFu;
    const u32 dg = (dst_rgb >> 8) & 0xFFu;
    const u32 db = dst_rgb & 0xFFu;
    const u32 sr = (src_rgb >> 16) & 0xFFu;
    const u32 sg = (src_rgb >> 8) & 0xFFu;
    const u32 sb = src_rgb & 0xFFu;
    const u32 r = (sr * alpha + dr * inv) / 255u;
    const u32 g = (sg * alpha + dg * inv) / 255u;
    const u32 b = (sb * alpha + db * inv) / 255u;
    return (r << 16) | (g << 8) | b;
}

/// Compute the START button bounding rect and centred DuetMark arc anchors.
constexpr TaskbarStartRect ComputeTaskbarStartRect(u32 bar_x, u32 bar_y, u32 bar_h, u32 bar_radius)
{
    const bool island = bar_radius > 0;
    const u32 start_w = island ? kTaskbarStartIslandW : kTaskbarStartClassicW;
    const u32 start_radius = island ? kTaskbarStartIslandRadius : kTaskbarStartClassicRadius;
    const u32 start_x = bar_x + kTaskbarEdgePad + bar_radius;
    const u32 start_y = bar_y + kTaskbarStartVerticalInset;
    const u32 start_h = (bar_h > 2u * kTaskbarStartVerticalInset) ? bar_h - 2u * kTaskbarStartVerticalInset : bar_h;
    const i32 mark_cx = static_cast<i32>(start_x + start_w / 2u);
    const i32 mark_cy = static_cast<i32>(bar_y + bar_h / 2u);

    return {
        start_x, start_y, start_w, start_h, start_radius, mark_cx, mark_cy, mark_cx - 4, mark_cx + 4, 7u, 189, 2u,
    };
}

/// Compute the resolved fill, blend, border, and arc colours for the START button.
constexpr TaskbarStartStyle ComputeTaskbarStartStyle(bool is_duet_family, bool is_island, bool hovered, bool menu_open,
                                                     u32 bar_bg_rgb, u32 accent_rgb, u32 accent_peer_rgb,
                                                     u32 border_rgb, u8 hover_lift_alpha)
{
    const u32 primary_arc = accent_rgb & 0x00FFFFFFu;
    const u32 peer_arc = (accent_peer_rgb != 0) ? (accent_peer_rgb & 0x00FFFFFFu) : kTaskbarStartDefaultPeerAmber;

    if (is_duet_family && is_island)
    {
        u32 blend_argb = (kTaskbarStartIdleWellAlpha << 24) | 0x00000000u;
        u32 cell_border = border_rgb & 0x00FFFFFFu;

        if (menu_open)
        {
            blend_argb = (kTaskbarStartOpenFillAlpha << 24) | primary_arc;
            cell_border = BlendStartRgbOver(bar_bg_rgb, primary_arc, kTaskbarStartOpenBorderAlpha);
        }
        else if (hovered && hover_lift_alpha > 0)
        {
            blend_argb = ScaleStartAlpha(kTaskbarStartHoverBaseArgb, hover_lift_alpha);
            cell_border = LightenStartRgb(cell_border, 20u);
        }

        return {
            true, false, true, 0u, blend_argb, cell_border, 0u, primary_arc, peer_arc,
        };
    }

    // Non-island palettes (Classic / Slate10 / Amber / DuetClassic / HighContrast,
    // or Duet with tactility forced off so bar_radius == 0) retain the solid accent
    // button and 1-px top ridge highlight.
    return {
        false,       true,     false, primary_arc, 0u, border_rgb & 0x00FFFFFFu, LightenStartRgb(primary_arc, 40u),
        primary_arc, peer_arc,
    };
}

struct TaskbarClockRows
{
    u32 top_y;
    u32 bot_y;
};

/// Compute the two-row vertical y-coordinates (HH:MM Title row above,
/// WWW M/D Caption row below) inside the taskbar strip.
///
/// On TTF themes (`use_ttf == true`, where `ChromeTextRole::Title` is 13 px
/// tall with its baseline at `y + 13` and `ChromeTextRole::Caption` is 11 px
/// tall with its cap-top at `y + 3` and baseline at `y + 11`), placing the
/// top row at `mid_y - 13` and the bottom row at `mid_y` aligns the top row's
/// baseline to `mid_y` and the bottom row's cap-top to `mid_y + 3`, giving a
/// clean 3-px vertical gap and symmetric top/bottom margins inside the 44-px
/// strip.
///
/// On 8x8 bitmap themes (`use_ttf == false`), preserves the historical
/// `mid_y - 8` / `mid_y + 1` offsets so flat themes stay pixel-identical.
constexpr TaskbarClockRows ComputeTaskbarClockRows(u32 bar_y, u32 bar_h, bool use_ttf)
{
    const u32 mid_y = bar_y + (bar_h / 2u);
    const u32 top_off = use_ttf ? 13u : 8u;
    const u32 bot_off = use_ttf ? 0u : 1u;
    const u32 top_y = (mid_y > top_off) ? (mid_y - top_off) : bar_y;
    const u32 bot_y = mid_y + bot_off;
    return {top_y, bot_y};
}

} // namespace duetos::drivers::video
