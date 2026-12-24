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

/// Room on each side of the stats pill's divider hairline, and the width the
/// divider takes between the sparkline and the memory half.
inline constexpr u32 kStatsPillDividerGap = 7;
inline constexpr u32 kStatsPillSepW = 2u * kStatsPillDividerGap + 1u;

/// What the island's right-hand cluster takes besides its text: the
/// show-desktop rail and its gap (8), the clock block's inset (12), the three
/// tray cells with their gaps (82), and the stats pill's sparkline, gap and
/// padding (84).
inline constexpr u32 kTaskbarIslandClusterFixedW = 8u + 12u + 82u + 84u;

/// Width the island dock keeps free, right of its app buttons, for the stats
/// pill, the tray, the clock and the show-desktop rail. `pill_text_w` is the
/// measured width of the pill's text ("CPU 100%", `kStatsPillSepW` and
/// "MEM 100%"), `date_text_w` that of the clock's date row.
///
/// The pill and the clock are as wide as their text, and the text follows the
/// UI metrics step, so the reserve is measured, not assumed: a fixed 330 px
/// (right for 92 + 52 px of 11 px captions) let the wider 12 px pill slide
/// over the last app button at 1920x1080.
constexpr u32 TaskbarIslandRightReserve(u32 pill_text_w, u32 date_text_w)
{
    return kTaskbarIslandClusterFixedW + pill_text_w + date_text_w;
}

// ---------------------------------------------------------------------------
// Wave 17: Duet Aero Studio — Concept D 36px Circular Start Orb &
// 44px Grounded Glass Taskbar (Left / Centered dock + Show Desktop sliver).
// Pure constexpr geometry/style helpers with zero kernel globals.
// ---------------------------------------------------------------------------

inline constexpr u32 kAeroTaskbarHeight = 44u;
inline constexpr u32 kAeroStartOrbDiameter = 36u;
inline constexpr u32 kAeroStartOrbRadius = 18u;
inline constexpr u32 kAeroStartOrbGlowRadius = 16u;
inline constexpr u32 kAeroStartOrbHoverGlowRadius = 22u;
inline constexpr u32 kAeroStartOrbLeftMargin = 10u;
inline constexpr u32 kAeroShowDesktopSliverW = 6u;
inline constexpr u32 kAeroTaskbarPillMaxW = 132u;
inline constexpr u32 kAeroTaskbarPillMinW = 44u;
inline constexpr u32 kAeroTaskbarPillH = 32u;
inline constexpr u32 kAeroTaskbarPillGap = 6u;
inline constexpr u32 kAeroTaskbarMaxPills = 12u;
inline constexpr u32 kAeroTaskbarSearchPillW = 96u;
inline constexpr u32 kAeroTaskbarControlCenterW = 78u;
inline constexpr u32 kAeroTaskbarClockPillW = 68u;
inline constexpr u32 kAeroTaskbarRightGap = 6u;

struct AeroRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        if (w == 0u || h == 0u)
        {
            return false;
        }
        const u64 x1 = static_cast<u64>(x) + static_cast<u64>(w);
        const u64 y1 = static_cast<u64>(y) + static_cast<u64>(h);
        return static_cast<u64>(px) >= static_cast<u64>(x) && static_cast<u64>(px) < x1 &&
               static_cast<u64>(py) >= static_cast<u64>(y) && static_cast<u64>(py) < y1;
    }
};

struct AeroStartOrbStyle
{
    u32 diameter_px;
    u32 glow_radius_px;
    u32 grad_top_argb;
    u32 grad_mid_argb;
    u32 grad_bot_argb;
    u32 rim_argb;
    u32 specular_argb;
    u32 emblem_argb;
    u32 halo_argb;
};

/// Resolve Concept D (Aero Neo) circular 36px Start Orb palette and glow.
/// Idle: `#5EEAD4 -> #0EA5E9 -> #1D4ED8`, `0x99FFFFFF` rim, `16px` sky halo,
/// top white specular, white `◈` Duet diamond emblem.
/// Hover / Open: brightened stops, stronger `0xCCFFFFFF` rim, `22px` sky halo.
[[nodiscard]] constexpr AeroStartOrbStyle ComputeAeroStartOrbStyle(bool hovered, bool open, bool light_surface) noexcept
{
    constexpr u32 kGradTop = 0xFF5EEAD4u;
    constexpr u32 kGradMid = 0xFF0EA5E9u;
    constexpr u32 kGradBot = 0xFF1D4ED8u;

    const bool active = hovered || open;
    const u32 top_argb = active ? (0xFF000000u | LightenStartRgb(kGradTop, 18u)) : kGradTop;
    const u32 mid_argb = active ? (0xFF000000u | LightenStartRgb(kGradMid, 18u)) : kGradMid;
    const u32 bot_argb = active ? (0xFF000000u | LightenStartRgb(kGradBot, 16u)) : kGradBot;
    const u32 rim_argb = active ? 0xCCFFFFFFu : 0x99FFFFFFu;
    const u32 specular_argb = active ? 0xE6FFFFFFu : 0xBFFFFFFFu;
    const u32 emblem_argb = 0xFFFFFFFFu;
    const u32 halo_argb = active ? (open ? 0xE038BDF8u : 0xD938BDF8u) : (light_surface ? 0x8038BDF8u : 0xA638BDF8u);

    return {
        kAeroStartOrbDiameter,
        active ? kAeroStartOrbHoverGlowRadius : kAeroStartOrbGlowRadius,
        top_argb,
        mid_argb,
        bot_argb,
        rim_argb,
        specular_argb,
        emblem_argb,
        halo_argb,
    };
}

struct AeroStartOrbRect
{
    u32 x;
    u32 y;
    u32 diameter;
    i32 cx;
    i32 cy;
    u32 radius;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        if (diameter == 0u || radius == 0u)
        {
            return false;
        }
        const i64 dx = static_cast<i64>(px) - static_cast<i64>(cx);
        const i64 dy = static_cast<i64>(py) - static_cast<i64>(cy);
        const i64 r = static_cast<i64>(radius);
        return (dx * dx + dy * dy) <= (r * r);
    }

    [[nodiscard]] constexpr bool ContainsBox(u32 px, u32 py) const noexcept
    {
        if (diameter == 0u)
        {
            return false;
        }
        const u64 x1 = static_cast<u64>(x) + static_cast<u64>(diameter);
        const u64 y1 = static_cast<u64>(y) + static_cast<u64>(diameter);
        return static_cast<u64>(px) >= static_cast<u64>(x) && static_cast<u64>(px) < x1 &&
               static_cast<u64>(py) >= static_cast<u64>(y) && static_cast<u64>(py) < y1;
    }
};

/// Grounded full-width 44px Aero taskbar rect (`taskbar_island == false`).
/// Pass `bar_y_override != 0xFFFFFFFFu` when docked at the top (`ShellTopStripHeight()`).
[[nodiscard]] constexpr AeroRect ComputeAeroTaskbarBarRect(u32 fb_w, u32 fb_h, u32 bar_h = kAeroTaskbarHeight,
                                                           u32 bar_y_override = 0xFFFFFFFFu) noexcept
{
    const u32 eff_h = (bar_h == 0u) ? kAeroTaskbarHeight : bar_h;
    const u32 clamped_h = (fb_h >= eff_h) ? eff_h : fb_h;
    u32 y = (fb_h > clamped_h) ? (fb_h - clamped_h) : 0u;
    if (bar_y_override != 0xFFFFFFFFu)
    {
        const u32 max_y = (fb_h > clamped_h) ? (fb_h - clamped_h) : 0u;
        y = (bar_y_override <= max_y) ? bar_y_override : max_y;
    }
    return {0u, y, fb_w, clamped_h};
}

/// Compute Concept D 36px Start Orb position inside a grounded bottom/top taskbar.
/// Left alignment anchors at `x = 10`; Centered alignment leads the centered
/// dock cluster (`[Orb][gap][pill_strip_w]`), clamped away from both edges.
[[nodiscard]] constexpr AeroStartOrbRect ComputeAeroStartOrbRect(u32 fb_w, u32 fb_h, u32 bar_h, bool centered_dock,
                                                                 u32 pill_strip_w,
                                                                 u32 bar_y_override = 0xFFFFFFFFu) noexcept
{
    const AeroRect bar = ComputeAeroTaskbarBarRect(fb_w, fb_h, bar_h, bar_y_override);
    const u32 diam = (bar.h >= kAeroStartOrbDiameter) ? kAeroStartOrbDiameter : bar.h;
    const u32 radius = diam / 2u;
    const u32 orb_y = bar.y + ((bar.h > diam) ? (bar.h - diam) / 2u : 0u);
    const u32 right_reserve =
        kAeroShowDesktopSliverW + kAeroTaskbarClockPillW + kAeroTaskbarControlCenterW + 4u * kAeroTaskbarRightGap + 8u;
    const u32 max_cluster_right = (fb_w > right_reserve) ? (fb_w - right_reserve) : fb_w;

    u32 orb_x = kAeroStartOrbLeftMargin;
    if (centered_dock)
    {
        const u32 cluster_w = diam + ((pill_strip_w > 0u) ? (10u + pill_strip_w) : 0u);
        if (fb_w > cluster_w)
        {
            orb_x = (fb_w - cluster_w) / 2u;
        }
        if (orb_x + cluster_w > max_cluster_right)
        {
            orb_x = (max_cluster_right > cluster_w) ? (max_cluster_right - cluster_w) : kAeroStartOrbLeftMargin;
        }
        if (orb_x < kAeroStartOrbLeftMargin)
        {
            orb_x = kAeroStartOrbLeftMargin;
        }
    }
    if (fb_w > diam && orb_x + diam > fb_w)
    {
        orb_x = fb_w - diam;
    }

    return {
        orb_x, orb_y, diam, static_cast<i32>(orb_x + radius), static_cast<i32>(orb_y + radius), radius,
    };
}

struct AeroTaskbarButtonsLayout
{
    AeroRect bar;
    AeroStartOrbRect orb;
    AeroRect search_pill;
    AeroRect pills[kAeroTaskbarMaxPills];
    u32 pill_count;
    u32 pill_strip_w;
    AeroRect control_center_pill;
    AeroRect clock_pill;
    AeroRect show_desktop_sliver;
};

/// Compute complete grounded 44px Aero taskbar geometry for both `Left` and
/// `Centered` alignments: Orb, compact search pill, running window capsules
/// (`<= 132px` each), Control Center pill, clock pill, and far-right `6px`
/// Show Desktop sliver.
[[nodiscard]] constexpr AeroTaskbarButtonsLayout ComputeAeroTaskbarButtonsLayout(
    u32 fb_w, u32 fb_h, u32 bar_h, bool centered_dock, u32 window_count, bool show_search_pill = true,
    u32 bar_y_override = 0xFFFFFFFFu) noexcept
{
    AeroTaskbarButtonsLayout out{};
    out.bar = ComputeAeroTaskbarBarRect(fb_w, fb_h, bar_h, bar_y_override);
    if (out.bar.w == 0u || out.bar.h == 0u)
    {
        return out;
    }

    const u32 pill_h = (out.bar.h > kAeroTaskbarPillH) ? kAeroTaskbarPillH : out.bar.h;
    const u32 pill_y = out.bar.y + (out.bar.h - pill_h) / 2u;

    // Far-right 6px Show Desktop sliver.
    const u32 sliver_w = (out.bar.w > kAeroShowDesktopSliverW) ? kAeroShowDesktopSliverW : out.bar.w;
    const u32 sliver_x = (out.bar.w > sliver_w + 2u) ? (out.bar.w - sliver_w - 2u) : 0u;
    out.show_desktop_sliver = {sliver_x, pill_y, sliver_w, pill_h};

    u32 right_cursor = (sliver_x > kAeroTaskbarRightGap) ? (sliver_x - kAeroTaskbarRightGap) : 0u;

    // Clock pill.
    if (right_cursor >= kAeroTaskbarClockPillW)
    {
        const u32 cx = right_cursor - kAeroTaskbarClockPillW;
        out.clock_pill = {cx, pill_y, kAeroTaskbarClockPillW, pill_h};
        right_cursor = (cx > kAeroTaskbarRightGap) ? (cx - kAeroTaskbarRightGap) : 0u;
    }

    // Control Center trigger pill (Guard / Net / Per-PID Audio).
    if (right_cursor >= kAeroTaskbarControlCenterW)
    {
        const u32 ccx = right_cursor - kAeroTaskbarControlCenterW;
        out.control_center_pill = {ccx, pill_y, kAeroTaskbarControlCenterW, pill_h};
        right_cursor = (ccx > kAeroTaskbarRightGap + 4u) ? (ccx - kAeroTaskbarRightGap - 4u) : 0u;
    }

    const u32 orb_diam = (out.bar.h >= kAeroStartOrbDiameter) ? kAeroStartOrbDiameter : out.bar.h;
    const u32 left_after_orb_min = kAeroStartOrbLeftMargin + orb_diam + 10u;
    const u32 middle_avail = (right_cursor > left_after_orb_min) ? (right_cursor - left_after_orb_min) : 0u;

    // Decide whether the compact search pill fits alongside window capsules.
    const bool include_search = show_search_pill && (middle_avail >= kAeroTaskbarSearchPillW + 16u);
    const u32 search_stride = include_search ? (kAeroTaskbarSearchPillW + 8u) : 0u;
    const u32 pills_avail = (middle_avail > search_stride) ? (middle_avail - search_stride) : 0u;

    u32 count = (window_count > kAeroTaskbarMaxPills) ? kAeroTaskbarMaxPills : window_count;
    u32 pill_w = kAeroTaskbarPillMaxW;
    while (count > 0u)
    {
        const u32 gaps = (count > 1u) ? ((count - 1u) * kAeroTaskbarPillGap) : 0u;
        if (pills_avail <= gaps)
        {
            --count;
            continue;
        }
        const u32 per_pill = (pills_avail - gaps) / count;
        if (per_pill >= kAeroTaskbarPillMinW)
        {
            pill_w = (per_pill > kAeroTaskbarPillMaxW) ? kAeroTaskbarPillMaxW : per_pill;
            break;
        }
        --count;
    }

    const u32 pills_total_w =
        (count > 0u) ? (count * pill_w + ((count > 1u) ? (count - 1u) * kAeroTaskbarPillGap : 0u)) : 0u;
    const u32 strip_w = search_stride + pills_total_w;
    out.pill_strip_w = strip_w;
    out.orb = ComputeAeroStartOrbRect(fb_w, fb_h, bar_h, centered_dock, strip_w, bar_y_override);

    u32 cursor_x = out.orb.x + out.orb.diameter + 10u;
    if (include_search)
    {
        out.search_pill = {cursor_x, pill_y, kAeroTaskbarSearchPillW, pill_h};
        cursor_x += search_stride;
    }

    out.pill_count = count;
    for (u32 i = 0u; i < count; ++i)
    {
        out.pills[i] = {cursor_x, pill_y, pill_w, pill_h};
        cursor_x += pill_w + kAeroTaskbarPillGap;
    }

    return out;
}

struct AeroHoverPreviewLayout
{
    AeroRect card;
    AeroRect header;
    AeroRect close_btn;
    AeroRect abi_badge;
    AeroRect frame;
};

/// Compute the compact live hover thumbnail preview card anchored above a
/// hovered Aero taskbar pill, clamped cleanly within the framebuffer.
[[nodiscard]] constexpr AeroHoverPreviewLayout ComputeAeroHoverPreviewLayout(const AeroRect& pill, u32 fb_w, u32 fb_h,
                                                                             u32 top_reserve = 0u) noexcept
{
    AeroHoverPreviewLayout out{};
    if (pill.w == 0u || pill.h == 0u || fb_w < 200u || fb_h < 160u)
    {
        return out;
    }

    constexpr u32 kCardW = 192u;
    constexpr u32 kCardH = 118u;
    constexpr u32 kGapAbove = 8u;
    constexpr u32 kHeaderH = 24u;
    constexpr u32 kPad = 8u;

    const u32 pill_mid = pill.x + pill.w / 2u;
    u32 card_x = (pill_mid > kCardW / 2u) ? (pill_mid - kCardW / 2u) : 6u;
    if (card_x < 6u)
    {
        card_x = 6u;
    }
    if (card_x + kCardW + 6u > fb_w)
    {
        card_x = (fb_w > kCardW + 6u) ? (fb_w - kCardW - 6u) : 0u;
    }

    u32 card_y = 0u;
    if (pill.y >= kCardH + kGapAbove + top_reserve + 4u)
    {
        card_y = pill.y - kCardH - kGapAbove;
    }
    else
    {
        const u32 below_y = pill.y + pill.h + kGapAbove;
        card_y = (below_y + kCardH <= fb_h) ? below_y : top_reserve + 4u;
    }

    out.card = {card_x, card_y, kCardW, kCardH};
    out.header = {card_x + kPad, card_y + 4u, kCardW - 2u * kPad, kHeaderH};
    out.close_btn = {card_x + kCardW - kPad - 18u, card_y + 7u, 18u, 18u};
    out.abi_badge = {card_x + kCardW - kPad - 18u - 4u - 34u, card_y + 8u, 34u, 16u};
    out.frame = {card_x + kPad, card_y + kHeaderH + 8u, kCardW - 2u * kPad, kCardH - kHeaderH - 16u};
    return out;
}

/// Keep hover thumbnail preview armed when cursor is inside the taskbar pill,
/// inside the preview card, or crossing the vertical gap corridor between them
/// (works cleanly for both bottom-docked preview-above and top-docked preview-below).
[[nodiscard]] constexpr bool AeroHoverCardHasPointerOrBridge(const AeroRect& pill, const AeroRect& card, u32 cx,
                                                             u32 cy) noexcept
{
    if (pill.Contains(cx, cy) || card.Contains(cx, cy))
    {
        return true;
    }
    if (pill.w == 0u || pill.h == 0u || card.w == 0u || card.h == 0u)
    {
        return false;
    }
    const u32 min_x = (pill.x < card.x) ? pill.x : card.x;
    const u64 pill_r = static_cast<u64>(pill.x) + static_cast<u64>(pill.w);
    const u64 card_r = static_cast<u64>(card.x) + static_cast<u64>(card.w);
    const u64 end_x = (pill_r > card_r) ? pill_r : card_r;
    if (static_cast<u64>(cx) < min_x || static_cast<u64>(cx) >= end_x)
    {
        return false;
    }
    const u64 card_bot = static_cast<u64>(card.y) + static_cast<u64>(card.h);
    const u64 pill_bot = static_cast<u64>(pill.y) + static_cast<u64>(pill.h);
    if (pill.y >= card_bot && pill.y - card_bot <= 20ULL)
    {
        return static_cast<u64>(cy) >= card_bot && static_cast<u64>(cy) < pill.y;
    }
    if (card.y >= pill_bot && card.y - pill_bot <= 20ULL)
    {
        return static_cast<u64>(cy) >= pill_bot && static_cast<u64>(cy) < card.y;
    }
    return false;
}

} // namespace duetos::drivers::video
