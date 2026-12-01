#pragma once

#include "util/types.h"

/*
 * Single-source-of-truth geometry helper for window title-bar control
 * buttons (minimize / maximize / close).
 *
 * Both the compositor paint pass (WindowDraw + WindowDrawAllOrdered
 * subtitle clipping) and every hit-test function (WindowPointInCloseBox,
 * WindowPointInMaxBox, WindowPointInMinBox) route through this pure-math
 * header so a painted button and its click target can never desync.
 *
 * Aurora themes (Duet / DuetLight / DuetBlue / DuetViolet / DuetGreen)
 * specify an asymmetric close button width (52 px vs 46 px for min/max,
 * per docs/aurora-theme/README.md §2 and IMPLEMENTATION.md §7), while
 * non-Aurora palettes leave `theme_close_button_w = 0` so all three
 * buttons share the same symmetric width.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kTitlebarDefaultHeight = 22u;
inline constexpr u32 kTitlebarButtonPad = 4u;
inline constexpr u32 kTitlebarButtonGap = 2u;
inline constexpr u32 kTitlebarButtonMinHeight = 5u;
inline constexpr u32 kTitlebarGlyphMinSide = 8u;
inline constexpr u32 kTitlebarGlyphInset = 3u;
inline constexpr u32 kWindowBorderThickness = 2u;

struct TitlebarRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;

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

struct TitlebarButtonRects
{
    bool present;
    TitlebarRect min;
    TitlebarRect max;
    TitlebarRect close;
};

struct TitlebarGlyphBox
{
    bool drawable;
    u32 glyph_side;
    u32 x;
    u32 y;
    u32 w;
    u32 h;
};

/// Resolve effective title-bar height: explicit per-window override wins,
/// otherwise the active theme's `title_bar_height`, otherwise 22 px.
constexpr u32 ResolveTitlebarHeight(u32 window_title_height, u32 theme_title_height)
{
    if (window_title_height != 0)
    {
        return window_title_height;
    }
    if (theme_title_height != 0)
    {
        return theme_title_height;
    }
    return kTitlebarDefaultHeight;
}

/// Resolve regular (minimize / maximize) button width. A theme value of 0
/// derives a square button from `derived_height`.
constexpr u32 ResolveTitlebarButtonWidth(u32 derived_height, u32 theme_button_w)
{
    return (theme_button_w != 0) ? theme_button_w : derived_height;
}

/// Resolve close button width. A theme value of 0 falls back to `regular_w`
/// (symmetric trio); non-zero sets an explicit asymmetric close width.
constexpr u32 ResolveTitlebarCloseButtonWidth(u32 regular_w, u32 theme_close_button_w)
{
    return (theme_close_button_w != 0) ? theme_close_button_w : regular_w;
}

/// Compute the bounding rectangles for the minimize, maximize, and close
/// buttons inside a window at `(win_x, win_y, win_w, win_h)`.
///
/// Returns `present = false` (and zeroed rects) if the window is too short
/// vertically (`btn_h < 5`), too narrow horizontally to fit all three
/// buttons plus outer padding (`kTitlebarButtonPad` on left and right) and
/// inter-button gaps (`kTitlebarButtonGap`), or if coordinates would
/// overflow 32-bit unsigned arithmetic.
constexpr TitlebarButtonRects ComputeTitlebarButtonRects(u32 win_x, u32 win_y, u32 win_w, u32 win_h, u32 eff_title_h,
                                                         u32 theme_button_w, u32 theme_close_button_w = 0)
{
    const u32 tbh_eff = (eff_title_h > win_h) ? win_h : eff_title_h;
    if (tbh_eff <= 2u * kTitlebarButtonPad)
    {
        return {false, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    }

    const u32 btn_h = tbh_eff - 2u * kTitlebarButtonPad;
    if (btn_h < kTitlebarButtonMinHeight)
    {
        return {false, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    }

    const u32 reg_w = ResolveTitlebarButtonWidth(btn_h, theme_button_w);
    const u32 close_w = ResolveTitlebarCloseButtonWidth(reg_w, theme_close_button_w);
    if (reg_w == 0 || close_w == 0)
    {
        return {false, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    }

    const u64 min_required_w = static_cast<u64>(reg_w) * 2ULL + static_cast<u64>(close_w) +
                               static_cast<u64>(kTitlebarButtonGap) * 2ULL +
                               static_cast<u64>(kTitlebarButtonPad) * 2ULL;
    if (static_cast<u64>(win_w) < min_required_w)
    {
        return {false, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    }

    if (static_cast<u64>(win_x) + static_cast<u64>(win_w) > 0xFFFFFFFFULL ||
        static_cast<u64>(win_y) + static_cast<u64>(tbh_eff) > 0xFFFFFFFFULL)
    {
        return {false, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    }

    const u32 btn_y = win_y + kTitlebarButtonPad;
    const u32 close_x = win_x + win_w - kTitlebarButtonPad - close_w;
    const u32 max_x = close_x - kTitlebarButtonGap - reg_w;
    const u32 min_x = max_x - kTitlebarButtonGap - reg_w;

    return {
        true,
        {min_x, btn_y, reg_w, btn_h},
        {max_x, btn_y, reg_w, btn_h},
        {close_x, btn_y, close_w, btn_h},
    };
}

/// Compute the centred inner glyph box for a titlebar button (`—`, `□`, `X`).
constexpr TitlebarGlyphBox ComputeTitlebarGlyphBox(const TitlebarRect& btn)
{
    const u32 glyph_side = (btn.w < btn.h) ? btn.w : btn.h;
    if (glyph_side < kTitlebarGlyphMinSide || btn.h <= 2u * kTitlebarGlyphInset)
    {
        return {false, glyph_side, 0, 0, 0, 0};
    }
    const u32 gx_pad = (btn.w - glyph_side) / 2u;
    const u32 inner_w = glyph_side - 2u * kTitlebarGlyphInset;
    const u32 inner_h = btn.h - 2u * kTitlebarGlyphInset;
    return {
        true, glyph_side, btn.x + gx_pad + kTitlebarGlyphInset, btn.y + kTitlebarGlyphInset, inner_w, inner_h,
    };
}

/// Compute the inner client-area rectangle of a window (inside the 2-px
/// border and below the effective title bar). Shared by DesktopCompose
/// content-draw dispatch and WindowGetClientRect hit-testing so paint
/// and click targets stay identical across 22-px flat and 30-px Aurora
/// title bars.
constexpr TitlebarRect ComputeWindowClientRect(u32 win_x, u32 win_y, u32 win_w, u32 win_h, u32 eff_title_h)
{
    const u32 tbh_eff = (eff_title_h > win_h) ? win_h : eff_title_h;
    const u32 cx = win_x + kWindowBorderThickness;
    const u32 cy = win_y + tbh_eff + kWindowBorderThickness;
    const u32 cw = (win_w > 2u * kWindowBorderThickness) ? win_w - 2u * kWindowBorderThickness : 0u;
    const u32 ch = (win_h > tbh_eff + 2u * kWindowBorderThickness) ? win_h - tbh_eff - 2u * kWindowBorderThickness : 0u;
    return {cx, cy, cw, ch};
}

} // namespace duetos::drivers::video
