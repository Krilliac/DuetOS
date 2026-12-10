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

// ---------------------------------------------------------------------------
// Wave 17: Duet Aero Studio titlebar chrome (right-aligned 34x26 min/max/
// tab-stack-add + 40x26 close controls, 2px top ABI accent bar, and Maximize
// hover hit-test for the Snap 6-Grid popover).
// ---------------------------------------------------------------------------

inline constexpr u32 kAeroTitlebarHeight = 30u;
inline constexpr u32 kAeroTitlebarButtonW = 34u;
inline constexpr u32 kAeroTitlebarCloseW = 40u;
inline constexpr u32 kAeroTitlebarButtonH = 26u;
inline constexpr u32 kAeroTitlebarCompactButtonW = 28u;
inline constexpr u32 kAeroTitlebarCompactCloseW = 34u;
inline constexpr u32 kAeroTitlebarCompactButtonH = 22u;
inline constexpr u32 kAeroTitlebarPad = 2u;
inline constexpr u32 kAeroTitlebarGap = 2u;
inline constexpr u32 kAeroAbiAccentHeight = 2u;

enum class AeroTitlebarHit : u8
{
    None = 0,
    TabAdd = 1,
    Minimize = 2,
    Maximize = 3,
    Close = 4,
};

struct AeroTitlebarButtonRects
{
    bool present;
    bool tab_add_present;
    TitlebarRect tab_add;
    TitlebarRect min;
    TitlebarRect max;
    TitlebarRect close;
    TitlebarRect abi_accent_bar;
    u32 controls_left_x;
};

/// Compute the 2px top ABI accent bar spanning the top edge of a window's
/// titlebar (clamped to `title_h` on ultra-thin bars, overflow-safe).
[[nodiscard]] constexpr TitlebarRect ComputeAeroAbiAccentRect(u32 win_x, u32 win_y, u32 win_w, u32 title_h) noexcept
{
    if (win_w == 0u || title_h == 0u)
    {
        return {0u, 0u, 0u, 0u};
    }
    if (static_cast<u64>(win_x) + static_cast<u64>(win_w) > 0xFFFFFFFFULL ||
        static_cast<u64>(win_y) + static_cast<u64>(title_h) > 0xFFFFFFFFULL)
    {
        return {0u, 0u, 0u, 0u};
    }
    const u32 accent_h = (title_h >= kAeroAbiAccentHeight) ? kAeroAbiAccentHeight : title_h;
    return {win_x, win_y, win_w, accent_h};
}

/// Compute right-aligned Duet Aero Studio titlebar button rects:
///   - Standard (`compact == false`): 34x26 tab-add / min / max + 40x26 close
///   - Compact  (`compact == true`):  28x22 tab-add / min / max + 34x22 close
///
/// The optional `tab_add` (`+`) control appears left of Minimize whenever
/// horizontal room permits; narrower windows preserve min/max/close cleanly.
[[nodiscard]] constexpr AeroTitlebarButtonRects ComputeAeroTitlebarButtons(u32 win_x, u32 win_y, u32 win_w, u32 title_h,
                                                                           bool compact = false) noexcept
{
    AeroTitlebarButtonRects out{};
    out.abi_accent_bar = ComputeAeroAbiAccentRect(win_x, win_y, win_w, title_h);
    out.controls_left_x = win_x;

    if (title_h < kTitlebarButtonMinHeight || win_w == 0u)
    {
        return out;
    }
    if (static_cast<u64>(win_x) + static_cast<u64>(win_w) > 0xFFFFFFFFULL ||
        static_cast<u64>(win_y) + static_cast<u64>(title_h) > 0xFFFFFFFFULL)
    {
        return out;
    }

    const u32 reg_w = compact ? kAeroTitlebarCompactButtonW : kAeroTitlebarButtonW;
    const u32 close_w = compact ? kAeroTitlebarCompactCloseW : kAeroTitlebarCloseW;
    const u32 target_h = compact ? kAeroTitlebarCompactButtonH : kAeroTitlebarButtonH;

    u32 btn_h = target_h;
    if (title_h < target_h + 2u * kAeroTitlebarPad)
    {
        btn_h = (title_h > 2u * kAeroTitlebarPad) ? (title_h - 2u * kAeroTitlebarPad) : title_h;
    }
    if (btn_h < kTitlebarButtonMinHeight)
    {
        return out;
    }

    const u64 min_trio_w = static_cast<u64>(reg_w) * 2ULL + static_cast<u64>(close_w) +
                           static_cast<u64>(kAeroTitlebarGap) * 2ULL + static_cast<u64>(kAeroTitlebarPad) * 2ULL;
    if (static_cast<u64>(win_w) < min_trio_w)
    {
        out.controls_left_x = win_x + win_w;
        return out;
    }

    const u32 btn_y = win_y + (title_h - btn_h) / 2u;
    const u32 close_x = win_x + win_w - kAeroTitlebarPad - close_w;
    const u32 max_x = close_x - kAeroTitlebarGap - reg_w;
    const u32 min_x = max_x - kAeroTitlebarGap - reg_w;

    out.present = true;
    out.min = {min_x, btn_y, reg_w, btn_h};
    out.max = {max_x, btn_y, reg_w, btn_h};
    out.close = {close_x, btn_y, close_w, btn_h};
    out.controls_left_x = min_x;

    const u64 min_quad_w = min_trio_w + static_cast<u64>(reg_w) + static_cast<u64>(kAeroTitlebarGap);
    if (static_cast<u64>(win_w) >= min_quad_w)
    {
        const u32 add_x = min_x - kAeroTitlebarGap - reg_w;
        out.tab_add_present = true;
        out.tab_add = {add_x, btn_y, reg_w, btn_h};
        out.controls_left_x = add_x;
    }

    return out;
}

/// Hit-test a cursor point against the Aero titlebar control cluster.
[[nodiscard]] constexpr AeroTitlebarHit HitTestAeroTitlebarButtons(u32 px, u32 py,
                                                                   const AeroTitlebarButtonRects& btns) noexcept
{
    if (!btns.present)
    {
        return AeroTitlebarHit::None;
    }
    if (btns.close.Contains(px, py))
    {
        return AeroTitlebarHit::Close;
    }
    if (btns.max.Contains(px, py))
    {
        return AeroTitlebarHit::Maximize;
    }
    if (btns.min.Contains(px, py))
    {
        return AeroTitlebarHit::Minimize;
    }
    if (btns.tab_add_present && btns.tab_add.Contains(px, py))
    {
        return AeroTitlebarHit::TabAdd;
    }
    return AeroTitlebarHit::None;
}

/// True iff `(px, py)` hovers the Aero Maximize button (triggering the
/// Snap 6-Grid popover).
[[nodiscard]] constexpr bool IsPointInMaximizeButton(u32 px, u32 py, const AeroTitlebarButtonRects& btns) noexcept
{
    return btns.present && btns.max.Contains(px, py);
}

/// Convenience overload computing Aero titlebar geometry directly from window
/// coordinates.
[[nodiscard]] constexpr bool IsPointInMaximizeButton(u32 px, u32 py, u32 win_x, u32 win_y, u32 win_w, u32 title_h,
                                                     bool compact = false) noexcept
{
    const AeroTitlebarButtonRects btns = ComputeAeroTitlebarButtons(win_x, win_y, win_w, title_h, compact);
    return IsPointInMaximizeButton(px, py, btns);
}

/// Overload for legacy `TitlebarButtonRects` so Aurora/classic themes can
/// share the same hover helper cleanly.
[[nodiscard]] constexpr bool IsPointInMaximizeButton(u32 px, u32 py, const TitlebarButtonRects& btns) noexcept
{
    return btns.present && btns.max.Contains(px, py);
}

} // namespace duetos::drivers::video
