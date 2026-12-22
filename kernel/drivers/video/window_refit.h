#pragma once

#include "drivers/video/snap_zone_core.h"
#include "util/types.h"

/*
 * DuetOS -- where a window goes when the screen geometry changes.
 *
 * Pure geometry (`util/types.h` and snap_zone_core.h only), shared by
 * `DesktopRelayoutAfterModeChange` in widget.cpp and the hosted test
 * tests/host/test_window_refit.cpp. Rules:
 *   - a maximized window fills the new work area;
 *   - a snapped window keeps its share of the work area (its edges are
 *     scaled, so two halves that met without a gap still meet);
 *   - any other window is left alone while it is still fully on screen with
 *     its title bar inside the work area; otherwise it keeps its size where
 *     that fits, is shrunk to the work area where it does not, and is moved
 *     fully inside the work area.
 * No allocation, no state; every coordinate is computed in 64 bits and
 * clamped, so out-of-range input cannot wrap.
 *
 * The fit is one way: a window that was moved to fit a smaller screen stays
 * where it is when the screen grows again. A resolution that is only on
 * trial (Settings > Display, 10 s to confirm) must give the layout back with
 * the mode, so `WindowTrialHold` remembers each window across it.
 */

namespace duetos::drivers::video
{

enum class WindowPlacement : u8
{
    Normal,
    Maximized,
    Snapped,
};

/// Keep `r`'s size where it fits in `wa`, shrink it to `wa` where it does
/// not, then move it fully inside `wa`.
[[nodiscard]] constexpr SnapRect FitRectInWorkArea(const SnapRect& r, const SnapRect& wa)
{
    if (wa.w == 0u || wa.h == 0u)
    {
        return r;
    }
    const u32 w = (r.w < wa.w) ? r.w : wa.w;
    const u32 h = (r.h < wa.h) ? r.h : wa.h;
    const u32 max_x = wa.x + (wa.w - w);
    const u32 max_y = wa.y + (wa.h - h);
    const u32 x = (r.x < wa.x) ? wa.x : ((r.x > max_x) ? max_x : r.x);
    const u32 y = (r.y < wa.y) ? wa.y : ((r.y > max_y) ? max_y : r.y);
    return SnapRect{x, y, w, h};
}

/// Map `r` from work area `from` to work area `to` by scaling its edges.
/// Returns a zero-sized rect when either work area is empty or the result
/// would be empty; the caller then falls back to FitRectInWorkArea.
[[nodiscard]] constexpr SnapRect ScaleRectBetweenWorkAreas(const SnapRect& r, const SnapRect& from, const SnapRect& to)
{
    if (from.w == 0u || from.h == 0u || to.w == 0u || to.h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    const auto edge = [](u64 pos, u32 from_origin, u32 from_len, u32 to_origin, u32 to_len) -> u32
    {
        const u64 rel = (pos <= from_origin) ? 0ull : (pos - from_origin);
        const u64 clamped = (rel > from_len) ? from_len : rel;
        return to_origin + static_cast<u32>((clamped * to_len) / from_len);
    };
    const u32 x0 = edge(r.x, from.x, from.w, to.x, to.w);
    const u32 x1 = edge(static_cast<u64>(r.x) + r.w, from.x, from.w, to.x, to.w);
    const u32 y0 = edge(r.y, from.y, from.h, to.y, to.h);
    const u32 y1 = edge(static_cast<u64>(r.y) + r.h, from.y, from.h, to.y, to.h);
    if (x1 <= x0 || y1 <= y0)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    return SnapRect{x0, y0, x1 - x0, y1 - y0};
}

/// The rect a window has after the screen changed. `old_wa` is the work
/// area it was laid out for (zero-sized when unknown), `new_wa` the work
/// area now, `fb_w` x `fb_h` the new screen.
[[nodiscard]] constexpr SnapRect ComputeWindowRefit(WindowPlacement placement, const SnapRect& rect,
                                                    const SnapRect& old_wa, const SnapRect& new_wa, u32 fb_w, u32 fb_h)
{
    if (new_wa.w == 0u || new_wa.h == 0u || rect.w == 0u || rect.h == 0u)
    {
        return rect;
    }
    if (placement == WindowPlacement::Maximized)
    {
        return new_wa;
    }
    if (placement == WindowPlacement::Snapped)
    {
        const SnapRect scaled = ScaleRectBetweenWorkAreas(rect, old_wa, new_wa);
        return (scaled.w != 0u && scaled.h != 0u) ? scaled : FitRectInWorkArea(rect, new_wa);
    }
    const bool on_screen = static_cast<u64>(rect.x) + rect.w <= fb_w && static_cast<u64>(rect.y) + rect.h <= fb_h;
    const bool title_reachable = rect.y >= new_wa.y && static_cast<u64>(rect.y) < static_cast<u64>(new_wa.y) + new_wa.h;
    if (on_screen && title_reachable)
    {
        return rect;
    }
    return FitRectInWorkArea(rect, new_wa);
}

/// A window's placement, as much of it as a resolution change touches.
struct WindowLayout
{
    WindowPlacement placement;
    SnapRect rect;    // where the window is
    SnapRect restore; // where Restore puts a maximized or snapped one; w == 0: none
};

[[nodiscard]] constexpr bool WindowLayoutEquals(const WindowLayout& a, const WindowLayout& b)
{
    return a.placement == b.placement && SnapRectEquals(a.rect, b.rect) && SnapRectEquals(a.restore, b.restore);
}

/// What one window looked like before a resolution went on trial, and what
/// the relayouts since have made of it. `generation` names the window: its
/// slot can be handed to another one during the trial.
struct WindowTrialHold
{
    bool held;
    u32 generation;
    WindowLayout before; // when the trial began
    WindowLayout trial;  // as the last relayout left it
};

/// The trial begins: remember `now`.
constexpr void WindowTrialHoldTake(WindowTrialHold& h, u32 generation, const WindowLayout& now)
{
    h.held = true;
    h.generation = generation;
    h.before = now;
    h.trial = now;
}

/// A relayout during the trial took the window from `was` to `now`. If
/// `was` is not what the last relayout left, the user (or the program)
/// placed the window meanwhile: that place is the one to keep, and the hold
/// ends for this window.
constexpr void WindowTrialHoldNote(WindowTrialHold& h, u32 generation, const WindowLayout& was, const WindowLayout& now)
{
    if (!h.held || h.generation != generation || !WindowLayoutEquals(was, h.trial))
    {
        h.held = false;
        return;
    }
    h.trial = now;
}

/// The screen is back at the geometry the trial began on and the window is
/// at `was`. True, with the layout to put back in `*out`, when the window
/// is still where the trial's relayouts left it.
[[nodiscard]] constexpr bool WindowTrialHoldGiveBack(const WindowTrialHold& h, u32 generation, const WindowLayout& was,
                                                     WindowLayout* out)
{
    if (!h.held || h.generation != generation || !WindowLayoutEquals(was, h.trial))
    {
        return false;
    }
    *out = h.before;
    return true;
}

} // namespace duetos::drivers::video
