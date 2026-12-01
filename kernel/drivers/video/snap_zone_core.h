#pragma once

#include "util/types.h"

/*
 * DuetOS Aurora Snap Zones & Window Placement Core — pure geometry.
 *
 * Kernel-dependency-free (`util/types.h` only) so both `widget.cpp` /
 * `boot_tasks.cpp` and hosted ASan/UBSan tests (`test_snap_zone_geometry.cpp`)
 * share a single source of truth for:
 *   - Edge & corner drag-snap hit-testing (left x <= 12, right x >= fb_w - 13,
 *     top y <= 10, bottom-corner-only without invading the taskbar edge)
 *   - Screen-space snap target rects & inset Aurora preview ghost bounds
 *   - Work-area centered window placement (`Ctrl+Alt+C`)
 */

namespace duetos::drivers::video
{

// Tight edge snap thresholds so normal titlebar drags near y = 12..30 do not
// accidentally trip Maximize, while dragging flush to the screen edges does.
inline constexpr u32 kSnapLeftEdgeMaxX = 12u;
inline constexpr u32 kSnapRightEdgeBandPx = 13u;
inline constexpr u32 kSnapTopEdgeMaxY = 10u;
inline constexpr u32 kSnapBottomCornerBandPx = 13u;
inline constexpr u32 kSnapFallbackTaskbarReservePx = 28u;
inline constexpr u32 kSnapPreviewInsetPx = 6u;

enum class SnapTargetZone : u8
{
    None = 0,
    Maximize = 1,
    Left = 2,
    Right = 3,
    TopLeft = 4,
    TopRight = 5,
    BottomLeft = 6,
    BottomRight = 7,
};

struct SnapRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
};

[[nodiscard]] constexpr bool SnapRectEquals(const SnapRect& a, const SnapRect& b)
{
    return a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h;
}

/// Compute the desktop work area outside the taskbar strip. Matches
/// `WindowMaximize` / `WorkArea` (a 0 taskbar reserve falls back to 28 px).
[[nodiscard]] constexpr SnapRect ComputeSnapWorkArea(u32 fb_w, u32 fb_h, u32 taskbar_reserve)
{
    const u32 reserved = (taskbar_reserve != 0u) ? taskbar_reserve : kSnapFallbackTaskbarReservePx;
    const u32 wa_h = (fb_h > reserved) ? (fb_h - reserved) : fb_h;
    return SnapRect{0u, 0u, fb_w, wa_h};
}

/// Compute the target window rect for `zone` inside `wa`. Right/bottom halves
/// absorb the odd pixel on odd dimensions so adjacent snaps tile seamlessly.
[[nodiscard]] constexpr SnapRect ComputeSnapZoneRect(SnapTargetZone zone, const SnapRect& wa)
{
    if (wa.w == 0u || wa.h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    const u32 half_w = wa.w / 2u;
    const u32 half_h = wa.h / 2u;
    switch (zone)
    {
    case SnapTargetZone::Maximize:
        return wa;
    case SnapTargetZone::Left:
        return SnapRect{wa.x, wa.y, half_w, wa.h};
    case SnapTargetZone::Right:
        return SnapRect{wa.x + half_w, wa.y, wa.w - half_w, wa.h};
    case SnapTargetZone::TopLeft:
        return SnapRect{wa.x, wa.y, half_w, half_h};
    case SnapTargetZone::TopRight:
        return SnapRect{wa.x + half_w, wa.y, wa.w - half_w, half_h};
    case SnapTargetZone::BottomLeft:
        return SnapRect{wa.x, wa.y + half_h, half_w, wa.h - half_h};
    case SnapTargetZone::BottomRight:
        return SnapRect{wa.x + half_w, wa.y + half_h, wa.w - half_w, wa.h - half_h};
    case SnapTargetZone::None:
    default:
        return SnapRect{0u, 0u, 0u, 0u};
    }
}

/// Compute the top-half window rect for `WindowSnapTop`.
[[nodiscard]] constexpr SnapRect ComputeSnapTopHalfRect(const SnapRect& wa)
{
    if (wa.w == 0u || wa.h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    return SnapRect{wa.x, wa.y, wa.w, wa.h / 2u};
}

/// Compute the bottom-half window rect for `WindowSnapBottom`, absorbing any odd row.
[[nodiscard]] constexpr SnapRect ComputeSnapBottomHalfRect(const SnapRect& wa)
{
    if (wa.w == 0u || wa.h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    const u32 half_h = wa.h / 2u;
    return SnapRect{wa.x, wa.y + half_h, wa.w, wa.h - half_h};
}

/// Inset a snap target rect symmetrically so Aurora frosted preview corners,
/// specular hairlines, and borders render cleanly inside the work area.
[[nodiscard]] constexpr SnapRect ComputeSnapPreviewVisualRect(const SnapRect& target,
                                                              u32 inset_px = kSnapPreviewInsetPx)
{
    if (target.w == 0u || target.h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    const u64 twice_inset = static_cast<u64>(inset_px) * 2ULL;
    if (static_cast<u64>(target.w) <= twice_inset + 16ULL || static_cast<u64>(target.h) <= twice_inset + 16ULL)
    {
        return target;
    }
    return SnapRect{target.x + inset_px, target.y + inset_px, target.w - inset_px * 2u, target.h - inset_px * 2u};
}

/// Hit-test `cursor_x`, `cursor_y` against edge and corner snap bands inside `wa`.
/// Corners take precedence over edges; bare bottom edge never snaps so taskbar
/// drag-snap keeps its bottom strip cleanly. Overflow-safe on all coordinates.
[[nodiscard]] constexpr SnapTargetZone HitTestSnapZone(u32 cursor_x, u32 cursor_y, const SnapRect& wa)
{
    if (wa.w == 0u || wa.h == 0u)
    {
        return SnapTargetZone::None;
    }
    const u64 wa_right = static_cast<u64>(wa.x) + wa.w;
    const u64 wa_bot = static_cast<u64>(wa.y) + wa.h;
    if (cursor_x < wa.x || static_cast<u64>(cursor_x) >= wa_right || cursor_y < wa.y ||
        static_cast<u64>(cursor_y) >= wa_bot)
    {
        return SnapTargetZone::None;
    }

    const u32 rel_x = cursor_x - wa.x;
    const u32 rel_y = cursor_y - wa.y;
    const bool near_left = rel_x <= kSnapLeftEdgeMaxX;
    const bool near_right =
        !near_left && (wa.w >= kSnapRightEdgeBandPx) && (static_cast<u64>(cursor_x) >= wa_right - kSnapRightEdgeBandPx);
    const bool near_top = rel_y <= kSnapTopEdgeMaxY;
    const bool near_bottom = !near_top && (wa.h >= kSnapBottomCornerBandPx) &&
                             (static_cast<u64>(cursor_y) >= wa_bot - kSnapBottomCornerBandPx);

    if (near_top && near_left)
    {
        return SnapTargetZone::TopLeft;
    }
    if (near_top && near_right)
    {
        return SnapTargetZone::TopRight;
    }
    if (near_bottom && near_left)
    {
        return SnapTargetZone::BottomLeft;
    }
    if (near_bottom && near_right)
    {
        return SnapTargetZone::BottomRight;
    }
    if (near_top)
    {
        return SnapTargetZone::Maximize;
    }
    if (near_left)
    {
        return SnapTargetZone::Left;
    }
    if (near_right)
    {
        return SnapTargetZone::Right;
    }
    return SnapTargetZone::None;
}

/// Compute centered window origin in `wa` while keeping the result clamped inside
/// `fb_w` x `fb_h` when framebuffer dims are positive.
[[nodiscard]] constexpr SnapRect ComputeCenteredWindowRect(const SnapRect& wa, u32 win_w, u32 win_h, u32 fb_w, u32 fb_h)
{
    if (win_w == 0u || win_h == 0u)
    {
        return SnapRect{wa.x, wa.y, win_w, win_h};
    }
    u32 nx = (wa.w > win_w) ? (wa.x + (wa.w - win_w) / 2u) : wa.x;
    u32 ny = (wa.h > win_h) ? (wa.y + (wa.h - win_h) / 2u) : wa.y;
    if (fb_w > 0u && win_w <= fb_w && nx > fb_w - win_w)
    {
        nx = fb_w - win_w;
    }
    if (fb_h > 0u && win_h <= fb_h && ny > fb_h - win_h)
    {
        ny = fb_h - win_h;
    }
    return SnapRect{nx, ny, win_w, win_h};
}

#ifndef DUETOS_HOST_TEST
/// True iff `handle` is valid and currently in a snapped edge/corner state with
/// restorable pre-snap bounds. Caller holds `CompositorLock()`.
bool WindowIsSnapped(u32 handle);

/// Center `handle` within the visible desktop work area (`Ctrl+Alt+C`), clearing
/// any maximized/snapped state and restoring `saved_w` x `saved_h` when un-maximizing.
/// Returns true when the window is valid and updated. Caller holds `CompositorLock()`.
bool WindowCenterInWorkArea(u32 handle);
#endif

} // namespace duetos::drivers::video
