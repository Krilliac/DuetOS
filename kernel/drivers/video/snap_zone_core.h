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

// ---------------------------------------------------------------------------
// Wave 17: Duet Aero Studio Work Area & Maximize-Hover Snap 6-Grid Popover.
// ---------------------------------------------------------------------------

inline constexpr u32 kAeroDefaultTopStripPx = 26u;
inline constexpr u32 kAeroDefaultTaskbarPx = 44u;

inline constexpr u32 kSnapGridTemplateCount = 6u;
inline constexpr u32 kSnapGridCellCount = 14u;
inline constexpr u32 kSnapGridPopoverPadX = 10u;
inline constexpr u32 kSnapGridPopoverPadTop = 24u;
inline constexpr u32 kSnapGridPopoverPadBot = 10u;
inline constexpr u32 kSnapGridTileW = 64u;
inline constexpr u32 kSnapGridTileH = 40u;
inline constexpr u32 kSnapGridTileGap = 8u;
inline constexpr u32 kSnapGridTilePad = 3u;
inline constexpr u32 kSnapGridCellGap = 2u;
inline constexpr u32 kSnapGridAnchorGap = 4u;
inline constexpr u32 kSnapGridScreenMargin = 4u;
inline constexpr u32 kSnapGridPopoverW =
    2u * kSnapGridPopoverPadX + 3u * kSnapGridTileW + 2u * kSnapGridTileGap; // 228 px
inline constexpr u32 kSnapGridPopoverH =
    kSnapGridPopoverPadTop + 2u * kSnapGridTileH + kSnapGridTileGap + kSnapGridPopoverPadBot; // 122 px

enum class SnapGridCell : u8
{
    None = 0,
    HalfLeft = 1,
    HalfRight = 2,
    Split66Left = 3,
    Split33Right = 4,
    QuarterTopLeft = 5,
    QuarterTopRight = 6,
    QuarterBottomLeft = 7,
    QuarterBottomRight = 8,
    MaximizeFull = 9,
    HalfTop = 10,
    HalfBottom = 11,
    ThirdLeft = 12,
    ThirdCenter = 13,
    ThirdRight = 14,
};

struct SnapGridCellEntry
{
    SnapGridCell cell;
    u8 template_idx;
    SnapRect rect;
};

struct SnapGridPopoverLayout
{
    SnapRect popover;
    SnapRect templates[kSnapGridTemplateCount];
    SnapGridCellEntry cells[kSnapGridCellCount];
    u32 cell_count;
};

[[nodiscard]] constexpr bool SnapRectContains(const SnapRect& r, u32 px, u32 py) noexcept
{
    if (r.w == 0u || r.h == 0u)
    {
        return false;
    }
    const u64 rx1 = static_cast<u64>(r.x) + static_cast<u64>(r.w);
    const u64 ry1 = static_cast<u64>(r.y) + static_cast<u64>(r.h);
    return static_cast<u64>(px) >= static_cast<u64>(r.x) && static_cast<u64>(px) < rx1 &&
           static_cast<u64>(py) >= static_cast<u64>(r.y) && static_cast<u64>(py) < ry1;
}

/// Compute the Duet Aero Studio work area between the optional top utility
/// strip (`top_strip_h`, typically 26 px or 0) and bottom/top taskbar (`taskbar_h`,
/// typically 44 px or 0). Never underflows on tiny displays.
[[nodiscard]] constexpr SnapRect ComputeAeroWorkArea(u32 fb_w, u32 fb_h, u32 top_strip_h, u32 taskbar_h,
                                                     bool taskbar_top = false) noexcept
{
    if (fb_w == 0u || fb_h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    const u64 reserved = static_cast<u64>(top_strip_h) + static_cast<u64>(taskbar_h);
    if (reserved >= static_cast<u64>(fb_h))
    {
        return SnapRect{0u, 0u, fb_w, fb_h};
    }
    const u32 work_y = taskbar_top ? (top_strip_h + taskbar_h) : top_strip_h;
    return SnapRect{0u, work_y, fb_w, fb_h - top_strip_h - taskbar_h};
}

/// True when pointer `(cx, cy)` lies over the Maximize trigger, the Snap 6-Grid
/// popover itself, OR the narrow bridge corridor spanning the 4-px anchor gap
/// between them so moving from the button into the popover never dismisses it.
[[nodiscard]] constexpr bool SnapGridKeepOpenForPointer(const SnapRect& max_btn, const SnapRect& pop, u32 cx,
                                                        u32 cy) noexcept
{
    if (SnapRectContains(max_btn, cx, cy) || SnapRectContains(pop, cx, cy))
    {
        return true;
    }
    if (max_btn.w == 0u || max_btn.h == 0u || pop.w == 0u || pop.h == 0u)
    {
        return false;
    }
    const u32 min_x = (max_btn.x < pop.x) ? max_btn.x : pop.x;
    const u64 max_r = static_cast<u64>(max_btn.x) + static_cast<u64>(max_btn.w);
    const u64 pop_r = static_cast<u64>(pop.x) + static_cast<u64>(pop.w);
    const u64 end_x = (max_r > pop_r) ? max_r : pop_r;
    if (static_cast<u64>(cx) < min_x || static_cast<u64>(cx) >= end_x)
    {
        return false;
    }
    const u64 max_bot = static_cast<u64>(max_btn.y) + static_cast<u64>(max_btn.h);
    const u64 pop_bot = static_cast<u64>(pop.y) + static_cast<u64>(pop.h);
    if (pop.y >= max_bot && pop.y - max_bot <= 16ULL)
    {
        return static_cast<u64>(cy) >= max_bot && static_cast<u64>(cy) < pop.y;
    }
    if (max_btn.y >= pop_bot && max_btn.y - pop_bot <= 16ULL)
    {
        return static_cast<u64>(cy) >= pop_bot && static_cast<u64>(cy) < max_btn.y;
    }
    return false;
}

/// Compute the on-screen bounding rectangle of the Hover Snap 6-Grid popover
/// anchored below (or flipped above when near the bottom edge) the Maximize
/// button at `(max_btn_x, max_btn_y, max_btn_w, max_btn_h)`, clamped cleanly
/// inside `fb_w` x `fb_h`.
[[nodiscard]] constexpr SnapRect ComputeSnapGridPopoverRect(u32 max_btn_x, u32 max_btn_y, u32 max_btn_w, u32 max_btn_h,
                                                            u32 fb_w, u32 fb_h) noexcept
{
    const u32 pop_w = (fb_w > 0u && kSnapGridPopoverW > fb_w) ? fb_w : kSnapGridPopoverW;
    const u32 pop_h = (fb_h > 0u && kSnapGridPopoverH > fb_h) ? fb_h : kSnapGridPopoverH;

    // Prefer right-aligned to the Maximize button's right edge.
    const u64 anchor_right = static_cast<u64>(max_btn_x) + static_cast<u64>(max_btn_w);
    u64 px = (anchor_right >= pop_w) ? (anchor_right - pop_w) : 0ULL;

    if (fb_w > 0u)
    {
        const u64 max_x = (fb_w > pop_w + kSnapGridScreenMargin)
                              ? static_cast<u64>(fb_w - pop_w - kSnapGridScreenMargin)
                              : static_cast<u64>(fb_w - pop_w);
        const u64 min_x = (fb_w > pop_w + 2u * kSnapGridScreenMargin) ? kSnapGridScreenMargin : 0ULL;
        if (px > max_x)
        {
            px = max_x;
        }
        if (px < min_x)
        {
            px = min_x;
        }
    }

    // Prefer placing directly below the Maximize button; flip above if near bottom.
    const u64 below_y = static_cast<u64>(max_btn_y) + static_cast<u64>(max_btn_h) + kSnapGridAnchorGap;
    u64 py = below_y;

    if (fb_h > 0u)
    {
        const u64 max_y = (fb_h > pop_h + kSnapGridScreenMargin)
                              ? static_cast<u64>(fb_h - pop_h - kSnapGridScreenMargin)
                              : static_cast<u64>(fb_h - pop_h);
        const u64 min_y = (fb_h > pop_h + 2u * kSnapGridScreenMargin) ? kSnapGridScreenMargin : 0ULL;
        if (py > max_y)
        {
            if (static_cast<u64>(max_btn_y) >= static_cast<u64>(pop_h) + kSnapGridAnchorGap)
            {
                py = static_cast<u64>(max_btn_y) - static_cast<u64>(pop_h) - kSnapGridAnchorGap;
            }
            else
            {
                py = max_y;
            }
        }
        if (py > max_y)
        {
            py = max_y;
        }
        if (py < min_y)
        {
            py = min_y;
        }
    }

    return SnapRect{static_cast<u32>(px), static_cast<u32>(py), pop_w, pop_h};
}

/// Populate the 6 layout template tiles (3 cols x 2 rows) and all 14
/// interactive mini-cells inside `popover`:
///   - Tile 0: 50/50 vertical split (`HalfLeft`, `HalfRight`)
///   - Tile 1: 66/33 vertical split (`Split66Left`, `Split33Right`)
///   - Tile 2: 33/33/33 triple columns (`ThirdLeft`, `ThirdCenter`, `ThirdRight`)
///   - Tile 3: 2x2 quadrants (`QuarterTopLeft..BottomRight`)
///   - Tile 4: 50/50 horizontal split (`HalfTop`, `HalfBottom`)
///   - Tile 5: Full work area (`MaximizeFull`)
[[nodiscard]] constexpr SnapGridPopoverLayout ComputeSnapGridCellRects(const SnapRect& popover) noexcept
{
    SnapGridPopoverLayout layout{};
    layout.popover = popover;
    if (popover.w < kSnapGridPopoverW || popover.h < kSnapGridPopoverH)
    {
        return layout;
    }

    for (u32 idx = 0u; idx < kSnapGridTemplateCount; ++idx)
    {
        const u32 col = idx % 3u;
        const u32 row = idx / 3u;
        layout.templates[idx] = SnapRect{
            popover.x + kSnapGridPopoverPadX + col * (kSnapGridTileW + kSnapGridTileGap),
            popover.y + kSnapGridPopoverPadTop + row * (kSnapGridTileH + kSnapGridTileGap),
            kSnapGridTileW,
            kSnapGridTileH,
        };
    }

    // Inner geometry of each 64x40 tile: 58x34 (3px pad on each side, 2px cell gap).
    constexpr u32 kInnerW = kSnapGridTileW - 2u * kSnapGridTilePad; // 58
    constexpr u32 kInnerH = kSnapGridTileH - 2u * kSnapGridTilePad; // 34
    constexpr u32 kHalfW = (kInnerW - kSnapGridCellGap) / 2u;       // 28
    constexpr u32 kHalfH = (kInnerH - kSnapGridCellGap) / 2u;       // 16
    constexpr u32 kSplit66W = 38u;
    constexpr u32 kSplit33W = kInnerW - kSplit66W - kSnapGridCellGap; // 18
    constexpr u32 kThirdW = (kInnerW - 2u * kSnapGridCellGap) / 3u;   // 18

    u32 n = 0u;
    auto push = [&](SnapGridCell cell, u8 t_idx, u32 dx, u32 dy, u32 w, u32 h)
    {
        const SnapRect& t = layout.templates[t_idx];
        layout.cells[n++] = SnapGridCellEntry{
            cell,
            t_idx,
            SnapRect{t.x + kSnapGridTilePad + dx, t.y + kSnapGridTilePad + dy, w, h},
        };
    };

    // Tile 0: 50 / 50
    push(SnapGridCell::HalfLeft, 0u, 0u, 0u, kHalfW, kInnerH);
    push(SnapGridCell::HalfRight, 0u, kHalfW + kSnapGridCellGap, 0u, kInnerW - kHalfW - kSnapGridCellGap, kInnerH);

    // Tile 1: 66 / 33
    push(SnapGridCell::Split66Left, 1u, 0u, 0u, kSplit66W, kInnerH);
    push(SnapGridCell::Split33Right, 1u, kSplit66W + kSnapGridCellGap, 0u, kSplit33W, kInnerH);

    // Tile 2: 33 / 33 / 33
    push(SnapGridCell::ThirdLeft, 2u, 0u, 0u, kThirdW, kInnerH);
    push(SnapGridCell::ThirdCenter, 2u, kThirdW + kSnapGridCellGap, 0u, kThirdW, kInnerH);
    push(SnapGridCell::ThirdRight, 2u, 2u * (kThirdW + kSnapGridCellGap), 0u,
         kInnerW - 2u * (kThirdW + kSnapGridCellGap), kInnerH);

    // Tile 3: 2x2 Quadrants
    push(SnapGridCell::QuarterTopLeft, 3u, 0u, 0u, kHalfW, kHalfH);
    push(SnapGridCell::QuarterTopRight, 3u, kHalfW + kSnapGridCellGap, 0u, kInnerW - kHalfW - kSnapGridCellGap, kHalfH);
    push(SnapGridCell::QuarterBottomLeft, 3u, 0u, kHalfH + kSnapGridCellGap, kHalfW,
         kInnerH - kHalfH - kSnapGridCellGap);
    push(SnapGridCell::QuarterBottomRight, 3u, kHalfW + kSnapGridCellGap, kHalfH + kSnapGridCellGap,
         kInnerW - kHalfW - kSnapGridCellGap, kInnerH - kHalfH - kSnapGridCellGap);

    // Tile 4: Top / Bottom 50/50
    push(SnapGridCell::HalfTop, 4u, 0u, 0u, kInnerW, kHalfH);
    push(SnapGridCell::HalfBottom, 4u, 0u, kHalfH + kSnapGridCellGap, kInnerW, kInnerH - kHalfH - kSnapGridCellGap);

    // Tile 5: Maximize Full
    push(SnapGridCell::MaximizeFull, 5u, 0u, 0u, kInnerW, kInnerH);

    layout.cell_count = n;
    return layout;
}

/// True iff `(px, py)` lies inside the Snap 6-Grid popover container.
[[nodiscard]] constexpr bool SnapGridPopoverContains(const SnapGridPopoverLayout& layout, u32 px, u32 py) noexcept
{
    return SnapRectContains(layout.popover, px, py);
}

/// Hit-test `(px, py)` against the 14 interactive mini-cells of the Snap
/// 6-Grid popover. Returns `SnapGridCell::None` on miss.
[[nodiscard]] constexpr SnapGridCell HitTestSnapGridPopover(const SnapGridPopoverLayout& layout, u32 px,
                                                            u32 py) noexcept
{
    if (!SnapGridPopoverContains(layout, px, py))
    {
        return SnapGridCell::None;
    }
    for (u32 i = 0u; i < layout.cell_count; ++i)
    {
        if (SnapRectContains(layout.cells[i].rect, px, py))
        {
            return layout.cells[i].cell;
        }
    }
    return SnapGridCell::None;
}

/// Resolve exact target window pixels inside `work_area` for any `SnapGridCell`.
/// Adjacent cells tile seamlessly with zero gap or overlap even on odd widths
/// or heights.
[[nodiscard]] constexpr SnapRect ComputeSnapGridTargetRect(SnapGridCell cell, const SnapRect& work_area) noexcept
{
    if (work_area.w == 0u || work_area.h == 0u)
    {
        return SnapRect{0u, 0u, 0u, 0u};
    }
    const u32 half_w = work_area.w / 2u;
    const u32 half_h = work_area.h / 2u;
    const u32 third_1 = work_area.w / 3u;
    const u32 third_2 = static_cast<u32>((static_cast<u64>(work_area.w) * 2ULL) / 3ULL);

    switch (cell)
    {
    case SnapGridCell::HalfLeft:
        return SnapRect{work_area.x, work_area.y, half_w, work_area.h};
    case SnapGridCell::HalfRight:
        return SnapRect{work_area.x + half_w, work_area.y, work_area.w - half_w, work_area.h};
    case SnapGridCell::Split66Left:
        return SnapRect{work_area.x, work_area.y, third_2, work_area.h};
    case SnapGridCell::Split33Right:
        return SnapRect{work_area.x + third_2, work_area.y, work_area.w - third_2, work_area.h};
    case SnapGridCell::ThirdLeft:
        return SnapRect{work_area.x, work_area.y, third_1, work_area.h};
    case SnapGridCell::ThirdCenter:
        return SnapRect{work_area.x + third_1, work_area.y, third_2 - third_1, work_area.h};
    case SnapGridCell::ThirdRight:
        return SnapRect{work_area.x + third_2, work_area.y, work_area.w - third_2, work_area.h};
    case SnapGridCell::QuarterTopLeft:
        return SnapRect{work_area.x, work_area.y, half_w, half_h};
    case SnapGridCell::QuarterTopRight:
        return SnapRect{work_area.x + half_w, work_area.y, work_area.w - half_w, half_h};
    case SnapGridCell::QuarterBottomLeft:
        return SnapRect{work_area.x, work_area.y + half_h, half_w, work_area.h - half_h};
    case SnapGridCell::QuarterBottomRight:
        return SnapRect{work_area.x + half_w, work_area.y + half_h, work_area.w - half_w, work_area.h - half_h};
    case SnapGridCell::HalfTop:
        return SnapRect{work_area.x, work_area.y, work_area.w, half_h};
    case SnapGridCell::HalfBottom:
        return SnapRect{work_area.x, work_area.y + half_h, work_area.w, work_area.h - half_h};
    case SnapGridCell::MaximizeFull:
        return work_area;
    case SnapGridCell::None:
    default:
        return SnapRect{0u, 0u, 0u, 0u};
    }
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
