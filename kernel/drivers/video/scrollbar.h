#pragma once

#include "util/types.h"

/*
 * Scrollbar primitive: geometry, hit-testing and the one painter.
 *
 * The thumb's position and size reflect (first, visible, total), so a
 * user sees "I'm 30% down a list of 100" at a glance. Apps paint the bar
 * with `ScrollbarPaint` and hit-test it with the helpers below; the app
 * widget (`app_widgets/app_scrollbar`) draws through the same painter,
 * `ScrollbarPaintThumb`, so every scrollbar on screen looks the same.
 *
 * Look, by theme:
 *   - TrueType (Aurora) themes: no track fill and no arrows. The thumb is
 *     a pill (radius = half its width) centred in the lane, in the theme's
 *     ink at alpha 128 over whatever is behind it (3:1 or better on every
 *     theme surface), ink at 166 while hovered and the accent while
 *     dragged. Nothing is drawn when nothing overflows. Sizes come from
 *     the UI metrics table (ui_metrics.h).
 *   - Bitmap themes (Classic, Slate 10, Amber, Duet Classic, High
 *     Contrast): the square slab on a grey track they always had, pixel
 *     for pixel.
 *
 * Context: kernel. Called from app DrawFn callbacks under the
 * compositor lock. No allocation; a handful of fills per bar.
 */
namespace duetos::drivers::video
{

struct ScrollbarState
{
    u32 total;   // total content rows (0 = empty / hide thumb)
    u32 visible; // rows that fit in the view
    u32 first;   // index of the top visible row, in [0, total-visible]
};

/// Lane width the apps reserve for a scrollbar, in pixels.
constexpr u32 kScrollbarWidth = 8;

/// What the pointer is doing with the thumb.
enum class ScrollbarVisual : u8
{
    Rest = 0,
    Hover = 1,
    Dragged = 2,
};

/// Paint a thumb in the lane (x, y, w, h) on a TrueType theme: a pill
/// `thumb_extent` long starting `thumb_offset` along the lane, as wide as
/// the metrics table says (never wider than the lane minus 1 px a side).
/// `horizontal` lanes run left to right. Draws no track. The caller decides
/// whether there is a thumb at all. No-op on an empty lane or thumb.
void ScrollbarPaintThumb(u32 x, u32 y, u32 w, u32 h, u32 thumb_offset, u32 thumb_extent, bool horizontal,
                         ScrollbarVisual visual);

/// Paint a vertical scrollbar inside (x, y, w, h). Width is
/// typically `kScrollbarWidth`. The thumb is sized proportional to
/// `visible / total` and positioned proportional to
/// `first / (total - visible)`. On a TrueType theme nothing is drawn when
/// everything fits; a bitmap theme fills its track regardless.
/// No-op when the rect is degenerate.
void ScrollbarPaint(u32 x, u32 y, u32 w, u32 h, ScrollbarState s);

/// Hit-test result. `kScrollbarNoHit` means the click missed
/// the bar; otherwise the value is the new `first` index the
/// caller should set (clamped to [0, total - visible]).
constexpr u32 kScrollbarNoHit = 0xFFFFFFFFu;

/// Map a click at (cx, cy) inside the bar's (x, y, w, h)
/// rect to a new `first` index. Click on the thumb returns
/// the current first (no-op until a drag follows up); click
/// on the track above the thumb scrolls one page back; click
/// below scrolls one page forward; click in the empty (no-
/// thumb) state returns 0. Outside the rect returns
/// `kScrollbarNoHit`.
u32 ScrollbarHitTest(u32 cx, u32 cy, u32 x, u32 y, u32 w, u32 h, ScrollbarState s);

/// Map a drag at (cy) inside the bar's (y, h) to a new
/// `first` index. The thumb's centre tracks the cursor: a
/// drag to the top of the bar yields `first = 0`, a drag to
/// the bottom yields `first = total - visible`. Caller
/// supplies the offset of the press point inside the thumb
/// at drag-start so the thumb doesn't snap-jump on grab.
u32 ScrollbarDragTo(u32 cy, u32 y, u32 h, u32 grab_offset_in_thumb, ScrollbarState s);

/// Compute the thumb-y inside the track for a given state.
/// Used by drag-start to capture grab_offset_in_thumb.
u32 ScrollbarThumbY(u32 h, ScrollbarState s);

/// Compute the thumb height inside the track for a given
/// state. Never shorter than the metrics table's minimum on a TrueType
/// theme (6 px on a bitmap theme), never longer than the track.
u32 ScrollbarThumbH(u32 h, ScrollbarState s);

} // namespace duetos::drivers::video
