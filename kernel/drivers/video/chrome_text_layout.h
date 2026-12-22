#pragma once

#include "drivers/video/chrome_text.h"
#include "util/types.h"

/*
 * Chrome text layout helpers: vertical centring from the font's real
 * metrics, and drawing clipped to a width.
 *
 * ChromeTextDraw(role, x, y, ...) puts a TTF baseline at y + pixel height
 * and a bitmap glyph cell's top at y. A row that just adds a fixed offset
 * to its top therefore sits low under TTF: the cap band of a 13 px face is
 * rows 4..13 below y, not 0..13. The popup menu drew its labels on the row
 * separators for exactly that reason.
 *
 * ChromeTextCenterY returns the y to pass to ChromeTextDraw so that the
 * capital-letter band (baseline up to the cap height) is centred in a box.
 * The cap height is read from the active chrome font's own 'H' outline, not
 * assumed; the arithmetic is the pure function below so a host test can pin
 * it.
 *
 * Context: compositor (CompositorLock held), like ChromeTextDraw. The cap
 * height is cached per (font, pixel size); the cache is compositor state.
 */

namespace duetos::drivers::video
{

/// Pure placement: the y offset, relative to the box top, to hand to a TTF
/// draw whose baseline lands at y + `px`, so that a cap band `cap_px` tall
/// is centred in a box `box_h` tall. Negative when the box is shorter than
/// the ascent above the cap band; the caller clamps.
[[nodiscard]] constexpr i32 TtfCapCenteredOffset(u32 box_h, u32 px, u32 cap_px) noexcept
{
    const i32 band_top = (static_cast<i32>(box_h) - static_cast<i32>(cap_px)) / 2;
    return band_top + static_cast<i32>(cap_px) - static_cast<i32>(px);
}

/// Pure placement for a bitmap glyph cell `cell_h` tall drawn from its top.
[[nodiscard]] constexpr i32 CellCenteredOffset(u32 box_h, u32 cell_h) noexcept
{
    return (static_cast<i32>(box_h) - static_cast<i32>(cell_h)) / 2;
}

/// Cap height in pixels for `px`-tall text from a font whose capital H
/// reaches `cap_units` design units on a `units_per_em` em square (rounded
/// to nearest). 0 when the em size is 0.
[[nodiscard]] constexpr u32 CapHeightPx(u32 cap_units, u32 units_per_em, u32 px) noexcept
{
    return (units_per_em == 0u) ? 0u : (cap_units * px + units_per_em / 2u) / units_per_em;
}

/// True when chrome text currently draws from a TrueType face (the theme
/// asked for one and one is registered), false on the 8x8 bitmap path.
bool ChromeTextUsesTtf();

/// Cap height in pixels of `role` under the active theme: from the chrome
/// font's 'H' on the TTF path, the 7 lit rows of the 8x8 cell (times the
/// role's scale) on the bitmap path.
u32 ChromeTextCapHeight(ChromeTextRole role);

/// The y to pass to ChromeTextDraw so `role` text is vertically centred in
/// the box [box_y, box_y + box_h). Never negative.
u32 ChromeTextCenterY(ChromeTextRole role, u32 box_y, u32 box_h);

/// Longest text ChromeTextDrawClipped shortens; anything longer is cut to
/// this many bytes before it is measured.
inline constexpr u32 kChromeTextClipCap = 96;

/// ChromeTextDraw, but a string wider than `max_w` pixels is shortened and
/// ends in "..". Draws nothing when `max_w` is too small for even one
/// character and the dots. Same context as ChromeTextDraw.
void ChromeTextDrawClipped(ChromeTextRole role, u32 x, u32 y, u32 max_w, const char* text, u32 fg, u32 bg,
                           ChromeTextWeight weight = ChromeTextWeight::Regular);

} // namespace duetos::drivers::video
