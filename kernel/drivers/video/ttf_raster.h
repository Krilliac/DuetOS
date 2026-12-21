#pragma once

#include "drivers/video/ttf.h"
#include "util/types.h"

/*
 * DuetOS — TTF scanline rasterizer, v0.
 *
 * Consumes a `TtfGlyph` from `ttf.h` and produces an 8-bit alpha
 * coverage bitmap. Combined with a font + codepoint, the public
 * `TtfRenderGlyph` returns the bitmap dimensions + pixel buffer
 * (caller-supplied scratch).
 *
 * Algorithm: fixed-point edge tracking with N×N supersampling for
 * box-filter AA. For each output row, project the design-unit
 * outline into supersample-pixel space, intersect every contour
 * edge with each subpixel scanline, sort the resulting X
 * intersections, and fill spans pairwise (even-odd winding rule).
 * After all subrows are accumulated, the per-pixel coverage is
 * `total_subpixel_count_inside / (N*N) * 255`.
 *
 * Quadratic Bezier off-curve points (TrueType uses quads, not the
 * cubics in `FramebufferStrokePath`) are flattened via midpoint
 * subdivision capped at depth 4 — sufficient for chrome-size glyphs
 * (≤ 32 px height) without visibly stair-stepping.
 *
 * Scope limits intentional to v0:
 *   - Even-odd winding rule. The TrueType spec defines non-zero;
 *     for glyf-flavour fonts even-odd produces the same result on
 *     well-formed glyphs (contours are always disjoint or strictly
 *     nested). Composite / CFF fonts that overlap contours need
 *     non-zero — slice 4.x.
 *   - 4×4 supersample (16 levels of coverage). Higher quality at
 *     the same per-glyph cost would need a real edge-coverage
 *     analytic AA path.
 *   - No TrueType bytecode hinting (`fpgm` / `prep` / `glyf`
 *     instructions). The rasterizer does apply a minimal baseline
 *     grid-fit for sub-half-pixel round-letter overshoot so small
 *     chrome labels do not acquire visibly staggered cap/baseline rows.
 *
 * Memory model: the rasterizer allocates nothing. Caller provides
 * `dst_rgba8` (pixel coverage bitmap, one u8 per pixel), and two
 * scratch arrays for the parser's contour decode. Cost per glyph
 * scales with `width * height * supersample² + total_edge_count`.
 *
 * Context: kernel. Chrome paint path. Not IRQ-safe (no shared state
 * but takes a measurable number of microseconds per glyph; do not
 * call from a hot interrupt handler).
 */

namespace duetos::drivers::video
{

/// Output of `TtfRenderGlyph`. The pixel buffer is row-major, one
/// u8 per pixel (alpha coverage 0..255), pitch = `width` (tightly
/// packed). `ascent` is the bitmap row containing the shared text
/// baseline (including the one-row AA guard); drawing the bitmap at
/// `pen_y - ascent` therefore preserves one baseline and one sampling
/// grid for every glyph in a line.
struct TtfRenderedGlyph
{
    u8* pixels;
    u32 width;
    u32 height;
    i32 ascent;  // bitmap baseline row / draw offset (includes AA guard)
    i32 descent; // pixel depth below the baseline (positive number)
    u32 advance; // pen advance in pixels (post-scale `hmtx.advance_width`)
};

/// Render `codepoint` from `font` at `pixel_height` pixels tall (the
/// design-unit em-square scales to this many pixels). The
/// rasterizer writes a tightly packed `out.width * out.height` bitmap
/// into `dst_rgba8`; the caller is expected to size the buffer for the
/// largest expected glyph plus its AA guards and descender. On overflow,
/// returns false and writes nothing.
///
/// `points_scratch` / `endpoints_scratch` are the same TTF parser
/// scratch buffers `TtfDecodeGlyph` consumes — caller-owned, not
/// allocated here.
///
/// Returns false if the glyph is composite (slice 4 doesn't
/// decompose), if any scratch is too small, or if the font
/// describes a glyph we can't render.
bool TtfRenderGlyph(const TtfFont& font, u32 codepoint, u32 pixel_height, u8* dst, u32 dst_capacity,
                    TtfPoint* points_scratch, u32 max_points, u16* endpoints_scratch, u16 max_contours,
                    TtfRenderedGlyph* out);

/// Boot-time self-test. Builds a synthetic glyph (a 16×16 square,
/// hand-constructed in code without going through the parser) and
/// verifies the rasterizer produces a square coverage bitmap with
/// full alpha at the centre and zero at the corners. No font asset
/// required — the test exercises the rasterizer's edge tracker on
/// known-good geometry.
bool TtfRasterSelfTest();

/// Draw `text` at (`x`, `y`) using the chrome font registered via
/// `TtfChromeFontSet` at `pixel_height` tall. Each glyph rasterizes
/// into an internal scratch coverage bitmap and is alpha-composited
/// (src-over) into the active framebuffer surface using `fg` as the
/// ink colour. The pen advances by the per-glyph advance width.
///
/// Returns false (without painting) if no chrome font is registered
/// or `pixel_height` is 0; falls back to bitmap font in the chrome
/// paint path is the caller's responsibility.
///
/// Cost is O(num_glyphs × pixel_height² × supersample²); bounded
/// for chrome sizes (≤ 32 px) and the typical title-bar string
/// length (≤ 32 chars).
bool TtfDrawString(u32 x, u32 y, const char* text, u32 fg, u32 pixel_height);

/// Like `TtfDrawString`, but routes through the caller-supplied
/// `font` instead of `TtfChromeFontGet()`. Lets the chrome text
/// dispatcher pick a weighted face (e.g. `TtfChromeBoldGet()` for
/// Bold) without hand-rolling the glyph loop. Returns false on
/// `text == nullptr` or `pixel_height == 0`. All other semantics
/// (per-glyph render-miss fallback, alpha composite, pen advance)
/// match `TtfDrawString` exactly.
bool TtfDrawStringFont(const TtfFont& font, u32 x, u32 y, const char* text, u32 fg, u32 pixel_height);

/// Measure `text` at `pixel_height` tall using the per-glyph advance
/// widths from the supplied font's `hmtx` table. This is the exact
/// pen-advance sum a subsequent `TtfDrawString` will produce for the
/// same string + size on the same font — no estimate, no kerning
/// (TrueType `hmtx` advance already includes both side bearings).
///
/// Used by chrome_text.cpp's `ChromeTextMeasure` for the TTF path
/// instead of the previous `chars * px * 0.55` Liberation-Sans
/// estimate, so hit-rects and centring math line up with the
/// rasterizer's actual pen advance for any font (including the
/// bold companion via `font = TtfChromeBoldGet()`).
///
/// Returns 0 for nullptr / empty inputs or `pixel_height == 0`. On a
/// per-glyph lookup miss (e.g. `hmtx` parse error on a codepoint not
/// covered by the font), falls back to advancing one `em-width` for
/// that glyph — same behaviour as `TtfDrawString` on a render-miss,
/// so the measure stays in lock-step with paint even in degenerate
/// cases.
u32 TtfMeasureString(const TtfFont& font, const char* text, u32 pixel_height);

/// True iff a registered font (the chrome font, then the fallback chain in
/// `ttf.h`) can draw `codepoint`. Table reads only; safe from any context.
bool TtfAnyFontCanDraw(u32 codepoint);

/// Draw one code point into the `cell_w` x `cell_h` cell at (`x`, `y`) from
/// the first registered font that has it, `cell_h` px tall, ink colour `fg`,
/// alpha-blended over what is already there (the caller fills the cell
/// background first when it wants one). This is how the 8x8 bitmap text
/// path shows code points its ROM font lacks (Greek, Cyrillic, kana, kanji).
///
/// Returns false, having painted nothing, when no registered font can draw
/// the code point or the glyph does not fit the rasteriser's scratch; the
/// caller then draws its own placeholder.
///
/// Thread affinity: uses the rasteriser's single unlocked scratch (edge
/// list, point buffer, coverage bitmap), like `TtfDrawStringFont`. Call it
/// only from the paint path, under `CompositorLock()`. Two concurrent
/// callers would corrupt each other's glyph and can overrun the edge count.
bool TtfDrawGlyphInCell(u32 x, u32 y, u32 cell_w, u32 cell_h, u32 codepoint, u32 fg);

/// Text raster work since boot (or the last `TtfRasterStatsReset`).
/// Debug observability only: the paint path bumps these without a lock and
/// `gfx stats` reads them, so a concurrent read may be one glyph behind.
struct TtfRasterStats
{
    u64 glyphs_drawn;      // glyphs the string / cell draws composited
    u64 glyphs_rasterised; // outline -> coverage runs (decode, flatten, scan)
    u64 edge_tests;        // edge visits, summed over every sub-scanline
};

/// Snapshot the counters. Any context.
TtfRasterStats TtfRasterStatsRead();

/// Zero the counters (`gfx reset`). Any context.
void TtfRasterStatsReset();

} // namespace duetos::drivers::video
