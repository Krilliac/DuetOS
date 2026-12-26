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
 * Algorithm: fixed-point edge tracking. For each output row, project the
 * design-unit outline into supersample space, intersect every contour edge
 * with each of 8 sub-scanlines, sort the X intersections, and fill spans
 * pairwise (even-odd winding rule) with exact 1/64-pixel horizontal
 * coverage. A pixel's alpha is its accumulated coverage out of 8 * 64.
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
 *   - Every sub-scanline tests every edge (no active-edge table). The
 *     glyph cache below makes that a one-time cost per glyph and size.
 *   - No TrueType bytecode hinting (`fpgm` / `prep` / `glyf`
 *     instructions). The rasterizer does apply a minimal baseline
 *     grid-fit for sub-half-pixel round-letter overshoot so small
 *     chrome labels do not acquire visibly staggered cap/baseline rows.
 *
 * Memory model: the rasterizer allocates nothing. Caller provides
 * `dst_rgba8` (pixel coverage bitmap, one u8 per pixel), and two
 * scratch arrays for the parser's contour decode. Cost per glyph
 * scales with `height * 8 * total_edge_count` plus the filled area.
 * The string and cell draws keep each finished bitmap in a fixed-size
 * glyph cache (`glyph_cache.h`, static storage) and blit it on later
 * draws; see `TtfDrawString`.
 *
 * Context: kernel. Chrome paint path, under `CompositorLock()`. Not
 * IRQ-safe: the edge list, the scratch bitmap and the glyph cache are
 * shared and unlocked, and a first-time glyph takes a measurable number
 * of microseconds; do not call from an interrupt handler.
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
/// ink colour. The pen advances by the per-glyph advance width plus the
/// font's kerning for the pair (see `TtfMeasureString`).
///
/// Returns false (without painting) if no chrome font is registered
/// or `pixel_height` is 0; falls back to bitmap font in the chrome
/// paint path is the caller's responsibility.
///
/// Glyph cache: the coverage bitmap of each (face, pixel height, glyph) is
/// kept after its first rasterisation (`glyph_cache.h`: fixed memory, oldest
/// entries dropped first), so drawing a string again costs a lookup and a
/// blit per glyph. The first draw of a glyph costs
/// O(pixel_height² × supersample × edges) as before. The cache is dropped
/// whenever fonts are registered (`TtfChromeFontGeneration`), so a font
/// loaded again never draws from old entries. Output is the same bytes with
/// and without the cache.
///
/// Thread affinity: the paint path, under `CompositorLock()`, like every
/// TTF draw (one shared raster scratch). The cache adds no lock and no
/// wait: a draw claims it with one atomic exchange. A draw that cannot,
/// because it interrupted another one, rasterises into the scratch as if
/// there were no cache and leaves the cache alone; that is safe only when
/// it never returns to the draw it interrupted (a panic). The claim does
/// not protect the scratch. Two contexts drawing text at the same moment
/// without the lock corrupt each other's glyphs and can read past the
/// point buffer, and a glyph damaged that way stays in the cache until
/// fonts are registered again. The BSOD and the TTY console use the 8x8
/// ROM font and never get here at all.
bool TtfDrawString(u32 x, u32 y, const char* text, u32 fg, u32 pixel_height);

/// Like `TtfDrawString`, but routes through the caller-supplied
/// `font` instead of `TtfChromeFontGet()`. Lets the chrome text
/// dispatcher pick a weighted face (e.g. `TtfChromeBoldGet()` for
/// Bold) without hand-rolling the glyph loop. Returns false on
/// `text == nullptr` or `pixel_height == 0`. All other semantics
/// (per-glyph render-miss fallback, alpha composite, pen advance)
/// match `TtfDrawString` exactly.
bool TtfDrawStringFont(const TtfFont& font, u32 x, u32 y, const char* text, u32 fg, u32 pixel_height);

/// Half-open pixel rectangle [x0, x1) x [y0, y1) a clipped draw may touch.
struct TtfClipRect
{
    i32 x0;
    i32 y0;
    i32 x1;
    i32 y1;
};

/// `TtfDrawStringFont` that blends no pixel outside `clip`. Glyphs are
/// positioned exactly as the unclipped draw positions them; rows and
/// columns of coverage outside the rectangle are skipped. Same context and
/// cache behaviour as `TtfDrawStringFont`.
bool TtfDrawStringFontClipped(const TtfFont& font, u32 x, u32 y, const char* text, u32 fg, u32 pixel_height,
                              const TtfClipRect& clip);

/// Measure `text` at `pixel_height` tall: the pen position after the last
/// glyph, rounded to a whole pixel. The pen adds each glyph's `hmtx`
/// advance and the font's `kern` pair adjustment between neighbours in
/// 1/64 px and is rounded once at the end, so a long run does not lose a
/// fraction per glyph. `TtfDrawStringFont` walks the same pen and puts each
/// glyph's ink at the pen plus its left side bearing, to a quarter pixel:
/// a glyph drawn right after `text` sits within about half a pixel of
/// where it would if drawn alone at x + this width (kerning across the
/// join aside).
///
/// Used by chrome_text.cpp's `ChromeTextMeasure` for the TTF path, so
/// hit-rects and centring math line up with the rasterizer for any font
/// (including the bold companion via `font = TtfChromeBoldGet()`).
///
/// Returns 0 for nullptr / empty inputs or `pixel_height == 0`. A glyph
/// without an `hmtx` entry advances one em in both measure and draw.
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
    u64 cache_hits;        // glyphs blitted out of the glyph cache
    u64 cache_misses;      // cache lookups that had to rasterise
    u64 cache_evictions;   // cache entries dropped to make room
    u64 cache_clears;      // whole-cache invalidations (fonts re-registered)
    u64 cache_bypassed;    // glyphs rasterised and not cached: the draw did
                           // not own the cache, or the bitmap was too large
    u32 cache_entries;     // glyphs held now
    u32 cache_bytes;       // coverage bytes held now
};

/// Snapshot the counters. Any context.
TtfRasterStats TtfRasterStatsRead();

/// Zero the counters (`gfx reset`). Any context.
void TtfRasterStatsReset();

} // namespace duetos::drivers::video
