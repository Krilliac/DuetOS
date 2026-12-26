#pragma once

#include "drivers/video/ttf.h"
#include "subsystems/graphics/d2d_dwrite.h"
#include "util/types.h"

/*
 * DuetOS -- text of Direct2D targets: outlines of the system font.
 *
 * Measuring and drawing take their glyphs from the fonts the desktop uses
 * (`TtfChromeFontGet` and its fallbacks). A glyph is painted straight from its
 * outline with exact area coverage: at any size, at any fraction of a pixel,
 * through any brush. There is no glyph cache and nothing shared, so a program
 * that draws text waits for no other program and never takes the compositor
 * lock (the rasteriser in `ttf_raster.cpp` needs it).
 *
 * Characters are single bytes in the Windows-1252 code page.
 *
 * Ownership: the caller owns both structs below. They borrow the registered
 * fonts, which live as long as the kernel.
 * Thread affinity: none; two threads need two sets of structs.
 */

namespace duetos::subsystems::graphics::d2d
{

// GAP: text outside Windows-1252 (Greek, Cyrillic, Japanese) arrives as '?', and every family and weight is drawn with
// the regular chrome font -- revisit when SYS_D2D_CALL carries UTF-16 and a face.

/// Which outline draws each byte, and how far it moves the pen. Filled on
/// first use and again when fonts are registered.
struct D2dFontTable
{
    bool ready = false; // false: no font yet, or never looked
    u32 generation = 0; // TtfChromeFontGeneration() of the contents
    const drivers::video::TtfFont* face[256];
    u16 glyph[256];
    Fx16_16 per_em[256]; // pen advance at an em size of 1

    /// Bring the table up to date. False when no font is registered.
    bool Refresh() noexcept;
};

/// Work space for one glyph; too large for a kernel stack.
struct D2dGlyphScratch
{
    static constexpr u32 kMaxPoints = 256u; // the most TtfDecodeGlyph takes
    static constexpr u16 kMaxContours = 64u;
    static constexpr u32 kMaxEdges = 1024u;
    static constexpr i32 kTileColumns = 256;

    // One straight piece of the outline in 1/256 pixel, y0 < y1.
    struct Edge
    {
        i32 x0;
        i32 y0;
        i32 x1;
        i32 y1;
        i32 winding; // +1 or -1
    };

    drivers::video::TtfPoint points[kMaxPoints];
    u16 contour_ends[kMaxContours];
    Edge edges[kMaxEdges];
    u32 edge_count;
    i32 cover[kTileColumns + 2]; // change of coverage from one column to the next
};

/// Metrics for text of `em_size`: the font's own advances when there is one,
/// else the built-in tables. Measuring and drawing both start here, so they agree.
void D2dInitTextMetrics(DWriteFontMetrics& out, D2dFontTable& font, Fx16_16 em_size, bool monospace) noexcept;

/// Paint the glyph of `ch` with its pen position at `pen_x` and its baseline on
/// the pixel boundary `baseline`. `cell` > 0 centres it in a cell of that
/// width, narrowed if it is wider (monospace text). Returns false, having
/// painted nothing, when the font has no usable outline for it.
bool D2dFillGlyph(D2dRenderTarget& rt, const D2dBrush& brush, const D2dFontTable& font, D2dGlyphScratch& scratch, u8 ch,
                  Fx16_16 pen_x, i32 baseline, Fx16_16 em_size, Fx16_16 cell) noexcept;

} // namespace duetos::subsystems::graphics::d2d
