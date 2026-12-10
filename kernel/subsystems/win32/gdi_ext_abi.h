#pragma once

// DuetOS -- SYS_GDI_EXT wire format.
//
// One syscall carries the extended window-DC drawing operations:
//
//   rdi = operation (kGdiExtOp*)
//   rsi = HWND (the window DC's handle)
//   rdx = user pointer to the operation's argument block
//   r10 = size of that block in bytes (must match exactly)
//   rax = 1 on success, 0 on failure; kGdiExtOpGetPixel returns the
//         COLORREF, or 0xFFFFFFFF on failure
//
// Every block is fixed-width little-endian with user pointers carried
// as u64, so the PE32 (gdi32_32) and PE32+ (gdi32) libraries share one
// layout. userland/libs/gdi32/gdi_ext_abi.h is the C mirror;
// tests/host/test_gdi_ext_abi.cpp pins the two against each other.
//
// Coordinates are client-local device pixels. Solid colours are Win32
// COLORREFs (0x00BBGGRR). Pattern tiles and blit sources are
// 0x00RRGGBB u32 pixels, row-major; a pattern pixel with any of bits
// 24..31 set is transparent.
//
// Context: kernel and hosted tests (types only).

#include "util/types.h"

namespace duetos::subsystems::win32
{

inline constexpr u64 kGdiExtOpSetClip = 1;
inline constexpr u64 kGdiExtOpFillShape = 2;
inline constexpr u64 kGdiExtOpStroke = 3;
inline constexpr u64 kGdiExtOpBlitRop = 4;
inline constexpr u64 kGdiExtOpText = 5;
inline constexpr u64 kGdiExtOpGetPixel = 6;

/// Install (enabled != 0) or remove the window's clip region. `rects`
/// points at `count` {i32 left, top, right, bottom} half-open rects in
/// YX-banded order: sorted by top; rects of one band share top and
/// bottom and ascend in x without overlap; bands do not overlap.
/// enabled with count == 0 clips everything. The region persists
/// until replaced or removed and applies to every later primitive.
struct GdiExtSetClip
{
    u64 rects;
    u32 count;
    u32 enabled;
};

inline constexpr u32 kGdiExtShapeRect = 0;
inline constexpr u32 kGdiExtShapeEllipse = 1;
inline constexpr u32 kGdiExtShapePolygon = 2;
inline constexpr u32 kGdiExtFillAlternate = 1;
inline constexpr u32 kGdiExtFillWinding = 2;

/// Brush fill. Rect / ellipse use the bounding box (x, y, w, h).
/// Polygon uses `pts` ({i32 x, y}[npts], contours back to back) and
/// `counts` (u32[ncontours], vertices per contour). `pattern` == 0 is
/// a solid `colorref` brush; otherwise it points at pat_w * pat_h
/// pixels tiled from the brush origin (org_x, org_y).
struct GdiExtFillShape
{
    u64 pts;
    u64 counts;
    u64 pattern;
    u32 shape;
    u32 rop2; // R2_* 1..16
    u32 fill_mode;
    i32 x;
    i32 y;
    i32 w;
    i32 h;
    u32 colorref;
    u32 pat_w;
    u32 pat_h;
    i32 org_x;
    i32 org_y;
    u32 ncontours;
    u32 npts;
};

inline constexpr u32 kGdiExtStrokePolyline = 0;
inline constexpr u32 kGdiExtStrokeClosed = 1;
inline constexpr u32 kGdiExtStrokeEllipse = 2;
inline constexpr u32 kGdiExtCapRound = 0;
inline constexpr u32 kGdiExtCapSquare = 1;
inline constexpr u32 kGdiExtCapFlat = 2;
inline constexpr u32 kGdiExtJoinRound = 0;
inline constexpr u32 kGdiExtJoinBevel = 1;
inline constexpr u32 kGdiExtJoinMiter = 2;
inline constexpr u32 kGdiExtMaxDashRuns = 8;

/// Pen stroke of a polyline (`pts`, {i32 x, y}[npts]), a closed
/// polygon, or the ellipse inscribed in (x, y, w, h). width <= 1 is a
/// cosmetic pen: solid, or styled by `dash` (dash_count run lengths in
/// pixels, on first, even count) starting `phase` pattern pixels in;
/// a styled segment does not draw its end point and consumes
/// max(|dx|, |dy|) pattern pixels. gap_opaque paints the gaps in
/// gap_colorref. width > 1 is a geometric pen with the given caps and
/// joins, always solid. `inside` keeps a wide ellipse outline within
/// its box.
struct GdiExtStroke
{
    u64 pts;
    u32 shape;
    u32 rop2;
    u32 inside;
    i32 x;
    i32 y;
    i32 w;
    i32 h;
    u32 colorref;
    u32 width;
    u32 cap;
    u32 join;
    u32 gap_colorref;
    u32 gap_opaque;
    u32 phase;
    u32 dash_count;
    u32 dash[kGdiExtMaxDashRuns];
    u32 npts;
};

/// BitBlt of w * h `pixels` to (x, y) through the ternary raster op
/// `rop3`, reading the composed destination where the op needs it.
/// `pixels` may be 0 when the op has no source term. The brush
/// (pattern / colorref, as in GdiExtFillShape) is the op's pattern.
struct GdiExtBlitRop
{
    u64 pixels;
    u64 pattern;
    i32 x;
    i32 y;
    u32 w;
    u32 h;
    u32 rop3;
    u32 colorref;
    u32 pat_w;
    u32 pat_h;
    i32 org_x;
    i32 org_y;
};

inline constexpr u32 kGdiExtTextOpaque = 1u;
inline constexpr u32 kGdiExtTextUnderline = 2u;
inline constexpr u32 kGdiExtTextStrikeout = 4u;
inline constexpr u32 kGdiExtTextMaxLen = 1024;

/// Text run in the font `hfont` (0 = the font selected into the
/// window DC). `text` is `len` bytes of ASCII. cell_w / cell_h scale
/// each glyph cell (0 = the font's own size); escapement rotates the
/// run counter-clockwise about (x, y), in tenths of a degree.
struct GdiExtText
{
    u64 text;
    u64 hfont;
    i32 x;
    i32 y;
    u32 len;
    u32 colorref;
    u32 bk_colorref;
    u32 flags;
    u32 cell_w;
    u32 cell_h;
    i32 escapement;
    u32 rop2;
};

/// Composed colour of client pixel (x, y).
struct GdiExtGetPixel
{
    i32 x;
    i32 y;
};

static_assert(sizeof(GdiExtSetClip) == 16);
static_assert(sizeof(GdiExtFillShape) == 80);
static_assert(sizeof(GdiExtStroke) == 104);
static_assert(sizeof(GdiExtBlitRop) == 56);
static_assert(sizeof(GdiExtText) == 56);
static_assert(sizeof(GdiExtGetPixel) == 8);

} // namespace duetos::subsystems::win32
