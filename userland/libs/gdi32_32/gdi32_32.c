/*
 * userland/libs/gdi32_32/gdi32_32.c
 *
 * Freestanding DuetOS gdi32.dll (i386 / PE32 variant) — the drawing
 * surface, bridged to the compositor's per-window display list and
 * kernel off-screen GDI surfaces over SYS_GDI_* the same way the
 * 64-bit userland/libs/gdi32/gdi32.c is.
 *
 * Pens and brushes stay self-describing (duet32_gdi_abi.h) so both
 * user32.dll (FillRect/FrameRect/GetSysColorBrush) and gdi32.dll
 * speak one handle encoding without leaking. Off-screen DCs, bitmaps,
 * DIB sections, BitBlt/StretchBlt, and fonts route directly to the
 * kernel object tables via SYS_GDI_*.
 *
 * The typedefs, syscall numbers, handle encodings and draw cores are
 * in gdi32_32_internal.h and gdi32_32_dib.h.
 */

#include "../common/duet_gdi32_32_helpers.h"
#include "../gdi32/gdi_ext_abi.h"
#ifndef DUETOS_WAVE25_HOST_TEST
#include "gdi32_32_internal.h"
#endif

#define SYS_GDI_BITBLT 102
#define SYS_GDI_CREATE_SOLID_BRUSH 108
#define SYS_GDI_CREATE_PEN 118
#define SYS_GDI_PAT_BLT 124
#define SYS_GDI_GET_TEXT_METRICS 226
#define SYS_GDI_SET_ROP2 229

#define DUET_GDI32_STOCK_DC_BRUSH 0x00010012u

#define GDI32_32_R2_BLACK 1
#define GDI32_32_R2_NOTMERGEPEN 2
#define GDI32_32_R2_MASKNOTPEN 3
#define GDI32_32_R2_NOTCOPYPEN 4
#define GDI32_32_R2_MASKPENNOT 5
#define GDI32_32_R2_NOT 6
#define GDI32_32_R2_XORPEN 7
#define GDI32_32_R2_NOTMASKPEN 8
#define GDI32_32_R2_MASKPEN 9
#define GDI32_32_R2_NOTXORPEN 10
#define GDI32_32_R2_NOP 11
#define GDI32_32_R2_MERGENOTPEN 12
#define GDI32_32_R2_COPYPEN 13
#define GDI32_32_R2_MERGEPENNOT 14
#define GDI32_32_R2_MERGEPEN 15
#define GDI32_32_R2_WHITE 16

/* Pure 32-bit ROP2 colour evaluator (all 16 Win32 ROP2 modes). */
static inline unsigned int gdi32_32_rop2_apply(int rop2, unsigned int pen, unsigned int dst)
{
    const unsigned int p = pen & 0x00FFFFFFu;
    const unsigned int d = dst & 0x00FFFFFFu;
    switch (rop2)
    {
    case GDI32_32_R2_BLACK:
        return 0x00000000u;
    case GDI32_32_R2_NOTMERGEPEN:
        return (~(d | p)) & 0x00FFFFFFu;
    case GDI32_32_R2_MASKNOTPEN:
        return (d & ~p) & 0x00FFFFFFu;
    case GDI32_32_R2_NOTCOPYPEN:
        return (~p) & 0x00FFFFFFu;
    case GDI32_32_R2_MASKPENNOT:
        return (p & ~d) & 0x00FFFFFFu;
    case GDI32_32_R2_NOT:
        return (~d) & 0x00FFFFFFu;
    case GDI32_32_R2_XORPEN:
        return (d ^ p) & 0x00FFFFFFu;
    case GDI32_32_R2_NOTMASKPEN:
        return (~(d & p)) & 0x00FFFFFFu;
    case GDI32_32_R2_MASKPEN:
        return (d & p) & 0x00FFFFFFu;
    case GDI32_32_R2_NOTXORPEN:
        return (~(d ^ p)) & 0x00FFFFFFu;
    case GDI32_32_R2_NOP:
        return d;
    case GDI32_32_R2_MERGENOTPEN:
        return (d | ~p) & 0x00FFFFFFu;
    case GDI32_32_R2_COPYPEN:
        return p;
    case GDI32_32_R2_MERGEPENNOT:
        return (p | ~d) & 0x00FFFFFFu;
    case GDI32_32_R2_MERGEPEN:
        return (d | p) & 0x00FFFFFFu;
    case GDI32_32_R2_WHITE:
        return 0x00FFFFFFu;
    default:
        return p;
    }
}

/* Pure 32-bit partial scanline-band validation & clamping (zero 64-bit div). */
static inline int gdi32_32_dib_band_clamp(int abs_h, unsigned int start_scan, unsigned int scan_lines,
                                          unsigned int* out_start, unsigned int* out_lines)
{
    if (abs_h <= 0 || scan_lines == 0u || start_scan >= (unsigned int)abs_h)
        return 0;
    const unsigned int avail = (unsigned int)abs_h - start_scan;
    const unsigned int clamped = (scan_lines > avail) ? avail : scan_lines;
    if (out_start)
        *out_start = start_scan;
    if (out_lines)
        *out_lines = clamped;
    return 1;
}

static inline int gdi32_32_dib_band_row_index(int top_down, int abs_h, int sy_rel, unsigned int band_start,
                                              unsigned int band_lines, unsigned int* out_band_row)
{
    if (abs_h <= 0 || sy_rel < 0 || sy_rel >= abs_h || band_lines == 0u)
        return 0;
    const unsigned int full_scan = top_down ? (unsigned int)sy_rel : (unsigned int)(abs_h - 1 - sy_rel);
    if (full_scan < band_start || full_scan - band_start >= band_lines)
        return 0;
    if (out_band_row)
        *out_band_row = full_scan - band_start;
    return 1;
}

/* Pure 32-bit 24bpp BGR row unpacker into 32bpp BGRA (`0xFFRRGGBB`). */
static inline int gdi32_32_unpack_24bpp_row_to_bgra(const unsigned char* src_row, unsigned int src_row_bytes,
                                                    unsigned int* dst_bgra, int width)
{
    if (!src_row || !dst_bgra || width <= 0 || width > 0x07FFFFF0)
        return 0;
    if (src_row_bytes < (unsigned int)width * 3u)
        return 0;
    for (int x = 0; x < width; ++x)
    {
        const unsigned int off = (unsigned int)x * 3u;
        dst_bgra[x] = ((unsigned int)src_row[off]) | ((unsigned int)src_row[off + 1u] << 8) |
                      ((unsigned int)src_row[off + 2u] << 16) | 0xFF000000u;
    }
    return 1;
}

/* Pure 32-bit WORD-aligned top-down 24bpp DDB unpacker into 32bpp BGRA. */
static inline int gdi32_32_unpack_24bpp_ddb_to_bgra(const unsigned char* src_bits, int width, int height,
                                                    unsigned int* dst_bgra)
{
    if (!src_bits || !dst_bgra || width <= 0 || height <= 0)
        return 0;
    const int stride = duet_gdi32_ddb_width_bytes(width, 24u);
    if (stride <= 0)
        return 0;
    const unsigned int ustride = (unsigned int)stride;
    const unsigned int uw = (unsigned int)width;
    for (int y = 0; y < height; ++y)
    {
        const unsigned char* srow = src_bits + (unsigned int)y * ustride;
        unsigned int* drow = dst_bgra + (unsigned int)y * uw;
        if (!gdi32_32_unpack_24bpp_row_to_bgra(srow, ustride, drow, width))
            return 0;
    }
    return height;
}

/* ------------------------------------------------------------------
 * Pure draw-geometry helpers: no syscalls, no globals, 32-bit integer
 * math only (the i386 DLL links no 64-bit division runtime). They back
 * ternary raster ops, styled pens, hatch brushes, polygon interiors,
 * clip rectangles, rectangular region algebra and mapping modes, and
 * are exercised on the host by tests/host/test_gdi32_32_gap_closures.cpp.
 * ------------------------------------------------------------------ */

/* Coordinate magnitude every helper below is overflow-safe for. The
 * widest intermediate is dx * (2 * dy + 1) with |dx|, |dy| <= 32766,
 * which stays under 2^31. Larger input is rejected, never wrapped. */
#define GDI32_32_COORD_LIMIT 16383

typedef struct
{
    int x0;
    int y0;
    int x1;
    int y1;
} Gdi32_32Seg;

static inline int gdi32_32_coord_ok(int v)
{
    return (v >= -GDI32_32_COORD_LIMIT && v <= GDI32_32_COORD_LIMIT) ? 1 : 0;
}

/* ---- Ternary raster operations (BitBlt / StretchBlt ROP3) ---------
 * Bits 23:16 of a Win32 ROP code are a truth table indexed by
 * (pattern << 2) | (source << 1) | destination, so one evaluator
 * covers all 256 codes. Operands and result are 24-bit colours. */
static inline unsigned int gdi32_32_rop3_apply(unsigned int rop, unsigned int pat, unsigned int src, unsigned int dst)
{
    const unsigned int code = (rop >> 16) & 0xFFu;
    unsigned int out = 0u;
    for (unsigned int i = 0u; i < 8u; ++i)
    {
        if (((code >> i) & 1u) == 0u)
            continue;
        const unsigned int p = ((i & 4u) != 0u) ? pat : ~pat;
        const unsigned int s = ((i & 2u) != 0u) ? src : ~src;
        const unsigned int d = ((i & 1u) != 0u) ? dst : ~dst;
        out |= p & s & d;
    }
    return out & 0x00FFFFFFu;
}

static inline int gdi32_32_rop3_uses_pat(unsigned int rop)
{
    const unsigned int code = (rop >> 16) & 0xFFu;
    return (((code >> 4) & 0x0Fu) != (code & 0x0Fu)) ? 1 : 0;
}

static inline int gdi32_32_rop3_uses_src(unsigned int rop)
{
    const unsigned int code = (rop >> 16) & 0xFFu;
    return (((code >> 2) & 0x33u) != (code & 0x33u)) ? 1 : 0;
}

static inline int gdi32_32_rop3_uses_dst(unsigned int rop)
{
    const unsigned int code = (rop >> 16) & 0xFFu;
    return (((code >> 1) & 0x55u) != (code & 0x55u)) ? 1 : 0;
}

/* ---- Styled (dash / dot) pens --------------------------------------
 * Run lengths in device pixels for the four Win32 cosmetic styles,
 * alternating on / off and starting "on". */
#define GDI32_32_PS_SOLID 0u
#define GDI32_32_PS_DASH 1u
#define GDI32_32_PS_DOT 2u
#define GDI32_32_PS_DASHDOT 3u
#define GDI32_32_PS_DASHDOTDOT 4u
#define GDI32_32_PS_NULL 5u
#define GDI32_32_PS_INSIDEFRAME 6u

typedef struct
{
    int idx;  /* index of the current run in the style's pattern */
    int left; /* pixels left in that run; 0 == start the run afresh */
} Gdi32_32DashState;

static inline int gdi32_32_dash_pattern(unsigned int style, const unsigned char** out_pat)
{
    static const unsigned char k_dash[2] = {18u, 6u};
    static const unsigned char k_dot[2] = {3u, 3u};
    static const unsigned char k_dashdot[4] = {9u, 6u, 3u, 6u};
    static const unsigned char k_dashdotdot[6] = {9u, 3u, 3u, 3u, 3u, 3u};
    if (!out_pat)
        return 0;
    switch (style)
    {
    case GDI32_32_PS_DASH:
        *out_pat = k_dash;
        return 2;
    case GDI32_32_PS_DOT:
        *out_pat = k_dot;
        return 2;
    case GDI32_32_PS_DASHDOT:
        *out_pat = k_dashdot;
        return 4;
    case GDI32_32_PS_DASHDOTDOT:
        *out_pat = k_dashdotdot;
        return 6;
    default:
        *out_pat = (const unsigned char*)0;
        return 0;
    }
}

/* Split the line (x0, y0) -> (x1, y1) into its "on" runs, walking the
 * same Bresenham path a solid line takes. The end point is excluded
 * (Win32 lines do not draw their last pixel), so consecutive polyline
 * segments carry the dash phase in `st` without double-counting the
 * shared vertex. Each run is written to `out` with inclusive end
 * points; `out` may be NULL to count runs only.
 *
 * Returns the run count, or -1 if the style has no pattern, a
 * coordinate is outside +/-GDI32_32_COORD_LIMIT, or more than `cap`
 * runs are needed. On -1 `st` is left partially advanced, so callers
 * that need to retry pass a copy. */
static inline int gdi32_32_dash_line(unsigned int style, int x0, int y0, int x1, int y1, Gdi32_32DashState* st,
                                     Gdi32_32Seg* out, int cap)
{
    const unsigned char* pat = (const unsigned char*)0;
    const int pat_n = gdi32_32_dash_pattern(style, &pat);
    if (pat_n == 0 || !st || cap < 0)
        return -1;
    if (!gdi32_32_coord_ok(x0) || !gdi32_32_coord_ok(y0) || !gdi32_32_coord_ok(x1) || !gdi32_32_coord_ok(y1))
        return -1;
    const int dx = x1 - x0;
    const int dy = y1 - y0;
    const int adx = (dx < 0) ? -dx : dx;
    const int ady = (dy < 0) ? -dy : dy;
    const int sx = (dx < 0) ? -1 : 1;
    const int sy = (dy < 0) ? -1 : 1;
    const int steps = (adx > ady) ? adx : ady;
    int x = x0;
    int y = y0;
    int err = steps / 2;
    int count = 0;
    int open = 0;
    Gdi32_32Seg cur;
    cur.x0 = 0;
    cur.y0 = 0;
    cur.x1 = 0;
    cur.y1 = 0;
    if (st->idx < 0 || st->idx >= pat_n)
    {
        st->idx = 0;
        st->left = 0;
    }
    for (int i = 0; i < steps; ++i)
    {
        if (st->left <= 0)
            st->left = (int)pat[st->idx];
        if ((st->idx & 1) == 0)
        {
            if (!open)
            {
                cur.x0 = x;
                cur.y0 = y;
                open = 1;
            }
            cur.x1 = x;
            cur.y1 = y;
        }
        else if (open)
        {
            if (count >= cap)
                return -1;
            if (out)
                out[count] = cur;
            ++count;
            open = 0;
        }
        --st->left;
        if (st->left == 0)
            st->idx = (st->idx + 1) % pat_n;
        if (adx >= ady)
        {
            x += sx;
            err -= ady;
            if (err < 0)
            {
                y += sy;
                err += adx;
            }
        }
        else
        {
            y += sy;
            err -= adx;
            if (err < 0)
            {
                x += sx;
                err += ady;
            }
        }
    }
    if (open)
    {
        if (count >= cap)
            return -1;
        if (out)
            out[count] = cur;
        ++count;
    }
    return count;
}

/* ---- Hatch brushes -------------------------------------------------
 * Win32 hatch styles repeat every 8 device pixels and are anchored to
 * the device origin, so adjacent fills line up. */
#define GDI32_32_HS_HORIZONTAL 0u
#define GDI32_32_HS_VERTICAL 1u
#define GDI32_32_HS_FDIAGONAL 2u /* 45 degrees downward, left to right */
#define GDI32_32_HS_BDIAGONAL 3u /* 45 degrees upward, left to right */
#define GDI32_32_HS_CROSS 4u
#define GDI32_32_HS_DIAGCROSS 5u

/* Smallest multiple of 8 that is >= v. */
static inline int gdi32_32_ceil8(int v)
{
    return v + (int)((8u - ((unsigned int)v & 7u)) & 7u);
}

/* Append one family of hatch lines covering the half-open rect
 * [l, r) x [t, b). Returns the new count, or -1 past `cap`. */
static inline int gdi32_32_hatch_family(unsigned int family, int l, int t, int r, int b, Gdi32_32Seg* out, int cap,
                                        int count)
{
    if (family == GDI32_32_HS_HORIZONTAL)
    {
        for (int y = gdi32_32_ceil8(t); y < b; y += 8)
        {
            if (count >= cap)
                return -1;
            out[count].x0 = l;
            out[count].y0 = y;
            out[count].x1 = r - 1;
            out[count].y1 = y;
            ++count;
        }
        return count;
    }
    if (family == GDI32_32_HS_VERTICAL)
    {
        for (int x = gdi32_32_ceil8(l); x < r; x += 8)
        {
            if (count >= cap)
                return -1;
            out[count].x0 = x;
            out[count].y0 = t;
            out[count].x1 = x;
            out[count].y1 = b - 1;
            ++count;
        }
        return count;
    }
    if (family == GDI32_32_HS_FDIAGONAL)
    {
        /* Pixels with x - y == c, c a multiple of 8. */
        const int c_max = (r - 1) - t;
        for (int c = gdi32_32_ceil8(l - (b - 1)); c <= c_max; c += 8)
        {
            const int xa = (l > t + c) ? l : (t + c);
            const int xb = ((r - 1) < (b - 1 + c)) ? (r - 1) : (b - 1 + c);
            if (xa > xb)
                continue;
            if (count >= cap)
                return -1;
            out[count].x0 = xa;
            out[count].y0 = xa - c;
            out[count].x1 = xb;
            out[count].y1 = xb - c;
            ++count;
        }
        return count;
    }
    /* GDI32_32_HS_BDIAGONAL: pixels with x + y == c, c a multiple of 8. */
    {
        const int c_max = (r - 1) + (b - 1);
        for (int c = gdi32_32_ceil8(l + t); c <= c_max; c += 8)
        {
            const int xa = (l > c - (b - 1)) ? l : (c - (b - 1));
            const int xb = ((r - 1) < (c - t)) ? (r - 1) : (c - t);
            if (xa > xb)
                continue;
            if (count >= cap)
                return -1;
            out[count].x0 = xa;
            out[count].y0 = c - xa;
            out[count].x1 = xb;
            out[count].y1 = c - xb;
            ++count;
        }
    }
    return count;
}

/* Hatch lines (inclusive end points) for `hatch` over the half-open
 * rect [l, r) x [t, b). Returns the line count (0 for an empty rect),
 * or -1 for an unknown style, an out-of-range coordinate, or more than
 * `cap` lines. */
static inline int gdi32_32_hatch_lines(unsigned int hatch, int l, int t, int r, int b, Gdi32_32Seg* out, int cap)
{
    if (!out || cap < 0 || hatch > GDI32_32_HS_DIAGCROSS)
        return -1;
    if (!gdi32_32_coord_ok(l) || !gdi32_32_coord_ok(t) || !gdi32_32_coord_ok(r) || !gdi32_32_coord_ok(b))
        return -1;
    if (l >= r || t >= b)
        return 0;
    int n = 0;
    if (hatch == GDI32_32_HS_CROSS)
    {
        n = gdi32_32_hatch_family(GDI32_32_HS_HORIZONTAL, l, t, r, b, out, cap, n);
        if (n >= 0)
            n = gdi32_32_hatch_family(GDI32_32_HS_VERTICAL, l, t, r, b, out, cap, n);
        return n;
    }
    if (hatch == GDI32_32_HS_DIAGCROSS)
    {
        n = gdi32_32_hatch_family(GDI32_32_HS_FDIAGONAL, l, t, r, b, out, cap, n);
        if (n >= 0)
            n = gdi32_32_hatch_family(GDI32_32_HS_BDIAGONAL, l, t, r, b, out, cap, n);
        return n;
    }
    return gdi32_32_hatch_family(hatch, l, t, r, b, out, cap, n);
}

/* ---- Rectangles and line clipping ---------------------------------- */

/* Intersect `io` with `clip`; returns 1 if the result is non-empty. */
static inline int gdi32_32_rect_intersect(Duet32Rect* io, const Duet32Rect* clip)
{
    if (!io || !clip)
        return 0;
    if (io->left < clip->left)
        io->left = clip->left;
    if (io->top < clip->top)
        io->top = clip->top;
    if (io->right > clip->right)
        io->right = clip->right;
    if (io->bottom > clip->bottom)
        io->bottom = clip->bottom;
    return (io->left < io->right && io->top < io->bottom) ? 1 : 0;
}

static inline int gdi32_32_div_round(int a, int b)
{
    /* b != 0. Round half away from zero. */
    const int neg = ((a < 0) != (b < 0)) ? 1 : 0;
    const int ua = (a < 0) ? -a : a;
    const int ub = (b < 0) ? -b : b;
    const int q = (ua + ub / 2) / ub;
    return neg ? -q : q;
}

static inline int gdi32_32_outcode(int x, int y, int l, int t, int xmax, int ymax)
{
    int code = 0;
    if (x < l)
        code |= 1;
    else if (x > xmax)
        code |= 2;
    if (y < t)
        code |= 4;
    else if (y > ymax)
        code |= 8;
    return code;
}

/* Cohen-Sutherland clip of a segment with inclusive end points against
 * the half-open rect [l, r) x [t, b). Returns 1 with the end points
 * moved inside when some of the segment is visible, 0 when none is.
 * A segment with a coordinate outside +/-GDI32_32_COORD_LIMIT is not
 * moved: it is rejected only when its bounding box misses the rect. */
static inline int gdi32_32_clip_line(int* x0, int* y0, int* x1, int* y1, int l, int t, int r, int b)
{
    if (!x0 || !y0 || !x1 || !y1 || l >= r || t >= b)
        return 0;
    if (l < -GDI32_32_COORD_LIMIT)
        l = -GDI32_32_COORD_LIMIT;
    if (t < -GDI32_32_COORD_LIMIT)
        t = -GDI32_32_COORD_LIMIT;
    if (r > GDI32_32_COORD_LIMIT + 1)
        r = GDI32_32_COORD_LIMIT + 1;
    if (b > GDI32_32_COORD_LIMIT + 1)
        b = GDI32_32_COORD_LIMIT + 1;
    if (l >= r || t >= b)
        return 0;
    const int xmax = r - 1;
    const int ymax = b - 1;
    if (!gdi32_32_coord_ok(*x0) || !gdi32_32_coord_ok(*y0) || !gdi32_32_coord_ok(*x1) || !gdi32_32_coord_ok(*y1))
    {
        const int bl = (*x0 < *x1) ? *x0 : *x1;
        const int br = (*x0 > *x1) ? *x0 : *x1;
        const int bt = (*y0 < *y1) ? *y0 : *y1;
        const int bb = (*y0 > *y1) ? *y0 : *y1;
        return (br < l || bl > xmax || bb < t || bt > ymax) ? 0 : 1;
    }
    int ax = *x0;
    int ay = *y0;
    int bx = *x1;
    int by = *y1;
    for (int iter = 0; iter < 16; ++iter)
    {
        const int ca = gdi32_32_outcode(ax, ay, l, t, xmax, ymax);
        const int cb = gdi32_32_outcode(bx, by, l, t, xmax, ymax);
        if ((ca | cb) == 0)
        {
            *x0 = ax;
            *y0 = ay;
            *x1 = bx;
            *y1 = by;
            return 1;
        }
        if ((ca & cb) != 0)
            return 0;
        const int oc = (ca != 0) ? ca : cb;
        int nx = 0;
        int ny = 0;
        if ((oc & 4) != 0)
        {
            nx = ax + gdi32_32_div_round((bx - ax) * (t - ay), by - ay);
            ny = t;
        }
        else if ((oc & 8) != 0)
        {
            nx = ax + gdi32_32_div_round((bx - ax) * (ymax - ay), by - ay);
            ny = ymax;
        }
        else if ((oc & 1) != 0)
        {
            ny = ay + gdi32_32_div_round((by - ay) * (l - ax), bx - ax);
            nx = l;
        }
        else
        {
            ny = ay + gdi32_32_div_round((by - ay) * (xmax - ax), bx - ax);
            nx = xmax;
        }
        if (oc == ca)
        {
            ax = nx;
            ay = ny;
        }
        else
        {
            bx = nx;
            by = ny;
        }
    }
    return 0;
}

/* ---- Rectangular region algebra (CombineRgn) ------------------------
 * Regions in this DLL are single rectangles. Combines whose true
 * result is a rectangle are exact; any other result is reported as
 * COMPLEXREGION and stored as its bounding box. */
#define GDI32_32_RGN_AND 1
#define GDI32_32_RGN_OR 2
#define GDI32_32_RGN_XOR 3
#define GDI32_32_RGN_DIFF 4
#define GDI32_32_RGN_COPY 5

static inline int gdi32_32_rect_contains(const Duet32Rect* outer, const Duet32Rect* inner)
{
    return (inner->left >= outer->left && inner->top >= outer->top && inner->right <= outer->right &&
            inner->bottom <= outer->bottom)
               ? 1
               : 0;
}

/* a minus b, both non-empty. Returns a DUET_GDI32_RGN_* complexity. */
static inline int gdi32_32_rect_diff(const Duet32Rect* a, const Duet32Rect* b, Duet32Rect* out)
{
    Duet32Rect i = *a;
    *out = *a;
    if (!gdi32_32_rect_intersect(&i, b))
        return DUET_GDI32_RGN_SIMPLEREGION;
    if (gdi32_32_rect_contains(b, a))
        return DUET_GDI32_RGN_NULLREGION;
    if (i.left <= a->left && i.right >= a->right)
    {
        if (i.top <= a->top)
        {
            out->top = i.bottom;
            return DUET_GDI32_RGN_SIMPLEREGION;
        }
        if (i.bottom >= a->bottom)
        {
            out->bottom = i.top;
            return DUET_GDI32_RGN_SIMPLEREGION;
        }
        return DUET_GDI32_RGN_COMPLEXREGION;
    }
    if (i.top <= a->top && i.bottom >= a->bottom)
    {
        if (i.left <= a->left)
        {
            out->left = i.right;
            return DUET_GDI32_RGN_SIMPLEREGION;
        }
        if (i.right >= a->right)
        {
            out->right = i.left;
            return DUET_GDI32_RGN_SIMPLEREGION;
        }
    }
    return DUET_GDI32_RGN_COMPLEXREGION;
}

/* a union b, both non-empty. Returns a DUET_GDI32_RGN_* complexity. */
static inline int gdi32_32_rect_union(const Duet32Rect* a, const Duet32Rect* b, Duet32Rect* out)
{
    out->left = (a->left < b->left) ? a->left : b->left;
    out->top = (a->top < b->top) ? a->top : b->top;
    out->right = (a->right > b->right) ? a->right : b->right;
    out->bottom = (a->bottom > b->bottom) ? a->bottom : b->bottom;
    if (gdi32_32_rect_contains(a, b) || gdi32_32_rect_contains(b, a))
        return DUET_GDI32_RGN_SIMPLEREGION;
    if (a->top == b->top && a->bottom == b->bottom && a->left <= b->right && b->left <= a->right)
        return DUET_GDI32_RGN_SIMPLEREGION;
    if (a->left == b->left && a->right == b->right && a->top <= b->bottom && b->top <= a->bottom)
        return DUET_GDI32_RGN_SIMPLEREGION;
    return DUET_GDI32_RGN_COMPLEXREGION;
}

/* Combine two rectangular regions. `a_empty` / `b_empty` mark null
 * regions. Writes the result rect (all zero when empty) and returns
 * its DUET_GDI32_RGN_* complexity, or DUET_GDI32_RGN_ERROR for a bad
 * mode or pointer. */
static inline int gdi32_32_rgn_combine(int mode, const Duet32Rect* a, int a_empty, const Duet32Rect* b, int b_empty,
                                       Duet32Rect* out)
{
    if (!a || !out || (mode != GDI32_32_RGN_COPY && !b))
        return DUET_GDI32_RGN_ERROR;
    int kind = DUET_GDI32_RGN_NULLREGION;
    Duet32Rect res;
    res.left = 0;
    res.top = 0;
    res.right = 0;
    res.bottom = 0;
    switch (mode)
    {
    case GDI32_32_RGN_COPY:
        if (!a_empty)
        {
            res = *a;
            kind = DUET_GDI32_RGN_SIMPLEREGION;
        }
        break;
    case GDI32_32_RGN_AND:
        if (!a_empty && !b_empty)
        {
            res = *a;
            kind = gdi32_32_rect_intersect(&res, b) ? DUET_GDI32_RGN_SIMPLEREGION : DUET_GDI32_RGN_NULLREGION;
        }
        break;
    case GDI32_32_RGN_OR:
    case GDI32_32_RGN_XOR:
        if (a_empty && b_empty)
            break;
        if (a_empty || b_empty)
        {
            res = a_empty ? *b : *a;
            kind = DUET_GDI32_RGN_SIMPLEREGION;
            break;
        }
        if (mode == GDI32_32_RGN_XOR)
        {
            Duet32Rect overlap = *a;
            if (gdi32_32_rect_intersect(&overlap, b))
            {
                if (gdi32_32_rect_contains(a, b))
                    kind = gdi32_32_rect_diff(a, b, &res);
                else if (gdi32_32_rect_contains(b, a))
                    kind = gdi32_32_rect_diff(b, a, &res);
                else
                {
                    (void)gdi32_32_rect_union(a, b, &res);
                    kind = DUET_GDI32_RGN_COMPLEXREGION;
                }
                break;
            }
        }
        kind = gdi32_32_rect_union(a, b, &res);
        break;
    case GDI32_32_RGN_DIFF:
        if (a_empty)
            break;
        if (b_empty)
        {
            res = *a;
            kind = DUET_GDI32_RGN_SIMPLEREGION;
            break;
        }
        kind = gdi32_32_rect_diff(a, b, &res);
        break;
    default:
        return DUET_GDI32_RGN_ERROR;
    }
    if (kind == DUET_GDI32_RGN_NULLREGION)
    {
        res.left = 0;
        res.top = 0;
        res.right = 0;
        res.bottom = 0;
    }
    *out = res;
    return kind;
}

/* ---- Polygon interiors (ALTERNATE fill rule) ------------------------
 * Scanline y samples pixel centres at y + 0.5; an edge covers scanline
 * y when ytop <= y < ybot, so a shared vertex counts once and the
 * bottom / right edges are excluded as Win32 specifies. */
#define GDI32_32_FILL_MAX_SPANS 8

typedef struct
{
    int n;
    int x0[GDI32_32_FILL_MAX_SPANS]; /* inclusive */
    int x1[GDI32_32_FILL_MAX_SPANS]; /* exclusive */
} Gdi32_32SpanSet;

/* Interior spans of the closed polygon on scanline `y`. Every point
 * must already be inside +/-GDI32_32_COORD_LIMIT. Returns 0, or -1 if
 * the scanline crosses more than 2 * GDI32_32_FILL_MAX_SPANS edges. */
static inline int gdi32_32_poly_scanline(const Duet32Point* pts, int n, int y, Gdi32_32SpanSet* out)
{
    int xs[2 * GDI32_32_FILL_MAX_SPANS];
    int nx = 0;
    out->n = 0;
    for (int i = 0; i < n; ++i)
    {
        const int j = (i + 1 < n) ? (i + 1) : 0;
        int xtop = pts[i].x;
        int ytop = pts[i].y;
        int xbot = pts[j].x;
        int ybot = pts[j].y;
        if (ytop == ybot)
            continue;
        if (ytop > ybot)
        {
            const int tx = xtop;
            const int ty = ytop;
            xtop = xbot;
            ytop = ybot;
            xbot = tx;
            ybot = ty;
        }
        if (y < ytop || y >= ybot)
            continue;
        /* First pixel whose centre is at or right of the crossing:
         * xtop + ceil((dx * (2k + 1) - dy) / (2 * dy)). */
        const int ddy = ybot - ytop;
        const int num = (xbot - xtop) * (2 * (y - ytop) + 1) - ddy;
        const int den = 2 * ddy;
        int q = num / den;
        if (num - q * den > 0)
            ++q;
        const int xc = xtop + q;
        if (nx >= 2 * GDI32_32_FILL_MAX_SPANS)
            return -1;
        int k = nx;
        while (k > 0 && xs[k - 1] > xc)
        {
            xs[k] = xs[k - 1];
            --k;
        }
        xs[k] = xc;
        ++nx;
    }
    for (int k = 0; k + 1 < nx; k += 2)
    {
        if (xs[k] >= xs[k + 1])
            continue;
        if (out->n > 0 && out->x1[out->n - 1] >= xs[k])
        {
            if (xs[k + 1] > out->x1[out->n - 1])
                out->x1[out->n - 1] = xs[k + 1];
            continue;
        }
        out->x0[out->n] = xs[k];
        out->x1[out->n] = xs[k + 1];
        ++out->n;
    }
    return 0;
}

/* io = io intersect other (both sorted and disjoint). */
static inline void gdi32_32_spans_intersect(Gdi32_32SpanSet* io, const Gdi32_32SpanSet* other)
{
    Gdi32_32SpanSet res;
    int ia = 0;
    int ib = 0;
    res.n = 0;
    while (ia < io->n && ib < other->n && res.n < GDI32_32_FILL_MAX_SPANS)
    {
        const int lo = (io->x0[ia] > other->x0[ib]) ? io->x0[ia] : other->x0[ib];
        const int hi = (io->x1[ia] < other->x1[ib]) ? io->x1[ia] : other->x1[ib];
        if (lo < hi)
        {
            res.x0[res.n] = lo;
            res.x1[res.n] = hi;
            ++res.n;
        }
        if (io->x1[ia] < other->x1[ib])
            ++ia;
        else
            ++ib;
    }
    io->n = res.n;
    for (int k = 0; k < res.n; ++k)
    {
        io->x0[k] = res.x0[k];
        io->x1[k] = res.x1[k];
    }
}

static inline int gdi32_32_spans_equal(const Gdi32_32SpanSet* a, const Gdi32_32SpanSet* b)
{
    if (a->n != b->n)
        return 0;
    for (int k = 0; k < a->n; ++k)
    {
        if (a->x0[k] != b->x0[k] || a->x1[k] != b->x1[k])
            return 0;
    }
    return 1;
}

static inline int gdi32_32_poly_flush(const Gdi32_32SpanSet* open, int y0, int y1, Duet32Rect* out, int cap, int count)
{
    for (int k = 0; k < open->n; ++k)
    {
        if (count >= cap)
            return -1;
        out[count].left = open->x0[k];
        out[count].top = y0;
        out[count].right = open->x1[k];
        out[count].bottom = y1;
        ++count;
    }
    return count;
}

/* Decompose the interior of the closed polygon `pts[0..n-1]` into
 * rectangles. Scanlines are grouped into bands of `band` rows; a band
 * keeps only the pixels inside the polygon on every one of its rows,
 * so band == 1 is exact and a larger band never paints outside the
 * polygon (it leaves slivers along slanted edges unpainted instead).
 * Vertically adjacent bands with identical spans merge into one rect.
 *
 * Returns the rect count, -1 if more than `cap` rects are needed, or
 * -2 if the geometry cannot be scanned (bad argument, a coordinate
 * outside +/-GDI32_32_COORD_LIMIT, or a scanline crossing more than
 * 2 * GDI32_32_FILL_MAX_SPANS edges). */
static inline int gdi32_32_poly_fill_rects(const Duet32Point* pts, int n, int band, Duet32Rect* out, int cap)
{
    if (!pts || !out || cap < 0 || band < 1)
        return -2;
    if (n < 3)
        return 0;
    int ymin = pts[0].y;
    int ymax = pts[0].y;
    for (int i = 0; i < n; ++i)
    {
        if (!gdi32_32_coord_ok(pts[i].x) || !gdi32_32_coord_ok(pts[i].y))
            return -2;
        if (pts[i].y < ymin)
            ymin = pts[i].y;
        if (pts[i].y > ymax)
            ymax = pts[i].y;
    }
    Gdi32_32SpanSet open;
    int open_y0 = ymin;
    int count = 0;
    open.n = 0;
    for (int yb = ymin; yb < ymax; yb += band)
    {
        const int yend = (ymax - yb < band) ? ymax : (yb + band);
        Gdi32_32SpanSet cur;
        if (gdi32_32_poly_scanline(pts, n, yb, &cur) < 0)
            return -2;
        for (int y = yb + 1; y < yend && cur.n > 0; ++y)
        {
            Gdi32_32SpanSet row;
            if (gdi32_32_poly_scanline(pts, n, y, &row) < 0)
                return -2;
            gdi32_32_spans_intersect(&cur, &row);
        }
        if (gdi32_32_spans_equal(&open, &cur))
            continue;
        count = gdi32_32_poly_flush(&open, open_y0, yb, out, cap, count);
        if (count < 0)
            return -1;
        open = cur;
        open_y0 = yb;
    }
    count = gdi32_32_poly_flush(&open, open_y0, ymax, out, cap, count);
    return (count < 0) ? -1 : count;
}

/* ---- Mapping modes ---------------------------------------------------
 * Device pixels per logical unit for the fixed-scale Win32 mapping
 * modes at the 96 DPI this display reports, as a reduced fraction.
 * Returns 1 when the mode's y axis points up. MM_TEXT, and the
 * MM_ISOTROPIC / MM_ANISOTROPIC modes before their extents are set,
 * are 1:1 with y down. */
static inline int gdi32_32_map_scale(int mode, int* num, int* den)
{
    int n = 1;
    int d = 1;
    int flip = 1;
    switch (mode)
    {
    case DUET_GDI32_MM_LOMETRIC: /* 0.1 mm: 96 / 254 */
        n = 48;
        d = 127;
        break;
    case DUET_GDI32_MM_HIMETRIC: /* 0.01 mm: 96 / 2540 */
        n = 24;
        d = 635;
        break;
    case DUET_GDI32_MM_LOENGLISH: /* 0.01 inch: 96 / 100 */
        n = 24;
        d = 25;
        break;
    case DUET_GDI32_MM_HIENGLISH: /* 0.001 inch: 96 / 1000 */
        n = 12;
        d = 125;
        break;
    case DUET_GDI32_MM_TWIPS: /* 1/1440 inch: 96 / 1440 */
        n = 1;
        d = 15;
        break;
    default:
        flip = 0;
        break;
    }
    if (num)
        *num = n;
    if (den)
        *den = d;
    return flip;
}

/* v * mul / div rounded to nearest, saturating instead of wrapping.
 * mul and div are in 1..635. */
static inline int gdi32_32_muldiv(int v, int mul, int div)
{
    const int lim = (2147483647 - div) / mul;
    const int neg = (v < 0) ? 1 : 0;
    int mag = neg ? ((v == (-2147483647 - 1)) ? 2147483647 : -v) : v;
    if (mag > lim)
        mag = lim;
    const int q = (mag * mul + div / 2) / div;
    return neg ? -q : q;
}

static inline int gdi32_32_add_sat(int a, int b)
{
    if (b > 0 && a > 2147483647 - b)
        return 2147483647;
    if (b < 0 && a < (-2147483647 - 1) - b)
        return (-2147483647 - 1);
    return a + b;
}

/* Logical -> device for one coordinate. `org` is the viewport origin
 * in device units; `is_y` selects the axis the mode may flip. This
 * and gdi32_32_dp_to_lp are the fixed-scale reference forms the host
 * tests pin gdi32_32_axis_lp_to_dp against; the DLL maps through
 * Gdi32_32Axis. */
__attribute__((unused)) static inline int gdi32_32_lp_to_dp(int mode, int v, int org, int is_y)
{
    int num = 1;
    int den = 1;
    const int flip = gdi32_32_map_scale(mode, &num, &den);
    int scaled = (num == den) ? v : gdi32_32_muldiv(v, num, den);
    if (is_y && flip)
        scaled = (scaled == (-2147483647 - 1)) ? 2147483647 : -scaled;
    return gdi32_32_add_sat(scaled, org);
}

/* Device -> logical, the inverse of gdi32_32_lp_to_dp. */
__attribute__((unused)) static inline int gdi32_32_dp_to_lp(int mode, int v, int org, int is_y)
{
    int num = 1;
    int den = 1;
    const int flip = gdi32_32_map_scale(mode, &num, &den);
    int rel = gdi32_32_add_sat(v, (org == (-2147483647 - 1)) ? 2147483647 : -org);
    if (is_y && flip)
        rel = (rel == (-2147483647 - 1)) ? 2147483647 : -rel;
    return (num == den) ? rel : gdi32_32_muldiv(rel, den, num);
}

/* ---- Window / viewport extents (MM_ISOTROPIC, MM_ANISOTROPIC) --------
 * device = (logical - window_org) * viewport_ext / window_ext +
 * viewport_org. The i386 DLL links no 64-bit divide helper, so the
 * product is formed and divided as a pair of 32-bit words. */

/* (hi:lo) = a * b for unsigned 32-bit operands. */
static inline void gdi32_32_umul64(unsigned int a, unsigned int b, unsigned int* hi, unsigned int* lo)
{
    const unsigned int al = a & 0xFFFFu;
    const unsigned int ah = a >> 16;
    const unsigned int bl = b & 0xFFFFu;
    const unsigned int bh = b >> 16;
    const unsigned int ll = al * bl;
    const unsigned int lh = al * bh;
    const unsigned int hl = ah * bl;
    const unsigned int hh = ah * bh;
    const unsigned int mid = (ll >> 16) + (lh & 0xFFFFu) + (hl & 0xFFFFu);
    *lo = (ll & 0xFFFFu) | (mid << 16);
    *hi = hh + (lh >> 16) + (hl >> 16) + (mid >> 16);
}

/* round((hi:lo) / d) for 0 < d <= 0x7FFFFFFF, saturating at 0x7FFFFFFF. */
static inline unsigned int gdi32_32_udiv64_round(unsigned int hi, unsigned int lo, unsigned int d)
{
    unsigned int rem = 0u;
    unsigned int q = 0u;
    int overflow = 0;
    if (hi >= d)
        return 0x7FFFFFFFu;
    rem = hi;
    for (int i = 31; i >= 0; --i)
    {
        rem = (rem << 1) | ((lo >> i) & 1u);
        q <<= 1;
        if (rem >= d)
        {
            rem -= d;
            q |= 1u;
        }
    }
    if (rem >= d - rem)
    {
        if (q == 0xFFFFFFFFu)
            overflow = 1;
        else
            ++q;
    }
    return (overflow || q > 0x7FFFFFFFu) ? 0x7FFFFFFFu : q;
}

static inline unsigned int gdi32_32_uabs(int v)
{
    return (v < 0) ? (0u - (unsigned int)v) : (unsigned int)v;
}

/* v * mul / div rounded to nearest (halves away from zero),
 * saturating at +/-INT_MAX. div must be non-zero. */
static inline int gdi32_32_muldiv_wide(int v, int mul, int div)
{
    unsigned int hi = 0u;
    unsigned int lo = 0u;
    const int neg = ((v < 0) ? 1 : 0) ^ ((mul < 0) ? 1 : 0) ^ ((div < 0) ? 1 : 0);
    unsigned int d = gdi32_32_uabs(div);
    if (d == 0u)
        return 0;
    gdi32_32_umul64(gdi32_32_uabs(v), gdi32_32_uabs(mul), &hi, &lo);
    if (d > 0x7FFFFFFFu)
    {
        /* div == INT_MIN: halve both sides of the quotient. */
        lo = (lo >> 1) | (hi << 31);
        hi >>= 1;
        d = 0x40000000u;
    }
    const unsigned int q = gdi32_32_udiv64_round(hi, lo, d);
    return neg ? -(int)q : (int)q;
}

typedef struct
{
    int win_org;
    int win_ext; /* never 0 */
    int vp_org;
    int vp_ext; /* never 0 */
} Gdi32_32Axis;

static inline int gdi32_32_axis_lp_to_dp(const Gdi32_32Axis* ax, int v)
{
    const int rel = gdi32_32_add_sat(v, (ax->win_org == (-2147483647 - 1)) ? 2147483647 : -ax->win_org);
    const int scaled = (ax->win_ext == ax->vp_ext) ? rel : gdi32_32_muldiv_wide(rel, ax->vp_ext, ax->win_ext);
    return gdi32_32_add_sat(scaled, ax->vp_org);
}

static inline int gdi32_32_axis_dp_to_lp(const Gdi32_32Axis* ax, int v)
{
    const int rel = gdi32_32_add_sat(v, (ax->vp_org == (-2147483647 - 1)) ? 2147483647 : -ax->vp_org);
    const int scaled = (ax->win_ext == ax->vp_ext) ? rel : gdi32_32_muldiv_wide(rel, ax->win_ext, ax->vp_ext);
    return gdi32_32_add_sat(scaled, ax->win_org);
}

/* MM_ISOTROPIC keeps one logical unit the same size on both axes:
 * the viewport extent of the axis with the larger scale shrinks to
 * match the other (never to 0), as Win32 does whenever either extent
 * is set in that mode. Pixels are square here, so the scales are
 * |vp_ext / win_ext| directly. */
static inline void gdi32_32_isotropic_fix(int win_ext_x, int win_ext_y, int* vp_ext_x, int* vp_ext_y)
{
    unsigned int xh = 0u;
    unsigned int xl = 0u;
    unsigned int yh = 0u;
    unsigned int yl = 0u;
    if (win_ext_x == 0 || win_ext_y == 0 || !vp_ext_x || !vp_ext_y || *vp_ext_x == 0 || *vp_ext_y == 0)
        return;
    /* x scale > y scale  <=>  |vx| * |wy| > |vy| * |wx| */
    gdi32_32_umul64(gdi32_32_uabs(*vp_ext_x), gdi32_32_uabs(win_ext_y), &xh, &xl);
    gdi32_32_umul64(gdi32_32_uabs(*vp_ext_y), gdi32_32_uabs(win_ext_x), &yh, &yl);
    if (xh > yh || (xh == yh && xl > yl))
    {
        int m = gdi32_32_muldiv_wide((int)(gdi32_32_uabs(win_ext_x) & 0x7FFFFFFFu), *vp_ext_y, win_ext_y);
        if (m < 0)
            m = -m;
        if (m == 0)
            m = 1;
        *vp_ext_x = (*vp_ext_x < 0) ? -m : m;
    }
    else if (xh != yh || xl != yl)
    {
        int m = gdi32_32_muldiv_wide((int)(gdi32_32_uabs(win_ext_y) & 0x7FFFFFFFu), *vp_ext_x, win_ext_x);
        if (m < 0)
            m = -m;
        if (m == 0)
            m = 1;
        *vp_ext_y = (*vp_ext_y < 0) ? -m : m;
    }
}

/* ---- Per-DC transform state ----------------------------------------------
 * Window / viewport origin and extents (SetWindowOrgEx, SetViewportOrgEx,
 * SetWindowExtEx, SetViewportExtEx, ScaleViewportExtEx) and the polygon
 * fill rule (SetPolyFillMode) belong to one DC, as in Win32: two DCs, or
 * two threads each painting through their own DC, never see each other's
 * settings. The DLL keeps one of these per DC in its per-DC slot and
 * resets it when a window DC is handed back (ReleaseDC / EndPaint). */
#define GDI32_32_ALTERNATE 1
#define GDI32_32_WINDING 2

typedef struct
{
    int vp_org_x;
    int vp_org_y;
    int win_org_x;
    int win_org_y;
    int win_ext_x; /* never 0 */
    int win_ext_y;
    int vp_ext_x; /* never 0 */
    int vp_ext_y;
    int poly_fill_mode; /* GDI32_32_ALTERNATE or GDI32_32_WINDING */
} Gdi32_32DcXform;

/* Win32's state for a fresh or released DC: zero origins, 1:1 extents,
 * ALTERNATE fill. */
static inline void gdi32_32_dc_xform_reset(Gdi32_32DcXform* x)
{
    x->vp_org_x = 0;
    x->vp_org_y = 0;
    x->win_org_x = 0;
    x->win_org_y = 0;
    x->win_ext_x = 1;
    x->win_ext_y = 1;
    x->vp_ext_x = 1;
    x->vp_ext_y = 1;
    x->poly_fill_mode = GDI32_32_ALTERNATE;
}

/* One axis of a DC's logical -> device transform under mapping mode
 * `mode`. The fixed-scale modes are a window extent of `den` against a
 * viewport extent of `num` (negated on y, which points up in them);
 * MM_ISOTROPIC and MM_ANISOTROPIC use the extents in `xf`. */
static inline void gdi32_32_dc_xform_axis(const Gdi32_32DcXform* xf, int mode, int is_y, Gdi32_32Axis* ax)
{
    ax->win_org = is_y ? xf->win_org_y : xf->win_org_x;
    ax->vp_org = is_y ? xf->vp_org_y : xf->vp_org_x;
    if (mode == DUET_GDI32_MM_ISOTROPIC || mode == DUET_GDI32_MM_ANISOTROPIC)
    {
        ax->win_ext = is_y ? xf->win_ext_y : xf->win_ext_x;
        ax->vp_ext = is_y ? xf->vp_ext_y : xf->vp_ext_x;
    }
    else
    {
        int num = 1;
        int den = 1;
        const int flip = gdi32_32_map_scale(mode, &num, &den);
        ax->win_ext = den;
        ax->vp_ext = (is_y && flip) ? -num : num;
    }
    if (ax->win_ext == 0)
        ax->win_ext = 1;
    if (ax->vp_ext == 0)
        ax->vp_ext = 1;
}

/* Claim a free per-DC slot (owner word 0) for `key` atomically, so two
 * threads creating state for different DCs at once cannot both take
 * the same slot. 1 when this caller now owns it. Clang / GCC builtin
 * (lock cmpxchg on i386); this DLL is only built with clang. */
static inline int gdi32_32_slot_claim(volatile unsigned int* owner, unsigned int key)
{
    unsigned int expected = 0u;
    return __atomic_compare_exchange_n(owner, &expected, key, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 1 : 0;
}

/* Current owner of a per-DC slot (acquire load: pairs with the claim
 * and with gdi32_32_slot_free). */
static inline unsigned int gdi32_32_slot_owner(const volatile unsigned int* owner)
{
    return __atomic_load_n(owner, __ATOMIC_ACQUIRE);
}

/* Hand a slot back once its state is no longer used (release store). */
static inline void gdi32_32_slot_free(volatile unsigned int* owner)
{
    __atomic_store_n(owner, 0u, __ATOMIC_RELEASE);
}

/* ---- Brush tiles ------------------------------------------------------
 * The kernel's pattern brush takes a tile of 0x00RRGGBB pixels in
 * which a pixel with GDI32_32_PAT_SKIP set is left untouched. */
#define GDI32_32_PAT_SKIP 0xFF000000u

static inline unsigned int gdi32_32_colorref_to_rgb(unsigned int c)
{
    return ((c & 0xFFu) << 16) | (c & 0xFF00u) | ((c >> 16) & 0xFFu);
}

/* 8x8 tile of an HS_* hatch: `fg_rgb` on the hatch lines, `bg_rgb` (or
 * GDI32_32_PAT_SKIP for a transparent background) between them. The
 * lines match gdi32_32_hatch_lines: every 8 px, anchored to the
 * origin. Returns 0 for an unknown hatch. */
static inline int gdi32_32_hatch_tile(unsigned int hatch, unsigned int fg_rgb, unsigned int bg_rgb, unsigned int* out64)
{
    if (hatch > GDI32_32_HS_DIAGCROSS || !out64)
        return 0;
    for (int y = 0; y < 8; ++y)
    {
        for (int x = 0; x < 8; ++x)
        {
            const int horiz = (y == 0) ? 1 : 0;
            const int vert = (x == 0) ? 1 : 0;
            const int fdiag = (x == y) ? 1 : 0;
            const int bdiag = (((x + y) & 7) == 0) ? 1 : 0;
            int on = 0;
            switch (hatch)
            {
            case GDI32_32_HS_HORIZONTAL:
                on = horiz;
                break;
            case GDI32_32_HS_VERTICAL:
                on = vert;
                break;
            case GDI32_32_HS_FDIAGONAL:
                on = fdiag;
                break;
            case GDI32_32_HS_BDIAGONAL:
                on = bdiag;
                break;
            case GDI32_32_HS_CROSS:
                on = horiz | vert;
                break;
            default:
                on = fdiag | bdiag;
                break;
            }
            out64[y * 8 + x] = on ? fg_rgb : bg_rgb;
        }
    }
    return 1;
}

/* Decode the top-left `side` x `side` (side <= 64) of an uncompressed
 * packed DIB (BITMAPINFOHEADER, colour table, bits) into a 0x00RRGGBB
 * tile of *out_w x *out_h pixels (the DIB's own size when smaller).
 * 1 / 4 / 8 bpp use the colour table, 24 / 32 bpp are direct. Returns
 * 0 when the header is not one of those forms. */
static inline int gdi32_32_dib_tile(const unsigned char* dib, int side, unsigned int* out, int* out_w, int* out_h)
{
    if (!dib || !out || side < 1 || side > 64)
        return 0;
    const unsigned int hdr = (unsigned int)dib[0] | ((unsigned int)dib[1] << 8) | ((unsigned int)dib[2] << 16) |
                             ((unsigned int)dib[3] << 24);
    if (hdr < 40u || hdr > 124u)
        return 0;
    const int w = (int)((unsigned int)dib[4] | ((unsigned int)dib[5] << 8) | ((unsigned int)dib[6] << 16) |
                        ((unsigned int)dib[7] << 24));
    int h = (int)((unsigned int)dib[8] | ((unsigned int)dib[9] << 8) | ((unsigned int)dib[10] << 16) |
                  ((unsigned int)dib[11] << 24));
    const unsigned int bpp = (unsigned int)dib[14] | ((unsigned int)dib[15] << 8);
    const unsigned int comp = (unsigned int)dib[16] | ((unsigned int)dib[17] << 8) | ((unsigned int)dib[18] << 16) |
                              ((unsigned int)dib[19] << 24);
    unsigned int used = (unsigned int)dib[32] | ((unsigned int)dib[33] << 8) | ((unsigned int)dib[34] << 16) |
                        ((unsigned int)dib[35] << 24);
    int top_down = 0;
    if (h < 0)
    {
        if (h == (-2147483647 - 1))
            return 0;
        h = -h;
        top_down = 1;
    }
    if (w <= 0 || h <= 0 || w > 16384 || h > 16384 || comp != 0u)
        return 0;
    if (bpp != 1u && bpp != 4u && bpp != 8u && bpp != 24u && bpp != 32u)
        return 0;
    unsigned int colours = 0u;
    if (bpp <= 8u)
    {
        colours = 1u << bpp;
        if (used != 0u && used < colours)
            colours = used;
    }
    const unsigned char* table = dib + hdr;
    const unsigned char* bits = table + colours * 4u;
    const unsigned int stride = ((((unsigned int)w * bpp) + 31u) / 32u) * 4u;
    const int tw = (w < side) ? w : side;
    const int th = (h < side) ? h : side;
    for (int y = 0; y < th; ++y)
    {
        const unsigned char* row = bits + (unsigned int)(top_down ? y : (h - 1 - y)) * stride;
        for (int x = 0; x < tw; ++x)
        {
            unsigned int rgb = 0u;
            if (bpp == 32u || bpp == 24u)
            {
                const unsigned char* px = row + (unsigned int)x * (bpp / 8u);
                rgb = (unsigned int)px[0] | ((unsigned int)px[1] << 8) | ((unsigned int)px[2] << 16);
            }
            else
            {
                unsigned int idx = 0u;
                if (bpp == 8u)
                    idx = row[x];
                else if (bpp == 4u)
                    idx = (unsigned int)(row[x / 2] >> ((x & 1) ? 0 : 4)) & 0x0Fu;
                else
                    idx = (unsigned int)(row[x / 8] >> (7 - (x & 7))) & 1u;
                if (idx < colours)
                {
                    const unsigned char* q = table + idx * 4u;
                    rgb = (unsigned int)q[0] | ((unsigned int)q[1] << 8) | ((unsigned int)q[2] << 16);
                }
            }
            out[y * tw + x] = rgb;
        }
    }
    *out_w = tw;
    *out_h = th;
    return 1;
}

#ifndef DUETOS_WAVE25_HOST_TEST

/* Bounded per-process state backing GetObjectA/W, per-DC TextAlign /
 * MapMode, and user-mode RectRgn handles. */
static Duet32GdiObjTable s_obj_table;
static Duet32DcStateTable s_dc_states;
static Duet32RgnTable s_rgn_table;
/* Rect lists of the regions in s_rgn_table, and the scratch a region
 * operation builds its result in before it is stored. */
static Duet32RgnStore s_rgn_store;
static Duet32Rect s_rgn_scratch[DUET_GDI32_RGN_ARENA_RECTS];

DUET32_GDI_STATIC_ASSERT(sizeof(DuetGdiExtRect) == sizeof(Duet32Rect), "clip rects are passed to the kernel as-is");
DUET32_GDI_STATIC_ASSERT(sizeof(DuetGdiExtPoint) == sizeof(Duet32Point), "points are passed to the kernel as-is");

static inline unsigned gdi32_handle_u32(const void* h)
{
    return (unsigned)(unsigned long)h;
}

static inline int gdi32_is_valid_dc(HDC dc)
{
    return (gdi32_is_memdc(dc) || gdi32_hwnd_from_hdc(dc) != (HWND)0) ? 1 : 0;
}

/* Forward declaration for SaveDC stack cleanup on DeleteDC. */
static void gdi32_savedc_purge_dc(HDC dc);

/* One SYS_GDI_EXT operation on a window (gdi_ext_abi.h). Returns the
 * raw result: 0 on failure for every op but GET_PIXEL. A failure is
 * also what a pool-exhausted paint cycle reports, so every caller
 * keeps a display-list fallback. */
static __attribute__((noinline)) unsigned gdi32_ext(unsigned op, HWND hwnd, const void* args, unsigned size)
{
    return (unsigned)duet_syscall4(DUET_GDI_EXT_SYSCALL_NR, op, (unsigned)(unsigned long)hwnd,
                                   (unsigned)(unsigned long)args, size);
}

static inline unsigned long long gdi32_ext_ptr(const void* p)
{
    return (unsigned long long)(unsigned long)p;
}

/* ------------------------------------------------------------------
 * Regions: rect lists behind the handles in s_rgn_table.
 * ------------------------------------------------------------------ */

/* Rect list of region `handle`; NULL for a bad handle, *out_n == 0 for
 * an empty region. The pointer is into s_rgn_store and is invalidated
 * by the next gdi32_rgn_assign. */
static const Duet32Rect* gdi32_rgn_rects(unsigned handle, int* out_n)
{
    static const Duet32Rect k_none = {0, 0, 0, 0};
    const int idx = duet_gdi32_rgn_resolve_slot(&s_rgn_table, handle);
    *out_n = 0;
    if (idx < 0)
        return (const Duet32Rect*)0;
    const Duet32Rect* r = duet_gdi32_rgnstore_get(&s_rgn_store, idx, out_n);
    return r ? r : &k_none;
}

/* Make rects[0..n) (banded, not inside s_rgn_store) the area of region
 * slot `idx` and refresh its bounding box. Returns the complexity.
 *
 * GAP: s_rgn_store holds DUET_GDI32_RGN_ARENA_RECTS rects across all
 * live regions. A result that does not fit is stored as its bounding
 * box (one rect): GetRgnBox stays right, the area grows to the box. */
static int gdi32_rgn_assign(int idx, const Duet32Rect* rects, int n)
{
    Duet32Rect box;
    duet_gdi32_rgnset_box(rects, n, &box);
    if (!duet_gdi32_rgnstore_set(&s_rgn_store, idx, rects, n))
        n = duet_gdi32_rgnstore_set(&s_rgn_store, idx, &box, 1) ? 1 : 0;
    if (n == 0)
    {
        box.left = 0;
        box.top = 0;
        box.right = 0;
        box.bottom = 0;
    }
    s_rgn_table.slots[idx].empty = (unsigned char)((n == 0) ? 1u : 0u);
    s_rgn_table.slots[idx].rc = box;
    if (n == 0)
        return DUET_GDI32_RGN_NULLREGION;
    return (n == 1) ? DUET_GDI32_RGN_SIMPLEREGION : DUET_GDI32_RGN_COMPLEXREGION;
}

/* A new rectangular region, with its one-rect list. 0 when the table
 * is full. */
static unsigned gdi32_rgn_new_rect(int left, int top, int right, int bottom)
{
    const unsigned h = duet_gdi32_rgn_create_rect(&s_rgn_table, left, top, right, bottom);
    const int idx = duet_gdi32_rgn_resolve_slot(&s_rgn_table, h);
    if (idx >= 0)
    {
        const Duet32Rect rc = s_rgn_table.slots[idx].rc;
        (void)gdi32_rgn_assign(idx, &rc, s_rgn_table.slots[idx].empty ? 0 : 1);
    }
    return h;
}

static int gdi32_rgn_free(unsigned handle)
{
    const int idx = duet_gdi32_rgn_resolve_slot(&s_rgn_table, handle);
    if (idx < 0)
        return 0;
    duet_gdi32_rgnstore_clear(&s_rgn_store, idx);
    return duet_gdi32_rgn_delete(&s_rgn_table, handle);
}

/* dst = a copy of src's area. Returns the complexity, or
 * DUET_GDI32_RGN_ERROR for a bad handle. */
static int gdi32_rgn_copy(unsigned dst, unsigned src)
{
    int n = 0;
    const int di = duet_gdi32_rgn_resolve_slot(&s_rgn_table, dst);
    const Duet32Rect* r = gdi32_rgn_rects(src, &n);
    if (di < 0 || !r)
        return DUET_GDI32_RGN_ERROR;
    for (int i = 0; i < n; ++i)
        s_rgn_scratch[i] = r[i];
    return gdi32_rgn_assign(di, s_rgn_scratch, n);
}

/* ------------------------------------------------------------------
 * Objects
 *
 * Pens and brushes stay self-describing (type nibble + BGR colour)
 * so user32_32 and gdi32_32 speak one handle encoding; their logical
 * metadata (style, width, hatch) is also recorded in s_obj_table so
 * GetObjectA/W can introspect them honestly.
 *
 * The type nibble and the 24-bit colour are the ABI shared with
 * user32_32 (duet32_gdi_abi.h), which masks everything else off. Bits
 * 27:24 are therefore free, and carry a variant index here so that
 * live pens / brushes of one colour but different style, width or
 * hatch get distinct handles and distinct s_obj_table slots. Variant
 * 0 is the bare colour handle (identical to the stock objects and to
 * what user32_32 mints) and is only ever given solid, 1-px-drawing
 * metadata. Identical objects share a handle through a reference
 * count, so deleting one does not strip the other's metadata.
 *
 * GAP: s_obj_table (duet_gdi32_32_helpers.h) holds
 * DUET_GDI32_MAX_OBJECTS entries and a colour has 16 variants. Past
 * either bound a new pen / brush still gets a working handle of the
 * right colour, but its style / width / hatch is not recorded: it
 * draws solid and 1 px wide and GetObject reports the variant-0
 * metadata. Lifting it needs a larger table in the shared header.
 * ------------------------------------------------------------------ */

#define GDI32_VARIANT_SHIFT 24
#define GDI32_VARIANT_COUNT 16u
#define GDI32_BS_HATCHED 2u

typedef struct
{
    unsigned handle; /* 0 == free */
    unsigned refs;
} GDI32_OBJ_REF;

static GDI32_OBJ_REF s_obj_refs[DUET_GDI32_MAX_OBJECTS];

static void gdi32_obj_ref_add(unsigned handle)
{
    int free_idx = -1;
    for (int i = 0; i < DUET_GDI32_MAX_OBJECTS; ++i)
    {
        if (s_obj_refs[i].handle == handle)
        {
            ++s_obj_refs[i].refs;
            return;
        }
        if (free_idx < 0 && s_obj_refs[i].handle == 0u)
            free_idx = i;
    }
    if (free_idx >= 0)
    {
        s_obj_refs[free_idx].handle = handle;
        s_obj_refs[free_idx].refs = 1u;
    }
}

/* Drop one reference; returns how many remain (0 for an untracked
 * handle, so its metadata slot is released straight away). */
static unsigned gdi32_obj_ref_release(unsigned handle)
{
    for (int i = 0; i < DUET_GDI32_MAX_OBJECTS; ++i)
    {
        if (s_obj_refs[i].handle != handle)
            continue;
        if (s_obj_refs[i].refs > 1u)
            return --s_obj_refs[i].refs;
        s_obj_refs[i].handle = 0u;
        s_obj_refs[i].refs = 0u;
        return 0u;
    }
    return 0u;
}

/* Pick the handle for a new pen (`kind` == DUET_GDI32_OBJ_PEN, metadata
 * `style` / `width`) or brush (DUET_GDI32_OBJ_BRUSH, `style` / `hatch`):
 * an existing identical object's handle, else the first variant with no
 * live metadata. Returns 0 when neither exists. `plain` objects (solid,
 * 1-px-drawing) may use variant 0; anything else starts at variant 1. */
static unsigned gdi32_pick_handle(unsigned tag, unsigned colour, unsigned kind, unsigned style, int width,
                                  unsigned hatch, int plain, int* out_shared)
{
    const unsigned base = tag | (colour & GDI32_COLOUR_MASK);
    unsigned free_handle = 0u;
    *out_shared = 0;
    for (unsigned v = plain ? 0u : 1u; v < GDI32_VARIANT_COUNT; ++v)
    {
        const unsigned h = base | (v << GDI32_VARIANT_SHIFT);
        const int idx = duet_gdi32_obj_find_slot(&s_obj_table, h);
        if (idx < 0)
        {
            if (free_handle == 0u)
                free_handle = h;
            continue;
        }
        const Duet32GdiObjEntry* e = &s_obj_table.entries[idx];
        if (e->kind != kind)
            continue;
        if (kind == DUET_GDI32_OBJ_PEN && e->data.pen.lopnStyle == style && e->data.pen.lopnWidth.x == width)
        {
            *out_shared = 1;
            return h;
        }
        if (kind == DUET_GDI32_OBJ_BRUSH && e->data.brush.lbStyle == style && e->data.brush.lbHatch == hatch)
        {
            *out_shared = 1;
            return h;
        }
    }
    return free_handle;
}

__declspec(dllexport) HPEN __stdcall CreatePen(int style, int width, COLORREF colour)
{
    /* Style and width are recorded per handle and honoured by the
     * window-DC stroke path (gdi32_stroke_*) as well as GetObject. */
    const unsigned base = GDI32_PEN_TAG | (colour & GDI32_COLOUR_MASK);
    const int plain = (((unsigned)style & 0x0Fu) == GDI32_32_PS_SOLID && width <= 1) ? 1 : 0;
    int shared = 0;
    unsigned h = gdi32_pick_handle(GDI32_PEN_TAG, (unsigned)colour, DUET_GDI32_OBJ_PEN, (unsigned)style, width, 0u,
                                   plain, &shared);
    if (h == 0u)
        return (HPEN)(unsigned long)base;
    if (!shared && !duet_gdi32_obj_put_pen(&s_obj_table, h, (unsigned)style, width, (unsigned)colour))
        return (HPEN)(unsigned long)base;
    gdi32_obj_ref_add(h);
    return (HPEN)(unsigned long)h;
}

static HBRUSH gdi32_create_brush(unsigned style, COLORREF colour, unsigned hatch)
{
    const unsigned base = GDI32_BRUSH_TAG | (colour & GDI32_COLOUR_MASK);
    const int plain = (style == DUET_GDI32_BS_SOLID) ? 1 : 0;
    int shared = 0;
    unsigned h =
        gdi32_pick_handle(GDI32_BRUSH_TAG, (unsigned)colour, DUET_GDI32_OBJ_BRUSH, style, 0, hatch, plain, &shared);
    if (h == 0u)
        return (HBRUSH)(unsigned long)base;
    if (!shared && !duet_gdi32_obj_put_brush(&s_obj_table, h, style, (unsigned)colour, hatch))
        return (HBRUSH)(unsigned long)base;
    gdi32_obj_ref_add(h);
    return (HBRUSH)(unsigned long)h;
}

__declspec(dllexport) HBRUSH __stdcall CreateSolidBrush(COLORREF colour)
{
    return gdi32_create_brush(DUET_GDI32_BS_SOLID, colour, 0u);
}

/* ---- Pattern brushes ----------------------------------------------
 * The tile of a BS_PATTERN / BS_DIBPATTERNPT brush, captured when the
 * brush is created (Win32 copies the bitmap too) and handed to the
 * kernel's pattern fill with every draw.
 *
 * GAP: GDI32_PAT_SLOTS pattern brushes can be alive at once and a tile
 * is at most GDI32_PAT_SIDE pixels per side (the bitmap's top-left
 * corner when it is larger). Past either bound, and for BS_DIBPATTERN
 * (whose lbHatch is a global-memory handle this DLL cannot resolve),
 * the brush paints solid lbColor. */
#define GDI32_BS_PATTERN 3u
#define GDI32_BS_DIBPATTERNPT 6u
#define GDI32_PAT_SLOTS 8
#define GDI32_PAT_SIDE 32

typedef struct
{
    unsigned handle; /* 0 == free */
    int w;
    int h;
    unsigned px[GDI32_PAT_SIDE * GDI32_PAT_SIDE];
} GDI32_PAT_BRUSH;

static GDI32_PAT_BRUSH s_pat_brushes[GDI32_PAT_SLOTS];

static GDI32_PAT_BRUSH* gdi32_pat_find(unsigned handle, int create)
{
    GDI32_PAT_BRUSH* free_slot = (GDI32_PAT_BRUSH*)0;
    if (handle == 0u)
        return (GDI32_PAT_BRUSH*)0;
    for (int i = 0; i < GDI32_PAT_SLOTS; ++i)
    {
        if (s_pat_brushes[i].handle == handle)
            return &s_pat_brushes[i];
        if (!free_slot && s_pat_brushes[i].handle == 0u)
            free_slot = &s_pat_brushes[i];
    }
    if (!create || !free_slot)
        return (GDI32_PAT_BRUSH*)0;
    free_slot->handle = handle;
    free_slot->w = 0;
    free_slot->h = 0;
    return free_slot;
}

static void gdi32_pat_release(unsigned handle)
{
    GDI32_PAT_BRUSH* pb = gdi32_pat_find(handle, 0);
    if (pb)
        pb->handle = 0u;
}

/* Copy the top-left corner of kernel bitmap `hbmp` into pb's tile. */
static int gdi32_pat_capture_bitmap(GDI32_PAT_BRUSH* pb, unsigned hbmp);

/* LOGBRUSH on i386: { UINT lbStyle; COLORREF lbColor; ULONG_PTR
 * lbHatch; } - 12 bytes. Solid, hatched (BS_HATCHED, HS_*) and pattern
 * (BS_PATTERN: lbHatch is an HBITMAP; BS_DIBPATTERNPT: lbHatch points
 * at a packed DIB) brushes are honoured on draw calls; full metadata
 * is kept for GetObject. */
__declspec(dllexport) HBRUSH __stdcall CreateBrushIndirect(const void* lb)
{
    if (!lb)
        return (HBRUSH)0;
    const unsigned char* p = (const unsigned char*)lb;
    const unsigned style = gdi32_rd32(p + 0);
    const COLORREF colour = (COLORREF)gdi32_rd32(p + 4);
    const unsigned hatch = gdi32_rd32(p + 8);
    /* BS_NULL / BS_HOLLOW is the null brush: fills with it draw nothing. */
    if (style == DUET_GDI32_BS_NULL)
        return (HBRUSH)(unsigned long)DUET_GDI32_STOCK_NULL_BRUSH;
    HBRUSH brush = gdi32_create_brush(style, colour, hatch);
    const unsigned h = gdi32_handle_u32(brush);
    if ((style == GDI32_BS_PATTERN || style == GDI32_BS_DIBPATTERNPT) && hatch != 0u &&
        duet_gdi32_obj_find_slot(&s_obj_table, h) >= 0)
    {
        GDI32_PAT_BRUSH* pb = gdi32_pat_find(h, 1);
        if (pb)
        {
            int ok = 0;
            if (style == GDI32_BS_PATTERN)
                ok = gdi32_pat_capture_bitmap(pb, hatch);
            else
                ok = gdi32_32_dib_tile((const unsigned char*)(unsigned long)hatch, GDI32_PAT_SIDE, pb->px, &pb->w,
                                       &pb->h);
            if (!ok || pb->w <= 0 || pb->h <= 0)
                pb->handle = 0u;
        }
    }
    return brush;
}

static HFONT gdi32_create_font_core(int h, int weight, DWORD italic, DWORD charset, const char* face)
{
    GDI32_CREATEFONT_ARGS args;
    args.height.lo = (h == (-2147483647 - 1)) ? 0x80000000u : (unsigned)(h < 0 ? -h : h);
    args.height.hi = 0u;
    args.font_weight.lo = (unsigned)weight;
    args.font_weight.hi = 0u;
    args.is_italic.lo = italic ? 1u : 0u;
    args.is_italic.hi = 0u;
    args.font_charset.lo = (unsigned)(unsigned char)charset;
    args.font_charset.hi = 0u;
    int i = 0;
    if (face)
    {
        for (; i < 31 && face[i]; ++i)
            args.face_name[i] = face[i];
    }
    args.face_name[i] = '\0';
    return (HFONT)(unsigned long)(unsigned)duet_syscall1(SYS_GDI_CREATE_FONT, (unsigned)(unsigned long)&args);
}

__declspec(dllexport) HFONT __stdcall CreateFontA(int h, int w, int esc, int orient, int weight, DWORD italic,
                                                  DWORD underline, DWORD strikeout, DWORD charset, DWORD out_prec,
                                                  DWORD clip_prec, DWORD quality, DWORD pitch, const char* face)
{
    /* The full LOGFONT is preserved in s_obj_table for GetObjectA/W, and
     * lfUnderline / lfStrikeOut are drawn by gdi32_text_run from it.
     *
     * lfWidth (the glyph cell's advance) and lfEscapement (the run's
     * angle) are read from the same record by gdi32_text_run and
     * rendered by the kernel on window DCs.
     *
     * GAP: on memory DCs lfWidth and lfEscapement are not rendered:
     * SYS_GDI_TEXT_OUT paints the kernel font's own cells in a
     * horizontal run there. lfOrientation is always taken to equal
     * lfEscapement (the GM_COMPATIBLE rule), so glyphs are never
     * rotated independently of the baseline. Output precision, clip
     * precision and quality are hints with no effect on a bitmap-font
     * renderer. */
    HFONT font = gdi32_create_font_core(h, weight, italic, charset, face);
    if (font)
    {
        Duet32LogFontA lf;
        duet_gdi32_zero_bytes(&lf, (unsigned)sizeof(lf));
        lf.lfHeight = h;
        lf.lfWidth = w;
        lf.lfEscapement = esc;
        lf.lfOrientation = orient;
        lf.lfWeight = weight;
        lf.lfItalic = (unsigned char)(italic ? 1u : 0u);
        lf.lfUnderline = (unsigned char)(underline ? 1u : 0u);
        lf.lfStrikeOut = (unsigned char)(strikeout ? 1u : 0u);
        lf.lfCharSet = (unsigned char)(charset & 0xFFu);
        lf.lfOutPrecision = (unsigned char)(out_prec & 0xFFu);
        lf.lfClipPrecision = (unsigned char)(clip_prec & 0xFFu);
        lf.lfQuality = (unsigned char)(quality & 0xFFu);
        lf.lfPitchAndFamily = (unsigned char)(pitch & 0xFFu);
        if (face)
        {
            for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && face[i]; ++i)
                lf.lfFaceName[i] = face[i];
        }
        (void)duet_gdi32_obj_put_font_a(&s_obj_table, gdi32_handle_u32(font), &lf);
    }
    return font;
}

__declspec(dllexport) HFONT __stdcall CreateFontW(int h, int w, int esc, int orient, int weight, DWORD italic,
                                                  DWORD underline, DWORD strikeout, DWORD charset, DWORD out_prec,
                                                  DWORD clip_prec, DWORD quality, DWORD pitch, const wchar_t16* face)
{
    char ascii[32];
    int i = 0;
    if (face)
    {
        for (; i < 31 && face[i] != 0; ++i)
        {
            const wchar_t16 c = face[i];
            ascii[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
        }
    }
    ascii[i] = '\0';
    HFONT font = gdi32_create_font_core(h, weight, italic, charset, ascii);
    if (font)
    {
        Duet32LogFontW lf;
        duet_gdi32_zero_bytes(&lf, (unsigned)sizeof(lf));
        lf.lfHeight = h;
        lf.lfWidth = w;
        lf.lfEscapement = esc;
        lf.lfOrientation = orient;
        lf.lfWeight = weight;
        lf.lfItalic = (unsigned char)(italic ? 1u : 0u);
        lf.lfUnderline = (unsigned char)(underline ? 1u : 0u);
        lf.lfStrikeOut = (unsigned char)(strikeout ? 1u : 0u);
        lf.lfCharSet = (unsigned char)(charset & 0xFFu);
        lf.lfOutPrecision = (unsigned char)(out_prec & 0xFFu);
        lf.lfClipPrecision = (unsigned char)(clip_prec & 0xFFu);
        lf.lfQuality = (unsigned char)(quality & 0xFFu);
        lf.lfPitchAndFamily = (unsigned char)(pitch & 0xFFu);
        if (face)
        {
            for (int j = 0; j < DUET_GDI32_LF_FACESIZE - 1 && face[j] != 0; ++j)
                lf.lfFaceName[j] = face[j];
        }
        (void)duet_gdi32_obj_put_font_w(&s_obj_table, gdi32_handle_u32(font), &lf);
    }
    return font;
}

__declspec(dllexport) HFONT __stdcall CreateFontIndirectA(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* p = (const unsigned char*)lf;
    Duet32LogFontA rec;
    duet_gdi32_zero_bytes(&rec, (unsigned)sizeof(rec));
    rec.lfHeight = (int)gdi32_rd32(p + 0);
    rec.lfWidth = (int)gdi32_rd32(p + 4);
    rec.lfEscapement = (int)gdi32_rd32(p + 8);
    rec.lfOrientation = (int)gdi32_rd32(p + 12);
    rec.lfWeight = (int)gdi32_rd32(p + 16);
    rec.lfItalic = p[20];
    rec.lfUnderline = p[21];
    rec.lfStrikeOut = p[22];
    rec.lfCharSet = p[23];
    rec.lfOutPrecision = p[24];
    rec.lfClipPrecision = p[25];
    rec.lfQuality = p[26];
    rec.lfPitchAndFamily = p[27];
    for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && p[28 + i] != 0u; ++i)
        rec.lfFaceName[i] = (char)p[28 + i];
    HFONT font =
        gdi32_create_font_core(rec.lfHeight, rec.lfWeight, (DWORD)rec.lfItalic, (DWORD)rec.lfCharSet, rec.lfFaceName);
    if (font)
        (void)duet_gdi32_obj_put_font_a(&s_obj_table, gdi32_handle_u32(font), &rec);
    return font;
}

__declspec(dllexport) HFONT __stdcall CreateFontIndirectW(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* p = (const unsigned char*)lf;
    Duet32LogFontW rec;
    duet_gdi32_zero_bytes(&rec, (unsigned)sizeof(rec));
    rec.lfHeight = (int)gdi32_rd32(p + 0);
    rec.lfWidth = (int)gdi32_rd32(p + 4);
    rec.lfEscapement = (int)gdi32_rd32(p + 8);
    rec.lfOrientation = (int)gdi32_rd32(p + 12);
    rec.lfWeight = (int)gdi32_rd32(p + 16);
    rec.lfItalic = p[20];
    rec.lfUnderline = p[21];
    rec.lfStrikeOut = p[22];
    rec.lfCharSet = p[23];
    rec.lfOutPrecision = p[24];
    rec.lfClipPrecision = p[25];
    rec.lfQuality = p[26];
    rec.lfPitchAndFamily = p[27];
    char ascii[32];
    int i = 0;
    for (; i < DUET_GDI32_LF_FACESIZE - 1; ++i)
    {
        const wchar_t16 c = (wchar_t16)gdi32_rd16(p + 28 + i * 2);
        if (c == 0)
            break;
        rec.lfFaceName[i] = c;
        ascii[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    ascii[i] = '\0';
    HFONT font = gdi32_create_font_core(rec.lfHeight, rec.lfWeight, (DWORD)rec.lfItalic, (DWORD)rec.lfCharSet, ascii);
    if (font)
        (void)duet_gdi32_obj_put_font_w(&s_obj_table, gdi32_handle_u32(font), &rec);
    return font;
}

/* Stock objects. The colour-bearing ones become real brush / pen
 * handles so a caller that fills with GetStockObject(WHITE_BRUSH)
 * paints white rather than black. */
#define WHITE_BRUSH 0
#define LTGRAY_BRUSH 1
#define GRAY_BRUSH 2
#define DKGRAY_BRUSH 3
#define BLACK_BRUSH 4
#define NULL_BRUSH 5
#define WHITE_PEN 6
#define BLACK_PEN 7
#define NULL_PEN 8
#define SYSTEM_FONT 13
#define DC_BRUSH 18

static COLORREF s_dc_brush_colour = 0x00FFFFFFu;
static int s_rop2 = GDI32_32_R2_COPYPEN;

__declspec(dllexport) HGDIOBJ __stdcall GetStockObject(int index)
{
    switch (index)
    {
    case WHITE_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_WHITE_BRUSH;
    case LTGRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_LTGRAY_BRUSH;
    case GRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_GRAY_BRUSH;
    case DKGRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_DKGRAY_BRUSH;
    case BLACK_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_BLACK_BRUSH;
    case WHITE_PEN:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_WHITE_PEN;
    case BLACK_PEN:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_BLACK_PEN;
    case NULL_BRUSH:
        /* Untagged sentinels: draw calls skip on them and GetObject
         * distinguishes BS_NULL from PS_NULL. */
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_NULL_BRUSH;
    case NULL_PEN:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_NULL_PEN;
    case DC_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_DC_BRUSH;
    case SYSTEM_FONT:
    default:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_SYSTEM_FONT;
    }
}

__declspec(dllexport) COLORREF __stdcall SetDCBrushColor(HDC dc, COLORREF colour)
{
    (void)dc;
    const COLORREF prev = s_dc_brush_colour;
    s_dc_brush_colour = colour & 0x00FFFFFFu;
    return prev;
}

__declspec(dllexport) COLORREF __stdcall GetDCBrushColor(HDC dc)
{
    (void)dc;
    return s_dc_brush_colour;
}

__declspec(dllexport) int __stdcall SetROP2(HDC dc, int mode)
{
    if (mode < 1 || mode > 16)
        return 0;
    if (gdi32_is_memdc(dc))
        (void)duet_syscall2(SYS_GDI_SET_ROP2, (unsigned)(unsigned long)dc, (unsigned)mode);
    const int prev = s_rop2;
    s_rop2 = mode;
    return prev;
}

__declspec(dllexport) int __stdcall GetROP2(HDC dc)
{
    (void)dc;
    return s_rop2;
}

/* Currently-selected pen / brush. Real GDI keeps these per-DC; one
 * set is enough while programs paint one window at a time — the same
 * documented single-DC limitation the 64-bit sibling carries for its
 * current point. */
static HGDIOBJ s_cur_pen = 0;
static HGDIOBJ s_cur_brush = 0;

/* Background mix mode for window DCs (memory DCs keep theirs in the
 * kernel). A program that calls SetBkMode(OPAQUE) gets opaque cells.
 * GAP: Win32's default is OPAQUE and window DCs here start TRANSPARENT -
 * revisit together with per-DC state. */
#define GDI32_BKMODE_TRANSPARENT 1
#define GDI32_BKMODE_OPAQUE 2
static int s_bk_mode = GDI32_BKMODE_TRANSPARENT;

/* Polygon fill rule (SetPolyFillMode): ALTERNATE or WINDING. The
 * window / viewport origin and extents and the fill rule are per DC:
 * GDI32_DC_EXTRA::xf (Gdi32_32DcXform). */
#define GDI32_ALTERNATE GDI32_32_ALTERNATE
#define GDI32_WINDING GDI32_32_WINDING

/* Per-DC state the shared Duet32DcStateTable has no room for: the
 * selected font and bitmap (the kernel owns the selection, but the
 * LOGFONT / bitmap size are needed here), a memory DC's text colour,
 * and the clip rectangle in device units. */
typedef struct
{
    volatile unsigned dc; /* 0 == free; claimed / freed atomically (gdi32_32_slot_*) */
    unsigned font;
    unsigned bitmap;
    unsigned text_colour;
    int has_clip;
    Duet32Rect clip;    /* bounding box of the clip region, device units */
    unsigned clip_rgn;  /* private region holding the clip's rect list; 0 = `clip` is the whole region */
    unsigned clip_gen;  /* changes whenever the clip does */
    int bk_mode;        /* memory DC: mode last set through SetBkMode; 0 = never set */
    Gdi32_32DcXform xf; /* window / viewport origin + extents, poly fill mode */
} GDI32_DC_EXTRA;

static GDI32_DC_EXTRA s_dc_extra[DUET_GDI32_MAX_DC_STATES];

/* Slot lookup / creation. A slot is claimed with a compare-and-swap on
 * its owner word, so threads creating state for different DCs at once
 * never share a slot; after that a slot is only touched through its own
 * DC, which Win32 makes the business of one thread at a time. */
static GDI32_DC_EXTRA* gdi32_dc_extra(HDC dc, int create)
{
    const unsigned key = gdi32_handle_u32(dc);
    GDI32_DC_EXTRA* free_slot = (GDI32_DC_EXTRA*)0;
    if (key == 0u)
        return (GDI32_DC_EXTRA*)0;
    for (int i = 0; i < DUET_GDI32_MAX_DC_STATES; ++i)
    {
        if (gdi32_32_slot_owner(&s_dc_extra[i].dc) == key)
            return &s_dc_extra[i];
    }
    if (!create)
        return (GDI32_DC_EXTRA*)0;
    for (int i = 0; i < DUET_GDI32_MAX_DC_STATES && !free_slot; ++i)
    {
        if (gdi32_32_slot_owner(&s_dc_extra[i].dc) == 0u && gdi32_32_slot_claim(&s_dc_extra[i].dc, key))
            free_slot = &s_dc_extra[i];
    }
    if (!free_slot)
        return (GDI32_DC_EXTRA*)0;
    free_slot->font = 0u;
    free_slot->bitmap = 0u;
    free_slot->text_colour = 0u; /* kernel memory-DC default: black */
    free_slot->has_clip = 0;
    free_slot->clip_rgn = 0u;
    free_slot->clip_gen = 0u;
    free_slot->bk_mode = 0;
    free_slot->clip.left = 0;
    free_slot->clip.top = 0;
    free_slot->clip.right = 0;
    free_slot->clip.bottom = 0;
    gdi32_32_dc_xform_reset(&free_slot->xf);
    return free_slot;
}

/* The DC's transform state (defaults when it has never set any). */
static const Gdi32_32DcXform* gdi32_dc_xform(HDC dc)
{
    static const Gdi32_32DcXform kDefault = {0, 0, 0, 0, 1, 1, 1, 1, GDI32_32_ALTERNATE};
    const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    return e ? &e->xf : &kDefault;
}

/* The DC's transform state for writing; NULL when every per-DC slot
 * holds a live DC. */
static Gdi32_32DcXform* gdi32_dc_xform_mut(HDC dc)
{
    GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
    return e ? &e->xf : (Gdi32_32DcXform*)0;
}

static void gdi32_dc_extra_release(HDC dc)
{
    GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    if (e)
    {
        if (e->clip_rgn != 0u)
            (void)gdi32_rgn_free(e->clip_rgn);
        e->clip_rgn = 0u;
        gdi32_32_slot_free(&e->dc);
    }
}

/* Clip region of a DC, if one is selected: 1 with its bounding box in
 * *out. This is the DC's state, not an instruction to clip in this
 * DLL -- draw paths ask gdi32_user_clip. */
static int gdi32_window_clip(HDC dc, Duet32Rect* out)
{
    const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    if (!e || !e->has_clip)
        return 0;
    *out = e->clip;
    return 1;
}

/* Rect list of the DC's clip region (valid only while has_clip). */
static const Duet32Rect* gdi32_dc_clip_rects(const GDI32_DC_EXTRA* e, int* out_n)
{
    if (e->clip_rgn != 0u)
    {
        const Duet32Rect* r = gdi32_rgn_rects(e->clip_rgn, out_n);
        if (r)
            return r;
    }
    *out_n = (e->clip.left < e->clip.right && e->clip.top < e->clip.bottom) ? 1 : 0;
    return &e->clip;
}

/* What the kernel currently holds as a window's clip region: the last
 * window synced, the clip generation uploaded for it (0 = none), and
 * whether that upload was accepted. */
static unsigned s_clip_sync_hwnd = 0u;
static unsigned s_clip_sync_gen = 0u;
static int s_clip_sync_ok = 0;
static int s_clip_sync_valid = 0;
static unsigned s_clip_gen_counter = 0u;

static unsigned gdi32_next_clip_gen(void)
{
    ++s_clip_gen_counter;
    if (s_clip_gen_counter == 0u)
        s_clip_gen_counter = 1u;
    return s_clip_gen_counter;
}

/* Bring the kernel's clip region for `hwnd` in line with `dc`'s. The
 * kernel then clips every primitive recorded for the window pixel by
 * pixel: text, ellipses, stretched blits and DIB transfers included.
 * Returns 1 when the kernel is enforcing the DC's clip (or the DC has
 * none), 0 when the upload failed and the caller must clip itself.
 *
 * GAP: the kernel region holds DUET_GDI_EXT_MAX_CLIP_RECTS rects. A
 * clip with more (an elliptic region taller than that many scanlines)
 * is uploaded as its bounding box. */
static int gdi32_sync_kernel_clip(HDC dc, HWND hwnd)
{
    const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    const int want = (e && e->has_clip) ? 1 : 0;
    const unsigned gen = want ? e->clip_gen : 0u;
    const unsigned key = (unsigned)(unsigned long)hwnd;
    if (s_clip_sync_valid && s_clip_sync_hwnd == key && s_clip_sync_gen == gen)
        return s_clip_sync_ok;
    DuetGdiExtSetClip a;
    a.rects = 0ull;
    a.count = 0u;
    a.enabled = (unsigned)want;
    if (want)
    {
        int n = 0;
        const Duet32Rect* r = gdi32_dc_clip_rects(e, &n);
        if (n > DUET_GDI_EXT_MAX_CLIP_RECTS)
        {
            r = &e->clip;
            n = 1;
        }
        a.rects = gdi32_ext_ptr(r);
        a.count = (unsigned)n;
    }
    const int ok = gdi32_ext(DUET_GDI_EXT_OP_SET_CLIP, hwnd, &a, (unsigned)sizeof(a)) ? 1 : 0;
    s_clip_sync_hwnd = key;
    s_clip_sync_gen = gen;
    s_clip_sync_valid = 1;
    /* With no clip selected there is nothing for the caller to enforce. */
    s_clip_sync_ok = (ok || !want) ? 1 : 0;
    return s_clip_sync_ok;
}

/* Clip a window-DC draw path has to enforce itself: 0 when the kernel
 * does it (the normal case), 1 with the clip's bounding box when the
 * region could not be uploaded.
 *
 * GAP: in that fallback the clip is one device rectangle enforced in
 * this DLL, primitive by primitive: fills, lines, pixels, rectangle
 * outlines and BitBlt are clipped exactly; text runs, ellipses and
 * stretched blits are only rejected when wholly outside. Memory-DC
 * draws are rasterised by the kernel's bitmap paths, which have no
 * clip state, and are not clipped. */
static int gdi32_user_clip(HDC dc, Duet32Rect* out)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (hwnd && gdi32_sync_kernel_clip(dc, hwnd))
        return 0;
    return gdi32_window_clip(dc, out);
}

/* Install (hrgn != 0) or remove (hrgn == 0) the DC's clip region.
 * Win32 copies the region, so later changes to hrgn do not affect it.
 *
 * GAP: the copy lives in a private s_rgn_table slot. With all
 * DUET_GDI32_MAX_REGIONS slots in use the clip keeps only the
 * region's bounding box. */
static int gdi32_select_clip(HDC dc, unsigned hrgn)
{
    if (!gdi32_is_valid_dc(dc))
        return DUET_GDI32_RGN_ERROR;
    if (hrgn == 0u)
    {
        GDI32_DC_EXTRA* cur = gdi32_dc_extra(dc, 0);
        if (cur)
        {
            if (cur->clip_rgn != 0u)
                (void)gdi32_rgn_free(cur->clip_rgn);
            cur->clip_rgn = 0u;
            cur->has_clip = 0;
            cur->clip_gen = gdi32_next_clip_gen();
        }
        return DUET_GDI32_RGN_SIMPLEREGION;
    }
    Duet32Rect box;
    int kind = duet_gdi32_rgn_get_box(&s_rgn_table, hrgn, &box);
    if (kind == DUET_GDI32_RGN_ERROR)
        return DUET_GDI32_RGN_ERROR;
    GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
    if (!e)
        return DUET_GDI32_RGN_ERROR; /* all DUET_GDI32_MAX_DC_STATES slots hold live DCs */
    if (e->clip_rgn == 0u || duet_gdi32_rgn_resolve_slot(&s_rgn_table, e->clip_rgn) < 0)
        e->clip_rgn = gdi32_rgn_new_rect(0, 0, 0, 0);
    if (e->clip_rgn != 0u)
        kind = gdi32_rgn_copy(e->clip_rgn, hrgn);
    e->has_clip = 1;
    e->clip = box; /* a null region leaves an empty rect: everything is clipped */
    e->clip_gen = gdi32_next_clip_gen();
    return kind;
}

/* Reset a window DC's clip, window / viewport origin and extents and
 * polygon fill mode when the DC is handed back. user32_32's ReleaseDC
 * and EndPaint call this (by name, through the loader) so state
 * selected during one paint does not leak into the next. */
__declspec(dllexport) BOOL __stdcall GdiDuetResetDcClip(HDC dc)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    (void)gdi32_select_clip(dc, 0u);
    (void)gdi32_sync_kernel_clip(dc, hwnd);
    GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    if (e)
        gdi32_32_dc_xform_reset(&e->xf);
    return 1;
}

/* One axis of the DC's logical -> device transform (its mapping mode
 * and its own origins / extents; see gdi32_32_dc_xform_axis). */
static void gdi32_dc_axis(HDC dc, int is_y, Gdi32_32Axis* ax)
{
    const int mode = duet_gdi32_dc_get_map_mode(&s_dc_states, gdi32_handle_u32(dc));
    gdi32_32_dc_xform_axis(gdi32_dc_xform(dc), mode, is_y, ax);
}

/* Logical -> device for one point, honouring the DC's mapping mode,
 * window origin / extent and viewport origin / extent. The MM_TEXT /
 * zero-origin case is the identity.
 *
 * GAP: only positions and pen widths are mapped: font heights and
 * blit extents stay in device units, as do region coordinates. */
static void gdi32_lp_to_dp(HDC dc, INT* x, INT* y)
{
    Gdi32_32Axis ax;
    gdi32_dc_axis(dc, 0, &ax);
    *x = gdi32_32_axis_lp_to_dp(&ax, *x);
    gdi32_dc_axis(dc, 1, &ax);
    *y = gdi32_32_axis_lp_to_dp(&ax, *y);
}

static void gdi32_dp_to_lp(HDC dc, INT* x, INT* y)
{
    Gdi32_32Axis ax;
    gdi32_dc_axis(dc, 0, &ax);
    *x = gdi32_32_axis_dp_to_lp(&ax, *x);
    gdi32_dc_axis(dc, 1, &ax);
    *y = gdi32_32_axis_dp_to_lp(&ax, *y);
}

/* Map a logical rect's two corners and re-normalise, since a y-up
 * mapping mode swaps top and bottom. */
static void gdi32_lp_rect_to_dp(HDC dc, INT* l, INT* t, INT* r, INT* b)
{
    gdi32_lp_to_dp(dc, l, t);
    gdi32_lp_to_dp(dc, r, b);
    if (*l > *r)
    {
        const INT tmp = *l;
        *l = *r;
        *r = tmp;
    }
    if (*t > *b)
    {
        const INT tmp = *t;
        *t = *b;
        *b = tmp;
    }
}

/* A logical length (pen width) in device pixels along x; never 0. */
static int gdi32_lp_len_to_dp(HDC dc, int len)
{
    Gdi32_32Axis ax;
    gdi32_dc_axis(dc, 0, &ax);
    int dev = (ax.win_ext == ax.vp_ext) ? len : gdi32_32_muldiv_wide(len, ax.vp_ext, ax.win_ext);
    if (dev < 0)
        dev = (dev == (-2147483647 - 1)) ? 2147483647 : -dev;
    return (dev < 1) ? 1 : dev;
}

/* Forward declaration for DIB-section teardown in DeleteObject. */
static int gdi32_release_dibsection(HBITMAP bmp);

__declspec(dllexport) HGDIOBJ __stdcall SelectObject(HDC dc, HGDIOBJ obj)
{
    if (!obj)
        return (HGDIOBJ)0;
    const unsigned v = (unsigned)(unsigned long)obj;
    if ((v & GDI32_TYPE_MASK) == GDI32_PEN_TAG || v == DUET_GDI32_STOCK_NULL_PEN)
    {
        HGDIOBJ prev = s_cur_pen;
        s_cur_pen = obj;
        return prev;
    }
    if ((v & GDI32_TYPE_MASK) == GDI32_BRUSH_TAG || v == DUET_GDI32_STOCK_NULL_BRUSH || v == DUET_GDI32_STOCK_DC_BRUSH)
    {
        HGDIOBJ prev = s_cur_brush;
        s_cur_brush = obj;
        return prev;
    }
    if (duet_gdi32_is_rgn_handle(v))
    {
        /* Selecting a region is SelectClipRgn: the DC takes a copy as its
         * clip (see gdi32_window_clip) and the complexity is returned. */
        return (HGDIOBJ)(unsigned long)(unsigned)gdi32_select_clip(dc, v);
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_FONT))
    {
        unsigned target_dc = 0u;
        if (gdi32_is_memdc(dc))
            target_dc = (unsigned)(unsigned long)dc;
        else if (gdi32_hwnd_from_hdc(dc) != (HWND)0)
            target_dc = (unsigned)(unsigned long)gdi32_hwnd_from_hdc(dc);
        else
            return (HGDIOBJ)0;
        const int prev = duet_syscall3(SYS_GDI_SELECT_OBJECT, target_dc, v, 0u);
        /* Shadow the selection so text runs can read lfUnderline /
         * lfStrikeOut; with no free slot the font still draws, plain. */
        GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
        if (e)
            e->font = v;
        return prev ? (HGDIOBJ)(unsigned long)(unsigned)prev : (HGDIOBJ)0xD0FFEDu;
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_BITMAP))
    {
        if (!gdi32_is_memdc(dc))
            return (HGDIOBJ)0;
        const int prev = duet_syscall3(SYS_GDI_SELECT_OBJECT, (unsigned)(unsigned long)dc, v, 0u);
        /* Shadow the selection so raster-op blits can clip to the surface. */
        GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
        if (e)
            e->bitmap = v;
        return prev ? (HGDIOBJ)(unsigned long)(unsigned)prev : (HGDIOBJ)0xD0FFEDu;
    }
    return (HGDIOBJ)0;
}

__declspec(dllexport) BOOL __stdcall DeleteObject(HGDIOBJ obj)
{
    if (!obj)
        return 0;
    const unsigned v = gdi32_handle_u32(obj);
    if (duet_gdi32_is_rgn_handle(v))
        return gdi32_rgn_free(v) ? 1 : 0;
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_BITMAP))
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, v);
        (void)gdi32_release_dibsection((HBITMAP)obj);
        return duet_syscall1(SYS_GDI_DELETE_OBJECT, v) ? 1 : 0;
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_FONT))
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, v);
        return duet_syscall1(SYS_GDI_DELETE_OBJECT, v) ? 1 : 0;
    }
    /* Self-describing pen/brush handles drop their metadata slot once the
     * last identical object sharing the handle is deleted (stock objects
     * remain introspectable via stock fallback); no kernel memory. */
    if (gdi32_obj_ref_release(v) == 0u)
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, v);
        gdi32_pat_release(v);
    }
    return 1;
}

static COLORREF s_bk_colour = 0u;

static COLORREF gdi32_resolve_brush_colour(HBRUSH brush)
{
    const unsigned v = gdi32_handle_u32(brush);
    if (v == DUET_GDI32_STOCK_DC_BRUSH)
        return s_dc_brush_colour;
    unsigned value = 0u;
    if (Duet32ResolveFillBrush(brush, &value) == DUET32_BRUSH_SYSCOLOR)
        return (COLORREF)(unsigned)duet_syscall1(127 /* SYS_GDI_GET_SYS_COLOR */, value);
    return (COLORREF)value;
}

static int gdi32_is_null_brush(HBRUSH brush)
{
    return gdi32_handle_u32(brush) == DUET_GDI32_STOCK_NULL_BRUSH ? 1 : 0;
}

static COLORREF gdi32_pen_colour(void)
{
    return (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_object_colour(s_cur_pen, GDI32_PEN_TAG),
                                         (unsigned)s_bk_colour);
}

static COLORREF gdi32_brush_colour(void)
{
    return (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_resolve_brush_colour((HBRUSH)s_cur_brush),
                                         (unsigned)s_bk_colour);
}

/* ------------------------------------------------------------------
 * Device contexts + off-screen bitmaps / DIB sections
 * ------------------------------------------------------------------ */

#define GDI32_MEM_COMMIT 0x1000u
#define GDI32_MEM_RESERVE 0x2000u
#define GDI32_MEM_RELEASE 0x8000u
#define GDI32_PAGE_READWRITE 0x04u
#define GDI32_MAX_DIBSECTIONS 16

typedef struct
{
    HBITMAP bmp;
    void* bits;
    unsigned res_bytes;
    int w;
    int h;
    unsigned bpp;
    unsigned fmt_flags;
} GDI32_DIBSECTION;

static GDI32_DIBSECTION g_dibsections[GDI32_MAX_DIBSECTIONS];

static __attribute__((noinline)) int gdi32_push_dibits(HBITMAP bmp, const void* bits, int w, int h, unsigned bpp,
                                                       unsigned fmt_flags)
{
    const unsigned bytes = gdi32_dib_byte_size(w, h, bpp);
    if (!bmp || !bits || bytes == 0u)
        return 0;
    return duet_syscall6(SYS_GDI_SET_DIBITS, (unsigned)(unsigned long)bmp, (unsigned)(unsigned long)bits, (unsigned)w,
                         (unsigned)h, bpp | fmt_flags, bytes);
}

static void gdi32_flush_dibsections(void)
{
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        GDI32_DIBSECTION* s = &g_dibsections[i];
        if (s->bmp && s->bits)
            (void)gdi32_push_dibits(s->bmp, s->bits, s->w, s->h, s->bpp, s->fmt_flags);
    }
}

static int gdi32_release_dibsection(HBITMAP bmp)
{
    if (!bmp)
        return 0;
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        GDI32_DIBSECTION* s = &g_dibsections[i];
        if (s->bmp != bmp)
            continue;
        if (s->bits)
            (void)duet_syscall3(SYS_VIRTUAL_FREE, (unsigned)(unsigned long)s->bits, 0u, GDI32_MEM_RELEASE);
        s->bmp = (HBITMAP)0;
        s->bits = (void*)0;
        s->res_bytes = 0u;
        s->w = 0;
        s->h = 0;
        s->bpp = 0u;
        s->fmt_flags = 0u;
        return 1;
    }
    return 0;
}

__declspec(dllexport) HDC __stdcall CreateCompatibleDC(HDC dc)
{
    return (HDC)(unsigned long)(unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, (unsigned)(unsigned long)dc);
}

__declspec(dllexport) BOOL __stdcall DeleteDC(HDC dc)
{
    if (!dc)
        return 0;
    duet_gdi32_dc_release(&s_dc_states, gdi32_handle_u32(dc));
    gdi32_dc_extra_release(dc);
    gdi32_savedc_purge_dc(dc);
    if (gdi32_hwnd_from_hdc(dc) != (HWND)0)
        return 1;
    return duet_syscall1(SYS_GDI_DELETE_DC, (unsigned)(unsigned long)dc) ? 1 : 0;
}

__declspec(dllexport) HBITMAP __stdcall CreateCompatibleBitmap(HDC dc, int w, int h)
{
    if (w <= 0 || h <= 0)
        return (HBITMAP)0;
    HBITMAP bmp = (HBITMAP)(unsigned long)(unsigned)duet_syscall3(
        SYS_GDI_CREATE_COMPAT_BITMAP, (unsigned)(unsigned long)dc, (unsigned)w, (unsigned)h);
    if (bmp)
        (void)duet_gdi32_obj_put_bitmap(&s_obj_table, gdi32_handle_u32(bmp), w, h, 1u, 32u);
    return bmp;
}

/* CreateBitmap — supports 32bpp direct top-down upload AND 24bpp
 * WORD-aligned DDB unpacking into a temporary 32bpp BGRA buffer. */
__declspec(dllexport) HBITMAP __stdcall CreateBitmap(int w, int h, UINT planes, UINT bpp, const void* bits)
{
    if (w <= 0 || h <= 0 || planes != 1u)
        return (HBITMAP)0;
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, h);
    if (!bmp)
        return (HBITMAP)0;
    (void)duet_gdi32_obj_put_bitmap(&s_obj_table, gdi32_handle_u32(bmp), w, h, planes, bpp ? bpp : 32u);
    if (bits && bpp == 32u)
    {
        (void)gdi32_push_dibits(bmp, bits, w, -h, 32u, 0u);
    }
    else if (bits && bpp == 24u)
    {
        const unsigned need = gdi32_dib_byte_size(w, h, 32u);
        if (need > 0u && need <= 64u * 1024u * 1024u)
        {
            const unsigned tmp = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, need, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                         GDI32_PAGE_READWRITE, 0u);
            if (tmp != 0u)
            {
                if (gdi32_32_unpack_24bpp_ddb_to_bgra((const unsigned char*)bits, w, h,
                                                      (unsigned int*)(unsigned long)tmp) == h)
                {
                    (void)gdi32_push_dibits(bmp, (const void*)(unsigned long)tmp, w, -h, 32u, 0u);
                }
                (void)duet_syscall3(SYS_VIRTUAL_FREE, tmp, 0u, GDI32_MEM_RELEASE);
            }
        }
    }
    return bmp;
}

/* ------------------------------------------------------------------
 * Draw calls
 *
 * Window DCs record primitives in the compositor's per-window display
 * list, which holds kWinDisplayListDepth (64) entries per paint cycle
 * and evicts the oldest on overflow. Styled pens, hatch brushes and
 * polygon interiors have no primitive of their own, so they are
 * decomposed here into lines and solid rects under the budgets below.
 * A draw that would exceed its budget degrades as documented at each
 * site rather than evicting what the window has already painted.
 * ------------------------------------------------------------------ */

#define GDI32_DASH_MAX_PRIMS 24
#define GDI32_HATCH_MAX_PRIMS 32
#define GDI32_FILL_MAX_PRIMS 32
#define GDI32_WIDE_MAX_PRIMS 16
#define GDI32_POLY_MAX_PTS DUET_GDI_EXT_MAX_POINTS

/* Current point, in logical units. Shared across window DCs; memory
 * DCs keep a per-DC cursor in the kernel. */
static INT s_cur_x = 0;
static INT s_cur_y = 0;

/* Device-space scratch for Polyline / Polygon. Static because a frame
 * this size would need a stack probe the freestanding DLL cannot link;
 * the pen, brush and current point it is used with are process-global
 * already, so it adds no new reentrancy limit. */
static Duet32Point s_poly_pts[GDI32_POLY_MAX_PTS];

static __attribute__((noinline)) BOOL gdi32_line_core(HWND hwnd, INT x0, INT y0, INT x1, INT y1, COLORREF colour)
{
    return duet_syscall6(SYS_GDI_LINE, (unsigned)(unsigned long)hwnd, (unsigned)x0, (unsigned)y0, (unsigned)x1,
                         (unsigned)y1, (unsigned)colour)
               ? 1
               : 0;
}

static __attribute__((noinline)) BOOL gdi32_shape_core(int nr, HWND hwnd, INT x, INT y, INT w, INT h, COLORREF colour)
{
    return gdi32_rect_core(nr, hwnd, x, y, w, h, colour);
}

/* A window DC as a draw target: its HWND plus its clip rectangle. */
typedef struct
{
    HWND hwnd;
    int has_clip;
    Duet32Rect clip;
    int poly_fill_mode; /* the DC's SetPolyFillMode rule */
} GDI32_TARGET;

static void gdi32_target_init(GDI32_TARGET* tg, HDC dc, HWND hwnd)
{
    tg->hwnd = hwnd;
    tg->poly_fill_mode = gdi32_dc_xform(dc)->poly_fill_mode;
    tg->clip.left = 0;
    tg->clip.top = 0;
    tg->clip.right = 0;
    tg->clip.bottom = 0;
    tg->has_clip = gdi32_user_clip(dc, &tg->clip);
}

/* One clipped line primitive (inclusive end points). */
static BOOL gdi32_emit_line(const GDI32_TARGET* tg, INT x0, INT y0, INT x1, INT y1, COLORREF colour)
{
    if (tg->has_clip &&
        !gdi32_32_clip_line(&x0, &y0, &x1, &y1, tg->clip.left, tg->clip.top, tg->clip.right, tg->clip.bottom))
        return 1;
    return gdi32_line_core(tg->hwnd, x0, y0, x1, y1, colour);
}

/* One clipped solid-fill primitive over the half-open device rect. */
static BOOL gdi32_emit_fill(const GDI32_TARGET* tg, INT l, INT t, INT r, INT b, COLORREF colour)
{
    Duet32Rect rc;
    rc.left = l;
    rc.top = t;
    rc.right = r;
    rc.bottom = b;
    if (tg->has_clip)
    {
        if (!gdi32_32_rect_intersect(&rc, &tg->clip))
            return 1;
    }
    else if (rc.left >= rc.right || rc.top >= rc.bottom)
    {
        return 1;
    }
    return gdi32_shape_core(SYS_GDI_FILL_RECT, tg->hwnd, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top,
                            colour);
}

typedef struct
{
    unsigned style; /* GDI32_32_PS_* */
    int width;      /* device pixels, >= 1 */
    unsigned cap;   /* DUET_GDI_EXT_CAP_* (ExtCreatePen PS_ENDCAP_*) */
    unsigned join;  /* DUET_GDI_EXT_JOIN_* (ExtCreatePen PS_JOIN_*) */
} GDI32_PEN_INFO;

/* Style and device width of the selected pen. A pen with no recorded
 * metadata (stock pens, a pen created past the table bound) is solid
 * and 1 px wide. */
static void gdi32_cur_pen_info(HDC dc, GDI32_PEN_INFO* out)
{
    const unsigned v = gdi32_handle_u32(s_cur_pen);
    out->style = GDI32_32_PS_SOLID;
    out->width = 1;
    out->cap = DUET_GDI_EXT_CAP_ROUND;
    out->join = DUET_GDI_EXT_JOIN_ROUND;
    if (v == DUET_GDI32_STOCK_NULL_PEN)
    {
        out->style = GDI32_32_PS_NULL;
        return;
    }
    const int idx = duet_gdi32_obj_find_slot(&s_obj_table, v);
    if (idx < 0 || s_obj_table.entries[idx].kind != DUET_GDI32_OBJ_PEN)
        return;
    const unsigned style = s_obj_table.entries[idx].data.pen.lopnStyle & 0x0Fu;
    const int width = s_obj_table.entries[idx].data.pen.lopnWidth.x;
    /* PS_ENDCAP_* is bits 8..11 and PS_JOIN_* bits 12..15 of the pen
     * style; both number round / square-or-bevel / flat-or-miter 0..2. */
    const unsigned cap = (s_obj_table.entries[idx].data.pen.lopnStyle >> 8) & 0x0Fu;
    const unsigned join = (s_obj_table.entries[idx].data.pen.lopnStyle >> 12) & 0x0Fu;
    if (cap <= DUET_GDI_EXT_CAP_FLAT)
        out->cap = cap;
    if (join <= DUET_GDI_EXT_JOIN_MITER)
        out->join = join;
    if (style <= GDI32_32_PS_INSIDEFRAME)
        out->style = style;
    if (width > 1)
        out->width = gdi32_lp_len_to_dp(dc, width);
    /* Win32: a dash / dot pen wider than one device unit draws solid. */
    if (out->width > 1 && out->style >= GDI32_32_PS_DASH && out->style <= GDI32_32_PS_DASHDOTDOT)
        out->style = GDI32_32_PS_SOLID;
}

/* 1 with *out_hatch = HS_* when `brush` is a hatched brush. */
static int gdi32_brush_hatch(HBRUSH brush, unsigned* out_hatch)
{
    const int idx = duet_gdi32_obj_find_slot(&s_obj_table, gdi32_handle_u32(brush));
    if (idx < 0 || s_obj_table.entries[idx].kind != DUET_GDI32_OBJ_BRUSH)
        return 0;
    if (s_obj_table.entries[idx].data.brush.lbStyle != GDI32_BS_HATCHED ||
        s_obj_table.entries[idx].data.brush.lbHatch > GDI32_32_HS_DIAGCROSS)
        return 0;
    *out_hatch = s_obj_table.entries[idx].data.brush.lbHatch;
    return 1;
}

/* 1 when the brush is a plain solid colour (no hatch, no pattern). */
static int gdi32_brush_is_plain(HBRUSH brush)
{
    unsigned hatch = 0u;
    if (gdi32_pat_find(gdi32_handle_u32(brush), 0))
        return 0;
    return gdi32_brush_hatch(brush, &hatch) ? 0 : 1;
}

/* Describe `brush` to the kernel: its colour and, for hatch and
 * pattern brushes, a tile. `tile64` is 64 pixels of caller scratch a
 * hatch tile is built in; it must outlive the syscall. A hatch's gaps
 * are the background colour under OPAQUE and untouched under
 * TRANSPARENT, as Win32 specifies. */
static void gdi32_ext_brush_fields(HBRUSH brush, unsigned* colorref, unsigned long long* pattern, unsigned* pat_w,
                                   unsigned* pat_h, unsigned* tile64)
{
    const unsigned colour = (unsigned)gdi32_resolve_brush_colour(brush);
    unsigned hatch = 0u;
    *colorref = colour;
    *pattern = 0ull;
    *pat_w = 0u;
    *pat_h = 0u;
    const GDI32_PAT_BRUSH* pb = gdi32_pat_find(gdi32_handle_u32(brush), 0);
    if (pb)
    {
        *pattern = gdi32_ext_ptr(pb->px);
        *pat_w = (unsigned)pb->w;
        *pat_h = (unsigned)pb->h;
        return;
    }
    if (gdi32_brush_hatch(brush, &hatch))
    {
        const unsigned bg =
            (s_bk_mode == GDI32_BKMODE_OPAQUE) ? gdi32_32_colorref_to_rgb((unsigned)s_bk_colour) : GDI32_32_PAT_SKIP;
        if (gdi32_32_hatch_tile(hatch, gdi32_32_colorref_to_rgb(colour), bg, tile64))
        {
            *pattern = gdi32_ext_ptr(tile64);
            *pat_w = 8u;
            *pat_h = 8u;
        }
    }
}

/* 1 when every point is inside the range the kernel rasterises
 * without clamping. */
static int gdi32_pts_in_ext_range(const Duet32Point* pts, int n)
{
    for (int i = 0; i < n; ++i)
    {
        if (pts[i].x < -DUET_GDI_EXT_COORD_LIMIT || pts[i].x > DUET_GDI_EXT_COORD_LIMIT ||
            pts[i].y < -DUET_GDI_EXT_COORD_LIMIT || pts[i].y > DUET_GDI_EXT_COORD_LIMIT)
            return 0;
    }
    return 1;
}

/* One kernel brush fill of a rect / ellipse (bounding box x, y, w, h)
 * or a polygon (pts, n) with exact edges, under the DC's raster op,
 * polygon fill rule and clip region. */
static BOOL gdi32_ext_fill(HWND hwnd, unsigned shape, int x, int y, int w, int h, const Duet32Point* pts, int n,
                           HBRUSH brush, int poly_fill_mode)
{
    DuetGdiExtFillShape a;
    unsigned tile[64];
    unsigned count = (unsigned)n;
    duet_gdi32_zero_bytes(&a, (unsigned)sizeof(a));
    a.shape = shape;
    a.rop2 = (unsigned)s_rop2;
    a.fill_mode = (poly_fill_mode == GDI32_WINDING) ? DUET_GDI_EXT_FILL_WINDING : DUET_GDI_EXT_FILL_ALTERNATE;
    a.x = x;
    a.y = y;
    a.w = w;
    a.h = h;
    if (shape == DUET_GDI_EXT_SHAPE_POLYGON)
    {
        if (n < 1 || n > DUET_GDI_EXT_MAX_POINTS || !gdi32_pts_in_ext_range(pts, n))
            return 0;
        a.pts = gdi32_ext_ptr(pts);
        a.counts = gdi32_ext_ptr(&count);
        a.ncontours = 1u;
        a.npts = count;
    }
    gdi32_ext_brush_fields(brush, &a.colorref, &a.pattern, &a.pat_w, &a.pat_h, tile);
    return gdi32_ext(DUET_GDI_EXT_OP_FILL_SHAPE, hwnd, &a, (unsigned)sizeof(a)) ? 1 : 0;
}

/* One kernel pen stroke of a polyline / closed polygon (pts, n) or an
 * ellipse (bounding box), with the pen's style runs, width, caps and
 * joins, under the DC's raster op and clip region. `phase` is the
 * number of pattern pixels earlier strokes of the same figure used. */
static BOOL gdi32_ext_stroke(HWND hwnd, unsigned shape, int x, int y, int w, int h, const Duet32Point* pts, int n,
                             const GDI32_PEN_INFO* pen, unsigned phase)
{
    DuetGdiExtStroke a;
    const unsigned char* pat = (const unsigned char*)0;
    if (pen->width > DUET_GDI_EXT_MAX_PEN_WIDTH)
        return 0;
    duet_gdi32_zero_bytes(&a, (unsigned)sizeof(a));
    a.shape = shape;
    a.rop2 = (unsigned)s_rop2;
    a.inside = (pen->style == GDI32_32_PS_INSIDEFRAME) ? 1u : 0u;
    a.x = x;
    a.y = y;
    a.w = w;
    a.h = h;
    a.colorref = (unsigned)gdi32_object_colour(s_cur_pen, GDI32_PEN_TAG);
    a.width = (unsigned)pen->width;
    a.cap = pen->cap;
    a.join = pen->join;
    a.gap_colorref = (unsigned)s_bk_colour;
    a.gap_opaque = (s_bk_mode == GDI32_BKMODE_OPAQUE) ? 1u : 0u;
    a.phase = phase;
    const int runs = (pen->width <= 1) ? gdi32_32_dash_pattern(pen->style, &pat) : 0;
    if (runs > 0 && runs <= DUET_GDI_EXT_MAX_DASH_RUNS)
    {
        a.dash_count = (unsigned)runs;
        for (int i = 0; i < runs; ++i)
            a.dash[i] = pat[i];
    }
    if (shape != DUET_GDI_EXT_STROKE_ELLIPSE)
    {
        if (n < 1 || n > DUET_GDI_EXT_MAX_POINTS || !gdi32_pts_in_ext_range(pts, n))
            return 0;
        a.pts = gdi32_ext_ptr(pts);
        a.npts = (unsigned)n;
    }
    return gdi32_ext(DUET_GDI_EXT_OP_STROKE, hwnd, &a, (unsigned)sizeof(a)) ? 1 : 0;
}

/* An in-progress stroke with the selected pen on a window DC. */
typedef struct
{
    GDI32_TARGET tg;
    COLORREF colour;
    unsigned style;
    int width;
    GDI32_PEN_INFO pen;
    unsigned phase; /* pattern pixels the kernel strokes of this figure have used */
    Gdi32_32DashState dash;
    BOOL ok;
} GDI32_STROKE;

/* Returns 0 when the pen draws nothing (PS_NULL, or R2_NOP). */
static int gdi32_stroke_begin(GDI32_STROKE* s, HDC dc, HWND hwnd)
{
    GDI32_PEN_INFO pen;
    gdi32_cur_pen_info(dc, &pen);
    if (pen.style == GDI32_32_PS_NULL || s_rop2 == GDI32_32_R2_NOP)
        return 0;
    gdi32_target_init(&s->tg, dc, hwnd);
    s->colour = gdi32_pen_colour();
    s->style = pen.style;
    s->width = pen.width;
    s->pen = pen;
    s->phase = 0u;
    s->dash.idx = 0;
    s->dash.left = 0;
    s->ok = 1;
    return 1;
}

/* One edge with a pen wider than 1 px. Axis-aligned edges are a single
 * centred fill; diagonals are one offset line per pixel of width. */
static void gdi32_stroke_wide(GDI32_STROKE* s, INT x0, INT y0, INT x1, INT y1)
{
    const int w = s->width;
    if (y0 == y1)
    {
        const INT l = (x0 < x1) ? x0 : x1;
        const INT r = gdi32_32_add_sat((x0 > x1) ? x0 : x1, 1);
        const INT t = gdi32_32_add_sat(y0, -(w / 2));
        s->ok &= gdi32_emit_fill(&s->tg, l, t, r, gdi32_32_add_sat(t, w), s->colour);
        return;
    }
    if (x0 == x1)
    {
        const INT t = (y0 < y1) ? y0 : y1;
        const INT b = gdi32_32_add_sat((y0 > y1) ? y0 : y1, 1);
        const INT l = gdi32_32_add_sat(x0, -(w / 2));
        s->ok &= gdi32_emit_fill(&s->tg, l, t, gdi32_32_add_sat(l, w), b, s->colour);
        return;
    }
    const int n = (w > GDI32_WIDE_MAX_PRIMS) ? GDI32_WIDE_MAX_PRIMS : w;
    const int x_major = (((x1 > x0) ? (x1 - x0) : (x0 - x1)) >= ((y1 > y0) ? (y1 - y0) : (y0 - y1))) ? 1 : 0;
    for (int k = 0; k < n; ++k)
    {
        const int d = k - n / 2;
        if (x_major)
            s->ok &= gdi32_emit_line(&s->tg, x0, gdi32_32_add_sat(y0, d), x1, gdi32_32_add_sat(y1, d), s->colour);
        else
            s->ok &= gdi32_emit_line(&s->tg, gdi32_32_add_sat(x0, d), y0, gdi32_32_add_sat(x1, d), y1, s->colour);
    }
}

/* Stroke a device-space polyline; `closed` adds the edge back to
 * pts[0]. The dash phase runs on across edges and across calls.
 *
 * Styled, wide, raster-op and multi-segment strokes are one kernel
 * Stroke primitive: style runs of any length, a pen of any width with
 * its caps and joins, and the true R2_* op against the destination.
 *
 * GAP: when the kernel refuses the primitive (its payload pool is
 * full for this paint cycle, or a vertex lies beyond
 * +/-DUET_GDI_EXT_COORD_LIMIT) the stroke falls back to plain line and
 * fill primitives: a dash / dot stroke that needs more than
 * GDI32_DASH_MAX_PRIMS runs is drawn solid, a wide pen has flat ends,
 * unjoined corners and at most GDI32_WIDE_MAX_PRIMS px of width on a
 * diagonal, and the raster op is applied against the background
 * colour instead of the destination. A dash / dot pen wider than one
 * device unit is solid, as CreatePen specifies; ExtCreatePen's
 * geometric dash styles and PS_USERSTYLE arrays draw solid too. */
static void gdi32_stroke_polyline(GDI32_STROKE* s, const Duet32Point* pts, int n, int closed)
{
    if (n < 2)
        return;
    const int edges = closed ? n : (n - 1);
    const int styled = (s->style >= GDI32_32_PS_DASH && s->style <= GDI32_32_PS_DASHDOTDOT) ? 1 : 0;
    if (!s->tg.has_clip && (styled || s->width > 1 || s_rop2 != GDI32_32_R2_COPYPEN || n > 2))
    {
        if (gdi32_ext_stroke(s->tg.hwnd, closed ? DUET_GDI_EXT_STROKE_CLOSED : DUET_GDI_EXT_STROKE_POLYLINE, 0, 0, 0, 0,
                             pts, n, &s->pen, s->phase))
        {
            for (int i = 0; styled && i < edges; ++i)
            {
                const Duet32Point* a = &pts[i];
                const Duet32Point* b = &pts[(i + 1 < n) ? (i + 1) : 0];
                const int dx = (b->x > a->x) ? (b->x - a->x) : (a->x - b->x);
                const int dy = (b->y > a->y) ? (b->y - a->y) : (a->y - b->y);
                s->phase += (unsigned)((dx > dy) ? dx : dy);
            }
            return;
        }
    }
    if (s->style >= GDI32_32_PS_DASH && s->style <= GDI32_32_PS_DASHDOTDOT)
    {
        Gdi32_32DashState probe = s->dash;
        int total = 0;
        int fits = 1;
        for (int i = 0; i < edges; ++i)
        {
            const Duet32Point* a = &pts[i];
            const Duet32Point* b = &pts[(i + 1 < n) ? (i + 1) : 0];
            const int c = gdi32_32_dash_line(s->style, a->x, a->y, b->x, b->y, &probe, (Gdi32_32Seg*)0,
                                             GDI32_DASH_MAX_PRIMS - total);
            if (c < 0)
            {
                fits = 0;
                break;
            }
            total += c;
        }
        if (fits)
        {
            Gdi32_32Seg segs[GDI32_DASH_MAX_PRIMS];
            for (int i = 0; i < edges; ++i)
            {
                const Duet32Point* a = &pts[i];
                const Duet32Point* b = &pts[(i + 1 < n) ? (i + 1) : 0];
                /* OPAQUE background mode paints the gaps in the
                 * background colour; TRANSPARENT leaves them alone. */
                if (s_bk_mode == GDI32_BKMODE_OPAQUE)
                    s->ok &= gdi32_emit_line(&s->tg, a->x, a->y, b->x, b->y, s_bk_colour);
                const int c =
                    gdi32_32_dash_line(s->style, a->x, a->y, b->x, b->y, &s->dash, segs, GDI32_DASH_MAX_PRIMS);
                for (int k = 0; k < c; ++k)
                    s->ok &= gdi32_emit_line(&s->tg, segs[k].x0, segs[k].y0, segs[k].x1, segs[k].y1, s->colour);
            }
            return;
        }
    }
    for (int i = 0; i < edges; ++i)
    {
        const Duet32Point* a = &pts[i];
        const Duet32Point* b = &pts[(i + 1 < n) ? (i + 1) : 0];
        if (s->width > 1)
            gdi32_stroke_wide(s, a->x, a->y, b->x, b->y);
        else
            s->ok &= gdi32_emit_line(&s->tg, a->x, a->y, b->x, b->y, s->colour);
    }
}

/* Paint the half-open device rect with `brush`.
 *
 * A hatched or pattern brush, or any raster op but R2_COPYPEN, is one
 * kernel pattern fill: the tile repeats from the device origin over
 * an area of any size, a hatch's gaps follow the background mode, and
 * the op reads the real destination. A plain R2_COPYPEN fill is the
 * simple FillRect primitive.
 *
 * GAP: when the kernel refuses the pattern fill (payload pool full
 * for this paint cycle) a hatch is drawn as individual lines, solid
 * in the hatch colour once it needs more than GDI32_HATCH_MAX_PRIMS
 * of them; a pattern brush fills solid; and the raster op is applied
 * against the background colour. */
static BOOL gdi32_fill_brush(const GDI32_TARGET* tg, INT l, INT t, INT r, INT b, HBRUSH brush)
{
    if (gdi32_is_null_brush(brush) || s_rop2 == GDI32_32_R2_NOP)
        return 1;
    Duet32Rect rc;
    rc.left = l;
    rc.top = t;
    rc.right = r;
    rc.bottom = b;
    if (tg->has_clip)
    {
        if (!gdi32_32_rect_intersect(&rc, &tg->clip))
            return 1;
    }
    else if (rc.left >= rc.right || rc.top >= rc.bottom)
    {
        return 1;
    }
    if (!tg->has_clip && (s_rop2 != GDI32_32_R2_COPYPEN || !gdi32_brush_is_plain(brush)) &&
        gdi32_ext_fill(tg->hwnd, DUET_GDI_EXT_SHAPE_RECT, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top,
                       (const Duet32Point*)0, 0, brush, tg->poly_fill_mode))
        return 1;
    const COLORREF col =
        (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_resolve_brush_colour(brush), (unsigned)s_bk_colour);
    unsigned hatch = 0u;
    if (gdi32_brush_hatch(brush, &hatch))
    {
        Gdi32_32Seg segs[GDI32_HATCH_MAX_PRIMS];
        const int n = gdi32_32_hatch_lines(hatch, rc.left, rc.top, rc.right, rc.bottom, segs, GDI32_HATCH_MAX_PRIMS);
        if (n >= 0)
        {
            BOOL ok = 1;
            if (s_bk_mode == GDI32_BKMODE_OPAQUE)
                ok &= gdi32_shape_core(SYS_GDI_FILL_RECT, tg->hwnd, rc.left, rc.top, rc.right - rc.left,
                                       rc.bottom - rc.top, s_bk_colour);
            for (int k = 0; k < n; ++k)
                ok &= gdi32_line_core(tg->hwnd, segs[k].x0, segs[k].y0, segs[k].x1, segs[k].y1, col);
            return ok;
        }
    }
    return gdi32_shape_core(SYS_GDI_FILL_RECT, tg->hwnd, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, col);
}

/* Fill the interior of a device-space polygon with the selected
 * brush: one kernel polygon fill with exact edges, under the DC's
 * fill rule (SetPolyFillMode), brush tile and raster op.
 *
 * GAP: when the kernel refuses the primitive (payload pool full for
 * this paint cycle, or a vertex beyond +/-DUET_GDI_EXT_COORD_LIMIT)
 * the interior falls back to solid rects under the ALTERNATE rule:
 * exact when it needs at most GDI32_FILL_MAX_PRIMS of them, otherwise
 * in bands of 2, 4, ... 64 scanlines (never outside the polygon, but
 * up to band - 1 rows along each slanted edge stay unpainted); a
 * shape that still does not fit, or crosses a scanline more than 16
 * times, keeps its outline only, and a hatched brush fills solid. */
static void gdi32_fill_polygon(const GDI32_TARGET* tg, const Duet32Point* pts, int n)
{
    if (!tg->has_clip && n >= 3 &&
        gdi32_ext_fill(tg->hwnd, DUET_GDI_EXT_SHAPE_POLYGON, 0, 0, 0, 0, pts, n, (HBRUSH)s_cur_brush,
                       tg->poly_fill_mode))
        return;
    Duet32Rect rects[GDI32_FILL_MAX_PRIMS];
    const COLORREF col = gdi32_brush_colour();
    for (int band = 1; band <= 64; band *= 2)
    {
        const int c = gdi32_32_poly_fill_rects(pts, n, band, rects, GDI32_FILL_MAX_PRIMS);
        if (c == -1)
            continue;
        for (int k = 0; k < c; ++k)
            (void)gdi32_emit_fill(tg, rects[k].left, rects[k].top, rects[k].right, rects[k].bottom, col);
        return;
    }
}

static void gdi32_text_fill(HDC dc, unsigned target, INT l, INT t, INT r, INT b, COLORREF colour);

__declspec(dllexport) INT __stdcall FillRect(HDC dc, const void* lprc, HBRUSH brush)
{
    const int is_mem = gdi32_is_memdc(dc);
    HWND hwnd = is_mem ? (HWND)0 : gdi32_hwnd_from_hdc(dc);
    if ((!is_mem && !hwnd) || !lprc)
        return 0;
    const RECT* rc = (const RECT*)lprc;
    INT l = rc->left;
    INT t = rc->top;
    INT r = rc->right;
    INT b = rc->bottom;
    gdi32_lp_rect_to_dp(dc, &l, &t, &r, &b);
    if (is_mem)
    {
        /* GAP: a hatch or pattern brush fills a memory DC solid - revisit
         * when the kernel's memory-DC fill takes a brush tile. */
        if (!gdi32_is_null_brush(brush))
            gdi32_text_fill(dc, (unsigned)(unsigned long)dc, l, t, r, b, gdi32_resolve_brush_colour(brush));
        return 1;
    }
    GDI32_TARGET tg;
    gdi32_target_init(&tg, dc, hwnd);
    return gdi32_fill_brush(&tg, l, t, r, b, brush) ? 1 : 0;
}

__declspec(dllexport) INT __stdcall FrameRect(HDC dc, const void* lprc, HBRUSH brush)
{
    const int is_mem = gdi32_is_memdc(dc);
    HWND hwnd = is_mem ? (HWND)0 : gdi32_hwnd_from_hdc(dc);
    if ((!is_mem && !hwnd) || !lprc)
        return 0;
    if (gdi32_is_null_brush(brush) || s_rop2 == GDI32_32_R2_NOP)
        return 1;
    const RECT* rc = (const RECT*)lprc;
    INT l = rc->left;
    INT t = rc->top;
    INT r = rc->right;
    INT b = rc->bottom;
    gdi32_lp_rect_to_dp(dc, &l, &t, &r, &b);
    if (r <= l || b <= t)
        return 1;
    if (is_mem)
    {
        const COLORREF mc = gdi32_resolve_brush_colour(brush);
        const unsigned target = (unsigned)(unsigned long)dc;
        gdi32_text_fill(dc, target, l, t, r, t + 1, mc);
        gdi32_text_fill(dc, target, l, b - 1, r, b, mc);
        gdi32_text_fill(dc, target, l, t, l + 1, b, mc);
        gdi32_text_fill(dc, target, r - 1, t, r, b, mc);
        return 1;
    }
    const COLORREF col =
        (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_resolve_brush_colour(brush), (unsigned)s_bk_colour);
    GDI32_TARGET tg;
    gdi32_target_init(&tg, dc, hwnd);
    if (!tg.has_clip)
        return gdi32_shape_core(SYS_GDI_RECTANGLE, hwnd, l, t, r - l, b - t, col) ? 1 : 0;
    /* Under a clip the 1-px frame is four clipped fills. */
    BOOL ok = gdi32_emit_fill(&tg, l, t, r, t + 1, col);
    ok &= gdi32_emit_fill(&tg, l, b - 1, r, b, col);
    ok &= gdi32_emit_fill(&tg, l, t, l + 1, b, col);
    ok &= gdi32_emit_fill(&tg, r - 1, t, r, b, col);
    return ok ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall Rectangle(HDC dc, int left, int top, int right, int bottom)
{
    const int is_mem = gdi32_is_memdc(dc);
    HWND hwnd = is_mem ? (HWND)0 : gdi32_hwnd_from_hdc(dc);
    if (!is_mem && !hwnd)
        return 0;
    gdi32_lp_rect_to_dp(dc, &left, &top, &right, &bottom);
    if (right <= left || bottom <= top)
        return 1;
    const INT w = right - left;
    const INT h = bottom - top;
    if (w <= 0 || h <= 0)
        return 1;
    if (is_mem)
    {
        return duet_syscall5(SYS_GDI_RECTANGLE_FILLED, (unsigned)(unsigned long)dc, (unsigned)left, (unsigned)top,
                             (unsigned)w, (unsigned)h)
                   ? 1
                   : 0;
    }
    if (s_rop2 == GDI32_32_R2_NOP)
        return 1;
    /* Win32 Rectangle fills with the current brush, then outlines
     * with the current pen. NULL_BRUSH / NULL_PEN skip their pass. */
    GDI32_TARGET tg;
    gdi32_target_init(&tg, dc, hwnd);
    if (s_cur_brush)
        (void)gdi32_fill_brush(&tg, left, top, right, bottom, (HBRUSH)s_cur_brush);
    GDI32_STROKE st;
    if (!gdi32_stroke_begin(&st, dc, hwnd))
        return 1;
    if (!tg.has_clip && (st.width > 1 || s_rop2 != GDI32_32_R2_COPYPEN))
    {
        /* One closed kernel stroke along the frame's edge pixels. A
         * wide pen is centred on them with the pen's joins;
         * PS_INSIDEFRAME moves the path in by half the width and
         * miters the corners so the whole pen stays inside the
         * bounding rectangle. */
        GDI32_PEN_INFO pen = st.pen;
        const int inside = (st.style == GDI32_32_PS_INSIDEFRAME && st.width > 1) ? 1 : 0;
        const int in_lo = inside ? (st.width / 2) : 0;
        const int in_hi = inside ? (st.width - 1 - st.width / 2) : 0;
        Duet32Point c[4];
        c[0].x = gdi32_32_add_sat(left, in_lo);
        c[0].y = gdi32_32_add_sat(top, in_lo);
        c[1].x = gdi32_32_add_sat(right - 1, -in_hi);
        c[1].y = c[0].y;
        c[2].x = c[1].x;
        c[2].y = gdi32_32_add_sat(bottom - 1, -in_hi);
        c[3].x = c[0].x;
        c[3].y = c[2].y;
        if (inside)
            pen.join = DUET_GDI_EXT_JOIN_MITER;
        if (c[0].x <= c[1].x && c[0].y <= c[2].y &&
            gdi32_ext_stroke(hwnd, DUET_GDI_EXT_STROKE_CLOSED, 0, 0, 0, 0, c, 4, &pen, 0u))
            return 1;
    }
    if (st.width > 1)
    {
        /* Win32 centres a wide pen on the frame; PS_INSIDEFRAME keeps
         * the whole pen inside the bounding rectangle. */
        const int pw = st.width;
        const int o = (st.style == GDI32_32_PS_INSIDEFRAME) ? 0 : (pw / 2);
        const INT ol = gdi32_32_add_sat(left, -o);
        const INT ot = gdi32_32_add_sat(top, -o);
        const INT orr = gdi32_32_add_sat(right, o);
        const INT ob = gdi32_32_add_sat(bottom, o);
        st.ok &= gdi32_emit_fill(&tg, ol, ot, orr, gdi32_32_add_sat(ot, pw), st.colour);
        st.ok &= gdi32_emit_fill(&tg, ol, gdi32_32_add_sat(ob, -pw), orr, ob, st.colour);
        st.ok &= gdi32_emit_fill(&tg, ol, gdi32_32_add_sat(ot, pw), gdi32_32_add_sat(ol, pw), gdi32_32_add_sat(ob, -pw),
                                 st.colour);
        st.ok &= gdi32_emit_fill(&tg, gdi32_32_add_sat(orr, -pw), gdi32_32_add_sat(ot, pw), orr,
                                 gdi32_32_add_sat(ob, -pw), st.colour);
        return st.ok;
    }
    if (st.style != GDI32_32_PS_SOLID && st.style != GDI32_32_PS_INSIDEFRAME)
    {
        Duet32Point c[4];
        c[0].x = left;
        c[0].y = top;
        c[1].x = right - 1;
        c[1].y = top;
        c[2].x = right - 1;
        c[2].y = bottom - 1;
        c[3].x = left;
        c[3].y = bottom - 1;
        gdi32_stroke_polyline(&st, c, 4, 1);
        return st.ok;
    }
    if (tg.has_clip)
    {
        st.ok &= gdi32_emit_fill(&tg, left, top, right, top + 1, st.colour);
        st.ok &= gdi32_emit_fill(&tg, left, bottom - 1, right, bottom, st.colour);
        st.ok &= gdi32_emit_fill(&tg, left, top, left + 1, bottom, st.colour);
        st.ok &= gdi32_emit_fill(&tg, right - 1, top, right, bottom, st.colour);
        return st.ok;
    }
    return gdi32_shape_core(SYS_GDI_RECTANGLE, hwnd, left, top, w, h, st.colour) ? 1 : 0;
}

/* Filled ellipse on a window DC. The compositor's FilledEllipse
 * primitive is only reachable through SYS_GDI_ELLIPSE_FILLED, which
 * paints with the kernel brush and pen selected into the window DC, so
 * a transient kernel brush / pen pair carries this DLL's colours. */
static BOOL gdi32_window_filled_ellipse(HWND hwnd, INT x, INT y, INT w, INT h, COLORREF fill, COLORREF outline)
{
    const unsigned target = (unsigned)(unsigned long)hwnd;
    const unsigned kb = (unsigned)duet_syscall1(SYS_GDI_CREATE_SOLID_BRUSH, (unsigned)fill);
    const unsigned kp = (unsigned)duet_syscall3(SYS_GDI_CREATE_PEN, 0u, 1u, (unsigned)outline);
    BOOL ok = 0;
    if (kb != 0u && kp != 0u)
    {
        /* SYS_GDI_SELECT_OBJECT returns the previous selection, or the
         * object itself when it could not be selected. */
        const unsigned prev_b = (unsigned)duet_syscall3(SYS_GDI_SELECT_OBJECT, target, kb, 0u);
        const unsigned prev_p = (unsigned)duet_syscall3(SYS_GDI_SELECT_OBJECT, target, kp, 0u);
        if (prev_b != kb && prev_p != kp)
            ok = duet_syscall5(SYS_GDI_ELLIPSE_FILLED, target, (unsigned)x, (unsigned)y, (unsigned)w, (unsigned)h) ? 1
                                                                                                                   : 0;
        if (prev_b != 0u && prev_b != kb)
            (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, target, prev_b, 0u);
        if (prev_p != 0u && prev_p != kp)
            (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, target, prev_p, 0u);
    }
    if (kb != 0u)
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, kb);
    if (kp != 0u)
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, kp);
    return ok;
}

/* On window DCs the interior is one kernel ellipse fill (any brush,
 * the DC's raster op) and the outline one kernel ellipse stroke of
 * the pen's full width, both clipped per pixel.
 *
 * GAP: a dash / dot pen outlines an ellipse solid: the kernel's
 * ellipse stroke has no style runs. When the kernel refuses the
 * primitives (payload pool full for this paint cycle) the ellipse
 * falls back to the plain outline / filled-ellipse primitives, where
 * a hatched or pattern brush fills solid, a wide outline is one ring
 * per pixel up to GDI32_WIDE_MAX_PRIMS, and the raster op is applied
 * against the background colour. */
__declspec(dllexport) BOOL __stdcall Ellipse(HDC dc, int left, int top, int right, int bottom)
{
    const int is_mem = gdi32_is_memdc(dc);
    HWND hwnd = is_mem ? (HWND)0 : gdi32_hwnd_from_hdc(dc);
    if (!is_mem && !hwnd)
        return 0;
    gdi32_lp_rect_to_dp(dc, &left, &top, &right, &bottom);
    if (right <= left || bottom <= top)
        return 1;
    const INT w = right - left;
    const INT h = bottom - top;
    if (w <= 0 || h <= 0)
        return 1;
    if (is_mem)
    {
        return duet_syscall5(SYS_GDI_ELLIPSE_FILLED, (unsigned)(unsigned long)dc, (unsigned)left, (unsigned)top,
                             (unsigned)w, (unsigned)h)
                   ? 1
                   : 0;
    }
    if (s_rop2 == GDI32_32_R2_NOP)
        return 1;
    Duet32Rect clip;
    if (gdi32_user_clip(dc, &clip))
    {
        Duet32Rect box;
        box.left = left;
        box.top = top;
        box.right = right;
        box.bottom = bottom;
        if (!gdi32_32_rect_intersect(&box, &clip))
            return 1;
    }
    GDI32_PEN_INFO pen;
    gdi32_cur_pen_info(dc, &pen);
    const int has_pen = (pen.style != GDI32_32_PS_NULL) ? 1 : 0;
    const int has_fill = (s_cur_brush && !gdi32_is_null_brush((HBRUSH)s_cur_brush)) ? 1 : 0;
    if (!has_pen && !has_fill)
        return 1;
    {
        /* Fall back only when the first kernel primitive is refused,
         * so nothing is painted twice. */
        int first_done = 0;
        BOOL ext_ok = 1;
        if (has_fill)
        {
            ext_ok = gdi32_ext_fill(hwnd, DUET_GDI_EXT_SHAPE_ELLIPSE, left, top, w, h, (const Duet32Point*)0, 0,
                                    (HBRUSH)s_cur_brush, GDI32_ALTERNATE);
            first_done = ext_ok ? 1 : 0;
        }
        if (ext_ok && has_pen)
        {
            ext_ok = gdi32_ext_stroke(hwnd, DUET_GDI_EXT_STROKE_ELLIPSE, left, top, w, h, (const Duet32Point*)0, 0,
                                      &pen, 0u);
            if (!ext_ok && first_done)
                return 0;
        }
        if (ext_ok)
            return 1;
    }
    const COLORREF pen_col = gdi32_pen_colour();
    BOOL ok = 0;
    if (has_fill)
    {
        const COLORREF fill = gdi32_brush_colour();
        ok = gdi32_window_filled_ellipse(hwnd, left, top, w, h, fill, has_pen ? pen_col : fill);
    }
    if (!ok && has_pen)
        ok = gdi32_shape_core(SYS_GDI_ELLIPSE, hwnd, left, top, w, h, pen_col);
    if (has_pen && pen.width > 1)
    {
        /* A wide outline is one 1-px ring per pixel of width, centred
         * on the bounding box (inside it for PS_INSIDEFRAME). */
        const int n = (pen.width > GDI32_WIDE_MAX_PRIMS) ? GDI32_WIDE_MAX_PRIMS : pen.width;
        const int o = (pen.style == GDI32_32_PS_INSIDEFRAME) ? 0 : (n / 2);
        for (int k = 0; k < n; ++k)
        {
            const int d = k - o;
            if (d == 0 || w - 2 * d <= 0 || h - 2 * d <= 0)
                continue;
            ok &= gdi32_shape_core(SYS_GDI_ELLIPSE, hwnd, left + d, top + d, w - 2 * d, h - 2 * d, pen_col);
        }
    }
    return ok;
}

__declspec(dllexport) BOOL __stdcall MoveToEx(HDC dc, int x, int y, void* prev)
{
    if (gdi32_is_memdc(dc))
    {
        INT dx = x;
        INT dy = y;
        gdi32_lp_to_dp(dc, &dx, &dy);
        if (!duet_syscall4(SYS_GDI_MOVE_TO_EX, (unsigned)(unsigned long)dc, (unsigned)dx, (unsigned)dy,
                           (unsigned)(unsigned long)prev))
            return 0;
        if (prev)
        {
            /* The kernel cursor is in device units. */
            POINT* p = (POINT*)prev;
            gdi32_dp_to_lp(dc, &p->x, &p->y);
        }
        return 1;
    }
    if (prev)
    {
        POINT* p = (POINT*)prev;
        p->x = s_cur_x;
        p->y = s_cur_y;
    }
    s_cur_x = x;
    s_cur_y = y;
    return 1;
}

__declspec(dllexport) BOOL __stdcall LineTo(HDC dc, int x, int y)
{
    if (gdi32_is_memdc(dc))
    {
        INT dx = x;
        INT dy = y;
        gdi32_lp_to_dp(dc, &dx, &dy);
        return duet_syscall3(SYS_GDI_LINE_TO, (unsigned)(unsigned long)dc, (unsigned)dx, (unsigned)dy) ? 1 : 0;
    }
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    BOOL ok = 1;
    GDI32_STROKE st;
    if (gdi32_stroke_begin(&st, dc, hwnd))
    {
        Duet32Point seg[2];
        seg[0].x = s_cur_x;
        seg[0].y = s_cur_y;
        seg[1].x = x;
        seg[1].y = y;
        gdi32_lp_to_dp(dc, &seg[0].x, &seg[0].y);
        gdi32_lp_to_dp(dc, &seg[1].x, &seg[1].y);
        gdi32_stroke_polyline(&st, seg, 2, 0);
        ok = st.ok;
    }
    /* Win32 advances the current point even when the stroke draws
     * nothing, so the update is unconditional. */
    s_cur_x = x;
    s_cur_y = y;
    return ok;
}

__declspec(dllexport) BOOL __stdcall Polyline(HDC dc, const void* points, int count)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !points || count < 2)
        return 0;
    GDI32_STROKE st;
    if (!gdi32_stroke_begin(&st, dc, hwnd))
        return 1;
    const POINT* p = (const POINT*)points;
    /* Map to device space a scratch-buffer's worth at a time; each
     * chunk restarts on the previous chunk's last vertex. */
    int i = 0;
    while (i + 1 < count)
    {
        int n = count - i;
        if (n > GDI32_POLY_MAX_PTS)
            n = GDI32_POLY_MAX_PTS;
        for (int k = 0; k < n; ++k)
        {
            s_poly_pts[k].x = p[i + k].x;
            s_poly_pts[k].y = p[i + k].y;
            gdi32_lp_to_dp(dc, &s_poly_pts[k].x, &s_poly_pts[k].y);
        }
        gdi32_stroke_polyline(&st, s_poly_pts, n, 0);
        i += n - 1;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall Polygon(HDC dc, const void* points, int count)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !points || count < 2)
        return 0;
    if (s_rop2 == GDI32_32_R2_NOP)
        return 1;
    const POINT* p = (const POINT*)points;
    if (count > GDI32_POLY_MAX_PTS)
    {
        /* GAP: a polygon with more than GDI32_POLY_MAX_PTS vertices (the
         * kernel polygon primitive's vertex cap) is outlined but not
         * filled: the interior scan needs every vertex at once. */
        GDI32_STROKE tail;
        (void)Polyline(dc, points, count);
        if (gdi32_stroke_begin(&tail, dc, hwnd))
        {
            Duet32Point seg[2];
            seg[0].x = p[count - 1].x;
            seg[0].y = p[count - 1].y;
            seg[1].x = p[0].x;
            seg[1].y = p[0].y;
            gdi32_lp_to_dp(dc, &seg[0].x, &seg[0].y);
            gdi32_lp_to_dp(dc, &seg[1].x, &seg[1].y);
            gdi32_stroke_polyline(&tail, seg, 2, 0);
        }
        return 1;
    }
    for (int k = 0; k < count; ++k)
    {
        s_poly_pts[k].x = p[k].x;
        s_poly_pts[k].y = p[k].y;
        gdi32_lp_to_dp(dc, &s_poly_pts[k].x, &s_poly_pts[k].y);
    }
    /* Win32 Polygon fills with the current brush, then outlines with
     * the current pen, closing the figure. */
    if (s_cur_brush && !gdi32_is_null_brush((HBRUSH)s_cur_brush))
    {
        GDI32_TARGET tg;
        gdi32_target_init(&tg, dc, hwnd);
        gdi32_fill_polygon(&tg, s_poly_pts, count);
    }
    GDI32_STROKE st;
    if (gdi32_stroke_begin(&st, dc, hwnd))
        gdi32_stroke_polyline(&st, s_poly_pts, count, 1);
    return 1;
}

/* Keep 64-bit arc discretization out of any stack frame that inlines
 * duet_syscall6 so clang never pins EBP around SYS_GDI_LINE. */
static __attribute__((noinline)) int gdi32_arc_points(int left, int top, int right, int bottom, int xr1, int yr1,
                                                      int xr2, int yr2, Duet32Point* pts, int cap)
{
    return duet_gdi32_arc_build_points(left, top, right, bottom, xr1, yr1, xr2, yr2, pts, cap);
}

__declspec(dllexport) BOOL __stdcall Arc(HDC dc, int left, int top, int right, int bottom, int xr1, int yr1, int xr2,
                                         int yr2)
{
    const int is_mem = gdi32_is_memdc(dc);
    HWND hwnd = is_mem ? (HWND)0 : gdi32_hwnd_from_hdc(dc);
    if (!is_mem && !hwnd)
        return 0;

    gdi32_lp_rect_to_dp(dc, &left, &top, &right, &bottom);
    gdi32_lp_to_dp(dc, &xr1, &yr1);
    gdi32_lp_to_dp(dc, &xr2, &yr2);

    Duet32Point pts[DUET_GDI32_ARC_MAX_POINTS];
    const int n = gdi32_arc_points(left, top, right, bottom, xr1, yr1, xr2, yr2, pts, DUET_GDI32_ARC_MAX_POINTS);
    if (n < 2)
        return 0;

    if (is_mem)
    {
        /* Win32 Arc must not modify the DC's current position: capture and
         * restore it around the MoveToEx / LineTo segment replay. */
        const unsigned dc_u32 = gdi32_handle_u32(dc);
        POINT saved_pt = {0, 0};
        if (!duet_syscall4(SYS_GDI_MOVE_TO_EX, dc_u32, (unsigned)pts[0].x, (unsigned)pts[0].y,
                           (unsigned)(unsigned long)&saved_pt))
            return 0;
        BOOL ok = 1;
        for (int i = 1; i < n; ++i)
        {
            if (!duet_syscall3(SYS_GDI_LINE_TO, dc_u32, (unsigned)pts[i].x, (unsigned)pts[i].y))
            {
                ok = 0;
                break;
            }
        }
        (void)duet_syscall4(SYS_GDI_MOVE_TO_EX, dc_u32, (unsigned)saved_pt.x, (unsigned)saved_pt.y, 0u);
        return ok;
    }

    GDI32_STROKE st;
    if (!gdi32_stroke_begin(&st, dc, hwnd))
        return 1;
    gdi32_stroke_polyline(&st, pts, n, 0);
    return st.ok;
}

__declspec(dllexport) COLORREF __stdcall SetPixel(HDC dc, int x, int y, COLORREF colour)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return (COLORREF)-1;
    gdi32_lp_to_dp(dc, &x, &y);
    {
        /* Win32: -1 when the point is outside the clip region. The
         * kernel enforces the same region on the pixel primitive. */
        Duet32Rect clip;
        const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
        (void)gdi32_user_clip(dc, &clip);
        if (e && e->has_clip)
        {
            int n = 0;
            const Duet32Rect* r = gdi32_dc_clip_rects(e, &n);
            if (!duet_gdi32_rgnset_contains(r, n, x, y))
                return (COLORREF)-1;
        }
    }
    if (!duet_syscall4(SYS_GDI_SET_PIXEL, (unsigned)(unsigned long)hwnd, (unsigned)x, (unsigned)y, (unsigned)colour))
        return (COLORREF)-1;
    return colour;
}

static __attribute__((noinline)) int gdi32_read_1x1_bgra(unsigned bmp_u32, unsigned char out_bgra[4])
{
    return duet_syscall6(SYS_GDI_GET_DIBITS, bmp_u32, (unsigned)(unsigned long)out_bgra, 1u, (unsigned)-1, 32u, 4u);
}

__declspec(dllexport) COLORREF __stdcall GetPixel(HDC dc, int x, int y)
{
    if (!gdi32_is_memdc(dc))
    {
        /* A window's client area exists as the compositor's display
         * list; the kernel evaluates that list at one pixel and
         * returns what it composes there (CLR_INVALID outside the
         * client area). */
        HWND hwnd = gdi32_hwnd_from_hdc(dc);
        DuetGdiExtGetPixel a;
        if (!hwnd)
            return (COLORREF)DUET_GDI32_CLR_INVALID;
        gdi32_lp_to_dp(dc, &x, &y);
        a.x = x;
        a.y = y;
        return (COLORREF)gdi32_ext(DUET_GDI_EXT_OP_GET_PIXEL, hwnd, &a, (unsigned)sizeof(a));
    }
    gdi32_lp_to_dp(dc, &x, &y);
    if (!duet_gdi32_pixel_coords_valid(x, y))
        return (COLORREF)DUET_GDI32_CLR_INVALID;

    /* Flush caller-written DIB sections before sampling, matching BitBlt. */
    gdi32_flush_dibsections();

    /* Blit the single target pixel (x, y) into a 1x1 scratch surface and
     * read it back via SYS_GDI_GET_DIBITS, bypassing s_obj_table and
     * releasing both kernel handles before returning. */
    const unsigned tmp_dc = (unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, 0u);
    if (tmp_dc == 0u)
        return (COLORREF)DUET_GDI32_CLR_INVALID;

    const unsigned tmp_bmp = (unsigned)duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, tmp_dc, 1u, 1u);
    if (tmp_bmp == 0u)
    {
        (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
        return (COLORREF)DUET_GDI32_CLR_INVALID;
    }

    COLORREF result = (COLORREF)DUET_GDI32_CLR_INVALID;
    (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, tmp_dc, tmp_bmp, 0u);

    GDI32_BITBLT_ARGS args;
    args.hdc_dst.lo = tmp_dc;
    args.hdc_dst.hi = 0u;
    args.x.lo = 0u;
    args.x.hi = 0u;
    args.y.lo = 0u;
    args.y.hi = 0u;
    args.cx.lo = 1u;
    args.cx.hi = 0u;
    args.cy.lo = 1u;
    args.cy.hi = 0u;
    args.hdc_src.lo = gdi32_handle_u32(dc);
    args.hdc_src.hi = 0u;
    args.x1.lo = (unsigned)x;
    args.x1.hi = 0u;
    args.y1.lo = (unsigned)y;
    args.y1.hi = 0u;
    args.rop.lo = 0x00CC0020u; /* SRCCOPY */
    args.rop.hi = 0u;

    if (duet_syscall1(SYS_GDI_BITBLT_DC, (unsigned)(unsigned long)&args))
    {
        unsigned char bgra[4] = {0u, 0u, 0u, 0u};
        if (gdi32_read_1x1_bgra(tmp_bmp, bgra) == 1)
            result = (COLORREF)duet_gdi32_bgra_to_colorref(bgra);
    }

    (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
    (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, tmp_bmp);
    return result;
}

/* ------------------------------------------------------------------
 * Text
 * ------------------------------------------------------------------ */

/* Text colour is DC state in Win32, so it lives here rather than in
 * a handle. Same single-DC caveat as the pen / brush. */
static COLORREF s_text_colour = 0u; /* Win32 default: black */

static unsigned gdi32_strnlen(const char* s, int len)
{
    if (!s)
        return 0;
    if (len >= 0)
        return (unsigned)len;
    unsigned n = 0;
    while (s[n])
        ++n;
    return n;
}

static __attribute__((noinline)) BOOL gdi32_text_core(unsigned target_dc, INT x, INT y, const char* text, unsigned len)
{
    return duet_syscall6(SYS_GDI_TEXT_OUT, target_dc, (unsigned)x, (unsigned)y, (unsigned)(unsigned long)text, len,
                         (unsigned)s_text_colour)
               ? 1
               : 0;
}

static unsigned gdi32_text_target(HDC dc)
{
    if (gdi32_is_memdc(dc))
        return (unsigned)(unsigned long)dc;
    return (unsigned)(unsigned long)gdi32_hwnd_from_hdc(dc);
}

static void gdi32_font_metrics(unsigned target_dc, int* out_w, int* out_h, int* out_ascent)
{
    unsigned char tm[60];
    duet_gdi32_zero_bytes(tm, (unsigned)sizeof(tm));
    if (duet_syscall2(SYS_GDI_GET_TEXT_METRICS, target_dc, (unsigned)(unsigned long)tm))
    {
        const int h = (int)gdi32_rd32(tm + 0);
        const int asc = (int)gdi32_rd32(tm + 4);
        const int w = (int)gdi32_rd32(tm + 20);
        if (w > 0 && h > 0)
        {
            *out_w = w;
            *out_h = h;
            *out_ascent = (asc > 0) ? asc : h;
            return;
        }
    }
    *out_w = 8;
    *out_h = 8;
    *out_ascent = 8;
}

/* Bytes one SYS_GDI_TEXT_OUT accepts (the kernel's
 * kGdiTextOutSyscallMax); longer runs are issued in chunks so nothing
 * is silently truncated. */
#define GDI32_TEXT_CHUNK 255u
/* Widest glyph cell the kernel's text primitive scales to. */
#define GDI32_TEXT_MAX_CELL 256

/* LOGFONT of the font selected into `dc`, or NULL when none is known. */
static const Duet32LogFontW* gdi32_dc_font(HDC dc)
{
    const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    if (!e || e->font == 0u)
        return (const Duet32LogFontW*)0;
    const int idx = duet_gdi32_obj_find_slot(&s_obj_table, e->font);
    if (idx < 0 || s_obj_table.entries[idx].kind != DUET_GDI32_OBJ_FONT)
        return (const Duet32LogFontW*)0;
    return &s_obj_table.entries[idx].data.font;
}

/* Solid device rect in `colour` on either kind of DC. A memory DC has
 * no colour-taking fill, so a transient kernel brush is selected for
 * one SYS_GDI_PAT_BLT and the previous brush put back. */
static void gdi32_text_fill(HDC dc, unsigned target, INT l, INT t, INT r, INT b, COLORREF colour)
{
    if (l >= r || t >= b)
        return;
    if (!gdi32_is_memdc(dc))
    {
        GDI32_TARGET tg;
        gdi32_target_init(&tg, dc, (HWND)(unsigned long)target);
        (void)gdi32_emit_fill(&tg, l, t, r, b, colour);
        return;
    }
    const unsigned kb = (unsigned)duet_syscall1(SYS_GDI_CREATE_SOLID_BRUSH, (unsigned)colour);
    if (kb == 0u)
        return;
    const unsigned prev = (unsigned)duet_syscall3(SYS_GDI_SELECT_OBJECT, target, kb, 0u);
    if (prev != kb)
    {
        (void)duet_syscall5(SYS_GDI_PAT_BLT, target, (unsigned)l, (unsigned)t, (unsigned)(r - l), (unsigned)(b - t));
        if (prev != 0u)
            (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, target, prev, 0u);
    }
    (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, kb);
}

/* Glyph advance on `dc`: the selected font's lfWidth on a window DC
 * (the kernel scales the cell to it), else the kernel font's own
 * advance `metric_w`. */
static int gdi32_text_cell_w(HDC dc, int metric_w)
{
    if (!gdi32_is_memdc(dc))
    {
        const Duet32LogFontW* lf = gdi32_dc_font(dc);
        int w = lf ? lf->lfWidth : 0;
        if (w < 0)
            w = (w == (-2147483647 - 1)) ? 0 : -w;
        if (w > GDI32_TEXT_MAX_CELL)
            w = GDI32_TEXT_MAX_CELL;
        if (w > 0)
            return w;
    }
    return metric_w;
}

/* Draw one run at a device position. On a window DC a run that needs
 * more than the plain TextOut primitive (an opaque background,
 * underline / strikeout, an lfWidth advance, an lfEscapement angle or
 * more than GDI32_TEXT_CHUNK characters) is one kernel text
 * primitive, clipped per pixel like every other window primitive.
 *
 * GAP: when the kernel refuses that primitive (payload pool full for
 * this paint cycle, or a run over DUET_GDI_EXT_TEXT_MAX_LEN bytes) the
 * run is drawn horizontally at the kernel font's own advance: the
 * background cell and the underline / strikeout as fills, the glyphs
 * in chunks. Memory DCs always take that route (their background
 * comes from the kernel). */
static BOOL gdi32_text_run(HDC dc, unsigned target, INT x, INT y, const char* text, unsigned len)
{
    if (len == 0u)
        return gdi32_text_core(target, x, y, text, 0u);
    const int is_mem = gdi32_is_memdc(dc);
    const Duet32LogFontW* lf = gdi32_dc_font(dc);
    const int underline = (lf && lf->lfUnderline) ? 1 : 0;
    const int strike = (lf && lf->lfStrikeOut) ? 1 : 0;
    const int opaque = (!is_mem && s_bk_mode == GDI32_BKMODE_OPAQUE) ? 1 : 0;
    Duet32Rect clip;
    const int has_clip = is_mem ? 0 : gdi32_user_clip(dc, &clip);

    int cw = 8;
    int ch = 8;
    int asc = 8;
    const int esc = (lf && !is_mem) ? lf->lfEscapement : 0;
    const int wide = (!is_mem && gdi32_text_cell_w(dc, 0) > 0) ? 1 : 0;
    if (underline || strike || opaque || has_clip || wide || esc != 0 || len > GDI32_TEXT_CHUNK)
        gdi32_font_metrics(target, &cw, &ch, &asc);
    if (!is_mem && !has_clip && (underline || strike || opaque || wide || esc != 0 || len > GDI32_TEXT_CHUNK) &&
        len <= DUET_GDI_EXT_TEXT_MAX_LEN && ch <= GDI32_TEXT_MAX_CELL)
    {
        DuetGdiExtText a;
        duet_gdi32_zero_bytes(&a, (unsigned)sizeof(a));
        a.text = gdi32_ext_ptr(text);
        a.x = x;
        a.y = y;
        a.len = len;
        a.colorref = (unsigned)s_text_colour;
        a.bk_colorref = (unsigned)s_bk_colour;
        a.flags = (opaque ? DUET_GDI_EXT_TEXT_OPAQUE : 0u) | (underline ? DUET_GDI_EXT_TEXT_UNDERLINE : 0u) |
                  (strike ? DUET_GDI_EXT_TEXT_STRIKEOUT : 0u);
        a.cell_w = (unsigned)gdi32_text_cell_w(dc, cw);
        a.cell_h = (unsigned)ch;
        a.escapement = esc;
        a.rop2 = (unsigned)GDI32_32_R2_COPYPEN; /* Win32 text ignores the DC's ROP2 */
        if (gdi32_ext(DUET_GDI_EXT_OP_TEXT, (HWND)(unsigned long)target, &a, (unsigned)sizeof(a)))
            return 1;
    }
    const unsigned max_chars = 2147483647u / (unsigned)cw;
    const int text_w = (len <= max_chars) ? (int)(len * (unsigned)cw) : 2147483647;
    const INT right = gdi32_32_add_sat(x, text_w);
    const INT bottom = gdi32_32_add_sat(y, ch);
    if (has_clip)
    {
        Duet32Rect box;
        box.left = x;
        box.top = y;
        box.right = right;
        box.bottom = bottom;
        if (!gdi32_32_rect_intersect(&box, &clip))
            return 1;
    }
    if (opaque)
        gdi32_text_fill(dc, target, x, y, right, bottom, s_bk_colour);

    BOOL ok = 1;
    for (unsigned off = 0u; off < len; off += GDI32_TEXT_CHUNK)
    {
        const unsigned n = (len - off > GDI32_TEXT_CHUNK) ? GDI32_TEXT_CHUNK : (len - off);
        const int dx = (off <= max_chars) ? (int)(off * (unsigned)cw) : 2147483647;
        ok &= gdi32_text_core(target, gdi32_32_add_sat(x, dx), y, text + off, n);
    }

    if (underline || strike)
    {
        const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
        const COLORREF col = is_mem ? (COLORREF)(e ? e->text_colour : 0u) : s_text_colour;
        const int thick = (ch >= 32) ? (ch / 16) : 1;
        if (underline)
        {
            INT uy = gdi32_32_add_sat(y, asc + 1);
            if (uy > bottom - thick)
                uy = bottom - thick;
            gdi32_text_fill(dc, target, x, uy, right, uy + thick, col);
        }
        if (strike)
        {
            const INT sy = gdi32_32_add_sat(y, asc - asc / 3);
            gdi32_text_fill(dc, target, x, sy, right, sy + thick, col);
        }
    }
    return ok;
}

static __attribute__((noinline)) void gdi32_compute_text_pos(unsigned align, int anchor_x, int anchor_y, int text_w,
                                                             int text_h, int ascent, int* out_x, int* out_y)
{
    duet_gdi32_apply_text_align(align, anchor_x, anchor_y, text_w, text_h, ascent, out_x, out_y);
}

static BOOL gdi32_text_aligned(HDC dc, unsigned target, int x, int y, const char* text, unsigned len)
{
    unsigned align = duet_gdi32_dc_get_text_align(&s_dc_states, gdi32_handle_u32(dc));
    if (align == DUET_GDI32_GDI_ERROR)
        align = 0u;

    int cw = 8;
    int ch = 8;
    int asc = 8;
    int text_w = 0;
    if (align != 0u)
    {
        gdi32_font_metrics(target, &cw, &ch, &asc);
        cw = gdi32_text_cell_w(dc, cw);
        const unsigned max_chars = (cw > 0) ? (2147483647u / (unsigned)cw) : 0u;
        text_w = (len <= max_chars) ? (int)(len * (unsigned)cw) : 2147483647;
    }

    /* Everything below is in device units: the caller's logical anchor
     * (or the logical current point) is mapped once, here. */
    int anchor_x = x;
    int anchor_y = y;
    const int update_cp = ((align & DUET_GDI32_TA_UPDATECP) != 0u) ? 1 : 0;
    if (update_cp)
    {
        if (gdi32_is_memdc(dc))
        {
            POINT cp = {0, 0};
            if (duet_syscall4(SYS_GDI_MOVE_TO_EX, gdi32_handle_u32(dc), 0u, 0u, (unsigned)(unsigned long)&cp))
            {
                anchor_x = cp.x;
                anchor_y = cp.y;
            }
        }
        else
        {
            anchor_x = s_cur_x;
            anchor_y = s_cur_y;
            gdi32_lp_to_dp(dc, &anchor_x, &anchor_y);
        }
    }
    else
    {
        gdi32_lp_to_dp(dc, &anchor_x, &anchor_y);
    }

    int draw_x = anchor_x;
    int draw_y = anchor_y;
    if (align != 0u)
        gdi32_compute_text_pos(align, anchor_x, anchor_y, text_w, ch, asc, &draw_x, &draw_y);

    const BOOL ok = gdi32_text_run(dc, target, draw_x, draw_y, text, len);
    if (update_cp)
    {
        int next_x = anchor_x;
        if (ok)
        {
            const unsigned horz = align & DUET_GDI32_TA_HORZ_MASK;
            if (horz == DUET_GDI32_TA_LEFT)
                next_x = duet_gdi32_clamp_i32((long long)anchor_x + (long long)text_w);
            else if (horz == DUET_GDI32_TA_RIGHT)
                next_x = draw_x;
        }
        if (gdi32_is_memdc(dc))
            (void)duet_syscall4(SYS_GDI_MOVE_TO_EX, gdi32_handle_u32(dc), (unsigned)next_x, (unsigned)anchor_y, 0u);
        else
        {
            s_cur_x = next_x;
            s_cur_y = anchor_y;
            gdi32_dp_to_lp(dc, &s_cur_x, &s_cur_y);
        }
    }
    return ok;
}

__declspec(dllexport) BOOL __stdcall TextOutA(HDC dc, int x, int y, const char* text, int len)
{
    const unsigned target = gdi32_text_target(dc);
    if (!target || !text)
        return 0;
    return gdi32_text_aligned(dc, target, x, y, text, gdi32_strnlen(text, len));
}

__declspec(dllexport) BOOL __stdcall TextOutW(HDC dc, int x, int y, const wchar_t16* text, int len)
{
    const unsigned target = gdi32_text_target(dc);
    if (!target || !text)
        return 0;
    char buf[256];
    const unsigned cap = sizeof(buf) - 1;
    const unsigned limit = (len < 0) ? cap : ((unsigned)len < cap ? (unsigned)len : cap);
    unsigned n = 0;
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        buf[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    buf[n] = '\0';
    return gdi32_text_aligned(dc, target, x, y, buf, n);
}

/* DrawText — multi-line word wrapping (DT_WORDBREAK), horizontal/vertical
 * alignment (DT_CENTER, DT_RIGHT, DT_VCENTER, DT_BOTTOM), and rect
 * measurement (DT_CALCRECT). */
#define GDI32_DT_CENTER 0x00000001u
#define GDI32_DT_RIGHT 0x00000002u
#define GDI32_DT_VCENTER 0x00000004u
#define GDI32_DT_BOTTOM 0x00000008u
#define GDI32_DT_WORDBREAK 0x00000010u
#define GDI32_DT_SINGLELINE 0x00000020u
#define GDI32_DT_CALCRECT 0x00000400u
#define GDI32_DT_MAX_LINES 64

static INT gdi32_draw_text_layout(HDC dc, unsigned target, const char* text, unsigned len, RECT* rc, UINT format)
{
    int cw = 8, ch = 8, asc = 8;
    if (target)
        gdi32_font_metrics(target, &cw, &ch, &asc);
    if (cw <= 0)
        cw = 8;
    if (ch <= 0)
        ch = 8;
    (void)asc;

    unsigned line_starts[GDI32_DT_MAX_LINES];
    unsigned line_lens[GDI32_DT_MAX_LINES];
    int line_count = 0;

    const int rc_w = rc->right - rc->left;
    const int rc_h = rc->bottom - rc->top;
    const int single_line = ((format & GDI32_DT_SINGLELINE) != 0u) ? 1 : 0;
    const int word_break = (!single_line && (format & GDI32_DT_WORDBREAK) != 0u && rc_w > 0) ? 1 : 0;
    const unsigned max_chars = word_break ? ((rc_w >= cw) ? (unsigned)(rc_w / cw) : 1u) : 0xFFFFFFFFu;

    if (len == 0u)
    {
        line_starts[0] = 0u;
        line_lens[0] = 0u;
        line_count = 1;
    }
    else if (single_line)
    {
        line_starts[0] = 0u;
        line_lens[0] = len;
        line_count = 1;
    }
    else
    {
        unsigned pos = 0u;
        while (pos < len && line_count < GDI32_DT_MAX_LINES)
        {
            unsigned line_start = pos;
            unsigned hard_end = pos;
            while (hard_end < len && text[hard_end] != '\n' && text[hard_end] != '\r')
                ++hard_end;
            unsigned seg_len = hard_end - line_start;
            if (word_break && seg_len > max_chars)
            {
                unsigned cut = max_chars;
                unsigned last_sp = 0u;
                int found_sp = 0;
                for (unsigned k = 0u; k <= cut && k < seg_len; ++k)
                {
                    if (text[line_start + k] == ' ' || text[line_start + k] == '\t')
                    {
                        last_sp = k;
                        found_sp = 1;
                    }
                }
                unsigned emit_len = (found_sp && last_sp > 0u) ? last_sp : cut;
                while (emit_len > 0u &&
                       (text[line_start + emit_len - 1u] == ' ' || text[line_start + emit_len - 1u] == '\t'))
                    --emit_len;
                line_starts[line_count] = line_start;
                line_lens[line_count] = emit_len;
                ++line_count;
                pos = line_start + ((found_sp && last_sp > 0u) ? last_sp : cut);
                while (pos < hard_end && (text[pos] == ' ' || text[pos] == '\t'))
                    ++pos;
                if (pos == hard_end)
                {
                    if (pos < len && text[pos] == '\r')
                        ++pos;
                    if (pos < len && text[pos] == '\n')
                        ++pos;
                }
            }
            else
            {
                line_starts[line_count] = line_start;
                line_lens[line_count] = seg_len;
                ++line_count;
                pos = hard_end;
                if (pos < len && text[pos] == '\r')
                    ++pos;
                if (pos < len && text[pos] == '\n')
                    ++pos;
            }
        }
        if (line_count == 0)
        {
            line_starts[0] = 0u;
            line_lens[0] = 0u;
            line_count = 1;
        }
    }

    int max_w = 0;
    for (int i = 0; i < line_count; ++i)
    {
        const int lw = (int)line_lens[i] * cw;
        if (lw > max_w)
            max_w = lw;
    }
    const int total_h = line_count * ch;

    if ((format & GDI32_DT_CALCRECT) != 0u)
    {
        rc->right = rc->left + max_w;
        rc->bottom = rc->top + total_h;
        return total_h;
    }

    if (!target)
        return 0;

    int base_y = rc->top;
    if ((format & GDI32_DT_BOTTOM) != 0u)
        base_y = rc->bottom - total_h;
    else if ((format & GDI32_DT_VCENTER) != 0u)
        base_y = rc->top + (rc_h - total_h) / 2;

    for (int i = 0; i < line_count; ++i)
    {
        if (line_lens[i] == 0u)
            continue;
        const int lw = (int)line_lens[i] * cw;
        int x = rc->left;
        if ((format & GDI32_DT_RIGHT) != 0u)
            x = rc->right - lw;
        else if ((format & GDI32_DT_CENTER) != 0u)
            x = rc->left + (rc_w - lw) / 2;
        const int y = base_y + i * ch;
        (void)gdi32_text_run(dc, target, x, y, text + line_starts[i], line_lens[i]);
    }
    return total_h;
}

__declspec(dllexport) INT __stdcall DrawTextA(HDC dc, const char* text, int len, void* rect, UINT format)
{
    if (!text || !rect)
        return 0;
    const unsigned target = gdi32_text_target(dc);
    if (!target && (format & GDI32_DT_CALCRECT) == 0u)
        return 0;
    RECT* rc = (RECT*)rect;
    RECT dev;
    if ((format & GDI32_DT_CALCRECT) == 0u)
    {
        /* Drawing happens in device units; DT_CALCRECT measures in place. */
        dev.left = rc->left;
        dev.top = rc->top;
        dev.right = rc->right;
        dev.bottom = rc->bottom;
        gdi32_lp_rect_to_dp(dc, &dev.left, &dev.top, &dev.right, &dev.bottom);
        rc = &dev;
    }
    return gdi32_draw_text_layout(dc, target, text, gdi32_strnlen(text, len), rc, format);
}

__declspec(dllexport) INT __stdcall DrawTextW(HDC dc, const wchar_t16* text, int len, void* rect, UINT format)
{
    if (!text || !rect)
        return 0;
    const unsigned target = gdi32_text_target(dc);
    if (!target && (format & GDI32_DT_CALCRECT) == 0u)
        return 0;
    char buf[512];
    const unsigned cap = (unsigned)sizeof(buf) - 1u;
    const unsigned limit = (len < 0) ? cap : ((unsigned)len < cap ? (unsigned)len : cap);
    unsigned n = 0u;
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        buf[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    buf[n] = '\0';
    RECT* rc = (RECT*)rect;
    RECT dev;
    if ((format & GDI32_DT_CALCRECT) == 0u)
    {
        dev.left = rc->left;
        dev.top = rc->top;
        dev.right = rc->right;
        dev.bottom = rc->bottom;
        gdi32_lp_rect_to_dp(dc, &dev.left, &dev.top, &dev.right, &dev.bottom);
        rc = &dev;
    }
    return gdi32_draw_text_layout(dc, target, buf, n, rc, format);
}

__declspec(dllexport) COLORREF __stdcall SetTextColor(HDC dc, COLORREF colour)
{
    if (gdi32_is_memdc(dc))
    {
        /* The kernel owns a memory DC's text colour; keep a copy for the
         * underline / strikeout rules gdi32_text_run draws itself. */
        GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
        if (e)
            e->text_colour = (unsigned)colour & 0x00FFFFFFu;
        return (COLORREF)(unsigned)duet_syscall2(SYS_GDI_SET_TEXT_COLOR, (unsigned)(unsigned long)dc, (unsigned)colour);
    }
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (hwnd)
        (void)duet_syscall2(SYS_GDI_SET_TEXT_COLOR, (unsigned)(unsigned long)hwnd, (unsigned)colour);
    COLORREF prev = s_text_colour;
    s_text_colour = colour;
    return prev;
}

__declspec(dllexport) COLORREF __stdcall SetBkColor(HDC dc, COLORREF colour)
{
    if (gdi32_is_memdc(dc))
    {
        return (COLORREF)(unsigned)duet_syscall2(SYS_GDI_SET_BK_COLOR, (unsigned)(unsigned long)dc, (unsigned)colour);
    }
    /* Window DCs: the colour OPAQUE mode paints behind text runs, in
     * the gaps of styled pens and under hatch lines. */
    COLORREF prev = s_bk_colour;
    s_bk_colour = colour;
    return prev;
}

/* Memory DCs keep TRANSPARENT / OPAQUE in the kernel
 * (SYS_GDI_SET_BK_MODE); window DCs keep it in s_bk_mode, which
 * gdi32_text_run, gdi32_stroke_polyline and gdi32_fill_brush honour.
 * Returns the previous mode, or 0 for a bad DC or mode. */
__declspec(dllexport) INT __stdcall SetBkMode(HDC dc, int mode)
{
    if (gdi32_is_memdc(dc))
    {
        const int prev_mode = duet_syscall2(SYS_GDI_SET_BK_MODE, (unsigned)(unsigned long)dc, (unsigned)mode);
        if (prev_mode != 0 && (mode == GDI32_BKMODE_TRANSPARENT || mode == GDI32_BKMODE_OPAQUE))
        {
            GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
            if (e)
                e->bk_mode = mode;
        }
        return prev_mode;
    }
    if (!gdi32_hwnd_from_hdc(dc) || (mode != GDI32_BKMODE_TRANSPARENT && mode != GDI32_BKMODE_OPAQUE))
        return 0;
    const int prev = s_bk_mode;
    s_bk_mode = mode;
    return prev;
}

__declspec(dllexport) UINT __stdcall SetTextAlign(HDC dc, UINT mode)
{
    if (!gdi32_is_valid_dc(dc))
        return (UINT)DUET_GDI32_GDI_ERROR;
    return (UINT)duet_gdi32_dc_set_text_align(&s_dc_states, gdi32_handle_u32(dc), (unsigned)mode);
}

__declspec(dllexport) UINT __stdcall GetTextAlign(HDC dc)
{
    if (!gdi32_is_valid_dc(dc))
        return (UINT)DUET_GDI32_GDI_ERROR;
    return (UINT)duet_gdi32_dc_get_text_align(&s_dc_states, gdi32_handle_u32(dc));
}

/* The mode is applied to every draw call's coordinates by
 * gdi32_lp_to_dp (which also documents what is not mapped). */
__declspec(dllexport) INT __stdcall SetMapMode(HDC dc, int mode)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    /* Entering MM_ANISOTROPIC keeps the scale in force; entering
     * MM_ISOTROPIC starts from Win32's default for it, the MM_LOMETRIC
     * scale (0.1 mm per unit, y up). */
    Gdi32_32Axis ax_x;
    Gdi32_32Axis ax_y;
    gdi32_dc_axis(dc, 0, &ax_x);
    gdi32_dc_axis(dc, 1, &ax_y);
    const int needs_ext = (mode == DUET_GDI32_MM_ANISOTROPIC || mode == DUET_GDI32_MM_ISOTROPIC) ? 1 : 0;
    Gdi32_32DcXform* xf = needs_ext ? gdi32_dc_xform_mut(dc) : (Gdi32_32DcXform*)0;
    if (needs_ext && !xf)
        return 0; /* no per-DC slot left for the extents */
    const int prev = duet_gdi32_dc_set_map_mode(&s_dc_states, gdi32_handle_u32(dc), mode);
    if (prev == 0 || prev == mode)
        return prev;
    if (mode == DUET_GDI32_MM_ANISOTROPIC)
    {
        xf->win_ext_x = ax_x.win_ext;
        xf->vp_ext_x = ax_x.vp_ext;
        xf->win_ext_y = ax_y.win_ext;
        xf->vp_ext_y = ax_y.vp_ext;
    }
    else if (mode == DUET_GDI32_MM_ISOTROPIC)
    {
        int num = 1;
        int den = 1;
        (void)gdi32_32_map_scale(DUET_GDI32_MM_LOMETRIC, &num, &den);
        xf->win_ext_x = den;
        xf->win_ext_y = den;
        xf->vp_ext_x = num;
        xf->vp_ext_y = -num;
    }
    return prev;
}

__declspec(dllexport) INT __stdcall GetMapMode(HDC dc)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    return duet_gdi32_dc_get_map_mode(&s_dc_states, gdi32_handle_u32(dc));
}

/* ------------------------------------------------------------------
 * Queries + the blit / DIB family
 * ------------------------------------------------------------------ */

#define HORZRES 8
#define VERTRES 10
#define BITSPIXEL 12
#define PLANES 14
#define NUMCOLORS 24

/* SM_CXSCREEN / SM_CYSCREEN selectors for SYS_WIN_GET_METRIC. */
#define SM_CXSCREEN 0
#define SM_CYSCREEN 1

__declspec(dllexport) INT __stdcall GetDeviceCaps(HDC dc, int index)
{
    (void)dc;
    switch (index)
    {
    case HORZRES:
        /* Ask the window manager rather than baking in a guess, so
         * this stays honest against the real framebuffer. */
        return duet_syscall1(91 /* SYS_WIN_GET_METRIC */, SM_CXSCREEN);
    case VERTRES:
        return duet_syscall1(91 /* SYS_WIN_GET_METRIC */, SM_CYSCREEN);
    case BITSPIXEL:
        return 32;
    case PLANES:
        return 1;
    case NUMCOLORS:
        return -1; /* true colour */
    default:
        return 0;
    }
}

static INT gdi32_get_dc_brush_object(int cb, void* out)
{
    Duet32LogBrush lb;
    lb.lbStyle = DUET_GDI32_BS_SOLID;
    lb.lbColor = (unsigned int)s_dc_brush_colour;
    lb.lbHatch = 0u;
    return duet_gdi32_obj_copy_out(&lb, (unsigned int)sizeof(lb), cb, out);
}

__declspec(dllexport) INT __stdcall GetObjectA(HGDIOBJ obj, int cb, void* out)
{
    if (gdi32_handle_u32(obj) == DUET_GDI32_STOCK_DC_BRUSH)
        return gdi32_get_dc_brush_object(cb, out);
    return duet_gdi32_obj_get_a(&s_obj_table, gdi32_handle_u32(obj), cb, out);
}

__declspec(dllexport) INT __stdcall GetObjectW(HGDIOBJ obj, int cb, void* out)
{
    if (gdi32_handle_u32(obj) == DUET_GDI32_STOCK_DC_BRUSH)
        return gdi32_get_dc_brush_object(cb, out);
    return duet_gdi32_obj_get_w(&s_obj_table, gdi32_handle_u32(obj), cb, out);
}

static unsigned gdi32_blit_dst_handle(HDC dst)
{
    if (gdi32_is_memdc(dst))
        return (unsigned)(unsigned long)dst;
    return (unsigned)(unsigned long)gdi32_hwnd_from_hdc(dst);
}

#define GDI32_ROP_SRCCOPY 0x00CC0020u
/* The most pixels one SYS_GDI_BITBLT_DC accepts (the kernel's kWinBlitMaxPx). */
#define GDI32_BLIT_MAX_PX 65536u

static __attribute__((noinline)) int gdi32_get_dibits_sys(HBITMAP bmp, void* bits, int w, int h, unsigned fmt,
                                                          unsigned bytes);

/* One SRCCOPY kernel blit: `dst` is a memory DC or an HWND, `src` a memory DC. */
static __attribute__((noinline)) BOOL gdi32_bitblt_sys(unsigned dst, int x, int y, int w, int h, unsigned src, int sx,
                                                       int sy)
{
    GDI32_BITBLT_ARGS args;
    args.hdc_dst.lo = dst;
    args.hdc_dst.hi = 0u;
    args.x.lo = (unsigned)x;
    args.x.hi = 0u;
    args.y.lo = (unsigned)y;
    args.y.hi = 0u;
    args.cx.lo = (unsigned)w;
    args.cx.hi = 0u;
    args.cy.lo = (unsigned)h;
    args.cy.hi = 0u;
    args.hdc_src.lo = src;
    args.hdc_src.hi = 0u;
    args.x1.lo = (unsigned)sx;
    args.x1.hi = 0u;
    args.y1.lo = (unsigned)sy;
    args.y1.hi = 0u;
    args.rop.lo = GDI32_ROP_SRCCOPY;
    args.rop.hi = 0u;
    return duet_syscall1(SYS_GDI_BITBLT_DC, (unsigned)(unsigned long)&args) ? 1 : 0;
}

/* One SRCCOPY kernel stretch, same handle rules as gdi32_bitblt_sys. */
static __attribute__((noinline)) BOOL gdi32_stretch_sys(unsigned dst, int x, int y, int w, int h, unsigned src, int sx,
                                                        int sy, int sw, int sh)
{
    GDI32_STRETCHBLT_ARGS args;
    args.hdc_dst.lo = dst;
    args.hdc_dst.hi = 0u;
    args.dst_x.lo = (unsigned)x;
    args.dst_x.hi = 0u;
    args.dst_y.lo = (unsigned)y;
    args.dst_y.hi = 0u;
    args.dst_w.lo = (unsigned)w;
    args.dst_w.hi = 0u;
    args.dst_h.lo = (unsigned)h;
    args.dst_h.hi = 0u;
    args.hdc_src.lo = src;
    args.hdc_src.hi = 0u;
    args.src_x.lo = (unsigned)sx;
    args.src_x.hi = 0u;
    args.src_y.lo = (unsigned)sy;
    args.src_y.hi = 0u;
    args.src_w.lo = (unsigned)sw;
    args.src_w.hi = 0u;
    args.src_h.lo = (unsigned)sh;
    args.src_h.hi = 0u;
    args.rop.lo = GDI32_ROP_SRCCOPY;
    args.rop.hi = 0u;
    return duet_syscall1(SYS_GDI_STRETCH_BLT_DC, (unsigned)(unsigned long)&args) ? 1 : 0;
}

/* Clip a blit's destination rect to `bounds`, moving the source origin
 * with it. Returns 0 when nothing is left. */
static int gdi32_clip_blit(int* x, int* y, int* w, int* h, int* sx, int* sy, const Duet32Rect* bounds)
{
    Duet32Rect rc;
    rc.left = *x;
    rc.top = *y;
    rc.right = gdi32_32_add_sat(*x, *w);
    rc.bottom = gdi32_32_add_sat(*y, *h);
    if (!gdi32_32_rect_intersect(&rc, bounds))
        return 0;
    *sx = gdi32_32_add_sat(*sx, rc.left - *x);
    *sy = gdi32_32_add_sat(*sy, rc.top - *y);
    *x = rc.left;
    *y = rc.top;
    *w = rc.right - rc.left;
    *h = rc.bottom - rc.top;
    return 1;
}

/* Size of the bitmap selected into memory DC `dc`, when this DLL saw
 * the SelectObject and still holds the bitmap's metadata. */
static int gdi32_memdc_size(HDC dc, Duet32Rect* out)
{
    const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
    if (!e || e->bitmap == 0u)
        return 0;
    const int idx = duet_gdi32_obj_find_slot(&s_obj_table, e->bitmap);
    if (idx < 0 || s_obj_table.entries[idx].kind != DUET_GDI32_OBJ_BITMAP)
        return 0;
    const int bh = s_obj_table.entries[idx].data.bmp.dib.dsBm.bmHeight;
    out->left = 0;
    out->top = 0;
    out->right = s_obj_table.entries[idx].data.bmp.dib.dsBm.bmWidth;
    out->bottom = (bh < 0) ? -bh : bh;
    return (out->right > 0 && out->bottom > 0) ? 1 : 0;
}

/* BitBlt with any ternary raster op, composed in this DLL because the
 * kernel blit is SRCCOPY-only. Works in strips of at most
 * GDI32_BLIT_MAX_PX pixels: the source and (when the op reads it) the
 * destination strip are copied into a scratch surface and read back,
 * combined per pixel with the selected brush colour as the pattern,
 * and the result blitted to the destination.
 *
 * `dst` must be a memory DC whenever the op reads the destination;
 * `src` must be a memory DC whenever the op reads the source. */
static BOOL gdi32_bitblt_rop(HDC dst, unsigned dst_h, int x, int y, int w, int h, HDC src, int sx, int sy, DWORD rop)
{
    const int use_src = gdi32_32_rop3_uses_src((unsigned)rop);
    const int use_dst = gdi32_32_rop3_uses_dst((unsigned)rop);
    const int dst_is_mem = gdi32_is_memdc(dst);
    if ((use_src && !gdi32_is_memdc(src)) || (use_dst && !dst_is_mem))
        return 0;
    if (dst_is_mem)
    {
        /* The kernel rejects a destination read that leaves the
         * surface, so clip to it first when its size is known. */
        Duet32Rect surf;
        if (gdi32_memdc_size(dst, &surf) && !gdi32_clip_blit(&x, &y, &w, &h, &sx, &sy, &surf))
            return 1;
    }
    if (w <= 0 || h <= 0 || (unsigned)w > GDI32_BLIT_MAX_PX)
        return 0;
    int rows_per = (int)(GDI32_BLIT_MAX_PX / (unsigned)w);
    if (rows_per > h)
        rows_per = h;
    const unsigned bytes = (unsigned)w * (unsigned)rows_per * 4u;

    /* Pattern operand: the selected brush as a BGRA pixel. Win32's
     * default brush is WHITE_BRUSH. */
    unsigned pat = 0u;
    if (gdi32_32_rop3_uses_pat((unsigned)rop))
    {
        const unsigned pat_ref = s_cur_brush ? (unsigned)gdi32_resolve_brush_colour((HBRUSH)s_cur_brush) : 0x00FFFFFFu;
        pat = ((pat_ref & 0xFFu) << 16) | (pat_ref & 0xFF00u) | ((pat_ref >> 16) & 0xFFu);
    }

    const unsigned tmp_dc = (unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, 0u);
    const unsigned tmp_bmp =
        tmp_dc ? (unsigned)duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, tmp_dc, (unsigned)w, (unsigned)rows_per) : 0u;
    const unsigned buf_s = tmp_bmp
                               ? (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                         GDI32_PAGE_READWRITE, 0u)
                               : 0u;
    const unsigned buf_d = (buf_s && use_dst)
                               ? (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                         GDI32_PAGE_READWRITE, 0u)
                               : 0u;
    BOOL ok = (buf_s != 0u && (!use_dst || buf_d != 0u)) ? 1 : 0;
    if (ok)
    {
        unsigned* ps = (unsigned*)(unsigned long)buf_s;
        const unsigned* pd = (const unsigned*)(unsigned long)buf_d;
        const HBITMAP tb = (HBITMAP)(unsigned long)tmp_bmp;
        (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, tmp_dc, tmp_bmp, 0u);
        for (int row0 = 0; row0 < h && ok; row0 += rows_per)
        {
            const int n = (h - row0 < rows_per) ? (h - row0) : rows_per;
            if (use_src)
                ok = (gdi32_bitblt_sys(tmp_dc, 0, 0, w, n, gdi32_handle_u32(src), sx, sy + row0) &&
                      gdi32_get_dibits_sys(tb, ps, w, -rows_per, 32u, bytes) > 0)
                         ? 1
                         : 0;
            if (ok && use_dst)
                ok = (gdi32_bitblt_sys(tmp_dc, 0, 0, w, n, dst_h, x, y + row0) &&
                      gdi32_get_dibits_sys(tb, (void*)(unsigned long)buf_d, w, -rows_per, 32u, bytes) > 0)
                         ? 1
                         : 0;
            if (!ok)
                break;
            const unsigned px = (unsigned)w * (unsigned)n;
            for (unsigned i = 0u; i < px; ++i)
            {
                const unsigned sv = use_src ? ps[i] : 0u;
                const unsigned dv = use_dst ? pd[i] : 0u;
                ps[i] = gdi32_32_rop3_apply((unsigned)rop, pat, sv, dv) | 0xFF000000u;
            }
            ok = (gdi32_push_dibits(tb, ps, w, -rows_per, 32u, 0u) > 0 &&
                  gdi32_bitblt_sys(dst_h, x, y + row0, w, n, tmp_dc, 0, 0))
                     ? 1
                     : 0;
        }
    }
    if (buf_d)
        (void)duet_syscall3(SYS_VIRTUAL_FREE, buf_d, 0u, GDI32_MEM_RELEASE);
    if (buf_s)
        (void)duet_syscall3(SYS_VIRTUAL_FREE, buf_s, 0u, GDI32_MEM_RELEASE);
    if (tmp_dc)
        (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
    if (tmp_bmp)
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, tmp_bmp);
    return ok;
}

/* 1 when the blit has to go down as a plain SRCCOPY.
 *
 * BitBlt to a window DC takes gdi32_bitblt_rop_window first, where
 * every ternary op is applied against the composed destination.
 *
 * GAP: this is what remains when that is refused (payload pool full
 * for the paint cycle) and for StretchBlt to a window DC: an op that
 * reads both source and destination (SRCAND, SRCPAINT, SRCINVERT,
 * ...) is drawn as SRCCOPY, and DSTINVERT / PATINVERT fail. Every op
 * works on memory DCs, and ops that ignore the destination
 * (NOTSRCCOPY, MERGECOPY, PATCOPY, BLACKNESS, WHITENESS, ...) work on
 * window DCs on this path too. */
static int gdi32_rop_is_copy(HDC dst, DWORD rop)
{
    if (((rop >> 16) & 0xFFu) == 0xCCu)
        return 1;
    return (!gdi32_is_memdc(dst) && gdi32_32_rop3_uses_dst((unsigned)rop) && gdi32_32_rop3_uses_src((unsigned)rop)) ? 1
                                                                                                                    : 0;
}

/* BitBlt to a window with any ternary raster op: the kernel records
 * the source strip with the op and the selected brush, and combines
 * them with the real destination pixels at composition. `src` must be
 * a memory DC when the op reads the source. Returns 0 when the kernel
 * refuses (payload pool full for this paint cycle); nothing has been
 * drawn then unless an earlier strip of the same blit was accepted. */
static BOOL gdi32_bitblt_rop_window(HWND hwnd, int x, int y, int w, int h, HDC src, int sx, int sy, DWORD rop)
{
    const int use_src = gdi32_32_rop3_uses_src((unsigned)rop);
    DuetGdiExtBlitRop a;
    unsigned tile[64];
    unsigned long long pat = 0ull;
    if (use_src && !gdi32_is_memdc(src))
        return 0;
    if (w <= 0 || h <= 0)
        return 0;
    duet_gdi32_zero_bytes(&a, (unsigned)sizeof(a));
    a.rop3 = (unsigned)((rop >> 16) & 0xFFu);
    a.colorref = 0x00FFFFFFu; /* Win32's default brush is WHITE_BRUSH */
    if (s_cur_brush)
        gdi32_ext_brush_fields((HBRUSH)s_cur_brush, &a.colorref, &pat, &a.pat_w, &a.pat_h, tile);
    a.pattern = pat;
    a.x = x;
    a.w = (unsigned)w;
    if (!use_src)
    {
        a.y = y;
        a.h = (unsigned)h;
        return gdi32_ext(DUET_GDI_EXT_OP_BLIT_ROP, hwnd, &a, (unsigned)sizeof(a)) ? 1 : 0;
    }
    if ((unsigned)w > GDI32_BLIT_MAX_PX)
        return 0;
    int rows_per = (int)(GDI32_BLIT_MAX_PX / (unsigned)w);
    if (rows_per > h)
        rows_per = h;
    const unsigned bytes = (unsigned)w * (unsigned)rows_per * 4u;
    const unsigned tmp_dc = (unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, 0u);
    const unsigned tmp_bmp =
        tmp_dc ? (unsigned)duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, tmp_dc, (unsigned)w, (unsigned)rows_per) : 0u;
    const unsigned buf = tmp_bmp
                             ? (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                       GDI32_PAGE_READWRITE, 0u)
                             : 0u;
    BOOL ok = buf ? 1 : 0;
    if (ok)
    {
        (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, tmp_dc, tmp_bmp, 0u);
        a.pixels = (unsigned long long)buf;
        for (int row0 = 0; row0 < h && ok; row0 += rows_per)
        {
            const int n = (h - row0 < rows_per) ? (h - row0) : rows_per;
            ok = (gdi32_bitblt_sys(tmp_dc, 0, 0, w, n, gdi32_handle_u32(src), sx, sy + row0) &&
                  gdi32_get_dibits_sys((HBITMAP)(unsigned long)tmp_bmp, (void*)(unsigned long)buf, w, -rows_per, 32u,
                                       bytes) > 0)
                     ? 1
                     : 0;
            if (!ok)
                break;
            a.y = y + row0;
            a.h = (unsigned)n;
            ok = gdi32_ext(DUET_GDI_EXT_OP_BLIT_ROP, hwnd, &a, (unsigned)sizeof(a)) ? 1 : 0;
        }
    }
    if (buf)
        (void)duet_syscall3(SYS_VIRTUAL_FREE, buf, 0u, GDI32_MEM_RELEASE);
    if (tmp_dc)
        (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
    if (tmp_bmp)
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, tmp_bmp);
    return ok;
}

__declspec(dllexport) BOOL __stdcall BitBlt(HDC dst, int x, int y, int w, int h, HDC src, int sx, int sy, DWORD rop)
{
    if (w <= 0 || h <= 0)
        return 0;
    const unsigned dst_h = gdi32_blit_dst_handle(dst);
    if (!dst_h)
        return 0;
    const int dst_is_mem = gdi32_is_memdc(dst);
    gdi32_lp_to_dp(dst, &x, &y);
    Duet32Rect clip;
    if (!dst_is_mem && gdi32_user_clip(dst, &clip) && !gdi32_clip_blit(&x, &y, &w, &h, &sx, &sy, &clip))
        return 1;
    gdi32_flush_dibsections();
    if (!dst_is_mem && ((rop >> 16) & 0xFFu) != 0xCCu &&
        gdi32_bitblt_rop_window((HWND)(unsigned long)dst_h, x, y, w, h, src, sx, sy, rop))
        return 1;
    if (gdi32_rop_is_copy(dst, rop))
    {
        if (!gdi32_is_memdc(src))
            return 0;
        return gdi32_bitblt_sys(dst_h, x, y, w, h, gdi32_handle_u32(src), sx, sy);
    }
    if (!dst_is_mem && gdi32_32_rop3_uses_dst((unsigned)rop))
        return 0;
    return gdi32_bitblt_rop(dst, dst_h, x, y, w, h, src, sx, sy, rop);
}

__declspec(dllexport) BOOL __stdcall StretchBlt(HDC dst, int x, int y, int w, int h, HDC src, int sx, int sy, int sw,
                                                int sh, DWORD rop)
{
    if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0)
        return 0;
    const unsigned dst_h = gdi32_blit_dst_handle(dst);
    if (!dst_h)
        return 0;
    const int dst_is_mem = gdi32_is_memdc(dst);
    gdi32_lp_to_dp(dst, &x, &y);
    Duet32Rect clip;
    if (!dst_is_mem && gdi32_user_clip(dst, &clip))
    {
        /* Fallback clip (see gdi32_user_clip): rejected only when wholly outside. */
        Duet32Rect box;
        box.left = x;
        box.top = y;
        box.right = gdi32_32_add_sat(x, w);
        box.bottom = gdi32_32_add_sat(y, h);
        if (!gdi32_32_rect_intersect(&box, &clip))
            return 1;
    }
    gdi32_flush_dibsections();
    if (gdi32_rop_is_copy(dst, rop))
    {
        if (!gdi32_is_memdc(src))
            return 0;
        return gdi32_stretch_sys(dst_h, x, y, w, h, gdi32_handle_u32(src), sx, sy, sw, sh);
    }
    if (!dst_is_mem && gdi32_32_rop3_uses_dst((unsigned)rop))
        return 0;
    if (!gdi32_32_rop3_uses_src((unsigned)rop))
        return gdi32_bitblt_rop(dst, dst_h, x, y, w, h, (HDC)0, 0, 0, rop);
    if (!gdi32_is_memdc(src))
        return 0;
    /* Stretch into a scratch surface with the kernel's SRCCOPY stretch,
     * then apply the raster op at 1:1. */
    const unsigned tmp_dc = (unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, 0u);
    if (tmp_dc == 0u)
        return 0;
    const unsigned tmp_bmp = (unsigned)duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, tmp_dc, (unsigned)w, (unsigned)h);
    BOOL ok = 0;
    if (tmp_bmp != 0u)
    {
        (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, tmp_dc, tmp_bmp, 0u);
        if (gdi32_stretch_sys(tmp_dc, 0, 0, w, h, gdi32_handle_u32(src), sx, sy, sw, sh))
            ok = gdi32_bitblt_rop(dst, dst_h, x, y, w, h, (HDC)(unsigned long)tmp_dc, 0, 0, rop);
    }
    (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
    if (tmp_bmp != 0u)
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, tmp_bmp);
    return ok;
}

/* GAP: `section` / `offset` are ignored: the bits always live in a
 * private allocation, so a DIB created over a file mapping neither
 * starts from the mapping's contents nor writes through to it. The
 * i386 userland has no section object to map: kernel32_32's
 * CreateFileMapping hands out a handle into its own private slot
 * table and MapViewOfFile returns a private copy, and this DLL has no
 * way to reach either. Closing this needs a kernel section-mapping
 * syscall that both DLLs can use for a shared view. */
__declspec(dllexport) HBITMAP __stdcall CreateDIBSection(HDC dc, const void* bmi, UINT usage, void** bits,
                                                         HANDLE section, DWORD offset)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    (void)dc;
    (void)usage;
    (void)section;
    (void)offset;
    if (bits)
        *bits = (void*)0;
    if (!gdi32_dib_header_ex(bmi, &w, &h, &bpp, &fmt_flags))
        return (HBITMAP)0;
    const unsigned need = gdi32_dib_byte_size(w, h, bpp);
    if (need == 0u)
        return (HBITMAP)0;

    GDI32_DIBSECTION* slot = (GDI32_DIBSECTION*)0;
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        if (!g_dibsections[i].bmp)
        {
            slot = &g_dibsections[i];
            break;
        }
    }
    if (!slot)
        return (HBITMAP)0;

    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;

    const unsigned base = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, need, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                  GDI32_PAGE_READWRITE, 0u);
    if (base == 0u)
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, gdi32_handle_u32(bmp));
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, (unsigned)(unsigned long)bmp);
        return (HBITMAP)0;
    }

    slot->bmp = bmp;
    slot->bits = (void*)(unsigned long)base;
    slot->res_bytes = need;
    slot->w = w;
    slot->h = h;
    slot->bpp = bpp;
    slot->fmt_flags = fmt_flags;
    {
        const unsigned char* hdr = (const unsigned char*)bmi;
        const unsigned comp = gdi32_rd32(hdr + 16);
        const unsigned img_sz = gdi32_rd32(hdr + 20);
        const int xppm = (int)gdi32_rd32(hdr + 24);
        const int yppm = (int)gdi32_rd32(hdr + 28);
        const unsigned clr_used = gdi32_rd32(hdr + 32);
        const unsigned clr_imp = gdi32_rd32(hdr + 36);
        (void)duet_gdi32_obj_put_dibsection(&s_obj_table, gdi32_handle_u32(bmp), w, h, bpp, gdi32_dib_stride(w, bpp),
                                            img_sz ? img_sz : need, comp, xppm, yppm, clr_used, clr_imp, base);
    }
    if (bits)
        *bits = slot->bits;
    return bmp;
}

__declspec(dllexport) HBITMAP __stdcall CreateDIBitmap(HDC dc, const void* header, DWORD init, const void* bits,
                                                       const void* bmi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u;
    int src_w = 0, src_h = 0;
    unsigned src_bpp = 0u, fmt_flags = 0u;
    const int want_init = ((init & 0x04u) != 0u && bits != (const void*)0);
    (void)dc;
    (void)usage;
    /* Parse `header` strictly within its 40-byte BITMAPINFOHEADER bounds;
     * never read BI_BITFIELDS mask DWORDs past byte 39 of `header`. */
    if (!gdi32_dib_header_geometry(header, &w, &h, &bpp))
        return (HBITMAP)0;
    if (want_init)
    {
        if (bmi != (const void*)0)
        {
            if (!gdi32_dib_header_ex(bmi, &src_w, &src_h, &src_bpp, &fmt_flags))
                return (HBITMAP)0;
        }
        else
        {
            if (gdi32_rd32((const unsigned char*)header + 16) != GDI32_BI_RGB)
                return (HBITMAP)0;
            src_w = w;
            src_h = h;
            src_bpp = bpp;
            fmt_flags = 0u;
        }
    }
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;
    if (want_init)
        (void)gdi32_push_dibits(bmp, bits, src_w, src_h, src_bpp, fmt_flags);
    return bmp;
}

static __attribute__((noinline)) int gdi32_get_dibits_sys(HBITMAP bmp, void* bits, int w, int h, unsigned fmt,
                                                          unsigned bytes)
{
    return duet_syscall6(SYS_GDI_GET_DIBITS, (unsigned)(unsigned long)bmp, (unsigned)(unsigned long)bits, (unsigned)w,
                         (unsigned)h, fmt, bytes);
}

/* Copy the top-left corner of kernel bitmap `hbmp` into pb's tile.
 * The bitmap's size comes from this DLL's object table; a bitmap it
 * does not track cannot be sized and is refused (the brush is solid). */
static int gdi32_pat_capture_bitmap(GDI32_PAT_BRUSH* pb, unsigned hbmp)
{
    const int idx = duet_gdi32_obj_find_slot(&s_obj_table, hbmp);
    if (idx < 0 || s_obj_table.entries[idx].kind != DUET_GDI32_OBJ_BITMAP)
        return 0;
    int bw = s_obj_table.entries[idx].data.bmp.dib.dsBm.bmWidth;
    int bh = s_obj_table.entries[idx].data.bmp.dib.dsBm.bmHeight;
    if (bh < 0)
        bh = -bh;
    if (bw <= 0 || bh <= 0)
        return 0;
    if (bw > GDI32_PAT_SIDE)
        bw = GDI32_PAT_SIDE;
    if (bh > GDI32_PAT_SIDE)
        bh = GDI32_PAT_SIDE;
    /* Top-down 32 bpp rows of exactly bw pixels, so the tile is dense. */
    const int rows =
        gdi32_get_dibits_sys((HBITMAP)(unsigned long)hbmp, pb->px, bw, -bh, 32u, (unsigned)bw * (unsigned)bh * 4u);
    if (rows < bh)
        return 0;
    for (int i = 0; i < bw * bh; ++i)
        pb->px[i] &= 0x00FFFFFFu;
    pb->w = bw;
    pb->h = bh;
    return 1;
}

static __attribute__((noinline)) int gdi32_bitblt_win_sys(HWND hwnd, int x, int y, int w, int h, unsigned buf_va)
{
    return duet_syscall6(SYS_GDI_BITBLT, (unsigned)(unsigned long)hwnd, (unsigned)x, (unsigned)y, (unsigned)w,
                         (unsigned)h, buf_va);
}

/* SetDIBits / GetDIBits — full-image fast path and partial scanline bands
 * (start != 0 or scans < |biHeight|) staged through a temporary DIB buffer so
 * non-band rows remain intact and bounds are strictly clamped to |biHeight|. */
__declspec(dllexport) INT __stdcall SetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, const void* bits,
                                              const void* bi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    unsigned band_start = 0u, band_lines = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !bits || !gdi32_dib_header_ex(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    if (!gdi32_32_dib_band_clamp(rows, start, scans, &band_start, &band_lines))
        return 0;
    if (band_start == 0u && band_lines == (unsigned)rows)
        return (INT)gdi32_push_dibits(bmp, bits, w, h, bpp, fmt_flags);

    const unsigned stride = gdi32_dib_stride(w, bpp);
    const unsigned full_bytes = gdi32_dib_byte_size(w, h, bpp);
    if (stride == 0u || full_bytes == 0u || full_bytes > 64u * 1024u * 1024u)
        return 0;
    const unsigned stage_va = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, full_bytes,
                                                      GDI32_MEM_RESERVE | GDI32_MEM_COMMIT, GDI32_PAGE_READWRITE, 0u);
    if (stage_va == 0u)
        return 0;
    unsigned char* stage = (unsigned char*)(unsigned long)stage_va;
    (void)gdi32_get_dibits_sys(bmp, stage, w, h, bpp | fmt_flags, full_bytes);
    const unsigned band_off = band_start * stride;
    const unsigned band_bytes = band_lines * stride;
    const unsigned char* src = (const unsigned char*)bits;
    for (unsigned i = 0u; i < band_bytes; ++i)
        stage[band_off + i] = src[i];
    const int pushed = gdi32_push_dibits(bmp, stage, w, h, bpp, fmt_flags);
    (void)duet_syscall3(SYS_VIRTUAL_FREE, stage_va, 0u, GDI32_MEM_RELEASE);
    return (pushed > 0) ? (INT)band_lines : 0;
}

__declspec(dllexport) INT __stdcall GetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, void* bits, void* bi,
                                              UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    unsigned band_start = 0u, band_lines = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !gdi32_dib_header_ex(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    if (!bits)
        return rows;
    if (!gdi32_32_dib_band_clamp(rows, start, scans, &band_start, &band_lines))
        return 0;
    const unsigned stride = gdi32_dib_stride(w, bpp);
    const unsigned bytes = gdi32_dib_byte_size(w, h, bpp);
    if (stride == 0u || bytes == 0u)
        return 0;
    if (band_start == 0u && band_lines == (unsigned)rows)
        return (INT)gdi32_get_dibits_sys(bmp, bits, w, h, bpp | fmt_flags, bytes);
    if (bytes > 64u * 1024u * 1024u)
        return 0;
    const unsigned stage_va = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                      GDI32_PAGE_READWRITE, 0u);
    if (stage_va == 0u)
        return 0;
    const int moved = gdi32_get_dibits_sys(bmp, (void*)(unsigned long)stage_va, w, h, bpp | fmt_flags, bytes);
    if (moved > 0)
    {
        const unsigned char* stage = (const unsigned char*)(unsigned long)stage_va;
        const unsigned band_off = band_start * stride;
        const unsigned band_bytes = band_lines * stride;
        unsigned char* dst = (unsigned char*)bits;
        for (unsigned i = 0u; i < band_bytes; ++i)
            dst[i] = stage[band_off + i];
    }
    (void)duet_syscall3(SYS_VIRTUAL_FREE, stage_va, 0u, GDI32_MEM_RELEASE);
    return (moved > 0) ? (INT)band_lines : 0;
}

static INT gdi32_32_stretch_dibits_band(HDC dc, int xDest, int yDest, int DestWidth, int DestHeight, int xSrc, int ySrc,
                                        int SrcWidth, int SrcHeight, UINT start_scan, UINT scan_lines, int use_band,
                                        const void* lpBits, const void* lpbmi, UINT iUsage, DWORD rop)
{
    (void)iUsage;
    (void)rop;
    if (!dc || !lpBits || !lpbmi || SrcWidth <= 0 || SrcHeight <= 0 || DestWidth <= 0 || DestHeight <= 0)
        return 0;
    int bi_w = 0, bi_h_raw = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    if (!gdi32_dib_header_ex(lpbmi, &bi_w, &bi_h_raw, &bpp, &fmt_flags))
        return 0;
    const int top_down = (bi_h_raw < 0) ? 1 : 0;
    const int bi_h = gdi32_dib_rows(bi_h_raw);
    if (bi_h <= 0 || bi_w > 0xFFFF || bi_h > 0xFFFF || SrcWidth > 0xFFFF || SrcHeight > 0xFFFF)
        return 0;
    if (gdi32_dib_byte_size(bi_w, bi_h, bpp) == 0u)
        return 0;
    unsigned band_start = 0u, band_lines = (unsigned)bi_h;
    if (use_band && !gdi32_32_dib_band_clamp(bi_h, start_scan, scan_lines, &band_start, &band_lines))
        return 0;
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return use_band ? (INT)band_lines : SrcHeight;
    gdi32_lp_to_dp(dc, &xDest, &yDest);
    {
        /* Fallback clip (see gdi32_user_clip): rejected only when wholly outside. */
        Duet32Rect clip;
        if (gdi32_user_clip(dc, &clip))
        {
            Duet32Rect box;
            box.left = xDest;
            box.top = yDest;
            box.right = gdi32_32_add_sat(xDest, DestWidth);
            box.bottom = gdi32_32_add_sat(yDest, DestHeight);
            if (!gdi32_32_rect_intersect(&box, &clip))
                return use_band ? (INT)band_lines : SrcHeight;
        }
    }
    const int dw = (DestWidth > 2048) ? 2048 : DestWidth;
    const int dh = (DestHeight > 2048) ? 2048 : DestHeight;

    int dy_first = dh;
    int dy_last = -1;
    for (int dy = 0; dy < dh; ++dy)
    {
        const int sy_rel = ySrc + (int)(((unsigned)dy * (unsigned)SrcHeight) / (unsigned)dh);
        unsigned band_row = 0u;
        if (gdi32_32_dib_band_row_index(top_down, bi_h, sy_rel, band_start, band_lines, &band_row))
        {
            if (dy < dy_first)
                dy_first = dy;
            if (dy > dy_last)
                dy_last = dy;
        }
    }
    if (dy_last < dy_first)
        return 0;
    const int out_h = dy_last - dy_first + 1;
    const unsigned bytes = (unsigned)dw * (unsigned)out_h * 4u;
    const unsigned buf_va = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                    GDI32_PAGE_READWRITE, 0u);
    if (buf_va == 0u)
        return 0;
    DWORD* dst = (DWORD*)(unsigned long)buf_va;
    const unsigned char* src = (const unsigned char*)lpBits;
    const unsigned src_stride = gdi32_dib_stride(bi_w, bpp);
    for (int dy = dy_first; dy <= dy_last; ++dy)
    {
        int sy_rel = ySrc + (int)(((unsigned)dy * (unsigned)SrcHeight) / (unsigned)dh);
        if (sy_rel < 0)
            sy_rel = 0;
        else if (sy_rel >= bi_h)
            sy_rel = bi_h - 1;
        unsigned band_row = 0u;
        if (!gdi32_32_dib_band_row_index(top_down, bi_h, sy_rel, band_start, band_lines, &band_row))
            continue;
        const unsigned char* srow = src + band_row * src_stride;
        DWORD* drow = dst + (unsigned)(dy - dy_first) * (unsigned)dw;
        for (int dx = 0; dx < dw; ++dx)
        {
            int sx = xSrc + (int)(((unsigned)dx * (unsigned)SrcWidth) / (unsigned)dw);
            if (sx < 0)
                sx = 0;
            else if (sx >= bi_w)
                sx = bi_w - 1;
            if (bpp == 32u)
            {
                const unsigned char* p = srow + (unsigned)sx * 4u;
                drow[dx] = ((DWORD)p[0]) | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | 0xFF000000u;
            }
            else if (bpp == 24u)
            {
                const unsigned char* p = srow + (unsigned)sx * 3u;
                drow[dx] = ((DWORD)p[0]) | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | 0xFF000000u;
            }
            else
            {
                const unsigned char* p = srow + (unsigned)sx * 2u;
                const unsigned v = (unsigned)p[0] | ((unsigned)p[1] << 8);
                unsigned r, g, b;
                if (fmt_flags & GDI32_DIB_FMT_RGB565)
                {
                    const unsigned r5 = (v >> 11) & 0x1Fu;
                    const unsigned g6 = (v >> 5) & 0x3Fu;
                    const unsigned b5 = v & 0x1Fu;
                    r = (r5 << 3) | (r5 >> 2);
                    g = (g6 << 2) | (g6 >> 4);
                    b = (b5 << 3) | (b5 >> 2);
                }
                else
                {
                    const unsigned r5 = (v >> 10) & 0x1Fu;
                    const unsigned g5 = (v >> 5) & 0x1Fu;
                    const unsigned b5 = v & 0x1Fu;
                    r = (r5 << 3) | (r5 >> 2);
                    g = (g5 << 3) | (g5 >> 2);
                    b = (b5 << 3) | (b5 >> 2);
                }
                drow[dx] = (DWORD)(b | (g << 8) | (r << 16) | 0xFF000000u);
            }
        }
    }
    (void)gdi32_bitblt_win_sys(hwnd, xDest, yDest + dy_first, dw, out_h, buf_va);
    (void)duet_syscall3(SYS_VIRTUAL_FREE, buf_va, 0u, GDI32_MEM_RELEASE);
    return use_band ? out_h : SrcHeight;
}

__declspec(dllexport) INT __stdcall StretchDIBits(HDC dc, int xDest, int yDest, int DestWidth, int DestHeight, int xSrc,
                                                  int ySrc, int SrcWidth, int SrcHeight, const void* lpBits,
                                                  const void* lpbmi, UINT iUsage, DWORD rop)
{
    return gdi32_32_stretch_dibits_band(dc, xDest, yDest, DestWidth, DestHeight, xSrc, ySrc, SrcWidth, SrcHeight, 0u,
                                        0u, 0, lpBits, lpbmi, iUsage, rop);
}

__declspec(dllexport) INT __stdcall SetDIBitsToDevice(HDC dc, int xDest, int yDest, DWORD w, DWORD h, int xSrc,
                                                      int ySrc, UINT StartScan, UINT cLines, const void* lpvBits,
                                                      const void* lpbmi, UINT ColorUse)
{
    if (cLines == 0u || w == 0u || h == 0u)
        return 0;
    return gdi32_32_stretch_dibits_band(dc, xDest, yDest, (int)w, (int)h, xSrc, ySrc, (int)w, (int)h, StartScan, cLines,
                                        1, lpvBits, lpbmi, ColorUse, 0x00CC0020u);
}

__declspec(dllexport) HPEN __stdcall ExtCreatePen(DWORD style, DWORD width, const void* lb, DWORD style_count,
                                                  const DWORD* style_array)
{
    (void)style_count;
    (void)style_array;
    if (!lb)
        return (HPEN)0;
    /* LOGBRUSH again: { lbStyle, lbColor, lbHatch }. */
    const unsigned char* p = (const unsigned char*)lb;
    return CreatePen((int)style, (int)width, (COLORREF)gdi32_rd32(p + 4));
}

__declspec(dllexport) HRGN __stdcall CreateRectRgn(int left, int top, int right, int bottom)
{
    return (HRGN)(unsigned long)gdi32_rgn_new_rect(left, top, right, bottom);
}

__declspec(dllexport) HRGN __stdcall CreateRectRgnIndirect(const void* rect)
{
    if (!rect)
        return (HRGN)0;
    const unsigned char* p = (const unsigned char*)rect;
    Duet32Rect rc;
    rc.left = (int)gdi32_rd32(p + 0);
    rc.top = (int)gdi32_rd32(p + 4);
    rc.right = (int)gdi32_rd32(p + 8);
    rc.bottom = (int)gdi32_rd32(p + 12);
    return (HRGN)(unsigned long)gdi32_rgn_new_rect(rc.left, rc.top, rc.right, rc.bottom);
}

__declspec(dllexport) INT __stdcall GetRgnBox(HRGN hrgn, void* lprc)
{
    if (!lprc)
        return DUET_GDI32_RGN_ERROR;
    Duet32Rect box;
    int kind = duet_gdi32_rgn_get_box(&s_rgn_table, gdi32_handle_u32(hrgn), &box);
    if (kind == DUET_GDI32_RGN_ERROR)
        return DUET_GDI32_RGN_ERROR;
    {
        int n = 0;
        if (gdi32_rgn_rects(gdi32_handle_u32(hrgn), &n) && n > 1)
            kind = DUET_GDI32_RGN_COMPLEXREGION;
    }
    RECT* out = (RECT*)lprc;
    out->left = box.left;
    out->top = box.top;
    out->right = box.right;
    out->bottom = box.bottom;
    return kind;
}

/* SaveDC / RestoreDC snapshot the DC state this port keeps: pen,
 * brush, text and background colour, current point, text alignment,
 * and mapping mode, with bounded per-DC nesting. */
#define GDI32_SAVE_STACK_DEPTH 8

typedef struct
{
    HDC dc;
    int level;
    HGDIOBJ pen;
    HGDIOBJ brush;
    COLORREF text_colour;
    COLORREF bk_colour;
    INT cur_x;
    INT cur_y;
    UINT text_align;
    INT map_mode;
    int bk_mode;
    int vp_org_x;
    int vp_org_y;
    int win_org_x;
    int win_org_y;
    int win_ext_x;
    int win_ext_y;
    int vp_ext_x;
    int vp_ext_y;
    int poly_fill_mode;
    int has_clip;
    Duet32Rect clip;
    unsigned clip_rgn; /* private copy of the clip region's rect list; 0 = `clip` only */
} GDI32_DC_SAVE;

static GDI32_DC_SAVE s_save_stack[GDI32_SAVE_STACK_DEPTH];
static int s_save_count = 0;

static void gdi32_savedc_purge_dc(HDC dc)
{
    int dst = 0;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc != dc)
        {
            if (dst != i)
                s_save_stack[dst] = s_save_stack[i];
            ++dst;
        }
        else if (s_save_stack[i].clip_rgn != 0u)
        {
            (void)gdi32_rgn_free(s_save_stack[i].clip_rgn);
        }
    }
    s_save_count = dst;
}

__declspec(dllexport) INT __stdcall SaveDC(HDC dc)
{
    if (!gdi32_is_valid_dc(dc) || s_save_count >= GDI32_SAVE_STACK_DEPTH)
        return 0;
    int dc_level = 1;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc == dc)
            ++dc_level;
    }
    GDI32_DC_SAVE* slot = &s_save_stack[s_save_count++];
    slot->dc = dc;
    slot->level = dc_level;
    slot->pen = s_cur_pen;
    slot->brush = s_cur_brush;
    slot->text_colour = s_text_colour;
    slot->bk_colour = s_bk_colour;
    slot->cur_x = s_cur_x;
    slot->cur_y = s_cur_y;
    slot->text_align = duet_gdi32_dc_get_text_align(&s_dc_states, gdi32_handle_u32(dc));
    if (slot->text_align == DUET_GDI32_GDI_ERROR)
        slot->text_align = 0u;
    slot->map_mode = duet_gdi32_dc_get_map_mode(&s_dc_states, gdi32_handle_u32(dc));
    if (slot->map_mode == 0)
        slot->map_mode = DUET_GDI32_MM_TEXT;
    slot->bk_mode = s_bk_mode;
    const Gdi32_32DcXform* xf = gdi32_dc_xform(dc);
    slot->vp_org_x = xf->vp_org_x;
    slot->vp_org_y = xf->vp_org_y;
    slot->clip.left = 0;
    slot->clip.top = 0;
    slot->clip.right = 0;
    slot->clip.bottom = 0;
    slot->has_clip = gdi32_window_clip(dc, &slot->clip);
    slot->win_org_x = xf->win_org_x;
    slot->win_org_y = xf->win_org_y;
    slot->win_ext_x = xf->win_ext_x;
    slot->win_ext_y = xf->win_ext_y;
    slot->vp_ext_x = xf->vp_ext_x;
    slot->vp_ext_y = xf->vp_ext_y;
    slot->poly_fill_mode = xf->poly_fill_mode;
    /* GAP: the saved clip keeps its rect list in a private region slot;
     * with all DUET_GDI32_MAX_REGIONS slots in use only the bounding
     * box is saved. */
    slot->clip_rgn = 0u;
    if (slot->has_clip)
    {
        const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
        if (e && e->clip_rgn != 0u)
        {
            slot->clip_rgn = gdi32_rgn_new_rect(0, 0, 0, 0);
            if (slot->clip_rgn != 0u)
                (void)gdi32_rgn_copy(slot->clip_rgn, e->clip_rgn);
        }
    }
    return dc_level;
}

__declspec(dllexport) BOOL __stdcall RestoreDC(HDC dc, int saved)
{
    if (!gdi32_is_valid_dc(dc) || saved == 0)
        return 0;
    int dc_depth = 0;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc == dc)
            ++dc_depth;
    }
    if (dc_depth == 0)
        return 0;
    const int target_level = (saved < 0) ? (dc_depth + saved + 1) : saved;
    if (target_level < 1 || target_level > dc_depth)
        return 0;

    int found = -1;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc == dc && s_save_stack[i].level == target_level)
        {
            found = i;
            break;
        }
    }
    if (found < 0)
        return 0;

    s_cur_pen = s_save_stack[found].pen;
    s_cur_brush = s_save_stack[found].brush;
    s_text_colour = s_save_stack[found].text_colour;
    s_bk_colour = s_save_stack[found].bk_colour;
    s_cur_x = s_save_stack[found].cur_x;
    s_cur_y = s_save_stack[found].cur_y;
    (void)duet_gdi32_dc_set_text_align(&s_dc_states, gdi32_handle_u32(dc), s_save_stack[found].text_align);
    (void)duet_gdi32_dc_set_map_mode(&s_dc_states, gdi32_handle_u32(dc), s_save_stack[found].map_mode);
    s_bk_mode = s_save_stack[found].bk_mode;
    {
        /* A slot is only needed when the saved state is not the default. */
        Gdi32_32DcXform saved_xf;
        saved_xf.vp_org_x = s_save_stack[found].vp_org_x;
        saved_xf.vp_org_y = s_save_stack[found].vp_org_y;
        saved_xf.win_org_x = s_save_stack[found].win_org_x;
        saved_xf.win_org_y = s_save_stack[found].win_org_y;
        saved_xf.win_ext_x = s_save_stack[found].win_ext_x;
        saved_xf.win_ext_y = s_save_stack[found].win_ext_y;
        saved_xf.vp_ext_x = s_save_stack[found].vp_ext_x;
        saved_xf.vp_ext_y = s_save_stack[found].vp_ext_y;
        saved_xf.poly_fill_mode = s_save_stack[found].poly_fill_mode;
        Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
        if (xf)
            *xf = saved_xf;
    }
    if (!s_save_stack[found].has_clip)
    {
        (void)gdi32_select_clip(dc, 0u);
    }
    else if (s_save_stack[found].clip_rgn != 0u)
    {
        (void)gdi32_select_clip(dc, s_save_stack[found].clip_rgn);
    }
    else
    {
        GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 1);
        if (e)
        {
            if (e->clip_rgn != 0u)
                (void)gdi32_rgn_free(e->clip_rgn);
            e->clip_rgn = 0u;
            e->has_clip = 1;
            e->clip = s_save_stack[found].clip;
            e->clip_gen = gdi32_next_clip_gen();
        }
    }

    int dst = 0;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (!(s_save_stack[i].dc == dc && s_save_stack[i].level >= target_level))
        {
            if (dst != i)
                s_save_stack[dst] = s_save_stack[i];
            ++dst;
        }
        else if (s_save_stack[i].clip_rgn != 0u)
        {
            (void)gdi32_rgn_free(s_save_stack[i].clip_rgn);
        }
    }
    s_save_count = dst;
    return 1;
}

/* ------------------------------------------------------------------
 * Wave 5 WGL pixel format + gamma + region/viewport helpers (Wow.exe)
 * ------------------------------------------------------------------ */

#define GDI32_SYS_DLL_BASE_BY_NAME 172

typedef struct
{
    unsigned short nSize;
    unsigned short nVersion;
    DWORD dwFlags;
    unsigned char iPixelType;
    unsigned char cColorBits;
    unsigned char cRedBits;
    unsigned char cRedShift;
    unsigned char cGreenBits;
    unsigned char cGreenShift;
    unsigned char cBlueBits;
    unsigned char cBlueShift;
    unsigned char cAlphaBits;
    unsigned char cAlphaShift;
    unsigned char cAccumBits;
    unsigned char cAccumRedBits;
    unsigned char cAccumGreenBits;
    unsigned char cAccumBlueBits;
    unsigned char cAccumAlphaBits;
    unsigned char cDepthBits;
    unsigned char cStencilBits;
    unsigned char cAuxBuffers;
    unsigned char iLayerType;
    unsigned char bReserved;
    DWORD dwLayerMask;
    DWORD dwVisibleMask;
    DWORD dwDamageMask;
} GDI32_PFD32;

static struct
{
    unsigned key;
    int fmt;
} s_pfd32[16];
static unsigned short s_gamma_ramp[3][256];
static int s_gamma_inited = 0;

static void gdi32_fill_pfd32(int idx, GDI32_PFD32* p)
{
    duet_gdi32_zero_bytes(p, (unsigned)sizeof(*p));
    p->nSize = (unsigned short)sizeof(*p);
    p->nVersion = 1;
    p->dwFlags = 0x00000004u /* PFD_DRAW_TO_WINDOW */ | 0x00000020u /* PFD_SUPPORT_OPENGL */ |
                 ((idx == 1) ? 0x00000001u /* PFD_DOUBLEBUFFER */ : 0u);
    p->iPixelType = 0; /* PFD_TYPE_RGBA */
    p->cColorBits = 32;
    p->cRedBits = 8;
    p->cRedShift = 16;
    p->cGreenBits = 8;
    p->cGreenShift = 8;
    p->cBlueBits = 8;
    p->cBlueShift = 0;
    p->cAlphaBits = 8;
    p->cAlphaShift = 24;
    p->cDepthBits = 24;
    p->cStencilBits = 8;
}

__declspec(dllexport) int __stdcall ChoosePixelFormat(HDC dc, const void* ppfd)
{
    (void)dc;
    if (!ppfd)
        return 1;
    const GDI32_PFD32* p = (const GDI32_PFD32*)ppfd;
    return (p->dwFlags & 1u) ? 1 : 2;
}

__declspec(dllexport) int __stdcall DescribePixelFormat(HDC dc, int iPixelFormat, UINT nBytes, void* ppfd)
{
    (void)dc;
    if (!ppfd)
        return 2;
    if (iPixelFormat < 1 || iPixelFormat > 2 || nBytes < (UINT)sizeof(GDI32_PFD32))
        return 0;
    gdi32_fill_pfd32(iPixelFormat, (GDI32_PFD32*)ppfd);
    return 2;
}

__declspec(dllexport) int __stdcall GetPixelFormat(HDC dc)
{
    unsigned key = gdi32_handle_u32(dc);
    if (!key)
        return 0;
    for (int i = 0; i < 16; ++i)
    {
        if (s_pfd32[i].key == key)
            return s_pfd32[i].fmt;
    }
    return 0;
}

__declspec(dllexport) BOOL __stdcall SetPixelFormat(HDC dc, int format, const void* ppfd)
{
    (void)ppfd;
    unsigned key = gdi32_handle_u32(dc);
    if (!key || format < 1 || format > 2)
        return 0;
    int empty = -1;
    for (int i = 0; i < 16; ++i)
    {
        if (s_pfd32[i].key == key)
        {
            s_pfd32[i].fmt = format;
            return 1;
        }
        if (empty < 0 && s_pfd32[i].key == 0u)
            empty = i;
    }
    if (empty < 0)
        empty = 0;
    s_pfd32[empty].key = key;
    s_pfd32[empty].fmt = format;
    return 1;
}

typedef BOOL(__stdcall* gdi32_wgl_swap_fn)(HDC);
static gdi32_wgl_swap_fn s_wgl_swap = (gdi32_wgl_swap_fn)0;

static int gdi32_32_streq(const char* a, const char* b)
{
    while (*a && *b)
    {
        if (*a != *b)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static void* gdi32_32_find_export(const unsigned char* base, const char* name)
{
    if (!base || base[0] != 'M' || base[1] != 'Z')
        return (void*)0;
    unsigned lfa = gdi32_rd32(base + 0x3Cu);
    if (lfa < 0x40u || lfa > 0x1000u)
        return (void*)0;
    const unsigned char* opt = base + lfa + 24u;
    unsigned magic = gdi32_rd16(opt);
    unsigned dd_off = (magic == 0x10Bu) ? 96u : ((magic == 0x20Bu) ? 112u : 0u);
    if (!dd_off)
        return (void*)0;
    unsigned exp_rva = gdi32_rd32(opt + dd_off);
    if (!exp_rva)
        return (void*)0;
    const unsigned char* exp = base + exp_rva;
    unsigned num = gdi32_rd32(exp + 24u);
    unsigned fns = gdi32_rd32(exp + 28u);
    unsigned nms = gdi32_rd32(exp + 32u);
    unsigned ord = gdi32_rd32(exp + 36u);
    for (unsigned i = 0; i < num && i < 4096u; ++i)
    {
        unsigned nr = gdi32_rd32(base + nms + i * 4u);
        if (nr && gdi32_32_streq((const char*)(base + nr), name))
        {
            unsigned oi = gdi32_rd16(base + ord + i * 2u);
            unsigned fr = gdi32_rd32(base + fns + oi * 4u);
            if (fr)
                return (void*)(base + fr);
        }
    }
    return (void*)0;
}

__declspec(dllexport) BOOL __stdcall SwapBuffers(HDC dc)
{
    if (!s_wgl_swap)
    {
        static const char kDll[] = "opengl32.dll";
        unsigned base = (unsigned)duet_syscall2(GDI32_SYS_DLL_BASE_BY_NAME, (unsigned)(unsigned long)kDll, 12u);
        if (base != 0u)
            s_wgl_swap =
                (gdi32_wgl_swap_fn)gdi32_32_find_export((const unsigned char*)(unsigned long)base, "wglSwapBuffers");
    }
    if (s_wgl_swap)
        return s_wgl_swap(dc);
    return dc ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall GdiFlush(void)
{
    return 1;
}

__declspec(dllexport) COLORREF __stdcall GetBkColor(HDC dc)
{
    (void)dc;
    return s_bk_colour;
}

__declspec(dllexport) BOOL __stdcall GetDeviceGammaRamp(HDC dc, void* lpRamp)
{
    (void)dc;
    if (!lpRamp)
        return 0;
    if (!s_gamma_inited)
    {
        for (int i = 0; i < 256; ++i)
        {
            unsigned short v = (unsigned short)(i * 257);
            s_gamma_ramp[0][i] = v;
            s_gamma_ramp[1][i] = v;
            s_gamma_ramp[2][i] = v;
        }
        s_gamma_inited = 1;
    }
    unsigned short* dst = (unsigned short*)lpRamp;
    for (int c = 0; c < 3; ++c)
        for (int i = 0; i < 256; ++i)
            dst[c * 256 + i] = s_gamma_ramp[c][i];
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetDeviceGammaRamp(HDC dc, const void* lpRamp)
{
    (void)dc;
    if (!lpRamp)
        return 0;
    const unsigned short* src = (const unsigned short*)lpRamp;
    for (int c = 0; c < 3; ++c)
        for (int i = 0; i < 256; ++i)
            s_gamma_ramp[c][i] = src[c * 256 + i];
    s_gamma_inited = 1;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetTextExtentPoint32A(HDC dc, const char* str, int cnt, void* lpsz)
{
    (void)dc;
    (void)str;
    if (!lpsz)
        return 0;
    int* sz = (int*)lpsz;
    sz[0] = (cnt > 0 ? cnt : 0) * 8;
    sz[1] = 16;
    return 1;
}

/* Regions are exact rect lists (duet_gdi32_rgnset_combine), so a
 * combine that is not a rectangle is stored as what it is.
 *
 * GAP: a result of more than DUET_GDI32_RGN_ARENA_RECTS rects is
 * stored as the bounding-box combine of the two operands. */
__declspec(dllexport) int __stdcall CombineRgn(void* hrgnDst, void* hrgnSrc1, void* hrgnSrc2, int iMode)
{
    const int di = duet_gdi32_rgn_resolve_slot(&s_rgn_table, gdi32_handle_u32(hrgnDst));
    if (di < 0 || iMode < GDI32_32_RGN_AND || iMode > GDI32_32_RGN_COPY)
        return DUET_GDI32_RGN_ERROR;
    int na = 0;
    int nb = 0;
    const Duet32Rect* a = gdi32_rgn_rects(gdi32_handle_u32(hrgnSrc1), &na);
    const Duet32Rect* b = (const Duet32Rect*)0;
    if (!a)
        return DUET_GDI32_RGN_ERROR;
    if (iMode != GDI32_32_RGN_COPY)
    {
        b = gdi32_rgn_rects(gdi32_handle_u32(hrgnSrc2), &nb);
        if (!b)
            return DUET_GDI32_RGN_ERROR;
    }
    int n = duet_gdi32_rgnset_combine(iMode, a, na, b, nb, s_rgn_scratch, DUET_GDI32_RGN_ARENA_RECTS);
    if (n < 0)
    {
        Duet32Rect box_a;
        Duet32Rect box_b;
        Duet32Rect out;
        duet_gdi32_rgnset_box(a, na, &box_a);
        duet_gdi32_rgnset_box(b, nb, &box_b);
        const int kind = gdi32_32_rgn_combine(iMode, &box_a, (na == 0) ? 1 : 0, &box_b, (nb == 0) ? 1 : 0, &out);
        if (kind == DUET_GDI32_RGN_ERROR)
            return DUET_GDI32_RGN_ERROR;
        n = (kind == DUET_GDI32_RGN_NULLREGION) ? 0 : 1;
        s_rgn_scratch[0] = out;
    }
    return gdi32_rgn_assign(di, s_rgn_scratch, n);
}

/* Copies hrgn's area into the DC as its clip; NULL removes it. */
__declspec(dllexport) int __stdcall SelectClipRgn(HDC dc, void* hrgn)
{
    return gdi32_select_clip(dc, gdi32_handle_u32(hrgn));
}

/* Fill every rect of the region with the brush. Region coordinates
 * are logical units; each rect is mapped by FillRect. Pattern and
 * hatch brushes are anchored to the device origin, so the tiles line
 * up across the rects. */
__declspec(dllexport) BOOL __stdcall FillRgn(HDC dc, void* hrgn, HBRUSH hbr)
{
    int n = 0;
    const Duet32Rect* r = gdi32_rgn_rects(gdi32_handle_u32(hrgn), &n);
    if (!r)
        return 0;
    BOOL ok = 1;
    for (int i = 0; i < n; ++i)
    {
        /* FillRect never touches the region store, so `r` stays valid. */
        RECT rc;
        rc.left = r[i].left;
        rc.top = r[i].top;
        rc.right = r[i].right;
        rc.bottom = r[i].bottom;
        ok &= FillRect(dc, &rc, hbr) ? 1 : 0;
    }
    return ok;
}

__declspec(dllexport) BOOL __stdcall SetViewportOrgEx(HDC dc, int x, int y, void* lppt)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
    if (!xf)
        return 0;
    if (lppt)
    {
        POINT* pt = (POINT*)lppt;
        pt->x = xf->vp_org_x;
        pt->y = xf->vp_org_y;
    }
    xf->vp_org_x = x;
    xf->vp_org_y = y;
    return 1;
}

__declspec(dllexport) BOOL __stdcall OffsetViewportOrgEx(HDC dc, int x, int y, void* lppt)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    const Gdi32_32DcXform* xf = gdi32_dc_xform(dc);
    return SetViewportOrgEx(dc, gdi32_32_add_sat(xf->vp_org_x, x), gdi32_32_add_sat(xf->vp_org_y, y), lppt);
}

__declspec(dllexport) BOOL __stdcall SetWindowOrgEx(HDC dc, int x, int y, void* lppt)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
    if (!xf)
        return 0;
    if (lppt)
    {
        POINT* pt = (POINT*)lppt;
        pt->x = xf->win_org_x;
        pt->y = xf->win_org_y;
    }
    xf->win_org_x = x;
    xf->win_org_y = y;
    return 1;
}

static int gdi32_dc_mode_has_extents(HDC dc, int* out_iso)
{
    const int mode = duet_gdi32_dc_get_map_mode(&s_dc_states, gdi32_handle_u32(dc));
    *out_iso = (mode == DUET_GDI32_MM_ISOTROPIC) ? 1 : 0;
    return (mode == DUET_GDI32_MM_ISOTROPIC || mode == DUET_GDI32_MM_ANISOTROPIC) ? 1 : 0;
}

/* Win32: the extents can only be changed in MM_ISOTROPIC and
 * MM_ANISOTROPIC; in every other mode the call succeeds and changes
 * nothing. A zero extent is rejected. */
__declspec(dllexport) BOOL __stdcall SetWindowExtEx(HDC dc, int x, int y, void* lpsz)
{
    int iso = 0;
    if (!gdi32_is_valid_dc(dc))
        return 0;
    if (lpsz)
    {
        const Gdi32_32DcXform* cur = gdi32_dc_xform(dc);
        int* sz = (int*)lpsz;
        sz[0] = cur->win_ext_x;
        sz[1] = cur->win_ext_y;
    }
    if (!gdi32_dc_mode_has_extents(dc, &iso))
        return 1;
    if (x == 0 || y == 0)
        return 0;
    Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
    if (!xf)
        return 0;
    xf->win_ext_x = x;
    xf->win_ext_y = y;
    if (iso)
        gdi32_32_isotropic_fix(xf->win_ext_x, xf->win_ext_y, &xf->vp_ext_x, &xf->vp_ext_y);
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetViewportExtEx(HDC dc, int x, int y, void* lpsz)
{
    int iso = 0;
    if (!gdi32_is_valid_dc(dc))
        return 0;
    if (lpsz)
    {
        const Gdi32_32DcXform* cur = gdi32_dc_xform(dc);
        int* sz = (int*)lpsz;
        sz[0] = cur->vp_ext_x;
        sz[1] = cur->vp_ext_y;
    }
    if (!gdi32_dc_mode_has_extents(dc, &iso))
        return 1;
    if (x == 0 || y == 0)
        return 0;
    Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
    if (!xf)
        return 0;
    xf->vp_ext_x = x;
    xf->vp_ext_y = y;
    if (iso)
        gdi32_32_isotropic_fix(xf->win_ext_x, xf->win_ext_y, &xf->vp_ext_x, &xf->vp_ext_y);
    return 1;
}

__declspec(dllexport) BOOL __stdcall ScaleViewportExtEx(HDC dc, int xn, int xd, int yn, int yd, void* lpsz)
{
    int iso = 0;
    if (!gdi32_is_valid_dc(dc))
        return 0;
    if (lpsz)
    {
        const Gdi32_32DcXform* cur = gdi32_dc_xform(dc);
        int* sz = (int*)lpsz;
        sz[0] = cur->vp_ext_x;
        sz[1] = cur->vp_ext_y;
    }
    if (!gdi32_dc_mode_has_extents(dc, &iso))
        return 1;
    if (xn == 0 || xd == 0 || yn == 0 || yd == 0)
        return 0;
    Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
    if (!xf)
        return 0;
    xf->vp_ext_x = gdi32_32_muldiv_wide(xf->vp_ext_x, xn, xd);
    xf->vp_ext_y = gdi32_32_muldiv_wide(xf->vp_ext_y, yn, yd);
    if (xf->vp_ext_x == 0)
        xf->vp_ext_x = 1;
    if (xf->vp_ext_y == 0)
        xf->vp_ext_y = 1;
    if (iso)
        gdi32_32_isotropic_fix(xf->win_ext_x, xf->win_ext_y, &xf->vp_ext_x, &xf->vp_ext_y);
    return 1;
}

__declspec(dllexport) int __stdcall SetPolyFillMode(HDC dc, int mode)
{
    if (!gdi32_is_valid_dc(dc) || (mode != GDI32_ALTERNATE && mode != GDI32_WINDING))
        return 0;
    Gdi32_32DcXform* xf = gdi32_dc_xform_mut(dc);
    if (!xf)
        return 0;
    const int prev = xf->poly_fill_mode;
    xf->poly_fill_mode = mode;
    return prev;
}

__declspec(dllexport) int __stdcall GetPolyFillMode(HDC dc)
{
    return gdi32_is_valid_dc(dc) ? gdi32_dc_xform(dc)->poly_fill_mode : 0;
}

/* GAP: a memory DC's background mode lives in the kernel, which has no
 * query for it; the mode this DLL last set through SetBkMode is
 * reported instead (TRANSPARENT, the kernel default, before that). */
__declspec(dllexport) int __stdcall GetBkMode(HDC dc)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    if (gdi32_is_memdc(dc))
    {
        const GDI32_DC_EXTRA* e = gdi32_dc_extra(dc, 0);
        return (e && e->bk_mode != 0) ? e->bk_mode : GDI32_BKMODE_TRANSPARENT;
    }
    return s_bk_mode;
}
#endif /* !DUETOS_WAVE25_HOST_TEST */
