#pragma once

// DuetOS -- Win32 GDI software rasteriser shared by the compositor's
// display-list replay, the composed-client-pixel readback and the
// memory-DC draw paths.
//
// WHAT
//   Every routine here draws through a GdiTarget<Sink>: a bounds rect,
//   an optional YX-banded clip rect list and a binary raster op, in
//   front of a Sink that owns the pixels. Sinks: the framebuffer
//   (display-list replay), a BGRA bitmap (memory DCs, host tests), a
//   tile window behind ReadbackTile (GetPixel on a window DC: the list
//   is rastered once per tile and state change, not per call) and a
//   one-pixel probe. One implementation therefore decides which
//   pixels a primitive covers, so what GetPixel reports is what the
//   compositor painted.
//
// COST
//   Every primitive charges its raster work to the optional caller
//   budget shared through GdiTarget::work_budget (see GdiTarget::Charge
//   for the unit model): per-pixel paths one unit per pixel, bulk
//   rect / blit paths one unit per kBulkPixelsPerUnit pixels, plus the
//   clip rects visited and a fixed per-row / per-pixel search cost. A
//   primitive the budget cannot cover draws nothing further and empties
//   the budget, so later primitives sharing it draw nothing either.
//   Polygon fills (and the wide strokes built on them) are additionally
//   capped at kPolyWorkPerCall per call; see FillPolygon. Clip tests are
//   O(log n) in the clip rect count (binary search over the YX bands),
//   and spans walk only the rects that overlap them.
//
// PRIMITIVES
//   solid / pattern-brush fills of rects, ellipses and polygons
//   (ALTERNATE and WINDING, exact pixel-centre edges), cosmetic lines
//   (solid and styled), geometric wide lines with caps and joins,
//   ellipse outlines of any width, ROP3 blits with destination
//   readback, and bitmap-font text with a cell scale and escapement.
//
// OWNERSHIP / THREADING
//   Header-only, allocation-free, no global state. A GdiTarget borrows
//   its sink and clip list for the duration of one call sequence; the
//   caller serialises access to the sink (compositor mutex for the
//   framebuffer, the bitmap pin for a memory DC). Scratch buffers are
//   caller-owned and must not be shared between concurrent calls.
//
// BOUNDS
//   All geometry is i64. Callers pre-clamp user coordinates to
//   +/-kCoordLimit so no intermediate product can overflow; loops are
//   bounded by the target bounds or by explicit step caps.
//
// Context: kernel (any task context) and hosted tests.

#include "drivers/video/backdrop_blur.h"
#include "util/types.h"

namespace duetos::drivers::video::gdiraster
{

inline constexpr i32 kCoordLimit = 16384;
inline constexpr u8 kRop2Copy = 13;
inline constexpr u32 kRop3SrcCopy = 0x00CC0020u;
/// A pattern pixel with any of these bits set is transparent (the
/// gap of a hatch brush under TRANSPARENT background mode).
inline constexpr u32 kPatSkipMask = 0xFF000000u;
inline constexpr u32 kStrokeShift = 4; // wide-line geometry is in 1/16 px
inline constexpr u32 kMaxDashRuns = 8;
inline constexpr u32 kMiterLimit = 10;

inline constexpr u8 kCapRound = 0;
inline constexpr u8 kCapSquare = 1;
inline constexpr u8 kCapFlat = 2;
inline constexpr u8 kJoinRound = 0;
inline constexpr u8 kJoinBevel = 1;
inline constexpr u8 kJoinMiter = 2;

struct GdiPoint
{
    i32 x;
    i32 y;
};

/// Half-open rect in target-local pixels.
struct GdiClipRect
{
    i32 l;
    i32 t;
    i32 r;
    i32 b;
};

/// Solid colour, or a tiled pattern anchored at (org_x, org_y).
/// `pat` is borrowed: pat_w * pat_h 0x00RRGGBB pixels, row-major.
struct GdiBrush
{
    u32 rgb;
    const u32* pat;
    u32 pat_w;
    u32 pat_h;
    i32 org_x;
    i32 org_y;
};

/// `dash` holds dash_count run lengths in pixels, alternating on / off
/// and starting on; dash_count == 0 is a solid pen. `phase` is the
/// number of pattern pixels already consumed by earlier strokes.
struct GdiPen
{
    u32 rgb;
    u32 width;
    u32 dash_count;
    u32 dash[kMaxDashRuns];
    u32 phase;
    u32 gap_rgb;
    bool gap_opaque;
    u8 cap;
    u8 join;
};

/// One polygon edge in FillPolygon's active-edge table. The edge's
/// crossing on the current scanline is ceil(num / d), kept as the
/// floor quotient q and remainder r (0 <= r < d) so advancing one row
/// is two adds and a compare: (q, r) += (qs, rs). Rows [row0, row1)
/// are the scanlines whose pixel centre the edge covers, clamped to
/// the target. `slot` is storage for the active list: while filling,
/// record k's slot holds the index of the k-th active edge, so the
/// scratch array is the only memory FillPolygon needs. Caller-owned.
struct GdiCross
{
    i64 q;
    i64 r;
    i64 d;
    i64 qs;
    i64 rs;
    i32 row0;
    i32 row1;
    i32 dir; // +1 edge runs down, -1 up
    u32 slot;
};

/// Raster-work cap of one FillPolygon call, in work units. A unit is
/// O(1) machine work: one vertex scanned, one heap step while sorting
/// edges by first row, one active edge advanced on one scanline, one
/// swap while re-sorting the active edges, or one emitted span; a span
/// also costs one unit per clip rect in its band, one per pixel for a
/// pattern brush and one per kBulkPixelsPerUnit pixels for a solid one.
/// A fill whose work would exceed the cap (or the target's shared
/// work_budget) stops at that point, leaving the rows above it drawn,
/// and returns false.
inline constexpr u64 kPolyWorkPerCall = 1ULL << 24;
/// Pixels per work unit on the bulk paths (solid SinkRect fills and
/// straight SinkBlit copies), which run at memset / memcpy speed; the
/// per-pixel paths (pattern brushes, destination-reading raster ops,
/// lines, outlines, text, ROP3 blits) cost one unit per pixel.
inline constexpr u64 kBulkPixelsPerUnit = 4;
/// Vertices beyond +/-kPolyCoordMax (after `shift`) are rejected so the
/// i64 edge arithmetic cannot overflow (|num| < 2^54, d < 2^36).
inline constexpr i64 kPolyCoordMax = 1LL << 24;

using GlyphLookupFn = const u8* (*)(char);

struct GdiTextRun
{
    i32 x;
    i32 y;
    const char* text;
    u32 len;
    GlyphLookupFn glyph;
    u32 glyph_h;    // rows in the font's bitmap (8 or 16); glyphs are 8 columns, MSB left
    u32 cell_w;     // drawn advance in pixels
    u32 cell_h;     // drawn cell height in pixels
    i32 escapement; // tenths of a degree, counter-clockwise
    u32 fg;
    u32 bg;
    bool opaque;
    bool underline;
    bool strikeout;
};

// ---------------------------------------------------------------
// Raster ops
// ---------------------------------------------------------------

/// Win32 R2_* (1..16). `rop2 - 1` is the truth table indexed by
/// (pen << 1 | dst). Out-of-range codes behave as R2_COPYPEN.
constexpr u32 Rop2(u8 rop2, u32 dst, u32 pen)
{
    if (rop2 < 1 || rop2 > 16)
        return pen;
    const u32 t = static_cast<u32>(rop2) - 1u;
    u32 r = 0;
    if ((t & 1u) != 0)
        r |= ~pen & ~dst;
    if ((t & 2u) != 0)
        r |= ~pen & dst;
    if ((t & 4u) != 0)
        r |= pen & ~dst;
    if ((t & 8u) != 0)
        r |= pen & dst;
    return r & 0x00FFFFFFu;
}

constexpr bool Rop2ReadsDst(u8 rop2)
{
    if (rop2 < 1 || rop2 > 16)
        return false;
    const u32 t = static_cast<u32>(rop2) - 1u;
    return ((t & 1u) != ((t >> 1) & 1u)) || (((t >> 2) & 1u) != ((t >> 3) & 1u));
}

/// Win32 ternary raster op. Bits 16..23 of `rop` are the truth table
/// indexed by (pattern << 2 | source << 1 | destination).
constexpr u32 Rop3(u32 rop, u32 pat, u32 src, u32 dst)
{
    const u32 code = (rop >> 16) & 0xFFu;
    u32 r = 0;
    for (u32 i = 0; i < 8; ++i)
    {
        if ((code & (1u << i)) == 0)
            continue;
        const u32 p = ((i & 4u) != 0) ? pat : ~pat;
        const u32 s = ((i & 2u) != 0) ? src : ~src;
        const u32 d = ((i & 1u) != 0) ? dst : ~dst;
        r |= p & s & d;
    }
    return r & 0x00FFFFFFu;
}

constexpr bool Rop3UsesPat(u32 rop)
{
    const u32 c = (rop >> 16) & 0xFFu;
    return ((c >> 4) & 0x0Fu) != (c & 0x0Fu);
}

constexpr bool Rop3UsesSrc(u32 rop)
{
    const u32 c = (rop >> 16) & 0xFFu;
    return ((c >> 2) & 0x33u) != (c & 0x33u);
}

constexpr bool Rop3UsesDst(u32 rop)
{
    const u32 c = (rop >> 16) & 0xFFu;
    return ((c >> 1) & 0x55u) != (c & 0x55u);
}

// ---------------------------------------------------------------
// Small integer helpers
// ---------------------------------------------------------------

constexpr u64 ISqrt(u64 v)
{
    u64 r = 0;
    u64 bit = 1ULL << 62;
    while (bit > v)
        bit >>= 2;
    while (bit != 0)
    {
        if (v >= r + bit)
        {
            v -= r + bit;
            r = (r >> 1) + bit;
        }
        else
        {
            r >>= 1;
        }
        bit >>= 2;
    }
    return r;
}

/// ceil(n / d) for d > 0.
constexpr i64 CeilDiv(i64 n, i64 d)
{
    i64 q = n / d;
    if (n % d > 0)
        ++q;
    return q;
}

/// floor(n / d) for d > 0.
constexpr i64 FloorDiv(i64 n, i64 d)
{
    i64 q = n / d;
    if (n % d < 0)
        --q;
    return q;
}

constexpr i32 ClampCoord(i64 v)
{
    if (v < -static_cast<i64>(kCoordLimit))
        return -kCoordLimit;
    if (v > static_cast<i64>(kCoordLimit))
        return kCoordLimit;
    return static_cast<i32>(v);
}

inline constexpr i32 kSinQ16[91] = {
    0,     1144,  2287,  3430,  4572,  5712,  6850,  7987,  9121,  10252, 11380, 12505, 13626, 14742, 15855, 16962,
    18064, 19161, 20252, 21336, 22415, 23486, 24550, 25607, 26656, 27697, 28729, 29753, 30767, 31772, 32768, 33754,
    34729, 35693, 36647, 37590, 38521, 39441, 40348, 41243, 42126, 42995, 43852, 44695, 45525, 46341, 47143, 47930,
    48703, 49461, 50203, 50931, 51643, 52339, 53020, 53684, 54332, 54963, 55578, 56175, 56756, 57319, 57865, 58393,
    58903, 59396, 59870, 60326, 60764, 61183, 61584, 61966, 62328, 62672, 62997, 63303, 63589, 63856, 64104, 64332,
    64540, 64729, 64898, 65048, 65177, 65287, 65376, 65446, 65496, 65526, 65536};

/// sin(angle) in Q16 for an angle in tenths of a degree (any sign).
constexpr i32 SinTenthsQ16(i64 tenths)
{
    i64 a = tenths % 3600;
    if (a < 0)
        a += 3600;
    i32 sign = 1;
    if (a >= 1800)
    {
        a -= 1800;
        sign = -1;
    }
    if (a > 900)
        a = 1800 - a;
    const i64 deg = a / 10;
    const i64 frac = a % 10;
    i64 v = kSinQ16[deg];
    if (frac != 0)
        v += (static_cast<i64>(kSinQ16[deg + 1]) - v) * frac / 10;
    return static_cast<i32>(sign * v);
}

constexpr i32 CosTenthsQ16(i64 tenths)
{
    return SinTenthsQ16(tenths + 900);
}

constexpr u32 BrushAt(const GdiBrush& b, i64 x, i64 y)
{
    if (b.pat == nullptr || b.pat_w == 0 || b.pat_h == 0)
        return b.rgb;
    i64 px = (x - b.org_x) % static_cast<i64>(b.pat_w);
    i64 py = (y - b.org_y) % static_cast<i64>(b.pat_h);
    if (px < 0)
        px += b.pat_w;
    if (py < 0)
        py += b.pat_h;
    return b.pat[static_cast<u64>(py) * b.pat_w + static_cast<u64>(px)];
}

// ---------------------------------------------------------------
// Clip list
// ---------------------------------------------------------------

/// A clip list is YX-banded: rects are non-empty, sorted by top; rects
/// that share a band have the same top and bottom and ascending,
/// non-overlapping x ranges; bands do not overlap in y.
constexpr bool ClipListIsBanded(const GdiClipRect* r, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (r[i].l >= r[i].r || r[i].t >= r[i].b)
            return false;
        if (i == 0)
            continue;
        const GdiClipRect& p = r[i - 1];
        if (r[i].t == p.t)
        {
            if (r[i].b != p.b || r[i].l < p.r)
                return false;
        }
        else if (r[i].t < p.b)
        {
            return false;
        }
    }
    return true;
}

/// Index of the first rect whose bottom is below `y` (b > y), or n.
constexpr u32 ClipFirstBelow(const GdiClipRect* r, u32 n, i64 y)
{
    u32 lo = 0;
    u32 hi = n;
    while (lo < hi)
    {
        const u32 mid = lo + (hi - lo) / 2;
        if (static_cast<i64>(r[mid].b) > y)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo;
}

/// Probes a binary search over n items makes at most: bit length of n.
constexpr u64 SearchSteps(u64 n)
{
    u64 s = 0;
    while (n != 0)
    {
        ++s;
        n >>= 1;
    }
    return s;
}

// ---------------------------------------------------------------
// Target
//
// Sink contract (all coordinates already inside the target bounds):
//   void SinkPut(i32 x, i32 y, u32 rgb);
//   void SinkRect(i32 x, i32 y, i32 w, i32 h, u32 rgb);
//   void SinkBlit(i32 x, i32 y, const u32* src, i32 w, i32 h, u32 pitch_px);
//   u32  SinkGet(i32 x, i32 y);
// ---------------------------------------------------------------

template <class Sink> struct GdiTarget
{
    Sink* sink;
    i32 bl, bt, br, bb;      // bounds, half-open
    const GdiClipRect* clip; // nullptr = unclipped
    u32 nclip;
    u8 rop2;
    // Band cache for Visible(): rect indices [band_lo, band_hi) cover rows [band_t, band_b).
    u32 band_lo = 0;
    u32 band_hi = 0;
    i32 band_t = 0;
    i32 band_b = 0;
    /// Optional shared raster-work budget, in work units (see Charge).
    /// When non-null every primitive charges its work here before it
    /// draws, so a sequence of calls through one or more targets sharing
    /// the counter is bounded as a whole. Borrowed; the caller serialises
    /// access along with the sink. nullptr = unmetered.
    u64* work_budget = nullptr;
    /// Units of one clip-tested pixel, and the fixed cost of one row's
    /// clip searches: 1, plus four binary searches over the clip list
    /// when clipped (band start, band end, first and last rect of a
    /// span within the band).
    u64 put_cost = 1;
    /// Diagnostic: clip rects inspected by the clip searches and span
    /// walks (an upper bound per search). Host tests check it against
    /// the charged work; the kernel never reads it.
    u64 probes = 0;

    GdiTarget(Sink* s, i32 w, i32 h, const GdiClipRect* c, u32 nc, u8 rop)
        : sink(s), bl(0), bt(0), br(w), bb(h), clip(c), nclip(c != nullptr ? nc : 0), rop2(rop)
    {
        if (clip != nullptr)
            put_cost = 1 + 4 * SearchSteps(nclip);
    }

    bool Clipped() const { return clip != nullptr; }

    /// Take `units` of raster work from the shared budget before drawing
    /// it. A unit is O(1) machine work: one pixel on a per-pixel path,
    /// kBulkPixelsPerUnit pixels on a bulk path, one clip rect walked;
    /// every clip-tested pixel and every row costs put_cost. False when
    /// the budget cannot cover `units`: it is then emptied, so the caller
    /// and every later primitive sharing it stop drawing. Always true
    /// when unmetered.
    bool Charge(u64 units)
    {
        if (work_budget == nullptr)
            return true;
        if (*work_budget < units)
        {
            *work_budget = 0;
            return false;
        }
        *work_budget -= units;
        return true;
    }

    /// True once a metered budget is empty: callers stop before their
    /// clip searches.
    bool Spent() const { return work_budget != nullptr && *work_budget == 0; }

    /// One past the last rect of the band that starts at rect i: later
    /// bands start strictly lower, so "same top" is a prefix of [i, n).
    u32 BandEnd(u32 i)
    {
        const i32 top = clip[i].t;
        u32 lo = i + 1;
        u32 hi = nclip;
        while (lo < hi)
        {
            ++probes;
            const u32 mid = lo + (hi - lo) / 2;
            if (clip[mid].t == top)
                lo = mid + 1;
            else
                hi = mid;
        }
        return lo;
    }

    /// First rect in [lo, hi) of one band whose right edge is past x
    /// (r > x), or hi. A band's rects are sorted and disjoint in x.
    u32 FirstRightOf(u32 lo, u32 hi, i64 x)
    {
        while (lo < hi)
        {
            ++probes;
            const u32 mid = lo + (hi - lo) / 2;
            if (static_cast<i64>(clip[mid].r) > x)
                hi = mid;
            else
                lo = mid + 1;
        }
        return lo;
    }

    /// First rect in [lo, hi) of one band whose left edge is at or past
    /// x (l >= x), or hi.
    u32 FirstLeftAt(u32 lo, u32 hi, i64 x)
    {
        while (lo < hi)
        {
            ++probes;
            const u32 mid = lo + (hi - lo) / 2;
            if (static_cast<i64>(clip[mid].l) >= x)
                hi = mid;
            else
                lo = mid + 1;
        }
        return lo;
    }

    /// Point the band cache at the clip band covering row y. False when
    /// no band covers y (nothing on that row is visible). Clipped only.
    /// O(log nclip).
    bool LoadBand(i64 y)
    {
        if (band_lo != band_hi && y >= band_t && y < band_b)
            return true;
        probes += SearchSteps(nclip);
        const u32 i = ClipFirstBelow(clip, nclip, y);
        if (i >= nclip || static_cast<i64>(clip[i].t) > y)
            return false;
        band_lo = i;
        band_hi = BandEnd(i);
        band_t = clip[i].t;
        band_b = clip[i].b;
        return true;
    }

    /// Clip test of one pixel, O(log nclip).
    bool Visible(i64 x, i64 y)
    {
        if (x < bl || x >= br || y < bt || y >= bb)
            return false;
        if (clip == nullptr)
            return true;
        if (!LoadBand(y))
            return false;
        const u32 k = FirstRightOf(band_lo, band_hi, x);
        return k < band_hi && x >= clip[k].l;
    }

    u32 Get(i64 x, i64 y)
    {
        if (x < bl || x >= br || y < bt || y >= bb)
            return 0;
        return sink->SinkGet(static_cast<i32>(x), static_cast<i32>(y)) & 0x00FFFFFFu;
    }

    /// Write one pixel through the binary raster op. The caller has
    /// clip-tested (x, y) and charged for it.
    void Emit(i64 x, i64 y, u32 rgb)
    {
        const i32 ix = static_cast<i32>(x);
        const i32 iy = static_cast<i32>(y);
        if (rop2 != kRop2Copy)
            rgb = Rop2(rop2, Rop2ReadsDst(rop2) ? (sink->SinkGet(ix, iy) & 0x00FFFFFFu) : 0u, rgb & 0x00FFFFFFu);
        sink->SinkPut(ix, iy, rgb);
    }

    /// Clip-tested pixel write the caller has already charged for.
    void Plot(i64 x, i64 y, u32 rgb)
    {
        if (Visible(x, y))
            Emit(x, y, rgb);
    }

    /// Clip-tested pixel write charged put_cost. False when the budget
    /// refused it (nothing drawn).
    bool Put(i64 x, i64 y, u32 rgb)
    {
        if (!Charge(put_cost))
            return false;
        Plot(x, y, rgb);
        return true;
    }

    /// Visible runs of row y within [x0, x1): charges put_cost (the row's
    /// clip searches), one unit per pixel of the bounds-clamped span (one
    /// per kBulkPixelsPerUnit when `bulk`) and one per clip rect walked,
    /// then calls f(l, r) for each run, left to right. Only the rects
    /// that overlap the span are walked. A row wholly outside the target
    /// still costs put_cost, so a primitive whose rows are all clipped out
    /// is metered like any other. False when the budget refused the row
    /// (nothing drawn).
    template <class F> bool EachRun(i64 x0, i64 x1, i64 y, bool bulk, F&& f)
    {
        if (Spent())
            return false;
        if (y < bt || y >= bb)
            return Charge(put_cost);
        if (x0 < bl)
            x0 = bl;
        if (x1 > br)
            x1 = br;
        if (x0 >= x1)
            return Charge(put_cost);
        u32 k0 = 0;
        u32 k1 = 0;
        if (clip != nullptr)
        {
            if (!LoadBand(y))
                return Charge(put_cost);
            k0 = FirstRightOf(band_lo, band_hi, x0);
            k1 = FirstLeftAt(k0, band_hi, x1);
        }
        const u64 px = static_cast<u64>(x1 - x0);
        if (!Charge(put_cost + (bulk ? (px / kBulkPixelsPerUnit) : px) + (k1 - k0)))
            return false;
        if (clip == nullptr)
        {
            f(x0, x1);
            return true;
        }
        for (u32 k = k0; k < k1; ++k)
        {
            ++probes;
            const i64 l = (x0 > clip[k].l) ? x0 : clip[k].l;
            const i64 r = (x1 < clip[k].r) ? x1 : clip[k].r;
            if (l < r)
                f(l, r);
        }
        return true;
    }

    /// Solid fill of the half-open rect [l, r) x [t, b). False when the
    /// budget refused part of it (what was charged before is drawn).
    bool Rect(i64 l, i64 t, i64 r, i64 b, u32 rgb)
    {
        if (l < bl)
            l = bl;
        if (t < bt)
            t = bt;
        if (r > br)
            r = br;
        if (b > bb)
            b = bb;
        if (l >= r || t >= b)
            return true;
        if (Spent())
            return false;
        if (rop2 != kRop2Copy)
        {
            if (Rop2ReadsDst(rop2))
            {
                for (i64 y = t; y < b; ++y)
                {
                    const bool ok = EachRun(l, r, y, false,
                                            [&](i64 a, i64 c)
                                            {
                                                for (i64 x = a; x < c; ++x)
                                                    Emit(x, y, rgb);
                                            });
                    if (!ok)
                        return false;
                }
                return true;
            }
            rgb = Rop2(rop2, 0u, rgb & 0x00FFFFFFu);
        }
        if (clip == nullptr)
        {
            if (!Charge(1 + static_cast<u64>(r - l) * static_cast<u64>(b - t) / kBulkPixelsPerUnit))
                return false;
            sink->SinkRect(static_cast<i32>(l), static_cast<i32>(t), static_cast<i32>(r - l), static_cast<i32>(b - t),
                           rgb);
            return true;
        }
        // Walk the bands overlapping [t, b) and, in each, only the rects
        // overlapping [l, r). A band reached here has b > t and t < b.
        probes += SearchSteps(nclip);
        for (u32 i = ClipFirstBelow(clip, nclip, t); i < nclip && static_cast<i64>(clip[i].t) < b;)
        {
            const u32 e = BandEnd(i);
            const u32 k0 = FirstRightOf(i, e, l);
            const u32 k1 = FirstLeftAt(k0, e, r);
            if (!Charge(put_cost))
                return false;
            const i64 it = (t > clip[i].t) ? t : clip[i].t;
            const i64 ib = (b < clip[i].b) ? b : clip[i].b;
            for (u32 k = k0; k < k1; ++k)
            {
                ++probes;
                const i64 il = (l > clip[k].l) ? l : clip[k].l;
                const i64 ir = (r < clip[k].r) ? r : clip[k].r;
                if (il >= ir)
                    continue;
                if (!Charge(1 + static_cast<u64>(ir - il) * static_cast<u64>(ib - it) / kBulkPixelsPerUnit))
                    return false;
                sink->SinkRect(static_cast<i32>(il), static_cast<i32>(it), static_cast<i32>(ir - il),
                               static_cast<i32>(ib - it), rgb);
            }
            i = e;
        }
        return true;
    }

    bool Span(i64 x0, i64 x1, i64 y, u32 rgb) { return Rect(x0, y, x1, y + 1, rgb); }

    /// Straight copy of `w * h` source pixels to (x, y); no raster op.
    /// Charged like a solid Rect. False when the budget refused part of it.
    bool Blit(i64 x, i64 y, const u32* src, i64 w, i64 h, u32 pitch_px)
    {
        i64 l = x;
        i64 t = y;
        i64 r = x + w;
        i64 b = y + h;
        if (l < bl)
            l = bl;
        if (t < bt)
            t = bt;
        if (r > br)
            r = br;
        if (b > bb)
            b = bb;
        if (l >= r || t >= b || src == nullptr)
            return true;
        if (Spent())
            return false;
        if (clip == nullptr)
        {
            if (!Charge(1 + static_cast<u64>(r - l) * static_cast<u64>(b - t) / kBulkPixelsPerUnit))
                return false;
            sink->SinkBlit(static_cast<i32>(l), static_cast<i32>(t),
                           src + static_cast<u64>(t - y) * pitch_px + static_cast<u64>(l - x), static_cast<i32>(r - l),
                           static_cast<i32>(b - t), pitch_px);
            return true;
        }
        probes += SearchSteps(nclip);
        for (u32 i = ClipFirstBelow(clip, nclip, t); i < nclip && static_cast<i64>(clip[i].t) < b;)
        {
            const u32 e = BandEnd(i);
            const u32 k0 = FirstRightOf(i, e, l);
            const u32 k1 = FirstLeftAt(k0, e, r);
            if (!Charge(put_cost))
                return false;
            const i64 it = (t > clip[i].t) ? t : clip[i].t;
            const i64 ib = (b < clip[i].b) ? b : clip[i].b;
            for (u32 k = k0; k < k1; ++k)
            {
                ++probes;
                const i64 il = (l > clip[k].l) ? l : clip[k].l;
                const i64 ir = (r < clip[k].r) ? r : clip[k].r;
                if (il >= ir)
                    continue;
                if (!Charge(1 + static_cast<u64>(ir - il) * static_cast<u64>(ib - it) / kBulkPixelsPerUnit))
                    return false;
                sink->SinkBlit(static_cast<i32>(il), static_cast<i32>(it),
                               src + static_cast<u64>(it - y) * pitch_px + static_cast<u64>(il - x),
                               static_cast<i32>(ir - il), static_cast<i32>(ib - it), pitch_px);
            }
            i = e;
        }
        return true;
    }
};

/// BGRA8888 bitmap sink (memory DCs, hosted tests).
struct BitmapSink
{
    u32* pixels;
    u32 stride_px;

    void SinkPut(i32 x, i32 y, u32 rgb) { pixels[static_cast<u64>(y) * stride_px + static_cast<u64>(x)] = rgb; }
    void SinkRect(i32 x, i32 y, i32 w, i32 h, u32 rgb)
    {
        for (i32 yy = 0; yy < h; ++yy)
        {
            u32* row = pixels + static_cast<u64>(y + yy) * stride_px + static_cast<u64>(x);
            for (i32 xx = 0; xx < w; ++xx)
                row[xx] = rgb;
        }
    }
    void SinkBlit(i32 x, i32 y, const u32* src, i32 w, i32 h, u32 pitch_px)
    {
        for (i32 yy = 0; yy < h; ++yy)
        {
            u32* row = pixels + static_cast<u64>(y + yy) * stride_px + static_cast<u64>(x);
            const u32* s = src + static_cast<u64>(yy) * pitch_px;
            for (i32 xx = 0; xx < w; ++xx)
                row[xx] = s[xx];
        }
    }
    u32 SinkGet(i32 x, i32 y) { return pixels[static_cast<u64>(y) * stride_px + static_cast<u64>(x)]; }
};

/// A w x h window of a larger target space: BGRA8888 pixels whose (0, 0)
/// is target pixel (ox, oy). Writes outside the window are dropped and
/// reads there return 0, so a primitive replayed through a full-size
/// target lands exactly as it would on the whole surface (target bounds
/// stay unchanged: LineSolid's analytic clip depends on them). Backs
/// ReadbackTile fills.
struct TileSink
{
    u32* pixels;
    i32 ox;
    i32 oy;
    i32 w;
    i32 h;

    bool Inside(i32 x, i32 y) const { return x >= ox && y >= oy && x - ox < w && y - oy < h; }
    u32* At(i32 x, i32 y) const { return pixels + static_cast<u64>(y - oy) * static_cast<u32>(w) + (x - ox); }
    void SinkPut(i32 x, i32 y, u32 rgb)
    {
        if (Inside(x, y))
            *At(x, y) = rgb;
    }
    void SinkRect(i32 x, i32 y, i32 rw, i32 rh, u32 rgb)
    {
        const i32 l = (x > ox) ? x : ox;
        const i32 t = (y > oy) ? y : oy;
        const i32 r = (x + rw < ox + w) ? (x + rw) : (ox + w);
        const i32 b = (y + rh < oy + h) ? (y + rh) : (oy + h);
        for (i32 yy = t; yy < b; ++yy)
        {
            u32* row = At(l, yy);
            for (i32 xx = 0; xx < r - l; ++xx)
                row[xx] = rgb;
        }
    }
    void SinkBlit(i32 x, i32 y, const u32* src, i32 bw, i32 bh, u32 pitch_px)
    {
        const i32 l = (x > ox) ? x : ox;
        const i32 t = (y > oy) ? y : oy;
        const i32 r = (x + bw < ox + w) ? (x + bw) : (ox + w);
        const i32 b = (y + bh < oy + h) ? (y + bh) : (oy + h);
        for (i32 yy = t; yy < b; ++yy)
        {
            u32* row = At(l, yy);
            const u32* s = src + static_cast<u64>(yy - y) * pitch_px + static_cast<u64>(l - x);
            for (i32 xx = 0; xx < r - l; ++xx)
                row[xx] = s[xx];
        }
    }
    u32 SinkGet(i32 x, i32 y) { return Inside(x, y) ? *At(x, y) : 0u; }
};

/// Cached readback of a rasterised surface, one tile of at most kPixels
/// pixels at a time. A tile spans tw = min(surface_w, kPixels) columns
/// and th = kPixels / tw rows, aligned to multiples of (tw, th), so a
/// row-major scan of a surface up to kPixels wide misses once per th
/// rows and a column scan once per th pixels. Read() answers (x, y)
/// from the cached tile when the caller's state key and the tile both
/// match; otherwise it calls fill(pixels, tx, ty, tw, th) exactly once
/// to raster the tile containing (x, y), row pitch tw, then answers
/// from it. The key must change whenever the surface content can (the
/// caller's version counter) and should include surface_w. Owns its
/// pixels; not thread-safe -- the caller serialises Read(). Requires
/// 0 <= x < surface_w and y >= 0.
template <u32 kPixels> struct ReadbackTile
{
    static_assert(kPixels != 0, "empty readback tile");
    static constexpr u32 kKeyWords = 4;

    bool valid = false;
    u64 key[kKeyWords] = {};
    u32 tx = 0;
    u32 ty = 0;
    u32 tw = 0;
    u32 th = 0;
    u32 px[kPixels] = {};

    void Invalidate() { valid = false; }

    template <class Fill> u32 Read(const u64 (&k)[kKeyWords], u32 x, u32 y, u32 surface_w, Fill&& fill)
    {
        const u32 want_w = (surface_w == 0 || surface_w > kPixels) ? kPixels : surface_w;
        const u32 want_h = kPixels / want_w;
        const u32 want_x = (x / want_w) * want_w;
        const u32 want_y = (y / want_h) * want_h;
        bool hit = valid && want_x == tx && want_y == ty && want_w == tw && want_h == th;
        for (u32 i = 0; i < kKeyWords && hit; ++i)
            hit = key[i] == k[i];
        if (!hit)
        {
            for (u32 i = 0; i < kKeyWords; ++i)
                key[i] = k[i];
            tx = want_x;
            ty = want_y;
            tw = want_w;
            th = want_h;
            fill(px, tx, ty, tw, th);
            valid = true;
        }
        return px[static_cast<u64>(y - ty) * tw + (x - tx)];
    }
};

/// One-pixel probe: remembers the last colour written to (px, py).
struct ProbeSink
{
    i32 px;
    i32 py;
    u32 rgb;

    void SinkPut(i32 x, i32 y, u32 c)
    {
        if (x == px && y == py)
            rgb = c;
    }
    void SinkRect(i32 x, i32 y, i32 w, i32 h, u32 c)
    {
        if (px >= x && px - x < w && py >= y && py - y < h)
            rgb = c;
    }
    void SinkBlit(i32 x, i32 y, const u32* src, i32 w, i32 h, u32 pitch_px)
    {
        if (px >= x && px - x < w && py >= y && py - y < h)
            rgb = src[static_cast<u64>(py - y) * pitch_px + static_cast<u64>(px - x)];
    }
    u32 SinkGet(i32 x, i32 y) { return (x == px && y == py) ? rgb : 0u; }
};

// ---------------------------------------------------------------
// Fills
// ---------------------------------------------------------------

/// Brush fill of the half-open span [x0, x1) on row y. A pattern
/// brush walks the row's visible runs (EachRun) and costs one unit per
/// pixel. False when the work budget refused it.
template <class T> bool BrushSpan(T& tg, i64 x0, i64 x1, i64 y, const GdiBrush& brush)
{
    if (brush.pat == nullptr || brush.pat_w == 0 || brush.pat_h == 0)
        return tg.Span(x0, x1, y, brush.rgb);
    return tg.EachRun(x0, x1, y, false,
                      [&](i64 a, i64 b)
                      {
                          for (i64 x = a; x < b; ++x)
                          {
                              const u32 c = BrushAt(brush, x, y);
                              if ((c & kPatSkipMask) == 0)
                                  tg.Emit(x, y, c);
                          }
                      });
}

/// False when the work budget refused part of the fill.
template <class T> bool FillRectBrush(T& tg, i64 x, i64 y, i64 w, i64 h, const GdiBrush& brush)
{
    if (w <= 0 || h <= 0)
        return true;
    if (brush.pat == nullptr || brush.pat_w == 0 || brush.pat_h == 0)
        return tg.Rect(x, y, x + w, y + h, brush.rgb);
    const i64 t = (y > tg.bt) ? y : tg.bt;
    const i64 b = (y + h < tg.bb) ? (y + h) : tg.bb;
    for (i64 yy = t; yy < b; ++yy)
    {
        if (!BrushSpan(tg, x, x + w, yy, brush))
            return false;
    }
    return true;
}

/// 1-px rectangle outline on the edge pixels of the box.
template <class T> void RectOutline(T& tg, i64 x, i64 y, i64 w, i64 h, u32 rgb)
{
    if (w <= 0 || h <= 0)
        return;
    tg.Rect(x, y, x + w, y + 1, rgb);
    if (h > 1)
        tg.Rect(x, y + h - 1, x + w, y + h, rgb);
    if (h > 2)
    {
        tg.Rect(x, y + 1, x + 1, y + h - 1, rgb);
        if (w > 1)
            tg.Rect(x + w - 1, y + 1, x + w, y + h - 1, rgb);
    }
}

/// Interior span of the ellipse inscribed in (x, y, w, h) on row yy.
/// The pixel set is { dx^2 b^2 + dy^2 a^2 <= a^2 b^2 } around the
/// centre (x + a, y + b) with a = w / 2, b = h / 2.
constexpr bool EllipseRowSpan(i64 x, i64 y, i64 w, i64 h, i64 yy, i64* out_x0, i64* out_x1)
{
    if (w <= 0 || h <= 0 || yy < y || yy >= y + h)
        return false;
    i64 a = w / 2;
    i64 b = h / 2;
    if (a > static_cast<i64>(kMaxCompositorEllipseRadius))
        a = kMaxCompositorEllipseRadius;
    if (b > static_cast<i64>(kMaxCompositorEllipseRadius))
        b = kMaxCompositorEllipseRadius;
    if (a == 0 || b == 0)
        return false;
    const i64 cx = x + a;
    const i64 dy = yy - (y + b);
    const i64 a2 = a * a;
    const i64 b2 = b * b;
    const i64 t = a2 * b2 - dy * dy * a2;
    if (t < 0)
        return false;
    const i64 m = static_cast<i64>(ISqrt(static_cast<u64>(t / b2)));
    i64 x0 = cx - m;
    i64 x1 = cx + m + 1;
    if (x0 < x)
        x0 = x;
    if (x1 > x + w)
        x1 = x + w;
    if (x0 >= x1)
        return false;
    *out_x0 = x0;
    *out_x1 = x1;
    return true;
}

/// One unit per row for the span maths, plus the span. False when the
/// work budget refused part of the fill.
template <class T> bool FillEllipseBrush(T& tg, i64 x, i64 y, i64 w, i64 h, const GdiBrush& brush)
{
    const i64 t = (y > tg.bt) ? y : tg.bt;
    const i64 b = (y + h < tg.bb) ? (y + h) : tg.bb;
    for (i64 yy = t; yy < b; ++yy)
    {
        if (!tg.Charge(1))
            return false;
        i64 x0 = 0;
        i64 x1 = 0;
        if (EllipseRowSpan(x, y, w, h, yy, &x0, &x1) && !BrushSpan(tg, x0, x1, yy, brush))
            return false;
    }
    return true;
}

/// 1-px midpoint ellipse outline inscribed in (x, y, w, h). Every
/// plotted point is charged (GdiTarget::Put); the walk stops when the
/// work budget runs out.
template <class T> void EllipseOutline(T& tg, i64 x, i64 y, i64 w, i64 h, u32 rgb)
{
    if (w <= 0 || h <= 0)
        return;
    if (w < 2 || h < 2)
    {
        (void)tg.Put(x, y, rgb);
        return;
    }
    i64 a = w / 2;
    i64 b = h / 2;
    if (a > static_cast<i64>(kMaxCompositorEllipseRadius))
        a = kMaxCompositorEllipseRadius;
    if (b > static_cast<i64>(kMaxCompositorEllipseRadius))
        b = kMaxCompositorEllipseRadius;
    const i64 xc = x + a;
    const i64 yc = y + b;
    const i64 a2 = a * a;
    const i64 b2 = b * b;
    auto plot4 = [&](i64 xo, i64 yo) -> bool
    {
        bool ok = tg.Put(xc + xo, yc + yo, rgb);
        if (ok && xo != 0)
            ok = tg.Put(xc - xo, yc + yo, rgb);
        if (ok && yo != 0)
        {
            ok = tg.Put(xc + xo, yc - yo, rgb);
            if (ok && xo != 0)
                ok = tg.Put(xc - xo, yc - yo, rgb);
        }
        return ok;
    };
    u32 steps = 0;
    i64 px = 0;
    i64 py = b;
    i64 d1 = b2 - a2 * b + a2 / 4;
    i64 dx = 2 * b2 * px;
    i64 dy = 2 * a2 * py;
    while (dx < dy && steps < kMaxCompositorEllipseSteps)
    {
        if (!plot4(px, py))
            return;
        ++steps;
        if (d1 < 0)
        {
            px++;
            dx += 2 * b2;
            d1 += dx + b2;
        }
        else
        {
            px++;
            py--;
            dx += 2 * b2;
            dy -= 2 * a2;
            d1 += dx - dy + b2;
        }
    }
    i64 d2 = b2 * (2 * px + 1) * (2 * px + 1) / 4 + a2 * (py - 1) * (py - 1) - a2 * b2;
    while (py >= 0 && steps < kMaxCompositorEllipseSteps)
    {
        if (!plot4(px, py))
            return;
        ++steps;
        if (d2 > 0)
        {
            py--;
            dy -= 2 * a2;
            d2 += a2 - dy;
        }
        else
        {
            py--;
            px++;
            dx += 2 * b2;
            dy -= 2 * a2;
            d2 += dx - dy + a2;
        }
    }
}

/// Ellipse outline `width` px wide: the outer ellipse minus the inner
/// one, both concentric with the box. `inside` keeps the whole ring
/// within the box (PS_INSIDEFRAME); otherwise it is centred on it.
/// One unit per row for the span maths, plus the spans; stops when the
/// work budget runs out.
template <class T> void EllipseRing(T& tg, i64 x, i64 y, i64 w, i64 h, i64 width, bool inside, u32 rgb)
{
    if (width <= 1)
    {
        EllipseOutline(tg, x, y, w, h, rgb);
        return;
    }
    const i64 o = inside ? 0 : (width / 2);
    const i64 ox = x - o;
    const i64 oy = y - o;
    const i64 ow = w + 2 * o;
    const i64 oh = h + 2 * o;
    const i64 ix = ox + width;
    const i64 iy = oy + width;
    const i64 iw = ow - 2 * width;
    const i64 ih = oh - 2 * width;
    const i64 t = (oy > tg.bt) ? oy : tg.bt;
    const i64 b = (oy + oh < tg.bb) ? (oy + oh) : tg.bb;
    for (i64 yy = t; yy < b; ++yy)
    {
        if (!tg.Charge(1))
            return;
        i64 x0 = 0;
        i64 x1 = 0;
        if (!EllipseRowSpan(ox, oy, ow, oh, yy, &x0, &x1))
            continue;
        i64 h0 = 0;
        i64 h1 = 0;
        if (iw > 0 && ih > 0 && EllipseRowSpan(ix, iy, iw, ih, yy, &h0, &h1))
        {
            if (!tg.Span(x0, h0, yy, rgb) || !tg.Span(h1, x1, yy, rgb))
                return;
        }
        else if (!tg.Span(x0, x1, yy, rgb))
        {
            return;
        }
    }
}

namespace detail
{

constexpr i64 PolyCrossX(const GdiCross& e)
{
    return e.q + ((e.r != 0) ? 1 : 0);
}

constexpr void PolySwap(GdiCross* e, u32 a, u32 b)
{
    const GdiCross t = e[a];
    e[a] = e[b];
    e[b] = t;
}

/// Max-heap sift on row0. Charges one unit per level; false when the
/// work limit is reached.
constexpr bool PolyHeapSift(GdiCross* e, u32 root, u32 n, u64* work, u64 limit)
{
    for (;;)
    {
        u32 child = 2u * root + 1u;
        if (child >= n)
            return true;
        if (++*work > limit)
            return false;
        if (child + 1u < n && e[child + 1u].row0 > e[child].row0)
            ++child;
        if (e[root].row0 >= e[child].row0)
            return true;
        PolySwap(e, root, child);
        root = child;
    }
}

/// Heap sort of the edge table by first row: O(n log n) and no recursion.
constexpr bool PolySortByRow(GdiCross* e, u32 n, u64* work, u64 limit)
{
    for (u32 i = n / 2u; i > 0; --i)
    {
        if (!PolyHeapSift(e, i - 1u, n, work, limit))
            return false;
    }
    for (u32 end = n; end > 1; --end)
    {
        PolySwap(e, 0, end - 1u);
        if (!PolyHeapSift(e, 0, end - 1u, work, limit))
            return false;
    }
    return true;
}

/// Max-heap sift over the active list (slots [0, n)) keyed on the
/// current crossing. One unit per level.
constexpr bool PolySlotSift(GdiCross* e, u32 root, u32 n, u64* work, u64 limit)
{
    for (;;)
    {
        u32 child = 2u * root + 1u;
        if (child >= n)
            return true;
        if (++*work > limit)
            return false;
        if (child + 1u < n && PolyCrossX(e[e[child + 1u].slot]) > PolyCrossX(e[e[child].slot]))
            ++child;
        if (PolyCrossX(e[e[root].slot]) >= PolyCrossX(e[e[child].slot]))
            return true;
        const u32 t = e[root].slot;
        e[root].slot = e[child].slot;
        e[child].slot = t;
        root = child;
    }
}

/// Heap sort of the active list by crossing. Used on rows where many
/// edges start at once (insertion would cost O(added * active) there).
constexpr bool PolySortActive(GdiCross* e, u32 n, u64* work, u64 limit)
{
    for (u32 i = n / 2u; i > 0; --i)
    {
        if (!PolySlotSift(e, i - 1u, n, work, limit))
            return false;
    }
    for (u32 end = n; end > 1; --end)
    {
        const u32 t = e[0].slot;
        e[0].slot = e[end - 1u].slot;
        e[end - 1u].slot = t;
        if (!PolySlotSift(e, 0, end - 1u, work, limit))
            return false;
    }
    return true;
}

template <class T>
bool FillPolygonAet(T& tg, const GdiPoint* pts, const u32* counts, u32 ncontours, u64 total, u32 shift, bool winding,
                    const GdiBrush& brush, GdiCross* e, u64 limit, u64* work)
{
    // Every vertex is scanned once for the range check and once while
    // building edges; charge both up front.
    if (2u * total > limit)
        return false;
    *work += 2u * total;
    for (u64 i = 0; i < total; ++i)
    {
        if (pts[i].x < -kPolyCoordMax || pts[i].x > kPolyCoordMax || pts[i].y < -kPolyCoordMax ||
            pts[i].y > kPolyCoordMax)
            return false;
    }
    const i64 S = 1LL << shift;
    u32 ne = 0;
    i64 yend = 0;
    u64 base = 0;
    for (u32 c = 0; c < ncontours; ++c)
    {
        const u32 n = counts[c];
        for (u32 i = 0; i < n && n >= 2; ++i)
        {
            const GdiPoint& p0 = pts[base + i];
            const GdiPoint& p1 = pts[base + ((i + 1 < n) ? (i + 1) : 0)];
            if (p0.y == p1.y)
                continue;
            const bool down = p1.y > p0.y;
            const i64 xt = 2 * static_cast<i64>(down ? p0.x : p1.x);
            const i64 yt = 2 * static_cast<i64>(down ? p0.y : p1.y);
            const i64 xb = 2 * static_cast<i64>(down ? p1.x : p0.x);
            const i64 yb = 2 * static_cast<i64>(down ? p1.y : p0.y);
            // Rows whose centre 2yS + S lies in [yt, yb).
            i64 r0 = CeilDiv(yt - S, 2 * S);
            i64 r1 = CeilDiv(yb - S, 2 * S);
            if (r0 < tg.bt)
                r0 = tg.bt;
            if (r1 > tg.bb)
                r1 = tg.bb;
            if (r0 >= r1)
                continue;
            // Crossing X = xt + (cy - yt)(xb - xt)/(yb - yt); the first pixel
            // whose centre 2xS + S >= X is ceil((X - S) / 2S) = ceil(num / d).
            const i64 den = yb - yt;
            const i64 cy = 2 * r0 * S + S;
            const i64 num = xt * den + (cy - yt) * (xb - xt) - S * den;
            const i64 d = 2 * S * den;
            const i64 step = 2 * S * (xb - xt);
            GdiCross& ed = e[ne++];
            ed.q = FloorDiv(num, d);
            ed.r = num - ed.q * d;
            ed.d = d;
            ed.qs = FloorDiv(step, d);
            ed.rs = step - ed.qs * d;
            ed.row0 = static_cast<i32>(r0);
            ed.row1 = static_cast<i32>(r1);
            ed.dir = down ? 1 : -1;
            ed.slot = 0;
            if (r1 > yend)
                yend = r1;
        }
        base += n;
    }
    if (ne == 0)
        return true;
    if (!PolySortByRow(e, ne, work, limit))
        return false;

    const bool patterned = brush.pat != nullptr && brush.pat_w != 0 && brush.pat_h != 0;
    u32 nact = 0;
    u32 next = 0;
    i64 y = e[0].row0;
    while (y < yend)
    {
        // Retire edges that ended above this row, keeping x order.
        u32 kept = 0;
        for (u32 k = 0; k < nact; ++k)
        {
            const u32 ei = e[k].slot;
            if (e[ei].row1 > y)
                e[kept++].slot = ei;
        }
        nact = kept;
        const u32 before_add = nact;
        while (next < ne && e[next].row0 <= y)
            e[nact++].slot = next++;
        u32 lg = 1;
        while (lg < 32 && (1u << lg) < nact)
            ++lg;
        const bool batch = nact - before_add > lg;
        if (nact == 0)
        {
            if (next >= ne)
                break;
            y = e[next].row0;
            continue;
        }
        if (nact > limit - *work)
            return false;
        *work += nact;
        // The order of the previous row is almost right: insertion sort
        // costs one unit per swap, and two edges swap at most once per
        // crossing, so a polygon pays its intersection count in total.
        // A row where more than log2(active) edges start is heap-sorted
        // instead, so a fan of edges sharing a top row costs
        // O(active log active) rather than O(added * active).
        if (batch && !PolySortActive(e, nact, work, limit))
            return false;
        for (u32 k = 1; k < nact && !batch; ++k)
        {
            const u32 ei = e[k].slot;
            const i64 xk = PolyCrossX(e[ei]);
            u32 j = k;
            while (j > 0 && PolyCrossX(e[e[j - 1].slot]) > xk)
            {
                if (++*work > limit)
                    return false;
                e[j].slot = e[j - 1].slot;
                --j;
            }
            e[j].slot = ei;
        }
        // Spans: a clipped target walks the band's rects that overlap the
        // span (BrushSpan / GdiTarget::Rect); a pattern brush also costs
        // one unit per pixel, a solid one one per kBulkPixelsPerUnit.
        bool row_visible = true;
        u64 band = 0;
        if (tg.Clipped())
        {
            row_visible = tg.LoadBand(y);
            band = row_visible ? static_cast<u64>(tg.band_hi - tg.band_lo) : 0;
        }
        auto span = [&](i64 x0, i64 x1) -> bool
        {
            u64 cost = 1 + band;
            const i64 l = (x0 > tg.bl) ? x0 : tg.bl;
            const i64 r = (x1 < tg.br) ? x1 : tg.br;
            if (r > l)
                cost += patterned ? static_cast<u64>(r - l) : static_cast<u64>(r - l) / kBulkPixelsPerUnit;
            if (cost > limit - *work)
                return false;
            *work += cost;
            (void)BrushSpan(tg, x0, x1, y, brush);
            return true;
        };
        if (row_visible)
        {
            if (winding)
            {
                i32 wn = 0;
                for (u32 k = 0; k + 1 < nact; ++k)
                {
                    const GdiCross& a = e[e[k].slot];
                    const GdiCross& b = e[e[k + 1].slot];
                    wn += a.dir;
                    const i64 xa = PolyCrossX(a);
                    const i64 xb = PolyCrossX(b);
                    if (wn != 0 && xa < xb && !span(xa, xb))
                        return false;
                }
            }
            else
            {
                for (u32 k = 0; k + 1 < nact; k += 2)
                {
                    const i64 xa = PolyCrossX(e[e[k].slot]);
                    const i64 xb = PolyCrossX(e[e[k + 1].slot]);
                    if (xa < xb && !span(xa, xb))
                        return false;
                }
            }
        }
        for (u32 k = 0; k < nact; ++k)
        {
            GdiCross& a = e[e[k].slot];
            a.q += a.qs;
            a.r += a.rs;
            if (a.r >= a.d)
            {
                a.r -= a.d;
                ++a.q;
            }
        }
        ++y;
    }
    return true;
}

} // namespace detail

/// Fill a set of closed contours. `pts` holds the contours back to
/// back, `counts[i]` vertices each; coordinates carry `shift`
/// fractional bits and must lie within +/-kPolyCoordMax. A pixel is
/// inside when its centre is: an edge covers scanline y when
/// ytop <= y + 0.5 < ybot, and a span starts at the first pixel whose
/// centre is at or right of the crossing, so shared edges are painted
/// once and bottom / right edges are excluded.
///
/// Scanline active-edge table: edges are built once (clamped to the
/// target rows), heap-sorted by first row, and each row advances the
/// active edges by an integer DDA and re-sorts them by insertion from
/// the previous row's order. Work is O(V log V + sum over rows of
/// active edges + edge intersections + spans), and is hard-capped at
/// min(kPolyWorkPerCall, *tg.work_budget) units (see kPolyWorkPerCall);
/// the budget is charged with the work actually done. Returns true when
/// the whole fill was drawn, false when the input was rejected or the
/// cap cut it short. `scratch` must hold one entry per vertex.
template <class T>
bool FillPolygon(T& tg, const GdiPoint* pts, const u32* counts, u32 ncontours, u32 shift, bool winding,
                 const GdiBrush& brush, GdiCross* scratch, u32 scratch_cap)
{
    if (pts == nullptr || counts == nullptr || scratch == nullptr || shift > 8)
        return false;
    u64 total = 0;
    for (u32 c = 0; c < ncontours; ++c)
        total += counts[c];
    if (total == 0 || total > scratch_cap)
        return false;
    u64 limit = kPolyWorkPerCall;
    u64* const shared = tg.work_budget;
    if (shared != nullptr && *shared < limit)
        limit = *shared;
    u64 work = 0;
    // The edge table meters its own spans against `limit`; unmeter the
    // target while it runs so they are not charged twice.
    tg.work_budget = nullptr;
    const bool done =
        detail::FillPolygonAet(tg, pts, counts, ncontours, total, shift, winding, brush, scratch, limit, &work);
    tg.work_budget = shared;
    if (work > limit)
        work = limit;
    if (shared != nullptr)
        *shared -= work;
    return done;
}

// ---------------------------------------------------------------
// Lines
// ---------------------------------------------------------------

/// Solid 1-px line, both end points drawn. The segment is clipped
/// analytically to the target bounds first, so the step count is
/// bounded by the bounds and extreme coordinates cannot overflow. Each
/// point costs put_cost; a line the work budget cannot cover is not
/// drawn.
template <class T> void LineSolid(T& tg, i64 ax, i64 ay, i64 bx, i64 by, u32 rgb)
{
    i64 x0 = 0;
    i64 y0 = 0;
    i64 x1 = 0;
    i64 y1 = 0;
    if (!ClipSegmentToRectI64(ax, ay, bx, by, tg.bl, tg.bt, tg.br, tg.bb, &x0, &y0, &x1, &y1))
        return;
    const i64 dx_l = (x1 >= x0) ? (x1 - x0) : (x0 - x1);
    const i64 sx = (x1 >= x0) ? 1 : -1;
    const i64 dy_l = -((y1 >= y0) ? (y1 - y0) : (y0 - y1));
    const i64 sy = (y1 >= y0) ? 1 : -1;
    i64 err = dx_l + dy_l;
    const u32 cap = 2u * static_cast<u32>(kCoordLimit) + 2u;
    // Bresenham plots max(|dx|, |dy|) + 1 points; charge them up front.
    const i64 npts = ((dx_l > -dy_l) ? dx_l : -dy_l) + 1;
    if (!tg.Charge(static_cast<u64>(npts) * tg.put_cost))
        return;
    for (u32 step = 0; step < cap; ++step)
    {
        tg.Plot(x0, y0, rgb);
        if (x0 == x1 && y0 == y1)
            break;
        const i64 e2 = 2 * err;
        if (e2 >= dy_l)
        {
            err += dy_l;
            x0 += sx;
        }
        if (e2 <= dx_l)
        {
            err += dx_l;
            y0 += sy;
        }
    }
}

/// Position inside a dash pattern after `phase` pixels: the run index
/// and the pixels left in that run.
constexpr void DashSeek(const GdiPen& pen, u64 phase, u32* out_idx, u32* out_left)
{
    u64 total = 0;
    for (u32 i = 0; i < pen.dash_count; ++i)
        total += pen.dash[i];
    u32 idx = 0;
    u64 rem = (total != 0) ? (phase % total) : 0;
    while (idx < pen.dash_count && rem >= pen.dash[idx])
    {
        rem -= pen.dash[idx];
        ++idx;
    }
    if (idx >= pen.dash_count)
        idx = 0;
    *out_idx = idx;
    *out_left = (pen.dash_count != 0) ? static_cast<u32>(pen.dash[idx] - rem) : 0;
}

constexpr bool DashValid(const GdiPen& pen)
{
    if (pen.dash_count == 0)
        return true;
    if (pen.dash_count > kMaxDashRuns || (pen.dash_count & 1u) != 0)
        return false;
    for (u32 i = 0; i < pen.dash_count; ++i)
    {
        if (pen.dash[i] == 0 || pen.dash[i] > 4096)
            return false;
    }
    return true;
}

/// Styled 1-px line. One pattern pixel per major-axis step; the end
/// point is not drawn, so a polyline's shared vertices are counted
/// once. Returns the number of pattern pixels consumed
/// (max(|dx|, |dy|)); coordinates must be within +/-kCoordLimit. Each
/// step costs put_cost; a line the work budget cannot cover is not
/// drawn (its pattern pixels still count as consumed).
template <class T> u32 LineStyled(T& tg, i64 x0, i64 y0, i64 x1, i64 y1, const GdiPen& pen, u64 phase)
{
    const i64 dx = x1 - x0;
    const i64 dy = y1 - y0;
    const i64 adx = (dx < 0) ? -dx : dx;
    const i64 ady = (dy < 0) ? -dy : dy;
    const i64 sx = (dx < 0) ? -1 : 1;
    const i64 sy = (dy < 0) ? -1 : 1;
    const i64 steps = (adx > ady) ? adx : ady;
    if (steps > 2 * static_cast<i64>(kCoordLimit) || pen.dash_count == 0)
        return 0;
    if (!tg.Charge(static_cast<u64>(steps) * tg.put_cost))
        return static_cast<u32>(steps);
    u32 idx = 0;
    u32 left = 0;
    DashSeek(pen, phase, &idx, &left);
    i64 x = x0;
    i64 y = y0;
    i64 err = steps / 2;
    for (i64 i = 0; i < steps; ++i)
    {
        if ((idx & 1u) == 0)
            tg.Plot(x, y, pen.rgb);
        else if (pen.gap_opaque)
            tg.Plot(x, y, pen.gap_rgb);
        if (--left == 0)
        {
            idx = (idx + 1 < pen.dash_count) ? (idx + 1) : 0;
            left = pen.dash[idx];
        }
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
    return static_cast<u32>(steps);
}

/// Scratch for wide strokes. Caller-owned; one per concurrent stroke.
struct StrokeScratch
{
    GdiPoint* pts;
    u32 pts_cap;
    u32* counts;
    u32 counts_cap;
    GdiCross* cross;
    u32 cross_cap; // >= pts_cap
    u32 npts;
    u32 ncontours;
};

namespace detail
{

constexpr i64 kStrokeS = 1LL << kStrokeShift;

template <class T> void StrokeFlush(T& tg, StrokeScratch& s, u32 rgb)
{
    if (s.ncontours != 0)
    {
        const GdiBrush b{rgb, nullptr, 0, 0, 0, 0};
        FillPolygon(tg, s.pts, s.counts, s.ncontours, kStrokeShift, true, b, s.cross, s.cross_cap);
    }
    s.npts = 0;
    s.ncontours = 0;
}

/// Append one convex contour, normalised to a positive shoelace sum so
/// a WINDING fill paints the union of all contours exactly once.
template <class T> void StrokeContour(T& tg, StrokeScratch& s, const GdiPoint* p, u32 n, u32 rgb)
{
    if (n < 3 || n > s.pts_cap)
        return;
    if (s.npts + n > s.pts_cap || s.ncontours + 1 > s.counts_cap)
        StrokeFlush(tg, s, rgb);
    i64 area2 = 0;
    for (u32 i = 0; i < n; ++i)
    {
        const GdiPoint& a = p[i];
        const GdiPoint& b = p[(i + 1 < n) ? (i + 1) : 0];
        area2 += static_cast<i64>(a.x) * b.y - static_cast<i64>(b.x) * a.y;
    }
    if (area2 == 0)
        return;
    for (u32 i = 0; i < n; ++i)
        s.pts[s.npts + i] = (area2 > 0) ? p[i] : p[n - 1 - i];
    s.npts += n;
    s.counts[s.ncontours++] = n;
}

template <class T> void StrokeDisc(T& tg, StrokeScratch& s, i64 cx, i64 cy, i64 r, u32 rgb)
{
    constexpr u32 kMaxN = 48;
    u32 n = 12 + static_cast<u32>(r >> kStrokeShift);
    if (n > kMaxN)
        n = kMaxN;
    GdiPoint p[kMaxN];
    for (u32 i = 0; i < n; ++i)
    {
        const i64 ang = static_cast<i64>(i) * 3600 / n;
        p[i].x = static_cast<i32>(cx + ((r * CosTenthsQ16(ang) + 32768) >> 16));
        p[i].y = static_cast<i32>(cy + ((r * SinTenthsQ16(ang) + 32768) >> 16));
    }
    StrokeContour(tg, s, p, n, rgb);
}

/// Left-normal offset of length r for the direction (dx, dy).
constexpr void StrokeOffset(i64 dx, i64 dy, i64 r, i64* ox, i64* oy)
{
    const i64 len_q8 = static_cast<i64>(ISqrt(static_cast<u64>(dx * dx + dy * dy) << 16));
    if (len_q8 == 0)
    {
        *ox = 0;
        *oy = 0;
        return;
    }
    const i64 nx = -dy * r * 256;
    const i64 ny = dx * r * 256;
    *ox = (nx >= 0) ? ((nx + len_q8 / 2) / len_q8) : -((-nx + len_q8 / 2) / len_q8);
    *oy = (ny >= 0) ? ((ny + len_q8 / 2) / len_q8) : -((-ny + len_q8 / 2) / len_q8);
}

} // namespace detail

/// Geometric stroke of a polyline `pen.width` (> 1) px wide: one quad
/// per segment plus the pen's caps and joins, unioned by a WINDING
/// fill so overlapping pieces are painted once (which keeps
/// destination-reading raster ops exact). Points are pixel
/// coordinates within +/-kCoordLimit; a line runs through pixel
/// centres. Dash patterns are not applied to wide strokes.
template <class T> void StrokeWide(T& tg, const GdiPoint* pts, u32 n, bool closed, const GdiPen& pen, StrokeScratch& s)
{
    using namespace detail;
    if (pts == nullptr || n == 0 || pen.width < 2)
        return;
    s.npts = 0;
    s.ncontours = 0;
    const i64 r = static_cast<i64>(pen.width) * kStrokeS / 2;
    auto fx = [](i32 v) -> i64 { return static_cast<i64>(v) * kStrokeS + kStrokeS / 2; };
    if (n == 1)
    {
        if (pen.cap == kCapRound)
            StrokeDisc(tg, s, fx(pts[0].x), fx(pts[0].y), r, pen.rgb);
        StrokeFlush(tg, s, pen.rgb);
        return;
    }
    const u32 edges = closed ? n : (n - 1);
    bool have_prev = false;
    i64 pox = 0;
    i64 poy = 0;
    i64 pdx = 0;
    i64 pdy = 0;
    i64 fox = 0; // first edge, for the closing join
    i64 foy = 0;
    i64 fdx = 0;
    i64 fdy = 0;
    bool have_first = false;
    auto join = [&](i64 vx, i64 vy, i64 aox, i64 aoy, i64 adx, i64 ady, i64 box, i64 boy, i64 bdx, i64 bdy)
    {
        (void)adx;
        (void)ady;
        if (pen.join == kJoinRound)
        {
            StrokeDisc(tg, s, vx, vy, r, pen.rgb);
            return;
        }
        // The outer side is the one the next segment turns away from.
        const i64 side = (aox * bdx + aoy * bdy < 0) ? 1 : -1;
        GdiPoint q[4];
        q[0] = {static_cast<i32>(vx), static_cast<i32>(vy)};
        q[1] = {static_cast<i32>(vx + side * aox), static_cast<i32>(vy + side * aoy)};
        q[2] = {static_cast<i32>(vx + side * box), static_cast<i32>(vy + side * boy)};
        if (pen.join == kJoinMiter)
        {
            const i64 dot = aox * box + aoy * boy;
            const i64 den = r * r + dot;
            const i64 sxo = aox + box;
            const i64 syo = aoy + boy;
            // |tip - v| = |a + b| r^2 / den; keep it within kMiterLimit * r.
            if (den > 0 && (sxo * sxo + syo * syo) * r * r <= static_cast<i64>(kMiterLimit) * kMiterLimit * den * den)
            {
                q[3] = q[2];
                q[2] = {static_cast<i32>(vx + side * (sxo * r * r / den)),
                        static_cast<i32>(vy + side * (syo * r * r / den))};
                StrokeContour(tg, s, q, 4, pen.rgb);
                return;
            }
        }
        StrokeContour(tg, s, q, 3, pen.rgb);
    };
    for (u32 e = 0; e < edges; ++e)
    {
        const GdiPoint& a = pts[e];
        const GdiPoint& b = pts[(e + 1 < n) ? (e + 1) : 0];
        const i64 dx = static_cast<i64>(b.x) - a.x;
        const i64 dy = static_cast<i64>(b.y) - a.y;
        if (dx == 0 && dy == 0)
            continue;
        i64 ox = 0;
        i64 oy = 0;
        StrokeOffset(dx, dy, r, &ox, &oy);
        i64 ax = fx(a.x);
        i64 ay = fx(a.y);
        i64 bx = fx(b.x);
        i64 by = fx(b.y);
        if (have_prev)
            join(ax, ay, pox, poy, pdx, pdy, ox, oy, dx, dy);
        // Along-direction vector of length r is the offset rotated back: (oy, -ox).
        const bool first_open = !closed && !have_prev;
        const bool last_open = !closed && e + 1 == edges;
        if (first_open && pen.cap == kCapSquare)
        {
            ax -= oy;
            ay += ox;
        }
        if (last_open && pen.cap == kCapSquare)
        {
            bx += oy;
            by -= ox;
        }
        if (first_open && pen.cap == kCapRound)
            StrokeDisc(tg, s, ax, ay, r, pen.rgb);
        if (last_open && pen.cap == kCapRound)
            StrokeDisc(tg, s, bx, by, r, pen.rgb);
        GdiPoint q[4];
        q[0] = {static_cast<i32>(ax + ox), static_cast<i32>(ay + oy)};
        q[1] = {static_cast<i32>(bx + ox), static_cast<i32>(by + oy)};
        q[2] = {static_cast<i32>(bx - ox), static_cast<i32>(by - oy)};
        q[3] = {static_cast<i32>(ax - ox), static_cast<i32>(ay - oy)};
        StrokeContour(tg, s, q, 4, pen.rgb);
        if (!have_first)
        {
            have_first = true;
            fox = ox;
            foy = oy;
            fdx = dx;
            fdy = dy;
        }
        have_prev = true;
        pox = ox;
        poy = oy;
        pdx = dx;
        pdy = dy;
    }
    if (closed && have_prev && have_first)
        join(fx(pts[0].x), fx(pts[0].y), pox, poy, pdx, pdy, fox, foy, fdx, fdy);
    if (!have_prev && pen.cap == kCapRound)
        StrokeDisc(tg, s, fx(pts[0].x), fx(pts[0].y), r, pen.rgb);
    StrokeFlush(tg, s, pen.rgb);
}

/// Stroke a polyline with `pen`. Cosmetic (width <= 1) solid pens draw
/// every segment with both end points; styled pens run the dash
/// pattern along the whole polyline. Returns the pattern pixels
/// consumed (0 for solid and wide pens).
template <class T>
u32 StrokePolyline(T& tg, const GdiPoint* pts, u32 n, bool closed, const GdiPen& pen, StrokeScratch& s)
{
    if (pts == nullptr || n == 0)
        return 0;
    if (pen.width > 1)
    {
        StrokeWide(tg, pts, n, closed, pen, s);
        return 0;
    }
    if (n == 1)
    {
        (void)tg.Put(pts[0].x, pts[0].y, pen.rgb);
        return 0;
    }
    const u32 edges = closed ? n : (n - 1);
    u32 used = 0;
    for (u32 e = 0; e < edges; ++e)
    {
        const GdiPoint& a = pts[e];
        const GdiPoint& b = pts[(e + 1 < n) ? (e + 1) : 0];
        if (pen.dash_count == 0)
            LineSolid(tg, a.x, a.y, b.x, b.y, pen.rgb);
        else
            used += LineStyled(tg, a.x, a.y, b.x, b.y, pen, static_cast<u64>(pen.phase) + used);
    }
    return used;
}

// ---------------------------------------------------------------
// Blit with a ternary raster op
// ---------------------------------------------------------------

/// Combine `w * h` source pixels (nullptr when the op has no source
/// term) with the brush and the destination at (x, y). The general
/// path walks each row's visible runs and costs one unit per pixel;
/// it stops when the work budget runs out.
template <class T>
void BlitRop(T& tg, i64 x, i64 y, i64 w, i64 h, const u32* src, u32 pitch_px, u32 rop3, const GdiBrush& brush)
{
    if (w <= 0 || h <= 0)
        return;
    const bool uses_src = Rop3UsesSrc(rop3);
    if (uses_src && src == nullptr)
        return;
    if (((rop3 >> 16) & 0xFFu) == 0xCCu && tg.rop2 == kRop2Copy)
    {
        (void)tg.Blit(x, y, src, w, h, pitch_px);
        return;
    }
    const bool uses_dst = Rop3UsesDst(rop3);
    const bool uses_pat = Rop3UsesPat(rop3);
    const i64 l = (x > tg.bl) ? x : tg.bl;
    const i64 t = (y > tg.bt) ? y : tg.bt;
    const i64 r = (x + w < tg.br) ? (x + w) : tg.br;
    const i64 b = (y + h < tg.bb) ? (y + h) : tg.bb;
    for (i64 yy = t; yy < b; ++yy)
    {
        const bool ok = tg.EachRun(
            l, r, yy, false,
            [&](i64 a, i64 c)
            {
                for (i64 xx = a; xx < c; ++xx)
                {
                    const u32 s =
                        uses_src ? (src[static_cast<u64>(yy - y) * pitch_px + static_cast<u64>(xx - x)] & 0x00FFFFFFu)
                                 : 0u;
                    const u32 p = uses_pat ? (BrushAt(brush, xx, yy) & 0x00FFFFFFu) : 0u;
                    const u32 d = uses_dst ? tg.Get(xx, yy) : 0u;
                    tg.Emit(xx, yy, Rop3(rop3, p, s, d));
                }
            });
        if (!ok)
            return;
    }
}

// ---------------------------------------------------------------
// Text
// ---------------------------------------------------------------

/// Draw a run of fixed-cell bitmap glyphs. Each glyph is 8 columns by
/// run.glyph_h rows, scaled (nearest) to cell_w x cell_h and rotated
/// counter-clockwise by run.escapement tenths of a degree about
/// (run.x, run.y), the cell's top-left corner. Each row of the device
/// bounding box walks its visible runs (one unit per pixel); drawing
/// stops when the work budget runs out.
template <class T> void DrawTextRun(T& tg, const GdiTextRun& run)
{
    if (run.text == nullptr || run.len == 0 || run.glyph == nullptr || run.glyph_h == 0 || run.cell_w == 0 ||
        run.cell_h == 0)
        return;
    const i64 W = static_cast<i64>(run.len) * run.cell_w;
    const i64 H = run.cell_h;
    i64 esc = run.escapement % 3600;
    if (esc < 0)
        esc += 3600;
    const bool rot = esc != 0;
    const i64 c = CosTenthsQ16(esc);
    const i64 sn = SinTenthsQ16(esc);
    // Device bbox of the run rectangle [0, W) x [0, H) in cell space:
    // X = x + u cos + v sin, Y = y - u sin + v cos.
    i64 x0 = run.x;
    i64 y0 = run.y;
    i64 x1 = run.x + W;
    i64 y1 = run.y + H;
    if (rot)
    {
        const i64 us[4] = {0, W, 0, W};
        const i64 vs[4] = {0, 0, H, H};
        for (u32 i = 0; i < 4; ++i)
        {
            const i64 X = run.x + FloorDiv(us[i] * c + vs[i] * sn, 65536);
            const i64 Y = run.y + FloorDiv(-us[i] * sn + vs[i] * c, 65536);
            if (i == 0 || X < x0)
                x0 = X;
            if (i == 0 || X > x1)
                x1 = X;
            if (i == 0 || Y < y0)
                y0 = Y;
            if (i == 0 || Y > y1)
                y1 = Y;
        }
        x0 -= 1;
        y0 -= 1;
        x1 += 2;
        y1 += 2;
    }
    if (x0 < tg.bl)
        x0 = tg.bl;
    if (y0 < tg.bt)
        y0 = tg.bt;
    if (x1 > tg.br)
        x1 = tg.br;
    if (y1 > tg.bb)
        y1 = tg.bb;
    const i64 thick = (H >= 32) ? (H / 16) : 1;
    const i64 under0 = H - thick;
    const i64 strike0 = H - H / 3;
    auto pixel = [&](i64 X, i64 Y)
    {
        i64 u = X - run.x;
        i64 v = Y - run.y;
        if (rot)
        {
            const i64 du = u;
            const i64 dv = v;
            u = FloorDiv(du * c - dv * sn + 32768, 65536);
            v = FloorDiv(du * sn + dv * c + 32768, 65536);
        }
        if (u < 0 || u >= W || v < 0 || v >= H)
            return;
        bool ink = (run.underline && v >= under0) || (run.strikeout && v >= strike0 && v < strike0 + thick);
        if (!ink)
        {
            const u8* g = run.glyph(run.text[u / run.cell_w]);
            if (g != nullptr)
            {
                const u32 col = static_cast<u32>((u % run.cell_w) * 8 / run.cell_w);
                const u32 row = static_cast<u32>(v * run.glyph_h / H);
                ink = (g[row] & (0x80u >> col)) != 0;
            }
        }
        if (ink)
            tg.Emit(X, Y, run.fg);
        else if (run.opaque)
            tg.Emit(X, Y, run.bg);
    };
    for (i64 Y = y0; Y < y1; ++Y)
    {
        const bool ok = tg.EachRun(x0, x1, Y, false,
                                   [&](i64 a, i64 b)
                                   {
                                       for (i64 X = a; X < b; ++X)
                                           pixel(X, Y);
                                   });
        if (!ok)
            return;
    }
}

} // namespace duetos::drivers::video::gdiraster
