#include "drivers/video/ttf_raster.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/glyph_cache.h"
#include "util/utf8.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h> // _InterlockedExchange8 (hosted test build only)
#endif

namespace duetos::drivers::video
{

namespace
{

using arch::SerialWrite;

// 8x vertical supersample combined with Q6 (64-step) analytic horizontal span
// coverage per subrow -> 512 subpixel levels mapped smoothly into 0..255 alpha
// (16x finer grayscale gradation than the previous 4x4 grid, eliminating jagged
// diagonal stems and curves in TTF titles, labels, and calculator numerals).
constexpr u32 kSS = 8;
constexpr u32 kHSubBits = 6; // 64 horizontal substeps per output pixel
constexpr u32 kHSubSteps = 1U << kHSubBits;
constexpr u32 kCoverMax = kSS * kHSubSteps; // 512 -> shift >> 9 for / 512

// Max per-glyph edge count. Chrome glyphs have well under 200 edges
// each at 4× supersample; at higher counts the rasterizer truncates
// rather than allocate.
constexpr u32 kMaxEdges = 4096;

// One straight-line edge in supersample-pixel space, flipped so
// `y0 <= y1` (so per-row tests just check `y0 <= y < y1`).
struct Edge
{
    i32 x0_q16; // X at y0, Q16.16 fixed point
    i32 dx_q16; // X step per +1 in y, Q16.16
    i32 y0;     // start scanline (inclusive), supersample units
    i32 y1;     // end scanline (exclusive)
};

// Flat array of the glyph's edges after Bezier flattening. Plain
// global to avoid touching the heap or wasting kernel-stack budget;
// the rasterizer is called from the chrome paint path, not
// concurrently.
constinit Edge g_edges[kMaxEdges]{};
constinit u32 g_edge_count = 0;

// Raster work counters behind `TtfRasterStatsRead` (the glyph cache keeps
// its own). Plain u64: bumped only on the paint path, read racily by
// diagnostics.
constinit u64 g_glyphs_drawn = 0;
constinit u64 g_glyphs_rasterised = 0;
constinit u64 g_edge_tests = 0;
constinit u64 g_cache_bypassed = 0;

// Map a Q16.16 coordinate to the nearest supersample row. Truncating with
// `>> 16` biased every edge upward by as much as one complete 4x subrow;
// at 13 px that promoted a 0.08 px cap overshoot into 25% coverage on an
// otherwise empty row. Use symmetric rounding so positive and negative
// coordinates have the same sampling rule.
i32 RoundQ16ToInt(i32 value)
{
    const i64 wide = value;
    if (wide >= 0)
        return static_cast<i32>((wide + 0x8000) >> 16);
    return -static_cast<i32>((-wide + 0x8000) >> 16);
}

// Add a straight edge from `(x0, y0)` to `(x1, y1)` — supersample
// units, Q16.16 X. Skips horizontal edges (no contribution to
// even-odd parity at any scanline).
void AddEdge(i32 x0_q16, i32 y0, i32 x1_q16, i32 y1)
{
    if (g_edge_count >= kMaxEdges)
        return;
    if (y0 == y1)
        return;
    Edge& e = g_edges[g_edge_count++];
    if (y0 < y1)
    {
        e.y0 = y0;
        e.y1 = y1;
        e.x0_q16 = x0_q16;
        e.dx_q16 = (x1_q16 - x0_q16) / (y1 - y0);
    }
    else
    {
        e.y0 = y1;
        e.y1 = y0;
        e.x0_q16 = x1_q16;
        e.dx_q16 = (x0_q16 - x1_q16) / (y0 - y1);
    }
}

// Recursively flatten a quadratic Bezier into line segments via
// midpoint subdivision. Inputs in Q16.16 supersample pixel space.
// Depth bound = 4 (16 leaf segments) — enough to keep chord
// deviation under 1 supersample pixel for chrome-sized glyphs.
void FlattenQuad(i32 x0, i32 y0, i32 cx, i32 cy, i32 x1, i32 y1, i32 depth)
{
    if (depth <= 0)
    {
        AddEdge(x0, RoundQ16ToInt(y0), x1, RoundQ16ToInt(y1));
        return;
    }
    // Midpoint subdivision: m0 = avg(p0, c), m1 = avg(c, p1),
    // m = avg(m0, m1). The two halves are (p0, m0, m) and (m, m1, p1).
    const i32 m0x = (x0 + cx) >> 1;
    const i32 m0y = (y0 + cy) >> 1;
    const i32 m1x = (cx + x1) >> 1;
    const i32 m1y = (cy + y1) >> 1;
    const i32 mx = (m0x + m1x) >> 1;
    const i32 my = (m0y + m1y) >> 1;

    // Cheap straight-segment test: if |dx*dy_chord - dy*dx_chord|
    // (twice the area) is small, the curve is already flat.
    const i64 dx = static_cast<i64>(x1) - x0;
    const i64 dy = static_cast<i64>(y1) - y0;
    const i64 cdx = static_cast<i64>(cx) - x0;
    const i64 cdy = static_cast<i64>(cy) - y0;
    const i64 cross = (cdx * dy) - (cdy * dx);
    const i64 abs_cross = cross < 0 ? -cross : cross;
    // Threshold ≈ 1 supersample-pixel * length scale. Q16.16 scale.
    if (abs_cross < (i64{1} << 32))
    {
        AddEdge(x0, RoundQ16ToInt(y0), x1, RoundQ16ToInt(y1));
        return;
    }
    FlattenQuad(x0, y0, m0x, m0y, mx, my, depth - 1);
    FlattenQuad(mx, my, m1x, m1y, x1, y1, depth - 1);
}

// Walk one contour's points, emitting line segments to AddEdge /
// quad segments to FlattenQuad. Inputs `points[a..b]` are the
// contour's points (a <= i <= b). The TrueType convention is that
// consecutive off-curve points imply an implicit on-curve midpoint
// between them; consecutive on-curve points are a straight line.
void WalkContour(const TtfPoint* points, u16 a, u16 b, i32 px_to_q16_scale, i32 origin_x_q16, i32 origin_y_q16,
                 i32 flip_origin_y_q16, bool flip_y)
{
    // Find a starting on-curve point. If the entire contour is
    // off-curve, the convention says the first point IS the implicit
    // midpoint between the last and first off-curve points; rare in
    // practice but legal.
    auto to_qx = [&](i32 design_x) -> i32 { return origin_x_q16 + design_x * px_to_q16_scale; };
    auto to_qy = [&](i32 design_y) -> i32
    {
        i32 scaled_y = design_y * px_to_q16_scale;
        if (flip_y)
        {
            // Minimal baseline grid fitting: font outlines commonly put
            // round letters a few design units below y=0. If that overshoot
            // is less than half an output pixel, pin it to the shared
            // baseline instead of quantizing it into a full 4x subrow.
            // Real descenders remain untouched.
            constexpr i32 kHalfOutputPixelQ16 = static_cast<i32>((kSS * 65536u) / 2u);
            if (scaled_y > -kHalfOutputPixelQ16 && scaled_y < kHalfOutputPixelQ16)
                scaled_y = 0;
            return flip_origin_y_q16 - scaled_y;
        }
        return origin_y_q16 + scaled_y;
    };

    // First, find an on-curve anchor. If none exists, synthesize one
    // halfway between points[a] and points[b].
    u16 start = a;
    while (start <= b && !points[start].on_curve)
        ++start;
    i32 anchor_x_q16, anchor_y_q16;
    if (start > b)
    {
        // All-off-curve: anchor halfway between p[a] and p[b].
        anchor_x_q16 = (to_qx(points[a].x) + to_qx(points[b].x)) >> 1;
        anchor_y_q16 = (to_qy(points[a].y) + to_qy(points[b].y)) >> 1;
        start = a;
    }
    else
    {
        anchor_x_q16 = to_qx(points[start].x);
        anchor_y_q16 = to_qy(points[start].y);
    }

    i32 cur_x_q16 = anchor_x_q16;
    i32 cur_y_q16 = anchor_y_q16;
    const u16 count = static_cast<u16>(b - a + 1);

    // Iterate (count) points starting AFTER the anchor.
    for (u16 step = 1; step <= count; ++step)
    {
        const u16 idx = static_cast<u16>(a + ((start - a + step) % count));
        const TtfPoint& p = points[idx];
        const i32 px = to_qx(p.x);
        const i32 py = to_qy(p.y);
        if (p.on_curve)
        {
            AddEdge(cur_x_q16, RoundQ16ToInt(cur_y_q16), px, RoundQ16ToInt(py));
            cur_x_q16 = px;
            cur_y_q16 = py;
        }
        else
        {
            // Off-curve: peek next point. If it's also off-curve, the
            // segment endpoint is the implicit midpoint between this
            // and the next; otherwise the next point IS the endpoint.
            const u16 nidx = static_cast<u16>(a + ((start - a + step + 1) % count));
            const TtfPoint& np = points[nidx];
            const i32 npx = to_qx(np.x);
            const i32 npy = to_qy(np.y);
            i32 end_x, end_y;
            if (!np.on_curve)
            {
                end_x = (px + npx) >> 1;
                end_y = (py + npy) >> 1;
            }
            else
            {
                end_x = npx;
                end_y = npy;
                ++step; // consume the explicit on-curve endpoint too
            }
            FlattenQuad(cur_x_q16, cur_y_q16, px, py, end_x, end_y, 4);
            cur_x_q16 = end_x;
            cur_y_q16 = end_y;
        }
    }
}

// Fill the coverage bitmap by walking each output row, intersecting
// every edge with each subpixel scanline, sorting the X intersections,
// and filling spans pairwise (even-odd rule).
void RasterizeEdgesIntoCoverage(u8* dst, u32 width, u32 height)
{
    // Per-pixel coverage counter. Cleared each row, accumulated across
    // the kSS subpixel scanlines that cover that row, then divided
    // out into the dst buffer.
    constinit static u16 row_cover[2048]; // bounded by sane glyph widths
    if (width > sizeof(row_cover) / sizeof(row_cover[0]))
        width = sizeof(row_cover) / sizeof(row_cover[0]);

    constinit static i32 isect[256];
    const u32 max_isect = sizeof(isect) / sizeof(isect[0]);

    // Every sub-scanline below visits every edge.
    ++g_glyphs_rasterised;
    g_edge_tests += static_cast<u64>(height) * kSS * g_edge_count;

    for (u32 y = 0; y < height; ++y)
    {
        for (u32 i = 0; i < width; ++i)
            row_cover[i] = 0;
        const i32 sub_y_base = static_cast<i32>(y * kSS);
        for (u32 sy = 0; sy < kSS; ++sy)
        {
            const i32 sub_y = sub_y_base + static_cast<i32>(sy);
            // Collect intersections.
            u32 ic = 0;
            for (u32 e = 0; e < g_edge_count; ++e)
            {
                const Edge& edg = g_edges[e];
                if (sub_y < edg.y0 || sub_y >= edg.y1)
                    continue;
                if (ic >= max_isect)
                    break;
                const i32 x_q16 = edg.x0_q16 + edg.dx_q16 * (sub_y - edg.y0);
                isect[ic++] = x_q16;
            }
            // Sort intersections (insertion sort — small N).
            for (u32 i = 1; i < ic; ++i)
            {
                const i32 v = isect[i];
                u32 j = i;
                while (j > 0 && isect[j - 1] > v)
                {
                    isect[j] = isect[j - 1];
                    --j;
                }
                isect[j] = v;
            }
            // Fill spans pairwise using exact Q6 (1/64 px) horizontal coverage.
            // `isect` is in Q16.16 supersample-pixel X units (1 output px =
            // kSS * 65536 = 8 * 65536 = 524288; `>> 13` maps to 64 units/px).
            const i32 max_x_q6 = static_cast<i32>(width << kHSubBits);
            for (u32 k = 0; k + 1 < ic; k += 2)
            {
                i32 x0_q6 = isect[k] >> 13;
                i32 x1_q6 = isect[k + 1] >> 13;
                if (x1_q6 <= 0 || x0_q6 >= max_x_q6)
                {
                    continue;
                }
                if (x0_q6 < 0)
                {
                    x0_q6 = 0;
                }
                if (x1_q6 > max_x_q6)
                {
                    x1_q6 = max_x_q6;
                }
                const u32 px_start = static_cast<u32>(x0_q6 >> kHSubBits);
                u32 px_end = static_cast<u32>((x1_q6 + static_cast<i32>(kHSubSteps) - 1) >> kHSubBits);
                if (px_end > width)
                {
                    px_end = width;
                }
                for (u32 px = px_start; px < px_end; ++px)
                {
                    const i32 col_lo = static_cast<i32>(px << kHSubBits);
                    const i32 col_hi = col_lo + static_cast<i32>(kHSubSteps);
                    const i32 lo = (x0_q6 > col_lo) ? x0_q6 : col_lo;
                    const i32 hi = (x1_q6 < col_hi) ? x1_q6 : col_hi;
                    if (hi > lo)
                    {
                        row_cover[px] += static_cast<u16>(hi - lo);
                    }
                }
            }
        }
        // Convert accumulated coverage (0..512) to 8-bit alpha via rounded shift.
        for (u32 px = 0; px < width; ++px)
        {
            u32 cov = row_cover[px];
            if (cov > kCoverMax)
            {
                cov = kCoverMax;
            }
            dst[y * width + px] = static_cast<u8>((cov * 255U + (kCoverMax / 2U)) >> 9);
        }
    }
}

// Horizontal placement grid of a string draw: a glyph's outline can sit at
// one of this many positions inside a pixel, each with its own bitmap.
constexpr u32 kGlyphPhases = 4;

// Rasterise glyph `gid` of `font`. The body of `TtfRenderGlyph`, which maps
// a code point to its glyph first; the cached draws look the glyph up
// themselves because the glyph index is part of the cache key. `phase`
// (below kGlyphPhases) moves the outline right by that many quarter pixels
// inside the bitmap; 0 is the bitmap `TtfRenderGlyph` returns.
bool RenderGlyphIndex(const TtfFont& font, u16 gid, u32 pixel_height, u32 phase, u8* dst, u32 dst_capacity,
                      TtfPoint* points_scratch, u32 max_points, u16* endpoints_scratch, u16 max_contours,
                      TtfRenderedGlyph* out)
{
    if (out == nullptr || dst == nullptr || pixel_height == 0 || font.units_per_em == 0 || phase >= kGlyphPhases)
        return false;

    auto glyph_r = TtfDecodeGlyph(font, gid, points_scratch, max_points, endpoints_scratch, max_contours);
    if (!glyph_r.has_value())
        return false;
    const TtfGlyph glyph = glyph_r.value();
    auto hm_r = TtfGetHMetric(font, gid);
    const TtfHMetric hm = hm_r.has_value() ? hm_r.value() : TtfHMetric{0, 0};

    // Design-units-to-pixels scale, applied via Q16.16 multiply on each
    // coordinate inside the contour walker.
    // pixels_per_unit = pixel_height / units_per_em
    // px_to_q16 = pixels_per_unit * 65536 / 1 = (pixel_height * 65536) / units_per_em
    // Then per-design-unit step in supersample-pixel Q16.16 is
    // px_to_q16 * kSS.
    const i32 px_to_q16_scale =
        static_cast<i32>(((static_cast<u64>(pixel_height) * 65536ULL) / font.units_per_em) * kSS);

    // Coverage bitmap dimensions: glyph bounding box scaled to pixels.
    // Add a 1-pixel margin so AA at the edge isn't clipped. The outline
    // starts a quarter pixel in, plus up to three more for the phase, so
    // its right edge stays at or below `ceil(width) + 1`: inside the two
    // extra columns.
    const i32 design_w = glyph.x_max - glyph.x_min;
    const i32 design_h = glyph.y_max - glyph.y_min;
    if (design_w <= 0 || design_h <= 0)
    {
        // Empty glyph (space). Return success with a 0-pixel bitmap.
        out->pixels = dst;
        out->width = 0;
        out->height = 0;
        out->ascent = 0;
        out->descent = 0;
        out->advance = static_cast<u32>((static_cast<u64>(hm.advance_width) * pixel_height) / font.units_per_em);
        return true;
    }
    const u32 px_w =
        static_cast<u32>((static_cast<i64>(design_w) * pixel_height + font.units_per_em - 1) / font.units_per_em) + 2u;
    const i64 design_ascent = glyph.y_max > 0 ? static_cast<i64>(glyph.y_max) : 0;
    const i64 design_descent = glyph.y_min < 0 ? -static_cast<i64>(glyph.y_min) : 0;
    const u32 glyph_ascent_px =
        static_cast<u32>((design_ascent * pixel_height + font.units_per_em - 1) / font.units_per_em);
    const u32 glyph_descent_px =
        static_cast<u32>((design_descent * pixel_height + font.units_per_em - 1) / font.units_per_em);

    // Anchor every glyph to the same em-square baseline used by
    // TtfDrawStringFont (`y + pixel_height`).  The old path made each
    // glyph's exact yMax the local raster origin, then composited it with a
    // separately rounded ascent.  Tiny, intentional round-letter overshoot
    // therefore changed the sampling phase by a whole output row at 11/13
    // px: B sat at -9 while G/C/O sat at -10.  A baseline-space raster
    // keeps that subpixel overshoot subpixel instead of turning uppercase
    // labels into apparent mixed-case text.
    const u32 raster_ascent = ((glyph_ascent_px > pixel_height) ? glyph_ascent_px : pixel_height) + 1u;
    const u32 px_h = raster_ascent + glyph_descent_px + 1u;
    if (static_cast<u64>(px_w) * px_h > dst_capacity || raster_ascent > (0x7FFFFFFFu / (kSS * 65536u)))
        return false;

    // Origin in supersample Q16.16. X remains local to the glyph bbox.
    // Y is flipped around an integer, em-anchored baseline so every glyph
    // in a line samples against the same output-pixel grid. The extra row
    // on either side is an AA guard and cancels out during compositing via
    // `out->ascent` below.
    const i32 origin_x_q16 =
        -static_cast<i32>(glyph.x_min) * px_to_q16_scale + static_cast<i32>((phase + 1u) * (kSS << 14));
    const i32 baseline_q16 = static_cast<i32>(raster_ascent * kSS * 65536u);
    const i32 origin_y_q16 = 0; // unused for flip_y=true path

    g_edge_count = 0;

    // Walk every contour into edges.
    u16 contour_start = 0;
    for (u16 c = 0; c < glyph.contour_count; ++c)
    {
        const u16 contour_end = glyph.endpoints[c];
        WalkContour(glyph.points, contour_start, contour_end, px_to_q16_scale, origin_x_q16, origin_y_q16, baseline_q16,
                    /*flip_y=*/true);
        contour_start = static_cast<u16>(contour_end + 1);
    }

    // Clear destination, then rasterize.
    for (u32 i = 0; i < px_w * px_h; ++i)
        dst[i] = 0;
    RasterizeEdgesIntoCoverage(dst, px_w, px_h);

    out->pixels = dst;
    out->width = px_w;
    out->height = px_h;
    out->ascent = static_cast<i32>(raster_ascent);
    out->descent = static_cast<i32>(glyph_descent_px);
    out->advance = static_cast<u32>((static_cast<u64>(hm.advance_width) * pixel_height) / font.units_per_em);
    return true;
}

} // namespace

bool TtfRenderGlyph(const TtfFont& font, u32 codepoint, u32 pixel_height, u8* dst, u32 dst_capacity,
                    TtfPoint* points_scratch, u32 max_points, u16* endpoints_scratch, u16 max_contours,
                    TtfRenderedGlyph* out)
{
    if (out == nullptr || dst == nullptr || pixel_height == 0 || font.units_per_em == 0)
        return false;
    return RenderGlyphIndex(font, TtfGlyphIndex(font, codepoint), pixel_height, /*phase=*/0, dst, dst_capacity,
                            points_scratch, max_points, endpoints_scratch, max_contours, out);
}

bool TtfRasterSelfTest()
{
    // Build a synthetic glyph: a 1024×1024-design-unit square contour.
    // No font header / cmap / loca — we feed it directly into the
    // edge tracker by hand-constructing a `TtfGlyph` and walking it
    // through the contour walker. This validates the rasterizer's
    // edge tracking + scanline filling on known-good geometry.
    constinit static TtfPoint pts[4] = {
        {100, 100, true},
        {900, 100, true},
        {900, 900, true},
        {100, 900, true},
    };
    constinit static u16 ep[1] = {3};
    TtfGlyph g{};
    g.x_min = 100;
    g.y_min = 100;
    g.x_max = 900;
    g.y_max = 900;
    g.contour_count = 1;
    g.endpoints = ep;
    g.points = pts;
    g.total_points = 4;

    // Synthetic font params.
    TtfFont f{};
    f.units_per_em = 1024;

    // Render at 32 px tall.
    constinit static u8 dst[64 * 64];
    const u32 px_h = 32;
    const i32 scale = static_cast<i32>(((static_cast<u64>(px_h) * 65536ULL) / f.units_per_em) * kSS);
    const i32 origin_x_q16 = -static_cast<i32>(g.x_min) * scale + static_cast<i32>(kSS << 14);
    const i32 ymax_q16 = static_cast<i32>(g.y_max) * scale + static_cast<i32>(kSS << 14);

    g_edge_count = 0;
    WalkContour(g.points, 0, 3, scale, origin_x_q16, 0, ymax_q16, /*flip_y=*/true);

    for (u32 i = 0; i < sizeof(dst); ++i)
        dst[i] = 0;
    RasterizeEdgesIntoCoverage(dst, 32, 32);

    // Centre pixel should be fully inside the square -> alpha 255.
    const u8 center = dst[16 * 32 + 16];
    if (center < 250)
    {
        SerialWrite("[video/ttf-raster] selftest FAIL: center under-covered\n");
        return false;
    }
    // Far-corner pixel (30,30) is well outside the square's bbox
    // (which only spans pixels [0..26] after the +1px AA margin),
    // so coverage must be exactly zero.
    if (dst[30 * 32 + 30] != 0)
    {
        SerialWrite("[video/ttf-raster] selftest FAIL: far corner not zero\n");
        return false;
    }
    SerialWrite("[video/ttf-raster] selftest ok (32x32 square: centre alpha=ff, far-corner=00)\n");
    return true;
}

namespace
{

// Per-glyph scratch buffers for `TtfDrawString`. Bounded sizes —
// chrome glyphs are well under these caps. Plain globals (single-
// caller chrome paint path; see slice 4 thread-safety note).
constinit u8 g_glyph_cover[128 * 128]{}; // alpha bitmap up to 128 px
constinit TtfPoint g_glyph_pts[1024]{};
constinit u16 g_glyph_endpoints[64]{};

// Composite `cover` (one u8 per pixel, alpha 0..255) into the
// framebuffer at (`dx`, `dy`) using `fg` as the ink. Coalesces
// horizontal runs of identical non-zero alpha into a single
// `FramebufferBlendFill` span to cut per-pixel call overhead while
// staying 100% compatible with hosted TTF tests that stub only
// `FramebufferBlendFill`. With a `clip`, rows and columns outside it are
// skipped, so nothing beyond the rectangle is blended.
void CompositeCoverage(i32 dx, i32 dy, const u8* cover, u32 w, u32 h, u32 fg, const TtfClipRect* clip)
{
    const u32 fg_rgb = fg & 0x00FFFFFFu;
    // Visible columns of the bitmap: [first_cx, end_cx).
    i32 first_cx = (dx < 0) ? -dx : 0;
    i32 end_cx = static_cast<i32>(w);
    if (clip != nullptr)
    {
        if (clip->x0 - dx > first_cx)
            first_cx = clip->x0 - dx;
        if (clip->x1 - dx < end_cx)
            end_cx = clip->x1 - dx;
    }
    if (first_cx >= end_cx)
        return;
    for (u32 cy = 0; cy < h; ++cy)
    {
        const i32 oy = dy + static_cast<i32>(cy);
        if (oy < 0)
            continue;
        if (clip != nullptr && (oy < clip->y0 || oy >= clip->y1))
            continue;
        u32 cx = static_cast<u32>(first_cx);
        const u32 stop = static_cast<u32>(end_cx);
        while (cx < stop)
        {
            const u8 a = cover[cy * w + cx];
            if (a == 0)
            {
                ++cx;
                continue;
            }
            u32 run = 1;
            while (cx + run < stop && cover[cy * w + cx + run] == a)
            {
                ++run;
            }
            const u32 argb = (static_cast<u32>(a) << 24) | fg_rgb;
            FramebufferBlendFill(static_cast<u32>(dx + static_cast<i32>(cx)), static_cast<u32>(oy), run, 1, argb);
            cx += run;
        }
    }
}

// ---- Glyph cache --------------------------------------------------------
//
// Finished coverage bitmaps, so a repaint blits a glyph instead of
// rasterising it again. About 1.1 MiB of .bss; see glyph_cache.h.
constinit GlyphCache g_glyph_cache;

// Font registry generation the cache contents belong to.
constinit u32 g_cache_generation = 0;

// 1 while a draw owns the cache.
constinit char g_cache_busy = 0;

// Take the cache for one draw, without waiting.
//
// Text is drawn under the compositor lock, so in normal operation this
// always succeeds and costs one exchange. Beyond that it covers one case: a
// draw that starts while another is in progress and never returns to it,
// which is a panic that interrupts a compose. That draw loses the claim,
// rasterises into the scratch as every draw did before the cache existed,
// and neither reads nor changes the cache. So no text path waits on a lock
// or depends on the cache to get its glyphs.
//
// It does NOT make two contexts drawing at the same moment safe. They share
// the raster scratch (g_glyph_pts, g_edges, g_glyph_cover) unprotected: the
// loser and the owner overwrite each other's glyph and can read past the
// point buffer, and the owner copies whatever the scratch holds into the
// cache, where a damaged glyph stays until fonts are registered again. The
// same goes for an interrupting draw that does return. Concurrent text
// draws need CompositorLock().
class CacheClaim
{
  public:
    CacheClaim() : m_owned(TryClaim())
    {
        if (!m_owned)
        {
            return;
        }
        // Fonts were registered since the entries were made: the bytes
        // behind a face may be different ones now.
        const u32 generation = TtfChromeFontGeneration();
        if (generation != g_cache_generation)
        {
            g_glyph_cache.Clear();
            g_cache_generation = generation;
        }
    }
    ~CacheClaim()
    {
        if (m_owned)
        {
#if defined(_MSC_VER) && !defined(__clang__)
            _InterlockedExchange8(&g_cache_busy, 0);
#else
            __atomic_store_n(&g_cache_busy, static_cast<char>(0), __ATOMIC_RELEASE);
#endif
        }
    }
    CacheClaim(const CacheClaim&) = delete;
    CacheClaim& operator=(const CacheClaim&) = delete;

    bool Owned() const { return m_owned; }

  private:
    static bool TryClaim()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return _InterlockedExchange8(&g_cache_busy, 1) == 0;
#else
        return __atomic_exchange_n(&g_cache_busy, static_cast<char>(1), __ATOMIC_ACQUIRE) == 0;
#endif
    }

    const bool m_owned;
};

// Coverage for `codepoint` in `face` at `pixel_height` and `phase` (see
// RenderGlyphIndex): out of the cache when this draw owns it, otherwise
// (and on a miss) rasterised into the scratch and, when owned, remembered.
// `out->pixels` is good until the next call. Returns false when the glyph
// cannot be rendered.
bool GlyphCoverage(const TtfFont& face, u32 codepoint, u32 pixel_height, u32 phase, bool cache_owned,
                   GlyphCacheBitmap* out)
{
    if (pixel_height == 0 || face.units_per_em == 0 || phase >= kGlyphPhases)
        return false;
    const u16 gid = TtfGlyphIndex(face, codepoint);
    const GlyphCacheKey key{face.bytes, face.size, pixel_height, gid, static_cast<u16>(phase)};
    if (cache_owned && g_glyph_cache.Find(key, out))
        return true;

    TtfRenderedGlyph rg{};
    if (!RenderGlyphIndex(face, gid, pixel_height, phase, g_glyph_cover, sizeof(g_glyph_cover), g_glyph_pts,
                          sizeof(g_glyph_pts) / sizeof(g_glyph_pts[0]), g_glyph_endpoints,
                          sizeof(g_glyph_endpoints) / sizeof(g_glyph_endpoints[0]), &rg))
        return false;
    out->pixels = rg.pixels;
    out->width = rg.width;
    out->height = rg.height;
    out->ascent = rg.ascent;
    out->descent = rg.descent;
    out->advance = rg.advance;
    // The caller still draws from the scratch this time; a refused insert
    // (a bitmap over the cache's per-glyph limit) just stays uncached.
    if (!cache_owned || !g_glyph_cache.Insert(key, *out))
        ++g_cache_bypassed;
    return true;
}

} // namespace

// ---- Pen arithmetic shared by measure and draw ---------------------------
//
// The pen runs in 26.6 fixed point (1/64 px). Truncating every advance to a
// whole pixel lost up to a pixel per glyph: forty letters at 13 px came out
// nine pixels short and words looked cramped. The measure rounds the pen
// once, at the end of the string. The draw does not round it to a whole
// pixel at all: a glyph's ink goes at the pen plus its left side bearing,
// on a quarter-pixel grid (GlyphSpot). Whole-pixel placement that also
// dropped the bearing left gaps of 1 and 3 px inside one word ("DI SK").

namespace
{

// `design_units` at `pixel_height`, in 1/64 px, rounded to nearest.
i64 UnitsToPen(i64 design_units, u32 pixel_height, u32 units_per_em)
{
    const i64 scaled = design_units * static_cast<i64>(pixel_height) * 64;
    const i64 half = static_cast<i64>(units_per_em) / 2;
    return (scaled >= 0) ? (scaled + half) / static_cast<i64>(units_per_em)
                         : -((-scaled + half) / static_cast<i64>(units_per_em));
}

// Whole pixels for a pen position that is never negative.
i32 PenToPixel(i64 pen)
{
    return static_cast<i32>((pen + 32) >> 6);
}

// Where a glyph's coverage bitmap goes: the column of its first pixel
// column relative to the string's x, and which phase of the glyph to use.
struct GlyphSpot
{
    i32 column;
    u32 phase;
};

// The spot that puts the glyph's ink `ink_left` (1/64 px, may be negative:
// a glyph can reach left of its origin) from the string's x. The bitmap of
// phase p holds the ink p + 1 quarter pixels in, so the nearest phase is
// off by an eighth of a pixel at most.
GlyphSpot SpotForInk(i64 ink_left)
{
    constexpr i64 kStep = 64 / static_cast<i64>(kGlyphPhases);
    const i64 origin = ink_left - kStep;
    // Floor division by 64 and its remainder, for either sign.
    i64 column = origin >> 6;
    u32 phase = static_cast<u32>(((origin & 63) + kStep / 2) / kStep);
    if (phase == kGlyphPhases)
    {
        ++column;
        phase = 0;
    }
    return GlyphSpot{static_cast<i32>(column), phase};
}

// Walks a string glyph by glyph and keeps the pen. Measure and draw both
// step through this one object, so they cannot disagree.
class PenWalker
{
  public:
    explicit PenWalker(u32 pixel_height) : m_pixel_height(pixel_height) {}

    // Pen position for the glyph `gid` of `face` that comes next: applies
    // the kerning against the previous glyph when both are from one face,
    // and reads the glyph's metric for InkLeft() and Advance().
    i64 Place(const TtfFont& face, u16 gid)
    {
        if (m_prev_face == &face && face.units_per_em != 0)
        {
            m_pen += UnitsToPen(TtfKernAdjust(face, m_prev_gid, gid), m_pixel_height, face.units_per_em);
            if (m_pen < 0)
                m_pen = 0;
        }
        auto metric = TtfGetHMetric(face, gid);
        m_has_metric = metric.has_value() && face.units_per_em != 0;
        m_metric = m_has_metric ? metric.value() : TtfHMetric{0, 0};
        m_units_per_em = face.units_per_em;
        m_prev_face = &face;
        m_prev_gid = gid;
        return m_pen;
    }

    // Left edge of the placed glyph's ink: the pen plus its left side
    // bearing. Negative when a glyph at the start of the line reaches left
    // of its origin.
    i64 InkLeft() const
    {
        return m_has_metric ? m_pen + UnitsToPen(m_metric.lsb, m_pixel_height, m_units_per_em) : m_pen;
    }

    // Move past the placed glyph: its hmtx advance, or one em when the face
    // has no metric for it (keeps the rest of the line roughly in place).
    void Advance()
    {
        if (m_has_metric)
            m_pen += UnitsToPen(m_metric.advance_width, m_pixel_height, m_units_per_em);
        else
            m_pen += static_cast<i64>(m_pixel_height) * 64;
    }

    i64 Pen() const { return m_pen; }

  private:
    const u32 m_pixel_height;
    i64 m_pen = 0;
    const TtfFont* m_prev_face = nullptr;
    u16 m_prev_gid = 0;
    // Of the glyph last given to Place().
    TtfHMetric m_metric{0, 0};
    u32 m_units_per_em = 0;
    bool m_has_metric = false;
};

} // namespace

u32 TtfMeasureString(const TtfFont& font, const char* text, u32 pixel_height)
{
    if (text == nullptr || text[0] == '\0' || pixel_height == 0 || font.units_per_em == 0)
        return 0;
    PenWalker walker(pixel_height);
    while (*text != '\0')
    {
        // One glyph per UTF-8 code point (bytes that are not well-formed
        // UTF-8 are one Latin-1 glyph each), in lock-step with the draw.
        u32 used = 1;
        const u32 cp = ::duetos::util::Utf8DecodeNext(text, ::duetos::util::kUtf8NulTerminated, &used);
        // The face the draw will pick for this code point (a fallback font
        // when `font` cannot draw it), so both use the same advance.
        const TtfFont& face = TtfResolveFace(font, cp);
        const u16 gid = TtfGlyphIndex(face, cp);
        (void)walker.Place(face, gid);
        walker.Advance();
        text += used;
    }
    const i64 total = static_cast<i64>(PenToPixel(walker.Pen()));
    return (walker.Pen() > (static_cast<i64>(0x7FFFFFFF) << 6)) ? 0x7FFFFFFFU : static_cast<u32>(total);
}

namespace
{

// The one string draw; `clip` is null for an unclipped draw.
bool DrawStringImpl(const TtfFont& font, u32 x, u32 y, const char* text, u32 fg, u32 pixel_height,
                    const TtfClipRect* clip)
{
    if (text == nullptr || pixel_height == 0)
        return false;

    const CacheClaim cache;
    PenWalker walker(pixel_height);
    const i32 baseline_y = static_cast<i32>(y) + static_cast<i32>(pixel_height);
    while (*text != '\0')
    {
        GlyphCacheBitmap glyph{};
        u32 used = 1;
        const u32 cp = ::duetos::util::Utf8DecodeNext(text, ::duetos::util::kUtf8NulTerminated, &used);
        // A code point `font` cannot draw (no glyph, or a composite one)
        // comes from the first fallback font that can.
        const TtfFont& face = TtfResolveFace(font, cp);
        const u16 gid = TtfGlyphIndex(face, cp);
        // Where this glyph goes: the pen, kerned against the glyph before,
        // plus the glyph's left side bearing, to a quarter pixel.
        (void)walker.Place(face, gid);
        const GlyphSpot spot = SpotForInk(walker.InkLeft());
        // A glyph that cannot be rendered draws nothing and still takes its
        // advance, exactly as the measure counts it.
        if (GlyphCoverage(face, cp, pixel_height, spot.phase, cache.Owned(), &glyph))
        {
            ++g_glyphs_drawn;
            if (glyph.width != 0 && glyph.height != 0)
            {
                CompositeCoverage(static_cast<i32>(x) + spot.column, baseline_y - glyph.ascent, glyph.pixels,
                                  glyph.width, glyph.height, fg, clip);
            }
        }
        walker.Advance();
        text += used;
    }
    return true;
}

} // namespace

bool TtfDrawStringFont(const TtfFont& font, u32 x, u32 y, const char* text, u32 fg, u32 pixel_height)
{
    return DrawStringImpl(font, x, y, text, fg, pixel_height, nullptr);
}

bool TtfDrawStringFontClipped(const TtfFont& font, u32 x, u32 y, const char* text, u32 fg, u32 pixel_height,
                              const TtfClipRect& clip)
{
    if (clip.x0 >= clip.x1 || clip.y0 >= clip.y1)
        return text != nullptr && pixel_height != 0;
    return DrawStringImpl(font, x, y, text, fg, pixel_height, &clip);
}

namespace
{

// First registered font (chrome regular, then the fallback chain) that can
// draw `cp`, or nullptr.
const TtfFont* FirstFontThatDraws(u32 cp)
{
    const TtfFont* chrome = TtfChromeFontGet();
    if (chrome != nullptr && TtfFontCanDraw(*chrome, cp))
        return chrome;
    const u32 n = TtfChromeFallbackCount();
    for (u32 i = 0; i < n; ++i)
    {
        const TtfFont* f = TtfChromeFallbackGet(i);
        if (f != nullptr && TtfFontCanDraw(*f, cp))
            return f;
    }
    return nullptr;
}

} // namespace

bool TtfAnyFontCanDraw(u32 codepoint)
{
    return FirstFontThatDraws(codepoint) != nullptr;
}

bool TtfDrawGlyphInCell(u32 x, u32 y, u32 cell_w, u32 cell_h, u32 codepoint, u32 fg)
{
    if (cell_w == 0 || cell_h == 0)
        return false;
    const TtfFont* face = FirstFontThatDraws(codepoint);
    if (face == nullptr)
        return false;
    const CacheClaim cache;
    GlyphCacheBitmap rg{};
    if (!GlyphCoverage(*face, codepoint, cell_h, /*phase=*/0, cache.Owned(), &rg))
        return false;
    ++g_glyphs_drawn;
    if (rg.width == 0 || rg.height == 0)
        return true; // a space: nothing to paint
    // The em box is the cell. The baseline sits one eighth of the cell above
    // its bottom edge, which is where these fonts put it (descent ~0.12 em),
    // so descenders stay inside the cell. Ink is centred horizontally; a
    // glyph as wide as the cell or wider starts at the cell's left edge.
    // The coverage bitmap is two columns wider than the ink (rounding
    // slack), and the ink starts at its first column.
    const i32 baseline_y = static_cast<i32>(y) + static_cast<i32>(cell_h) - static_cast<i32>(cell_h / 8u);
    const u32 ink_w = (rg.width > 2u) ? rg.width - 2u : rg.width;
    const i32 pad_x = (ink_w < cell_w) ? static_cast<i32>((cell_w - ink_w) / 2u) : 0;
    CompositeCoverage(static_cast<i32>(x) + pad_x, baseline_y - rg.ascent, rg.pixels, rg.width, rg.height, fg, nullptr);
    return true;
}

TtfRasterStats TtfRasterStatsRead()
{
    const GlyphCacheCounters cache = g_glyph_cache.Counters();
    TtfRasterStats stats{};
    stats.glyphs_drawn = g_glyphs_drawn;
    stats.glyphs_rasterised = g_glyphs_rasterised;
    stats.edge_tests = g_edge_tests;
    stats.cache_hits = cache.hits;
    stats.cache_misses = cache.misses;
    stats.cache_evictions = cache.evictions;
    stats.cache_clears = cache.clears;
    stats.cache_bypassed = g_cache_bypassed;
    stats.cache_entries = cache.entries;
    stats.cache_bytes = cache.bytes;
    return stats;
}

void TtfRasterStatsReset()
{
    g_glyphs_drawn = 0;
    g_glyphs_rasterised = 0;
    g_edge_tests = 0;
    g_cache_bypassed = 0;
    g_glyph_cache.ResetCounters();
}

bool TtfDrawString(u32 x, u32 y, const char* text, u32 fg, u32 pixel_height)
{
    const TtfFont* font = TtfChromeFontGet();
    if (font == nullptr)
        return false;
    return TtfDrawStringFont(*font, x, y, text, fg, pixel_height);
}

} // namespace duetos::drivers::video
