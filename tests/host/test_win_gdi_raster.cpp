// tests/host/test_win_gdi_raster.cpp
//
// Host unit tests for kernel/drivers/video/win_gdi_raster.h, the
// software rasteriser behind the compositor's GDI display-list replay,
// the window-DC GetPixel readback and the extended SYS_GDI_EXT
// primitives:
//   - binary / ternary raster ops against their Win32 definitions
//   - YX-banded clip lists (validation, per-pixel and per-rect clipping)
//   - polygon fills (ALTERNATE / WINDING) against an exact
//     pixel-centre reference
//   - pattern brushes (tiling, brush origin, transparent texels)
//   - ellipse fills / rings against the legacy per-pixel predicate
//   - solid, styled and wide lines (caps, joins, single coverage)
//   - ROP3 blits with destination readback
//   - bitmap text: per-pixel clip, cell scale, escapement
//   - the one-pixel probe sink agreeing with the bitmap sink

#include "host_test_helper.h"

#include <cstdint>
#include <cstdlib>
#include <vector>

#include "drivers/video/win_gdi_raster.h"

namespace
{

using namespace duetos;
using namespace duetos::drivers::video::gdiraster;

constexpr int kW = 96;
constexpr int kH = 80;
constexpr u32 kBase = 0x00102030u;

struct Canvas
{
    std::vector<u32> px;
    BitmapSink sink;
    Canvas() : px(static_cast<size_t>(kW) * kH, kBase), sink{px.data(), kW} {}
    u32 at(int x, int y) const { return px[static_cast<size_t>(y) * kW + static_cast<size_t>(x)]; }
    int count(u32 rgb) const
    {
        int n = 0;
        for (u32 v : px)
            n += (v == rgb) ? 1 : 0;
        return n;
    }
    GdiTarget<BitmapSink> target(const GdiClipRect* clip = nullptr, u32 nclip = 0, u8 rop2 = kRop2Copy)
    {
        return GdiTarget<BitmapSink>(&sink, kW, kH, clip, nclip, rop2);
    }
};

const GdiBrush kRed{0x00FF0000u, nullptr, 0, 0, 0, 0};

u32 ref_rop2(int rop, u32 d, u32 p)
{
    u32 r = 0;
    switch (rop)
    {
    case 1:
        r = 0;
        break;
    case 2:
        r = ~(d | p);
        break;
    case 3:
        r = d & ~p;
        break;
    case 4:
        r = ~p;
        break;
    case 5:
        r = p & ~d;
        break;
    case 6:
        r = ~d;
        break;
    case 7:
        r = d ^ p;
        break;
    case 8:
        r = ~(d & p);
        break;
    case 9:
        r = d & p;
        break;
    case 10:
        r = ~(d ^ p);
        break;
    case 11:
        r = d;
        break;
    case 12:
        r = d | ~p;
        break;
    case 13:
        r = p;
        break;
    case 14:
        r = p | ~d;
        break;
    case 15:
        r = d | p;
        break;
    default:
        r = 0xFFFFFFFFu;
        break;
    }
    return r & 0x00FFFFFFu;
}

void test_rops()
{
    const u32 d = 0x00A5C33Cu;
    const u32 p = 0x000FF0AAu;
    for (int rop = 1; rop <= 16; ++rop)
    {
        EXPECT_EQ(Rop2(static_cast<u8>(rop), d, p), ref_rop2(rop, d, p));
        const bool reads = Rop2(static_cast<u8>(rop), 0u, p) != Rop2(static_cast<u8>(rop), 0x00FFFFFFu, p);
        EXPECT_EQ(Rop2ReadsDst(static_cast<u8>(rop)), reads);
    }
    EXPECT_EQ(Rop2(0, d, p), p);
    EXPECT_EQ(Rop2(17, d, p), p);

    const u32 s = 0x00335577u;
    EXPECT_EQ(Rop3(0x00CC0020u, p, s, d), s);                 // SRCCOPY
    EXPECT_EQ(Rop3(0x008800C6u, p, s, d), s & d);             // SRCAND
    EXPECT_EQ(Rop3(0x00EE0086u, p, s, d), s | d);             // SRCPAINT
    EXPECT_EQ(Rop3(0x00660046u, p, s, d), s ^ d);             // SRCINVERT
    EXPECT_EQ(Rop3(0x00F00021u, p, s, d), p);                 // PATCOPY
    EXPECT_EQ(Rop3(0x005A0049u, p, s, d), p ^ d);             // PATINVERT
    EXPECT_EQ(Rop3(0x00550009u, p, s, d), ~d & 0x00FFFFFFu);  // DSTINVERT
    EXPECT_EQ(Rop3(0x00C000CAu, p, s, d), p & s);             // MERGECOPY
    EXPECT_EQ(Rop3(0x00330008u, p, s, d), ~s & 0x00FFFFFFu);  // NOTSRCCOPY
    EXPECT_EQ(Rop3(0x00000042u, p, s, d), 0u);                // BLACKNESS
    EXPECT_EQ(Rop3(0x00FF0062u, p, s, d), 0x00FFFFFFu);       // WHITENESS
    EXPECT_EQ(Rop3(0x00B8074Au, p, s, d), ((d ^ p) & s) ^ p); // PSDPxax
    EXPECT_TRUE(Rop3UsesSrc(0x00CC0020u) && !Rop3UsesDst(0x00CC0020u) && !Rop3UsesPat(0x00CC0020u));
    EXPECT_TRUE(!Rop3UsesSrc(0x005A0049u) && Rop3UsesDst(0x005A0049u) && Rop3UsesPat(0x005A0049u));
    EXPECT_TRUE(!Rop3UsesSrc(0x00550009u) && Rop3UsesDst(0x00550009u) && !Rop3UsesPat(0x00550009u));
}

void test_clip_list()
{
    const GdiClipRect good[3] = {{2, 2, 6, 5}, {10, 2, 14, 5}, {0, 8, 20, 9}};
    EXPECT_TRUE(ClipListIsBanded(good, 3));
    const GdiClipRect overlap_x[2] = {{2, 2, 6, 5}, {5, 2, 9, 5}};
    EXPECT_FALSE(ClipListIsBanded(overlap_x, 2));
    const GdiClipRect overlap_y[2] = {{2, 2, 6, 5}, {2, 4, 6, 7}};
    EXPECT_FALSE(ClipListIsBanded(overlap_y, 2));
    const GdiClipRect ragged[2] = {{2, 2, 6, 5}, {8, 2, 9, 6}};
    EXPECT_FALSE(ClipListIsBanded(ragged, 2));
    const GdiClipRect empty[1] = {{2, 2, 2, 5}};
    EXPECT_FALSE(ClipListIsBanded(empty, 1));
    EXPECT_TRUE(ClipListIsBanded(nullptr, 0));

    Canvas c;
    auto tg = c.target(good, 3);
    tg.Rect(-100, -100, 1000, 1000, 0x00FF0000u);
    for (int y = 0; y < kH; ++y)
    {
        for (int x = 0; x < kW; ++x)
        {
            const bool in = (y >= 2 && y < 5 && ((x >= 2 && x < 6) || (x >= 10 && x < 14))) || (y == 8 && x < 20);
            EXPECT_EQ(c.at(x, y), in ? 0x00FF0000u : kBase);
        }
    }
    // Per-pixel puts take the same decision, in any visiting order.
    Canvas c2;
    auto tg2 = c2.target(good, 3);
    for (int y = kH - 1; y >= 0; --y)
        for (int x = kW - 1; x >= 0; --x)
            tg2.Put(x, y, 0x00FF0000u);
    EXPECT_TRUE(c.px == c2.px);
    // An empty rect list with a non-null pointer clips everything.
    Canvas c3;
    auto tg3 = c3.target(good, 0);
    tg3.Rect(0, 0, kW, kH, 0x00FF0000u);
    tg3.Put(3, 3, 0x00FF0000u);
    EXPECT_EQ(c3.count(kBase), kW * kH);
}

// Exact pixel-centre reference: crossing / winding number of the ray
// from the centre of (x, y) toward -x, in doubled integer units.
void ref_inside(const std::vector<GdiPoint>& pts, const std::vector<u32>& counts, int x, int y, int* crossings,
                int* winding)
{
    *crossings = 0;
    *winding = 0;
    size_t base = 0;
    for (u32 n : counts)
    {
        for (u32 i = 0; i < n; ++i)
        {
            const GdiPoint a = pts[base + i];
            const GdiPoint b = pts[base + ((i + 1) % n)];
            if (a.y == b.y)
                continue;
            const bool down = b.y > a.y;
            const int64_t xt = 2 * (down ? a.x : b.x), yt = 2 * (down ? a.y : b.y);
            const int64_t xb = 2 * (down ? b.x : a.x), yb = 2 * (down ? b.y : a.y);
            const int64_t cy = 2 * y + 1, cx = 2 * x + 1;
            if (cy < yt || cy >= yb)
                continue;
            // crossing X <= cx  <=>  xt*(yb-yt) + (cy-yt)*(xb-xt) <= cx*(yb-yt)
            if (xt * (yb - yt) + (cy - yt) * (xb - xt) <= cx * (yb - yt))
            {
                ++*crossings;
                *winding += down ? 1 : -1;
            }
        }
        base += n;
    }
}

void check_polygon(const std::vector<GdiPoint>& pts, const std::vector<u32>& counts, bool winding)
{
    Canvas c;
    auto tg = c.target();
    std::vector<GdiCross> scratch(pts.size());
    FillPolygon(tg, pts.data(), counts.data(), static_cast<u32>(counts.size()), 0, winding, kRed, scratch.data(),
                static_cast<u32>(scratch.size()));
    int mismatches = 0;
    for (int y = 0; y < kH; ++y)
    {
        for (int x = 0; x < kW; ++x)
        {
            int cr = 0;
            int wn = 0;
            ref_inside(pts, counts, x, y, &cr, &wn);
            const bool in = winding ? (wn != 0) : ((cr & 1) != 0);
            if ((c.at(x, y) == 0x00FF0000u) != in)
                ++mismatches;
        }
    }
    EXPECT_EQ(mismatches, 0);
}

void test_polygon()
{
    // Axis-aligned rect: top / left inclusive, bottom / right exclusive.
    {
        Canvas c;
        auto tg = c.target();
        const GdiPoint r[4] = {{10, 10}, {20, 10}, {20, 15}, {10, 15}};
        const u32 n = 4;
        GdiCross scratch[4];
        FillPolygon(tg, r, &n, 1, 0, false, kRed, scratch, 4);
        EXPECT_EQ(c.count(0x00FF0000u), 50);
        EXPECT_EQ(c.at(10, 10), 0x00FF0000u);
        EXPECT_EQ(c.at(19, 14), 0x00FF0000u);
        EXPECT_EQ(c.at(20, 14), kBase);
        EXPECT_EQ(c.at(19, 15), kBase);
    }
    const std::vector<GdiPoint> tri = {{5, 5}, {70, 20}, {30, 70}};
    check_polygon(tri, {3}, false);
    check_polygon(tri, {3}, true);
    // Pentagram: the centre is a hole under ALTERNATE and filled under WINDING.
    const std::vector<GdiPoint> star = {{48, 4}, {70, 72}, {12, 30}, {84, 30}, {26, 72}};
    check_polygon(star, {5}, false);
    check_polygon(star, {5}, true);
    {
        Canvas a;
        Canvas w;
        auto ta = a.target();
        auto tw = w.target();
        const u32 n = 5;
        GdiCross scratch[5];
        FillPolygon(ta, star.data(), &n, 1, 0, false, kRed, scratch, 5);
        FillPolygon(tw, star.data(), &n, 1, 0, true, kRed, scratch, 5);
        EXPECT_EQ(a.at(48, 40), kBase);
        EXPECT_EQ(w.at(48, 40), 0x00FF0000u);
        EXPECT_TRUE(w.count(0x00FF0000u) > a.count(0x00FF0000u));
    }
    // Two contours: an outer square with a same-direction inner square
    // (hole under ALTERNATE, solid under WINDING), partly off-canvas.
    const std::vector<GdiPoint> two = {{-20, 10}, {60, 10}, {60, 70}, {-20, 70},
                                       {20, 30},  {40, 30}, {40, 50}, {20, 50}};
    check_polygon(two, {4, 4}, false);
    check_polygon(two, {4, 4}, true);
    // Concave shape with many crossings per scanline.
    std::vector<GdiPoint> comb;
    for (int i = 0; i < 20; ++i)
    {
        comb.push_back({4 + 4 * i, 8});
        comb.push_back({6 + 4 * i, (i % 2) ? 60 : 30});
    }
    comb.push_back({90, 75});
    comb.push_back({2, 75});
    check_polygon(comb, {static_cast<u32>(comb.size())}, false);
    check_polygon(comb, {static_cast<u32>(comb.size())}, true);

    // A scratch buffer smaller than the vertex count draws nothing.
    {
        Canvas c;
        auto tg = c.target();
        const u32 n = 3;
        GdiCross scratch[2];
        FillPolygon(tg, tri.data(), &n, 1, 0, false, kRed, scratch, 2);
        EXPECT_EQ(c.count(kBase), kW * kH);
    }
}

// Review G1: one display-list polygon is replayed on every compose, so
// its raster work must be bounded no matter what the vertices are. A
// 4096-point zig-zag whose vertices run right-to-left puts every edge
// on every scanline in reverse order -- the worst case for re-sorting
// crossings per row from scratch (O(rows * V^2) before the fix). The
// active-edge table must fill it exactly, within the per-call cap and
// in O(rows * V) units, and must stop cleanly at a smaller budget.
void test_polygon_work_bounded()
{
    constexpr int W = 1200;
    constexpr int H = 1024;
    constexpr u32 N = 4096;
    std::vector<GdiPoint> zz;
    zz.reserve(N);
    for (u32 i = 0; i < N; ++i)
        zz.push_back({static_cast<i32>(1190 - (i * 1180) / (N - 1)), (i % 2) ? (H - 2) : 1});
    const u32 n = N;
    std::vector<GdiCross> scratch(N);
    std::vector<u32> px(static_cast<size_t>(W) * H, kBase);
    BitmapSink sink{px.data(), W};
    GdiTarget<BitmapSink> tg(&sink, W, H, nullptr, 0, kRop2Copy);
    u64 budget = kPolyWorkPerCall;
    tg.work_budget = &budget;
    EXPECT_TRUE(FillPolygon(tg, zz.data(), &n, 1, 0, false, kRed, scratch.data(), N));
    const u64 used = kPolyWorkPerCall - budget;
    // Rows x (active edges + spans + solid span pixels / kBulkPixelsPerUnit)
    // dominate; V^2 per row would be ~1.7e10.
    const u64 rows = H - 3;
    EXPECT_TRUE(used <= kPolyWorkPerCall);
    EXPECT_TRUE(used <= rows * (N + N / 2 + 1 + W / kBulkPixelsPerUnit) + 64ull * N);
    EXPECT_TRUE(used >= rows * (N - 1));
    // Exact against the pixel-centre reference on sampled rows.
    const std::vector<u32> counts = {N};
    int mismatches = 0;
    for (int y : {0, 1, 2, 100, 511, 512, 900, H - 3, H - 2, H - 1})
    {
        for (int x = 0; x < W; ++x)
        {
            int cr = 0;
            int wn = 0;
            ref_inside(zz, counts, x, y, &cr, &wn);
            const bool in = (cr & 1) != 0;
            if ((px[static_cast<size_t>(y) * W + static_cast<size_t>(x)] == 0x00FF0000u) != in)
                ++mismatches;
        }
    }
    EXPECT_EQ(mismatches, 0);

    // WINDING over the same input is exact too (every edge active).
    {
        std::vector<u32> pw(static_cast<size_t>(W) * H, kBase);
        BitmapSink sw{pw.data(), W};
        GdiTarget<BitmapSink> tw(&sw, W, H, nullptr, 0, kRop2Copy);
        EXPECT_TRUE(FillPolygon(tw, zz.data(), &n, 1, 0, true, kRed, scratch.data(), N));
        int mm = 0;
        for (int y : {1, 300, 700, H - 3})
        {
            for (int x = 0; x < W; ++x)
            {
                int cr = 0;
                int wn = 0;
                ref_inside(zz, counts, x, y, &cr, &wn);
                if ((pw[static_cast<size_t>(y) * W + static_cast<size_t>(x)] == 0x00FF0000u) != (wn != 0))
                    ++mm;
            }
        }
        EXPECT_EQ(mm, 0);
    }

    // A small shared budget stops the fill part-way: the call reports
    // it, charges at most the budget, draws the top rows only, and a
    // later call against the exhausted budget draws nothing.
    {
        std::vector<u32> pb(static_cast<size_t>(W) * H, kBase);
        BitmapSink sb{pb.data(), W};
        GdiTarget<BitmapSink> tb(&sb, W, H, nullptr, 0, kRop2Copy);
        u64 small = 200000;
        tb.work_budget = &small;
        EXPECT_FALSE(FillPolygon(tb, zz.data(), &n, 1, 0, false, kRed, scratch.data(), N));
        EXPECT_TRUE(small <= 200000);
        int top = 0;
        int bottom = 0;
        for (int x = 0; x < W; ++x)
        {
            top += (pb[static_cast<size_t>(2) * W + static_cast<size_t>(x)] == 0x00FF0000u) ? 1 : 0;
            bottom += (pb[static_cast<size_t>(H - 3) * W + static_cast<size_t>(x)] == 0x00FF0000u) ? 1 : 0;
        }
        EXPECT_TRUE(top > 0);
        EXPECT_EQ(bottom, 0);
        u64 zero = 0;
        tb.work_budget = &zero;
        const std::vector<u32> before = pb;
        EXPECT_FALSE(FillPolygon(tb, zz.data(), &n, 1, 0, false, kRed, scratch.data(), N));
        EXPECT_TRUE(pb == before);
    }

    // A star whose ~4096 edges all cross each other costs its
    // intersection count in swaps; the per-call cap still holds.
    {
        std::vector<GdiPoint> star;
        constexpr u32 kStar = 4093; // prime, so i * 2046 mod kStar visits every point
        for (u32 i = 0; i < kStar; ++i)
        {
            const u32 j = static_cast<u32>((static_cast<u64>(i) * 2046u) % kStar);
            const i64 ang = static_cast<i64>(j) * 3600 / kStar;
            star.push_back({static_cast<i32>(600 + ((500LL * CosTenthsQ16(ang)) >> 16)),
                            static_cast<i32>(512 + ((500LL * SinTenthsQ16(ang)) >> 16))});
        }
        const u32 ns = kStar;
        std::vector<u32> ps(static_cast<size_t>(W) * H, kBase);
        BitmapSink ss{ps.data(), W};
        GdiTarget<BitmapSink> ts(&ss, W, H, nullptr, 0, kRop2Copy);
        u64 b = ~0ull;
        ts.work_budget = &b;
        (void)FillPolygon(ts, star.data(), &ns, 1, 0, true, kRed, scratch.data(), N);
        EXPECT_TRUE(~0ull - b <= kPolyWorkPerCall);
        EXPECT_TRUE(~0ull - b > 0);
    }

    // Out-of-range vertices are rejected before any edge arithmetic.
    {
        const GdiPoint huge[3] = {{0, 0}, {static_cast<i32>(kPolyCoordMax + 1), 10}, {0, 20}};
        const u32 n3 = 3;
        GdiCross sc[3];
        Canvas c;
        auto t = c.target();
        EXPECT_FALSE(FillPolygon(t, huge, &n3, 1, 0, false, kRed, sc, 3));
        EXPECT_EQ(c.count(kBase), kW * kH);
    }
}

void test_pattern_brush()
{
    u32 pat[4 * 2];
    for (u32 i = 0; i < 8; ++i)
        pat[i] = 0x00000100u * (i + 1);
    pat[5] = 0xFF000000u; // transparent texel
    const GdiBrush brush{0, pat, 4, 2, 3, 1};
    Canvas c;
    auto tg = c.target();
    FillRectBrush(tg, 1, 0, 30, 20, brush);
    for (int y = 0; y < 22; ++y)
    {
        for (int x = 0; x < 34; ++x)
        {
            const bool in = x >= 1 && x < 31 && y < 20;
            const int px = ((x - 3) % 4 + 4) % 4;
            const int py = ((y - 1) % 2 + 2) % 2;
            const u32 texel = pat[py * 4 + px];
            const u32 want = (in && (texel & 0xFF000000u) == 0) ? texel : kBase;
            EXPECT_EQ(c.at(x, y), want);
        }
    }
    // The same brush through an ellipse and a clip rect.
    const GdiClipRect clip[1] = {{20, 10, 60, 40}};
    Canvas e;
    auto te = e.target(clip, 1);
    FillEllipseBrush(te, 10, 5, 60, 50, brush);
    for (int y = 0; y < kH; ++y)
    {
        for (int x = 0; x < kW; ++x)
        {
            if (e.at(x, y) == kBase)
                continue;
            EXPECT_TRUE(x >= 20 && x < 60 && y >= 10 && y < 40);
            EXPECT_EQ(e.at(x, y), BrushAt(brush, x, y));
        }
    }
    EXPECT_TRUE(e.count(kBase) < kW * kH);
}

void test_ellipse()
{
    const int boxes[5][4] = {{10, 10, 40, 30}, {3, 4, 41, 33}, {-10, -8, 60, 50}, {50, 40, 80, 70}, {20, 20, 2, 9}};
    for (const auto& bx : boxes)
    {
        Canvas c;
        auto tg = c.target();
        FillEllipseBrush(tg, bx[0], bx[1], bx[2], bx[3], kRed);
        const int64_t a = bx[2] / 2, b = bx[3] / 2;
        for (int y = 0; y < kH; ++y)
        {
            for (int x = 0; x < kW; ++x)
            {
                // Legacy compositor predicate.
                const int64_t dx = x - (bx[0] + a), dy = y - (bx[1] + b);
                const bool in = x >= bx[0] && x < bx[0] + bx[2] && y >= bx[1] && y < bx[1] + bx[3] && a > 0 && b > 0 &&
                                dx * dx * b * b + dy * dy * a * a <= a * a * b * b;
                EXPECT_EQ(c.at(x, y) == 0x00FF0000u, in);
            }
        }
    }
    // Ring of width 5 centred on the box == outer fill minus inner fill.
    Canvas ring;
    auto tr = ring.target();
    EllipseRing(tr, 20, 15, 50, 40, 5, false, 0x00FF0000u);
    Canvas outer;
    auto to = outer.target();
    FillEllipseBrush(to, 18, 13, 54, 44, kRed);
    Canvas inner;
    auto ti = inner.target();
    FillEllipseBrush(ti, 23, 18, 44, 34, kRed);
    int ring_px = 0;
    for (int y = 0; y < kH; ++y)
    {
        for (int x = 0; x < kW; ++x)
        {
            const bool want = outer.at(x, y) != kBase && inner.at(x, y) == kBase;
            EXPECT_EQ(ring.at(x, y) != kBase, want);
            ring_px += want ? 1 : 0;
        }
    }
    EXPECT_TRUE(ring_px > 200);
    // The 1-px outline stays inside its box and touches all four sides.
    Canvas o;
    auto t1 = o.target();
    EllipseOutline(t1, 10, 10, 41, 31, 0x00FF0000u);
    int minx = kW, maxx = -1, miny = kH, maxy = -1;
    for (int y = 0; y < kH; ++y)
        for (int x = 0; x < kW; ++x)
            if (o.at(x, y) != kBase)
            {
                minx = x < minx ? x : minx;
                maxx = x > maxx ? x : maxx;
                miny = y < miny ? y : miny;
                maxy = y > maxy ? y : maxy;
            }
    EXPECT_EQ(minx, 10);
    EXPECT_EQ(maxx, 50);
    EXPECT_EQ(miny, 10);
    EXPECT_EQ(maxy, 40);
}

GdiPen make_pen(u32 rgb, u32 width)
{
    GdiPen p{};
    p.rgb = rgb;
    p.width = width;
    p.cap = kCapRound;
    p.join = kJoinRound;
    return p;
}

struct Scratch
{
    std::vector<GdiPoint> pts;
    std::vector<u32> counts;
    std::vector<GdiCross> cross;
    StrokeScratch s;
    explicit Scratch(u32 cap = 512) : pts(cap), counts(cap / 3), cross(cap)
    {
        s = StrokeScratch{pts.data(), cap, counts.data(), cap / 3, cross.data(), cap, 0, 0};
    }
};

void test_lines()
{
    {
        Canvas c;
        auto tg = c.target();
        LineSolid(tg, 5, 5, 25, 5, 0x00FF0000u);
        EXPECT_EQ(c.count(0x00FF0000u), 21);
        EXPECT_EQ(c.at(5, 5), 0x00FF0000u);
        EXPECT_EQ(c.at(25, 5), 0x00FF0000u);
        LineSolid(tg, -50000, 40, 50000, 40, 0x0000FF00u); // clipped analytically, bounded steps
        EXPECT_EQ(c.count(0x0000FF00u), kW);
        LineSolid(tg, 2, 60, 12, 70, 0x000000FFu);
        EXPECT_EQ(c.count(0x000000FFu), 11);
    }
    // PS_DASH {18, 6} along a horizontal line, end point excluded.
    {
        Canvas c;
        auto tg = c.target();
        GdiPen pen = make_pen(0x00FF0000u, 1);
        pen.dash_count = 2;
        pen.dash[0] = 18;
        pen.dash[1] = 6;
        EXPECT_TRUE(DashValid(pen));
        const u32 used = LineStyled(tg, 2, 10, 62, 10, pen, 0);
        EXPECT_EQ(used, 60u);
        for (int x = 0; x < kW; ++x)
        {
            const bool on = x >= 2 && x < 62 && ((x - 2) % 24) < 18;
            EXPECT_EQ(c.at(x, 10) == 0x00FF0000u, on);
        }
        // Phase carries across segments of a polyline, gaps opaque.
        Canvas d;
        auto td = d.target();
        pen.gap_opaque = true;
        pen.gap_rgb = 0x0000FF00u;
        const GdiPoint pl[3] = {{2, 20}, {12, 20}, {12, 50}};
        Scratch sc;
        const u32 used2 = StrokePolyline(td, pl, 3, false, pen, sc.s);
        EXPECT_EQ(used2, 40u);
        for (int i = 0; i < 40; ++i)
        {
            const int x = (i < 10) ? (2 + i) : 12;
            const int y = (i < 10) ? 20 : (20 + i - 10);
            EXPECT_EQ(d.at(x, y), ((i % 24) < 18) ? 0x00FF0000u : 0x0000FF00u);
        }
        EXPECT_EQ(d.at(12, 50), kBase);
        pen.dash[1] = 0;
        EXPECT_FALSE(DashValid(pen));
        pen.dash[1] = 6;
        pen.dash_count = 3;
        EXPECT_FALSE(DashValid(pen));
    }
}

void test_wide_lines()
{
    // Horizontal, width 3, flat caps: rows y-1..y+1, the end pixel excluded.
    {
        Canvas c;
        auto tg = c.target();
        GdiPen pen = make_pen(0x00FF0000u, 3);
        pen.cap = kCapFlat;
        const GdiPoint pl[2] = {{10, 20}, {40, 20}};
        Scratch sc;
        StrokePolyline(tg, pl, 2, false, pen, sc.s);
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
                EXPECT_EQ(c.at(x, y) != kBase, y >= 19 && y <= 21 && x >= 10 && x < 40);
        // Square caps add half a width at each end.
        Canvas q;
        auto tq = q.target();
        pen.cap = kCapSquare;
        pen.width = 4;
        StrokePolyline(tq, pl, 2, false, pen, sc.s);
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
                EXPECT_EQ(q.at(x, y) != kBase, y >= 18 && y <= 21 && x >= 8 && x < 42);
    }
    // Diagonal with round caps: everything well inside w/2 of the
    // segment is painted, nothing well outside it.
    {
        Canvas c;
        auto tg = c.target();
        const GdiPen pen = make_pen(0x00FF0000u, 9);
        const GdiPoint pl[2] = {{15, 12}, {70, 60}};
        Scratch sc;
        StrokePolyline(tg, pl, 2, false, pen, sc.s);
        int painted = 0;
        for (int y = 0; y < kH; ++y)
        {
            for (int x = 0; x < kW; ++x)
            {
                const double ax = 15, ay = 12, bx = 70, by = 60;
                const double vx = bx - ax, vy = by - ay;
                double t = ((x - ax) * vx + (y - ay) * vy) / (vx * vx + vy * vy);
                t = t < 0 ? 0 : (t > 1 ? 1 : t);
                const double ex = x - (ax + t * vx), ey = y - (ay + t * vy);
                const double d2 = ex * ex + ey * ey;
                const bool on = c.at(x, y) != kBase;
                painted += on ? 1 : 0;
                if (d2 <= 3.5 * 3.5)
                    EXPECT_TRUE(on);
                if (d2 >= 5.5 * 5.5)
                    EXPECT_FALSE(on);
            }
        }
        EXPECT_TRUE(painted > 500);
    }
    // Every join / cap style covers each pixel exactly once: under
    // R2_XORPEN no pixel is toggled back, and coverage equals COPYPEN's.
    for (u8 join = kJoinRound; join <= kJoinMiter; ++join)
    {
        for (u8 cap = kCapRound; cap <= kCapFlat; ++cap)
        {
            GdiPen pen = make_pen(0x00FFFFFFu, 7);
            pen.join = join;
            pen.cap = cap;
            const GdiPoint pl[5] = {{10, 60}, {40, 15}, {60, 55}, {80, 30}, {30, 30}};
            Canvas copy;
            auto tc = copy.target();
            Scratch sc;
            StrokePolyline(tc, pl, 5, false, pen, sc.s);
            Canvas x;
            auto tx = x.target(nullptr, 0, 7 /* R2_XORPEN */);
            StrokePolyline(tx, pl, 5, false, pen, sc.s);
            int mismatches = 0;
            for (size_t i = 0; i < copy.px.size(); ++i)
            {
                const u32 want = (copy.px[i] != kBase) ? (kBase ^ 0x00FFFFFFu) : kBase;
                mismatches += (x.px[i] != want) ? 1 : 0;
            }
            EXPECT_EQ(mismatches, 0);
            EXPECT_TRUE(copy.count(0x00FFFFFFu) > 800);
            // A tiny scratch forces mid-stroke flushes; COPYPEN output is unchanged.
            Canvas small;
            auto ts = small.target();
            Scratch tiny(64);
            StrokePolyline(ts, pl, 5, false, pen, tiny.s);
            EXPECT_TRUE(small.px == copy.px);
        }
    }
    // A miter join reaches the corner a bevel cuts off.
    {
        GdiPen pen = make_pen(0x00FF0000u, 8);
        pen.cap = kCapFlat;
        const GdiPoint pl[3] = {{10, 50}, {50, 50}, {50, 10}};
        Scratch sc;
        Canvas m;
        auto tm = m.target();
        pen.join = kJoinMiter;
        StrokePolyline(tm, pl, 3, false, pen, sc.s);
        Canvas b;
        auto tb = b.target();
        pen.join = kJoinBevel;
        StrokePolyline(tb, pl, 3, false, pen, sc.s);
        EXPECT_EQ(m.at(53, 53), 0x00FF0000u);
        EXPECT_EQ(b.at(53, 53), kBase);
        EXPECT_EQ(b.at(48, 48), 0x00FF0000u);
        // Closed figure: all four corners mitered.
        const GdiPoint sq[4] = {{20, 20}, {60, 20}, {60, 60}, {20, 60}};
        Canvas s;
        auto tsq = s.target();
        pen.join = kJoinMiter;
        StrokePolyline(tsq, sq, 4, true, pen, sc.s);
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
            {
                const bool outer = x >= 16 && x < 64 && y >= 16 && y < 64;
                const bool inner = x >= 24 && x < 56 && y >= 24 && y < 56;
                EXPECT_EQ(s.at(x, y) != kBase, outer && !inner);
            }
    }
}

void test_blit_rop()
{
    u32 src[6 * 4];
    for (u32 i = 0; i < 24; ++i)
        src[i] = 0x00010101u * (i + 1);
    Canvas c;
    auto tg = c.target();
    BlitRop(tg, 4, 4, 6, 4, src, 6, 0x00CC0020u, kRed);
    EXPECT_EQ(c.at(4, 4), src[0]);
    EXPECT_EQ(c.at(9, 7), src[23]);
    BlitRop(tg, 4, 4, 6, 4, src, 6, 0x00660046u, kRed); // SRCINVERT: dst ^ src -> 0
    EXPECT_EQ(c.at(4, 4), 0u);
    EXPECT_EQ(c.at(9, 7), 0u);
    EXPECT_EQ(c.at(10, 7), kBase);
    BlitRop(tg, 20, 20, 5, 5, nullptr, 0, 0x005A0049u, kRed); // PATINVERT, no source
    EXPECT_EQ(c.at(22, 22), kBase ^ 0x00FF0000u);
    BlitRop(tg, 20, 20, 5, 5, nullptr, 0, 0x00CC0020u, kRed); // needs a source: no-op
    EXPECT_EQ(c.at(22, 22), kBase ^ 0x00FF0000u);
    // Clipped SRCCOPY honours the clip list and partial off-canvas placement.
    const GdiClipRect clip[2] = {{0, 0, 3, 2}, {0, 2, 2, 3}};
    Canvas d;
    auto td = d.target(clip, 2);
    BlitRop(td, -2, -1, 6, 4, src, 6, 0x00CC0020u, kRed);
    for (int y = 0; y < 5; ++y)
        for (int x = 0; x < 6; ++x)
        {
            const bool in = (y < 2 && x < 3) || (y == 2 && x < 2);
            EXPECT_EQ(d.at(x, y), in ? src[(y + 1) * 6 + (x + 2)] : kBase);
        }
}

const u8 kGlyphF[8] = {0xFE, 0x80, 0x80, 0xF8, 0x80, 0x80, 0x80, 0x00};
const u8 kGlyphBlank[8] = {0, 0, 0, 0, 0, 0, 0, 0};
const u8* test_glyph(char ch)
{
    return (ch == 'F') ? kGlyphF : kGlyphBlank;
}
bool glyph_bit(int col, int row)
{
    return (kGlyphF[row] & (0x80u >> col)) != 0;
}

void test_text()
{
    GdiTextRun run{20, 30, "FF", 2, test_glyph, 8, 8, 8, 0, 0x00FF0000u, 0x0000FF00u, false, false, false};
    {
        Canvas c;
        auto tg = c.target();
        DrawTextRun(tg, run);
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
            {
                const int u = x - 20, v = y - 30;
                const bool on = u >= 0 && u < 16 && v >= 0 && v < 8 && glyph_bit(u % 8, v);
                EXPECT_EQ(c.at(x, y) != kBase, on);
            }
        // Per-pixel clip: a cell straddling the clip edge is cut, not dropped.
        const GdiClipRect clip[1] = {{23, 32, 31, 36}};
        Canvas k;
        auto tk = k.target(clip, 1);
        DrawTextRun(tk, run);
        int lit = 0;
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
            {
                const bool in_clip = x >= 23 && x < 31 && y >= 32 && y < 36;
                EXPECT_EQ(k.at(x, y) != kBase, in_clip && c.at(x, y) != kBase);
                lit += (k.at(x, y) != kBase) ? 1 : 0;
            }
        EXPECT_TRUE(lit > 0 && lit < c.count(0x00FF0000u));
    }
    // Opaque cell, scaled 2x horizontally and 3x vertically, underlined.
    {
        Canvas c;
        auto tg = c.target();
        GdiTextRun r2 = run;
        r2.cell_w = 16;
        r2.cell_h = 24;
        r2.opaque = true;
        r2.underline = true;
        DrawTextRun(tg, r2);
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
            {
                const int u = x - 20, v = y - 30;
                u32 want = kBase;
                if (u >= 0 && u < 32 && v >= 0 && v < 24)
                    want = (v == 23 || glyph_bit((u % 16) / 2, v / 3)) ? 0x00FF0000u : 0x0000FF00u;
                EXPECT_EQ(c.at(x, y), want);
            }
    }
    // Escapement 900 (90 degrees counter-clockwise): (u, v) -> (x + v, y - u).
    {
        Canvas c;
        auto tg = c.target();
        GdiTextRun r3 = run;
        r3.x = 40;
        r3.y = 50;
        r3.escapement = 900;
        DrawTextRun(tg, r3);
        int lit = 0;
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
            {
                const int u = 50 - y, v = x - 40;
                const bool on = u >= 0 && u < 16 && v >= 0 && v < 8 && glyph_bit(u % 8, v);
                EXPECT_EQ(c.at(x, y) != kBase, on);
                lit += on ? 1 : 0;
            }
        EXPECT_EQ(lit, 2 * 17);
        // 1800: (u, v) -> (x - u, y - v).
        Canvas h;
        auto th = h.target();
        r3.escapement = 1800;
        DrawTextRun(th, r3);
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
            {
                const int u = 40 - x, v = 50 - y;
                const bool on = u >= 0 && u < 16 && v >= 0 && v < 8 && glyph_bit(u % 8, v);
                EXPECT_EQ(h.at(x, y) != kBase, on);
            }
        // 450: the run climbs up and to the right, ink count roughly kept.
        Canvas d;
        auto tdg = d.target();
        r3.escapement = 450;
        DrawTextRun(tdg, r3);
        const int n = d.count(0x00FF0000u);
        EXPECT_TRUE(n >= 24 && n <= 40);
        EXPECT_EQ(d.count(0x00FF0000u) + d.count(kBase), kW * kH);
        int miny = kH;
        for (int y = 0; y < kH; ++y)
            for (int x = 0; x < kW; ++x)
                if (d.at(x, y) != kBase && y < miny)
                    miny = y;
        EXPECT_TRUE(miny < 45);
    }
    EXPECT_EQ(SinTenthsQ16(0), 0);
    EXPECT_EQ(SinTenthsQ16(900), 65536);
    EXPECT_EQ(SinTenthsQ16(2700), -65536);
    EXPECT_EQ(CosTenthsQ16(1800), -65536);
    EXPECT_EQ(SinTenthsQ16(300), 32768);
    EXPECT_EQ(SinTenthsQ16(-300), -32768);
    EXPECT_EQ(ISqrt(0), 0u);
    EXPECT_EQ(ISqrt(15), 3u);
    EXPECT_EQ(ISqrt(16), 4u);
    EXPECT_EQ(ISqrt(0xFFFFFFFFFFFFFFFFull), 0xFFFFFFFFull);
}

// The probe sink reports, for any pixel, what the bitmap sink holds
// after the same draw sequence -- the GetPixel readback contract.
template <class T> void draw_scene(T& tg, const GdiClipRect* clip, StrokeScratch& s, GdiCross* cross)
{
    (void)clip;
    tg.Rect(5, 5, 60, 50, 0x00203040u);
    const GdiBrush b{0x0000FF00u, nullptr, 0, 0, 0, 0};
    FillEllipseBrush(tg, 10, 10, 40, 30, b);
    const GdiPoint tri[3] = {{30, 5}, {80, 40}, {20, 70}};
    const u32 n = 3;
    FillPolygon(tg, tri, &n, 1, 0, false, kRed, cross, 16);
    GdiPen pen = make_pen(0x000000FFu, 5);
    const GdiPoint pl[3] = {{8, 70}, {50, 20}, {90, 60}};
    StrokePolyline(tg, pl, 3, false, pen, s);
    LineSolid(tg, 0, 0, 95, 79, 0x00FFFFFFu);
    EllipseOutline(tg, 30, 30, 40, 40, 0x00FFFF00u);
    const GdiTextRun run{12, 40, "FFFF", 4, test_glyph, 8, 8, 8, 0, 0x00FF00FFu, 0, false, false, false};
    DrawTextRun(tg, run);
    BlitRop(tg, 40, 10, 30, 30, nullptr, 0, 0x00550009u, kRed); // DSTINVERT
}

void test_probe()
{
    const GdiClipRect clip[2] = {{0, 0, 90, 40}, {10, 40, 70, 78}};
    Canvas c;
    auto tg = c.target(clip, 2);
    Scratch sc;
    GdiCross cross[16];
    draw_scene(tg, clip, sc.s, cross);
    int mismatches = 0;
    for (int y = 0; y < kH; y += 3)
    {
        for (int x = 0; x < kW; x += 2)
        {
            ProbeSink probe{x, y, kBase};
            GdiTarget<ProbeSink> tp(&probe, kW, kH, clip, 2, kRop2Copy);
            Scratch sp;
            draw_scene(tp, clip, sp.s, cross);
            mismatches += (probe.rgb != c.at(x, y)) ? 1 : 0;
        }
    }
    EXPECT_EQ(mismatches, 0);
    EXPECT_TRUE(c.count(kBase) < kW * kH - 2000);
}

// Review G3: window-DC GetPixel answers from a ReadbackTile rastered
// once per tile and state change (not one display-list replay per
// call), through a tile-window sink behind a full-size target. Every
// pixel must equal a full-surface raster, and a full row-major scan
// must raster each tile exactly once.
template <u32 kPixels> void check_readback_tile(u32 expect_fills)
{
    const GdiClipRect clip[2] = {{0, 0, 90, 40}, {10, 40, 70, 78}};
    Canvas c;
    auto tg = c.target(clip, 2);
    Scratch sc;
    GdiCross cross[16];
    draw_scene(tg, clip, sc.s, cross);

    static ReadbackTile<kPixels> tile;
    tile.Invalidate();
    u32 fills = 0;
    auto fill = [&](u32* px, u32 tx, u32 ty, u32 tw, u32 th)
    {
        ++fills;
        for (u32 i = 0; i < tw * th; ++i)
            px[i] = kBase;
        TileSink sink{px, static_cast<i32>(tx), static_cast<i32>(ty), static_cast<i32>(tw), static_cast<i32>(th)};
        GdiTarget<TileSink> tt(&sink, kW, kH, clip, 2, kRop2Copy);
        Scratch sp;
        draw_scene(tt, clip, sp.s, cross);
    };
    const u64 key[4] = {1, 7, kW, kBase};
    int mismatches = 0;
    for (u32 y = 0; y < static_cast<u32>(kH); ++y)
        for (u32 x = 0; x < static_cast<u32>(kW); ++x)
            mismatches += (tile.Read(key, x, y, kW, fill) != c.at(static_cast<int>(x), static_cast<int>(y))) ? 1 : 0;
    EXPECT_EQ(mismatches, 0);
    EXPECT_EQ(fills, expect_fills);
    // Same state, same tile: no raster at all.
    const u32 before = fills;
    for (u32 i = 0; i < 50; ++i)
        (void)tile.Read(key, static_cast<u32>(kW - 1), static_cast<u32>(kH - 1), kW, fill);
    EXPECT_EQ(fills, before);
    // A new state key (the window's version moved) rasters again.
    const u64 key2[4] = {1, 8, kW, kBase};
    (void)tile.Read(key2, static_cast<u32>(kW - 1), static_cast<u32>(kH - 1), kW, fill);
    EXPECT_EQ(fills, before + 1);
}

void test_readback_tile()
{
    // 96-wide surface: 1024 px tiles are 96 x 10 (8 tiles for 80 rows);
    // 64 px tiles are 64 x 1 (two per row, 160 in all).
    check_readback_tile<1024>(8);
    check_readback_tile<64>(160);
}

} // namespace

// ---------------------------------------------------------------
// Review G1 (cycle 2): every rasteriser path is metered.
// ---------------------------------------------------------------

/// Bitmap sink that counts the pixel operations the rasteriser asks for
/// (one per SinkPut / SinkGet, w * h per SinkRect / SinkBlit). Past
/// `cap` it fails the test and exits at once: an unmetered path would
/// otherwise spin for hours on the attack inputs below.
struct CountingSink
{
    u32* pixels;
    u32 stride_px;
    u64 ops = 0;
    u64 writes = 0;
    u64 cap = ~0ull;

    void bump(u64 n)
    {
        ops += n;
        if (ops > cap)
        {
            std::fprintf(stderr, "%s:%d: FAIL: raster op count passed the cap (%llu)\n", __FILE__, __LINE__,
                         static_cast<unsigned long long>(cap));
            std::_Exit(1);
        }
    }
    void SinkPut(i32 x, i32 y, u32 rgb)
    {
        bump(1);
        ++writes;
        pixels[static_cast<u64>(y) * stride_px + static_cast<u64>(x)] = rgb;
    }
    void SinkRect(i32 x, i32 y, i32 w, i32 h, u32 rgb)
    {
        bump(static_cast<u64>(w) * static_cast<u64>(h));
        writes += static_cast<u64>(w) * static_cast<u64>(h);
        for (i32 yy = 0; yy < h; ++yy)
            for (i32 xx = 0; xx < w; ++xx)
                pixels[static_cast<u64>(y + yy) * stride_px + static_cast<u64>(x + xx)] = rgb;
    }
    void SinkBlit(i32 x, i32 y, const u32* src, i32 w, i32 h, u32 pitch_px)
    {
        bump(static_cast<u64>(w) * static_cast<u64>(h));
        writes += static_cast<u64>(w) * static_cast<u64>(h);
        for (i32 yy = 0; yy < h; ++yy)
            for (i32 xx = 0; xx < w; ++xx)
                pixels[static_cast<u64>(y + yy) * stride_px + static_cast<u64>(x + xx)] =
                    src[static_cast<u64>(yy) * pitch_px + static_cast<u64>(xx)];
    }
    u32 SinkGet(i32 x, i32 y)
    {
        bump(1);
        return pixels[static_cast<u64>(y) * stride_px + static_cast<u64>(x)];
    }
};

/// A clip region of `n` one-pixel strips two pixels apart, all in one
/// band covering rows [0, h): the worst case for a linear band scan.
std::vector<GdiClipRect> strip_clip(u32 n, i32 h)
{
    std::vector<GdiClipRect> v;
    for (u32 i = 0; i < n; ++i)
        v.push_back({static_cast<i32>(2 * i), 0, static_cast<i32>(2 * i + 1), h});
    return v;
}

constexpr u32 kAttackTextLen = 256; // 256 cells * 8 px = the attack client width

const u8 kGlyphSolid[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
const u8* solid_glyph(char)
{
    return kGlyphSolid;
}

/// Every primitive, with a small shared budget, writes at most what the
/// budget pays for (one pixel per unit; kBulkPixelsPerUnit on the bulk
/// rect / blit paths), charges it, and leaves the budget empty so a
/// later primitive draws nothing. Before the cost model only polygon
/// fills were metered: the rest drew their whole area.
void test_every_path_metered()
{
    constexpr int W = 512;
    constexpr int H = 256;
    constexpr u64 kB = 2000;
    u32 pat[2 * 2] = {0x00112233u, 0x00445566u, 0x00778899u, 0x00AABBCCu};
    const GdiBrush pbrush{0, pat, 2, 2, 0, 0};
    std::vector<u32> src(static_cast<size_t>(W) * H, 0x00ABCDEFu);
    const std::vector<GdiClipRect> strips = strip_clip(W / 2, H);
    char text[64];
    for (char& ch : text)
        ch = 'X';
    GdiPen dash{};
    dash.rgb = 0x00FF00FFu;
    dash.dash_count = 2;
    dash.dash[0] = 3;
    dash.dash[1] = 1;
    dash.gap_rgb = 0x00000001u;
    dash.gap_opaque = true;

    enum Path
    {
        kPatRect,
        kPatRectClipped,
        kSolidRect,
        kSolidRectClipped,
        kPatEllipse,
        kXorRect,
        kLineSolid,
        kLineStyled,
        kEllipseOutline,
        kEllipseRing,
        kText,
        kPatInvertBlit,
        kSrcCopyBlit,
        kPathCount
    };
    for (int path = 0; path < kPathCount; ++path)
    {
        std::vector<u32> px(static_cast<size_t>(W) * H, kBase);
        CountingSink sink{px.data(), W};
        const bool clipped = path == kPatRectClipped || path == kSolidRectClipped;
        const u8 rop = (path == kXorRect) ? static_cast<u8>(7) : kRop2Copy;
        GdiTarget<CountingSink> tg(&sink, W, H, clipped ? strips.data() : nullptr,
                                   clipped ? static_cast<u32>(strips.size()) : 0u, rop);
        u64 budget = kB;
        tg.work_budget = &budget;
        bool bulk = false;
        for (int rep = 0; rep < 2; ++rep)
        {
            switch (path)
            {
            case kPatRect:
            case kPatRectClipped:
                FillRectBrush(tg, 0, 0, W, H, pbrush);
                break;
            case kSolidRect:
            case kSolidRectClipped:
                bulk = true;
                FillRectBrush(tg, 0, 0, W, H, kRed);
                break;
            case kPatEllipse:
                FillEllipseBrush(tg, 0, 0, W, H, pbrush);
                break;
            case kXorRect:
                tg.Rect(0, 0, W, H, 0x00FFFFFFu);
                break;
            case kLineSolid:
                for (int i = 0; i < 64; ++i)
                    LineSolid(tg, 0, i, W - 1, H - 1 - i, 0x0000FF00u);
                break;
            case kLineStyled:
                for (int i = 0; i < 64; ++i)
                    LineStyled(tg, 0, i, W - 1, H - 1 - i, dash, 0);
                break;
            case kEllipseOutline:
                for (int i = 0; i < 64; ++i)
                    EllipseOutline(tg, i, i, W - 2 * i, H - 2 * i, 0x0000FF00u);
                break;
            case kEllipseRing:
                bulk = true; // solid spans
                EllipseRing(tg, 0, 0, W, H, 60, true, 0x0000FF00u);
                break;
            case kText:
            {
                const GdiTextRun run{0, 0, text,        64,          solid_glyph, 8,     8,
                                     H, 0, 0x00FF0000u, 0x000000FFu, true,        false, false};
                DrawTextRun(tg, run);
                break;
            }
            case kPatInvertBlit:
                BlitRop(tg, 0, 0, W, H, nullptr, 0, 0x005A0049u, pbrush);
                break;
            case kSrcCopyBlit:
                bulk = true;
                BlitRop(tg, 0, 0, W, H, src.data(), W, 0x00CC0020u, pbrush);
                break;
            default:
                break;
            }
        }
        const u64 pay = bulk ? kB * kBulkPixelsPerUnit : kB;
        if (sink.writes > pay)
            std::fprintf(stderr, "path %d wrote %llu pixels on a %llu-unit budget\n", path,
                         static_cast<unsigned long long>(sink.writes), static_cast<unsigned long long>(kB));
        EXPECT_TRUE(sink.writes <= pay);
        EXPECT_EQ(budget, 0ull);
    }
}

/// O(log n) clip tests: Visible and the run walk agree with a linear
/// reference on banded lists of every shape, and a span over a dense
/// band costs searches plus the rects it overlaps, not the whole band.
void test_clip_search()
{
    // Bands of varying density, gaps between bands and between rects.
    std::vector<GdiClipRect> clip;
    u32 seed = 12345;
    auto rnd = [&seed](u32 m)
    {
        seed = seed * 1103515245u + 12345u;
        return (seed >> 8) % m;
    };
    i32 top = 1;
    for (int band = 0; band < 40; ++band)
    {
        const i32 bot = top + 1 + static_cast<i32>(rnd(5));
        i32 x = static_cast<i32>(rnd(4));
        const u32 nr = 1 + rnd(30);
        for (u32 k = 0; k < nr && x < kW - 2; ++k)
        {
            const i32 w = 1 + static_cast<i32>(rnd(3));
            clip.push_back({x, top, x + w, bot});
            x += w + 1 + static_cast<i32>(rnd(3));
        }
        top = bot + static_cast<i32>(rnd(3));
        if (top >= kH - 6)
            break;
    }
    EXPECT_TRUE(ClipListIsBanded(clip.data(), static_cast<u32>(clip.size())));
    auto ref_visible = [&](int x, int y)
    {
        for (const GdiClipRect& r : clip)
            if (x >= r.l && x < r.r && y >= r.t && y < r.b)
                return true;
        return false;
    };
    Canvas c;
    auto tg = c.target(clip.data(), static_cast<u32>(clip.size()));
    int mism = 0;
    for (int y = -1; y <= kH; ++y)
        for (int x = -1; x <= kW; ++x)
            mism += (tg.Visible(x, y) != (x >= 0 && x < kW && y >= 0 && y < kH && ref_visible(x, y))) ? 1 : 0;
    EXPECT_EQ(mism, 0);

    // Pattern fill, XOR rect, ROP3 blit and text through the clip land
    // exactly where the per-pixel reference says.
    u32 pat[3] = {0x00010203u, 0x00040506u, 0x00070809u};
    const GdiBrush pb{0, pat, 3, 1, 1, 0};
    FillRectBrush(tg, -5, -5, kW + 10, kH + 10, pb);
    mism = 0;
    for (int y = 0; y < kH; ++y)
        for (int x = 0; x < kW; ++x)
            mism += (c.at(x, y) != (ref_visible(x, y) ? BrushAt(pb, x, y) : kBase)) ? 1 : 0;
    EXPECT_EQ(mism, 0);
    Canvas x2;
    auto tx = x2.target(clip.data(), static_cast<u32>(clip.size()), 7);
    tx.Rect(3, 3, kW - 3, kH - 3, 0x00FFFFFFu);
    mism = 0;
    for (int y = 0; y < kH; ++y)
        for (int x = 0; x < kW; ++x)
        {
            const bool in = x >= 3 && x < kW - 3 && y >= 3 && y < kH - 3 && ref_visible(x, y);
            mism += (x2.at(x, y) != (in ? (kBase ^ 0x00FFFFFFu) : kBase)) ? 1 : 0;
        }
    EXPECT_EQ(mism, 0);

    // A one-pixel span in a 1024-rect band walks O(log n) rects.
    const std::vector<GdiClipRect> strips = strip_clip(1024, 4);
    std::vector<u32> wide(static_cast<size_t>(2048) * 4, kBase);
    BitmapSink ws{wide.data(), 2048};
    GdiTarget<BitmapSink> tw(&ws, 2048, 4, strips.data(), 1024, kRop2Copy);
    BrushSpan(tw, 1000, 1001, 1, pb);
    EXPECT_EQ(wide[2048 + 1000], BrushAt(pb, 1000, 1));
    EXPECT_TRUE(tw.probes <= tw.put_cost);
    tw.probes = 0;
    EXPECT_TRUE(tw.Visible(2046, 2)); // band cached: one search within it
    EXPECT_TRUE(tw.probes <= SearchSteps(1024));
    tw.probes = 0;
    EXPECT_FALSE(tw.Visible(2047, 2));
    EXPECT_TRUE(tw.probes <= SearchSteps(1024));
}

/// Same output metered or not, for inputs the budget covers.
void test_metering_keeps_output()
{
    const GdiClipRect clip[3] = {{0, 0, 40, 10}, {50, 0, 90, 10}, {10, 10, 80, 70}};
    u32 pat[4] = {0x00FF0000u, 0xFF000000u, 0x0000FF00u, 0x000000FFu};
    const GdiBrush pb{0, pat, 2, 2, 1, 1};
    GdiPen dash{};
    dash.rgb = 0x00FF00FFu;
    dash.dash_count = 2;
    dash.dash[0] = 2;
    dash.dash[1] = 2;
    char txt[5] = {'F', 'F', 'F', 'F', 'F'};
    std::vector<u32> src(static_cast<size_t>(kW) * kH);
    for (size_t i = 0; i < src.size(); ++i)
        src[i] = static_cast<u32>(i * 2654435761u) & 0x00FFFFFFu;
    auto draw = [&](GdiTarget<BitmapSink>& tg)
    {
        FillRectBrush(tg, 2, 2, 70, 50, pb);
        FillEllipseBrush(tg, 5, 5, 60, 40, pb);
        tg.Rect(0, 30, kW, 40, 0x00123456u);
        LineSolid(tg, 0, 0, kW - 1, kH - 1, 0x00FFFF00u);
        (void)LineStyled(tg, 0, kH - 1, kW - 1, 0, dash, 0);
        EllipseOutline(tg, 10, 10, 50, 30, 0x0000FFFFu);
        EllipseRing(tg, 20, 20, 40, 40, 6, false, 0x00FF8000u);
        const GdiTextRun run{12, 44, txt, 5, test_glyph, 8, 8, 8, 450, 0x00FFFFFFu, 0, false, true, false};
        DrawTextRun(tg, run);
        BlitRop(tg, 30, 30, 40, 30, src.data(), kW, 0x00660046u, pb);
        BlitRop(tg, 60, 50, 30, 20, src.data(), kW, 0x00CC0020u, pb);
        (void)tg.Put(3, 70, 0x00ABCDEFu);
    };
    for (int variant = 0; variant < 3; ++variant)
    {
        const u8 rop = (variant == 2) ? static_cast<u8>(7) : kRop2Copy;
        const GdiClipRect* cl = (variant == 0) ? nullptr : clip;
        const u32 ncl = (variant == 0) ? 0u : 3u;
        Canvas a;
        Canvas b;
        auto ta = a.target(cl, ncl, rop);
        auto tb = b.target(cl, ncl, rop);
        u64 budget = ~0ull >> 1;
        tb.work_budget = &budget;
        draw(ta);
        draw(tb);
        EXPECT_TRUE(a.px == b.px);
        EXPECT_TRUE(budget < (~0ull >> 1));
    }
}

/// The compose attack: a 1024-strip clip region and 256 full-client
/// pattern-brush primitives per window (FillRectBrush, a destination-
/// reading ROP2 rect, a PATINVERT blit and an opaque text run in turn),
/// replayed the way WindowDrawAllOrdered does it -- a fresh target per
/// primitive, a per-window budget drawn from a per-compose one. Unmetered
/// this is ~1e11 operations per window; metered, the operations actually
/// done (sink pixels + clip rects inspected) stay within a small multiple
/// of the compose budget.
void test_compose_attack_bounded()
{
    constexpr int W = 2048;
    constexpr int H = 1080;
    constexpr u64 kWindowBudget = 1ULL << 24;  // widget.cpp kGdiWindowWorkBudget
    constexpr u64 kComposeBudget = 1ULL << 26; // widget.cpp kGdiComposeWorkBudget
    constexpr int kWindows = 6;
    constexpr int kPrims = 256;
    // Every unit pays for at most one pixel read plus one write on these
    // per-pixel paths, and clip probes are charged, so twice the compose
    // budget bounds the operations actually done.
    constexpr u64 kOpsCap = 2 * kComposeBudget;
    const std::vector<GdiClipRect> strips = strip_clip(1024, H);
    u32 pat[8 * 8];
    for (u32 i = 0; i < 64; ++i)
        pat[i] = 0x00010203u * i;
    const GdiBrush pb{0, pat, 8, 8, 0, 0};
    char text[kAttackTextLen];
    for (char& ch : text)
        ch = 'M';
    std::vector<u32> px(static_cast<size_t>(W) * H, kBase);
    CountingSink sink{px.data(), W};
    sink.cap = kOpsCap;
    u64 probes = 0;
    u64 compose = kComposeBudget;
    for (int win = 0; win < kWindows; ++win)
    {
        const u64 start = (compose < kWindowBudget) ? compose : kWindowBudget;
        u64 work = start;
        for (int p = 0; p < kPrims; ++p)
        {
            const u8 rop = ((p & 3) == 1) ? static_cast<u8>(7) : kRop2Copy;
            GdiTarget<CountingSink> tg(&sink, W, H, strips.data(), 1024, rop);
            tg.work_budget = &work;
            switch (p & 3)
            {
            case 0:
                FillRectBrush(tg, 0, 0, W, H, pb);
                break;
            case 1:
                tg.Rect(0, 0, W, H, 0x00FFFFFFu);
                break;
            case 2:
                BlitRop(tg, 0, 0, W, H, nullptr, 0, 0x005A0049u, pb);
                break;
            default:
            {
                const GdiTextRun run{0, 0,           text, kAttackTextLen, solid_glyph, 8,    8, H,
                                     0, 0x00FF0000u, 0,    true,           false,       false};
                DrawTextRun(tg, run);
                break;
            }
            }
            probes += tg.probes;
        }
        compose -= start - work;
    }
    const u64 ops = sink.ops + probes;
    std::printf("compose attack: %llu ops (%llu sink, %llu clip probes), cap %llu\n",
                static_cast<unsigned long long>(ops), static_cast<unsigned long long>(sink.ops),
                static_cast<unsigned long long>(probes), static_cast<unsigned long long>(kOpsCap));
    EXPECT_TRUE(ops <= kOpsCap);
    EXPECT_EQ(compose, 0ull);
    // Something was drawn before the budgets ran out.
    EXPECT_TRUE(sink.writes > 0);
}

// Review cycle 3 F5: a row whose span lies wholly outside the target (or
// wholly clipped) still costs put_cost. Before, EachRun returned early
// without charging, so primitives whose rows were all clipped out iterated
// every row of the target for free.
void test_clipped_rows_charged()
{
    u32 pat[4] = {0x00112233u, 0x00445566u, 0x00778899u, 0x00AABBCCu};
    const GdiBrush pb{0, pat, 2, 2, 0, 0};
    {
        Canvas c;
        auto tg = c.target();
        u64 budget = 1000000;
        tg.work_budget = &budget;
        // Pattern fill entirely right of the target: kH rows, all clipped.
        EXPECT_TRUE(FillRectBrush(tg, kW + 10, 0, 50, kH, pb));
        EXPECT_EQ(budget, 1000000ull - static_cast<u64>(kH) * tg.put_cost);
        EXPECT_EQ(c.count(kBase), kW * kH); // nothing drawn
        // ROP blit entirely left of the target.
        const u64 before = budget;
        BlitRop(tg, -200, 0, 50, kH, nullptr, 0, 0x005A0049u, pb);
        EXPECT_EQ(budget, before - static_cast<u64>(kH) * tg.put_cost);
    }
    {
        // A budget too small for the clipped-out rows stops the primitive.
        Canvas c;
        auto tg = c.target();
        u64 budget = 5;
        tg.work_budget = &budget;
        EXPECT_FALSE(FillRectBrush(tg, kW + 10, 0, 50, kH, pb));
        EXPECT_EQ(budget, 0ull);
    }
}

int main()
{
    test_rops();
    test_clip_list();
    test_polygon();
    test_polygon_work_bounded();
    test_pattern_brush();
    test_ellipse();
    test_lines();
    test_wide_lines();
    test_blit_rop();
    test_text();
    test_probe();
    test_readback_tile();
    test_every_path_metered();
    test_clip_search();
    test_metering_keeps_output();
    test_compose_attack_bounded();
    test_clipped_rows_charged();
    return duetos_host_test::finish_main("win_gdi_raster");
}
