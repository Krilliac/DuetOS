// tests/host/test_d2d_dwrite_wave20.cpp
//
// Wave 20 Track 8 host regression test suite covering:
//   - kernel/subsystems/graphics/d2d_dwrite.h
//   - kernel/subsystems/graphics/d2d_dwrite.cpp
//
// Tests fixed-point 16.16 arithmetic, De Casteljau quadratic/cubic Bezier
// flattening, scanline polygon fill (EvenOdd & NonZero + top-left rule),
// clip stack & out-of-bounds canary safety, linear-gradient Porter-Duff
// SrcOver blending, rounded-rect SDF fill, Wu & capsule line strokes,
// DirectWrite shaping/kerning/word-wrap/alignment, inverse
// HitTestPoint/HitTestTextPosition round-trips, and `D2dDwriteSelfTest()`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/graphics/d2d_dwrite.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::subsystems::graphics::d2d;

constexpr u32 kGuardSentinel = 0xDEADBEEFu;

struct GuardedSurface
{
    u32 width = 0u;
    u32 height = 0u;
    u32 stride = 0u;
    std::vector<u32> backing;

    void Init(u32 w, u32 h, u32 pad_cols = 8u)
    {
        width = w;
        height = h;
        stride = w + pad_cols;
        // 1 guard row above + h rows + 1 guard row below.
        backing.assign(static_cast<usize>(stride) * static_cast<usize>(h + 2u), kGuardSentinel);
    }

    D2dSurfaceView View() { return D2dSurfaceView{backing.data() + stride, width, height, stride}; }

    u32 At(u32 x, u32 y) const
    {
        return backing[static_cast<usize>(y + 1u) * static_cast<usize>(stride) + static_cast<usize>(x)];
    }

    u32 CountNotEqual(u32 bg) const
    {
        u32 n = 0u;
        for (u32 y = 0u; y < height; ++y)
        {
            for (u32 x = 0u; x < width; ++x)
            {
                if (At(x, y) != bg)
                {
                    ++n;
                }
            }
        }
        return n;
    }

    bool GuardsIntact() const
    {
        for (u32 i = 0u; i < stride; ++i)
        {
            if (backing[i] != kGuardSentinel)
            {
                return false;
            }
            const usize bot_idx = static_cast<usize>(height + 1u) * static_cast<usize>(stride) + i;
            if (backing[bot_idx] != kGuardSentinel)
            {
                return false;
            }
        }
        for (u32 y = 0u; y < height; ++y)
        {
            for (u32 x = width; x < stride; ++x)
            {
                const usize idx = static_cast<usize>(y + 1u) * static_cast<usize>(stride) + x;
                if (backing[idx] != kGuardSentinel)
                {
                    return false;
                }
            }
        }
        return true;
    }
};

// ===========================================================================
// 1. Fixed-Point 16.16 Math
// ===========================================================================
void TestFixedPointMath()
{
    EXPECT_EQ(FxFromInt(0), 0);
    EXPECT_EQ(FxFromInt(1), kFxOne);
    EXPECT_EQ(FxFromInt(-7), -7 * kFxOne);
    EXPECT_EQ(FxFromRatio(1, 2), kFxHalf);
    EXPECT_EQ(FxFromRatio(-3, 4), -(kFxOne * 3) / 4);
    EXPECT_EQ(FxFromRatio(10, 0), kFxZero);

    // Extreme i64 values must never trigger signed overflow UB.
    constexpr i64 kI64Min = (-9223372036854775807LL - 1LL);
    constexpr i64 kI64Max = 9223372036854775807LL;
    EXPECT_EQ(Abs64(kI64Min), kI64Max);
    EXPECT_EQ(FxFromRatio(kI64Min, 1), kFxMin);
    EXPECT_EQ(FxFromRatio(kI64Min, -1), kFxMax);
    EXPECT_EQ(FxFromRatio(1, kI64Min), kFxZero);
    EXPECT_EQ(FxFromRatio(kI64Min, kI64Min), kFxOne);
    EXPECT_EQ(FxFromRatio((1LL << 50) + 1LL, 1LL << 50), kFxOne);
    EXPECT_EQ(FxFromRatio(-((1LL << 50) + 1LL), 1LL << 50), -kFxOne);

    EXPECT_EQ(FxFloorToInt(FxFromInt(5)), 5);
    EXPECT_EQ(FxFloorToInt(FxFromInt(5) + kFxHalf), 5);
    EXPECT_EQ(FxFloorToInt(-1), -1);
    EXPECT_EQ(FxFloorToInt(-kFxOne), -1);
    EXPECT_EQ(FxFloorToInt(-kFxOne - 1), -2);

    EXPECT_EQ(FxCeilToInt(0), 0);
    EXPECT_EQ(FxCeilToInt(1), 1);
    EXPECT_EQ(FxCeilToInt(kFxOne), 1);
    EXPECT_EQ(FxCeilToInt(kFxOne + 1), 2);
    EXPECT_EQ(FxCeilToInt(-1), 0);
    EXPECT_EQ(FxCeilToInt(-kFxOne), -1);
    EXPECT_EQ(FxCeilToInt(-kFxOne - 1), -1);

    EXPECT_EQ(FxRoundToInt(FxFromRatio(5, 2)), 3);
    EXPECT_EQ(FxRoundToInt(FxFromRatio(-5, 2)), -2);

    EXPECT_EQ(FxMul(FxFromRatio(3, 2), FxFromRatio(5, 2)), FxFromRatio(15, 4));
    EXPECT_EQ(FxMul(FxFromInt(-4), FxFromRatio(3, 4)), FxFromInt(-3));
    EXPECT_EQ(FxDiv(FxFromInt(7), FxFromInt(2)), FxFromRatio(7, 2));
    EXPECT_EQ(FxDiv(FxFromInt(1), kFxZero), kFxMax);
    EXPECT_EQ(FxDiv(FxFromInt(-1), kFxZero), kFxMin);

    EXPECT_EQ(ISqrt64(0u), 0u);
    EXPECT_EQ(ISqrt64(1u), 1u);
    EXPECT_EQ(ISqrt64(65536u), 256u);
    EXPECT_EQ(ISqrt64(4294967296ULL), 65536u);
    EXPECT_EQ(FxHypot(FxFromInt(3), FxFromInt(4)), FxFromInt(5));
    EXPECT_EQ(FxHypot(FxFromInt(-5), FxFromInt(12)), FxFromInt(13));
}

// ===========================================================================
// 2. Bezier Flattening (Collinear, Quadratic, Cubic S-Curve, Bounds)
// ===========================================================================
void TestBezierFlattening()
{
    auto path = std::make_unique<D2dPathBuilder>();
    auto poly = std::make_unique<D2dPolyline>();

    // Collinear quadratic should produce minimal 2 points.
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(0), FxFromInt(0)));
    EXPECT_TRUE(path->QuadBezierTo(FxFromInt(10), FxFromInt(10), FxFromInt(20), FxFromInt(20)));
    EXPECT_TRUE(path->Flatten(*poly, kFxOne / 4));
    EXPECT_EQ(poly->subpath_count, 1u);
    EXPECT_EQ(poly->point_count, 2u);
    EXPECT_EQ(poly->points[0].x, FxFromInt(0));
    EXPECT_EQ(poly->points[1].x, FxFromInt(20));
    EXPECT_EQ(poly->points[1].y, FxFromInt(20));

    // Curved quadratic: control point (20, 40) from (0,0) to (40,0).
    // Curve peak at t=0.5 is (20, 20); every point must satisfy y <= 20 and start/end exact.
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(0), FxFromInt(0)));
    EXPECT_TRUE(path->QuadBezierTo(FxFromInt(20), FxFromInt(40), FxFromInt(40), FxFromInt(0)));
    EXPECT_TRUE(path->Flatten(*poly, kFxOne / 4));
    EXPECT_TRUE(poly->point_count >= 9u);
    EXPECT_EQ(poly->points[0].x, FxFromInt(0));
    EXPECT_EQ(poly->points[0].y, FxFromInt(0));
    EXPECT_EQ(poly->points[poly->point_count - 1u].x, FxFromInt(40));
    EXPECT_EQ(poly->points[poly->point_count - 1u].y, FxFromInt(0));

    Fx16_16 peak_y = kFxZero;
    for (u32 i = 0u; i < poly->point_count; ++i)
    {
        if (poly->points[i].y > peak_y)
        {
            peak_y = poly->points[i].y;
        }
        // Monotonic X for this curve.
        if (i > 0u)
        {
            EXPECT_TRUE(poly->points[i].x >= poly->points[i - 1u].x);
        }
    }
    EXPECT_TRUE(FxAbs(FxSub(peak_y, FxFromInt(20))) <= kFxOne / 4);

    // Cubic S-curve with inflection point: (0,0), (10,30), (30,-30), (40,0).
    // Must subdivide into both positive-y and negative-y vertices.
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(0), FxFromInt(0)));
    EXPECT_TRUE(
        path->CubicBezierTo(FxFromInt(10), FxFromInt(30), FxFromInt(30), FxFromInt(-30), FxFromInt(40), FxFromInt(0)));
    EXPECT_TRUE(path->Flatten(*poly, kFxOne / 4));
    EXPECT_TRUE(poly->point_count >= 12u);
    bool saw_pos = false;
    bool saw_neg = false;
    for (u32 i = 0u; i < poly->point_count; ++i)
    {
        if (poly->points[i].y > FxFromInt(5))
        {
            saw_pos = true;
        }
        if (poly->points[i].y < FxFromInt(-5))
        {
            saw_neg = true;
        }
    }
    EXPECT_TRUE(saw_pos);
    EXPECT_TRUE(saw_neg);

    // Tighter flatness tolerance produces at least as many points.
    const u32 coarse_pts = poly->point_count;
    EXPECT_TRUE(path->Flatten(*poly, kFxOne / 16));
    EXPECT_TRUE(poly->point_count >= coarse_pts);

    // Command capacity limit (kMaxPathCmds = 128).
    path->Reset();
    for (u32 i = 0u; i < kMaxPathCmds; ++i)
    {
        EXPECT_TRUE(path->LineTo(FxFromInt(static_cast<i32>(i)), FxFromInt(0)));
    }
    EXPECT_FALSE(path->LineTo(FxFromInt(999), FxFromInt(0)));
}

// ===========================================================================
// 3. Polygon Fill Pixel Counts, Top-Left Rule & EvenOdd vs NonZero
// ===========================================================================
void TestPolygonFillCountsAndRules()
{
    GuardedSurface surf;
    surf.Init(40u, 40u);
    D2dRenderTarget rt{};
    EXPECT_TRUE(rt.Init(surf.View()));

    const u32 kBg = MakeArgb(255u, 0u, 0u, 0u);
    const u32 kRed = MakeArgb(255u, 255u, 0u, 0u);
    const u32 kBlue = MakeArgb(255u, 0u, 0u, 255u);
    const D2dBrush red_brush = D2dBrush::MakeSolid(kRed);
    const D2dBrush blue_brush = D2dBrush::MakeSolid(kBlue);

    auto path = std::make_unique<D2dPathBuilder>();
    auto poly = std::make_unique<D2dPolyline>();

    // Exact 10x10 rectangle -> exactly 100 filled pixels.
    rt.Clear(kBg);
    path->Reset();
    EXPECT_TRUE(path->AddRect(FxFromInt(5), FxFromInt(6), FxFromInt(10), FxFromInt(10)));
    EXPECT_TRUE(D2dFillPath(rt, *path, red_brush, D2dFillRule::NonZero, *poly));
    EXPECT_EQ(surf.CountNotEqual(kBg), 100u);
    EXPECT_EQ(surf.At(5u, 6u), kRed);
    EXPECT_EQ(surf.At(14u, 15u), kRed);
    EXPECT_EQ(surf.At(15u, 15u), kBg);
    EXPECT_EQ(surf.At(4u, 6u), kBg);
    EXPECT_TRUE(surf.GuardsIntact());

    // Two complementary right triangles partitioning a 12x12 square must cover
    // all 144 pixels with zero overlap (top-left half-open rule).
    rt.Clear(kBg);
    rt.pixels_blended = 0u;
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(4), FxFromInt(4)));
    EXPECT_TRUE(path->LineTo(FxFromInt(16), FxFromInt(4)));
    EXPECT_TRUE(path->LineTo(FxFromInt(4), FxFromInt(16)));
    EXPECT_TRUE(path->Close());
    EXPECT_TRUE(D2dFillPath(rt, *path, red_brush, D2dFillRule::NonZero, *poly));

    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(16), FxFromInt(4)));
    EXPECT_TRUE(path->LineTo(FxFromInt(16), FxFromInt(16)));
    EXPECT_TRUE(path->LineTo(FxFromInt(4), FxFromInt(16)));
    EXPECT_TRUE(path->Close());
    EXPECT_TRUE(D2dFillPath(rt, *path, blue_brush, D2dFillRule::NonZero, *poly));

    EXPECT_EQ(surf.CountNotEqual(kBg), 144u);
    EXPECT_EQ(rt.pixels_blended, 144u);

    // Concentric squares (outer 20x20 CW, inner 10x10 CW — SAME winding):
    // EvenOdd punches a 100-pixel hole (300 px); NonZero fills all 400 px.
    path->Reset();
    EXPECT_TRUE(path->AddRect(FxFromInt(4), FxFromInt(4), FxFromInt(20), FxFromInt(20)));
    EXPECT_TRUE(path->AddRect(FxFromInt(9), FxFromInt(9), FxFromInt(10), FxFromInt(10)));

    rt.Clear(kBg);
    EXPECT_TRUE(D2dFillPath(rt, *path, red_brush, D2dFillRule::EvenOdd, *poly));
    EXPECT_EQ(surf.CountNotEqual(kBg), 300u);
    EXPECT_EQ(surf.At(14u, 14u), kBg);
    EXPECT_EQ(surf.At(5u, 5u), kRed);

    rt.Clear(kBg);
    EXPECT_TRUE(D2dFillPath(rt, *path, red_brush, D2dFillRule::NonZero, *poly));
    EXPECT_EQ(surf.CountNotEqual(kBg), 400u);
    EXPECT_EQ(surf.At(14u, 14u), kRed);

    // Concentric squares with OPPOSITE winding: NonZero also punches the hole (300 px).
    path->Reset();
    EXPECT_TRUE(path->AddRect(FxFromInt(4), FxFromInt(4), FxFromInt(20), FxFromInt(20)));
    // Inner square CCW: (9,9) -> (9,19) -> (19,19) -> (19,9)
    EXPECT_TRUE(path->MoveTo(FxFromInt(9), FxFromInt(9)));
    EXPECT_TRUE(path->LineTo(FxFromInt(9), FxFromInt(19)));
    EXPECT_TRUE(path->LineTo(FxFromInt(19), FxFromInt(19)));
    EXPECT_TRUE(path->LineTo(FxFromInt(19), FxFromInt(9)));
    EXPECT_TRUE(path->Close());

    rt.Clear(kBg);
    EXPECT_TRUE(D2dFillPath(rt, *path, red_brush, D2dFillRule::NonZero, *poly));
    EXPECT_EQ(surf.CountNotEqual(kBg), 300u);
    EXPECT_EQ(surf.At(14u, 14u), kBg);
    EXPECT_TRUE(surf.GuardsIntact());
}

// ===========================================================================
// 4. Clip Boundary Safety & Out-Of-Bounds Hostile Geometry
// ===========================================================================
void TestClipBoundarySafety()
{
    GuardedSurface surf;
    surf.Init(32u, 32u, 12u);
    D2dRenderTarget rt{};
    EXPECT_TRUE(rt.Init(surf.View()));

    const u32 kBg = MakeArgb(255u, 10u, 20u, 30u);
    const u32 kYellow = MakeArgb(255u, 255u, 255u, 0u);
    const D2dBrush yellow = D2dBrush::MakeSolid(kYellow);
    rt.Clear(kBg);

    // Nested clip intersection: [4, 28) x [4, 28) intersected with [10, 40) x [-5, 20)
    // yields [10, 28) x [4, 20) (18 x 16 = 288 pixels).
    EXPECT_TRUE(rt.PushClip(D2dRect{4, 4, 28, 28}));
    EXPECT_TRUE(rt.PushClip(D2dRect{10, -5, 40, 20}));
    const D2dRect active = rt.CurrentClip();
    EXPECT_EQ(active.left, 10);
    EXPECT_EQ(active.top, 4);
    EXPECT_EQ(active.right, 28);
    EXPECT_EQ(active.bottom, 20);

    // Draw huge out-of-bounds shapes covering [-5000, +5000].
    auto path = std::make_unique<D2dPathBuilder>();
    auto poly = std::make_unique<D2dPolyline>();
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(-5000), FxFromInt(-5000)));
    EXPECT_TRUE(path->QuadBezierTo(FxFromInt(0), FxFromInt(5000), FxFromInt(5000), FxFromInt(-5000)));
    EXPECT_TRUE(path->LineTo(FxFromInt(5000), FxFromInt(5000)));
    EXPECT_TRUE(path->LineTo(FxFromInt(-5000), FxFromInt(5000)));
    EXPECT_TRUE(path->Close());

    EXPECT_TRUE(D2dFillPath(rt, *path, yellow, D2dFillRule::NonZero, *poly));
    EXPECT_TRUE(D2dFillRoundedRect(rt, FxFromInt(-100), FxFromInt(-100), FxFromInt(400), FxFromInt(400), FxFromInt(20),
                                   FxFromInt(20), yellow));
    EXPECT_TRUE(D2dDrawLineWu(rt, FxFromInt(-4000), FxFromInt(-4000), FxFromInt(4000), FxFromInt(4000), yellow));
    EXPECT_TRUE(
        D2dDrawLine(rt, FxFromInt(-4000), FxFromInt(4000), FxFromInt(4000), FxFromInt(-4000), yellow, FxFromInt(6)));

    // Verify NOTHING outside [10, 28) x [4, 20) was modified, and every guard sentinel holds.
    for (u32 y = 0u; y < surf.height; ++y)
    {
        for (u32 x = 0u; x < surf.width; ++x)
        {
            const bool inside = (x >= 10u && x < 28u && y >= 4u && y < 20u);
            if (!inside)
            {
                EXPECT_EQ(surf.At(x, y), kBg);
            }
            else
            {
                EXPECT_EQ(surf.At(x, y), kYellow);
            }
        }
    }
    EXPECT_TRUE(surf.GuardsIntact());

    // Push empty disjoint clip and confirm zero writes occur.
    EXPECT_TRUE(rt.PushClip(D2dRect{0, 0, 5, 5}));
    EXPECT_TRUE(rt.CurrentClip().IsEmpty());
    const u64 before_empty = rt.pixels_blended;
    EXPECT_TRUE(D2dFillRect(rt, FxFromInt(0), FxFromInt(0), FxFromInt(32), FxFromInt(32),
                            D2dBrush::MakeSolid(MakeArgb(255u, 255u, 0u, 255u))));
    EXPECT_EQ(rt.pixels_blended, before_empty);

    EXPECT_TRUE(rt.PopClip());
    EXPECT_TRUE(rt.PopClip());
    EXPECT_TRUE(rt.PopClip());
    EXPECT_FALSE(rt.PopClip()); // underflow rejected cleanly
}

// ===========================================================================
// 5. Linear Gradient & Porter-Duff SrcOver Blending
// ===========================================================================
void TestLinearGradientAndSrcOver()
{
    // Direct BlendSrcOver checks: opaque, transparent, translucent-over-opaque,
    // and translucent-over-translucent.
    const u32 dst_opaque = MakeArgb(255u, 0u, 200u, 0u);
    EXPECT_EQ(BlendSrcOver(dst_opaque, MakeArgb(0u, 255u, 0u, 0u)), dst_opaque);
    EXPECT_EQ(BlendSrcOver(dst_opaque, MakeArgb(255u, 12u, 34u, 56u)), MakeArgb(255u, 12u, 34u, 56u));

    const u32 half_over_opaque = BlendSrcOver(dst_opaque, MakeArgb(128u, 200u, 0u, 0u));
    EXPECT_EQ(ArgbAlpha(half_over_opaque), 255u);
    EXPECT_TRUE(ArgbRed(half_over_opaque) >= 99u && ArgbRed(half_over_opaque) <= 101u);
    EXPECT_TRUE(ArgbGreen(half_over_opaque) >= 99u && ArgbGreen(half_over_opaque) <= 101u);

    // Translucent over transparent preserves source RGB and alpha.
    const u32 src_semi = MakeArgb(128u, 40u, 80u, 160u);
    EXPECT_EQ(BlendSrcOver(0u, src_semi), src_semi);

    // Translucent over translucent: 50% red over 50% blue -> alpha ~= 191, red > blue.
    const u32 semi_over_semi = BlendSrcOver(MakeArgb(128u, 0u, 0u, 255u), MakeArgb(128u, 255u, 0u, 0u));
    EXPECT_TRUE(ArgbAlpha(semi_over_semi) >= 190u && ArgbAlpha(semi_over_semi) <= 193u);
    EXPECT_TRUE(ArgbRed(semi_over_semi) > ArgbBlue(semi_over_semi));

    // Horizontal linear gradient: 50% red at x=0 -> 100% blue at x=32 over opaque green.
    GuardedSurface surf;
    surf.Init(32u, 8u);
    D2dRenderTarget rt{};
    EXPECT_TRUE(rt.Init(surf.View()));
    rt.Clear(MakeArgb(255u, 0u, 255u, 0u));

    const D2dBrush grad =
        D2dBrush::MakeLinearGradient(D2dPoint{FxFromInt(0), FxFromInt(0)}, D2dPoint{FxFromInt(32), FxFromInt(0)},
                                     MakeArgb(128u, 255u, 0u, 0u), MakeArgb(255u, 0u, 0u, 255u));
    EXPECT_TRUE(D2dFillRect(rt, FxFromInt(0), FxFromInt(0), FxFromInt(32), FxFromInt(8), grad));

    // Verify monotonic ramp across x: red decreases, green decreases (as alpha ramps 128->255),
    // blue increases!
    for (u32 x = 1u; x < 32u; ++x)
    {
        const u32 prev = surf.At(x - 1u, 4u);
        const u32 cur = surf.At(x, 4u);
        EXPECT_TRUE(ArgbRed(cur) <= ArgbRed(prev));
        EXPECT_TRUE(ArgbGreen(cur) <= ArgbGreen(prev));
        EXPECT_TRUE(ArgbBlue(cur) >= ArgbBlue(prev));
    }

    // Leftmost pixel (x=0, center=0.5): near 50% red over 100% green (~126 R, ~125 G, ~2 B).
    const u32 left_px = surf.At(0u, 4u);
    EXPECT_TRUE(ArgbRed(left_px) >= 120u && ArgbRed(left_px) <= 135u);
    EXPECT_TRUE(ArgbGreen(left_px) >= 115u && ArgbGreen(left_px) <= 135u);
    EXPECT_TRUE(ArgbBlue(left_px) <= 15u);

    // Rightmost pixel (x=31, center=31.5): near 100% blue (~0..5 R, ~0..5 G, >= 245 B).
    const u32 right_px = surf.At(31u, 4u);
    EXPECT_TRUE(ArgbRed(right_px) <= 10u);
    EXPECT_TRUE(ArgbGreen(right_px) <= 10u);
    EXPECT_TRUE(ArgbBlue(right_px) >= 245u);

    // Degenerate zero-length gradient safely returns color0.
    const D2dBrush deg =
        D2dBrush::MakeLinearGradient(D2dPoint{FxFromInt(5), FxFromInt(5)}, D2dPoint{FxFromInt(5), FxFromInt(5)},
                                     MakeArgb(255u, 11u, 22u, 33u), MakeArgb(255u, 99u, 88u, 77u));
    EXPECT_EQ(D2dSampleBrush(deg, FxFromInt(20), FxFromInt(20)), MakeArgb(255u, 11u, 22u, 33u));
    EXPECT_TRUE(surf.GuardsIntact());
}

// ===========================================================================
// 6. Rounded-Rect SDF Fill & Wu / Capsule Antialiased Line Strokes
// ===========================================================================
void TestRoundedRectAndLineStrokes()
{
    GuardedSurface surf;
    surf.Init(48u, 48u);
    D2dRenderTarget rt{};
    EXPECT_TRUE(rt.Init(surf.View()));
    const u32 kBg = MakeArgb(255u, 0u, 0u, 0u);
    const u32 kWhite = MakeArgb(255u, 255u, 255u, 255u);
    rt.Clear(kBg);

    // Circular rounded rect [4, 44) x [4, 44), radius = 12.
    EXPECT_TRUE(D2dFillRoundedRect(rt, FxFromInt(4), FxFromInt(4), FxFromInt(40), FxFromInt(40), FxFromInt(12),
                                   FxFromInt(12), D2dBrush::MakeSolid(kWhite)));
    // Center is solid white; outer corner (4, 4) stays black.
    EXPECT_EQ(surf.At(24u, 24u), kWhite);
    EXPECT_EQ(surf.At(4u, 4u), kBg);
    EXPECT_EQ(surf.At(43u, 4u), kBg);
    EXPECT_EQ(surf.At(4u, 43u), kBg);
    EXPECT_EQ(surf.At(43u, 43u), kBg);

    // Verify antialiased intermediate pixels exist along the corner arc.
    u32 aa_pixels = 0u;
    for (u32 y = 4u; y < 18u; ++y)
    {
        for (u32 x = 4u; x < 18u; ++x)
        {
            const u8 r = ArgbRed(surf.At(x, y));
            if (r > 0u && r < 255u)
            {
                ++aa_pixels;
            }
        }
    }
    EXPECT_TRUE(aa_pixels >= 4u);

    // Elliptical rounded rect (rx != ry).
    rt.Clear(kBg);
    EXPECT_TRUE(D2dFillRoundedRect(rt, FxFromInt(4), FxFromInt(8), FxFromInt(40), FxFromInt(32), FxFromInt(14),
                                   FxFromInt(6), D2dBrush::MakeSolid(kWhite)));
    EXPECT_EQ(surf.At(24u, 24u), kWhite);
    EXPECT_EQ(surf.At(4u, 8u), kBg);

    // Xiaolin Wu shallow & steep lines produce antialiased intermediate pixels.
    rt.Clear(kBg);
    EXPECT_TRUE(
        D2dDrawLineWu(rt, FxFromInt(2), FxFromInt(4), FxFromInt(44), FxFromInt(15), D2dBrush::MakeSolid(kWhite)));
    u32 wu_lit = 0u;
    u32 wu_aa = 0u;
    for (u32 y = 0u; y < 48u; ++y)
    {
        for (u32 x = 0u; x < 48u; ++x)
        {
            const u8 r = ArgbRed(surf.At(x, y));
            if (r > 0u)
            {
                ++wu_lit;
            }
            if (r > 0u && r < 255u)
            {
                ++wu_aa;
            }
        }
    }
    EXPECT_TRUE(wu_lit >= 40u);
    EXPECT_TRUE(wu_aa >= 20u);

    // Thick capsule stroke (width = 4 px) horizontal line at y = 24.5 from x = 8 to x = 40.
    rt.Clear(kBg);
    EXPECT_TRUE(D2dDrawLine(rt, FxFromInt(8), FxFromInt(24) + kFxHalf, FxFromInt(40), FxFromInt(24) + kFxHalf,
                            D2dBrush::MakeSolid(kWhite), FxFromInt(4)));
    // Core rows y = 23, 24, 25 at x = 24 must be solid white.
    EXPECT_EQ(surf.At(24u, 23u), kWhite);
    EXPECT_EQ(surf.At(24u, 24u), kWhite);
    EXPECT_EQ(surf.At(24u, 25u), kWhite);
    EXPECT_EQ(surf.At(24u, 20u), kBg);
    EXPECT_EQ(surf.At(24u, 29u), kBg);
    EXPECT_TRUE(surf.GuardsIntact());
}

// ===========================================================================
// 7. DirectWrite Shaping, Kerning, Word Wrap & Alignment
// ===========================================================================
void TestDirectWriteWrapAndAlignment()
{
    DWriteFontMetrics mono{};
    DWriteInitMonospaceMetrics(mono, FxFromInt(16));
    EXPECT_EQ(mono.GlyphAdvance(static_cast<u8>('i')), FxFromInt(8));
    EXPECT_EQ(mono.GlyphAdvance(static_cast<u8>('W')), FxFromInt(8));
    EXPECT_EQ(mono.KerningAdjust(static_cast<u8>('A'), static_cast<u8>('V')), kFxZero);

    DWriteFontMetrics prop{};
    DWriteInitProportionalMetrics(prop, FxFromInt(16));
    EXPECT_TRUE(prop.GlyphAdvance(static_cast<u8>('i')) < prop.GlyphAdvance(static_cast<u8>('W')));
    EXPECT_TRUE(prop.KerningAdjust(static_cast<u8>('A'), static_cast<u8>('V')) < kFxZero);
    EXPECT_TRUE(prop.KerningAdjust(static_cast<u8>('T'), static_cast<u8>('o')) < kFxZero);

    auto layout = std::make_unique<DWriteTextLayout>();

    // Verify kerning tightens "AV" relative to unkerned A + V.
    const char* av = "AV";
    EXPECT_TRUE(layout->Layout(av, 2u, prop, FxFromInt(200), FxFromInt(100), DWriteTextAlignment::Leading));
    const Fx16_16 unkerned_av = FxAdd(prop.GlyphAdvance(static_cast<u8>('A')), prop.GlyphAdvance(static_cast<u8>('V')));
    EXPECT_TRUE(layout->lines[0].width < unkerned_av);

    // Monospace 8px/char word wrapping with max_width = 56px (7 chars):
    // "Hello world\nSuperlongword\n"
    //   Line 0: "Hello " (5 vis chars = 40px)
    //   Line 1: "world\n" (5 vis chars = 40px)
    //   Line 2: "Superlo" (7 chars emergency break = 56px)
    //   Line 3: "ngword\n" (6 chars = 48px)
    //   Line 4: "" (trailing empty line after final '\n')
    const char* text = "Hello world\nSuperlongword\n";
    const u32 len = static_cast<u32>(std::strlen(text));
    EXPECT_TRUE(layout->Layout(text, len, mono, FxFromInt(56), FxFromInt(200), DWriteTextAlignment::Leading));
    EXPECT_EQ(layout->line_count, 5u);
    EXPECT_EQ(layout->lines[0].start_index, 0u);
    EXPECT_EQ(layout->lines[0].visible_length, 5u);
    EXPECT_EQ(layout->lines[0].trailing_ws_length, 1u);
    EXPECT_EQ(layout->lines[0].width, FxFromInt(40));

    EXPECT_EQ(layout->lines[1].start_index, 6u);
    EXPECT_EQ(layout->lines[1].visible_length, 5u);
    EXPECT_TRUE(layout->lines[1].has_newline);
    EXPECT_EQ(layout->lines[1].width, FxFromInt(40));

    EXPECT_EQ(layout->lines[2].start_index, 12u);
    EXPECT_EQ(layout->lines[2].visible_length, 7u);
    EXPECT_EQ(layout->lines[2].width, FxFromInt(56));

    EXPECT_EQ(layout->lines[3].start_index, 19u);
    EXPECT_EQ(layout->lines[3].visible_length, 6u);
    EXPECT_TRUE(layout->lines[3].has_newline);

    EXPECT_EQ(layout->lines[4].start_index, len);
    EXPECT_EQ(layout->lines[4].visible_length, 0u);
    EXPECT_EQ(layout->run_count, 4u);

    // Alignment checks on max_width = 100px for 40px-wide line "Hello":
    // Leading -> x_origin = 0; Center -> 30; Trailing -> 60.
    EXPECT_TRUE(layout->Layout("Hello", 5u, mono, FxFromInt(100), FxFromInt(50), DWriteTextAlignment::Leading));
    EXPECT_EQ(layout->lines[0].x_origin, FxFromInt(0));
    EXPECT_EQ(layout->runs[0].origin_x, FxFromInt(0));

    EXPECT_TRUE(layout->Layout("Hello", 5u, mono, FxFromInt(100), FxFromInt(50), DWriteTextAlignment::Center));
    EXPECT_EQ(layout->lines[0].x_origin, FxFromInt(30));
    EXPECT_EQ(layout->runs[0].origin_x, FxFromInt(30));

    EXPECT_TRUE(layout->Layout("Hello", 5u, mono, FxFromInt(100), FxFromInt(50), DWriteTextAlignment::Trailing));
    EXPECT_EQ(layout->lines[0].x_origin, FxFromInt(60));
    EXPECT_EQ(layout->runs[0].origin_x, FxFromInt(60));

    // Empty string produces 1 valid empty line.
    EXPECT_TRUE(layout->Layout("", 0u, mono, FxFromInt(100), FxFromInt(50), DWriteTextAlignment::Center));
    EXPECT_EQ(layout->line_count, 1u);
    EXPECT_EQ(layout->lines[0].x_origin, FxFromInt(50));
    const DWriteCaretMetrics empty_caret = layout->HitTestTextPosition(0u, false);
    EXPECT_TRUE(empty_caret.valid);
    EXPECT_EQ(empty_caret.x, FxFromInt(50));
}

// ===========================================================================
// 8. DirectWrite Inverse HitTestPoint <-> HitTestTextPosition Round-Trips
// ===========================================================================
void TestDirectWriteHitTestRoundTrips()
{
    DWriteFontMetrics prop{};
    DWriteInitProportionalMetrics(prop, FxFromInt(16));

    auto layout = std::make_unique<DWriteTextLayout>();
    const char* text = "AV To\nDirectWrite wraps long words cleanly\nEnd";
    const u32 len = static_cast<u32>(std::strlen(text));

    const DWriteTextAlignment aligns[3] = {
        DWriteTextAlignment::Leading,
        DWriteTextAlignment::Center,
        DWriteTextAlignment::Trailing,
    };

    for (u32 a = 0u; a < 3u; ++a)
    {
        EXPECT_TRUE(layout->Layout(text, len, prop, FxFromInt(140), FxFromInt(300), aligns[a]));
        EXPECT_TRUE(layout->line_count >= 4u);

        for (u32 i = 0u; i < layout->text_length; ++i)
        {
            if (layout->text[i] == '\n')
            {
                continue;
            }
            const Fx16_16 adv = layout->glyph_advance[i];
            if (adv <= kFxZero)
            {
                continue;
            }

            const DWriteCaretMetrics lead_caret = layout->HitTestTextPosition(i, false);
            EXPECT_TRUE(lead_caret.valid);
            EXPECT_EQ(lead_caret.height, prop.LineHeight());

            // Leading half hit -> returns exact `i`, is_trailing_hit == false.
            const Fx16_16 probe_y = FxAdd(lead_caret.y, lead_caret.height / 2);
            const DWriteHitTestMetrics hit_lead = layout->HitTestPoint(FxAdd(lead_caret.x, adv / 4), probe_y);
            EXPECT_EQ(hit_lead.text_position, i);
            EXPECT_FALSE(hit_lead.is_trailing_hit);
            EXPECT_EQ(hit_lead.left, lead_caret.x);
            EXPECT_EQ(hit_lead.top, lead_caret.y);

            // Round-trip back from HitTestPoint result to caret position.
            const DWriteCaretMetrics rt_lead =
                layout->HitTestTextPosition(hit_lead.text_position, hit_lead.is_trailing_hit);
            EXPECT_TRUE(rt_lead.valid);
            EXPECT_EQ(rt_lead.x, lead_caret.x);
            EXPECT_EQ(rt_lead.y, lead_caret.y);

            // Trailing half hit -> returns exact `i`, is_trailing_hit == true.
            const DWriteHitTestMetrics hit_trail = layout->HitTestPoint(FxAdd(lead_caret.x, (adv * 3) / 4), probe_y);
            EXPECT_EQ(hit_trail.text_position, i);
            EXPECT_TRUE(hit_trail.is_trailing_hit);

            const DWriteCaretMetrics rt_trail =
                layout->HitTestTextPosition(hit_trail.text_position, hit_trail.is_trailing_hit);
            EXPECT_TRUE(rt_trail.valid);
            EXPECT_EQ(rt_trail.x, FxAdd(lead_caret.x, adv));
            EXPECT_EQ(rt_trail.y, lead_caret.y);

            // Check is_inside for visible (non-trailing-ws) characters.
            const DWriteLineMetrics& lm = layout->lines[lead_caret.line_index];
            const bool is_visible_char = (i < lm.start_index + lm.visible_length);
            if (is_visible_char)
            {
                EXPECT_TRUE(hit_lead.is_inside);
                EXPECT_TRUE(hit_trail.is_inside);
            }
        }

        // Out-of-bounds queries must report is_inside == false cleanly.
        const DWriteHitTestMetrics above = layout->HitTestPoint(FxFromInt(10), FxFromInt(-20));
        EXPECT_FALSE(above.is_inside);
        const DWriteHitTestMetrics below = layout->HitTestPoint(FxFromInt(10), FxFromInt(999));
        EXPECT_FALSE(below.is_inside);
        const DWriteHitTestMetrics far_left = layout->HitTestPoint(FxFromInt(-50), FxFromInt(4));
        EXPECT_FALSE(far_left.is_inside);
        EXPECT_FALSE(far_left.is_trailing_hit);
        const DWriteHitTestMetrics far_right = layout->HitTestPoint(FxFromInt(500), FxFromInt(4));
        EXPECT_FALSE(far_right.is_inside);
        EXPECT_TRUE(far_right.is_trailing_hit);
    }
}

// ===========================================================================
// 9. Kernel Boot Self-Test Integration
// ===========================================================================
void TestKernelSelfTest()
{
    g_crypto_serial.clear();
    D2dDwriteSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[d2d-dwrite-selftest] PASS (fx-math-and-blend)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[d2d-dwrite-selftest] PASS (bezier-flatten-and-clip)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[d2d-dwrite-selftest] PASS (rounded-rect-and-stroke)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[d2d-dwrite-selftest] PASS (dwrite-wrap-align-hittest)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[d2d-dwrite-selftest] PASS (all)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestFixedPointMath();
    TestBezierFlattening();
    TestPolygonFillCountsAndRules();
    TestClipBoundarySafety();
    TestLinearGradientAndSrcOver();
    TestRoundedRectAndLineStrokes();
    TestDirectWriteWrapAndAlignment();
    TestDirectWriteHitTestRoundTrips();
    TestKernelSelfTest();
    return ::duetos_host_test::finish_main("d2d_dwrite_wave20");
}
