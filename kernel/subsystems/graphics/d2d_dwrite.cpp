#include "subsystems/graphics/d2d_dwrite.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::subsystems::graphics::d2d
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define D2D_NOINLINE __declspec(noinline)
#else
#define D2D_NOINLINE __attribute__((noinline))
#endif

inline constexpr u32 kMaxBezierDepth = 10u;
inline constexpr u32 kBezierStackCap = 24u;
inline constexpr u32 kMaxScanlineHits = 128u;

struct QuadNode
{
    D2dPoint p0;
    D2dPoint p1;
    D2dPoint p2;
    u32 depth;
};

struct CubicNode
{
    D2dPoint p0;
    D2dPoint p1;
    D2dPoint p2;
    D2dPoint p3;
    u32 depth;
};

struct EdgeHit
{
    Fx16_16 x;
    i8 dir;
};

constexpr D2dPoint MidPoint(D2dPoint a, D2dPoint b) noexcept
{
    const i64 mx = (static_cast<i64>(a.x) + static_cast<i64>(b.x)) / 2;
    const i64 my = (static_cast<i64>(a.y) + static_cast<i64>(b.y)) / 2;
    return D2dPoint{FxClamp64(mx), FxClamp64(my)};
}

constexpr u8 SdfToCoverage(Fx16_16 signed_dist) noexcept
{
    if (signed_dist <= -kFxHalf)
    {
        return 255u;
    }
    if (signed_dist >= kFxHalf)
    {
        return 0u;
    }
    const i64 num = (static_cast<i64>(kFxHalf) - static_cast<i64>(signed_dist)) * 255LL + static_cast<i64>(kFxHalf);
    const i64 cov = num / static_cast<i64>(kFxOne);
    if (cov <= 0)
    {
        return 0u;
    }
    if (cov >= 255)
    {
        return 255u;
    }
    return static_cast<u8>(cov);
}

bool AppendPoint(D2dPolyline& out, D2dPoint pt) noexcept
{
    if (out.point_count >= kMaxPolylinePoints || out.subpath_count == 0u)
    {
        return false;
    }
    out.points[out.point_count] = pt;
    ++out.point_count;
    ++out.subpaths[out.subpath_count - 1u].count;
    return true;
}

bool BeginSubpath(D2dPolyline& out, D2dPoint start_pt) noexcept
{
    if (out.subpath_count >= kMaxSubpaths || out.point_count >= kMaxPolylinePoints)
    {
        return false;
    }
    D2dSubpathRange& sp = out.subpaths[out.subpath_count];
    sp.start = static_cast<u16>(out.point_count);
    sp.count = 0u;
    sp.closed = false;
    ++out.subpath_count;
    return AppendPoint(out, start_pt);
}

bool FlattenQuadratic(D2dPoint p0, D2dPoint p1, D2dPoint p2, Fx16_16 tol, D2dPolyline& out,
                      D2dFlattenStats* stats) noexcept
{
    QuadNode stack[kBezierStackCap];
    u32 sp = 0u;
    stack[sp++] = QuadNode{p0, p1, p2, 0u};

    const i64 tol4 = static_cast<i64>(tol) * 4LL;
    while (sp > 0u)
    {
        const QuadNode n = stack[--sp];
        if (stats != nullptr && n.depth > stats->max_depth_reached)
        {
            stats->max_depth_reached = n.depth;
        }
        const i64 err_x = Abs64(static_cast<i64>(n.p0.x) - 2LL * static_cast<i64>(n.p1.x) + static_cast<i64>(n.p2.x));
        const i64 err_y = Abs64(static_cast<i64>(n.p0.y) - 2LL * static_cast<i64>(n.p1.y) + static_cast<i64>(n.p2.y));
        const i64 err = (err_x > err_y) ? err_x : err_y;

        if (err <= tol4 || n.depth >= kMaxBezierDepth || sp + 2u > kBezierStackCap)
        {
            if (!AppendPoint(out, n.p2))
            {
                return false;
            }
            continue;
        }

        if (stats != nullptr)
        {
            ++stats->quad_subdivisions;
        }
        const D2dPoint q0 = MidPoint(n.p0, n.p1);
        const D2dPoint q1 = MidPoint(n.p1, n.p2);
        const D2dPoint mid = MidPoint(q0, q1);
        const u32 next_depth = n.depth + 1u;

        // Push right half first so left half is processed in forward order.
        stack[sp++] = QuadNode{mid, q1, n.p2, next_depth};
        stack[sp++] = QuadNode{n.p0, q0, mid, next_depth};
    }
    return true;
}

bool FlattenCubic(D2dPoint p0, D2dPoint p1, D2dPoint p2, D2dPoint p3, Fx16_16 tol, D2dPolyline& out,
                  D2dFlattenStats* stats) noexcept
{
    CubicNode stack[kBezierStackCap];
    u32 sp = 0u;
    stack[sp++] = CubicNode{p0, p1, p2, p3, 0u};

    const i64 tol4 = static_cast<i64>(tol) * 4LL;
    while (sp > 0u)
    {
        const CubicNode n = stack[--sp];
        if (stats != nullptr && n.depth > stats->max_depth_reached)
        {
            stats->max_depth_reached = n.depth;
        }
        const i64 d1x =
            Abs64(3LL * static_cast<i64>(n.p1.x) - 2LL * static_cast<i64>(n.p0.x) - static_cast<i64>(n.p3.x));
        const i64 d1y =
            Abs64(3LL * static_cast<i64>(n.p1.y) - 2LL * static_cast<i64>(n.p0.y) - static_cast<i64>(n.p3.y));
        const i64 d2x =
            Abs64(3LL * static_cast<i64>(n.p2.x) - static_cast<i64>(n.p0.x) - 2LL * static_cast<i64>(n.p3.x));
        const i64 d2y =
            Abs64(3LL * static_cast<i64>(n.p2.y) - static_cast<i64>(n.p0.y) - 2LL * static_cast<i64>(n.p3.y));

        i64 max_d = (d1x > d1y) ? d1x : d1y;
        if (d2x > max_d)
        {
            max_d = d2x;
        }
        if (d2y > max_d)
        {
            max_d = d2y;
        }

        if (max_d <= tol4 || n.depth >= kMaxBezierDepth || sp + 2u > kBezierStackCap)
        {
            if (!AppendPoint(out, n.p3))
            {
                return false;
            }
            continue;
        }

        if (stats != nullptr)
        {
            ++stats->cubic_subdivisions;
        }
        const D2dPoint p01 = MidPoint(n.p0, n.p1);
        const D2dPoint p12 = MidPoint(n.p1, n.p2);
        const D2dPoint p23 = MidPoint(n.p2, n.p3);
        const D2dPoint p012 = MidPoint(p01, p12);
        const D2dPoint p123 = MidPoint(p12, p23);
        const D2dPoint mid = MidPoint(p012, p123);
        const u32 next_depth = n.depth + 1u;

        // Push right half first so left half pops and emits in forward order.
        stack[sp++] = CubicNode{mid, p123, p23, n.p3, next_depth};
        stack[sp++] = CubicNode{n.p0, p01, p012, mid, next_depth};
    }
    return true;
}

constexpr u32 LerpArgbFx(u32 color0, u32 color1, Fx16_16 t) noexcept
{
    if (t <= kFxZero)
    {
        return color0;
    }
    if (t >= kFxOne)
    {
        return color1;
    }
    const i64 t16 = static_cast<i64>(t);
    const i64 inv_t = static_cast<i64>(kFxOne) - t16;

    const u8 a0 = ArgbAlpha(color0);
    const u8 r0 = ArgbRed(color0);
    const u8 g0 = ArgbGreen(color0);
    const u8 b0 = ArgbBlue(color0);
    const u8 a1 = ArgbAlpha(color1);
    const u8 r1 = ArgbRed(color1);
    const u8 g1 = ArgbGreen(color1);
    const u8 b1 = ArgbBlue(color1);

    const u8 a = static_cast<u8>((static_cast<i64>(a0) * inv_t + static_cast<i64>(a1) * t16 + kFxHalf) / kFxOne);
    const u8 r = static_cast<u8>((static_cast<i64>(r0) * inv_t + static_cast<i64>(r1) * t16 + kFxHalf) / kFxOne);
    const u8 g = static_cast<u8>((static_cast<i64>(g0) * inv_t + static_cast<i64>(g1) * t16 + kFxHalf) / kFxOne);
    const u8 b = static_cast<u8>((static_cast<i64>(b0) * inv_t + static_cast<i64>(b1) * t16 + kFxHalf) / kFxOne);
    return MakeArgb(a, r, g, b);
}

void SortEdgeHits(EdgeHit* hits, u32 count) noexcept
{
    for (u32 i = 1u; i < count; ++i)
    {
        const EdgeHit key = hits[i];
        u32 j = i;
        while (j > 0u && hits[j - 1u].x > key.x)
        {
            hits[j] = hits[j - 1u];
            --j;
        }
        hits[j] = key;
    }
}

void PlotWuPixel(D2dRenderTarget& rt, bool steep, i32 major, i32 minor, u8 cov, const D2dBrush& brush) noexcept
{
    if (cov == 0u)
    {
        return;
    }
    const i32 px = steep ? minor : major;
    const i32 py = steep ? major : minor;
    const D2dRect clip = rt.CurrentClip();
    if (px < clip.left || px >= clip.right || py < clip.top || py >= clip.bottom)
    {
        return;
    }
    const u32 color = D2dSampleBrush(brush, FxAdd(FxFromInt(px), kFxHalf), FxAdd(FxFromInt(py), kFxHalf));
    rt.BlendPixel(px, py, color, cov);
}

void EmitPass(const char* label)
{
    arch::SerialWrite("[d2d-dwrite-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[d2d-dwrite-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2008u);
}

// Static scratch buffers for D2dDwriteSelfTest so every kernel stack frame
// stays well under 2 KiB.
inline constexpr u32 kSelfTestSurfW = 64u;
inline constexpr u32 kSelfTestSurfH = 64u;
inline constexpr u32 kSelfTestStride = 68u; // 4 guard pixels per row
u32 g_selftest_pixels[kSelfTestStride * (kSelfTestSurfH + 2u)];
D2dPathBuilder g_selftest_path;
D2dPolyline g_selftest_poly;
DWriteFontMetrics g_selftest_metrics;
DWriteTextLayout g_selftest_layout;

D2D_NOINLINE bool SelfTestFxAndBlend()
{
    if (FxFloorToInt(FxFromInt(-3) - 1) != -4)
    {
        return false;
    }
    if (FxCeilToInt(FxFromInt(2) + 1) != 3)
    {
        return false;
    }
    if (FxMul(FxFromRatio(3, 2), FxFromInt(4)) != FxFromInt(6))
    {
        return false;
    }
    if (FxDiv(FxFromInt(9), FxFromInt(4)) != FxFromRatio(9, 4))
    {
        return false;
    }
    if (FxHypot(FxFromInt(3), FxFromInt(4)) != FxFromInt(5))
    {
        return false;
    }

    const u32 dst = MakeArgb(255u, 0u, 200u, 0u);
    const u32 src = MakeArgb(128u, 200u, 0u, 0u);
    const u32 blended = BlendSrcOver(dst, src, 255u);
    if (ArgbAlpha(blended) != 255u)
    {
        return false;
    }
    if (ArgbRed(blended) < 99u || ArgbRed(blended) > 101u)
    {
        return false;
    }
    if (ArgbGreen(blended) < 99u || ArgbGreen(blended) > 101u)
    {
        return false;
    }
    if (BlendSrcOver(dst, MakeArgb(0u, 255u, 255u, 255u), 255u) != dst)
    {
        return false;
    }
    return true;
}

D2D_NOINLINE bool SelfTestPathFillAndClip()
{
    static constexpr u32 kGuard = 0xDEADBEEFu;
    for (u32 i = 0u; i < kSelfTestStride * (kSelfTestSurfH + 2u); ++i)
    {
        g_selftest_pixels[i] = kGuard;
    }

    D2dSurfaceView view{
        g_selftest_pixels + kSelfTestStride,
        kSelfTestSurfW,
        kSelfTestSurfH,
        kSelfTestStride,
    };
    D2dRenderTarget rt{};
    if (!rt.Init(view))
    {
        return false;
    }
    rt.Clear(MakeArgb(255u, 0u, 0u, 0u));

    // Quadratic + cubic Bezier closed shape with out-of-bounds excursion.
    g_selftest_path.Reset();
    if (!g_selftest_path.MoveTo(FxFromInt(8), FxFromInt(8)) ||
        !g_selftest_path.QuadBezierTo(FxFromInt(32), FxFromInt(-16), FxFromInt(56), FxFromInt(8)) ||
        !g_selftest_path.CubicBezierTo(FxFromInt(80), FxFromInt(24), FxFromInt(56), FxFromInt(56), FxFromInt(32),
                                       FxFromInt(56)) ||
        !g_selftest_path.LineTo(FxFromInt(8), FxFromInt(48)) || !g_selftest_path.Close())
    {
        return false;
    }

    if (!g_selftest_path.Flatten(g_selftest_poly))
    {
        return false;
    }
    if (g_selftest_poly.point_count < 10u || g_selftest_poly.subpath_count != 1u)
    {
        return false;
    }

    const D2dBrush grad =
        D2dBrush::MakeLinearGradient(D2dPoint{FxFromInt(8), FxFromInt(8)}, D2dPoint{FxFromInt(56), FxFromInt(56)},
                                     MakeArgb(255u, 255u, 0u, 0u), MakeArgb(255u, 0u, 0u, 255u));
    if (!rt.PushClip(D2dRect{10, 10, 50, 50}))
    {
        return false;
    }
    if (!D2dFillPolyline(rt, g_selftest_poly, grad, D2dFillRule::NonZero))
    {
        return false;
    }
    if (!rt.PopClip())
    {
        return false;
    }

    u32 lit = 0u;
    for (u32 y = 0u; y < kSelfTestSurfH; ++y)
    {
        for (u32 x = 0u; x < kSelfTestSurfW; ++x)
        {
            const u32 px = view.pixels[static_cast<usize>(y) * view.stride_px + x];
            const bool in_clip = (x >= 10u && x < 50u && y >= 10u && y < 50u);
            if (!in_clip && px != MakeArgb(255u, 0u, 0u, 0u))
            {
                return false;
            }
            if (in_clip && px != MakeArgb(255u, 0u, 0u, 0u))
            {
                ++lit;
            }
        }
    }
    if (lit < 500u)
    {
        return false;
    }

    // Verify top/bottom/stride guard sentinels are untouched.
    for (u32 i = 0u; i < kSelfTestStride; ++i)
    {
        if (g_selftest_pixels[i] != kGuard ||
            g_selftest_pixels[static_cast<usize>(kSelfTestSurfH + 1u) * kSelfTestStride + i] != kGuard)
        {
            return false;
        }
    }
    for (u32 y = 0u; y < kSelfTestSurfH; ++y)
    {
        for (u32 x = kSelfTestSurfW; x < kSelfTestStride; ++x)
        {
            if (view.pixels[static_cast<usize>(y) * kSelfTestStride + x] != kGuard)
            {
                return false;
            }
        }
    }
    return true;
}

D2D_NOINLINE bool SelfTestRoundedRectAndStroke()
{
    D2dSurfaceView view{
        g_selftest_pixels + kSelfTestStride,
        kSelfTestSurfW,
        kSelfTestSurfH,
        kSelfTestStride,
    };
    D2dRenderTarget rt{};
    if (!rt.Init(view))
    {
        return false;
    }
    rt.Clear(MakeArgb(255u, 0u, 0u, 0u));

    const D2dBrush solid = D2dBrush::MakeSolid(MakeArgb(255u, 0u, 220u, 120u));
    if (!D2dFillRoundedRect(rt, FxFromInt(8), FxFromInt(8), FxFromInt(32), FxFromInt(24), FxFromInt(8), FxFromInt(8),
                            solid))
    {
        return false;
    }
    // Its outline, 2 wide, leaves the centre and the corner of the box alone.
    const D2dBrush edge = D2dBrush::MakeSolid(MakeArgb(255u, 250u, 0u, 0u));
    if (!D2dDrawRoundedRect(rt, FxFromInt(8), FxFromInt(8), FxFromInt(32), FxFromInt(24), FxFromInt(8), FxFromInt(8),
                            edge, FxFromInt(2)) ||
        view.pixels[static_cast<usize>(8u) * kSelfTestStride + 24u] != MakeArgb(255u, 250u, 0u, 0u))
    {
        return false;
    }
    // Center pixel must be filled; outer corner of bounding box must stay black.
    if (view.pixels[static_cast<usize>(20u) * kSelfTestStride + 24u] != MakeArgb(255u, 0u, 220u, 120u))
    {
        return false;
    }
    if (view.pixels[static_cast<usize>(8u) * kSelfTestStride + 8u] != MakeArgb(255u, 0u, 0u, 0u))
    {
        return false;
    }

    const D2dBrush stroke_brush = D2dBrush::MakeSolid(MakeArgb(255u, 255u, 255u, 0u));
    if (!D2dDrawLineWu(rt, FxFromInt(2), FxFromInt(40), FxFromInt(60), FxFromInt(58), stroke_brush))
    {
        return false;
    }
    if (!D2dDrawLine(rt, FxFromInt(50), FxFromInt(4), FxFromInt(58), FxFromInt(30), stroke_brush, FxFromInt(3)))
    {
        return false;
    }
    return rt.pixels_blended > 400u;
}

D2D_NOINLINE bool SelfTestDirectWriteLayout()
{
    DWriteInitProportionalMetrics(g_selftest_metrics, FxFromInt(16));
    const char* sample = "AV To\nHello DuetOS DirectWrite";
    u32 len = 0u;
    while (sample[len] != '\0')
    {
        ++len;
    }
    if (!g_selftest_layout.Layout(sample, len, g_selftest_metrics, FxFromInt(120), FxFromInt(200),
                                  DWriteTextAlignment::Center))
    {
        return false;
    }
    if (g_selftest_layout.line_count < 3u || g_selftest_layout.run_count < 3u)
    {
        return false;
    }

    // Round-trip every non-newline character through HitTestTextPosition -> HitTestPoint.
    for (u32 i = 0u; i < g_selftest_layout.text_length; ++i)
    {
        if (g_selftest_layout.text[i] == '\n')
        {
            continue;
        }
        const DWriteCaretMetrics caret = g_selftest_layout.HitTestTextPosition(i, false);
        if (!caret.valid)
        {
            return false;
        }
        const Fx16_16 adv = g_selftest_layout.glyph_advance[i];
        if (adv <= kFxZero)
        {
            continue;
        }
        const DWriteHitTestMetrics hit =
            g_selftest_layout.HitTestPoint(FxAdd(caret.x, adv / 4), FxAdd(caret.y, caret.height / 2));
        if (hit.text_position != i || hit.is_trailing_hit)
        {
            return false;
        }
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// D2dRenderTarget
// ---------------------------------------------------------------------------

bool D2dRenderTarget::Init(D2dSurfaceView view) noexcept
{
    if (!view.IsValid() || view.width > 0x7FFFFFFFu || view.height > 0x7FFFFFFFu)
    {
        surface = D2dSurfaceView{nullptr, 0u, 0u, 0u};
        clip.depth = 0u;
        clip.root_bounds = D2dRect{0, 0, 0, 0};
        pixels_blended = 0u;
        pixels_visited = 0u;
        next_stop_check = 0u;
        touched = D2dRect{0, 0, 0, 0};
        should_stop = nullptr;
        return false;
    }
    surface = view;
    clip.depth = 0u;
    clip.root_bounds = D2dRect{0, 0, static_cast<i32>(view.width), static_cast<i32>(view.height)};
    pixels_blended = 0u;
    pixels_visited = 0u;
    next_stop_check = 0u;
    touched = D2dRect{0, 0, 0, 0};
    should_stop = nullptr;
    return true;
}

bool D2dRenderTarget::Visit(u32 count) noexcept
{
    pixels_visited += count;
    if (pixels_visited < next_stop_check)
    {
        return true;
    }
    next_stop_check = pixels_visited + kPixelsPerStopCheck;
    return !Stopped();
}

void D2dRenderTarget::Touch(D2dRect r) noexcept
{
    if (touched.IsEmpty())
    {
        touched = r;
        return;
    }
    touched.left = (r.left < touched.left) ? r.left : touched.left;
    touched.top = (r.top < touched.top) ? r.top : touched.top;
    touched.right = (r.right > touched.right) ? r.right : touched.right;
    touched.bottom = (r.bottom > touched.bottom) ? r.bottom : touched.bottom;
}

void D2dRenderTarget::Clear(u32 argb) noexcept
{
    if (!surface.IsValid())
    {
        return;
    }
    const D2dRect c = CurrentClip();
    if (c.IsEmpty())
    {
        return;
    }
    Touch(c);
    for (i32 y = c.top; y < c.bottom; ++y)
    {
        u32* row = surface.pixels + static_cast<usize>(static_cast<u32>(y)) * static_cast<usize>(surface.stride_px);
        for (i32 x = c.left; x < c.right; ++x)
        {
            row[static_cast<u32>(x)] = argb;
        }
    }
}

bool D2dRenderTarget::PushClip(D2dRect rect) noexcept
{
    if (!surface.IsValid() || clip.depth >= kMaxClipDepth)
    {
        return false;
    }
    const D2dRect parent = CurrentClip();
    clip.entries[clip.depth] = D2dRect::Intersect(parent, rect);
    ++clip.depth;
    return true;
}

bool D2dRenderTarget::PopClip() noexcept
{
    if (clip.depth == 0u)
    {
        return false;
    }
    --clip.depth;
    return true;
}

D2dRect D2dRenderTarget::CurrentClip() const noexcept
{
    if (!surface.IsValid())
    {
        return D2dRect{0, 0, 0, 0};
    }
    if (clip.depth == 0u)
    {
        return clip.root_bounds;
    }
    return clip.entries[clip.depth - 1u];
}

void D2dRenderTarget::BlendPixel(i32 x, i32 y, u32 argb, u8 coverage) noexcept
{
    if (!surface.IsValid() || coverage == 0u)
    {
        return;
    }
    const D2dRect c = CurrentClip();
    if (x < c.left || x >= c.right || y < c.top || y >= c.bottom)
    {
        return;
    }
    if (x < 0 || y < 0 || static_cast<u32>(x) >= surface.width || static_cast<u32>(y) >= surface.height)
    {
        return;
    }
    const usize idx = static_cast<usize>(static_cast<u32>(y)) * static_cast<usize>(surface.stride_px) +
                      static_cast<usize>(static_cast<u32>(x));
    surface.pixels[idx] = BlendSrcOver(surface.pixels[idx], argb, coverage);
    ++pixels_blended;
    if (x < touched.left || x >= touched.right || y < touched.top || y >= touched.bottom)
    {
        Touch(D2dRect{x, y, x + 1, y + 1});
    }
}

bool D2dPushClipRect(D2dRenderTarget& rt, D2dRect rect) noexcept
{
    return rt.PushClip(rect);
}

bool D2dPushClipRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h) noexcept
{
    if (w <= kFxZero || h <= kFxZero)
    {
        return rt.PushClip(D2dRect{0, 0, 0, 0});
    }
    const i32 left = FxCeilToInt(FxSub(x, kFxHalf));
    const i32 top = FxCeilToInt(FxSub(y, kFxHalf));
    const i32 right = FxCeilToInt(FxSub(FxAdd(x, w), kFxHalf));
    const i32 bottom = FxCeilToInt(FxSub(FxAdd(y, h), kFxHalf));
    return rt.PushClip(D2dRect{left, top, right, bottom});
}

bool D2dPopClipRect(D2dRenderTarget& rt) noexcept
{
    return rt.PopClip();
}

u32 D2dGetClipDepth(const D2dRenderTarget& rt) noexcept
{
    return rt.clip.depth;
}

// ---------------------------------------------------------------------------
// D2dBrush Sampling (Solid, Linear Gradient, Radial Gradient — Pure 16.16)
// ---------------------------------------------------------------------------

u32 D2dSampleRadialGradient(const D2dRadialGradientBrush& brush, Fx16_16 px, Fx16_16 py) noexcept
{
    if (brush.radius_x <= kFxZero || brush.radius_y <= kFxZero)
    {
        return brush.outer_color;
    }

    const i64 dx = static_cast<i64>(px) - static_cast<i64>(brush.center.x);
    const i64 dy = static_cast<i64>(py) - static_cast<i64>(brush.center.y);
    const i64 rx = static_cast<i64>(brush.radius_x);
    const i64 ry = static_cast<i64>(brush.radius_y);

    // Outside the outer ellipse bounding box -> definitely t >= 1.0 (clamped).
    if (Abs64(dx) >= rx || Abs64(dy) >= ry)
    {
        return brush.outer_color;
    }

    const Fx16_16 px_n = FxFromRatio(dx, rx);
    const Fx16_16 py_n = FxFromRatio(dy, ry);

    // Concentric fast path (zero focal offset).
    if (brush.origin_offset.x == kFxZero && brush.origin_offset.y == kFxZero)
    {
        const Fx16_16 t = FxHypot(px_n, py_n);
        return LerpArgbFx(brush.inner_color, brush.outer_color, t);
    }

    if (FxHypot(px_n, py_n) >= kFxOne)
    {
        return brush.outer_color;
    }

    // Normalized focal offset inside unit circle, clamped to |F| <= 0.99.
    Fx16_16 fx_n = FxFromRatio(static_cast<i64>(brush.origin_offset.x), rx);
    Fx16_16 fy_n = FxFromRatio(static_cast<i64>(brush.origin_offset.y), ry);
    constexpr Fx16_16 kMaxFocal = 64880; // ~0.99 * 65536
    const Fx16_16 flen = FxHypot(fx_n, fy_n);
    if (flen > kMaxFocal)
    {
        fx_n = FxClamp64((static_cast<i64>(fx_n) * static_cast<i64>(kMaxFocal)) / static_cast<i64>(flen));
        fy_n = FxClamp64((static_cast<i64>(fy_n) * static_cast<i64>(kMaxFocal)) / static_cast<i64>(flen));
    }

    const i64 ddx = static_cast<i64>(px_n) - static_cast<i64>(fx_n);
    const i64 ddy = static_cast<i64>(py_n) - static_cast<i64>(fy_n);
    if (ddx == 0 && ddy == 0)
    {
        return brush.inner_color;
    }

    // Scale normalized unit-disk coords to Q12 (1.0 = 4096) so b^2 + a*d^2 < 2^53 (zero u64 overflow).
    constexpr i64 kQ12One = 4096LL;
    constexpr i64 kQ12OneSq = kQ12One * kQ12One;
    const i64 fx12 = static_cast<i64>(fx_n) / 16LL;
    const i64 fy12 = static_cast<i64>(fy_n) / 16LL;
    const i64 dx12 = ddx / 16LL;
    const i64 dy12 = ddy / 16LL;

    const i64 f_sq = fx12 * fx12 + fy12 * fy12;
    const i64 a = kQ12OneSq - f_sq;
    if (a <= 0)
    {
        return brush.outer_color;
    }
    const i64 b = fx12 * dx12 + fy12 * dy12;
    const i64 d_sq = dx12 * dx12 + dy12 * dy12;
    const u64 disc = static_cast<u64>(b * b) + static_cast<u64>(a) * static_cast<u64>(d_sq);
    const u32 root = ISqrt64(disc);
    const i64 num = b + static_cast<i64>(root);
    const Fx16_16 t = (num <= 0) ? kFxZero : FxFromRatio(num, a);
    return LerpArgbFx(brush.inner_color, brush.outer_color, t);
}

u32 D2dSampleBrush(const D2dBrush& brush, Fx16_16 px, Fx16_16 py) noexcept
{
    if (brush.kind == D2dBrushKind::Solid)
    {
        return brush.color0;
    }
    if (brush.kind == D2dBrushKind::RadialGradient)
    {
        const D2dRadialGradientBrush rg{
            brush.start, brush.focal, brush.end.x, brush.end.y, brush.color0, brush.color1,
        };
        return D2dSampleRadialGradient(rg, px, py);
    }

    i64 vx = static_cast<i64>(brush.end.x) - static_cast<i64>(brush.start.x);
    i64 vy = static_cast<i64>(brush.end.y) - static_cast<i64>(brush.start.y);
    if (vx == 0 && vy == 0)
    {
        return brush.color0;
    }

    i64 dx = static_cast<i64>(px) - static_cast<i64>(brush.start.x);
    i64 dy = static_cast<i64>(py) - static_cast<i64>(brush.start.y);

    // Keep operands <= 2^20 so len_sq <= 2^41 and dot * 65536 <= 2^57 (zero i64 overflow).
    constexpr i64 kScaleLimit = 0x000FFFFFLL;
    while (Abs64(vx) > kScaleLimit || Abs64(vy) > kScaleLimit || Abs64(dx) > kScaleLimit || Abs64(dy) > kScaleLimit)
    {
        vx /= 2;
        vy /= 2;
        dx /= 2;
        dy /= 2;
    }

    const i64 len_sq = vx * vx + vy * vy;
    if (len_sq <= 0)
    {
        return brush.color0;
    }
    const i64 dot = dx * vx + dy * vy;
    if (dot <= 0)
    {
        return brush.color0;
    }
    if (dot >= len_sq)
    {
        return brush.color1;
    }

    const Fx16_16 t16 = FxClamp64((dot * static_cast<i64>(kFxOne) + (len_sq / 2)) / len_sq);
    return LerpArgbFx(brush.color0, brush.color1, t16);
}

// ---------------------------------------------------------------------------
// D2dPolyline & D2dPathBuilder
// ---------------------------------------------------------------------------

void D2dPolyline::Reset() noexcept
{
    point_count = 0u;
    subpath_count = 0u;
}

void D2dPathBuilder::Reset() noexcept
{
    cmd_count = 0u;
}

bool D2dPathBuilder::MoveTo(Fx16_16 x, Fx16_16 y) noexcept
{
    if (cmd_count >= kMaxPathCmds)
    {
        return false;
    }
    cmds[cmd_count++] = D2dPathCmd{D2dPathCmdKind::MoveTo, D2dPoint{x, y}, D2dPoint{0, 0}, D2dPoint{0, 0}};
    return true;
}

bool D2dPathBuilder::LineTo(Fx16_16 x, Fx16_16 y) noexcept
{
    if (cmd_count >= kMaxPathCmds)
    {
        return false;
    }
    cmds[cmd_count++] = D2dPathCmd{D2dPathCmdKind::LineTo, D2dPoint{x, y}, D2dPoint{0, 0}, D2dPoint{0, 0}};
    return true;
}

bool D2dPathBuilder::QuadBezierTo(Fx16_16 cx, Fx16_16 cy, Fx16_16 x, Fx16_16 y) noexcept
{
    if (cmd_count >= kMaxPathCmds)
    {
        return false;
    }
    cmds[cmd_count++] = D2dPathCmd{D2dPathCmdKind::QuadBezierTo, D2dPoint{cx, cy}, D2dPoint{x, y}, D2dPoint{0, 0}};
    return true;
}

bool D2dPathBuilder::CubicBezierTo(Fx16_16 c1x, Fx16_16 c1y, Fx16_16 c2x, Fx16_16 c2y, Fx16_16 x, Fx16_16 y) noexcept
{
    if (cmd_count >= kMaxPathCmds)
    {
        return false;
    }
    cmds[cmd_count++] =
        D2dPathCmd{D2dPathCmdKind::CubicBezierTo, D2dPoint{c1x, c1y}, D2dPoint{c2x, c2y}, D2dPoint{x, y}};
    return true;
}

bool D2dPathBuilder::Close() noexcept
{
    if (cmd_count >= kMaxPathCmds)
    {
        return false;
    }
    cmds[cmd_count++] = D2dPathCmd{D2dPathCmdKind::Close, D2dPoint{0, 0}, D2dPoint{0, 0}, D2dPoint{0, 0}};
    return true;
}

bool D2dPathBuilder::AddRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h) noexcept
{
    if (cmd_count + 5u > kMaxPathCmds)
    {
        return false;
    }
    const Fx16_16 x2 = FxAdd(x, w);
    const Fx16_16 y2 = FxAdd(y, h);
    return MoveTo(x, y) && LineTo(x2, y) && LineTo(x2, y2) && LineTo(x, y2) && Close();
}

bool D2dPathBuilder::Flatten(D2dPolyline& out, Fx16_16 flatness_tol, D2dFlattenStats* out_stats) const noexcept
{
    out.Reset();
    Fx16_16 tol = (flatness_tol <= kFxZero) ? (kFxOne / 16) : flatness_tol;
    constexpr Fx16_16 kMinTol = kFxOne / 64;
    constexpr Fx16_16 kMaxTol = FxFromInt(64);
    if (tol < kMinTol)
    {
        tol = kMinTol;
    }
    else if (tol > kMaxTol)
    {
        tol = kMaxTol;
    }
    if (out_stats != nullptr)
    {
        out_stats->quad_subdivisions = 0u;
        out_stats->cubic_subdivisions = 0u;
        out_stats->max_depth_reached = 0u;
        out_stats->effective_tolerance = tol;
    }

    bool has_cur = false;
    bool subpath_open = false;
    D2dPoint cur{0, 0};
    D2dPoint sp_start{0, 0};

    for (u32 i = 0u; i < cmd_count; ++i)
    {
        const D2dPathCmd& c = cmds[i];
        switch (c.kind)
        {
        case D2dPathCmdKind::MoveTo:
            if (!BeginSubpath(out, c.p1))
            {
                return false;
            }
            cur = c.p1;
            sp_start = c.p1;
            has_cur = true;
            subpath_open = true;
            break;

        case D2dPathCmdKind::LineTo:
            if (!has_cur)
            {
                if (!BeginSubpath(out, c.p1))
                {
                    return false;
                }
                sp_start = c.p1;
                has_cur = true;
                subpath_open = true;
            }
            else
            {
                if (!subpath_open)
                {
                    if (!BeginSubpath(out, cur))
                    {
                        return false;
                    }
                    sp_start = cur;
                    subpath_open = true;
                }
                if (!AppendPoint(out, c.p1))
                {
                    return false;
                }
            }
            cur = c.p1;
            break;

        case D2dPathCmdKind::QuadBezierTo:
            if (!has_cur)
            {
                return false;
            }
            if (!subpath_open)
            {
                if (!BeginSubpath(out, cur))
                {
                    return false;
                }
                sp_start = cur;
                subpath_open = true;
            }
            if (!FlattenQuadratic(cur, c.p1, c.p2, tol, out, out_stats))
            {
                return false;
            }
            cur = c.p2;
            break;

        case D2dPathCmdKind::CubicBezierTo:
            if (!has_cur)
            {
                return false;
            }
            if (!subpath_open)
            {
                if (!BeginSubpath(out, cur))
                {
                    return false;
                }
                sp_start = cur;
                subpath_open = true;
            }
            if (!FlattenCubic(cur, c.p1, c.p2, c.p3, tol, out, out_stats))
            {
                return false;
            }
            cur = c.p3;
            break;

        case D2dPathCmdKind::Close:
            if (subpath_open && out.subpath_count > 0u)
            {
                out.subpaths[out.subpath_count - 1u].closed = true;
                cur = sp_start;
                subpath_open = false;
            }
            break;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Direct2D Rasterizers (Polygon Fill, Rect, Rounded Rect, Wu & Capsule Stroke)
// ---------------------------------------------------------------------------

bool D2dFillPolyline(D2dRenderTarget& rt, const D2dPolyline& poly, const D2dBrush& brush, D2dFillRule rule) noexcept
{
    if (!rt.surface.IsValid() || poly.point_count > kMaxPolylinePoints || poly.subpath_count > kMaxSubpaths)
    {
        return false;
    }
    const D2dRect clip = rt.CurrentClip();
    if (clip.IsEmpty() || poly.point_count < 3u || poly.subpath_count == 0u)
    {
        return true;
    }

    // Compute vertical bounding box across all vertices.
    Fx16_16 min_y = poly.points[0].y;
    Fx16_16 max_y = poly.points[0].y;
    for (u32 i = 1u; i < poly.point_count; ++i)
    {
        if (poly.points[i].y < min_y)
        {
            min_y = poly.points[i].y;
        }
        if (poly.points[i].y > max_y)
        {
            max_y = poly.points[i].y;
        }
    }

    i32 y_begin = FxFloorToInt(min_y);
    i32 y_end = FxCeilToInt(max_y);
    if (y_begin < clip.top)
    {
        y_begin = clip.top;
    }
    if (y_end > clip.bottom)
    {
        y_end = clip.bottom;
    }
    if (y_begin >= y_end)
    {
        return true;
    }

    EdgeHit hits[kMaxScanlineHits];

    for (i32 y = y_begin; y < y_end; ++y)
    {
        const Fx16_16 sy = FxAdd(FxFromInt(y), kFxHalf);
        u32 hit_count = 0u;

        for (u32 s = 0u; s < poly.subpath_count; ++s)
        {
            const D2dSubpathRange& sp = poly.subpaths[s];
            if (sp.count < 2u || static_cast<u32>(sp.start) + static_cast<u32>(sp.count) > poly.point_count)
            {
                continue;
            }
            for (u32 k = 0u; k < sp.count; ++k)
            {
                const D2dPoint a = poly.points[static_cast<u32>(sp.start) + k];
                const u32 next_k = (k + 1u < sp.count) ? (k + 1u) : 0u;
                const D2dPoint b = poly.points[static_cast<u32>(sp.start) + next_k];
                if (a.y == b.y)
                {
                    continue;
                }
                i8 dir = 0;
                if (a.y < b.y)
                {
                    if (sy < a.y || sy >= b.y)
                    {
                        continue;
                    }
                    dir = 1;
                }
                else
                {
                    if (sy < b.y || sy >= a.y)
                    {
                        continue;
                    }
                    dir = -1;
                }

                const i64 num =
                    (static_cast<i64>(sy) - static_cast<i64>(a.y)) * (static_cast<i64>(b.x) - static_cast<i64>(a.x));
                const i64 den = static_cast<i64>(b.y) - static_cast<i64>(a.y);
                const Fx16_16 ix = FxClamp64(static_cast<i64>(a.x) + num / den);

                if (hit_count < kMaxScanlineHits)
                {
                    hits[hit_count++] = EdgeHit{ix, dir};
                }
            }
        }

        if (hit_count < 2u)
        {
            continue;
        }
        SortEdgeHits(hits, hit_count);

        i32 winding = 0;
        u32 parity = 0u;
        for (u32 i = 0u; i + 1u < hit_count; ++i)
        {
            winding += static_cast<i32>(hits[i].dir);
            parity ^= 1u;
            const bool inside = (rule == D2dFillRule::EvenOdd) ? (parity != 0u) : (winding != 0);
            if (!inside)
            {
                continue;
            }

            i32 x_begin = FxCeilToInt(FxSub(hits[i].x, kFxHalf));
            i32 x_end = FxCeilToInt(FxSub(hits[i + 1u].x, kFxHalf));
            if (x_begin < clip.left)
            {
                x_begin = clip.left;
            }
            if (x_end > clip.right)
            {
                x_end = clip.right;
            }
            if (!rt.Visit((x_begin < x_end) ? static_cast<u32>(x_end - x_begin) : 0u))
            {
                return false;
            }
            for (i32 x = x_begin; x < x_end; ++x)
            {
                const u32 col = D2dSampleBrush(brush, FxAdd(FxFromInt(x), kFxHalf), sy);
                rt.BlendPixel(x, y, col, 255u);
            }
        }
    }
    return true;
}

bool D2dFillPath(D2dRenderTarget& rt, const D2dPathBuilder& path, const D2dBrush& brush, D2dFillRule rule,
                 D2dPolyline& scratch, Fx16_16 flatness_tol) noexcept
{
    if (!path.Flatten(scratch, flatness_tol))
    {
        return false;
    }
    return D2dFillPolyline(rt, scratch, brush, rule);
}

bool D2dFillRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, const D2dBrush& brush) noexcept
{
    if (!rt.surface.IsValid())
    {
        return false;
    }
    if (w <= kFxZero || h <= kFxZero)
    {
        return true;
    }
    const D2dRect clip = rt.CurrentClip();
    if (clip.IsEmpty())
    {
        return true;
    }

    const Fx16_16 x2 = FxAdd(x, w);
    const Fx16_16 y2 = FxAdd(y, h);
    i32 x_begin = FxCeilToInt(FxSub(x, kFxHalf));
    i32 x_end = FxCeilToInt(FxSub(x2, kFxHalf));
    i32 y_begin = FxCeilToInt(FxSub(y, kFxHalf));
    i32 y_end = FxCeilToInt(FxSub(y2, kFxHalf));

    if (x_begin < clip.left)
    {
        x_begin = clip.left;
    }
    if (x_end > clip.right)
    {
        x_end = clip.right;
    }
    if (y_begin < clip.top)
    {
        y_begin = clip.top;
    }
    if (y_end > clip.bottom)
    {
        y_end = clip.bottom;
    }

    for (i32 py = y_begin; py < y_end; ++py)
    {
        if (!rt.Visit((x_begin < x_end) ? static_cast<u32>(x_end - x_begin) : 0u))
        {
            return false;
        }
        const Fx16_16 sy = FxAdd(FxFromInt(py), kFxHalf);
        for (i32 px = x_begin; px < x_end; ++px)
        {
            const u32 col = D2dSampleBrush(brush, FxAdd(FxFromInt(px), kFxHalf), sy);
            rt.BlendPixel(px, py, col, 255u);
        }
    }
    return true;
}

namespace
{

// Distance from the point (qx, qy) to the ellipse with radii (rx, ry) around the
// origin, both coordinates > 0; negative inside. Exact for a circle. Otherwise
// first order (the ellipse equation over its slope), which is good near the edge;
// further inside it is limited by the way straight up and straight across.
// GAP: the estimate holds while the stroke is narrow against the curve, and its error grows with the shape. Every
// filled shape, and an outline up to 3:1 with a stroke up to half its small radius, is off by at most 1.5 pixels or
// 3 % of the small radius, whichever is more (host test gwd_d2d_cost: 4.3 pixels at 450x150 with a stroke of 75). A
// flatter ellipse or a wider stroke is off at the tips: 350x30 by 2 pixels at a stroke of 7.5, by 7 at 30, by 19 at 90
// -- revisit when a program draws one.
Fx16_16 EllipseDistance(Fx16_16 qx, Fx16_16 qy, Fx16_16 rx, Fx16_16 ry) noexcept
{
    if (rx == ry)
    {
        return FxSub(FxHypot(qx, qy), rx);
    }
    const Fx16_16 min_r = FxMinVal(rx, ry);
    const Fx16_16 nx = FxDiv(qx, rx);
    const Fx16_16 ny = FxDiv(qy, ry);
    const Fx16_16 len = FxHypot(nx, ny);
    const Fx16_16 slope = FxHypot(FxMul(nx, FxDiv(min_r, rx)), FxMul(ny, FxDiv(min_r, ry)));
    const Fx16_16 dist = (slope == kFxZero) ? -min_r : FxMul(FxMul(FxSub(len, kFxOne), min_r), FxDiv(len, slope));
    if (len >= kFxOne)
    {
        return dist;
    }
    const auto edge = [](Fx16_16 r, Fx16_16 n) noexcept
    {
        const i64 one = static_cast<i64>(kFxOne);
        const i64 n64 = static_cast<i64>(n);
        return FxMul(r, static_cast<Fx16_16>(ISqrt64(static_cast<u64>(one * one - n64 * n64))));
    };
    return FxMaxVal(dist, FxMaxVal(FxSub(qy, edge(ry, nx)), FxSub(qx, edge(rx, ny))));
}

struct PixelSpan
{
    i32 begin;
    i32 end;
};

// The pixels of [limit.begin, limit.end) whose centres lie in [from, to] (16.16).
PixelSpan PixelsBetween(i64 from, i64 to, PixelSpan limit) noexcept
{
    const i64 half = static_cast<i64>(kFxHalf);
    const i64 one = static_cast<i64>(kFxOne);
    const i64 first = (from - half + one - 1) >> kFxShift; // rounds up
    const i64 past = ((to - half) >> kFxShift) + 1;
    const i64 begin = (first > limit.begin) ? first : limit.begin;
    const i64 end = (past < limit.end) ? past : limit.end;
    return (begin < end) ? PixelSpan{static_cast<i32>(begin), static_cast<i32>(end)}
                         : PixelSpan{limit.begin, limit.begin};
}

struct RoundedBox
{
    i64 cx; // 16.16 like the rest, but it can lie past the range of Fx16_16
    i64 cy;
    Fx16_16 inner_hx; // from the centre to where the corners begin
    Fx16_16 inner_hy;
    Fx16_16 rx;
    Fx16_16 ry;
};

// How far a rounded box reaches sideways from its centre line, `qy` below the
// start of its corner. Not less than the true value if `up`, else not more.
// Negative when the box does not reach this row.
i64 ReachOfRow(const RoundedBox& box, i64 qy, bool up) noexcept
{
    const i64 rx = box.rx;
    const i64 ry = box.ry;
    if (qy > ry)
    {
        return -1;
    }
    if (qy <= 0)
    {
        return box.inner_hx + rx;
    }
    // Every factor is below 2^31, and qy <= ry, so nothing overflows.
    const i64 root = static_cast<i64>(ISqrt64(static_cast<u64>((ry - qy) * (ry + qy))));
    return box.inner_hx + (up ? rx * (root + 1) / ry + 1 : rx * root / ry);
}

// Fills the box, or draws its outline. Only pixels near the edge need the
// distance to it: a point `margin` away from the shape has no part of it within
// `margin` above or below, and a point that deep inside has the shape all around.
// That makes the usual shape cost its edge. It is no bound in terms of what is
// drawn: a corner row spans as far as the curve runs in `2 * margin` rows, so a
// wide stroke can look at many pixels and draw few. What always holds is that
// every pixel of the clip is looked at once at most, as when it is filled.
bool RasterRoundedBox(D2dRenderTarget& rt, const RoundedBox& box, const D2dBrush& brush, bool filled,
                      Fx16_16 half_stroke) noexcept
{
    const D2dRect clip = rt.CurrentClip();
    // Half a pixel of smoothing, and four units for the rounding of the distance.
    const i64 margin = static_cast<i64>(half_stroke) + kFxHalf + 4;
    const i64 half_h = static_cast<i64>(box.inner_hy) + box.ry + margin;
    const PixelSpan rows = PixelsBetween(box.cy - half_h, box.cy + half_h, PixelSpan{clip.top, clip.bottom});
    const PixelSpan columns{clip.left, clip.right};
    const i64 cx = box.cx;

    for (i32 py_i = rows.begin; py_i < rows.end; ++py_i)
    {
        const Fx16_16 py = FxAdd(FxFromInt(py_i), kFxHalf);
        const Fx16_16 qy = FxClamp64(Abs64(static_cast<i64>(py) - box.cy) - box.inner_hy);

        const i64 far = ReachOfRow(box, static_cast<i64>(qy) - margin, true);
        if (far < 0)
        {
            continue;
        }
        const PixelSpan outer = PixelsBetween(cx - far - margin, cx + far + margin, columns);
        const i64 near = ReachOfRow(box, static_cast<i64>(qy) + margin, false) - margin;
        const PixelSpan inner = (near >= 0) ? PixelsBetween(cx - near, cx + near, columns) : PixelSpan{0, 0};
        const i32 skipped = filled ? 0 : inner.end - inner.begin;
        if (!rt.Visit(static_cast<u32>(outer.end - outer.begin - skipped)))
        {
            return false;
        }

        for (i32 px_i = outer.begin; px_i < outer.end; ++px_i)
        {
            u8 cov = 255u;
            const Fx16_16 px = FxAdd(FxFromInt(px_i), kFxHalf);
            if (px_i < inner.begin || px_i >= inner.end)
            {
                const Fx16_16 qx = FxClamp64(Abs64(static_cast<i64>(px) - box.cx) - box.inner_hx);
                const Fx16_16 dist = (qx > kFxZero && qy > kFxZero) ? EllipseDistance(qx, qy, box.rx, box.ry)
                                                                    : FxMaxVal(FxSub(qx, box.rx), FxSub(qy, box.ry));
                const u8 upto = SdfToCoverage(FxSub(dist, half_stroke));
                const u8 hole = filled ? static_cast<u8>(0u) : SdfToCoverage(FxAdd(dist, half_stroke));
                cov = (upto > hole) ? static_cast<u8>(upto - hole) : static_cast<u8>(0u);
            }
            else if (!filled)
            {
                px_i = inner.end - 1;
                continue;
            }
            if (cov > 0u)
            {
                rt.BlendPixel(px_i, py_i, D2dSampleBrush(brush, px, py), cov);
            }
        }
    }
    return true;
}

RoundedBox MakeRoundedBox(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry) noexcept
{
    const Fx16_16 half_w = w / 2;
    const Fx16_16 half_h = h / 2;
    Fx16_16 crx = FxClamp(rx, kFxZero, half_w);
    Fx16_16 cry = FxClamp(ry, kFxZero, half_h);
    // A corner of a larger box under half a pixel is square: nobody can see it,
    // and the slope of an ellipse that thin is out of range.
    if (crx == kFxZero || cry == kFxZero || (crx < kFxHalf && crx < half_w) || (cry < kFxHalf && cry < half_h))
    {
        crx = kFxZero;
        cry = kFxZero;
    }
    return RoundedBox{
        static_cast<i64>(x) + half_w, static_cast<i64>(y) + half_h, FxSub(half_w, crx), FxSub(half_h, cry), crx, cry};
}

} // namespace

bool D2dFillRoundedRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                        const D2dBrush& brush) noexcept
{
    if (!rt.surface.IsValid())
    {
        return false;
    }
    if (w <= kFxZero || h <= kFxZero)
    {
        return true;
    }
    const RoundedBox box = MakeRoundedBox(x, y, w, h, rx, ry);
    if (box.rx == kFxZero)
    {
        return D2dFillRect(rt, x, y, w, h, brush);
    }
    return RasterRoundedBox(rt, box, brush, true, kFxZero);
}

bool D2dDrawRoundedRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                        const D2dBrush& brush, Fx16_16 stroke_width) noexcept
{
    if (!rt.surface.IsValid())
    {
        return false;
    }
    if (w <= kFxZero || h <= kFxZero || stroke_width <= kFxZero)
    {
        return true;
    }
    return RasterRoundedBox(rt, MakeRoundedBox(x, y, w, h, rx, ry), brush, false, stroke_width / 2);
}

bool D2dDrawLineWu(D2dRenderTarget& rt, Fx16_16 x0, Fx16_16 y0, Fx16_16 x1, Fx16_16 y1, const D2dBrush& brush) noexcept
{
    if (!rt.surface.IsValid())
    {
        return false;
    }
    const D2dRect clip = rt.CurrentClip();
    if (clip.IsEmpty())
    {
        return true;
    }

    if (x0 == x1 && y0 == y1)
    {
        PlotWuPixel(rt, false, FxFloorToInt(x0), FxFloorToInt(y0), 255u, brush);
        return true;
    }

    const bool steep = FxAbs(FxSub(y1, y0)) > FxAbs(FxSub(x1, x0));
    Fx16_16 ax = steep ? y0 : x0;
    Fx16_16 ay = steep ? x0 : y0;
    Fx16_16 bx = steep ? y1 : x1;
    Fx16_16 by = steep ? x1 : y1;

    if (ax > bx)
    {
        const Fx16_16 tx = ax;
        const Fx16_16 ty = ay;
        ax = bx;
        ay = by;
        bx = tx;
        by = ty;
    }

    const i64 dx64 = static_cast<i64>(bx) - static_cast<i64>(ax);
    const i64 dy64 = static_cast<i64>(by) - static_cast<i64>(ay);
    const Fx16_16 gradient = (dx64 == 0) ? kFxZero : FxFromRatio(dy64, dx64);

    const i32 major_lo_clip = steep ? clip.top : clip.left;
    const i32 major_hi_clip = (steep ? clip.bottom : clip.right) - 1;
    i32 x_start = FxFloorToInt(ax);
    i32 x_end = FxFloorToInt(bx);
    if (x_start < major_lo_clip)
    {
        x_start = major_lo_clip;
    }
    if (x_end > major_hi_clip)
    {
        x_end = major_hi_clip;
    }
    if (x_start > x_end)
    {
        return true;
    }

    const i64 step_x0 = static_cast<i64>(FxFromInt(x_start)) - static_cast<i64>(ax);
    const i64 intery_init = static_cast<i64>(ay) + (step_x0 * static_cast<i64>(gradient)) / static_cast<i64>(kFxOne);
    Fx16_16 intery = FxClamp64(intery_init);
    for (i32 x = x_start; x <= x_end; ++x)
    {
        const i32 iy = FxFloorToInt(intery);
        const Fx16_16 frac = FxFrac(intery);
        const u8 cov1 = static_cast<u8>((static_cast<i64>(frac) * 255LL + kFxHalf) / kFxOne);
        const u8 cov0 = static_cast<u8>(255u - cov1);

        PlotWuPixel(rt, steep, x, iy, cov0, brush);
        PlotWuPixel(rt, steep, x, iy + 1, cov1, brush);
        intery = FxAdd(intery, gradient);
    }
    return true;
}

bool D2dDrawLine(D2dRenderTarget& rt, Fx16_16 x0, Fx16_16 y0, Fx16_16 x1, Fx16_16 y1, const D2dBrush& brush,
                 Fx16_16 stroke_width) noexcept
{
    if (!rt.surface.IsValid())
    {
        return false;
    }
    if (stroke_width <= kFxZero)
    {
        return true;
    }
    if (stroke_width <= kFxOne)
    {
        return D2dDrawLineWu(rt, x0, y0, x1, y1, brush);
    }

    const D2dRect clip = rt.CurrentClip();
    if (clip.IsEmpty())
    {
        return true;
    }

    const Fx16_16 hw = stroke_width / 2;
    const i64 pad = static_cast<i64>(hw) + static_cast<i64>(kFxOne);
    const i64 min_x_fx = ((x0 < x1) ? static_cast<i64>(x0) : static_cast<i64>(x1)) - pad;
    const i64 max_x_fx = ((x0 > x1) ? static_cast<i64>(x0) : static_cast<i64>(x1)) + pad;
    const i64 min_y_fx = ((y0 < y1) ? static_cast<i64>(y0) : static_cast<i64>(y1)) - pad;
    const i64 max_y_fx = ((y0 > y1) ? static_cast<i64>(y0) : static_cast<i64>(y1)) + pad;

    i32 x_begin = FxFloorToInt(FxClamp64(min_x_fx));
    i32 x_end = FxCeilToInt(FxClamp64(max_x_fx));
    i32 y_begin = FxFloorToInt(FxClamp64(min_y_fx));
    i32 y_end = FxCeilToInt(FxClamp64(max_y_fx));
    if (x_begin < clip.left)
    {
        x_begin = clip.left;
    }
    if (x_end > clip.right)
    {
        x_end = clip.right;
    }
    if (y_begin < clip.top)
    {
        y_begin = clip.top;
    }
    if (y_end > clip.bottom)
    {
        y_end = clip.bottom;
    }

    const i64 vx_full = static_cast<i64>(x1) - static_cast<i64>(x0);
    const i64 vy_full = static_cast<i64>(y1) - static_cast<i64>(y0);

    // Where the line is at height y, held to its ends. Off by at most five units.
    const auto x_at = [&](i64 y) noexcept
    {
        constexpr u32 kShareShift = 30u;
        i64 from_start = y - y0;
        from_start = (vy_full > 0) ? ((from_start < 0)         ? 0
                                      : (from_start > vy_full) ? vy_full
                                                               : from_start)
                                   : ((from_start > 0)         ? 0
                                      : (from_start < vy_full) ? vy_full
                                                               : from_start);
        const i64 share = (from_start * (1LL << kShareShift)) / vy_full;
        return static_cast<i64>(x0) + (vx_full * share) / (1LL << kShareShift);
    };
    const PixelSpan columns{x_begin, (x_end > x_begin) ? x_end : x_begin};
    const i64 margin = static_cast<i64>(hw) + kFxHalf + 8;

    for (i32 py_i = y_begin; py_i < y_end; ++py_i)
    {
        const Fx16_16 py = FxAdd(FxFromInt(py_i), kFxHalf);
        // The row can only touch the piece of the line that passes `margin` above or below it.
        const i64 upper = (vy_full == 0) ? static_cast<i64>(x0) : x_at(static_cast<i64>(py) - margin);
        const i64 lower = (vy_full == 0) ? static_cast<i64>(x1) : x_at(static_cast<i64>(py) + margin);
        const PixelSpan span = PixelsBetween(((upper < lower) ? upper : lower) - margin,
                                             ((upper > lower) ? upper : lower) + margin, columns);
        if (!rt.Visit(static_cast<u32>(span.end - span.begin)))
        {
            return false;
        }
        for (i32 px_i = span.begin; px_i < span.end; ++px_i)
        {
            const Fx16_16 px = FxAdd(FxFromInt(px_i), kFxHalf);

            i64 cx = static_cast<i64>(x0);
            i64 cy = static_cast<i64>(y0);
            if (vx_full != 0 || vy_full != 0)
            {
                i64 vx = vx_full;
                i64 vy = vy_full;
                i64 dx = static_cast<i64>(px) - static_cast<i64>(x0);
                i64 dy = static_cast<i64>(py) - static_cast<i64>(y0);

                constexpr i64 kScaleLimit = 0x000FFFFFLL;
                while (Abs64(vx) > kScaleLimit || Abs64(vy) > kScaleLimit || Abs64(dx) > kScaleLimit ||
                       Abs64(dy) > kScaleLimit)
                {
                    vx /= 2;
                    vy /= 2;
                    dx /= 2;
                    dy /= 2;
                }
                const i64 len_sq = vx * vx + vy * vy;
                if (len_sq > 0)
                {
                    const i64 dot = dx * vx + dy * vy;
                    if (dot >= len_sq)
                    {
                        cx = static_cast<i64>(x1);
                        cy = static_cast<i64>(y1);
                    }
                    else if (dot > 0)
                    {
                        const i64 t16 = (dot * static_cast<i64>(kFxOne)) / len_sq;
                        cx = static_cast<i64>(x0) + (vx_full * t16) / static_cast<i64>(kFxOne);
                        cy = static_cast<i64>(y0) + (vy_full * t16) / static_cast<i64>(kFxOne);
                    }
                }
            }

            const Fx16_16 dist = FxHypot(FxClamp64(static_cast<i64>(px) - cx), FxClamp64(static_cast<i64>(py) - cy));
            const u8 cov = SdfToCoverage(FxSub(dist, hw));
            if (cov > 0u)
            {
                const u32 col = D2dSampleBrush(brush, px, py);
                rt.BlendPixel(px_i, py_i, col, cov);
            }
        }
    }
    return true;
}

bool D2dStrokePolyline(D2dRenderTarget& rt, const D2dPolyline& poly, const D2dBrush& brush,
                       Fx16_16 stroke_width) noexcept
{
    if (!rt.surface.IsValid() || poly.point_count > kMaxPolylinePoints || poly.subpath_count > kMaxSubpaths)
    {
        return false;
    }
    for (u32 s = 0u; s < poly.subpath_count; ++s)
    {
        const D2dSubpathRange& sp = poly.subpaths[s];
        if (sp.count < 2u || static_cast<u32>(sp.start) + static_cast<u32>(sp.count) > poly.point_count)
        {
            continue;
        }
        for (u32 k = 0u; k + 1u < sp.count; ++k)
        {
            const D2dPoint a = poly.points[static_cast<u32>(sp.start) + k];
            const D2dPoint b = poly.points[static_cast<u32>(sp.start) + k + 1u];
            if (!D2dDrawLine(rt, a.x, a.y, b.x, b.y, brush, stroke_width))
            {
                return false;
            }
        }
        if (sp.closed)
        {
            const D2dPoint last = poly.points[static_cast<u32>(sp.start) + sp.count - 1u];
            const D2dPoint first = poly.points[static_cast<u32>(sp.start)];
            if (!D2dDrawLine(rt, last.x, last.y, first.x, first.y, brush, stroke_width))
            {
                return false;
            }
        }
    }
    return true;
}

bool D2dStrokePath(D2dRenderTarget& rt, const D2dPathBuilder& path, const D2dBrush& brush, Fx16_16 stroke_width,
                   D2dPolyline& scratch, Fx16_16 flatness_tol) noexcept
{
    if (!path.Flatten(scratch, flatness_tol))
    {
        return false;
    }
    return D2dStrokePolyline(rt, scratch, brush, stroke_width);
}

// ---------------------------------------------------------------------------
// DirectWrite Font Metrics
// ---------------------------------------------------------------------------

Fx16_16 DWriteFontMetrics::LineHeight() const noexcept
{
    return FxAdd(FxAdd(ascent, descent), line_gap);
}

Fx16_16 DWriteFontMetrics::GlyphAdvance(u8 ch) const noexcept
{
    if (ch == static_cast<u8>('\n') || ch == static_cast<u8>('\r'))
    {
        return kFxZero;
    }
    if (ch < kDWriteAsciiTableSize)
    {
        return ascii_advances[ch];
    }
    if (monospace)
    {
        return default_advance;
    }
    if (has_high_advances)
    {
        return high_advances[ch - kDWriteAsciiTableSize];
    }
    // Latin-1 Supplement (0xA0..0xFF): narrow punctuation vs normal accented letters.
    if (ch == 0xA1u || ch == 0xB7u || ch == 0xB4u || ch == 0xCCu || ch == 0xCDu || ch == 0xCEu || ch == 0xCFu ||
        ch == 0xECu || ch == 0xEDu || ch == 0xEEu || ch == 0xEFu)
    {
        return ascii_advances[static_cast<u8>('i')];
    }
    return default_advance;
}

Fx16_16 DWriteFontMetrics::KerningAdjust(u8 left, u8 right) const noexcept
{
    if (monospace)
    {
        return kFxZero;
    }
    const u32 count = (kerning_pair_count <= kDWriteMaxKerningPairs) ? kerning_pair_count : kDWriteMaxKerningPairs;
    for (u32 i = 0u; i < count; ++i)
    {
        if (kerning_pairs[i].left == left && kerning_pairs[i].right == right)
        {
            return kerning_pairs[i].adjust;
        }
    }
    return kFxZero;
}

void DWriteInitMonospaceMetrics(DWriteFontMetrics& out, Fx16_16 em_size) noexcept
{
    const Fx16_16 em = (em_size > kFxZero) ? em_size : FxFromInt(16);
    out.em_size = em;
    out.ascent = FxMul(em, FxFromRatio(13, 16));
    out.descent = FxSub(em, out.ascent);
    out.line_gap = FxMul(em, FxFromRatio(2, 16));
    out.default_advance = em / 2;
    out.monospace = true;
    out.has_high_advances = false;
    out.kerning_pair_count = 0u;

    for (u32 i = 0u; i < kDWriteAsciiTableSize; ++i)
    {
        out.ascii_advances[i] = out.default_advance;
    }
    out.ascii_advances[static_cast<u8>('\n')] = kFxZero;
    out.ascii_advances[static_cast<u8>('\r')] = kFxZero;
    out.ascii_advances[static_cast<u8>('\t')] = FxMul(out.default_advance, FxFromInt(4));
}

void DWriteInitProportionalMetrics(DWriteFontMetrics& out, Fx16_16 em_size) noexcept
{
    const Fx16_16 em = (em_size > kFxZero) ? em_size : FxFromInt(16);
    out.em_size = em;
    out.ascent = FxMul(em, FxFromRatio(13, 16));
    out.descent = FxSub(em, out.ascent);
    out.line_gap = FxMul(em, FxFromRatio(2, 16));
    out.default_advance = FxMul(em, FxFromRatio(9, 16));
    out.monospace = false;
    out.has_high_advances = false;

    const Fx16_16 w_space = FxMul(em, FxFromRatio(5, 16));
    const Fx16_16 w_narrow = FxMul(em, FxFromRatio(4, 16));
    const Fx16_16 w_slim = FxMul(em, FxFromRatio(6, 16));
    const Fx16_16 w_lower = FxMul(em, FxFromRatio(8, 16));
    const Fx16_16 w_upper = FxMul(em, FxFromRatio(10, 16));
    const Fx16_16 w_wide = FxMul(em, FxFromRatio(13, 16));

    for (u32 i = 0u; i < kDWriteAsciiTableSize; ++i)
    {
        out.ascii_advances[i] = out.default_advance;
    }
    out.ascii_advances[static_cast<u8>('\n')] = kFxZero;
    out.ascii_advances[static_cast<u8>('\r')] = kFxZero;
    out.ascii_advances[static_cast<u8>(' ')] = w_space;
    out.ascii_advances[static_cast<u8>('\t')] = FxMul(w_space, FxFromInt(4));

    for (u8 c = static_cast<u8>('a'); c <= static_cast<u8>('z'); ++c)
    {
        out.ascii_advances[c] = w_lower;
    }
    for (u8 c = static_cast<u8>('A'); c <= static_cast<u8>('Z'); ++c)
    {
        out.ascii_advances[c] = w_upper;
    }
    for (u8 c = static_cast<u8>('0'); c <= static_cast<u8>('9'); ++c)
    {
        out.ascii_advances[c] = w_lower;
    }

    static constexpr char kNarrowChars[] = "ilI!.,:;'|";
    for (u32 i = 0u; kNarrowChars[i] != '\0'; ++i)
    {
        out.ascii_advances[static_cast<u8>(kNarrowChars[i])] = w_narrow;
    }
    static constexpr char kSlimChars[] = "jftr()[]{}-/\\1";
    for (u32 i = 0u; kSlimChars[i] != '\0'; ++i)
    {
        out.ascii_advances[static_cast<u8>(kSlimChars[i])] = w_slim;
    }
    static constexpr char kWideChars[] = "mwMW@%";
    for (u32 i = 0u; kWideChars[i] != '\0'; ++i)
    {
        out.ascii_advances[static_cast<u8>(kWideChars[i])] = w_wide;
    }

    const Fx16_16 k_tight = -FxMul(em, FxFromRatio(2, 16));
    const Fx16_16 k_mild = -FxMul(em, FxFromRatio(1, 16));

    struct PairDef
    {
        char a;
        char b;
        bool tight;
    };
    static constexpr PairDef kPairs[] = {
        {'A', 'V', true},  {'V', 'A', true},  {'A', 'W', true},  {'W', 'A', true},  {'A', 'T', true},
        {'T', 'A', true},  {'T', 'o', true},  {'T', 'e', true},  {'T', 'a', true},  {'T', 'r', false},
        {'T', 'y', false}, {'T', 'u', false}, {'W', 'e', false}, {'W', 'o', false}, {'W', 'a', false},
        {'Y', 'a', true},  {'Y', 'o', true},  {'Y', 'e', true},  {'L', 'T', true},  {'L', 'V', true},
        {'L', 'W', true},  {'L', 'Y', true},  {'P', 'A', true},  {'F', 'A', true},  {'V', '.', true},
        {'W', '.', true},  {'Y', '.', true},  {'T', '.', true},
    };
    static constexpr u32 kPairCount = static_cast<u32>(sizeof(kPairs) / sizeof(kPairs[0]));
    static_assert(kPairCount <= kDWriteMaxKerningPairs, "Kerning table exceeds capacity");
    out.kerning_pair_count = 0u;
    for (u32 i = 0u; i < kPairCount; ++i)
    {
        out.kerning_pairs[out.kerning_pair_count++] = DWriteKerningPair{
            static_cast<u8>(kPairs[i].a), static_cast<u8>(kPairs[i].b), kPairs[i].tight ? k_tight : k_mild};
    }
}

// ---------------------------------------------------------------------------
// DirectWrite Text Layout, Word Wrap, Tab Stops, Trimming & Hit-Testing
// ---------------------------------------------------------------------------

void DWriteTextLayout::SetTabStopWidth(Fx16_16 width) noexcept
{
    tab_stop_width = (width > kFxZero) ? width : kFxZero;
}

void DWriteTextLayout::SetTrimming(DWriteTrimmingGranularity granularity, bool enable_word_wrap) noexcept
{
    trimming_granularity = granularity;
    disable_word_wrap = !enable_word_wrap;
}

Fx16_16 DWriteTextLayout::NextTabStopAdvance(Fx16_16 current_x) const noexcept
{
    const Fx16_16 stop = (tab_stop_width > kFxZero) ? tab_stop_width : metrics.GlyphAdvance(static_cast<u8>('\t'));
    if (stop <= kFxZero)
    {
        return kFxZero;
    }
    const i64 cur = (current_x > kFxZero) ? static_cast<i64>(current_x) : 0LL;
    const i64 next_k = (cur / static_cast<i64>(stop)) + 1LL;
    const i64 target = next_k * static_cast<i64>(stop);
    return FxClamp64(target - cur);
}

bool DWriteTextLayout::Layout(const char* utf8_text, u32 text_len, const DWriteFontMetrics& font_metrics,
                              Fx16_16 layout_max_width, Fx16_16 layout_max_height,
                              DWriteTextAlignment text_align) noexcept
{
    metrics = font_metrics;
    max_width = layout_max_width;
    max_height = layout_max_height;
    alignment = text_align;
    line_count = 0u;
    run_count = 0u;
    total_width = kFxZero;
    total_height = kFxZero;
    trimming = DWriteTrimmingMetrics{false, 0u, 0u, 0u, kFxZero, kFxZero, kFxZero};

    const u32 copy_len = (utf8_text == nullptr) ? 0u : ((text_len > kMaxTextChars) ? kMaxTextChars : text_len);
    for (u32 i = 0u; i < copy_len; ++i)
    {
        text[i] = utf8_text[i];
        glyph_x[i] = kFxZero;
        glyph_advance[i] = kFxZero;
        char_line[i] = 0u;
    }
    text[copy_len] = '\0';
    text_length = copy_len;

    const Fx16_16 lh = metrics.LineHeight();
    if (lh <= kFxZero)
    {
        return false;
    }

    auto emit_line = [&](u32 line_start, u32 line_end, bool ended_with_nl) -> bool
    {
        if (line_count >= kMaxLines)
        {
            return false;
        }
        const u32 li = line_count++;
        DWriteLineMetrics& lm = lines[li];
        lm.start_index = line_start;
        lm.length = line_end - line_start;
        lm.has_newline = ended_with_nl;
        lm.has_ellipsis = false;
        lm.ellipsis_x = kFxZero;
        lm.ellipsis_width = kFxZero;
        lm.y_top = FxMul(lh, FxFromInt(static_cast<i32>(li)));
        lm.height = lh;
        lm.baseline = FxAdd(lm.y_top, metrics.ascent);
        lm.x_origin = kFxZero;

        const u32 content_end = ended_with_nl ? (line_end - 1u) : line_end;
        u32 vis_end = content_end;
        while (vis_end > line_start)
        {
            const char ch = text[vis_end - 1u];
            if (ch == ' ' || ch == '\t' || ch == '\r')
            {
                --vis_end;
            }
            else
            {
                break;
            }
        }
        lm.visible_length = vis_end - line_start;
        lm.trailing_ws_length = lm.length - lm.visible_length;

        Fx16_16 w_vis = kFxZero;
        Fx16_16 w_all = kFxZero;
        for (u32 i = line_start; i < content_end; ++i)
        {
            const u8 ch = static_cast<u8>(text[i]);
            Fx16_16 adv = kFxZero;
            if (ch == static_cast<u8>('\t'))
            {
                adv = NextTabStopAdvance(w_all);
            }
            else
            {
                adv = metrics.GlyphAdvance(ch);
                if (i + 1u < content_end && text[i + 1u] != '\t')
                {
                    const Fx16_16 kern = metrics.KerningAdjust(ch, static_cast<u8>(text[i + 1u]));
                    adv = FxAdd(adv, kern);
                    if (adv < kFxZero)
                    {
                        adv = kFxZero;
                    }
                }
            }
            glyph_advance[i] = adv;
            char_line[i] = static_cast<u8>(li);
            w_all = FxAdd(w_all, adv);
            if (i < vis_end)
            {
                w_vis = w_all;
            }
        }
        if (ended_with_nl && line_end > line_start)
        {
            glyph_advance[line_end - 1u] = kFxZero;
            char_line[line_end - 1u] = static_cast<u8>(li);
        }

        lm.width = w_vis;
        lm.width_with_ws = w_all;
        if (w_vis > total_width)
        {
            total_width = w_vis;
        }
        return true;
    };

    if (text_length == 0u)
    {
        if (!emit_line(0u, 0u, false))
        {
            return false;
        }
    }
    else
    {
        u32 pos = 0u;
        bool need_trailing_empty = false;
        while (pos < text_length && line_count < kMaxLines)
        {
            const u32 line_start = pos;
            u32 cur = pos;
            Fx16_16 cur_w = kFxZero;
            u32 last_break_pos = 0u;
            bool has_break = false;
            bool ended_with_nl = false;

            while (cur < text_length)
            {
                const u8 ch = static_cast<u8>(text[cur]);
                if (ch == static_cast<u8>('\n'))
                {
                    ++cur;
                    ended_with_nl = true;
                    break;
                }

                const bool is_ws = (ch == static_cast<u8>(' ') || ch == static_cast<u8>('\t'));
                Fx16_16 step = kFxZero;
                if (ch == static_cast<u8>('\t'))
                {
                    step = NextTabStopAdvance(cur_w);
                }
                else
                {
                    step = metrics.GlyphAdvance(ch);
                    if (cur > line_start && text[cur - 1u] != '\t')
                    {
                        const Fx16_16 kern = metrics.KerningAdjust(static_cast<u8>(text[cur - 1u]), ch);
                        step = FxAdd(step, kern);
                        if (step < kFxZero)
                        {
                            step = kFxZero;
                        }
                    }
                }
                const Fx16_16 next_w = FxAdd(cur_w, step);

                if (is_ws)
                {
                    cur_w = next_w;
                    ++cur;
                    last_break_pos = cur;
                    has_break = true;
                    continue;
                }

                if (!disable_word_wrap && max_width > kFxZero && next_w > max_width && cur > line_start)
                {
                    if (has_break && last_break_pos > line_start)
                    {
                        cur = last_break_pos;
                    }
                    // Otherwise emergency character break at `cur` (> line_start).
                    break;
                }

                cur_w = next_w;
                ++cur;
            }

            if (!emit_line(line_start, cur, ended_with_nl))
            {
                break;
            }
            pos = cur;
            need_trailing_empty = (ended_with_nl && pos == text_length);
        }

        if (need_trailing_empty && line_count < kMaxLines)
        {
            emit_line(text_length, text_length, false);
        }
    }

    // Optional ellipsis (`...`) trimming pass for vertical and/or horizontal overflow.
    if (trimming_granularity != DWriteTrimmingGranularity::None && line_count > 0u)
    {
        const Fx16_16 ellipsis_w = FxMul(metrics.GlyphAdvance(static_cast<u8>('.')), FxFromInt(3));
        bool vert_overflow = false;
        u32 dropped_chars = 0u;
        if (max_height > kFxZero)
        {
            const i32 fit_lines = FxFloorToInt(FxDiv(max_height, lh));
            const u32 max_lines_fit = (fit_lines > 0) ? static_cast<u32>(fit_lines) : 1u;
            if (line_count > max_lines_fit)
            {
                vert_overflow = true;
                for (u32 d = max_lines_fit; d < line_count; ++d)
                {
                    dropped_chars += lines[d].length;
                }
                line_count = max_lines_fit;
            }
        }

        total_width = kFxZero;
        for (u32 li = 0u; li < line_count; ++li)
        {
            DWriteLineMetrics& lm = lines[li];
            const bool is_vert_cut = vert_overflow && (li + 1u == line_count);
            const bool is_horiz_cut = (max_width > kFxZero && lm.width > max_width);
            if (is_vert_cut || is_horiz_cut)
            {
                const Fx16_16 avail = (max_width > kFxZero) ? FxSub(max_width, ellipsis_w) : lm.width;
                u32 keep = 0u;
                Fx16_16 prefix_w = kFxZero;
                while (keep < lm.visible_length)
                {
                    const Fx16_16 cand = FxAdd(prefix_w, glyph_advance[lm.start_index + keep]);
                    if (max_width > kFxZero && cand > avail)
                    {
                        break;
                    }
                    prefix_w = cand;
                    ++keep;
                }

                if (trimming_granularity == DWriteTrimmingGranularity::Word && keep < lm.visible_length && keep > 0u)
                {
                    const char next_ch = text[lm.start_index + keep];
                    const char prev_ch = text[lm.start_index + keep - 1u];
                    const bool mid_word = (next_ch != ' ' && next_ch != '\t' && prev_ch != ' ' && prev_ch != '\t');
                    if (mid_word)
                    {
                        u32 wk = keep;
                        while (wk > 0u && text[lm.start_index + wk - 1u] != ' ' &&
                               text[lm.start_index + wk - 1u] != '\t')
                        {
                            --wk;
                        }
                        while (wk > 0u &&
                               (text[lm.start_index + wk - 1u] == ' ' || text[lm.start_index + wk - 1u] == '\t'))
                        {
                            --wk;
                        }
                        if (wk > 0u)
                        {
                            keep = wk;
                            prefix_w = kFxZero;
                            for (u32 j = 0u; j < keep; ++j)
                            {
                                prefix_w = FxAdd(prefix_w, glyph_advance[lm.start_index + j]);
                            }
                        }
                    }
                    else
                    {
                        while (keep > 0u &&
                               (text[lm.start_index + keep - 1u] == ' ' || text[lm.start_index + keep - 1u] == '\t'))
                        {
                            --keep;
                        }
                        prefix_w = kFxZero;
                        for (u32 j = 0u; j < keep; ++j)
                        {
                            prefix_w = FxAdd(prefix_w, glyph_advance[lm.start_index + j]);
                        }
                    }
                }

                const u32 omitted_here = (lm.visible_length >= keep) ? (lm.visible_length - keep) : 0u;
                lm.visible_length = keep;
                lm.has_ellipsis = true;
                lm.ellipsis_x = prefix_w; // local offset; adjusted by lm.x_origin below
                lm.ellipsis_width = ellipsis_w;
                lm.width = FxAdd(prefix_w, ellipsis_w);

                trimming.is_trimmed = true;
                trimming.trimmed_line_index = li;
                trimming.visible_chars_before_ellipsis = keep;
                trimming.omitted_char_count += omitted_here + (is_vert_cut ? dropped_chars : 0u);
                trimming.ellipsis_width = ellipsis_w;
                trimming.trimmed_line_width = lm.width;
            }
            if (lm.width > total_width)
            {
                total_width = lm.width;
            }
        }
    }

    total_height = FxMul(lh, FxFromInt(static_cast<i32>(line_count)));

    // Apply alignment and compute per-character glyph_x positions + glyph runs.
    const Fx16_16 align_box = (max_width > kFxZero) ? max_width : total_width;
    for (u32 li = 0u; li < line_count; ++li)
    {
        DWriteLineMetrics& lm = lines[li];
        switch (alignment)
        {
        case DWriteTextAlignment::Leading:
            lm.x_origin = kFxZero;
            break;
        case DWriteTextAlignment::Center:
            lm.x_origin = FxSub(align_box, lm.width) / 2;
            break;
        case DWriteTextAlignment::Trailing:
            lm.x_origin = FxSub(align_box, lm.width);
            break;
        }
        if (lm.has_ellipsis)
        {
            lm.ellipsis_x = FxAdd(lm.x_origin, lm.ellipsis_x);
            if (trimming.is_trimmed && trimming.trimmed_line_index == li)
            {
                trimming.ellipsis_x = lm.ellipsis_x;
            }
        }

        Fx16_16 pen_x = lm.x_origin;
        const u32 line_end = lm.start_index + lm.length;
        for (u32 i = lm.start_index; i < line_end; ++i)
        {
            glyph_x[i] = pen_x;
            pen_x = FxAdd(pen_x, glyph_advance[i]);
        }

        if (lm.visible_length > 0u && run_count < kMaxRuns)
        {
            runs[run_count++] = DWriteGlyphRun{
                li, lm.start_index, lm.visible_length, lm.x_origin, lm.baseline, lm.width,
            };
        }
    }

    return true;
}

DWriteHitTestMetrics DWriteTextLayout::HitTestPoint(Fx16_16 x, Fx16_16 y) const noexcept
{
    DWriteHitTestMetrics res{0u, 0u, kFxZero, kFxZero, kFxZero, kFxZero, false, false};
    if (line_count == 0u)
    {
        return res;
    }

    bool y_inside = true;
    u32 li = 0u;
    if (y < lines[0].y_top)
    {
        li = 0u;
        y_inside = false;
    }
    else if (y >= FxAdd(lines[line_count - 1u].y_top, lines[line_count - 1u].height))
    {
        li = line_count - 1u;
        y_inside = false;
    }
    else
    {
        for (u32 i = 0u; i < line_count; ++i)
        {
            if (y >= lines[i].y_top && y < FxAdd(lines[i].y_top, lines[i].height))
            {
                li = i;
                break;
            }
        }
    }

    const DWriteLineMetrics& lm = lines[li];
    const u32 line_end = lm.start_index + lm.length;
    const u32 content_end = lm.has_newline ? (line_end - 1u) : line_end;

    res.top = lm.y_top;
    res.height = lm.height;

    if (content_end == lm.start_index)
    {
        res.text_position = lm.start_index;
        res.length = 0u;
        res.left = lm.x_origin;
        res.width = kFxZero;
        res.is_trailing_hit = false;
        res.is_inside = false;
        return res;
    }

    if (x < lm.x_origin)
    {
        res.text_position = lm.start_index;
        res.length = 1u;
        res.left = glyph_x[lm.start_index];
        res.width = glyph_advance[lm.start_index];
        res.is_trailing_hit = false;
        res.is_inside = false;
        return res;
    }

    const Fx16_16 line_right_ws = FxAdd(lm.x_origin, lm.width_with_ws);
    if (x >= line_right_ws)
    {
        const u32 last_ch = content_end - 1u;
        res.text_position = last_ch;
        res.length = 1u;
        res.left = glyph_x[last_ch];
        res.width = glyph_advance[last_ch];
        res.is_trailing_hit = true;
        res.is_inside = false;
        return res;
    }

    const Fx16_16 line_right_vis = FxAdd(lm.x_origin, lm.width);
    for (u32 i = lm.start_index; i < content_end; ++i)
    {
        const Fx16_16 gx = glyph_x[i];
        const Fx16_16 adv = glyph_advance[i];
        const Fx16_16 gx_end = FxAdd(gx, adv);
        if (x < gx_end || i + 1u == content_end)
        {
            const Fx16_16 mid = FxAdd(gx, adv / 2);
            res.text_position = i;
            res.length = 1u;
            res.left = gx;
            res.width = adv;
            res.is_trailing_hit = (x >= mid);
            res.is_inside = y_inside && (x < line_right_vis);
            return res;
        }
    }

    return res;
}

DWriteCaretMetrics DWriteTextLayout::HitTestTextPosition(u32 text_position, bool is_trailing_hit) const noexcept
{
    if (line_count == 0u)
    {
        return DWriteCaretMetrics{kFxZero, kFxZero, kFxZero, 0u, false};
    }

    const DWriteLineMetrics& last_line = lines[line_count - 1u];
    const u32 laid_out_end = last_line.start_index + last_line.length;
    const u32 pos = (text_position > laid_out_end) ? laid_out_end : text_position;
    if (pos == laid_out_end)
    {
        const u32 last_li = line_count - 1u;
        return DWriteCaretMetrics{
            FxAdd(last_line.x_origin, last_line.width_with_ws), last_line.y_top, last_line.height, last_li, true,
        };
    }

    const u32 li = static_cast<u32>(char_line[pos]);
    const DWriteLineMetrics& lm = lines[li];
    if (text[pos] == '\n')
    {
        if (is_trailing_hit && li + 1u < line_count)
        {
            const DWriteLineMetrics& next_lm = lines[li + 1u];
            return DWriteCaretMetrics{next_lm.x_origin, next_lm.y_top, next_lm.height, li + 1u, true};
        }
        return DWriteCaretMetrics{glyph_x[pos], lm.y_top, lm.height, li, true};
    }

    const Fx16_16 cx = is_trailing_hit ? FxAdd(glyph_x[pos], glyph_advance[pos]) : glyph_x[pos];
    return DWriteCaretMetrics{cx, lm.y_top, lm.height, li, true};
}

// ---------------------------------------------------------------------------
// Boot-time Kernel Self-Test
// ---------------------------------------------------------------------------

void D2dDwriteSelfTest()
{
    if (!SelfTestFxAndBlend())
    {
        EmitFail("fx-math-and-blend");
        return;
    }
    EmitPass("fx-math-and-blend");

    if (!SelfTestPathFillAndClip())
    {
        EmitFail("bezier-flatten-and-clip");
        return;
    }
    EmitPass("bezier-flatten-and-clip");

    if (!SelfTestRoundedRectAndStroke())
    {
        EmitFail("rounded-rect-and-stroke");
        return;
    }
    EmitPass("rounded-rect-and-stroke");

    if (!SelfTestDirectWriteLayout())
    {
        EmitFail("dwrite-wrap-align-hittest");
        return;
    }
    EmitPass("dwrite-wrap-align-hittest");

    EmitPass("all");
}

} // namespace duetos::subsystems::graphics::d2d
