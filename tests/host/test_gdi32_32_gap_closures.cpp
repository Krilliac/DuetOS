// tests/host/test_gdi32_32_gap_closures.cpp
//
// Host unit tests for the pure draw-geometry helpers at the top of
// userland/libs/gdi32_32/gdi32_32.c (the i386 PE32 gdi32.dll). They back
// the GAP closures in that file:
//   - BitBlt / StretchBlt ternary raster ops (gdi32_32_rop3_*)
//   - dash / dot pen styles (gdi32_32_dash_*)
//   - hatch brushes (gdi32_32_hatch_lines)
//   - clip rectangles (gdi32_32_rect_intersect, gdi32_32_clip_line)
//   - rectangular region algebra for CombineRgn (gdi32_32_rgn_combine)
//   - polygon interiors (gdi32_32_poly_fill_rects)
//   - non-MM_TEXT mapping modes (gdi32_32_lp_to_dp / gdi32_32_dp_to_lp)
//
// The DLL body is compiled out by DUETOS_WAVE25_HOST_TEST, the same switch
// tests/host/test_win32_gap_closures_wave25.cpp uses, so no syscall
// trampoline or i386-only code reaches the host compiler.

#include "host_test_helper.h"

#include <climits>
#include <cstdint>
#include <cstring>

#include "../../userland/libs/common/duet32_gdi_abi.h"

namespace g32
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/gdi32_32/gdi32_32.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace g32

namespace
{

using g32::Duet32Point;
using g32::Duet32Rect;
using g32::Gdi32_32DashState;
using g32::Gdi32_32Seg;

constexpr unsigned kSrcCopy = 0x00CC0020u;
constexpr unsigned kSrcPaint = 0x00EE0086u;
constexpr unsigned kSrcAnd = 0x008800C6u;
constexpr unsigned kSrcInvert = 0x00660046u;
constexpr unsigned kSrcErase = 0x00440328u;
constexpr unsigned kNotSrcCopy = 0x00330008u;
constexpr unsigned kNotSrcErase = 0x001100A6u;
constexpr unsigned kMergeCopy = 0x00C000CAu;
constexpr unsigned kMergePaint = 0x00BB0226u;
constexpr unsigned kPatCopy = 0x00F00021u;
constexpr unsigned kPatPaint = 0x00FB0A09u;
constexpr unsigned kPatInvert = 0x005A0049u;
constexpr unsigned kDstInvert = 0x00550009u;
constexpr unsigned kBlackness = 0x00000042u;
constexpr unsigned kWhiteness = 0x00FF0062u;

Duet32Rect make_rect(int l, int t, int r, int b)
{
    Duet32Rect rc;
    rc.left = l;
    rc.top = t;
    rc.right = r;
    rc.bottom = b;
    return rc;
}

bool rect_is(const Duet32Rect& rc, int l, int t, int r, int b)
{
    return rc.left == l && rc.top == t && rc.right == r && rc.bottom == b;
}

// --- BitBlt raster ops beyond SRCCOPY ----------------------------------

void test_rop3_named_codes()
{
    const unsigned p = 0x00F0F0F0u;
    const unsigned s = 0x00CCAA55u;
    const unsigned d = 0x000F33FFu;
    const unsigned m = 0x00FFFFFFu;

    EXPECT_EQ(g32::gdi32_32_rop3_apply(kSrcCopy, p, s, d), s);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kSrcPaint, p, s, d), (s | d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kSrcAnd, p, s, d), (s & d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kSrcInvert, p, s, d), (s ^ d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kSrcErase, p, s, d), (s & ~d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kNotSrcCopy, p, s, d), (~s) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kNotSrcErase, p, s, d), (~(s | d)) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kMergeCopy, p, s, d), (s & p) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kMergePaint, p, s, d), (~s | d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kPatCopy, p, s, d), p);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kPatPaint, p, s, d), (d | p | ~s) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kPatInvert, p, s, d), (p ^ d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kDstInvert, p, s, d), (~d) & m);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kBlackness, p, s, d), 0u);
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kWhiteness, p, s, d), m);

    // The result never carries bits above the 24-bit colour.
    EXPECT_EQ(g32::gdi32_32_rop3_apply(kNotSrcCopy, 0xFFFFFFFFu, 0xFF000000u, 0xFFFFFFFFu), m);
}

void test_rop3_operand_dependence()
{
    EXPECT_EQ(g32::gdi32_32_rop3_uses_src(kSrcCopy), 1);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(kSrcCopy), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(kSrcCopy), 0);

    EXPECT_EQ(g32::gdi32_32_rop3_uses_src(kSrcAnd), 1);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(kSrcAnd), 1);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(kSrcAnd), 0);

    EXPECT_EQ(g32::gdi32_32_rop3_uses_src(kPatCopy), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(kPatCopy), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(kPatCopy), 1);

    EXPECT_EQ(g32::gdi32_32_rop3_uses_src(kDstInvert), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(kDstInvert), 1);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(kDstInvert), 0);

    EXPECT_EQ(g32::gdi32_32_rop3_uses_src(kMergeCopy), 1);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(kMergeCopy), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(kMergeCopy), 1);

    EXPECT_EQ(g32::gdi32_32_rop3_uses_src(kBlackness), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(kBlackness), 0);
    EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(kBlackness), 0);

    // Exhaustive cross-check of the three predicates against the evaluator:
    // an operand is "used" exactly when flipping it can change the result.
    for (unsigned code = 0u; code < 256u; ++code)
    {
        const unsigned rop = code << 16;
        bool src_matters = false;
        bool dst_matters = false;
        bool pat_matters = false;
        for (unsigned bits = 0u; bits < 8u; ++bits)
        {
            const unsigned p = (bits & 4u) ? 1u : 0u;
            const unsigned s = (bits & 2u) ? 1u : 0u;
            const unsigned d = (bits & 1u) ? 1u : 0u;
            const unsigned base = g32::gdi32_32_rop3_apply(rop, p, s, d) & 1u;
            src_matters = src_matters || ((g32::gdi32_32_rop3_apply(rop, p, s ^ 1u, d) & 1u) != base);
            dst_matters = dst_matters || ((g32::gdi32_32_rop3_apply(rop, p, s, d ^ 1u) & 1u) != base);
            pat_matters = pat_matters || ((g32::gdi32_32_rop3_apply(rop, p ^ 1u, s, d) & 1u) != base);
        }
        EXPECT_EQ(g32::gdi32_32_rop3_uses_src(rop) != 0, src_matters);
        EXPECT_EQ(g32::gdi32_32_rop3_uses_dst(rop) != 0, dst_matters);
        EXPECT_EQ(g32::gdi32_32_rop3_uses_pat(rop) != 0, pat_matters);
    }
}

// --- Pen dash / dot styles ----------------------------------------------

void test_dash_patterns()
{
    const unsigned char* pat = nullptr;
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_DASH, &pat), 2);
    EXPECT_EQ(pat[0], 18);
    EXPECT_EQ(pat[1], 6);
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_DOT, &pat), 2);
    EXPECT_EQ(pat[0], 3);
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_DASHDOT, &pat), 4);
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_DASHDOTDOT, &pat), 6);
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_SOLID, &pat), 0);
    EXPECT_TRUE(pat == nullptr);
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_NULL, &pat), 0);
    EXPECT_EQ(g32::gdi32_32_dash_pattern(GDI32_32_PS_DASH, nullptr), 0);
}

void test_dash_horizontal_runs()
{
    Gdi32_32Seg segs[16];
    Gdi32_32DashState st{0, 0};

    // PS_DOT over 12 pixels (end point excluded): on 0-2, off 3-5, on 6-8, off 9-11.
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 5, 12, 5, &st, segs, 16), 2);
    EXPECT_EQ(segs[0].x0, 0);
    EXPECT_EQ(segs[0].x1, 2);
    EXPECT_EQ(segs[0].y0, 5);
    EXPECT_EQ(segs[0].y1, 5);
    EXPECT_EQ(segs[1].x0, 6);
    EXPECT_EQ(segs[1].x1, 8);

    // PS_DASH: 18 on, 6 off; a 30-pixel line is one full dash, a gap, then 6 on.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DASH, 10, 0, 40, 0, &st, segs, 16), 2);
    EXPECT_EQ(segs[0].x0, 10);
    EXPECT_EQ(segs[0].x1, 27);
    EXPECT_EQ(segs[1].x0, 34);
    EXPECT_EQ(segs[1].x1, 39);

    // Right-to-left walks the same pattern from the start point.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 12, 0, 0, 0, &st, segs, 16), 2);
    EXPECT_EQ(segs[0].x0, 12);
    EXPECT_EQ(segs[0].x1, 10);
    EXPECT_EQ(segs[1].x0, 6);
    EXPECT_EQ(segs[1].x1, 4);

    // A zero-length line draws nothing and leaves the phase alone.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DASH, 7, 7, 7, 7, &st, segs, 16), 0);
    EXPECT_EQ(st.idx, 0);
    EXPECT_EQ(st.left, 0);
}

void test_dash_phase_carries_across_segments()
{
    Gdi32_32Seg segs[16];
    Gdi32_32DashState st{0, 0};

    // Two collinear 9-pixel edges under PS_DASH (18 on, 6 off): the first
    // dash spans both edges without restarting at the shared vertex.
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DASH, 0, 0, 9, 0, &st, segs, 16), 1);
    EXPECT_EQ(segs[0].x0, 0);
    EXPECT_EQ(segs[0].x1, 8);
    EXPECT_EQ(st.idx, 0);
    EXPECT_EQ(st.left, 9);
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DASH, 9, 0, 21, 0, &st, segs, 16), 1);
    EXPECT_EQ(segs[0].x0, 9);
    EXPECT_EQ(segs[0].x1, 17);
    // 9 on + 3 of the 6-pixel gap were consumed by the second edge.
    EXPECT_EQ(st.idx, 1);
    EXPECT_EQ(st.left, 3);
}

void test_dash_diagonal_and_limits()
{
    Gdi32_32Seg segs[64];
    Gdi32_32DashState st{0, 0};

    // A 45-degree line: every run stays on the diagonal.
    const int n = g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 30, 30, &st, segs, 64);
    EXPECT_EQ(n, 5);
    for (int i = 0; i < n; ++i)
    {
        EXPECT_EQ(segs[i].x0, segs[i].y0);
        EXPECT_EQ(segs[i].x1, segs[i].y1);
        EXPECT_EQ(segs[i].x1 - segs[i].x0, 2);
        EXPECT_EQ(segs[i].x0, i * 6);
    }

    // A steep line steps one row per pixel and one column every other row.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 3, 6, &st, segs, 64), 1);
    EXPECT_EQ(segs[0].y0, 0);
    EXPECT_EQ(segs[0].y1, 2);

    // Counting only (out == NULL) agrees with the emitting pass.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 30, 30, &st, nullptr, 64), 5);

    // More runs than the cap is reported, not truncated.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 30, 30, &st, segs, 4), -1);

    // Solid has no pattern; out-of-range coordinates and bad arguments fail closed.
    st = Gdi32_32DashState{0, 0};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_SOLID, 0, 0, 10, 0, &st, segs, 64), -1);
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, INT_MAX, 0, &st, segs, 64), -1);
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, INT_MIN, 0, 0, 0, &st, segs, 64), -1);
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 10, 0, nullptr, segs, 64), -1);
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 10, 0, &st, segs, -1), -1);

    // A corrupt phase index is reset rather than read out of bounds.
    st = Gdi32_32DashState{99, 5};
    EXPECT_EQ(g32::gdi32_32_dash_line(GDI32_32_PS_DOT, 0, 0, 6, 0, &st, segs, 64), 1);
    EXPECT_EQ(segs[0].x0, 0);
    EXPECT_EQ(segs[0].x1, 2);
}

// --- Hatch brushes -------------------------------------------------------

void test_hatch_axis_aligned()
{
    Gdi32_32Seg segs[64];

    // Rows 0..19: hatch rows at y = 0, 8, 16, each spanning the full width.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_HORIZONTAL, 3, 0, 30, 20, segs, 64), 3);
    for (int i = 0; i < 3; ++i)
    {
        EXPECT_EQ(segs[i].y0, i * 8);
        EXPECT_EQ(segs[i].y1, i * 8);
        EXPECT_EQ(segs[i].x0, 3);
        EXPECT_EQ(segs[i].x1, 29);
    }

    // Anchored to the device origin, also for negative coordinates.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_VERTICAL, -10, 1, 10, 5, segs, 64), 3);
    EXPECT_EQ(segs[0].x0, -8);
    EXPECT_EQ(segs[1].x0, 0);
    EXPECT_EQ(segs[2].x0, 8);
    EXPECT_EQ(segs[0].y0, 1);
    EXPECT_EQ(segs[0].y1, 4);

    // A rect that misses every hatch row draws no lines.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_HORIZONTAL, 0, 1, 100, 8, segs, 64), 0);

    // HS_CROSS is both families.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_CROSS, 0, 0, 16, 16, segs, 64), 4);
}

void test_hatch_diagonals_stay_inside()
{
    Gdi32_32Seg segs[64];
    const int l = 5;
    const int t = 3;
    const int r = 37;
    const int b = 22;

    const int nf = g32::gdi32_32_hatch_lines(GDI32_32_HS_FDIAGONAL, l, t, r, b, segs, 64);
    EXPECT_TRUE(nf > 0);
    for (int i = 0; i < nf; ++i)
    {
        // Downward left to right: x - y is constant and a multiple of 8.
        EXPECT_EQ(segs[i].x0 - segs[i].y0, segs[i].x1 - segs[i].y1);
        EXPECT_EQ((segs[i].x0 - segs[i].y0) % 8, 0);
        EXPECT_TRUE(segs[i].x0 <= segs[i].x1);
        EXPECT_TRUE(segs[i].x0 >= l && segs[i].x1 < r);
        EXPECT_TRUE(segs[i].y0 >= t && segs[i].y1 < b);
    }

    const int nb = g32::gdi32_32_hatch_lines(GDI32_32_HS_BDIAGONAL, l, t, r, b, segs, 64);
    EXPECT_TRUE(nb > 0);
    for (int i = 0; i < nb; ++i)
    {
        // Upward left to right: x + y is constant and a multiple of 8.
        EXPECT_EQ(segs[i].x0 + segs[i].y0, segs[i].x1 + segs[i].y1);
        EXPECT_EQ((segs[i].x0 + segs[i].y0) % 8, 0);
        EXPECT_TRUE(segs[i].x0 >= l && segs[i].x1 < r);
        EXPECT_TRUE(segs[i].y1 >= t && segs[i].y0 < b);
    }

    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_DIAGCROSS, l, t, r, b, segs, 64), nf + nb);

    // Every pixel of an 8x8 cell on a hatch diagonal is covered exactly by
    // the lines: count covered pixels of one cell at the origin.
    const int n = g32::gdi32_32_hatch_lines(GDI32_32_HS_FDIAGONAL, 0, 0, 8, 8, segs, 64);
    int covered = 0;
    for (int i = 0; i < n; ++i)
        covered += segs[i].x1 - segs[i].x0 + 1;
    EXPECT_EQ(covered, 8);
}

void test_hatch_limits()
{
    Gdi32_32Seg segs[4];
    // Needs 13 rows; a cap of 4 is reported as overflow.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_HORIZONTAL, 0, 0, 10, 100, segs, 4), -1);
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_CROSS, 0, 0, 24, 16, segs, 4), -1);
    // Unknown style, bad pointer, out-of-range coordinate.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(6u, 0, 0, 10, 10, segs, 4), -1);
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_VERTICAL, 0, 0, 10, 10, nullptr, 4), -1);
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_VERTICAL, 0, 0, INT_MAX, 10, segs, 4), -1);
    // Empty or inverted rect.
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_VERTICAL, 10, 0, 10, 10, segs, 4), 0);
    EXPECT_EQ(g32::gdi32_32_hatch_lines(GDI32_32_HS_VERTICAL, 10, 9, 20, 2, segs, 4), 0);
}

// --- Clip rectangle (region selection) -----------------------------------

void test_rect_intersect()
{
    Duet32Rect rc = make_rect(0, 0, 100, 50);
    const Duet32Rect clip = make_rect(20, 10, 60, 200);
    EXPECT_EQ(g32::gdi32_32_rect_intersect(&rc, &clip), 1);
    EXPECT_TRUE(rect_is(rc, 20, 10, 60, 50));

    rc = make_rect(0, 0, 10, 10);
    EXPECT_EQ(g32::gdi32_32_rect_intersect(&rc, &clip), 0);

    // Touching edges share no pixel.
    rc = make_rect(60, 10, 80, 20);
    EXPECT_EQ(g32::gdi32_32_rect_intersect(&rc, &clip), 0);

    // An empty clip (a null region) clips everything.
    const Duet32Rect empty = make_rect(0, 0, 0, 0);
    rc = make_rect(-5, -5, 5, 5);
    EXPECT_EQ(g32::gdi32_32_rect_intersect(&rc, &empty), 0);
    EXPECT_EQ(g32::gdi32_32_rect_intersect(nullptr, &clip), 0);
}

void test_clip_line()
{
    int x0 = 0;
    int y0 = 0;
    int x1 = 0;
    int y1 = 0;

    // Wholly inside: untouched.
    x0 = 12, y0 = 12, x1 = 18, y1 = 15;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 1);
    EXPECT_EQ(x0, 12);
    EXPECT_EQ(y0, 12);
    EXPECT_EQ(x1, 18);
    EXPECT_EQ(y1, 15);

    // Horizontal line crossing both sides is cut to the inclusive pixel range.
    x0 = 0, y0 = 15, x1 = 100, y1 = 15;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 1);
    EXPECT_EQ(x0, 10);
    EXPECT_EQ(x1, 19);
    EXPECT_EQ(y0, 15);
    EXPECT_EQ(y1, 15);

    // Vertical, drawn bottom to top: direction is preserved.
    x0 = 12, y0 = 90, x1 = 12, y1 = -40;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 1);
    EXPECT_EQ(y0, 19);
    EXPECT_EQ(y1, 10);
    EXPECT_EQ(x0, 12);
    EXPECT_EQ(x1, 12);

    // The main diagonal of a square clips to its corners.
    x0 = 0, y0 = 0, x1 = 30, y1 = 30;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 1);
    EXPECT_EQ(x0, 10);
    EXPECT_EQ(y0, 10);
    EXPECT_EQ(x1, 19);
    EXPECT_EQ(y1, 19);

    // Trivially outside, and outside by passing a corner.
    x0 = 0, y0 = 0, x1 = 5, y1 = 30;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 0);
    x0 = 0, y0 = 15, x1 = 15, y1 = 0;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 0);

    // Empty clip rect rejects everything.
    x0 = 0, y0 = 0, x1 = 5, y1 = 5;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 0, 0, 0, 0), 0);

    // Coordinates too large to clip arithmetically: bounding-box test only,
    // end points untouched, no overflow (UBSan).
    x0 = INT_MIN, y0 = 15, x1 = INT_MAX, y1 = 15;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 1);
    EXPECT_EQ(x0, INT_MIN);
    EXPECT_EQ(x1, INT_MAX);
    x0 = INT_MIN, y0 = 500, x1 = INT_MAX, y1 = 500;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, 10, 10, 20, 20), 0);

    // A huge clip rect is clamped, not overflowed.
    x0 = -5, y0 = 3, x1 = 5, y1 = 3;
    EXPECT_EQ(g32::gdi32_32_clip_line(&x0, &y0, &x1, &y1, INT_MIN, INT_MIN, INT_MAX, INT_MAX), 1);
    EXPECT_EQ(x0, -5);
    EXPECT_EQ(x1, 5);
}

// --- Region complexity (CombineRgn on rectangular regions) ----------------

void test_rgn_combine()
{
    const Duet32Rect a = make_rect(0, 0, 10, 10);
    const Duet32Rect b = make_rect(5, 5, 15, 15);
    const Duet32Rect inner = make_rect(2, 2, 4, 4);
    const Duet32Rect far_away = make_rect(50, 50, 60, 60);
    const Duet32Rect right_half = make_rect(5, 0, 10, 10);
    const Duet32Rect beside = make_rect(10, 0, 20, 10);
    Duet32Rect out = make_rect(9, 9, 9, 9);

    // RGN_COPY.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_COPY, &a, 0, nullptr, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 10, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_COPY, &a, 1, nullptr, 0, &out), DUET_GDI32_RGN_NULLREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 0, 0));

    // RGN_AND is always exact.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_AND, &a, 0, &b, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 5, 5, 10, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_AND, &a, 0, &far_away, 0, &out), DUET_GDI32_RGN_NULLREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 0, 0));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_AND, &a, 0, &b, 1, &out), DUET_GDI32_RGN_NULLREGION);

    // RGN_OR: exact when the union is a rectangle, COMPLEX + bounding box otherwise.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_OR, &a, 0, &inner, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 10, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_OR, &a, 0, &beside, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 20, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_OR, &a, 0, &b, 0, &out), DUET_GDI32_RGN_COMPLEXREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 15, 15));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_OR, &a, 1, &b, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 5, 5, 15, 15));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_OR, &a, 1, &b, 1, &out), DUET_GDI32_RGN_NULLREGION);

    // RGN_DIFF: a strip cut off one side stays a rectangle.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &a, 0, &right_half, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 5, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &a, 0, &far_away, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 10, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &inner, 0, &a, 0, &out), DUET_GDI32_RGN_NULLREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 0, 0));
    // A hole or a corner bite is not a rectangle: bounding box of what is left.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &a, 0, &inner, 0, &out), DUET_GDI32_RGN_COMPLEXREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 10, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &a, 0, &b, 0, &out), DUET_GDI32_RGN_COMPLEXREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 10, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &a, 1, &b, 0, &out), DUET_GDI32_RGN_NULLREGION);
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_DIFF, &a, 0, &b, 1, &out), DUET_GDI32_RGN_SIMPLEREGION);

    // RGN_XOR.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_XOR, &a, 0, &a, 0, &out), DUET_GDI32_RGN_NULLREGION);
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_XOR, &a, 0, &right_half, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 5, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_XOR, &a, 0, &beside, 0, &out), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 20, 10));
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_XOR, &a, 0, &b, 0, &out), DUET_GDI32_RGN_COMPLEXREGION);
    EXPECT_TRUE(rect_is(out, 0, 0, 15, 15));

    // Bad mode / pointers.
    EXPECT_EQ(g32::gdi32_32_rgn_combine(0, &a, 0, &b, 0, &out), DUET_GDI32_RGN_ERROR);
    EXPECT_EQ(g32::gdi32_32_rgn_combine(6, &a, 0, &b, 0, &out), DUET_GDI32_RGN_ERROR);
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_AND, &a, 0, nullptr, 0, &out), DUET_GDI32_RGN_ERROR);
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_AND, nullptr, 0, &b, 0, &out), DUET_GDI32_RGN_ERROR);
    EXPECT_EQ(g32::gdi32_32_rgn_combine(GDI32_32_RGN_AND, &a, 0, &b, 0, nullptr), DUET_GDI32_RGN_ERROR);
}

// --- Polygon interiors ----------------------------------------------------

// Reference: even-odd point-in-polygon at the pixel centre, in doubles.
bool ref_inside(const Duet32Point* pts, int n, int px, int py)
{
    const double x = px + 0.5;
    const double y = py + 0.5;
    bool inside = false;
    for (int i = 0, j = n - 1; i < n; j = i++)
    {
        const double xi = pts[i].x;
        const double yi = pts[i].y;
        const double xj = pts[j].x;
        const double yj = pts[j].y;
        if ((yi > y) != (yj > y))
        {
            const double xc = xi + (y - yi) * (xj - xi) / (yj - yi);
            if (x >= xc)
                inside = !inside;
        }
    }
    return inside;
}

long long rect_area(const Duet32Rect* rects, int n)
{
    long long area = 0;
    for (int i = 0; i < n; ++i)
        area += static_cast<long long>(rects[i].right - rects[i].left) * (rects[i].bottom - rects[i].top);
    return area;
}

bool rects_cover(const Duet32Rect* rects, int n, int x, int y)
{
    for (int i = 0; i < n; ++i)
    {
        if (x >= rects[i].left && x < rects[i].right && y >= rects[i].top && y < rects[i].bottom)
            return true;
    }
    return false;
}

void test_poly_fill_rectangle_and_l_shape()
{
    Duet32Rect rects[16];

    // An axis-aligned rectangle is one rect, excluding its right / bottom edges.
    const Duet32Point box[4] = {{10, 20}, {50, 20}, {50, 60}, {10, 60}};
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(box, 4, 1, rects, 16), 1);
    EXPECT_TRUE(rect_is(rects[0], 10, 20, 50, 60));
    // Winding direction does not matter under ALTERNATE.
    const Duet32Point box_rev[4] = {{10, 60}, {50, 60}, {50, 20}, {10, 20}};
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(box_rev, 4, 1, rects, 16), 1);
    EXPECT_TRUE(rect_is(rects[0], 10, 20, 50, 60));

    // An L shape is exactly two rects.
    const Duet32Point ell[6] = {{0, 0}, {20, 0}, {20, 10}, {10, 10}, {10, 30}, {0, 30}};
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(ell, 6, 1, rects, 16), 2);
    EXPECT_TRUE(rect_is(rects[0], 0, 0, 20, 10));
    EXPECT_TRUE(rect_is(rects[1], 0, 10, 10, 30));

    // A U shape has two spans per scanline in its upper part.
    const Duet32Point u[8] = {{0, 0}, {10, 0}, {10, 20}, {20, 20}, {20, 0}, {30, 0}, {30, 30}, {0, 30}};
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(u, 8, 1, rects, 16), 3);
    EXPECT_EQ(rect_area(rects, 3), 10 * 20 + 10 * 20 + 30 * 10);
}

void test_poly_fill_exact_matches_reference()
{
    static Duet32Rect rects[256];
    // A triangle, a concave arrow and a self-intersecting bow-tie.
    const Duet32Point tri[3] = {{5, 2}, {60, 25}, {12, 58}};
    const Duet32Point arrow[7] = {{0, 20}, {30, 20}, {30, 5}, {60, 30}, {30, 55}, {30, 40}, {0, 40}};
    const Duet32Point bow[4] = {{0, 0}, {40, 40}, {40, 0}, {0, 40}};
    const struct
    {
        const Duet32Point* pts;
        int n;
    } shapes[3] = {{tri, 3}, {arrow, 7}, {bow, 4}};

    for (const auto& shape : shapes)
    {
        const int count = g32::gdi32_32_poly_fill_rects(shape.pts, shape.n, 1, rects, 256);
        EXPECT_TRUE(count > 0);
        if (count <= 0)
            continue;
        int mismatches = 0;
        for (int y = -2; y < 64; ++y)
        {
            for (int x = -2; x < 64; ++x)
            {
                if (rects_cover(rects, count, x, y) != ref_inside(shape.pts, shape.n, x, y))
                    ++mismatches;
            }
        }
        EXPECT_EQ(mismatches, 0);
    }
}

void test_poly_fill_banding_never_overpaints()
{
    static Duet32Rect exact[256];
    Duet32Rect banded[32];
    const Duet32Point tri[3] = {{0, 0}, {120, 100}, {0, 200}};

    const int n_exact = g32::gdi32_32_poly_fill_rects(tri, 3, 1, exact, 256);
    EXPECT_TRUE(n_exact > 32);
    // Too many rects for a small budget is reported, not truncated.
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(tri, 3, 1, banded, 32), -1);

    // Coarser bands fit, stay inside the exact interior, and lose only slivers.
    const int n_banded = g32::gdi32_32_poly_fill_rects(tri, 3, 8, banded, 32);
    EXPECT_TRUE(n_banded > 0);
    EXPECT_TRUE(n_banded <= 32);
    int outside = 0;
    for (int y = 0; y < 200; ++y)
    {
        for (int x = 0; x < 121; ++x)
        {
            if (rects_cover(banded, n_banded, x, y) && !rects_cover(exact, n_exact, x, y))
                ++outside;
        }
    }
    EXPECT_EQ(outside, 0);
    const long long a_exact = rect_area(exact, n_exact);
    const long long a_banded = rect_area(banded, n_banded);
    EXPECT_TRUE(a_banded <= a_exact);
    EXPECT_TRUE(a_banded * 10 >= a_exact * 8);
}

void test_poly_fill_limits()
{
    Duet32Rect rects[8];
    const Duet32Point line[2] = {{0, 0}, {10, 10}};
    const Duet32Point flat[3] = {{0, 5}, {10, 5}, {20, 5}};
    const Duet32Point huge[3] = {{0, 0}, {INT_MAX, 0}, {0, 10}};
    const Duet32Point tri[3] = {{0, 0}, {10, 0}, {0, 10}};

    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(line, 2, 1, rects, 8), 0);
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(flat, 3, 1, rects, 8), 0);
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(huge, 3, 1, rects, 8), -2);
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(nullptr, 3, 1, rects, 8), -2);
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(tri, 3, 0, rects, 8), -2);
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(tri, 3, 1, nullptr, 8), -2);

    // A comb with more teeth than a scanline may cross fails the scan.
    Duet32Point comb[40];
    for (int i = 0; i < 10; ++i)
    {
        comb[i * 4 + 0] = Duet32Point{i * 10, 0};
        comb[i * 4 + 1] = Duet32Point{i * 10, 50};
        comb[i * 4 + 2] = Duet32Point{i * 10 + 5, 50};
        comb[i * 4 + 3] = Duet32Point{i * 10 + 5, 0};
    }
    static Duet32Rect many[64];
    EXPECT_EQ(g32::gdi32_32_poly_fill_rects(comb, 40, 1, many, 64), -2);

    // The largest in-range triangle scans without overflow (UBSan).
    const Duet32Point big[3] = {{-GDI32_32_COORD_LIMIT, -GDI32_32_COORD_LIMIT},
                                {GDI32_32_COORD_LIMIT, -GDI32_32_COORD_LIMIT + 8},
                                {-GDI32_32_COORD_LIMIT, -GDI32_32_COORD_LIMIT + 16}};
    EXPECT_TRUE(g32::gdi32_32_poly_fill_rects(big, 3, 1, many, 64) > 0);
}

// --- Mapping modes ---------------------------------------------------------

void test_map_modes()
{
    // MM_TEXT and the extent-driven modes are 1:1, y down, origin applied.
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TEXT, 37, 0, 0), 37);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TEXT, 37, 100, 1), 137);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_ISOTROPIC, -5, 10, 1), 5);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_ANISOTROPIC, 12, 0, 0), 12);

    // One inch is 96 device pixels in every fixed-scale mode.
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOMETRIC, 254, 0, 0), 96);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_HIMETRIC, 2540, 0, 0), 96);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOENGLISH, 100, 0, 0), 96);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_HIENGLISH, 1000, 0, 0), 96);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TWIPS, 1440, 0, 0), 96);

    // y points up in those modes, and the viewport origin is added after scaling.
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOENGLISH, 100, 0, 1), -96);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOENGLISH, -100, 300, 1), 396);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOENGLISH, 100, 300, 0), 396);

    // Rounding is to nearest, symmetric about zero.
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TWIPS, 7, 0, 0), 0);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TWIPS, 8, 0, 0), 1);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TWIPS, -8, 0, 0), -1);

    // Device -> logical inverts it.
    EXPECT_EQ(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_TEXT, 137, 100, 1), 37);
    EXPECT_EQ(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_LOMETRIC, 96, 0, 0), 254);
    EXPECT_EQ(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_TWIPS, 96, 0, 0), 1440);
    EXPECT_EQ(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_LOENGLISH, 396, 300, 1), -100);
    EXPECT_EQ(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_LOENGLISH, 396, 300, 0), 100);
    for (int dev = -500; dev <= 500; dev += 37)
    {
        const int lp = g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_HIMETRIC, dev, 11, 1);
        EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_HIMETRIC, lp, 11, 1), dev);
    }

    // Extremes saturate instead of overflowing (UBSan).
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TEXT, INT_MAX, INT_MAX, 0), INT_MAX);
    EXPECT_EQ(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_TEXT, INT_MIN, INT_MIN, 0), INT_MIN);
    EXPECT_TRUE(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOMETRIC, INT_MAX, 0, 0) > 0);
    EXPECT_TRUE(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOMETRIC, INT_MIN, 0, 0) < 0);
    EXPECT_TRUE(g32::gdi32_32_lp_to_dp(DUET_GDI32_MM_LOMETRIC, INT_MIN, 0, 1) > 0);
    EXPECT_TRUE(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_HIMETRIC, INT_MAX, INT_MIN, 1) < 0);
    EXPECT_TRUE(g32::gdi32_32_dp_to_lp(DUET_GDI32_MM_HIMETRIC, INT_MIN, INT_MAX, 0) < 0);

    int num = 0;
    int den = 0;
    EXPECT_EQ(g32::gdi32_32_map_scale(DUET_GDI32_MM_TEXT, &num, &den), 0);
    EXPECT_EQ(num, 1);
    EXPECT_EQ(den, 1);
    EXPECT_EQ(g32::gdi32_32_map_scale(DUET_GDI32_MM_TWIPS, &num, &den), 1);
    EXPECT_EQ(num, 1);
    EXPECT_EQ(den, 15);
    EXPECT_EQ(g32::gdi32_32_map_scale(DUET_GDI32_MM_HIENGLISH, nullptr, nullptr), 1);
}

// The HBRUSH forms a fill call may receive: Microsoft Learn (FillRect) allows
// a system colour index plus one, and the NULL brush paints nothing.
void test_fill_brush_resolution()
{
    unsigned value = 0xAAu;
    EXPECT_EQ(Duet32ResolveFillBrush(reinterpret_cast<const void*>(uintptr_t{6}), &value),
              DUET32_BRUSH_SYSCOLOR);
    EXPECT_EQ(value, 5u); // COLOR_WINDOW
    EXPECT_EQ(Duet32ResolveFillBrush(reinterpret_cast<const void*>(uintptr_t{0x00010005u}), &value),
              DUET32_BRUSH_NONE);
    EXPECT_EQ(Duet32ResolveFillBrush(reinterpret_cast<const void*>(uintptr_t{0xB00000FFu}), &value),
              DUET32_BRUSH_SOLID);
    EXPECT_EQ(value, 0x000000FFu);
    EXPECT_EQ(Duet32ResolveFillBrush(nullptr, &value), DUET32_BRUSH_FOREIGN);
    EXPECT_EQ(value, 0u);
}

} // namespace

int main()
{
    test_fill_brush_resolution();
    test_rop3_named_codes();
    test_rop3_operand_dependence();
    test_dash_patterns();
    test_dash_horizontal_runs();
    test_dash_phase_carries_across_segments();
    test_dash_diagonal_and_limits();
    test_hatch_axis_aligned();
    test_hatch_diagonals_stay_inside();
    test_hatch_limits();
    test_rect_intersect();
    test_clip_line();
    test_rgn_combine();
    test_poly_fill_rectangle_and_l_shape();
    test_poly_fill_exact_matches_reference();
    test_poly_fill_banding_never_overpaints();
    test_poly_fill_limits();
    test_map_modes();
    return duetos_host_test::finish_main("gdi32_32_gap_closures");
}
