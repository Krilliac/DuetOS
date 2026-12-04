// test_gdi32_path_geom.cpp — hosted unit test for GDI curve paths,
// FlattenPath, Arc-to-Bezier conversion, and WidenPath geometry.
//
// Covers: userland/libs/gdi32/gdi32_path_geom.h — freestanding pure
// integer / fixed-point geometry used by gdi32.c. Also cross-checks
// widened closed paths against userland/libs/gdi32/gdi32_fill.h under
// both ALTERNATE and WINDING fill rules.

#include "host_test_helper.h"

#include <cmath>

#include "../../userland/libs/gdi32/gdi32_fill.h"
#include "../../userland/libs/gdi32/gdi32_path_geom.h"

using namespace duetos_host_test;

namespace
{

constexpr double kPi = 3.14159265358979323846;

// Evaluate cubic Bezier (P0, P1, P2, P3) at parameter t in [0, 1].
void EvalCubic(double x0, double y0, double x1, double y1, double x2, double y2, double x3, double y3, double t,
               double* ox, double* oy)
{
    const double u = 1.0 - t;
    const double b0 = u * u * u;
    const double b1 = 3.0 * u * u * t;
    const double b2 = 3.0 * u * t * t;
    const double b3 = t * t * t;
    *ox = b0 * x0 + b1 * x1 + b2 * x2 + b3 * x3;
    *oy = b0 * y0 + b1 * y1 + b2 * y2 + b3 * y3;
}

// Approximate minimum distance from point (px, py) to cubic Bezier by
// dense sampling (sufficient for sub-pixel oracle verification).
double MinDistToCubic(double x0, double y0, double x1, double y1, double x2, double y2, double x3, double y3, double px,
                      double py)
{
    double best = 1e30;
    for (int i = 0; i <= 256; ++i)
    {
        double cx = 0.0;
        double cy = 0.0;
        EvalCubic(x0, y0, x1, y1, x2, y2, x3, y3, static_cast<double>(i) / 256.0, &cx, &cy);
        const double d = std::hypot(px - cx, py - cy);
        if (d < best)
        {
            best = d;
        }
    }
    return best;
}

struct SimpleSpanBag
{
    int y[512];
    int x0[512];
    int x1[512];
    int count;
};

void CollectSpan(void* ctx, int y, int x0, int x1)
{
    auto* bag = static_cast<SimpleSpanBag*>(ctx);
    if (bag->count < 512)
    {
        bag->y[bag->count] = y;
        bag->x0[bag->count] = x0;
        bag->x1[bag->count] = x1;
        ++bag->count;
    }
}

bool BagHasPixel(const SimpleSpanBag* bag, int px, int py)
{
    for (int i = 0; i < bag->count; ++i)
    {
        if (bag->y[i] == py && px >= bag->x0[i] && px < bag->x1[i])
        {
            return true;
        }
    }
    return false;
}

// Reconstruct sub_start[] from PT_MOVETO flags so widened paths can be
// fed straight into GdiFillPathSpans.
int ExtractSubstarts(const unsigned char* types, int n, int* sub_start, int max_subs)
{
    int sc = 0;
    for (int i = 0; i < n; ++i)
    {
        if ((GdiPtBaseType(types[i]) == GDI_PT_MOVETO || sc == 0) && sc < max_subs)
        {
            sub_start[sc++] = i;
        }
    }
    return sc;
}

} // namespace

int main()
{
    // --- Integer math primitives (isqrt64 + CORDIC trig) ---------------
    {
        EXPECT_EQ(GdiGeomIsqrt64(0), 0ULL);
        EXPECT_EQ(GdiGeomIsqrt64(1), 1ULL);
        EXPECT_EQ(GdiGeomIsqrt64(3), 1ULL);
        EXPECT_EQ(GdiGeomIsqrt64(4), 2ULL);
        EXPECT_EQ(GdiGeomIsqrt64(15), 3ULL);
        EXPECT_EQ(GdiGeomIsqrt64(16), 4ULL);
        EXPECT_EQ(GdiGeomIsqrt64(1000000000000ULL), 1000000ULL);
        EXPECT_EQ(GdiGeomIsqrt64(0xFFFFFFFFFFFFFFFFULL), 0xFFFFFFFFULL);

        // Check CORDIC sin/cos across 16 angles around the full circle.
        for (int k = 0; k < 16; ++k)
        {
            const long long ang = (GDI_ANGLE_FULL * static_cast<long long>(k)) / 16LL;
            long long s_q24 = 0;
            long long c_q24 = 0;
            GdiGeomSinCos(ang, &s_q24, &c_q24);
            const double rad = 2.0 * kPi * static_cast<double>(k) / 16.0;
            const double got_s = static_cast<double>(s_q24) / static_cast<double>(GDI_TRIG_SCALE);
            const double got_c = static_cast<double>(c_q24) / static_cast<double>(GDI_TRIG_SCALE);
            EXPECT_TRUE(std::fabs(got_s - std::sin(rad)) < 1e-5);
            EXPECT_TRUE(std::fabs(got_c - std::cos(rad)) < 1e-5);
        }

        // Check CORDIC atan2 across all 4 quadrants.
        const int test_dx[8] = {100, 100, 0, -100, -100, -100, 0, 100};
        const int test_dy[8] = {0, 100, 100, 100, 0, -100, -100, -100};
        for (int i = 0; i < 8; ++i)
        {
            const long long got = GdiGeomAtan2(test_dy[i], test_dx[i]);
            const double got_rad = (static_cast<double>(got) / static_cast<double>(GDI_ANGLE_FULL)) * 2.0 * kPi;
            const double want_rad = std::atan2(static_cast<double>(test_dy[i]), static_cast<double>(test_dx[i]));
            double diff = std::fabs(got_rad - want_rad);
            if (diff > kPi)
            {
                diff = 2.0 * kPi - diff;
            }
            EXPECT_TRUE(diff < 1e-4);
        }
    }

    // --- Cubic Bezier flattening: straight-line stays minimal ----------
    {
        const int in_x[4] = {0, 33, 66, 100};
        const int in_y[4] = {20, 20, 20, 20};
        const unsigned char in_t[4] = {GDI_PT_MOVETO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO};

        int out_x[64];
        int out_y[64];
        unsigned char out_t[64];
        int out_n = 0;
        EXPECT_EQ(GdiPathFlatten(in_x, in_y, in_t, 4, GDI_BEZIER_DEFAULT_TOL_Q8, out_x, out_y, out_t, 64, &out_n), 1);
        EXPECT_EQ(out_n, 2);
        ASSERT_TRUE(out_n == 2);
        EXPECT_EQ(out_x[0], 0);
        EXPECT_EQ(out_y[0], 20);
        EXPECT_EQ(out_t[0], GDI_PT_MOVETO);
        EXPECT_EQ(out_x[1], 100);
        EXPECT_EQ(out_y[1], 20);
        EXPECT_EQ(out_t[1], GDI_PT_LINETO);
    }

    // --- Cubic Bezier flattening: curved arch accuracy + close flag ----
    {
        // Symmetric cubic arch: P0=(0,100), P1=(0,0), P2=(100,0), P3=(100,100).
        // Exact midpoint at t=0.5 is (50, 25).
        const int in_x[4] = {0, 0, 100, 100};
        const int in_y[4] = {100, 0, 0, 100};
        const unsigned char in_t[4] = {GDI_PT_MOVETO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO,
                                       static_cast<unsigned char>(GDI_PT_BEZIERTO | GDI_PT_CLOSEFIGURE)};

        int out_x[128];
        int out_y[128];
        unsigned char out_t[128];
        int out_n = 0;
        EXPECT_EQ(GdiPathFlatten(in_x, in_y, in_t, 4, GDI_BEZIER_DEFAULT_TOL_Q8, out_x, out_y, out_t, 128, &out_n), 1);
        EXPECT_TRUE(out_n >= 9);
        ASSERT_TRUE(out_n >= 3);

        // Start & end points preserved exactly.
        EXPECT_EQ(out_x[0], 0);
        EXPECT_EQ(out_y[0], 100);
        EXPECT_EQ(out_t[0], GDI_PT_MOVETO);
        EXPECT_EQ(out_x[out_n - 1], 100);
        EXPECT_EQ(out_y[out_n - 1], 100);
        EXPECT_EQ(out_t[out_n - 1], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));

        // All interior points are plain PT_LINETO (no PT_BEZIERTO, no premature
        // PT_CLOSEFIGURE) and every emitted vertex lies within 1px of the curve.
        bool saw_midpoint = false;
        for (int i = 1; i < out_n; ++i)
        {
            if (i < out_n - 1)
            {
                EXPECT_EQ(out_t[i], GDI_PT_LINETO);
            }
            const double d = MinDistToCubic(0, 100, 0, 0, 100, 0, 100, 100, out_x[i], out_y[i]);
            EXPECT_TRUE(d <= 1.0);
            if (std::abs(out_x[i] - 50) <= 1 && std::abs(out_y[i] - 25) <= 1)
            {
                saw_midpoint = true;
            }
        }
        EXPECT_TRUE(saw_midpoint);
    }

    // --- Cubic Bezier flattening: coincident-endpoint loop -------------
    {
        const int in_x[4] = {50, 0, 100, 50};
        const int in_y[4] = {50, 0, 0, 50};
        const unsigned char in_t[4] = {GDI_PT_MOVETO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO};
        int out_x[128];
        int out_y[128];
        unsigned char out_t[128];
        int out_n = 0;
        EXPECT_EQ(GdiPathFlatten(in_x, in_y, in_t, 4, GDI_BEZIER_DEFAULT_TOL_Q8, out_x, out_y, out_t, 128, &out_n), 1);
        EXPECT_TRUE(out_n > 4);
        EXPECT_EQ(out_x[0], 50);
        EXPECT_EQ(out_y[0], 50);
        EXPECT_EQ(out_x[out_n - 1], 50);
        EXPECT_EQ(out_y[out_n - 1], 50);
    }

    // --- Cubic Bezier flattening: overflow & malformed input fail closed ---
    {
        int in_x[4] = {0, 0, 100, 100};
        int in_y[4] = {100, 0, 0, 100};
        unsigned char in_t[4] = {GDI_PT_MOVETO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO};

        int out_x[4];
        int out_y[4];
        unsigned char out_t[4];
        int out_n = 99;
        // Too small to hold the subdivided curve.
        EXPECT_EQ(GdiPathFlatten(in_x, in_y, in_t, 4, GDI_BEZIER_DEFAULT_TOL_Q8, out_x, out_y, out_t, 4, &out_n), 0);
        // Input untouched.
        EXPECT_EQ(in_x[0], 0);
        EXPECT_EQ(in_x[3], 100);
        EXPECT_EQ(in_t[1], GDI_PT_BEZIERTO);

        // Truncated Bezier (only 2 PT_BEZIERTO points instead of 3).
        EXPECT_EQ(GdiPathFlatten(in_x, in_y, in_t, 3, GDI_BEZIER_DEFAULT_TOL_Q8, out_x, out_y, out_t, 4, &out_n), 0);

        // Orphan PT_BEZIERTO without preceding PT_MOVETO.
        const unsigned char bad_t[3] = {GDI_PT_BEZIERTO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO};
        EXPECT_EQ(GdiPathFlatten(in_x, in_y, bad_t, 3, GDI_BEZIER_DEFAULT_TOL_Q8, out_x, out_y, out_t, 4, &out_n), 0);
    }

    // --- Elliptical arc conversion: quarter, half, full, non-circular --
    {
        int ax[13];
        int ay[13];

        // (a) Quarter arc: circle centered at (100,100), R=50, CCW from 3 o'clock to 12 o'clock.
        const int nq = GdiArcToBeziers(50, 50, 150, 150, 150, 100, 100, 50, 0, ax, ay, 13);
        EXPECT_EQ(nq, 4);
        ASSERT_TRUE(nq == 4);
        EXPECT_EQ(ax[0], 150);
        EXPECT_EQ(ay[0], 100);
        EXPECT_EQ(ax[3], 100);
        EXPECT_EQ(ay[3], 50);
        // Midpoint of the cubic should sit at (100 + 50*sqrt(2)/2, 100 - 50*sqrt(2)/2) ~= (135.36, 64.64).
        double mx = 0.0;
        double my = 0.0;
        EvalCubic(ax[0], ay[0], ax[1], ay[1], ax[2], ay[2], ax[3], ay[3], 0.5, &mx, &my);
        EXPECT_TRUE(std::fabs(mx - (100.0 + 50.0 * std::sqrt(0.5))) < 1.0);
        EXPECT_TRUE(std::fabs(my - (100.0 - 50.0 * std::sqrt(0.5))) < 1.0);

        // (b) Half arc: 3 o'clock -> 9 o'clock CCW passes through 12 o'clock (100, 50).
        const int nh = GdiArcToBeziers(50, 50, 150, 150, 150, 100, 50, 100, 0, ax, ay, 13);
        EXPECT_EQ(nh, 7);
        ASSERT_TRUE(nh == 7);
        EXPECT_EQ(ax[0], 150);
        EXPECT_EQ(ay[0], 100);
        EXPECT_EQ(ax[3], 100);
        EXPECT_EQ(ay[3], 50);
        EXPECT_EQ(ax[6], 50);
        EXPECT_EQ(ay[6], 100);

        // Same endpoints clockwise passes through 6 o'clock (100, 150).
        const int nh_cw = GdiArcToBeziers(50, 50, 150, 150, 150, 100, 50, 100, 1, ax, ay, 13);
        EXPECT_EQ(nh_cw, 7);
        ASSERT_TRUE(nh_cw == 7);
        EXPECT_EQ(ax[3], 100);
        EXPECT_EQ(ay[3], 150);

        // (c) Full circle: start ray == end ray -> 4 cubic segments (13 points).
        const int nf = GdiArcToBeziers(50, 50, 150, 150, 150, 100, 150, 100, 0, ax, ay, 13);
        EXPECT_EQ(nf, 13);
        ASSERT_TRUE(nf == 13);
        EXPECT_EQ(ax[0], 150);
        EXPECT_EQ(ay[0], 100);
        EXPECT_EQ(ax[12], 150);
        EXPECT_EQ(ay[12], 100);
        // Flatten full circle and verify every vertex lies on R=50 within 1.5px.
        unsigned char ft[13];
        ft[0] = GDI_PT_MOVETO;
        for (int i = 1; i < 13; ++i)
        {
            ft[i] = GDI_PT_BEZIERTO;
        }
        int fx[256];
        int fy[256];
        unsigned char fout_t[256];
        int fn = 0;
        EXPECT_EQ(GdiPathFlatten(ax, ay, ft, 13, GDI_BEZIER_DEFAULT_TOL_Q8, fx, fy, fout_t, 256, &fn), 1);
        EXPECT_TRUE(fn >= 17);
        for (int i = 0; i < fn; ++i)
        {
            const double r = std::hypot(static_cast<double>(fx[i] - 100), static_cast<double>(fy[i] - 100));
            EXPECT_TRUE(std::fabs(r - 50.0) <= 1.5);
        }

        // (d) Non-circular ellipse (rx=100, ry=50, center=(100,100)):
        // radial ray toward top-right corner (200, 50) has slope dy/dx = -0.5;
        // ellipse intersection must satisfy (x-100)^2/100^2 + (y-100)^2/50^2 ~= 1
        // and lie along the exact radial ray (x-100) == 2*(100-y).
        const int ne = GdiArcToBeziers(0, 50, 200, 150, 200, 50, 100, 50, 0, ax, ay, 13);
        EXPECT_EQ(ne, 4);
        ASSERT_TRUE(ne == 4);
        const double ex = static_cast<double>(ax[0] - 100);
        const double ey = static_cast<double>(ay[0] - 100);
        const double ellipse_eq = (ex * ex) / (100.0 * 100.0) + (ey * ey) / (50.0 * 50.0);
        EXPECT_TRUE(std::fabs(ellipse_eq - 1.0) < 0.05);
        EXPECT_TRUE(std::fabs(ex - 2.0 * (-ey)) <= 2.0);

        // (e) Degenerate / inverted rects and undersized buffer rejected cleanly.
        EXPECT_EQ(GdiArcToBeziers(100, 50, 100, 150, 100, 50, 100, 150, 0, ax, ay, 13), 0);
        EXPECT_EQ(GdiArcToBeziers(150, 50, 50, 150, 100, 50, 100, 150, 0, ax, ay, 13), 0);
        EXPECT_EQ(GdiArcToBeziers(50, 150, 150, 50, 100, 50, 100, 150, 0, ax, ay, 13), 0);
        EXPECT_EQ(GdiArcToBeziers(50, 50, 150, 150, 150, 100, 150, 100, 0, ax, ay, 8), 0);
        EXPECT_EQ(GdiArcToBeziers(50, 50, 150, 150, 150, 100, 100, 50, 0, nullptr, ay, 13), 0);
    }

    // --- WidenPath: horizontal, vertical, diagonal open segments -------
    {
        // Horizontal segment: even width 10, odd width 5, width 1.
        const int hx[2] = {10, 90};
        const int hy[2] = {50, 50};
        const unsigned char ht[2] = {GDI_PT_MOVETO, GDI_PT_LINETO};
        const int widths[3] = {10, 5, 1};
        for (int w : widths)
        {
            int ox[32];
            int oy[32];
            unsigned char ot[32];
            int on = 0;
            EXPECT_EQ(GdiPathWiden(hx, hy, ht, 2, w, 0, ox, oy, ot, 32, &on), 1);
            EXPECT_EQ(on, 4);
            ASSERT_TRUE(on == 4);
            EXPECT_EQ(ot[0], GDI_PT_MOVETO);
            EXPECT_EQ(ot[3], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));

            int minx = ox[0], maxx = ox[0], miny = oy[0], maxy = oy[0];
            for (int i = 1; i < on; ++i)
            {
                if (ox[i] < minx)
                    minx = ox[i];
                if (ox[i] > maxx)
                    maxx = ox[i];
                if (oy[i] < miny)
                    miny = oy[i];
                if (oy[i] > maxy)
                    maxy = oy[i];
            }
            EXPECT_EQ(minx, 10);
            EXPECT_EQ(maxx, 90);
            EXPECT_EQ(maxy - miny, w);
        }

        // Vertical segment: width 8.
        const int vx[2] = {40, 40};
        const int vy[2] = {20, 120};
        int ox[32];
        int oy[32];
        unsigned char ot[32];
        int on = 0;
        EXPECT_EQ(GdiPathWiden(vx, vy, ht, 2, 8, 0, ox, oy, ot, 32, &on), 1);
        EXPECT_EQ(on, 4);
        ASSERT_TRUE(on == 4);
        int minx = ox[0], maxx = ox[0], miny = oy[0], maxy = oy[0];
        for (int i = 1; i < on; ++i)
        {
            if (ox[i] < minx)
                minx = ox[i];
            if (ox[i] > maxx)
                maxx = ox[i];
            if (oy[i] < miny)
                miny = oy[i];
            if (oy[i] > maxy)
                maxy = oy[i];
        }
        EXPECT_EQ(maxx - minx, 8);
        EXPECT_EQ(miny, 20);
        EXPECT_EQ(maxy, 120);

        // Diagonal 45-degree segment: (0,0) -> (100,100), width 14 ->
        // offset +/- (5, -5), perpendicular width ~= 14.14.
        const int dx[2] = {0, 100};
        const int dy[2] = {0, 100};
        EXPECT_EQ(GdiPathWiden(dx, dy, ht, 2, 14, 0, ox, oy, ot, 32, &on), 1);
        EXPECT_EQ(on, 4);
        ASSERT_TRUE(on == 4);
        const double perp_dist = std::hypot(static_cast<double>(ox[0] - ox[3]), static_cast<double>(oy[0] - oy[3]));
        EXPECT_TRUE(std::fabs(perp_dist - 14.0) <= 1.5);
    }

    // --- WidenPath: 90-degree L-join -----------------------------------
    {
        const int lx[3] = {10, 60, 60};
        const int ly[3] = {50, 50, 100};
        const unsigned char lt[3] = {GDI_PT_MOVETO, GDI_PT_LINETO, GDI_PT_LINETO};
        int ox[32];
        int oy[32];
        unsigned char ot[32];
        int on = 0;
        EXPECT_EQ(GdiPathWiden(lx, ly, lt, 3, 10, 0, ox, oy, ot, 32, &on), 1);
        EXPECT_EQ(on, 6);
        ASSERT_TRUE(on == 6);
        // Expected L-ribbon vertices:
        // (10,45) -> (65,45) -> (65,100) -> (55,100) -> (55,55) -> (10,55)
        EXPECT_EQ(ox[0], 10);
        EXPECT_EQ(oy[0], 45);
        EXPECT_EQ(ox[1], 65);
        EXPECT_EQ(oy[1], 45);
        EXPECT_EQ(ox[2], 65);
        EXPECT_EQ(oy[2], 100);
        EXPECT_EQ(ox[3], 55);
        EXPECT_EQ(oy[3], 100);
        EXPECT_EQ(ox[4], 55);
        EXPECT_EQ(oy[4], 55);
        EXPECT_EQ(ox[5], 10);
        EXPECT_EQ(oy[5], 55);
        EXPECT_EQ(ot[5], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));
    }

    // --- WidenPath: acute hairpin triggers miter-limit bevel fallback --
    {
        // Very sharp ~2.3 degree hairpin at (100, 50): miter ratio would
        // exceed 40x half-width (> default miter limit 10), so bevel must
        // engage and keep every vertex near the corner.
        const int ax[3] = {0, 100, 0};
        const int ay[3] = {50, 50, 54};
        const unsigned char at[3] = {GDI_PT_MOVETO, GDI_PT_LINETO, GDI_PT_LINETO};
        int ox[32];
        int oy[32];
        unsigned char ot[32];
        int on = 0;
        EXPECT_EQ(GdiPathWiden(ax, ay, at, 3, 10, 10, ox, oy, ot, 32, &on), 1);
        // Bevel adds extra vertices compared to a simple 6-point miter join.
        EXPECT_TRUE(on >= 7);
        for (int i = 0; i < on; ++i)
        {
            // Without bevel, miter would shoot past x = 250; bevel keeps x <= 115.
            EXPECT_TRUE(ox[i] >= -15 && ox[i] <= 115);
            EXPECT_TRUE(oy[i] >= 35 && oy[i] <= 70);
        }
        EXPECT_EQ(ot[0], GDI_PT_MOVETO);
        EXPECT_EQ(ot[on - 1], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));
    }

    // --- WidenPath: closed rectangle -> outer + inner loops + FillPath -
    {
        const int rx[4] = {20, 80, 80, 20};
        const int ry[4] = {20, 20, 80, 80};
        const unsigned char rt[4] = {GDI_PT_MOVETO, GDI_PT_LINETO, GDI_PT_LINETO,
                                     static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE)};
        int ox[64];
        int oy[64];
        unsigned char ot[64];
        int on = 0;
        EXPECT_EQ(GdiPathWiden(rx, ry, rt, 4, 10, 0, ox, oy, ot, 64, &on), 1);
        EXPECT_EQ(on, 8);
        ASSERT_TRUE(on == 8);

        // Two distinct closed subpaths: [0..3] outer, [4..7] inner.
        EXPECT_EQ(ot[0], GDI_PT_MOVETO);
        EXPECT_EQ(ot[3], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));
        EXPECT_EQ(ot[4], GDI_PT_MOVETO);
        EXPECT_EQ(ot[7], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));

        // Feed widened rectangle directly into GdiFillPathSpans under BOTH
        // ALTERNATE and WINDING fill rules: center (50,50) MUST be hollow,
        // stroke border (e.g. (20,50), (50,20), (80,50), (50,80)) MUST be
        // solid, and exterior (10,50) MUST be empty!
        int subs[8];
        const int sc = ExtractSubstarts(ot, on, subs, 8);
        EXPECT_EQ(sc, 2);
        const int modes[2] = {GDI_FILL_ALTERNATE, GDI_FILL_WINDING};
        for (int m : modes)
        {
            GdiFillEdge work[32];
            SimpleSpanBag bag{};
            const int spans = GdiFillPathSpans(ox, oy, on, subs, sc, m, work, 32, CollectSpan, &bag);
            EXPECT_TRUE(spans > 0);
            EXPECT_FALSE(BagHasPixel(&bag, 50, 50)); // hollow center
            EXPECT_FALSE(BagHasPixel(&bag, 10, 50)); // outside left
            EXPECT_TRUE(BagHasPixel(&bag, 17, 50));  // left stroke wall [15..25)
            EXPECT_TRUE(BagHasPixel(&bag, 82, 50));  // right stroke wall [75..85)
            EXPECT_TRUE(BagHasPixel(&bag, 50, 17));  // top stroke wall [15..25)
            EXPECT_TRUE(BagHasPixel(&bag, 50, 82));  // bottom stroke wall [75..85)
        }
    }

    // --- WidenPath: degenerate inputs & capacity overflow fail closed --
    {
        // Duplicate vertices skipped without divide-by-zero.
        const int dup_x[5] = {10, 10, 60, 60, 60};
        const int dup_y[5] = {50, 50, 50, 50, 50};
        const unsigned char dup_t[5] = {GDI_PT_MOVETO, GDI_PT_LINETO, GDI_PT_LINETO, GDI_PT_LINETO, GDI_PT_LINETO};
        int ox[32];
        int oy[32];
        unsigned char ot[32];
        int on = 0;
        EXPECT_EQ(GdiPathWiden(dup_x, dup_y, dup_t, 5, 6, 0, ox, oy, ot, 32, &on), 1);
        EXPECT_EQ(on, 4);

        // Single-point closed figure produces a pen_width x pen_width square.
        const int dot_x[1] = {40};
        const int dot_y[1] = {40};
        const unsigned char dot_t[1] = {static_cast<unsigned char>(GDI_PT_MOVETO | GDI_PT_CLOSEFIGURE)};
        EXPECT_EQ(GdiPathWiden(dot_x, dot_y, dot_t, 1, 8, 0, ox, oy, ot, 32, &on), 1);
        EXPECT_EQ(on, 4);
        EXPECT_EQ(ox[1] - ox[0], 8);
        EXPECT_EQ(oy[2] - oy[1], 8);

        // Unflattened PT_BEZIERTO rejected cleanly.
        const int bx[4] = {0, 10, 20, 30};
        const int by[4] = {0, 20, 20, 0};
        const unsigned char bt[4] = {GDI_PT_MOVETO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO};
        EXPECT_EQ(GdiPathWiden(bx, by, bt, 4, 4, 0, ox, oy, ot, 32, &on), 0);

        // Capacity overflow fails closed without corrupting input.
        int rx[4] = {20, 80, 80, 20};
        int ry[4] = {20, 20, 80, 80};
        unsigned char rt[4] = {GDI_PT_MOVETO, GDI_PT_LINETO, GDI_PT_LINETO,
                               static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE)};
        EXPECT_EQ(GdiPathWiden(rx, ry, rt, 4, 10, 0, ox, oy, ot, 6, &on), 0);
        EXPECT_EQ(rx[0], 20);
        EXPECT_EQ(rx[1], 80);

        // Direct GdiFlattenCubic rejects extreme coordinates fail-closed (no Q8 overflow UB).
        int fx[16];
        int fy[16];
        unsigned char ft[16];
        int fcnt = 0;
        EXPECT_EQ(GdiFlattenCubic(-2147483647 - 1, 0, 2147483647, 0, 0, 2147483647, 0, -2147483647 - 1, 0,
                                  GDI_BEZIER_DEFAULT_TOL_Q8, fx, fy, ft, 16, &fcnt),
                  0);
        EXPECT_EQ(fcnt, 0);

        // Huge miter_limit is clamped cleanly (no 64-bit multiplication overflow UB).
        const int hx[3] = {0, 100, 0};
        const int hy[3] = {50, 50, 54};
        const unsigned char ht[3] = {GDI_PT_MOVETO, GDI_PT_LINETO, GDI_PT_LINETO};
        EXPECT_EQ(GdiPathWiden(hx, hy, ht, 3, 10, 100000000, ox, oy, ot, 32, &on), 1);
        EXPECT_TRUE(on >= 6);
    }

    // --- End-to-end pipeline: Arc -> Flatten -> Widen ------------------
    {
        int ax[13];
        int ay[13];
        const int na = GdiArcToBeziers(20, 20, 120, 120, 120, 70, 70, 20, 0, ax, ay, 13);
        ASSERT_TRUE(na == 4);
        unsigned char at[4] = {GDI_PT_MOVETO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO, GDI_PT_BEZIERTO};

        int fx[128];
        int fy[128];
        unsigned char ft[128];
        int fn = 0;
        EXPECT_EQ(GdiPathFlatten(ax, ay, at, na, GDI_BEZIER_DEFAULT_TOL_Q8, fx, fy, ft, 128, &fn), 1);
        EXPECT_TRUE(fn >= 5);

        int wx[256];
        int wy[256];
        unsigned char wt[256];
        int wn = 0;
        EXPECT_EQ(GdiPathWiden(fx, fy, ft, fn, 6, 0, wx, wy, wt, 256, &wn), 1);
        EXPECT_TRUE(wn >= 2 * fn);
        EXPECT_EQ(wt[0], GDI_PT_MOVETO);
        EXPECT_EQ(wt[wn - 1], static_cast<unsigned char>(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE));
    }

    return finish_main("gdi32_path_geom");
}
