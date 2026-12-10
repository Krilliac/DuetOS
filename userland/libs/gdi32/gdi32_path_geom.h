/*
 * gdi32_path_geom.h — freestanding GDI path curve & widening geometry.
 *
 * Pure integer / fixed-point geometry factored out of gdi32.c so it
 * can be exercised by a hosted unit test (tests/host/test_gdi32_path_geom.cpp)
 * without Win32 syscall / handle-pool plumbing — the same split
 * gdi32_fill.h and gdi32_region.h use.
 *
 * Provides:
 *   - GdiArcToBeziers : elliptical arc -> 1..4 cubic Bezier segments
 *                       (pure integer CORDIC atan2/sin/cos, no libm).
 *   - GdiPathFlatten  : adaptive de Casteljau cubic Bezier flattening
 *                       with bounded explicit stack (no deep recursion,
 *                       no >4 KB stack frames / no __chkstk).
 *   - GdiPathWiden    : stroke-ribbon polygon offsetting for open and
 *                       closed subpaths with exact integer isqrt64
 *                       normals, miter joins, miter-limit bevel
 *                       fallback, and flat end-caps.
 *
 * Freestanding: no includes, plain int / long long / unsigned char,
 * all static inline, zero floating-point, zero libc/libm calls.
 */
#pragma once

/* Win32 GetPath point type flags. */
#define GDI_PT_CLOSEFIGURE 0x01u
#define GDI_PT_LINETO 0x02u
#define GDI_PT_BEZIERTO 0x04u
#define GDI_PT_MOVETO 0x06u

/* Coordinate magnitude guaranteed overflow-free across all 64-bit
 * fixed-point intermediates (Q8 flattening, CORDIC scaling, isqrt64
 * normal calculation). Matches GDI_FILL_COORD_LIMIT in gdi32_fill.h. */
#define GDI_PATH_COORD_LIMIT (1 << 20)

/* Default flattening tolerance in Q8 pixels (128 == 0.5 px) and max
 * adaptive subdivision depth (2^6 == 64 segments per cubic Bezier). */
#define GDI_BEZIER_DEFAULT_TOL_Q8 128
#define GDI_BEZIER_MAX_DEPTH 6

/* Default Win32 miter limit (10.0x half-width). */
#define GDI_WIDEN_DEFAULT_MITER_LIMIT 10

/* Angle units for pure-integer CORDIC trig: full circle == 2^30. */
#define GDI_ANGLE_HALF_PI (1LL << 28)
#define GDI_ANGLE_PI (1LL << 29)
#define GDI_ANGLE_FULL (1LL << 30)

/* Q24 fixed-point scale for CORDIC sin/cos results. */
#define GDI_TRIG_SCALE (1LL << 24)
#define GDI_CORDIC_K_Q24 10188014LL
#define GDI_CORDIC_ITERS 24

/* Q16 fixed-point scale for unit normals in GdiPathWiden. */
#define GDI_NORM_SCALE 65536LL

static inline unsigned char GdiPtBaseType(unsigned char t)
{
    return (unsigned char)(t & (unsigned char)(0xFFu ^ GDI_PT_CLOSEFIGURE));
}

static inline int GdiGeomCoordValid(int v)
{
    return v >= -GDI_PATH_COORD_LIMIT && v <= GDI_PATH_COORD_LIMIT;
}

static inline long long GdiGeomAbs64(long long v)
{
    return v < 0 ? -v : v;
}

/* Exact floor(a / b) for b > 0, no signed-shift UB. */
static inline long long GdiGeomFloorDiv(long long a, long long b)
{
    long long q = a / b;
    long long r = a - q * b;
    return (r < 0) ? (q - 1) : q;
}

/* Round-to-nearest division for b > 0 (ties away from zero). */
static inline long long GdiGeomDivRound(long long num, long long den)
{
    if (den <= 0)
        return 0;
    if (num >= 0)
        return (num + den / 2) / den;
    return -((-num + den / 2) / den);
}

/* Exact truncation toward zero of v / 2^s for s in [0, 62], avoiding
 * implementation-defined signed right shifts. */
static inline long long GdiGeomDivPow2(long long v, int s)
{
    if (s <= 0)
        return v;
    if (v >= 0)
        return (long long)((unsigned long long)v >> s);
    return -(long long)((unsigned long long)(-v) >> s);
}

/* Exact integer square root: floor(sqrt(n)) for any 64-bit unsigned n.
 * Restoring bit-by-bit algorithm — 0..32 iterations, no libm. */
static inline unsigned long long GdiGeomIsqrt64(unsigned long long n)
{
    unsigned long long bit = 1ULL << 62;
    unsigned long long res = 0;
    while (bit > n)
        bit >>= 2;
    while (bit != 0)
    {
        if (n >= res + bit)
        {
            n -= res + bit;
            res = (res >> 1) + bit;
        }
        else
        {
            res >>= 1;
        }
        bit >>= 2;
    }
    return res;
}

/* CORDIC atan(2^-i) lookup table in GDI_ANGLE_FULL == 2^30 units:
 * round(atan(2^-i) / (2*pi) * 2^30) for i = 0..23. */
static inline long long GdiCordicAtanEntry(int i)
{
    static const long long kAtanTable[GDI_CORDIC_ITERS] = {
        134217728LL, 79233351LL, 41864727LL, 21251189LL, 10666833LL, 5338616LL, 2669960LL, 1335061LL,
        667541LL,    333772LL,   166886LL,   83443LL,    41722LL,    20861LL,   10430LL,   5215LL,
        2608LL,      1304LL,     652LL,      326LL,      163LL,      81LL,      41LL,      20LL,
    };
    return kAtanTable[i];
}

/* Pure-integer CORDIC sin/cos.
 * Input `angle` is in GDI_ANGLE_FULL == 2^30 units (arbitrary range).
 * Outputs `*out_sin` and `*out_cos` in Q24 ([-GDI_TRIG_SCALE, +GDI_TRIG_SCALE]). */
static inline void GdiGeomSinCos(long long angle, long long* out_sin, long long* out_cos)
{
    angle %= GDI_ANGLE_FULL;
    if (angle >= GDI_ANGLE_PI)
        angle -= GDI_ANGLE_FULL;
    else if (angle < -GDI_ANGLE_PI)
        angle += GDI_ANGLE_FULL;

    int negate = 0;
    if (angle > GDI_ANGLE_HALF_PI)
    {
        angle -= GDI_ANGLE_PI;
        negate = 1;
    }
    else if (angle < -GDI_ANGLE_HALF_PI)
    {
        angle += GDI_ANGLE_PI;
        negate = 1;
    }

    long long x = GDI_CORDIC_K_Q24;
    long long y = 0;
    long long z = angle;
    for (int i = 0; i < GDI_CORDIC_ITERS; ++i)
    {
        long long dx = GdiGeomDivPow2(x, i);
        long long dy = GdiGeomDivPow2(y, i);
        if (z >= 0)
        {
            x -= dy;
            y += dx;
            z -= GdiCordicAtanEntry(i);
        }
        else
        {
            x += dy;
            y -= dx;
            z += GdiCordicAtanEntry(i);
        }
    }

    if (negate)
    {
        x = -x;
        y = -y;
    }
    if (x > GDI_TRIG_SCALE)
        x = GDI_TRIG_SCALE;
    else if (x < -GDI_TRIG_SCALE)
        x = -GDI_TRIG_SCALE;
    if (y > GDI_TRIG_SCALE)
        y = GDI_TRIG_SCALE;
    else if (y < -GDI_TRIG_SCALE)
        y = -GDI_TRIG_SCALE;

    *out_cos = x;
    *out_sin = y;
}

/* Pure-integer CORDIC atan2(y, x).
 * Returns angle in [-GDI_ANGLE_PI, GDI_ANGLE_PI] (GDI_ANGLE_FULL == 2^30). */
static inline long long GdiGeomAtan2(long long y, long long x)
{
    if (x == 0 && y == 0)
        return 0;
    if (x == 0)
        return y > 0 ? GDI_ANGLE_HALF_PI : -GDI_ANGLE_HALF_PI;
    if (y == 0)
        return x > 0 ? 0 : GDI_ANGLE_PI;

    long long vx = x;
    long long vy = y;
    long long base = 0;
    if (x < 0)
    {
        vx = -x;
        vy = -y;
        base = (y >= 0) ? GDI_ANGLE_PI : -GDI_ANGLE_PI;
    }

    /* Normalize magnitude into [2^26, 2^32] so all 24 shifts keep full
     * precision without risking 64-bit overflow during gain growth. */
    long long ay = GdiGeomAbs64(vy);
    long long mag = vx > ay ? vx : ay;
    while (mag > 0 && mag < (1LL << 26))
    {
        vx *= 2;
        vy *= 2;
        mag *= 2;
    }
    while (mag > (1LL << 32))
    {
        vx = GdiGeomDivPow2(vx, 1);
        vy = GdiGeomDivPow2(vy, 1);
        mag = GdiGeomDivPow2(mag, 1);
    }

    long long z = 0;
    for (int i = 0; i < GDI_CORDIC_ITERS; ++i)
    {
        long long dx = GdiGeomDivPow2(vx, i);
        long long dy = GdiGeomDivPow2(vy, i);
        if (vy > 0)
        {
            vx += dy;
            vy -= dx;
            z += GdiCordicAtanEntry(i);
        }
        else
        {
            vx -= dy;
            vy += dx;
            z -= GdiCordicAtanEntry(i);
        }
    }
    return base + z;
}

/* --- Elliptical arc -> 1..4 cubic Bezier segments ----------------------
 *
 * Converts a Win32 Arc / ArcTo bounding rectangle `(left, top, right,
 * bottom)` and radial rays through `(x1, y1)` and `(x2, y2)` into a
 * sequence of 1..4 cubic Bezier segments using the standard
 * `kappa = (4/3) * tan(da / 4)` approximation.
 *
 * `clockwise == 0` follows Win32's default AD_COUNTERCLOCKWISE (screen
 * y-down); `clockwise != 0` sweeps clockwise. If start and end rays
 * coincide, a full 4-segment ellipse is emitted.
 *
 * Writes `1 + 3 * n_segs` points (4, 7, 10, or 13) into `out_x`/`out_y`:
 *   out[0]       = arc start point
 *   out[1+3*k]   = control point 1 of segment k
 *   out[2+3*k]   = control point 2 of segment k
 *   out[3+3*k]   = end point of segment k
 *
 * Returns total point count written, or 0 on degenerate/invalid input or
 * insufficient `out_cap`. */
static inline int GdiArcToBeziers(int left, int top, int right, int bottom, int x1, int y1, int x2, int y2,
                                  int clockwise, int* out_x, int* out_y, int out_cap)
{
    if (!out_x || !out_y || out_cap < 4)
        return 0;
    if (right <= left || bottom <= top)
        return 0;
    if (!GdiGeomCoordValid(left) || !GdiGeomCoordValid(top) || !GdiGeomCoordValid(right) ||
        !GdiGeomCoordValid(bottom) || !GdiGeomCoordValid(x1) || !GdiGeomCoordValid(y1) || !GdiGeomCoordValid(x2) ||
        !GdiGeomCoordValid(y2))
        return 0;

    /* Work in doubled coordinates so odd-sized bounding boxes keep exact
     * half-pixel centres and radii. */
    const long long cx2 = (long long)left + (long long)right;
    const long long cy2 = (long long)top + (long long)bottom;
    const long long rx2 = (long long)right - (long long)left;
    const long long ry2 = (long long)bottom - (long long)top;

    const long long dx1 = 2LL * (long long)x1 - cx2;
    const long long dy1 = 2LL * (long long)y1 - cy2;
    const long long dx2 = 2LL * (long long)x2 - cx2;
    const long long dy2 = 2LL * (long long)y2 - cy2;

    /* Parametric ellipse angle t satisfies:
     *   x(t) = cx + rx * cos(t),  y(t) = cy - ry * sin(t) (y-down screen).
     * Intersecting ray (dx, dy) gives tan(t) = (-dy / ry) / (dx / rx)
     * = (-dy * rx) / (dx * ry). */
    const long long a_start = GdiGeomAtan2(-dy1 * rx2, dx1 * ry2);
    const long long a_end = GdiGeomAtan2(-dy2 * rx2, dx2 * ry2);

    long long sweep = a_end - a_start;
    if (!clockwise)
    {
        while (sweep <= 0)
            sweep += GDI_ANGLE_FULL;
        while (sweep > GDI_ANGLE_FULL)
            sweep -= GDI_ANGLE_FULL;
    }
    else
    {
        while (sweep >= 0)
            sweep -= GDI_ANGLE_FULL;
        while (sweep < -GDI_ANGLE_FULL)
            sweep += GDI_ANGLE_FULL;
    }

    const long long abs_sweep = GdiGeomAbs64(sweep);
    int n_segs = (int)((abs_sweep + GDI_ANGLE_HALF_PI - 1) / GDI_ANGLE_HALF_PI);
    if (n_segs < 1)
        n_segs = 1;
    if (n_segs > 4)
        n_segs = 4;

    const int total_pts = 1 + 3 * n_segs;
    if (total_pts > out_cap)
        return 0;

    const long long scale2 = 2LL * GDI_TRIG_SCALE;
    for (int k = 0; k < n_segs; ++k)
    {
        const long long a0 = a_start + (sweep * (long long)k) / (long long)n_segs;
        const long long a1 = a_start + (sweep * (long long)(k + 1)) / (long long)n_segs;
        const long long da = a1 - a0;

        long long s_q = 0, c_q = 0;
        GdiGeomSinCos(da / 4, &s_q, &c_q);
        const long long kappa_q24 = (c_q != 0) ? ((4LL * s_q * GDI_TRIG_SCALE) / (3LL * c_q)) : 0;

        long long s0 = 0, c0 = 0, s1 = 0, c1 = 0;
        GdiGeomSinCos(a0, &s0, &c0);
        GdiGeomSinCos(a1, &s1, &c1);

        const long long ks0 = (kappa_q24 * s0) / GDI_TRIG_SCALE;
        const long long kc0 = (kappa_q24 * c0) / GDI_TRIG_SCALE;
        const long long ks1 = (kappa_q24 * s1) / GDI_TRIG_SCALE;
        const long long kc1 = (kappa_q24 * c1) / GDI_TRIG_SCALE;

        const long long x0_s = cx2 * GDI_TRIG_SCALE + rx2 * c0;
        const long long y0_s = cy2 * GDI_TRIG_SCALE - ry2 * s0;
        const long long x1_s = x0_s - rx2 * ks0;
        const long long y1_s = y0_s - ry2 * kc0;
        const long long x3_s = cx2 * GDI_TRIG_SCALE + rx2 * c1;
        const long long y3_s = cy2 * GDI_TRIG_SCALE - ry2 * s1;
        const long long x2_s = x3_s + rx2 * ks1;
        const long long y2_s = y3_s + ry2 * kc1;

        if (k == 0)
        {
            out_x[0] = (int)GdiGeomDivRound(x0_s, scale2);
            out_y[0] = (int)GdiGeomDivRound(y0_s, scale2);
        }
        out_x[1 + 3 * k] = (int)GdiGeomDivRound(x1_s, scale2);
        out_y[1 + 3 * k] = (int)GdiGeomDivRound(y1_s, scale2);
        out_x[2 + 3 * k] = (int)GdiGeomDivRound(x2_s, scale2);
        out_y[2 + 3 * k] = (int)GdiGeomDivRound(y2_s, scale2);
        out_x[3 + 3 * k] = (int)GdiGeomDivRound(x3_s, scale2);
        out_y[3 + 3 * k] = (int)GdiGeomDivRound(y3_s, scale2);
    }

    if (abs_sweep == GDI_ANGLE_FULL)
    {
        out_x[3 * n_segs] = out_x[0];
        out_y[3 * n_segs] = out_y[0];
    }
    return total_pts;
}

/* --- Adaptive cubic Bezier de Casteljau flattening --------------------- */

typedef struct
{
    long long x0, y0;
    long long x1, y1;
    long long x2, y2;
    long long x3, y3;
    int depth;
} GdiBezierSeg;

static inline int GdiBezierIsFlatQ8(const GdiBezierSeg* s, long long tol_q8)
{
    const long long dx = s->x3 - s->x0;
    const long long dy = s->y3 - s->y0;
    const unsigned long long len_sq = (unsigned long long)(dx * dx) + (unsigned long long)(dy * dy);

    if (len_sq == 0)
    {
        /* Coincident endpoints: check direct control-point distance. */
        return GdiGeomAbs64(s->x1 - s->x0) <= tol_q8 && GdiGeomAbs64(s->y1 - s->y0) <= tol_q8 &&
               GdiGeomAbs64(s->x2 - s->x0) <= tol_q8 && GdiGeomAbs64(s->y2 - s->y0) <= tol_q8;
    }

    const long long len = (long long)GdiGeomIsqrt64(len_sq);
    const long long tol_len = tol_q8 * len;

    /* Perpendicular distance of P1 and P2 from chord P0->P3. */
    const long long c1 = (s->x1 - s->x0) * dy - (s->y1 - s->y0) * dx;
    const long long c2 = (s->x2 - s->x0) * dy - (s->y2 - s->y0) * dx;
    if (GdiGeomAbs64(c1) > tol_len || GdiGeomAbs64(c2) > tol_len)
        return 0;

    /* Also ensure control points do not overshoot past the chord ends
     * (catches collinear fold-backs / cusps). */
    const long long p1 = (s->x1 - s->x0) * dx + (s->y1 - s->y0) * dy;
    const long long p2 = (s->x2 - s->x0) * dx + (s->y2 - s->y0) * dy;
    const long long len_sq_s = (long long)len_sq;
    if (p1 < -tol_len || p1 > len_sq_s + tol_len)
        return 0;
    if (p2 < -tol_len || p2 > len_sq_s + tol_len)
        return 0;
    return 1;
}

/* Flatten one cubic Bezier (P0, P1, P2, P3) into PT_LINETO points in
 * `out_x`/`out_y`/`out_types`, starting at `*io_count`. Does NOT emit P0
 * (already present in the output path); always ends with exact P3.
 * Preserves `close_flag` on the final emitted point.
 * Returns 1 on success, 0 if output capacity would be exceeded. */
static inline int GdiFlattenCubic(int x0, int y0, int x1, int y1, int x2, int y2, int x3, int y3, int close_flag,
                                  int tol_q8, int* out_x, int* out_y, unsigned char* out_types, int out_cap,
                                  int* io_count)
{
    if (!GdiGeomCoordValid(x0) || !GdiGeomCoordValid(y0) || !GdiGeomCoordValid(x1) || !GdiGeomCoordValid(y1) ||
        !GdiGeomCoordValid(x2) || !GdiGeomCoordValid(y2) || !GdiGeomCoordValid(x3) || !GdiGeomCoordValid(y3))
        return 0;

    /* Bounded explicit LIFO stack: depth <= GDI_BEZIER_MAX_DEPTH (6) needs
     * at most 7 entries (~576 bytes — well below the 4 KB __chkstk limit). */
    GdiBezierSeg stack[GDI_BEZIER_MAX_DEPTH + 1];
    int sp = 0;

    if (tol_q8 <= 0)
        tol_q8 = GDI_BEZIER_DEFAULT_TOL_Q8;

    stack[0].x0 = (long long)x0 * 256LL;
    stack[0].y0 = (long long)y0 * 256LL;
    stack[0].x1 = (long long)x1 * 256LL;
    stack[0].y1 = (long long)y1 * 256LL;
    stack[0].x2 = (long long)x2 * 256LL;
    stack[0].y2 = (long long)y2 * 256LL;
    stack[0].x3 = (long long)x3 * 256LL;
    stack[0].y3 = (long long)y3 * 256LL;
    stack[0].depth = 0;
    sp = 1;

    while (sp > 0)
    {
        GdiBezierSeg cur = stack[--sp];
        if (cur.depth >= GDI_BEZIER_MAX_DEPTH || GdiBezierIsFlatQ8(&cur, (long long)tol_q8))
        {
            if (*io_count >= out_cap)
                return 0;
            out_x[*io_count] = (int)GdiGeomDivRound(cur.x3, 256LL);
            out_y[*io_count] = (int)GdiGeomDivRound(cur.y3, 256LL);
            out_types[*io_count] = (unsigned char)GDI_PT_LINETO;
            ++(*io_count);
            continue;
        }

        /* de Casteljau midpoint split in Q8 fixed-point. */
        const long long x01 = GdiGeomDivRound(cur.x0 + cur.x1, 2LL);
        const long long y01 = GdiGeomDivRound(cur.y0 + cur.y1, 2LL);
        const long long x12 = GdiGeomDivRound(cur.x1 + cur.x2, 2LL);
        const long long y12 = GdiGeomDivRound(cur.y1 + cur.y2, 2LL);
        const long long x23 = GdiGeomDivRound(cur.x2 + cur.x3, 2LL);
        const long long y23 = GdiGeomDivRound(cur.y2 + cur.y3, 2LL);

        const long long x012 = GdiGeomDivRound(x01 + x12, 2LL);
        const long long y012 = GdiGeomDivRound(y01 + y12, 2LL);
        const long long x123 = GdiGeomDivRound(x12 + x23, 2LL);
        const long long y123 = GdiGeomDivRound(y12 + y23, 2LL);

        const long long xm = GdiGeomDivRound(x012 + x123, 2LL);
        const long long ym = GdiGeomDivRound(y012 + y123, 2LL);

        /* Push right half first so left half is popped & emitted first. */
        stack[sp].x0 = xm;
        stack[sp].y0 = ym;
        stack[sp].x1 = x123;
        stack[sp].y1 = y123;
        stack[sp].x2 = x23;
        stack[sp].y2 = y23;
        stack[sp].x3 = cur.x3;
        stack[sp].y3 = cur.y3;
        stack[sp].depth = cur.depth + 1;
        ++sp;

        stack[sp].x0 = cur.x0;
        stack[sp].y0 = cur.y0;
        stack[sp].x1 = x01;
        stack[sp].y1 = y01;
        stack[sp].x2 = x012;
        stack[sp].y2 = y012;
        stack[sp].x3 = xm;
        stack[sp].y3 = ym;
        stack[sp].depth = cur.depth + 1;
        ++sp;
    }

    if (close_flag && *io_count > 0)
        out_types[*io_count - 1] |= (unsigned char)GDI_PT_CLOSEFIGURE;
    return 1;
}

/* Flatten an entire path (`in_x`, `in_y`, `in_types`, `in_count`) into
 * caller-provided output arrays (`out_x`, `out_y`, `out_types`, `out_cap`).
 * Output arrays must NOT alias input arrays; on failure (malformed Bezier
 * triple, out-of-range coord, or capacity overflow) returns 0 and leaves
 * input untouched.
 *
 * Returns 1 on success and writes the flattened point count to `*out_count`. */
static inline int GdiPathFlatten(const int* in_x, const int* in_y, const unsigned char* in_types, int in_count,
                                 int tol_q8, int* out_x, int* out_y, unsigned char* out_types, int out_cap,
                                 int* out_count)
{
    if (!out_count)
        return 0;
    *out_count = 0;
    if (in_count < 0 || out_cap < 0)
        return 0;
    if (in_count == 0)
        return 1;
    if (!in_x || !in_y || !in_types || !out_x || !out_y || !out_types)
        return 0;

    int oc = 0;
    int i = 0;
    while (i < in_count)
    {
        if (!GdiGeomCoordValid(in_x[i]) || !GdiGeomCoordValid(in_y[i]))
            return 0;

        const unsigned char base = GdiPtBaseType(in_types[i]);
        if (base == GDI_PT_MOVETO || base == GDI_PT_LINETO)
        {
            if (oc >= out_cap)
                return 0;
            out_x[oc] = in_x[i];
            out_y[oc] = in_y[i];
            out_types[oc] = in_types[i];
            ++oc;
            ++i;
        }
        else if (base == GDI_PT_BEZIERTO)
        {
            /* Must have a preceding anchor point and 3 consecutive PT_BEZIERTO
             * points. */
            if (oc == 0 || i + 2 >= in_count)
                return 0;
            if (GdiPtBaseType(in_types[i + 1]) != GDI_PT_BEZIERTO || GdiPtBaseType(in_types[i + 2]) != GDI_PT_BEZIERTO)
                return 0;
            if (!GdiGeomCoordValid(in_x[i + 1]) || !GdiGeomCoordValid(in_y[i + 1]) || !GdiGeomCoordValid(in_x[i + 2]) ||
                !GdiGeomCoordValid(in_y[i + 2]))
                return 0;

            const int p0x = out_x[oc - 1];
            const int p0y = out_y[oc - 1];
            const int close_flag = (in_types[i + 2] & GDI_PT_CLOSEFIGURE) ? 1 : 0;
            if (!GdiFlattenCubic(p0x, p0y, in_x[i], in_y[i], in_x[i + 1], in_y[i + 1], in_x[i + 2], in_y[i + 2],
                                 close_flag, tol_q8, out_x, out_y, out_types, out_cap, &oc))
                return 0;
            i += 3;
        }
        else
        {
            return 0;
        }
    }

    *out_count = oc;
    return 1;
}

/* --- Stroke-ribbon polygon offsetting (WidenPath) ---------------------- */

/* Compute unit tangent (tx, ty) and left normal (nlx, nly) in Q16
 * (GDI_NORM_SCALE == 65536) for segment (x0, y0) -> (x1, y1).
 * In y-down screen coordinates, left normal is (ty, -tx) and right normal
 * is (-ty, tx). Returns 0 if the segment is zero-length. */
static inline int GdiWidenSegFrame(int x0, int y0, int x1, int y1, long long* tx, long long* ty, long long* nlx,
                                   long long* nly)
{
    const long long dx = (long long)x1 - (long long)x0;
    const long long dy = (long long)y1 - (long long)y0;
    if (dx == 0 && dy == 0)
        return 0;

    /* Scale by 256 before squaring so short segments (e.g. length 1..3)
     * preserve accurate angle precision under integer isqrt64. */
    const long long dx256 = dx * 256LL;
    const long long dy256 = dy * 256LL;
    const unsigned long long len_sq = (unsigned long long)(dx256 * dx256) + (unsigned long long)(dy256 * dy256);
    const long long len256 = (long long)GdiGeomIsqrt64(len_sq);
    if (len256 <= 0)
        return 0;

    const long long utx = (dx256 * GDI_NORM_SCALE) / len256;
    const long long uty = (dy256 * GDI_NORM_SCALE) / len256;
    *tx = utx;
    *ty = uty;
    *nlx = uty;
    *nly = -utx;
    return 1;
}

/* Emit one vertex at (px, py) + (ox_q8, oy_q8) / 256 using half-up
 * floor(v + 0.5) rounding so even and odd pen widths both produce exact
 * `pen_width` thickness on axis-aligned segments. */
static inline int GdiWidenEmitPt(int px, int py, long long ox_q8, long long oy_q8, unsigned char type, int* out_x,
                                 int* out_y, unsigned char* out_types, int out_cap, int* io_count)
{
    if (*io_count >= out_cap)
        return 0;
    out_x[*io_count] = (int)GdiGeomFloorDiv((long long)px * 256LL + ox_q8 + 128LL, 256LL);
    out_y[*io_count] = (int)GdiGeomFloorDiv((long long)py * 256LL + oy_q8 + 128LL, 256LL);
    out_types[*io_count] = type;
    ++(*io_count);
    return 1;
}

/* Emit a miter join (or 2-point bevel fallback) at vertex (px, py)
 * between incoming segment tangent/normal (t0, n0) and outgoing segment
 * tangent/normal (t1, n1).
 *
 * `side == 0` -> left side (walking forward along the subpath);
 * `side == 1` -> right side (walking backward along the subpath, so a
 *                bevel emits the n1 corner before the n0 corner).
 * `first_type` is GDI_PT_MOVETO for the very first point of a loop, else
 * GDI_PT_LINETO. */
static inline int GdiWidenEmitJoin(int px, int py, long long t0x, long long t0y, long long n0x, long long n0y,
                                   long long t1x, long long t1y, long long n1x, long long n1y, long long hw_q8,
                                   long long miter_limit, int side, unsigned char first_type, int* out_x, int* out_y,
                                   unsigned char* out_types, int out_cap, int* io_count)
{
    const long long dot = (n0x * n1x + n0y * n1y) / GDI_NORM_SCALE;
    const long long denom = GDI_NORM_SCALE + dot;
    const long long cross = t0x * t1y - t0y * t1x;
    const int is_outer = (side == 0) ? (cross > 0) : (cross < 0);

    int use_miter = 0;
    if (denom > 0)
    {
        if (is_outer)
        {
            /* Miter length / half-width = sqrt(2 / (1 + dot)) <= miter_limit
             * <=> denom * miter_limit^2 >= 2 * GDI_NORM_SCALE. */
            if (denom * miter_limit * miter_limit >= 2LL * GDI_NORM_SCALE)
                use_miter = 1;
        }
        else
        {
            /* Inner/reflex corner: keep crisp miter up to ~120 deg turn
             * (covers 90 deg L-joins cleanly); bevel sharp hairpins so the
             * inner corner never shoots a backwards spike. */
            if (denom >= GDI_NORM_SCALE / 2LL)
                use_miter = 1;
        }
    }

    if (use_miter)
    {
        const long long mx_q8 = (hw_q8 * (n0x + n1x)) / denom;
        const long long my_q8 = (hw_q8 * (n0y + n1y)) / denom;
        return GdiWidenEmitPt(px, py, mx_q8, my_q8, first_type, out_x, out_y, out_types, out_cap, io_count);
    }

    /* Bevel fallback: emit the two offset endpoints in traversal order. */
    const long long ax_q8 = (hw_q8 * (side == 0 ? n0x : n1x)) / GDI_NORM_SCALE;
    const long long ay_q8 = (hw_q8 * (side == 0 ? n0y : n1y)) / GDI_NORM_SCALE;
    const long long bx_q8 = (hw_q8 * (side == 0 ? n1x : n0x)) / GDI_NORM_SCALE;
    const long long by_q8 = (hw_q8 * (side == 0 ? n1y : n0y)) / GDI_NORM_SCALE;
    if (!GdiWidenEmitPt(px, py, ax_q8, ay_q8, first_type, out_x, out_y, out_types, out_cap, io_count))
        return 0;
    return GdiWidenEmitPt(px, py, bx_q8, by_q8, (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap,
                          io_count);
}

/* Emit a pen_width x pen_width axis-aligned closed square centred at
 * (px, py) for a degenerate single-point closed subpath. */
static inline int GdiWidenEmitDotSquare(int px, int py, long long hw_q8, int* out_x, int* out_y,
                                        unsigned char* out_types, int out_cap, int* io_count)
{
    if (!GdiWidenEmitPt(px, py, -hw_q8, -hw_q8, (unsigned char)GDI_PT_MOVETO, out_x, out_y, out_types, out_cap,
                        io_count))
        return 0;
    if (!GdiWidenEmitPt(px, py, hw_q8, -hw_q8, (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap,
                        io_count))
        return 0;
    if (!GdiWidenEmitPt(px, py, hw_q8, hw_q8, (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap, io_count))
        return 0;
    return GdiWidenEmitPt(px, py, -hw_q8, hw_q8, (unsigned char)(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE), out_x, out_y,
                          out_types, out_cap, io_count);
}

/* Helpers to iterate consecutive-deduplicated vertices inside [start, end)
 * without allocating a temporary vertex array on the stack. */
static inline int GdiWidenNextDistinct(const int* xs, const int* ys, int start, int end, int cur, int closed)
{
    const int n = end - start;
    if (n <= 1)
        return -1;
    const int cx = xs[cur];
    const int cy = ys[cur];
    if (!closed)
    {
        for (int i = cur + 1; i < end; ++i)
        {
            if (xs[i] != cx || ys[i] != cy)
                return i;
        }
        return -1;
    }
    for (int step = 1; step < n; ++step)
    {
        const int i = start + ((cur - start + step) % n);
        if (xs[i] != cx || ys[i] != cy)
            return i;
    }
    return -1;
}

static inline int GdiWidenPrevDistinct(const int* xs, const int* ys, int start, int end, int cur, int closed)
{
    const int n = end - start;
    if (n <= 1)
        return -1;
    const int cx = xs[cur];
    const int cy = ys[cur];
    if (!closed)
    {
        for (int i = cur - 1; i >= start; --i)
        {
            if (xs[i] != cx || ys[i] != cy)
                return i;
        }
        return -1;
    }
    for (int step = 1; step < n; ++step)
    {
        const int i = start + ((cur - start + n - step) % n);
        if (xs[i] != cx || ys[i] != cy)
            return i;
    }
    return -1;
}

/* Widen one open subpath [start, end) into a single closed outline ribbon. */
static inline int GdiWidenOpenSubpath(const int* xs, const int* ys, int start, int end, long long hw_q8,
                                      long long miter_limit, int* out_x, int* out_y, unsigned char* out_types,
                                      int out_cap, int* io_count)
{
    const int orig_count = end - start;
    while (start + 1 < end && xs[start] == xs[start + 1] && ys[start] == ys[start + 1])
        ++start;
    const int first = start;
    const int second = GdiWidenNextDistinct(xs, ys, start, end, first, 0);
    if (second < 0)
    {
        /* Open subpath with zero non-degenerate segments. If it had >= 2
         * coincident points, emit a pen_width x pen_width dot; a bare
         * single MoveTo draws nothing. */
        if (orig_count >= 2)
            return GdiWidenEmitDotSquare(xs[first], ys[first], hw_q8, out_x, out_y, out_types, out_cap, io_count);
        return 1;
    }

    /* Find the last distinct vertex index (canonical first occurrence of
     * the final coordinate run). */
    int last = first;
    for (int cur = second; cur >= 0; cur = GdiWidenNextDistinct(xs, ys, start, end, cur, 0))
        last = cur;

    /* Start cap (left side of first segment). */
    long long t0x = 0, t0y = 0, nl0x = 0, nl0y = 0;
    if (!GdiWidenSegFrame(xs[first], ys[first], xs[second], ys[second], &t0x, &t0y, &nl0x, &nl0y))
        return 1;
    if (!GdiWidenEmitPt(xs[first], ys[first], (hw_q8 * nl0x) / GDI_NORM_SCALE, (hw_q8 * nl0y) / GDI_NORM_SCALE,
                        (unsigned char)GDI_PT_MOVETO, out_x, out_y, out_types, out_cap, io_count))
        return 0;

    /* Forward walk: left-side joins for interior vertices. */
    int prev = first;
    int cur = second;
    while (cur != last)
    {
        const int next = GdiWidenNextDistinct(xs, ys, start, end, cur, 0);
        if (next < 0)
            break;
        long long t1x = 0, t1y = 0, nl1x = 0, nl1y = 0;
        if (!GdiWidenSegFrame(xs[cur], ys[cur], xs[next], ys[next], &t1x, &t1y, &nl1x, &nl1y))
            break;
        if (!GdiWidenEmitJoin(xs[cur], ys[cur], t0x, t0y, nl0x, nl0y, t1x, t1y, nl1x, nl1y, hw_q8, miter_limit, 0,
                              (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap, io_count))
            return 0;
        t0x = t1x;
        t0y = t1y;
        nl0x = nl1x;
        nl0y = nl1y;
        prev = cur;
        cur = next;
    }

    /* End cap at `last`: left corner then right corner (butt cap). */
    if (!GdiWidenEmitPt(xs[last], ys[last], (hw_q8 * nl0x) / GDI_NORM_SCALE, (hw_q8 * nl0y) / GDI_NORM_SCALE,
                        (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap, io_count))
        return 0;
    if (!GdiWidenEmitPt(xs[last], ys[last], (hw_q8 * (-nl0x)) / GDI_NORM_SCALE, (hw_q8 * (-nl0y)) / GDI_NORM_SCALE,
                        (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap, io_count))
        return 0;

    /* Backward walk: right-side joins from `prev` back to `second`. */
    cur = prev;
    int next = last;
    while (cur != first)
    {
        const int before = GdiWidenPrevDistinct(xs, ys, start, end, cur, 0);
        if (before < 0)
            break;
        long long tb_x = 0, tb_y = 0, nlb_x = 0, nlb_y = 0;
        long long tn_x = 0, tn_y = 0, nln_x = 0, nln_y = 0;
        if (GdiWidenSegFrame(xs[before], ys[before], xs[cur], ys[cur], &tb_x, &tb_y, &nlb_x, &nlb_y) &&
            GdiWidenSegFrame(xs[cur], ys[cur], xs[next], ys[next], &tn_x, &tn_y, &nln_x, &nln_y))
        {
            if (!GdiWidenEmitJoin(xs[cur], ys[cur], tb_x, tb_y, -nlb_x, -nlb_y, tn_x, tn_y, -nln_x, -nln_y, hw_q8,
                                  miter_limit, 1, (unsigned char)GDI_PT_LINETO, out_x, out_y, out_types, out_cap,
                                  io_count))
                return 0;
        }
        next = cur;
        cur = before;
    }

    /* Return to start cap right corner and close the ribbon figure. */
    if (!GdiWidenSegFrame(xs[first], ys[first], xs[second], ys[second], &t0x, &t0y, &nl0x, &nl0y))
        return 1;
    return GdiWidenEmitPt(xs[first], ys[first], (hw_q8 * (-nl0x)) / GDI_NORM_SCALE, (hw_q8 * (-nl0y)) / GDI_NORM_SCALE,
                          (unsigned char)(GDI_PT_LINETO | GDI_PT_CLOSEFIGURE), out_x, out_y, out_types, out_cap,
                          io_count);
}

/* Widen one closed subpath [start, end) into two closed loops (left side
 * walked forward + right side walked backward) so the two loops carry
 * opposite winding and fill as a hollow stroke frame under both ALTERNATE
 * and WINDING fill rules. */
static inline int GdiWidenClosedSubpath(const int* xs, const int* ys, int start, int end, long long hw_q8,
                                        long long miter_limit, int* out_x, int* out_y, unsigned char* out_types,
                                        int out_cap, int* io_count)
{
    /* Trim trailing duplicates that coincide with the starting vertex. */
    while (end - start > 1 && xs[end - 1] == xs[start] && ys[end - 1] == ys[start])
        --end;

    /* Count distinct consecutive vertices around the cycle. */
    int distinct = 0;
    int last_x = 0, last_y = 0;
    for (int i = start; i < end; ++i)
    {
        if (distinct == 0 || xs[i] != last_x || ys[i] != last_y)
        {
            last_x = xs[i];
            last_y = ys[i];
            ++distinct;
        }
    }

    if (distinct <= 1)
        return GdiWidenEmitDotSquare(xs[start], ys[start], hw_q8, out_x, out_y, out_types, out_cap, io_count);

    if (distinct == 2)
    {
        /* A closed 2-vertex back-and-forth segment widens cleanly as an
         * open segment ribbon rather than two zero-area slivers. */
        return GdiWidenOpenSubpath(xs, ys, start, end, hw_q8, miter_limit, out_x, out_y, out_types, out_cap, io_count);
    }

    /* Loop 1: left offset boundary (walked forward). */
    const int loop1_start = *io_count;
    int first_emitted = 0;
    for (int i = start; i < end; ++i)
    {
        if (i > start && xs[i] == xs[i - 1] && ys[i] == ys[i - 1])
            continue;
        const int p = GdiWidenPrevDistinct(xs, ys, start, end, i, 1);
        const int nx = GdiWidenNextDistinct(xs, ys, start, end, i, 1);
        if (p < 0 || nx < 0)
            continue;
        long long t0x = 0, t0y = 0, nl0x = 0, nl0y = 0;
        long long t1x = 0, t1y = 0, nl1x = 0, nl1y = 0;
        if (!GdiWidenSegFrame(xs[p], ys[p], xs[i], ys[i], &t0x, &t0y, &nl0x, &nl0y))
            continue;
        if (!GdiWidenSegFrame(xs[i], ys[i], xs[nx], ys[nx], &t1x, &t1y, &nl1x, &nl1y))
            continue;
        const unsigned char ft = first_emitted ? (unsigned char)GDI_PT_LINETO : (unsigned char)GDI_PT_MOVETO;
        if (!GdiWidenEmitJoin(xs[i], ys[i], t0x, t0y, nl0x, nl0y, t1x, t1y, nl1x, nl1y, hw_q8, miter_limit, 0, ft,
                              out_x, out_y, out_types, out_cap, io_count))
            return 0;
        first_emitted = 1;
    }
    if (*io_count > loop1_start)
        out_types[*io_count - 1] |= (unsigned char)GDI_PT_CLOSEFIGURE;

    /* Loop 2: right offset boundary (walked backward for opposite winding). */
    const int loop2_start = *io_count;
    first_emitted = 0;
    for (int i = end - 1; i >= start; --i)
    {
        if (i > start && xs[i] == xs[i - 1] && ys[i] == ys[i - 1])
            continue;
        const int p = GdiWidenPrevDistinct(xs, ys, start, end, i, 1);
        const int nx = GdiWidenNextDistinct(xs, ys, start, end, i, 1);
        if (p < 0 || nx < 0)
            continue;
        long long t0x = 0, t0y = 0, nl0x = 0, nl0y = 0;
        long long t1x = 0, t1y = 0, nl1x = 0, nl1y = 0;
        if (!GdiWidenSegFrame(xs[p], ys[p], xs[i], ys[i], &t0x, &t0y, &nl0x, &nl0y))
            continue;
        if (!GdiWidenSegFrame(xs[i], ys[i], xs[nx], ys[nx], &t1x, &t1y, &nl1x, &nl1y))
            continue;
        const unsigned char ft = first_emitted ? (unsigned char)GDI_PT_LINETO : (unsigned char)GDI_PT_MOVETO;
        if (!GdiWidenEmitJoin(xs[i], ys[i], t0x, t0y, -nl0x, -nl0y, t1x, t1y, -nl1x, -nl1y, hw_q8, miter_limit, 1, ft,
                              out_x, out_y, out_types, out_cap, io_count))
            return 0;
        first_emitted = 1;
    }
    if (*io_count > loop2_start)
        out_types[*io_count - 1] |= (unsigned char)GDI_PT_CLOSEFIGURE;

    return 1;
}

/* Widen a flattened path (`in_x`, `in_y`, `in_types`, `in_count`) by
 * `pen_width` pixels (values <= 0 clamp to 1) with `miter_limit` (values
 * <= 0 default to GDI_WIDEN_DEFAULT_MITER_LIMIT == 10).
 *
 * Output arrays must NOT alias input arrays. Fails closed (returns 0) on
 * unflattened PT_BEZIERTO points, out-of-range coordinates, or capacity
 * overflow without touching the input.
 *
 * Returns 1 on success and writes the widened point count to `*out_count`. */
static inline int GdiPathWiden(const int* in_x, const int* in_y, const unsigned char* in_types, int in_count,
                               int pen_width, int miter_limit, int* out_x, int* out_y, unsigned char* out_types,
                               int out_cap, int* out_count)
{
    if (!out_count)
        return 0;
    *out_count = 0;
    if (in_count < 0 || out_cap < 0)
        return 0;
    if (in_count == 0)
        return 1;
    if (!in_x || !in_y || !in_types || !out_x || !out_y || !out_types)
        return 0;

    if (pen_width <= 0)
        pen_width = 1;
    if (pen_width > GDI_PATH_COORD_LIMIT)
        return 0;
    if (miter_limit <= 0)
        miter_limit = GDI_WIDEN_DEFAULT_MITER_LIMIT;
    if (miter_limit > 1000)
        miter_limit = 1000;

    /* Validate all points & reject unflattened curves before writing. */
    for (int i = 0; i < in_count; ++i)
    {
        if (!GdiGeomCoordValid(in_x[i]) || !GdiGeomCoordValid(in_y[i]))
            return 0;
        const unsigned char base = GdiPtBaseType(in_types[i]);
        if (base != GDI_PT_MOVETO && base != GDI_PT_LINETO)
            return 0;
    }

    const long long hw_q8 = (long long)pen_width * 128LL;
    int oc = 0;
    int s = 0;
    while (s < in_count)
    {
        int e = s + 1;
        while (e < in_count && GdiPtBaseType(in_types[e]) != GDI_PT_MOVETO)
            ++e;

        const int is_closed = (in_types[e - 1] & GDI_PT_CLOSEFIGURE) ? 1 : 0;
        int ok;
        if (is_closed)
            ok = GdiWidenClosedSubpath(in_x, in_y, s, e, hw_q8, (long long)miter_limit, out_x, out_y, out_types,
                                       out_cap, &oc);
        else
            ok = GdiWidenOpenSubpath(in_x, in_y, s, e, hw_q8, (long long)miter_limit, out_x, out_y, out_types, out_cap,
                                     &oc);
        if (!ok)
            return 0;
        s = e;
    }

    *out_count = oc;
    return 1;
}
