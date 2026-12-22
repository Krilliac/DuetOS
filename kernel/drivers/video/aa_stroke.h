#pragma once

#include "drivers/video/framebuffer.h" // AaIsqrtU64
#include "util/types.h"

/*
 * DuetOS -- anti-aliased stroke rasterisers: straight lines of any
 * thickness and circular arcs.
 *
 * Both work the same way. A stroke is the set of points within half its
 * thickness of a centre line (a segment, or an arc of a circle). A pixel's
 * coverage is how far its centre sits inside that set, ramping from 0 to
 * full over one pixel: coverage = clamp(thickness / 2 + 0.5 - distance).
 * That is the rule the rounded-rect and circle helpers in framebuffer.h
 * already use, so every primitive has the same edge.
 *
 * Integer only (Q8 distances, Q16 / Q24 unit vectors, 64-bit products): the
 * kernel is built without FPU instructions, and these run on every compose.
 *
 * Each rasteriser reports the pixels it touches through `plot(x, y, cov)`,
 * `cov` in 1..255, at most once per pixel per call, always inside
 * [0, clip_w) x [0, clip_h). It visits only pixels near the stroke (a few
 * per step along a line; the ring span of each row for an arc), never the
 * whole bounding box.
 *
 * Pure functions, no state, no kernel dependencies beyond this header's
 * includes: any context, and the hosted tests call them directly.
 * `framebuffer.cpp` supplies the `plot` that blends into the surface.
 */

namespace duetos::drivers::video
{

/// Thickest stroke the rasterisers draw; larger requests are clamped.
inline constexpr u32 kAaMaxStrokeThickness = 64;

/// A line with an endpoint further than this from the origin is not drawn.
/// It bounds the 64-bit products below, and no surface is near this size;
/// endpoints merely off-screen are fine and are clipped.
inline constexpr i32 kAaMaxLineCoord = 1 << 20;

/// Stroke the segment (x0, y0)-(x1, y1), `thickness` pixels across, with
/// round caps.
///
/// The centre line runs through the pixel centres of the endpoints for an
/// odd thickness. An even thickness has no centre pixel; its centre line is
/// moved half a pixel up and left, which is where a `thickness`-square
/// stamp centred the old way sat, so even strokes keep their position and
/// stay crisp when axis-aligned.
template <typename Plot>
void AaStrokeLine(i32 x0, i32 y0, i32 x1, i32 y1, u32 thickness, i32 clip_w, i32 clip_h, Plot&& plot)
{
    if (thickness == 0U || clip_w <= 0 || clip_h <= 0)
    {
        return;
    }
    if (thickness > kAaMaxStrokeThickness)
    {
        thickness = kAaMaxStrokeThickness;
    }
    if (x0 < -kAaMaxLineCoord || x0 > kAaMaxLineCoord || y0 < -kAaMaxLineCoord || y0 > kAaMaxLineCoord ||
        x1 < -kAaMaxLineCoord || x1 > kAaMaxLineCoord || y1 < -kAaMaxLineCoord || y1 > kAaMaxLineCoord)
    {
        return;
    }

    const i64 dx = static_cast<i64>(x1) - x0;
    const i64 dy = static_cast<i64>(y1) - y0;
    const u64 len_sq = static_cast<u64>(dx * dx + dy * dy);
    const bool is_point = (len_sq == 0ULL);
    const i64 len_q8 = static_cast<i64>(AaIsqrtU64(len_sq << 16));

    // Unit vector along the segment, Q24. Both components carry the same
    // rounding of `len_q8`, so the direction is exact and only the scale is
    // off, by under one part in ten thousand.
    const i64 ux_q24 = is_point ? 0 : (dx * (1LL << 32)) / len_q8;
    const i64 uy_q24 = is_point ? 0 : (dy * (1LL << 32)) / len_q8;

    // Pixel positions are doubled so the half-pixel shift is an integer.
    const i64 even_shift = ((thickness & 1U) == 0U) ? 1 : 0;
    const i64 ax2 = 2 * static_cast<i64>(x0) - even_shift;
    const i64 ay2 = 2 * static_cast<i64>(y0) - even_shift;
    const i64 bx2 = 2 * static_cast<i64>(x1) - even_shift;
    const i64 by2 = 2 * static_cast<i64>(y1) - even_shift;

    // Distance at which coverage reaches zero: half the thickness plus the
    // half-pixel ramp.
    const i64 band_q8 = static_cast<i64>(thickness) * 128 + 128;
    const i64 band_px = (band_q8 + 255) >> 8;

    // Walk the major axis; look at a short run of the minor axis each step.
    const bool steep = ((dy < 0) ? -dy : dy) > ((dx < 0) ? -dx : dx);
    const i64 m0 = steep ? y0 : x0;
    const i64 n0 = steep ? x0 : y0;
    const i64 m1 = steep ? y1 : x1;
    const i64 n1 = steep ? x1 : y1;
    const i64 clip_m = steep ? clip_h : clip_w;
    const i64 clip_n = steep ? clip_w : clip_h;
    const i64 m_lo = (m0 < m1) ? m0 : m1;
    const i64 m_hi = (m0 < m1) ? m1 : m0;
    const i64 n_at_lo = (m0 < m1) ? n0 : n1;
    const i64 n_at_hi = (m0 < m1) ? n1 : n0;
    const i64 grad_q16 = (m1 == m0) ? 0 : ((n1 - n0) * 65536) / (m1 - m0);

    // The body is at most band * sqrt(2) from the centre along the minor
    // axis (363 / 256 > sqrt 2); two more pixels cover rounding and the
    // half-pixel shift. A round cap reaches `cap_reach` around its endpoint.
    const i64 body_reach = ((band_q8 * 363) >> 16) + 2;
    const i64 cap_reach = band_px + 1;

    i64 m_begin = m_lo - cap_reach;
    i64 m_end = m_hi + cap_reach;
    if (m_begin < 0)
    {
        m_begin = 0;
    }
    if (m_end > clip_m - 1)
    {
        m_end = clip_m - 1;
    }

    for (i64 m = m_begin; m <= m_end; ++m)
    {
        const i64 centre = n0 + ((grad_q16 * (m - m0) + 32768) >> 16);
        i64 n_begin = centre - body_reach;
        i64 n_end = centre + body_reach;
        if (m <= m_lo + cap_reach)
        {
            if (n_at_lo - cap_reach < n_begin)
            {
                n_begin = n_at_lo - cap_reach;
            }
            if (n_at_lo + cap_reach > n_end)
            {
                n_end = n_at_lo + cap_reach;
            }
        }
        if (m >= m_hi - cap_reach)
        {
            if (n_at_hi - cap_reach < n_begin)
            {
                n_begin = n_at_hi - cap_reach;
            }
            if (n_at_hi + cap_reach > n_end)
            {
                n_end = n_at_hi + cap_reach;
            }
        }
        if (n_begin < 0)
        {
            n_begin = 0;
        }
        if (n_end > clip_n - 1)
        {
            n_end = clip_n - 1;
        }
        for (i64 n = n_begin; n <= n_end; ++n)
        {
            const i64 px = steep ? n : m;
            const i64 py = steep ? m : n;
            const i64 rx = 2 * px - ax2;
            const i64 ry = 2 * py - ay2;
            // Q24 times doubled pixels is Q25; >> 17 leaves Q8 pixels.
            const i64 along_q8 = (ux_q24 * rx + uy_q24 * ry) >> 17;
            i64 dist_q8 = 0;
            if (is_point || along_q8 < 0)
            {
                // Before the start: distance to the start point.
                dist_q8 = static_cast<i64>(AaIsqrtU64(static_cast<u64>(rx * rx + ry * ry) << 14));
            }
            else if (along_q8 > len_q8)
            {
                const i64 ex = 2 * px - bx2;
                const i64 ey = 2 * py - by2;
                dist_q8 = static_cast<i64>(AaIsqrtU64(static_cast<u64>(ex * ex + ey * ey) << 14));
            }
            else
            {
                const i64 cross = ux_q24 * ry - uy_q24 * rx;
                dist_q8 = ((cross < 0) ? -cross : cross) >> 17;
            }
            if (dist_q8 >= band_q8)
            {
                continue;
            }
            const i64 inside_q8 = band_q8 - dist_q8;
            const u8 cov = (inside_q8 >= 256) ? static_cast<u8>(255) : static_cast<u8>((inside_q8 * 255 + 128) >> 8);
            if (cov != 0U)
            {
                plot(static_cast<i32>(px), static_cast<i32>(py), cov);
            }
        }
    }
}

/// Q16.16 sine of whole degrees 0..90: `round(sin(d) * 65536)`.
inline constexpr i32 kAaSinDegQ16[91] = {
    0,     1144,  2287,  3430,  4572,  5712,  6850,  7987,  9121,  10252, 11380, 12505, 13626, 14742, 15855, 16962,
    18064, 19161, 20252, 21336, 22415, 23486, 24550, 25607, 26656, 27697, 28729, 29753, 30767, 31772, 32768, 33754,
    34729, 35693, 36647, 37590, 38521, 39441, 40348, 41243, 42126, 42995, 43852, 44695, 45525, 46341, 47143, 47930,
    48703, 49461, 50203, 50931, 51643, 52339, 53020, 53684, 54332, 54963, 55578, 56175, 56756, 57319, 57865, 58393,
    58903, 59396, 59870, 60326, 60764, 61183, 61584, 61966, 62328, 62672, 62997, 63303, 63589, 63856, 64104, 64332,
    64540, 64729, 64898, 65048, 65177, 65287, 65376, 65446, 65496, 65526, 65536,
};

/// Q16.16 sine / cosine of any whole number of degrees, by quadrant
/// mirroring of the table.
constexpr i32 AaSinDegQ16(i32 deg)
{
    deg %= 360;
    if (deg < 0)
    {
        deg += 360;
    }
    if (deg <= 90)
    {
        return kAaSinDegQ16[deg];
    }
    if (deg <= 180)
    {
        return kAaSinDegQ16[180 - deg];
    }
    if (deg <= 270)
    {
        return -kAaSinDegQ16[deg - 180];
    }
    return -kAaSinDegQ16[360 - deg];
}

constexpr i32 AaCosDegQ16(i32 deg)
{
    return AaSinDegQ16((deg % 360) + 90);
}

/// Stroke the arc of the circle of `radius` around (cx, cy) that starts at
/// `start_deg` and runs for `sweep_deg` degrees (0 = +X, increasing
/// clockwise on a Y-down surface; a negative sweep runs the other way;
/// 360 or more is the full ring). The ring is `thickness` pixels across;
/// an even thickness sits half a pixel further out than `radius`. The two
/// ends are cut along their radii, anti-aliased like the ring's edges.
///
/// `radius` is clamped to the larger clip dimension and `thickness` to
/// `kAaMaxStrokeThickness`. `radius <= 0` or `thickness == 0` draws nothing.
template <typename Plot>
void AaStrokeArc(i32 cx, i32 cy, i32 radius, i32 start_deg, i32 sweep_deg, u32 thickness, i32 clip_w, i32 clip_h,
                 Plot&& plot)
{
    if (radius <= 0 || thickness == 0U || clip_w <= 0 || clip_h <= 0)
    {
        return;
    }
    const i32 max_dim = (clip_w > clip_h) ? clip_w : clip_h;
    if (radius > max_dim)
    {
        radius = max_dim;
    }
    if (thickness > kAaMaxStrokeThickness)
    {
        thickness = kAaMaxStrokeThickness;
    }

    // Normalise to a clockwise sweep in (0, 360) from a start in [0, 360).
    i64 start = start_deg;
    i64 sweep = sweep_deg;
    if (sweep < 0)
    {
        start += sweep;
        sweep = -sweep;
    }
    if (sweep == 0)
    {
        return;
    }
    const bool full_circle = (sweep >= 360);
    const i32 a0 = static_cast<i32>(((start % 360) + 360) % 360);
    const i32 a1 = full_circle ? a0 : a0 + static_cast<i32>(sweep);
    const i64 u0x = AaCosDegQ16(a0);
    const i64 u0y = AaSinDegQ16(a0);
    const i64 u1x = AaCosDegQ16(a1);
    const i64 u1y = AaSinDegQ16(a1);

    const u32 half_t_q8 = thickness << 7;
    const u32 r_mid_q8 = (static_cast<u32>(radius) << 8) + (((thickness & 1U) == 0U) ? 128U : 0U);
    const u32 band_q8 = half_t_q8 + 128U; // coverage reaches zero this far from the mid radius
    const u32 outer_q8 = r_mid_q8 + band_q8;
    const u32 inner_q8 = (r_mid_q8 > band_q8) ? (r_mid_q8 - band_q8) : 0U;
    const i64 outer_px = static_cast<i64>((outer_q8 + 255U) >> 8);
    const u64 outer_px_sq = static_cast<u64>(outer_px * outer_px);
    const u64 inner_px = static_cast<u64>(inner_q8 >> 8);
    const u64 inner_px_sq = inner_px * inner_px;

    // Distance from the centre for a pixel near the ring. Away from small
    // radii, d ~= (d^2 + r^2) / 2r replaces the square root; it is high by
    // (d - r)^2 / 2r, and only used when that is under 2/256 px across the
    // whole band.
    const bool linear_distance = static_cast<u64>(band_q8) * band_q8 <= 4ULL * r_mid_q8 && r_mid_q8 != 0U;
    const u64 r_mid_sq_q16 = static_cast<u64>(r_mid_q8) * r_mid_q8;

    i64 y_begin = static_cast<i64>(cy) - outer_px;
    i64 y_end = static_cast<i64>(cy) + outer_px;
    if (y_begin < 0)
    {
        y_begin = 0;
    }
    if (y_end > clip_h - 1)
    {
        y_end = clip_h - 1;
    }

    for (i64 py = y_begin; py <= y_end; ++py)
    {
        const i64 dy = py - cy;
        const u64 dy_sq = static_cast<u64>(dy * dy);
        if (dy_sq > outer_px_sq)
        {
            continue;
        }
        // The ring crosses this row in |dx| <= x_out, minus the hole
        // |dx| < x_hole. One span through the middle, or one each side.
        const i64 x_out = static_cast<i64>(AaIsqrtU64(outer_px_sq - dy_sq));
        const i64 x_hole = (inner_px_sq > dy_sq) ? static_cast<i64>(AaIsqrtU64(inner_px_sq - dy_sq)) : 0;
        const i64 spans[2][2] = {
            {-x_out, (x_hole > 0) ? -x_hole : x_out},
            {x_hole, (x_hole > 0) ? x_out : -1},
        };
        for (const auto& span : spans)
        {
            i64 px_begin = cx + span[0];
            i64 px_end = cx + span[1];
            if (span[1] < span[0])
            {
                continue;
            }
            if (px_begin < 0)
            {
                px_begin = 0;
            }
            if (px_end > clip_w - 1)
            {
                px_end = clip_w - 1;
            }
            for (i64 px = px_begin; px <= px_end; ++px)
            {
                const i64 dx = px - cx;
                const u64 d2 = static_cast<u64>(dx * dx) + dy_sq;
                if (d2 > outer_px_sq || d2 < inner_px_sq)
                {
                    continue;
                }
                const u32 d_q8 = linear_distance ? static_cast<u32>(((d2 << 16) + r_mid_sq_q16) / (2ULL * r_mid_q8))
                                                 : AaIsqrtU64(d2 << 16);
                const u32 off_mid = (d_q8 >= r_mid_q8) ? (d_q8 - r_mid_q8) : (r_mid_q8 - d_q8);
                if (off_mid >= band_q8)
                {
                    continue;
                }
                u32 cov = 255U;
                if (off_mid + 128U > half_t_q8)
                {
                    cov = ((band_q8 - off_mid) * 255U + 128U) >> 8;
                    if (cov > 255U)
                    {
                        cov = 255U;
                    }
                }
                if (cov == 0U)
                {
                    continue;
                }
                if (!full_circle)
                {
                    // Signed Q8 distance inside the start ray and inside the
                    // end ray. Up to half a turn the arc is where both hold
                    // (the smaller decides); past half a turn, where either
                    // does (the larger decides).
                    const i64 cap0_q8 = (u0x * dy - u0y * dx) >> 8;
                    const i64 cap1_q8 = (u1y * dx - u1x * dy) >> 8;
                    const i64 cap_q8 = (sweep <= 180) ? ((cap0_q8 < cap1_q8) ? cap0_q8 : cap1_q8)
                                                      : ((cap0_q8 > cap1_q8) ? cap0_q8 : cap1_q8);
                    if (cap_q8 < 128)
                    {
                        // The rays are lines through the centre, so a pixel on
                        // the far side of the circle, behind both of them, is
                        // as near to those lines as a pixel at the arc's ends.
                        // It is not near the ends: on a short arc it is plain
                        // outside (it used to get a ghost mark), on an almost
                        // closed one it is plain inside (it used to get a
                        // notch).
                        const bool behind = (dx * u0x + dy * u0y) < 0 && (dx * u1x + dy * u1y) < 0;
                        if (behind)
                        {
                            if (sweep <= 180)
                            {
                                continue;
                            }
                        }
                        else
                        {
                            if (cap_q8 <= -128)
                            {
                                continue;
                            }
                            const u32 cap_cov = static_cast<u32>(((cap_q8 + 128) * 255 + 128) >> 8);
                            cov = (cov * cap_cov + 127U) / 255U;
                            if (cov == 0U)
                            {
                                continue;
                            }
                        }
                    }
                }
                plot(static_cast<i32>(px), static_cast<i32>(py), static_cast<u8>(cov));
            }
        }
    }
}

} // namespace duetos::drivers::video
