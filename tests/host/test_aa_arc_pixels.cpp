// Pixels produced by FramebufferStrokeArc and by the wallpaper's arc
// painters (review items VAA-3, VAA-5 and VAA-6).
//
// The production bodies are compiled verbatim against an in-memory surface.
// Ink is white on black in the stroke tests, so a pixel's value is its
// coverage.
//
//   - Every arc is compared, pixel by pixel, with a floating-point model of
//     the same shape: a ring with a one-pixel anti-aliased edge, cut by two
//     anti-aliased end caps. A pixel the rasteriser skips or misplaces shows
//     up here, whatever order it visits them in.
//   - A very short arc must not leave a mark on the far side of the circle,
//     and an almost closed one must not get a notch there (VAA-5).
//   - The big wallpaper arcs must come out anti-aliased like every other arc,
//     not as hard two-colour pixels (VAA-3).

#include "host_test_helper.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/framebuffer.h"
#if __has_include("drivers/video/aa_stroke.h")
#include "drivers/video/aa_stroke.h"
#define DUETOS_TEST_HAVE_AA_STROKE 1
#endif

#include <cmath>
#include <set>
#include <vector>

namespace duetos::drivers::video
{

namespace
{

bool g_available = true;
FramebufferInfo g_info{};
std::vector<u32> g_px;
u64 g_out_of_bounds = 0;

#ifndef DUETOS_TEST_HAVE_AA_STROKE
// The sine table sits next to the arc code in framebuffer.cpp; a tree
// without the shared stroke header needs a stand-in to compile that code
// here. Filled in main() with the same rounding.
i32 kSinDegQ16[91];
#endif

#include "aa_arc_normalize_deg.inc"
#include "aa_arc_sin_deg.inc"
#include "aa_arc_cos_deg.inc"

} // namespace

void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    if (x >= g_info.width || y >= g_info.height)
    {
        ++g_out_of_bounds;
        return;
    }
    g_px[static_cast<size_t>(y) * g_info.width + x] = rgb & 0x00FFFFFFu;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    if (x >= g_info.width || y >= g_info.height)
    {
        ++g_out_of_bounds;
        return;
    }
    const u8 alpha = static_cast<u8>(argb >> 24);
    if (alpha == 0u)
    {
        return;
    }
    u32& px = g_px[static_cast<size_t>(y) * g_info.width + x];
    px = BlendOver(px, argb & 0x00FFFFFFu, alpha);
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 row = y; row < y + h; ++row)
    {
        for (u32 col = x; col < x + w; ++col)
        {
            FramebufferPutPixel(col, row, rgb);
        }
    }
}

// The wallpaper's centre dots are not under test.
void FramebufferFillCircle(i32 /*cx*/, i32 /*cy*/, u32 /*radius*/, u32 /*rgb*/) {}

#include "aa_arc_sin_deg_f.inc"
#include "aa_arc_cos_deg_f.inc"
#include "aa_arc_stroke_arc.inc"
#include "aa_arc_stroke_arc_float.inc"

namespace
{
#include "aa_arc_wp_lighten.inc"
#include "aa_arc_wp_darken.inc"
#include "aa_arc_wp_ambient.inc"
#include "aa_arc_wp_duet_arcs.inc"
#include "aa_arc_wp_aurora_arcs.inc"
} // namespace

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

constexpr u32 kInk = 0x00FFFFFFu;
constexpr double kPi = 3.14159265358979323846;

void Surface(u32 w, u32 h, u32 fill)
{
    g_info.width = w;
    g_info.height = h;
    g_info.pitch = w * 4u;
    g_info.bpp = 32;
    g_px.assign(static_cast<size_t>(w) * h, fill);
}

u32 Cov(i32 x, i32 y)
{
    return g_px[static_cast<size_t>(y) * g_info.width + static_cast<size_t>(x)] & 0xFFu;
}

double Clamp01(double v)
{
    return (v < 0.0) ? 0.0 : ((v > 1.0) ? 1.0 : v);
}

// Coverage the arc should give the pixel at (px, py): a ring `thickness`
// wide around `radius` (an even thickness sits half a pixel further out, as
// the integer code documents), cut by the two end rays.
double ModelCoverage(i32 px, i32 py, i32 cx, i32 cy, i32 radius, i32 start_deg, i32 sweep_deg, u32 thickness)
{
    const double dx = px - cx;
    const double dy = py - cy;
    const double d = std::sqrt(dx * dx + dy * dy);
    const double r_mid = radius + (((thickness & 1u) == 0u) ? 0.5 : 0.0);
    const double half = thickness / 2.0;
    const double ring = Clamp01(half + 0.5 - std::fabs(d - r_mid));
    if (ring <= 0.0)
    {
        return 0.0;
    }
    i32 a0 = start_deg;
    i32 sweep = sweep_deg;
    if (sweep < 0)
    {
        a0 += sweep;
        sweep = -sweep;
    }
    if (sweep >= 360)
    {
        return ring;
    }
    const double r0 = a0 * kPi / 180.0;
    const double r1 = (a0 + sweep) * kPi / 180.0;
    const double u0x = std::cos(r0);
    const double u0y = std::sin(r0);
    const double u1x = std::cos(r1);
    const double u1y = std::sin(r1);
    const double cap0 = u0x * dy - u0y * dx; // > 0: past the start ray, inside
    const double cap1 = u1y * dx - u1x * dy; // > 0: before the end ray, inside
    const bool behind = (dx * u0x + dy * u0y) < 0.0 && (dx * u1x + dy * u1y) < 0.0;
    if (sweep <= 180)
    {
        if (behind)
        {
            return 0.0;
        }
        return ring * Clamp01(((cap0 < cap1) ? cap0 : cap1) + 0.5);
    }
    if (behind)
    {
        return ring;
    }
    return ring * Clamp01(((cap0 > cap1) ? cap0 : cap1) + 0.5);
}

struct ArcCase
{
    u32 surface;
    i32 cx;
    i32 cy;
    i32 radius;
    i32 start_deg;
    i32 sweep_deg;
    u32 thickness;
};

// Largest difference between the drawn arc and the model, in coverage levels.
u32 WorstError(const ArcCase& c)
{
    Surface(c.surface, c.surface, 0u);
    FramebufferStrokeArc(c.cx, c.cy, c.radius, c.start_deg, c.sweep_deg, c.thickness, kInk);
    u32 worst = 0;
    for (i32 y = 0; y < static_cast<i32>(c.surface); ++y)
    {
        for (i32 x = 0; x < static_cast<i32>(c.surface); ++x)
        {
            const double want =
                255.0 * ModelCoverage(x, y, c.cx, c.cy, c.radius, c.start_deg, c.sweep_deg, c.thickness);
            const double got = Cov(x, y);
            const double diff = std::fabs(want - got);
            if (diff > worst)
            {
                worst = static_cast<u32>(diff);
            }
        }
    }
    return worst;
}

u32 DistinctColours()
{
    std::set<u32> seen(g_px.begin(), g_px.end());
    return static_cast<u32>(seen.size());
}

template <typename F>
auto CallAuroraArcs(F f, u32 accent, u32 backdrop, u32 w, u32 h) -> decltype(f(accent, backdrop, w, h, 0.0), void())
{
    f(accent, backdrop, w, h, 0.0);
}
template <typename F>
auto CallAuroraArcs(F f, u32 accent, u32 backdrop, u32 w, u32 h) -> decltype(f(accent, backdrop, w, h), void())
{
    f(accent, backdrop, w, h);
}

template <typename F> auto CallDuetArcs(F f, u32 desktop, u32 w, u32 h) -> decltype(f(desktop, w, h, 0.0, 0.0), void())
{
    f(desktop, w, h, 0.0, 0.0);
}
template <typename F> auto CallDuetArcs(F f, u32 desktop, u32 w, u32 h) -> decltype(f(desktop, w, h, 0.0), void())
{
    f(desktop, w, h, 0.0);
}

} // namespace

int main()
{
#ifndef DUETOS_TEST_HAVE_AA_STROKE
    for (int d = 0; d <= 90; ++d)
    {
        kSinDegQ16[d] = static_cast<i32>(std::lround(std::sin(d * kPi / 180.0) * 65536.0));
    }
#endif

    // ---- Every arc matches the model, pixel for pixel -------------------
    // Sizes and angles the desktop really draws: the Aurora wallpaper rings,
    // taskbar tray glyphs, the browser reload glyph, a full ring; plus arcs
    // that hang off the surface.
    {
        const ArcCase cases[] = {
            {700u, 350, 350, 300, 18, 168, 2u},  {700u, 350, 350, 230, 198, 168, 2u},
            {700u, 350, 350, 160, 177, 168, 1u}, {700u, 350, 350, 250, -90, 150, 2u},
            {128u, 64, 64, 6, -140, 100, 1u},    {128u, 64, 64, 3, -50, 100, 1u},
            {128u, 64, 64, 5, -20, 290, 2u},     {128u, 64, 64, 40, 0, 360, 3u},
            {128u, 64, 64, 20, 0, 180, 1u},      {128u, 64, 64, 30, 300, -200, 4u},
            {128u, 10, 10, 40, 0, 360, 3u},      {128u, 120, 64, 50, 90, 200, 2u},
            {128u, 64, -20, 60, 20, 140, 5u},    {128u, 64, 64, 90, 0, 360, 1u},
        };
        for (const ArcCase& c : cases)
        {
            g_out_of_bounds = 0;
            const u32 worst = WorstError(c);
            if (worst > 10u)
            {
                std::fprintf(stderr, "arc r=%d start=%d sweep=%d t=%u: worst error %u\n", c.radius, c.start_deg,
                             c.sweep_deg, c.thickness, worst);
            }
            EXPECT_TRUE(worst <= 10u);
            EXPECT_EQ(g_out_of_bounds, 0u);
        }
    }

    // ---- The edge is anti-aliased and the ring is symmetric -------------
    {
        Surface(128u, 128u, 0u);
        FramebufferStrokeArc(64, 64, 20, 0, 360, 2u, kInk);
        u32 partial = 0;
        for (const u32 v : g_px)
        {
            const u32 c = v & 0xFFu;
            if (c != 0u && c != 255u)
            {
                ++partial;
            }
        }
        EXPECT_TRUE(partial > 40u);
        EXPECT_EQ(Cov(84, 64), 255u);
        EXPECT_EQ(Cov(85, 64), 255u);
        EXPECT_EQ(Cov(83, 64), 0u);
        for (i32 dy = 0; dy <= 24; ++dy)
        {
            for (i32 dx = 0; dx <= 24; ++dx)
            {
                const u32 v = Cov(64 + dx, 64 + dy);
                EXPECT_EQ(Cov(64 - dx, 64 + dy), v);
                EXPECT_EQ(Cov(64 + dx, 64 - dy), v);
                EXPECT_EQ(Cov(64 - dx, 64 - dy), v);
            }
        }
    }

    // ---- A very short arc leaves nothing on the far side (VAA-5) --------
    {
        const i32 radii[] = {5, 10, 20};
        const i32 sweeps[] = {1, 2, 3, 5};
        for (const i32 radius : radii)
        {
            for (const i32 sweep : sweeps)
            {
                Surface(128u, 128u, 0u);
                FramebufferStrokeArc(64, 64, radius, 0, sweep, 1u, kInk);
                u32 far_side = 0;
                u32 near_side = 0;
                for (i32 y = 0; y < 128; ++y)
                {
                    for (i32 x = 0; x < 128; ++x)
                    {
                        if (x < 64)
                        {
                            far_side += Cov(x, y);
                        }
                        else
                        {
                            near_side += Cov(x, y);
                        }
                    }
                }
                EXPECT_EQ(far_side, 0u);
                EXPECT_TRUE(near_side > 0u);
            }
        }
    }

    // ---- An almost closed arc has no notch opposite its gap (VAA-5) -----
    {
        Surface(128u, 128u, 0u);
        FramebufferStrokeArc(64, 64, 10, 0, 359, 1u, kInk);
        EXPECT_EQ(Cov(54, 64), 255u);
        Surface(128u, 128u, 0u);
        FramebufferStrokeArc(64, 64, 20, 90, 358, 1u, kInk);
        EXPECT_EQ(Cov(64, 44), 255u);
    }

    // ---- The wallpaper arcs are anti-aliased ----------------------------
    // Painted over a flat backdrop, hard-pixel arcs leave only the backdrop
    // and the ring inks. Anti-aliased arcs leave a ramp of shades between.
    {
        Surface(1024u, 768u, 0x000B1220u);
        CallAuroraArcs(&PaintAuroraArcs, 0x0038D6C4u, 0x000B1220u, 1024u, 768u);
        EXPECT_TRUE(DistinctColours() > 24u);
        EXPECT_EQ(g_out_of_bounds, 0u);

        Surface(1024u, 768u, 0x00101828u);
        CallDuetArcs(&PaintDuetArcs, 0x00101828u, 1024u, 768u);
        EXPECT_TRUE(DistinctColours() > 12u);
        EXPECT_EQ(g_out_of_bounds, 0u);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
