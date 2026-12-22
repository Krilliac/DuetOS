// Pixels produced by the line and path strokes in
// kernel/drivers/video/framebuffer.cpp (review items VAA-3 and VAA-6).
//
// The production bodies of FramebufferDrawLine and FramebufferStrokePath
// (with the helpers they call) are compiled verbatim against a small
// in-memory surface, white ink on black, so a pixel's value is its coverage.
//
// What users see most are 45-degree strokes: the window close X, the browser
// chevrons, the top-strip diamond. An exact diagonal has no fractional part,
// so a Wu line draws it as a hard staircase. Thick strokes were stamped
// squares, also hard-edged. Both must come out with a smooth fringe, while
// axis-aligned strokes stay crisp.

#include "host_test_helper.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/framebuffer.h"
#if __has_include("drivers/video/aa_stroke.h")
#include "drivers/video/aa_stroke.h"
#endif

#include <vector>

namespace duetos::drivers::video
{

namespace
{

constexpr u32 kW = 96;
constexpr u32 kH = 96;

bool g_available = true;
FramebufferInfo g_info{};
std::vector<u32> g_px;
u64 g_out_of_bounds = 0;

// Runaway-input guard the production line code shares between its paths.
[[maybe_unused]] constexpr u32 kFbMaxLinePixels = 8192;

} // namespace

void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    if (x >= kW || y >= kH)
    {
        ++g_out_of_bounds;
        return;
    }
    g_px[y * kW + x] = rgb & 0x00FFFFFFu;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    if (x >= kW || y >= kH)
    {
        ++g_out_of_bounds;
        return;
    }
    const u8 alpha = static_cast<u8>(argb >> 24);
    if (alpha == 0u)
    {
        return;
    }
    g_px[y * kW + x] = BlendOver(g_px[y * kW + x], argb & 0x00FFFFFFu, alpha);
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

#include "aa_fb_draw_line.inc"

namespace
{
#include "aa_fb_stamp_thick.inc"
#include "aa_fb_stroke_thick_line.inc"
#include "aa_fb_flatten_cubic.inc"
} // namespace

#include "aa_fb_stroke_path.inc"

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

constexpr u32 kInk = 0x00FFFFFFu;

void Clear()
{
    g_px.assign(static_cast<size_t>(kW) * kH, 0u);
}

// Coverage 0..255 at a pixel (white ink on black).
u32 Cov(u32 x, u32 y)
{
    return g_px[y * kW + x] & 0xFFu;
}

u32 CountPartial()
{
    u32 n = 0;
    for (const u32 v : g_px)
    {
        const u32 c = v & 0xFFu;
        if (c != 0u && c != 255u)
        {
            ++n;
        }
    }
    return n;
}

u32 CountFull()
{
    u32 n = 0;
    for (const u32 v : g_px)
    {
        if ((v & 0xFFu) == 255u)
        {
            ++n;
        }
    }
    return n;
}

void StrokeLine(i32 x0, i32 y0, i32 x1, i32 y1, u32 thickness)
{
    PathSegment segs[2] = {};
    segs[0].op = PathOp::Move;
    segs[0].pts[0] = PathPoint{x0, y0};
    segs[1].op = PathOp::Line;
    segs[1].pts[0] = PathPoint{x1, y1};
    FramebufferStrokePath(segs, 2u, thickness, kInk);
}

} // namespace

int main()
{
    g_info.width = kW;
    g_info.height = kH;
    g_info.pitch = kW * 4u;
    g_info.bpp = 32;

    // ---- An exact 45-degree line has a smooth fringe --------------------
    {
        Clear();
        FramebufferDrawLine(10, 10, 40, 40, kInk);
        for (u32 k = 12u; k <= 38u; ++k)
        {
            EXPECT_EQ(Cov(k, k), 255u);
            const u32 right = Cov(k + 1u, k);
            const u32 below = Cov(k, k + 1u);
            // The neighbour's centre is 0.707 px from the line: about 29 % covered.
            EXPECT_TRUE(right >= 60u && right <= 90u);
            EXPECT_EQ(right, below);
            EXPECT_EQ(Cov(k + 2u, k), 0u);
            EXPECT_EQ(Cov(k, k + 2u), 0u);
        }
        // Both ends are drawn.
        EXPECT_EQ(Cov(10u, 10u), 255u);
        EXPECT_EQ(Cov(40u, 40u), 255u);
    }

    // ---- The other diagonal mirrors it ----------------------------------
    {
        Clear();
        FramebufferDrawLine(40, 10, 10, 40, kInk);
        for (u32 k = 12u; k <= 38u; ++k)
        {
            const u32 x = 50u - k;
            EXPECT_EQ(Cov(x, k), 255u);
            const u32 left = Cov(x - 1u, k);
            EXPECT_TRUE(left >= 60u && left <= 90u);
            EXPECT_EQ(left, Cov(x, k + 1u));
        }
    }

    // ---- The close X: two diagonals one pixel apart ---------------------
    // widget.cpp doubles each stroke of the X. The pair is a 2 px band with
    // a fringe on both outer sides and nothing beyond.
    {
        Clear();
        FramebufferDrawLine(10, 10, 40, 40, kInk);
        FramebufferDrawLine(11, 10, 40, 39, kInk);
        for (u32 k = 13u; k <= 37u; ++k)
        {
            EXPECT_EQ(Cov(k, k), 255u);
            EXPECT_EQ(Cov(k + 1u, k), 255u);
            const u32 outer_a = Cov(k, k + 1u);
            const u32 outer_b = Cov(k + 2u, k);
            EXPECT_TRUE(outer_a > 0u && outer_a < 255u);
            EXPECT_EQ(outer_a, outer_b);
            EXPECT_EQ(Cov(k, k + 2u), 0u);
            EXPECT_EQ(Cov(k + 3u, k), 0u);
        }
    }

    // ---- A shallow line keeps about one pixel of ink per column ---------
    {
        Clear();
        FramebufferDrawLine(10, 20, 70, 30, kInk);
        EXPECT_TRUE(CountPartial() > 20u);
        for (u32 x = 12u; x <= 68u; ++x)
        {
            u32 column = 0;
            for (u32 y = 0; y < kH; ++y)
            {
                column += Cov(x, y);
            }
            EXPECT_TRUE(column >= 225u && column <= 290u);
        }
    }

    // ---- Axis-aligned lines stay crisp ----------------------------------
    {
        Clear();
        FramebufferDrawLine(10, 50, 60, 50, kInk);
        EXPECT_EQ(CountFull(), 51u);
        EXPECT_EQ(CountPartial(), 0u);
        Clear();
        FramebufferDrawLine(30, 70, 30, 5, kInk);
        EXPECT_EQ(CountFull(), 66u);
        EXPECT_EQ(CountPartial(), 0u);
        Clear();
        FramebufferDrawLine(33, 44, 33, 44, kInk);
        EXPECT_EQ(CountFull(), 1u);
        EXPECT_EQ(CountPartial(), 0u);
    }

    // ---- Off-screen and absurd endpoints are clipped --------------------
    {
        Clear();
        g_out_of_bounds = 0;
        FramebufferDrawLine(-500, -300, 700, 500, kInk);
        EXPECT_TRUE(CountFull() + CountPartial() > 50u);
        FramebufferDrawLine(-2000000000, 5, 2000000000, 90, kInk);
        FramebufferDrawLine(2147483647, -2147483647 - 1, -2147483647 - 1, 2147483647, kInk);
        FramebufferDrawLine(-40, 200, -10, 300, kInk);
        EXPECT_EQ(g_out_of_bounds, 0u);
    }

    // ---- Thick axis-aligned strokes stay crisp --------------------------
    {
        Clear();
        StrokeLine(10, 60, 70, 60, 3u);
        EXPECT_EQ(CountPartial(), 0u);
        for (u32 x = 12u; x <= 68u; ++x)
        {
            EXPECT_EQ(Cov(x, 58u), 0u);
            EXPECT_EQ(Cov(x, 59u), 255u);
            EXPECT_EQ(Cov(x, 60u), 255u);
            EXPECT_EQ(Cov(x, 61u), 255u);
            EXPECT_EQ(Cov(x, 62u), 0u);
        }
        Clear();
        StrokeLine(20, 10, 20, 80, 2u);
        EXPECT_EQ(CountPartial(), 0u);
        for (u32 y = 12u; y <= 78u; ++y)
        {
            EXPECT_EQ(Cov(18u, y), 0u);
            EXPECT_EQ(Cov(19u, y), 255u);
            EXPECT_EQ(Cov(20u, y), 255u);
            EXPECT_EQ(Cov(21u, y), 0u);
        }
    }

    // ---- Thick diagonal strokes have a smooth edge ----------------------
    {
        Clear();
        StrokeLine(10, 10, 70, 40, 3u);
        EXPECT_TRUE(CountPartial() > 40u);
        EXPECT_EQ(Cov(40u, 25u), 255u); // on the centre line
        EXPECT_EQ(Cov(40u, 29u), 0u);   // 3.6 px away, outside a 3 px stroke
        EXPECT_EQ(Cov(40u, 21u), 0u);

        // A 2 px stroke at 45 degrees is 2 px wide measured across it. Pixel
        // centres on one anti-diagonal are 1.414 px apart, so two adjacent
        // anti-diagonals together hold 2 * (2 / 1.414) pixels of ink, give
        // or take the edge sampling.
        Clear();
        StrokeLine(10, 10, 70, 70, 2u);
        EXPECT_TRUE(CountPartial() > 40u);
        u32 across = 0;
        for (i32 j = -6; j <= 6; ++j)
        {
            across += Cov(static_cast<u32>(40 + j), static_cast<u32>(40 - j));
            across += Cov(static_cast<u32>(40 + j), static_cast<u32>(41 - j));
        }
        EXPECT_TRUE(across >= 620u && across <= 800u);
    }

    // ---- A curve is stroked with the same smooth edge -------------------
    {
        Clear();
        PathSegment segs[2] = {};
        segs[0].op = PathOp::Move;
        segs[0].pts[0] = PathPoint{10, 80};
        segs[1].op = PathOp::Cubic;
        segs[1].pts[0] = PathPoint{10, 40};
        segs[1].pts[1] = PathPoint{50, 10};
        segs[1].pts[2] = PathPoint{85, 10};
        FramebufferStrokePath(segs, 2u, 2u, kInk);
        EXPECT_TRUE(CountPartial() > 40u);
        EXPECT_TRUE(CountFull() > 60u);
        EXPECT_TRUE(Cov(10u, 78u) == 255u || Cov(9u, 78u) == 255u);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
