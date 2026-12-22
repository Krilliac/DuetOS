// Pixels produced by RenderSoftShadow / RenderSoftShadowRounded in
// kernel/drivers/video/shadow.cpp (review items VAA-4 and VAA-6).
//
// shadow.cpp is compiled as it is, with the real baked atlas, and every
// blend it issues is recorded as an alpha per pixel (opacity 255, so the
// recorded alpha is the falloff itself).
//
// The corners are scaled from the atlas with bilinear filtering. The straight
// edge strips used the nearest atlas texel instead, so at any bloom radius
// that does not divide the atlas evenly the falloff stepped by up to 10
// levels where a strip meets a corner. The two must agree exactly there.

#include "host_test_helper.h"

#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"

#include <vector>

namespace duetos::arch
{

void SerialWrite(const char* /*str*/) {}

} // namespace duetos::arch

namespace
{

constexpr duetos::u32 kW = 400;
constexpr duetos::u32 kH = 300;

std::vector<duetos::u32> g_alpha;  // falloff alpha written at each pixel
std::vector<duetos::u32> g_writes; // how many blends touched each pixel
duetos::u64 g_out_of_bounds = 0;

void Record(duetos::u32 x, duetos::u32 y, duetos::u32 argb)
{
    const duetos::u32 a = argb >> 24;
    if (a == 0u)
    {
        return;
    }
    if (x >= kW || y >= kH)
    {
        ++g_out_of_bounds;
        return;
    }
    g_alpha[y * kW + x] = a;
    ++g_writes[y * kW + x];
}

} // namespace

namespace duetos::drivers::video
{

bool FramebufferAvailable()
{
    return true;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = kW;
    info.height = kH;
    info.pitch = kW * 4u;
    info.bpp = 32;
    return info;
}

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Record(x + col, y + row, argb);
        }
    }
}

usize FramebufferBlendRgba(u32 x, u32 y, u32 w, u32 h, const u32* src_rgba, u32 src_pitch_px)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Record(x + col, y + row, src_rgba[row * src_pitch_px + col]);
        }
    }
    return static_cast<usize>(w) * h;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    Record(x, y, argb);
}

// Strokes are not under test.
void FramebufferFillRect(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*rgb*/) {}
void FramebufferDrawRoundRect(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*radius*/, u32 /*rgb*/) {}

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

void Reset()
{
    g_alpha.assign(static_cast<size_t>(kW) * kH, 0u);
    g_writes.assign(static_cast<size_t>(kW) * kH, 0u);
    g_out_of_bounds = 0;
}

u32 A(i32 x, i32 y)
{
    return g_alpha[static_cast<size_t>(y) * kW + static_cast<size_t>(x)];
}

u32 MaxWrites()
{
    u32 most = 0;
    for (const u32 n : g_writes)
    {
        if (n > most)
        {
            most = n;
        }
    }
    return most;
}

// Window rect used by every case.
constexpr i32 kX = 100;
constexpr i32 kY = 80;
constexpr i32 kWinW = 200;
constexpr i32 kWinH = 120;

// The falloff across each of the eight places where a straight strip
// touches a corner piece must be the same on both sides of the seam.
// `cr` is the window corner radius (0 for a square window).
void ExpectSeamless(u32 radius, i32 cr)
{
    const i32 left = kX - 1;
    const i32 right = kX + kWinW;
    const i32 top = kY - 1;
    const i32 bottom = kY + kWinH;
    // First and last rows / columns that belong to the straight strips.
    const i32 strip_y0 = kY + cr;
    const i32 strip_y1 = kY + kWinH - cr - 1;
    const i32 strip_x0 = kX + cr;
    const i32 strip_x1 = kX + kWinW - cr - 1;
    u32 worst = 0;
    auto seam = [&](u32 strip, u32 corner)
    {
        const u32 step = (strip > corner) ? (strip - corner) : (corner - strip);
        if (step > worst)
        {
            worst = step;
        }
    };
    for (i32 k = 0; k < static_cast<i32>(radius); ++k)
    {
        seam(A(left - k, strip_y0), A(left - k, strip_y0 - 1));
        seam(A(left - k, strip_y1), A(left - k, strip_y1 + 1));
        seam(A(right + k, strip_y0), A(right + k, strip_y0 - 1));
        seam(A(right + k, strip_y1), A(right + k, strip_y1 + 1));
        seam(A(strip_x0, top - k), A(strip_x0 - 1, top - k));
        seam(A(strip_x1, top - k), A(strip_x1 + 1, top - k));
        seam(A(strip_x0, bottom + k), A(strip_x0 - 1, bottom + k));
        seam(A(strip_x1, bottom + k), A(strip_x1 + 1, bottom + k));
    }
    if (worst != 0u)
    {
        std::fprintf(stderr, "bloom radius %u, corner radius %d: falloff steps by %u at a seam\n", radius, cr, worst);
    }
    EXPECT_EQ(worst, 0u);
}

} // namespace

int main()
{
    const u32 radii[] = {8u, 12u, 16u, 20u, 22u, 24u, 28u, 32u, 40u, 48u};

    // ---- Rounded windows ------------------------------------------------
    for (const u32 radius : radii)
    {
        const u32 corner_radii[] = {8u, 10u, 16u};
        for (const u32 cr : corner_radii)
        {
            Reset();
            RenderSoftShadowRounded(kX, kY, static_cast<u32>(kWinW), static_cast<u32>(kWinH), radius, 255u, 0u, cr);
            EXPECT_EQ(g_out_of_bounds, 0u);
            ExpectSeamless(radius, static_cast<i32>(cr));

            // No pixel is blended twice: pieces neither overlap nor stack.
            EXPECT_EQ(MaxWrites(), 1u);

            // The window itself is left alone, and so is the inside of its
            // rounded corner.
            EXPECT_EQ(A(kX + kWinW / 2, kY + kWinH / 2), 0u);
            EXPECT_EQ(A(kX + static_cast<i32>(cr), kY + static_cast<i32>(cr)), 0u);
            EXPECT_EQ(A(kX, kY + kWinH / 2), 0u);

            // Densest next to the window, fading outwards, gone at `radius`.
            const i32 mid_y = kY + kWinH / 2;
            EXPECT_EQ(A(kX - 1, mid_y), 255u);
            for (i32 k = 1; k < static_cast<i32>(radius); ++k)
            {
                EXPECT_TRUE(A(kX - 1 - k, mid_y) <= A(kX - k, mid_y));
            }
            EXPECT_EQ(A(kX - 1 - static_cast<i32>(radius), mid_y), 0u);

            // All four sides and corners are mirror images.
            for (i32 j = 0; j < static_cast<i32>(radius) + static_cast<i32>(cr); ++j)
            {
                for (i32 k = 0; k < static_cast<i32>(radius) + static_cast<i32>(cr); ++k)
                {
                    const u32 tl = A(kX + static_cast<i32>(cr) - 1 - k, kY + static_cast<i32>(cr) - 1 - j);
                    EXPECT_EQ(A(kX + kWinW - static_cast<i32>(cr) + k, kY + static_cast<i32>(cr) - 1 - j), tl);
                    EXPECT_EQ(A(kX + static_cast<i32>(cr) - 1 - k, kY + kWinH - static_cast<i32>(cr) + j), tl);
                    EXPECT_EQ(A(kX + kWinW - static_cast<i32>(cr) + k, kY + kWinH - static_cast<i32>(cr) + j), tl);
                }
            }
        }
    }

    // ---- Square windows -------------------------------------------------
    for (const u32 radius : radii)
    {
        Reset();
        RenderSoftShadow(kX, kY, static_cast<u32>(kWinW), static_cast<u32>(kWinH), radius, 255u, 0u);
        EXPECT_EQ(g_out_of_bounds, 0u);
        ExpectSeamless(radius, 0);
        EXPECT_EQ(MaxWrites(), 1u);
        EXPECT_EQ(A(kX + kWinW / 2, kY + kWinH / 2), 0u);
    }

    // ---- A window hanging off every side of the screen is clipped -------
    {
        Reset();
        RenderSoftShadowRounded(-30, -20, kW + 60u, kH + 40u, 24u, 255u, 0u, 10u);
        EXPECT_EQ(g_out_of_bounds, 0u);
        Reset();
        RenderSoftShadowRounded(-10, 250, 80u, 100u, 28u, 200u, 0u, 8u);
        EXPECT_EQ(g_out_of_bounds, 0u);
        RenderSoftShadow(380, -5, 60u, 40u, 16u, 200u, 0u);
        EXPECT_EQ(g_out_of_bounds, 0u);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
