// tests/host/test_backdrop_blur.cpp
//
// Hosted ASan+UBSan unit tests for:
//   - kernel/drivers/video/backdrop_blur.h
//   - kernel/drivers/video/blend_math.h
//
// Covers overflow-safe ROI clipping, exact fixed-point rounded division,
// zero-allocation separable integer frosted-glass backdrop blur, edge/stride
// safety, alpha tint fusion, rounded-corner lower-window underlay preservation
// (regression test for the wallpaper_aurora.h:55 GAP), and Aurora vs flat
// titlebar button hover visuals.

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "host_test_helper.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <vector>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::i8;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::video::BackdropBlurAndTintRect;
using duetos::drivers::video::BackdropBlurClipRect;
using duetos::drivers::video::BackdropBlurDivRound;
using duetos::drivers::video::BackdropBlurRectResult;
using duetos::drivers::video::BackdropBlurStripWidth;
using duetos::drivers::video::BlendOver;
using duetos::drivers::video::BlendOverArgb;
using duetos::drivers::video::CaptureRoundedCornerUnderlay;
using duetos::drivers::video::ChromeRgbLuma;
using duetos::drivers::video::ClampCursorDeltaI64;
using duetos::drivers::video::ClipClientRectI64;
using duetos::drivers::video::ClipRectToBoundsU32;
using duetos::drivers::video::ClipSegmentToRectI64;
using duetos::drivers::video::ComputeAuroraTitlebarButtonVisual;
using duetos::drivers::video::ComputeTimerIntervalTicks;
using duetos::drivers::video::kBackdropBlurMaxLine;
using duetos::drivers::video::kBackdropBlurMaxPasses;
using duetos::drivers::video::kBackdropBlurMaxRadius;
using duetos::drivers::video::kCornerUnderlayMaxPixels;
using duetos::drivers::video::kCornerUnderlayMaxRadius;
using duetos::drivers::video::kMaxTimerIntervalTicks;
using duetos::drivers::video::kMaxTimersPerProcess;
using duetos::drivers::video::kMaxWindowsPerProcess;
using duetos::drivers::video::kReservedKernelWindowSlots;
using duetos::drivers::video::RestoreRoundedCornerUnderlay;
using duetos::drivers::video::RoundedCornerClampRadius;
using duetos::drivers::video::RoundedCornerRowInset;
using duetos::drivers::video::RoundedCornerUnderlay;
using duetos::drivers::video::TitlebarButtonKind;
using duetos::drivers::video::TitlebarButtonVisual;

void TestClipRectBoundsAndOverflow()
{
    u32 cx = 99u;
    u32 cy = 99u;
    u32 cw = 99u;
    u32 ch = 99u;

    // Empty / off-screen rects return false and zero out-params.
    EXPECT_FALSE(BackdropBlurClipRect(0u, 100u, 0u, 0u, 10u, 10u, &cx, &cy, &cw, &ch));
    EXPECT_EQ(cw, 0u);
    EXPECT_EQ(ch, 0u);
    EXPECT_FALSE(BackdropBlurClipRect(100u, 100u, 100u, 0u, 10u, 10u, &cx, &cy, &cw, &ch));
    EXPECT_FALSE(BackdropBlurClipRect(100u, 100u, 0u, 100u, 10u, 10u, &cx, &cy, &cw, &ch));
    EXPECT_FALSE(BackdropBlurClipRect(100u, 100u, 10u, 10u, 0u, 10u, &cx, &cy, &cw, &ch));
    EXPECT_FALSE(BackdropBlurClipRect(100u, 100u, 10u, 10u, 10u, 0u, &cx, &cy, &cw, &ch));

    // Huge width/height that would wrap u32 on `x + w` must clamp cleanly without overflow.
    EXPECT_TRUE(BackdropBlurClipRect(128u, 64u, 100u, 50u, 0xFFFFFFFFu, 0xFFFFFFFFu, &cx, &cy, &cw, &ch));
    EXPECT_EQ(cx, 100u);
    EXPECT_EQ(cy, 50u);
    EXPECT_EQ(cw, 28u);
    EXPECT_EQ(ch, 14u);

    // Null out-params are safe.
    EXPECT_TRUE(BackdropBlurClipRect(64u, 64u, 4u, 4u, 20u, 20u, nullptr, nullptr, nullptr, nullptr));
}

void TestDivRoundExhaustive()
{
    const u32 max_d = 2u * kBackdropBlurMaxRadius + 1u;
    for (u32 d = 1u; d <= max_d; ++d)
    {
        for (u32 sum = 0u; sum <= 255u * d; ++sum)
        {
            const u32 expected = (sum + d / 2u) / d;
            const u32 got = BackdropBlurDivRound(sum, d);
            EXPECT_EQ(got, expected);
        }
        // Uniform-channel exactness invariant.
        for (u32 c = 0u; c <= 255u; ++c)
        {
            EXPECT_EQ(BackdropBlurDivRound(c * d, d), c);
        }
    }
}

void TestSolidColorPreservation()
{
    constexpr u32 kW = 32u;
    constexpr u32 kH = 24u;
    u32 buf[kW * kH];
    u32 scratch[64];

    const u32 colours[] = {0x000000u, 0xFFFFFFu, 0x2DD4BFu, 0xFFC046u, 0x0E141Du, 0x808080u};
    const u32 radii[] = {1u, 4u, 8u, 16u};

    for (u32 colour : colours)
    {
        for (u32 r : radii)
        {
            for (u32 i = 0u; i < kW * kH; ++i)
            {
                buf[i] = colour;
            }
            const BackdropBlurRectResult res =
                BackdropBlurAndTintRect(buf, kW, kH, kW, 2u, 2u, kW - 4u, kH - 4u, r, 2u, 0u, scratch, 64u);
            EXPECT_TRUE(res.applied);
            for (u32 i = 0u; i < kW * kH; ++i)
            {
                EXPECT_EQ(buf[i], colour);
            }
        }
    }
}

void TestImpulseBlurAndStrictRoiIsolation()
{
    constexpr u32 kW = 32u;
    constexpr u32 kH = 32u;
    constexpr u32 kSentinel = 0x00DEADBEEFu & 0x00FFFFFFu;
    u32 buf[kW * kH];
    u32 scratch[64];

    for (u32 i = 0u; i < kW * kH; ++i)
    {
        buf[i] = kSentinel;
    }

    // ROI [6, 26) x [6, 26): dark ground with a single bright impulse at (16, 16).
    for (u32 y = 6u; y < 26u; ++y)
    {
        for (u32 x = 6u; x < 26u; ++x)
        {
            buf[y * kW + x] = 0x000000u;
        }
    }
    buf[16u * kW + 16u] = 0x00FFFFFFu;

    const BackdropBlurRectResult res =
        BackdropBlurAndTintRect(buf, kW, kH, kW, 6u, 6u, 20u, 20u, 3u, 2u, 0u, scratch, 64u);
    EXPECT_TRUE(res.applied);
    EXPECT_EQ(res.clipped_x, 6u);
    EXPECT_EQ(res.clipped_y, 6u);
    EXPECT_EQ(res.clipped_w, 20u);
    EXPECT_EQ(res.clipped_h, 20u);

    // Every pixel strictly outside the ROI must remain bit-for-bit untouched.
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            if (x < 6u || x >= 26u || y < 6u || y >= 26u)
            {
                EXPECT_EQ(buf[y * kW + x], kSentinel);
            }
        }
    }

    // Impulse must spread symmetrically and decay monotonically from (16, 16).
    const u32 c0 = buf[16u * kW + 16u] & 0xFFu;
    const u32 c_right = buf[16u * kW + 17u] & 0xFFu;
    const u32 c_left = buf[16u * kW + 15u] & 0xFFu;
    const u32 c_down = buf[17u * kW + 16u] & 0xFFu;
    const u32 c_up = buf[15u * kW + 16u] & 0xFFu;
    const u32 c_far = buf[16u * kW + 22u] & 0xFFu;
    EXPECT_TRUE(c0 > 0u && c0 < 255u);
    EXPECT_EQ(c_right, c_left);
    EXPECT_EQ(c_down, c_up);
    EXPECT_EQ(c_right, c_down);
    EXPECT_TRUE(c0 >= c_right);
    EXPECT_TRUE(c_right >= c_far);
}

void TestEdgeClippingSmallRoisAndPaddedPitch()
{
    // Padded pitch: logical width = 16, pitch = 20 (4 guard columns per row).
    constexpr u32 kW = 16u;
    constexpr u32 kPitch = 20u;
    constexpr u32 kH = 12u;
    constexpr u32 kGuard = 0x00CAFE01u;
    u32 buf[kPitch * kH];
    u32 scratch[32];

    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kPitch; ++x)
        {
            buf[y * kPitch + x] = (x >= kW) ? kGuard : (((x + y) & 1u) ? 0x00FFFFFFu : 0x00000000u);
        }
    }

    // Overhanging ROI starting at (13, 9) with w=50, h=50 -> clips to 3x3 with radius=8 > dim!
    const BackdropBlurRectResult res =
        BackdropBlurAndTintRect(buf, kW, kH, kPitch, 13u, 9u, 50u, 50u, 8u, 2u, 0u, scratch, 32u);
    EXPECT_TRUE(res.applied);
    EXPECT_EQ(res.clipped_x, 13u);
    EXPECT_EQ(res.clipped_y, 9u);
    EXPECT_EQ(res.clipped_w, 3u);
    EXPECT_EQ(res.clipped_h, 3u);

    // Guard pitch columns must never be touched.
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = kW; x < kPitch; ++x)
        {
            EXPECT_EQ(buf[y * kPitch + x], kGuard);
        }
    }

    // 1x1 ROI with large radius stays valid and preserves pixel value.
    buf[0] = 0x00123456u;
    const BackdropBlurRectResult one =
        BackdropBlurAndTintRect(buf, kW, kH, kPitch, 0u, 0u, 1u, 1u, 16u, 2u, 0u, scratch, 32u);
    EXPECT_TRUE(one.applied);
    EXPECT_EQ(buf[0], 0x00123456u);
}

void TestAlphaTintFusionAndValidation()
{
    constexpr u32 kW = 16u;
    constexpr u32 kH = 16u;
    u32 buf[kW * kH];
    u32 scratch[32];

    // BlendOverArgb matches BlendOver directly.
    EXPECT_EQ(BlendOverArgb(0x00102030u, 0x802DD4BFu), BlendOver(0x00102030u, 0x002DD4BFu, 0x80u));

    // Uniform surface + blur + 50% glass tint must match BlendOverArgb exactly.
    for (u32 i = 0u; i < kW * kH; ++i)
    {
        buf[i] = 0x00204060u;
    }
    const u32 tint = 0x80131B25u;
    const u32 expected = BlendOverArgb(0x00204060u, tint);
    const BackdropBlurRectResult res =
        BackdropBlurAndTintRect(buf, kW, kH, kW, 0u, 0u, kW, kH, 4u, 2u, tint, scratch, 32u);
    EXPECT_TRUE(res.applied);
    for (u32 i = 0u; i < kW * kH; ++i)
    {
        EXPECT_EQ(buf[i], expected);
    }

    // Radius == 0 with non-zero tint applies tint only (no scratch needed).
    for (u32 i = 0u; i < kW * kH; ++i)
    {
        buf[i] = 0x00000000u;
    }
    const BackdropBlurRectResult tint_only =
        BackdropBlurAndTintRect(buf, kW, kH, kW, 2u, 2u, 4u, 4u, 0u, 0u, 0xFF31E0C0u, nullptr, 0u);
    EXPECT_TRUE(tint_only.applied);
    EXPECT_EQ(buf[2u * kW + 2u], 0x0031E0C0u);
    EXPECT_EQ(buf[0u], 0x00000000u);

    // Invalid inputs fail closed cleanly.
    EXPECT_FALSE(BackdropBlurAndTintRect(nullptr, kW, kH, kW, 0u, 0u, 4u, 4u, 4u, 1u, tint, scratch, 32u).applied);
    EXPECT_FALSE(BackdropBlurAndTintRect(buf, kW, kH, kW - 1u, 0u, 0u, 4u, 4u, 4u, 1u, tint, scratch, 32u).applied);
    EXPECT_FALSE(BackdropBlurAndTintRect(buf, kW, kH, kW, 0u, 0u, 10u, 10u, 4u, 1u, tint, scratch, 4u).applied);
    EXPECT_FALSE(BackdropBlurAndTintRect(buf, kW, kH, kW, 0u, 0u, 4u, 4u, 0u, 0u, 0u, scratch, 32u).applied);
}

void TestRoundedCornerUnderlayPreservation()
{
    constexpr u32 kW = 64u;
    constexpr u32 kH = 64u;
    constexpr u32 kWallpaper = 0x00080C12u;
    constexpr u32 kLowerWin = 0x00AA44CCu;
    constexpr u32 kUpperWin = 0x00141A22u;
    constexpr u32 kRadius = 8u;

    u32 buf[kW * kH];
    u32 before[kW * kH];
    u32 scratch[64];

    // Paint wallpaper, then paint a lower window covering [0, 36) x [0, 64)
    // so the upper window's TL and BL corners overlap the lower window while
    // its TR and BR corners sit over wallpaper.
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            const u32 px = (x < 36u) ? kLowerWin : (kWallpaper + ((x ^ y) & 0x0Fu));
            buf[y * kW + x] = px;
            before[y * kW + x] = px;
        }
    }

    // Upper window rect [16, 56) x [12, 52) (40x40), radius 8.
    constexpr u32 kUx = 16u;
    constexpr u32 kUy = 12u;
    constexpr u32 kUw = 40u;
    constexpr u32 kUh = 40u;

    RoundedCornerUnderlay saved{};
    EXPECT_TRUE(CaptureRoundedCornerUnderlay(buf, kW, kH, kW, kUx, kUy, kUw, kUh, kRadius, &saved));
    EXPECT_TRUE(saved.active);
    EXPECT_EQ(saved.radius, kRadius);

    // Simulate WindowDraw + square content_fn filling the entire bounding box.
    for (u32 y = kUy; y < kUy + kUh; ++y)
    {
        for (u32 x = kUx; x < kUx + kUw; ++x)
        {
            buf[y * kW + x] = kUpperWin;
        }
    }

    EXPECT_TRUE(RestoreRoundedCornerUnderlay(buf, kW, kH, kW, saved));

    // Verify EVERY pixel in the upper window rect:
    //   - Outside the 4 corner arcs -> exact pre-window underlay (kLowerWin on left corners,
    //     exact wallpaper on right corners — NOT bare wallpaper over kLowerWin!).
    //   - On or inside the rounded curve -> kUpperWin preserved intact!
    for (u32 dy = 0u; dy < kUh; ++dy)
    {
        const u32 y = kUy + dy;
        u32 row_inset = 0u;
        if (dy < kRadius)
        {
            row_inset = RoundedCornerRowInset(kRadius, dy);
        }
        else if (dy >= kUh - kRadius)
        {
            row_inset = RoundedCornerRowInset(kRadius, kUh - 1u - dy);
        }

        for (u32 dx = 0u; dx < kUw; ++dx)
        {
            const u32 x = kUx + dx;
            const bool outside_corner = (dx < row_inset) || (dx >= kUw - row_inset);
            if (outside_corner)
            {
                EXPECT_EQ(buf[y * kW + x], before[y * kW + x]);
                if (x < 36u)
                {
                    EXPECT_EQ(buf[y * kW + x], kLowerWin);
                }
            }
            else
            {
                EXPECT_EQ(buf[y * kW + x], kUpperWin);
            }
        }
    }

    // Verify BackdropBlurAndTintRect with corner_radius also preserves corner underlays!
    for (u32 i = 0u; i < kW * kH; ++i)
    {
        buf[i] = before[i];
    }
    RoundedCornerUnderlay blur_corners{};
    const BackdropBlurRectResult bres = BackdropBlurAndTintRect(buf, kW, kH, kW, kUx, kUy, kUw, kUh, 4u, 2u,
                                                                0xA0131B25u, scratch, 64u, kRadius, &blur_corners);
    EXPECT_TRUE(bres.applied);
    // Extreme TL corner (kUx, kUy) is outside the arc and overlaps kLowerWin -> preserved!
    EXPECT_EQ(buf[kUy * kW + kUx], kLowerWin);
    // Extreme TR corner (kUx + kUw - 1, kUy) is outside the arc -> exact wallpaper preserved!
    EXPECT_EQ(buf[kUy * kW + (kUx + kUw - 1u)], before[kUy * kW + (kUx + kUw - 1u)]);
    // Interior centre pixel was blurred + tinted, so it changed from raw kLowerWin.
    EXPECT_TRUE(buf[(kUy + 20u) * kW + (kUx + 10u)] != kLowerWin);

    // Clamping + partially off-screen corner capture/restore safety.
    EXPECT_EQ(RoundedCornerClampRadius(12u, 12u, 99u), 6u);
    RoundedCornerUnderlay edge_saved{};
    EXPECT_TRUE(CaptureRoundedCornerUnderlay(buf, kW, kH, kW, 48u, 48u, 32u, 32u, 8u, &edge_saved));
    EXPECT_TRUE(RestoreRoundedCornerUnderlay(buf, kW, kH, kW, edge_saved));

    // Zero / radius=1 are clean no-ops.
    RoundedCornerUnderlay noop{};
    EXPECT_FALSE(CaptureRoundedCornerUnderlay(buf, kW, kH, kW, 8u, 8u, 20u, 20u, 0u, &noop));
    EXPECT_FALSE(CaptureRoundedCornerUnderlay(buf, kW, kH, kW, 8u, 8u, 20u, 20u, 1u, &noop));
}

void TestAuroraTitlebarButtonHoverStates()
{
    constexpr u32 kDarkTitle = 0x0015181Du;
    constexpr u32 kLightTitle = 0x00F7F9FCu;
    constexpr u32 kDanger = 0x00E3413Cu;

    // 1. Dark Aurora: idle buttons are transparent over frosted glass (no opaque box!).
    const TitlebarButtonVisual dark_min_idle =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Minimize, true, false, kDarkTitle, kDanger, 255u);
    const TitlebarButtonVisual dark_close_idle =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Close, true, false, kDarkTitle, kDanger, 255u);
    EXPECT_FALSE(dark_min_idle.paint_fill);
    EXPECT_FALSE(dark_min_idle.paint_border);
    EXPECT_FALSE(dark_close_idle.paint_fill);
    EXPECT_TRUE(ChromeRgbLuma(dark_min_idle.glyph_rgb) > 180u);

    // 2. Dark Aurora hover: min/max get sheer white glass highlight; close gets vivid red wash + white glyph.
    const TitlebarButtonVisual dark_max_hot =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Maximize, true, true, kDarkTitle, kDanger, 255u);
    EXPECT_TRUE(dark_max_hot.paint_fill);
    EXPECT_TRUE(dark_max_hot.alpha_blend_fill);
    EXPECT_TRUE(dark_max_hot.paint_top_sheen);
    EXPECT_FALSE(dark_max_hot.paint_border);
    EXPECT_EQ(dark_max_hot.fill_color & 0x00FFFFFFu, 0x00FFFFFFu);
    EXPECT_TRUE(((dark_max_hot.fill_color >> 24) & 0xFFu) >= 0x14u);
    EXPECT_EQ(dark_max_hot.glyph_rgb, 0x00FFFFFFu);
    EXPECT_EQ(dark_max_hot.hover_radius, 4u);

    const TitlebarButtonVisual dark_close_hot =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Close, true, true, kDarkTitle, kDanger, 255u);
    EXPECT_TRUE(dark_close_hot.paint_fill);
    EXPECT_TRUE(dark_close_hot.alpha_blend_fill);
    EXPECT_TRUE(dark_close_hot.paint_top_sheen);
    EXPECT_EQ(dark_close_hot.fill_color & 0x00FFFFFFu, kDanger);
    EXPECT_EQ((dark_close_hot.fill_color >> 24) & 0xFFu, 0xDCu);
    EXPECT_EQ(dark_close_hot.glyph_rgb, 0x00FFFFFFu);

    // 3. Light Aurora (DuetLight): dark legible glyphs at idle & min/max hover; white glyph on red close hover.
    const TitlebarButtonVisual light_min_idle =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Minimize, true, false, kLightTitle, kDanger, 255u);
    EXPECT_FALSE(light_min_idle.paint_fill);
    EXPECT_TRUE(ChromeRgbLuma(light_min_idle.glyph_rgb) < 80u);

    const TitlebarButtonVisual light_min_hot =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Minimize, true, true, kLightTitle, kDanger, 255u);
    EXPECT_TRUE(light_min_hot.paint_fill);
    EXPECT_TRUE(light_min_hot.alpha_blend_fill);
    EXPECT_TRUE(ChromeRgbLuma(light_min_hot.glyph_rgb) < 40u);

    const TitlebarButtonVisual light_close_hot =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Close, true, true, kLightTitle, kDanger, 255u);
    EXPECT_EQ(light_close_hot.fill_color & 0x00FFFFFFu, kDanger);
    EXPECT_EQ(light_close_hot.glyph_rgb, 0x00FFFFFFu);

    // 4. Flat themes (Classic / Slate10 / Amber): opaque fill + border + standing red close box preserved.
    const TitlebarButtonVisual flat_close_idle =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Close, false, false, 0x00205080u, 0x00C03030u, 100u);
    EXPECT_TRUE(flat_close_idle.paint_fill);
    EXPECT_FALSE(flat_close_idle.alpha_blend_fill);
    EXPECT_TRUE(flat_close_idle.paint_border);
    EXPECT_EQ(flat_close_idle.fill_color, 0x00C03030u);
    EXPECT_EQ(flat_close_idle.glyph_rgb, 0x00FFFFFFu);
    EXPECT_EQ(flat_close_idle.hover_radius, 0u);

    const TitlebarButtonVisual flat_min_hot =
        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Minimize, false, true, 0x00205080u, 0x00C03030u, 100u);
    EXPECT_TRUE(flat_min_hot.paint_fill);
    EXPECT_FALSE(flat_min_hot.alpha_blend_fill);
    EXPECT_EQ(flat_min_hot.fill_color, 0x005080B0u);
}

void TestAudit2CompositorHardening()
{
    // 1. Timer interval tick u32 wraparound hardening (M1: interval_ms >= 0xFFFFFFF7).
    EXPECT_EQ(ComputeTimerIntervalTicks(0u), 1u);
    EXPECT_EQ(ComputeTimerIntervalTicks(1u), 1u);
    EXPECT_EQ(ComputeTimerIntervalTicks(10u), 1u);
    EXPECT_EQ(ComputeTimerIntervalTicks(15u), 2u);
    EXPECT_EQ(ComputeTimerIntervalTicks(0xFFFFFFF7u), 429496729u);
    EXPECT_EQ(ComputeTimerIntervalTicks(0xFFFFFFFFu), 429496730u);
    EXPECT_TRUE(ComputeTimerIntervalTicks(0xFFFFFFFFu) <= kMaxTimerIntervalTicks);
    EXPECT_TRUE(kMaxWindowsPerProcess >= 4u && kReservedKernelWindowSlots >= 4u && kMaxTimersPerProcess >= 4u);

    // 2. Caret clipping strictly to owning window client rect + u32 wraparound (H3).
    {
        u32 rx = 0u;
        u32 ry = 0u;
        u32 rw = 0u;
        u32 rh = 0u;
        // Full-screen blackout attempt clipped strictly to client rect [100,400) x [130,330).
        EXPECT_TRUE(ClipRectToBoundsU32(100u, 130u, 300u, 200u, 0u, 0u, 1024u, 768u, &rx, &ry, &rw, &rh));
        EXPECT_EQ(rx, 100u);
        EXPECT_EQ(ry, 130u);
        EXPECT_EQ(rw, 300u);
        EXPECT_EQ(rh, 200u);

        // u32 wraparound width/height (x=10, w=0xFFFFFFF7) clips cleanly without wrap.
        EXPECT_TRUE(
            ClipRectToBoundsU32(100u, 130u, 300u, 200u, 10u, 10u, 0xFFFFFFF7u, 0xFFFFFFF7u, &rx, &ry, &rw, &rh));
        EXPECT_EQ(rx, 100u);
        EXPECT_EQ(ry, 130u);
        EXPECT_EQ(rw, 300u);
        EXPECT_EQ(rh, 200u);

        // Caret completely outside client rect produces no draw.
        EXPECT_FALSE(ClipRectToBoundsU32(100u, 130u, 300u, 200u, 500u, 500u, 2u, 16u, &rx, &ry, &rw, &rh));
    }

    // 3. Client-local primitive rect clipping in i64 against INT32_MIN / INT32_MAX (C3).
    {
        constexpr i32 kI32Max = 2147483647;
        constexpr i32 kI32Min = (-2147483647 - 1);
        u32 rx = 0u;
        u32 ry = 0u;
        u32 rw = 0u;
        u32 rh = 0u;

        EXPECT_FALSE(ClipClientRectI64(100u, 100u, 200u, 150u, kI32Max, 0, 50, 50, &rx, &ry, &rw, &rh));
        EXPECT_FALSE(ClipClientRectI64(100u, 100u, 200u, 150u, kI32Min, kI32Min, 50, 50, &rx, &ry, &rw, &rh));
        EXPECT_TRUE(ClipClientRectI64(100u, 100u, 200u, 150u, -20, -10, 50, 40, &rx, &ry, &rw, &rh));
        EXPECT_EQ(rx, 100u);
        EXPECT_EQ(ry, 100u);
        EXPECT_EQ(rw, 30u);
        EXPECT_EQ(rh, 30u);
        EXPECT_TRUE(ClipClientRectI64(100u, 100u, 200u, 150u, 10, 20, kI32Max, kI32Max, &rx, &ry, &rw, &rh));
        EXPECT_EQ(rx, 110u);
        EXPECT_EQ(ry, 120u);
        EXPECT_EQ(rw, 190u);
        EXPECT_EQ(rh, 130u);
    }

    // 4. Analytical Cohen-Sutherland i64 line clipping across extreme endpoints (C3).
    {
        constexpr i64 kI32Max = 2147483647LL;
        constexpr i64 kI32Min = -2147483648LL;
        i64 x0 = 0;
        i64 y0 = 0;
        i64 x1 = 0;
        i64 y1 = 0;

        // 2-billion-pixel horizontal line across [100, 400) x [100, 300) clips to exact 300-px span.
        EXPECT_TRUE(ClipSegmentToRectI64(-1000000000LL, 150LL, 1000000000LL, 150LL, 100LL, 100LL, 400LL, 300LL, &x0,
                                         &y0, &x1, &y1));
        EXPECT_EQ(x0, 100LL);
        EXPECT_EQ(y0, 150LL);
        EXPECT_EQ(x1, 399LL);
        EXPECT_EQ(y1, 150LL);

        // Full INT32_MIN..INT32_MAX diagonal clips without UBSAN overflow.
        EXPECT_TRUE(
            ClipSegmentToRectI64(kI32Min, kI32Min, kI32Max, kI32Max, 100LL, 100LL, 200LL, 200LL, &x0, &y0, &x1, &y1));
        EXPECT_EQ(x0, 100LL);
        EXPECT_EQ(y0, 100LL);
        EXPECT_EQ(x1, 199LL);
        EXPECT_EQ(y1, 199LL);

        // Completely exterior line rejected cleanly.
        EXPECT_FALSE(
            ClipSegmentToRectI64(-500LL, -500LL, -100LL, -100LL, 100LL, 100LL, 400LL, 300LL, &x0, &y0, &x1, &y1));
    }

    // 5. WindowSetCursor i64 delta clamping against 0x80000000 / 0xFFFFFFFF (C3).
    EXPECT_EQ(ClampCursorDeltaI64(0x80000000u, 500u, 1024u), static_cast<i8>(127));
    EXPECT_EQ(ClampCursorDeltaI64(0xFFFFFFFFu, 0u, 0u), static_cast<i8>(127));
    EXPECT_EQ(ClampCursorDeltaI64(0u, 500u, 1024u), static_cast<i8>(-128));
    EXPECT_EQ(ClampCursorDeltaI64(490u, 500u, 1024u), static_cast<i8>(-10));
    EXPECT_EQ(ClampCursorDeltaI64(512u, 500u, 1024u), static_cast<i8>(12));

    // 6. RestoreRoundedCornerUnderlay rejects forged counts/radii/undersized rects.
    {
        u32 fb[64 * 64];
        for (u32 i = 0u; i < 64u * 64u; ++i)
        {
            fb[i] = 0x00112233u;
        }
        RoundedCornerUnderlay forged{};
        forged.active = true;
        forged.x = 4u;
        forged.y = 4u;
        forged.w = 32u;
        forged.h = 32u;
        forged.radius = 8u;
        forged.count = kCornerUnderlayMaxPixels + 1u;
        EXPECT_FALSE(RestoreRoundedCornerUnderlay(fb, 64u, 64u, 64u, forged));

        forged.count = 16u;
        forged.radius = kCornerUnderlayMaxRadius + 1u;
        EXPECT_FALSE(RestoreRoundedCornerUnderlay(fb, 64u, 64u, 64u, forged));

        forged.radius = 8u;
        forged.w = 10u; // < 2 * radius
        EXPECT_FALSE(RestoreRoundedCornerUnderlay(fb, 64u, 64u, 64u, forged));

        // Verify O(radius) monotone corner-inset descent matches RoundedCornerRowInset bit-for-bit.
        for (u32 radius = 2u; radius <= 64u; ++radius)
        {
            const u64 r1 = static_cast<u64>(radius - 1u);
            const u64 r1_sq = r1 * r1;
            u32 dx = radius - 1u;
            for (u32 dy = 0u; dy < radius; ++dy)
            {
                const u64 vy = r1 - static_cast<u64>(dy);
                const u64 vy_sq = vy * vy;
                while (dx > 0u)
                {
                    const u64 next_vx = r1 - static_cast<u64>(dx - 1u);
                    if (next_vx * next_vx + vy_sq <= r1_sq)
                    {
                        --dx;
                    }
                    else
                    {
                        break;
                    }
                }
                EXPECT_EQ(dx, RoundedCornerRowInset(radius, dy));
            }
        }
    }
}

// One line of the box blur the way both passes worked before the vertical one
// was turned into a row sweep: `step` is 1 for a row and the pitch for a
// column. The oracle for the differential test and the bench's baseline.
void OldBlurLine(u32* line, u64 step, u32 n, u32 r, u32 tint_argb, u32* scratch)
{
    const u32 d = 2u * r + 1u;
    const u32 half = d / 2u;
    const u64 recip = ((1ULL << 24) + d - 1ULL) / d;
    const u8 tint_a = static_cast<u8>(tint_argb >> 24);
    u32 sr = ((line[0] >> 16) & 0xFFu) * (r + 1u);
    u32 sg = ((line[0] >> 8) & 0xFFu) * (r + 1u);
    u32 sb = (line[0] & 0xFFu) * (r + 1u);
    for (u32 k = 1u; k <= r; ++k)
    {
        const u32 pk = line[static_cast<u64>((k < n) ? k : (n - 1u)) * step];
        sr += (pk >> 16) & 0xFFu;
        sg += (pk >> 8) & 0xFFu;
        sb += pk & 0xFFu;
    }
    for (u32 i = 0u; i < n; ++i)
    {
        const u32 out_r = static_cast<u32>((static_cast<u64>(sr + half) * recip) >> 24);
        const u32 out_g = static_cast<u32>((static_cast<u64>(sg + half) * recip) >> 24);
        const u32 out_b = static_cast<u32>((static_cast<u64>(sb + half) * recip) >> 24);
        u32 px = (out_r << 16) | (out_g << 8) | out_b;
        if (tint_a != 0u)
        {
            px = BlendOver(px, tint_argb & 0x00FFFFFFu, tint_a);
        }
        scratch[i] = px;
        const u32 p_rem = line[static_cast<u64>((i >= r) ? (i - r) : 0u) * step];
        const u32 p_add = line[static_cast<u64>((i + r + 1u < n) ? (i + r + 1u) : (n - 1u)) * step];
        sr = sr + ((p_add >> 16) & 0xFFu) - ((p_rem >> 16) & 0xFFu);
        sg = sg + ((p_add >> 8) & 0xFFu) - ((p_rem >> 8) & 0xFFu);
        sb = sb + (p_add & 0xFFu) - (p_rem & 0xFFu);
    }
    for (u32 i = 0u; i < n; ++i)
    {
        line[static_cast<u64>(i) * step] = scratch[i];
    }
}

void OldBlur(u32* roi, u64 pitch, u32 w, u32 h, u32 r, u32 passes, u32 tint_argb, u32* scratch)
{
    for (u32 pass = 0u; pass < passes; ++pass)
    {
        for (u32 y = 0u; y < h; ++y)
        {
            OldBlurLine(roi + static_cast<u64>(y) * pitch, 1u, w, r, 0u, scratch);
        }
        for (u32 x = 0u; x < w; ++x)
        {
            OldBlurLine(roi + x, pitch, h, r, (pass + 1u == passes) ? tint_argb : 0u, scratch);
        }
    }
}

std::vector<u32> NoiseSurface(u32 pitch, u32 h, u32 seed)
{
    std::vector<u32> px(static_cast<std::size_t>(pitch) * h);
    u32 v = seed * 2654435761u + 1u;
    for (u32& p : px)
    {
        v ^= v << 13;
        v ^= v >> 17;
        v ^= v << 5;
        // Every fourth pixel at an extreme, so the sums reach their limits.
        p = ((v & 3u) == 0u) ? ((v & 4u) ? 0x00FFFFFFu : 0u) : (v & 0x00FFFFFFu);
    }
    return px;
}

void TestRowSweepMatchesColumnWalk()
{
    struct Roi
    {
        u32 x, y, w, h;
    };
    constexpr u32 kW = 301u;
    constexpr u32 kH = 67u;
    constexpr u32 kPitch = 320u;
    // Odd sizes, one-pixel edges, wider than one strip, and rects that reach
    // past the right and the bottom edge.
    const Roi rois[] = {
        {0u, 0u, kW, kH},     {3u, 5u, 1u, 1u},
        {7u, 2u, 1u, 40u},    {11u, 9u, 33u, 1u},
        {5u, 4u, 2u, 17u},    {13u, 1u, 17u, 18u},
        {1u, 3u, 257u, 9u},   {270u, 50u, 100u, 100u},
        {299u, 0u, 9u, 500u}, {0u, 66u, 0xFFFFFFFFu, 0xFFFFFFFFu},
    };
    // 19 pixels is the least a radius of 16 can work with (one column).
    const std::size_t scratch_sizes[] = {kBackdropBlurMaxLine, 301u, kBackdropBlurMaxRadius + 3u};
    const u32 tints[] = {0u, 0xA80E141Du};
    std::vector<u32> ref_scratch(kBackdropBlurMaxLine);
    u32 compared = 0u;
    u32 refused = 0u;
    u32 seed = 1u;
    for (u32 r = 0u; r <= kBackdropBlurMaxRadius; ++r)
    {
        for (u32 passes = 1u; passes <= kBackdropBlurMaxPasses; ++passes)
        {
            for (const Roi& roi : rois)
            {
                const u32 cw = std::min(roi.w, kW - roi.x);
                const u32 ch = std::min(roi.h, kH - roi.y);
                for (const std::size_t scratch_len : scratch_sizes)
                {
                    if (cw > scratch_len)
                    {
                        continue;
                    }
                    const u32 tint = tints[seed & 1u];
                    const std::vector<u32> src = NoiseSurface(kPitch, kH, seed++);
                    std::vector<u32> want = src;
                    std::vector<u32> got = src;
                    std::vector<u32> scratch(scratch_len); // exact size, ASan guards the ends
                    // The engines may blur a whole column at once, so the
                    // scratch must hold the longer side: a taller rect is
                    // refused and left as it was.
                    const bool fits = (r == 0u) || (ch <= scratch_len);
                    if (fits && r != 0u)
                    {
                        OldBlur(want.data() + static_cast<u64>(roi.y) * kPitch + roi.x, kPitch, cw, ch, r, passes, tint,
                                ref_scratch.data());
                    }
                    else if (fits && tint != 0u)
                    {
                        for (u32 y = 0u; y < ch; ++y)
                        {
                            for (u32 x = 0u; x < cw; ++x)
                            {
                                u32& p = want[static_cast<u64>(roi.y + y) * kPitch + roi.x + x];
                                p = BlendOver(p, tint & 0x00FFFFFFu, static_cast<u8>(tint >> 24));
                            }
                        }
                    }
                    const BackdropBlurRectResult res =
                        BackdropBlurAndTintRect(got.data(), kW, kH, kPitch, roi.x, roi.y, roi.w, roi.h, r, passes, tint,
                                                scratch.data(), scratch.size());
                    EXPECT_EQ(res.applied, fits && (r != 0u || tint != 0u));
                    EXPECT_TRUE(got == want);
                    refused += fits ? 0u : 1u;
                    ++compared;
                }
            }
        }
    }
    EXPECT_TRUE(compared > 1000u);
    EXPECT_EQ(refused, 96u); // the two tall rects with the 19 pixel scratch, 16 radii, 3 pass counts

    // Too little scratch for a single column: refused, nothing written.
    std::vector<u32> px = NoiseSurface(kPitch, kH, 77u);
    const std::vector<u32> before = px;
    std::vector<u32> tiny(kBackdropBlurMaxRadius + 2u);
    EXPECT_FALSE(
        BackdropBlurAndTintRect(px.data(), kW, kH, kPitch, 0u, 0u, 1u, 40u, 16u, 1u, 0u, tiny.data(), tiny.size())
            .applied);
    EXPECT_TRUE(px == before);
    EXPECT_EQ(BackdropBlurStripWidth(kBackdropBlurMaxLine, 16u), 208u);
    EXPECT_EQ(BackdropBlurStripWidth(kBackdropBlurMaxLine, 5u), 256u);
}

// Prints ns per pixel for one vertical pass, old walk against row sweep.
// Reported, not asserted: a loaded build machine must not fail the test.
void BenchVerticalPass()
{
    struct Size
    {
        u32 w, h;
    };
    const Size sizes[] = {{1280u, 48u}, {900u, 600u}, {1280u, 800u}};
    constexpr u32 kPitch = 1280u;
    constexpr u32 kRadius = 5u;
    std::vector<u32> scratch(kBackdropBlurMaxLine);
    for (const Size& size : sizes)
    {
        std::vector<u32> px = NoiseSurface(kPitch, size.h, 5u);
        const u32 strip = BackdropBlurStripWidth(scratch.size(), kRadius);
        double best[2] = {1e18, 1e18};
        for (u32 round = 0u; round < 7u; ++round)
        {
            for (u32 which = 0u; which < 2u; ++which)
            {
                const auto t0 = std::chrono::steady_clock::now();
                if (which == 0u)
                {
                    for (u32 x = 0u; x < size.w; ++x)
                    {
                        OldBlurLine(px.data() + x, kPitch, size.h, kRadius, 0u, scratch.data());
                    }
                }
                else
                {
                    for (u32 x = 0u; x < size.w; x += strip)
                    {
                        duetos::drivers::video::BackdropBlurColumns(px.data() + x, kPitch, std::min(strip, size.w - x),
                                                                    size.h, kRadius, 0u, u8{0}, scratch.data());
                    }
                }
                const std::chrono::duration<double, std::nano> dt = std::chrono::steady_clock::now() - t0;
                best[which] = std::min(best[which], dt.count() / (static_cast<double>(size.w) * size.h));
            }
        }
        std::printf("[blur-bench] vertical pass %ux%u r=%u: column walk %.2f ns/px, row sweep %.2f ns/px, %.1fx\n",
                    size.w, size.h, kRadius, best[0], best[1], best[0] / best[1]);
    }
}

} // namespace

int main()
{
    TestClipRectBoundsAndOverflow();
    TestDivRoundExhaustive();
    TestSolidColorPreservation();
    TestImpulseBlurAndStrictRoiIsolation();
    TestEdgeClippingSmallRoisAndPaddedPitch();
    TestAlphaTintFusionAndValidation();
    TestRoundedCornerUnderlayPreservation();
    TestAuroraTitlebarButtonHoverStates();
    TestAudit2CompositorHardening();
    TestRowSweepMatchesColumnWalk();
    BenchVerticalPass();

    return ::duetos_host_test::finish_main(__FILE__);
}
