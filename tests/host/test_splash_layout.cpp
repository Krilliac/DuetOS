// tests/host/test_splash_layout.cpp
//
// Boot splash (kernel/drivers/video/splash.cpp), painted into a framebuffer
// made of memory over a wallpaper that is not one flat colour (like the
// aurora backdrop), with the real theme tables:
//   - after SplashDismiss the screen is the wallpaper again, every pixel:
//     no band left where the caption was;
//   - the caption is never drawn in an ink that cannot be read against
//     what is behind it (4.5:1), on light themes as well as dark ones;
//   - the progress bar only ever grows, one step per phase, and is full at
//     the last phase; the mark and the caption sit where the layout says.

#include "host_test_helper.h"

#include "ui_theme_host.h"

#include "drivers/video/splash.h"
#include "drivers/video/ui_metrics.h"
#include "drivers/video/wallpaper.h"

#include <cstdio>
#include <vector>

namespace
{

using namespace duetos::drivers::video;
using ui_theme_host::Canvas;
using ui_theme_host::TextDraws;
using ui_theme_host::WcagContrast;

// A backdrop that stays close to the theme's desktop colour but differs
// from pixel to pixel, so a flat fill on top of it can be told apart.
duetos::u32 WallpaperPixel(duetos::u32 x, duetos::u32 y, duetos::u32 desktop_rgb)
{
    // The variation runs away from the text colour (a light desktop gets
    // lighter, a dark one darker), as a wallpaper made for a theme does: a
    // theme whose ink is only just readable on its plain desktop colour
    // (Duet Classic: white on teal, 4.77:1) must not fail on the fake.
    const duetos::u8 alpha = static_cast<duetos::u8>(4U + ((x * 7U + y * 13U) % 12U));
    const bool light = ((desktop_rgb >> 8) & 0xFFU) > 128U;
    return BlendOver(desktop_rgb & 0x00FFFFFFU, light ? 0x00FFFFFFU : 0x00000000U, alpha);
}

// What an adapter that has to be told about a change (virtio-gpu, SVGA II)
// shows: the canvas as it was at the last present.
std::vector<duetos::u32> g_presented;

duetos::u32 CountPixelsThatAreNotWallpaper()
{
    const duetos::u32 desktop = ThemeCurrent().desktop_bg;
    duetos::u32 count = 0;
    for (duetos::u32 y = 0; y < Canvas().height; ++y)
        for (duetos::u32 x = 0; x < Canvas().width; ++x)
            if (Canvas().At(x, y) != WallpaperPixel(x, y, desktop))
                ++count;
    return count;
}

} // namespace

namespace duetos::drivers::video
{

void WallpaperPaint(u32 desktop_rgb)
{
    for (u32 y = 0; y < Canvas().height; ++y)
        for (u32 x = 0; x < Canvas().width; ++x)
            Canvas().Put(x, y, WallpaperPixel(x, y, desktop_rgb));
}

void FramebufferPresent()
{
    g_presented = Canvas().pixels;
}

bool WallpaperTick()
{
    return false;
}

} // namespace duetos::drivers::video

int main()
{
    struct Mode
    {
        duetos::u32 w;
        duetos::u32 h;
    };
    const Mode modes[] = {{1024, 768}, {1280, 800}, {1920, 1080}};

    for (const Mode& mode : modes)
    {
        for (duetos::u32 id = 0; id < static_cast<duetos::u32>(ThemeId::kCount); ++id)
        {
            ThemeSet(static_cast<ThemeId>(id));
            Canvas().Reset(mode.w, mode.h, 0);
            TextDraws().clear();

            // The boot self-test walks init -> two phases -> dismiss on the
            // live framebuffer; it is the only way to run the cycle more
            // than once.
            SplashSelfTest();
            EXPECT_TRUE(SplashSelfTestPassed());

            const duetos::u32 left_over = CountPixelsThatAreNotWallpaper();
            if (left_over != 0)
                std::fprintf(stderr, "%s %ux%u: %u pixels differ from the wallpaper after SplashDismiss\n",
                             ThemeCurrent().name, mode.w, mode.h, left_over);
            EXPECT_EQ(left_over, 0U);

            // Every caption that was drawn could be read.
            EXPECT_TRUE(!TextDraws().empty());
            double worst = 21.0;
            for (const ui_theme_host::TextDraw& draw : TextDraws())
            {
                const double ratio = WcagContrast(draw.fg, draw.backdrop);
                if (ratio < worst)
                    worst = ratio;
            }
            if (worst < 4.5)
                std::fprintf(stderr, "%s %ux%u: caption ink is %.2f:1 against its backdrop, needs 4.5:1\n",
                             ThemeCurrent().name, mode.w, mode.h, worst);
            EXPECT_TRUE(worst >= 4.5);
        }
    }

    // ---- the pure pieces ----
    duetos::u32 last = 0;
    for (duetos::u32 done = 0; done <= kSplashPhaseCount + 4U; ++done)
    {
        EXPECT_TRUE(SplashProgressPermille(done) >= last);
        last = SplashProgressPermille(done);
    }
    EXPECT_EQ(SplashProgressPermille(0), 0U);
    EXPECT_EQ(SplashProgressPermille(kSplashPhaseCount), 1000U);
    for (const Mode& mode : modes)
    {
        const SplashLayout l = SplashLayoutFor(mode.w, mode.h);
        EXPECT_TRUE(l.show_mark);
        // Centred, in this order from the top: mark, bar, caption; all on screen.
        EXPECT_EQ(l.bar_x * 2U + l.bar_w, mode.w);
        EXPECT_TRUE(l.mark_cy + l.ring_radius < l.bar_y);
        EXPECT_TRUE(l.bar_y + l.bar_h <= l.caption_y);
        EXPECT_TRUE(l.caption_y + l.caption_h < mode.h);
        EXPECT_TRUE(l.mark_cx > l.ring_offset + l.ring_radius);
    }
    EXPECT_FALSE(SplashLayoutFor(200, 100).show_mark);

    // ---- one real boot sequence ----
    ThemeSet(ThemeId::Duet);
    Canvas().Reset(1024, 768, 0);
    TextDraws().clear();
    const SplashLayout l = SplashLayoutFor(1024, 768);
    const duetos::u32 fill_rgb = UiAccentFill(ThemeCurrent());
    auto bar_fill = [&]()
    {
        duetos::u32 n = 0;
        for (duetos::u32 x = l.bar_x; x < l.bar_x + l.bar_w; ++x)
            if (Canvas().At(x, l.bar_y + l.bar_h / 2U) == fill_rgb)
                ++n;
        return n;
    };
    SplashInit();
    EXPECT_EQ(bar_fill(), 0U);
    // The mark is up before the first phase: the left ring's leftmost
    // point is the theme's accent.
    EXPECT_EQ(Canvas().At(l.mark_cx - l.ring_offset - l.ring_radius, l.mark_cy),
              ThemeCurrent().taskbar_accent & 0x00FFFFFFU);
    const char* const phases[kSplashPhaseCount] = {"framebuffer up", "chrome fonts", "theme online",
                                                   "compositor up",  "auth ready",   "login starting"};
    duetos::u32 previous = 0;
    for (const char* phase : phases)
    {
        SplashAdvancePhase(phase);
        const duetos::u32 now = bar_fill();
        if (now <= previous)
            std::fprintf(stderr, "phase \"%s\": bar fill %u px, was %u px\n", phase, now, previous);
        EXPECT_TRUE(now > previous);
        previous = now;
        EXPECT_TRUE(g_presented == Canvas().pixels);
        // The caption was drawn inside its band.
        ASSERT_TRUE(!TextDraws().empty());
        EXPECT_TRUE(TextDraws().back().y >= l.caption_y);
        EXPECT_TRUE(TextDraws().back().y + 8U <= l.caption_y + l.caption_h);
    }
    EXPECT_EQ(previous, l.bar_w);
    // The boot self-test runs while the splash is up and puts it back at
    // the end: an adapter that must be told has to see that as well.
    SplashSelfTest();
    EXPECT_EQ(bar_fill(), l.bar_w);
    EXPECT_TRUE(g_presented == Canvas().pixels);
    SplashDismiss();
    EXPECT_EQ(CountPixelsThatAreNotWallpaper(), 0U);
    EXPECT_TRUE(g_presented == Canvas().pixels);

    return ::duetos_host_test::finish_main("tests/host/test_splash_layout.cpp");
}
