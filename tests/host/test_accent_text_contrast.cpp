// tests/host/test_accent_text_contrast.cpp
//
// The accent as text: every theme table (the real theme.cpp) through the two
// places apps take it from, ResolveAppThemeSurface (kernel/apps/settings.h:
// headings, the selected tab of Clock, Firewall and Settings) and the ABI
// pills (kernel/drivers/video/app_widgets/app_text.cpp).
// 4.5:1 is the WCAG 2.x minimum for text of this size. A light theme has dark
// clients (ImageView, Terminal) and a dark one a cream client (Notes), so one
// ink per theme is not enough.

#include "host_test_helper.h"

#include "ui_theme_host.h"

#include "apps/settings.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_text.h"
#include "drivers/video/contrast.h"

#include <cstdio>

namespace duetos::drivers::video
{
// Only the file tile's outline, which nothing here looks at.
void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;
using namespace duetos::drivers::video::app_widgets;
using duetos::u32;
using ui_theme_host::Canvas;
using ui_theme_host::TextDraws;
using ui_theme_host::WcagContrast;

u32 g_theme = 0;
u32 g_role = 0;

void ExpectReadable(const char* what, u32 ink, u32 bg)
{
    const double ratio = WcagContrast(ink, bg);
    if (ratio < 4.5)
        std::fprintf(stderr, "theme %u role %u: %s %06X on %06X is %.2f:1\n", g_theme, g_role, what, ink, bg, ratio);
    EXPECT_TRUE(ratio >= 4.5);
}

// The ink and the fill of the one label `draw` paints.
template <typename Draw> void ExpectLabelReadable(const char* what, u32 bg, Draw&& draw)
{
    Canvas().Reset(120, 40, bg);
    TextDraws().clear();
    draw();
    EXPECT_EQ(TextDraws().size(), std::size_t(1));
    if (!TextDraws().empty())
        ExpectReadable(what, TextDraws().back().fg, TextDraws().back().backdrop);
}

} // namespace

int main()
{
    // The rule itself, for tints and fills of every kind: a readable tint is
    // not touched, any other one becomes readable.
    for (u32 face = 0; face < 512; ++face)
    {
        const u32 bg = ((face >> 6) * 36U) << 16 | (((face >> 3) & 7U) * 36U) << 8 | (face & 7U) * 36U;
        for (const u32 tint : {0x000F8C80U, 0x000078D7U, 0x00FFC046U, 0x008B5CF6U, 0x00000000U, 0x00FFFFFFU, bg})
        {
            const u32 ink = ReadableTint(tint, bg);
            ExpectReadable("tint", ink, bg);
            EXPECT_TRUE(ink == tint || ContrastRatioX1000(tint, bg) < kContrastTextMinX1000);
        }
    }

    for (g_theme = 0; g_theme < static_cast<u32>(ThemeId::kCount); ++g_theme)
    {
        ThemeSet(static_cast<ThemeId>(g_theme));
        const Theme& th = ThemeCurrent();
        for (g_role = 0; g_role < static_cast<u32>(ThemeRole::kCount); ++g_role)
        {
            const u32 body = th.role_client[g_role];
            const auto s = duetos::apps::settings::ResolveAppThemeSurface(
                body, th.desktop_bg, th.console_fg, th.taskbar_accent, th.accent_peer, th.taskbar_bg, th.glass_alpha,
                th.aurora_wallpaper);
            ExpectReadable("heading on the body", s.header_fg, s.bg);
            ExpectReadable("heading on the recess", s.header_fg, s.surface_recess);
            ExpectReadable("heading on the wash", s.header_fg, s.surface_wash);
            ExpectReadable("selected tab", s.sel_fg, s.sel_bg);

            const AppPalette p = AppPaletteFor(body);
            if (!p.aurora)
                continue; // the bitmap themes draw no pills
            for (const u32 bg : {p.body, p.wash, p.sel})
            {
                for (const u32 ink : {p.accent, p.accent_peer})
                {
                    ExpectLabelReadable("ABI pill", bg, [&] { AppPillDraw(4, 4, 24, "PE", ink, bg); });
                }
            }
        }
    }
    return ::duetos_host_test::finish_main("tests/host/test_accent_text_contrast.cpp");
}
