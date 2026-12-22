// Covers kernel/apps/settings.h (ResolveAppThemeSurface) and
// kernel/drivers/video/app_widgets/app_palette.cpp (AppPaletteFor, the real
// TU) against kernel/drivers/video/widget.cpp: WindowDrawInternal, lifted
// verbatim (widget_paint_fixture.h), over the real theme table of theme.cpp.
//
// The body of an app window is solid colour_client. The surface colour an
// app computes for itself is therefore the same colour, on every theme and
// for every window role: a panel the app fills with its own surface colour
// (Settings fills its right-hand side) must not stand out from the body
// that WindowDrawInternal painted beside it.

#include "widget_paint_fixture.h"

#include "apps/settings.h"
#include "drivers/video/app_widgets/app_palette.h"

using namespace duetos::drivers::video;
using duetos::u32;
using duetos::apps::settings::AppThemeSurface;
using duetos::apps::settings::ResolveAppThemeSurface;

namespace
{

constexpr u32 kWinX = 40;
constexpr u32 kWinY = 30;
constexpr u32 kWinW = 320;
constexpr u32 kWinH = 220;
// Larger than any theme's window radius.
constexpr u32 kCornerSkip = 16;

AppThemeSurface SurfaceFor(u32 raw_client)
{
    const Theme& t = ThemeCurrent();
    return ResolveAppThemeSurface(raw_client, t.desktop_bg, t.console_fg, t.taskbar_accent, t.accent_peer, t.taskbar_bg,
                                  t.glass_alpha, t.aurora_wallpaper);
}

// What an app does: the right half in the surface colour of settings.h, a
// band at the top left in the body colour of the app palette. The rest of
// the client area is left to the window body.
void PaintAppPanels(u32 x, u32 y, u32 w, u32 h, void* cookie)
{
    const u32 raw_client = *static_cast<const u32*>(cookie);
    FramebufferFillRect(x + w / 2, y, w - w / 2, h, SurfaceFor(raw_client).bg);
    FramebufferFillRect(x, y, w / 2, h / 4, app_widgets::AppPaletteFor(raw_client).body);
}

void PaintNothing(u32, u32, u32, u32, void*) {}

void SetUpWindow(ThemeId id, u32 role, WindowContentFn painter, u32* raw_client)
{
    FixSetTheme(id);
    const Theme& t = ThemeCurrent();
    *raw_client = t.role_client[role];
    g_windows[0] = {};
    g_windows[0].chrome = WindowChrome{
        kWinX, kWinY, kWinW, kWinH, t.window_border, t.role_title[role], t.role_client[role], t.window_close, 0};
    g_windows[0].title = "App";
    g_windows[0].content_fn = painter;
    g_windows[0].content_cookie = raw_client;
    g_windows[0].alive = true;
    g_windows[0].visible = true;
    g_windows[0].opacity = 0xFF;
    g_z_order[0] = 0;
    g_z_order_count = 1;
    g_active_window = 0;
    g_widget_count = 0;
    g_compose_desktop_rgb = t.desktop_bg;
    FixStripes();
}

u32 TitleHeight()
{
    return ResolveTitlebarHeight(0, ThemeCurrent().title_bar_height);
}

// The colour WindowDrawInternal left in the middle of the left half, which
// neither painter touches.
u32 PaintedBodyRgb()
{
    const u32 x = kWinX + kWinW / 4;
    const u32 y = kWinY + TitleHeight() + (kWinH - TitleHeight()) / 2;
    return g_fb[y * kFixW + x];
}

// Body pixels that differ from `want`. Left out: the 2-px frame, the two
// divider rows under the title bar and the two bottom corner squares.
u32 BodyPixelsOff(u32 want)
{
    const u32 top = kWinY + TitleHeight() + 2;
    const u32 bottom = kWinY + kWinH - 2;
    u32 off = 0;
    for (u32 y = top; y < bottom; ++y)
    {
        for (u32 x = kWinX + 2; x < kWinX + kWinW - 2; ++x)
        {
            const bool corner_row = y >= bottom - kCornerSkip;
            const bool corner_col = x < kWinX + 2 + kCornerSkip || x >= kWinX + kWinW - 2 - kCornerSkip;
            if (corner_row && corner_col)
            {
                continue;
            }
            if (g_fb[y * kFixW + x] != want)
            {
                ++off;
            }
        }
    }
    return off;
}

// For every theme and every window role: the app's surface colour is the
// colour of the body, and a window whose painter fills panels with it shows
// one colour from edge to edge.
void TestAppSurfaceIsTheBodyColour()
{
    u32 glass_themes = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        const ThemeId id = static_cast<ThemeId>(i);
        for (u32 role = 0; role < static_cast<u32>(ThemeRole::kCount); ++role)
        {
            u32 raw_client = 0;
            SetUpWindow(id, role, PaintNothing, &raw_client);
            WindowDrawAllOrdered();
            const u32 body = PaintedBodyRgb();
            // The window body itself is one colour (test_window_solid_body).
            EXPECT_TRUE(BodyPixelsOff(body) == 0);

            const u32 surface = SurfaceFor(raw_client).bg;
            const u32 palette_body = app_widgets::AppPaletteFor(raw_client).body;
            if (surface != body || palette_body != body)
            {
                std::fprintf(stderr,
                             "theme %s role %u: window body 0x%06X, ResolveAppThemeSurface.bg 0x%06X, "
                             "AppPaletteFor.body 0x%06X\n",
                             ThemeCurrent().name, role, body, surface, palette_body);
            }
            EXPECT_TRUE(surface == body);
            EXPECT_TRUE(palette_body == body);

            SetUpWindow(id, role, PaintAppPanels, &raw_client);
            WindowDrawAllOrdered();
            const u32 seam = BodyPixelsOff(body);
            if (seam != 0)
            {
                std::fprintf(stderr, "theme %s role %u: %u pixel(s) of the app's panels differ from the body\n",
                             ThemeCurrent().name, role, seam);
            }
            EXPECT_TRUE(seam == 0);
        }
        const Theme& t = ThemeCurrent();
        if (t.glass_alpha != 0 && t.glass_alpha != 255)
        {
            ++glass_themes;
        }
    }
    // The loop must have met the glass themes, or it proved nothing.
    EXPECT_TRUE(glass_themes >= 4);
}

} // namespace

int main()
{
    TestAppSurfaceIsTheBodyColour();
    return ::duetos_host_test::finish_main("app_surface_solid_body");
}
