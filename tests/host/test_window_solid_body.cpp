// Covers kernel/drivers/video/widget.cpp: WindowDrawInternal and
// WindowDrawAllOrdered, lifted verbatim (widget_paint_fixture.h), over the
// real theme table of theme.cpp.
//
// The body of a window that has a content painter is solid colour_client on
// every theme: a painter that leaves part of the client area alone (Settings
// paints its right side only) must not let the window behind show through.
// A window without a painter keeps its frosted body, and the per-window
// opacity still blends the finished window exactly once.

#include "widget_paint_fixture.h"

using namespace duetos::drivers::video;
using duetos::u32;
using duetos::u8;

namespace
{

constexpr u32 kWinX = 40;
constexpr u32 kWinY = 30;
constexpr u32 kWinW = 320;
constexpr u32 kWinH = 220;
// Larger than any theme's window radius.
constexpr u32 kCornerSkip = 16;

void PaintNothing(u32, u32, u32, u32, void*) {}

void SetUpWindow(ThemeId id, bool with_painter, u8 opacity)
{
    FixSetTheme(id);
    const Theme& t = ThemeCurrent();
    g_windows[0] = {};
    g_windows[0].chrome =
        WindowChrome{kWinX, kWinY, kWinW, kWinH, t.window_border, t.role_title[0], t.role_client[0], t.window_close, 0};
    g_windows[0].title = "Settings";
    g_windows[0].content_fn = with_painter ? PaintNothing : nullptr;
    g_windows[0].alive = true;
    g_windows[0].visible = true;
    g_windows[0].opacity = opacity;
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

bool IsBodyRect(const PaintCall& c)
{
    return c.x == kWinX && c.y == kWinY + TitleHeight() && c.w == kWinW && c.h == kWinH - TitleHeight();
}

bool IsWindowRect(const PaintCall& c)
{
    return c.x == kWinX && c.y == kWinY && c.w == kWinW && c.h == kWinH;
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

u32 CountBodyCalls(PaintKind kind)
{
    u32 n = 0;
    for (const PaintCall& c : g_calls)
    {
        if (c.kind == kind && IsBodyRect(c))
        {
            ++n;
        }
    }
    return n;
}

bool GlassTheme()
{
    const Theme& t = ThemeCurrent();
    return ThemeTactilityEffective() && t.glass_alpha != 0 && t.glass_alpha != 255;
}

void ExpectSolidBody(const char* what)
{
    const u32 client = g_windows[0].chrome.colour_client & 0x00FFFFFFU;
    const u32 off = BodyPixelsOff(client);
    if (off != 0)
    {
        std::fprintf(stderr, "body not solid: theme %s (%s): %u pixel(s) differ from colour_client\n",
                     ThemeCurrent().name, what, off);
    }
    EXPECT_TRUE(off == 0);
    EXPECT_TRUE(CountBodyCalls(PaintKind::BackdropBlur) == 0);
    EXPECT_TRUE(CountBodyCalls(PaintKind::PreblurGlass) == 0);
    EXPECT_TRUE(CountBodyCalls(PaintKind::BlendFill) == 0);
}

// A window with a content painter that draws nothing: solid colour_client.
void TestPainterWindowIsSolid()
{
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        const ThemeId id = static_cast<ThemeId>(i);
        g_fix_preblurred = false;
        SetUpWindow(id, /*with_painter=*/true, 0xFF);
        WindowDrawAllOrdered();
        ExpectSolidBody("live frost");

        if (IsDuetAeroTheme(id))
        {
            g_fix_preblurred = true;
            SetUpWindow(id, true, 0xFF);
            WindowDrawAllOrdered();
            ExpectSolidBody("preblurred wallpaper");
            g_fix_preblurred = false;

            SetUpWindow(id, true, 0xFF);
            g_fix_shell_style.glass_refraction = ShellGlassMode::Solid;
            WindowDrawAllOrdered();
            ExpectSolidBody("glass mode solid");
        }
    }
}

// A window without a content painter keeps the frosted body.
void TestBareWindowKeepsFrost()
{
    u32 glass_themes = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        const ThemeId id = static_cast<ThemeId>(i);
        g_fix_preblurred = false;
        SetUpWindow(id, /*with_painter=*/false, 0xFF);
        const Theme& t = ThemeCurrent();
        const u32 client = g_windows[0].chrome.colour_client & 0x00FFFFFFU;
        WindowDrawAllOrdered();
        if (!GlassTheme())
        {
            EXPECT_TRUE(BodyPixelsOff(client) == 0);
            EXPECT_TRUE(CountBodyCalls(PaintKind::BackdropBlur) == 0);
            continue;
        }
        ++glass_themes;
        // One live frost pass (radius 4, one pass) tinted with the client colour.
        const u32 tint = (static_cast<u32>(t.glass_alpha) << 24) | client;
        u32 frost = 0;
        for (const PaintCall& c : g_calls)
        {
            if (c.kind == PaintKind::BackdropBlur && IsBodyRect(c) && c.c0 == tint && c.c1 == ((4U << 8) | 1U))
            {
                ++frost;
            }
        }
        EXPECT_TRUE(frost == 1);
        EXPECT_TRUE(BodyPixelsOff(BlendOver(kFixBlurredRgb, client, t.glass_alpha)) == 0);

        if (IsDuetAeroTheme(id))
        {
            const AeroGlassTokens tok = AeroGlassTokensForTheme(id);
            g_fix_preblurred = true;
            SetUpWindow(id, false, 0xFF);
            WindowDrawAllOrdered();
            EXPECT_TRUE(CountBodyCalls(PaintKind::PreblurGlass) == 1);
            EXPECT_TRUE(CountBodyCalls(PaintKind::BackdropBlur) == 0);
            g_fix_preblurred = false;

            SetUpWindow(id, false, 0xFF);
            g_fix_shell_style.glass_refraction = ShellGlassMode::Solid;
            WindowDrawAllOrdered();
            EXPECT_TRUE(BodyPixelsOff(tok.window_bg_argb & 0x00FFFFFFU) == 0);
        }
    }
    // The loop must have met the glass themes, or it proved nothing.
    EXPECT_TRUE(glass_themes >= 4);
    FixSetTheme(ThemeId::Duet);
    EXPECT_TRUE(GlassTheme());
    FixSetTheme(ThemeId::DuetAero);
    EXPECT_TRUE(GlassTheme());
    FixSetTheme(ThemeId::Classic);
    EXPECT_FALSE(GlassTheme());
    FixSetTheme(ThemeId::HighContrast);
    EXPECT_FALSE(GlassTheme());
}

// WindowSetOpacity: the finished window is blended toward the desktop once.
void TestOpacityBlendsOnce()
{
    const ThemeId ids[] = {ThemeId::Duet, ThemeId::DuetAero, ThemeId::Classic};
    for (const ThemeId id : ids)
    {
        for (const u8 opacity : {static_cast<u8>(0xFF), static_cast<u8>(0x80)})
        {
            SetUpWindow(id, /*with_painter=*/true, opacity);
            const u32 client = g_windows[0].chrome.colour_client & 0x00FFFFFFU;
            const u32 desktop = g_compose_desktop_rgb & 0x00FFFFFFU;
            WindowDrawAllOrdered();
            u32 whole_window_blends = 0;
            u32 blend_argb = 0;
            for (const PaintCall& c : g_calls)
            {
                if (c.kind == PaintKind::BlendFill && IsWindowRect(c))
                {
                    ++whole_window_blends;
                    blend_argb = c.c0;
                }
            }
            if (opacity == 0xFF)
            {
                EXPECT_TRUE(whole_window_blends == 0);
                EXPECT_TRUE(BodyPixelsOff(client) == 0);
                continue;
            }
            const u8 overlay_alpha = static_cast<u8>(0xFFU - opacity);
            EXPECT_TRUE(whole_window_blends == 1);
            EXPECT_TRUE(blend_argb == ((static_cast<u32>(overlay_alpha) << 24) | desktop));
            const u32 off = BodyPixelsOff(BlendOver(client, desktop, overlay_alpha));
            if (off != 0)
            {
                std::fprintf(stderr, "opacity 0x%02X: theme %s: %u body pixel(s) are not one blend of colour_client\n",
                             opacity, ThemeCurrent().name, off);
            }
            EXPECT_TRUE(off == 0);
        }
    }
}

} // namespace

int main()
{
    TestPainterWindowIsSolid();
    TestBareWindowKeepsFrost();
    TestOpacityBlendsOnce();
    return ::duetos_host_test::finish_main("window_solid_body");
}
