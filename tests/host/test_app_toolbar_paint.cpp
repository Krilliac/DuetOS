// An app toolbar paints inside its own rectangle and ends in a hairline
// (lane fx-toolbar-launcher, picture review of 2026-12-21).
//
// The toolbar used to cast a soft shadow of its own. RenderSoftShadow paints
// only outside the rect it is given, so on every theme with tactility a dark
// band appeared in the title bar above each toolbar and in the app body below
// it. A bar inside a window casts no shadow (DIRECTION rule 21) and ends in a
// 1 px hairline, never in the accent (rule 22).
//
// app_toolbar.cpp, app_palette.cpp and shadow.cpp are compiled as they are,
// the theme table is lifted out of theme.cpp, and the framebuffer is a real
// pixel buffer with the kernel's own blend. Properties, on all 12 themes:
//   - no pixel outside the toolbar's bounds changes,
//   - every row but the last is the toolbar's fill,
//   - the last row is the palette hairline on a glass theme and
//     window_border on a bitmap theme.

#include "host_test_helper.h"

#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

#include <cstdio>
#include <vector>

namespace duetos::arch
{

void SerialWrite(const char* /*str*/) {}

} // namespace duetos::arch

namespace
{

constexpr duetos::u32 kScreenW = 400;
constexpr duetos::u32 kScreenH = 200;
// The marked ground: light enough that a black blend of any strength shows.
constexpr duetos::u32 kGround = 0x00C8D0E0;

std::vector<duetos::u32> g_px;

void Put(duetos::u32 x, duetos::u32 y, duetos::u32 rgb)
{
    if (x < kScreenW && y < kScreenH)
    {
        g_px[static_cast<size_t>(y) * kScreenW + x] = rgb & 0x00FFFFFFu;
    }
}

void Blend(duetos::u32 x, duetos::u32 y, duetos::u32 argb)
{
    if (x < kScreenW && y < kScreenH)
    {
        duetos::u32& dst = g_px[static_cast<size_t>(y) * kScreenW + x];
        dst = duetos::drivers::video::BlendOver(dst, argb & 0x00FFFFFFu, static_cast<duetos::u8>(argb >> 24));
    }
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
    info.width = kScreenW;
    info.height = kScreenH;
    info.pitch = kScreenW * 4u;
    info.bpp = 32;
    return info;
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Put(x + col, y + row, rgb);
        }
    }
}

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Blend(x + col, y + row, argb);
        }
    }
}

usize FramebufferBlendRgba(u32 x, u32 y, u32 w, u32 h, const u32* src_rgba, u32 src_pitch_px)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Blend(x + col, y + row, src_rgba[row * src_pitch_px + col]);
        }
    }
    return static_cast<usize>(w) * h;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    Blend(x, y, argb);
}

// shadow.cpp's debug strokes; no toolbar path reaches them.
void FramebufferDrawRoundRect(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*radius*/, u32 /*rgb*/) {}

namespace
{

// The twelve palettes, the kThemes table and g_current, as theme.cpp has them.
#include "tb_theme_tables.inc"

} // namespace

const Theme& ThemeCurrent()
{
    return *kThemes[static_cast<u32>(g_current)];
}

ThemeId ThemeCurrentId()
{
    return g_current;
}

// No runtime override in this fixture: the theme's own posture decides.
bool ThemeTactilityEffective()
{
    return ThemeCurrent().tactility_enabled;
}

u8 ThemeIntensityEffective(u8 raw)
{
    return raw;
}

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

constexpr u32 kBarX = 40;
constexpr u32 kBarY = 60;
constexpr u32 kBarW = 300;
constexpr u32 kBarH = 32;

u32 At(u32 x, u32 y)
{
    return g_px[static_cast<size_t>(y) * kScreenW + x];
}

bool InBar(u32 x, u32 y)
{
    return x >= kBarX && x < kBarX + kBarW && y >= kBarY && y < kBarY + kBarH;
}

void PaintBar(ThemeId id, u32 bg_rgb)
{
    g_current = id;
    g_px.assign(static_cast<size_t>(kScreenW) * kScreenH, kGround);
    app_widgets::AppToolbar bar{};
    bar.bounds = {kBarX, kBarY, kBarW, kBarH};
    bar.bg_rgb = bg_rgb;
    app_widgets::Compose compose{};
    bar.PaintSelf(compose);
}

u32 ChangedOutside()
{
    u32 changed = 0;
    for (u32 y = 0; y < kScreenH; ++y)
    {
        for (u32 x = 0; x < kScreenW; ++x)
        {
            if (!InBar(x, y) && At(x, y) != kGround)
            {
                ++changed;
            }
        }
    }
    return changed;
}

// Every pixel of rows [y0, y1) of the bar is `rgb`.
bool RowsAre(u32 y0, u32 y1, u32 rgb)
{
    for (u32 y = y0; y < y1; ++y)
    {
        for (u32 x = kBarX; x < kBarX + kBarW; ++x)
        {
            if (At(x, y) != (rgb & 0x00FFFFFFu))
            {
                return false;
            }
        }
    }
    return true;
}

} // namespace

int main()
{
    u32 themes_checked = 0;
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        const ThemeId id = static_cast<ThemeId>(i);
        PaintBar(id, 0);
        const Theme& theme = ThemeCurrent();

        const u32 outside = ChangedOutside();
        if (outside != 0)
        {
            std::fprintf(stderr, "theme %s: %u pixels changed outside the toolbar\n", theme.name, outside);
        }
        EXPECT_EQ(outside, 0u);

        // The fill: the theme's bar colour when the app passes none.
        EXPECT_TRUE(RowsAre(kBarY, kBarY + kBarH - 1, theme.taskbar_bg));

        // The last row is the hairline.
        const u32 hairline =
            theme.aurora_wallpaper ? app_widgets::AppPaletteFor(theme.role_client[0]).line : theme.window_border;
        if (!RowsAre(kBarY + kBarH - 1, kBarY + kBarH, hairline))
        {
            std::fprintf(stderr, "theme %s: bottom row is %06X, expected the hairline %06X\n", theme.name,
                         At(kBarX, kBarY + kBarH - 1), hairline);
        }
        EXPECT_TRUE(RowsAre(kBarY + kBarH - 1, kBarY + kBarH, hairline));
        if (theme.aurora_wallpaper)
        {
            // Never the accent (Duet Aero's window_border is its accent).
            EXPECT_TRUE(At(kBarX, kBarY + kBarH - 1) != (theme.taskbar_accent & 0x00FFFFFFu));
        }
        ++themes_checked;
    }
    EXPECT_EQ(themes_checked, 12u);

    // An app's own fill passes through and still casts nothing.
    PaintBar(ThemeId::DuetAeroLight, 0x00ABCDEF);
    EXPECT_EQ(ChangedOutside(), 0u);
    EXPECT_TRUE(RowsAre(kBarY, kBarY + kBarH - 1, 0x00ABCDEF));

    // Duet Aero's rule is the slate hairline over the window's solid body, not
    // the sky-blue accent 0x38BDF8.
    PaintBar(ThemeId::DuetAero, 0);
    EXPECT_EQ(At(kBarX + 10, kBarY + kBarH - 1), 0x00242937u);

    // A toolbar without area paints nothing at all.
    g_current = ThemeId::Duet;
    g_px.assign(static_cast<size_t>(kScreenW) * kScreenH, kGround);
    app_widgets::AppToolbar empty{};
    empty.bounds = {kBarX, kBarY, 0, kBarH};
    app_widgets::Compose compose{};
    empty.PaintSelf(compose);
    EXPECT_EQ(ChangedOutside(), 0u);
    EXPECT_TRUE(RowsAre(kBarY, kBarY + kBarH, kGround));

    return ::duetos_host_test::finish_main("tests/host/test_app_toolbar_paint.cpp");
}
