// The sign-in gate leaves nothing of the desktop on the screen, on any theme.
//
// WallpaperPaint fills the frame only on the Aurora palettes. Classic, Slate10,
// Amber and High Contrast get marks drawn over a ground that the caller has to
// lay first, as DesktopCompose does. The gate did not: after Ctrl+Alt+K the
// windows, their text and an open dialog stayed readable behind the card.
//
// The lines of GuiRepaint (kernel/security/login.cpp) from the start of the
// frame to the wallpaper, over a small frame of recorded pixels.
#include "host_test_helper.h"
#include "util/types.h"

#include <algorithm>
#include <vector>

namespace
{

using duetos::u32;

constexpr u32 kW = 32;
constexpr u32 kH = 24;
constexpr u32 kSecret = 0x00ABCDEF; // a pixel of the user's document

struct Frame
{
    u32 width = kW;
    u32 height = kH;
};
struct FakeTheme
{
    u32 desktop_bg = 0;
};

std::vector<u32> g_pixels;
FakeTheme g_theme;
bool g_wallpaper_fills = false;

[[maybe_unused]] Frame FramebufferGet()
{
    return {};
}
FakeTheme ThemeCurrent()
{
    return g_theme;
}
void FramebufferBeginCompose() {}
[[maybe_unused]] void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 py = y; py < std::min(y + h, kH); ++py)
    {
        for (u32 px = x; px < std::min(x + w, kW); ++px)
        {
            g_pixels[py * kW + px] = rgb;
        }
    }
}
void WallpaperPaint(u32 rgb)
{
    if (g_wallpaper_fills)
    {
        std::fill(g_pixels.begin(), g_pixels.end(), rgb);
    }
    else
    {
        g_pixels[5] = 0x00FFFFFF; // a flat theme's marks
    }
}

u32 SecretPixelsLeft(u32 desktop_bg, bool wallpaper_fills)
{
    g_pixels.assign(static_cast<size_t>(kW) * kH, kSecret);
    g_theme.desktop_bg = desktop_bg;
    g_wallpaper_fills = wallpaper_fills;
#include "lgo_backdrop.inc"
    return static_cast<u32>(std::count(g_pixels.begin(), g_pixels.end(), kSecret));
}

} // namespace

int main()
{
    // A theme whose wallpaper fills the frame, and one whose wallpaper does
    // not: with a coloured ground and with High Contrast's black.
    EXPECT_EQ(SecretPixelsLeft(0x00102030, true), 0u);
    EXPECT_EQ(SecretPixelsLeft(0x00102030, false), 0u);
    EXPECT_EQ(SecretPixelsLeft(0x00000000, false), 0u);
    return ::duetos_host_test::finish_main("login_gate_opaque");
}
