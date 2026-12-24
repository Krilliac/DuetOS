// tests/host/test_direct_draw_present.cpp
//
// The boot splash draws straight into the live framebuffer, outside the
// compositor. On an adapter with a present hook (virtio-gpu, VMware SVGA II)
// such pixels stay invisible until the hook is told about them.
//
// drivers/video/splash.cpp is linked whole. The image guard's prompt is a
// composed frame; test_desktop_compose_screen.cpp checks what such an adapter
// shows of it.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/splash.h"
#include "drivers/video/theme.h"
#include "drivers/video/wallpaper.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
// Bounding box of what was drawn and not sent to the host yet.
struct Unsent
{
    u32 x0 = 0u, y0 = 0u, x1 = 0u, y1 = 0u;
    bool any = false;
    void Add(u32 x, u32 y, u32 w, u32 h)
    {
        if (!any)
        {
            x0 = x;
            y0 = y;
            x1 = x + w;
            y1 = y + h;
            any = true;
            return;
        }
        x0 = x < x0 ? x : x0;
        y0 = y < y0 ? y : y0;
        x1 = x + w > x1 ? x + w : x1;
        y1 = y + h > y1 ? y + h : y1;
    }
};
Unsent g_unsent;
u32 g_draws = 0u;

void Drew(u32 x, u32 y, u32 w, u32 h)
{
    ++g_draws;
    g_unsent.Add(x, y, w, h);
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
    FramebufferInfo fb{};
    fb.width = 1280u;
    fb.height = 800u;
    fb.pitch = 1280u * 4u;
    fb.bpp = 32u;
    return fb;
}
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32)
{
    Drew(x, y, w, h);
}
void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Drew(x, y, w, h);
}
void FramebufferDrawString(u32 x, u32 y, const char* text, u32, u32)
{
    u32 n = 0u;
    while (text[n] != '\0')
        ++n;
    Drew(x, y, n * 8u, 8u);
}
// The mark, the bar and the caption of the splash.
void FramebufferStrokeArc(duetos::i32 cx, duetos::i32 cy, duetos::i32 radius, duetos::i32, duetos::i32, u32 thickness,
                          u32)
{
    const u32 reach = static_cast<u32>(radius) + thickness;
    Drew(static_cast<u32>(cx) - reach, static_cast<u32>(cy) - reach, 2u * reach + 1u, 2u * reach + 1u);
}
void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Drew(x, y, w, h);
}
void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Drew(x, y, w, h);
}
void FramebufferDrawStringTransparent(u32 x, u32 y, const char* text, u32)
{
    u32 n = 0u;
    while (text[n] != '\0')
        ++n;
    Drew(x, y, n * 8u, 8u);
}
void FramebufferPresent()
{
    g_unsent = Unsent{};
}
void FramebufferPresentRect(u32 x, u32 y, u32 w, u32 h)
{
    if (g_unsent.any && x <= g_unsent.x0 && y <= g_unsent.y0 && x + w >= g_unsent.x1 && y + h >= g_unsent.y1)
        g_unsent = Unsent{};
}
const Theme& ThemeCurrent()
{
    static const Theme kTheme{};
    return kTheme;
}
void ChromeTextDraw(ChromeTextRole, u32 x, u32 y, const char*, u32, u32, ChromeTextWeight)
{
    Drew(x, y, 100u, 12u);
}
bool ChromeTextUsesTtf()
{
    return true;
}
u32 ChromeTextMeasure(ChromeTextRole, const char*, ChromeTextWeight)
{
    return 100u;
}
u32 ChromeTextCenterY(ChromeTextRole, u32 box_y, u32)
{
    return box_y;
}
void WallpaperPaint(u32)
{
    Drew(0u, 0u, 1280u, 800u);
}
bool WallpaperTick()
{
    return false;
}
} // namespace duetos::drivers::video

namespace
{
void TestSplashPhasesAreShown()
{
    using namespace duetos::drivers::video;
    g_unsent = Unsent{};
    SplashInit();
    g_draws = 0u;
    SplashAdvancePhase("compositor up");
    EXPECT_TRUE(g_draws != 0u);
    EXPECT_FALSE(g_unsent.any);
    g_draws = 0u;
    SplashDismiss();
    EXPECT_TRUE(g_draws != 0u);
    EXPECT_FALSE(g_unsent.any);
}
} // namespace

int main()
{
    TestSplashPhasesAreShown();
    return ::duetos_host_test::finish_main("direct_draw_present");
}
