// Gfx Demo auto-cycle (kernel/apps/gfxdemo.cpp, compiled whole): an effect stays
// for 12 seconds, however many composes draw the window in that time.

#include "host_test_helper.h"

#include "apps/gfxdemo.h"
#include "apps/gfxdemo_modes.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "time/tick.h"

static duetos::u64 g_now = 5000;

namespace duetos::arch
{
void SerialWrite(const char*) {}
u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

namespace duetos::time
{
u64 TickCount()
{
    return g_now;
}
} // namespace duetos::time

namespace duetos::drivers::video
{
static Theme g_theme{};
const Theme& ThemeCurrent()
{
    return g_theme;
}
WindowHandle WindowActive()
{
    return 1;
}
static WindowContentFn g_draw = nullptr;
void WindowSetContentDraw(WindowHandle, WindowContentFn fn, void*)
{
    g_draw = fn;
}
void WindowSetRepaintPeriod(WindowHandle, u32) {}
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferDrawString(u32, u32, const char*, u32, u32) {}
u32 ChromeTextMeasure(ChromeTextRole, const char*, ChromeTextWeight)
{
    return 0;
}
u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 8;
}
void ChromeTextDraw(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight) {}
// What AppLabel asks besides: 8x8 text, set at the top of its box.
void ChromeTextDrawClippedTo(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight, const ChromeTextClip&)
{
}
bool ChromeTextUsesTtf()
{
    return false;
}
u32 ChromeTextCenterY(ChromeTextRole, u32 box_y, u32)
{
    return box_y;
}
} // namespace duetos::drivers::video

namespace duetos::apps::gfxdemo
{
void ResetParticles(u32) {}
void ResetStarfield(u32) {}
void ResetFire(u32) {}

// Only the app's boot self-test uses these; it does not run here.
i32 SinQ15(u32)
{
    return 0;
}
i32 CosQ15(u32)
{
    return 0;
}
i32 FxMul(i32, i32)
{
    return 0;
}
u32 PrngNext(u32*)
{
    return 0;
}
u32 MandelbrotEscape(i32, i32, u32)
{
    return 0;
}

static Mode g_drawn = Mode::Count;
void RenderPlasma(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::Plasma;
}
void RenderMandelbrot(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::Mandelbrot;
}
void RenderCube(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::Cube;
}
void RenderParticles(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::Particles;
}
void RenderStarfield(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::Starfield;
}
void RenderFire(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::Fire;
}
void RenderVulkanCube(u32, u32, u32, u32, u32)
{
    g_drawn = Mode::VulkanCube;
}
} // namespace duetos::apps::gfxdemo

#include "apps/gfxdemo.cpp"

using namespace duetos::apps::gfxdemo;

int main()
{
    GfxDemoInit(1);
    const auto draw = [] { duetos::drivers::video::g_draw(0, 0, 340, 280, nullptr); };

    // A window drag: 100 composes in one second.
    for (int i = 0; i < 100; ++i)
    {
        ++g_now;
        draw();
    }
    EXPECT_TRUE(g_drawn == Mode::Plasma);

    // The next effect comes after 12 s, also when composes were rare.
    g_now += 1100;
    draw(); // notices the end of the period
    draw();
    EXPECT_TRUE(g_drawn == Mode::Mandelbrot);
    g_now += 1100;
    draw();
    draw();
    EXPECT_TRUE(g_drawn == Mode::Mandelbrot);
    g_now += 100;
    draw();
    draw();
    EXPECT_TRUE(g_drawn == Mode::Cube);

    return duetos_host_test::finish_main("test_gfxdemo_cycle");
}
