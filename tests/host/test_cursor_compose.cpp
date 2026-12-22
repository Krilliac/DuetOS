// A compose that does not hide the mouse pointer (kernel/drivers/video/cursor.cpp,
// compiled whole). The pointer must be in the published frame, and the pixels
// kept for erasing it must be those of that frame: a pointer that leaves later
// puts them back on the live surface.
//
// The framebuffer below has the parts that matter: writes go to the shadow
// during a compose and to the live surface otherwise, and the compose ends with
// a copy to the live surface.

#include "host_test_helper.h"

#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"

#include <initializer_list>

namespace
{
constexpr duetos::u32 kW = 200;
constexpr duetos::u32 kH = 120;
duetos::u32 g_live[kH][kW] = {};
duetos::u32 g_shadow[kH][kW] = {};
bool g_composing = false;
bool g_have_shadow = true;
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
    return info;
}
bool FramebufferComposeActive()
{
    return g_composing;
}
void FramebufferInvalidateSnapshot(u32, u32, u32, u32) {}
void FramebufferPresentRect(u32, u32, u32, u32) {} // no present hook here: test_cursor_present
void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    if (x < kW && y < kH)
        (g_composing ? g_shadow : g_live)[y][x] = rgb;
}
void FramebufferBlendPixel(u32 x, u32 y, u32)
{
    FramebufferPutPixel(x, y, 0x00808080u);
}
u32 FramebufferReadPixel(u32 x, u32 y)
{
    return (x < kW && y < kH) ? g_live[y][x] : 0;
}
u32 FramebufferReadComposePixel(u32 x, u32 y)
{
    return (x < kW && y < kH) ? (g_composing ? g_shadow : g_live)[y][x] : 0;
}

} // namespace duetos::drivers::video

#include "drivers/video/cursor.cpp"

using namespace duetos::drivers::video;
using duetos::u32;

namespace
{

// One DesktopCompose of a plain desktop.
void ComposeFrame(u32 rgb)
{
    g_composing = g_have_shadow;
    for (u32 y = 0; y < kH; ++y)
        for (u32 x = 0; x < kW; ++x)
            FramebufferPutPixel(x, y, rgb);
    CursorOverlayInCompose();
    if (g_composing)
        std::memcpy(g_live, g_shadow, sizeof(g_live));
    g_composing = false;
}

u32 CountNot(u32 rgb, u32 x0, u32 y0)
{
    u32 n = 0;
    for (u32 y = y0; y < y0 + 20; ++y)
        for (u32 x = x0; x < x0 + 12; ++x)
            n += (g_live[y][x] != rgb) ? 1u : 0u;
    return n;
}

} // namespace

int main()
{
    constexpr u32 kBefore = 0x00112233u;
    constexpr u32 kAfter = 0x00445566u;
    for (const bool shadow : {true, false})
    {
        g_have_shadow = shadow;
        g_ready = false;
        ComposeFrame(kBefore);
        CursorInit(kBefore);
        u32 x = 0, y = 0;
        CursorPosition(&x, &y);
        const u32 sprite = CountNot(kBefore, x, y);
        EXPECT_TRUE(sprite > 40);

        // The desktop changes below a parked pointer.
        ComposeFrame(kAfter);
        ComposeFrame(kAfter);
        EXPECT_TRUE(CountNot(kAfter, x, y) == sprite);

        // It moves away: the new content is there, not the one from before.
        CursorMove(40, 0);
        const u32 stale = CountNot(kAfter, x, y);
        std::printf("shadow %d: %u stale pixels where the pointer was\n", shadow ? 1 : 0, stale);
        EXPECT_TRUE(stale == 0);
        EXPECT_TRUE(CountNot(kAfter, x + 40, y) == sprite);
        CursorMove(-40, 0);
        EXPECT_TRUE(CountNot(kAfter, x + 40, y) == 0);
    }
    return duetos_host_test::finish_main("test_cursor_compose");
}
