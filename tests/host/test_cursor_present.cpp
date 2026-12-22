// tests/host/test_cursor_present.cpp
//
// On an adapter with a present hook (virtio-gpu, VMware SVGA II) the host
// shows a pixel only after it was told about it. The pointer is drawn
// straight into the framebuffer between composes, so cursor.cpp has to tell
// it, or the pointer on screen stands still until something else composes.
//
// Real kernel/drivers/video/cursor.cpp over a framebuffer with a second
// "what the host shows" copy that only presented rectangles update.

#include "host_test_helper.h"

#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"

#include <vector>

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace video = duetos::drivers::video;

namespace duetos::drivers::video
{
void FramebufferPresentRect(u32 x, u32 y, u32 w, u32 h);
}

namespace
{
constexpr u32 kW = 320u;
constexpr u32 kH = 200u;
std::vector<u32> g_fb(kW* kH);
std::vector<u32> g_shown(kW* kH);
u64 g_presented_pixels = 0u;
u32 g_present_calls = 0u;
bool g_compose = false;

void PresentAll()
{
    g_shown = g_fb;
    g_present_calls = 0u;
    g_presented_pixels = 0u;
}

void TestMotionReachesTheHost()
{
    PresentAll();
    bool in_step = true;
    for (u32 i = 0u; i < 200u; ++i)
    {
        video::CursorMove(static_cast<i32>(i % 7u) - 3, static_cast<i32>(i % 5u) - 2);
        in_step = in_step && g_shown == g_fb;
    }
    EXPECT_TRUE(in_step);

    // A jump (absolute pointer) sends the two sprite areas, not all between.
    video::CursorMove(-1000, -1000);
    EXPECT_TRUE(g_shown == g_fb);
    g_presented_pixels = 0u;
    video::CursorMove(1000, 1000);
    EXPECT_TRUE(g_shown == g_fb);
    EXPECT_TRUE(g_presented_pixels != 0u && g_presented_pixels <= 2u * 12u * 20u);

    // No motion, nothing to send.
    g_present_calls = 0u;
    video::CursorMove(1000, 1000);
    EXPECT_EQ(g_present_calls, 0u);
}

void TestShapeColourAndShowReachTheHost()
{
    video::CursorMove(-100, -60);
    PresentAll();
    video::CursorSetShape(video::CursorShape::Hand);
    EXPECT_TRUE(g_shown == g_fb);
    EXPECT_TRUE(g_present_calls != 0u);

    PresentAll();
    video::CursorSetColours(0x00112233u, 0x00445566u);
    EXPECT_TRUE(g_shown == g_fb);
    EXPECT_TRUE(g_present_calls != 0u);

    u8 mask[12u * 20u];
    for (u8& m : mask)
        m = 2u;
    const u32 id = video::CursorRegisterCustom(mask, 3u, 3u, 0u);
    EXPECT_TRUE(id != 0u);
    PresentAll();
    video::CursorSetShapeCustom(id);
    EXPECT_TRUE(g_shown == g_fb);
    EXPECT_TRUE(g_present_calls != 0u);
    video::CursorSetShape(video::CursorShape::Arrow);

    // Hide, repaint underneath, show: what the compositor does around a frame.
    video::CursorHide();
    PresentAll();
    video::CursorShow();
    EXPECT_TRUE(g_shown == g_fb);
    EXPECT_TRUE(g_present_calls != 0u);
}

// Inside a compose the sprite goes to the off-screen frame, which the
// compositor presents itself.
void TestOverlayInComposeSendsNothing()
{
    PresentAll();
    g_compose = true;
    video::CursorOverlayInCompose();
    g_compose = false;
    EXPECT_EQ(g_present_calls, 0u);
}
} // namespace

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    FramebufferInfo fb{};
    fb.width = kW;
    fb.height = kH;
    fb.pitch = kW * 4u;
    fb.bpp = 32u;
    return fb;
}
bool FramebufferAvailable()
{
    return true;
}
bool FramebufferComposeActive()
{
    return g_compose;
}
void FramebufferInvalidateSnapshot(u32, u32, u32, u32) {}
u32 FramebufferReadPixel(u32 x, u32 y)
{
    return (x < kW && y < kH) ? g_fb[y * kW + x] : 0u;
}
u32 FramebufferReadComposePixel(u32 x, u32 y)
{
    return FramebufferReadPixel(x, y);
}
void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    if (x < kW && y < kH)
        g_fb[y * kW + x] = rgb;
}
void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    FramebufferPutPixel(x, y, argb & 0x00FFFFFFu);
}
void FramebufferPresentRect(u32 x, u32 y, u32 w, u32 h)
{
    ++g_present_calls;
    g_presented_pixels += static_cast<u64>(w) * h;
    for (u32 yy = y; yy < y + h && yy < kH; ++yy)
        for (u32 xx = x; xx < x + w && xx < kW; ++xx)
            g_shown[yy * kW + xx] = g_fb[yy * kW + xx];
}
} // namespace duetos::drivers::video

int main()
{
    for (u32 i = 0u; i < kW * kH; ++i)
        g_fb[i] = 0x00100000u + i;
    video::CursorInit(0x00204060u);
    TestMotionReachesTheHost();
    TestShapeColourAndShowReachTheHost();
    TestOverlayInComposeSendsNothing();
    return ::duetos_host_test::finish_main("cursor_present");
}
