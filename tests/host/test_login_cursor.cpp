// The mouse pointer on the sign-in screen: the real GuiRepaint
// (kernel/security/login.cpp) with the real pointer (kernel/drivers/video/cursor.cpp).
//
// The sign-in screen repaints by itself when a value of the status area changes
// and after every key. A frame without the pointer in it takes the pointer off
// the screen, and it stays away until the mouse moves again: CI's
// usb-tablet-smoke.sh saw a pointer that never came to the place it was sent to.
//
// The framebuffer below has the parts that matter: writes go to the shadow
// during a compose and to the live surface otherwise, and the compose ends with
// a copy to the live surface.

#include "host_test_helper.h"

#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"

#include <cstring>
#include <initializer_list>

namespace
{
constexpr duetos::u32 kW = 320;
constexpr duetos::u32 kH = 200;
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
void FramebufferBeginCompose()
{
    g_composing = g_have_shadow;
}
void FramebufferEndCompose()
{
    if (g_composing)
        std::memcpy(g_live, g_shadow, sizeof(g_live));
    g_composing = false;
}
void FramebufferPresent() {}
void FramebufferPresentRect(u32, u32, u32, u32) {} // no present hook here
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 yi = y; yi < y + h; ++yi)
        for (u32 xi = x; xi < x + w; ++xi)
            FramebufferPutPixel(xi, yi, rgb);
}

} // namespace duetos::drivers::video

#include "drivers/video/cursor.cpp"

// What GuiRepaint draws besides rectangles does not matter here.
namespace gate
{
using duetos::i32;
using duetos::u32;
using namespace duetos::drivers::video;
namespace drivers = duetos::drivers;

struct Colours
{
    u32 desktop_bg = 0x00101820u, banner_fg = 0x00F0F0F0u, taskbar_bg = 0x00202830u, window_border = 0x00405060u,
        taskbar_accent = 0x0030D0C0u;
};
Colours ThemeCurrent()
{
    return {};
}
void WallpaperPaint(u32 rgb)
{
    FramebufferFillRect(0, 0, kW, kH, rgb);
}
enum class ChromeTextRole
{
    Display,
    Title,
    Body,
    Caption
};
enum class ChromeTextWeight
{
    Regular,
    Bold
};
void ChromeTextDraw(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight = ChromeTextWeight::Regular) {}
u32 ChromeTextMeasure(ChromeTextRole, const char*)
{
    return 8;
}
u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 8;
}
void RenderSoftShadowWithStroke(i32, i32, u32, u32, u32, u32, u32, u32) {}
void FramebufferFillCircle(i32, i32, u32, u32) {}
void FramebufferDrawCircle(i32, i32, u32, u32) {}
void LoginFormatClock(char* out, u32)
{
    out[0] = '\0';
}
void LoginFormatDate(char* out, u32)
{
    out[0] = '\0';
}
constexpr u32 kFirstBootPwBuf = 16;
bool AuthFirstBootAdminPassword(char*, u32)
{
    return false;
}
bool AuthFirstBootPasswordWeak()
{
    return false;
}
void ScrubText(char* text, u32 size)
{
    std::memset(text, 0, size);
}
enum class Field
{
    Username,
    Password
};
struct
{
    const char* username = "";
    const char* status = nullptr;
    u32 password_len = 0;
    bool changing = false;
    Field focus = Field::Password;
} g_login;

} // namespace gate

namespace duetos::drivers::video
{
struct FieldFrameColours
{
    u32 body, stroke, accent;
};
void FieldFramePaint(u32 x, u32 y, u32 w, u32 h, const FieldFrameColours& colours, bool)
{
    FramebufferFillRect(x, y, w, h, colours.body);
}
} // namespace duetos::drivers::video

namespace duetos::security
{
// The image guard's prompt is not up here (test_desktop_compose_screen.cpp).
bool GuardPromptComposeGate()
{
    return false;
}
} // namespace duetos::security

namespace gate
{
#include "login_cursor_gui_paint.inc"
#include "login_cursor_gui_repaint.inc"
} // namespace gate

using namespace duetos::drivers::video;
using duetos::u32;

namespace
{

u32 g_empty[kH][kW]; // the sign-in screen without a pointer

u32 PointerPixels(u32 x0, u32 y0)
{
    u32 n = 0;
    for (u32 y = y0; y < y0 + kCursorHeight; ++y)
        for (u32 x = x0; x < x0 + kCursorWidth; ++x)
            n += (g_live[y][x] != g_empty[y][x]) ? 1u : 0u;
    return n;
}

u32 ChangedPixels()
{
    u32 n = 0;
    for (u32 y = 0; y < kH; ++y)
        for (u32 x = 0; x < kW; ++x)
            n += (g_live[y][x] != g_empty[y][x]) ? 1u : 0u;
    return n;
}

} // namespace

int main()
{
    for (const bool shadow : {true, false})
    {
        g_have_shadow = shadow;
        g_ready = false;
        gate::g_login.password_len = 0;
        gate::GuiRepaint();
        std::memcpy(g_empty, g_live, sizeof(g_empty));
        CursorInit(0);
        u32 x = 0, y = 0;
        CursorPosition(&x, &y);
        const u32 sprite = PointerPixels(x, y);
        EXPECT_TRUE(sprite > 40);

        // The pointer moves, then the screen repaints by itself.
        CursorMove(60, 40);
        gate::GuiRepaint();
        std::printf("shadow %d: %u of %u pointer pixels after a repaint\n", shadow ? 1 : 0,
                    PointerPixels(x + 60, y + 40), sprite);
        EXPECT_TRUE(PointerPixels(x + 60, y + 40) == sprite);
        EXPECT_TRUE(ChangedPixels() == sprite);

        // A second repaint without a move, as after a typed key.
        gate::g_login.password_len = 1;
        gate::GuiRepaint();
        EXPECT_TRUE(PointerPixels(x + 60, y + 40) == sprite);

        // It leaves nothing behind when it moves on.
        CursorMove(-60, -40);
        EXPECT_TRUE(PointerPixels(x, y) == sprite);
        EXPECT_TRUE(ChangedPixels() == sprite);

        // In the last corner the sprite is still whole.
        CursorMove(10000, 10000);
        gate::GuiRepaint();
        EXPECT_TRUE(ChangedPixels() == sprite);
        CursorMove(-10000, -10000);
        gate::GuiRepaint();
        EXPECT_TRUE(PointerPixels(0, 0) == sprite);
        EXPECT_TRUE(ChangedPixels() == sprite);

        // A caller that hides the pointer around the repaint shows it again.
        CursorHide();
        gate::GuiRepaint();
        EXPECT_TRUE(ChangedPixels() == 0);
        CursorShow();
        EXPECT_TRUE(ChangedPixels() == sprite);
    }
    return duetos_host_test::finish_main("test_login_cursor");
}
