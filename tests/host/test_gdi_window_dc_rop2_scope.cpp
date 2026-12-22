// tests/host/test_gdi_window_dc_rop2_scope.cpp
//
// Raster operations on a window DC combine with the window's OWN content,
// never with what the screen shows at that place. Two windows, two owners:
// B lies on top of A; A's owner draws with a destination-keeping ROP2 and
// reads the result back.
//
// The display list (recording, replay, readback) and the GDI entry point are
// the kernel's own code, extracted from widget.cpp and gdi_objects.cpp. The
// screen is an array that a small compositor paints in z-order.

#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/titlebar_buttons.h"
#include "drivers/video/widget.h"
#include "drivers/video/win_gdi_raster.h"
#include "subsystems/win32/gdi_objects.h"
#include "subsystems/win32/gdi_surface_math.h"

#include <cstdlib>
#include <initializer_list>

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
constexpr u32 kScreenW = 96;
constexpr u32 kScreenH = 80;
u32 g_screen[kScreenW * kScreenH] = {};
u32 g_live_reads = 0;
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::drivers::video
{
Theme g_theme{};
const Theme& ThemeCurrent()
{
    return g_theme;
}
const u8* Font8x8Lookup(char)
{
    static const u8 blank[8] = {};
    return blank;
}
void CompositorLock() {}
void CompositorUnlock() {}

bool FramebufferAvailable()
{
    return true;
}
FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = kScreenW;
    info.height = kScreenH;
    return info;
}
u32 FramebufferReadPixel(u32 x, u32 y)
{
    ++g_live_reads;
    return (x < kScreenW && y < kScreenH) ? g_screen[y * kScreenW + x] : 0;
}
u32 FramebufferReadComposePixel(u32 x, u32 y)
{
    return (x < kScreenW && y < kScreenH) ? g_screen[y * kScreenW + x] : 0;
}
void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    if (x < kScreenW && y < kScreenH)
        g_screen[y * kScreenW + x] = rgb;
}
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    for (u32 j = 0; j < h; ++j)
        for (u32 i = 0; i < w; ++i)
            FramebufferPutPixel(x + i, y + j, rgb);
}
void FramebufferBlit(u32 x, u32 y, const u32* src, u32 w, u32 h, u32 pitch_px)
{
    for (u32 j = 0; j < h; ++j)
        for (u32 i = 0; i < w; ++i)
            FramebufferPutPixel(x + i, y + j, src[j * pitch_px + i]);
}

namespace
{
#include "rop2_scope_window_struct.inc"
#include "rop2_scope_replay.inc"
constexpr u32 kTestWindows = 2;
bool WindowValid(WindowHandle h)
{
    return h < kTestWindows && g_windows[h].alive;
}
u32 EffectiveTitleHeight(const WindowChrome& w)
{
    return ResolveTitlebarHeight(w.title_height, g_theme.title_bar_height);
}
void CopyAsciiClamped(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    for (; src != nullptr && i + 1 < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}
// From GdiPoolAlloc up to the end of WindowClientReadPixel. The span closes
// this anonymous namespace itself and ends in a function header.
#include "rop2_scope_record.inc"
;
#include "rop2_scope_clear_list.inc"
#include "rop2_scope_client_rect.inc"

// Bottom to top: window 0, then window 1, the way DesktopCompose does it.
void DesktopCompose(u32 desktop_rgb, const char*)
{
    FramebufferFillRect(0, 0, kScreenW, kScreenH, desktop_rgb);
    for (WindowHandle h = 0; h < kTestWindows; ++h)
    {
        if (!g_windows[h].alive)
            continue;
        const WindowChrome& c = g_windows[h].chrome;
        const TitlebarRect r = ComputeWindowClientRect(c.x, c.y, c.w, c.h, EffectiveTitleHeight(c));
        FramebufferFillRect(r.x, r.y, r.w, r.h, c.colour_client);
        FbGdiSink sink{r.x, r.y};
        u64 work = kGdiWindowWorkBudget;
        for (u32 p = 0; p < g_windows[h].prim_count; ++p)
            ReplayGdiPrim(sink, g_windows[h], g_windows[h].prims[p], r.w, r.h, &work);
    }
}
} // namespace duetos::drivers::video

namespace duetos::subsystems::win32
{
__extension__ using GdiU128 = unsigned __int128;
static u8 g_test_rop2 = kRop2CopyPen;
static u8 ResolveWindowDcRop2(u64)
{
    return g_test_rop2;
}
// HWND n is window n - 1; only its owner may name it.
static u32 HwndToCompositorHandleForCaller(u64 hwnd, u64 pid)
{
    using namespace duetos::drivers::video;
    const u32 h = static_cast<u32>(hwnd) - 1u;
    return (WindowValid(h) && g_windows[h].owner_pid == pid) ? h : kWindowInvalid;
}
#include "rop2_scope_clip.inc"
#include "rop2_scope_bitmap_rect.inc"
#include "rop2_scope_bitmap_fill_ellipse.inc"
#include "rop2_scope_bitmap_ellipse.inc"
#include "rop2_scope_paint.inc"
} // namespace duetos::subsystems::win32

using namespace duetos::drivers::video;
namespace win32 = duetos::subsystems::win32;

namespace
{
constexpr u64 kPidA = 1;
constexpr u64 kPidB = 2;
constexpr u64 kHwndA = 1;
constexpr u64 kHwndB = 2;
constexpr u32 kColourA = 0x112233;
constexpr u32 kColourB = 0xAABBCC;

void OpenWindow(WindowHandle h, u64 pid, u32 x, u32 y, u32 w, u32 hgt, u32 rgb)
{
    RegisteredWindow& win = g_windows[h];
    WindowClearDisplayList(h);
    win.chrome = WindowChrome{};
    win.chrome.x = x;
    win.chrome.y = y;
    win.chrome.w = w;
    win.chrome.h = hgt;
    win.chrome.title_height = 10;
    win.chrome.colour_client = rgb;
    win.owner_pid = pid;
    win.generation = 1;
    win.clip_pool_off = kWinGdiNoOffset;
    win.alive = true;
    WindowClearDisplayList(h);
}

void Reset()
{
    OpenWindow(0, kPidA, 4, 4, 60, 50, kColourA);
    OpenWindow(1, kPidB, 4, 4, 60, 50, kColourB); // covers A completely
    DesktopCompose(0, nullptr);
    g_live_reads = 0;
}

u32 PixelOf(WindowHandle h, i32 x, i32 y)
{
    u32 rgb = 0xFFFFFFFFu;
    return WindowClientReadPixel(h, x, y, &rgb) ? rgb : 0xFFFFFFFFu;
}

u32 ScreenAtClient(WindowHandle h, u32 x, u32 y)
{
    const WindowChrome& c = g_windows[h].chrome;
    const TitlebarRect r = ComputeWindowClientRect(c.x, c.y, c.w, c.h, c.title_height);
    return g_screen[(r.y + y) * kScreenW + r.x + x];
}

bool Paint(u64 hwnd, u64 pid, u8 rop2, i32 x, i32 y, i32 w, i32 h, u32 fill, u32 outline, bool ellipse)
{
    win32::g_test_rop2 = rop2;
    return win32::PaintWindowDcWithRop2(hwnd, pid, x, y, w, h, fill, outline, ellipse);
}

void TestCoveredWindowKeepsItsOwnPixels()
{
    // Every op that reads its destination, rectangle and ellipse, sees A's
    // own colour although B is what the screen shows there.
    for (u8 rop2 = 1; rop2 <= 16; ++rop2)
    {
        if (!win32::Rop2NeedsDst(rop2) || rop2 == win32::kRop2Nop)
            continue;
        for (const bool ellipse : {false, true})
        {
            Reset();
            EXPECT_TRUE(Paint(kHwndA, kPidA, rop2, 0, 0, 40, 30, 0x0F0F0F, 0x0F0F0F, ellipse));
            EXPECT_EQ(PixelOf(0, 20, 15), win32::Rop2Apply(rop2, kColourA, 0x0F0F0F) & 0xFFFFFFu);
            EXPECT_EQ(g_live_reads, 0u);
            // B is still on top and unchanged, on screen and in its own list.
            EXPECT_EQ(ScreenAtClient(1, 20, 15), kColourB);
            EXPECT_EQ(PixelOf(1, 20, 15), kColourB);
        }
    }
}

void TestResultStacksOnEarlierDrawing()
{
    // The op combines with what the window drew before, in order.
    Reset();
    g_windows[1].alive = false; // A is visible now
    WindowClientFillRect(0, 0, 0, 10, 10, 0x00FF00);
    EXPECT_TRUE(Paint(kHwndA, kPidA, win32::kRop2XorPen, 0, 0, 20, 10, 0xFFFFFF, 0, false));
    EXPECT_EQ(PixelOf(0, 5, 5), 0xFF00FFu);
    EXPECT_EQ(PixelOf(0, 15, 5), kColourA ^ 0xFFFFFFu);
    EXPECT_EQ(PixelOf(0, 25, 5), kColourA);
    EXPECT_EQ(ScreenAtClient(0, 5, 5), 0xFF00FFu);
    EXPECT_EQ(ScreenAtClient(0, 15, 5), kColourA ^ 0xFFFFFFu);
    // XOR twice restores the window, also after a move.
    g_windows[0].chrome.x += 7;
    EXPECT_TRUE(Paint(kHwndA, kPidA, win32::kRop2XorPen, 0, 0, 20, 10, 0xFFFFFF, 0, false));
    EXPECT_EQ(PixelOf(0, 5, 5), 0x00FF00u);
    EXPECT_EQ(PixelOf(0, 15, 5), kColourA);
    EXPECT_EQ(ScreenAtClient(0, 15, 5), kColourA);
}

void TestEllipseOutlineAndArguments()
{
    Reset();
    // Fill, then outline: the ring takes both, the corner takes nothing.
    EXPECT_TRUE(Paint(kHwndA, kPidA, win32::kRop2XorPen, 0, 0, 40, 30, 0x0000FF, 0xFF0000, true));
    EXPECT_EQ(PixelOf(0, 20, 15), kColourA ^ 0x0000FFu);
    EXPECT_EQ(PixelOf(0, 20, 0), kColourA ^ 0xFF00FFu);
    EXPECT_EQ(PixelOf(0, 0, 0), kColourA);
    // Another owner's window and extreme coordinates.
    Reset();
    EXPECT_FALSE(Paint(kHwndB, kPidA, win32::kRop2XorPen, 0, 0, 40, 30, 0xFFFFFF, 0, false));
    EXPECT_EQ(PixelOf(1, 5, 5), kColourB);
    EXPECT_TRUE(Paint(kHwndA, kPidA, win32::kRop2MergePen, -2147483647 - 1, -2147483647 - 1, 2147483647, 2147483647,
                      0xFFFFFF, 0, false));
    EXPECT_TRUE(Paint(kHwndA, kPidA, win32::kRop2MergePen, 2147483647, 2147483647, 2147483647, 2147483647, 0xFFFFFF, 0,
                      false));
    EXPECT_EQ(PixelOf(0, 5, 5), kColourA);
}
} // namespace

int main()
{
    TestCoveredWindowKeepsItsOwnPixels();
    TestResultStacksOnEarlierDrawing();
    TestEllipseOutlineAndArguments();
    return duetos_host_test::finish_main("gdi_window_dc_rop2_scope");
}
