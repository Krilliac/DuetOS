// Nothing the Assistant panel or the start page paints leaves the browser's
// window (audit browser-9, browser-10). The painters are the shipped ones; the
// framebuffer stand-in records the bounds of everything they draw. The real
// framebuffer has no clip rectangle, so a box or string that crosses the edge
// lands on the desktop.
#include "apps/browser/assistant_backend.h"
#include "apps/browser/dock_surface.h"
#include "apps/browser/start_page.h"
#include "apps/browser/tokens.h"
#include "drivers/video/scrollbar.h"
#include "host_test_helper.h"

#include <memory>
#include <random>
#include <string>

using duetos::i32;
using duetos::u32;
using duetos::u64;

namespace
{
// The pixels that may be painted, and what was painted elsewhere.
u64 g_x0 = 0, g_y0 = 0, g_x1 = 0, g_y1 = 0;
u64 g_outside = 0;
u64 g_calls = 0;
u64 g_reported = 0;

void Box(u64 x, u64 y, u64 w, u64 h, const char* what)
{
    ++g_calls;
    if (w == 0 || h == 0)
        return;
    if (x >= g_x0 && y >= g_y0 && x + w <= g_x1 && y + h <= g_y1)
        return;
    ++g_outside;
    if (g_reported++ < 12)
        std::printf("outside: %s x=%llu y=%llu w=%llu h=%llu allowed %llu,%llu..%llu,%llu\n", what,
                    static_cast<unsigned long long>(x), static_cast<unsigned long long>(y),
                    static_cast<unsigned long long>(w), static_cast<unsigned long long>(h),
                    static_cast<unsigned long long>(g_x0), static_cast<unsigned long long>(g_y0),
                    static_cast<unsigned long long>(g_x1), static_cast<unsigned long long>(g_y1));
}

void Allow(const duetos::apps::browser::Rect& r)
{
    g_x0 = r.x;
    g_y0 = r.y;
    g_x1 = u64(r.x) + r.w;
    g_y1 = u64(r.y) + r.h;
    g_outside = 0;
}
} // namespace

namespace duetos::drivers::video
{
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32)
{
    Box(x, y, w, h, "FillRect");
}
void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Box(x, y, w, h, "DrawRect");
}
void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Box(x, y, w, h, "FillRoundRect");
}
void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Box(x, y, w, h, "BlendRoundRect");
}
void FramebufferDrawRoundRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Box(x, y, w, h, "DrawRoundRect");
}
void FramebufferDrawLine(i32 x0, i32 y0, i32 x1, i32 y1, u32)
{
    const i32 x = (x0 < x1) ? x0 : x1;
    const i32 y = (y0 < y1) ? y0 : y1;
    Box(static_cast<u64>(x), static_cast<u64>(y), static_cast<u64>(((x0 < x1) ? x1 : x0) - x + 1),
        static_cast<u64>(((y0 < y1) ? y1 : y0) - y + 1), "DrawLine");
}
void FramebufferDrawString(u32 x, u32 y, const char* s, u32, u32)
{
    u64 cells = 0; // one per character, not per UTF-8 byte
    for (const char* p = s; *p != '\0'; ++p)
        cells += ((static_cast<unsigned char>(*p) & 0xC0) != 0x80) ? 1u : 0u;
    Box(x, y, cells * 8, 8, s);
}
void ScrollbarPaint(u32 x, u32 y, u32 w, u32 h, ScrollbarState)
{
    Box(x, y, w, h, "Scrollbar");
}
} // namespace duetos::drivers::video

namespace duetos::apps::browser
{
bool AssistantRemoteIsConfigured()
{
    return false; // the longer of the start page's two subtitles
}

namespace
{
const tokens::BrowserPalette kPal = tokens::ResolvePalette(0x00141A22U);

void PaintAssistant(const DockSurface& dock, const Rect& body)
{
    auto session = std::make_unique<AssistantSession>();
    const AssistantPageContext ctx{};
    Allow(body);
    PaintAssistantDockSurface(dock, *session, ctx, body, kPal, false, AssistantHit{});
}

bool SameRect(const Rect& a, const Rect& b)
{
    return a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h;
}

// browser-9: a floating panel belongs to its window. It moves with it, stays
// inside when the window shrinks, and has its old size again afterwards.
void TestFloatingPanelFollowsItsWindow()
{
    DockSurface dock;
    const Rect opened{600, 100, 900, 540};
    dock.SummonWithSize(opened, 48, 76, 300, 236);
    PaintAssistant(dock, opened);
    EXPECT_EQ(g_outside, 0u);
    const Rect first = dock.SurfaceRect(opened);
    EXPECT_TRUE(first.w >= 300 && first.h >= 236);

    // Moved: the same place in the window.
    const Rect moved{10, 160, 900, 540};
    PaintAssistant(dock, moved);
    EXPECT_EQ(g_outside, 0u);
    EXPECT_TRUE(SameRect(dock.SurfaceRect(moved), Rect{first.x - 590, first.y + 60, first.w, first.h}));

    // Moved and smaller, down to nothing.
    for (const Rect& body : {Rect{0, 100, 500, 400}, Rect{0, 100, 120, 80}, Rect{50, 60, 1, 1}, Rect{50, 60, 0, 0}})
    {
        PaintAssistant(dock, body);
        EXPECT_EQ(g_outside, 0u);
    }
    EXPECT_TRUE(SameRect(dock.SurfaceRect(opened), first));
}

// A header drag is given in screen coordinates and ends where the pointer is,
// wherever the window is.
void TestDraggedPanelStaysWhereItWasPut()
{
    DockSurface dock;
    const Rect body{300, 200, 900, 540};
    dock.SummonWithSize(body, 40, 50, 200, 170);
    dock.DragBegin();
    dock.DragUpdate(body, 700, 400);
    dock.DragEnd(body);
    const Rect put = dock.SurfaceRect(body);
    EXPECT_TRUE(put.Contains(700, 400));
    EXPECT_EQ(put.y, 392u);
    const Rect moved{0, 0, 900, 540};
    EXPECT_TRUE(SameRect(dock.SurfaceRect(moved), Rect{put.x - 300, put.y - 200, put.w, put.h}));

    // Hidden and shown again in the moved window.
    dock.Dismiss();
    dock.SummonWithSize(moved, 40, 50, 200, 170);
    EXPECT_TRUE(SameRect(dock.SurfaceRect(moved), Rect{put.x - 300, put.y - 200, put.w, put.h}));

    // Docked, then dragged off its edge: a panel in the middle again.
    dock.ToggleDockFloat(moved, DockEdge::Right);
    dock.DragBegin();
    dock.DragUpdate(moved, 450, 270);
    dock.DragEnd(moved);
    const Rect popped = dock.SurfaceRect(moved);
    EXPECT_TRUE(dock.mode == DockMode::Floating);
    EXPECT_TRUE(popped.x > 0 && popped.x + popped.w < 900 && popped.y > 0 && popped.y + popped.h < 540);
}

// browser-10: every width and height the window can be given.
void TestStartPageStaysInNarrowAndLowWindows()
{
    StartPage page;
    page.InitDefault();
    for (u32 w = 0; w <= 700; ++w)
    {
        for (const u32 h : {0u, 1u, 7u, 20u, 40u, 60u, 100u, 160u, 279u, 280u, 281u, 400u, 800u})
        {
            const Rect body{354, 198, w, h};
            Allow(body);
            PaintStartPage(page, body, kPal, StartHit{});
            if (g_outside != 0)
            {
                std::printf("start page %ux%u\n", w, h);
                EXPECT_EQ(g_outside, 0u);
                return;
            }
        }
    }
}

// The panel floating and docked at each edge, with a transcript and a long
// question, in bodies of any size.
void TestPanelStaysInBodiesOfAnySize()
{
    std::mt19937 rng(99);
    const u32 edges[] = {0, 1, 2, 7, 8, 17, 40, 99, 100, 236, 300, 480, 800, 1920, 4096};
    u64 bad = 0;
    for (u32 round = 0; round < 40000; ++round)
    {
        auto pick = [&] { return (rng() % 2) ? edges[rng() % 15] : static_cast<u32>(rng() % 1300); };
        const Rect body{static_cast<u32>(rng() % 1000), static_cast<u32>(rng() % 700), pick(), pick()};
        auto session = std::make_unique<AssistantSession>();
        AssistantPageContext ctx{};
        const std::string title(rng() % 200, 'w');
        ctx.title = title.c_str();
        ctx.url = "https://example.com/";
        for (u32 n = rng() % 5; n > 0; --n)
        {
            char nav[64];
            const char* const questions[] = {"help", "status", "1/3", "\xd0\x9f\xd1\x80", "duplicate"};
            session->SubmitPrompt(questions[rng() % 5], ctx, nav, sizeof(nav), nullptr, 0);
        }
        for (u32 n = rng() % 220; n > 0; --n)
            session->FeedChar('a');
        DockSurface dock;
        dock.SummonWithSize(body, 48, 76, 300, 236);
        if (rng() % 2)
            dock.ToggleDockFloat(body, static_cast<DockEdge>(1 + rng() % 4));
        Allow(body);
        PaintAssistantDockSurface(dock, *session, ctx, body, kPal, rng() % 2, AssistantHit{});
        bad += (g_outside != 0) ? 1u : 0u;
    }
    EXPECT_EQ(bad, 0u);
    EXPECT_TRUE(g_calls > 100000);
}

} // namespace
} // namespace duetos::apps::browser

int main()
{
    using namespace duetos::apps::browser;
    TestFloatingPanelFollowsItsWindow();
    g_reported = 0;
    TestDraggedPanelStaysWhereItWasPut();
    TestStartPageStaysInNarrowAndLowWindows();
    g_reported = 0;
    TestPanelStaysInBodiesOfAnySize();
    return ::duetos_host_test::finish_main("browser_surface_paint");
}
