// A hover tooltip must not arm or paint while a shell overlay is up.
//
// The dock's "Files (Pinned)" tooltip painted across the bottom edge of the
// open Duet start menu: WidgetTooltipTrack / WidgetTooltipRender named the
// overlays one by one (popup menu, Quick Launcher, Alt+Tab HUD) and the two
// start menus were not on the list. The old Start menu was a popup menu, so
// it was covered; the menu that replaced it was not.
//
// This compiles the kernel's own WidgetTooltipTrack, WidgetTooltipRender and
// the TooltipSchedule they plan the next compose with (lifted from
// kernel/drivers/video/widget.cpp by host_kernel_function) against recording
// stand-ins and drives them with every surface of the kernel's list
// (drivers/video/overlay_surfaces.h) under the pointer in turn.
#include "host_test_helper.h"

#include "drivers/video/overlay_order.h"
#include "drivers/video/ui_cadence.h"
#include "util/types.h"

#include <cstdio>
#include <cstring>
#include <initializer_list>

namespace duetos::arch
{
duetos::u64 g_test_ticks = 0;
duetos::u64 TimerTicks()
{
    return g_test_ticks;
}
} // namespace duetos::arch

namespace duetos::drivers::video
{

// ---- which overlay is under the pointer --------------------------------
OverlaySurface g_overlay = OverlaySurface::Desktop;

// ---- the slice of widget.cpp the two functions read ----------------------
using WindowHandle = u32;
inline constexpr u32 kWidgetInvalid = 0xFFFFFFFFu;
inline constexpr u64 kTooltipArmTicks = 50;

struct TestWidget
{
    WindowHandle owner;
    const char* label;
};
TestWidget g_widgets[2] = {{7u, "Apply"}, {7u, "Cancel"}};
u32 g_widget_count = 2;

u32 g_tooltip_widget = kWidgetInvalid;
bool g_tooltip_is_taskbar = false;
char g_tooltip_text[64] = {};
u64 g_tooltip_arm_tick = 0;
u32 g_tooltip_cursor_x = 0;
u32 g_tooltip_cursor_y = 0;
u64 g_tooltip_due_tick = kUiNoDeadline; // the win-timer's next tooltip compose
bool g_tooltip_painted = false;
bool g_cadence_kick_pending = false;

// What the pointer is over, set by each case.
u32 g_widget_under_pointer = kWidgetInvalid;
const char* g_taskbar_tip_under_pointer = nullptr;

// overlay_order.cpp: what is topmost there. test_overlay_input_order.cpp has
// that function itself.
OverlaySurface OverlaySurfaceAt(u32, u32)
{
    if (g_overlay != OverlaySurface::Desktop)
    {
        return g_overlay;
    }
    return g_taskbar_tip_under_pointer != nullptr ? OverlaySurface::Taskbar : OverlaySurface::Desktop;
}
u32 FindWidgetAt(u32, u32)
{
    return g_widget_under_pointer;
}
const char* TaskbarHoverTooltipText(u32, u32)
{
    return g_taskbar_tip_under_pointer;
}
bool TooltipTextsEqual(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}
void CopyTooltipText(char* dst, u64 cap, const char* src)
{
    std::strncpy(dst, src, cap - 1);
    dst[cap - 1] = '\0';
}
bool WindowIsVisible(WindowHandle)
{
    return true;
}
WindowHandle WindowTopmostAt(u32, u32)
{
    return 7u;
}

// ---- recording paint stand-ins -------------------------------------------
enum class ChromeTextRole : u8
{
    Caption,
};
struct FramebufferInfo
{
    u32 width;
    u32 height;
};
struct Theme
{
    bool aurora_wallpaper;
    u32 desktop_bg;
};
Theme g_theme = {true, 0x00101820u};
bool g_tactility = true;

u32 g_paint_calls = 0;
char g_painted_text[64] = {};

FramebufferInfo FramebufferGet()
{
    return {1024u, 768u};
}
const Theme& ThemeCurrent()
{
    return g_theme;
}
bool ThemeTactilityEffective()
{
    return g_tactility;
}
u32 ChromeRgbLuma(u32 rgb)
{
    return (rgb >> 8) & 0xFFu;
}
u32 ChromeTextMeasure(ChromeTextRole, const char* text)
{
    return static_cast<u32>(std::strlen(text)) * 7u;
}
u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 13u;
}
template <typename... Args> void RenderSoftShadow(Args&&...)
{
    ++g_paint_calls;
}
template <typename... Args> void FramebufferApplyBackdropBlur(Args&&...)
{
    ++g_paint_calls;
}
template <typename... Args> void FramebufferDrawRoundRect(Args&&...)
{
    ++g_paint_calls;
}
template <typename... Args> void FramebufferFillRect(Args&&...)
{
    ++g_paint_calls;
}
template <typename... Args> void FramebufferDrawRect(Args&&...)
{
    ++g_paint_calls;
}
template <typename... Args> void ChromeTextDraw(ChromeTextRole, u32, u32, const char* text, Args&&...)
{
    ++g_paint_calls;
    std::strncpy(g_painted_text, text, sizeof(g_painted_text) - 1);
}

// ---- the kernel's code ---------------------------------------------------
#include "sog_cadence_kick.inc"
#include "sog_tooltip_schedule.inc"
#include "sog_tooltip_render.inc"
#include "sog_tooltip_track.inc"

} // namespace duetos::drivers::video

namespace
{
using namespace duetos::drivers::video;
using duetos::u32;

struct OverlayCase
{
    const char* name;
    OverlaySurface open;
};

// Every surface but the two that have tooltips of their own.
#define SOG_CASE(name, painter, covers, has_keys) {#name, OverlaySurface::name},
const OverlayCase kAllSurfaces[] = {DUETOS_OVERLAY_SURFACES(SOG_CASE)};
#undef SOG_CASE
struct Overlays
{
    OverlayCase cases[kOverlaySurfaceCount] = {};
    u32 count = 0;
    Overlays()
    {
        for (const OverlayCase& c : kAllSurfaces)
        {
            if (c.open != OverlaySurface::Desktop && c.open != OverlaySurface::Taskbar)
            {
                cases[count++] = c;
            }
        }
    }
    const OverlayCase* begin() const { return cases; }
    const OverlayCase* end() const { return cases + count; }
};
const Overlays kOverlays;

void ResetWorld()
{
    g_overlay = OverlaySurface::Desktop;
    g_tooltip_widget = kWidgetInvalid;
    g_tooltip_is_taskbar = false;
    g_tooltip_text[0] = '\0';
    g_tooltip_arm_tick = 0;
    g_tooltip_cursor_x = 0;
    g_tooltip_cursor_y = 0;
    g_tooltip_due_tick = kUiNoDeadline;
    g_tooltip_painted = false;
    g_cadence_kick_pending = false;
    g_widget_under_pointer = kWidgetInvalid;
    g_taskbar_tip_under_pointer = nullptr;
    g_paint_calls = 0;
    g_painted_text[0] = '\0';
    duetos::arch::g_test_ticks = 1000;
    g_theme = {true, 0x00101820u};
    g_tactility = true;
}

// Rest the pointer for long enough that an armed tooltip is due, then paint.
void RestAndPaint()
{
    duetos::arch::g_test_ticks += kTooltipArmTicks + 1;
    WidgetTooltipRender();
}

void TestTooltipShowsWithNoOverlay()
{
    // The check below is only worth something if a tooltip does paint here.
    for (const bool aurora : {true, false})
    {
        ResetWorld();
        g_theme.aurora_wallpaper = aurora;
        g_taskbar_tip_under_pointer = "Files (Pinned)";
        WidgetTooltipTrack(300, 740, duetos::arch::g_test_ticks);
        EXPECT_TRUE(g_tooltip_is_taskbar);
        EXPECT_TRUE(std::strcmp(g_tooltip_text, "Files (Pinned)") == 0);
        RestAndPaint();
        EXPECT_TRUE(g_paint_calls > 0u);
        EXPECT_TRUE(std::strcmp(g_painted_text, "Files (Pinned)") == 0);
    }

    ResetWorld();
    g_widget_under_pointer = 1u;
    WidgetTooltipTrack(200, 200, duetos::arch::g_test_ticks);
    EXPECT_EQ(g_tooltip_widget, 1u);
    RestAndPaint();
    EXPECT_TRUE(std::strcmp(g_painted_text, "Cancel") == 0);
}

void TestNoDockTooltipArmsUnderAnOverlay()
{
    for (const OverlayCase& c : kOverlays)
    {
        ResetWorld();
        g_overlay = c.open;
        g_taskbar_tip_under_pointer = "Files (Pinned)";
        WidgetTooltipTrack(300, 740, duetos::arch::g_test_ticks);
        if (g_tooltip_is_taskbar || g_tooltip_text[0] != '\0')
        {
            std::printf("  a dock tooltip armed under the %s\n", c.name);
        }
        EXPECT_TRUE(!g_tooltip_is_taskbar);
        EXPECT_TRUE(g_tooltip_text[0] == '\0');
        RestAndPaint();
        EXPECT_EQ(g_paint_calls, 0u);
    }
}

void TestNoWidgetTooltipArmsUnderAnOverlay()
{
    for (const OverlayCase& c : kOverlays)
    {
        ResetWorld();
        g_overlay = c.open;
        g_widget_under_pointer = 0u; // a button of the window under the overlay
        WidgetTooltipTrack(200, 200, duetos::arch::g_test_ticks);
        if (g_tooltip_widget != kWidgetInvalid)
        {
            std::printf("  a widget tooltip armed under the %s\n", c.name);
        }
        EXPECT_EQ(g_tooltip_widget, kWidgetInvalid);
        RestAndPaint();
        EXPECT_EQ(g_paint_calls, 0u);
    }
}

void TestArmedTooltipIsNotPaintedOnceAnOverlayOpens()
{
    // Rest on a dock button, then open the overlay from the keyboard: no
    // pointer packet arrives to clear the armed tooltip, so the painter has
    // to hold it back on its own.
    for (const OverlayCase& c : kOverlays)
    {
        ResetWorld();
        g_taskbar_tip_under_pointer = "Files (Pinned)";
        WidgetTooltipTrack(300, 740, duetos::arch::g_test_ticks);
        EXPECT_TRUE(g_tooltip_is_taskbar);
        g_overlay = c.open;
        RestAndPaint();
        if (g_paint_calls != 0u)
        {
            std::printf("  an armed tooltip painted over the %s\n", c.name);
        }
        EXPECT_EQ(g_paint_calls, 0u);
        // Held back means no compose is due for it either, or the win-timer
        // would compose on every pass while the overlay is up.
        EXPECT_TRUE(g_tooltip_due_tick == kUiNoDeadline);

        // Closing the overlay gives the tooltip back.
        g_overlay = OverlaySurface::Desktop;
        WidgetTooltipRender();
        EXPECT_TRUE(g_paint_calls > 0u);
    }
}

// A tooltip on the screen whose control the pointer has left: the reader is
// told until it has composed. Without that the label stayed until the next
// repaint, over the panel the click had just opened.
void TestTheReaderHearsThatATooltipIsStale()
{
    ResetWorld();
    g_taskbar_tip_under_pointer = "Files (Pinned)";
    EXPECT_FALSE(WidgetTooltipTrack(300, 740, duetos::arch::g_test_ticks));
    EXPECT_FALSE(WidgetTooltipTrack(301, 740, duetos::arch::g_test_ticks)); // armed, not on the screen yet
    RestAndPaint();
    EXPECT_FALSE(WidgetTooltipTrack(302, 740, duetos::arch::g_test_ticks)); // still the same control
    g_overlay = OverlaySurface::Calendar;
    EXPECT_TRUE(WidgetTooltipTrack(302, 740, duetos::arch::g_test_ticks));
    EXPECT_TRUE(WidgetTooltipTrack(302, 740, duetos::arch::g_test_ticks)); // a drag kept it from composing
    WidgetTooltipRender();
    EXPECT_FALSE(WidgetTooltipTrack(302, 740, duetos::arch::g_test_ticks));
    // From one control to the next, and to nothing.
    ResetWorld();
    g_widget_under_pointer = 0u;
    WidgetTooltipTrack(200, 200, duetos::arch::g_test_ticks);
    RestAndPaint();
    g_widget_under_pointer = 1u;
    EXPECT_TRUE(WidgetTooltipTrack(210, 200, duetos::arch::g_test_ticks));
    RestAndPaint();
    g_widget_under_pointer = kWidgetInvalid;
    EXPECT_TRUE(WidgetTooltipTrack(400, 400, duetos::arch::g_test_ticks));
}

} // namespace

int main()
{
    TestTooltipShowsWithNoOverlay();
    TestNoDockTooltipArmsUnderAnOverlay();
    TestNoWidgetTooltipArmsUnderAnOverlay();
    TestArmedTooltipIsNotPaintedOnceAnOverlayOpens();
    TestTheReaderHearsThatATooltipIsStale();
    return ::duetos_host_test::finish_main("shell_overlay_guard");
}
