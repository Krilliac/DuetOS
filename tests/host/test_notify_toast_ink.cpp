// tests/host/test_notify_toast_ink.cpp
//
// On the bitmap-font themes a toast is a filled panel with text on it. The
// panel is the theme's accent (Info) or a fixed swatch (Success, Warning,
// Error); the text was always the theme's banner ink. Nothing ties those two
// together: on High Contrast that is white on yellow, 1.07:1, and the toast
// that says why the screen jumped back to the old resolution could not be
// read (m-display ux-1).
//
// This runs the colour lines of that branch of NotifyRedraw, compiled
// verbatim from kernel/drivers/video/notify.cpp via fuvm_extract_span(),
// with the real KindPanelRgb, and measures what they hand to the panel.

#include "host_test_helper.h"

#include "drivers/video/contrast.h"
#include "drivers/video/notify.h"

#include <cmath>

using duetos::u32;

namespace duetos::drivers::video
{
namespace
{
// The three theme colours the branch reads.
struct ThemeColours
{
    u32 taskbar_accent;
    u32 window_border;
    u32 banner_fg;
};
struct ToastStandIn
{
    NotifyKind kind;
};
ToastStandIn g_toast{NotifyKind::Info};
u32 g_bound_panel = 0;
u32 g_bound_ink = 0;

void BindNotifyOnce() {}
void RebindNotifyBounds(u32, u32, u32, u32, u32, u32, u32, u32, u32 panel_rgb, u32, u32 fg_rgb)
{
    g_bound_panel = panel_rgb;
    g_bound_ink = fg_rgb;
}
struct Compose
{
};

#include "nti_kind_panel_rgb.inc"

void PaintColours(NotifyKind kind, const ThemeColours& th)
{
    g_toast.kind = kind;
    const u32 box_x = 0;
    const u32 box_y = 0;
    const u32 box_w = 120;
    const u32 box_h = 20;
    const u32 padding_x = 12;
    const u32 padding_y = 6;
    const u32 text_w = 96;
#include "nti_bitmap_toast_colours.inc"
    (void)compose_ctx;
}
} // namespace

// WCAG 2 contrast ratio of the ink on the panel the branch bound for `kind`.
double ToastContrast(NotifyKind kind, u32 accent, u32 banner_fg)
{
    PaintColours(kind, ThemeColours{accent, 0x00808080u, banner_fg});
    const auto channel = [](u32 c)
    {
        const double v = static_cast<double>(c & 0xFFu) / 255.0;
        return v <= 0.04045 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4);
    };
    const auto luminance = [&](u32 rgb)
    { return 0.2126 * channel(rgb >> 16) + 0.7152 * channel(rgb >> 8) + 0.0722 * channel(rgb); };
    const double a = luminance(g_bound_panel);
    const double b = luminance(g_bound_ink);
    return (a > b ? a + 0.05 : b + 0.05) / (a > b ? b + 0.05 : a + 0.05);
}
u32 ToastInk(NotifyKind kind, u32 accent, u32 banner_fg)
{
    PaintColours(kind, ThemeColours{accent, 0x00808080u, banner_fg});
    return g_bound_ink;
}
} // namespace duetos::drivers::video

namespace
{
namespace video = duetos::drivers::video;
using video::NotifyKind;

// Accent and banner ink of the themes that take this branch (theme.cpp).
constexpr u32 kHighContrastAccent = 0x00FFFF00u;
constexpr u32 kHighContrastInk = 0x00FFFFFFu;
constexpr u32 kAmberAccent = 0x00FF9020u;
constexpr u32 kAmberInk = 0x00FFB040u;
constexpr u32 kClassicAccent = 0x00406090u;
constexpr u32 kClassicInk = 0x00FFFFFFu;
constexpr u32 kDuetClassicAccent = 0x002DD4BFu;
constexpr u32 kDuetClassicInk = 0x00FFFFFFu;
constexpr u32 kSlateAccent = 0x000078D7u;
constexpr u32 kSlateInk = 0x00DDDDE2u;

void TestHighContrastToastCanBeRead()
{
    // The accessibility theme: AAA, not just "better than before".
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Info, kHighContrastAccent, kHighContrastInk) >= 7.0);
}

void TestAmberToastCanBeRead()
{
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Info, kAmberAccent, kAmberInk) >= 4.5);
}

// r2-1: a luma difference is not a readability test. White on Duet
// Classic's teal differs by 96 of 255 and measures 1.86:1 on screen; Slate
// 10's light grey on its blue differs by 127 and measures 3.32:1. Both
// passed the rule of 72. The toast of the resolution trial ("Press K to keep
// it.") is an Info toast on exactly these panels.
void TestDuetClassicToastCanBeRead()
{
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Info, kDuetClassicAccent, kDuetClassicInk) >= 4.5);
}

void TestSlateToastCanBeRead()
{
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Info, kSlateAccent, kSlateInk) >= 4.5);
}

void TestAThemeInkThatReadsIsKept()
{
    EXPECT_EQ(video::ToastInk(NotifyKind::Info, kClassicAccent, kClassicInk), kClassicInk);
    // The fixed swatches are dark; a light theme ink stays on them.
    EXPECT_EQ(video::ToastInk(NotifyKind::Warning, kHighContrastAccent, kHighContrastInk), kHighContrastInk);
    EXPECT_EQ(video::ToastInk(NotifyKind::Error, kClassicAccent, kClassicInk), kClassicInk);
    EXPECT_EQ(video::ToastInk(NotifyKind::Success, kClassicAccent, kClassicInk), kClassicInk);
}

void TestADarkThemeInkOnTheFixedSwatches()
{
    // A light theme's ink is dark, and the swatches do not follow the theme.
    constexpr u32 kDarkInk = 0x00161A20u;
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Warning, 0x000F8C80u, kDarkInk) >= 4.5);
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Error, 0x000F8C80u, kDarkInk) >= 4.5);
    EXPECT_TRUE(video::ToastContrast(NotifyKind::Success, 0x000F8C80u, kDarkInk) >= 4.5);
}
} // namespace

int main()
{
    TestHighContrastToastCanBeRead();
    TestAmberToastCanBeRead();
    TestDuetClassicToastCanBeRead();
    TestSlateToastCanBeRead();
    TestAThemeInkThatReadsIsKept();
    TestADarkThemeInkOnTheFixedSwatches();
    return duetos_host_test::finish_main("notify_toast_ink");
}
