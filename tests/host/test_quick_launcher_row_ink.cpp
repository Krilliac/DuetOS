// The Quick Launcher's selected row reads on the flat themes.
//
// There the row is filled with the theme's accent, and its text, its focus bar
// and its category tag were white whatever the accent is: on High Contrast
// white on yellow, a row that looked blank.
//
// The lines of QuickLauncherPaint (kernel/drivers/video/quick_launcher.cpp)
// that choose a row's colours, verbatim.
#include "host_test_helper.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/notify.h"
#include "drivers/video/quick_launcher_index.h"
#include "drivers/video/theme.h"
#include "util/types.h"

#include <cmath>
#include <initializer_list>
#include <vector>

namespace duetos::drivers::video
{
namespace
{
std::vector<u32> g_fills;
void FramebufferFillRect(u32, u32, u32, u32, u32 rgb)
{
    g_fills.push_back(rgb);
}
void FramebufferBlendRoundRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}

struct RowInk
{
    u32 fill;
    u32 ink;
    u32 sub_ink;
    u32 bar;
    u32 tag_bg;
    u32 tag_ink;
};

RowInk PaintSelectedRow(u32 accent, u32 peer, u32 panel, QuickLaunchKind kind)
{
    const struct
    {
        u32 list_x = 10, list_w = 400, row_h = 30;
    } layout;
    QuickLaunchItem item{};
    item.kind = kind;
    const QuickLaunchItem* it = &item;
    const u32 ry = 50;
    const bool selected = true;
    const bool hovered = false;
    const bool aurora = false;
    const bool light_mode = false;
    const u32 resolved_bg = panel;
    const u32 ink = 0x00FFFFFFu;
    const u32 muted_ink = 0x00A0A0A0u;
    const u32 row_radius = 0;
    g_fills.clear();
    // clang-format off
#include "qri_row.inc"
    {
    }
    // clang-format on
    EXPECT_EQ(g_fills.size(), std::size_t{2}); // the row, then the focus bar
    EXPECT_EQ(g_fills[0], accent);
    EXPECT_EQ(row_bg, accent);
    EXPECT_TRUE(pill_x != 0 && pill_y != 0 && pill_w != 0 && pill_h != 0);
    return {row_bg, row_ink, row_sub_ink, g_fills[1], pill_bg, pill_fg};
}

// WCAG 2 contrast ratio of two 0x00RRGGBB colours.
double Channel(u32 v)
{
    const double s = static_cast<double>(v) / 255.0;
    return (s <= 0.03928) ? s / 12.92 : std::pow((s + 0.055) / 1.055, 2.4);
}
double Luminance(u32 rgb)
{
    return 0.2126 * Channel((rgb >> 16) & 0xFFu) + 0.7152 * Channel((rgb >> 8) & 0xFFu) + 0.0722 * Channel(rgb & 0xFFu);
}
double Contrast(u32 a, u32 b)
{
    const double la = Luminance(a);
    const double lb = Luminance(b);
    return (la > lb) ? (la + 0.05) / (lb + 0.05) : (lb + 0.05) / (la + 0.05);
}

void TestTheSelectedRowReads()
{
    // theme.cpp: High Contrast, Amber and Classic (accent, panel).
    const struct
    {
        u32 accent;
        u32 panel;
    } themes[] = {{0x00FFFF00u, 0x00000000u}, {0x00FF9020u, 0x00201000u}, {0x00406090u, 0x00282038u}};
    for (const auto& th : themes)
    {
        for (const QuickLaunchKind kind :
             {QuickLaunchKind::Window, QuickLaunchKind::App, QuickLaunchKind::Path, QuickLaunchKind::ShellCmd,
              QuickLaunchKind::MathResult, QuickLaunchKind::Action})
        {
            const RowInk row = PaintSelectedRow(th.accent, th.accent, th.panel, kind);
            EXPECT_TRUE(Contrast(row.ink, row.fill) >= 4.5);
            EXPECT_TRUE(Contrast(row.sub_ink, row.fill) >= 4.5);
            EXPECT_TRUE(Contrast(row.bar, row.fill) >= 3.0);
            EXPECT_TRUE(Contrast(row.tag_ink, row.tag_bg) >= 3.0);
        }
    }
}
} // namespace
} // namespace duetos::drivers::video

int main()
{
    duetos::drivers::video::TestTheSelectedRowReads();
    return ::duetos_host_test::finish_main("quick_launcher_row_ink");
}
