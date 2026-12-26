// Shell chrome geometry and text rules behind the popup menu, the island
// dock and the small system readouts:
//
//   kernel/drivers/video/menu_layout.h        row / separator / padding
//       geometry, the "Label\tShortcut" split, the corner radius rule
//   kernel/drivers/video/chrome_text_layout.h vertical centring from the
//       font's cap height (the popup drew its labels on the separator lines)
//   kernel/drivers/video/taskbar_island.h     the gloss wash follows the
//       island's rounded outline instead of ending in a square block
//   kernel/drivers/video/shell_stats_text.h   memory share and uptime, the
//       readouts that replaced a frames-per-second figure
//
// All four headers are pure; the kernel paints with exactly these functions.
#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/menu_layout.h"
#include "drivers/video/shell_stats_text.h"
#include "drivers/video/taskbar_island.h"

#include <cstring>
#include <initializer_list>

namespace
{
using namespace duetos::drivers::video;
using duetos::i32;
using duetos::u32;
using duetos::u64;

constexpr MenuItem kSep = {nullptr, 0u, kMenuItemFlagSeparator, nullptr, 0u};

// The desktop context menu's shape: four rows, a separator, four rows.
const MenuItem kDesktop[] = {
    {"Terminal", 117u, 0u, nullptr, 0u},
    {"Files", 104u, 0u, nullptr, 0u},
    {"Notes", 101u, 0u, nullptr, 0u},
    {"Settings", 107u, 0u, nullptr, 0u},
    kSep,
    {"Cycle theme\tCtrl+Alt+Y", 8u, 0u, nullptr, 0u},
    {"Show desktop", 9u, 0u, nullptr, 0u},
    {"Screenshot\tCtrl+Alt+P", 50u, 0u, nullptr, 0u},
    {"On-screen keyboard\tCtrl+Alt+O", 51u, kMenuItemFlagChecked, nullptr, 0u},
};
constexpr u32 kDesktopN = sizeof(kDesktop) / sizeof(kDesktop[0]);

void TestMenuRowsHavePaddingAndSeparatorsAreShort()
{
    // Room to breathe: a 13 px label in a row at least twice that, and
    // real padding between the frame and the first / last row.
    EXPECT_TRUE(kMenuRowHeight >= 26u);
    EXPECT_TRUE(kMenuPanelPadY >= 4u);
    EXPECT_TRUE(kMenuTextPadX >= 12u);
    EXPECT_TRUE(kMenuSeparatorHeight < kMenuRowHeight / 2u);

    EXPECT_EQ(MenuItemHeight(kDesktop[0]), kMenuRowHeight);
    EXPECT_EQ(MenuItemHeight(kSep), kMenuSeparatorHeight);
    EXPECT_EQ(MenuPanelHeightFor(kDesktop, kDesktopN),
              2u * kMenuPanelPadY + 8u * kMenuRowHeight + kMenuSeparatorHeight);
    EXPECT_EQ(MenuPanelHeightFor(kDesktop, 0u), 2u * kMenuPanelPadY);

    EXPECT_EQ(MenuRowTop(kDesktop, kDesktopN, 0u), kMenuPanelPadY);
    EXPECT_EQ(MenuRowTop(kDesktop, kDesktopN, 4u), kMenuPanelPadY + 4u * kMenuRowHeight);
    // The row after the separator starts a separator's height later, not a
    // full row later.
    EXPECT_EQ(MenuRowTop(kDesktop, kDesktopN, 5u), kMenuPanelPadY + 4u * kMenuRowHeight + kMenuSeparatorHeight);
}

void TestMenuHitTestAgreesWithRowTops()
{
    // Padding above the first row and below the last is nobody's row.
    EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, 0u), -1);
    EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, kMenuPanelPadY - 1u), -1);
    const u32 h = MenuPanelHeightFor(kDesktop, kDesktopN);
    EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, h - 1u), -1);
    EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, h + 50u), -1);
    // Every pixel of every row maps back to that row.
    for (u32 row = 0; row < kDesktopN; ++row)
    {
        const u32 top = MenuRowTop(kDesktop, kDesktopN, row);
        const u32 rh = MenuItemHeight(kDesktop[row]);
        EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, top), static_cast<i32>(row));
        EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, top + rh - 1u), static_cast<i32>(row));
        if (row + 1u < kDesktopN)
        {
            EXPECT_EQ(MenuRowAtOffset(kDesktop, kDesktopN, top + rh), static_cast<i32>(row + 1u));
        }
    }
}

void TestMenuLabelSplitAndGutter()
{
    MenuLabelSplit s = MenuSplitLabel("Copy\tCtrl+C");
    EXPECT_EQ(s.label_len, 4u);
    EXPECT_TRUE(s.shortcut != nullptr && std::strcmp(s.shortcut, "Ctrl+C") == 0);
    s = MenuSplitLabel("Show desktop");
    EXPECT_EQ(s.label_len, 12u);
    EXPECT_TRUE(s.shortcut == nullptr);
    s = MenuSplitLabel("Trailing\t"); // an empty shortcut is no shortcut
    EXPECT_EQ(s.label_len, 8u);
    EXPECT_TRUE(s.shortcut == nullptr);
    s = MenuSplitLabel(nullptr);
    EXPECT_EQ(s.label_len, 0u);
    EXPECT_TRUE(s.shortcut == nullptr);

    char buf[8];
    EXPECT_EQ(MenuCopyLabel("Copy\tCtrl+C", 4u, buf, sizeof(buf)), 4u);
    EXPECT_TRUE(std::strcmp(buf, "Copy") == 0);
    // Truncates to the buffer, always terminated.
    EXPECT_EQ(MenuCopyLabel("On-screen keyboard", 18u, buf, sizeof(buf)), 7u);
    EXPECT_TRUE(std::strcmp(buf, "On-scre") == 0);
    EXPECT_EQ(MenuCopyLabel(nullptr, 4u, buf, sizeof(buf)), 0u);
    EXPECT_EQ(buf[0], '\0');

    EXPECT_TRUE(MenuAnyChecked(kDesktop, kDesktopN));
    EXPECT_FALSE(MenuAnyChecked(kDesktop, kDesktopN - 1u));

    // Rounded with the theme, capped; flat themes stay square.
    EXPECT_EQ(MenuCornerRadius(0u), 0u);
    EXPECT_EQ(MenuCornerRadius(6u), 6u);
    EXPECT_EQ(MenuCornerRadius(14u), kMenuMaxRadius);
}

void TestTextIsCentredOnItsCapBand()
{
    // Liberation Sans: cap height 1409 / 2048 of the em.
    EXPECT_EQ(CapHeightPx(1409u, 2048u, 13u), 9u);
    EXPECT_EQ(CapHeightPx(1409u, 2048u, 11u), 8u);
    EXPECT_EQ(CapHeightPx(1409u, 0u, 13u), 0u);

    // A TTF draw at y puts the baseline at y + px, so the cap band is rows
    // [y + px - cap, y + px). Centred means the space above the band and
    // below the baseline differ by at most one pixel.
    for (const u32 box_h : {22u, 28u, 32u, 36u, 50u})
    {
        for (const u32 px : {11u, 13u})
        {
            const u32 cap = CapHeightPx(1409u, 2048u, px);
            const i32 y = TtfCapCenteredOffset(box_h, px, cap);
            const i32 band_top = y + static_cast<i32>(px) - static_cast<i32>(cap);
            const i32 above = band_top;
            const i32 below = static_cast<i32>(box_h) - (band_top + static_cast<i32>(cap));
            EXPECT_TRUE(above >= 0 && below >= 0);
            EXPECT_TRUE(above - below <= 1 && below - above <= 1);
        }
    }
    // The old popup: 22 px rows, text drawn 7 px down. Its cap band sat at
    // rows 11..20, hard against the separator on row 21.
    EXPECT_EQ(TtfCapCenteredOffset(22u, 13u, 9u), 2);
    // Bitmap cell.
    EXPECT_EQ(CellCenteredOffset(28u, 8u), 10);
    EXPECT_EQ(CellCenteredOffset(8u, 8u), 0);
}

void TestIslandGlossFollowsTheRounding()
{
    // The default island at 1024x768: 36 px tall, radius 12.
    const u32 bar_w = 808u;
    const u32 bar_h = 36u;
    const u32 radius = 12u;
    for (u32 row = 0; row < bar_h; ++row)
    {
        const TaskbarIslandSpan span = TaskbarIslandInnerSpan(bar_w, bar_h, radius, row);
        // Symmetric, inside the rounded outline, off the border pixel.
        EXPECT_TRUE(span.width != 0u);
        EXPECT_EQ(span.x_inset * 2u + span.width, bar_w);
        EXPECT_TRUE(span.x_inset > RoundedCornerRowInset(radius, row));
    }
    // It curves: the first rows start further in than the rows below the
    // corner arc, but nowhere near a full radius in (the old wash started
    // `radius` in on every row, a square block on a round surface).
    const u32 inset_row1 = TaskbarIslandInnerSpan(bar_w, bar_h, radius, 1u).x_inset;
    const u32 inset_row6 = TaskbarIslandInnerSpan(bar_w, bar_h, radius, 6u).x_inset;
    const u32 inset_mid = TaskbarIslandInnerSpan(bar_w, bar_h, radius, bar_h / 2u).x_inset;
    EXPECT_TRUE(inset_row1 > inset_row6);
    EXPECT_TRUE(inset_row6 > inset_mid);
    EXPECT_EQ(inset_mid, 1u);
    EXPECT_TRUE(inset_row6 < radius);
    // Degenerate bars paint nothing rather than underflowing.
    EXPECT_EQ(TaskbarIslandInnerSpan(2u, 36u, 12u, 0u).width, 0u);
    EXPECT_EQ(TaskbarIslandInnerSpan(808u, 36u, 12u, 36u).width, 0u);
    // A square strip (radius 0) keeps its full inner width on every row.
    EXPECT_EQ(TaskbarIslandInnerSpan(100u, 28u, 0u, 0u).x_inset, 1u);

    // Gloss: strongest at the top, never brighter further down, a soft end
    // just past the midpoint, nothing in the lower half.
    const u32 gloss = 60u;
    u32 prev = TaskbarIslandGlossAlpha(gloss, bar_h, 0u);
    EXPECT_EQ(prev, gloss);
    for (u32 row = 1; row < bar_h; ++row)
    {
        const u32 a = TaskbarIslandGlossAlpha(gloss, bar_h, row);
        EXPECT_TRUE(a <= prev);
        prev = a;
    }
    EXPECT_TRUE(TaskbarIslandGlossAlpha(gloss, bar_h, (bar_h * 44u) / 100u) <= gloss / 5u);
    EXPECT_EQ(TaskbarIslandGlossAlpha(gloss, bar_h, (bar_h * 52u + 99u) / 100u), 0u);
    EXPECT_EQ(TaskbarIslandGlossAlpha(gloss, bar_h, bar_h - 1u), 0u);
    EXPECT_EQ(TaskbarIslandGlossAlpha(0u, bar_h, 0u), 0u);
    EXPECT_EQ(TaskbarIslandGlossAlpha(gloss, 0u, 0u), 0u);

    // The shadow hugs the island: a bloom wider than the old 6 px strip and
    // lighter than a window's.
    EXPECT_TRUE(kTaskbarIslandShadowBloom > 6u);
    EXPECT_TRUE(kTaskbarIslandShadowOpacityNum < kTaskbarIslandShadowOpacityDen);
}

void TestStatsText()
{
    constexpr u64 kMiB = 1024ull * 1024ull;
    EXPECT_EQ(MemoryUsedPercent(86u * kMiB, 1022u * kMiB), 8u);
    EXPECT_EQ(MemoryUsedPercent(511u * kMiB, 1022u * kMiB), 50u);
    EXPECT_EQ(MemoryUsedPercent(0u, 1022u * kMiB), 0u);
    EXPECT_EQ(MemoryUsedPercent(1022u * kMiB, 1022u * kMiB), 100u);
    EXPECT_EQ(MemoryUsedPercent(2000u * kMiB, 1022u * kMiB), 100u); // counters disagree: clamp
    EXPECT_EQ(MemoryUsedPercent(5u, 0u), 0u);                       // total unknown
    EXPECT_EQ(MemoryUsedPercent(48ull << 40, 64ull << 40), 75u);    // 64 TiB: no overflow

    char buf[16];
    EXPECT_EQ(FormatPercent(buf, sizeof(buf), 8u), 2u);
    EXPECT_TRUE(std::strcmp(buf, "8%") == 0);
    (void)FormatPercent(buf, sizeof(buf), 100u);
    EXPECT_TRUE(std::strcmp(buf, "100%") == 0);
    (void)FormatPercent(buf, sizeof(buf), 250u);
    EXPECT_TRUE(std::strcmp(buf, "100%") == 0);
    (void)FormatPercent(buf, 3u, 42u); // short buffer: truncated, terminated
    EXPECT_TRUE(std::strcmp(buf, "42") == 0);

    (void)FormatUptime(buf, sizeof(buf), 0u);
    EXPECT_TRUE(std::strcmp(buf, "0 s") == 0);
    (void)FormatUptime(buf, sizeof(buf), 42u);
    EXPECT_TRUE(std::strcmp(buf, "42 s") == 0);
    // After the first minute the seconds go: the idle desktop repaints
    // about once a second and a skipping seconds digit reads as stutter.
    (void)FormatUptime(buf, sizeof(buf), 7u * 60u + 5u);
    EXPECT_TRUE(std::strcmp(buf, "7 min") == 0);
    (void)FormatUptime(buf, sizeof(buf), 3u * 3600u + 12u * 60u + 59u);
    EXPECT_TRUE(std::strcmp(buf, "3 h 12 min") == 0);
    (void)FormatUptime(buf, sizeof(buf), 3600u);
    EXPECT_TRUE(std::strcmp(buf, "1 h 0 min") == 0);
    (void)FormatUptime(buf, sizeof(buf), 2u * 86400u + 4u * 3600u + 100u);
    EXPECT_TRUE(std::strcmp(buf, "2 d 4 h") == 0);
    EXPECT_EQ(FormatUptime(buf, 4u, 3u * 3600u + 12u * 60u), 3u); // "3 h" fits; terminated
    EXPECT_EQ(buf[3], '\0');
    EXPECT_EQ(FormatUptime(nullptr, 8u, 5u), 0u);
}
} // namespace

int main()
{
    TestMenuRowsHavePaddingAndSeparatorsAreShort();
    TestMenuHitTestAgreesWithRowTops();
    TestMenuLabelSplitAndGutter();
    TestTextIsCentredOnItsCapBand();
    TestIslandGlossFollowsTheRounding();
    TestStatsText();
    return ::duetos_host_test::finish_main("shell_chrome_layout");
}
