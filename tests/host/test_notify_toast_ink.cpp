// The flat toast picks its ink by contrast against its own fill.
//
// On the themes without the frosted card the toast is a filled box: the
// theme's accent for a plain notice, a fixed swatch for a warning, an error
// or a success. Its text was always drawn in the theme's banner ink, which is
// light. On High Contrast the accent is yellow, so the notice was white on
// yellow at 1.07:1 and could not be read ("Rename was closed when the screen
// locked", "on-screen keyboard off"); on the amber theme it was amber on
// orange.
//
// Compiled verbatim from kernel/drivers/video/notify.cpp: KindPanelRgb and
// the lines of NotifyRedraw that hand the box its fill, border and ink.
//
// Also the history ring's "take the newest rows back" (sv2-5): a dialog that
// a session change ended removes the line its Cancel callback pushed, so the
// next account's Notification Center does not list "rename cancelled" for a
// box that was never theirs. The ring, HistoryPush and NotifyHistoryDropNewest.
#include "host_test_helper.h"

#include "drivers/video/notify.h"
#include "util/types.h"

#include <cmath>
#include <initializer_list>

namespace duetos::drivers::video
{
namespace
{

#include "nti_kind_panel.inc"
#include "nti_history.inc"
#ifdef NTI_HAS_HISTORY_DROP
#include "nti_history_drop.inc"
#else
// A tree without the helper cannot take a row back.
void NotifyHistoryDropNewest(u32) {}
#endif

struct Toast
{
    NotifyKind kind = NotifyKind::Info;
};
Toast g_toast;
struct FakeTheme
{
    u32 taskbar_accent;
    u32 window_border;
    u32 banner_fg;
};
// NotifyRedraw's paint context; a destructor keeps the unused local quiet.
struct Compose
{
    ~Compose() {}
};
u32 g_fill = 0;
u32 g_ink = 0;
void BindNotifyOnce() {}
void RebindNotifyBounds(u32, u32, u32, u32, u32, u32, u32, u32, u32 fill, u32, u32 ink)
{
    g_fill = fill;
    g_ink = ink;
}

void PaintFlatToast(const FakeTheme& th, NotifyKind kind)
{
    g_toast.kind = kind;
    const u32 box_x = 800;
    const u32 box_y = 700;
    const u32 box_w = 200;
    const u32 box_h = 28;
    const u32 padding_x = 8;
    const u32 padding_y = 6;
    const u32 text_w = 184;
#include "nti_flat_bind.inc"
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

void TestTheToastTextReadsOnItsFill()
{
    // theme.cpp: High Contrast (yellow accent, white ink), the amber theme
    // (orange accent, amber ink), the classic theme (blue accent, white ink).
    const FakeTheme high_contrast{0x00FFFF00u, 0x00FFFFFFu, 0x00FFFFFFu};
    const FakeTheme amber{0x00FF9020u, 0x00FFB040u, 0x00FFB040u};
    const FakeTheme classic{0x00406090u, 0x00FFFFFFu, 0x00FFFFFFu};
    for (const FakeTheme& th : {high_contrast, amber, classic})
    {
        for (const NotifyKind kind : {NotifyKind::Info, NotifyKind::Success, NotifyKind::Warning, NotifyKind::Error})
        {
            PaintFlatToast(th, kind);
            EXPECT_TRUE(Contrast(g_ink, g_fill) >= 4.5);
        }
    }
    // The fill is still the theme's accent for a plain notice.
    PaintFlatToast(high_contrast, NotifyKind::Info);
    EXPECT_EQ(g_fill, 0x00FFFF00u);
}

void Push(const char* text)
{
    u32 len = 0;
    while (text[len] != '\0')
    {
        ++len;
    }
    (void)HistoryPush(text, len, NotifyKind::Info);
}
bool RowIs(u32 idx, const char* text)
{
    const HistorySlot& row = g_history[idx];
    u32 i = 0;
    for (; text[i] != '\0'; ++i)
    {
        if (i >= row.len || row.text[i] != text[i])
        {
            return false;
        }
    }
    return row.len == i;
}

void TestTheNewestHistoryRowsCanBeTakenBack()
{
    Push("wifi connected");
    Push("rename cancelled");
    EXPECT_EQ(g_history_count, 2u);
    NotifyHistoryDropNewest(1);
    EXPECT_EQ(g_history_count, 1u);
    EXPECT_TRUE(RowIs(0, "wifi connected"));
    // The vacated row keeps nothing.
    EXPECT_EQ(g_history[1].len, 0u);
    EXPECT_EQ(g_history[1].text[0], '\0');
    // 0 rows, more rows than there are, and an empty ring.
    NotifyHistoryDropNewest(0);
    EXPECT_EQ(g_history_count, 1u);
    NotifyHistoryDropNewest(5);
    EXPECT_EQ(g_history_count, 0u);
    NotifyHistoryDropNewest(1);
    EXPECT_EQ(g_history_count, 0u);
    // A full ring: the two newest go, the fourteen older rows keep their order.
    char text[] = "row A";
    for (u32 i = 0; i < kNotifyHistoryCap; ++i)
    {
        text[4] = static_cast<char>('A' + i);
        Push(text);
    }
    EXPECT_EQ(g_history_count, kNotifyHistoryCap);
    NotifyHistoryDropNewest(2);
    EXPECT_EQ(g_history_count, kNotifyHistoryCap - 2u);
    EXPECT_TRUE(RowIs(0, "row N"));
    EXPECT_TRUE(RowIs(kNotifyHistoryCap - 3u, "row A"));
    EXPECT_EQ(g_history[kNotifyHistoryCap - 1u].len, 0u);
    // All of a full ring.
    NotifyHistoryDropNewest(kNotifyHistoryCap);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history[0].len, 0u);
}

} // namespace
} // namespace duetos::drivers::video

int main()
{
    duetos::drivers::video::TestTheToastTextReadsOnItsFill();
    duetos::drivers::video::TestTheNewestHistoryRowsCanBeTakenBack();
    return ::duetos_host_test::finish_main("notify_toast_ink");
}
