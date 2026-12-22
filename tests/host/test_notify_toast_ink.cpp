// The flat toast picks its ink by contrast against its own fill.
//
// On the themes without the frosted card the toast is a filled box: the
// theme's accent for a plain notice, a fixed swatch for a warning, an error
// or a success. Its text was always drawn in the theme's banner ink, which is
// light. On High Contrast the accent is yellow, so the notice was white on
// yellow at 1.07:1 and could not be read ("Rename was closed when the screen
// locked", "on-screen keyboard off"); on the amber theme it was amber on
// orange. The theme's ink stays where it reads at 4.5:1; a luma difference is
// not that test (white on Duet Classic's teal is 1.86:1, m-display r2-1).
//
// Compiled verbatim from kernel/drivers/video/notify.cpp: KindPanelRgb and
// the lines of NotifyRedraw that hand the box its fill, border and ink.
//
// Also the history ring, and the mute (sv2-5, sv3-2): a dialog that a session
// change ended runs its Cancel callback muted, so the next account neither
// sees nor finds listed "rename cancelled" for a box that was never theirs.
#include "host_test_helper.h"

#include "drivers/video/contrast.h"
#include "drivers/video/notify.h"
#include "util/types.h"

#include <cmath>
#include <initializer_list>

namespace
{
duetos::u64 g_task = 1;
}
namespace duetos::sched
{
u64 CurrentTaskId()
{
    return g_task;
}
} // namespace duetos::sched

namespace duetos::arch
{
constexpr u64 kTickFrequencyHz = 100;
u64 TimerTicks()
{
    return 500;
}
} // namespace duetos::arch

namespace duetos::drivers::video
{
namespace
{

#include "nti_kind_panel.inc"
#include "nti_history.inc"
struct Toast
{
    NotifyKind kind = NotifyKind::Info;
    char text[kNotifyMaxText + 1] = {};
    u32 len = 0;
    u32 ttl = 0;
    u64 expire_tick = 0;
};
Toast g_toast;
u64 g_muted_task = 0;
u32 StrLenCapped(const char* s, u32 cap)
{
    u32 n = 0;
    while (s[n] != '\0' && n < cap)
    {
        ++n;
    }
    return n;
}
void FramebufferDropSnapshot() {}
void SoundCueError() {}
void SoundCueChime() {}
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
    // Duet Classic (teal), Slate 10 (light grey on blue) and a light theme's
    // dark ink, which the fixed swatches do not follow.
    const FakeTheme duet_classic{0x002DD4BFu, 0x00808080u, 0x00FFFFFFu};
    const FakeTheme slate{0x000078D7u, 0x00808080u, 0x00DDDDE2u};
    const FakeTheme duet_light{0x000F8C80u, 0x00808080u, 0x00161A20u};
    for (const FakeTheme& th : {high_contrast, amber, classic, duet_classic, slate, duet_light})
    {
        for (const NotifyKind kind : {NotifyKind::Info, NotifyKind::Success, NotifyKind::Warning, NotifyKind::Error})
        {
            PaintFlatToast(th, kind);
            EXPECT_TRUE(Contrast(g_ink, g_fill) >= 4.5);
        }
    }
    // The accessibility theme: AAA.
    PaintFlatToast(high_contrast, NotifyKind::Info);
    EXPECT_TRUE(Contrast(g_ink, g_fill) >= 7.0);
    // A theme ink that reads is kept.
    for (const NotifyKind kind : {NotifyKind::Info, NotifyKind::Success, NotifyKind::Warning, NotifyKind::Error})
    {
        PaintFlatToast(classic, kind);
        EXPECT_EQ(g_ink, classic.banner_fg);
    }
    PaintFlatToast(high_contrast, NotifyKind::Warning);
    EXPECT_EQ(g_ink, high_contrast.banner_fg);
    // The fill is still the theme's accent for a plain notice.
    PaintFlatToast(high_contrast, NotifyKind::Info);
    EXPECT_EQ(g_fill, 0x00FFFF00u);
}

} // namespace
#include "nti_mute.inc"
#include "nti_show.inc"
namespace
{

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

// A dialog that a session change ended runs its Cancel callback with this
// task muted (dialog.cpp): the callback's toast is neither shown nor listed,
// what another task says meanwhile is, and a live toast stays.
void TestAMutedTasksToastsGoNowhere()
{
    g_history_count = 0;
    g_task = 7;
    NotifyShowKindFor("wifi connected", NotifyKind::Info, 3);
    NotifyMuteTask(7);
    NotifyShowKindFor("rename cancelled", NotifyKind::Info, 3);
    NotifyShowKindFor(nullptr, NotifyKind::Info, 0); // nor does it take the live one down
    EXPECT_EQ(g_history_count, 1u);
    EXPECT_TRUE(RowIs(0, "wifi connected"));
    EXPECT_EQ(g_toast.ttl, 3u);
    EXPECT_EQ(g_toast.expire_tick, duetos::u64{800});
    EXPECT_TRUE(g_toast.text[0] == 'w');
    g_task = 8;
    NotifyShowKindFor("battery low", NotifyKind::Warning, 3);
    EXPECT_EQ(g_history_count, 2u);
    // A full ring keeps its rows: counting them and taking the difference back
    // did not, because a push into a full ring does not change the count.
    char text[] = "row A";
    for (u32 i = 0; i < kNotifyHistoryCap; ++i)
    {
        text[4] = static_cast<char>('A' + i);
        Push(text);
    }
    g_task = 7;
    NotifyShowKindFor("rename cancelled", NotifyKind::Info, 3);
    EXPECT_EQ(g_history_count, kNotifyHistoryCap);
    EXPECT_TRUE(RowIs(0, "row P"));
    EXPECT_TRUE(RowIs(kNotifyHistoryCap - 1u, "row A"));
    NotifyMuteTask(0);
    NotifyShowKindFor("rename cancelled", NotifyKind::Info, 3);
    EXPECT_TRUE(RowIs(0, "rename cancelled"));
}

} // namespace
} // namespace duetos::drivers::video

int main()
{
    duetos::drivers::video::TestTheToastTextReadsOnItsFill();
    duetos::drivers::video::TestAMutedTasksToastsGoNowhere();
    return ::duetos_host_test::finish_main("notify_toast_ink");
}
