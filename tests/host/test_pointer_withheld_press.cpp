// tests/host/test_pointer_withheld_press.cpp
//
// A press that a dialog, a menu or a window drag took is not a press of the app
// behind it. Every app finds its press edge by comparing the button mask with
// the one it was given last, so the first motion packet it gets with the button
// still down would look like a new press at that spot. Runs the real steps of
// MouseReaderTask (kernel/core/boot_tasks.cpp), see mouse_reader_steps.h. The
// same holds for the presses that follow quickly at the same place: a
// double-click belongs to what its first press hit (review R6-1).

#include "host_test_helper.h"
#include "util/types.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
u64 g_now = 1000;  // timer ticks, 10 ms each
u32 g_topmost = 1; // the window under the pointer
u32 g_dc_ticks = 50;
} // namespace

namespace duetos::arch
{
u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

namespace duetos::drivers::video
{
u32 WindowTopmostAt(u32, u32)
{
    return g_topmost;
}
u32 WindowDoubleClickTicks()
{
    return g_dc_ticks;
}
} // namespace duetos::drivers::video

#include "mouse_reader_steps.h"

namespace
{
constexpr u8 kL = duetos::drivers::input::kMouseButtonLeft;
constexpr u8 kR = duetos::drivers::input::kMouseButtonRight;
constexpr u32 kNoWindow = duetos::drivers::video::kWindowInvalid;

struct Reader : mouse_reader::Reader
{
    // What an app and the widget table make of the masks.
    u8 app_mask = 0;
    u8 widget_mask = 0;
    u32 app_left = 0;
    u32 app_right = 0;
    u32 widget_left = 0;
    u32 releases = 0;

    Reader()
    {
        g_topmost = 1;
        g_dc_ticks = 50;
        mouse_reader::g_on_title = false;
        mouse_reader::g_on_close_box = false;
        apps = [this](u8 raw_mask, u8 eff_mask)
        {
            const u8 went_down = static_cast<u8>(raw_mask & ~app_mask);
            app_left += (went_down & kL) != 0 ? 1u : 0u;
            app_right += (went_down & kR) != 0 ? 1u : 0u;
            releases += (app_mask & ~raw_mask & kL) != 0 ? 1u : 0u;
            widget_left += (eff_mask & ~widget_mask & kL) != 0 ? 1u : 0u;
            app_mask = raw_mask;
            widget_mask = eff_mask;
        };
    }
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    void Local(u8 buttons, bool taken = false) { Feed(buttons, taken); }
    void ClickAfter(u32 ticks, u32 x, u32 y)
    {
        g_now += ticks;
        Click(x, y);
    }
};

void TestAPressADialogTookDoesNotReachTheApp()
{
    Reader r;
    r.Local(0);
    r.Local(kL, true); // the press that answers the dialog
    r.Local(kL);       // the hand moves before it lets go
    r.Local(kL);
    EXPECT_EQ(r.app_left, 0u);
    EXPECT_EQ(r.widget_left, 0u);
    r.Local(0);
    EXPECT_EQ(r.app_left, 0u);
    EXPECT_EQ(r.releases, 0u);

    // The next press is the app's.
    g_now += 100;
    r.Local(kL);
    r.Local(kL);
    r.Local(0);
    EXPECT_EQ(r.app_left, 1u);
    EXPECT_EQ(r.widget_left, 1u);
    EXPECT_EQ(r.releases, 1u);
}

void TestAnotherButtonStillCounts()
{
    Reader r;
    r.Local(kL, true);
    r.Local(kL | kR); // left is still the dialog's, right is new
    EXPECT_EQ(r.app_left, 0u);
    EXPECT_EQ(r.app_right, 1u);
    r.Local(kL);
    r.Local(0);
    EXPECT_EQ(r.app_left, 0u);
}

void TestAPressTheAppHasStaysDown()
{
    Reader r;
    r.Local(kL);
    r.Local(kL, true); // an overlay takes some packets in between
    r.Local(kL);
    EXPECT_EQ(r.app_left, 1u);
    EXPECT_EQ(r.releases, 0u);
    r.Local(0);
    EXPECT_EQ(r.releases, 1u);
}

void TestSwappedButtons()
{
    mouse_reader::g_swap = true;
    Reader r;
    r.Local(kR, true); // the primary button of a left-handed mouse
    r.Local(kR);
    EXPECT_EQ(r.widget_left, 0u);
    EXPECT_EQ(r.app_left, 0u);
    r.Local(0);
    g_now += 100;
    r.Local(kR);
    EXPECT_EQ(r.widget_left, 1u);
    EXPECT_EQ(r.app_left, 1u); // an app's primary button is the hand's, as a widget's is
    EXPECT_EQ(r.app_right, 0u);
    mouse_reader::g_swap = false;
}

void TestRemoteLine()
{
    using duetos::drivers::input::InputSource;
    Reader r;
    r.Feed(kL, true, InputSource::Remote);
    r.Feed(kL, false, InputSource::Remote);
    EXPECT_EQ(r.app_left, 0u);
    r.Feed(0, false, InputSource::Remote);
    g_now += 100;
    r.Feed(kL, false, InputSource::Remote);
    EXPECT_EQ(r.app_left, 1u);
}

// R6-1: a double-click on a dialog's button or a menu item. The first press
// closes it; the second is a new press of its own at the same place.
void TestTheSecondPressDoesNotReachWhatWasBehind()
{
    Reader r;
    u32 raised = 0;
    r.on_window = [&](u32) { ++raised; };
    bool up = true;
    r.in_front = [&]
    {
        const bool was = up;
        up = false;
        return was;
    };
    g_now += 1000;
    r.ClickAfter(0, 300, 200);
    r.ClickAfter(10, 300, 200);
    r.ClickAfter(10, 303, 206); // a third one, by a hand that moves a little
    EXPECT_EQ(r.app_left, 0u);
    EXPECT_EQ(r.releases, 0u);
    EXPECT_EQ(raised, 0u);
    r.ClickAfter(10, 340, 206); // somewhere else: aimed at what is there
    EXPECT_EQ(r.app_left, 1u);

    // The next one at the same place counts once the series is over: at the
    // double-click time it is still one, a tick later it is not.
    up = true;
    r.ClickAfter(1000, 0, 0);
    r.ClickAfter(50, 0, 0);
    EXPECT_EQ(r.app_left, 1u);
    r.ClickAfter(51, 0, 0);
    EXPECT_EQ(r.app_left, 2u);
    EXPECT_EQ(raised, 2u);

    // The pixel distance, on both sides of it.
    up = true;
    r.ClickAfter(1000, 100, 100);
    r.ClickAfter(1, 108, 92);
    EXPECT_EQ(r.app_left, 2u);
    up = true;
    r.ClickAfter(1000, 100, 100);
    r.ClickAfter(1, 109, 100);
    EXPECT_EQ(r.app_left, 3u);

    // The clock wraps between the two presses.
    up = true;
    g_now = ~u64{0} - 2;
    r.Click(100, 100);
    r.ClickAfter(10, 100, 100);
    EXPECT_EQ(r.app_left, 3u);
    g_now = 5000;
}

// Presses on something in front go on being its own: keys of the on-screen
// keyboard, START twice.
void TestWhatIsInFrontKeepsItsPresses()
{
    Reader r;
    u32 keys = 0;
    r.in_front = [&]
    {
        ++keys;
        return true;
    };
    for (u32 i = 0; i < 5; ++i)
        r.ClickAfter(3, 50, 50);
    EXPECT_EQ(keys, 5u);
    EXPECT_EQ(r.app_left, 0u);
}

// The press on "Sign in" opens the desktop; the second one is not for it.
void TestTheSignInScreenIsInFrontToo()
{
    Reader r;
    r.gate = true;
    r.ClickAfter(1000, 400, 400);
    r.gate = false;
    r.ClickAfter(20, 400, 400);
    EXPECT_EQ(r.app_left, 0u);
    r.ClickAfter(100, 400, 400);
    EXPECT_EQ(r.app_left, 1u);
}

// A title bar and its buttons: the press is the window manager's, and closing
// the window does not click the one behind it, not even with one press.
void TestAWindowThatClosesDoesNotClickTheOneBehind()
{
    Reader r;
    u32 closed = 0;
    r.on_window = [&](u32)
    {
        if (!mouse_reader::g_on_close_box)
            return;
        ++closed;
        ++g_topmost; // the window behind is under the pointer now
        mouse_reader::g_on_title = mouse_reader::g_on_close_box = false;
    };
    mouse_reader::g_on_title = mouse_reader::g_on_close_box = true;
    r.ClickAfter(1000, 600, 10);
    EXPECT_EQ(closed, 1u);
    EXPECT_EQ(r.app_left, 0u);
    r.ClickAfter(10, 600, 10);
    EXPECT_EQ(r.app_left, 0u);
    r.ClickAfter(100, 600, 10);
    EXPECT_EQ(r.app_left, 1u);

    // Maximized windows have their X at one place: they close in a row.
    closed = 0;
    for (u32 i = 0; i < 3; ++i)
    {
        mouse_reader::g_on_title = mouse_reader::g_on_close_box = true;
        r.ClickAfter(i == 0 ? 1000 : 10, 600, 10);
    }
    EXPECT_EQ(closed, 3u);

    // The second press on a menu item does not hit an X either.
    mouse_reader::g_on_title = mouse_reader::g_on_close_box = true;
    bool up = true;
    r.in_front = [&]
    {
        const bool was = up;
        up = false;
        return was;
    };
    r.ClickAfter(1000, 600, 10);
    r.ClickAfter(10, 600, 10);
    EXPECT_EQ(closed, 3u);
}

// One window: every press counts, however quick. Another window that comes up
// under the pointer, or the desktop: the series stays with the first.
void TestAnotherWindowUnderThePointer()
{
    Reader r;
    for (u32 i = 0; i < 6; ++i)
        r.ClickAfter(i == 0 ? 1000 : 2, 10, 10);
    EXPECT_EQ(r.app_left, 6u);
    g_topmost = 2;
    r.ClickAfter(2, 10, 10);
    EXPECT_EQ(r.app_left, 6u);
    g_topmost = 1; // it went away again
    r.ClickAfter(2, 10, 10);
    EXPECT_EQ(r.app_left, 7u);
    g_topmost = kNoWindow;
    r.ClickAfter(1000, 10, 10);
    g_topmost = 0;
    r.ClickAfter(2, 10, 10);
    EXPECT_EQ(r.app_left, 8u);

    // No double-click time at all: only presses in the same tick are a series.
    g_dc_ticks = 0;
    g_topmost = 1;
    r.ClickAfter(1, 10, 10);
    g_topmost = 2;
    r.ClickAfter(1, 10, 10);
    EXPECT_EQ(r.app_left, 10u);
}
} // namespace

int main()
{
    TestAPressADialogTookDoesNotReachTheApp();
    TestAnotherButtonStillCounts();
    TestAPressTheAppHasStaysDown();
    TestSwappedButtons();
    TestRemoteLine();
    TestTheSecondPressDoesNotReachWhatWasBehind();
    TestWhatIsInFrontKeepsItsPresses();
    TestTheSignInScreenIsInFrontToo();
    TestAWindowThatClosesDoesNotClickTheOneBehind();
    TestAnotherWindowUnderThePointer();
    return ::duetos_host_test::finish_main("test_pointer_withheld_press");
}
