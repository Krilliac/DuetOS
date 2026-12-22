// tests/host/test_pointer_withheld_press.cpp
//
// A press that a dialog, a menu or a window drag took is not a press of the app
// behind it. Every app finds its press edge by comparing the button mask with
// the one it was given last, so the first motion packet it gets with the button
// still down would look like a new press at that spot. Runs the real steps of
// MouseReaderTask (kernel/core/boot_tasks.cpp): the button mask, and the hand-over
// to the widget table and the app handlers.

#include "drivers/input/pointer_line_guard.h"
#include "drivers/input/ps2mouse.h"
#include "host_test_helper.h"

using duetos::u32;
using duetos::u8;

namespace
{
bool g_swap = false;
}

namespace duetos::drivers::video
{
bool WindowMouseButtonSwap()
{
    return g_swap;
}
} // namespace duetos::drivers::video

namespace
{
constexpr u8 kL = duetos::drivers::input::kMouseButtonLeft;
constexpr u8 kR = duetos::drivers::input::kMouseButtonRight;

struct Packet
{
    u8 buttons;
    duetos::drivers::input::InputSource source;
};

struct Reader
{
    duetos::drivers::input::PointerLineArbiter line_arbiter{};
    bool prev_left = false;

    // What an app and the widget table make of the masks.
    u8 app_mask = 0;
    u8 widget_mask = 0;
    u32 app_left = 0;
    u32 app_right = 0;
    u32 widget_left = 0;
    u32 releases = 0;

    // `taken`: a dialog, a menu or a drag keeps this packet from the apps.
    void Feed(u8 buttons, bool taken, duetos::drivers::input::InputSource source)
    {
        const Packet p{buttons, source};
        const bool apps_served = false;
        auto route_to_apps = [&](u8 raw_mask, u8 eff_mask)
        {
            const u8 went_down = static_cast<u8>(raw_mask & ~app_mask);
            app_left += (went_down & kL) != 0 ? 1u : 0u;
            app_right += (went_down & kR) != 0 ? 1u : 0u;
            releases += (app_mask & ~raw_mask & kL) != 0 ? 1u : 0u;
            widget_left += (eff_mask & ~widget_mask & kL) != 0 ? 1u : 0u;
            app_mask = raw_mask;
            widget_mask = eff_mask;
        };
#include "pwp_mask.inc"
        (void)press_edge;
        (void)release_edge;
        if (!taken)
        {
#include "pwp_route.inc"
        }
    }
    void Local(u8 buttons, bool taken = false)
    {
        Feed(buttons, taken, duetos::drivers::input::InputSource::Local);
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
    g_swap = true;
    Reader r;
    r.Local(kR, true); // the primary button of a left-handed mouse
    r.Local(kR);
    EXPECT_EQ(r.widget_left, 0u);
    EXPECT_EQ(r.app_right, 0u);
    r.Local(0);
    r.Local(kR);
    EXPECT_EQ(r.widget_left, 1u);
    EXPECT_EQ(r.app_right, 1u);
    g_swap = false;
}

void TestRemoteLine()
{
    using duetos::drivers::input::InputSource;
    Reader r;
    r.Feed(kL, true, InputSource::Remote);
    r.Feed(kL, false, InputSource::Remote);
    EXPECT_EQ(r.app_left, 0u);
    r.Feed(0, false, InputSource::Remote);
    r.Feed(kL, false, InputSource::Remote);
    EXPECT_EQ(r.app_left, 1u);
}
} // namespace

int main()
{
    TestAPressADialogTookDoesNotReachTheApp();
    TestAnotherButtonStillCounts();
    TestAPressTheAppHasStaysDown();
    TestSwappedButtons();
    TestRemoteLine();
    return ::duetos_host_test::finish_main("test_pointer_withheld_press");
}
