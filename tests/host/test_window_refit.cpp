// tests/host/test_window_refit.cpp
//
// Where windows go when the screen geometry changes
// (kernel/drivers/video/window_refit.h, used by
// DesktopRelayoutAfterModeChange in widget.cpp). The cases are the ones a
// resolution switch from Settings produces: 1920x1080 -> 1024x768 with a
// window near the right edge, a maximized window across a grow and a
// shrink, half and quarter snaps, and restore bounds.

#include "drivers/video/snap_zone_core.h"
#include "drivers/video/window_refit.h"
#include "host_test_helper.h"

using duetos::u32;
using duetos::drivers::video::ComputeSnapWorkArea;
using duetos::drivers::video::ComputeSnapZoneRect;
using duetos::drivers::video::ComputeWindowRefit;
using duetos::drivers::video::FitRectInWorkArea;
using duetos::drivers::video::ScaleRectBetweenWorkAreas;
using duetos::drivers::video::SnapRect;
using duetos::drivers::video::SnapRectEquals;
using duetos::drivers::video::SnapTargetZone;
using duetos::drivers::video::WindowPlacement;

namespace
{

constexpr u32 kTaskbar = 44u;

bool Inside(const SnapRect& r, const SnapRect& wa)
{
    return r.x >= wa.x && r.y >= wa.y && r.x + r.w <= wa.x + wa.w && r.y + r.h <= wa.y + wa.h;
}

} // namespace

int main()
{
    const SnapRect wa_1080 = ComputeSnapWorkArea(1920u, 1080u, kTaskbar);
    const SnapRect wa_800 = ComputeSnapWorkArea(1280u, 800u, kTaskbar);
    const SnapRect wa_768 = ComputeSnapWorkArea(1024u, 768u, kTaskbar);

    // ----- A window near the right edge of 1920x1080, screen shrinks -----
    {
        const SnapRect settings{1390u, 200u, 380u, 340u};
        const SnapRect r = ComputeWindowRefit(WindowPlacement::Normal, settings, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(Inside(r, wa_768));
        EXPECT_EQ(r.w, 380u); // size kept
        EXPECT_EQ(r.h, 340u);
        EXPECT_EQ(r.x, 1024u - 380u); // pulled just inside the right edge
        EXPECT_EQ(r.y, 200u);         // vertical position was fine
    }
    // Below the new bottom edge too.
    {
        const SnapRect low{1500u, 900u, 300u, 150u};
        const SnapRect r = ComputeWindowRefit(WindowPlacement::Normal, low, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(Inside(r, wa_768));
        EXPECT_EQ(r.x, 724u);
        EXPECT_EQ(r.y, wa_768.h - 150u);
    }
    // Larger than the new work area: shrunk to it, title bar at the top.
    {
        const SnapRect big{100u, 50u, 1600u, 950u};
        const SnapRect r = ComputeWindowRefit(WindowPlacement::Normal, big, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(SnapRectEquals(r, wa_768));
    }
    // Still fully on screen: not touched, also when the screen grows.
    {
        const SnapRect w{120u, 90u, 400u, 300u};
        EXPECT_TRUE(SnapRectEquals(ComputeWindowRefit(WindowPlacement::Normal, w, wa_1080, wa_768, 1024u, 768u), w));
        EXPECT_TRUE(SnapRectEquals(ComputeWindowRefit(WindowPlacement::Normal, w, wa_800, wa_1080, 1920u, 1080u), w));
        // Overlapping the taskbar strip but on screen with its title
        // reachable: left alone, as before the switch.
        const SnapRect over_bar{200u, 500u, 300u, 250u};
        EXPECT_TRUE(SnapRectEquals(ComputeWindowRefit(WindowPlacement::Normal, over_bar, wa_1080, wa_768, 1024u, 768u),
                                   over_bar));
    }
    // Title bar under a bottom taskbar after the shrink: brought back.
    {
        const SnapRect w{100u, 740u, 300u, 20u};
        const SnapRect r = ComputeWindowRefit(WindowPlacement::Normal, w, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(Inside(r, wa_768));
    }

    // ----- Maximized: fills whatever the work area is now -----
    {
        const SnapRect r_grow = ComputeWindowRefit(WindowPlacement::Maximized, wa_800, wa_800, wa_1080, 1920u, 1080u);
        EXPECT_TRUE(SnapRectEquals(r_grow, wa_1080));
        const SnapRect r_shrink = ComputeWindowRefit(WindowPlacement::Maximized, wa_1080, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(SnapRectEquals(r_shrink, wa_768));
        // Old geometry unknown: still the new work area.
        const SnapRect r_unknown =
            ComputeWindowRefit(WindowPlacement::Maximized, wa_800, SnapRect{0u, 0u, 0u, 0u}, wa_768, 1024u, 768u);
        EXPECT_TRUE(SnapRectEquals(r_unknown, wa_768));
    }

    // ----- Snapped: the same zone of the new work area -----
    {
        const SnapTargetZone zones[] = {SnapTargetZone::Left,       SnapTargetZone::Right,
                                        SnapTargetZone::TopLeft,    SnapTargetZone::TopRight,
                                        SnapTargetZone::BottomLeft, SnapTargetZone::BottomRight};
        const SnapRect* areas[] = {&wa_1080, &wa_800, &wa_768};
        for (const SnapRect* from : areas)
        {
            for (const SnapRect* to : areas)
            {
                for (const SnapTargetZone zone : zones)
                {
                    const SnapRect before = ComputeSnapZoneRect(zone, *from);
                    const SnapRect after =
                        ComputeWindowRefit(WindowPlacement::Snapped, before, *from, *to, to->w, to->h + kTaskbar);
                    EXPECT_TRUE(SnapRectEquals(after, ComputeSnapZoneRect(zone, *to)));
                }
            }
        }
        // Left and right halves still meet without a gap or an overlap.
        const SnapRect l = ComputeWindowRefit(
            WindowPlacement::Snapped, ComputeSnapZoneRect(SnapTargetZone::Left, wa_1080), wa_1080, wa_768, 1024u, 768u);
        const SnapRect r =
            ComputeWindowRefit(WindowPlacement::Snapped, ComputeSnapZoneRect(SnapTargetZone::Right, wa_1080), wa_1080,
                               wa_768, 1024u, 768u);
        EXPECT_EQ(l.x + l.w, r.x);
        EXPECT_EQ(r.x + r.w, 1024u);
        // Old geometry unknown: clamped into the work area instead.
        const SnapRect unknown =
            ComputeWindowRefit(WindowPlacement::Snapped, ComputeSnapZoneRect(SnapTargetZone::Right, wa_1080),
                               SnapRect{0u, 0u, 0u, 0u}, wa_768, 1024u, 768u);
        EXPECT_TRUE(Inside(unknown, wa_768));
    }

    // ----- A work area that does not start at the origin (top strip) -----
    {
        const SnapRect wa_old{0u, 26u, 1920u, 1010u};
        const SnapRect wa_new{0u, 26u, 1024u, 698u};
        const SnapRect above{300u, 0u, 400u, 300u}; // title under the strip
        const SnapRect r = ComputeWindowRefit(WindowPlacement::Normal, above, wa_old, wa_new, 1024u, 768u);
        EXPECT_EQ(r.y, 26u);
        const SnapRect max_new = ComputeWindowRefit(WindowPlacement::Maximized, wa_old, wa_old, wa_new, 1024u, 768u);
        EXPECT_TRUE(SnapRectEquals(max_new, wa_new));
    }

    // ----- Degenerate input never wraps -----
    {
        const SnapRect far{0xFFFFFF00u, 0xFFFFFF00u, 0xFFFFFFFFu, 0xFFFFFFFFu};
        const SnapRect r = ComputeWindowRefit(WindowPlacement::Normal, far, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(SnapRectEquals(r, wa_768));
        const SnapRect s = ComputeWindowRefit(WindowPlacement::Snapped, far, wa_1080, wa_768, 1024u, 768u);
        EXPECT_TRUE(Inside(s, wa_768));
        // No work area (no framebuffer): the rect is returned as it was.
        const SnapRect none{0u, 0u, 0u, 0u};
        const SnapRect w{10u, 10u, 100u, 100u};
        EXPECT_TRUE(SnapRectEquals(ComputeWindowRefit(WindowPlacement::Maximized, w, wa_1080, none, 0u, 0u), w));
        EXPECT_TRUE(SnapRectEquals(FitRectInWorkArea(w, none), w));
        EXPECT_EQ(ScaleRectBetweenWorkAreas(w, none, wa_768).w, 0u);
        // Zero-sized window: untouched.
        const SnapRect empty{5000u, 5000u, 0u, 0u};
        EXPECT_TRUE(
            SnapRectEquals(ComputeWindowRefit(WindowPlacement::Normal, empty, wa_1080, wa_768, 1024u, 768u), empty));
    }

    // ----- A resolution on trial: there and back (WindowTrialHold) -----
    {
        using duetos::drivers::video::WindowLayout;
        using duetos::drivers::video::WindowLayoutEquals;
        using duetos::drivers::video::WindowTrialHold;
        using duetos::drivers::video::WindowTrialHoldGiveBack;
        using duetos::drivers::video::WindowTrialHoldNote;
        using duetos::drivers::video::WindowTrialHoldTake;
        const SnapRect none{0u, 0u, 0u, 0u};
        const SnapRect wa_home = ComputeSnapWorkArea(1280u, 800u, 40u);
        const SnapRect wa_trial = ComputeSnapWorkArea(1024u, 768u, 40u);
        // 1280x800, a window whose right part is off the 1024x768 trial screen.
        const WindowLayout home{WindowPlacement::Normal, SnapRect{700u, 100u, 500u, 300u}, none};
        const WindowLayout fitted{
            WindowPlacement::Normal,
            ComputeWindowRefit(WindowPlacement::Normal, home.rect, wa_home, wa_trial, 1024u, 768u), none};
        EXPECT_EQ(fitted.rect.x, 524u);
        // The one-way fit alone does not bring it back.
        EXPECT_EQ(ComputeWindowRefit(WindowPlacement::Normal, fitted.rect, wa_trial, wa_home, 1280u, 800u).x, 524u);

        WindowTrialHold hold{};
        WindowLayout out{};
        EXPECT_FALSE(WindowTrialHoldGiveBack(hold, 7u, home, &out)); // nothing held
        WindowTrialHoldTake(hold, 7u, home);
        WindowTrialHoldNote(hold, 7u, home, fitted);
        EXPECT_TRUE(WindowTrialHoldGiveBack(hold, 7u, fitted, &out));
        EXPECT_TRUE(WindowLayoutEquals(out, home));

        // A second trial mode on top: still the first layout that comes back.
        const WindowLayout smaller{WindowPlacement::Normal, SnapRect{300u, 100u, 500u, 300u}, none};
        WindowTrialHoldNote(hold, 7u, fitted, smaller);
        EXPECT_FALSE(WindowTrialHoldGiveBack(hold, 7u, fitted, &out));
        EXPECT_TRUE(WindowTrialHoldGiveBack(hold, 7u, smaller, &out));
        EXPECT_TRUE(WindowLayoutEquals(out, home));

        // Moved by the user during the trial: its new place stands.
        const WindowLayout dragged{WindowPlacement::Normal, SnapRect{10u, 20u, 500u, 300u}, none};
        EXPECT_FALSE(WindowTrialHoldGiveBack(hold, 7u, dragged, &out));
        WindowTrialHoldNote(hold, 7u, dragged, dragged);
        EXPECT_FALSE(hold.held);
        EXPECT_FALSE(WindowTrialHoldGiveBack(hold, 7u, dragged, &out));

        // Maximized during the trial: the placement changed, so not given back.
        WindowTrialHoldTake(hold, 7u, home);
        WindowTrialHoldNote(hold, 7u, home, fitted);
        const WindowLayout maxed{WindowPlacement::Maximized, wa_trial, fitted.rect};
        EXPECT_FALSE(WindowTrialHoldGiveBack(hold, 7u, maxed, &out));

        // The slot went to another window (other generation).
        EXPECT_FALSE(WindowTrialHoldGiveBack(hold, 8u, fitted, &out));
        WindowTrialHoldNote(hold, 8u, fitted, fitted);
        EXPECT_FALSE(hold.held);

        // A maximized window: its Restore rectangle comes back too.
        const WindowLayout max_home{WindowPlacement::Maximized, wa_home, SnapRect{600u, 100u, 650u, 500u}};
        const WindowLayout max_trial{WindowPlacement::Maximized, wa_trial, SnapRect{374u, 100u, 650u, 500u}};
        WindowTrialHoldTake(hold, 9u, max_home);
        WindowTrialHoldNote(hold, 9u, max_home, max_trial);
        EXPECT_TRUE(WindowTrialHoldGiveBack(hold, 9u, max_trial, &out));
        EXPECT_TRUE(SnapRectEquals(out.restore, max_home.restore));
    }

    return duetos_host_test::finish_main("window_refit");
}
