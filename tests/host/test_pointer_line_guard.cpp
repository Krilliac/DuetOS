// tests/host/test_pointer_line_guard.cpp
//
// Pointer button state per input line (kernel/drivers/input/pointer_line_guard.h).
//
// A click is a press packet and a release packet. The release runs the action
// (AppButton fires on_click on MouseUp), so a press from the drsh desktop
// channel (Remote) must never be completed by a packet from the machine's own
// mouse (Local): the action would run with the local console's authority.
//
// MiniReader below mirrors the order of MouseReaderTask (kernel/core/
// boot_tasks.cpp): arbitrated acquire over the coalescing drain, the Remote
// bind, the desktop edge detection, the login gate, then the consumers that
// keep their own pressed state (widget table + per-app *MouseInput). It runs
// the real AcquireArbitratedPacket / PointerLineArbiter / CoalesceSameButtonPackets.

#include "drivers/input/pointer_line_guard.h"
#include "drivers/video/alt_tab_hud_core.h"
#include "host_test_helper.h"

#include <deque>
#include <vector>

using duetos::i32;
using duetos::u32;
using duetos::u8;
using duetos::drivers::input::AcquireArbitratedPacket;
using duetos::drivers::input::DeferredPointerPacket;
using duetos::drivers::input::InputSource;
using duetos::drivers::input::PointerLineArbiter;
using duetos::drivers::input::PointerLineGuard;
using duetos::drivers::input::PointerStep;
using duetos::drivers::input::PointerStepAction;
using duetos::drivers::video::CoalesceSameButtonPackets;

namespace
{

constexpr u8 kLeft = 0x01;

struct Pkt
{
    i32 dx;
    i32 dy;
    i32 dz;
    u8 buttons;
    InputSource source;
};

Pkt Local(u8 buttons, i32 dx = 0)
{
    return Pkt{dx, 0, 0, buttons, InputSource::Local};
}
Pkt Remote(u8 buttons, i32 dx = 0)
{
    return Pkt{dx, 0, 0, buttons, InputSource::Remote};
}

// Guard primitives, checked at compile time.
constexpr bool GuardBasics()
{
    PointerLineGuard g;
    if (g.Held() || g.NeedsCancel(InputSource::Local) || g.NeedsCancel(InputSource::Remote))
        return false;
    g.Deliver(InputSource::Remote, kLeft);
    if (!g.Held() || g.NeedsCancel(InputSource::Remote) || !g.NeedsCancel(InputSource::Local))
        return false;
    // A cross-line delivery that is not a cancel downgrades the press to Remote.
    PointerLineGuard h;
    h.Deliver(InputSource::Local, kLeft);
    h.Deliver(InputSource::Remote, kLeft);
    if (h.press_line != InputSource::Remote || !h.NeedsCancel(InputSource::Local))
        return false;
    g.Deliver(InputSource::Remote, 0);
    return !g.Held() && !g.NeedsCancel(InputSource::Local);
}
static_assert(GuardBasics(), "PointerLineGuard basics");

struct MiniReader
{
    // Driver ring + the reader's coalescing park slot.
    std::deque<Pkt> ring;
    bool pending_valid = false;
    Pkt pending{};

    PointerLineArbiter arb{};
    DeferredPointerPacket<Pkt> deferred{};

    // Environment the real reader consults.
    bool remote_bind_ok = true; // DesktopInputLine(true).ok()
    bool gate_up = false;       // LoginIsActive() in Gui mode
    bool overlay_open = false;  // a drag / Alt+Tab HUD / launcher keeps packets from the apps

    // Desktop edge state (prev_left) and the app model: the app's own
    // previous-button bit plus one AppButton under the pointer.
    bool prev_left = false;
    bool app_prev = false;
    bool button_pressed = false;

    std::vector<InputSource> desktop_releases; // line each desktop release edge ran on
    std::vector<InputSource> clicks;           // line each AppButton on_click ran on
    i32 cursor_dx = 0;
    u32 dispatched = 0;

    void RouteToApps(u8 mask, InputSource line)
    {
        const bool down = (mask & kLeft) != 0;
        const bool press = down && !app_prev;
        const bool release = !down && app_prev;
        app_prev = down;
        if (press)
            button_pressed = true;
        if (release && button_pressed)
        {
            button_pressed = false;
            clicks.push_back(line);
        }
    }

    Pkt AcquireCoalesced()
    {
        Pkt acc{};
        if (pending_valid)
        {
            acc = pending;
            pending_valid = false;
        }
        else
        {
            acc = ring.front();
            ring.pop_front();
        }
        auto try_read = [this](Pkt* out) -> bool
        {
            if (ring.empty())
                return false;
            *out = ring.front();
            ring.pop_front();
            return true;
        };
        (void)CoalesceSameButtonPackets(acc, pending_valid, pending, try_read);
        return acc;
    }

    bool HasInput() const { return deferred.valid || pending_valid || !ring.empty(); }

    void Run()
    {
        u32 budget = 1000; // a livelock in the cancel path fails the test instead of hanging it
        while (HasInput() && budget-- != 0)
        {
            Pkt p{};
            bool cancel_packet = false;
            if (!AcquireArbitratedPacket(arb, deferred, [this] { return AcquireCoalesced(); }, p, &cancel_packet))
                continue;
            if (p.source == InputSource::Remote && !remote_bind_ok)
            {
                if (cancel_packet)
                    deferred.valid = false;
                continue;
            }
            ++dispatched;
            cursor_dx += p.dx;
            arb.desktop.Deliver(p.source, p.buttons);
            const bool down = (p.buttons & kLeft) != 0;
            const bool release_edge = !down && prev_left;
            prev_left = down;
            if (release_edge)
                desktop_releases.push_back(p.source);
            if (gate_up)
                continue;
            bool apps_served = false;
            if (cancel_packet && arb.apps.Held())
            {
                RouteToApps(0, InputSource::Remote);
                arb.apps.Deliver(InputSource::Remote, 0);
                apps_served = true;
            }
            if (!overlay_open && !apps_served && !arb.apps.NeedsCancel(p.source))
            {
                RouteToApps(p.buttons, p.source);
                arb.apps.Deliver(p.source, p.buttons);
            }
        }
        EXPECT_TRUE(!HasInput()); // the budget did not run out
    }

    u32 Count(const std::vector<InputSource>& v, InputSource line) const
    {
        u32 n = 0;
        for (InputSource s : v)
            n += (s == line) ? 1u : 0u;
        return n;
    }
};

// The reported attack: the drsh client parks the pointer on an admin button,
// presses and never releases; the next physical mouse packet has no buttons.
void TestRemotePressLocalReleaseIsNotALocalClick()
{
    MiniReader r;
    r.ring = {Remote(kLeft), Local(0, 3)};
    r.Run();
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 0u);
    EXPECT_EQ(r.Count(r.desktop_releases, InputSource::Local), 0u);
    // The press was released on the line that made it.
    EXPECT_EQ(r.Count(r.clicks, InputSource::Remote), 1u);
    EXPECT_EQ(r.Count(r.desktop_releases, InputSource::Remote), 1u);
    // The local packet itself was delivered afterwards (its motion is kept).
    EXPECT_EQ(r.cursor_dx, 3);
    EXPECT_FALSE(r.arb.desktop.Held());
    EXPECT_FALSE(r.arb.apps.Held());

    // The client still holds its button: that stale mask must not press again,
    // or every local packet would complete another Remote-armed click.
    r.ring = {Remote(kLeft, 1), Local(0, 1), Remote(kLeft, 1), Local(0, 1)};
    r.Run();
    EXPECT_EQ(r.clicks.size(), static_cast<size_t>(1));
    EXPECT_FALSE(r.prev_left);

    // After it lets go, the Remote line clicks normally, as Remote.
    r.ring = {Remote(0), Remote(kLeft), Remote(0)};
    r.Run();
    EXPECT_EQ(r.Count(r.clicks, InputSource::Remote), 2u);
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 0u);
}

// A local click right after a Remote press is the local user's own click:
// the Remote press is ended first, then the local press and release count.
void TestLocalClickAfterRemotePress()
{
    MiniReader r;
    r.ring = {Remote(kLeft), Local(kLeft), Local(0)};
    r.Run();
    EXPECT_EQ(r.clicks.size(), static_cast<size_t>(2));
    if (r.clicks.size() == 2)
    {
        EXPECT_TRUE(r.clicks[0] == InputSource::Remote);
        EXPECT_TRUE(r.clicks[1] == InputSource::Local);
    }
}

// The local console has priority: while it holds a button, Remote packets are
// dropped (no motion, no edges), and its release is its own.
void TestRemoteDroppedWhileLocalHolds()
{
    MiniReader r;
    r.ring = {Local(kLeft), Remote(0, 50), Remote(kLeft, 50), Remote(0, 50), Local(0)};
    r.Run();
    EXPECT_EQ(r.cursor_dx, 0);
    EXPECT_EQ(r.clicks.size(), static_cast<size_t>(1));
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 1u);
    EXPECT_EQ(r.Count(r.desktop_releases, InputSource::Remote), 0u);
}

// The apps miss a release whenever an overlay takes the pointer. The app's
// stale Remote press must not be completed by a later local packet.
void TestStaleAppPressIsCancelledOnRemoteLine()
{
    MiniReader r;
    r.ring = {Remote(kLeft)};
    r.Run();
    r.overlay_open = true; // e.g. the drsh client opens the launcher from its keyboard
    r.ring = {Remote(0)};
    r.Run();
    EXPECT_FALSE(r.arb.desktop.Held());
    EXPECT_TRUE(r.arb.apps.Held()); // the app never saw the release
    r.overlay_open = false;
    r.ring = {Local(0, 1)};
    r.Run();
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 0u);
    EXPECT_EQ(r.Count(r.clicks, InputSource::Remote), 1u);
    EXPECT_FALSE(r.arb.apps.Held());
    EXPECT_EQ(r.cursor_dx, 1);

    // Still true while the overlay is open: the cancel reaches the apps anyway.
    MiniReader o;
    o.ring = {Remote(kLeft)};
    o.Run();
    o.overlay_open = true;
    o.ring = {Remote(0), Local(0, 1)};
    o.Run();
    EXPECT_EQ(o.Count(o.clicks, InputSource::Local), 0u);
    EXPECT_EQ(o.Count(o.clicks, InputSource::Remote), 1u);
    o.overlay_open = false;
    o.ring = {Local(0, 1), Local(kLeft), Local(0)};
    o.Run();
    EXPECT_EQ(o.Count(o.clicks, InputSource::Local), 1u); // only the local user's own click
}

// At the login gate nothing reaches the apps, the cancel included. When the
// gate drops, the first local packet is still not allowed to complete the press.
void TestGateSwallowedCancelStaysPending()
{
    MiniReader r;
    r.ring = {Remote(kLeft)};
    r.Run();
    r.gate_up = true;
    r.ring = {Local(0, 1), Local(0, 1)};
    r.Run();
    EXPECT_EQ(r.clicks.size(), static_cast<size_t>(0));
    EXPECT_TRUE(r.arb.apps.Held());
    EXPECT_EQ(r.cursor_dx, 2); // the local mouse still works at the gate
    r.gate_up = false;
    r.ring = {Local(0, 1)};
    r.Run();
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 0u);
    EXPECT_EQ(r.Count(r.clicks, InputSource::Remote), 1u);

    // The gate drops between the cancel packet and the packet waiting behind
    // it: that packet is withheld from the apps, and the next one cancels.
    MiniReader g;
    g.ring = {Remote(kLeft)};
    g.Run();
    g.gate_up = true;
    Pkt p{};
    bool cancel_packet = false;
    g.ring = {Local(0, 1)};
    EXPECT_TRUE(AcquireArbitratedPacket(g.arb, g.deferred, [&g] { return g.AcquireCoalesced(); }, p, &cancel_packet));
    EXPECT_TRUE(cancel_packet);
    EXPECT_TRUE(p.source == InputSource::Remote);
    EXPECT_EQ(p.buttons, static_cast<u8>(0));
    g.arb.desktop.Deliver(p.source, p.buttons); // gate branch: the apps are not served
    g.prev_left = false;
    g.gate_up = false;
    g.Run(); // the deferred local packet, now on the desktop
    EXPECT_EQ(g.clicks.size(), static_cast<size_t>(0));
    g.ring = {Local(0, 1)};
    g.Run();
    EXPECT_EQ(g.Count(g.clicks, InputSource::Local), 0u);
    EXPECT_EQ(g.Count(g.clicks, InputSource::Remote), 1u);
}

// The Remote bind can fail (channel ledger full). The cancel packet then
// cannot run, and the local packet behind it is dropped, not delivered.
void TestBindFailureDropsTheWaitingPacket()
{
    MiniReader r;
    r.ring = {Remote(kLeft)};
    r.Run();
    r.remote_bind_ok = false;
    r.ring = {Local(0, 1), Local(0, 1)};
    r.Run();
    EXPECT_EQ(r.clicks.size(), static_cast<size_t>(0));
    EXPECT_EQ(r.desktop_releases.size(), static_cast<size_t>(0));
    EXPECT_EQ(r.cursor_dx, 0);
    EXPECT_FALSE(r.deferred.valid);
    r.remote_bind_ok = true;
    r.ring = {Local(0, 1)};
    r.Run();
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 0u);
    EXPECT_EQ(r.Count(r.clicks, InputSource::Remote), 1u);
    EXPECT_EQ(r.cursor_dx, 1);
}

// A local press whose release never reached the desktop (the display was in
// TTY mode) does not lock the Remote line out: it is cancelled as Remote.
void TestStaleLocalPressDoesNotBlockRemote()
{
    MiniReader r;
    r.ring = {Local(kLeft)};
    r.Run();
    // The release is skipped by the reader, but the arbiter saw the raw mask.
    (void)r.arb.Step(InputSource::Local, 0);
    r.ring = {Remote(0, 4)};
    r.Run();
    EXPECT_EQ(r.Count(r.clicks, InputSource::Local), 0u);
    EXPECT_EQ(r.Count(r.clicks, InputSource::Remote), 1u);
    EXPECT_EQ(r.cursor_dx, 4);
}

void TestStepDecisions()
{
    PointerLineArbiter a;
    PointerStep s = a.Step(InputSource::Remote, kLeft);
    EXPECT_TRUE(s.action == PointerStepAction::Deliver);
    EXPECT_EQ(s.buttons, kLeft);
    a.desktop.Deliver(InputSource::Remote, kLeft);
    s = a.Step(InputSource::Local, 0);
    EXPECT_TRUE(s.action == PointerStepAction::CancelFirst);
    EXPECT_TRUE(a.remote_latched);
    a.desktop.Deliver(InputSource::Remote, 0);
    s = a.Step(InputSource::Remote, kLeft);
    EXPECT_TRUE(s.action == PointerStepAction::Deliver);
    EXPECT_EQ(s.buttons, static_cast<u8>(0)); // latched
    s = a.Step(InputSource::Remote, 0);
    EXPECT_FALSE(a.remote_latched);
    s = a.Step(InputSource::Remote, kLeft);
    EXPECT_EQ(s.buttons, kLeft);

    PointerLineArbiter b;
    (void)b.Step(InputSource::Local, kLeft);
    b.desktop.Deliver(InputSource::Local, kLeft);
    s = b.Step(InputSource::Remote, 0);
    EXPECT_TRUE(s.action == PointerStepAction::Drop);
}

// The coalescing drain never folds a packet from the other line into the one
// being dispatched: it parks it, so it is arbitrated on its own.
void TestCoalescerKeepsLinesApart()
{
    std::deque<Pkt> ring = {Local(0, 2), Remote(0, 5), Local(0, 7)};
    auto try_read = [&ring](Pkt* out) -> bool
    {
        if (ring.empty())
            return false;
        *out = ring.front();
        ring.pop_front();
        return true;
    };
    Pkt acc = Local(0, 1);
    bool pending_valid = false;
    Pkt pending{};
    const u32 merged = CoalesceSameButtonPackets(acc, pending_valid, pending, try_read);
    EXPECT_EQ(merged, 1u);
    EXPECT_EQ(acc.dx, 3);
    EXPECT_TRUE(acc.source == InputSource::Local);
    EXPECT_TRUE(pending_valid);
    EXPECT_TRUE(pending.source == InputSource::Remote);
    EXPECT_EQ(pending.dx, 5);
    EXPECT_EQ(ring.size(), static_cast<size_t>(1));

    // Same buttons, same line: still folded (the lag fix is intact).
    std::deque<Pkt> same = {Remote(kLeft, 2), Remote(kLeft, 2)};
    auto try_same = [&same](Pkt* out) -> bool
    {
        if (same.empty())
            return false;
        *out = same.front();
        same.pop_front();
        return true;
    };
    Pkt racc = Remote(kLeft, 1);
    bool rp = false;
    Pkt rpk{};
    EXPECT_EQ(CoalesceSameButtonPackets(racc, rp, rpk, try_same), 2u);
    EXPECT_EQ(racc.dx, 5);
    EXPECT_FALSE(rp);
}

} // namespace

int main()
{
    TestRemotePressLocalReleaseIsNotALocalClick();
    TestLocalClickAfterRemotePress();
    TestRemoteDroppedWhileLocalHolds();
    TestStaleAppPressIsCancelledOnRemoteLine();
    TestGateSwallowedCancelStaysPending();
    TestBindFailureDropsTheWaitingPacket();
    TestStaleLocalPressDoesNotBlockRemote();
    TestStepDecisions();
    TestCoalescerKeepsLinesApart();
    return ::duetos_host_test::finish_main("test_pointer_line_guard");
}
