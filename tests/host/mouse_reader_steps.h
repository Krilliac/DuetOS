#pragma once

// The steps of MouseReaderTask (kernel/core/boot_tasks.cpp) that decide who gets
// a press: the button mask, the hand-over from the overlays to the windows and
// the hand-over to the apps. The lines are the real ones, cut out by
// mouse_reader_steps() in tests/host/CMakeLists.txt.
//
// A test supplies, before it includes this file: duetos::arch::TimerTicks and
// duetos::drivers::video::{WindowTopmostAt, WindowDoubleClickTicks}.

#include "drivers/input/pointer_line_guard.h"
#include "drivers/input/ps2mouse.h"

#include "drivers/input/press_series.h"
#include "drivers/video/overlay_order.h"

#include <functional>

namespace mouse_reader
{
inline bool g_swap = false;
// What is under the pointer in the window there: its title bar, or a button of it.
inline bool g_on_title = false;
inline bool g_on_close_box = false;
// The sign-in screen is painted instead of the desktop (Reader::gate).
inline bool g_gate = false;
} // namespace mouse_reader

namespace duetos::core
{
inline void ProcessNoteUserInput() {}
} // namespace duetos::core

namespace duetos::drivers::video
{
inline constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
inline bool WindowMouseButtonSwap()
{
    return mouse_reader::g_swap;
}
inline u32 WindowPublicHandle(u32 h)
{
    return h + 0x100u;
}
inline bool WindowPointInTitle(u32, u32, u32)
{
    return mouse_reader::g_on_title;
}
inline bool WindowPointInCloseBox(u32, u32, u32)
{
    return mouse_reader::g_on_close_box;
}
inline bool WindowPointInMaxBox(u32, u32, u32)
{
    return false;
}
inline bool WindowPointInMinBox(u32, u32, u32)
{
    return false;
}
inline bool DesktopWindowPointInTabAddBox(u32, u32, u32)
{
    return false;
}
inline OverlaySurface OverlaySurfaceAt(u32, u32)
{
    return mouse_reader::g_gate ? OverlaySurface::SignInGate : OverlaySurface::Desktop;
}
} // namespace duetos::drivers::video

namespace mouse_reader
{

struct Packet
{
    duetos::u8 buttons;
    duetos::drivers::input::InputSource source;
};

struct Reader
{
    using u8 = duetos::u8;
    using u32 = duetos::u32;
    using InputSource = duetos::drivers::input::InputSource;

    duetos::drivers::input::PointerLineArbiter line_arbiter{};
    duetos::drivers::input::PressSeries press_series{};
    duetos::drivers::video::OverlayPointer pointer{};
    u32 cx = 0;
    u32 cy = 0;

    // Something in front takes a press here: a dialog, a menu. True: it did.
    std::function<bool()> in_front = [] { return false; };
    // The sign-in or the secure screen is up: nothing behind it gets the packet.
    bool gate = false;
    // A press the window manager acts on: a title-bar button, or the raise.
    std::function<void(u32 window)> on_window = [](u32) {};
    // WidgetRouteMouse and the *MouseInput handlers.
    std::function<void(u8 raw_mask, u8 eff_mask)> apps = [](u8, u8) {};

    // `taken`: a drag keeps this packet, whatever it is, from the apps.
    void Feed(u8 buttons, bool taken = false, InputSource source = InputSource::Local)
    {
        const Packet p{buttons, source};
        const bool apps_served = false;
        mouse_reader::g_gate = gate;
        auto route_to_apps = [&](u8 raw_mask, u8 eff_mask) { apps(raw_mask, eff_mask); };
#include "mrs_mask.inc"
#include "mrs_edges.inc"
        (void)release_edge;
        (void)right_press;
        (void)right_release;
        if (duetos::drivers::video::OverlayTakesScreen(on))
            return;
        bool menu_handled = taken;
#include "mrs_pressed_on.inc"
        if (press_edge && !menu_handled && in_front())
            menu_handled = true;
            // The span ends with the opening brace that is closed below.
            // clang-format off
#include "mrs_window.inc"
                on_window(hit);
            }
        }
#include "mrs_shell.inc"
#include "mrs_moves.inc"
#include "mrs_route.inc"
// clang-format on
}

void Click(u32 x, u32 y)
{
    cx = x;
    cy = y;
    Feed(duetos::drivers::input::kMouseButtonLeft);
    Feed(0);
}
}
;

} // namespace mouse_reader
