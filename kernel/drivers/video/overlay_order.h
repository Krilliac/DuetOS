#pragma once

#include "util/types.h"

/*
 * DuetOS - which shell overlay is on top.
 *
 * DesktopCompose (widget.cpp) paints the overlays in one fixed order, and
 * the one painted last is the one the user sees at a point. Input has to
 * follow the same order: the overlay on top gets the press, the wheel and
 * the keys, and nothing under it sees the pointer. The readers in
 * kernel/core/boot_tasks.cpp ask their overlays in a historical order of
 * their own; this header holds the paint order once, and each reader block
 * of a lower overlay asks it before acting, so a block cannot take input
 * that the screen shows as belonging to something drawn over it.
 *
 * What goes wrong without it: the on-screen keyboard lies over the lower
 * part of the start menu, and a tap on a visible key fired the tile hidden
 * under it ("Shut down" under the Left arrow at 1024x768).
 *
 * Context: every function here only asks the overlays' own predicates, so
 * it runs wherever those run. The mouse reader calls under the compositor
 * lock. The keyboard reader's first look happens before it takes the lock,
 * as its own `...IsOpen()` look does, and is advisory in the same way.
 * No state except ShellPressLatch, which the mouse reader owns.
 *
 * tests/host/test_overlay_input_order.cpp runs the readers' blocks over it.
 */

namespace duetos::drivers::video
{

// Declared by each overlay's own header (osk.h, quake_shell.h, widget.h).
// Repeated so this header needs none of them: the host test supplies
// stand-in surfaces.
bool QuakeShellIsOpen();
bool QuakeShellIsTargetOpen();
bool QuakeShellFeedMouse(u32 x, u32 y, bool press_edge);
bool OskIsVisible();
bool OskContains(u32 x, u32 y);
bool ShellOverlayIsOpen();

/// The overlays whose input the readers order, as DesktopCompose paints
/// them, lowest first. The modal dialog is above all of them and is asked
/// first by both readers, so it needs no entry.
enum class OverlayLayer : u8
{
    AeroStart = 0, // AeroStartMenuRedraw
    PopupLayer,    // MenuRedraw: Duet start menu, popup menus, Alt+Tab HUD, Quick Launcher
    QuakeShell,    // QuakeShellRedraw
    Osk,           // OskPaint
};

/// True when an overlay painted above `layer` is open and covers (x, y).
/// A press, the wheel or a hover there belongs to that overlay; `layer`
/// must neither act on it nor dismiss itself because of it.
inline bool OverlayCoveredAt(OverlayLayer layer, u32 x, u32 y)
{
    if (layer < OverlayLayer::Osk && OskIsVisible() && OskContains(x, y))
    {
        return true;
    }
    // press_edge = false is the console's containment query; nothing is fed.
    return layer < OverlayLayer::QuakeShell && QuakeShellIsOpen() && QuakeShellFeedMouse(x, y, false);
}

/// True when an overlay painted above `layer` has the keyboard. The
/// on-screen keyboard never has it: it types into whatever does.
inline bool OverlayKeyboardTakenAbove(OverlayLayer layer)
{
    return layer < OverlayLayer::QuakeShell && QuakeShellIsTargetOpen();
}

/// True when the windows, widgets and apps under the overlays must not get
/// a pointer packet at (x, y): a modal overlay is open (a press outside it
/// only dismisses it), or the console or the on-screen keyboard covers the
/// point.
inline bool OverlayHidesPointAt(u32 x, u32 y)
{
    return ShellOverlayIsOpen() || (OskIsVisible() && OskContains(x, y)) ||
           (QuakeShellIsOpen() && QuakeShellFeedMouse(x, y, false));
}

/// A press the shell took (an overlay, the taskbar, window chrome) is the
/// shell's until the button comes up. Apps derive a press from their own
/// previous-button bit, so the next packet with the button still held would
/// read as a fresh press on whatever is under the pointer by then: a click
/// on a start-menu tile closes the menu, and one pixel of motion later the
/// window behind it had a press of its own.
///
/// One instance, owned by the mouse reader task; no locking.
struct ShellPressLatch
{
    bool held = false;

    /// Call once per pointer packet, after the shell's own press handling.
    /// Returns true when this packet's buttons are the shell's, the release
    /// that ends the gesture included.
    constexpr bool Update(bool press_edge, bool left_down, bool shell_took_press) noexcept
    {
        if (press_edge)
        {
            // Every new press decides afresh, so a latch left over from a
            // gesture whose release this reader never saw cannot eat a click.
            held = shell_took_press;
        }
        const bool withheld = held;
        if (!left_down)
        {
            held = false;
        }
        return withheld;
    }
};

} // namespace duetos::drivers::video
