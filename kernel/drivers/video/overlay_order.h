#pragma once

#include "util/types.h"

/*
 * DuetOS - which shell overlay is on top.
 *
 * DesktopCompose (widget.cpp) paints the overlays in one fixed order, and
 * the one painted last is the one the user sees at a point. Input has to
 * follow the same order: the overlay on top gets every button edge (press
 * and release, left and right), the wheel, the hover and the keys, and
 * nothing under it sees the pointer. The readers in
 * kernel/core/boot_tasks.cpp ask their overlays in a historical order of
 * their own; this header holds the paint order once, and each reader block
 * of a lower overlay asks it before acting, so a block cannot take input
 * that the screen shows as belonging to something drawn over it.
 *
 * What goes wrong without it: the on-screen keyboard lies over the lower
 * part of the start menu, and a tap on a visible key fired the tile hidden
 * under it ("Shut down" under the Left arrow at 1024x768); the same tap
 * over the Control Center switched image-load enforcement to advisory.
 *
 * The second half of the rule is about time: a press belongs to whoever
 * took it until that button comes up (ShellPressLatch, a pair per button).
 * The shell's press is not a window's a pixel later, and a window that
 * holds a button still gets its moves and its release when the pointer
 * crosses an overlay.
 *
 * Context: every function here only asks the overlays' own predicates, so
 * it runs wherever those run. The mouse reader calls under the compositor
 * lock. The keyboard reader's first look happens before it takes the lock,
 * as its own `...IsOpen()` look does, and is advisory in the same way.
 * No state except the four ShellPressLatch instances, which the mouse
 * reader owns.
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
bool AeroStartMenuIsOpen();
bool AeroStartMenuContains(u32 x, u32 y);
// Each is false while its flyout is closed. The tray flyout's rectangle is
// the Control Center's while that is the panel it shows.
bool CalendarContains(u32 x, u32 y);
bool NetPanelContains(u32 x, u32 y);
bool VolumeFlyoutContains(u32 x, u32 y);
bool TrayFlyoutContains(u32 x, u32 y);
bool DialogIsActive();
bool DialogContains(u32 x, u32 y);

/// The overlays whose input the readers order, as DesktopCompose paints
/// them, lowest first. The modal dialog is above all of them: it covers
/// every layer (OverlayCoveredAt) and both readers ask it first, so it needs
/// no entry.
enum class OverlayLayer : u8
{
    Desktop = 0, // what lies under every overlay: windows, desktop icons, top strip, taskbar
    SnapGrid,    // SnapGridRenderPopover (between the windows and the taskbar; only its cells take a click)
    AeroStart,   // AeroStartMenuRedraw
    PopupLayer,  // MenuRedraw: Duet start menu, popup menus, Alt+Tab HUD, Quick Launcher
    Flyouts,     // CalendarRedraw, NetPanelRedraw, VolumeFlyoutRedraw, TrayFlyoutRedraw (Control Center)
    QuakeShell,  // QuakeShellRedraw
    Osk,         // OskPaint
};

/// The modal dialog is drawn over everything and takes every press, with
/// one exception: the on-screen keyboard is how a desk without a hardware
/// keyboard answers it. Where the box itself does not cover the keyboard,
/// a left press is the keyboard's (its keys reach the dialog through the
/// keyboard reader, which asks the dialog first). DesktopCompose paints in
/// the same order while a dialog is up: dim layer, keyboard, box.
inline bool OverlayDialogTakesPressAt(u32 x, u32 y)
{
    return DialogIsActive() && (DialogContains(x, y) || !(OskIsVisible() && OskContains(x, y)));
}

/// True when something painted above `layer` is open and covers (x, y):
/// the modal dialog (everywhere, for every layer under the keyboard), the
/// on-screen keyboard, the console, a flyout, the Aero start menu's panel.
/// A button edge, the wheel or a hover there belongs to that overlay;
/// `layer` must neither act on it nor dismiss itself because of it. Every
/// reader block that runs before the block of an overlay above it asks
/// this first, and so does the right button's chain. For a left press the
/// reader also asks it once for OverlayLayer::Desktop after the console and
/// the keyboard had their turn: what is left is a flyout's or the Aero
/// start menu's press, also where that panel has no control of its own.
inline bool OverlayCoveredAt(OverlayLayer layer, u32 x, u32 y)
{
    if (OverlayDialogTakesPressAt(x, y))
    {
        return true;
    }
    if (layer < OverlayLayer::Osk && OskIsVisible() && OskContains(x, y))
    {
        return true;
    }
    // press_edge = false is the console's containment query; nothing is fed.
    if (layer < OverlayLayer::QuakeShell && QuakeShellIsOpen() && QuakeShellFeedMouse(x, y, false))
    {
        return true;
    }
    if (layer < OverlayLayer::Flyouts &&
        (CalendarContains(x, y) || NetPanelContains(x, y) || VolumeFlyoutContains(x, y) || TrayFlyoutContains(x, y)))
    {
        return true;
    }
    return layer < OverlayLayer::AeroStart && AeroStartMenuIsOpen() && AeroStartMenuContains(x, y);
}

/// True when an overlay painted above `layer` has the keyboard. The
/// on-screen keyboard never has it: it types into whatever does.
inline bool OverlayKeyboardTakenAbove(OverlayLayer layer)
{
    return layer < OverlayLayer::QuakeShell && QuakeShellIsTargetOpen();
}

/// True when the windows, widgets and apps under the overlays must not get
/// a pointer packet at (x, y): a modal overlay is open (the dialog, which
/// takes everything, or a menu, where a press outside only dismisses it),
/// or a flyout, the console or the on-screen keyboard covers the point.
/// Moves, button edges and the wheel all ask this. A window that holds a
/// button is the exception the readers make for that button's edges and
/// the moves (ShellPressLatch, second instance), never for the wheel.
inline bool OverlayHidesPointAt(u32 x, u32 y)
{
    return ShellOverlayIsOpen() || OverlayCoveredAt(OverlayLayer::Desktop, x, y);
}

/// A press the shell took (an overlay, the taskbar, window chrome) is the
/// shell's until the button comes up. Apps derive a press from their own
/// previous-button bit, so the next packet with the button still held would
/// read as a fresh press on whatever is under the pointer by then: a click
/// on a start-menu tile closes the menu, and one pixel of motion later the
/// window behind it had a press of its own.
///
/// The reader keeps a second instance for the other direction: a press that
/// went to what lies under the overlays is theirs until the button comes
/// up, so a window dragging across the on-screen keyboard keeps its moves
/// and gets its release (a PE window was left without WM_LBUTTONUP).
///
/// The right button has the same pair: a right press the shell swallowed,
/// used to dismiss a menu or answered with a context menu withholds its
/// release (no WM_RBUTTONUP / WM_CONTEXTMENU for a click that only closed
/// the start menu), and a window that got WM_RBUTTONDOWN gets WM_RBUTTONUP
/// over an overlay. The buttons are independent: one button held by the
/// shell never keeps the other one's release from the window.
///
/// All instances are owned by the mouse reader task; no locking.
struct ShellPressLatch
{
    bool held = false;

    /// Call once per pointer packet, after the shell's own press handling
    /// for this latch's button.
    /// `took_press`: on a press edge, whether this latch's side took it.
    /// Returns true when this packet's buttons belong to that side, the
    /// release that ends the gesture included.
    constexpr bool Update(bool press_edge, bool button_down, bool took_press) noexcept
    {
        if (press_edge)
        {
            // Every new press decides afresh, so a latch left over from a
            // gesture whose release this reader never saw cannot eat a click.
            held = took_press;
        }
        const bool withheld = held;
        if (!button_down)
        {
            held = false;
        }
        return withheld;
    }
};

} // namespace duetos::drivers::video
