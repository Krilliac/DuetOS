#pragma once

#include "util/types.h"

/*
 * DuetOS - desktop input provenance.
 *
 * Every desktop key event and mouse packet is either Local (the machine's
 * own PS/2, USB-HID, Bluetooth-HID or virtio-input devices; note USB/BT-HID
 * keyboards reach the kernel through KeyboardInjectEvent too, so
 * "injected" is NOT "remote") or Remote (injected by the drsh desktop
 * channel, or a host-side chardev through the virtio-console RX worker).
 * The value rides in KeyEvent::source and MousePacket::source. Zero is
 * Local, so a value-initialised event is local by construction; only
 * drsh_desktop.cpp and virtio_console.cpp write Remote.
 *
 * The kbd and mouse reader tasks turn a Remote event into a Remote line
 * for the duration of its dispatch (core::DesktopInputLine, which binds the
 * task in the per-task channel ledger), so every authority check that asks
 * "which line did this arrive on" (core::DesktopInputChannel,
 * AuthLocalConsoleIsAdmin, desktop logout, the GUI login gate) sees it.
 */

namespace duetos::drivers::input
{

enum class InputSource : u8
{
    Local = 0,
    Remote = 1,
};

/// The line of the desktop input the calling task is dispatching right now:
/// Remote while a reader task is bound to a non-Local line (DesktopInputLine),
/// Local otherwise. For code below the security layer (dialogs, drag and
/// drop) that must remember which line started or fed a deferred action.
/// Defined in kernel/security/login.cpp over core::DesktopInputChannel; a
/// host test that links such code supplies its own. Task context.
InputSource CurrentDesktopInputSource();

/// Which line an input overlay (Quick Launcher, Aero start menu) has to run
/// its action on. Typed text and the selection are shared state: a query a
/// Remote client typed must not run with the console's authority because a
/// Local Enter or click activates it. The overlay records every source that
/// opened or fed it since it last opened; once any of them was not Local the
/// action runs on the Remote line (the reader binds it, and drops the action
/// if the bind fails). Reset only by the next Open, so the action taken after
/// the overlay closed still reads it. Plain data: the owner guards it (both
/// overlays are compositor-lock state).
struct OverlayLineTaint
{
    bool remote = false;

    constexpr void Open(InputSource source) { remote = source != InputSource::Local; }
    constexpr void Feed(InputSource source)
    {
        if (source != InputSource::Local)
        {
            remote = true;
        }
    }
    [[nodiscard]] constexpr bool NeedsRemoteLine() const { return remote; }
};

/// The secure attention chord (Ctrl+Alt+K: ends ANY session and re-opens the
/// gate) is honoured only when it was typed at the machine. A drsh desktop
/// client supplies its own modifier bits, so a Remote chord is refused (fail
/// closed: only an explicit Local source passes).
constexpr bool SecureAttentionChordAllowed(InputSource source)
{
    return source == InputSource::Local;
}

} // namespace duetos::drivers::input
