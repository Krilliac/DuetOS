#pragma once

/*
 * Win32 foreground-activation policy (pure).
 *
 * "Active window" decides who receives keystrokes and passes the mouse
 * capture gate, so a ring-3 process may move it only when one of these
 * holds:
 *   - it already owns the active window (re-activating its own UI);
 *   - it holds kCapInput (desktop, Files, shell, trusted launcher);
 *   - it holds the one-shot foreground grant minted for it at creation when
 *     its creator was a kernel task or held kCapInput (consumed on first use,
 *     and void once any user key press or mouse press has happened since
 *     creation).
 * Anything else is a background process: SetActiveWindow /
 * SetForegroundWindow return failure, CreateWindow does not take focus and
 * ShowWindow shows the window without activating it, as Windows does.
 */

namespace duetos::subsystems::win32
{

constexpr bool ForegroundActivationAllowed(bool caller_owns_active, bool caller_has_input_cap, bool grant_available)
{
    return caller_owns_active || caller_has_input_cap || grant_available;
}

// A one-shot grant is minted at process creation against the global user-input
// epoch (bumped by every key press, not releases, and every left mouse press;
// see KeyEventVoidsForegroundGrant). It is honoured only while
// no user input has happened since: any input means the user has moved on, and
// a banked grant must not let a background process steal the keyboard later.
constexpr bool ForegroundGrantFresh(unsigned long long minted_epoch, unsigned long long current_epoch)
{
    return minted_epoch == current_epoch;
}

// Only a real key PRESS counts as user input for the grant epoch. A release,
// a modifier-only (no key code) transition or the broker's synthetic wake must
// not: a launcher mints the grant on the press, and the same key's release
// shortly after would otherwise void it before the new app's first window.
constexpr bool KeyEventVoidsForegroundGrant(bool is_release, bool has_key_code)
{
    return !is_release && has_key_code;
}

// Reading the live key state or the clipboard. Without kCapInput a process is
// served only while it owns the active window, so a background program can
// neither log keys nor watch the clipboard. `overlay_takes_keys`: a kernel
// dialog, launcher or menu receives the keystrokes instead of the active
// window. Nobody is served while credentials are being typed.
constexpr bool ForegroundInputAllowed(bool caller_owns_active, bool caller_has_input_cap, bool overlay_takes_keys,
                                      bool auth_screen_active)
{
    return !auth_screen_active && (caller_has_input_cap || (caller_owns_active && !overlay_takes_keys));
}

} // namespace duetos::subsystems::win32
