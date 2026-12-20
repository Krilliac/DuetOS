#pragma once

#include "drivers/input/ps2kbd.h"
#include "util/types.h"

/*
 * DuetOS - Secure Attention Key: what a key does on the secure screen.
 *
 * Pure decision logic for security/secure_attention.cpp, split out so a host
 * test can pin it. No globals, no allocation, safe from any context.
 */

namespace duetos::security
{

enum class SakMenuAction : u8
{
    None = 0,      ///< Ignore the key.
    Dismiss,       ///< Leave the secure screen, back to the desktop.
    AnswerRequest, ///< Run the pending elevation prompt on the secure screen.
    Lock,          ///< Lock the screen (ends the session, raises the login gate).
    Repaint,       ///< Draw the secure screen again (SAK pressed while it is up).
    YieldToGate,   ///< The login gate came up: leave now, the key belongs to the gate.
};

/// Decide what one key event does while the secure screen's menu is up.
/// Only local keyboard keys count: a remote injector (drsh desktop channel,
/// virtio-console) and the on-screen keyboard (pointer-driven, so possibly
/// remote) can neither dismiss the screen nor choose from it.
/// `request_pending`: an elevation request is waiting for its prompt.
/// `session_open`: a user is signed in (there is something to lock).
/// `login_gate_up`: another task raised the login gate (idle lock, a logout
/// from COM1 or drsh) while the menu was up. The gate is what the user now
/// sees, so every event, whatever its kind or source, belongs to the gate:
/// the menu must not act on it (Enter must not start an elevation prompt
/// under a visible sign-in card).
constexpr SakMenuAction SakMenuKey(u16 code, bool is_release, duetos::drivers::input::InputSource source,
                                   bool request_pending, bool session_open, bool login_gate_up = false)
{
    using namespace duetos::drivers::input;
    if (login_gate_up)
    {
        return SakMenuAction::YieldToGate;
    }
    if (is_release || source != kKeySourceLocal)
    {
        return SakMenuAction::None;
    }
    if (code == kKeySecureAttention)
    {
        return SakMenuAction::Repaint;
    }
    if (code == kKeyEsc)
    {
        return SakMenuAction::Dismiss;
    }
    if (code == kKeyEnter)
    {
        return request_pending ? SakMenuAction::AnswerRequest : SakMenuAction::None;
    }
    if (code == 'l' || code == 'L')
    {
        return session_open ? SakMenuAction::Lock : SakMenuAction::None;
    }
    return SakMenuAction::None;
}

/// Whether an elevation prompt acts on a key event (cancel, submit, edit).
/// `prompt_on_secure_screen`: the prompt owns the secure screen (the user
/// pressed Ctrl+Alt+Del during it, or started it from the menu).
/// A prompt on the secure screen takes local keyboard keys only, like the
/// menu: otherwise a remote injector could send Esc to take the screen down
/// right after the user raised it, and a window could then imitate it.
/// The v0 modal prompt (not on the secure screen) is unchanged by this
/// policy. The broker's own loop already drops every non-Local key before it
/// asks (L07: the prompt belongs to the local console) and records a remote
/// key separately; this check stays as the secure-screen rule of its own.
constexpr bool SecurePromptActsOnKey(bool prompt_on_secure_screen, duetos::drivers::input::InputSource source)
{
    return !prompt_on_secure_screen || source == duetos::drivers::input::kKeySourceLocal;
}

} // namespace duetos::security
