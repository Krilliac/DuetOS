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
};

/// Decide what one key event does while the secure screen's menu is up.
/// Only local keys count: a remote injector (drsh desktop channel,
/// virtio-console) can neither dismiss the screen nor choose from it.
/// `request_pending`: an elevation request is waiting for its prompt.
/// `session_open`: a user is signed in (there is something to lock).
constexpr SakMenuAction SakMenuKey(u16 code, bool is_release, u8 source, bool request_pending, bool session_open)
{
    using namespace duetos::drivers::input;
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

} // namespace duetos::security
