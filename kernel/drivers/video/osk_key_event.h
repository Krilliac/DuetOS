#pragma once

#include "drivers/input/ps2kbd.h"
#include "drivers/video/osk.h"

/*
 * DuetOS - on-screen keyboard: emitted key -> kernel keyboard queue event.
 *
 * The one place an OSK key becomes an input::KeyEvent. It carries the key's
 * desktop input line (OskEmittedKey::source) into KeyEvent::source, so a key
 * a Remote pointer (drsh desktop client) pressed is dispatched by the kbd
 * reader on the Remote line: it never types with the local console's
 * authority, never counts as physical presence for an owner prompt, and
 * never forms a Local secure attention chord. A key a Local pointer pressed
 * is tagged OnScreen: dispatched on the Local line, but never a local
 * keyboard key (no Secure Attention Key, no Ctrl+Alt+K, no secure-screen
 * action, and the owner prompts drop it). Header-only and pure so the
 * host test (tests/host/test_osk_input_line.cpp) drives the same code the
 * kernel sink (DefaultKernelOskSink, osk.cpp) calls.
 */

namespace duetos::drivers::video
{

/// Queue event for an emitted OSK key. Pure; any context. The caller checks
/// OskKeyEventCode(ev) != kOskKeyNone before it injects the result.
[[nodiscard]] constexpr input::KeyEvent OskToKeyEvent(const OskEmittedKey& ev) noexcept
{
    input::KeyEvent ke = {};
    ke.code = OskKeyEventCode(ev);
    ke.modifiers = ev.modifiers;
    ke.is_release = ev.is_release;
    // The line (L07): a key a Remote pointer pressed stays Remote. Every
    // other key was typed with a Local pointer, not on a local keyboard
    // (LG): OnScreen, which the kbd reader dispatches on the Local line but
    // which never mints the Secure Attention Key, never forms the Ctrl+Alt+K
    // chord and never acts on the secure screen. Fail closed: only Local is
    // rewritten, so no emitted value can come out as Local.
    ke.source = ev.source == input::InputSource::Local ? input::kKeySourceOnScreen : ev.source;
    return ke;
}

} // namespace duetos::drivers::video
