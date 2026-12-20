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
 * never forms a Local secure attention chord. Header-only and pure so the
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
    ke.source = ev.source;
    return ke;
}

} // namespace duetos::drivers::video
