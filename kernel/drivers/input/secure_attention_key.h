#pragma once

#include "drivers/input/ps2kbd.h"
#include "util/types.h"

/*
 * DuetOS - Secure Attention Key (SAK) reservation, RBAC v1.
 *
 * Ctrl+Alt+Del is reserved by the kernel. `SakFilter` sits at the single
 * point every key consumer reads from (`Ps2KeyboardReadEvent`: the keyboard
 * reader task and the broker prompts it runs), below every application and
 * every hotkey table, and rewrites the key stream:
 *
 *   - a Delete press with Ctrl and Alt held, from a LOCAL device (PS/2, USB
 *     or Bluetooth HID, virtio-input), becomes one `kKeySecureAttention`
 *     press. No consumer ever sees that chord as a Delete key, so no window,
 *     hotkey or user-mode process can intercept, swallow or fake it;
 *   - the chord's auto-repeat presses and its Delete release are swallowed
 *     (returned as modifier-only `kKeyNone` events);
 *   - a remote-tagged event (kKeySourceRemote: drsh desktop channel,
 *     virtio-console) never raises the SAK: its Ctrl+Alt+Del stays a plain
 *     Delete key;
 *   - an event that already carries `kKeySecureAttention` when it reaches
 *     the filter was injected by something else, and is neutralised. The
 *     filter is the only mint.
 *
 * What the SAK does is decided by the consumer (security/secure_attention.h).
 *
 * Pure value type: no globals, no allocation. The owner (ps2kbd.cpp) keeps
 * one instance, touched only by the single task that calls
 * `Ps2KeyboardReadEvent`.
 */

namespace duetos::drivers::input
{

struct SakFilter
{
    // The Delete key that formed the chord is still down: swallow its
    // auto-repeat and its release.
    bool chord_delete_down = false;

    constexpr KeyEvent Apply(KeyEvent ev)
    {
        if (ev.code == kKeySecureAttention)
        {
            // Not minted here: someone injected it. Keep the modifier mask so
            // "modifier held" cues stay right, drop the key.
            ev.code = kKeyNone;
            ev.is_release = false;
            return ev;
        }
        if (ev.code != kKeyDelete)
        {
            return ev;
        }
        const bool chord = ev.source == kKeySourceLocal && (ev.modifiers & kKeyModCtrl) != 0 &&
                           (ev.modifiers & kKeyModAlt) != 0;
        if (ev.is_release)
        {
            if (chord_delete_down && ev.source == kKeySourceLocal)
            {
                chord_delete_down = false;
                ev.code = kKeyNone;
                ev.is_release = false;
            }
            return ev;
        }
        if (!chord)
        {
            // A plain Delete press. If the chord's release was lost (the
            // inject ring drops its oldest event when full), stop swallowing.
            if (ev.source == kKeySourceLocal)
            {
                chord_delete_down = false;
            }
            return ev;
        }
        if (chord_delete_down)
        {
            ev.code = kKeyNone; // auto-repeat of the held chord
            return ev;
        }
        chord_delete_down = true;
        ev.code = kKeySecureAttention;
        return ev;
    }
};

} // namespace duetos::drivers::input
