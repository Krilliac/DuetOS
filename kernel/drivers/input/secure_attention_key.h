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
 *   - only a kKeySourceLocal event can raise the SAK. A remote-tagged event
 *     (kKeySourceRemote: drsh desktop channel, virtio-console) and an
 *     on-screen-keyboard event (kKeySourceOnScreen: typed with the pointer,
 *     which a drsh desktop client can drive) keep Ctrl+Alt+Del as a plain
 *     Delete key;
 *   - a lost Delete release cannot eat a later chord for long: a local event
 *     that shows Ctrl or Alt up ends the swallow window, so the next
 *     Ctrl+Alt+Del is a new SAK;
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
    // The Delete key that formed the chord is still down and Ctrl+Alt have
    // not been seen up since: swallow its auto-repeat and its release.
    bool chord_delete_down = false;
    // Ctrl or Alt went up while that Delete key was still down. The chord is
    // over (the next one is a new SAK), but the key's release still belongs
    // to it and is swallowed.
    bool release_owed = false;

    /// True while a local Delete release would be swallowed as the end of a
    /// chord (the PS/2 decoder uses it for the keypad Del key).
    constexpr bool SwallowsDeleteRelease() const { return chord_delete_down || release_owed; }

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
        const bool local = ev.source == kKeySourceLocal;
        const bool ctrl_alt = (ev.modifiers & kKeyModCtrl) != 0 && (ev.modifiers & kKeyModAlt) != 0;
        if (ev.code != kKeyDelete)
        {
            // Any other local event that shows Ctrl or Alt up ends the chord.
            // Without this a lost Delete release (inject ring overflow, a
            // dropped PS/2 byte, a keyboard unplugged with Delete held) would
            // make the next real Ctrl+Alt+Del look like auto-repeat.
            if (local && !ctrl_alt && chord_delete_down)
            {
                chord_delete_down = false;
                release_owed = true;
            }
            return ev;
        }
        if (ev.is_release)
        {
            if (local && SwallowsDeleteRelease())
            {
                chord_delete_down = false;
                release_owed = false;
                ev.code = kKeyNone;
                ev.is_release = false;
            }
            return ev;
        }
        if (!local || !ctrl_alt)
        {
            // A plain Delete press. If the chord's release was lost, stop
            // swallowing: this press and its release are a real key.
            if (local)
            {
                chord_delete_down = false;
                release_owed = false;
            }
            return ev;
        }
        if (chord_delete_down)
        {
            ev.code = kKeyNone; // auto-repeat of the held chord
            return ev;
        }
        chord_delete_down = true;
        release_owed = false;
        ev.code = kKeySecureAttention;
        return ev;
    }
};

} // namespace duetos::drivers::input
