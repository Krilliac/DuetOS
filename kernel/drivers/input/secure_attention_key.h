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
 *   - the keypad Del key forms the chord too, and is no key otherwise: the
 *     PS/2 decoder maps its scan code to Delete only for the chord, and an
 *     injected `kKeyKeypadDelete` (HID usage 0x63, USB or Bluetooth) is
 *     resolved here by the same rule. A USB or Bluetooth grey Delete (HID
 *     usage 0x4C) arrives as `kKeyDelete` (drivers/input/hid_keyboard.cpp);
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
 *   - a kernel-made wake-up event (kKeySourceInternal: the broker's
 *     deferred-prompt wake-up, which any process can cause) is not a key and
 *     never ends the swallow window;
 *   - an event that already carries `kKeySecureAttention` when it reaches
 *     the filter was injected by something else, and is neutralised. The
 *     filter is the only mint.
 *
 * LIMIT: "no injector can swallow the key" holds in full for the PS/2
 * keyboard. Its scan codes reach the reader through their own buffer, and
 * `Ps2KeyboardReadEvent` serves that buffer in turn with the inject ring: a
 * waiting scan-code byte is read after at most one injected event, so a flood
 * of injected keys delays a PS/2 Ctrl+Alt+Del by a few events and cannot hold
 * it off. USB, Bluetooth and virtio-input keys share the 32-entry inject ring
 * with remote injectors (KeyboardInjectEvent, ps2kbd.cpp), and that ring
 * drops its oldest entry when full. A drsh desktop client that floods key
 * events faster than the reader drains them can push such a keyboard's
 * Ctrl+Alt+Del press out before it is read. The press is lost, not forged:
 * pressing the chord again raises the key.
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
        if (ev.code == kKeyKeypadDelete)
        {
            // An injected keypad Del (HID usage 0x63). Same rule as the PS/2
            // decoder's keypad Del scan code: with Ctrl+Alt held on a local
            // device it is the chord's Delete, and its release ends that
            // chord; otherwise it is not a key at all.
            if (!local || !(ev.is_release ? SwallowsDeleteRelease() : ctrl_alt))
            {
                ev.code = kKeyNone;
                ev.is_release = false;
                return ev;
            }
            ev.code = kKeyDelete;
        }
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
