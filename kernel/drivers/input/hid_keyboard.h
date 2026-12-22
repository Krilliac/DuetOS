#pragma once

#include "drivers/input/held_keys.h"
#include "drivers/input/ps2kbd.h"
#include "util/types.h"

/*
 * DuetOS — transport-neutral USB-HID boot-protocol keyboard decoder.
 *
 * The 8-byte boot-protocol keyboard report (HID 1.11 Appendix B.1)
 * is the same wire shape no matter which bus carried it:
 *
 *   [0]    modifier bitmap (L/R Ctrl/Shift/Alt/Meta)
 *   [1]    reserved (OEM)
 *   [2..7] up to six concurrently-held Keyboard/Keypad usage IDs,
 *          or 0x01 (ErrorRollOver) in every slot on n-key overflow
 *
 * A USB HID keyboard (xHCI interrupt-IN poll) and a Bluetooth HID
 * keyboard (HOGP ATT notification / classic HIDP DATA frame) both
 * end up holding exactly these 8 bytes. This module owns the single
 * implementation that diffs successive reports into press/release
 * `KeyEvent`s and pushes them through `KeyboardInjectEvent` — the
 * same queue PS/2 feeds. Keeping it here (not in the xHCI TU) is
 * what stops the Bluetooth stack from having to either duplicate
 * the 256-entry usage table or reach into `drivers/usb/xhci`
 * internals (CLAUDE.md subsystem-isolation rule 5 + "one source of
 * truth per resource" rule 6).
 *
 * Layout: printable keys route through the active PS/2 keymap
 * (`Ps2KeyboardActiveKeymap`) so a runtime layout
 * switch (keymaps.h) applies to every HID keyboard
 * regardless of transport. Non-printable keys map to the `KeyCode`
 * enum.
 *
 * Threading: `HidKeyboardDiffEvents` is pure (no globals, no
 * allocation) — safe from any context. `HidKeyboardDiffAndInject`
 * additionally calls `KeyboardInjectEvent`, which is IRQ-safe.
 */

namespace duetos::drivers::input
{

// Max KeyEvents one report→report transition can produce: one
// modifier-edge event + up to six release edges + up to six press
// edges = 13. Round up.
inline constexpr u32 kHidKbMaxEventsPerDiff = 16;

/// Translate a USB-HID Keyboard/Keypad page usage ID (HUT 1.4 §10)
/// to a `KeyEvent.code`. Printable keys honour the active PS/2
/// layout; specials map to `KeyCode`. `shift` selects the
/// upper/lower keymap and `altgr` the third level on a layout that has
/// one. Returns `kKeyNone` for unmapped usages.
/// The navigation block (Insert, Home, Page Up, Delete, End, Page Down,
/// arrows: 0x49..0x52) maps to the same codes the PS/2 driver produces.
/// Delete Forward (0x4C) is `kKeyDelete`; Keypad . / Del (0x63) is
/// `kKeyKeypadDelete`, which only the Secure Attention filter resolves
/// (secure_attention_key.h).
u16 HidKeyboardTranslateUsage(u8 usage, bool shift, bool altgr = false, bool caps = false);

/// Translate the HID modifier byte (report[0]) to a `KeyModifier`
/// bitmask.
u8 HidKeyboardTranslateModifiers(u8 hid_mod);

/// The KeyEvent for one usage edge under the HID modifier byte `hid_mod`
/// (usage 0: a modifier-only event). A Caps Lock press toggles the shared
/// latch (caps_lock.h) and is a modifier-only event. Right Alt is AltGr on a
/// layout with a third level: it selects the glyph and is not reported as
/// Alt, except on a Delete key, where it still completes Ctrl+Alt+Del.
KeyEvent HidKeyboardMakeEvent(u8 usage, u8 hid_mod, bool is_release);

/// HidKeyboardMakeEvent for one key of a keyboard that keeps `held`: a release
/// carries the code of its press, whatever the modifiers are now. Without
/// `held` the release is translated like a press. `held` belongs to the
/// keyboard and is used by its one caller at a time.
KeyEvent HidKeyboardKeyEvent(HeldKeys* held, u8 usage, u8 hid_mod, bool is_release);

/// Pure: diff `prev`→`curr` (two 8-byte boot reports) into ordered
/// KeyEvents written to `out` (capacity `max`). Emits a
/// modifier-only event (code == kKeyNone) on any modifier-byte
/// change, then release edges, then press edges — the same order
/// the live inject path uses. Returns the event count (≤ max). A
/// null/short arg yields 0, and so does a rollover `curr`
/// (`HidKeyboardReportIsRollover`): its modifier byte and key slots
/// are not trusted. `held` as in HidKeyboardKeyEvent.
u32 HidKeyboardDiffEvents(const u8 prev[8], const u8 curr[8], KeyEvent* out, u32 max, HeldKeys* held = nullptr);

/// Deliver one key event of a keyboard attached to this machine. While a
/// kernel-modal prompt captures the keyboard a newly pressed ASCII key goes to
/// the prompt only; everything else goes to `KeyboardInjectEvent` and the UI key
/// hooks. Every local keyboard transport delivers through here. Remote input
/// (DRSH, RDP) must not: it may never answer a prompt.
void HidKeyboardDeliverEvent(const KeyEvent& ev);

/// Diff `prev`→`curr` and push every resulting KeyEvent through
/// `HidKeyboardDeliverEvent`. This is the transport-neutral entry the
/// xHCI HID poll task and the Bluetooth HID path both call.
void HidKeyboardDiffAndInject(const u8 prev[8], const u8 curr[8], HeldKeys* held = nullptr);

/// Pure: true when `report` is the keyboard's phantom state: one or more
/// key slots hold 0x01 (ErrorRollOver, HID 1.11 Appendix B.1), which a boot
/// keyboard sends in every slot when more keys are down than it can
/// report. Such a report says "key state unknown", not "keys released".
/// A null arg yields false.
bool HidKeyboardReportIsRollover(const u8 report[8]);

/// One step of a boot keyboard's report stream: diff `prev`→`curr`, inject
/// the events, then make `curr` the new `prev`. A rollover report injects
/// nothing and leaves `prev` as the last trusted report, so the keys held
/// across the phantom state are neither released nor pressed twice; a key
/// that really was released meanwhile is released by the next trusted
/// report. `prev` and `held` are caller-owned per-device state; one caller per device
/// at a time (the device's poll task).
void HidKeyboardBootReportStep(u8 prev[8], const u8 curr[8], HeldKeys* held = nullptr);

/// Boot-time self-test. Drives canned report transitions through
/// `HidKeyboardDiffEvents` and KASSERTs the decoded KeyEvents
/// (press, release, modifier edge, n-key rollover, layout). Logs
/// `[hid-kbd] selftest pass` and panics on mismatch.
void HidKeyboardSelfTest();

} // namespace duetos::drivers::input
