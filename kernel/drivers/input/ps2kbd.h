#pragma once

#include "drivers/input/input_source.h"
#include "drivers/input/keymaps.h"
#include "util/result.h"
#include "util/types.h"

/*
 * PS/2 keyboard driver — v0.
 *
 * The simplest possible end-to-end IRQ-driven device driver. Sits on
 * the 8042 keyboard controller (I/O port 0x60 data, 0x64 status), wired
 * through the IOAPIC on the GSI mapped from ISA IRQ 1. Hands raw scan
 * codes through a ring buffer to a kernel-thread reader, which blocks
 * on a wait queue until data arrives.
 *
 * This module exists to close the full ACPI → IOAPIC → IRQ → driver →
 * scheduler loop end-to-end. It exposes two levels of access:
 *   - `Ps2KeyboardRead()`: raw scan code bytes, one per call. Lossless
 *     end-to-end path; suitable for a debugger or an alternate
 *     keymap consumer.
 *   - `Ps2KeyboardReadChar()`: blocks until a key press resolves to a
 *     printable ASCII byte using the built-in US QWERTY translator
 *     (scan code set 1 → ASCII, tracking LShift / RShift / Caps Lock).
 *     Releases, pure-modifier transitions, and unmapped keys are
 *     swallowed; the call only returns on real press events.
 *
 * Scope limits that will be fixed in later commits:
 *   - No 8042 reset / init sequence; trusts the firmware to have left
 *     the controller in a usable state.
 *   - Scan code set 1 only. Set 2 (post-init default for some
 *     controllers) would need either a translation table or an
 *     explicit "set 1" command sent to the 8042.
 *   - Translator is US QWERTY, no alternate layouts.
 *   - Extended (0xE0-prefixed) keys — arrow keys, right-side mods,
 *     multimedia — are consumed and dropped. Ctrl / Alt / Meta are
 *     tracked-as-held by neither API today; a future KeyEvent
 *     interface will carry them as a modifier bitmap.
 *   - Single reader for raw bytes. `Ps2KeyboardRead` blocks on one
 *     wait queue; two concurrent readers would fight over bytes.
 *   - Ring buffer drops newest bytes on overflow (not oldest, not
 *     block-in-IRQ — that would deadlock). This keeps the IRQ producer
 *     from modifying the task-owned read cursor on SMP.
 *
 * Context: kernel. Init runs once, after IoApicInit + SchedInit.
 */

namespace duetos::drivers::input
{

/// Route ISA IRQ 1 through the IOAPIC to vector 0x21, drain the 8042
/// data port of any leftover bytes, then unmask. Safe to call once.
void Ps2KeyboardInit();

/// Tear down the PS/2 keyboard IRQ route and clear init state so
/// `RestartDriverDomain("drivers/input")` can cleanly re-run bring-up.
::duetos::core::Result<void> Ps2KeyboardShutdown();

/// Sleep and wake of the 8042 with both of its devices. Suspend waits for a
/// keyboard command on the wire (well under a second) and keeps later ones
/// back. Resume runs the full bring-up again, keyboard first (its start-up
/// switches the mouse port off), then lets the commands through; it is also
/// right after a sleep that was called off. Every Suspend needs one Resume,
/// from the same task. A stopped "drivers/input" module stays stopped.
/// Suspend sleeps; Resume also runs with interrupts off (S3).
void Ps2InputSuspend();
void Ps2InputResume();

/// Block the calling task until at least one scan-code byte is
/// available, then return it. If the buffer has multiple queued bytes
/// the oldest is returned; the next call returns the next. Never
/// blocks if a byte is already buffered.
u8 Ps2KeyboardRead();

/// Block the calling task until the next press resolves to an ASCII
/// character via the built-in US QWERTY translator, then return it.
/// Never returns 0: modifier transitions, releases, and unmapped
/// keys are consumed internally and the call loops. Uses the same
/// ring + wait queue as `Ps2KeyboardRead` — concurrent callers of
/// the two APIs race for bytes and will see interleaved / partial
/// results. Pick one API per reader thread.
char Ps2KeyboardReadChar();

/// Non-blocking: return one pending ASCII char, or 0 if the ring
/// is empty. Used by the security guard prompt to poll both COM1
/// and the keyboard in one loop without taking the lock away from
/// the shell reader task. Releases / modifier scancodes consume a
/// byte and return 0. The release of a key that the reader task saw
/// go down is passed on to it as an injected event, so that the key
/// does not stay down for the programs.
char Ps2KeyboardTryReadChar();

/// Non-destructive: true when the raw scan-code ring holds at least one
/// unread byte. Lets a prompt drain the ring before it starts: a 0 from
/// Ps2KeyboardTryReadChar does not mean "empty" (a release or modifier
/// byte also returns 0), so a flush that stopped at the first 0 would
/// leave later keys queued. Same unsynchronised head/tail read as
/// Ps2KeyboardTryReadChar; the IRQ only ever adds bytes.
bool Ps2KeyboardRawPending();

/// While captured the scan codes belong to a prompt that polls
/// Ps2KeyboardTryReadChar: the blocking readers (Ps2KeyboardRead and what is
/// built on it) see an empty ring and serve injected events only. End drops
/// what is still queued. One capture at a time (guard.cpp's g_prompt_active);
/// USB and Bluetooth keyboards: drivers/input/hid_console.h.
void Ps2KeyboardCaptureBegin();
void Ps2KeyboardCaptureEnd();

// ---------------------------------------------------------------
// Higher-level KeyEvent API.
//
// Supersedes Ps2KeyboardReadChar for anything beyond "echo text to
// a console": reports press AND release edges, carries a modifier
// bitmask (Shift / Ctrl / Alt / Meta / Caps Lock), and exposes
// non-ASCII keys (arrows, Home/End/PgUp/PgDn, Insert/Delete, F1..F12,
// Esc, Enter, Backspace, Tab) as numeric codes. Needed for shells,
// text-input widgets, and any GUI that wants to handle Ctrl+C or
// arrow navigation.
// ---------------------------------------------------------------

enum KeyModifier : u8
{
    kKeyModShift = 1U << 0,
    kKeyModCtrl = 1U << 1,
    kKeyModAlt = 1U << 2,
    kKeyModMeta = 1U << 3, // "Windows" / "Super" / "Cmd"
    kKeyModCapsLock = 1U << 4,
};

// Logical key codes. ASCII-printable characters (0x20..0x7E) pass
// through as themselves, in the `event.code` field. Non-printable
// keys use values starting at 0x100 so they don't collide with
// ASCII. Release events set `event.is_release`; press events
// (including auto-repeat from the controller) clear it.
enum KeyCode : u16
{
    kKeyNone = 0,

    kKeyEsc = 0x1B,
    kKeyBackspace = 0x08,
    kKeyTab = 0x09,
    kKeyEnter = 0x0A,

    // Non-ASCII special keys. High enough to never collide with
    // any ASCII byte a legitimate keypress could produce.
    kKeyArrowUp = 0x100,
    kKeyArrowDown,
    kKeyArrowLeft,
    kKeyArrowRight,
    kKeyHome,
    kKeyEnd,
    kKeyPageUp,
    kKeyPageDown,
    kKeyInsert,
    kKeyDelete,
    kKeyF1,
    kKeyF2,
    kKeyF3,
    kKeyF4,
    kKeyF5,
    kKeyF6,
    kKeyF7,
    kKeyF8,
    kKeyF9,
    kKeyF10,
    kKeyF11,
    kKeyF12,

    // Secure Attention Key: Ctrl+Alt+Del on a local keyboard. Minted only by
    // the SakFilter inside Ps2KeyboardReadEvent (secure_attention_key.h);
    // the chord never reaches a consumer as kKeyDelete, and an injected event
    // carrying this code is neutralised. Press edge only, never a release.
    kKeySecureAttention = 0x1F0,

    // Keypad '.' / Del as an injected key (HID usage 0x63). Not a key any
    // consumer sees: the SakFilter turns it into the Delete of a Secure
    // Attention chord (Ctrl+Alt held, local device) or into kKeyNone, the
    // same rule the PS/2 decoder applies to its keypad Del scan code.
    kKeyKeypadDelete = 0x1F1,
};

struct KeyEvent
{
    u16 code;        // KeyCode value or printable-ASCII byte
    u8 modifiers;    // bitmask of KeyModifier
    bool is_release; // false = press (or auto-repeat), true = release
    // Provenance: Local (0) for PS/2, USB-HID, BT-HID and virtio-input;
    // Remote (kKeySourceRemote) for the drsh desktop channel, the RDP
    // listener and the virtio-console RX worker (and an on-screen key a
    // Remote pointer pressed); OnScreen for an on-screen key a Local pointer
    // pressed; Internal for a kernel wake-up. Zero-initialised = Local.
    InputSource source;
};
static_assert(sizeof(KeyEvent) == 6, "KeyEvent layout changed");

/// KeyEvent::source values. Local (0) is the default for hardware input
/// devices (PS/2, xHCI HID, virtio-input). Remote marks events pushed by a
/// peer that is not a local keyboard (the drsh desktop channel, the
/// virtio-console RX worker; any future injector such as an RDP listener MUST
/// tag itself remote): owner-authority prompts refuse a password that any
/// remote-tagged key helped to type (security/local_presence.h).
/// Same values as InputSource (drivers/input/input_source.h); a Remote key
/// is also dispatched on the Remote desktop line by the kbd reader task.
///
/// OnScreen marks keys typed on the on-screen keyboard from a Local pointer
/// line (a key a Remote pointer pressed stays Remote: osk_key_event.h). The
/// pointer drives it, so an on-screen key is never proof of a local
/// keyboard: it cannot raise the Secure Attention Key, cannot form the
/// Ctrl+Alt+K chord, and the secure screen ignores it
/// (secure_attention_key.h). The kbd reader dispatches it on the Local line.
///
/// Internal marks an event the kernel made up to wake the keyboard reader
/// (the broker's deferred-prompt wake-up). It carries no key and no modifier
/// state, so nothing may read its empty modifier mask as "Ctrl and Alt are
/// up": the Secure Attention filter ignores it, like every non-local event.
inline constexpr InputSource kKeySourceLocal = InputSource::Local;
inline constexpr InputSource kKeySourceRemote = InputSource::Remote;
inline constexpr InputSource kKeySourceOnScreen = InputSource::OnScreen;
inline constexpr InputSource kKeySourceInternal = InputSource::Internal;

/// Block the calling task until the next keyboard edge (press or
/// release) resolves to a KeyEvent. Modifier-only transitions update
/// internal state and are returned as events with `code == kKeyNone`
/// so callers can render "Ctrl held" UI cues without polling. For
/// a simpler "give me the next typed character" loop, keep using
/// Ps2KeyboardReadChar — both APIs share the raw ring buffer, so
/// a single reader thread should pick ONE.
KeyEvent Ps2KeyboardReadEvent();

/// Lifetime counters for diagnostics / tests.
struct Ps2Stats
{
    u64 irqs_seen;      // total IRQ 1 deliveries
    u64 bytes_buffered; // bytes that made it into the ring
    u64 bytes_dropped;  // scan codes lost to a full ring, and key events lost to a full look-ahead
};
Ps2Stats Ps2KeyboardStats();

/// External key-event injection — lets another input driver push
/// pre-cooked KeyEvents into the same queue that PS/2 feeds. Used
/// by the xHCI HID keyboard path, which produces KeyEvents
/// directly (no scancodes). Thread-safe with respect to the PS/2
/// IRQ: both paths append to a ring that Ps2KeyboardReadEvent
/// serves in turn with the PS/2 scan-code ring (one injected event,
/// then one scan-code byte, while both hold data).
///
/// Currently single-producer-per-caller; the HID polling task is
/// the only external producer in v0. Overflow drops the oldest
/// injected event.
void KeyboardInjectEvent(const KeyEvent& ev);

/// Hand back the event just read: the next Ps2KeyboardReadEvent returns it
/// unchanged, ahead of everything that is queued. For a prompt that finds the
/// keyboard now belongs to someone else; KeyboardInjectEvent would put the key
/// behind the ones typed after it. Holds one event. Call only on the task that
/// reads the keyboard: the state has no lock.
void KeyboardUnreadEvent(const KeyEvent& ev);

/// Look at the waiting keys without waiting for one. For work that runs on the
/// task that reads the keyboard and so keeps it from reading (a shell command,
/// core/ctrl_c.h). Each event is shown to `wanted` once. The one it accepts is
/// taken and the call returns true; the others are kept, in order, for the next
/// Ps2KeyboardReadEvent.
///
/// Ctrl+Alt+Del is never shown to `wanted` and never dropped: the look ends
/// there, and this call and every later one return true until the reader has
/// read it, so that the work ends and the secure screen comes up.
///
/// Holds 127 events; ordinary keys after that are still shown to `wanted` and
/// then dropped, as a full scan-code ring drops them. Call only on the task
/// that reads the keyboard: the state has no lock.
bool KeyboardLookAhead(bool (*wanted)(const KeyEvent&));

/// Give the reader one internal wake event (kKeyNone, kKeySourceInternal) once
/// `ticks` (at least 1) scheduler ticks have passed and it is waiting for
/// input: whatever is queued is read first. A later call replaces an earlier
/// one; a wake nobody needs any more is a no-op event. Call only on the task
/// that reads the keyboard: the state has no lock.
void KeyboardWakeReaderAfter(u64 ticks);

/// Switch the active layout. Returns true if the id was
/// known. Idempotent — repeated calls with the same id no-op.
bool Ps2KeyboardSetLayout(KeyboardLayout layout);

/// Read the current layout id.
KeyboardLayout Ps2KeyboardLayout();

/// Active scancode → ASCII keymap pointers. Returned arrays
/// are 128 entries; index by PS/2 scancode (0..127). Used by
/// the xHCI HID translator to honour the same layout PS/2 is
/// using. Both pointers stay valid for the rest of boot — the
/// underlying tables are static rodata.
const char* Ps2KeyboardActiveLowerMap();
const char* Ps2KeyboardActiveUpperMap();

/// The active layout with all its levels (keymaps.h). [any context, no locks]
const Keymap& Ps2KeyboardActiveKeymap();

/// The 128-entry scancode -> ASCII lower / upper / AltGr maps of any layout
/// the translator supports (not just the active one), so the Win32
/// MapVirtualKeyEx surface can answer for an explicit HKL. Returns
/// false for an unknown id and leaves the outputs untouched. The AltGr
/// map is nullptr for a layout without that level. The arrays are static
/// rodata. [any context, no locks]
bool Ps2KeyboardLayoutMaps(KeyboardLayout layout, const char** lower_out, const char** upper_out,
                           const char** altgr_out = nullptr);

/// Program the PS/2 keyboard typematic rate + delay via the 0xF3
/// "Set Typematic Rate/Delay" command.
///
/// `rate_idx` ∈ [0..31] → repeat rate from ~30 Hz (0) down to
/// ~2 Hz (31). The hardware encoding is intentionally
/// non-linear; rate_idx is the index, not the Hz.
/// `delay_idx` ∈ [0..3] → initial delay before repeat starts:
///   0 → 250 ms, 1 → 500 ms, 2 → 750 ms, 3 → 1000 ms.
///
/// Returns true when the setting is valid and queued: the "kbd-cmd" task
/// (keyboard_leds.h) sends it, so this does not wait for the keyboard.
bool Ps2KeyboardSetTypematic(u8 rate_idx, u8 delay_idx);

/// Send the byte of command 0xF3, or the light mask of command 0xED, to the
/// PS/2 keyboard and wait for both acknowledgements. Sleeps; for the
/// "kbd-cmd" task only. False when there is no keyboard or it refused.
bool Ps2KeyboardSendTypematic(u8 encoded);
bool Ps2KeyboardSendLeds(u8 mask);

} // namespace duetos::drivers::input
