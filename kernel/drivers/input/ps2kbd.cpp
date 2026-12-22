/*
 * DuetOS — PS/2 keyboard driver: implementation.
 *
 * Companion to ps2kbd.h — see there for the input-event shape
 * and the consumer chain (login gate -> shell -> active task).
 *
 * WHAT
 *   First end-to-end IRQ-driven driver. Hooks IRQ1, reads
 *   scancodes from port 0x60, translates Set 1 scancodes
 *   (with E0/E1 escape handling) into kKey enums + ASCII, and
 *   drops events into the input ring the kbd-reader thread
 *   pulls from.
 *
 * HOW
 *   IRQ handler is a thin "read scancode, push to ring, EOI";
 *   all decoding (modifier tracking, dead-key handling,
 *   layout) happens in the consumer thread to keep the IRQ
 *   path short. Layout table lives at the top of the file —
 *   v0 is US ANSI; non-US layouts are an additional table
 *   away.
 */

#include "drivers/input/ps2kbd.h"

#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/secure_attention_key.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/init.h"
#include "core/panic.h"
#include "drivers/input/ps2mouse.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "security/driver_domain.h"
#include "security/login.h"
#include "util/saturating.h"

// Defined in exceptions.S — the stub for vector 0x21 that pushes a zero
// error code, pushes the vector, and jumps to isr_common (which calls
// TrapDispatch). The same plumbing every hardware IRQ already uses.
extern "C" void isr_33();

namespace duetos::drivers::input
{

namespace
{

using arch::Inb;
using arch::Outb;
using arch::SerialWrite;
using arch::SerialWriteHex;

// 8042 controller ports.
constexpr u16 kDataPort = 0x60;
constexpr u16 kStatusPort = 0x64;

// Status register bits.
constexpr u8 kStatusOutputFull = 1U << 0; // data waiting in 0x60
constexpr u8 kStatusInputFull = 1U << 1;  // 0x60 / 0x64 busy — do not write
constexpr u8 kStatusMouseData = 1U << 5;  // byte in 0x60 is from aux channel

// Controller commands issued via 0x64.
constexpr u8 kCmdReadConfig = 0x20;
constexpr u8 kCmdWriteConfig = 0x60;
constexpr u8 kCmdDisablePort2 = 0xA7;
constexpr u8 kCmdTestPort1 = 0xAB;
constexpr u8 kCmdDisablePort1 = 0xAD;
constexpr u8 kCmdEnablePort1 = 0xAE;
constexpr u8 kCmdSelfTest = 0xAA;

// Response bytes.
constexpr u8 kResponseSelfTestPass = 0x55;
constexpr u8 kResponseTestPort1Pass = 0x00;

// Configuration byte bits (Wired-OR on the 8042's internal RAM[0]).
constexpr u8 kConfigPort1IrqEnable = 1U << 0;
constexpr u8 kConfigPort2IrqEnable = 1U << 1;
constexpr u8 kConfigPort1ClockDisable = 1U << 4;
// Bit 6: first-port scancode translation (8042 rewrites the keyboard's
// Set 2 codes into Set 1 for the host). We put the keyboard explicitly
// into Set 1 (step 8), so this MUST be off — with it on, the controller
// runs Set-1 codes through the Set-2→Set-1 table and mangles every key.
constexpr u8 kConfigPort1Translation = 1U << 6;

// Bounded spin count for controller-response polling. 1M reads is
// ~tens of milliseconds on a modern CPU — well past any legitimate
// 8042 turnaround. Hitting it means the controller is wedged, and
// the right recovery is to panic loudly (Class A: kernel integrity
// depends on a working keyboard path).
constexpr u64 kPollSpinLimit = 1'000'000;

// ISA IRQ 1 = keyboard. The MADT may remap it to a different GSI, so
// always consult `acpi::IsaIrqToGsi(1)` rather than assuming identity.
constexpr u8 kKbdIsaIrq = 1;
constexpr u8 kKbdVector = 0x21; // LAPIC vector we route IRQ 1 to

// Power-of-two ring buffer; head moves on push (IRQ context), tail on
// pop (task context). Single producer, single reader — no locking
// is needed for cursor ownership on x86_64. The blocking consumer still
// uses Cli() for the check-then-block handoff; the IRQ never writes the
// task-owned tail, so peer-CPU delivery cannot race a tail update.
constexpr u64 kRingSize = 64;
constexpr u64 kRingMask = kRingSize - 1;
static_assert((kRingSize & kRingMask) == 0, "ring size must be power of two");

constinit u8 g_ring[kRingSize] = {};
constinit u64 g_ring_head = 0; // write cursor (IRQ)
constinit u64 g_ring_tail = 0; // read cursor (task)

constinit duetos::sched::WaitQueue g_readers{};

// Lifetime stats — saturating per class BB. Note g_ring_head and
// g_ring_tail above STAY plain u64: they're indexed with
// `& kRingMask`, and `head - tail` is the live-count read; both
// patterns require modular u64 arithmetic that SatU64 would break.
constinit util::SatU64 g_irqs_seen = 0;
constinit util::SatU64 g_bytes_buffered = 0;
constinit util::SatU64 g_bytes_dropped = 0;

// External key-event injection ring. KeyboardInjectEvent pushes
// pre-cooked events here; Ps2KeyboardReadEvent serves this ring in
// turn with the scancode ring (g_inject_served_last). Kept small — the HID
// polling task emits at most 6 events per report cycle + modifier
// edges (call it ~12), and the reader consumes promptly.
constexpr u64 kInjectRingSize = 32;
static_assert((kInjectRingSize & (kInjectRingSize - 1)) == 0, "inject ring size must be power of two");
constexpr u64 kInjectRingMask = kInjectRingSize - 1;
constinit KeyEvent g_inject_ring[kInjectRingSize] = {};
constinit u64 g_inject_head = 0;
constinit u64 g_inject_tail = 0;
// KeyboardWakeReaderAfter: the scheduler tick at which the reader is due an
// internal wake; 0 = none. Set and used by the reader task only.
constinit u64 g_reader_wake_tick = 0;
// KeyboardUnreadEvent: the event the reader gets next, ahead of both rings.
// Set and used by the reader task only.
constinit KeyEvent g_unread_event{};
constinit bool g_unread_pending = false;
// Several producers push (HID poll task, Bluetooth HID, one drsh desktop task
// per session, the broker wake): head/tail and the slot are written under
// this lock, so a torn slot can never carry a stale `source`. The reader pops
// under it too. Leaf lock: nothing else is taken while it is held.
constinit sync::SpinLock g_inject_lock{};

bool InjectRingEmpty()
{
    return g_inject_head == g_inject_tail;
}

bool InjectRingPop(KeyEvent* out)
{
    sync::SpinLockGuard guard{g_inject_lock};
    if (InjectRingEmpty())
        return false;
    *out = g_inject_ring[g_inject_tail & kInjectRingMask];
    ++g_inject_tail;
    return true;
}

// ---------------------------------------------------------------------------
// Scan code set 1 → ASCII translation.
//
// QEMU (and every real 8042 in AT-compatible mode) emits scan code
// set 1 by default: one byte per make, one byte per break with the
// top bit set (0x80 | make). Certain keys (arrows, right-side mods)
// send a 0xE0 prefix followed by the make/break byte.
//
// The translator runs in TASK context (inside Ps2KeyboardReadChar),
// NOT in IRQ context — the IRQ handler still buffers raw bytes,
// preserving the existing "lossless raw path" for any consumer that
// needs un-translated scan codes (debuggers, alt keymap consumers).
//
// v0 scope:
//   - US QWERTY, no alt layouts.
//   - Tracks LShift / RShift (press + release) and Caps Lock (toggle
//     on press, ignore release). Letters XOR shift and capslock;
//     number-row and symbols only respect shift.
//   - Ignores Ctrl, Alt, Meta, F-keys, numpad, arrows, and every
//     other 0xE0-prefixed key — returns 0 so the caller can re-poll.
//   - Returns a non-zero ASCII byte per resolved keypress; returns
//     nothing (blocks) on pure modifier transitions or releases.
// ---------------------------------------------------------------------------

constexpr u8 kScanExtendedPrefix = 0xE0;
constexpr u8 kScanBreakBit = 0x80;
constexpr u8 kScanLShift = 0x2A;
constexpr u8 kScanRShift = 0x36;
constexpr u8 kScanCapsLock = 0x3A;
constexpr u64 kKeymapSize = 128;

// NOTE: indexed by scan code (0..127); 0 means "no ASCII mapping —
// caller re-polls." Only keys in the main alphanumeric block are
// mapped; specials (Esc, F1..F12, numlock, numpad, arrows) are 0.
constinit const char kKeymapLowerUS[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7',  '8', '9', '0',  '-',  '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o',  'p', '[', ']',  '\n', 0,   'a',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0,   '\\', 'z',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '/', 0,   '*', 0,    ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
};

constinit const char kKeymapUpperUS[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_',  '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n', 0,   'A',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"', '~', 0,   '|', 'Z',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', 'M', '<', '>', '?', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// UK QWERTY — differences from US:
//   `2` shifted is `"` not `@`
//   `3` shifted is `£` (no ASCII; we leave as 0)
//   `'` shifted is `@` not `"`
//   `\` shifted is `|` (same)
//   `#` is on the right of `'` (we don't have a separate key; leave US-ish)
// Lower row deltas from US shown explicitly — most chars match.
constinit const char kKeymapLowerUK[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7',  '8', '9', '0', '-',  '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o',  'p', '[', ']', '\n', 0,   'a',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0,   '#', 'z',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '/', 0,   '*', 0,    ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
};

constinit const char kKeymapUpperUK[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '"', 0,   '$', '%', '^', '&', '*', '(', ')', '_',  '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n', 0,   'A',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '@', '~', 0,   '~', 'Z',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', 'M', '<', '>', '?', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// Dvorak — re-orders the alphabetic keys; punctuation stays
// in the QWERTY positions (Programmer Dvorak diverges further;
// we ship classic Dvorak Simplified).
constinit const char kKeymapLowerDvorak[kKeymapSize] = {
    /* 0x00 */ 0,    0,   '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',  '[',  ']', '\b', '\t',
    /* 0x10 */ '\'', ',', '.', 'p', 'y', 'f', 'g', 'c', 'r', 'l', '/', '=',  '\n', 0,   'a',  'o',
    /* 0x20 */ 'e',  'u', 'i', 'd', 'h', 't', 'n', 's', '-', '`', 0,   '\\', ';',  'q', 'j',  'k',
    /* 0x30 */ 'x',  'b', 'm', 'w', 'v', 'z', 0,   '*', 0,   ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
};

constinit const char kKeymapUpperDvorak[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '{',  '}', '\b', '\t',
    /* 0x10 */ '"', '<', '>', 'P', 'Y', 'F', 'G', 'C', 'R', 'L', '?', '+', '\n', 0,   'A',  'O',
    /* 0x20 */ 'E', 'U', 'I', 'D', 'H', 'T', 'N', 'S', '_', '~', 0,   '|', ':',  'Q', 'J',  'K',
    /* 0x30 */ 'X', 'B', 'M', 'W', 'V', 'Z', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// German QWERTZ — Y/Z swapped vs US, umlauts collapse to base
// ASCII (no Unicode dead-key support yet). Punctuation cluster
// reshuffled per the published Microsoft DE layout; ß / ä / ö /
// ü return 0 (caller re-polls — sees no insert).
constinit const char kKeymapLowerDE[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 0,    '\'', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'z', 'u', 'i', 'o', 'p', 0,   '+', '\n', 0,    'a',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', 0,   0,   '^', 0,   '#', 'y',  'x',  'c',  'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '-', 0,   '*', 0,   ' ', 0,   0,   0,    0,    0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
};

constinit const char kKeymapUpperDE[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '"', 0,   '$', '%', '&', '/', '(', ')', '=',  '?',  '`', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Z', 'U', 'I', 'O', 'P', 0,   '*',  '\n', 0,   'A',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', 0,   0,   0,   0,   '\'', 'Y',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', 'M', ';', ':', '_', 0,   '*', 0,   ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
};

// French AZERTY — top row swaps Q/A and W/Z; number row is
// shifted-letters-by-default. Diacritics return 0; the
// punctuation cluster matches Microsoft FR layout where
// ASCII has a counterpart, else 0.
constinit const char kKeymapLowerFR[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '&', 0,   '"', '\'', '(', '-', 0,   '_', 0,   0,   ')',  '=', '\b', '\t',
    /* 0x10 */ 'a', 'z', 'e', 'r', 't', 'y',  'u', 'i', 'o', 'p', '^', '$', '\n', 0,   'q',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k',  'l', 'm', 0,   0,   0,   '*', 'w',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'n', ',', ';', ':', '!',  0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

constinit const char kKeymapUpperFR[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 0,    '+', '\b', '\t',
    /* 0x10 */ 'A', 'Z', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', 0,   0,   '\n', 0,   'Q',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', 'M', '%', 0,   0,   '|', 'W',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', '?', '.', '/', 0,   0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// Colemak — modern ergonomic ASCII-only layout. Reorders
// letters; punctuation matches QWERTY. Same physical-key
// scancodes as QWERTY (DK / SE / NO Colemak diverge on
// non-letters).
constinit const char kKeymapLowerColemak[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7',  '8', '9', '0',  '-',  '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'f', 'p', 'g', 'j', 'l', 'u', 'y',  ';', '[', ']',  '\n', 0,   'a',  'r',
    /* 0x20 */ 's', 't', 'd', 'h', 'n', 'e', 'i', 'o', '\'', '`', 0,   '\\', 'z',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'k', 'm', ',', '.', '/', 0,   '*', 0,    ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
};

constinit const char kKeymapUpperColemak[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_',  '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'F', 'P', 'G', 'J', 'L', 'U', 'Y', ':', '{', '}', '\n', 0,   'A',  'R',
    /* 0x20 */ 'S', 'T', 'D', 'H', 'N', 'E', 'I', 'O', '"', '~', 0,   '|', 'Z',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'K', 'M', '<', '>', '?', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// Active layout pointers — swappable at runtime via
// Ps2KeyboardSetLayout. Default to US.
constinit const char* g_keymap_lower = kKeymapLowerUS;
constinit const char* g_keymap_upper = kKeymapUpperUS;
constinit u8 g_layout_id = 0; // KeyboardLayout::US

// Translator state is per-driver, not per-reader: any reader that
// calls Ps2KeyboardReadChar shares the same modifier view. That's
// the correct model — physical Shift / Caps Lock state is a
// property of the keyboard, not of any one consumer.
//
// Shift / Ctrl / Alt / Meta are tracked one bit per PHYSICAL key
// (ps2_modifiers.h): a modifier is held while either of its keys is
// down, so releasing the left key with the right one still held keeps
// it (B43). The KeyEvent modifier mask still merges left and right
// (matches Windows and Linux conventions); Meta covers the left +
// right Windows keys (0xE0 0x5B / 0xE0 0x5C). Written only by the
// decoders below, which run on the single keyboard-reader task.
constinit Ps2ModifierState g_mods{};
constinit bool g_capslock_on = false;
constinit bool g_extended_pending = false;

// Secure Attention Key reservation (secure_attention_key.h): every KeyEvent
// Ps2KeyboardReadEvent returns that can be a Delete key goes through this
// filter, whichever device produced it. Same single-reader rule as g_mods.
constinit SakFilter g_sak{};

// Ps2KeyboardReadEvent took its last item from the inject ring. While the
// PS/2 scan-code ring holds bytes the next item is then a scan-code byte,
// so a flood of injected events cannot hold off the PS/2 keyboard (and its
// Ctrl+Alt+Del). Same single-reader rule as g_mods.
constinit bool g_inject_served_last = false;

constexpr u8 kScanLCtrl = 0x1D; // RCtrl is 0xE0-prefixed with same byte
constexpr u8 kScanLAlt = 0x38;  // RAlt / AltGr similarly 0xE0-prefixed
constexpr u8 kScanEscape = 0x01;
constexpr u8 kScanBackspace = 0x0E;
constexpr u8 kScanTab = 0x0F;
constexpr u8 kScanEnter = 0x1C;

// F1..F12 live at 0x3B..0x44 (F1..F10) and 0x57..0x58 (F11/F12).
constexpr u8 kScanF1 = 0x3B;
constexpr u8 kScanF10 = 0x44;
constexpr u8 kScanF11 = 0x57;
constexpr u8 kScanF12 = 0x58;

// Extended-key scan codes (0xE0-prefixed). Only the subset every
// interactive consumer will want in v0. Additional extended keys
// (multimedia, print-screen, pause) are dropped — the whole point
// of a typed KeyCode enum is that unnamed keys stay invisible.
constexpr u8 kScanExtArrowUp = 0x48;
constexpr u8 kScanExtArrowDown = 0x50;
constexpr u8 kScanExtArrowLeft = 0x4B;
constexpr u8 kScanExtArrowRight = 0x4D;
constexpr u8 kScanExtHome = 0x47;
constexpr u8 kScanExtEnd = 0x4F;
constexpr u8 kScanExtPageUp = 0x49;
constexpr u8 kScanExtPageDown = 0x51;
constexpr u8 kScanExtInsert = 0x52;
constexpr u8 kScanExtDelete = 0x53;
// Keypad '.' / Del (no 0xE0 prefix). Not a mapped key on its own; with Ctrl
// and Alt held it completes the Secure Attention chord, as the grey Delete
// key does.
constexpr u8 kScanKeypadDel = 0x53;
constexpr u8 kScanExtRCtrl = 0x1D;
constexpr u8 kScanExtRAlt = 0x38;
constexpr u8 kScanExtMetaLeft = 0x5B;
constexpr u8 kScanExtMetaRight = 0x5C;

// ---------------------------------------------------------------------------
// 8042 initialization sequence.
//
// Reference: OSDev wiki "8042 PS/2 Controller" + IBM AT Technical
// Reference. Panics on any hard failure (self-test mismatch, spin
// timeout) — the keyboard is on the critical path for an interactive
// console, and silently limping forward hides firmware bugs we'd
// rather see immediately.
// ---------------------------------------------------------------------------

void WaitInputClear()
{
    // Controller is ready to accept a command/data byte when bit 1 of
    // the status register clears. Without this wait, a rapid-fire write
    // sequence can drop bytes on slow firmware.
    for (u64 i = 0; i < kPollSpinLimit; ++i)
    {
        if ((Inb(kStatusPort) & kStatusInputFull) == 0)
        {
            return;
        }
    }
    // Debug: panic — fail loud during development so firmware
    // regressions surface. Release: log and return — PS/2 init
    // will quietly fail, leaving USB HID as the input path.
    core::DebugPanicOrWarn("drivers/ps2kbd", "8042 input buffer never cleared");
}

u8 WaitOutputFull()
{
    // Wait for a response byte to be available and return it. Panics
    // on timeout in debug; release returns a benign 0 so subsequent
    // handshake checks fail cleanly and PS/2 init backs out.
    for (u64 i = 0; i < kPollSpinLimit; ++i)
    {
        if ((Inb(kStatusPort) & kStatusOutputFull) != 0)
        {
            return Inb(kDataPort);
        }
    }
    core::DebugPanicOrWarn("drivers/ps2kbd", "8042 output buffer never filled");
    return 0;
}

void SendCtrlCmd(u8 cmd)
{
    WaitInputClear();
    Outb(kStatusPort, cmd);
}

void SendCtrlData(u8 data)
{
    WaitInputClear();
    Outb(kDataPort, data);
}

u8 ReadConfigByte()
{
    SendCtrlCmd(kCmdReadConfig);
    return WaitOutputFull();
}

void WriteConfigByte(u8 value)
{
    SendCtrlCmd(kCmdWriteConfig);
    SendCtrlData(value);
}

void Drain()
{
    while ((Inb(kStatusPort) & kStatusOutputFull) != 0)
    {
        (void)Inb(kDataPort);
    }
}

// Send a byte to the keyboard device (port 1 data line, accessed
// through port 0x60) and wait for the 0xFA ACK response. Returns
// false on timeout or any other byte — callers log + continue
// rather than panic, since USB-legacy emulated keyboards can
// silently drop some device commands.
//
// Interrupt window: the keyboard IRQ handler (IrqHandler, below)
// drains the data port as soon as IRQ1 fires. Without a CLI window
// here, an IRQ delivered between `Outb(byte)` and our poll for
// the ACK silently steals the 0xFA byte — the poll then spins for
// kPollSpinLimit Inb iterations (~1s, matching the soft-lockup
// `ticks_in_run=101` signature) before returning false. Intermittent
// (~50% on GitHub runners; ~75% on this dev host under TCG) because
// IRQ delivery timing varies. Mirror the established Ps2MouseInit
// pattern: save IF, CLI for the handshake, restore. The window is
// bounded spin-polls + register writes — no sleep / block — so a
// CLI window is safe and short (microseconds when the controller
// responds; bounded by kPollSpinLimit when it doesn't).
bool KbdSendAndAck(u8 byte)
{
    constexpr u64 kRflagsIf = 1ULL << 9;
    const bool irqs_were_on = (arch::ReadRflags() & kRflagsIf) != 0;
    arch::Cli();

    WaitInputClear();
    Outb(kDataPort, byte);
    bool acked = false;
    for (u64 i = 0; i < kPollSpinLimit; ++i)
    {
        if ((Inb(kStatusPort) & kStatusOutputFull) != 0)
        {
            acked = (Inb(kDataPort) == 0xFA);
            break;
        }
    }

    if (irqs_were_on)
    {
        arch::Sti();
    }
    return acked;
}

void ControllerInit()
{
    // Step 1: disable both channels so no IRQ fires mid-configuration.
    // Port 2 disable is safe even on controllers that have no aux
    // channel — the command is a no-op in that case.
    SendCtrlCmd(kCmdDisablePort1);
    SendCtrlCmd(kCmdDisablePort2);

    // Step 2: flush any stale byte the firmware / bootloader produced.
    Drain();

    // Step 3: pull the current config byte, turn OFF both IRQ enables
    // (we'll re-enable port 1 last), and explicitly turn OFF first-port
    // translation. Step 8 forces the keyboard into Set 1, so the 8042
    // must NOT also run a Set-2→Set-1 translation pass or every key is
    // mangled. SeaBIOS/OVMF happen to leave translation off; VirtualBox
    // firmware leaves it on, which previously wrecked the keymap — so
    // make it deterministic instead of inheriting the firmware default.
    u8 config = ReadConfigByte();
    config = static_cast<u8>(config & ~(kConfigPort1IrqEnable | kConfigPort2IrqEnable | kConfigPort1Translation));
    WriteConfigByte(config);

    // Step 4: controller self-test. Some buggy firmware resets the
    // config byte on this command, so re-write it after.
    SendCtrlCmd(kCmdSelfTest);
    const u8 self_test = WaitOutputFull();
    if (self_test != kResponseSelfTestPass)
    {
        // Debug: panic — controller self-test failure during dev
        // is a real bug. Release: log and bail on PS/2 init.
        // USB HID still provides keyboard input.
        core::DebugPanicOrWarnWithValue("drivers/ps2kbd", "8042 self-test failed", self_test);
        return;
    }
    WriteConfigByte(config);

    // Step 5: port 1 interface test. Zero = pass; anything else is a
    // clock/data line fault. Log and continue — QEMU always reports
    // pass, and on real hardware we'd rather try the keyboard anyway
    // than refuse to boot on a controller quirk.
    SendCtrlCmd(kCmdTestPort1);
    const u8 port1_test = WaitOutputFull();
    if (port1_test != kResponseTestPort1Pass)
    {
        core::LogWithValue(core::LogLevel::Warn, "drivers/ps2kbd", "port-1 self-test failed", port1_test);
    }

    // Step 6: enable port 1 (controller-side). Still CLI / IRQs
    // disabled in the config byte — device commands are polled.
    SendCtrlCmd(kCmdEnablePort1);

    // Step 7: device-level reset. 0xFF on port 1 data asks the
    // keyboard to reset and run its own self-test; response is
    // 0xFA (ACK) immediately followed by 0xAA (self-test pass)
    // after a short delay. Many USB-legacy emulated keyboards
    // don't support this — log and continue on any failure so
    // the port stays usable.
    if (!KbdSendAndAck(0xFF))
    {
        KLOG_WARN("drivers/ps2kbd", "device RESET (0xFF) not ACKed — likely USB-legacy emulator; continuing");
    }
    else
    {
        // Wait for the post-reset self-test byte. ~500 ms on real
        // hardware, instant in QEMU. Use an extended spin cap and
        // log anything that isn't 0xAA so firmware bugs show up.
        for (u64 i = 0; i < kPollSpinLimit * 10; ++i)
        {
            if ((Inb(kStatusPort) & kStatusOutputFull) != 0)
            {
                const u8 st = Inb(kDataPort);
                if (st != 0xAA)
                {
                    core::LogWithValue(core::LogLevel::Warn, "drivers/ps2kbd", "device self-test unexpected response",
                                       st);
                }
                break;
            }
        }
    }

    // Step 8: force scan code set 1 explicitly. Firmware default is
    // usually "set 2 + translation on" (indistinguishable on 0x60
    // from "set 1 + translation off"). Making it explicit survives
    // firmware that leaves the device on set 2 with translation
    // disabled, which would otherwise wreck our keymap.
    // Sequence: 0xF0 (set scan code set command) → 0xFA, then
    // 0x01 (set 1) → 0xFA.
    if (!KbdSendAndAck(0xF0))
    {
        core::Log(core::LogLevel::Warn, "drivers/ps2kbd", "scan-code-set-select (0xF0) not ACKed");
    }
    else if (!KbdSendAndAck(0x01))
    {
        core::Log(core::LogLevel::Warn, "drivers/ps2kbd", "scan code set 1 select not ACKed");
    }

    // Step 8b: set the slowest, longest typematic profile so a
    // normal keystroke never auto-repeats. Byte 0x7F = bits6-5
    // delay 11 (1000 ms before the first repeat) + bits4-0 rate
    // 11111 (2 cps, the slowest). The firmware default is a short
    // ~250-500 ms delay; under VirtualBox that turned even brief
    // key holds into runs of duplicate characters ("v" -> "vvv",
    // held backspace deleting whole words). With a 1-second delay
    // a tap held well under a second produces exactly one event;
    // a deliberate >1 s hold still repeats, slowly. This is the
    // primary fix for the typematic make/break repeat shape that
    // no host-side software de-bounce window can separate from a
    // fast intentional double-letter. Sequence: 0xF3 -> 0xFA, then
    // rate byte 0x7F -> 0xFA.
    if (!KbdSendAndAck(0xF3))
    {
        core::Log(core::LogLevel::Warn, "drivers/ps2kbd", "set-typematic (0xF3) not ACKed");
    }
    else if (!KbdSendAndAck(0x7F))
    {
        core::Log(core::LogLevel::Warn, "drivers/ps2kbd", "typematic rate/delay byte (0x7F) not ACKed");
    }

    // Step 9: enable scanning — reset above disables it on most
    // devices. 0xF4 on port 1 data tells the keyboard to start
    // producing scan codes again. Without this, keypresses land
    // in the ether.
    if (!KbdSendAndAck(0xF4))
    {
        core::Log(core::LogLevel::Warn, "drivers/ps2kbd", "enable-scanning (0xF4) not ACKed");
    }

    // Step 10: flip on port 1 IRQ + ensure clock is active in the
    // config byte. From here, IOAPIC route + unmask (in
    // Ps2KeyboardInit) delivers scan codes to our IRQ handler.
    config |= kConfigPort1IrqEnable;
    config = static_cast<u8>(config & ~kConfigPort1ClockDisable);
    WriteConfigByte(config);

    // Step 11: final drain — enabling IRQs can latch a pending byte
    // on some firmware; clear it before we unmask at the IOAPIC.
    Drain();

    core::Log(core::LogLevel::Info, "drivers/ps2kbd", "8042 controller + device initialised");
}

void IrqHandler()
{
    ++g_irqs_seen;

    // Drain every pending byte in one pass. The 8042 can latch multiple
    // scan codes (a single keypress sends 1..3 bytes, and key repeat
    // under load stacks them up) before the next IRQ arrives. Skip
    // aux-channel bytes (status bit 5) — those belong to the mouse
    // and its own IRQ-12 handler will consume them. Without this
    // filter, a mouse packet landing in 0x60 between our scan-code
    // reads would be misinterpreted as keyboard bytes.
    while (true)
    {
        const u8 st = Inb(kStatusPort);
        if ((st & kStatusOutputFull) == 0)
        {
            break;
        }
        if ((st & kStatusMouseData) != 0)
        {
            break; // leave aux byte for the mouse IRQ handler
        }
        const u8 byte = Inb(kDataPort);

        // Ring is full iff (head - tail) == size. In that case the
        // Drop the incoming byte rather than advancing tail: the IRQ is
        // the sole producer and the reader is the sole consumer, so
        // neither side writes the other's cursor. Advancing tail here
        // would race a reader on a different CPU even with local IRQs
        // masked.
        if (g_ring_head - g_ring_tail >= kRingSize)
        {
            // Once-warn: dropping scan codes is a real bug (consumer
            // not draining fast enough). Subsequent drops still bump
            // g_bytes_dropped; the metrics counter stays the running
            // tally, the log line just surfaces the FIRST drop.
            KLOG_ONCE_WARN("drivers/ps2kbd", "scan-code ring full — discarding NEWEST byte (consumer too slow)");
            ++g_bytes_dropped;
            continue;
        }
        g_ring[g_ring_head & kRingMask] = byte;
        ++g_ring_head;
        ++g_bytes_buffered;
    }

    // Wake any reader parked on the queue. WaitQueueWakeOne sets
    // need_resched, so the IRQ dispatcher will Schedule() after EOI.
    duetos::sched::WaitQueueWakeOne(&g_readers);
}

} // namespace

// Set by Ps2KeyboardInit, cleared only by Ps2KeyboardResume. At
// namespace scope rather than function-local so the resume path can
// reset it — see Ps2KeyboardResume below.
static constinit bool s_kbd_initialised = false;

void Ps2KeyboardInit();

void Ps2KeyboardResume()
{
    // Re-entry after ACPI S3. The controller lost power and IoApicInit
    // has already rebuilt an all-masked redirection table, so the full
    // bring-up has to run again — this is not the accidental second
    // init the guard exists to catch.
    KASSERT(s_kbd_initialised, "drivers/ps2kbd", "Ps2KeyboardResume before Ps2KeyboardInit");
    s_kbd_initialised = false;
    Ps2KeyboardInit();
}

void Ps2KeyboardInit()
{
    // Double-init guard: re-routing the IOAPIC pin and re-installing
    // the handler would cause transient IRQ loss + a duplicate route
    // entry. Panic is the right outcome — silent second-init is
    // impossible to diagnose from logs later.
    //
    // An S3 resume is the one legitimate re-entry: the platform reset
    // wiped the 8042 AND the IOAPIC redirection table, so the pin
    // genuinely has to be re-routed. That path goes through
    // Ps2KeyboardResume, which clears the flag deliberately.
    KASSERT(!s_kbd_initialised, "drivers/ps2kbd", "Ps2KeyboardInit called twice");
    s_kbd_initialised = true;

    // Full 8042 bring-up: disable both channels, flush stale data,
    // self-test the controller, enable port 1 + its IRQ. Leaves the
    // controller in a known-good state regardless of what the BIOS
    // did before we ran. Any failure panics inside ControllerInit
    // with a tagged value — the keyboard path is on the critical
    // path for an interactive console, so silent degradation is
    // worse than halting.
    ControllerInit();

    // Install the handler in BOTH tables: the low-level IDT stub for
    // vector 0x21, and the IRQ dispatcher's per-vector slot. The IDT
    // entry gets us into TrapDispatch; the dispatcher routes to our
    // handler.
    arch::IdtSetGate(kKbdVector, reinterpret_cast<u64>(&isr_33));
    arch::IrqInstall(kKbdVector, &IrqHandler);

    // Route ISA IRQ 1 through the IOAPIC, honouring any MADT override.
    // Destination APIC ID is the BSP — for v0 we pin every device IRQ
    // to CPU 0.
    const u32 gsi = acpi::IsaIrqToGsi(kKbdIsaIrq);
    u8 bsp_id = 0;
    if (!arch::ApicIdToDestination8(arch::LapicCurrentId(), &bsp_id))
    {
        // Routing to a truncated ID would deliver to another CPU (or
        // none); leave the pin masked and say why.
        KLOG_WARN_V("drivers/ps2kbd", "BSP APIC ID does not fit an IOAPIC destination; IRQ 1 not routed",
                    arch::LapicCurrentId());
        return;
    }
    arch::IoApicRoute(gsi, kKbdVector, bsp_id, kKbdIsaIrq);

    duetos::core::LogWithValue(duetos::core::LogLevel::Info, "drivers/ps2kbd", "routed isa_irq", kKbdIsaIrq);
    duetos::core::LogWithValue(duetos::core::LogLevel::Info, "drivers/ps2kbd", "  gsi", gsi);
    duetos::core::LogWithValue(duetos::core::LogLevel::Info, "drivers/ps2kbd", "  vector", kKbdVector);
    duetos::core::LogWithValue(duetos::core::LogLevel::Info, "drivers/ps2kbd", "  lapic_id", bsp_id);
}

u8 Ps2KeyboardRead()
{
    arch::Cli();
    // Block until EITHER the scancode ring or the injection ring
    // has something. Scancode set 1 never encodes a make byte of
    // 0, so we can use 0 as a sentinel meaning "woke up for an
    // injected event; no scancode to return" — ReadEvent handles
    // the sentinel by looping back to the inject-ring drain.
    while (g_ring_head == g_ring_tail && InjectRingEmpty())
    {
        if (g_reader_wake_tick != 0)
        {
            const u64 now = duetos::sched::SchedNowTicks();
            if (now < g_reader_wake_tick)
            {
                (void)duetos::sched::WaitQueueBlockTimeout(&g_readers, g_reader_wake_tick - now);
                continue;
            }
            g_reader_wake_tick = 0;
            KeyEvent wake{};
            wake.code = kKeyNone;
            wake.source = kKeySourceInternal;
            KeyboardInjectEvent(wake);
            continue;
        }
        duetos::sched::WaitQueueBlock(&g_readers);
        // When we come back, interrupts are still disabled (we never
        // Sti'd), and a byte MAY be available. Could also have been a
        // spurious wake once we add broadcast-wake primitives, so
        // re-check the condition.
    }
    if (g_ring_head == g_ring_tail)
    {
        arch::Sti();
        return 0; // sentinel: injection pending, no scancode
    }
    const u8 byte = g_ring[g_ring_tail & kRingMask];
    ++g_ring_tail;
    arch::Sti();
    return byte;
}

char Ps2KeyboardReadChar()
{
    // Drain raw scan codes until one resolves to a printable
    // character; modifier transitions, releases, and unmapped keys
    // loop back to the next byte rather than being returned as 0.
    // This keeps the caller loop simple: a non-zero return is
    // always a real keypress.
    for (;;)
    {
        const u8 sc = Ps2KeyboardRead();

        if (sc == kScanExtendedPrefix)
        {
            g_extended_pending = true;
            continue;
        }

        const bool released = (sc & kScanBreakBit) != 0;
        const u8 code = static_cast<u8>(sc & ~kScanBreakBit);

        if (g_extended_pending)
        {
            // Extended keys (arrows, right-side modifiers, multimedia)
            // don't map into the ASCII keymap today. Consume and skip.
            g_extended_pending = false;
            continue;
        }

        // Modifier updates happen on BOTH press and release for shift,
        // but only on press for caps lock (it toggles a latch).
        if (code == kScanLShift || code == kScanRShift)
        {
            g_mods.Set(code == kScanLShift ? kPs2ModLShift : kPs2ModRShift, !released);
            continue;
        }
        if (code == kScanCapsLock)
        {
            if (!released)
            {
                g_capslock_on = !g_capslock_on;
            }
            continue;
        }

        if (released)
        {
            continue; // only emit ASCII on press edges
        }
        if (code >= kKeymapSize)
        {
            continue; // outside our mapped range (F1..F12 etc.)
        }

        const char lower = g_keymap_lower[code];
        if (lower == 0)
        {
            continue; // explicitly-unmapped slot
        }

        // Letters toggle on (shift XOR capslock); everything else
        // respects shift alone. Caps Lock on a digit or punctuation
        // key does NOT shift it — matches standard PC behaviour.
        const bool is_letter = (lower >= 'a' && lower <= 'z');
        const bool use_upper = is_letter ? (g_mods.Shift() != g_capslock_on) : g_mods.Shift();
        const char resolved = use_upper ? g_keymap_upper[code] : lower;

        // Upper half of a letter keymap is always populated when the
        // lower half is; any 0 here would be a keymap table bug.
        KASSERT(resolved != 0, "drivers/ps2kbd", "keymap inconsistency");
        return resolved;
    }
}

char Ps2KeyboardTryReadChar()
{
    // Non-blocking single-step of the scan-code decoder. If the
    // ring is empty, return 0 without touching state. If a byte
    // is pending but it's a modifier / release / unmapped key,
    // consume it and still return 0 — the caller's next poll will
    // try the following byte. Only a genuine printable keypress
    // returns a non-zero char.
    if (g_ring_head == g_ring_tail)
    {
        return 0;
    }
    const u8 sc = g_ring[g_ring_tail & kRingMask];
    ++g_ring_tail;

    if (sc == kScanExtendedPrefix)
    {
        g_extended_pending = true;
        return 0;
    }
    const bool released = (sc & kScanBreakBit) != 0;
    const u8 code = static_cast<u8>(sc & ~kScanBreakBit);
    if (g_extended_pending)
    {
        g_extended_pending = false;
        return 0;
    }
    if (code == kScanLShift || code == kScanRShift)
    {
        g_mods.Set(code == kScanLShift ? kPs2ModLShift : kPs2ModRShift, !released);
        return 0;
    }
    if (code == kScanCapsLock)
    {
        if (!released)
            g_capslock_on = !g_capslock_on;
        return 0;
    }
    if (released || code >= kKeymapSize)
    {
        return 0;
    }
    const char lower = g_keymap_lower[code];
    if (lower == 0)
    {
        return 0;
    }
    const bool is_letter = (lower >= 'a' && lower <= 'z');
    const bool use_upper = is_letter ? (g_mods.Shift() != g_capslock_on) : g_mods.Shift();
    const char resolved = use_upper ? g_keymap_upper[code] : lower;
    return resolved;
}

bool Ps2KeyboardRawPending()
{
    return g_ring_head != g_ring_tail;
}

namespace
{

u8 CurrentModifiers()
{
    u8 m = 0;
    if (g_mods.Shift())
        m |= kKeyModShift;
    if (g_mods.Ctrl())
        m |= kKeyModCtrl;
    if (g_mods.Alt())
        m |= kKeyModAlt;
    if (g_mods.Meta())
        m |= kKeyModMeta;
    if (g_capslock_on)
        m |= kKeyModCapsLock;
    return m;
}

u16 TranslateExtendedScan(u8 code)
{
    switch (code)
    {
    case kScanExtArrowUp:
        return kKeyArrowUp;
    case kScanExtArrowDown:
        return kKeyArrowDown;
    case kScanExtArrowLeft:
        return kKeyArrowLeft;
    case kScanExtArrowRight:
        return kKeyArrowRight;
    case kScanExtHome:
        return kKeyHome;
    case kScanExtEnd:
        return kKeyEnd;
    case kScanExtPageUp:
        return kKeyPageUp;
    case kScanExtPageDown:
        return kKeyPageDown;
    case kScanExtInsert:
        return kKeyInsert;
    case kScanExtDelete:
        return kKeyDelete;
    default:
        return kKeyNone;
    }
}

u16 TranslateFKey(u8 code)
{
    if (code >= kScanF1 && code <= kScanF10)
    {
        return static_cast<u16>(kKeyF1 + (code - kScanF1));
    }
    if (code == kScanF11)
        return kKeyF11;
    if (code == kScanF12)
        return kKeyF12;
    return kKeyNone;
}

} // namespace

KeyEvent Ps2KeyboardReadEvent()
{
    if (g_unread_pending)
    {
        // As it was read before, so not through the key filter again.
        g_unread_pending = false;
        return g_unread_event;
    }
    for (;;)
    {
        // Injected events (USB / Bluetooth HID, virtio-input, remote
        // injectors) and PS/2 scan codes are served in turn: after an
        // injected event, a waiting scan-code byte goes first. Each PS/2
        // byte therefore waits for at most one injected event, however
        // fast an injector refills its ring. Check under Cli so an
        // IRQ-time producer doesn't race the head/tail read.
        {
            arch::Cli();
            const bool ps2_turn = g_inject_served_last && g_ring_head != g_ring_tail;
            KeyEvent injected{};
            const bool got = !ps2_turn && InjectRingPop(&injected);
            arch::Sti();
            if (got)
            {
                g_inject_served_last = true;
                return g_sak.Apply(injected);
            }
        }
        g_inject_served_last = false;

        const u8 sc = Ps2KeyboardRead();
        if (sc == 0)
        {
            // Woke up because an injected event landed after we
            // released the lock above. Loop back to drain it.
            continue;
        }

        if (sc == kScanExtendedPrefix)
        {
            g_extended_pending = true;
            continue;
        }

        const bool released = (sc & kScanBreakBit) != 0;
        const u8 code = static_cast<u8>(sc & ~kScanBreakBit);

        KeyEvent ev{};
        ev.is_release = released;

        if (g_extended_pending)
        {
            g_extended_pending = false;

            // Extended modifier variants: RCtrl / RAlt / Meta.
            if (code == kScanExtRCtrl)
            {
                g_mods.Set(kPs2ModRCtrl, !released);
                ev.code = kKeyNone;
                ev.modifiers = CurrentModifiers();
                // Through the filter: Ctrl or Alt going up ends a Secure Attention
                // chord whose Delete release was lost.
                return g_sak.Apply(ev);
            }
            if (code == kScanExtRAlt)
            {
                g_mods.Set(kPs2ModRAlt, !released);
                ev.code = kKeyNone;
                ev.modifiers = CurrentModifiers();
                return g_sak.Apply(ev);
            }
            if (code == kScanExtMetaLeft || code == kScanExtMetaRight)
            {
                g_mods.Set(code == kScanExtMetaLeft ? kPs2ModLMeta : kPs2ModRMeta, !released);
                ev.code = kKeyNone;
                ev.modifiers = CurrentModifiers();
                return ev;
            }

            const u16 extended = TranslateExtendedScan(code);
            if (extended == kKeyNone)
            {
                continue; // unmapped extended key — drop
            }
            ev.code = extended;
            ev.modifiers = CurrentModifiers();
            // Ctrl+Alt+Del is the Secure Attention Key, never a Delete key.
            return g_sak.Apply(ev);
        }

        // Non-extended modifiers.
        if (code == kScanLShift || code == kScanRShift)
        {
            g_mods.Set(code == kScanLShift ? kPs2ModLShift : kPs2ModRShift, !released);
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers();
            return ev;
        }
        if (code == kScanLCtrl)
        {
            g_mods.Set(kPs2ModLCtrl, !released);
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers();
            return g_sak.Apply(ev);
        }
        if (code == kScanLAlt)
        {
            g_mods.Set(kPs2ModLAlt, !released);
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers();
            return g_sak.Apply(ev);
        }
        if (code == kScanCapsLock)
        {
            if (!released)
            {
                g_capslock_on = !g_capslock_on;
            }
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers();
            return ev;
        }

        // Named non-ASCII keys first so they don't slip past into
        // the printable-ASCII path below.
        if (code == kScanEscape)
        {
            ev.code = kKeyEsc;
            ev.modifiers = CurrentModifiers();
            return ev;
        }
        if (code == kScanBackspace)
        {
            ev.code = kKeyBackspace;
            ev.modifiers = CurrentModifiers();
            return ev;
        }
        if (code == kScanTab)
        {
            ev.code = kKeyTab;
            ev.modifiers = CurrentModifiers();
            return ev;
        }
        if (code == kScanEnter)
        {
            ev.code = kKeyEnter;
            ev.modifiers = CurrentModifiers();
            return ev;
        }

        const u16 fkey = TranslateFKey(code);
        if (fkey != kKeyNone)
        {
            ev.code = fkey;
            ev.modifiers = CurrentModifiers();
            return ev;
        }

        // Keypad Del: the Secure Attention chord with Ctrl+Alt held (and the
        // release that ends it); otherwise it stays unmapped and is dropped
        // below.
        if (code == kScanKeypadDel && (released ? g_sak.SwallowsDeleteRelease() : (g_mods.Ctrl() && g_mods.Alt())))
        {
            ev.code = kKeyDelete;
            ev.modifiers = CurrentModifiers();
            return g_sak.Apply(ev);
        }

        // Printable-ASCII fall-through via the existing US QWERTY
        // keymap. Use the same shift / caps-lock logic as
        // Ps2KeyboardReadChar so the two APIs stay consistent
        // when fed the same physical keypresses.
        if (code < kKeymapSize)
        {
            const char lower = g_keymap_lower[code];
            if (lower != 0)
            {
                const bool is_letter = (lower >= 'a' && lower <= 'z');
                const bool use_upper = is_letter ? (g_mods.Shift() != g_capslock_on) : g_mods.Shift();
                const char resolved = use_upper ? g_keymap_upper[code] : lower;
                ev.code = static_cast<u16>(resolved);
                ev.modifiers = CurrentModifiers();
                return ev;
            }
        }

        // Unmapped — loop for the next scan code rather than
        // surfacing a zero-code event. Keeps the stream clean
        // for callers that don't want to filter kKeyNone on
        // every edge.
        continue;
    }
}

Ps2Stats Ps2KeyboardStats()
{
    return Ps2Stats{
        .irqs_seen = g_irqs_seen,
        .bytes_buffered = g_bytes_buffered,
        .bytes_dropped = g_bytes_dropped,
    };
}

void KeyboardInjectEvent(const KeyEvent& ev)
{
    {
        sync::SpinLockGuard guard{g_inject_lock};
        // Full-ring policy: drop the oldest event so the newest
        // always lands. The HID keyboard's state-diff path relies on
        // every press/release edge making it through; losing the
        // freshest edge (typical "drop newest" policy) would leave a
        // key permanently stuck down from the reader's perspective.
        if (g_inject_head - g_inject_tail >= kInjectRingSize)
        {
            ++g_inject_tail;
        }
        g_inject_ring[g_inject_head & kInjectRingMask] = ev;
        ++g_inject_head;
    }
    // Only the machine's own devices count as user activity: a drsh desktop
    // client must not hold off the idle auto-lock of the local session.
    if (ev.source == InputSource::Local)
    {
        duetos::core::InputActivityStamp();
    }
    duetos::sched::WaitQueueWakeOne(&g_readers);
}

void KeyboardUnreadEvent(const KeyEvent& ev)
{
    g_unread_event = ev;
    g_unread_pending = true;
}

void KeyboardWakeReaderAfter(u64 ticks)
{
    g_reader_wake_tick = duetos::sched::SchedNowTicks() + ticks;
}

bool Ps2KeyboardSetLayout(KeyboardLayout layout)
{
    switch (layout)
    {
    case KeyboardLayout::US:
        g_keymap_lower = kKeymapLowerUS;
        g_keymap_upper = kKeymapUpperUS;
        g_layout_id = 0;
        return true;
    case KeyboardLayout::UK:
        g_keymap_lower = kKeymapLowerUK;
        g_keymap_upper = kKeymapUpperUK;
        g_layout_id = 1;
        return true;
    case KeyboardLayout::Dvorak:
        g_keymap_lower = kKeymapLowerDvorak;
        g_keymap_upper = kKeymapUpperDvorak;
        g_layout_id = 2;
        return true;
    case KeyboardLayout::DE:
        g_keymap_lower = kKeymapLowerDE;
        g_keymap_upper = kKeymapUpperDE;
        g_layout_id = 3;
        return true;
    case KeyboardLayout::FR:
        g_keymap_lower = kKeymapLowerFR;
        g_keymap_upper = kKeymapUpperFR;
        g_layout_id = 4;
        return true;
    case KeyboardLayout::Colemak:
        g_keymap_lower = kKeymapLowerColemak;
        g_keymap_upper = kKeymapUpperColemak;
        g_layout_id = 5;
        return true;
    default:
        return false;
    }
}

bool Ps2KeyboardLayoutMaps(KeyboardLayout layout, const char** lower_out, const char** upper_out)
{
    const char* lower = nullptr;
    const char* upper = nullptr;
    switch (layout)
    {
    case KeyboardLayout::US:
        lower = kKeymapLowerUS;
        upper = kKeymapUpperUS;
        break;
    case KeyboardLayout::UK:
        lower = kKeymapLowerUK;
        upper = kKeymapUpperUK;
        break;
    case KeyboardLayout::Dvorak:
        lower = kKeymapLowerDvorak;
        upper = kKeymapUpperDvorak;
        break;
    case KeyboardLayout::DE:
        lower = kKeymapLowerDE;
        upper = kKeymapUpperDE;
        break;
    case KeyboardLayout::FR:
        lower = kKeymapLowerFR;
        upper = kKeymapUpperFR;
        break;
    case KeyboardLayout::Colemak:
        lower = kKeymapLowerColemak;
        upper = kKeymapUpperColemak;
        break;
    default:
        return false;
    }
    if (lower_out != nullptr)
        *lower_out = lower;
    if (upper_out != nullptr)
        *upper_out = upper;
    return true;
}

const char* Ps2KeyboardActiveLowerMap()
{
    return g_keymap_lower;
}

const char* Ps2KeyboardActiveUpperMap()
{
    return g_keymap_upper;
}

KeyboardLayout Ps2KeyboardLayout()
{
    switch (g_layout_id)
    {
    case 1:
        return KeyboardLayout::UK;
    case 2:
        return KeyboardLayout::Dvorak;
    case 3:
        return KeyboardLayout::DE;
    case 4:
        return KeyboardLayout::FR;
    case 5:
        return KeyboardLayout::Colemak;
    case 0:
    default:
        return KeyboardLayout::US;
    }
}

bool Ps2KeyboardSetTypematic(u8 rate_idx, u8 delay_idx)
{
    // Encoding (Intel 8042 spec):
    //   bit 7    : reserved (0)
    //   bits 6-5 : delay (00=250ms, 01=500ms, 10=750ms, 11=1000ms)
    //   bits 4-0 : rate index (0..31)
    if (rate_idx > 31 || delay_idx > 3)
        return false;
    const u8 encoded = static_cast<u8>(((delay_idx & 0x3) << 5) | (rate_idx & 0x1F));
    if (!KbdSendAndAck(0xF3))
        return false;
    if (!KbdSendAndAck(encoded))
        return false;
    return true;
}

::duetos::core::Result<void> Ps2KeyboardShutdown()
{
    if (!s_kbd_initialised)
        return {};
    const u32 gsi = acpi::IsaIrqToGsi(kKbdIsaIrq);
    arch::IoApicMask(gsi);
    arch::Cli();
    g_ring_head = 0;
    g_ring_tail = 0;
    arch::Sti();
    s_kbd_initialised = false;
    return {};
}

namespace
{

::duetos::core::Result<void> RegisterInputModule()
{
    ::duetos::security::RegisterDriverDomain(
        "drivers/input",
        []() -> ::duetos::core::Result<void>
        {
            Ps2KeyboardInit();
            Ps2MouseInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            auto mouse_res = Ps2MouseShutdown();
            if (!mouse_res.has_value())
                return mouse_res;
            return Ps2KeyboardShutdown();
        });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/input.module", RegisterInputModule)

} // namespace duetos::drivers::input
