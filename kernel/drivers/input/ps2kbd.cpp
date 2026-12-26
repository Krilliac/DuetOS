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
 *   path short. Layout tables live in keymaps.cpp.
 */

#include "drivers/input/ps2kbd.h"

#include "drivers/input/caps_lock.h"
#include "drivers/input/held_keys.h"
#include "drivers/input/keyboard_leds.h"
#include "drivers/input/keymaps.h"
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
#include "cpu/percpu.h"
#include "drivers/input/ps2mouse.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "security/driver_domain.h"
#include "security/login.h"
#include "time/timekeeper.h"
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

// Scan code set 1. The rest is further down, with the decoder.
constexpr u8 kScanExtendedPrefix = 0xE0;
constexpr u8 kScanBreakBit = 0x80;
constexpr u8 kScanLShift = 0x2A;
constexpr u8 kScanRShift = 0x36;
constexpr u8 kScanCapsLock = 0x3A;

// Power-of-two ring buffer; head moves on push (IRQ context), tail on
// pop (task context, RingPop). The handler and the consumers usually run on
// two CPUs: each side alone writes its own cursor, stores it with release
// after the slot, and loads the other one with acquire. The handler takes no
// lock; the consumers take g_ring_pop_lock among themselves.
constexpr u64 kRingSize = 64;
constexpr u64 kRingMask = kRingSize - 1;
static_assert((kRingSize & kRingMask) == 0, "ring size must be power of two");

constinit u8 g_ring[kRingSize] = {};
// Raised by WakeReader: by every producer (IrqHandler, KeyboardInjectEvent)
// after its event is in a ring, and at the end of a prompt's capture. The
// reader notes it before it looks at the rings, so an event that comes while
// it goes to sleep is seen (WaitQueueBlockIfSequenceUnchanged) instead of
// waiting for the next key.
constinit u64 g_event_seq = 0;
constinit u64 g_ring_head = 0; // write cursor (IRQ)
constinit u64 g_ring_tail = 0; // read cursor (task)

// Two tasks may pop: the keyboard reader, and the image guard's prompt on
// whatever task loads the image. If both took the last byte, the tail would
// pass the head and the ring would count as full for good. Leaf lock.
constinit sync::SpinLock g_ring_pop_lock{};
constinit bool g_ring_captured = false; // the reader gets nothing (Ps2KeyboardCaptureBegin)

// The keys that are down as far as the reader knows, one bit per scan code
// (from 0x80 on: after the 0xE0 prefix). Guarded by g_ring_pop_lock.
constinit u64 g_reader_keys[4] = {};
constinit bool g_popped_prefix = false;

// Shift / Ctrl / Alt / Meta, one bit per PHYSICAL key (ps2_modifiers.h): a
// modifier is held while either of its keys is down, so releasing the left key
// with the right one still held keeps it (B43). Physical state of the keyboard,
// not of one consumer, and so guarded by g_ring_pop_lock: RingPop alone updates
// it, in the hold that takes the byte, and the decoders use the copy they get
// with the byte. A decoder that updated it after its pop could undo what the
// other consumer popped since.
constinit Ps2ModifierState g_mods{};

// A reset keyboard never sends the releases of the keys that were down. Every
// bring-up records in g_reset_at where its bytes start in the scan-code ring.
// g_keys_reset is RingPop's: the position up to which it has dealt with that
// in the state above (the reader's own part is g_reset_done).
constinit u64 g_reset_at = 0;
constinit u64 g_keys_reset = 0;

// A byte from the ring with what the keyboard's state made of it.
struct ScanCode
{
    u8 byte;
    bool extended;         // it follows the 0xE0 prefix
    bool let_go;           // it releases a key that the reader saw go down
    Ps2ModifierState mods; // the modifiers that are down, this byte included
    u64 end;               // the ring position after it
};
// The one the reader took last. Reader task only.
constinit ScanCode g_read{};

bool RingPop(ScanCode* out, bool reader)
{
    sync::SpinLockGuard guard{g_ring_pop_lock};
    if (__atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) == g_ring_tail || (reader && g_ring_captured))
        return false;
    const u8 byte = g_ring[g_ring_tail & kRingMask];
    const u64 reset_at = __atomic_load_n(&g_reset_at, __ATOMIC_ACQUIRE);
    if (reset_at != g_keys_reset && g_ring_tail >= reset_at)
    {
        for (u64& keys : g_reader_keys)
            keys = 0;
        g_popped_prefix = false;
        g_mods = {};
        g_keys_reset = reset_at;
    }
    *out = {.byte = byte, .extended = g_popped_prefix, .let_go = false, .mods = {}, .end = g_ring_tail + 1};
    g_popped_prefix = byte == kScanExtendedPrefix;
    if (!g_popped_prefix)
    {
        const u8 code = static_cast<u8>(byte & ~kScanBreakBit);
        const u8 key = static_cast<u8>(code | (out->extended ? 0x80 : 0));
        u64& keys = g_reader_keys[key >> 6];
        const u64 bit = 1ULL << (key & 63);
        const bool up = (byte & kScanBreakBit) != 0;
        out->let_go = up && (keys & bit) != 0;
        if (up)
            keys &= ~bit;
        else if (reader)
            keys |= bit;
        g_mods.Track(code, out->extended, !up);
    }
    out->mods = g_mods;
    __atomic_store_n(&g_ring_tail, g_ring_tail + 1, __ATOMIC_RELEASE);
    return true;
}

// Whether a scan code waits for the reader; none does while a prompt has the
// keys.
bool ReaderHasScanCode()
{
    sync::SpinLockGuard guard{g_ring_pop_lock};
    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;
}

constinit duetos::sched::WaitQueue g_readers{};

void WakeReader()
{
    __atomic_fetch_add(&g_event_seq, 1, __ATOMIC_RELEASE);
    duetos::sched::WaitQueueWakeOne(&g_readers);
}

// Lifetime stats — saturating per class BB. Note g_ring_head and
// g_ring_tail above STAY plain u64: they're indexed with
// `& kRingMask`, and `head - tail` is the live-count read; both
// patterns require modular u64 arithmetic that SatU64 would break.
constinit util::SatU64 g_irqs_seen = 0;
constinit util::SatU64 g_bytes_buffered = 0;
constinit util::SatU64 g_bytes_dropped = 0;
// Key events KeyboardLookAhead had no room for; reported with the dropped
// scan codes. Reader task only.
constinit u64 g_ahead_dropped = 0;

// One command byte to the keyboard while its interrupt is live: KbdCommand
// (task) raises g_command_waiting, IrqHandler hands it the acknowledgement
// and keeps every other byte in the ring. 0 = no answer yet.
constinit bool g_command_waiting = false;
constinit u8 g_command_reply = 0;
constexpr u8 kKbdAck = 0xFA;
constexpr u8 kKbdResend = 0xFE;

// The keyboard, the mouse and the controller answer through one data port, and
// their start-up polls it: a byte sent to the keyboard meanwhile puts its
// acknowledgement where the mouse's answer is expected. Held by whoever talks
// to the controller while the system runs: a restart, shutdown or sleep of the
// two drivers, and the "kbd-cmd" task for one whole command, so that none is
// cut off between its two bytes. A sleep holds it from the prepare step to the
// resume, while later participants (disks, network) take their own lifecycle
// locks: nobody may ask for this one while holding one of those.
constinit sched::Mutex g_controller_mutex{
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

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

// KeyboardLookAhead: events it took off the two rings for Ps2KeyboardReadEvent
// to return, oldest first. The last place is kept for a Ctrl+Alt+Del, which is
// always the last one in (the look ends there). Reader task only.
constexpr u32 kAheadSize = 128;
constinit KeyEvent g_ahead[kAheadSize] = {};
constinit u32 g_ahead_first = 0;
constinit u32 g_ahead_count = 0;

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
// Scope:
//   - Layout tables and the lower / upper / AltGr choice: keymaps.h.
//   - Tracks LShift / RShift (press + release) and Caps Lock (toggle
//     on press, ignore release). Letters XOR shift and capslock;
//     number-row and symbols only respect shift.
//   - Ignores Ctrl, Alt, Meta, F-keys, numpad, arrows, and every
//     other 0xE0-prefixed key — returns 0 so the caller can re-poll.
//   - Returns a non-zero ASCII byte per resolved keypress; returns
//     nothing (blocks) on pure modifier transitions or releases.
// ---------------------------------------------------------------------------

// Active layout (keymaps.h): one pointer, so a layout switch on another CPU
// is seen whole. Swappable at runtime via Ps2KeyboardSetLayout.
constinit const Keymap* g_keymap = &kKeymapDefault;

// By scan code, with bit 7 for the keys after the 0xE0 prefix. Guarded by
// g_ring_pop_lock: a prompt forgets the keys that go up there (LetGoForReader).
constinit HeldKeys g_held_keys{};

// The reader task still decodes the bytes before g_reset_at, typed before the
// reset, and releases what is held before the first byte after them.
// g_reset_done is the reader's: the position it has dealt with. g_scan_again
// too: the scan code (0 = none) that waits for those releases.
// GAP: a second bring-up before the reader is past the first one's position
// replaces it, so keys typed between the two are decoded with the older state
// - revisit if resets can follow each other that closely.
constinit u64 g_reset_done = 0;
constinit u8 g_scan_again = 0;

// Secure Attention Key reservation (secure_attention_key.h): every KeyEvent
// Ps2KeyboardReadEvent returns that can be a Delete key goes through this
// filter, whichever device produced it. Reader task only.
constinit SakFilter g_sak{};

// Ps2KeyboardReadEvent took its last item from the inject ring. While the
// PS/2 scan-code ring holds bytes the next item is then a scan-code byte,
// so a flood of injected events cannot hold off the PS/2 keyboard (and its
// Ctrl+Alt+Del). Reader task only.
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

// The self-test result a keyboard sends after the 0xFF reset. It takes most of
// a second on real hardware and is instant in QEMU. A time limit, not a poll
// count: one port read is a microsecond on hardware and ten or more in a VM.
bool WaitDeviceSelfTest()
{
    constexpr u64 kSelfTestLimitNs = 2'000'000'000;
    const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(kSelfTestLimitNs);
    while ((Inb(kStatusPort) & kStatusOutputFull) == 0)
    {
        if (time::SpinDeadlineExpired(deadline))
            return false;
    }
    const u8 st = Inb(kDataPort);
    if (st != 0xAA)
        core::LogWithValue(core::LogLevel::Warn, "drivers/ps2kbd", "device self-test unexpected response", st);
    return true;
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
    // the port stays usable. No result after the ACK can mean that
    // the keyboard was waiting for the second byte of a command
    // that was cut off and took 0xFF for it: ask once more.
    for (u32 attempt = 0; attempt < 2; ++attempt)
    {
        if (!KbdSendAndAck(0xFF))
        {
            KLOG_WARN("drivers/ps2kbd", "device RESET (0xFF) not ACKed — likely USB-legacy emulator; continuing");
            break;
        }
        if (WaitDeviceSelfTest())
            break;
        KLOG_WARN_V("drivers/ps2kbd", "no self-test result after device RESET, attempt", attempt + 1);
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

        // The answer to a command in flight; without one these values are
        // the release codes of two rare keys and stay in the ring.
        if ((byte == kKbdAck || byte == kKbdResend) && __atomic_exchange_n(&g_command_waiting, false, __ATOMIC_ACQ_REL))
        {
            __atomic_store_n(&g_command_reply, byte, __ATOMIC_RELEASE);
            continue;
        }

        // Ring is full iff (head - tail) == size. In that case the
        // Drop the incoming byte rather than advancing tail: the IRQ is
        // the sole producer and writes only the head. The tail belongs to
        // the consumers (the reader task and the image guard's prompt),
        // which g_ring_pop_lock serialises; this handler does not take
        // that lock, so advancing the tail here would race them.
        if (g_ring_head - __atomic_load_n(&g_ring_tail, __ATOMIC_ACQUIRE) >= kRingSize)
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
        __atomic_store_n(&g_ring_head, g_ring_head + 1, __ATOMIC_RELEASE);
        ++g_bytes_buffered;
    }

    // Wake any reader parked on the queue. WaitQueueWakeOne sets
    // need_resched, so the IRQ dispatcher will Schedule() after EOI.
    WakeReader();
}

} // namespace

// Set by Ps2KeyboardInit, cleared by Ps2InputResume and
// Ps2KeyboardShutdown. At namespace scope rather than function-local so
// both can reset it.
static constinit bool s_kbd_initialised = false;

namespace
{

// Keeps the task on this CPU. Ps2KeyboardInit routes IRQ 1 to the CPU it runs
// on, and Ps2MouseInit holds IRQ 1 off with a local Cli: on two CPUs the
// keyboard's handler would take the mouse's answers.
class StayOnThisCpu
{
  public:
    StayOnThisCpu() : m_task(sched::CurrentTask()), m_mask(sched::SchedGetAffinityMask(m_task))
    {
        constexpr u64 kRflagsIf = 1ULL << 9;
        const bool irqs_were_on = (arch::ReadRflags() & kRflagsIf) != 0;
        arch::Cli(); // no move between reading the CPU and pinning to it
        (void)sched::SchedSetAffinity(m_task, cpu::CurrentCpuIdOrBsp());
        if (irqs_were_on)
            arch::Sti();
    }
    ~StayOnThisCpu() { (void)sched::SchedSetAffinityMask(m_task, m_mask); }
    StayOnThisCpu(const StayOnThisCpu&) = delete;
    StayOnThisCpu& operator=(const StayOnThisCpu&) = delete;

  private:
    sched::Task* m_task;
    u32 m_mask;
};

} // namespace

void Ps2InputSuspend()
{
    sched::MutexLock(&g_controller_mutex);
}

void Ps2InputResume()
{
    const bool running = s_kbd_initialised; // false: the module was stopped
    if (running)
    {
        // Re-entry after a sleep. After S3 the controller lost power and
        // IoApicInit has already rebuilt an all-masked redirection table, so
        // the full bring-up has to run again — this is not the accidental
        // second init the guard exists to catch. After S0ix or a refused
        // suspend both routes are still live: mask them, or a handler takes
        // the answers ControllerInit polls for.
        const StayOnThisCpu pin;
        (void)Ps2MouseShutdown();
        arch::IoApicMask(acpi::IsaIrqToGsi(kKbdIsaIrq));
        s_kbd_initialised = false;
        Ps2KeyboardInit();
        Ps2MouseInit();
    }
    sched::MutexUnlock(&g_controller_mutex);
    if (running)
        KeyboardPs2WasReset();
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
    // Ps2InputResume, which clears the flag deliberately.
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

    // IRQ 1 is still masked: what the ring holds was typed before this reset,
    // what follows the route below comes from the reset keyboard.
    __atomic_store_n(&g_reset_at, __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);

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
    // Block until EITHER the scancode ring or the injection ring
    // has something. Scancode set 1 never encodes a make byte of
    // 0, so we can use 0 as a sentinel meaning "woke up for an
    // injected event; no scancode to return" — ReadEvent handles
    // the sentinel by looping back to the inject-ring drain.
    for (;;)
    {
        // Before the look at the rings. Masking interrupts here would only
        // hold off a producer on this CPU, and most of them run on others.
        const u64 observed_seq = __atomic_load_n(&g_event_seq, __ATOMIC_ACQUIRE);
        if (RingPop(&g_read, true))
            return g_read.byte;
        {
            sync::SpinLockGuard guard{g_inject_lock};
            if (!InjectRingEmpty())
                return 0; // sentinel: injection pending, no scancode
        }
        if (g_reader_wake_tick != 0)
        {
            const u64 now = duetos::sched::SchedNowTicks();
            if (now < g_reader_wake_tick)
            {
                (void)duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeout(&g_readers, &g_event_seq, observed_seq,
                                                                              g_reader_wake_tick - now);
                continue;
            }
            g_reader_wake_tick = 0;
            KeyEvent wake{};
            wake.code = kKeyNone;
            wake.source = kKeySourceInternal;
            KeyboardInjectEvent(wake);
            continue;
        }
        (void)duetos::sched::WaitQueueBlockIfSequenceUnchanged(&g_readers, &g_event_seq, observed_seq);
    }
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

        // Extended keys (arrows, right-side modifiers, multimedia)
        // don't map into the ASCII keymap today. Consume and skip.
        if (sc == kScanExtendedPrefix || g_read.extended)
        {
            continue;
        }

        const bool released = (sc & kScanBreakBit) != 0;
        const u8 code = static_cast<u8>(sc & ~kScanBreakBit);

        if (code == kScanLShift || code == kScanRShift)
        {
            continue; // RingPop has recorded it
        }
        // Only on press for caps lock (it toggles a latch).
        if (code == kScanCapsLock)
        {
            if (!released)
            {
                CapsLockToggle();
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

        const char resolved = KeymapGlyph(*g_keymap, code, g_read.mods.Shift(), g_read.mods.RightAlt(), CapsLockOn());
        if (resolved == 0)
        {
            continue; // no glyph at this level
        }
        return resolved;
    }
}

namespace
{

char DecodeAtPrompt(const ScanCode& sc)
{
    if (sc.byte == kScanExtendedPrefix || sc.extended)
    {
        return 0;
    }
    const bool released = (sc.byte & kScanBreakBit) != 0;
    const u8 code = static_cast<u8>(sc.byte & ~kScanBreakBit);
    if (code == kScanLCtrl || code == kScanLAlt || code == kScanLShift || code == kScanRShift)
    {
        return 0; // RingPop has recorded it, for the reader task too
    }
    if (code == kScanCapsLock)
    {
        if (!released)
            CapsLockToggle();
        return 0;
    }
    if (released || code >= kKeymapSize)
    {
        return 0;
    }
    return KeymapGlyph(*g_keymap, code, sc.mods.Shift(), sc.mods.RightAlt(), CapsLockOn());
}

void LetGoForReader(const ScanCode& sc);

} // namespace

char Ps2KeyboardTryReadChar()
{
    // Non-blocking single-step of the scan-code decoder. If the
    // ring is empty, return 0 without touching state. If a byte
    // is pending but it's a modifier / release / unmapped key,
    // consume it and still return 0 — the caller's next poll will
    // try the following byte. Only a genuine printable keypress
    // returns a non-zero char.
    ScanCode sc{};
    if (!RingPop(&sc, false))
    {
        return 0;
    }
    const char c = DecodeAtPrompt(sc);
    if (sc.let_go)
        LetGoForReader(sc);
    return c;
}

bool Ps2KeyboardRawPending()
{
    return __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != __atomic_load_n(&g_ring_tail, __ATOMIC_ACQUIRE);
}

void Ps2KeyboardCaptureBegin()
{
    sync::SpinLockGuard guard{g_ring_pop_lock};
    g_ring_captured = true;
}

void Ps2KeyboardCaptureEnd()
{
    // What is left was typed at the prompt: drop it, but not the releases of
    // the reader's keys nor a Caps Lock.
    while (Ps2KeyboardRawPending())
        (void)Ps2KeyboardTryReadChar();
    {
        sync::SpinLockGuard guard{g_ring_pop_lock};
        g_ring_captured = false;
    }
    WakeReader(); // a byte may have come in since
}

namespace
{

// The KeyEvent mask. Left and right are one modifier there, as on Windows and
// Linux; Meta is either Windows key.
u8 CurrentModifiers(const Ps2ModifierState& mods)
{
    u8 m = 0;
    if (mods.Shift())
        m |= kKeyModShift;
    if (mods.Ctrl())
        m |= kKeyModCtrl;
    // Right Alt is AltGr on a layout with a third level: it picks a glyph and
    // is not the Alt modifier, so Alt shortcuts stay on the left key.
    if (mods.LeftAlt() || (mods.RightAlt() && g_keymap->altgr == nullptr))
        m |= kKeyModAlt;
    if (mods.Meta())
        m |= kKeyModMeta;
    if (CapsLockOn())
        m |= kKeyModCapsLock;
    return m;
}

// Modifiers of a Delete key. Either Alt key completes the Secure Attention
// chord on every layout, AltGr included.
u8 DeleteModifiers(const Ps2ModifierState& mods)
{
    return static_cast<u8>(CurrentModifiers(mods) | (mods.Alt() ? kKeyModAlt : 0));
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

// The next scan code, or 0 when none waits.
u8 TryReadScanCode()
{
    return RingPop(&g_read, true) ? g_read.byte : u8(0);
}

// g_held_keys under its lock.
u16 HeldPress(u8 key, u16 code)
{
    Ps2ModifierState mods{};
    {
        sync::SpinLockGuard guard{g_ring_pop_lock};
        // Still down, or let go by a keyboard reset, which releases every key
        // that is remembered here.
        if ((g_reader_keys[key >> 6] & (1ULL << (key & 63))) != 0 || g_keys_reset >= g_read.end)
            return g_held_keys.Press(key, code);
        mods = g_mods;
    }
    // A prompt has taken the release since the pop. It could not know this
    // code, and no other release follows. Remembering the key now would turn
    // its next press into that release.
    KeyEvent up{};
    up.code = code;
    up.is_release = true;
    up.modifiers = CurrentModifiers(mods);
    KeyboardInjectEvent(up);
    return kKeyNone;
}

u16 HeldRelease(u8 key)
{
    sync::SpinLockGuard guard{g_ring_pop_lock};
    return g_held_keys.Release(key);
}

void HeldTrack(u8 key, u16 code, bool released)
{
    sync::SpinLockGuard guard{g_ring_pop_lock};
    g_held_keys.Track(key, code, released);
}

u16 HeldReleaseAny()
{
    sync::SpinLockGuard guard{g_ring_pop_lock};
    return g_held_keys.ReleaseAny();
}

// A key that was down when the prompt took the keyboard went up. The programs
// saw it go down, so they get the release, as they do from a USB keyboard
// (HidKeyboardDiffAndInject). What was pressed at the prompt stays there. The
// code is the one its press sent; a modifier has none, the event then carries
// the modifiers that are left.
void LetGoForReader(const ScanCode& sc)
{
    const u8 code = static_cast<u8>(sc.byte & ~kScanBreakBit);
    const bool extended = sc.extended;
    KeyEvent ev{};
    ev.is_release = true;
    ev.modifiers = CurrentModifiers(sc.mods);
    const u16 pressed = HeldRelease(static_cast<u8>(extended ? code | kScanBreakBit : code));
    if (pressed != kKeyNone)
        ev.code = pressed;
    else if (extended)
        ev.code = TranslateExtendedScan(code);
    else if (code == kScanEscape)
        ev.code = kKeyEsc;
    else if (code == kScanBackspace)
        ev.code = kKeyBackspace;
    else if (code == kScanTab)
        ev.code = kKeyTab;
    else if (code == kScanEnter)
        ev.code = kKeyEnter;
    else if (const u16 fkey = TranslateFKey(code); fkey != kKeyNone)
        ev.code = fkey;
    else
        ev.code = static_cast<u8>(KeymapGlyph(*g_keymap, code, sc.mods.Shift(), sc.mods.RightAlt(), CapsLockOn()));
    KeyboardInjectEvent(ev);
}

// The next event of the two rings. Waits for one, unless `empty` is given:
// then it is set when nothing (or only the first half of a key) waits.
KeyEvent ReadKeyRings(bool* empty)
{
    for (;;)
    {
        // Injected events (USB / Bluetooth HID, virtio-input, remote
        // injectors) and PS/2 scan codes are served in turn: after an
        // injected event, a waiting scan-code byte goes first. Each PS/2
        // byte therefore waits for at most one injected event, however
        // fast an injector refills its ring.
        {
            const bool ps2_turn = g_inject_served_last && ReaderHasScanCode();
            KeyEvent injected{};
            if (g_scan_again == 0 && !ps2_turn && InjectRingPop(&injected))
            {
                g_inject_served_last = true;
                return g_sak.Apply(injected);
            }
        }
        g_inject_served_last = false;

        u8 sc = g_scan_again;
        g_scan_again = 0;
        if (sc == 0)
            sc = empty != nullptr ? TryReadScanCode() : Ps2KeyboardRead();
        if (sc == 0)
        {
            if (empty != nullptr)
            {
                *empty = true;
                return KeyEvent{};
            }
            // Woke up because an injected event landed after we
            // released the lock above. Loop back to drain it.
            continue;
        }

        // This byte is from a reset keyboard: nothing more is decoded until
        // every held key is released, one per call. Looked at after the read,
        // because the reset can come while the reader sleeps.
        const u64 reset_at = __atomic_load_n(&g_reset_at, __ATOMIC_ACQUIRE);
        if (reset_at != g_reset_done && g_read.end > reset_at)
        {
            const u16 held = HeldReleaseAny();
            if (held != kKeyNone)
            {
                g_scan_again = sc;
                KeyEvent release{};
                release.code = held;
                release.is_release = true;
                release.modifiers = CurrentModifiers({}); // of the keys before the reset none is down
                return g_sak.Apply(release);
            }
            g_reset_done = reset_at;
        }

        if (sc == kScanExtendedPrefix)
            continue; // RingPop hands the key that follows out as `extended`

        const bool released = (sc & kScanBreakBit) != 0;
        const u8 code = static_cast<u8>(sc & ~kScanBreakBit);
        const Ps2ModifierState mods = g_read.mods; // of this byte, also when it waited in g_scan_again

        KeyEvent ev{};
        ev.is_release = released;

        if (g_read.extended)
        {
            // Extended modifier variants: RCtrl / RAlt / Meta.
            if (code == kScanExtRCtrl)
            {
                ev.code = kKeyNone;
                ev.modifiers = CurrentModifiers(mods);
                // Through the filter: Ctrl or Alt going up ends a Secure Attention
                // chord whose Delete release was lost.
                return g_sak.Apply(ev);
            }
            if (code == kScanExtRAlt)
            {
                ev.code = kKeyNone;
                ev.modifiers = CurrentModifiers(mods);
                return g_sak.Apply(ev);
            }
            if (code == kScanExtMetaLeft || code == kScanExtMetaRight)
            {
                ev.code = kKeyNone;
                ev.modifiers = CurrentModifiers(mods);
                return ev;
            }

            const u16 extended = TranslateExtendedScan(code);
            if (extended == kKeyNone)
            {
                continue; // unmapped extended key — drop
            }
            // Bit 7, which a key's own code never has, tells it from the keypad key with the same code.
            HeldTrack(static_cast<u8>(code | kScanBreakBit), extended, released);
            ev.code = extended;
            ev.modifiers = (extended == kKeyDelete) ? DeleteModifiers(mods) : CurrentModifiers(mods);
            // Ctrl+Alt+Del is the Secure Attention Key, never a Delete key.
            return g_sak.Apply(ev);
        }

        // Non-extended modifiers.
        if (code == kScanLShift || code == kScanRShift)
        {
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers(mods);
            return ev;
        }
        if (code == kScanLCtrl)
        {
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers(mods);
            return g_sak.Apply(ev);
        }
        if (code == kScanLAlt)
        {
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers(mods);
            return g_sak.Apply(ev);
        }
        if (code == kScanCapsLock)
        {
            if (!released)
            {
                CapsLockToggle();
            }
            ev.code = kKeyNone;
            ev.modifiers = CurrentModifiers(mods);
            return ev;
        }

        // Named non-ASCII keys first so they don't slip past into
        // the printable-ASCII path below.
        u16 named = TranslateFKey(code);
        if (code == kScanEscape)
            named = kKeyEsc;
        else if (code == kScanBackspace)
            named = kKeyBackspace;
        else if (code == kScanTab)
            named = kKeyTab;
        else if (code == kScanEnter)
            named = kKeyEnter;
        if (named != kKeyNone)
        {
            HeldTrack(code, named, released);
            ev.code = named;
            ev.modifiers = CurrentModifiers(mods);
            return ev;
        }

        // Keypad Del: the Secure Attention chord with Ctrl+Alt held (and the
        // release that ends it); otherwise it stays unmapped and is dropped
        // below.
        if (code == kScanKeypadDel && (released ? g_sak.SwallowsDeleteRelease() : (mods.Ctrl() && mods.Alt())))
        {
            ev.code = kKeyDelete;
            ev.modifiers = DeleteModifiers(mods);
            return g_sak.Apply(ev);
        }

        // Printable-ASCII fall-through via the active keymap. Use the same shift / caps-lock logic as
        // Ps2KeyboardReadChar so the two APIs stay consistent
        // when fed the same physical keypresses.
        const char glyph = KeymapGlyph(*g_keymap, code, mods.Shift(), mods.RightAlt(), CapsLockOn());
        u16 key = static_cast<u8>(glyph);
        if (released)
        {
            const u16 pressed = HeldRelease(code);
            key = pressed != kKeyNone ? pressed : key;
        }
        else if (key != kKeyNone)
        {
            const u16 other = HeldPress(code, key);
            if (other != kKeyNone)
            {
                key = other;
                ev.is_release = true;
            }
        }
        if (key != kKeyNone)
        {
            ev.code = key;
            ev.modifiers = CurrentModifiers(mods);
            return ev;
        }

        // Unmapped — loop for the next scan code rather than
        // surfacing a zero-code event. Keeps the stream clean
        // for callers that don't want to filter kKeyNone on
        // every edge.
        continue;
    }
}

} // namespace

KeyEvent Ps2KeyboardReadEvent()
{
    // Neither goes through the key filter again: both were read before.
    if (g_unread_pending)
    {
        g_unread_pending = false;
        return g_unread_event;
    }
    if (g_ahead_count != 0)
    {
        const KeyEvent ev = g_ahead[g_ahead_first];
        g_ahead_first = (g_ahead_first + 1) % kAheadSize;
        --g_ahead_count;
        return ev;
    }
    return ReadKeyRings(nullptr);
}

bool KeyboardLookAhead(bool (*wanted)(const KeyEvent&))
{
    // One a prompt of the same command gave back (KeyboardUnreadEvent).
    if (g_unread_pending && g_unread_event.code == kKeySecureAttention)
        return true;
    if (g_ahead_count != 0 && g_ahead[(g_ahead_first + g_ahead_count - 1) % kAheadSize].code == kKeySecureAttention)
        return true;
    // Two full rings at most, so a client that keeps sending keys cannot hold
    // the caller here.
    for (u64 i = 0; i < kRingSize + kInjectRingSize; ++i)
    {
        bool empty = false;
        const KeyEvent ev = ReadKeyRings(&empty);
        if (empty)
            return false;
        const bool secure_attention = ev.code == kKeySecureAttention;
        if (!secure_attention && wanted(ev))
            return true;
        if (g_ahead_count < kAheadSize - (secure_attention ? 0u : 1u))
        {
            g_ahead[(g_ahead_first + g_ahead_count) % kAheadSize] = ev;
            ++g_ahead_count;
        }
        else
        {
            // Lost, a release included: say so once and count every one.
            KLOG_ONCE_WARN("drivers/ps2kbd", "key look-ahead full: keys typed during this command are being lost");
            ++g_ahead_dropped;
        }
        if (secure_attention)
            return true;
    }
    return false;
}

Ps2Stats Ps2KeyboardStats()
{
    return Ps2Stats{
        .irqs_seen = g_irqs_seen,
        .bytes_buffered = g_bytes_buffered,
        .bytes_dropped = g_bytes_dropped + g_ahead_dropped,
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
    WakeReader();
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
    const Keymap* map = KeymapForLayout(layout);
    if (map == nullptr)
        return false;
    __atomic_store_n(&g_keymap, map, __ATOMIC_RELEASE);
    return true;
}

bool Ps2KeyboardLayoutMaps(KeyboardLayout layout, const char** lower_out, const char** upper_out,
                           const char** altgr_out)
{
    const Keymap* map = KeymapForLayout(layout);
    if (map == nullptr)
        return false;
    if (lower_out != nullptr)
        *lower_out = map->lower;
    if (upper_out != nullptr)
        *upper_out = map->upper;
    if (altgr_out != nullptr)
        *altgr_out = map->altgr;
    return true;
}

const Keymap& Ps2KeyboardActiveKeymap()
{
    return *__atomic_load_n(&g_keymap, __ATOMIC_ACQUIRE);
}

const char* Ps2KeyboardActiveLowerMap()
{
    return Ps2KeyboardActiveKeymap().lower;
}

const char* Ps2KeyboardActiveUpperMap()
{
    return Ps2KeyboardActiveKeymap().upper;
}

KeyboardLayout Ps2KeyboardLayout()
{
    return Ps2KeyboardActiveKeymap().layout;
}

namespace
{

// Send one byte to the running keyboard and wait for its answer. The wait
// sleeps and the interrupt handler sorts the bytes, so keys pressed meanwhile
// are not lost. A resend request repeats the byte, twice at most. Task context
// of the "kbd-cmd" task only: one command is in flight at a time. A machine
// without an 8042 reads 0xFF from the status port and fails the first check.
bool KbdCommand(u8 byte)
{
    constexpr u32 kAttempts = 3;
    constexpr u32 kWaitTicks = 5; // 100 Hz; the keyboard answers within 20 ms
    if (!s_kbd_initialised)
        return false;
    for (u32 attempt = 0; attempt < kAttempts; ++attempt)
    {
        for (u32 tick = 0; (Inb(kStatusPort) & kStatusInputFull) != 0; ++tick)
        {
            if (tick == kWaitTicks)
                return false;
            duetos::sched::SchedSleepTicks(1);
        }
        __atomic_store_n(&g_command_reply, u8(0), __ATOMIC_RELAXED);
        __atomic_store_n(&g_command_waiting, true, __ATOMIC_RELEASE);
        Outb(kDataPort, byte);
        u8 reply = 0;
        for (u32 tick = 0; tick < kWaitTicks && reply == 0; ++tick)
        {
            duetos::sched::SchedSleepTicks(1);
            reply = __atomic_load_n(&g_command_reply, __ATOMIC_ACQUIRE);
        }
        __atomic_store_n(&g_command_waiting, false, __ATOMIC_RELEASE);
        if (reply != kKbdResend)
            return reply == kKbdAck;
    }
    return false;
}

} // namespace

bool Ps2KeyboardSetTypematic(u8 rate_idx, u8 delay_idx)
{
    // Encoding (Intel 8042 spec):
    //   bit 7    : reserved (0)
    //   bits 6-5 : delay (00=250ms, 01=500ms, 10=750ms, 11=1000ms)
    //   bits 4-0 : rate index (0..31)
    if (rate_idx > 31 || delay_idx > 3)
        return false;
    const u8 encoded = static_cast<u8>(((delay_idx & 0x3) << 5) | (rate_idx & 0x1F));
    if (!s_kbd_initialised)
        return false;
    KeyboardRequestTypematic(encoded);
    return true;
}

bool Ps2KeyboardSendTypematic(u8 encoded)
{
    sched::MutexLock(&g_controller_mutex);
    const bool sent = KbdCommand(0xF3) && KbdCommand(encoded);
    sched::MutexUnlock(&g_controller_mutex);
    return sent;
}

bool Ps2KeyboardSendLeds(u8 mask)
{
    sched::MutexLock(&g_controller_mutex);
    const bool sent = KbdCommand(0xED) && KbdCommand(mask);
    sched::MutexUnlock(&g_controller_mutex);
    return sent;
}

::duetos::core::Result<void> Ps2KeyboardShutdown()
{
    if (!s_kbd_initialised)
        return {};
    const u32 gsi = acpi::IsaIrqToGsi(kKbdIsaIrq);
    // The ring stays as it is: the tail belongs to the reader, which may be
    // about to advance it on another CPU, and what was typed is still read.
    arch::IoApicMask(gsi);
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
            sched::MutexLock(&g_controller_mutex);
            {
                const StayOnThisCpu pin;
                Ps2KeyboardInit();
                Ps2MouseInit();
            }
            sched::MutexUnlock(&g_controller_mutex);
            KeyboardPs2WasReset();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            sched::MutexLock(&g_controller_mutex);
            auto res = Ps2MouseShutdown();
            if (res.has_value())
                res = Ps2KeyboardShutdown();
            sched::MutexUnlock(&g_controller_mutex);
            return res;
        });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/input.module", RegisterInputModule)

} // namespace duetos::drivers::input
