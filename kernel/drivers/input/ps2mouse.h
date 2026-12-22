#pragma once

#include "drivers/input/input_source.h"
#include "util/result.h"
#include "util/types.h"

/*
 * PS/2 mouse driver — v0.
 *
 * Second end-to-end IRQ-driven input device. Sits on the 8042
 * auxiliary (port 2) channel, routed through the IOAPIC on the GSI
 * mapped from ISA IRQ 12. Speaks the classic 3-byte "standard mouse"
 * packet format — no wheel, no 5-button extension (those need a
 * Microsoft IntelliMouse handshake the keyboard path avoids by
 * design).
 *
 * Relationship to the keyboard driver: both devices share the same
 * 8042 controller, and Ps2KeyboardInit() explicitly DISABLED port 2
 * during its init sequence (`kCmdDisablePort2`). Ps2MouseInit()
 * re-enables it, programs the mouse, then routes IRQ 12. The two
 * drivers MUST run in order (keyboard first, mouse second) — the
 * mouse driver assumes the controller is already self-tested and
 * the keyboard is working.
 *
 * Packet layout (3 bytes, LSB first):
 *
 *   byte 0: | Y_OV | X_OV | Y_SGN | X_SGN | 1 | MB | RB | LB |
 *   byte 1: X movement (-256..+255, sign-extended from X_SGN)
 *   byte 2: Y movement (-256..+255, sign-extended from Y_SGN, POSITIVE
 *           means mouse moved DOWN in screen space — we invert this
 *           so higher-level code sees the conventional "up = -")
 *
 * The "always 1" bit in byte 0 is a re-sync marker: if a byte with
 * bit 3 clear arrives when we expected byte 0 of a packet, the IRQ
 * stream got out of phase (typical cause: a spurious IRQ during
 * init, or a hot-plugged PS/2 mouse). The driver resets its packet
 * cursor and drops the byte.
 *
 * API shape:
 *   - `Ps2MouseReadPacket()`: blocks until a complete packet is
 *     available, returns it. One packet per call; caller can poll
 *     from task context as fast as it wants.
 *   - `Ps2MouseTryReadPacket()`: non-blocking variant; returns
 *     false if no packet is pending. For the compositor main loop
 *     once it exists — the shell would poll between frame blits.
 *
 * Scope limits that will be fixed in later commits:
 *   - Standard 3-byte protocol only. Wheel / 5-button extensions
 *     need a device-specific sample-rate handshake (200/100/80)
 *     and a 4th byte in each packet.
 *   - No sample-rate override — we accept whatever the firmware
 *     default is (typically 100 Hz). Fine for early compositor
 *     work; games that need 1000 Hz polling come later.
 *   - No USB HID. Real hardware routes most mice via USB today;
 *     xHCI + HID class land in their own tracks.
 *   - Absolute positions never arrive on the PS/2 stream. USB
 *     tablets set `MousePacket::absolute` (pointer_abs.h).
 *
 * Context: kernel. Init runs once, after Ps2KeyboardInit.
 */

namespace duetos::drivers::input
{

constexpr u8 kMouseButtonLeft = 1U << 0;
constexpr u8 kMouseButtonRight = 1U << 1;
constexpr u8 kMouseButtonMiddle = 1U << 2;
// Side buttons. Set by USB-HID mice that report 4+ buttons in
// non-boot reports; PS/2 mice never set these (the IBM 3-button
// PS/2 wire format has no slot for them). Consumers that don't
// care about side buttons can ignore the bits.
constexpr u8 kMouseButton4 = 1U << 3;
constexpr u8 kMouseButton5 = 1U << 4;

struct MousePacket
{
    i32 dx;     // pixels, positive = right
    i32 dy;     // pixels, positive = down (screen-space convention)
    i32 dz;     // wheel ticks, positive = scroll up. Always 0 for
                // PS/2 packets and for USB-HID boot-protocol reports.
    u8 buttons; // bitmask of kMouseButton*
    // Provenance: Local (0) for PS/2, USB-HID, virtio and BT; only the drsh
    // desktop channel sets Remote. Zero-initialised = Local.
    InputSource source;
    // The packet carries a position (USB tablets, touch screens): abs_x / abs_y
    // are 0..65535 over the screen and dx / dy are extra motion after it. The
    // mouse reader resolves it to a delta (pointer_abs.h).
    bool absolute;
    u8 _pad;
    u16 abs_x;
    u16 abs_y;
};

/// Enable the 8042 aux channel, reset + configure the mouse, route
/// ISA IRQ 12 to the dispatcher, unmask. Safe to call exactly once.
/// Soft-fails with a warning log if no PS/2 mouse responds — common
/// on modern laptops that only expose USB input. Callers should not
/// assume packets will arrive.
void Ps2MouseInit();

/// Tear down the PS/2 mouse IRQ route and clear init state so
/// `RestartDriverDomain("drivers/input")` can cleanly re-run bring-up.
::duetos::core::Result<void> Ps2MouseShutdown();

/// Re-run the full controller bring-up after an ACPI S3 resume. The
/// platform reset powered the 8042 down and IoApicInit rebuilt the
/// redirection table masked, so both the device dialogue and the IRQ
/// route have to be re-established. Panics if called before the
/// matching Init — resume is a re-entry, not an alternative entry.
void Ps2MouseResume();

/// Block the calling task until a full 3-byte packet has been
/// assembled from the IRQ stream, then return it decoded. Never
/// blocks if a packet is already queued.
MousePacket Ps2MouseReadPacket();

/// Non-blocking variant. Returns true + writes `out` if a packet
/// was ready; returns false otherwise. For consumers that want to
/// drain buffered packets without parking the task.
bool Ps2MouseTryReadPacket(MousePacket* out);

/// Lifetime counters for diagnostics / tests.
struct Ps2MouseStats
{
    u64 irqs_seen;       // total IRQ 12 deliveries
    u64 packets_decoded; // full 3-byte packets assembled
    u64 bytes_dropped;   // bytes lost to desync or overflow
};
Ps2MouseStats Ps2MouseStatsRead();

/// External packet injection — analogous to `KeyboardInjectEvent`.
/// Lets the xHCI HID mouse polling task push packets into the
/// same ring `Ps2MouseReadPacket` consumes. Thread-safe under
/// the same Cli-bracketed discipline the IRQ path uses.
void MouseInjectPacket(const MousePacket& p);

/// While captured no packet of any pointer device (PS/2, USB, virtio,
/// Bluetooth, remote desktop) reaches the readers, now or later: the image
/// guard's prompt has the screen, and what lies behind it must not be worked
/// blind. Dropped at the queue and not in the mouse reader, because the prompt
/// can run on the mouse reader's own task. A button let go meanwhile is
/// reported when the capture ends, without motion; one pressed meanwhile
/// counts only when it is pressed again. One capture at a time (guard.cpp's
/// g_prompt_active). Task context, any IRQ state.
void PointerCaptureBegin();
void PointerCaptureEnd();

} // namespace duetos::drivers::input
