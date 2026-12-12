#pragma once

#include "util/types.h"

/*
 * DuetOS -- HID gamepad state tracking.
 *
 * Tracks up to 4 gamepads (matching XInput's XUSER_MAX_COUNT).
 * Each slot holds a parsed gamepad state (buttons, triggers,
 * thumbsticks) updated from USB HID interrupt-IN reports, and
 * a monotonic packet counter so userland can detect changes.
 *
 * The state layout mirrors XInput's XINPUT_GAMEPAD (12 bytes)
 * for zero-copy into the userland DLL; DirectInput consumers
 * re-pack on their side.
 *
 * Threading: inject is called from the xHCI poll task (process
 * context, one poller per controller). Read is called from the
 * SYS_GAMEPAD_STATE syscall handler. Both paths are short and
 * serialised per-slot by a per-slot spinlock.
 *
 * HID report parsing: a gamepad's HID report descriptor tells
 * us where each axis and button lives in the variable-length
 * report. HidGamepadLayout holds the per-field bit offsets
 * extracted by GamepadExtractLayout(), analogous to the mouse
 * path's HidExtractMouseLayout().
 *
 * Rumble / force feedback (output direction): a slot may carry an
 * optional rumble sink (GamepadBindRumbleSink) -- a transport
 * callback the USB layer binds at connect time (xHCI Interrupt-OUT
 * when the interface has an OUT endpoint, HID class SET_REPORT on
 * EP0 otherwise). GamepadSetRumble stores the last commanded motor
 * speeds under the slot spinlock, encodes the output report from the
 * slot's layout (GamepadEncodeRumbleReport -- pure and host-testable),
 * and dispatches it to the sink OUTSIDE the spinlock: USB I/O blocks
 * on transfer events and must never run with interrupts masked.
 */

namespace duetos::drivers::input
{

inline constexpr u32 kGamepadMaxSlots = 4;

// XINPUT_CAPS_FFB_SUPPORTED -- XINPUT_CAPABILITIES.Flags bit 0.
inline constexpr u16 kGamepadCapsFfbSupported = 0x0001;

// Largest rumble output report GamepadEncodeRumbleReport will build
// (report-ID prefix included). Sized for the interrupt-OUT scratch
// buffer the xHCI layer stages reports through.
inline constexpr u32 kGamepadRumbleReportMax = 64;

// HID descriptor limits. These two are separate literals from the Rust
// usbhid parser's MAX_REPORT_COUNT / MAX_INPUT_REPORT_BITS
// (kernel/drivers/usb/hid_rust/src/lib.rs): nothing shared crosses the
// FFI boundary, so the values are kept equal by hand and
// tools/test/test-hid-report-limits-contract.py fails if they drift.

// Cap on a declared HID Report Count. GamepadExtractLayout clamps every
// Report Count item to it so a descriptor declaring 0xFFFFFFFF fields
// cannot stall enumeration in a per-field loop.
inline constexpr u32 kGamepadHidMaxReportCount = 4096;

// Largest Input payload (all Input items summed, in bits) a gamepad
// layout may describe. Far past any interrupt-IN report the xHCI layer
// can deliver (at most 3 KiB per service interval); a descriptor whose
// Input items add up to more is rejected rather than producing field
// offsets that wrap u32.
inline constexpr u32 kGamepadMaxInputReportBits = 4096u * 8u;

// Byte length of the generic XInput-style rumble report
// { 0x00, 0x08, 0x00, left, right, 0x00, 0x00, 0x00 }.
inline constexpr u32 kGamepadXInputRumbleReportBytes = 8;

// Button bitmask -- same encoding as XINPUT_GAMEPAD.wButtons.
inline constexpr u16 kGamepadDpadUp = 0x0001;
inline constexpr u16 kGamepadDpadDown = 0x0002;
inline constexpr u16 kGamepadDpadLeft = 0x0004;
inline constexpr u16 kGamepadDpadRight = 0x0008;
inline constexpr u16 kGamepadStart = 0x0010;
inline constexpr u16 kGamepadBack = 0x0020;
inline constexpr u16 kGamepadLeftThumb = 0x0040;
inline constexpr u16 kGamepadRightThumb = 0x0080;
inline constexpr u16 kGamepadLeftShoulder = 0x0100;
inline constexpr u16 kGamepadRightShoulder = 0x0200;
inline constexpr u16 kGamepadA = 0x1000;
inline constexpr u16 kGamepadB = 0x2000;
inline constexpr u16 kGamepadX = 0x4000;
inline constexpr u16 kGamepadY = 0x8000;

// Gamepad state -- matches XINPUT_GAMEPAD layout (12 bytes).
struct GamepadState
{
    u16 buttons;      // bitmask of kGamepad* above
    u8 left_trigger;  // 0..255
    u8 right_trigger; // 0..255
    i16 thumb_lx;     // -32768..32767
    i16 thumb_ly;     // -32768..32767
    i16 thumb_rx;     // -32768..32767
    i16 thumb_ry;     // -32768..32767
};
static_assert(sizeof(GamepadState) == 12, "must match XINPUT_GAMEPAD");

// Full slot state returned by the syscall (matches XINPUT_STATE).
struct GamepadSlotState
{
    u32 packet_number;
    GamepadState pad;
};
static_assert(sizeof(GamepadSlotState) == 16, "must match XINPUT_STATE");

// Capabilities -- matches XINPUT_CAPABILITIES (20 bytes).
struct GamepadCapabilities
{
    u8 type;              // XINPUT_DEVTYPE_GAMEPAD = 1
    u8 sub_type;          // XINPUT_DEVSUBTYPE_GAMEPAD = 1
    u16 flags;            // XINPUT_CAPS_FFB_SUPPORTED = 1
    GamepadState gamepad; // supported-axis bitmask
    u8 left_motor;
    u8 right_motor;
    u8 pad_[2]; // align to 20
};
static_assert(sizeof(GamepadCapabilities) == 20, "must match XINPUT_CAPABILITIES");

// Battery type -- matches Microsoft XInput BATTERY_TYPE_* constants.
enum class GamepadBatteryType : u8
{
    Disconnected = 0x00,
    Wired = 0x01,
    Alkaline = 0x02,
    Nimh = 0x03,
    Unknown = 0xFF,
};

// Battery level -- matches Microsoft XInput BATTERY_LEVEL_* constants.
enum class GamepadBatteryLevel : u8
{
    Empty = 0x00,
    Low = 0x01,
    Medium = 0x02,
    Full = 0x03,
};

struct GamepadBatteryInfo
{
    GamepadBatteryType type;
    GamepadBatteryLevel level;
    u8 percent; // 0..100 (100 for Wired, 0 for Disconnected)
};

// Per-field location in a HID report, same concept as HidMouseField
// in hid_descriptor.h.
struct GamepadReportField
{
    bool present;
    bool is_signed;
    u8 bit_size;
    u32 bit_offset; // from start of report payload
    i32 logical_min;
    i32 logical_max;
};

// Parsed gamepad report layout. Extracted from the HID report
// descriptor so the poll loop can pull named fields out of
// variable-width reports.
struct HidGamepadLayout
{
    bool valid;
    u8 report_id;         // 0 = no report-ID prefix
    u32 report_size_bits; // total payload bits

    // Axes -- Generic Desktop usages 0x30..0x35
    GamepadReportField x;  // left stick X (usage 0x30)
    GamepadReportField y;  // left stick Y (usage 0x31)
    GamepadReportField z;  // left trigger or right stick X (usage 0x32)
    GamepadReportField rz; // right stick Y or right trigger (usage 0x35)
    GamepadReportField rx; // right stick X (usage 0x33)
    GamepadReportField ry; // right stick Y (usage 0x34)

    // Hat switch -- Generic Desktop usage 0x39
    GamepadReportField hat;

    // Buttons -- Button page, 1-based usage IDs
    u32 button_offset_bits; // bit offset of button field start
    u32 button_count;       // number of button bits

    // Output (rumble) report -- optional. Filled from Output items on
    // the Physical Interface Device page (0x0F) whose usage is
    // Magnitude (0x70): the first such field is the left / strong
    // motor, the second the right / weak motor. When absent the
    // encoder falls back to the generic XInput-style 8-byte report.
    bool rumble_present;
    u8 rumble_report_id;            // Output report ID (0 = no ID prefix)
    u32 rumble_report_size_bits;    // Output report payload bits (ID byte excluded)
    GamepadReportField rumble_left; // bit offsets are payload-relative
    GamepadReportField rumble_right;

    // Optional battery strength -- HID Generic Device Controls page (0x06),
    // usage Battery Strength (0x20). When absent, connected USB pads report
    // Wired/Full; when present, incoming reports dynamically update percent
    // and BatteryLevel.
    GamepadReportField battery;
};

/// Transport callback that writes one encoded rumble output report to
/// the device. `report[0..len)` is the complete buffer including the
/// report-ID prefix when the report ID is non-zero. Returns true when
/// the device accepted the write. Always invoked in process context
/// with NO gamepad spinlock held, so it may block on USB I/O.
using GamepadRumbleWriteFn = bool (*)(void* ctx, const u8* report, u32 len);

// --- Public API (kernel-internal) ---

/// Register a gamepad in the next available slot. Returns the
/// slot index [0..3] on success, or (u32)-1 if all slots full.
/// `layout` is copied into the slot for report decoding.
u32 GamepadConnect(const HidGamepadLayout* layout);

/// Disconnect a gamepad by slot index. Clears state and marks
/// the slot as not connected.
void GamepadDisconnect(u32 slot);

/// Inject a raw HID report into a connected gamepad slot.
/// Decodes the report using the slot's stored layout and
/// bumps the packet counter. Called from the xHCI poll task.
void GamepadInjectReport(u32 slot, const u8* report, u32 len);

/// Read the current state of a gamepad slot. Returns true if
/// the slot is connected and the state was copied; false if
/// not connected. Thread-safe (serialised with InjectReport).
bool GamepadGetState(u32 slot, GamepadSlotState* out);

/// Query capabilities of a connected gamepad. Returns true if
/// connected.
bool GamepadGetCapabilities(u32 slot, GamepadCapabilities* out);

/// Get a bitmask of connected slots (bit N set = slot N connected).
u32 GamepadGetConnectedMask();

/// Encode a rumble output report for `layout` into `out[0..cap)`.
/// `left_motor` / `right_motor` are XInput-style 0..65535 speeds.
/// When the layout carries Output Magnitude fields the report follows
/// the descriptor (report-ID prefix byte first when non-zero, each
/// motor scaled into its field's logical range); otherwise the generic
/// XInput-style 8-byte report is produced, motors scaled to 0..255.
/// Returns the byte length written, or 0 when `cap` is too small or
/// the descriptor's report exceeds kGamepadRumbleReportMax.
u32 GamepadEncodeRumbleReport(const HidGamepadLayout& layout, u16 left_motor, u16 right_motor, u8* out, u32 cap);

/// Bind (or, with fn == nullptr, clear) the rumble transport for a
/// connected slot. Returns false when the slot is out of range or not
/// connected. GamepadDisconnect clears the binding.
bool GamepadBindRumbleSink(u32 slot, GamepadRumbleWriteFn fn, void* ctx);

/// Command the motors of a connected slot. The speeds are stored (so
/// GamepadGetRumble reflects the last command even with no sink) and,
/// when a sink is bound and the speeds changed since the last
/// successful write, one encoded report is dispatched to it outside the
/// slot spinlock. Returns false if the slot is not connected or the
/// transport write failed.
bool GamepadSetRumble(u32 slot, u16 left_motor, u16 right_motor);

/// Read back the last commanded motor speeds. Returns false if the
/// slot is out of range / not connected or an out pointer is null.
bool GamepadGetRumble(u32 slot, u16* out_left, u16* out_right);

/// Map a 0..100 battery percentage to XInput `GamepadBatteryLevel`.
constexpr GamepadBatteryLevel GamepadBatteryLevelFromPercent(u8 percent)
{
    if (percent <= 10u)
        return GamepadBatteryLevel::Empty;
    if (percent <= 35u)
        return GamepadBatteryLevel::Low;
    if (percent <= 75u)
        return GamepadBatteryLevel::Medium;
    return GamepadBatteryLevel::Full;
}

/// Update runtime battery type and percentage (0..100, clamped) for a
/// connected gamepad slot. Returns false if the slot is out of range or
/// not connected.
bool GamepadUpdateBattery(u32 slot, GamepadBatteryType type, u8 percent);

/// Read the current battery state for `slot`. If disconnected or out of
/// range, populates `*out` with `{Disconnected, Empty, 0}` and returns false.
bool GamepadGetBattery(u32 slot, GamepadBatteryInfo* out);

/// Extract a gamepad report layout from a HID report descriptor.
/// Returns `out->valid`. Analogous to HidExtractMouseLayout in
/// hid_descriptor.h.
bool GamepadExtractLayout(const u8* desc, u32 len, HidGamepadLayout* out);

/// Boot-time self-test. Verifies state packing, inject/read
/// round-trip, and layout extraction on a synthetic descriptor.
void GamepadSelfTest();

} // namespace duetos::drivers::input
