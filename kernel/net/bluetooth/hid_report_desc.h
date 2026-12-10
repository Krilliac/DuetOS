#pragma once

#include "util/types.h"

/*
 * DuetOS -- generic HID report-descriptor parser + field map (USB HID 1.11
 * section 6.2.2), shared by the Bluetooth HID paths (HOGP Report Map read
 * over GATT, classic HIDP descriptor fetched over SDP).
 *
 * The parser walks the short-item stream with the full item state machine:
 *   - Global items: Usage Page, Logical/Physical Min/Max, Unit Exponent,
 *     Unit, Report Size, Report ID, Report Count, Push, Pop (stack depth
 *     kHidMaxGlobalStack).
 *   - Local items: Usage (16-bit or 32-bit extended), Usage Minimum/Maximum,
 *     designator/string indices (consumed, not used), Delimiter.
 *   - Main items: Input, Output, Feature, Collection, End Collection.
 *   - Long items (0xFE prefix) are skipped with bounds checks.
 *
 * Output is a `HidReportMap`: one `HidField` per data-carrying main item
 * (variable items with an explicit usage list are split per element so
 * every field has a contiguous usage range), the per-report bit lengths,
 * and the Application collections that own each field. Constant (padding)
 * items advance the bit cursor but are not recorded.
 *
 * Decoders on top of the map:
 *   - HidDecodeKeyboardInput: any keyboard report (modifier bitfield,
 *     6KRO arrays, NKRO bitmaps) -> the 8-byte boot keyboard report the
 *     kernel input layer already consumes. More than six simultaneous
 *     non-modifier keys are truncated to the first six (overflow flag).
 *   - HidDecodeMouseInput: buttons 1..5, relative X/Y/Wheel, AC Pan.
 *   - HidBuildGamepadLayout: fills drivers::input::HidGamepadLayout so the
 *     existing XInput-style gamepad state machine decodes the reports.
 *
 * Every input is treated as hostile: item sizes, collection depth, the
 * global stack, the usage list, per-report bit totals and the field table
 * are all bounded; a malformed descriptor makes HidParseReportDescriptor
 * return false with `error_offset` set. Bit extraction checks the report
 * length before touching a byte.
 *
 * Threading / ownership: pure functions over caller-owned storage. No
 * globals, no allocation. A HidReportMap is ~3 KB; callers keep it in
 * static or session storage, never on a small kernel stack.
 */

namespace duetos::drivers::input
{
struct HidGamepadLayout;
} // namespace duetos::drivers::input

namespace duetos::net::bluetooth
{

inline constexpr u32 kHidMaxFields = 96u;
inline constexpr u32 kHidMaxReports = 48u;     // (report id, type) pairs
inline constexpr u32 kHidMaxApps = 8u;         // Application collections
inline constexpr u32 kHidMaxLocalUsages = 64u; // usages queued before one main item
inline constexpr u32 kHidMaxGlobalStack = 4u;
inline constexpr u32 kHidMaxCollectionDepth = 8u;
inline constexpr u32 kHidMaxReportBytes = 512u; // HOGP Report value ceiling
inline constexpr u32 kHidMaxDescriptorBytes = 4096u;

// Usage pages (HUT 1.4).
inline constexpr u16 kHidPageGenericDesktop = 0x01u;
inline constexpr u16 kHidPageGenericDevice = 0x06u;
inline constexpr u16 kHidPageKeyboard = 0x07u;
inline constexpr u16 kHidPageLed = 0x08u;
inline constexpr u16 kHidPageButton = 0x09u;
inline constexpr u16 kHidPageConsumer = 0x0Cu;
inline constexpr u16 kHidPagePid = 0x0Fu;

// Generic Desktop usages.
inline constexpr u16 kHidUsagePointer = 0x01u;
inline constexpr u16 kHidUsageMouse = 0x02u;
inline constexpr u16 kHidUsageJoystick = 0x04u;
inline constexpr u16 kHidUsageGamepad = 0x05u;
inline constexpr u16 kHidUsageKeyboard = 0x06u;
inline constexpr u16 kHidUsageKeypad = 0x07u;
inline constexpr u16 kHidUsageX = 0x30u;
inline constexpr u16 kHidUsageY = 0x31u;
inline constexpr u16 kHidUsageZ = 0x32u;
inline constexpr u16 kHidUsageRx = 0x33u;
inline constexpr u16 kHidUsageRy = 0x34u;
inline constexpr u16 kHidUsageRz = 0x35u;
inline constexpr u16 kHidUsageWheel = 0x38u;
inline constexpr u16 kHidUsageHatSwitch = 0x39u;
inline constexpr u16 kHidUsageConsumerAcPan = 0x0238u;
inline constexpr u16 kHidUsagePidMagnitude = 0x70u;
inline constexpr u16 kHidUsageBatteryStrength = 0x20u;

// Main item data bits (HID 1.11 section 6.2.2.5).
inline constexpr u16 kHidMainConstant = 0x0001u;
inline constexpr u16 kHidMainVariable = 0x0002u;
inline constexpr u16 kHidMainRelative = 0x0004u;
inline constexpr u16 kHidMainNullState = 0x0040u;

enum class HidReportType : u8
{
    Input = 0,
    Output = 1,
    Feature = 2,
};

enum class HidAppKind : u8
{
    Unknown = 0,
    Keyboard,
    Mouse,
    Gamepad,
    Joystick,
    Consumer,
    Other,
};

struct HidField
{
    HidReportType type;
    u8 report_id;   // 0 when the descriptor declares no Report IDs
    u8 report_size; // bits per element, 1..32
    u8 app_index;   // index into HidReportMap::apps, kHidNoApp if none
    u16 flags;      // main item data bits
    u16 usage_page;
    u16 usage_min; // element i carries usage_min + i, clamped to usage_max
    u16 usage_max;
    u16 report_count;
    u32 bit_offset; // from the first payload bit (after the Report ID byte)
    i32 logical_min;
    i32 logical_max;
};

inline constexpr u8 kHidNoApp = 0xFFu;

struct HidReportInfo
{
    HidReportType type;
    u8 report_id;
    u32 bits; // payload bits, Report ID byte excluded
};

struct HidAppCollection
{
    u16 usage_page;
    u16 usage;
    HidAppKind kind;
};

struct HidReportMap
{
    bool valid;
    bool uses_report_ids;
    u32 error_offset; // byte offset of the first rejected item when !valid
    u32 field_count;
    u32 report_count;
    u32 app_count;
    HidField fields[kHidMaxFields];
    HidReportInfo reports[kHidMaxReports];
    HidAppCollection apps[kHidMaxApps];
};

/// Parse `desc[0..len)` into `*out`. Returns `out->valid`. On failure the
/// map is left with `valid == false`, `field_count` may be non-zero (the
/// fields parsed before the error) and must not be used for decoding.
bool HidParseReportDescriptor(const u8* desc, u32 len, HidReportMap* out);

/// Payload bit length of report (`type`, `report_id`), or 0 if undeclared.
u32 HidReportBits(const HidReportMap& map, HidReportType type, u8 report_id);

/// Application kind owning the Input report `report_id`, or Unknown.
HidAppKind HidInputReportKind(const HidReportMap& map, u8 report_id);

/// First Input report ID owned by an Application collection of `kind`.
/// Returns false if none. `*out_id` is 0 for a descriptor without IDs.
bool HidFindInputReport(const HidReportMap& map, HidAppKind kind, u8* out_id);

/// Bit-field extraction from a little-endian HID report payload. Fails
/// (returns false) if `bit_size` is 0 or > 32 or the field runs past
/// `len` bytes. `*out` holds the raw unsigned value.
bool HidExtractUnsigned(const u8* data, u32 len, u32 bit_offset, u32 bit_size, u32* out);

/// Same as HidExtractUnsigned, then sign-extends from `bit_size` bits.
bool HidExtractSigned(const u8* data, u32 len, u32 bit_offset, u32 bit_size, i32* out);

/// Usage ID carried by element `index` of `f` (range clamp per HID 1.11).
u16 HidFieldUsageAt(const HidField& f, u32 index);

/// Decode a keyboard Input report payload (Report ID byte already
/// stripped) into the 8-byte boot keyboard layout {mods, 0, k0..k5}.
/// Returns false if `report_id` carries no keyboard fields, the payload is
/// shorter than the declared report, or the device signalled
/// ErrorRollOver (phantom state: the caller keeps its previous state).
/// `*out_overflow` (optional) is set when more than six keys were down.
bool HidDecodeKeyboardInput(const HidReportMap& map, u8 report_id, const u8* payload, u32 len, u8 out_boot[8],
                            bool* out_overflow);

struct HidMouseInput
{
    u8 buttons; // bit n = button n+1 (left, right, middle, back, forward)
    bool absolute;
    bool has_wheel;
    bool has_pan;
    i32 dx;
    i32 dy;
    i32 wheel;
    i32 pan;
};

/// Decode a mouse/pointer Input report payload (Report ID stripped).
/// Returns false if the report carries no pointer fields or is short.
bool HidDecodeMouseInput(const HidReportMap& map, u8 report_id, const u8* payload, u32 len, HidMouseInput* out);

/// Fill a gamepad layout (axes, hat, buttons, rumble output, battery) for
/// the first gamepad/joystick Application collection. Returns false if the
/// map has no gamepad/joystick Input report.
bool HidBuildGamepadLayout(const HidReportMap& map, drivers::input::HidGamepadLayout* out);

} // namespace duetos::net::bluetooth
