#pragma once

#include "drivers/input/touchpad.h"
#include "drivers/input/touchpad_hid.h"
#include "util/types.h"

/*
 * DuetOS — I2C-HID v1.0 Precision Touchpad Bridge (`HID_DESC` 30-byte
 * descriptor parser + length-prefixed `INPUT` report extraction feeding
 * `PtpFrameAssembler`, or `TouchpadPtpDecode` for the fixed wire format).
 *
 * Implements the Microsoft HID over I2C Protocol Specification v1.0 wire
 * framing as pure freestanding integer logic (no STL, no heap, no SSE/float,
 * zero direct hardware MMIO/I2C writes) so laptop I2C precision touchpads
 * (ELAN, Synaptics, Goodix, Cirque, PixArt) integrate seamlessly alongside
 * USB HID Precision Touchpads through the shared `PtpFrameAssembler`,
 * `TouchpadTracker`, and `CompositorGestureTranslator` pipeline.
 *
 * Wire format summary (HID over I2C v1.0 §5.1.1 & §6.1.1, little-endian):
 *   - `HID_DESC` (30 bytes):
 *       [0..1]   wHIDDescLength      = 0x001E (30)
 *       [2..3]   bcdVersion          = 0x0100 (v1.0)
 *       [4..5]   wReportDescLength   > 0
 *       [6..7]   wReportDescRegister
 *       [8..9]   wInputRegister
 *       [10..11] wMaxInputLength     >= 2
 *       [12..13] wOutputRegister
 *       [14..15] wMaxOutputLength
 *       [16..17] wCommandRegister
 *       [18..19] wDataRegister
 *       [20..21] wVendorID
 *       [22..23] wProductID
 *       [24..25] wVersionID
 *       [26..29] reserved            = 0x00000000
 *   - `INPUT` packet read from `wInputRegister`:
 *       [0..1]   u16 length (includes the 2-byte length prefix itself)
 *                  - 0x0000 -> Reset Sentinel (post-RESET acknowledgement)
 *                  - 0x0001 -> Malformed
 *                  - 0x0002 -> Empty input packet (0 payload bytes)
 *                  - 3..wMaxInputLength -> payload bytes [2..length-1]
 *
 * Context: pure freestanding C++23 (safe from kernel or hosted unit tests).
 */

namespace duetos::drivers::input::touchpad
{

// ---------------------------------------------------------------------------
// I2C-HID v1.0 Specification Constants
// ---------------------------------------------------------------------------

inline constexpr usize kI2cHidDescBytes = 30u;
inline constexpr u16 kI2cHidBcdVersion10 = 0x0100u;
inline constexpr usize kI2cHidInputLenPrefixBytes = 2u;
inline constexpr u16 kI2cHidResetSentinel = 0x0000u;

// I2C-HID v1.0 Command Register opcodes (bits [11:8] of command word).
inline constexpr u8 kI2cHidOpReset = 0x01u;
inline constexpr u8 kI2cHidOpGetReport = 0x02u;
inline constexpr u8 kI2cHidOpSetReport = 0x03u;
inline constexpr u8 kI2cHidOpSetPower = 0x08u;

// SET_POWER power state values (bits [1:0] of command low byte).
inline constexpr u8 kI2cHidPowerOn = 0x00u;
inline constexpr u8 kI2cHidPowerSleep = 0x01u;

// GET_REPORT / SET_REPORT report type encodings (bits [5:4] of command low byte).
inline constexpr u8 kI2cHidReportTypeReserved = 0x00u;
inline constexpr u8 kI2cHidReportTypeInput = 0x01u;
inline constexpr u8 kI2cHidReportTypeOutput = 0x02u;
inline constexpr u8 kI2cHidReportTypeFeature = 0x03u;

// ---------------------------------------------------------------------------
// I2C-HID Status & Parsed Wire Structures
// ---------------------------------------------------------------------------

enum class I2cHidStatus : u8
{
    Ok = 0u,
    InvalidArg = 1u,
    Truncated = 2u,
    InvalidDescLength = 3u,
    UnsupportedVersion = 4u,
    InvalidReportDescLength = 5u,
    InvalidMaxInputLength = 6u,
    NonZeroReserved = 7u,
    ResetSentinel = 8u,
    EmptyReport = 9u,
    MalformedInputLength = 10u,
    ReportDescFailed = 11u,
    DecodeFailed = 12u,
    NotInitialized = 13u,
    FramePartial = 14u, // report taken; its frame needs more reports
};

struct I2cHidDescriptor
{
    u16 hid_desc_length = 0u;
    u16 bcd_version = 0u;
    u16 report_desc_length = 0u;
    u16 report_desc_register = 0u;
    u16 input_register = 0u;
    u16 max_input_length = 0u;
    u16 output_register = 0u;
    u16 max_output_length = 0u;
    u16 command_register = 0u;
    u16 data_register = 0u;
    u16 vendor_id = 0u;
    u16 product_id = 0u;
    u16 version_id = 0u;
    u32 reserved = 0u;
};

struct I2cHidInputSlice
{
    const u8* payload = nullptr;
    usize payload_len = 0u;
    u16 wire_length = 0u;
};

struct I2cHidBridgeStats
{
    u64 packets_seen = 0u;
    u64 reset_sentinels = 0u;
    u64 empty_reports = 0u;
    u64 malformed_packets = 0u;
    u64 decode_failures = 0u;
    u64 frames_decoded = 0u;
};

// ---------------------------------------------------------------------------
// Pure I2C-HID v1.0 Descriptor, Input Packet, and Command Framing Helpers
// ---------------------------------------------------------------------------

/// Parse and strictly validate a 30-byte I2C-HID v1.0 `HID_DESC` descriptor.
/// Rejects truncated buffers, wrong `wHIDDescLength` (!= 30), unsupported
/// `bcdVersion` (!= 0x0100), zero `wReportDescLength`, `wMaxInputLength < 2`,
/// and non-zero reserved bytes.
I2cHidStatus ParseI2cHidDescriptor(const u8* raw, usize len, I2cHidDescriptor* out) noexcept;

/// Encode an `I2cHidDescriptor` into canonical 30-byte little-endian wire form.
bool EncodeI2cHidDescriptor(const I2cHidDescriptor& desc, u8* out, usize out_cap) noexcept;

/// Extract the HID input report payload from a length-prefixed I2C-HID `INPUT`
/// packet read from `desc.input_register`.
///   - `wire_length == 0x0000` -> `I2cHidStatus::ResetSentinel`
///   - `wire_length == 0x0001` or `> desc.max_input_length` or `> raw_len` ->
///     `I2cHidStatus::MalformedInputLength`
///   - `wire_length == 0x0002` -> `I2cHidStatus::EmptyReport`
///   - Otherwise sets `out_slice->payload = raw_packet + 2` and
///     `out_slice->payload_len = wire_length - 2` and returns `I2cHidStatus::Ok`.
I2cHidStatus ExtractI2cHidInputReport(const I2cHidDescriptor& desc, const u8* raw_packet, usize raw_len,
                                      I2cHidInputSlice* out_slice) noexcept;

/// Wrap a raw HID input payload into a length-prefixed I2C-HID `INPUT` packet.
bool EncodeI2cHidInputPacket(const u8* payload, usize payload_len, u8* out_packet, usize out_cap,
                             usize* out_packet_len) noexcept;

/// Frame an I2C-HID v1.0 command word (`RESET`, `SET_POWER`, `GET_REPORT`,
/// `SET_REPORT`) in little-endian wire order (2 bytes for report_id < 15,
/// 3 bytes with extended report_id byte when report_id >= 15 for GET/SET_REPORT).
bool EncodeI2cHidCommand(u8 opcode, u8 report_type_or_power, u8 report_id, u8* out_cmd, usize out_cap,
                         usize* out_len) noexcept;

// ---------------------------------------------------------------------------
// Precision Touchpad PTP Decode Bridge Entrypoints
// ---------------------------------------------------------------------------

/// Fixed 50-byte parallel PTP report decoder entrypoint (delegates directly to
/// `DecodePtpReport` for seamless USB/I2C PTP interoperability).
DecodeStatus TouchpadPtpDecode(const u8* report, u32 len, const TouchpadConfig& cfg, TouchpadFrame* out_frame) noexcept;

/// Extract a length-prefixed I2C-HID `INPUT` report and decode it via fixed-wire
/// `TouchpadPtpDecode`.
I2cHidStatus DecodeI2cHidPtpReport(const I2cHidDescriptor& desc, const u8* raw_packet, usize raw_len,
                                   const TouchpadConfig& cfg, TouchpadFrame* out_frame,
                                   DecodeStatus* out_decode_status = nullptr) noexcept;

/// Extract a length-prefixed I2C-HID `INPUT` report and hand it to `assembler`.
/// `Ok`: `*out_frame` is a complete frame. `FramePartial`: feed the next report.
I2cHidStatus DecodeI2cHidPtpReportHid(const I2cHidDescriptor& desc, const PtpDescriptorLayout& layout,
                                      PtpFrameAssembler& assembler, const u8* raw_packet, usize raw_len,
                                      const TouchpadConfig& cfg, TouchpadFrame* out_frame,
                                      DecodeStatus* out_decode_status = nullptr) noexcept;

// ---------------------------------------------------------------------------
// Stateful I2C-HID Precision Touchpad Pipeline Bridge
// ---------------------------------------------------------------------------

/// End-to-end freestanding I2C-HID v1.0 precision touchpad bridge combining
/// `I2cHidDescriptor`, optional dynamic `PtpDescriptorLayout`, `TouchpadTracker`,
/// and `CompositorGestureTranslator`.
class I2cHidTouchpadBridge
{
  public:
    I2cHidTouchpadBridge() noexcept = default;

    void Reset() noexcept;

    /// Initialize bridge in fixed 50-byte parallel PTP report mode.
    I2cHidStatus InitFixedPtp(const u8* hid_desc, usize hid_desc_len, const TouchpadConfig& cfg = TouchpadConfig{},
                              const CompositorGestureConfig& gesture_cfg = CompositorGestureConfig{}) noexcept;

    /// Initialize bridge in dynamic bit-packed HID report-descriptor mode.
    I2cHidStatus InitDynamicHidPtp(const u8* hid_desc, usize hid_desc_len, const u8* report_desc, usize report_desc_len,
                                   const TouchpadConfig& cfg = TouchpadConfig{},
                                   const CompositorGestureConfig& gesture_cfg = CompositorGestureConfig{},
                                   PtpParseStatus* out_parse_status = nullptr) noexcept;

    /// Ingest one raw length-prefixed I2C-HID `INPUT` packet.
    ///   - `0x0000` reset sentinel resets active touch session state cleanly.
    ///   - Valid PTP reports decode through `PtpFrameAssembler` (dynamic layout) or
    ///     `TouchpadPtpDecode` (fixed wire format) into `TouchpadEvent` and
    ///     optional `CompositorGestureAction`.
    ///   - `FramePartial`: the frame goes on in the next report; nothing else is
    ///     written (dynamic layouts only, see `PtpFrameAssembler`).
    ///   - `out_frame` (optional) receives the decoded frame: the pad's button
    ///     is a state, not an event, so only the frame carries it.
    I2cHidStatus IngestInputPacket(const u8* raw_packet, usize raw_len, TouchpadEvent* out_event,
                                   CompositorGestureAction* out_action = nullptr,
                                   DecodeStatus* out_decode_status = nullptr,
                                   TouchpadFrame* out_frame = nullptr) noexcept;

    bool Initialized() const noexcept { return m_initialized; }
    bool UsesDynamicLayout() const noexcept { return m_use_dynamic_layout; }
    const I2cHidDescriptor& Descriptor() const noexcept { return m_desc; }
    const PtpDescriptorLayout& Layout() const noexcept { return m_layout; }
    const I2cHidBridgeStats& Stats() const noexcept { return m_stats; }
    const TouchpadTracker& Tracker() const noexcept { return m_tracker; }

  private:
    bool m_initialized = false;
    bool m_use_dynamic_layout = false;
    I2cHidDescriptor m_desc{};
    PtpDescriptorLayout m_layout{};
    PtpFrameAssembler m_assembler{};
    TouchpadTracker m_tracker{};
    CompositorGestureTranslator m_translator{};
    I2cHidBridgeStats m_stats{};
};

static_assert(sizeof(I2cHidTouchpadBridge) < 2560u, "I2cHidTouchpadBridge must remain compact");

/// Boot-time self-test: exercises 30-byte I2C-HID `HID_DESC` validation,
/// length-prefixed `INPUT` extraction, `0x0000` reset sentinel handling,
/// command framing, and the bridge pipelines: fixed (`TouchpadPtpDecode`) and
/// dynamic (`PtpFrameAssembler`).
/// Emits `[touchpad-ptp-selftest] PASS (...)\n` or `FAIL` + probe `0x2302`.
void TouchpadPtpSelfTest();

} // namespace duetos::drivers::input::touchpad
