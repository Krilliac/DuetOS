#pragma once

#include "util/types.h"

/*
 * DuetOS -- Precision Touchpad (HID Usage Page 0x0D Digitizers / PTP)
 * multitouch report decoder, palm rejection classifier, and gesture engine.
 *
 * Pure integer arithmetic throughout: the DuetOS kernel builds with `-mno-sse`
 * and forbids floating-point instructions, heap allocation, and STL headers.
 *
 * Architecture:
 *   1. Wire-format HID PTP parallel input report decoder (`DecodePtpReport`)
 *      and frame validator (`ValidateFrame`) enforcing contact_count <= 5,
 *      non-negative/in-bounds contact geometry, coordinates within physical
 *      [0, max_x] x [0, max_y], and unique per-frame contact IDs.
 *   2. Palm rejection classifier (`ClassifyPalm`) suppressing firmware
 *      confidence==false contacts, oversized contacts (width * height >
 *      palm_area_thresh), and left/right edge-zone touches without inward
 *      motion toward the center, without disrupting active non-palm contacts.
 *   3. Multi-finger state tracker & gesture recognizer (`TouchpadTracker`):
 *        - 1 valid finger: pointer delta with integer acceleration curve +
 *          1-finger tap-to-click within tap time and movement radius budgets.
 *        - 2 valid fingers: disambiguates parallel translation (`Scroll2F`)
 *          from opposed/radial distance change (`PinchZoom` in permille) and
 *          supports 2-finger tap-to-click (right-click).
 *        - 3 / 4 valid fingers: directional horizontal/vertical swipe
 *          (`Swipe3F`, `Swipe4F`: Left / Right / Up / Down) with one-shot
 *          latching until liftoff.
 *   4. Boot-time self-test (`TouchpadSelfTest`) emitting
 *      `[touchpad-selftest] PASS (...)\n` or `FAIL` + `KBP_PROBE_V(..., 0x2009u)`.
 *
 * Context: pure freestanding C++23 (safe from kernel or hosted unit tests).
 * Stack footprint: `sizeof(TouchpadTracker)` is under 512 bytes.
 */

namespace duetos::drivers::input::touchpad
{

// ---------------------------------------------------------------------------
// HID Usage Page 0x0D (Digitizers) / Windows Precision Touchpad constants
// ---------------------------------------------------------------------------

inline constexpr u16 kHidUsagePageDigitizers = 0x000Du;
inline constexpr u16 kHidUsageTouchPad = 0x0005u;
inline constexpr u16 kHidUsageFinger = 0x0022u;
inline constexpr u16 kHidUsageTipSwitch = 0x0042u;
inline constexpr u16 kHidUsageConfidence = 0x0047u;
inline constexpr u16 kHidUsageWidth = 0x0048u;
inline constexpr u16 kHidUsageHeight = 0x0049u;
inline constexpr u16 kHidUsageContactId = 0x0051u;
inline constexpr u16 kHidUsageContactCount = 0x0054u;
inline constexpr u16 kHidUsageScanTime = 0x0056u;

inline constexpr u8 kMaxTouchpadContacts = 5u;
inline constexpr u8 kMaxContactIdValue = 63u;
inline constexpr u8 kPtpDefaultReportId = 0x01u;
inline constexpr u32 kPtpContactSlotBytes = 9u;
inline constexpr u32 kPtpReportBytes = 1u + (static_cast<u32>(kMaxTouchpadContacts) * kPtpContactSlotBytes) + 4u;

// ---------------------------------------------------------------------------
// Configuration, wire report structs, and classification enums
// ---------------------------------------------------------------------------

struct TouchpadConfig
{
    i32 max_x = 4096;                 // Physical X logical maximum (> 0)
    i32 max_y = 2560;                 // Physical Y logical maximum (> 0)
    i32 edge_margin = 256;            // Left/right palm-exclusion margin width
    i32 edge_inward_threshold = 96;   // Inward X displacement required to promote an edge contact
    i32 palm_area_thresh = 160000;    // width * height threshold above which a contact is a palm
    u32 tap_max_time_ms = 200u;       // Maximum tap duration in milliseconds
    i32 tap_max_move = 48;            // Maximum Euclidean displacement allowed during a tap
    i32 scroll_threshold = 24;        // Minimum 2-finger centroid move to lock Scroll2F
    i32 pinch_threshold = 36;         // Minimum 2-finger radial distance delta to lock PinchZoom
    i32 swipe3f_threshold = 240;      // Minimum 3-finger centroid delta to emit Swipe3F
    i32 swipe4f_threshold = 240;      // Minimum 4-finger centroid delta to emit Swipe4F
    u16 scan_time_units_per_ms = 10u; // HID PTP Scan Time is 100 us ticks (10 ticks/ms)
};

struct TouchpadContact
{
    u8 contact_id = 0u;
    bool tip_switch = false;
    bool confidence = false;
    i32 x = 0;
    i32 y = 0;
    i32 width = 0;
    i32 height = 0;
};

struct TouchpadFrame
{
    u8 contact_count = 0u;
    TouchpadContact contacts[kMaxTouchpadContacts]{};
    u32 scan_time = 0u;
    bool button_down = false;
};

enum class DecodeStatus : u8
{
    Ok = 0u,
    InvalidArg = 1u,
    InvalidConfig = 2u,
    TruncatedReport = 3u,
    InvalidReportId = 4u,
    ContactCountOob = 5u,
    CoordinateOob = 6u,
    InvalidDimension = 7u,
    DuplicateContactId = 8u,
    FramePartial = 9u,      // Report taken; its frame needs more reports
    FrameHeadMissing = 10u, // Rest of a frame whose first report was lost or refused
};

enum class PalmReason : u8
{
    None = 0u,
    LowConfidence = 1u, // Firmware confidence == false
    OversizedArea = 2u, // width * height > palm_area_thresh
    EdgeZone = 3u,      // In left/right edge strip without sufficient inward motion
};

enum class SwipeDirection : u8
{
    None = 0u,
    Left = 1u,
    Right = 2u,
    Up = 3u,
    Down = 4u,
};

enum class TouchpadEventKind : u8
{
    None = 0u,
    PointerMove = 1u,
    TapClick = 2u,
    Scroll2F = 3u,
    PinchZoom = 4u,
    Swipe3F = 5u,
    Swipe4F = 6u,
};

struct TouchpadEvent
{
    TouchpadEventKind kind = TouchpadEventKind::None;
    u8 fingers = 0u;
    SwipeDirection direction = SwipeDirection::None;
    u8 reserved = 0u;
    i32 dx = 0;
    i32 dy = 0;
    i32 scale_delta_permille = 0;

    static constexpr TouchpadEvent None() noexcept { return TouchpadEvent{}; }

    static constexpr TouchpadEvent PointerMove(i32 move_dx, i32 move_dy) noexcept
    {
        TouchpadEvent ev{};
        ev.kind = TouchpadEventKind::PointerMove;
        ev.dx = move_dx;
        ev.dy = move_dy;
        return ev;
    }

    static constexpr TouchpadEvent TapClick(u8 finger_count) noexcept
    {
        TouchpadEvent ev{};
        ev.kind = TouchpadEventKind::TapClick;
        ev.fingers = finger_count;
        return ev;
    }

    static constexpr TouchpadEvent Scroll2F(i32 scroll_dx, i32 scroll_dy) noexcept
    {
        TouchpadEvent ev{};
        ev.kind = TouchpadEventKind::Scroll2F;
        ev.dx = scroll_dx;
        ev.dy = scroll_dy;
        return ev;
    }

    static constexpr TouchpadEvent PinchZoom(i32 permille) noexcept
    {
        TouchpadEvent ev{};
        ev.kind = TouchpadEventKind::PinchZoom;
        ev.scale_delta_permille = permille;
        return ev;
    }

    static constexpr TouchpadEvent Swipe3F(SwipeDirection dir) noexcept
    {
        TouchpadEvent ev{};
        ev.kind = TouchpadEventKind::Swipe3F;
        ev.direction = dir;
        return ev;
    }

    static constexpr TouchpadEvent Swipe4F(SwipeDirection dir) noexcept
    {
        TouchpadEvent ev{};
        ev.kind = TouchpadEventKind::Swipe4F;
        ev.direction = dir;
        return ev;
    }
};

struct TouchpadStats
{
    u64 processed_frames = 0u;
    u64 rejected_frames = 0u;
    u64 palm_suppressed_contacts = 0u;
    u64 pointer_events = 0u;
    u64 tap_events = 0u;
    u64 scroll_events = 0u;
    u64 pinch_events = 0u;
    u64 swipe_events = 0u;
};

// ---------------------------------------------------------------------------
// Pure integer math, validation, codec, and palm classification helpers
// ---------------------------------------------------------------------------

/// Floor of integer square root of `n`. Exact for all u64 inputs.
u32 ISqrt64(u64 n) noexcept;

/// Validate physical dimensions and thresholds in `cfg`.
bool ValidateConfig(const TouchpadConfig& cfg) noexcept;

/// Validate a decoded `TouchpadFrame` against `cfg`: checks contact_count <= 5,
/// coordinates within [0, max_x] x [0, max_y], non-negative dimensions within
/// sensor bounds, and unique contact IDs within the frame.
DecodeStatus ValidateFrame(const TouchpadFrame& frame, const TouchpadConfig& cfg) noexcept;

/// Decode a 50-byte parallel HID Precision Touchpad input report into `out_frame`
/// and validate all bounds against `cfg`.
DecodeStatus DecodePtpReport(const u8* report, u32 len, const TouchpadConfig& cfg, TouchpadFrame* out_frame) noexcept;

/// Encode `frame` into a 50-byte parallel HID Precision Touchpad input report.
/// Returns false if buffer capacity is insufficient or values cannot fit wire ranges.
bool EncodePtpReport(const TouchpadFrame& frame, u8* out_report, u32 out_cap,
                     u8 report_id = kPtpDefaultReportId) noexcept;

/// Pure palm rejection classifier.
///   - `confidence == false` -> `PalmReason::LowConfidence`
///   - `width * height > cfg.palm_area_thresh` -> `PalmReason::OversizedArea`
///   - Edge-zone contact (`x < edge_margin` or `x > max_x - edge_margin`) that
///     originated in that edge zone and has not moved inward by at least
///     `cfg.edge_inward_threshold` -> `PalmReason::EdgeZone`
///
/// Pass `origin_x = -1` (default) for single-frame checks (zero inward motion).
PalmReason ClassifyPalm(const TouchpadContact& contact, const TouchpadConfig& cfg, i32 origin_x = -1) noexcept;

/// Integer fixed-point (Q8, 256 = 1.0x) pointer acceleration gain for `speed`.
u32 PointerAccelScaleQ8(u32 speed) noexcept;

/// Apply the integer pointer acceleration curve to `(raw_dx, raw_dy)`.
void ApplyPointerAcceleration(i32 raw_dx, i32 raw_dy, i32* out_dx, i32* out_dy) noexcept;

// ---------------------------------------------------------------------------
// Multi-finger state tracker & gesture recognizer
// ---------------------------------------------------------------------------

class TouchpadTracker
{
  public:
    explicit TouchpadTracker(const TouchpadConfig& cfg = TouchpadConfig{}) noexcept;

    void Reset() noexcept;
    void Configure(const TouchpadConfig& cfg) noexcept;

    const TouchpadConfig& Config() const noexcept { return m_config; }
    const TouchpadStats& Stats() const noexcept { return m_stats; }
    u8 ActiveValidFingerCount() const noexcept { return m_prev_valid_count; }

    /// Process a decoded `TouchpadFrame` and emit the resulting gesture event.
    /// Malformed frames are rejected cleanly without mutating active contacts.
    TouchpadEvent ProcessFrame(const TouchpadFrame& frame) noexcept;

    /// Decode a raw 50-byte HID PTP report and feed it to `ProcessFrame`.
    /// On decode error, sets `*out_event = TouchpadEvent::None()` (if non-null)
    /// and returns the specific `DecodeStatus`.
    DecodeStatus ProcessRawReport(const u8* report, u32 len, TouchpadEvent* out_event) noexcept;

  private:
    enum class TwoFingerMode : u8
    {
        Undecided = 0u,
        Scroll = 1u,
        Pinch = 2u,
    };

    struct TrackedContact
    {
        bool active = false;
        u8 contact_id = 0u;
        bool hard_palm = false;
        bool edge_suppressed = false;
        bool was_valid = false;
        i32 origin_x = 0;
        i32 origin_y = 0;
        i32 prev_x = 0;
        i32 prev_y = 0;
        i32 curr_x = 0;
        i32 curr_y = 0;
    };

    u32 MaxTapTicks() const noexcept;
    void ResetSessionState() noexcept;
    void MarkValidSlotsSeen(const u8* valid_indices, u8 valid_count) noexcept;
    TouchpadEvent HandleTwoFinger(const u8* valid_indices) noexcept;
    TouchpadEvent HandleMultiSwipe(const u8* valid_indices, u8 valid_count) noexcept;

    TouchpadConfig m_config{};
    TouchpadStats m_stats{};
    TrackedContact m_slots[kMaxTouchpadContacts]{};

    u8 m_prev_valid_count = 0u;
    bool m_tap_eligible = false;
    u8 m_tap_peak_fingers = 0u;
    u32 m_tap_start_time = 0u;

    TwoFingerMode m_two_mode = TwoFingerMode::Undecided;
    u8 m_two_id_a = 0u;
    u8 m_two_id_b = 0u;
    i32 m_two_anchor_ax = 0;
    i32 m_two_anchor_ay = 0;
    i32 m_two_anchor_bx = 0;
    i32 m_two_anchor_by = 0;
    i32 m_two_prev_ax = 0;
    i32 m_two_prev_ay = 0;
    i32 m_two_prev_bx = 0;
    i32 m_two_prev_by = 0;
    u32 m_two_anchor_dist = 0u;
    u32 m_two_ref_dist = 0u;
    i64 m_scroll_accum_x = 0ll;
    i64 m_scroll_accum_y = 0ll;

    i32 m_swipe_anchor_x = 0;
    i32 m_swipe_anchor_y = 0;
    bool m_swipe_fired = false;
    bool m_suppress_until_lift = false;
};

static_assert(sizeof(TouchpadTracker) < 1024u, "TouchpadTracker must stay compact for kernel stacks");

/// Boot-time self-test: exercises PTP decode/rejection, palm rejection,
/// 1F pointer/tap, 2F scroll/pinch/tap, and 3F/4F directional swipes.
/// Emits `[touchpad-selftest] PASS (...)\n` or `FAIL` + `KBP_PROBE_V(..., 0x2009u)`.
void TouchpadSelfTest();

} // namespace duetos::drivers::input::touchpad
