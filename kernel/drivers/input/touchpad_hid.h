#pragma once

#include "drivers/input/touchpad.h"
#include "sync/spinlock.h"
#include "util/types.h"

/*
 * DuetOS -- HID Precision Touchpad (Usage Page 0x0D Digitizers / PTP)
 * report-descriptor parser, dynamic bit-packed input report decoder,
 * desktop compositor gesture translator, and bounded multi-device registry.
 *
 * Pure freestanding C++23 with integer arithmetic only:
 *   - No STL headers, no heap allocation, no float/double instructions.
 *   - Compact stack footprints suitable for kernel threads (< 2048 B).
 *   - Spinlock-guarded global device registry (`TouchpadHidManager`);
 *     no serial logging or probe firing ever occurs while a lock is held.
 */

namespace duetos::drivers::input::touchpad
{

// ---------------------------------------------------------------------------
// HID Usage Pages, Usages, and Parser Limits
// ---------------------------------------------------------------------------

inline constexpr u16 kHidUsagePageGenericDesktop = 0x0001u;
inline constexpr u16 kHidUsagePageButton = 0x0009u;
inline constexpr u16 kHidUsageGenericX = 0x0030u;
inline constexpr u16 kHidUsageGenericY = 0x0031u;
inline constexpr u16 kHidUsageButtonPrimary = 0x0001u;

inline constexpr usize kMaxPtpDescriptorBytes = 4096u;
inline constexpr u8 kMaxPtpCollectionDepth = 8u;
inline constexpr u8 kMaxPtpGlobalStackDepth = 8u;
inline constexpr u8 kMaxPtpLocalUsages = 32u;
inline constexpr u32 kMaxPtpReportBits = 4096u;

inline constexpr u32 kMaxTouchpadHidDevices = 4u;
inline constexpr u32 kInvalidTouchpadDeviceId = 0xFFFFFFFFu;

// ---------------------------------------------------------------------------
// PTP Report-Descriptor Layout & Parse Status
// ---------------------------------------------------------------------------

enum class PtpParseStatus : u8
{
    Ok = 0u,
    InvalidArg = 1u,
    DescriptorTooLarge = 2u,
    TruncatedItem = 3u,
    MalformedItem = 4u,
    ZeroSizeItem = 5u,
    CollectionDepthExceeded = 6u,
    UnbalancedCollection = 7u,
    StackOverflow = 8u,
    StackUnderflow = 9u,
    BitOffsetOverflow = 10u,
    FieldTooWide = 11u,
    InvalidReportId = 12u,
    InvalidLogicalRange = 13u,
    NoTouchpadCollection = 14u,
    MissingRequiredField = 15u,
    NoFreeSlot = 16u,
};

struct PtpFieldSpec
{
    u32 bit_offset = 0u; // Bit offset within input payload (excluding Report ID byte)
    i32 logical_min = 0;
    i32 logical_max = 0;
    i32 physical_min = 0;
    i32 physical_max = 0;
    u8 bit_size = 0u; // Width in bits [1..32] when present == true
    bool present = false;
    bool is_signed = false;
    u8 reserved = 0u;
};

struct PtpContactLayout
{
    PtpFieldSpec tip_switch{};
    PtpFieldSpec confidence{};
    PtpFieldSpec contact_id{};
    PtpFieldSpec x{};
    PtpFieldSpec y{};
    PtpFieldSpec width{};
    PtpFieldSpec height{};
};

struct PtpDescriptorLayout
{
    bool valid = false;
    u8 report_id = 0u; // 0 = no Report ID prefix byte; 1..255 = prefix byte required
    u8 contact_slot_count = 0u;
    u8 max_collection_depth = 0u;
    u32 report_bits = 0u;    // Total payload bits (excluding optional Report ID byte)
    u32 report_bytes = 0u;   // Minimum wire report length in bytes (including Report ID byte if report_id != 0)
    u32 bytes_consumed = 0u; // Descriptor bytes walked before Ok or failure
    PtpContactLayout contacts[kMaxTouchpadContacts]{};
    PtpFieldSpec contact_count{};
    PtpFieldSpec scan_time{};
    PtpFieldSpec button{};
};

static_assert(sizeof(PtpDescriptorLayout) < 1024u, "PtpDescriptorLayout must remain compact for kernel stacks");

/// Parse a raw HID report descriptor for a Digitizers (0x0D) Precision Touchpad
/// (Usage 0x05) Application collection. Extracts per-contact and global field
/// bit offsets, sizes, and logical/physical ranges with strict bounds checks
/// against collection nesting depth, bit-offset overflow, and zero-size items.
PtpParseStatus ParsePtpReportDescriptor(const u8* desc, usize len, PtpDescriptorLayout* out) noexcept;

/// Dynamically decode a bit-packed HID Precision Touchpad input report using a
/// parsed `PtpDescriptorLayout`, normalizing raw logical X/Y/Width/Height into
/// `cfg` bounds (`[0, max_x]` x `[0, max_y]`) and validating the resulting frame.
/// The report must hold a whole frame: a device's report stream goes through
/// `PtpFrameAssembler` instead.
DecodeStatus DecodeHidPtpReport(const PtpDescriptorLayout& layout, const u8* report, usize len, TouchpadFrame* out,
                                const TouchpadConfig& cfg = TouchpadConfig{}) noexcept;

/// Turns a device's report stream into whole frames. A touchpad whose report has
/// fewer finger slots than fingers on the pad sends a frame as several reports
/// ("hybrid" or "serial" reporting) with one Scan Time: Contact Count is the
/// frame's total in the first one and 0 in the rest. Taken one by one, such a
/// rest looks like "no fingers", that is, like a lift.
///
/// One instance belongs to one device and to whoever feeds it. No locks.
class PtpFrameAssembler
{
  public:
    constexpr PtpFrameAssembler() noexcept = default;

    void Reset() noexcept { m_state = State::Idle; }

    /// Take one report. `Ok`: `*out` is a complete, validated frame.
    /// `FramePartial`: feed the next report. Anything else: this report gives
    /// no frame. `*out` is written only with `Ok`. A frame that stays
    /// incomplete is dropped when the next one starts.
    DecodeStatus Ingest(const PtpDescriptorLayout& layout, const u8* report, usize len, const TouchpadConfig& cfg,
                        TouchpadFrame* out) noexcept;

  private:
    enum class State : u8
    {
        Idle = 0u,
        Collecting, // m_frame waits for more contacts
        Skipping,   // m_frame was refused; its other reports may still come
    };

    State m_state = State::Idle;
    u8 m_have = 0u;          // contacts collected so far
    TouchpadFrame m_frame{}; // contact_count = the announced total
};

/// Decode a bit-packed HID PTP report via `DecodeHidPtpReport` using
/// `tracker.Config()` and feed the decoded frame into `tracker.ProcessFrame`.
DecodeStatus ProcessHidPtpReport(const PtpDescriptorLayout& layout, const u8* report, usize len,
                                 TouchpadTracker& tracker, TouchpadEvent* out_event) noexcept;

// ---------------------------------------------------------------------------
// Desktop Compositor Gesture Translator
// ---------------------------------------------------------------------------

enum class CompositorActionKind : u8
{
    None = 0u,
    CursorMove = 1u,
    ClickLeft = 2u,
    ClickRight = 3u,
    SmoothScroll = 4u,
    ZoomDelta = 5u,
    WorkspacePrev = 6u,
    WorkspaceNext = 7u,
    OverviewToggle = 8u,
    WindowMaximize = 9u,
    WindowMinimize = 10u,
};

struct CompositorGestureConfig
{
    u16 pointer_smooth_q8 = 192u; // Q8 filter gain [1..256]; 256 = raw passthrough
    bool natural_scroll = false;  // Invert Scroll2F axis directions when true
    u8 reserved = 0u;
    i32 scroll_divisor = 8;      // Raw Scroll2F units per SmoothScroll tick (> 0)
    i32 zoom_step_permille = 25; // Accumulated permille threshold to emit ZoomDelta (> 0)
};

struct CompositorGestureAction
{
    CompositorActionKind kind = CompositorActionKind::None;
    u8 fingers = 0u;
    u16 reserved = 0u;
    i32 dx = 0;
    i32 dy = 0;
    i32 zoom_permille = 0;

    static constexpr CompositorGestureAction None() noexcept { return CompositorGestureAction{}; }

    static constexpr CompositorGestureAction CursorMove(i32 move_dx, i32 move_dy) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::CursorMove;
        a.fingers = 1u;
        a.dx = move_dx;
        a.dy = move_dy;
        return a;
    }

    static constexpr CompositorGestureAction ClickLeft() noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::ClickLeft;
        a.fingers = 1u;
        return a;
    }

    static constexpr CompositorGestureAction ClickRight() noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::ClickRight;
        a.fingers = 2u;
        return a;
    }

    static constexpr CompositorGestureAction SmoothScroll(i32 scroll_dx, i32 scroll_dy) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::SmoothScroll;
        a.fingers = 2u;
        a.dx = scroll_dx;
        a.dy = scroll_dy;
        return a;
    }

    static constexpr CompositorGestureAction ZoomDelta(i32 permille) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::ZoomDelta;
        a.fingers = 2u;
        a.zoom_permille = permille;
        return a;
    }

    static constexpr CompositorGestureAction WorkspacePrev(u8 finger_count) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::WorkspacePrev;
        a.fingers = finger_count;
        return a;
    }

    static constexpr CompositorGestureAction WorkspaceNext(u8 finger_count) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::WorkspaceNext;
        a.fingers = finger_count;
        return a;
    }

    static constexpr CompositorGestureAction OverviewToggle(u8 finger_count) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::OverviewToggle;
        a.fingers = finger_count;
        return a;
    }

    static constexpr CompositorGestureAction WindowMaximize(u8 finger_count) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::WindowMaximize;
        a.fingers = finger_count;
        return a;
    }

    static constexpr CompositorGestureAction WindowMinimize(u8 finger_count) noexcept
    {
        CompositorGestureAction a{};
        a.kind = CompositorActionKind::WindowMinimize;
        a.fingers = finger_count;
        return a;
    }
};

struct CompositorGestureStats
{
    u64 translated_events = 0u;
    u64 cursor_moves = 0u;
    u64 clicks = 0u;
    u64 scrolls = 0u;
    u64 zooms = 0u;
    u64 workspace_switches = 0u;
    u64 overview_toggles = 0u;
    u64 window_actions = 0u;
};

/// Validate configuration ranges for `CompositorGestureTranslator`.
bool ValidateGestureConfig(const CompositorGestureConfig& cfg) noexcept;

class CompositorGestureTranslator
{
  public:
    constexpr CompositorGestureTranslator() noexcept = default;
    explicit CompositorGestureTranslator(const CompositorGestureConfig& cfg) noexcept;

    void Configure(const CompositorGestureConfig& cfg) noexcept;
    void Reset() noexcept;

    const CompositorGestureConfig& Config() const noexcept { return m_config; }
    const CompositorGestureStats& Stats() const noexcept { return m_stats; }

    /// Translate a `TouchpadEvent` into a desktop compositor action using
    /// pure-integer smoothing and sub-unit remainder accumulators.
    CompositorGestureAction Translate(const TouchpadEvent& ev) noexcept;

  private:
    void ResetAccumulators() noexcept;

    CompositorGestureConfig m_config{};
    CompositorGestureStats m_stats{};
    TouchpadEventKind m_last_kind = TouchpadEventKind::None;
    i64 m_ptr_accum_x_q8 = 0ll;
    i64 m_ptr_accum_y_q8 = 0ll;
    i64 m_scroll_accum_x = 0ll;
    i64 m_scroll_accum_y = 0ll;
    i64 m_zoom_accum_permille = 0ll;
};

static_assert(sizeof(CompositorGestureTranslator) < 256u, "CompositorGestureTranslator must stay compact");

// ---------------------------------------------------------------------------
// Bounded Multi-Device Touchpad HID Manager (Spinlock-Guarded Registry)
// ---------------------------------------------------------------------------

struct TouchpadHidDeviceSnapshot
{
    u32 device_id = kInvalidTouchpadDeviceId;
    u8 report_id = 0u;
    u8 contact_slot_count = 0u;
    u16 reserved = 0u;
    u32 report_bytes = 0u;
    u32 padding = 0u;
    u64 reports_ingested = 0u;
    u64 reports_rejected = 0u;
    TouchpadStats tracker_stats{};
    CompositorGestureStats gesture_stats{};
};

/// Bounded multi-device registry owning up to `kMaxTouchpadHidDevices` HID
/// Precision Touchpad pipelines (descriptor layout + tracker + compositor
/// gesture translator). Intended for static/.bss storage (such as
/// `GlobalTouchpadHidManager()`), not kernel stacks.
class TouchpadHidManager
{
  public:
    constexpr TouchpadHidManager() noexcept = default;

    TouchpadHidManager(const TouchpadHidManager&) = delete;
    TouchpadHidManager& operator=(const TouchpadHidManager&) = delete;
    TouchpadHidManager(TouchpadHidManager&&) = delete;
    TouchpadHidManager& operator=(TouchpadHidManager&&) = delete;

    void Reset() noexcept;

    PtpParseStatus RegisterDevice(const u8* desc, usize desc_len, u32* out_device_id) noexcept;
    PtpParseStatus RegisterDevice(const u8* desc, usize desc_len, const TouchpadConfig& cfg,
                                  const CompositorGestureConfig& gesture_cfg, u32* out_device_id) noexcept;

    bool UnregisterDevice(u32 device_id) noexcept;
    u32 DeviceCount() const noexcept;

    DecodeStatus IngestReport(u32 device_id, const u8* report, usize report_len, CompositorGestureAction* out_action,
                              TouchpadEvent* out_event = nullptr) noexcept;

    bool GetDeviceSnapshot(u32 device_id, TouchpadHidDeviceSnapshot* out_snapshot) const noexcept;

  private:
    union TrackerStorage
    {
        u8 uninit;
        TouchpadTracker tracker;

        constexpr TrackerStorage() noexcept : uninit(0u) {}
        ~TrackerStorage() noexcept = default;
    };

    struct DeviceSlot
    {
        bool occupied = false;
        u32 device_id = kInvalidTouchpadDeviceId;
        PtpDescriptorLayout layout{};
        TrackerStorage tracker_storage{};
        CompositorGestureTranslator translator{};
        PtpFrameAssembler assembler{};
        u64 reports_ingested = 0u;
        u64 reports_rejected = 0u;
    };

    mutable sync::SpinLock m_lock{};
    u32 m_next_device_id = 1u;
    u32 m_active_count = 0u;
    DeviceSlot m_slots[kMaxTouchpadHidDevices]{};
};

/// Access the spinlock-guarded global HID touchpad device registry (.bss).
TouchpadHidManager& GlobalTouchpadHidManager() noexcept;

/// Boot-time self-test: exercises PTP report-descriptor parsing, malformed
/// descriptor rejection, non-byte-aligned bit-packed report decoding,
/// compositor gesture translation, and multi-device manager ingestion.
/// Emits `[touchpad-hid-selftest] PASS (...)\n` or `FAIL` +
/// `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2109u)`.
void TouchpadHidSelfTest();

} // namespace duetos::drivers::input::touchpad
