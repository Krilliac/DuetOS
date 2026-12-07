/*
 * DuetOS -- Precision Touchpad (HID Usage Page 0x0D Digitizers / PTP)
 * multitouch report decoder, palm rejection classifier, and gesture engine.
 *
 * Pure integer arithmetic throughout (no SSE / float / double, no heap).
 */

#include "drivers/input/touchpad.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::drivers::input::touchpad
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define TOUCHPAD_NOINLINE __declspec(noinline)
#else
#define TOUCHPAD_NOINLINE __attribute__((noinline))
#endif

constexpr u8 kFlagTipSwitch = 0x01u;
constexpr u8 kFlagConfidence = 0x02u;
constexpr u8 kButtonDownMask = 0x01u;

u16 ReadU16LE(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

i16 ReadI16LE(const u8* p) noexcept
{
    return static_cast<i16>(ReadU16LE(p));
}

void WriteU16LE(u8* p, u16 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteI16LE(u8* p, i16 v) noexcept
{
    WriteU16LE(p, static_cast<u16>(v));
}

i32 Abs32Clamped(i32 v) noexcept
{
    const i64 wide = static_cast<i64>(v);
    const i64 mag = (wide < 0) ? -wide : wide;
    return (mag > 0x7FFFFFFFll) ? 0x7FFFFFFF : static_cast<i32>(mag);
}

u64 AbsDiffU64(i32 a, i32 b) noexcept
{
    const i64 diff = static_cast<i64>(a) - static_cast<i64>(b);
    return static_cast<u64>(diff < 0 ? -diff : diff);
}

u32 ContactDistance(i32 ax, i32 ay, i32 bx, i32 by) noexcept
{
    const u64 ux = AbsDiffU64(bx, ax);
    const u64 uy = AbsDiffU64(by, ay);
    return ISqrt64((ux * ux) + (uy * uy));
}

u32 ScanTimeDelta(u32 start, u32 end) noexcept
{
    if (end >= start)
    {
        return end - start;
    }
    if (start <= 0xFFFFu && end <= 0xFFFFu)
    {
        return (0x10000u - start) + end;
    }
    return end - start;
}

i32 ScaleDeltaQ8(i32 raw, u32 scale_q8) noexcept
{
    if (raw == 0)
    {
        return 0;
    }
    const bool neg = raw < 0;
    const i64 wide = static_cast<i64>(raw);
    const u64 mag = static_cast<u64>(neg ? -wide : wide);
    u64 scaled = ((mag * static_cast<u64>(scale_q8)) + 128ull) >> 8u;
    if (scaled == 0ull)
    {
        scaled = 1ull;
    }
    if (scaled > 0x7FFFFFFFull)
    {
        scaled = 0x7FFFFFFFull;
    }
    const i32 out = static_cast<i32>(scaled);
    return neg ? -out : out;
}

i32 ComputePinchPermille(u32 ref_dist, u32 curr_dist) noexcept
{
    const i64 delta = static_cast<i64>(curr_dist) - static_cast<i64>(ref_dist);
    const i64 denom = (ref_dist > 0u) ? static_cast<i64>(ref_dist) : 1ll;
    i64 permille = (delta * 1000ll) / denom;
    if (permille > 10000ll)
    {
        permille = 10000ll;
    }
    else if (permille < -1000ll)
    {
        permille = -1000ll;
    }
    return static_cast<i32>(permille);
}

void EmitSelftestPass(const char* detail)
{
    arch::SerialWrite("[touchpad-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitSelftestFail(const char* detail)
{
    arch::SerialWrite("[touchpad-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2009u);
}

TouchpadContact MakeFinger(u8 id, i32 x, i32 y, i32 w = 80, i32 h = 80, bool tip = true, bool conf = true) noexcept
{
    TouchpadContact c{};
    c.contact_id = id;
    c.tip_switch = tip;
    c.confidence = conf;
    c.x = x;
    c.y = y;
    c.width = w;
    c.height = h;
    return c;
}

TOUCHPAD_NOINLINE bool SelfTestPtpCodecAndBounds() noexcept
{
    const TouchpadConfig cfg{};
    TouchpadFrame src{};
    src.contact_count = 2u;
    src.scan_time = 12345u;
    src.button_down = true;
    src.contacts[0] = MakeFinger(1u, 1024, 800, 90, 95, true, true);
    src.contacts[1] = MakeFinger(5u, 2400, 1200, 110, 100, true, false);

    u8 wire[kPtpReportBytes]{};
    if (!EncodePtpReport(src, wire, kPtpReportBytes))
    {
        return false;
    }

    TouchpadFrame dst{};
    if (DecodePtpReport(wire, kPtpReportBytes, cfg, &dst) != DecodeStatus::Ok)
    {
        return false;
    }
    if (dst.contact_count != 2u || dst.scan_time != 12345u || !dst.button_down)
    {
        return false;
    }
    if (dst.contacts[0].contact_id != 1u || dst.contacts[0].x != 1024 || dst.contacts[0].y != 800 ||
        !dst.contacts[0].tip_switch || !dst.contacts[0].confidence)
    {
        return false;
    }
    if (dst.contacts[1].contact_id != 5u || dst.contacts[1].x != 2400 || dst.contacts[1].confidence)
    {
        return false;
    }

    // Truncated report rejected.
    if (DecodePtpReport(wire, kPtpReportBytes - 1u, cfg, &dst) != DecodeStatus::TruncatedReport)
    {
        return false;
    }

    // Contact count > 5 rejected.
    u8 bad_count[kPtpReportBytes]{};
    for (u32 i = 0u; i < kPtpReportBytes; ++i)
    {
        bad_count[i] = wire[i];
    }
    bad_count[48] = 6u;
    if (DecodePtpReport(bad_count, kPtpReportBytes, cfg, &dst) != DecodeStatus::ContactCountOob)
    {
        return false;
    }

    // Negative width rejected.
    u8 bad_dim[kPtpReportBytes]{};
    for (u32 i = 0u; i < kPtpReportBytes; ++i)
    {
        bad_dim[i] = wire[i];
    }
    WriteI16LE(&bad_dim[1u + 5u], static_cast<i16>(-12));
    if (DecodePtpReport(bad_dim, kPtpReportBytes, cfg, &dst) != DecodeStatus::InvalidDimension)
    {
        return false;
    }

    // OOB X coordinate rejected.
    u8 bad_coord[kPtpReportBytes]{};
    for (u32 i = 0u; i < kPtpReportBytes; ++i)
    {
        bad_coord[i] = wire[i];
    }
    WriteI16LE(&bad_coord[1u + 1u], static_cast<i16>(cfg.max_x + 1));
    if (DecodePtpReport(bad_coord, kPtpReportBytes, cfg, &dst) != DecodeStatus::CoordinateOob)
    {
        return false;
    }

    return true;
}

TOUCHPAD_NOINLINE bool SelfTestPalmRejection() noexcept
{
    const TouchpadConfig cfg{};
    if (ClassifyPalm(MakeFinger(1u, 2000, 1200, 80, 80, true, false), cfg) != PalmReason::LowConfidence)
    {
        return false;
    }
    if (ClassifyPalm(MakeFinger(2u, 2000, 1200, 500, 400, true, true), cfg) != PalmReason::OversizedArea)
    {
        return false;
    }
    if (ClassifyPalm(MakeFinger(3u, 80, 1200, 80, 80, true, true), cfg) != PalmReason::EdgeZone)
    {
        return false;
    }
    if (ClassifyPalm(MakeFinger(4u, 4000, 1200, 80, 80, true, true), cfg) != PalmReason::EdgeZone)
    {
        return false;
    }
    // Edge contact moving inward promotes cleanly.
    if (ClassifyPalm(MakeFinger(3u, 200, 1200, 80, 80, true, true), cfg, 80) != PalmReason::None)
    {
        return false;
    }

    // Active pointer continues uninterrupted while edge/area/confidence palms touch down.
    TouchpadTracker tracker(cfg);
    TouchpadFrame f{};
    f.contact_count = 1u;
    f.scan_time = 100u;
    f.contacts[0] = MakeFinger(1u, 2000, 1200);
    if (tracker.ProcessFrame(f).kind != TouchpadEventKind::None)
    {
        return false;
    }

    f.contact_count = 3u;
    f.scan_time = 200u;
    f.contacts[0] = MakeFinger(1u, 2030, 1210);
    f.contacts[1] = MakeFinger(2u, 60, 1500, 80, 80, true, true);     // Edge palm
    f.contacts[2] = MakeFinger(3u, 2600, 1400, 600, 350, true, true); // Oversized palm
    const TouchpadEvent ev = tracker.ProcessFrame(f);
    if (ev.kind != TouchpadEventKind::PointerMove || ev.dx <= 0 || ev.dy <= 0)
    {
        return false;
    }
    if (tracker.ActiveValidFingerCount() != 1u)
    {
        return false;
    }
    return true;
}

TOUCHPAD_NOINLINE bool SelfTestPointerAndTap() noexcept
{
    const TouchpadConfig cfg{};
    // Verify acceleration curve is strictly higher gain for fast moves.
    i32 slow_dx = 0;
    i32 slow_dy = 0;
    i32 fast_dx = 0;
    i32 fast_dy = 0;
    ApplyPointerAcceleration(10, 0, &slow_dx, &slow_dy);
    ApplyPointerAcceleration(100, 0, &fast_dx, &fast_dy);
    if (slow_dx != 10 || fast_dx <= 200)
    {
        return false;
    }

    TouchpadTracker tracker(cfg);
    // 1-finger tap within budget.
    TouchpadFrame f{};
    f.contact_count = 1u;
    f.scan_time = 1000u;
    f.contacts[0] = MakeFinger(1u, 2000, 1200);
    (void)tracker.ProcessFrame(f);

    f.contact_count = 0u;
    f.scan_time = 1800u; // 80 ms <= 200 ms
    const TouchpadEvent tap1 = tracker.ProcessFrame(f);
    if (tap1.kind != TouchpadEventKind::TapClick || tap1.fingers != 1u)
    {
        return false;
    }

    // 2-finger tap (right-click).
    f.contact_count = 2u;
    f.scan_time = 3000u;
    f.contacts[0] = MakeFinger(1u, 1800, 1200);
    f.contacts[1] = MakeFinger(2u, 2200, 1200);
    (void)tracker.ProcessFrame(f);

    f.contact_count = 0u;
    f.scan_time = 3600u;
    const TouchpadEvent tap2 = tracker.ProcessFrame(f);
    if (tap2.kind != TouchpadEventKind::TapClick || tap2.fingers != 2u)
    {
        return false;
    }
    return true;
}

TOUCHPAD_NOINLINE bool SelfTestScrollAndPinch() noexcept
{
    const TouchpadConfig cfg{};
    TouchpadTracker tracker(cfg);

    // 2-finger parallel scroll down.
    TouchpadFrame f{};
    f.contact_count = 2u;
    f.scan_time = 100u;
    f.contacts[0] = MakeFinger(1u, 1600, 1000);
    f.contacts[1] = MakeFinger(2u, 2100, 1000);
    (void)tracker.ProcessFrame(f);

    f.scan_time = 200u;
    f.contacts[0] = MakeFinger(1u, 1600, 1050);
    f.contacts[1] = MakeFinger(2u, 2100, 1050);
    const TouchpadEvent scroll = tracker.ProcessFrame(f);
    if (scroll.kind != TouchpadEventKind::Scroll2F || scroll.dx != 0 || scroll.dy != 50)
    {
        return false;
    }

    // Lift all fingers to end scroll session.
    f.contact_count = 0u;
    f.scan_time = 300u;
    (void)tracker.ProcessFrame(f);

    // 2-finger opposed spread -> PinchZoom > 0.
    f.contact_count = 2u;
    f.scan_time = 500u;
    f.contacts[0] = MakeFinger(1u, 1800, 1200);
    f.contacts[1] = MakeFinger(2u, 2200, 1200);
    (void)tracker.ProcessFrame(f);

    f.scan_time = 600u;
    f.contacts[0] = MakeFinger(1u, 1750, 1200);
    f.contacts[1] = MakeFinger(2u, 2250, 1200);
    const TouchpadEvent zoom_in = tracker.ProcessFrame(f);
    if (zoom_in.kind != TouchpadEventKind::PinchZoom || zoom_in.scale_delta_permille != 250)
    {
        return false;
    }
    return true;
}

TOUCHPAD_NOINLINE bool SelfTestMultiFingerSwipes() noexcept
{
    const TouchpadConfig cfg{};
    TouchpadTracker tracker(cfg);

    // 3-finger swipe right.
    TouchpadFrame f{};
    f.contact_count = 3u;
    f.scan_time = 100u;
    f.contacts[0] = MakeFinger(1u, 1400, 1200);
    f.contacts[1] = MakeFinger(2u, 1800, 1200);
    f.contacts[2] = MakeFinger(3u, 2200, 1200);
    (void)tracker.ProcessFrame(f);

    f.scan_time = 250u;
    f.contacts[0] = MakeFinger(1u, 1700, 1200);
    f.contacts[1] = MakeFinger(2u, 2100, 1200);
    f.contacts[2] = MakeFinger(3u, 2500, 1200);
    const TouchpadEvent sw3 = tracker.ProcessFrame(f);
    if (sw3.kind != TouchpadEventKind::Swipe3F || sw3.direction != SwipeDirection::Right)
    {
        return false;
    }

    // One-shot suppression until lift.
    f.scan_time = 350u;
    f.contacts[0] = MakeFinger(1u, 2000, 1200);
    f.contacts[1] = MakeFinger(2u, 2400, 1200);
    f.contacts[2] = MakeFinger(3u, 2800, 1200);
    if (tracker.ProcessFrame(f).kind != TouchpadEventKind::None)
    {
        return false;
    }

    // Lift, then 4-finger swipe up.
    f.contact_count = 0u;
    f.scan_time = 450u;
    (void)tracker.ProcessFrame(f);

    f.contact_count = 4u;
    f.scan_time = 600u;
    f.contacts[0] = MakeFinger(1u, 1200, 1600);
    f.contacts[1] = MakeFinger(2u, 1600, 1600);
    f.contacts[2] = MakeFinger(3u, 2000, 1600);
    f.contacts[3] = MakeFinger(4u, 2400, 1600);
    (void)tracker.ProcessFrame(f);

    f.scan_time = 750u;
    f.contacts[0] = MakeFinger(1u, 1200, 1300);
    f.contacts[1] = MakeFinger(2u, 1600, 1300);
    f.contacts[2] = MakeFinger(3u, 2000, 1300);
    f.contacts[3] = MakeFinger(4u, 2400, 1300);
    const TouchpadEvent sw4 = tracker.ProcessFrame(f);
    if (sw4.kind != TouchpadEventKind::Swipe4F || sw4.direction != SwipeDirection::Up)
    {
        return false;
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Public pure helpers
// ---------------------------------------------------------------------------

u32 ISqrt64(u64 n) noexcept
{
    if (n == 0ull)
    {
        return 0u;
    }
    u64 rem = n;
    u64 root = 0ull;
    u64 bit = 1ull << 62u;
    while (bit > rem)
    {
        bit >>= 2u;
    }
    while (bit != 0ull)
    {
        if (rem >= root + bit)
        {
            rem -= root + bit;
            root = (root >> 1u) + bit;
        }
        else
        {
            root >>= 1u;
        }
        bit >>= 2u;
    }
    return static_cast<u32>(root);
}

bool ValidateConfig(const TouchpadConfig& cfg) noexcept
{
    if (cfg.max_x <= 0 || cfg.max_y <= 0)
    {
        return false;
    }
    if (cfg.edge_margin < 0 || (static_cast<i64>(cfg.edge_margin) * 2ll) >= static_cast<i64>(cfg.max_x))
    {
        return false;
    }
    if (cfg.edge_inward_threshold < 0 || cfg.palm_area_thresh < 0 || cfg.tap_max_move < 0)
    {
        return false;
    }
    if (cfg.scroll_threshold <= 0 || cfg.pinch_threshold <= 0)
    {
        return false;
    }
    if (cfg.swipe3f_threshold <= 0 || cfg.swipe4f_threshold <= 0)
    {
        return false;
    }
    if (cfg.scan_time_units_per_ms == 0u)
    {
        return false;
    }
    return true;
}

DecodeStatus ValidateFrame(const TouchpadFrame& frame, const TouchpadConfig& cfg) noexcept
{
    if (!ValidateConfig(cfg))
    {
        return DecodeStatus::InvalidConfig;
    }
    if (frame.contact_count > kMaxTouchpadContacts)
    {
        return DecodeStatus::ContactCountOob;
    }
    for (u8 i = 0u; i < frame.contact_count; ++i)
    {
        const TouchpadContact& c = frame.contacts[i];
        if (c.x < 0 || c.x > cfg.max_x || c.y < 0 || c.y > cfg.max_y)
        {
            return DecodeStatus::CoordinateOob;
        }
        if (c.width < 0 || c.height < 0 || c.width > cfg.max_x || c.height > cfg.max_y)
        {
            return DecodeStatus::InvalidDimension;
        }
        for (u8 j = 0u; j < i; ++j)
        {
            if (frame.contacts[j].contact_id == c.contact_id)
            {
                return DecodeStatus::DuplicateContactId;
            }
        }
    }
    return DecodeStatus::Ok;
}

DecodeStatus DecodePtpReport(const u8* report, u32 len, const TouchpadConfig& cfg, TouchpadFrame* out_frame) noexcept
{
    if (report == nullptr || out_frame == nullptr)
    {
        return DecodeStatus::InvalidArg;
    }
    if (!ValidateConfig(cfg))
    {
        return DecodeStatus::InvalidConfig;
    }
    if (len < kPtpReportBytes)
    {
        return DecodeStatus::TruncatedReport;
    }
    if (report[0] == 0u)
    {
        return DecodeStatus::InvalidReportId;
    }

    const u8 count = report[48];
    if (count > kMaxTouchpadContacts)
    {
        return DecodeStatus::ContactCountOob;
    }

    TouchpadFrame parsed{};
    parsed.contact_count = count;
    parsed.scan_time = static_cast<u32>(ReadU16LE(&report[46]));
    parsed.button_down = (report[49] & kButtonDownMask) != 0u;

    for (u8 i = 0u; i < count; ++i)
    {
        const u32 off = 1u + (static_cast<u32>(i) * kPtpContactSlotBytes);
        const u8 flags = report[off];
        TouchpadContact& dst = parsed.contacts[i];
        dst.tip_switch = (flags & kFlagTipSwitch) != 0u;
        dst.confidence = (flags & kFlagConfidence) != 0u;
        dst.contact_id = static_cast<u8>((flags >> 2u) & 0x3Fu);
        dst.x = static_cast<i32>(ReadI16LE(&report[off + 1u]));
        dst.y = static_cast<i32>(ReadI16LE(&report[off + 3u]));
        dst.width = static_cast<i32>(ReadI16LE(&report[off + 5u]));
        dst.height = static_cast<i32>(ReadI16LE(&report[off + 7u]));
    }

    const DecodeStatus status = ValidateFrame(parsed, cfg);
    if (status != DecodeStatus::Ok)
    {
        return status;
    }

    *out_frame = parsed;
    return DecodeStatus::Ok;
}

bool EncodePtpReport(const TouchpadFrame& frame, u8* out_report, u32 out_cap, u8 report_id) noexcept
{
    if (out_report == nullptr || out_cap < kPtpReportBytes || report_id == 0u)
    {
        return false;
    }
    if (frame.contact_count > kMaxTouchpadContacts || frame.scan_time > 0xFFFFu)
    {
        return false;
    }

    for (u32 i = 0u; i < kPtpReportBytes; ++i)
    {
        out_report[i] = 0u;
    }
    out_report[0] = report_id;

    for (u8 i = 0u; i < frame.contact_count; ++i)
    {
        const TouchpadContact& c = frame.contacts[i];
        if (c.contact_id > kMaxContactIdValue)
        {
            return false;
        }
        if (c.x < -32768 || c.x > 32767 || c.y < -32768 || c.y > 32767 || c.width < -32768 || c.width > 32767 ||
            c.height < -32768 || c.height > 32767)
        {
            return false;
        }
        const u32 off = 1u + (static_cast<u32>(i) * kPtpContactSlotBytes);
        u8 flags = static_cast<u8>((c.contact_id & 0x3Fu) << 2u);
        if (c.tip_switch)
        {
            flags = static_cast<u8>(flags | kFlagTipSwitch);
        }
        if (c.confidence)
        {
            flags = static_cast<u8>(flags | kFlagConfidence);
        }
        out_report[off] = flags;
        WriteI16LE(&out_report[off + 1u], static_cast<i16>(c.x));
        WriteI16LE(&out_report[off + 3u], static_cast<i16>(c.y));
        WriteI16LE(&out_report[off + 5u], static_cast<i16>(c.width));
        WriteI16LE(&out_report[off + 7u], static_cast<i16>(c.height));
    }

    WriteU16LE(&out_report[46], static_cast<u16>(frame.scan_time));
    out_report[48] = frame.contact_count;
    out_report[49] = frame.button_down ? kButtonDownMask : 0u;
    return true;
}

PalmReason ClassifyPalm(const TouchpadContact& contact, const TouchpadConfig& cfg, i32 origin_x) noexcept
{
    if (!contact.confidence)
    {
        return PalmReason::LowConfidence;
    }
    if (contact.width > 0 && contact.height > 0)
    {
        const i64 area = static_cast<i64>(contact.width) * static_cast<i64>(contact.height);
        if (area > static_cast<i64>(cfg.palm_area_thresh))
        {
            return PalmReason::OversizedArea;
        }
    }
    if (cfg.edge_margin > 0)
    {
        const i32 eff_origin = (origin_x < 0) ? contact.x : origin_x;
        const i32 right_edge = cfg.max_x - cfg.edge_margin;
        if (eff_origin < cfg.edge_margin)
        {
            const i64 inward = static_cast<i64>(contact.x) - static_cast<i64>(eff_origin);
            if (contact.x < cfg.edge_margin && inward < static_cast<i64>(cfg.edge_inward_threshold))
            {
                return PalmReason::EdgeZone;
            }
        }
        else if (eff_origin > right_edge)
        {
            const i64 inward = static_cast<i64>(eff_origin) - static_cast<i64>(contact.x);
            if (contact.x > right_edge && inward < static_cast<i64>(cfg.edge_inward_threshold))
            {
                return PalmReason::EdgeZone;
            }
        }
    }
    return PalmReason::None;
}

u32 PointerAccelScaleQ8(u32 speed) noexcept
{
    // Piecewise-linear integer gain in Q8 fixed-point (256 = 1.0x):
    //   speed <=  16 -> 1.0x (256) precision zone
    //   16 < s <= 64 -> linear ramp 1.0x -> 2.0x (256 -> 512)
    //   64 < s <=160 -> linear ramp 2.0x -> 3.0x (512 -> 768)
    //   s > 160      -> capped at 3.0x (768)
    if (speed <= 16u)
    {
        return 256u;
    }
    if (speed <= 64u)
    {
        return 256u + (((speed - 16u) * 256u) / 48u);
    }
    if (speed <= 160u)
    {
        return 512u + (((speed - 64u) * 256u) / 96u);
    }
    return 768u;
}

void ApplyPointerAcceleration(i32 raw_dx, i32 raw_dy, i32* out_dx, i32* out_dy) noexcept
{
    const u64 ux = AbsDiffU64(raw_dx, 0);
    const u64 uy = AbsDiffU64(raw_dy, 0);
    const u32 speed = ISqrt64((ux * ux) + (uy * uy));
    const u32 scale_q8 = PointerAccelScaleQ8(speed);
    if (out_dx != nullptr)
    {
        *out_dx = ScaleDeltaQ8(raw_dx, scale_q8);
    }
    if (out_dy != nullptr)
    {
        *out_dy = ScaleDeltaQ8(raw_dy, scale_q8);
    }
}

// ---------------------------------------------------------------------------
// TouchpadTracker implementation
// ---------------------------------------------------------------------------

TouchpadTracker::TouchpadTracker(const TouchpadConfig& cfg) noexcept
{
    Configure(cfg);
}

void TouchpadTracker::Configure(const TouchpadConfig& cfg) noexcept
{
    m_config = ValidateConfig(cfg) ? cfg : TouchpadConfig{};
    Reset();
}

void TouchpadTracker::Reset() noexcept
{
    m_stats = TouchpadStats{};
    for (u8 i = 0u; i < kMaxTouchpadContacts; ++i)
    {
        m_slots[i] = TrackedContact{};
    }
    ResetSessionState();
}

void TouchpadTracker::ResetSessionState() noexcept
{
    m_prev_valid_count = 0u;
    m_tap_eligible = false;
    m_tap_peak_fingers = 0u;
    m_tap_start_time = 0u;

    m_two_mode = TwoFingerMode::Undecided;
    m_two_id_a = 0u;
    m_two_id_b = 0u;
    m_two_anchor_ax = 0;
    m_two_anchor_ay = 0;
    m_two_anchor_bx = 0;
    m_two_anchor_by = 0;
    m_two_prev_ax = 0;
    m_two_prev_ay = 0;
    m_two_prev_bx = 0;
    m_two_prev_by = 0;
    m_two_anchor_dist = 0u;
    m_two_ref_dist = 0u;
    m_scroll_accum_x = 0;
    m_scroll_accum_y = 0;

    m_swipe_anchor_x = 0;
    m_swipe_anchor_y = 0;
    m_swipe_fired = false;
    m_suppress_until_lift = false;
}

u32 TouchpadTracker::MaxTapTicks() const noexcept
{
    const u64 ticks = static_cast<u64>(m_config.tap_max_time_ms) * static_cast<u64>(m_config.scan_time_units_per_ms);
    return (ticks > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(ticks);
}

void TouchpadTracker::MarkValidSlotsSeen(const u8* valid_indices, u8 valid_count) noexcept
{
    for (u8 i = 0u; i < valid_count; ++i)
    {
        m_slots[valid_indices[i]].was_valid = true;
    }
}

DecodeStatus TouchpadTracker::ProcessRawReport(const u8* report, u32 len, TouchpadEvent* out_event) noexcept
{
    if (out_event != nullptr)
    {
        *out_event = TouchpadEvent::None();
    }
    TouchpadFrame frame{};
    const DecodeStatus status = DecodePtpReport(report, len, m_config, &frame);
    if (status != DecodeStatus::Ok)
    {
        ++m_stats.rejected_frames;
        return status;
    }
    const TouchpadEvent ev = ProcessFrame(frame);
    if (out_event != nullptr)
    {
        *out_event = ev;
    }
    return DecodeStatus::Ok;
}

TouchpadEvent TouchpadTracker::ProcessFrame(const TouchpadFrame& frame) noexcept
{
    if (ValidateFrame(frame, m_config) != DecodeStatus::Ok)
    {
        ++m_stats.rejected_frames;
        return TouchpadEvent::None();
    }
    ++m_stats.processed_frames;

    // Pass 1: Deactivate any tracked slot whose contact_id lifted or disappeared.
    for (u8 s = 0u; s < kMaxTouchpadContacts; ++s)
    {
        if (!m_slots[s].active)
        {
            continue;
        }
        bool still_touching = false;
        for (u8 i = 0u; i < frame.contact_count; ++i)
        {
            if (frame.contacts[i].tip_switch && frame.contacts[i].contact_id == m_slots[s].contact_id)
            {
                still_touching = true;
                break;
            }
        }
        if (!still_touching)
        {
            m_slots[s] = TrackedContact{};
        }
    }

    // Pass 2: Update existing active contacts and insert brand-new touchdowns.
    for (u8 i = 0u; i < frame.contact_count; ++i)
    {
        const TouchpadContact& c = frame.contacts[i];
        if (!c.tip_switch)
        {
            continue;
        }

        u8 slot_idx = kMaxTouchpadContacts;
        for (u8 s = 0u; s < kMaxTouchpadContacts; ++s)
        {
            if (m_slots[s].active && m_slots[s].contact_id == c.contact_id)
            {
                slot_idx = s;
                break;
            }
        }

        if (slot_idx < kMaxTouchpadContacts)
        {
            TrackedContact& tc = m_slots[slot_idx];
            tc.prev_x = tc.curr_x;
            tc.prev_y = tc.curr_y;
            tc.curr_x = c.x;
            tc.curr_y = c.y;

            if (tc.hard_palm)
            {
                ++m_stats.palm_suppressed_contacts;
            }
            else
            {
                const PalmReason reason = ClassifyPalm(c, m_config, tc.origin_x);
                if (reason == PalmReason::LowConfidence || reason == PalmReason::OversizedArea)
                {
                    tc.hard_palm = true;
                    tc.edge_suppressed = false;
                    ++m_stats.palm_suppressed_contacts;
                }
                else if (reason == PalmReason::EdgeZone && !tc.was_valid)
                {
                    tc.edge_suppressed = true;
                    ++m_stats.palm_suppressed_contacts;
                }
                else
                {
                    tc.edge_suppressed = false;
                }
            }
        }
        else
        {
            for (u8 s = 0u; s < kMaxTouchpadContacts; ++s)
            {
                if (!m_slots[s].active)
                {
                    slot_idx = s;
                    break;
                }
            }
            if (slot_idx >= kMaxTouchpadContacts)
            {
                continue;
            }
            TrackedContact& tc = m_slots[slot_idx];
            tc = TrackedContact{};
            tc.active = true;
            tc.contact_id = c.contact_id;
            tc.origin_x = c.x;
            tc.origin_y = c.y;
            tc.prev_x = c.x;
            tc.prev_y = c.y;
            tc.curr_x = c.x;
            tc.curr_y = c.y;

            const PalmReason reason = ClassifyPalm(c, m_config, c.x);
            if (reason == PalmReason::LowConfidence || reason == PalmReason::OversizedArea)
            {
                tc.hard_palm = true;
                ++m_stats.palm_suppressed_contacts;
            }
            else if (reason == PalmReason::EdgeZone)
            {
                tc.edge_suppressed = true;
                ++m_stats.palm_suppressed_contacts;
            }
        }
    }

    // Collect non-palm valid contacts.
    u8 valid_indices[kMaxTouchpadContacts]{};
    u8 valid_count = 0u;
    for (u8 s = 0u; s < kMaxTouchpadContacts; ++s)
    {
        if (m_slots[s].active && !m_slots[s].hard_palm && !m_slots[s].edge_suppressed)
        {
            valid_indices[valid_count++] = s;
        }
    }

    // All valid fingers lifted: check for 1F or 2F tap-to-click completion.
    if (valid_count == 0u)
    {
        TouchpadEvent ev = TouchpadEvent::None();
        if (m_prev_valid_count > 0u && m_tap_eligible && !frame.button_down && m_tap_peak_fingers >= 1u &&
            m_tap_peak_fingers <= 2u)
        {
            const u32 elapsed = ScanTimeDelta(m_tap_start_time, frame.scan_time);
            if (elapsed <= MaxTapTicks())
            {
                ev = TouchpadEvent::TapClick(m_tap_peak_fingers);
                ++m_stats.tap_events;
            }
        }
        ResetSessionState();
        return ev;
    }

    // Update tap eligibility across the touch session.
    if (m_prev_valid_count == 0u)
    {
        m_tap_start_time = frame.scan_time;
        m_tap_peak_fingers = valid_count;
        m_tap_eligible = (valid_count <= 2u) && !frame.button_down;
    }
    else
    {
        if (valid_count > m_tap_peak_fingers)
        {
            m_tap_peak_fingers = valid_count;
        }
        if (m_tap_peak_fingers > 2u || frame.button_down)
        {
            m_tap_eligible = false;
        }
        else if (m_tap_eligible && ScanTimeDelta(m_tap_start_time, frame.scan_time) > MaxTapTicks())
        {
            m_tap_eligible = false;
        }
    }

    if (m_tap_eligible)
    {
        const u64 max_r = static_cast<u64>(m_config.tap_max_move);
        const u64 max_r2 = max_r * max_r;
        for (u8 i = 0u; i < valid_count; ++i)
        {
            const TrackedContact& tc = m_slots[valid_indices[i]];
            const u64 ux = AbsDiffU64(tc.curr_x, tc.origin_x);
            const u64 uy = AbsDiffU64(tc.curr_y, tc.origin_y);
            if ((ux * ux) + (uy * uy) > max_r2)
            {
                m_tap_eligible = false;
                break;
            }
        }
    }

    if (m_suppress_until_lift)
    {
        MarkValidSlotsSeen(valid_indices, valid_count);
        m_prev_valid_count = valid_count;
        return TouchpadEvent::None();
    }

    // Dispatch by active valid finger count.
    if (valid_count == 1u)
    {
        TrackedContact& tc = m_slots[valid_indices[0]];
        TouchpadEvent ev = TouchpadEvent::None();
        if (m_prev_valid_count == 1u && tc.was_valid)
        {
            const i32 raw_dx = tc.curr_x - tc.prev_x;
            const i32 raw_dy = tc.curr_y - tc.prev_y;
            if ((raw_dx != 0 || raw_dy != 0) && !(m_tap_peak_fingers == 2u && m_tap_eligible))
            {
                i32 accel_dx = 0;
                i32 accel_dy = 0;
                ApplyPointerAcceleration(raw_dx, raw_dy, &accel_dx, &accel_dy);
                ev = TouchpadEvent::PointerMove(accel_dx, accel_dy);
                ++m_stats.pointer_events;
            }
        }
        else
        {
            // Entering 1F (or stepping down from 2F): reset 2F state, no cursor jump.
            m_two_mode = TwoFingerMode::Undecided;
            m_scroll_accum_x = 0;
            m_scroll_accum_y = 0;
        }
        tc.was_valid = true;
        m_prev_valid_count = 1u;
        return ev;
    }

    if (valid_count == 2u)
    {
        const TouchpadEvent ev = HandleTwoFinger(valid_indices);
        MarkValidSlotsSeen(valid_indices, valid_count);
        m_prev_valid_count = 2u;
        return ev;
    }

    if (valid_count == 3u || valid_count == 4u)
    {
        const TouchpadEvent ev = HandleMultiSwipe(valid_indices, valid_count);
        MarkValidSlotsSeen(valid_indices, valid_count);
        m_prev_valid_count = valid_count;
        return ev;
    }

    // 5 simultaneous valid fingers: suppress gesture ambiguity cleanly.
    m_two_mode = TwoFingerMode::Undecided;
    m_tap_eligible = false;
    MarkValidSlotsSeen(valid_indices, valid_count);
    m_prev_valid_count = valid_count;
    return TouchpadEvent::None();
}

TouchpadEvent TouchpadTracker::HandleTwoFinger(const u8* valid_indices) noexcept
{
    const TrackedContact& s0 = m_slots[valid_indices[0]];
    const TrackedContact& s1 = m_slots[valid_indices[1]];

    const bool direct_match =
        (m_prev_valid_count == 2u) && (s0.contact_id == m_two_id_a) && (s1.contact_id == m_two_id_b);
    const bool swapped_match =
        (m_prev_valid_count == 2u) && (s0.contact_id == m_two_id_b) && (s1.contact_id == m_two_id_a);

    if (!direct_match && !swapped_match)
    {
        m_two_mode = TwoFingerMode::Undecided;
        m_two_id_a = s0.contact_id;
        m_two_id_b = s1.contact_id;
        m_two_anchor_ax = s0.curr_x;
        m_two_anchor_ay = s0.curr_y;
        m_two_anchor_bx = s1.curr_x;
        m_two_anchor_by = s1.curr_y;
        m_two_prev_ax = s0.curr_x;
        m_two_prev_ay = s0.curr_y;
        m_two_prev_bx = s1.curr_x;
        m_two_prev_by = s1.curr_y;
        m_two_anchor_dist = ContactDistance(s0.curr_x, s0.curr_y, s1.curr_x, s1.curr_y);
        m_two_ref_dist = m_two_anchor_dist;
        m_scroll_accum_x = 0;
        m_scroll_accum_y = 0;
        return TouchpadEvent::None();
    }

    const TrackedContact& ca = direct_match ? s0 : s1;
    const TrackedContact& cb = direct_match ? s1 : s0;

    if (m_two_mode == TwoFingerMode::Undecided)
    {
        const i64 dax = static_cast<i64>(ca.curr_x) - static_cast<i64>(m_two_anchor_ax);
        const i64 day = static_cast<i64>(ca.curr_y) - static_cast<i64>(m_two_anchor_ay);
        const i64 dbx = static_cast<i64>(cb.curr_x) - static_cast<i64>(m_two_anchor_bx);
        const i64 dby = static_cast<i64>(cb.curr_y) - static_cast<i64>(m_two_anchor_by);

        const i64 cdx_2x = dax + dbx;
        const i64 cdy_2x = day + dby;
        const i64 cdx = cdx_2x / 2ll;
        const i64 cdy = cdy_2x / 2ll;

        const u64 ucx = (cdx < 0ll) ? (0ULL - static_cast<u64>(cdx)) : static_cast<u64>(cdx);
        const u64 ucy = (cdy < 0ll) ? (0ULL - static_cast<u64>(cdy)) : static_cast<u64>(cdy);
        const u64 cmove_u = ISqrt64((ucx * ucx) + (ucy * ucy));
        const i32 centroid_move = (cmove_u > 0x7FFFFFFFULL) ? 0x7FFFFFFF : static_cast<i32>(cmove_u);

        const u32 curr_dist = ContactDistance(ca.curr_x, ca.curr_y, cb.curr_x, cb.curr_y);
        const i64 radial_delta = static_cast<i64>(curr_dist) - static_cast<i64>(m_two_anchor_dist);
        const i64 radial_mag = (radial_delta < 0ll) ? -radial_delta : radial_delta;
        const i32 abs_radial = (radial_mag > 0x7FFFFFFFll) ? 0x7FFFFFFF : static_cast<i32>(radial_mag);

        const i64 dot = (dax * dbx) + (day * dby);

        const bool radial_ready = abs_radial >= m_config.pinch_threshold;
        const bool scroll_ready = centroid_move >= m_config.scroll_threshold;

        if (!radial_ready && !scroll_ready)
        {
            return TouchpadEvent::None();
        }

        const bool prefer_pinch =
            radial_ready && ((dot < 0ll) || (dot <= 0ll && abs_radial > centroid_move) ||
                             ((static_cast<i64>(abs_radial) * 2ll) >= (static_cast<i64>(centroid_move) * 3ll)));

        m_two_prev_ax = ca.curr_x;
        m_two_prev_ay = ca.curr_y;
        m_two_prev_bx = cb.curr_x;
        m_two_prev_by = cb.curr_y;
        m_tap_eligible = false;

        if (prefer_pinch)
        {
            m_two_mode = TwoFingerMode::Pinch;
            const i32 permille = ComputePinchPermille(m_two_anchor_dist, curr_dist);
            if (permille != 0)
            {
                m_two_ref_dist = curr_dist;
                ++m_stats.pinch_events;
                return TouchpadEvent::PinchZoom(permille);
            }
            return TouchpadEvent::None();
        }

        m_two_mode = TwoFingerMode::Scroll;
        m_scroll_accum_x = cdx_2x;
        m_scroll_accum_y = cdy_2x;
        const i64 raw_out_x = m_scroll_accum_x / 2ll;
        const i64 raw_out_y = m_scroll_accum_y / 2ll;
        m_scroll_accum_x -= raw_out_x * 2ll;
        m_scroll_accum_y -= raw_out_y * 2ll;
        const i32 out_x = (raw_out_x > 0x7FFFFFFFll)
                              ? 0x7FFFFFFF
                              : ((raw_out_x < -0x7FFFFFFFll) ? -0x7FFFFFFF : static_cast<i32>(raw_out_x));
        const i32 out_y = (raw_out_y > 0x7FFFFFFFll)
                              ? 0x7FFFFFFF
                              : ((raw_out_y < -0x7FFFFFFFll) ? -0x7FFFFFFF : static_cast<i32>(raw_out_y));
        if (out_x != 0 || out_y != 0)
        {
            ++m_stats.scroll_events;
            return TouchpadEvent::Scroll2F(out_x, out_y);
        }
        return TouchpadEvent::None();
    }

    if (m_two_mode == TwoFingerMode::Scroll)
    {
        const i64 step_x2 = (static_cast<i64>(ca.curr_x) - static_cast<i64>(m_two_prev_ax)) +
                            (static_cast<i64>(cb.curr_x) - static_cast<i64>(m_two_prev_bx));
        const i64 step_y2 = (static_cast<i64>(ca.curr_y) - static_cast<i64>(m_two_prev_ay)) +
                            (static_cast<i64>(cb.curr_y) - static_cast<i64>(m_two_prev_by));
        m_two_prev_ax = ca.curr_x;
        m_two_prev_ay = ca.curr_y;
        m_two_prev_bx = cb.curr_x;
        m_two_prev_by = cb.curr_y;

        m_scroll_accum_x += step_x2;
        m_scroll_accum_y += step_y2;
        const i64 raw_out_x = m_scroll_accum_x / 2ll;
        const i64 raw_out_y = m_scroll_accum_y / 2ll;
        m_scroll_accum_x -= raw_out_x * 2ll;
        m_scroll_accum_y -= raw_out_y * 2ll;
        const i32 out_x = (raw_out_x > 0x7FFFFFFFll)
                              ? 0x7FFFFFFF
                              : ((raw_out_x < -0x7FFFFFFFll) ? -0x7FFFFFFF : static_cast<i32>(raw_out_x));
        const i32 out_y = (raw_out_y > 0x7FFFFFFFll)
                              ? 0x7FFFFFFF
                              : ((raw_out_y < -0x7FFFFFFFll) ? -0x7FFFFFFF : static_cast<i32>(raw_out_y));
        if (out_x != 0 || out_y != 0)
        {
            ++m_stats.scroll_events;
            return TouchpadEvent::Scroll2F(out_x, out_y);
        }
        return TouchpadEvent::None();
    }

    // TwoFingerMode::Pinch
    const u32 curr_dist = ContactDistance(ca.curr_x, ca.curr_y, cb.curr_x, cb.curr_y);
    m_two_prev_ax = ca.curr_x;
    m_two_prev_ay = ca.curr_y;
    m_two_prev_bx = cb.curr_x;
    m_two_prev_by = cb.curr_y;

    const i32 permille = ComputePinchPermille(m_two_ref_dist, curr_dist);
    if (permille != 0)
    {
        m_two_ref_dist = curr_dist;
        ++m_stats.pinch_events;
        return TouchpadEvent::PinchZoom(permille);
    }
    return TouchpadEvent::None();
}

TouchpadEvent TouchpadTracker::HandleMultiSwipe(const u8* valid_indices, u8 valid_count) noexcept
{
    i64 sum_x = 0ll;
    i64 sum_y = 0ll;
    for (u8 i = 0u; i < valid_count; ++i)
    {
        sum_x += static_cast<i64>(m_slots[valid_indices[i]].curr_x);
        sum_y += static_cast<i64>(m_slots[valid_indices[i]].curr_y);
    }
    const i32 cx = static_cast<i32>(sum_x / static_cast<i64>(valid_count));
    const i32 cy = static_cast<i32>(sum_y / static_cast<i64>(valid_count));

    if (m_prev_valid_count != valid_count)
    {
        m_swipe_anchor_x = cx;
        m_swipe_anchor_y = cy;
        m_swipe_fired = false;
        m_two_mode = TwoFingerMode::Undecided;
        m_tap_eligible = false;
        return TouchpadEvent::None();
    }

    if (m_swipe_fired)
    {
        return TouchpadEvent::None();
    }

    const i32 dx = cx - m_swipe_anchor_x;
    const i32 dy = cy - m_swipe_anchor_y;
    const i32 adx = Abs32Clamped(dx);
    const i32 ady = Abs32Clamped(dy);
    const i32 thresh = (valid_count == 3u) ? m_config.swipe3f_threshold : m_config.swipe4f_threshold;

    if (adx < thresh && ady < thresh)
    {
        return TouchpadEvent::None();
    }

    SwipeDirection dir = SwipeDirection::None;
    if (adx >= ady)
    {
        dir = (dx > 0) ? SwipeDirection::Right : SwipeDirection::Left;
    }
    else
    {
        dir = (dy > 0) ? SwipeDirection::Down : SwipeDirection::Up;
    }

    m_swipe_fired = true;
    m_suppress_until_lift = true;
    ++m_stats.swipe_events;
    return (valid_count == 3u) ? TouchpadEvent::Swipe3F(dir) : TouchpadEvent::Swipe4F(dir);
}

// ---------------------------------------------------------------------------
// Boot-time self-test
// ---------------------------------------------------------------------------

void TouchpadSelfTest()
{
    if (!SelfTestPtpCodecAndBounds())
    {
        EmitSelftestFail("ptp-decode");
        return;
    }
    if (!SelfTestPalmRejection())
    {
        EmitSelftestFail("palm-reject");
        return;
    }
    if (!SelfTestPointerAndTap())
    {
        EmitSelftestFail("pointer-tap");
        return;
    }
    if (!SelfTestScrollAndPinch())
    {
        EmitSelftestFail("scroll-pinch");
        return;
    }
    if (!SelfTestMultiFingerSwipes())
    {
        EmitSelftestFail("swipe-3f-4f");
        return;
    }
    EmitSelftestPass("ptp-decode, palm-reject, pointer-tap, scroll-pinch, swipe-3f-4f");
}

} // namespace duetos::drivers::input::touchpad
