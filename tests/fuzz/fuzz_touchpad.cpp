// DuetOS -- Precision Touchpad (HID Usage Page 0x0D Digitizers / PTP) fuzz harness.
//
// Exercises the full HID PTP parsing, dynamic bit-packed report decoding,
// 50-byte wire PTP decoding, frame validation, multitouch gesture tracker,
// compositor gesture translator, and multi-device manager under libFuzzer +
// ASan + UBSan:
//   - ParsePtpReportDescriptor
//   - DecodeHidPtpReport / ProcessHidPtpReport
//   - DecodePtpReport / ValidateFrame
//   - TouchpadTracker::ProcessRawReport / ProcessFrame
//   - CompositorGestureTranslator::Translate
//   - TouchpadHidManager::RegisterDevice / IngestReport / UnregisterDevice
//
// Byte 0 selects the mode (0..6) so corpus seeds can drive every entry point
// directly from cycle 1 while libFuzzer mutates across all modes freely.

#include "debug/probes.h"
#include "drivers/input/touchpad.h"
#include "drivers/input/touchpad_hid.h"

#include <cstddef>
#include <cstdint>

namespace duetos::debug
{
// Self-test failure paths in touchpad.cpp / touchpad_hid.cpp reference
// ProbeFire; the harness never runs self-tests, so a no-op stub satisfies link.
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::drivers::input::touchpad;

constexpr usize kMaxFuzzInputBytes = 4096u;

// Canonical 2-contact bit-packed PTP descriptor (17-byte reports, Report ID 0x04)
// matching gen_touchpad_seeds.py Mode 2 reports.
constexpr u8 kCanonicalPtpDescriptor[] = {
    0x05u, 0x0Du, // Usage Page (Digitizers)
    0x09u, 0x05u, // Usage (Touch Pad)
    0xA1u, 0x01u, // Collection (Application)
    0x85u, 0x04u, //   Report ID (4)
    // Finger 0
    0x09u, 0x22u,        //   Usage (Finger)
    0xA1u, 0x02u,        //   Collection (Logical)
    0x09u, 0x42u,        //     Usage (Tip Switch)
    0x09u, 0x47u,        //     Usage (Confidence)
    0x15u, 0x00u,        //     Logical Minimum (0)
    0x25u, 0x01u,        //     Logical Maximum (1)
    0x75u, 0x01u,        //     Report Size (1)
    0x95u, 0x02u,        //     Report Count (2)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x09u, 0x51u,        //     Usage (Contact Identifier)
    0x25u, 0x3Fu,        //     Logical Maximum (63)
    0x75u, 0x06u,        //     Report Size (6)
    0x95u, 0x01u,        //     Report Count (1)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x05u, 0x01u,        //     Usage Page (Generic Desktop)
    0x09u, 0x30u,        //     Usage (X)
    0x26u, 0x00u, 0x08u, //     Logical Maximum (2048)
    0x75u, 0x0Cu,        //     Report Size (12)
    0x95u, 0x01u,        //     Report Count (1)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x09u, 0x31u,        //     Usage (Y)
    0x26u, 0x00u, 0x05u, //     Logical Maximum (1280)
    0x75u, 0x0Cu,        //     Report Size (12)
    0x95u, 0x01u,        //     Report Count (1)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x05u, 0x0Du,        //     Usage Page (Digitizers)
    0x09u, 0x48u,        //     Usage (Width)
    0x09u, 0x49u,        //     Usage (Height)
    0x26u, 0xFFu, 0x03u, //     Logical Maximum (1023)
    0x75u, 0x0Au,        //     Report Size (10)
    0x95u, 0x02u,        //     Report Count (2)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0xC0u,               //   End Collection (Finger 0)
    // Finger 1
    0x09u, 0x22u,        //   Usage (Finger)
    0xA1u, 0x02u,        //   Collection (Logical)
    0x09u, 0x42u,        //     Usage (Tip Switch)
    0x09u, 0x47u,        //     Usage (Confidence)
    0x15u, 0x00u,        //     Logical Minimum (0)
    0x25u, 0x01u,        //     Logical Maximum (1)
    0x75u, 0x01u,        //     Report Size (1)
    0x95u, 0x02u,        //     Report Count (2)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x09u, 0x51u,        //     Usage (Contact Identifier)
    0x25u, 0x3Fu,        //     Logical Maximum (63)
    0x75u, 0x06u,        //     Report Size (6)
    0x95u, 0x01u,        //     Report Count (1)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x05u, 0x01u,        //     Usage Page (Generic Desktop)
    0x09u, 0x30u,        //     Usage (X)
    0x26u, 0x00u, 0x08u, //     Logical Maximum (2048)
    0x75u, 0x0Cu,        //     Report Size (12)
    0x95u, 0x01u,        //     Report Count (1)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x09u, 0x31u,        //     Usage (Y)
    0x26u, 0x00u, 0x05u, //     Logical Maximum (1280)
    0x75u, 0x0Cu,        //     Report Size (12)
    0x95u, 0x01u,        //     Report Count (1)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0x05u, 0x0Du,        //     Usage Page (Digitizers)
    0x09u, 0x48u,        //     Usage (Width)
    0x09u, 0x49u,        //     Usage (Height)
    0x26u, 0xFFu, 0x03u, //     Logical Maximum (1023)
    0x75u, 0x0Au,        //     Report Size (10)
    0x95u, 0x02u,        //     Report Count (2)
    0x81u, 0x02u,        //     Input (Data, Var, Abs)
    0xC0u,               //   End Collection (Finger 1)
    // Global ScanTime, ContactCount, Button, Padding
    0x09u, 0x56u,                                    //   Usage (Scan Time)
    0x15u, 0x00u,                                    //   Logical Minimum (0)
    0x27u, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x75u, 0x10u, //   Report Size (16)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x02u,                                    //   Input (Data, Var, Abs)
    0x09u, 0x54u,                                    //   Usage (Contact Count)
    0x25u, 0x05u,                                    //   Logical Maximum (5)
    0x75u, 0x04u,                                    //   Report Size (4)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x02u,                                    //   Input (Data, Var, Abs)
    0x05u, 0x09u,                                    //   Usage Page (Button)
    0x09u, 0x01u,                                    //   Usage (Button 1)
    0x25u, 0x01u,                                    //   Logical Maximum (1)
    0x75u, 0x01u,                                    //   Report Size (1)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x02u,                                    //   Input (Data, Var, Abs)
    0x75u, 0x03u,                                    //   Report Size (3)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x03u,                                    //   Input (Const, Var, Abs)
    0xC0u,                                           // End Collection
};

u16 ReadU16LE(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

i16 ReadI16LE(const u8* p) noexcept
{
    return static_cast<i16>(ReadU16LE(p));
}

i32 ReadI32LE(const u8* p) noexcept
{
    const u32 v = static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
                  (static_cast<u32>(p[3]) << 24u);
    return static_cast<i32>(v);
}

void FuzzModeDescriptorOnly(const u8* buf, usize len) noexcept
{
    PtpDescriptorLayout layout{};
    if (ParsePtpReportDescriptor(buf, len, &layout) == PtpParseStatus::Ok)
    {
        TouchpadFrame frame{};
        (void)DecodeHidPtpReport(layout, buf, len, &frame);
    }
}

void FuzzModeDescriptorAndReports(const u8* buf, usize len) noexcept
{
    if (len < 2u)
    {
        return;
    }
    const usize desc_len = static_cast<usize>(ReadU16LE(buf));
    const u8* payload = buf + 2u;
    const usize rem = len - 2u;
    const usize clamped_desc = (desc_len <= rem) ? desc_len : rem;

    PtpDescriptorLayout layout{};
    if (ParsePtpReportDescriptor(payload, clamped_desc, &layout) != PtpParseStatus::Ok)
    {
        return;
    }

    const u8* reports = payload + clamped_desc;
    const usize reports_len = rem - clamped_desc;
    const usize step = (layout.report_bytes > 0u) ? static_cast<usize>(layout.report_bytes) : 1u;

    TouchpadTracker tracker{};
    CompositorGestureTranslator xlat{};
    usize off = 0u;
    for (u32 n = 0u; n < 16u && off < reports_len; ++n)
    {
        const usize avail = reports_len - off;
        TouchpadFrame frame{};
        const DecodeStatus st = DecodeHidPtpReport(layout, reports + off, avail, &frame, tracker.Config());
        if (st == DecodeStatus::Ok)
        {
            (void)ValidateFrame(frame, tracker.Config());
            const TouchpadEvent ev = tracker.ProcessFrame(frame);
            (void)xlat.Translate(ev);
        }
        off += (avail >= step) ? step : avail;
    }
}

void FuzzModeCanonicalHidReports(const u8* buf, usize len) noexcept
{
    PtpDescriptorLayout layout{};
    if (ParsePtpReportDescriptor(kCanonicalPtpDescriptor, sizeof(kCanonicalPtpDescriptor), &layout) !=
        PtpParseStatus::Ok)
    {
        return;
    }

    TouchpadTracker tracker{};
    CompositorGestureTranslator xlat{};
    const usize step = static_cast<usize>(layout.report_bytes);
    usize off = 0u;
    for (u32 n = 0u; n < 32u && off < len; ++n)
    {
        const usize avail = len - off;
        TouchpadEvent ev{};
        if (ProcessHidPtpReport(layout, buf + off, avail, tracker, &ev) == DecodeStatus::Ok)
        {
            (void)xlat.Translate(ev);
        }
        off += (avail >= step) ? step : avail;
    }
}

void FuzzModeWirePtpReports(const u8* buf, usize len) noexcept
{
    const TouchpadConfig cfg{};
    TouchpadTracker tracker(cfg);
    CompositorGestureTranslator xlat{};

    // First try full buffer as-is (exercises truncated / oversized reports).
    TouchpadFrame single{};
    const u32 len32 = static_cast<u32>(len);
    (void)DecodePtpReport(buf, len32, cfg, &single);

    // Then stream 50-byte wire PTP reports into ProcessRawReport -> Translate.
    usize off = 0u;
    for (u32 n = 0u; n < 32u && off < len; ++n)
    {
        const u32 avail = static_cast<u32>(len - off);
        TouchpadEvent ev{};
        const DecodeStatus st = tracker.ProcessRawReport(buf + off, avail, &ev);
        if (st == DecodeStatus::Ok)
        {
            (void)xlat.Translate(ev);
        }
        off += (avail >= kPtpReportBytes) ? static_cast<usize>(kPtpReportBytes) : static_cast<usize>(avail);
    }
}

void FuzzModeFramesAndConfig(const u8* buf, usize len) noexcept
{
    TouchpadConfig cfg{};
    usize off = 0u;
    if (len >= 16u)
    {
        cfg.max_x = static_cast<i32>(ReadI16LE(buf + 0u));
        cfg.max_y = static_cast<i32>(ReadI16LE(buf + 2u));
        cfg.edge_margin = static_cast<i32>(ReadI16LE(buf + 4u));
        cfg.edge_inward_threshold = static_cast<i32>(ReadI16LE(buf + 6u));
        cfg.palm_area_thresh = static_cast<i32>(ReadU16LE(buf + 8u)) * 16;
        cfg.tap_max_time_ms = static_cast<u32>(ReadU16LE(buf + 10u));
        cfg.scroll_threshold = static_cast<i32>(buf[12]);
        cfg.pinch_threshold = static_cast<i32>(buf[13]);
        cfg.swipe3f_threshold = static_cast<i32>(buf[14]);
        cfg.swipe4f_threshold = static_cast<i32>(buf[15]);
        off = 16u;
    }

    (void)ValidateConfig(cfg);
    TouchpadTracker tracker(cfg);
    CompositorGestureTranslator xlat{};

    // Each synthesized frame consumes 4 header bytes + N * 9 contact bytes.
    for (u32 iter = 0u; iter < 16u && (off + 4u) <= len; ++iter)
    {
        TouchpadFrame frame{};
        frame.contact_count = buf[off + 0u];
        frame.scan_time = static_cast<u32>(ReadU16LE(buf + off + 1u));
        frame.button_down = (buf[off + 3u] & 1u) != 0u;
        off += 4u;

        const u8 to_read = (frame.contact_count <= kMaxTouchpadContacts) ? frame.contact_count : kMaxTouchpadContacts;
        for (u8 i = 0u; i < to_read && (off + 9u) <= len; ++i)
        {
            const u8 flags = buf[off + 0u];
            frame.contacts[i].tip_switch = (flags & 0x01u) != 0u;
            frame.contacts[i].confidence = (flags & 0x02u) != 0u;
            frame.contacts[i].contact_id = static_cast<u8>((flags >> 2u) & 0x3Fu);
            frame.contacts[i].x = static_cast<i32>(ReadI16LE(buf + off + 1u));
            frame.contacts[i].y = static_cast<i32>(ReadI16LE(buf + off + 3u));
            frame.contacts[i].width = static_cast<i32>(ReadI16LE(buf + off + 5u));
            frame.contacts[i].height = static_cast<i32>(ReadI16LE(buf + off + 7u));
            off += 9u;
        }

        (void)ValidateFrame(frame, cfg);
        const TouchpadEvent ev = tracker.ProcessFrame(frame);
        (void)xlat.Translate(ev);
    }
}

void FuzzModeGestureTranslator(const u8* buf, usize len) noexcept
{
    CompositorGestureConfig gcfg{};
    usize off = 0u;
    if (len >= 8u)
    {
        gcfg.pointer_smooth_q8 = ReadU16LE(buf + 0u);
        gcfg.natural_scroll = (buf[2] & 1u) != 0u;
        gcfg.scroll_divisor = static_cast<i32>(ReadI16LE(buf + 4u));
        gcfg.zoom_step_permille = static_cast<i32>(ReadI16LE(buf + 6u));
        off = 8u;
    }

    (void)ValidateGestureConfig(gcfg);
    CompositorGestureTranslator xlat(gcfg);

    // Each event record is 16 bytes: kind(1), fingers(1), dir(1), pad(1), dx(4), dy(4), scale(4).
    while ((off + 16u) <= len)
    {
        TouchpadEvent ev{};
        ev.kind = static_cast<TouchpadEventKind>(buf[off + 0u]);
        ev.fingers = buf[off + 1u];
        ev.direction = static_cast<SwipeDirection>(buf[off + 2u]);
        ev.dx = ReadI32LE(buf + off + 4u);
        ev.dy = ReadI32LE(buf + off + 8u);
        ev.scale_delta_permille = ReadI32LE(buf + off + 12u);
        (void)xlat.Translate(ev);
        off += 16u;
    }
}

void FuzzModeManagerLifecycle(const u8* buf, usize len) noexcept
{
    if (len < 2u)
    {
        return;
    }
    const usize desc_len = static_cast<usize>(ReadU16LE(buf));
    const u8* payload = buf + 2u;
    const usize rem = len - 2u;
    const usize clamped_desc = (desc_len <= rem) ? desc_len : rem;

    TouchpadHidManager& mgr = GlobalTouchpadHidManager();
    mgr.Reset();

    u32 dev_id = kInvalidTouchpadDeviceId;
    if (mgr.RegisterDevice(payload, clamped_desc, &dev_id) == PtpParseStatus::Ok)
    {
        TouchpadHidDeviceSnapshot snap{};
        (void)mgr.GetDeviceSnapshot(dev_id, &snap);
        const usize step = (snap.report_bytes > 0u) ? static_cast<usize>(snap.report_bytes) : 1u;

        const u8* reports = payload + clamped_desc;
        const usize reports_len = rem - clamped_desc;
        usize off = 0u;
        for (u32 n = 0u; n < 16u && off < reports_len; ++n)
        {
            const usize avail = reports_len - off;
            CompositorGestureAction action{};
            TouchpadEvent ev{};
            (void)mgr.IngestReport(dev_id, reports + off, avail, &action, &ev);
            off += (avail >= step) ? step : avail;
        }
        (void)mgr.GetDeviceSnapshot(dev_id, &snap);
        (void)mgr.UnregisterDevice(dev_id);
    }
    mgr.Reset();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kMaxFuzzInputBytes)
    {
        return 0;
    }

    const u8 mode = static_cast<u8>(data[0] % 7u);
    const auto* buf = reinterpret_cast<const u8*>(data + 1u);
    const usize len = static_cast<usize>(size - 1u);

    switch (mode)
    {
    case 0u:
        FuzzModeDescriptorOnly(buf, len);
        break;
    case 1u:
        FuzzModeDescriptorAndReports(buf, len);
        break;
    case 2u:
        FuzzModeCanonicalHidReports(buf, len);
        break;
    case 3u:
        FuzzModeWirePtpReports(buf, len);
        break;
    case 4u:
        FuzzModeFramesAndConfig(buf, len);
        break;
    case 5u:
        FuzzModeGestureTranslator(buf, len);
        break;
    case 6u:
    default:
        FuzzModeManagerLifecycle(buf, len);
        break;
    }

    return 0;
}
