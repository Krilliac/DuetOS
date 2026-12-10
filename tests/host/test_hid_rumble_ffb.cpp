// test_hid_rumble_ffb.cpp -- hosted test for gamepad rumble + DirectInput8 force feedback.
//
// Covers, end to end through the freestanding seams:
//   1. kernel/drivers/input/hid_gamepad.cpp (the real TU, hosted seam):
//      GamepadEncodeRumbleReport (generic XInput-style + descriptor-driven
//      Output reports), GamepadBindRumbleSink / GamepadSetRumble /
//      GamepadGetRumble, redundant-write suppression, transport failure,
//      disconnect teardown, FFB capability advertisement, Output-item layout
//      extraction, and the driver's own GamepadSelfTest().
//   2. userland/libs/common/duet_xinput.h: duet_xinput_set_state (NULL /
//      index / disconnected validation, mute latch zeroing) and
//      duet_xinput_enable_ex (silence on XInputEnable(FALSE), restore on TRUE).
//   3. userland/libs/dinput8/dinput8_gamepad.h: the IDirectInputEffect engine
//      -- GUID catalogue, EnumEffects, bounded effect pool (zero leaks),
//      parameter validation, constant / periodic magnitude -> motor scaling,
//      duration / delay / pause clocks, SendForceFeedbackCommand semantics and
//      the sync-with-dedupe transport push.
//
// hid_gamepad.cpp's kind check calls hid::HidParseDescriptor, whose production
// implementation lives behind the Rust usbhid staticlib; a minimal C++ stub
// (below, same as test_hid_gamepad.cpp) classifies the top-level usage.

#include "host_test_helper.h"

#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/hid_descriptor.h"

#include "../../userland/libs/common/duet_xinput.h"
#include "../../userland/libs/dinput8/dinput8_gamepad.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>

namespace duetos::drivers::usb::hid
{

bool HidParseDescriptor(const u8* buf, u32 len, HidReportSummary* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr)
        return false;

    u16 page = 0;
    u32 pos = 0;
    while (pos < len)
    {
        const u8 prefix = buf[pos];
        u32 dataSize = prefix & 0x03u;
        if (dataSize == 3)
            dataSize = 4;
        if (pos + 1 + dataSize > len)
            break;
        u32 value = 0;
        for (u32 i = 0; i < dataSize; ++i)
            value |= u32(buf[pos + 1 + i]) << (8u * i);
        const u8 itemType = (prefix >> 2) & 0x03u;
        const u8 itemTag = (prefix >> 4) & 0x0Fu;
        if (itemType == 1 && itemTag == 0)
            page = u16(value);
        else if (itemType == 2 && itemTag == 0 && out->top_usage == 0 && page == kUsagePageGeneric)
        {
            out->top_usage_page = page;
            out->top_usage = u16(value);
        }
        pos += 1 + dataSize;
    }

    out->parse_ok = true;
    switch (out->top_usage)
    {
    case kUsageGenericGamepad:
        out->primary_kind = DeviceKind::Gamepad;
        break;
    case kUsageGenericJoystick:
        out->primary_kind = DeviceKind::Joystick;
        break;
    default:
        out->primary_kind = DeviceKind::Other;
        break;
    }
    return true;
}

} // namespace duetos::drivers::usb::hid

using namespace duetos::drivers::input;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u8;

namespace
{

// ---------------------------------------------------------------------------
// 1. Kernel side: encoder + slot table
// ---------------------------------------------------------------------------

struct RumbleCapture
{
    u32 calls = 0;
    u32 len = 0;
    std::array<u8, kGamepadRumbleReportMax> bytes{};
    bool accept = true;
};

bool CaptureRumbleReport(void* ctx, const u8* report, u32 len)
{
    auto* cap = static_cast<RumbleCapture*>(ctx);
    if (cap == nullptr || report == nullptr || len > kGamepadRumbleReportMax)
        return false;
    ++cap->calls;
    cap->len = len;
    for (u32 i = 0; i < len; ++i)
        cap->bytes[i] = report[i];
    return cap->accept;
}

HidGamepadLayout MakePadLayout()
{
    HidGamepadLayout lay{};
    lay.valid = true;
    lay.x = {true, true, 8, 0, -128, 127};
    lay.button_offset_bits = 16;
    lay.button_count = 4;
    return lay;
}

GamepadReportField Field(u8 bits, u32 offset, i32 lo, i32 hi)
{
    GamepadReportField f{};
    f.present = true;
    f.is_signed = lo < 0;
    f.bit_size = bits;
    f.bit_offset = offset;
    f.logical_min = lo;
    f.logical_max = hi;
    return f;
}

void TestEncoder()
{
    std::array<u8, kGamepadRumbleReportMax> out{};
    const HidGamepadLayout generic = MakePadLayout();

    // Generic XInput-style report: 00 08 00 <left> <right> 00 00 00.
    EXPECT_EQ(GamepadEncodeRumbleReport(generic, 0xFFFF, 0x8000, out.data(), static_cast<u32>(out.size())), 8u);
    const u8 expect_generic[8] = {0x00, 0x08, 0x00, 0xFF, 0x80, 0x00, 0x00, 0x00};
    EXPECT_TRUE(std::memcmp(out.data(), expect_generic, 8) == 0);

    EXPECT_EQ(GamepadEncodeRumbleReport(generic, 0, 0, out.data(), static_cast<u32>(out.size())), 8u);
    EXPECT_EQ(out[3], 0u);
    EXPECT_EQ(out[4], 0u);
    // A non-zero request never rounds down to "off": 0x0100 -> level 1, 0x0001 -> 0 (below half a step).
    GamepadEncodeRumbleReport(generic, 0x0100, 0x0001, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(out[3], 1u);
    EXPECT_EQ(out[4], 0u);
    // Buffer too small / null.
    EXPECT_EQ(GamepadEncodeRumbleReport(generic, 1, 1, out.data(), 7), 0u);
    EXPECT_EQ(GamepadEncodeRumbleReport(generic, 1, 1, nullptr, 8), 0u);

    // Descriptor-driven: report ID 3, two 16-bit Magnitude fields 0..10000.
    HidGamepadLayout pid = MakePadLayout();
    pid.rumble_present = true;
    pid.rumble_report_id = 3;
    pid.rumble_report_size_bits = 32;
    pid.rumble_left = Field(16, 0, 0, 10000);
    pid.rumble_right = Field(16, 16, 0, 10000);
    EXPECT_EQ(GamepadEncodeRumbleReport(pid, 0xFFFF, 0x8000, out.data(), static_cast<u32>(out.size())), 5u);
    const u8 expect_pid[5] = {0x03, 0x10, 0x27, 0x88, 0x13}; // 10000 = 0x2710, 5000 = 0x1388 (little endian)
    EXPECT_TRUE(std::memcmp(out.data(), expect_pid, 5) == 0);
    // ID byte counts against the cap.
    EXPECT_EQ(GamepadEncodeRumbleReport(pid, 1, 1, out.data(), 4), 0u);

    // No report ID: no prefix byte.
    HidGamepadLayout noid = pid;
    noid.rumble_report_id = 0;
    EXPECT_EQ(GamepadEncodeRumbleReport(noid, 0xFFFF, 0, out.data(), static_cast<u32>(out.size())), 4u);
    EXPECT_EQ(out[0], 0x10u);
    EXPECT_EQ(out[1], 0x27u);
    EXPECT_EQ(out[2], 0u);

    // Signed 8-bit fields: full speed -> +127, off -> -128 (0x80), half -> 0.
    HidGamepadLayout sgn = MakePadLayout();
    sgn.rumble_present = true;
    sgn.rumble_report_size_bits = 16;
    sgn.rumble_left = Field(8, 0, -128, 127);
    sgn.rumble_right = Field(8, 8, -128, 127);
    GamepadEncodeRumbleReport(sgn, 0xFFFF, 0, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(out[0], 0x7Fu);
    EXPECT_EQ(out[1], 0x80u);
    GamepadEncodeRumbleReport(sgn, 0x8000, 0x8000, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(out[0], 0x00u);

    // Degenerate logical range falls back to the field's full unsigned width.
    HidGamepadLayout flat = MakePadLayout();
    flat.rumble_present = true;
    flat.rumble_report_size_bits = 16;
    flat.rumble_left = Field(8, 0, 0, 0);
    flat.rumble_right = Field(8, 8, 0, 0);
    GamepadEncodeRumbleReport(flat, 0xFFFF, 0x8000, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(out[0], 0xFFu);
    EXPECT_EQ(out[1], 0x80u);

    // Sub-byte field at a non-byte-aligned offset: bits 4..7 of byte 0.
    HidGamepadLayout nib = MakePadLayout();
    nib.rumble_present = true;
    nib.rumble_report_size_bits = 8;
    nib.rumble_left = Field(4, 4, 0, 15);
    GamepadEncodeRumbleReport(nib, 0xFFFF, 0, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(out[0], 0xF0u);
    // Single-motor descriptor drives its one motor with the stronger request.
    GamepadEncodeRumbleReport(nib, 0, 0xFFFF, out.data(), static_cast<u32>(out.size()));
    EXPECT_EQ(out[0], 0xF0u);

    // A descriptor report larger than the encoder's cap is refused, not truncated.
    HidGamepadLayout huge = pid;
    huge.rumble_report_size_bits = 8 * 128;
    EXPECT_EQ(GamepadEncodeRumbleReport(huge, 1, 1, out.data(), static_cast<u32>(out.size())), 0u);
}

void TestSlotRumble()
{
    const HidGamepadLayout lay = MakePadLayout();
    const u32 slot = GamepadConnect(&lay);
    EXPECT_TRUE(slot < kGamepadMaxSlots);
    RumbleCapture cap{};

    GamepadCapabilities caps{};
    EXPECT_TRUE(GamepadGetCapabilities(slot, &caps));
    EXPECT_EQ(caps.flags, 0u);
    EXPECT_EQ(caps.left_motor, 0u);

    // No sink yet: the command is stored, nothing is dispatched.
    EXPECT_TRUE(GamepadSetRumble(slot, 0x1234, 0x4321));
    u16 l = 0;
    u16 r = 0;
    EXPECT_TRUE(GamepadGetRumble(slot, &l, &r));
    EXPECT_EQ(l, 0x1234u);
    EXPECT_EQ(r, 0x4321u);
    EXPECT_EQ(cap.calls, 0u);

    EXPECT_TRUE(GamepadBindRumbleSink(slot, CaptureRumbleReport, &cap));
    EXPECT_TRUE(GamepadGetCapabilities(slot, &caps));
    EXPECT_EQ(caps.flags, kGamepadCapsFfbSupported);
    EXPECT_EQ(caps.left_motor, 255u);
    EXPECT_EQ(caps.right_motor, 255u);

    // Dispatch + exact bytes.
    EXPECT_TRUE(GamepadSetRumble(slot, 0xFFFF, 0x8000));
    EXPECT_EQ(cap.calls, 1u);
    EXPECT_EQ(cap.len, 8u);
    const u8 expect_on[8] = {0x00, 0x08, 0x00, 0xFF, 0x80, 0x00, 0x00, 0x00};
    EXPECT_TRUE(std::memcmp(cap.bytes.data(), expect_on, 8) == 0);

    // Unchanged speeds are not re-sent (a game polling SetState every frame).
    EXPECT_TRUE(GamepadSetRumble(slot, 0xFFFF, 0x8000));
    EXPECT_EQ(cap.calls, 1u);
    // Changed speeds are.
    EXPECT_TRUE(GamepadSetRumble(slot, 0, 0));
    EXPECT_EQ(cap.calls, 2u);
    const u8 expect_off[8] = {0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    EXPECT_TRUE(std::memcmp(cap.bytes.data(), expect_off, 8) == 0);
    EXPECT_TRUE(GamepadGetRumble(slot, &l, &r));
    EXPECT_EQ(l, 0u);
    EXPECT_EQ(r, 0u);

    // Transport failure is reported, the command is still recorded, and the
    // failed write is retried (never marked as sent).
    cap.accept = false;
    EXPECT_FALSE(GamepadSetRumble(slot, 0x4000, 0x4000));
    EXPECT_EQ(cap.calls, 3u);
    EXPECT_TRUE(GamepadGetRumble(slot, &l, &r));
    EXPECT_EQ(l, 0x4000u);
    cap.accept = true;
    EXPECT_TRUE(GamepadSetRumble(slot, 0x4000, 0x4000));
    EXPECT_EQ(cap.calls, 4u);

    // Null out pointers are rejected.
    EXPECT_FALSE(GamepadGetRumble(slot, nullptr, &r));
    EXPECT_FALSE(GamepadGetRumble(slot, &l, nullptr));

    // Disconnect clears the transport and the stored speeds.
    GamepadDisconnect(slot);
    EXPECT_FALSE(GamepadSetRumble(slot, 1, 1));
    EXPECT_FALSE(GamepadGetRumble(slot, &l, &r));
    EXPECT_FALSE(GamepadBindRumbleSink(slot, CaptureRumbleReport, &cap));
    EXPECT_FALSE(GamepadSetRumble(kGamepadMaxSlots, 1, 1));
    EXPECT_FALSE(GamepadBindRumbleSink(kGamepadMaxSlots, CaptureRumbleReport, &cap));

    // A reconnect on the same slot inherits neither the sink nor motor state.
    const u32 slot2 = GamepadConnect(&lay);
    EXPECT_EQ(slot2, slot);
    const u32 before = cap.calls;
    EXPECT_TRUE(GamepadGetCapabilities(slot2, &caps));
    EXPECT_EQ(caps.flags, 0u);
    EXPECT_TRUE(GamepadGetRumble(slot2, &l, &r));
    EXPECT_EQ(l, 0u);
    EXPECT_TRUE(GamepadSetRumble(slot2, 0xFFFF, 0xFFFF));
    EXPECT_EQ(cap.calls, before);

    // Binding nullptr clears an installed sink.
    EXPECT_TRUE(GamepadBindRumbleSink(slot2, CaptureRumbleReport, &cap));
    EXPECT_TRUE(GamepadBindRumbleSink(slot2, nullptr, nullptr));
    EXPECT_TRUE(GamepadGetCapabilities(slot2, &caps));
    EXPECT_EQ(caps.flags, 0u);
    GamepadDisconnect(slot2);
}

void TestOutputLayoutExtraction()
{
    // Input: 10 buttons + 6 pad bits + X/Y; Output: report ID 5, two PID
    // Magnitude bytes 0..255; a trailing Report ID 7 Output item must not
    // disturb the input report ID.
    static const u8 desc[] = {
        0x05, 0x01,       // Usage Page (Generic Desktop)
        0x09, 0x05,       // Usage (Gamepad)
        0xA1, 0x01,       // Collection (Application)
        0x05, 0x09,       //   Usage Page (Button)
        0x19, 0x01,       //   Usage Minimum (1)
        0x29, 0x0A,       //   Usage Maximum (10)
        0x15, 0x00,       //   Logical Minimum (0)
        0x25, 0x01,       //   Logical Maximum (1)
        0x95, 0x0A,       //   Report Count (10)
        0x75, 0x01,       //   Report Size (1)
        0x81, 0x02,       //   Input (Data,Var,Abs)
        0x95, 0x01,       //   Report Count (1)
        0x75, 0x06,       //   Report Size (6)
        0x81, 0x01,       //   Input (Cnst)
        0x05, 0x01,       //   Usage Page (Generic Desktop)
        0x09, 0x30,       //   Usage (X)
        0x09, 0x31,       //   Usage (Y)
        0x15, 0x80,       //   Logical Minimum (-128)
        0x25, 0x7F,       //   Logical Maximum (127)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x02,       //   Report Count (2)
        0x81, 0x02,       //   Input (Data,Var,Abs)
        0x85, 0x05,       //   Report ID (5)
        0x05, 0x0F,       //   Usage Page (Physical Interface Device)
        0x09, 0x70,       //   Usage (Magnitude)
        0x09, 0x70,       //   Usage (Magnitude)
        0x15, 0x00,       //   Logical Minimum (0)
        0x26, 0xFF, 0x00, //   Logical Maximum (255)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x02,       //   Report Count (2)
        0x91, 0x02,       //   Output (Data,Var,Abs)
        0x85, 0x07,       //   Report ID (7)
        0x05, 0x08,       //   Usage Page (LED)
        0x09, 0x01,       //   Usage (Num Lock)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x01,       //   Report Count (1)
        0x91, 0x02,       //   Output (Data,Var,Abs) -- not a motor
        0xC0,             // End Collection
    };
    HidGamepadLayout lay{};
    EXPECT_TRUE(GamepadExtractLayout(desc, sizeof(desc), &lay));
    EXPECT_EQ(lay.report_id, 0u); // Input items carried no Report ID
    EXPECT_TRUE(lay.rumble_present);
    EXPECT_EQ(lay.rumble_report_id, 5u);
    EXPECT_EQ(lay.rumble_report_size_bits, 16u);
    EXPECT_EQ(lay.rumble_left.bit_offset, 0u);
    EXPECT_EQ(lay.rumble_right.bit_offset, 8u);
    EXPECT_EQ(lay.rumble_left.bit_size, 8u);
    EXPECT_EQ(lay.rumble_left.logical_max, 255);

    std::array<u8, kGamepadRumbleReportMax> out{};
    EXPECT_EQ(GamepadEncodeRumbleReport(lay, 0xFFFF, 0x8000, out.data(), static_cast<u32>(out.size())), 3u);
    const u8 expect[3] = {0x05, 0xFF, 0x80};
    EXPECT_TRUE(std::memcmp(out.data(), expect, 3) == 0);

    // A pad with no Output items keeps the generic encoder.
    static const u8 plain[] = {
        0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x04, 0x15, 0x00, 0x25,
        0x01, 0x95, 0x04, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x04, 0x81, 0x01, 0xC0,
    };
    HidGamepadLayout plain_lay{};
    EXPECT_TRUE(GamepadExtractLayout(plain, sizeof(plain), &plain_lay));
    EXPECT_FALSE(plain_lay.rumble_present);
    EXPECT_EQ(GamepadEncodeRumbleReport(plain_lay, 0xFFFF, 0xFFFF, out.data(), static_cast<u32>(out.size())), 8u);

    // Feature Main item (0xB1) MUST clear local Usage state per HID 1.11 §6.2.2.8:
    // a PID Magnitude Usage attached to a Feature item must not leak into a
    // subsequent Output item on the same page.
    static const u8 feature_leak[] = {
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x05, // Usage (Gamepad)
        0xA1, 0x01, // Collection (Application)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, 0x29, 0x04, 0x15, 0x00, 0x25, 0x01, 0x95, 0x04, 0x75,
        0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x04, 0x81, 0x01, 0x05, 0x0F, //   Usage Page (Physical Interface Device)
        0x09, 0x70, //   Usage (Magnitude) -- belongs ONLY to Feature below
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0xB1, 0x02, //   Feature (Data,Var,Abs) -- MUST clear local usage!
        0x91, 0x02, //   Output (Data,Var,Abs) -- no Usage specified -> not rumble
        0xC0,
    };
    HidGamepadLayout feat_lay{};
    EXPECT_TRUE(GamepadExtractLayout(feature_leak, sizeof(feature_leak), &feat_lay));
    EXPECT_FALSE(feat_lay.rumble_present);

    // Crafted huge Report Count on Output must saturate cleanly without u32 wrap,
    // and GamepadEncodeRumbleReport must reject the oversized descriptor report.
    static const u8 huge_out[] = {
        0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x04, 0x15,
        0x00, 0x25, 0x01, 0x95, 0x04, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x04,
        0x81, 0x01, 0x05, 0x0F, 0x09, 0x70, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, // Report Size (8)
        0x97, 0x01, 0x00, 0x00, 0x40, // Report Count (0x40000001): 8 * 0x40000001 would wrap u32 to 8!
        0x91, 0x02,                   // Output (Data,Var,Abs)
        0xC0,
    };
    HidGamepadLayout huge_lay{};
    EXPECT_TRUE(GamepadExtractLayout(huge_out, sizeof(huge_out), &huge_lay));
    EXPECT_TRUE(huge_lay.rumble_present);
    EXPECT_TRUE(huge_lay.rumble_report_size_bits > kGamepadRumbleReportMax * 8u);
    EXPECT_EQ(GamepadEncodeRumbleReport(huge_lay, 0xFFFF, 0xFFFF, out.data(), static_cast<u32>(out.size())), 0u);

    // Hand-crafted wraparound bit_offset near UINT32_MAX must not wrap InsertBitsLE
    // into byte 0 of the output buffer.
    HidGamepadLayout wrap_lay = MakePadLayout();
    wrap_lay.rumble_present = true;
    wrap_lay.rumble_report_size_bits = 16;
    wrap_lay.rumble_left = Field(8, 0xFFFFFFFCu, 0, 255);
    out.fill(0xAA);
    EXPECT_EQ(GamepadEncodeRumbleReport(wrap_lay, 0xFFFF, 0, out.data(), static_cast<u32>(out.size())), 2u);
    EXPECT_EQ(out[0], 0u);
    EXPECT_EQ(out[1], 0u);
}

// ---------------------------------------------------------------------------
// 2. XInput: set_state + enable_ex
// ---------------------------------------------------------------------------

struct FakeXi
{
    struct Call
    {
        uint32_t slot;
        uint32_t left;
        uint32_t right;
    };
    std::array<DuetGamepadWire, DUET_XINPUT_MAX_SLOTS> wires{};
    std::array<Call, 32> log{};
    int calls = 0;
    int fail_rumble = 0;
};

int FakeQuery(uint32_t idx, DuetGamepadWire* out, void* ctx)
{
    auto* f = static_cast<FakeXi*>(ctx);
    if (f == nullptr || idx >= DUET_XINPUT_MAX_SLOTS)
        return 0;
    *out = f->wires[idx];
    return out->connected != 0u ? 1 : 0;
}

int FakeRumble(uint32_t slot, uint32_t left, uint32_t right, void* ctx)
{
    auto* f = static_cast<FakeXi*>(ctx);
    if (f->calls < static_cast<int>(f->log.size()))
        f->log[static_cast<size_t>(f->calls)] = {slot, left, right};
    ++f->calls;
    return f->fail_rumble;
}

void TestXInputSetState()
{
    FakeXi fx{};
    fx.wires[0].connected = 1;
    fx.wires[2].connected = 1;
    DuetXInputContext ctx{};
    DuetXInputVibration vib{0x4000, 0x2000};

    // Argument validation happens before any syscall; out-of-range user_index
    // (>= 4) returns ERROR_DEVICE_NOT_CONNECTED (1167) per Windows XInput 1.3/1.4,
    // while NULL vibration returns ERROR_BAD_ARGUMENTS (160).
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, nullptr, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(duet_xinput_set_state(&ctx, 4, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0xFF, &vib, FakeQuery, FakeRumble, &fx),
              DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    EXPECT_EQ(duet_xinput_set_state(nullptr, 0, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(fx.calls, 0);

    // Disconnected slot: ERROR_DEVICE_NOT_CONNECTED, no rumble syscall.
    EXPECT_EQ(duet_xinput_set_state(&ctx, 1, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    EXPECT_EQ(fx.calls, 0);

    // Connected slot: success and the exact motor values reach the syscall.
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(fx.calls, 1);
    EXPECT_EQ(fx.log[0].slot, 0u);
    EXPECT_EQ(fx.log[0].left, 0x4000u);
    EXPECT_EQ(fx.log[0].right, 0x2000u);

    // Mute latch: XInputEnable(FALSE) silences the active motor, and only the
    // slot that was rumbling (slot 2 never rumbled -> no syscall).
    duet_xinput_enable_ex(&ctx, 0, FakeQuery, FakeRumble, &fx);
    EXPECT_EQ(fx.calls, 2);
    EXPECT_EQ(fx.log[1].slot, 0u);
    EXPECT_EQ(fx.log[1].left, 0u);
    EXPECT_EQ(fx.log[1].right, 0u);
    EXPECT_EQ(duet_xinput_is_enabled(&ctx), 0);

    // While muted a request is accepted but drives (0, 0); it is remembered.
    vib = {0x8000, 0x1000};
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(fx.calls, 3);
    EXPECT_EQ(fx.log[2].left, 0u);
    EXPECT_EQ(fx.log[2].right, 0u);

    // XInputEnable(TRUE) restores the most recent request.
    duet_xinput_enable_ex(&ctx, 1, FakeQuery, FakeRumble, &fx);
    EXPECT_EQ(fx.calls, 4);
    EXPECT_EQ(fx.log[3].slot, 0u);
    EXPECT_EQ(fx.log[3].left, 0x8000u);
    EXPECT_EQ(fx.log[3].right, 0x1000u);
    EXPECT_EQ(duet_xinput_is_enabled(&ctx), 1);

    // Stopping rumble then toggling the latch costs no further syscalls.
    vib = {0, 0};
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_SUCCESS);
    const int after_stop = fx.calls;
    duet_xinput_enable_ex(&ctx, 0, FakeQuery, FakeRumble, &fx);
    duet_xinput_enable_ex(&ctx, 1, FakeQuery, FakeRumble, &fx);
    EXPECT_EQ(fx.calls, after_stop);

    // Slots are independent.
    vib = {0x1111, 0x2222};
    EXPECT_EQ(duet_xinput_set_state(&ctx, 2, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(fx.log[static_cast<size_t>(fx.calls - 1)].slot, 2u);

    // An unplugged pad forgets its request: unmuting later pokes nothing.
    fx.wires[2].connected = 0;
    EXPECT_EQ(duet_xinput_set_state(&ctx, 2, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    const int after_unplug = fx.calls;
    duet_xinput_enable_ex(&ctx, 0, FakeQuery, FakeRumble, &fx);
    duet_xinput_enable_ex(&ctx, 1, FakeQuery, FakeRumble, &fx);
    EXPECT_EQ(fx.calls, after_unplug);

    // Pad unplugged while muted: duet_xinput_enable_ex must clear the slot's
    // remembered rumble when it observes the disconnect so a replacement pad
    // plugged into the same slot does not inherit stale vibration on unmute.
    fx.wires[2].connected = 1;
    vib = {0x9000, 0x7000};
    EXPECT_EQ(duet_xinput_set_state(&ctx, 2, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_SUCCESS);
    duet_xinput_enable_ex(&ctx, 0, FakeQuery, FakeRumble, &fx); // muted & silenced
    fx.wires[2].connected = 0;                                  // unplugged while muted
    const int before_unmute_unplugged = fx.calls;
    duet_xinput_enable_ex(&ctx, 1, FakeQuery, FakeRumble, &fx); // sees slot 2 disconnected, clears state
    EXPECT_EQ(fx.calls, before_unmute_unplugged);
    fx.wires[2].connected = 1; // new pad plugged into slot 2
    duet_xinput_enable_ex(&ctx, 0, FakeQuery, FakeRumble, &fx);
    duet_xinput_enable_ex(&ctx, 1, FakeQuery, FakeRumble, &fx);
    EXPECT_EQ(fx.calls, before_unmute_unplugged); // zero stale rumble sent

    // A transport failure (pad vanished between query and write) maps to
    // ERROR_DEVICE_NOT_CONNECTED.
    fx.fail_rumble = 1;
    vib = {1, 1};
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, &vib, FakeQuery, FakeRumble, &fx), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    fx.fail_rumble = 0;

    // Missing callbacks are bad arguments, not crashes.
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, &vib, nullptr, FakeRumble, &fx), DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(duet_xinput_set_state(&ctx, 0, &vib, FakeQuery, nullptr, &fx), DUET_XINPUT_ERROR_BAD_ARGUMENTS);
}

// ---------------------------------------------------------------------------
// 3. DirectInput8 force feedback
// ---------------------------------------------------------------------------

struct EnumCount
{
    int count = 0;
    int stop_after = 0;
    bool unicode = false;
    std::array<DuetDiGuid, 16> guids{};
    std::array<uint32_t, 16> types{};
    std::array<char, 64> first_name{};
    std::array<uint16_t, 64> first_name_w{};
};

int CountEffect(const void* raw, void* ctx)
{
    auto* rec = static_cast<EnumCount*>(ctx);
    DuetDiGuid guid{};
    uint32_t type = 0;
    if (rec->unicode)
    {
        const auto* info = static_cast<const DuetDiEffectInfoW*>(raw);
        EXPECT_EQ(info->dwSize, static_cast<uint32_t>(sizeof(DuetDiEffectInfoW)));
        guid = info->guid;
        type = info->dwEffType;
        if (rec->count == 0)
        {
            for (size_t i = 0; i < 63 && info->tszName[i] != 0; ++i)
                rec->first_name_w[i] = info->tszName[i];
        }
    }
    else
    {
        const auto* info = static_cast<const DuetDiEffectInfoA*>(raw);
        EXPECT_EQ(info->dwSize, static_cast<uint32_t>(sizeof(DuetDiEffectInfoA)));
        guid = info->guid;
        type = info->dwEffType;
        if (rec->count == 0)
        {
            for (size_t i = 0; i < 63 && info->tszName[i] != '\0'; ++i)
                rec->first_name[i] = info->tszName[i];
        }
    }
    if (rec->count < 16)
    {
        rec->guids[static_cast<size_t>(rec->count)] = guid;
        rec->types[static_cast<size_t>(rec->count)] = type;
    }
    ++rec->count;
    if (rec->stop_after > 0 && rec->count >= rec->stop_after)
        return DUET_DIENUM_STOP;
    return DUET_DIENUM_CONTINUE;
}

struct FfRumbleLog
{
    int calls = 0;
    uint32_t slot = 99;
    uint32_t left = 0;
    uint32_t right = 0;
    int fail = 0;
};

int FfRumble(uint32_t slot, uint32_t left, uint32_t right, void* ctx)
{
    auto* log = static_cast<FfRumbleLog*>(ctx);
    ++log->calls;
    if (log->fail != 0)
        return 1;
    log->slot = slot;
    log->left = left;
    log->right = right;
    return 0;
}

DuetDiEffectDesc BaseDesc()
{
    DuetDiEffectDesc d{};
    d.dwSize = DUET_DIEFFECT_SIZE;
    d.dwDuration = DUET_DI_INFINITE;
    d.dwGain = 10000;
    return d;
}

// Creates an effect of `kind` (constant: `mag` lMagnitude; periodic: dwMagnitude
// = mag, period_us) in `dev`, returning its pool index or -1.
int MakeEffect(DuetDiFfDevice* dev, uint32_t kind, int32_t mag, uint32_t gain = 10000,
               uint32_t duration_us = DUET_DI_INFINITE, uint32_t period_us = 100000, uint32_t delay_us = 0)
{
    DuetDiEffectDesc d = BaseDesc();
    d.dwGain = gain;
    d.dwDuration = duration_us;
    d.dwStartDelay = delay_us;
    DuetDiConstantForce cf{mag};
    DuetDiRampForce rf{mag, 0};
    DuetDiPeriodic pf{static_cast<uint32_t>(mag), 0, 0, period_us};
    if (kind == kDuetDiFfConstant)
    {
        d.cbTypeSpecificParams = sizeof(cf);
        d.lpvTypeSpecificParams = &cf;
    }
    else if (kind == kDuetDiFfRamp)
    {
        d.cbTypeSpecificParams = sizeof(rf);
        d.lpvTypeSpecificParams = &rf;
    }
    else
    {
        d.cbTypeSpecificParams = sizeof(pf);
        d.lpvTypeSpecificParams = &pf;
    }
    const int idx = duet_di8_ff_alloc(dev, kind);
    if (idx < 0)
        return -1;
    if (duet_di8_ff_apply_params(&dev->fx[idx], &d, DUET_DIEP_ALLPARAMS) != DUET_DI_OK)
    {
        duet_di8_ff_free(dev, idx);
        return -1;
    }
    return idx;
}

void Mix(const DuetDiFfDevice& dev, uint64_t now_ms, uint32_t* l, uint32_t* r)
{
    duet_di8_ff_mix(&dev, now_ms, l, r);
}

void TestFfCatalog()
{
    // Struct sizes the COM ABI depends on.
    EXPECT_EQ(sizeof(DuetDiConstantForce), 4u);
    EXPECT_EQ(sizeof(DuetDiRampForce), 8u);
    EXPECT_EQ(sizeof(DuetDiPeriodic), 16u);
    EXPECT_EQ(sizeof(DuetDiEffectInfoA), 292u);
    EXPECT_EQ(sizeof(DuetDiEffectInfoW), 552u);
    if (sizeof(void*) == 8)
    {
        EXPECT_EQ(DUET_DIEFFECT_SIZE, 80u);
        EXPECT_EQ(DUET_DIEFFECT_DX5_SIZE, 72u);
    }

    // Every stock GUID_* round-trips to its kind and the seven are distinct.
    const DuetDiGuid constant = duet_di8_ff_guid(kDuetDiFfConstant);
    EXPECT_EQ(constant.Data1, 0x13541C20u); // GUID_ConstantForce
    EXPECT_EQ(duet_di8_ff_guid(kDuetDiFfRamp).Data1, 0x13541C21u);
    EXPECT_EQ(duet_di8_ff_guid(kDuetDiFfSquare).Data1, 0x13541C22u);
    EXPECT_EQ(duet_di8_ff_guid(kDuetDiFfSine).Data1, 0x13541C23u);
    EXPECT_EQ(duet_di8_ff_guid(kDuetDiFfTriangle).Data1, 0x13541C24u);
    EXPECT_EQ(duet_di8_ff_guid(kDuetDiFfSawUp).Data1, 0x13541C25u);
    EXPECT_EQ(duet_di8_ff_guid(kDuetDiFfSawDown).Data1, 0x13541C26u);
    for (uint32_t k = 1; k <= DUET_DI8_FF_KIND_COUNT; ++k)
    {
        const DuetDiGuid g = duet_di8_ff_guid(k);
        EXPECT_EQ(duet_di8_ff_kind_from_guid(&g), k);
        for (uint32_t j = k + 1; j <= DUET_DI8_FF_KIND_COUNT; ++j)
        {
            const DuetDiGuid other = duet_di8_ff_guid(j);
            EXPECT_EQ(duet_di8_guid_eq(&g, &other), 0);
        }
    }
    // GUID_Spring {13541C27-...} (unsupported) and a slot GUID map to nothing.
    DuetDiGuid spring = duet_di8_ff_guid(kDuetDiFfConstant);
    spring.Data1 = 0x13541C27u;
    EXPECT_EQ(duet_di8_ff_kind_from_guid(&spring), kDuetDiFfNone);
    const DuetDiGuid slot_guid = duet_di8_slot_guid(0);
    EXPECT_EQ(duet_di8_ff_kind_from_guid(&slot_guid), kDuetDiFfNone);
    EXPECT_EQ(duet_di8_ff_kind_from_guid(nullptr), kDuetDiFfNone);
    const DuetDiGuid iid_effect = duet_di8_iid_effect();
    EXPECT_EQ(iid_effect.Data1, 0xE7E1F7C0u);

    // EnumEffects: ALL = 7 (ANSI + wide), per-class filters, early stop.
    {
        EnumCount rec{};
        EXPECT_EQ(duet_di8_ff_enum_effects(DUET_DIEFT_ALL, CountEffect, &rec, 0), DUET_DI_OK);
        EXPECT_EQ(rec.count, 7);
        EXPECT_STREQ(rec.first_name.data(), "Constant Force");
        EXPECT_EQ(rec.types[0] & 0xFFu, DUET_DIEFT_CONSTANTFORCE);
        EXPECT_TRUE((rec.types[0] & DUET_DIEFT_STARTDELAY) != 0u);
    }
    {
        EnumCount rec{};
        rec.unicode = true;
        EXPECT_EQ(duet_di8_ff_enum_effects(DUET_DIEFT_ALL, CountEffect, &rec, 1), DUET_DI_OK);
        EXPECT_EQ(rec.count, 7);
        EXPECT_EQ(rec.first_name_w[0], static_cast<uint16_t>('C'));
    }
    {
        EnumCount rec{};
        duet_di8_ff_enum_effects(DUET_DIEFT_CONSTANTFORCE, CountEffect, &rec, 0);
        EXPECT_EQ(rec.count, 1);
        EnumCount ramp{};
        duet_di8_ff_enum_effects(DUET_DIEFT_RAMPFORCE, CountEffect, &ramp, 0);
        EXPECT_EQ(ramp.count, 1);
        EnumCount periodic{};
        duet_di8_ff_enum_effects(DUET_DIEFT_PERIODIC, CountEffect, &periodic, 0);
        EXPECT_EQ(periodic.count, 5); // sine, square, triangle, sawtooth up / down
        EnumCount condition{};
        duet_di8_ff_enum_effects(4u /* DIEFT_CONDITION */, CountEffect, &condition, 0);
        EXPECT_EQ(condition.count, 0);
        EnumCount early{};
        early.stop_after = 3;
        duet_di8_ff_enum_effects(DUET_DIEFT_ALL, CountEffect, &early, 0);
        EXPECT_EQ(early.count, 3);
    }
    EXPECT_EQ(duet_di8_ff_enum_effects(DUET_DIEFT_ALL, nullptr, nullptr, 0), DUET_DIERR_INVALIDARG);

    // GetEffectInfo helpers fill the matching struct.
    DuetDiEffectInfoA info_a{};
    duet_di8_ff_fill_info_a(kDuetDiFfSine, &info_a);
    EXPECT_STREQ(info_a.tszName, "Sine Wave");
    EXPECT_EQ(info_a.dwEffType & 0xFFu, DUET_DIEFT_PERIODIC);
}

void TestFfPoolAndParams()
{
    auto dev = std::make_unique<DuetDiFfDevice>();
    std::memset(dev.get(), 0, sizeof(*dev));

    // The pool is bounded at DUET_DI8_FF_MAX_EFFECTS (16) and zero-leaks.
    std::array<int, DUET_DI8_FF_MAX_EFFECTS> idx{};
    for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
    {
        idx[i] = duet_di8_ff_alloc(dev.get(), kDuetDiFfConstant);
        EXPECT_TRUE(idx[i] >= 0);
    }
    EXPECT_EQ(dev->live_effects, DUET_DI8_FF_MAX_EFFECTS);
    EXPECT_EQ(duet_di8_ff_alloc(dev.get(), kDuetDiFfSine), -1); // DIERR_DEVICEFULL
    duet_di8_ff_free(dev.get(), idx[3]);
    EXPECT_EQ(dev->live_effects, DUET_DI8_FF_MAX_EFFECTS - 1u);
    EXPECT_EQ(duet_di8_ff_alloc(dev.get(), kDuetDiFfSine), idx[3]); // the freed slot is reused
    for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
    {
        duet_di8_ff_free(dev.get(), static_cast<int>(i));
        duet_di8_ff_free(dev.get(), static_cast<int>(i)); // idempotent
    }
    EXPECT_EQ(dev->live_effects, 0u);
    for (const auto& fx : dev->fx)
        EXPECT_EQ(fx.in_use, 0u);
    EXPECT_EQ(duet_di8_ff_alloc(dev.get(), kDuetDiFfNone), -1);
    EXPECT_EQ(duet_di8_ff_alloc(dev.get(), DUET_DI8_FF_KIND_COUNT + 1u), -1);
    duet_di8_ff_free(dev.get(), -1);
    duet_di8_ff_free(dev.get(), 999);
    EXPECT_EQ(dev->live_effects, 0u);

    // Parameter validation leaves the effect untouched on failure.
    const int c = duet_di8_ff_alloc(dev.get(), kDuetDiFfConstant);
    DuetDiEffectDesc d = BaseDesc();
    DuetDiConstantForce cf{-10000};
    d.cbTypeSpecificParams = sizeof(cf);
    d.lpvTypeSpecificParams = &cf;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], &d, DUET_DIEP_ALLPARAMS), DUET_DI_OK);
    EXPECT_EQ(dev->fx[c].magnitude, -10000);

    cf.lMagnitude = 10001; // out of range
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], &d, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(dev->fx[c].magnitude, -10000);
    cf.lMagnitude = 0;
    d.dwGain = 10001; // gain out of range
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], &d, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    d.dwGain = 10000;
    d.cbTypeSpecificParams = 2; // undersized type-specific block
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], &d, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    d.cbTypeSpecificParams = sizeof(cf);
    d.lpvTypeSpecificParams = nullptr;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], &d, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    d.lpvTypeSpecificParams = &cf;
    d.dwSize = 8; // smaller than any DIEFFECT
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], &d, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[c], nullptr, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(dev->fx[c].magnitude, -10000);
    EXPECT_EQ(dev->fx[c].gain, 10000u);

    // Periodic: magnitude <= 10000, period non-zero.
    const int s = duet_di8_ff_alloc(dev.get(), kDuetDiFfSine);
    DuetDiPeriodic pf{10001, 0, 0, 1000};
    DuetDiEffectDesc pd = BaseDesc();
    pd.cbTypeSpecificParams = sizeof(pf);
    pd.lpvTypeSpecificParams = &pf;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[s], &pd, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    pf.dwMagnitude = 10000;
    pf.dwPeriod = 0;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[s], &pd, DUET_DIEP_ALLPARAMS), DUET_DIERR_INVALIDARG);
    pf.dwPeriod = 25000;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[s], &pd, DUET_DIEP_ALLPARAMS), DUET_DI_OK);
    EXPECT_EQ(dev->fx[s].period_us, 25000u);

    // GetParameters round-trips what SetParameters stored.
    DuetDiPeriodic out_pf{};
    DuetDiEffectDesc got = BaseDesc();
    got.dwGain = 0;
    got.dwDuration = 0;
    got.cbTypeSpecificParams = sizeof(out_pf);
    got.lpvTypeSpecificParams = &out_pf;
    EXPECT_EQ(duet_di8_ff_get_params(&dev->fx[s], &got, DUET_DIEP_ALLPARAMS), DUET_DI_OK);
    EXPECT_EQ(got.dwGain, 10000u);
    EXPECT_EQ(got.dwDuration, DUET_DI_INFINITE);
    EXPECT_EQ(out_pf.dwMagnitude, 10000u);
    EXPECT_EQ(out_pf.dwPeriod, 25000u);
    got.cbTypeSpecificParams = 4; // too small: reports the needed size
    EXPECT_EQ(duet_di8_ff_get_params(&dev->fx[s], &got, DUET_DIEP_TYPESPECIFICPARAMS), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(got.cbTypeSpecificParams, static_cast<uint32_t>(sizeof(DuetDiPeriodic)));

    // A partial SetParameters (gain only) does not require type-specific data.
    DuetDiEffectDesc gain_only = BaseDesc();
    gain_only.dwGain = 2500;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[s], &gain_only, DUET_DIEP_GAIN), DUET_DI_OK);
    EXPECT_EQ(dev->fx[s].gain, 2500u);
    EXPECT_EQ(dev->fx[s].period_us, 25000u);

    // DirectInput8 CreateEffect(NULL lpeff): allowed; allocates default effect
    // (not downloaded, not started) ready for subsequent SetParameters.
    const DuetDiGuid const_guid = duet_di8_ff_guid(kDuetDiFfConstant);
    int null_idx = -1;
    EXPECT_EQ(duet_di8_ff_create(dev.get(), &const_guid, nullptr, &null_idx), DUET_DI_OK);
    EXPECT_TRUE(null_idx >= 0);
    EXPECT_EQ(dev->fx[null_idx].kind, kDuetDiFfConstant);
    EXPECT_EQ(dev->fx[null_idx].downloaded, 0u);
    EXPECT_EQ(dev->fx[null_idx].started, 0u);
    EXPECT_EQ(dev->fx[null_idx].gain, DUET_DI_FFNOMINALMAX);

    // SetParameters with DIEP_NODOWNLOAD updates parameters without downloading.
    DuetDiConstantForce cf_nd{7500};
    DuetDiEffectDesc nd = BaseDesc();
    nd.dwGain = 8000;
    nd.cbTypeSpecificParams = sizeof(cf_nd);
    nd.lpvTypeSpecificParams = &cf_nd;
    EXPECT_EQ(duet_di8_ff_set_params(dev.get(), null_idx, &nd, DUET_DIEP_ALLPARAMS | DUET_DIEP_NODOWNLOAD, 1000),
              DUET_DI_OK);
    EXPECT_EQ(dev->fx[null_idx].magnitude, 7500);
    EXPECT_EQ(dev->fx[null_idx].gain, 8000u);
    EXPECT_EQ(dev->fx[null_idx].downloaded, 0u);
    EXPECT_EQ(dev->fx[null_idx].started, 0u);

    // SetParameters with DIEP_NODOWNLOAD | DIEP_START on an undownloaded effect
    // MUST NOT implicitly set downloaded = 1; fails with DIERR_INVALIDARG.
    EXPECT_EQ(
        duet_di8_ff_set_params(dev.get(), null_idx, &nd, DUET_DIEP_GAIN | DUET_DIEP_NODOWNLOAD | DUET_DIEP_START, 1000),
        DUET_DIERR_INVALIDARG);
    EXPECT_EQ(dev->fx[null_idx].downloaded, 0u);
    EXPECT_EQ(dev->fx[null_idx].started, 0u);

    // Once downloaded (SetParameters without DIEP_NODOWNLOAD), DIEP_NODOWNLOAD |
    // DIEP_START succeeds and starts playback.
    EXPECT_EQ(duet_di8_ff_set_params(dev.get(), null_idx, &nd, DUET_DIEP_GAIN, 1000), DUET_DI_OK);
    EXPECT_EQ(dev->fx[null_idx].downloaded, 1u);
    EXPECT_EQ(dev->fx[null_idx].started, 0u);
    EXPECT_EQ(
        duet_di8_ff_set_params(dev.get(), null_idx, &nd, DUET_DIEP_GAIN | DUET_DIEP_NODOWNLOAD | DUET_DIEP_START, 1000),
        DUET_DI_OK);
    EXPECT_EQ(dev->fx[null_idx].started, 1u);

    duet_di8_ff_free(dev.get(), null_idx);
    duet_di8_ff_free(dev.get(), s);
    duet_di8_ff_free(dev.get(), c);
    EXPECT_EQ(dev->live_effects, 0u);
}

void TestFfMotorMapping()
{
    auto dev = std::make_unique<DuetDiFfDevice>();
    std::memset(dev.get(), 0, sizeof(*dev));
    uint32_t l = 1;
    uint32_t r = 1;

    // Idle device: silent.
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 0u);
    EXPECT_EQ(r, 0u);

    // Constant force: +/-10000 at full gain drives both motors to 0xFFFF; sign is irrelevant to a motor.
    const int pos = MakeEffect(dev.get(), kDuetDiFfConstant, 10000);
    EXPECT_TRUE(pos >= 0);
    // Not started / not downloaded: silent.
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 0u);
    EXPECT_EQ(duet_di8_ff_start(dev.get(), pos, 1, DUET_DIES_NODOWNLOAD, 1000), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(duet_di8_ff_start(dev.get(), pos, 1, 0, 1000), DUET_DI_OK);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 65535u);
    EXPECT_EQ(r, 65535u);
    duet_di8_ff_stop(dev.get(), pos);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 0u);

    const int neg = MakeEffect(dev.get(), kDuetDiFfConstant, -10000);
    EXPECT_EQ(duet_di8_ff_start(dev.get(), neg, 1, 0, 1000), DUET_DI_OK);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 65535u);
    EXPECT_EQ(r, 65535u);
    duet_di8_ff_free(dev.get(), neg);
    duet_di8_ff_free(dev.get(), pos);

    // Gain scales the effect: 5000 magnitude at 5000 gain -> strength 2500 -> level 64 of 255.
    const int g = MakeEffect(dev.get(), kDuetDiFfConstant, 5000, 5000);
    EXPECT_EQ(duet_di8_ff_start(dev.get(), g, 1, 0, 1000), DUET_DI_OK);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 64u * 257u);
    EXPECT_EQ(r, 64u * 257u);
    EXPECT_EQ(duet_di8_ff_strength_to_motor(0), 0u);
    EXPECT_EQ(duet_di8_ff_strength_to_motor(10000), 65535u);
    EXPECT_EQ(duet_di8_ff_strength_to_motor(5000), 128u * 257u);
    EXPECT_EQ(duet_di8_ff_strength_to_motor(99999), 65535u); // saturates
    duet_di8_ff_free(dev.get(), g);

    // Gain 0 is legal and silent.
    const int g0 = MakeEffect(dev.get(), kDuetDiFfConstant, 10000, 0);
    duet_di8_ff_start(dev.get(), g0, 1, 0, 1000);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 0u);
    duet_di8_ff_free(dev.get(), g0);

    // Periodic effects pick ONE motor by period: slow (>= 40 ms) -> left, fast -> right.
    for (uint32_t kind = kDuetDiFfSine; kind <= kDuetDiFfSawDown; ++kind)
    {
        const int slow = MakeEffect(dev.get(), kind, 10000, 10000, DUET_DI_INFINITE, 100000);
        duet_di8_ff_start(dev.get(), slow, 1, 0, 1000);
        Mix(*dev, 1000, &l, &r);
        EXPECT_EQ(l, 65535u);
        EXPECT_EQ(r, 0u);
        duet_di8_ff_free(dev.get(), slow);

        const int fast = MakeEffect(dev.get(), kind, 10000, 10000, DUET_DI_INFINITE, 10000);
        duet_di8_ff_start(dev.get(), fast, 1, 0, 1000);
        Mix(*dev, 1000, &l, &r);
        EXPECT_EQ(l, 0u);
        EXPECT_EQ(r, 65535u);
        duet_di8_ff_free(dev.get(), fast);
    }

    // Effects sum per motor and saturate: slow sine 6000 + fast square 6000 + constant 6000.
    const int a = MakeEffect(dev.get(), kDuetDiFfSine, 6000, 10000, DUET_DI_INFINITE, 100000);
    const int b = MakeEffect(dev.get(), kDuetDiFfSquare, 6000, 10000, DUET_DI_INFINITE, 10000);
    duet_di8_ff_start(dev.get(), a, 1, 0, 1000);
    duet_di8_ff_start(dev.get(), b, 1, 0, 1000);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, duet_di8_ff_strength_to_motor(6000));
    EXPECT_EQ(r, duet_di8_ff_strength_to_motor(6000));
    const int cc = MakeEffect(dev.get(), kDuetDiFfConstant, 6000);
    duet_di8_ff_start(dev.get(), cc, 1, 0, 1000);
    Mix(*dev, 1000, &l, &r);
    EXPECT_EQ(l, 65535u); // 6000 + 6000 saturates at 10000
    EXPECT_EQ(r, 65535u);
    duet_di8_ff_free(dev.get(), a);
    duet_di8_ff_free(dev.get(), b);
    duet_di8_ff_free(dev.get(), cc);

    // Ramp interpolates linearly from lStart to lEnd across the duration (quantised per step).
    const int ramp = duet_di8_ff_alloc(dev.get(), kDuetDiFfRamp);
    DuetDiEffectDesc rd = BaseDesc();
    rd.dwDuration = 1000000; // 1 s
    DuetDiRampForce rf{0, 10000};
    rd.cbTypeSpecificParams = sizeof(rf);
    rd.lpvTypeSpecificParams = &rf;
    EXPECT_EQ(duet_di8_ff_apply_params(&dev->fx[ramp], &rd, DUET_DIEP_ALLPARAMS), DUET_DI_OK);
    duet_di8_ff_start(dev.get(), ramp, 1, 0, 5000);
    Mix(*dev, 5000, &l, &r);
    EXPECT_EQ(l, 0u);
    Mix(*dev, 5500, &l, &r); // halfway
    EXPECT_EQ(l, duet_di8_ff_strength_to_motor(5000));
    Mix(*dev, 5999, &l, &r); // nearly done
    EXPECT_TRUE(l > duet_di8_ff_strength_to_motor(9900) - 1u);
    Mix(*dev, 6000, &l, &r); // expired
    EXPECT_EQ(l, 0u);
    duet_di8_ff_free(dev.get(), ramp);
    EXPECT_EQ(dev->live_effects, 0u);
}

void TestFfClocksAndCommands()
{
    auto dev = std::make_unique<DuetDiFfDevice>();
    std::memset(dev.get(), 0, sizeof(*dev));
    uint32_t l = 0;
    uint32_t r = 0;

    // Duration x iterations: 100 ms x 2 starting at t = 1000 ms.
    const int e = MakeEffect(dev.get(), kDuetDiFfConstant, 10000, 10000, 100000);
    duet_di8_ff_start(dev.get(), e, 2, 0, 1000);
    EXPECT_EQ(duet_di8_ff_effect_status(dev.get(), e, 1199), DUET_DIEGES_PLAYING);
    Mix(*dev, 1199, &l, &r);
    EXPECT_EQ(l, 65535u);
    Mix(*dev, 1200, &l, &r);
    EXPECT_EQ(l, 0u);
    EXPECT_EQ(duet_di8_ff_effect_status(dev.get(), e, 1200), 0u);
    EXPECT_EQ(dev->fx[e].started, 0u); // expiry latched
    duet_di8_ff_free(dev.get(), e);

    // Start delay: silent for 50 ms, then plays for its 100 ms duration.
    const int d = MakeEffect(dev.get(), kDuetDiFfConstant, 10000, 10000, 100000, 100000, 50000);
    duet_di8_ff_start(dev.get(), d, 1, 0, 1000);
    Mix(*dev, 1049, &l, &r);
    EXPECT_EQ(l, 0u);
    Mix(*dev, 1050, &l, &r);
    EXPECT_EQ(l, 65535u);
    Mix(*dev, 1149, &l, &r);
    EXPECT_EQ(l, 65535u);
    Mix(*dev, 1150, &l, &r);
    EXPECT_EQ(l, 0u);
    duet_di8_ff_free(dev.get(), d);

    // Infinite iterations never expire on their own.
    const int inf = MakeEffect(dev.get(), kDuetDiFfConstant, 10000, 10000, 100000);
    duet_di8_ff_start(dev.get(), inf, DUET_DI_INFINITE, 0, 1000);
    Mix(*dev, 900000, &l, &r);
    EXPECT_EQ(l, 65535u);
    duet_di8_ff_free(dev.get(), inf);

    // DISFFC_PAUSE / CONTINUE: paused -> silent, and paused time does not count against the duration.
    const int p = MakeEffect(dev.get(), kDuetDiFfConstant, 10000, 10000, 100000);
    duet_di8_ff_start(dev.get(), p, 1, 0, 1000);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_PAUSE, 1050), DUET_DI_OK);
    Mix(*dev, 1060, &l, &r);
    EXPECT_EQ(l, 0u);
    Mix(*dev, 1500, &l, &r); // far past the nominal end, still paused
    EXPECT_EQ(l, 0u);
    EXPECT_TRUE((duet_di8_ff_state(dev.get(), 1500) & DUET_DIGFFS_PAUSED) != 0u);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_CONTINUE, 1500), DUET_DI_OK);
    EXPECT_EQ(dev->paused, 0u);
    Mix(*dev, 1549, &l, &r); // 50 ms played before the pause + 49 ms after
    EXPECT_EQ(l, 65535u);
    Mix(*dev, 1550, &l, &r);
    EXPECT_EQ(l, 0u);
    duet_di8_ff_free(dev.get(), p);

    // Actuators off silences; actuators on restores.
    const int act = MakeEffect(dev.get(), kDuetDiFfConstant, 10000);
    duet_di8_ff_start(dev.get(), act, 1, 0, 2000);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_SETACTUATORSOFF, 2000), DUET_DI_OK);
    Mix(*dev, 2000, &l, &r);
    EXPECT_EQ(l, 0u);
    EXPECT_EQ(r, 0u);
    EXPECT_TRUE((duet_di8_ff_state(dev.get(), 2000) & DUET_DIGFFS_ACTUATORSOFF) != 0u);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_SETACTUATORSON, 2000), DUET_DI_OK);
    Mix(*dev, 2000, &l, &r);
    EXPECT_EQ(l, 65535u);
    EXPECT_TRUE((duet_di8_ff_state(dev.get(), 2000) & DUET_DIGFFS_ACTUATORSON) != 0u);

    // STOPALL stops playback but keeps effects downloaded (they can be restarted).
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_STOPALL, 2000), DUET_DI_OK);
    Mix(*dev, 2000, &l, &r);
    EXPECT_EQ(l, 0u);
    EXPECT_EQ(dev->fx[act].downloaded, 1u);
    EXPECT_TRUE((duet_di8_ff_state(dev.get(), 2000) & DUET_DIGFFS_STOPPED) != 0u);
    EXPECT_EQ(duet_di8_ff_start(dev.get(), act, 1, DUET_DIES_NODOWNLOAD, 2000), DUET_DI_OK);
    Mix(*dev, 2000, &l, &r);
    EXPECT_EQ(l, 65535u);

    // RESET unloads everything, clears pause + actuator state; the pool slot stays owned.
    duet_di8_ff_command(dev.get(), DUET_DISFFC_PAUSE, 2000);
    duet_di8_ff_command(dev.get(), DUET_DISFFC_SETACTUATORSOFF, 2000);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_RESET, 2000), DUET_DI_OK);
    EXPECT_EQ(dev->paused, 0u);
    EXPECT_EQ(dev->actuators_off, 0u);
    EXPECT_EQ(dev->fx[act].downloaded, 0u);
    EXPECT_EQ(dev->fx[act].started, 0u);
    EXPECT_EQ(dev->fx[act].in_use, 1u);
    EXPECT_TRUE((duet_di8_ff_state(dev.get(), 2000) & DUET_DIGFFS_EMPTY) != 0u);
    // Starting after a reset re-downloads it.
    EXPECT_EQ(duet_di8_ff_start(dev.get(), act, 1, 0, 2000), DUET_DI_OK);
    Mix(*dev, 2000, &l, &r);
    EXPECT_EQ(l, 65535u);

    // SOLO stops every other effect.
    const int other = MakeEffect(dev.get(), kDuetDiFfSine, 4000, 10000, DUET_DI_INFINITE, 100000);
    duet_di8_ff_start(dev.get(), other, 1, 0, 2000);
    EXPECT_EQ(duet_di8_ff_start(dev.get(), act, 1, DUET_DIES_SOLO, 2000), DUET_DI_OK);
    EXPECT_EQ(dev->fx[other].started, 0u);
    EXPECT_EQ(dev->fx[act].started, 1u);

    // Invalid commands: zero, multiple bits, unknown bit.
    EXPECT_EQ(duet_di8_ff_command(dev.get(), 0u, 2000), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_PAUSE | DUET_DISFFC_STOPALL, 2000), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(duet_di8_ff_command(dev.get(), 0x40u, 2000), DUET_DIERR_INVALIDARG);
    EXPECT_EQ(duet_di8_ff_command(nullptr, DUET_DISFFC_STOPALL, 2000), DUET_DIERR_INVALIDARG);

    // CONTINUE with nothing paused is a harmless no-op.
    EXPECT_EQ(duet_di8_ff_command(dev.get(), DUET_DISFFC_CONTINUE, 2000), DUET_DI_OK);
    EXPECT_EQ(dev->fx[act].start_ms, 2000u);

    duet_di8_ff_free(dev.get(), act);
    duet_di8_ff_free(dev.get(), other);
    EXPECT_EQ(dev->live_effects, 0u);
}

void TestFfSyncAndCaps()
{
    auto dev = std::make_unique<DuetDiFfDevice>();
    std::memset(dev.get(), 0, sizeof(*dev));
    FfRumbleLog log{};

    // Silent device: nothing to send.
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 1000, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.calls, 0);

    const int e = MakeEffect(dev.get(), kDuetDiFfConstant, 10000);
    duet_di8_ff_start(dev.get(), e, 1, 0, 1000);
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 1000, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.calls, 1);
    EXPECT_EQ(log.slot, 2u);
    EXPECT_EQ(log.left, 65535u);
    EXPECT_EQ(log.right, 65535u);
    // Unchanged mix is not re-sent (per-frame Poll calls).
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 1010, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.calls, 1);

    // Stopping pushes the silence.
    duet_di8_ff_stop(dev.get(), e);
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 1020, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.calls, 2);
    EXPECT_EQ(log.left, 0u);

    // A refused write (pad unplugged) reports DIERR_INPUTLOST and is retried next sync.
    duet_di8_ff_start(dev.get(), e, 1, 0, 1030);
    log.fail = 1;
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 1030, 2, FfRumble, &log), DUET_DIERR_INPUTLOST);
    EXPECT_EQ(log.calls, 3);
    EXPECT_EQ(dev->sent_left, 0u); // not advanced
    log.fail = 0;
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 1040, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.calls, 4);
    EXPECT_EQ(log.left, 65535u);

    // Expiry is pushed by the next sync: a finite effect ends the rumble on its own.
    duet_di8_ff_stop(dev.get(), e);
    const int fin = MakeEffect(dev.get(), kDuetDiFfConstant, 10000, 10000, 100000);
    duet_di8_ff_start(dev.get(), fin, 1, 0, 3000);
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 3000, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.left, 65535u);
    const int calls_mid = log.calls;
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 3100, 2, FfRumble, &log), DUET_DI_OK);
    EXPECT_EQ(log.calls, calls_mid + 1);
    EXPECT_EQ(log.left, 0u);
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 3100, 2, nullptr, nullptr), DUET_DI_OK); // nothing changed -> no fn needed
    duet_di8_ff_start(dev.get(), fin, 1, 0, 4000);
    EXPECT_EQ(duet_di8_ff_sync(dev.get(), 4000, 2, nullptr, nullptr), DUET_DIERR_UNSUPPORTED);
    duet_di8_ff_free(dev.get(), fin);
    duet_di8_ff_free(dev.get(), e);
    EXPECT_EQ(dev->live_effects, 0u);
    EXPECT_EQ(duet_di8_ff_sync(nullptr, 0, 0, FfRumble, &log), DUET_DIERR_INVALIDARG);

    // Device caps / enumeration advertise force feedback only for FFB-capable wires.
    std::array<DuetGamepadWire, DUET_XINPUT_MAX_SLOTS> wires{};
    wires[0].connected = 1;
    wires[0].cap_flags = static_cast<uint16_t>(DUET_XINPUT_CAPS_FFB_SUPPORTED);
    wires[1].connected = 1; // connected, no rumble transport
    DuetDiDevCaps caps{};
    EXPECT_EQ(duet_di8_fill_gamepad_caps(&wires[0], sizeof(caps), &caps), DUET_DI_OK);
    EXPECT_EQ(caps.dwFlags, DUET_DIDC_ATTACHED | DUET_DIDC_FORCEFEEDBACK);
    EXPECT_EQ(caps.dwFFSamplePeriod, DUET_DI8_FF_TICK_US);
    EXPECT_EQ(duet_di8_fill_gamepad_caps(&wires[1], sizeof(caps), &caps), DUET_DI_OK);
    EXPECT_EQ(caps.dwFlags, DUET_DIDC_ATTACHED);

    struct Reader
    {
        static int Read(uint32_t slot, DuetGamepadWire* out, void* ctx)
        {
            const auto* w = static_cast<const std::array<DuetGamepadWire, DUET_XINPUT_MAX_SLOTS>*>(ctx);
            if (slot >= DUET_XINPUT_MAX_SLOTS)
                return 0;
            *out = (*w)[slot];
            return 1;
        }
        static int Count(const void*, void* ctx)
        {
            ++*static_cast<int*>(ctx);
            return DUET_DIENUM_CONTINUE;
        }
    };
    int ff_pads = 0;
    EXPECT_EQ(duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_GAMECTRL, Reader::Count, &ff_pads,
                                                DUET_DIEDFL_FORCEFEEDBACK, 1, Reader::Read, &wires),
              DUET_DI_OK);
    EXPECT_EQ(ff_pads, 1); // only slot 0; keyboard / mouse are never force-feedback devices
    int all_pads = 0;
    EXPECT_EQ(duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_GAMECTRL, Reader::Count, &all_pads,
                                                DUET_DIEDFL_ALLDEVICES, 1, Reader::Read, &wires),
              DUET_DI_OK);
    EXPECT_EQ(all_pads, 2);
    int ff_all_class = 0;
    EXPECT_EQ(duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_ALL, Reader::Count, &ff_all_class,
                                                DUET_DIEDFL_FORCEFEEDBACK, 1, Reader::Read, &wires),
              DUET_DI_OK);
    EXPECT_EQ(ff_all_class, 1);
}

} // namespace

int main()
{
    TestEncoder();
    TestSlotRumble();
    TestOutputLayoutExtraction();
    // The driver's own boot self-test (hosted GP_ASSERT path feeds the same failure counter).
    GamepadSelfTest();
    TestXInputSetState();
    TestFfCatalog();
    TestFfPoolAndParams();
    TestFfMotorMapping();
    TestFfClocksAndCommands();
    TestFfSyncAndCaps();
    return duetos_host_test::finish_main("hid_rumble_ffb");
}
