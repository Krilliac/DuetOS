// test_hid_report_count_cap.cpp -- hosted regression test for the HID
// Report Count cap in GamepadExtractLayout (kernel/drivers/input/hid_gamepad.cpp).
//
// A malicious USB device can declare a 4-byte Report Count of 0xFFFFFFFF.
// Before the cap, the gamepad layout walk stored it raw: the battery-field
// loop then ran ~4.3e9 iterations during enumeration, button_count reported
// 2^32-1 buttons, and `report_size * report_count` wrapped in u32 so later
// fields landed at bogus (wrapped) bit offsets. The Rust first pass already
// clamps at 4096; this test pins the C++ second pass to the same contract.
//
// hid_gamepad.cpp's kind check calls hid::HidParseDescriptor, whose
// production implementation lives behind the Rust usbhid staticlib. As in
// test_hid_gamepad.cpp, a minimal C++ stub classifies the top-level Generic
// Desktop usage, which is all the layout walk under test needs.

#include "host_test_helper.h"

#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/hid_descriptor.h"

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
    out->primary_kind = (out->top_usage == kUsageGenericGamepad) ? DeviceKind::Gamepad : DeviceKind::Other;
    return true;
}

} // namespace duetos::drivers::usb::hid

using namespace duetos::drivers::input;
using duetos::u32;
using duetos::u8;

namespace
{

// Button page, Report Size 1, Report Count 0xFFFFFFFF.
void TestButtonCountIsCapped()
{
    const u8 desc[] = {
        0x05, 0x01,                   // Usage Page (Generic Desktop)
        0x09, 0x05,                   // Usage (Gamepad)
        0xA1, 0x01,                   // Collection (Application)
        0x05, 0x09,                   //   Usage Page (Button)
        0x19, 0x01,                   //   Usage Minimum (1)
        0x29, 0x10,                   //   Usage Maximum (16)
        0x15, 0x00,                   //   Logical Minimum (0)
        0x25, 0x01,                   //   Logical Maximum (1)
        0x75, 0x01,                   //   Report Size (1)
        0x97, 0xFF, 0xFF, 0xFF, 0xFF, //   Report Count (0xFFFFFFFF)
        0x81, 0x02,                   //   Input (Data, Var, Abs)
        0xC0,                         // End Collection
    };
    HidGamepadLayout lay{};
    const bool ok = GamepadExtractLayout(desc, sizeof(desc), &lay);
    EXPECT_TRUE(ok);
    EXPECT_EQ(lay.button_count, kGamepadHidMaxReportCount);
    EXPECT_EQ(lay.report_size_bits, kGamepadHidMaxReportCount);
}

// Constant item whose report_size * report_count == 2^32: wrapped to 0 in
// u32, so the X axis after it was recorded at bit 0. Now rejected.
void TestWrappedFieldBitsAreRejected()
{
    const u8 desc[] = {
        0x05, 0x01,                   // Usage Page (Generic Desktop)
        0x09, 0x05,                   // Usage (Gamepad)
        0xA1, 0x01,                   // Collection (Application)
        0x77, 0x00, 0x00, 0x10, 0x00, //   Report Size (0x00100000)
        0x96, 0x00, 0x10,             //   Report Count (0x1000)
        0x81, 0x03,                   //   Input (Const)
        0x09, 0x30,                   //   Usage (X)
        0x15, 0x00,                   //   Logical Minimum (0)
        0x26, 0xFF, 0x00,             //   Logical Maximum (255)
        0x75, 0x08,                   //   Report Size (8)
        0x95, 0x01,                   //   Report Count (1)
        0x81, 0x02,                   //   Input (Data, Var, Abs)
        0xC0,                         // End Collection
    };
    HidGamepadLayout lay{};
    const bool ok = GamepadExtractLayout(desc, sizeof(desc), &lay);
    EXPECT_FALSE(ok);
    EXPECT_FALSE(lay.valid);
    EXPECT_FALSE(lay.x.present);
}

// Input bits past kGamepadMaxInputReportBits are rejected even without wrap.
void TestOversizedInputReportIsRejected()
{
    const u8 desc[] = {
        0x05, 0x01,       // Usage Page (Generic Desktop)
        0x09, 0x05,       // Usage (Gamepad)
        0xA1, 0x01,       // Collection (Application)
        0x09, 0x30,       //   Usage (X)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x01,       //   Report Count (1)
        0x81, 0x02,       //   Input (Data, Var, Abs)
        0x75, 0x08,       //   Report Size (8)
        0x96, 0x00, 0x10, //   Report Count (4096): 32768 more bits
        0x81, 0x03,       //   Input (Const)
        0xC0,             // End Collection
    };
    HidGamepadLayout lay{};
    EXPECT_FALSE(GamepadExtractLayout(desc, sizeof(desc), &lay));
    EXPECT_FALSE(lay.valid);
}

// Battery field (Generic Device Controls / Battery Strength) with Report
// Count 0xFFFFFFFF. Uncapped, the per-field battery loop ran ~4.3e9
// iterations; capped, the walk is bounded and the field is still found.
void TestBatteryLoopIsBounded()
{
    const u8 desc[] = {
        0x05, 0x01,                   // Usage Page (Generic Desktop)
        0x09, 0x05,                   // Usage (Gamepad)
        0xA1, 0x01,                   // Collection (Application)
        0x09, 0x30,                   //   Usage (X)
        0x15, 0x00,                   //   Logical Minimum (0)
        0x26, 0xFF, 0x00,             //   Logical Maximum (255)
        0x75, 0x08,                   //   Report Size (8)
        0x95, 0x01,                   //   Report Count (1)
        0x81, 0x02,                   //   Input (Data, Var, Abs)
        0x05, 0x06,                   //   Usage Page (Generic Device Controls)
        0x09, 0x20,                   //   Usage (Battery Strength)
        0x75, 0x01,                   //   Report Size (1)
        0x97, 0xFF, 0xFF, 0xFF, 0xFF, //   Report Count (0xFFFFFFFF)
        0x81, 0x02,                   //   Input (Data, Var, Abs)
        0xC0,                         // End Collection
    };
    HidGamepadLayout lay{};
    EXPECT_TRUE(GamepadExtractLayout(desc, sizeof(desc), &lay));
    EXPECT_TRUE(lay.x.present);
    EXPECT_TRUE(lay.battery.present);
    EXPECT_EQ(lay.battery.bit_offset, 8u);
    EXPECT_EQ(lay.report_size_bits, 8u + kGamepadHidMaxReportCount);
}

} // namespace

int main()
{
    // Deterministic checks first; the battery case is the one that hangs
    // (rather than fails) without the cap.
    TestButtonCountIsCapped();
    TestWrappedFieldBitsAreRejected();
    TestOversizedInputReportIsRejected();
    TestBatteryLoopIsBounded();
    return ::duetos_host_test::finish_main("hid_report_count_cap");
}
