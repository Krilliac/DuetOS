// tests/host/test_bt_hid_report_desc.cpp
//
// Host tests for kernel/net/bluetooth/hid_report_desc.{h,cpp}: the generic
// USB HID 1.11 report-descriptor parser and its keyboard / mouse / gamepad
// decoders, driven with real-world descriptors (HID 1.11 Appendix B.1 boot
// keyboard, a 5-button wheel mouse, a 16-bit report-ID mouse with AC Pan,
// an NKRO bitmap keyboard, a hat-switch gamepad) plus malformed inputs.

#include "host_test_helper.h"

#include "drivers/input/hid_gamepad.h"
#include "net/bluetooth/hid_report_desc.h"

#include <cstring>

using namespace duetos;
using namespace duetos::net::bluetooth;

// Fail the expectation and leave the current void test function.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_TRUE(cond);                                                                                             \
        if (!(cond))                                                                                                   \
            return;                                                                                                    \
    } while (0)

namespace
{

HidReportMap g_map; // ~3 KB: keep off the stack

// HID 1.11 Appendix B.1 boot keyboard descriptor.
const u8 kBootKeyboard[] = {0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15,
                            0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08,
                            0x81, 0x01, 0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91,
                            0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00,
                            0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0};

// 5-button mouse with 8-bit X/Y/Wheel, no report ID.
const u8 kWheelMouse[] = {0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19,
                          0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
                          0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09,
                          0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0};

// Composite HOGP-style device: report 1 = keyboard (6KRO), report 2 =
// 16-bit mouse with wheel + AC Pan, report 3 = NKRO bitmap keyboard.
const u8 kComposite[] = {
    // Keyboard, report ID 1
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x08, 0x81, 0x02, 0x75, 0x08, 0x95, 0x01, 0x81, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xFF,
    0x00, 0x19, 0x00, 0x2A, 0xFF, 0x00, 0x81, 0x00, 0xC0,
    // Mouse, report ID 2
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15,
    0x00, 0x25, 0x01, 0x95, 0x10, 0x75, 0x01, 0x81, 0x02, 0x05, 0x01, 0x16, 0x01, 0x80, 0x26, 0xFF, 0x7F, 0x75, 0x10,
    0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81, 0x06, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81,
    0x06, 0x05, 0x0C, 0x0A, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
    // NKRO keyboard, report ID 3: modifiers + 104-bit bitmap (usages 0x00..0x67)
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x03, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x08, 0x81, 0x02, 0x19, 0x00, 0x29, 0x67, 0x95, 0x68, 0x81, 0x02, 0xC0};

// Gamepad: 16 buttons, 4-bit hat (null state) + pad, X/Y/Z/Rz bytes,
// PID Magnitude rumble output report 5.
const u8 kGamepad[] = {0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15, 0x00,
                       0x25, 0x01, 0x75, 0x01, 0x95, 0x10, 0x81, 0x02, 0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07,
                       0x35, 0x00, 0x46, 0x3B, 0x01, 0x65, 0x14, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42, 0x75, 0x04, 0x95,
                       0x01, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35, 0x15, 0x00, 0x26,
                       0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02, 0x85, 0x05, 0x05, 0x0F, 0x09, 0x70, 0x09, 0x70,
                       0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x02, 0x91, 0x02, 0xC0};

void TestBootKeyboard()
{
    REQUIRE(HidParseReportDescriptor(kBootKeyboard, sizeof(kBootKeyboard), &g_map));
    EXPECT_FALSE(g_map.uses_report_ids);
    EXPECT_EQ(g_map.app_count, 1u);
    EXPECT_TRUE(g_map.apps[0].kind == HidAppKind::Keyboard);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 0), 64u);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Output, 0), 8u);
    EXPECT_TRUE(HidInputReportKind(g_map, 0) == HidAppKind::Keyboard);

    // LeftShift + 'a' (0x04) + 'b' (0x05).
    const u8 rep[8] = {0x02, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00};
    u8 boot[8] = {};
    bool overflow = true;
    REQUIRE(HidDecodeKeyboardInput(g_map, 0, rep, sizeof(rep), boot, &overflow));
    EXPECT_FALSE(overflow);
    EXPECT_EQ(boot[0], 0x02);
    EXPECT_EQ(boot[2], 0x04);
    EXPECT_EQ(boot[3], 0x05);
    EXPECT_EQ(boot[4], 0x00);

    // ErrorRollOver -> phantom state, decode refuses.
    const u8 roll[8] = {0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
    EXPECT_FALSE(HidDecodeKeyboardInput(g_map, 0, roll, sizeof(roll), boot, nullptr));
    // Short payload rejected.
    EXPECT_FALSE(HidDecodeKeyboardInput(g_map, 0, rep, 7, boot, nullptr));
    // Not a mouse.
    HidMouseInput m{};
    EXPECT_FALSE(HidDecodeMouseInput(g_map, 0, rep, sizeof(rep), &m));
}

void TestWheelMouse()
{
    REQUIRE(HidParseReportDescriptor(kWheelMouse, sizeof(kWheelMouse), &g_map));
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 0), 32u);
    EXPECT_TRUE(HidInputReportKind(g_map, 0) == HidAppKind::Mouse);
    // Buttons: left + forward(5). dx=-3, dy=+7, wheel=-1.
    const u8 rep[4] = {0x11, 0xFD, 0x07, 0xFF};
    HidMouseInput m{};
    REQUIRE(HidDecodeMouseInput(g_map, 0, rep, sizeof(rep), &m));
    EXPECT_EQ(m.buttons, 0x11);
    EXPECT_EQ(m.dx, -3);
    EXPECT_EQ(m.dy, 7);
    EXPECT_TRUE(m.has_wheel);
    EXPECT_EQ(m.wheel, -1);
    EXPECT_FALSE(m.absolute);
    EXPECT_FALSE(m.has_pan);
    u8 boot[8];
    EXPECT_FALSE(HidDecodeKeyboardInput(g_map, 0, rep, sizeof(rep), boot, nullptr));
}

void TestComposite()
{
    REQUIRE(HidParseReportDescriptor(kComposite, sizeof(kComposite), &g_map));
    EXPECT_TRUE(g_map.uses_report_ids);
    EXPECT_EQ(g_map.app_count, 3u);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 1), 64u);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 2), 16u + 32u + 8u + 8u);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 3), 8u + 104u);
    EXPECT_TRUE(HidInputReportKind(g_map, 1) == HidAppKind::Keyboard);
    EXPECT_TRUE(HidInputReportKind(g_map, 2) == HidAppKind::Mouse);
    EXPECT_TRUE(HidInputReportKind(g_map, 3) == HidAppKind::Keyboard);
    u8 id = 0;
    EXPECT_TRUE(HidFindInputReport(g_map, HidAppKind::Mouse, &id));
    EXPECT_EQ(id, 2);

    // Report 2: buttons = right (bit 1), X = -300, Y = +1000, wheel = +2, pan = -1.
    u8 mrep[8] = {};
    mrep[0] = 0x02;
    mrep[1] = 0x00;
    const i16 x = -300, y = 1000;
    mrep[2] = static_cast<u8>(static_cast<u16>(x) & 0xFFu);
    mrep[3] = static_cast<u8>(static_cast<u16>(x) >> 8);
    mrep[4] = static_cast<u8>(static_cast<u16>(y) & 0xFFu);
    mrep[5] = static_cast<u8>(static_cast<u16>(y) >> 8);
    mrep[6] = 0x02;
    mrep[7] = 0xFF;
    HidMouseInput m{};
    REQUIRE(HidDecodeMouseInput(g_map, 2, mrep, sizeof(mrep), &m));
    EXPECT_EQ(m.buttons, 0x02);
    EXPECT_EQ(m.dx, -300);
    EXPECT_EQ(m.dy, 1000);
    EXPECT_EQ(m.wheel, 2);
    EXPECT_TRUE(m.has_pan);
    EXPECT_EQ(m.pan, -1);

    // Report 3 (NKRO): Ctrl + 'a'..'g' (7 keys) -> first six kept, overflow.
    u8 nrep[14] = {};
    nrep[0] = 0x01; // LeftCtrl
    for (u32 u = 0x04u; u <= 0x0Au; ++u)
        nrep[1u + u / 8u] = static_cast<u8>(nrep[1u + u / 8u] | (1u << (u % 8u)));
    u8 boot[8] = {};
    bool overflow = false;
    REQUIRE(HidDecodeKeyboardInput(g_map, 3, nrep, sizeof(nrep), boot, &overflow));
    EXPECT_TRUE(overflow);
    EXPECT_EQ(boot[0], 0x01);
    EXPECT_EQ(boot[2], 0x04);
    EXPECT_EQ(boot[7], 0x09);

    // Report 1 (6KRO with logical max 255): Enter (0x28).
    const u8 krep[8] = {0x00, 0x00, 0x28, 0, 0, 0, 0, 0};
    REQUIRE(HidDecodeKeyboardInput(g_map, 1, krep, sizeof(krep), boot, nullptr));
    EXPECT_EQ(boot[2], 0x28);
    // Wrong report id carries no keyboard fields.
    EXPECT_FALSE(HidDecodeKeyboardInput(g_map, 2, mrep, sizeof(mrep), boot, nullptr));
}

void TestGamepad()
{
    REQUIRE(HidParseReportDescriptor(kGamepad, sizeof(kGamepad), &g_map));
    EXPECT_TRUE(HidInputReportKind(g_map, 1) == HidAppKind::Gamepad);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 1), 16u + 8u + 32u);
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Output, 5), 16u);

    drivers::input::HidGamepadLayout lay{};
    REQUIRE(HidBuildGamepadLayout(g_map, &lay));
    EXPECT_TRUE(lay.valid);
    EXPECT_EQ(lay.report_id, 1);
    EXPECT_EQ(lay.report_size_bits, 56u);
    EXPECT_EQ(lay.button_offset_bits, 0u);
    EXPECT_EQ(lay.button_count, 16u);
    EXPECT_TRUE(lay.hat.present);
    EXPECT_EQ(lay.hat.bit_offset, 16u);
    EXPECT_EQ(lay.hat.bit_size, 4);
    EXPECT_TRUE(lay.x.present && lay.x.bit_offset == 24u && lay.x.logical_max == 255);
    EXPECT_TRUE(lay.y.present && lay.y.bit_offset == 32u);
    EXPECT_TRUE(lay.z.present && lay.z.bit_offset == 40u);
    EXPECT_TRUE(lay.rz.present && lay.rz.bit_offset == 48u);
    EXPECT_FALSE(lay.rx.present);
    EXPECT_TRUE(lay.rumble_present);
    EXPECT_EQ(lay.rumble_report_id, 5);
    EXPECT_EQ(lay.rumble_report_size_bits, 16u);
    EXPECT_TRUE(lay.rumble_left.present && lay.rumble_left.bit_offset == 0u);
    EXPECT_TRUE(lay.rumble_right.present && lay.rumble_right.bit_offset == 8u);

    // Field extraction from a live report: hat = 3, X = 0x80.
    const u8 payload[7] = {0x05, 0x00, 0x03, 0x80, 0x7F, 0x00, 0xFF};
    u32 v = 0;
    EXPECT_TRUE(HidExtractUnsigned(payload, sizeof(payload), lay.hat.bit_offset, lay.hat.bit_size, &v));
    EXPECT_EQ(v, 3u);
    EXPECT_TRUE(HidExtractUnsigned(payload, sizeof(payload), lay.x.bit_offset, lay.x.bit_size, &v));
    EXPECT_EQ(v, 0x80u);
    EXPECT_TRUE(HidExtractUnsigned(payload, sizeof(payload), 0u, 16u, &v));
    EXPECT_EQ(v, 0x0005u);

    // A keyboard map has no gamepad.
    REQUIRE(HidParseReportDescriptor(kBootKeyboard, sizeof(kBootKeyboard), &g_map));
    EXPECT_FALSE(HidBuildGamepadLayout(g_map, &lay));
}

void TestExtraction()
{
    const u8 d[3] = {0xAB, 0xCD, 0xEF};
    u32 v = 0;
    i32 s = 0;
    EXPECT_TRUE(HidExtractUnsigned(d, 3, 4, 12, &v));
    EXPECT_EQ(v, 0xCDAu);
    EXPECT_TRUE(HidExtractSigned(d, 3, 20, 4, &s));
    EXPECT_EQ(s, -2);                                  // 0xE
    EXPECT_FALSE(HidExtractUnsigned(d, 3, 20, 5, &v)); // runs past end
    EXPECT_FALSE(HidExtractUnsigned(d, 3, 0, 0, &v));
    EXPECT_FALSE(HidExtractUnsigned(d, 3, 0, 33, &v));
    EXPECT_FALSE(HidExtractUnsigned(d, 3, 0xFFFFFFF0u, 8, &v));
    const u8 w[5] = {0x78, 0x56, 0x34, 0x12, 0xFF};
    EXPECT_TRUE(HidExtractUnsigned(w, 5, 0, 32, &v));
    EXPECT_EQ(v, 0x12345678u);
    EXPECT_TRUE(HidExtractUnsigned(w, 5, 4, 32, &v));
    EXPECT_EQ(v, 0xF1234567u);
}

void TestMalformed()
{
    // Truncated 2-byte item.
    const u8 trunc[] = {0x05, 0x01, 0x09};
    EXPECT_FALSE(HidParseReportDescriptor(trunc, sizeof(trunc), &g_map));
    EXPECT_EQ(g_map.error_offset, 2u);
    // Unbalanced collection.
    const u8 open[] = {0x05, 0x01, 0x09, 0x06, 0xA1, 0x01};
    EXPECT_FALSE(HidParseReportDescriptor(open, sizeof(open), &g_map));
    // Stray End Collection.
    const u8 stray[] = {0xC0};
    EXPECT_FALSE(HidParseReportDescriptor(stray, sizeof(stray), &g_map));
    // Push overflow (5 pushes > depth 4).
    const u8 push[] = {0xA4, 0xA4, 0xA4, 0xA4, 0xA4};
    EXPECT_FALSE(HidParseReportDescriptor(push, sizeof(push), &g_map));
    // Pop on empty stack.
    const u8 pop[] = {0xB4};
    EXPECT_FALSE(HidParseReportDescriptor(pop, sizeof(pop), &g_map));
    // Push/Pop restore report size.
    const u8 pp[] = {0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x75, 0x08, 0xA4, 0x75,
                     0x10, 0xB4, 0x95, 0x01, 0x09, 0x30, 0x81, 0x06, 0xC0};
    REQUIRE(HidParseReportDescriptor(pp, sizeof(pp), &g_map));
    EXPECT_EQ(HidReportBits(g_map, HidReportType::Input, 0), 8u);
    // Report ID 0 is reserved.
    const u8 rid0[] = {0x85, 0x00};
    EXPECT_FALSE(HidParseReportDescriptor(rid0, sizeof(rid0), &g_map));
    // Report Size > 32.
    const u8 big[] = {0x75, 0x21};
    EXPECT_FALSE(HidParseReportDescriptor(big, sizeof(big), &g_map));
    // Report exceeding 512 bytes (Size 32 x Count 200 = 800 bytes).
    const u8 huge[] = {0x75, 0x20, 0x96, 0xC8, 0x00, 0x09, 0x01, 0x81, 0x02};
    EXPECT_FALSE(HidParseReportDescriptor(huge, sizeof(huge), &g_map));
    // Mixed ID-less data then a Report ID.
    const u8 mixed[] = {0x75, 0x08, 0x95, 0x01, 0x09, 0x01, 0x81, 0x02, 0x85, 0x01, 0x81, 0x02};
    EXPECT_FALSE(HidParseReportDescriptor(mixed, sizeof(mixed), &g_map));
    // Long item is skipped, truncated long item rejected.
    const u8 longi[] = {0xFE, 0x02, 0x10, 0xAA, 0xBB, 0x75, 0x08, 0x95, 0x01, 0x09, 0x01, 0x81, 0x02};
    EXPECT_TRUE(HidParseReportDescriptor(longi, sizeof(longi), &g_map));
    const u8 longt[] = {0xFE, 0x05, 0x10, 0xAA};
    EXPECT_FALSE(HidParseReportDescriptor(longt, sizeof(longt), &g_map));
    // Collection nesting deeper than the bound.
    u8 deep[2 * 9 + 9];
    u32 n = 0;
    for (u32 i = 0; i < 9; ++i)
    {
        deep[n++] = 0xA1;
        deep[n++] = 0x00;
    }
    for (u32 i = 0; i < 9; ++i)
        deep[n++] = 0xC0;
    EXPECT_FALSE(HidParseReportDescriptor(deep, n, &g_map));
    // Null / empty / oversized.
    EXPECT_FALSE(HidParseReportDescriptor(nullptr, 4, &g_map));
    EXPECT_FALSE(HidParseReportDescriptor(kBootKeyboard, 0, &g_map));
    EXPECT_FALSE(HidParseReportDescriptor(kBootKeyboard, kHidMaxDescriptorBytes + 1u, &g_map));
    EXPECT_FALSE(HidParseReportDescriptor(kBootKeyboard, sizeof(kBootKeyboard), nullptr));
}

// Every truncation of every real descriptor must fail cleanly or parse
// to a consistent map -- never read past the buffer (ASan guards this).
void TestTruncationSweep()
{
    const struct
    {
        const u8* d;
        u32 n;
    } all[] = {{kBootKeyboard, sizeof(kBootKeyboard)},
               {kWheelMouse, sizeof(kWheelMouse)},
               {kComposite, sizeof(kComposite)},
               {kGamepad, sizeof(kGamepad)}};
    for (const auto& a : all)
    {
        for (u32 cut = 1; cut < a.n; ++cut)
        {
            u8 buf[256];
            std::memcpy(buf, a.d, cut);
            (void)HidParseReportDescriptor(buf, cut, &g_map);
            EXPECT_TRUE(g_map.field_count <= kHidMaxFields);
            EXPECT_TRUE(g_map.report_count <= kHidMaxReports);
        }
    }
}

} // namespace

int main()
{
    TestBootKeyboard();
    TestWheelMouse();
    TestComposite();
    TestGamepad();
    TestExtraction();
    TestMalformed();
    TestTruncationSweep();
    return duetos_host_test::finish_main("bt_hid_report_desc");
}
