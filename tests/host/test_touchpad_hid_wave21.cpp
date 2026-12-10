// test_touchpad_hid_wave21.cpp -- hosted ASan+UBSan & MSVC /W4 /WX tests
// for Wave 21 Track 9 HID Precision Touchpad Descriptor/Report Decoder,
// Desktop Compositor Gesture Translator, and Bounded Multi-Device Manager:
//   - HID Usage Page 0x0D (Digitizers) PTP report-descriptor parsing
//     (standard 5-contact, extended usages, Push/Pop, no-Report-ID, Feature isolation)
//   - Arbitrary non-byte-aligned multi-contact bit-packed report decoding &
//     signed/unsigned normalization into TouchpadConfig bounds
//   - Malformed / truncated / overflow / zero-size / depth-exceeded descriptor rejection
//   - CompositorGestureTranslator (pointer smoothing, tap clicks, scroll accumulation,
//     pinch zoom accumulation, 3F/4F workspace/overview/window actions)
//   - Bounded multi-device TouchpadHidManager (spinlock discipline, isolation, unregister)
//   - TouchpadHidSelfTest() single-line PASS verdict captured in g_crypto_serial

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/input/touchpad_hid.h"
#include "sync/spinlock.h"

#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

namespace
{

duetos::u64 g_spin_acquires = 0u;
duetos::u64 g_spin_releases = 0u;
duetos::i32 g_spin_depth = 0;

} // namespace

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_spin_acquires;
    ++g_spin_depth;
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    ++g_spin_releases;
    --g_spin_depth;
}

} // namespace duetos::sync

namespace
{

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::usize;
using namespace duetos::drivers::input::touchpad;

void PackBitsLE(u8* payload, usize payload_len, u32 bit_offset, u8 bit_size, u32 value)
{
    for (u32 i = 0u; i < static_cast<u32>(bit_size); ++i)
    {
        const u32 abs_bit = bit_offset + i;
        const usize byte_idx = static_cast<usize>(abs_bit >> 3u);
        if (byte_idx >= payload_len)
        {
            return;
        }
        const u32 bit_in_byte = abs_bit & 7u;
        const u8 mask = static_cast<u8>(1u << bit_in_byte);
        if (((value >> i) & 1u) != 0u)
        {
            payload[byte_idx] = static_cast<u8>(payload[byte_idx] | mask);
        }
        else
        {
            payload[byte_idx] = static_cast<u8>(payload[byte_idx] & static_cast<u8>(~mask));
        }
    }
}

void AppendBytes(std::vector<u8>& dst, std::initializer_list<u8> bytes)
{
    dst.insert(dst.end(), bytes.begin(), bytes.end());
}

// Build a standard 5-contact parallel PTP descriptor with Report ID 0x05,
// PhysicalMin/Max, Button range (UsageMin 1..UsageMax 3), and a trailing
// Feature report on Report ID 0x02.
std::vector<u8> BuildStandardFiveContactDescriptor()
{
    std::vector<u8> d;
    AppendBytes(d, {
                       0x05u, 0x0Du, // Usage Page (Digitizers)
                       0x09u, 0x05u, // Usage (Touch Pad)
                       0xA1u, 0x01u, // Collection (Application)
                       0x85u, 0x05u, //   Report ID (5)
                   });

    for (u32 slot = 0u; slot < 5u; ++slot)
    {
        AppendBytes(d, {
                           0x05u, 0x0Du,        // Usage Page (Digitizers)
                           0x09u, 0x22u,        // Usage (Finger)
                           0xA1u, 0x02u,        // Collection (Logical)
                           0x09u, 0x42u,        //   Usage (Tip Switch)
                           0x09u, 0x47u,        //   Usage (Confidence)
                           0x15u, 0x00u,        //   Logical Minimum (0)
                           0x25u, 0x01u,        //   Logical Maximum (1)
                           0x75u, 0x01u,        //   Report Size (1)
                           0x95u, 0x02u,        //   Report Count (2)
                           0x81u, 0x02u,        //   Input (Data, Var, Abs)
                           0x09u, 0x51u,        //   Usage (Contact Identifier)
                           0x25u, 0x3Fu,        //   Logical Maximum (63)
                           0x75u, 0x06u,        //   Report Size (6)
                           0x95u, 0x01u,        //   Report Count (1)
                           0x81u, 0x02u,        //   Input (Data, Var, Abs)
                           0x05u, 0x01u,        //   Usage Page (Generic Desktop)
                           0x09u, 0x30u,        //   Usage (X)
                           0x15u, 0x00u,        //   Logical Minimum (0)
                           0x26u, 0x00u, 0x10u, //   Logical Maximum (4096)
                           0x35u, 0x00u,        //   Physical Minimum (0)
                           0x46u, 0x80u, 0x04u, //   Physical Maximum (1152)
                           0x75u, 0x10u,        //   Report Size (16)
                           0x95u, 0x01u,        //   Report Count (1)
                           0x81u, 0x02u,        //   Input (Data, Var, Abs)
                           0x09u, 0x31u,        //   Usage (Y)
                           0x26u, 0x00u, 0x0Au, //   Logical Maximum (2560)
                           0x46u, 0xD0u, 0x02u, //   Physical Maximum (720)
                           0x75u, 0x10u,        //   Report Size (16)
                           0x95u, 0x01u,        //   Report Count (1)
                           0x81u, 0x02u,        //   Input (Data, Var, Abs)
                           0x05u, 0x0Du,        //   Usage Page (Digitizers)
                           0x09u, 0x48u,        //   Usage (Width)
                           0x09u, 0x49u,        //   Usage (Height)
                           0x26u, 0x00u, 0x0Au, //   Logical Maximum (2560)
                           0x75u, 0x10u,        //   Report Size (16)
                           0x95u, 0x02u,        //   Report Count (2)
                           0x81u, 0x02u,        //   Input (Data, Var, Abs)
                           0xC0u,               // End Collection
                       });
    }

    AppendBytes(d, {
                       0x05u, 0x0Du,                      // Usage Page (Digitizers)
                       0x09u, 0x56u,                      // Usage (Scan Time)
                       0x15u, 0x00u,                      // Logical Minimum (0)
                       0x27u, 0xFFu, 0xFFu, 0x00u, 0x00u, // Logical Maximum (65535)
                       0x75u, 0x10u,                      // Report Size (16)
                       0x95u, 0x01u,                      // Report Count (1)
                       0x81u, 0x02u,                      // Input (Data, Var, Abs)
                       0x09u, 0x54u,                      // Usage (Contact Count)
                       0x25u, 0x05u,                      // Logical Maximum (5)
                       0x75u, 0x08u,                      // Report Size (8)
                       0x95u, 0x01u,                      // Report Count (1)
                       0x81u, 0x02u,                      // Input (Data, Var, Abs)
                       0x05u, 0x09u,                      // Usage Page (Button)
                       0x19u, 0x01u,                      // Usage Minimum (1)
                       0x29u, 0x03u,                      // Usage Maximum (3)
                       0x15u, 0x00u,                      // Logical Minimum (0)
                       0x25u, 0x01u,                      // Logical Maximum (1)
                       0x75u, 0x01u,                      // Report Size (1)
                       0x95u, 0x03u,                      // Report Count (3)
                       0x81u, 0x02u,                      // Input (Data, Var, Abs)
                       0x75u, 0x05u,                      // Report Size (5)
                       0x95u, 0x01u,                      // Report Count (1)
                       0x81u, 0x03u,                      // Input (Const, Var, Abs)
                       // Feature report on Report ID 2 (must not perturb Input layout)
                       0x85u, 0x02u, // Report ID (2)
                       0x05u, 0x0Du, // Usage Page (Digitizers)
                       0x09u, 0x55u, // Usage (Contact Count Maximum)
                       0x25u, 0x05u, // Logical Maximum (5)
                       0x75u, 0x08u, // Report Size (8)
                       0x95u, 0x01u, // Report Count (1)
                       0xB1u, 0x02u, // Feature (Data, Var, Abs)
                       0xC0u,        // End Collection
                   });
    return d;
}

// Build a deliberately non-byte-aligned 3-contact descriptor:
//   Report ID = 0x03
//   Leading 3-bit padding
//   3x Finger (50 bits each -> crosses byte boundaries at every contact):
//     TipSwitch(1b) + Confidence(1b) + ContactID(5b)
//     X(12b, LogicalMin=100, LogicalMax=3100)
//     Y(12b, LogicalMin=200, LogicalMax=2200)
//     Width(9b, LogicalMin=0, LogicalMax=511)
//     Height(9b, LogicalMin=0, LogicalMax=511)
//     Per-contact pad(1b)
//   Global ScanTime(16b) at bit 153
//   Global ContactCount(4b) at bit 169
//   Global Button(1b) at bit 173
//   Trailing 2-bit padding -> 176 bits (22 bytes payload + 1 byte Report ID = 23 bytes).
std::vector<u8> BuildUnalignedThreeContactDescriptor()
{
    std::vector<u8> d;
    AppendBytes(d, {
                       0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x85u, 0x03u, // Report ID (3)
                       0x75u, 0x03u, 0x95u, 0x01u, 0x81u, 0x03u,               // 3-bit constant pad
                   });

    for (u32 slot = 0u; slot < 3u; ++slot)
    {
        AppendBytes(
            d,
            {
                0x05u, 0x0Du, 0x09u, 0x22u, 0xA1u, 0x02u, 0x09u, 0x42u, 0x09u, 0x47u, 0x15u, 0x00u, 0x25u,
                0x01u, 0x75u, 0x01u, 0x95u, 0x02u, 0x81u, 0x02u, 0x09u, 0x51u, 0x25u, 0x1Fu, 0x75u, 0x05u,
                0x95u, 0x01u, 0x81u, 0x02u, 0x05u, 0x01u, 0x09u, 0x30u, 0x16u, 0x64u, 0x00u, // Logical Min (100)
                0x26u, 0x1Cu, 0x0Cu,                                                         // Logical Max (3100)
                0x75u, 0x0Cu, 0x95u, 0x01u, 0x81u, 0x02u, 0x09u, 0x31u, 0x16u, 0xC8u, 0x00u, // Logical Min (200)
                0x26u, 0x98u, 0x08u,                                                         // Logical Max (2200)
                0x75u, 0x0Cu, 0x95u, 0x01u, 0x81u, 0x02u, 0x05u, 0x0Du, 0x09u, 0x48u, 0x09u, 0x49u, 0x15u,
                0x00u, 0x26u, 0xFFu, 0x01u,                                                         // Logical 0..511
                0x75u, 0x09u, 0x95u, 0x02u, 0x81u, 0x02u, 0x75u, 0x01u, 0x95u, 0x01u, 0x81u, 0x03u, // 1-bit per-contact pad -> 50 bits/finger
                0xC0u,
            });
    }

    AppendBytes(d, {
                       0x05u, 0x0Du, 0x09u, 0x56u, 0x15u, 0x00u, 0x27u, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x75u,
                       0x10u, 0x95u, 0x01u, 0x81u, 0x02u, 0x09u, 0x54u, 0x25u, 0x03u, 0x75u, 0x04u, 0x95u,
                       0x01u, 0x81u, 0x02u, 0x05u, 0x09u, 0x09u, 0x01u, 0x25u, 0x01u, 0x75u, 0x01u, 0x95u,
                       0x01u, 0x81u, 0x02u, 0x75u, 0x02u, 0x95u, 0x01u, 0x81u, 0x03u, 0xC0u,
                   });
    return d;
}

// ---------------------------------------------------------------------------
// 1. PTP Report-Descriptor Parsing
// ---------------------------------------------------------------------------

void TestPtpDescriptorParsing()
{
    const std::vector<u8> desc5 = BuildStandardFiveContactDescriptor();
    PtpDescriptorLayout layout{};
    EXPECT_EQ(ParsePtpReportDescriptor(desc5.data(), desc5.size(), &layout), PtpParseStatus::Ok);
    EXPECT_TRUE(layout.valid);
    EXPECT_EQ(layout.report_id, 0x05u);
    EXPECT_EQ(layout.contact_slot_count, 5u);
    EXPECT_EQ(layout.max_collection_depth, 2u);
    // 5 contacts * 72 bits = 360 bits + 16(scan) + 8(count) + 3(btn) + 5(pad) = 392 bits = 49 bytes + 1 ID = 50 bytes.
    EXPECT_EQ(layout.report_bits, 392u);
    EXPECT_EQ(layout.report_bytes, 50u);
    EXPECT_EQ(layout.bytes_consumed, static_cast<u32>(desc5.size()));

    for (u8 i = 0u; i < 5u; ++i)
    {
        const u32 base = static_cast<u32>(i) * 72u;
        const PtpContactLayout& c = layout.contacts[i];
        EXPECT_TRUE(c.tip_switch.present);
        EXPECT_EQ(c.tip_switch.bit_offset, base + 0u);
        EXPECT_EQ(c.tip_switch.bit_size, 1u);
        EXPECT_TRUE(c.confidence.present);
        EXPECT_EQ(c.confidence.bit_offset, base + 1u);
        EXPECT_TRUE(c.contact_id.present);
        EXPECT_EQ(c.contact_id.bit_offset, base + 2u);
        EXPECT_EQ(c.contact_id.bit_size, 6u);
        EXPECT_TRUE(c.x.present);
        EXPECT_EQ(c.x.bit_offset, base + 8u);
        EXPECT_EQ(c.x.bit_size, 16u);
        EXPECT_EQ(c.x.logical_min, 0);
        EXPECT_EQ(c.x.logical_max, 4096);
        EXPECT_EQ(c.x.physical_min, 0);
        EXPECT_EQ(c.x.physical_max, 1152);
        EXPECT_TRUE(c.y.present);
        EXPECT_EQ(c.y.bit_offset, base + 24u);
        EXPECT_EQ(c.y.logical_max, 2560);
        EXPECT_EQ(c.y.physical_max, 720);
        EXPECT_TRUE(c.width.present);
        EXPECT_EQ(c.width.bit_offset, base + 40u);
        EXPECT_TRUE(c.height.present);
        EXPECT_EQ(c.height.bit_offset, base + 56u);
    }

    EXPECT_TRUE(layout.scan_time.present);
    EXPECT_EQ(layout.scan_time.bit_offset, 360u);
    EXPECT_EQ(layout.scan_time.bit_size, 16u);
    EXPECT_TRUE(layout.contact_count.present);
    EXPECT_EQ(layout.contact_count.bit_offset, 376u);
    EXPECT_EQ(layout.contact_count.bit_size, 8u);
    EXPECT_TRUE(layout.button.present);
    EXPECT_EQ(layout.button.bit_offset, 384u);
    EXPECT_EQ(layout.button.bit_size, 1u);

    // Descriptor without Report ID, using Push/Pop and 4-byte extended Usage items.
    const u8 no_id_desc[] = {
        0x0Bu, 0x05u, 0x00u, 0x0Du, 0x00u, // Extended Usage (0x000D:0x0005 Touch Pad)
        0xA1u, 0x01u,                      // Collection (Application)
        0x05u, 0x0Du,                      //   Usage Page (Digitizers)
        0x15u, 0x00u, 0x25u, 0x01u,        //   Logical 0..1
        0xA4u,                             //   Push global state
        0x09u, 0x42u,                      //   Usage (Tip Switch) - directly in App collection
        0x75u, 0x01u, 0x95u, 0x01u, 0x81u, 0x02u,
        0x0Bu, 0x30u, 0x00u, 0x01u, 0x00u, //   Extended Usage (Generic Desktop X)
        0x0Bu, 0x31u, 0x00u, 0x01u, 0x00u, //   Extended Usage (Generic Desktop Y)
        0x26u, 0xFFu, 0x03u,               //   Logical Max (1023)
        0x75u, 0x0Au, 0x95u, 0x02u, 0x81u, 0x02u,
        0xB4u,        //   Pop global state (restores UsagePage 0x0D, Logical 0..1)
        0x09u, 0x54u, //   Usage (Contact Count)
        0x75u, 0x03u, 0x95u, 0x01u, 0x81u, 0x02u,
        0xC0u, // End Collection
    };
    PtpDescriptorLayout no_id_layout{};
    EXPECT_EQ(ParsePtpReportDescriptor(no_id_desc, sizeof(no_id_desc), &no_id_layout), PtpParseStatus::Ok);
    EXPECT_TRUE(no_id_layout.valid);
    EXPECT_EQ(no_id_layout.report_id, 0u);
    EXPECT_EQ(no_id_layout.contact_slot_count, 1u);
    EXPECT_EQ(no_id_layout.report_bits, 24u);
    EXPECT_EQ(no_id_layout.report_bytes, 3u);
    EXPECT_EQ(no_id_layout.contacts[0].x.bit_offset, 1u);
    EXPECT_EQ(no_id_layout.contacts[0].y.bit_offset, 11u);
    EXPECT_EQ(no_id_layout.contact_count.bit_offset, 21u);
}

// ---------------------------------------------------------------------------
// 2. Arbitrary Bit-Aligned Multi-Contact Report Decoding & Normalization
// ---------------------------------------------------------------------------

void TestBitAlignedMultiContactDecoding()
{
    const std::vector<u8> desc = BuildUnalignedThreeContactDescriptor();
    PtpDescriptorLayout layout{};
    EXPECT_EQ(ParsePtpReportDescriptor(desc.data(), desc.size(), &layout), PtpParseStatus::Ok);
    EXPECT_EQ(layout.report_id, 0x03u);
    EXPECT_EQ(layout.contact_slot_count, 3u);
    EXPECT_EQ(layout.report_bits, 176u);
    EXPECT_EQ(layout.report_bytes, 23u);
    EXPECT_EQ(layout.contacts[0].tip_switch.bit_offset, 3u);
    EXPECT_EQ(layout.contacts[1].tip_switch.bit_offset, 53u);
    EXPECT_EQ(layout.contacts[2].tip_switch.bit_offset, 103u);
    EXPECT_EQ(layout.scan_time.bit_offset, 153u);
    EXPECT_EQ(layout.contact_count.bit_offset, 169u);
    EXPECT_EQ(layout.button.bit_offset, 173u);

    u8 report[23]{};
    report[0] = 0x03u;
    u8* payload = report + 1u;

    // Contact 0: min corner -> (100, 200) -> normalized (0, 0), w=150, h=100
    PackBitsLE(payload, 22u, 3u, 1u, 1u);
    PackBitsLE(payload, 22u, 4u, 1u, 1u);
    PackBitsLE(payload, 22u, 5u, 5u, 2u);
    PackBitsLE(payload, 22u, 10u, 12u, 100u);
    PackBitsLE(payload, 22u, 22u, 12u, 200u);
    PackBitsLE(payload, 22u, 34u, 9u, 150u);
    PackBitsLE(payload, 22u, 43u, 9u, 100u);

    // Contact 1: midpoint -> (1600, 1200) -> normalized (max_x/2, max_y/2), confidence=false
    PackBitsLE(payload, 22u, 53u, 1u, 1u);
    PackBitsLE(payload, 22u, 54u, 1u, 0u);
    PackBitsLE(payload, 22u, 55u, 5u, 9u);
    PackBitsLE(payload, 22u, 60u, 12u, 1600u);
    PackBitsLE(payload, 22u, 72u, 12u, 1200u);
    PackBitsLE(payload, 22u, 84u, 9u, 300u);
    PackBitsLE(payload, 22u, 93u, 9u, 200u);

    // Contact 2: max corner -> (3100, 2200) -> normalized (max_x, max_y), tip=false
    PackBitsLE(payload, 22u, 103u, 1u, 0u);
    PackBitsLE(payload, 22u, 104u, 1u, 1u);
    PackBitsLE(payload, 22u, 105u, 5u, 31u);
    PackBitsLE(payload, 22u, 110u, 12u, 3100u);
    PackBitsLE(payload, 22u, 122u, 12u, 2200u);
    PackBitsLE(payload, 22u, 134u, 9u, 0u);
    PackBitsLE(payload, 22u, 143u, 9u, 0u);

    PackBitsLE(payload, 22u, 153u, 16u, 43210u);
    PackBitsLE(payload, 22u, 169u, 4u, 3u);
    PackBitsLE(payload, 22u, 173u, 1u, 1u);

    // Decode with default TouchpadConfig (4096 x 2560) using 4-arg signature.
    TouchpadFrame frame{};
    EXPECT_EQ(DecodeHidPtpReport(layout, report, sizeof(report), &frame), DecodeStatus::Ok);
    EXPECT_EQ(frame.contact_count, 3u);
    EXPECT_EQ(frame.scan_time, 43210u);
    EXPECT_TRUE(frame.button_down);

    EXPECT_EQ(frame.contacts[0].contact_id, 2u);
    EXPECT_TRUE(frame.contacts[0].tip_switch);
    EXPECT_TRUE(frame.contacts[0].confidence);
    EXPECT_EQ(frame.contacts[0].x, 0);
    EXPECT_EQ(frame.contacts[0].y, 0);
    // w=150 over x_span=3000 -> 150 * 4096 / 3000 = 204.8 -> 205
    EXPECT_EQ(frame.contacts[0].width, 205);
    // h=100 over y_span=2000 -> 100 * 2560 / 2000 = 128
    EXPECT_EQ(frame.contacts[0].height, 128);

    EXPECT_EQ(frame.contacts[1].contact_id, 9u);
    EXPECT_TRUE(frame.contacts[1].tip_switch);
    EXPECT_FALSE(frame.contacts[1].confidence);
    EXPECT_EQ(frame.contacts[1].x, 2048);
    EXPECT_EQ(frame.contacts[1].y, 1280);

    EXPECT_EQ(frame.contacts[2].contact_id, 31u);
    EXPECT_FALSE(frame.contacts[2].tip_switch);
    EXPECT_EQ(frame.contacts[2].x, 4096);
    EXPECT_EQ(frame.contacts[2].y, 2560);

    // Decode into custom TouchpadConfig bounds (2000 x 1000).
    TouchpadConfig custom_cfg{};
    custom_cfg.max_x = 2000;
    custom_cfg.max_y = 1000;
    EXPECT_EQ(DecodeHidPtpReport(layout, report, sizeof(report), &frame, custom_cfg), DecodeStatus::Ok);
    EXPECT_EQ(frame.contacts[0].x, 0);
    EXPECT_EQ(frame.contacts[1].x, 1000);
    EXPECT_EQ(frame.contacts[1].y, 500);
    EXPECT_EQ(frame.contacts[2].x, 2000);
    EXPECT_EQ(frame.contacts[2].y, 1000);

    // Signed 11-bit axis decoding (-500..+500).
    const u8 signed_desc[] = {
        0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x09u, 0x22u, 0xA1u, 0x02u, 0x09u, 0x42u, 0x15u, 0x00u, 0x25u, 0x01u,
        0x75u, 0x01u, 0x95u, 0x01u, 0x81u, 0x02u, 0x05u, 0x01u, 0x09u, 0x30u, 0x09u, 0x31u, 0x16u, 0x0Cu, 0xFEu, // -500
        0x26u, 0xF4u, 0x01u,                                                                                     // +500
        0x75u, 0x0Bu, 0x95u, 0x02u, 0x81u, 0x02u, 0xC0u, 0x05u, 0x0Du, 0x09u, 0x54u, 0x15u, 0x00u, 0x25u, 0x01u, 0x75u,
        0x04u, 0x95u, 0x01u, 0x81u, 0x02u, 0x75u, 0x05u, 0x95u, 0x01u, 0x81u, 0x03u, 0xC0u,
    };
    PtpDescriptorLayout signed_layout{};
    EXPECT_EQ(ParsePtpReportDescriptor(signed_desc, sizeof(signed_desc), &signed_layout), PtpParseStatus::Ok);
    EXPECT_TRUE(signed_layout.contacts[0].x.is_signed);
    EXPECT_EQ(signed_layout.contacts[0].x.logical_min, -500);
    EXPECT_EQ(signed_layout.contacts[0].x.logical_max, 500);

    u8 srep[4]{};
    // -500 in 11-bit two's complement = 2048 - 500 = 1548 (0x60C); +250 = 0x0FA
    PackBitsLE(srep, 4u, 0u, 1u, 1u);
    PackBitsLE(srep, 4u, 1u, 11u, static_cast<u32>(-500) & 0x7FFu);
    PackBitsLE(srep, 4u, 12u, 11u, 250u);
    PackBitsLE(srep, 4u, 23u, 4u, 1u);
    EXPECT_EQ(DecodeHidPtpReport(signed_layout, srep, sizeof(srep), &frame), DecodeStatus::Ok);
    EXPECT_EQ(frame.contacts[0].x, 0);
    // +250 is 75% of [-500..+500] -> 0.75 * 2560 = 1920
    EXPECT_EQ(frame.contacts[0].y, 1920);
    // Absent confidence defaults to true; absent contact_id defaults to slot index 0.
    EXPECT_TRUE(frame.contacts[0].confidence);
    EXPECT_EQ(frame.contacts[0].contact_id, 0u);

    // Negative / malformed report rejection paths.
    EXPECT_EQ(DecodeHidPtpReport(layout, report, sizeof(report) - 1u, &frame), DecodeStatus::TruncatedReport);
    u8 bad_report[23]{};
    std::memcpy(bad_report, report, sizeof(report));
    bad_report[0] = 0x09u;
    EXPECT_EQ(DecodeHidPtpReport(layout, bad_report, sizeof(bad_report), &frame), DecodeStatus::InvalidReportId);

    // Out-of-bounds contact count (4 > 3 slots).
    std::memcpy(bad_report, report, sizeof(report));
    PackBitsLE(bad_report + 1u, 22u, 169u, 4u, 4u);
    EXPECT_EQ(DecodeHidPtpReport(layout, bad_report, sizeof(bad_report), &frame), DecodeStatus::ContactCountOob);

    // Raw X below logical_min (99 < 100).
    std::memcpy(bad_report, report, sizeof(report));
    PackBitsLE(bad_report + 1u, 22u, 10u, 12u, 99u);
    EXPECT_EQ(DecodeHidPtpReport(layout, bad_report, sizeof(bad_report), &frame), DecodeStatus::CoordinateOob);

    // Duplicate contact_id across contacts 0 and 1.
    std::memcpy(bad_report, report, sizeof(report));
    PackBitsLE(bad_report + 1u, 22u, 55u, 5u, 2u);
    EXPECT_EQ(DecodeHidPtpReport(layout, bad_report, sizeof(bad_report), &frame), DecodeStatus::DuplicateContactId);
}

// ---------------------------------------------------------------------------
// 3. Malformed / Truncated / Overflow Descriptor Rejection
// ---------------------------------------------------------------------------

void TestMalformedDescriptorRejection()
{
    PtpDescriptorLayout layout{};

    // Null / empty / oversized.
    const u8 one = 0xC0u;
    EXPECT_EQ(ParsePtpReportDescriptor(nullptr, 1u, &layout), PtpParseStatus::InvalidArg);
    EXPECT_EQ(ParsePtpReportDescriptor(&one, 0u, &layout), PtpParseStatus::InvalidArg);
    EXPECT_EQ(ParsePtpReportDescriptor(&one, 1u, nullptr), PtpParseStatus::InvalidArg);
    std::vector<u8> huge(kMaxPtpDescriptorBytes + 1u, 0x00u);
    EXPECT_EQ(ParsePtpReportDescriptor(huge.data(), huge.size(), &layout), PtpParseStatus::DescriptorTooLarge);

    // Truncated 1/2/4-byte items.
    const u8 trunc1[] = {0x05u};
    EXPECT_EQ(ParsePtpReportDescriptor(trunc1, sizeof(trunc1), &layout), PtpParseStatus::TruncatedItem);
    const u8 trunc2[] = {0x26u, 0x00u};
    EXPECT_EQ(ParsePtpReportDescriptor(trunc2, sizeof(trunc2), &layout), PtpParseStatus::TruncatedItem);
    const u8 trunc4[] = {0x27u, 0x01u, 0x02u, 0x03u};
    EXPECT_EQ(ParsePtpReportDescriptor(trunc4, sizeof(trunc4), &layout), PtpParseStatus::TruncatedItem);

    // Long item (0xFE) / reserved item type.
    const u8 long_item[] = {0xFEu, 0x02u, 0x01u, 0xAAu, 0xBBu};
    EXPECT_EQ(ParsePtpReportDescriptor(long_item, sizeof(long_item), &layout), PtpParseStatus::MalformedItem);

    // Nested collection depth exceeded (> kMaxPtpCollectionDepth = 8).
    std::vector<u8> deep;
    for (u32 i = 0u; i < static_cast<u32>(kMaxPtpCollectionDepth) + 1u; ++i)
    {
        AppendBytes(deep, {0xA1u, 0x02u});
    }
    EXPECT_EQ(ParsePtpReportDescriptor(deep.data(), deep.size(), &layout), PtpParseStatus::CollectionDepthExceeded);
    EXPECT_FALSE(layout.valid);

    // Unbalanced EndCollection (underflow and unclosed).
    const u8 extra_end[] = {0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(extra_end, sizeof(extra_end), &layout), PtpParseStatus::UnbalancedCollection);
    const u8 unclosed[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u};
    EXPECT_EQ(ParsePtpReportDescriptor(unclosed, sizeof(unclosed), &layout), PtpParseStatus::UnbalancedCollection);

    // Global Push overflow & Pop underflow.
    std::vector<u8> push_ovf(static_cast<usize>(kMaxPtpGlobalStackDepth) + 1u, 0xA4u);
    EXPECT_EQ(ParsePtpReportDescriptor(push_ovf.data(), push_ovf.size(), &layout), PtpParseStatus::StackOverflow);
    const u8 pop_udf[] = {0xB4u};
    EXPECT_EQ(ParsePtpReportDescriptor(pop_udf, sizeof(pop_udf), &layout), PtpParseStatus::StackUnderflow);

    // Zero-size items: ReportSize(0), ReportCount(0), and Input before setting size/count.
    const u8 zero_sz[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x75u, 0x00u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(zero_sz, sizeof(zero_sz), &layout), PtpParseStatus::ZeroSizeItem);
    const u8 zero_cnt[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x75u, 0x08u, 0x95u, 0x00u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(zero_cnt, sizeof(zero_cnt), &layout), PtpParseStatus::ZeroSizeItem);
    const u8 unset_input[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x81u, 0x02u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(unset_input, sizeof(unset_input), &layout), PtpParseStatus::ZeroSizeItem);

    // Bit-offset overflow (both > 4096 and u32*u32 wraparound attempt).
    const u8 ovf_bits[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x75u,
                           0x20u, 0x96u, 0x00u, 0x01u, 0x81u, 0x02u, 0xC0u}; // 32 * 256 = 8192
    EXPECT_EQ(ParsePtpReportDescriptor(ovf_bits, sizeof(ovf_bits), &layout), PtpParseStatus::BitOffsetOverflow);

    const u8 ovf_u32mul[] = {
        0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x77u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, // Report Size (0xFFFFFFFF)
        0x97u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,                                           // Report Count (0xFFFFFFFF)
        0x81u, 0x02u, 0xC0u,
    };
    EXPECT_EQ(ParsePtpReportDescriptor(ovf_u32mul, sizeof(ovf_u32mul), &layout), PtpParseStatus::BitOffsetOverflow);

    // Invalid Report ID 0.
    const u8 zero_id[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x85u, 0x00u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(zero_id, sizeof(zero_id), &layout), PtpParseStatus::InvalidReportId);

    // Data field wider than 32 bits.
    const u8 wide_field[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x75u, 0x21u, 0x95u, 0x01u, 0x81u, 0x02u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(wide_field, sizeof(wide_field), &layout), PtpParseStatus::FieldTooWide);

    // Inverted logical range (min > max).
    const u8 bad_range[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x15u, 0x10u, 0x25u,
                            0x05u, 0x75u, 0x08u, 0x95u, 0x01u, 0x81u, 0x02u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(bad_range, sizeof(bad_range), &layout), PtpParseStatus::InvalidLogicalRange);

    // Non-touchpad descriptor (boot mouse) -> NoTouchpadCollection.
    const u8 mouse_desc[] = {0x05u, 0x01u, 0x09u, 0x02u, 0xA1u, 0x01u, 0x15u, 0x81u, 0x25u,
                             0x7Fu, 0x75u, 0x08u, 0x95u, 0x02u, 0x81u, 0x06u, 0xC0u};
    EXPECT_EQ(ParsePtpReportDescriptor(mouse_desc, sizeof(mouse_desc), &layout), PtpParseStatus::NoTouchpadCollection);

    // Touchpad collection missing ContactCount -> MissingRequiredField.
    const u8 missing_cc[] = {
        0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x09u, 0x22u, 0xA1u, 0x02u, 0x09u, 0x42u, 0x15u,
        0x00u, 0x25u, 0x01u, 0x75u, 0x01u, 0x95u, 0x01u, 0x81u, 0x02u, 0x05u, 0x01u, 0x09u, 0x30u,
        0x09u, 0x31u, 0x26u, 0x00u, 0x10u, 0x75u, 0x10u, 0x95u, 0x02u, 0x81u, 0x02u, 0xC0u, 0xC0u,
    };
    EXPECT_EQ(ParsePtpReportDescriptor(missing_cc, sizeof(missing_cc), &layout), PtpParseStatus::MissingRequiredField);
}

// ---------------------------------------------------------------------------
// 4. Desktop Compositor Gesture Translator
// ---------------------------------------------------------------------------

void TestCompositorGestureTranslator()
{
    // Invalid config falls back safely.
    CompositorGestureConfig bad{};
    bad.pointer_smooth_q8 = 0u;
    EXPECT_FALSE(ValidateGestureConfig(bad));

    // Exact passthrough at alpha=256.
    CompositorGestureConfig raw_cfg{};
    raw_cfg.pointer_smooth_q8 = 256u;
    CompositorGestureTranslator raw_xlat(raw_cfg);
    const CompositorGestureAction raw_mv = raw_xlat.Translate(TouchpadEvent::PointerMove(13, -7));
    EXPECT_EQ(raw_mv.kind, CompositorActionKind::CursorMove);
    EXPECT_EQ(raw_mv.dx, 13);
    EXPECT_EQ(raw_mv.dy, -7);

    // Smoothed pointer motion (alpha=192): single-pixel response + negative symmetry.
    CompositorGestureTranslator xlat{};
    const CompositorGestureAction p1 = xlat.Translate(TouchpadEvent::PointerMove(1, -1));
    EXPECT_EQ(p1.kind, CompositorActionKind::CursorMove);
    EXPECT_EQ(p1.dx, 1);
    EXPECT_EQ(p1.dy, -1);

    // Conservation over repeated steps.
    xlat.Reset();
    i32 total_dx = 0;
    for (int i = 0; i < 8; ++i)
    {
        const CompositorGestureAction mv = xlat.Translate(TouchpadEvent::PointerMove(10, 0));
        EXPECT_EQ(mv.kind, CompositorActionKind::CursorMove);
        total_dx += mv.dx;
    }
    EXPECT_TRUE(total_dx >= 75 && total_dx <= 80);

    // Tap clicks.
    EXPECT_EQ(xlat.Translate(TouchpadEvent::TapClick(1u)).kind, CompositorActionKind::ClickLeft);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::TapClick(2u)).kind, CompositorActionKind::ClickRight);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::TapClick(3u)).kind, CompositorActionKind::None);

    // Scroll2F accumulation with remainder retention (divisor = 8).
    EXPECT_EQ(xlat.Translate(TouchpadEvent::Scroll2F(3, 5)).kind, CompositorActionKind::None);
    // TouchpadEvent::None must not clear in-progress scroll accumulator.
    EXPECT_EQ(xlat.Translate(TouchpadEvent::None()).kind, CompositorActionKind::None);
    const CompositorGestureAction sc1 = xlat.Translate(TouchpadEvent::Scroll2F(6, 7));
    EXPECT_EQ(sc1.kind, CompositorActionKind::SmoothScroll);
    EXPECT_EQ(sc1.dx, 1); // 9 / 8 = 1 (rem 1)
    EXPECT_EQ(sc1.dy, 1); // 12 / 8 = 1 (rem 4)
    const CompositorGestureAction sc2 = xlat.Translate(TouchpadEvent::Scroll2F(0, 4));
    EXPECT_EQ(sc2.kind, CompositorActionKind::SmoothScroll);
    EXPECT_EQ(sc2.dx, 0);
    EXPECT_EQ(sc2.dy, 1); // (4 + 4) / 8 = 1

    // Natural scroll inverts signs.
    CompositorGestureConfig nat_cfg{};
    nat_cfg.natural_scroll = true;
    nat_cfg.scroll_divisor = 4;
    CompositorGestureTranslator nat_xlat(nat_cfg);
    const CompositorGestureAction nsc = nat_xlat.Translate(TouchpadEvent::Scroll2F(8, -12));
    EXPECT_EQ(nsc.kind, CompositorActionKind::SmoothScroll);
    EXPECT_EQ(nsc.dx, -2);
    EXPECT_EQ(nsc.dy, 3);

    // PinchZoom accumulation (step = 25 permille) in both positive and negative directions.
    EXPECT_EQ(xlat.Translate(TouchpadEvent::PinchZoom(12)).kind, CompositorActionKind::None);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::PinchZoom(12)).kind, CompositorActionKind::None);
    const CompositorGestureAction zm1 = xlat.Translate(TouchpadEvent::PinchZoom(16));
    EXPECT_EQ(zm1.kind, CompositorActionKind::ZoomDelta);
    EXPECT_EQ(zm1.zoom_permille, 25); // 40 -> emit 25, rem 15
    const CompositorGestureAction zm2 = xlat.Translate(TouchpadEvent::PinchZoom(10));
    EXPECT_EQ(zm2.kind, CompositorActionKind::ZoomDelta);
    EXPECT_EQ(zm2.zoom_permille, 25); // 15 + 10 = 25 -> emit 25, rem 0
    const CompositorGestureAction zm3 = xlat.Translate(TouchpadEvent::PinchZoom(-60));
    EXPECT_EQ(zm3.kind, CompositorActionKind::ZoomDelta);
    EXPECT_EQ(zm3.zoom_permille, -50); // -60 -> emit -50, rem -10

    // 3F & 4F swipes -> workspace / overview / window actions.
    const CompositorGestureAction w3l = xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Left));
    EXPECT_EQ(w3l.kind, CompositorActionKind::WorkspacePrev);
    EXPECT_EQ(w3l.fingers, 3u);
    const CompositorGestureAction w3r = xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Right));
    EXPECT_EQ(w3r.kind, CompositorActionKind::WorkspaceNext);
    EXPECT_EQ(w3r.fingers, 3u);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Up)).kind, CompositorActionKind::OverviewToggle);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Down)).kind, CompositorActionKind::WindowMinimize);

    const CompositorGestureAction w4l = xlat.Translate(TouchpadEvent::Swipe4F(SwipeDirection::Left));
    EXPECT_EQ(w4l.kind, CompositorActionKind::WorkspacePrev);
    EXPECT_EQ(w4l.fingers, 4u);
    const CompositorGestureAction w4r = xlat.Translate(TouchpadEvent::Swipe4F(SwipeDirection::Right));
    EXPECT_EQ(w4r.kind, CompositorActionKind::WorkspaceNext);
    EXPECT_EQ(w4r.fingers, 4u);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::Swipe4F(SwipeDirection::Up)).kind, CompositorActionKind::WindowMaximize);
    EXPECT_EQ(xlat.Translate(TouchpadEvent::Swipe4F(SwipeDirection::Down)).kind, CompositorActionKind::OverviewToggle);

    EXPECT_EQ(xlat.Stats().workspace_switches, 4ull);
    EXPECT_EQ(xlat.Stats().overview_toggles, 2ull);
    EXPECT_EQ(xlat.Stats().window_actions, 2ull);

    // Extreme i32 inputs must never overflow or produce UB.
    const i32 i32_max = 0x7FFFFFFF;
    const i32 i32_min = (-0x7FFFFFFF - 1);
    (void)xlat.Translate(TouchpadEvent::PointerMove(i32_max, i32_min));
    (void)xlat.Translate(TouchpadEvent::Scroll2F(i32_max, i32_min));
    (void)xlat.Translate(TouchpadEvent::PinchZoom(i32_min));
}

// ---------------------------------------------------------------------------
// 5. Bounded Multi-Device TouchpadHidManager End-to-End
// ---------------------------------------------------------------------------

void TestMultiDeviceManager()
{
    TouchpadHidManager& mgr = GlobalTouchpadHidManager();
    mgr.Reset();

    const std::vector<u8> desc_unaligned = BuildUnalignedThreeContactDescriptor();
    const std::vector<u8> desc_std5 = BuildStandardFiveContactDescriptor();

    u32 ids[kMaxTouchpadHidDevices]{};
    EXPECT_EQ(mgr.RegisterDevice(desc_unaligned.data(), desc_unaligned.size(), &ids[0]), PtpParseStatus::Ok);
    EXPECT_EQ(mgr.RegisterDevice(desc_std5.data(), desc_std5.size(), &ids[1]), PtpParseStatus::Ok);
    EXPECT_EQ(mgr.RegisterDevice(desc_unaligned.data(), desc_unaligned.size(), &ids[2]), PtpParseStatus::Ok);
    EXPECT_EQ(mgr.RegisterDevice(desc_std5.data(), desc_std5.size(), &ids[3]), PtpParseStatus::Ok);
    EXPECT_EQ(mgr.DeviceCount(), kMaxTouchpadHidDevices);

    // 5th device exceeds bounded capacity.
    u32 overflow_id = 0u;
    EXPECT_EQ(mgr.RegisterDevice(desc_std5.data(), desc_std5.size(), &overflow_id), PtpParseStatus::NoFreeSlot);
    EXPECT_EQ(overflow_id, kInvalidTouchpadDeviceId);

    // End-to-end 3-finger swipe right on Device 0 (unaligned 3-contact descriptor) -> WorkspaceNext!
    auto pack_dev0_3f = [](u8* rep23, u16 scan, i32 dx)
    {
        std::memset(rep23, 0, 23u);
        rep23[0] = 0x03u;
        u8* p = rep23 + 1u;
        const i32 xs[3] = {1100 + dx, 1500 + dx, 1900 + dx};
        for (u32 i = 0u; i < 3u; ++i)
        {
            const u32 b = 3u + (i * 50u);
            PackBitsLE(p, 22u, b + 0u, 1u, 1u);
            PackBitsLE(p, 22u, b + 1u, 1u, 1u);
            PackBitsLE(p, 22u, b + 2u, 5u, i + 1u);
            PackBitsLE(p, 22u, b + 7u, 12u, static_cast<u32>(xs[i]));
            PackBitsLE(p, 22u, b + 19u, 12u, 1200u);
            PackBitsLE(p, 22u, b + 31u, 9u, 40u);
            PackBitsLE(p, 22u, b + 40u, 9u, 40u);
        }
        PackBitsLE(p, 22u, 153u, 16u, static_cast<u32>(scan));
        PackBitsLE(p, 22u, 169u, 4u, 3u);
    };

    u8 rep0[23]{};
    CompositorGestureAction act{};
    TouchpadEvent raw_ev{};

    pack_dev0_3f(rep0, 100u, 0);
    EXPECT_EQ(mgr.IngestReport(ids[0], rep0, sizeof(rep0), &act, &raw_ev), DecodeStatus::Ok);
    EXPECT_EQ(act.kind, CompositorActionKind::None);

    // Interleave a malformed report on Device 1 to confirm per-device isolation.
    u8 bad_rep[50]{};
    bad_rep[0] = 0xFFu; // wrong Report ID for desc_std5 (expects 0x05)
    EXPECT_EQ(mgr.IngestReport(ids[1], bad_rep, sizeof(bad_rep), &act), DecodeStatus::InvalidReportId);

    // Complete 3F swipe right on Device 0 (+300 raw units over 3000 span -> ~410 > 240 threshold).
    pack_dev0_3f(rep0, 250u, 300);
    EXPECT_EQ(mgr.IngestReport(ids[0], rep0, sizeof(rep0), &act, &raw_ev), DecodeStatus::Ok);
    EXPECT_EQ(raw_ev.kind, TouchpadEventKind::Swipe3F);
    EXPECT_EQ(raw_ev.direction, SwipeDirection::Right);
    EXPECT_EQ(act.kind, CompositorActionKind::WorkspaceNext);
    EXPECT_EQ(act.fingers, 3u);

    // Snapshot verification.
    TouchpadHidDeviceSnapshot snap0{};
    TouchpadHidDeviceSnapshot snap1{};
    EXPECT_TRUE(mgr.GetDeviceSnapshot(ids[0], &snap0));
    EXPECT_TRUE(mgr.GetDeviceSnapshot(ids[1], &snap1));
    EXPECT_EQ(snap0.reports_ingested, 2ull);
    EXPECT_EQ(snap0.reports_rejected, 0ull);
    EXPECT_EQ(snap0.gesture_stats.workspace_switches, 1ull);
    EXPECT_EQ(snap1.reports_ingested, 0ull);
    EXPECT_EQ(snap1.reports_rejected, 1ull);

    // Unregister Device 0 and confirm stale handle is rejected & slot is reusable with a fresh ID.
    EXPECT_TRUE(mgr.UnregisterDevice(ids[0]));
    EXPECT_FALSE(mgr.UnregisterDevice(ids[0]));
    EXPECT_EQ(mgr.IngestReport(ids[0], rep0, sizeof(rep0), &act), DecodeStatus::InvalidArg);

    u32 fresh_id = kInvalidTouchpadDeviceId;
    EXPECT_EQ(mgr.RegisterDevice(desc_unaligned.data(), desc_unaligned.size(), &fresh_id), PtpParseStatus::Ok);
    EXPECT_NE(fresh_id, ids[0]);
    EXPECT_EQ(mgr.DeviceCount(), kMaxTouchpadHidDevices);

    mgr.Reset();
    EXPECT_EQ(mgr.DeviceCount(), 0u);
    EXPECT_EQ(g_spin_depth, 0);
    EXPECT_EQ(g_spin_acquires, g_spin_releases);
    EXPECT_TRUE(g_spin_acquires > 0ull);
}

// ---------------------------------------------------------------------------
// 6. TouchpadHidSelfTest() Serial Output Verification
// ---------------------------------------------------------------------------

void TestSelfTestSerialPass()
{
    g_crypto_serial.clear();
    TouchpadHidSelfTest();
    EXPECT_NE(g_crypto_serial.find("[touchpad-hid-selftest] PASS ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
    EXPECT_EQ(g_spin_depth, 0);
    EXPECT_EQ(g_spin_acquires, g_spin_releases);

    // Verify single-line serial emission (exactly one trailing '\n').
    const std::size_t first_nl = g_crypto_serial.find('\n');
    EXPECT_NE(first_nl, std::string::npos);
    EXPECT_EQ(first_nl + 1u, g_crypto_serial.size());
}

} // namespace

int main()
{
    TestPtpDescriptorParsing();
    TestBitAlignedMultiContactDecoding();
    TestMalformedDescriptorRejection();
    TestCompositorGestureTranslator();
    TestMultiDeviceManager();
    TestSelfTestSerialPass();
    return ::duetos_host_test::finish_main("touchpad_hid_wave21");
}
