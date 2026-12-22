/*
 * DuetOS -- HID Precision Touchpad (Usage Page 0x0D Digitizers / PTP)
 * report-descriptor parser, dynamic bit-packed report decoder,
 * desktop compositor gesture translator, and bounded multi-device registry.
 *
 * Pure freestanding C++23 with integer arithmetic only (no STL, no heap,
 * no float/double, compact kernel stack frames).
 */

#include "drivers/input/touchpad_hid.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::drivers::input::touchpad
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define TOUCHPAD_HID_NOINLINE __declspec(noinline)
#else
#define TOUCHPAD_HID_NOINLINE __attribute__((noinline))
#endif

constexpr u8 kHidItemTypeMain = 0u;
constexpr u8 kHidItemTypeGlobal = 1u;
constexpr u8 kHidItemTypeLocal = 2u;

// Main item tags
constexpr u8 kHidMainInput = 0x08u;
constexpr u8 kHidMainOutput = 0x09u;
constexpr u8 kHidMainCollection = 0x0Au;
constexpr u8 kHidMainFeature = 0x0Bu;
constexpr u8 kHidMainEndCollection = 0x0Cu;

// Global item tags
constexpr u8 kHidGlobalUsagePage = 0x00u;
constexpr u8 kHidGlobalLogicalMin = 0x01u;
constexpr u8 kHidGlobalLogicalMax = 0x02u;
constexpr u8 kHidGlobalPhysicalMin = 0x03u;
constexpr u8 kHidGlobalPhysicalMax = 0x04u;
constexpr u8 kHidGlobalUnitExp = 0x05u;
constexpr u8 kHidGlobalUnit = 0x06u;
constexpr u8 kHidGlobalReportSize = 0x07u;
constexpr u8 kHidGlobalReportId = 0x08u;
constexpr u8 kHidGlobalReportCount = 0x09u;
constexpr u8 kHidGlobalPush = 0x0Au;
constexpr u8 kHidGlobalPop = 0x0Bu;

// Local item tags
constexpr u8 kHidLocalUsage = 0x00u;
constexpr u8 kHidLocalUsageMin = 0x01u;
constexpr u8 kHidLocalUsageMax = 0x02u;
constexpr u8 kHidLocalDelimiter = 0x0Au;

constexpr u32 kHidInputConstantFlag = 0x01u;

constexpr i64 kMaxI32AsI64 = 0x7FFFFFFFll;
constexpr i64 kMinI32SafeAsI64 = -0x7FFFFFFFll;

struct HidGlobalState
{
    u16 usage_page = 0u;
    u8 report_id = 0u;
    bool has_logical_min = false;
    bool has_logical_max = false;
    i32 logical_min = 0;
    i32 logical_max = 0;
    i32 physical_min = 0;
    i32 physical_max = 0;
    u32 report_size = 0u;
    u32 report_count = 0u;
};

struct HidLocalUsage
{
    u16 page = 0u;
    u16 usage = 0u;
};

struct HidLocalState
{
    u8 usage_count = 0u;
    bool has_usage_min = false;
    bool has_usage_max = false;
    u16 usage_min_page = 0u;
    u16 usage_min = 0u;
    u16 usage_max_page = 0u;
    u16 usage_max = 0u;
    HidLocalUsage usages[kMaxPtpLocalUsages]{};
};

constinit TouchpadHidManager g_touchpad_hid_manager{};

u32 ReadItemUnsigned(const u8* data, usize data_len) noexcept
{
    u32 v = 0u;
    for (usize i = 0u; i < data_len; ++i)
    {
        v |= static_cast<u32>(data[i]) << static_cast<u32>(i * 8u);
    }
    return v;
}

i32 SignExtendItemData(u32 raw, usize data_len) noexcept
{
    if (data_len == 0u)
    {
        return 0;
    }
    if (data_len == 1u)
    {
        return static_cast<i32>(static_cast<i8>(raw & 0xFFu));
    }
    if (data_len == 2u)
    {
        return static_cast<i32>(static_cast<i16>(raw & 0xFFFFu));
    }
    return static_cast<i32>(raw);
}

bool ValidateFieldBounds(const PtpFieldSpec& field, usize payload_len) noexcept
{
    if (!field.present)
    {
        return true;
    }
    if (field.bit_size == 0u || field.bit_size > 32u)
    {
        return false;
    }
    const u64 payload_bits = static_cast<u64>(payload_len) * 8ull;
    const u64 end_bit = static_cast<u64>(field.bit_offset) + static_cast<u64>(field.bit_size);
    return end_bit <= payload_bits;
}

u32 ExtractBitsLE(const u8* payload, usize payload_len, u32 bit_offset, u8 bit_size) noexcept
{
    if (payload == nullptr || bit_size == 0u || bit_size > 32u)
    {
        return 0u;
    }
    u32 acc = 0u;
    for (u32 i = 0u; i < static_cast<u32>(bit_size); ++i)
    {
        const u32 abs_bit = bit_offset + i;
        const usize byte_idx = static_cast<usize>(abs_bit >> 3u);
        if (byte_idx >= payload_len)
        {
            return 0u;
        }
        const u32 bit_in_byte = abs_bit & 7u;
        const u32 bit = (static_cast<u32>(payload[byte_idx]) >> bit_in_byte) & 1u;
        acc |= (bit << i);
    }
    return acc;
}

i64 ExtractFieldValue(const u8* payload, usize payload_len, const PtpFieldSpec& field) noexcept
{
    const u32 raw = ExtractBitsLE(payload, payload_len, field.bit_offset, field.bit_size);
    if (!field.is_signed)
    {
        return static_cast<i64>(raw);
    }
    if (field.bit_size >= 32u)
    {
        return static_cast<i64>(static_cast<i32>(raw));
    }
    const u32 sign_bit = 1u << (static_cast<u32>(field.bit_size) - 1u);
    if ((raw & sign_bit) != 0u)
    {
        const u32 mask = ~((1u << static_cast<u32>(field.bit_size)) - 1u);
        return static_cast<i64>(static_cast<i32>(raw | mask));
    }
    return static_cast<i64>(raw);
}

i32 ScaleUnsignedProportion(u64 value, u64 span, u64 target_max) noexcept
{
    if (span == 0ull || target_max == 0ull)
    {
        return 0;
    }
    if (value >= span)
    {
        return static_cast<i32>(target_max > static_cast<u64>(kMaxI32AsI64) ? static_cast<u64>(kMaxI32AsI64)
                                                                            : target_max);
    }
    if (span == target_max)
    {
        return static_cast<i32>(value);
    }
    const u64 half_span = span >> 1u;
    u64 scaled = 0ull;
    if (value <= (0xFFFFFFFFFFFFFFFFull - half_span) / target_max)
    {
        scaled = ((value * target_max) + half_span) / span;
    }
    else
    {
        const u64 shifted_span = span >> 16u;
        const u64 shifted_val = value >> 16u;
        if (shifted_span > 0ull)
        {
            scaled = (shifted_val * target_max) / shifted_span;
        }
    }
    if (scaled > target_max)
    {
        scaled = target_max;
    }
    if (scaled > static_cast<u64>(kMaxI32AsI64))
    {
        scaled = static_cast<u64>(kMaxI32AsI64);
    }
    return static_cast<i32>(scaled);
}

bool NormalizeAxisCoordinate(i64 raw, const PtpFieldSpec& field, i32 target_max, i32* out_coord) noexcept
{
    if (target_max <= 0 || out_coord == nullptr)
    {
        return false;
    }
    const i64 lmin = static_cast<i64>(field.logical_min);
    const i64 lmax = static_cast<i64>(field.logical_max);
    if (lmax <= lmin || raw < lmin || raw > lmax)
    {
        return false;
    }
    const u64 span = static_cast<u64>(lmax - lmin);
    const u64 offset = static_cast<u64>(raw - lmin);
    *out_coord = ScaleUnsignedProportion(offset, span, static_cast<u64>(target_max));
    return true;
}

bool NormalizeDimension(i64 raw, const PtpFieldSpec& dim_field, const PtpFieldSpec& axis_field, i32 target_max,
                        i32* out_dim) noexcept
{
    if (target_max <= 0 || out_dim == nullptr)
    {
        return false;
    }
    if (raw < 0ll)
    {
        return false;
    }
    const i64 dmin = static_cast<i64>(dim_field.logical_min);
    const i64 dmax = static_cast<i64>(dim_field.logical_max);
    if (dmax > dmin)
    {
        if (raw < dmin || raw > dmax)
        {
            return false;
        }
    }
    const u64 axis_span =
        static_cast<u64>(static_cast<i64>(axis_field.logical_max) - static_cast<i64>(axis_field.logical_min));
    const u64 dim_span = (dmax > 0ll) ? static_cast<u64>(dmax) : axis_span;
    const u64 ref_span = (dim_span > axis_span) ? dim_span : axis_span;
    if (ref_span == 0ull)
    {
        return false;
    }
    if (static_cast<u64>(raw) > ref_span)
    {
        return false;
    }
    *out_dim = ScaleUnsignedProportion(static_cast<u64>(raw), ref_span, static_cast<u64>(target_max));
    return true;
}

i64 ClampI64(i64 value, i64 lo, i64 hi) noexcept
{
    if (value < lo)
    {
        return lo;
    }
    if (value > hi)
    {
        return hi;
    }
    return value;
}

i32 ClampToI32(i64 value) noexcept
{
    return static_cast<i32>(ClampI64(value, kMinI32SafeAsI64, kMaxI32AsI64));
}

i64 AbsI64(i64 value) noexcept
{
    if (value < 0ll)
    {
        if (value == (-0x7FFFFFFFFFFFFFFFll - 1ll))
        {
            return 0x7FFFFFFFFFFFFFFFll;
        }
        return -value;
    }
    return value;
}

void BindContactField(PtpContactLayout& slot, u16 page, u16 usage, const PtpFieldSpec& spec) noexcept
{
    if (page == kHidUsagePageDigitizers)
    {
        switch (usage)
        {
        case kHidUsageTipSwitch:
            if (!slot.tip_switch.present)
            {
                slot.tip_switch = spec;
            }
            break;
        case kHidUsageConfidence:
            if (!slot.confidence.present)
            {
                slot.confidence = spec;
            }
            break;
        case kHidUsageContactId:
            if (!slot.contact_id.present)
            {
                slot.contact_id = spec;
            }
            break;
        case kHidUsageWidth:
            if (!slot.width.present)
            {
                slot.width = spec;
            }
            break;
        case kHidUsageHeight:
            if (!slot.height.present)
            {
                slot.height = spec;
            }
            break;
        default:
            break;
        }
    }
    else if (page == kHidUsagePageGenericDesktop)
    {
        if (usage == kHidUsageGenericX && !slot.x.present)
        {
            slot.x = spec;
        }
        else if (usage == kHidUsageGenericY && !slot.y.present)
        {
            slot.y = spec;
        }
    }
}

bool IsContactUsage(u16 page, u16 usage) noexcept
{
    if (page == kHidUsagePageDigitizers)
    {
        return usage == kHidUsageTipSwitch || usage == kHidUsageConfidence || usage == kHidUsageContactId ||
               usage == kHidUsageWidth || usage == kHidUsageHeight;
    }
    if (page == kHidUsagePageGenericDesktop)
    {
        return usage == kHidUsageGenericX || usage == kHidUsageGenericY;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Self-test helpers (pure stack < 1500 B each, no logging under any lock)
// ---------------------------------------------------------------------------

void PackBitsLE(u8* payload, usize payload_len, u32 bit_offset, u8 bit_size, u32 value) noexcept
{
    if (payload == nullptr || bit_size == 0u || bit_size > 32u)
    {
        return;
    }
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

// Canonical 2-contact bit-packed PTP descriptor used by the boot self-test:
//   Report ID = 0x04
//   2x Finger Logical Collection:
//     TipSwitch (1b) + Confidence (1b) + ContactID (6b)
//     X (12b, 0..2048) + Y (12b, 0..1280)
//     Width (10b, 0..1023) + Height (10b, 0..1023)
//     (52 bits per finger -> 104 bits for 2 fingers)
//   ScanTime (16b, 0..65535)
//   ContactCount (4b, 0..5)
//   Button 1 (1b, UsagePage 0x09)
//   Padding (3b)
//   Total payload = 128 bits (16 bytes) + 1 Report ID byte = 17 bytes.
//   Followed by a Feature report on Report ID 0x02 (must not perturb Input layout).
constexpr u8 kSelfTestPtpDescriptor[] = {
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
    0x09u, 0x56u,                      //   Usage (Scan Time)
    0x15u, 0x00u,                      //   Logical Minimum (0)
    0x27u, 0xFFu, 0xFFu, 0x00u, 0x00u, // Logical Maximum (65535)
    0x75u, 0x10u,                      //   Report Size (16)
    0x95u, 0x01u,                      //   Report Count (1)
    0x81u, 0x02u,                      //   Input (Data, Var, Abs)
    0x09u, 0x54u,                      //   Usage (Contact Count)
    0x25u, 0x05u,                      //   Logical Maximum (5)
    0x75u, 0x04u,                      //   Report Size (4)
    0x95u, 0x01u,                      //   Report Count (1)
    0x81u, 0x02u,                      //   Input (Data, Var, Abs)
    0x05u, 0x09u,                      //   Usage Page (Button)
    0x09u, 0x01u,                      //   Usage (Button 1)
    0x25u, 0x01u,                      //   Logical Maximum (1)
    0x75u, 0x01u,                      //   Report Size (1)
    0x95u, 0x01u,                      //   Report Count (1)
    0x81u, 0x02u,                      //   Input (Data, Var, Abs)
    0x75u, 0x03u,                      //   Report Size (3)
    0x95u, 0x01u,                      //   Report Count (1)
    0x81u, 0x03u,                      //   Input (Const, Var, Abs)
    // Feature report on a distinct Report ID (Contact Count Max)
    0x85u, 0x02u, //   Report ID (2)
    0x05u, 0x0Du, //   Usage Page (Digitizers)
    0x09u, 0x55u, //   Usage (Contact Count Maximum)
    0x25u, 0x05u, //   Logical Maximum (5)
    0x75u, 0x08u, //   Report Size (8)
    0x95u, 0x01u, //   Report Count (1)
    0xB1u, 0x02u, //   Feature (Data, Var, Abs)
    0xC0u,        // End Collection (Application)
};

TOUCHPAD_HID_NOINLINE bool SelfTestPtpDescriptorParser() noexcept
{
    PtpDescriptorLayout layout{};
    if (ParsePtpReportDescriptor(kSelfTestPtpDescriptor, sizeof(kSelfTestPtpDescriptor), &layout) != PtpParseStatus::Ok)
    {
        return false;
    }
    if (!layout.valid || layout.report_id != 0x04u || layout.contact_slot_count != 2u)
    {
        return false;
    }
    if (layout.report_bits != 128u || layout.report_bytes != 17u)
    {
        return false;
    }
    if (!layout.contacts[0].x.present || layout.contacts[0].x.bit_offset != 8u || layout.contacts[0].x.bit_size != 12u)
    {
        return false;
    }
    if (!layout.contacts[1].tip_switch.present || layout.contacts[1].tip_switch.bit_offset != 52u)
    {
        return false;
    }
    if (!layout.scan_time.present || layout.scan_time.bit_offset != 104u || !layout.contact_count.present ||
        layout.contact_count.bit_offset != 120u || !layout.button.present || layout.button.bit_offset != 124u)
    {
        return false;
    }

    // Reject zero-size item
    static constexpr u8 kZeroSizeDesc[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x75u, 0x00u, 0xC0u};
    if (ParsePtpReportDescriptor(kZeroSizeDesc, sizeof(kZeroSizeDesc), &layout) != PtpParseStatus::ZeroSizeItem)
    {
        return false;
    }

    // Reject excessive collection nesting (> kMaxPtpCollectionDepth)
    static constexpr u8 kDeepDesc[] = {0xA1u, 0x01u, 0xA1u, 0x02u, 0xA1u, 0x02u, 0xA1u, 0x02u, 0xA1u,
                                       0x02u, 0xA1u, 0x02u, 0xA1u, 0x02u, 0xA1u, 0x02u, 0xA1u, 0x02u};
    if (ParsePtpReportDescriptor(kDeepDesc, sizeof(kDeepDesc), &layout) != PtpParseStatus::CollectionDepthExceeded)
    {
        return false;
    }

    // Reject bit-offset overflow (32 * 200 = 6400 > 4096)
    static constexpr u8 kOverflowDesc[] = {0x05u, 0x0Du, 0x09u, 0x05u, 0xA1u, 0x01u, 0x75u,
                                           0x20u, 0x96u, 0xC8u, 0x00u, 0x81u, 0x02u, 0xC0u};
    if (ParsePtpReportDescriptor(kOverflowDesc, sizeof(kOverflowDesc), &layout) != PtpParseStatus::BitOffsetOverflow)
    {
        return false;
    }

    return true;
}

void PackSelfTestReport(u8* report_17, u8 count, u16 scan_time, bool button, u8 id0, i32 x0, i32 y0, u8 id1, i32 x1,
                        i32 y1) noexcept
{
    for (usize i = 0u; i < 17u; ++i)
    {
        report_17[i] = 0u;
    }
    report_17[0] = 0x04u;
    u8* payload = report_17 + 1u;

    // Contact 0 at bit 0
    PackBitsLE(payload, 16u, 0u, 1u, 1u); // tip_switch
    PackBitsLE(payload, 16u, 1u, 1u, 1u); // confidence
    PackBitsLE(payload, 16u, 2u, 6u, static_cast<u32>(id0));
    PackBitsLE(payload, 16u, 8u, 12u, static_cast<u32>(x0));
    PackBitsLE(payload, 16u, 20u, 12u, static_cast<u32>(y0));
    PackBitsLE(payload, 16u, 32u, 10u, 40u); // width -> 80
    PackBitsLE(payload, 16u, 42u, 10u, 40u); // height -> 80

    // Contact 1 at bit 52
    PackBitsLE(payload, 16u, 52u, 1u, 1u); // tip_switch
    PackBitsLE(payload, 16u, 53u, 1u, 1u); // confidence
    PackBitsLE(payload, 16u, 54u, 6u, static_cast<u32>(id1));
    PackBitsLE(payload, 16u, 60u, 12u, static_cast<u32>(x1));
    PackBitsLE(payload, 16u, 72u, 12u, static_cast<u32>(y1));
    PackBitsLE(payload, 16u, 84u, 10u, 50u); // width -> 100
    PackBitsLE(payload, 16u, 94u, 10u, 50u); // height -> 100

    // Globals at bits 104, 120, 124
    PackBitsLE(payload, 16u, 104u, 16u, static_cast<u32>(scan_time));
    PackBitsLE(payload, 16u, 120u, 4u, static_cast<u32>(count));
    PackBitsLE(payload, 16u, 124u, 1u, button ? 1u : 0u);
}

TOUCHPAD_HID_NOINLINE bool SelfTestBitPackedReportDecode() noexcept
{
    PtpDescriptorLayout layout{};
    if (ParsePtpReportDescriptor(kSelfTestPtpDescriptor, sizeof(kSelfTestPtpDescriptor), &layout) != PtpParseStatus::Ok)
    {
        return false;
    }

    u8 report[17]{};
    PackSelfTestReport(report, 2u, 1234u, true, 3u, 1024, 640, 7u, 1536, 960);

    TouchpadFrame frame{};
    const TouchpadConfig cfg{}; // max_x=4096, max_y=2560 (2x sensor scale)
    if (DecodeHidPtpReport(layout, report, sizeof(report), &frame, cfg) != DecodeStatus::Ok)
    {
        return false;
    }
    if (frame.contact_count != 2u || frame.scan_time != 1234u || !frame.button_down)
    {
        return false;
    }
    if (frame.contacts[0].contact_id != 3u || frame.contacts[0].x != 2048 || frame.contacts[0].y != 1280 ||
        frame.contacts[0].width != 80 || frame.contacts[0].height != 80)
    {
        return false;
    }
    if (frame.contacts[1].contact_id != 7u || frame.contacts[1].x != 3072 || frame.contacts[1].y != 1920)
    {
        return false;
    }

    // Wrong Report ID must be rejected
    report[0] = 0x05u;
    if (DecodeHidPtpReport(layout, report, sizeof(report), &frame, cfg) != DecodeStatus::InvalidReportId)
    {
        return false;
    }
    return true;
}

TOUCHPAD_HID_NOINLINE bool SelfTestCompositorGestureTranslator() noexcept
{
    CompositorGestureTranslator xlat{};
    const CompositorGestureAction move = xlat.Translate(TouchpadEvent::PointerMove(12, -8));
    if (move.kind != CompositorActionKind::CursorMove || move.dx <= 0 || move.dy >= 0)
    {
        return false;
    }
    if (xlat.Translate(TouchpadEvent::TapClick(1u)).kind != CompositorActionKind::ClickLeft)
    {
        return false;
    }
    if (xlat.Translate(TouchpadEvent::TapClick(2u)).kind != CompositorActionKind::ClickRight)
    {
        return false;
    }
    // Scroll accumulation: divisor = 8
    if (xlat.Translate(TouchpadEvent::Scroll2F(0, 4)).kind != CompositorActionKind::None)
    {
        return false;
    }
    const CompositorGestureAction sc = xlat.Translate(TouchpadEvent::Scroll2F(0, 12));
    if (sc.kind != CompositorActionKind::SmoothScroll || sc.dy != 2)
    {
        return false;
    }
    // Pinch zoom accumulation: step = 25
    if (xlat.Translate(TouchpadEvent::PinchZoom(15)).kind != CompositorActionKind::None)
    {
        return false;
    }
    const CompositorGestureAction zm = xlat.Translate(TouchpadEvent::PinchZoom(20));
    if (zm.kind != CompositorActionKind::ZoomDelta || zm.zoom_permille != 25)
    {
        return false;
    }
    if (xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Left)).kind != CompositorActionKind::WorkspacePrev ||
        xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Right)).kind != CompositorActionKind::WorkspaceNext ||
        xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Up)).kind != CompositorActionKind::OverviewToggle ||
        xlat.Translate(TouchpadEvent::Swipe3F(SwipeDirection::Down)).kind != CompositorActionKind::WindowMinimize ||
        xlat.Translate(TouchpadEvent::Swipe4F(SwipeDirection::Up)).kind != CompositorActionKind::WindowMaximize)
    {
        return false;
    }
    return true;
}

TOUCHPAD_HID_NOINLINE bool SelfTestMultiDeviceManager() noexcept
{
    TouchpadHidManager& mgr = GlobalTouchpadHidManager();
    mgr.Reset();

    u32 dev_a = kInvalidTouchpadDeviceId;
    u32 dev_b = kInvalidTouchpadDeviceId;
    if (mgr.RegisterDevice(kSelfTestPtpDescriptor, sizeof(kSelfTestPtpDescriptor), &dev_a) != PtpParseStatus::Ok ||
        mgr.RegisterDevice(kSelfTestPtpDescriptor, sizeof(kSelfTestPtpDescriptor), &dev_b) != PtpParseStatus::Ok)
    {
        mgr.Reset();
        return false;
    }
    if (mgr.DeviceCount() != 2u || dev_a == dev_b)
    {
        mgr.Reset();
        return false;
    }

    u8 rep[17]{};
    CompositorGestureAction action{};
    PackSelfTestReport(rep, 1u, 100u, false, 1u, 1000, 600, 2u, 0, 0);
    if (mgr.IngestReport(dev_a, rep, sizeof(rep), &action) != DecodeStatus::Ok ||
        action.kind != CompositorActionKind::None)
    {
        mgr.Reset();
        return false;
    }

    PackSelfTestReport(rep, 1u, 200u, false, 1u, 1006, 603, 2u, 0, 0);
    if (mgr.IngestReport(dev_a, rep, sizeof(rep), &action) != DecodeStatus::Ok ||
        action.kind != CompositorActionKind::CursorMove || action.dx <= 0 || action.dy <= 0)
    {
        mgr.Reset();
        return false;
    }

    const bool unreg_ok = mgr.UnregisterDevice(dev_a) && mgr.UnregisterDevice(dev_b) && (mgr.DeviceCount() == 0u);
    mgr.Reset();
    return unreg_ok;
}

} // namespace

// ---------------------------------------------------------------------------
// HID PTP Report-Descriptor Parser
// ---------------------------------------------------------------------------

PtpParseStatus ParsePtpReportDescriptor(const u8* desc, usize len, PtpDescriptorLayout* out) noexcept
{
    if (out == nullptr)
    {
        return PtpParseStatus::InvalidArg;
    }
    *out = PtpDescriptorLayout{};
    if (desc == nullptr || len == 0u)
    {
        return PtpParseStatus::InvalidArg;
    }
    if (len > kMaxPtpDescriptorBytes)
    {
        return PtpParseStatus::DescriptorTooLarge;
    }

    HidGlobalState cur_global{};
    HidGlobalState global_stack[kMaxPtpGlobalStackDepth]{};
    u8 global_sp = 0u;

    u8 coll_depth = 0u;
    u8 max_depth = 0u;

    HidLocalState local{};

    bool in_touchpad = false;
    bool touchpad_closed = false;
    u8 touchpad_depth = 0u;

    bool in_finger = false;
    u8 finger_depth = 0u;
    u8 active_slot = kMaxTouchpadContacts;

    bool has_input_report_id = false;
    u32 input_bit_offset = 0u;

    usize pos = 0u;
    while (pos < len)
    {
        const usize item_start = pos;
        const u8 prefix = desc[pos];
        const u8 size_code = static_cast<u8>(prefix & 0x03u);
        const u8 item_type = static_cast<u8>((prefix >> 2u) & 0x03u);
        const u8 item_tag = static_cast<u8>((prefix >> 4u) & 0x0Fu);

        if (item_type == 3u)
        {
            out->bytes_consumed = static_cast<u32>(item_start);
            return PtpParseStatus::MalformedItem;
        }

        const usize data_len = (size_code == 3u) ? 4u : static_cast<usize>(size_code);
        if ((len - pos - 1u) < data_len)
        {
            out->bytes_consumed = static_cast<u32>(item_start);
            return PtpParseStatus::TruncatedItem;
        }

        const u8* item_data = desc + pos + 1u;
        const u32 raw_u = ReadItemUnsigned(item_data, data_len);
        const i32 raw_s = SignExtendItemData(raw_u, data_len);
        pos += 1u + data_len;

        if (item_type == kHidItemTypeGlobal)
        {
            switch (item_tag)
            {
            case kHidGlobalUsagePage:
                if (raw_u > 0xFFFFu)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::MalformedItem;
                }
                cur_global.usage_page = static_cast<u16>(raw_u);
                break;
            case kHidGlobalLogicalMin:
                cur_global.logical_min = raw_s;
                cur_global.has_logical_min = true;
                break;
            case kHidGlobalLogicalMax:
                cur_global.logical_max = raw_s;
                cur_global.has_logical_max = true;
                break;
            case kHidGlobalPhysicalMin:
                cur_global.physical_min = raw_s;
                break;
            case kHidGlobalPhysicalMax:
                cur_global.physical_max = raw_s;
                break;
            case kHidGlobalUnitExp:
            case kHidGlobalUnit:
                break;
            case kHidGlobalReportSize:
                if (raw_u == 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::ZeroSizeItem;
                }
                cur_global.report_size = raw_u;
                break;
            case kHidGlobalReportId:
                if (raw_u == 0u || raw_u > 255u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::InvalidReportId;
                }
                cur_global.report_id = static_cast<u8>(raw_u);
                break;
            case kHidGlobalReportCount:
                if (raw_u == 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::ZeroSizeItem;
                }
                cur_global.report_count = raw_u;
                break;
            case kHidGlobalPush:
                if (data_len != 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::MalformedItem;
                }
                if (global_sp >= kMaxPtpGlobalStackDepth)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::StackOverflow;
                }
                global_stack[global_sp++] = cur_global;
                break;
            case kHidGlobalPop:
                if (data_len != 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::MalformedItem;
                }
                if (global_sp == 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::StackUnderflow;
                }
                cur_global = global_stack[--global_sp];
                break;
            default:
                out->bytes_consumed = static_cast<u32>(item_start);
                return PtpParseStatus::MalformedItem;
            }
        }
        else if (item_type == kHidItemTypeLocal)
        {
            if (item_tag == kHidLocalUsage)
            {
                const u16 page = (data_len == 4u) ? static_cast<u16>((raw_u >> 16u) & 0xFFFFu) : cur_global.usage_page;
                const u16 usage = static_cast<u16>(raw_u & 0xFFFFu);
                if (local.usage_count < kMaxPtpLocalUsages)
                {
                    local.usages[local.usage_count++] = HidLocalUsage{page, usage};
                }
            }
            else if (item_tag == kHidLocalUsageMin)
            {
                local.usage_min_page =
                    (data_len == 4u) ? static_cast<u16>((raw_u >> 16u) & 0xFFFFu) : cur_global.usage_page;
                local.usage_min = static_cast<u16>(raw_u & 0xFFFFu);
                local.has_usage_min = true;
            }
            else if (item_tag == kHidLocalUsageMax)
            {
                local.usage_max_page =
                    (data_len == 4u) ? static_cast<u16>((raw_u >> 16u) & 0xFFFFu) : cur_global.usage_page;
                local.usage_max = static_cast<u16>(raw_u & 0xFFFFu);
                local.has_usage_max = true;
            }
            else if (item_tag <= kHidLocalDelimiter)
            {
                // Designator / String / Delimiter local items: safely ignored.
            }
            else
            {
                out->bytes_consumed = static_cast<u32>(item_start);
                return PtpParseStatus::MalformedItem;
            }
        }
        else if (item_type == kHidItemTypeMain)
        {
            if (item_tag == kHidMainCollection)
            {
                if (coll_depth >= kMaxPtpCollectionDepth)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::CollectionDepthExceeded;
                }
                const u16 c_page = (local.usage_count > 0u) ? local.usages[0].page : cur_global.usage_page;
                const u16 c_usage = (local.usage_count > 0u) ? local.usages[0].usage : 0u;
                ++coll_depth;
                if (coll_depth > max_depth)
                {
                    max_depth = coll_depth;
                }

                if (!in_touchpad && !touchpad_closed && c_page == kHidUsagePageDigitizers &&
                    c_usage == kHidUsageTouchPad)
                {
                    in_touchpad = true;
                    touchpad_depth = coll_depth;
                }
                else if (in_touchpad && !in_finger && c_page == kHidUsagePageDigitizers && c_usage == kHidUsageFinger)
                {
                    in_finger = true;
                    finger_depth = coll_depth;
                    if (out->contact_slot_count < kMaxTouchpadContacts)
                    {
                        active_slot = out->contact_slot_count;
                        ++out->contact_slot_count;
                    }
                    else
                    {
                        active_slot = kMaxTouchpadContacts;
                    }
                }
                local = HidLocalState{};
            }
            else if (item_tag == kHidMainEndCollection)
            {
                if (data_len != 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::MalformedItem;
                }
                if (coll_depth == 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::UnbalancedCollection;
                }
                if (in_finger && coll_depth == finger_depth)
                {
                    in_finger = false;
                    active_slot = kMaxTouchpadContacts;
                }
                if (in_touchpad && coll_depth == touchpad_depth)
                {
                    in_touchpad = false;
                    touchpad_closed = true;
                }
                --coll_depth;
                local = HidLocalState{};
            }
            else if (item_tag == kHidMainInput || item_tag == kHidMainOutput || item_tag == kHidMainFeature)
            {
                if (cur_global.report_size == 0u || cur_global.report_count == 0u)
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::ZeroSizeItem;
                }
                const u64 item_bits =
                    static_cast<u64>(cur_global.report_size) * static_cast<u64>(cur_global.report_count);
                if (item_bits == 0ull || item_bits > static_cast<u64>(kMaxPtpReportBits))
                {
                    out->bytes_consumed = static_cast<u32>(item_start);
                    return PtpParseStatus::BitOffsetOverflow;
                }

                if (item_tag == kHidMainInput && in_touchpad)
                {
                    if (!has_input_report_id)
                    {
                        has_input_report_id = true;
                        out->report_id = cur_global.report_id;
                    }

                    if (cur_global.report_id == out->report_id)
                    {
                        if (static_cast<u64>(input_bit_offset) + item_bits > static_cast<u64>(kMaxPtpReportBits))
                        {
                            out->bytes_consumed = static_cast<u32>(item_start);
                            return PtpParseStatus::BitOffsetOverflow;
                        }

                        const bool is_constant = (raw_u & kHidInputConstantFlag) != 0u;
                        if (!is_constant)
                        {
                            if (cur_global.report_size > 32u)
                            {
                                out->bytes_consumed = static_cast<u32>(item_start);
                                return PtpParseStatus::FieldTooWide;
                            }
                            if (cur_global.has_logical_min && cur_global.has_logical_max &&
                                cur_global.logical_min > cur_global.logical_max)
                            {
                                out->bytes_consumed = static_cast<u32>(item_start);
                                return PtpParseStatus::InvalidLogicalRange;
                            }

                            for (u32 f = 0u; f < cur_global.report_count; ++f)
                            {
                                u16 f_page = cur_global.usage_page;
                                u16 f_usage = 0u;
                                if (local.usage_count > 0u)
                                {
                                    const u8 u_idx = (f < static_cast<u32>(local.usage_count))
                                                         ? static_cast<u8>(f)
                                                         : static_cast<u8>(local.usage_count - 1u);
                                    f_page = local.usages[u_idx].page;
                                    f_usage = local.usages[u_idx].usage;
                                }
                                else if (local.has_usage_min && local.has_usage_max &&
                                         local.usage_min_page == local.usage_max_page &&
                                         local.usage_min <= local.usage_max)
                                {
                                    f_page = local.usage_min_page;
                                    const u32 span =
                                        static_cast<u32>(local.usage_max) - static_cast<u32>(local.usage_min);
                                    const u32 step = (f <= span) ? f : span;
                                    f_usage = static_cast<u16>(static_cast<u32>(local.usage_min) + step);
                                }

                                PtpFieldSpec spec{};
                                spec.present = true;
                                spec.bit_offset = input_bit_offset + (f * cur_global.report_size);
                                spec.bit_size = static_cast<u8>(cur_global.report_size);
                                spec.logical_min = cur_global.logical_min;
                                spec.logical_max = cur_global.logical_max;
                                spec.physical_min = cur_global.physical_min;
                                spec.physical_max = cur_global.physical_max;
                                spec.is_signed = (cur_global.logical_min < 0);

                                if (f_page == kHidUsagePageDigitizers && f_usage == kHidUsageContactCount)
                                {
                                    if (!out->contact_count.present)
                                    {
                                        out->contact_count = spec;
                                    }
                                }
                                else if (f_page == kHidUsagePageDigitizers && f_usage == kHidUsageScanTime)
                                {
                                    if (!out->scan_time.present)
                                    {
                                        out->scan_time = spec;
                                    }
                                }
                                else if (f_page == kHidUsagePageButton && f_usage == kHidUsageButtonPrimary)
                                {
                                    if (!out->button.present)
                                    {
                                        out->button = spec;
                                    }
                                }
                                else if (IsContactUsage(f_page, f_usage))
                                {
                                    u8 slot_idx = active_slot;
                                    if (!in_finger)
                                    {
                                        if (out->contact_slot_count == 0u)
                                        {
                                            out->contact_slot_count = 1u;
                                        }
                                        slot_idx = 0u;
                                    }
                                    if (slot_idx < kMaxTouchpadContacts)
                                    {
                                        BindContactField(out->contacts[slot_idx], f_page, f_usage, spec);
                                    }
                                }
                            }
                        }

                        input_bit_offset += static_cast<u32>(item_bits);
                    }
                }
                local = HidLocalState{};
            }
            else
            {
                out->bytes_consumed = static_cast<u32>(item_start);
                return PtpParseStatus::MalformedItem;
            }
        }
    }

    out->bytes_consumed = static_cast<u32>(pos);
    out->max_collection_depth = max_depth;

    if (coll_depth != 0u)
    {
        return PtpParseStatus::UnbalancedCollection;
    }
    if (!touchpad_closed)
    {
        return PtpParseStatus::NoTouchpadCollection;
    }
    if (input_bit_offset == 0u || out->contact_slot_count == 0u || !out->contact_count.present)
    {
        return PtpParseStatus::MissingRequiredField;
    }

    for (u8 i = 0u; i < out->contact_slot_count; ++i)
    {
        const PtpContactLayout& slot = out->contacts[i];
        if (!slot.tip_switch.present || !slot.x.present || !slot.y.present)
        {
            return PtpParseStatus::MissingRequiredField;
        }
        if (slot.x.logical_max <= slot.x.logical_min || slot.y.logical_max <= slot.y.logical_min)
        {
            return PtpParseStatus::InvalidLogicalRange;
        }
    }

    out->report_bits = input_bit_offset;
    const u32 payload_bytes = (input_bit_offset + 7u) / 8u;
    out->report_bytes = payload_bytes + ((out->report_id != 0u) ? 1u : 0u);
    out->valid = true;
    return PtpParseStatus::Ok;
}

// ---------------------------------------------------------------------------
// Dynamic Bit-Packed HID Input Report Decoder
// ---------------------------------------------------------------------------

namespace
{

// The parts of a report that describe its frame, and where the contacts are.
struct PtpReportHeader
{
    const u8* payload = nullptr; // past the report id
    usize payload_len = 0u;
    i64 contact_count = 0ll; // as announced, not checked
    u32 scan_time = 0u;
    bool button_down = false;
};

DecodeStatus DecodeReportHeader(const PtpDescriptorLayout& layout, const u8* report, usize len,
                                const TouchpadConfig& cfg, PtpReportHeader* out) noexcept
{
    if (!ValidateConfig(cfg))
    {
        return DecodeStatus::InvalidConfig;
    }
    if (!layout.valid || layout.contact_slot_count == 0u || layout.contact_slot_count > kMaxTouchpadContacts ||
        layout.report_bits == 0u || layout.report_bits > kMaxPtpReportBits || layout.report_bytes == 0u ||
        !layout.contact_count.present)
    {
        return DecodeStatus::InvalidArg;
    }

    const u32 required_payload_bytes = (layout.report_bits + 7u) / 8u;
    const u32 required_total_bytes = required_payload_bytes + ((layout.report_id != 0u) ? 1u : 0u);
    if (layout.report_bytes < required_total_bytes)
    {
        return DecodeStatus::InvalidArg;
    }
    if (len < static_cast<usize>(layout.report_bytes))
    {
        return DecodeStatus::TruncatedReport;
    }

    const u8* payload = report;
    usize payload_len = len;
    if (layout.report_id != 0u)
    {
        if (report[0] != layout.report_id)
        {
            return DecodeStatus::InvalidReportId;
        }
        payload = report + 1u;
        payload_len = len - 1u;
    }

    if (!ValidateFieldBounds(layout.contact_count, payload_len) ||
        !ValidateFieldBounds(layout.scan_time, payload_len) || !ValidateFieldBounds(layout.button, payload_len))
    {
        return DecodeStatus::InvalidArg;
    }

    out->payload = payload;
    out->payload_len = payload_len;
    out->contact_count = ExtractFieldValue(payload, payload_len, layout.contact_count);
    if (layout.scan_time.present)
    {
        const i64 raw_scan = ExtractFieldValue(payload, payload_len, layout.scan_time);
        out->scan_time = (raw_scan >= 0ll) ? static_cast<u32>(raw_scan & 0xFFFFFFFFll) : 0u;
    }
    if (layout.button.present)
    {
        out->button_down = (ExtractFieldValue(payload, payload_len, layout.button) != 0ll);
    }
    return DecodeStatus::Ok;
}

// Decode the report's first `count` finger slots into frame->contacts[first..].
// The caller keeps count within the report's slots and first + count within
// kMaxTouchpadContacts.
DecodeStatus DecodeReportContacts(const PtpDescriptorLayout& layout, const PtpReportHeader& header, u8 count,
                                  const TouchpadConfig& cfg, u8 first, TouchpadFrame* frame) noexcept
{
    const u8* const payload = header.payload;
    const usize payload_len = header.payload_len;
    for (u8 i = 0u; i < count; ++i)
    {
        const PtpContactLayout& spec = layout.contacts[i];
        if (!spec.tip_switch.present || !spec.x.present || !spec.y.present)
        {
            return DecodeStatus::InvalidArg;
        }
        if (!ValidateFieldBounds(spec.tip_switch, payload_len) || !ValidateFieldBounds(spec.confidence, payload_len) ||
            !ValidateFieldBounds(spec.contact_id, payload_len) || !ValidateFieldBounds(spec.x, payload_len) ||
            !ValidateFieldBounds(spec.y, payload_len) || !ValidateFieldBounds(spec.width, payload_len) ||
            !ValidateFieldBounds(spec.height, payload_len))
        {
            return DecodeStatus::InvalidArg;
        }

        TouchpadContact& dst = frame->contacts[first + i];
        dst.tip_switch = (ExtractFieldValue(payload, payload_len, spec.tip_switch) != 0ll);
        dst.confidence =
            spec.confidence.present ? (ExtractFieldValue(payload, payload_len, spec.confidence) != 0ll) : true;

        if (spec.contact_id.present)
        {
            const i64 raw_id = ExtractFieldValue(payload, payload_len, spec.contact_id);
            if (raw_id < 0ll || raw_id > 255ll)
            {
                return DecodeStatus::InvalidArg;
            }
            dst.contact_id = static_cast<u8>(raw_id);
        }
        else
        {
            dst.contact_id = static_cast<u8>(first + i);
        }

        const i64 raw_x = ExtractFieldValue(payload, payload_len, spec.x);
        const i64 raw_y = ExtractFieldValue(payload, payload_len, spec.y);
        if (!NormalizeAxisCoordinate(raw_x, spec.x, cfg.max_x, &dst.x) ||
            !NormalizeAxisCoordinate(raw_y, spec.y, cfg.max_y, &dst.y))
        {
            return DecodeStatus::CoordinateOob;
        }

        if (spec.width.present)
        {
            const i64 raw_w = ExtractFieldValue(payload, payload_len, spec.width);
            if (!NormalizeDimension(raw_w, spec.width, spec.x, cfg.max_x, &dst.width))
            {
                return DecodeStatus::InvalidDimension;
            }
        }
        if (spec.height.present)
        {
            const i64 raw_h = ExtractFieldValue(payload, payload_len, spec.height);
            if (!NormalizeDimension(raw_h, spec.height, spec.y, cfg.max_y, &dst.height))
            {
                return DecodeStatus::InvalidDimension;
            }
        }
    }
    return DecodeStatus::Ok;
}

bool AnyFingerDown(const PtpDescriptorLayout& layout, const PtpReportHeader& header) noexcept
{
    for (u8 i = 0u; i < layout.contact_slot_count; ++i)
    {
        const PtpFieldSpec& tip = layout.contacts[i].tip_switch;
        if (tip.present && ValidateFieldBounds(tip, header.payload_len) &&
            ExtractFieldValue(header.payload, header.payload_len, tip) != 0ll)
        {
            return true;
        }
    }
    return false;
}

} // namespace

DecodeStatus DecodeHidPtpReport(const PtpDescriptorLayout& layout, const u8* report, usize len, TouchpadFrame* out,
                                const TouchpadConfig& cfg) noexcept
{
    if (report == nullptr || out == nullptr)
    {
        return DecodeStatus::InvalidArg;
    }
    PtpReportHeader header{};
    DecodeStatus status = DecodeReportHeader(layout, report, len, cfg, &header);
    if (status != DecodeStatus::Ok)
    {
        return status;
    }
    if (header.contact_count < 0ll || header.contact_count > static_cast<i64>(layout.contact_slot_count))
    {
        return DecodeStatus::ContactCountOob;
    }

    TouchpadFrame parsed{};
    parsed.contact_count = static_cast<u8>(header.contact_count);
    parsed.scan_time = header.scan_time;
    parsed.button_down = header.button_down;
    status = DecodeReportContacts(layout, header, parsed.contact_count, cfg, 0u, &parsed);
    if (status == DecodeStatus::Ok)
    {
        status = ValidateFrame(parsed, cfg);
    }
    if (status == DecodeStatus::Ok)
    {
        *out = parsed;
    }
    return status;
}

DecodeStatus PtpFrameAssembler::Ingest(const PtpDescriptorLayout& layout, const u8* report, usize len,
                                       const TouchpadConfig& cfg, TouchpadFrame* out) noexcept
{
    if (report == nullptr || out == nullptr)
    {
        return DecodeStatus::InvalidArg;
    }
    PtpReportHeader header{};
    DecodeStatus status = DecodeReportHeader(layout, report, len, cfg, &header);
    if (status != DecodeStatus::Ok)
    {
        return status; // another report id, or damaged: says nothing about the frame in progress
    }

    const bool same_frame = m_state != State::Idle && header.contact_count == 0ll &&
                            (!layout.scan_time.present || header.scan_time == m_frame.scan_time);
    if (same_frame && m_state == State::Skipping)
    {
        return DecodeStatus::FrameHeadMissing;
    }
    if (!same_frame)
    {
        m_state = State::Idle; // a new frame starts; an unfinished one is dropped
        // A device reports a lift with the finger's tip switch off. A count of 0
        // beside a finger that is down is the rest of a frame whose start was lost.
        if (header.contact_count == 0ll && AnyFingerDown(layout, header))
        {
            return DecodeStatus::FrameHeadMissing;
        }
        m_frame = TouchpadFrame{};
        m_frame.scan_time = header.scan_time;
        if (header.contact_count < 0ll || header.contact_count > static_cast<i64>(kMaxTouchpadContacts))
        {
            m_state = layout.scan_time.present ? State::Skipping : State::Idle;
            return DecodeStatus::ContactCountOob;
        }
        m_frame.contact_count = static_cast<u8>(header.contact_count);
        m_frame.button_down = header.button_down; // the first report speaks for the frame
        m_have = 0u;
    }

    const u8 missing = static_cast<u8>(m_frame.contact_count - m_have);
    const u8 take = missing < layout.contact_slot_count ? missing : layout.contact_slot_count;
    status = DecodeReportContacts(layout, header, take, cfg, m_have, &m_frame);
    if (status != DecodeStatus::Ok)
    {
        // Without a scan time the rest of this frame cannot be told from a lift.
        m_state = take < missing && layout.scan_time.present ? State::Skipping : State::Idle;
        return status;
    }
    m_have = static_cast<u8>(m_have + take);
    if (m_have < m_frame.contact_count)
    {
        m_state = State::Collecting;
        return DecodeStatus::FramePartial;
    }
    m_state = State::Idle;
    status = ValidateFrame(m_frame, cfg);
    if (status == DecodeStatus::Ok)
    {
        *out = m_frame;
    }
    return status;
}

DecodeStatus ProcessHidPtpReport(const PtpDescriptorLayout& layout, const u8* report, usize len,
                                 TouchpadTracker& tracker, TouchpadEvent* out_event) noexcept
{
    if (out_event != nullptr)
    {
        *out_event = TouchpadEvent::None();
    }
    TouchpadFrame frame{};
    const DecodeStatus status = DecodeHidPtpReport(layout, report, len, &frame, tracker.Config());
    if (status != DecodeStatus::Ok)
    {
        return status;
    }
    const TouchpadEvent ev = tracker.ProcessFrame(frame);
    if (out_event != nullptr)
    {
        *out_event = ev;
    }
    return DecodeStatus::Ok;
}

// ---------------------------------------------------------------------------
// Desktop Compositor Gesture Translator
// ---------------------------------------------------------------------------

bool ValidateGestureConfig(const CompositorGestureConfig& cfg) noexcept
{
    if (cfg.pointer_smooth_q8 == 0u || cfg.pointer_smooth_q8 > 256u)
    {
        return false;
    }
    if (cfg.scroll_divisor <= 0 || cfg.zoom_step_permille <= 0)
    {
        return false;
    }
    return true;
}

CompositorGestureTranslator::CompositorGestureTranslator(const CompositorGestureConfig& cfg) noexcept
{
    Configure(cfg);
}

void CompositorGestureTranslator::Configure(const CompositorGestureConfig& cfg) noexcept
{
    m_config = ValidateGestureConfig(cfg) ? cfg : CompositorGestureConfig{};
    Reset();
}

void CompositorGestureTranslator::Reset() noexcept
{
    m_stats = CompositorGestureStats{};
    m_last_kind = TouchpadEventKind::None;
    ResetAccumulators();
}

void CompositorGestureTranslator::ResetAccumulators() noexcept
{
    m_ptr_accum_x_q8 = 0ll;
    m_ptr_accum_y_q8 = 0ll;
    m_scroll_accum_x = 0ll;
    m_scroll_accum_y = 0ll;
    m_zoom_accum_permille = 0ll;
}

CompositorGestureAction CompositorGestureTranslator::Translate(const TouchpadEvent& ev) noexcept
{
    if (ev.kind == TouchpadEventKind::None)
    {
        return CompositorGestureAction::None();
    }

    if (m_last_kind != TouchpadEventKind::None && m_last_kind != ev.kind)
    {
        ResetAccumulators();
    }
    m_last_kind = ev.kind;

    switch (ev.kind)
    {
    case TouchpadEventKind::PointerMove:
    {
        constexpr i64 kMaxPtrAccumQ8 = kMaxI32AsI64 * 256ll;
        const i64 add_x = static_cast<i64>(ev.dx) * 256ll;
        const i64 add_y = static_cast<i64>(ev.dy) * 256ll;
        m_ptr_accum_x_q8 = ClampI64(m_ptr_accum_x_q8 + add_x, -kMaxPtrAccumQ8, kMaxPtrAccumQ8);
        m_ptr_accum_y_q8 = ClampI64(m_ptr_accum_y_q8 + add_y, -kMaxPtrAccumQ8, kMaxPtrAccumQ8);

        const i64 alpha = static_cast<i64>(m_config.pointer_smooth_q8);
        const i64 step_x_q8 = (m_ptr_accum_x_q8 * alpha) / 256ll;
        const i64 step_y_q8 = (m_ptr_accum_y_q8 * alpha) / 256ll;

        const i64 out_x64 = (step_x_q8 >= 0ll) ? ((step_x_q8 + 128ll) / 256ll) : ((step_x_q8 - 128ll) / 256ll);
        const i64 out_y64 = (step_y_q8 >= 0ll) ? ((step_y_q8 + 128ll) / 256ll) : ((step_y_q8 - 128ll) / 256ll);

        m_ptr_accum_x_q8 -= out_x64 * 256ll;
        m_ptr_accum_y_q8 -= out_y64 * 256ll;

        const i32 out_x = ClampToI32(out_x64);
        const i32 out_y = ClampToI32(out_y64);
        if (out_x == 0 && out_y == 0)
        {
            return CompositorGestureAction::None();
        }
        ++m_stats.translated_events;
        ++m_stats.cursor_moves;
        return CompositorGestureAction::CursorMove(out_x, out_y);
    }

    case TouchpadEventKind::TapClick:
        if (ev.fingers == 1u)
        {
            ++m_stats.translated_events;
            ++m_stats.clicks;
            return CompositorGestureAction::ClickLeft();
        }
        if (ev.fingers == 2u)
        {
            ++m_stats.translated_events;
            ++m_stats.clicks;
            return CompositorGestureAction::ClickRight();
        }
        return CompositorGestureAction::None();

    case TouchpadEventKind::Scroll2F:
    {
        const i64 sign = m_config.natural_scroll ? -1ll : 1ll;
        const i64 div = static_cast<i64>(m_config.scroll_divisor);
        constexpr i64 kMaxScrollAccum = 0x3FFFFFFFFFFFFFFFll;

        m_scroll_accum_x =
            ClampI64(m_scroll_accum_x + (static_cast<i64>(ev.dx) * sign), -kMaxScrollAccum, kMaxScrollAccum);
        m_scroll_accum_y =
            ClampI64(m_scroll_accum_y + (static_cast<i64>(ev.dy) * sign), -kMaxScrollAccum, kMaxScrollAccum);

        const i64 ticks_x64 = m_scroll_accum_x / div;
        const i64 ticks_y64 = m_scroll_accum_y / div;
        m_scroll_accum_x -= ticks_x64 * div;
        m_scroll_accum_y -= ticks_y64 * div;

        const i32 ticks_x = ClampToI32(ticks_x64);
        const i32 ticks_y = ClampToI32(ticks_y64);
        if (ticks_x == 0 && ticks_y == 0)
        {
            return CompositorGestureAction::None();
        }
        ++m_stats.translated_events;
        ++m_stats.scrolls;
        return CompositorGestureAction::SmoothScroll(ticks_x, ticks_y);
    }

    case TouchpadEventKind::PinchZoom:
    {
        const i64 step = static_cast<i64>(m_config.zoom_step_permille);
        constexpr i64 kMaxZoomAccum = 0x3FFFFFFFFFFFFFFFll;

        m_zoom_accum_permille =
            ClampI64(m_zoom_accum_permille + static_cast<i64>(ev.scale_delta_permille), -kMaxZoomAccum, kMaxZoomAccum);
        if (AbsI64(m_zoom_accum_permille) < step)
        {
            return CompositorGestureAction::None();
        }
        const i64 steps = m_zoom_accum_permille / step;
        const i64 emit64 = steps * step;
        m_zoom_accum_permille -= emit64;

        const i32 emit = ClampToI32(emit64);
        if (emit == 0)
        {
            return CompositorGestureAction::None();
        }
        ++m_stats.translated_events;
        ++m_stats.zooms;
        return CompositorGestureAction::ZoomDelta(emit);
    }

    case TouchpadEventKind::Swipe3F:
        switch (ev.direction)
        {
        case SwipeDirection::Left:
            ++m_stats.translated_events;
            ++m_stats.workspace_switches;
            return CompositorGestureAction::WorkspacePrev(3u);
        case SwipeDirection::Right:
            ++m_stats.translated_events;
            ++m_stats.workspace_switches;
            return CompositorGestureAction::WorkspaceNext(3u);
        case SwipeDirection::Up:
            ++m_stats.translated_events;
            ++m_stats.overview_toggles;
            return CompositorGestureAction::OverviewToggle(3u);
        case SwipeDirection::Down:
            ++m_stats.translated_events;
            ++m_stats.window_actions;
            return CompositorGestureAction::WindowMinimize(3u);
        default:
            return CompositorGestureAction::None();
        }

    case TouchpadEventKind::Swipe4F:
        switch (ev.direction)
        {
        case SwipeDirection::Left:
            ++m_stats.translated_events;
            ++m_stats.workspace_switches;
            return CompositorGestureAction::WorkspacePrev(4u);
        case SwipeDirection::Right:
            ++m_stats.translated_events;
            ++m_stats.workspace_switches;
            return CompositorGestureAction::WorkspaceNext(4u);
        case SwipeDirection::Up:
            ++m_stats.translated_events;
            ++m_stats.window_actions;
            return CompositorGestureAction::WindowMaximize(4u);
        case SwipeDirection::Down:
            ++m_stats.translated_events;
            ++m_stats.overview_toggles;
            return CompositorGestureAction::OverviewToggle(4u);
        default:
            return CompositorGestureAction::None();
        }

    default:
        return CompositorGestureAction::None();
    }
}

// ---------------------------------------------------------------------------
// Bounded Multi-Device Touchpad HID Manager (Spinlock-Guarded Registry)
// ---------------------------------------------------------------------------

void TouchpadHidManager::Reset() noexcept
{
    sync::SpinLockGuard guard(m_lock);
    for (u32 i = 0u; i < kMaxTouchpadHidDevices; ++i)
    {
        m_slots[i].occupied = false;
        m_slots[i].device_id = kInvalidTouchpadDeviceId;
        m_slots[i].layout = PtpDescriptorLayout{};
        m_slots[i].translator.Reset();
        m_slots[i].reports_ingested = 0u;
        m_slots[i].reports_rejected = 0u;
    }
    m_active_count = 0u;
    m_next_device_id = 1u;
}

PtpParseStatus TouchpadHidManager::RegisterDevice(const u8* desc, usize desc_len, u32* out_device_id) noexcept
{
    return RegisterDevice(desc, desc_len, TouchpadConfig{}, CompositorGestureConfig{}, out_device_id);
}

PtpParseStatus TouchpadHidManager::RegisterDevice(const u8* desc, usize desc_len, const TouchpadConfig& cfg,
                                                  const CompositorGestureConfig& gesture_cfg,
                                                  u32* out_device_id) noexcept
{
    if (out_device_id != nullptr)
    {
        *out_device_id = kInvalidTouchpadDeviceId;
    }
    if (out_device_id == nullptr || !ValidateConfig(cfg) || !ValidateGestureConfig(gesture_cfg))
    {
        return PtpParseStatus::InvalidArg;
    }

    // Parse descriptor outside the spinlock so the critical section stays minimal.
    PtpDescriptorLayout parsed_layout{};
    const PtpParseStatus parse_status = ParsePtpReportDescriptor(desc, desc_len, &parsed_layout);
    if (parse_status != PtpParseStatus::Ok)
    {
        return parse_status;
    }

    sync::SpinLockGuard guard(m_lock);
    for (u32 i = 0u; i < kMaxTouchpadHidDevices; ++i)
    {
        if (!m_slots[i].occupied)
        {
            u32 assigned = m_next_device_id++;
            if (assigned == 0u || assigned == kInvalidTouchpadDeviceId)
            {
                assigned = 1u;
                m_next_device_id = 2u;
            }
            DeviceSlot& slot = m_slots[i];
            slot.occupied = true;
            slot.device_id = assigned;
            slot.layout = parsed_layout;
            slot.tracker_storage.tracker = TouchpadTracker(cfg);
            slot.translator.Configure(gesture_cfg);
            slot.assembler.Reset();
            slot.reports_ingested = 0u;
            slot.reports_rejected = 0u;
            ++m_active_count;
            *out_device_id = assigned;
            return PtpParseStatus::Ok;
        }
    }

    return PtpParseStatus::NoFreeSlot;
}

bool TouchpadHidManager::UnregisterDevice(u32 device_id) noexcept
{
    if (device_id == kInvalidTouchpadDeviceId)
    {
        return false;
    }
    sync::SpinLockGuard guard(m_lock);
    for (u32 i = 0u; i < kMaxTouchpadHidDevices; ++i)
    {
        if (m_slots[i].occupied && m_slots[i].device_id == device_id)
        {
            m_slots[i].occupied = false;
            m_slots[i].device_id = kInvalidTouchpadDeviceId;
            m_slots[i].layout = PtpDescriptorLayout{};
            m_slots[i].translator.Reset();
            m_slots[i].reports_ingested = 0u;
            m_slots[i].reports_rejected = 0u;
            if (m_active_count > 0u)
            {
                --m_active_count;
            }
            return true;
        }
    }
    return false;
}

u32 TouchpadHidManager::DeviceCount() const noexcept
{
    sync::SpinLockGuard guard(m_lock);
    return m_active_count;
}

DecodeStatus TouchpadHidManager::IngestReport(u32 device_id, const u8* report, usize report_len,
                                              CompositorGestureAction* out_action, TouchpadEvent* out_event) noexcept
{
    if (out_action != nullptr)
    {
        *out_action = CompositorGestureAction::None();
    }
    if (out_event != nullptr)
    {
        *out_event = TouchpadEvent::None();
    }
    if (device_id == kInvalidTouchpadDeviceId || report == nullptr || out_action == nullptr)
    {
        return DecodeStatus::InvalidArg;
    }

    sync::SpinLockGuard guard(m_lock);
    for (u32 i = 0u; i < kMaxTouchpadHidDevices; ++i)
    {
        DeviceSlot& slot = m_slots[i];
        if (slot.occupied && slot.device_id == device_id)
        {
            TouchpadFrame frame{};
            const DecodeStatus status =
                slot.assembler.Ingest(slot.layout, report, report_len, slot.tracker_storage.tracker.Config(), &frame);
            if (status == DecodeStatus::FramePartial)
            {
                ++slot.reports_ingested;
                return status;
            }
            if (status != DecodeStatus::Ok)
            {
                ++slot.reports_rejected;
                return status;
            }
            ++slot.reports_ingested;
            const TouchpadEvent ev = slot.tracker_storage.tracker.ProcessFrame(frame);
            const CompositorGestureAction action = slot.translator.Translate(ev);
            if (out_event != nullptr)
            {
                *out_event = ev;
            }
            *out_action = action;
            return DecodeStatus::Ok;
        }
    }
    return DecodeStatus::InvalidArg;
}

bool TouchpadHidManager::GetDeviceSnapshot(u32 device_id, TouchpadHidDeviceSnapshot* out_snapshot) const noexcept
{
    if (device_id == kInvalidTouchpadDeviceId || out_snapshot == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(m_lock);
    for (u32 i = 0u; i < kMaxTouchpadHidDevices; ++i)
    {
        const DeviceSlot& slot = m_slots[i];
        if (slot.occupied && slot.device_id == device_id)
        {
            TouchpadHidDeviceSnapshot snap{};
            snap.device_id = slot.device_id;
            snap.report_id = slot.layout.report_id;
            snap.contact_slot_count = slot.layout.contact_slot_count;
            snap.report_bytes = slot.layout.report_bytes;
            snap.reports_ingested = slot.reports_ingested;
            snap.reports_rejected = slot.reports_rejected;
            snap.tracker_stats = slot.tracker_storage.tracker.Stats();
            snap.gesture_stats = slot.translator.Stats();
            *out_snapshot = snap;
            return true;
        }
    }
    return false;
}

TouchpadHidManager& GlobalTouchpadHidManager() noexcept
{
    return g_touchpad_hid_manager;
}

// ---------------------------------------------------------------------------
// Boot-time self-test
// ---------------------------------------------------------------------------

void TouchpadHidSelfTest()
{
    if (!SelfTestPtpDescriptorParser())
    {
        arch::SerialWrite("[touchpad-hid-selftest] FAIL (ptp-desc)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2109u);
        return;
    }
    if (!SelfTestBitPackedReportDecode())
    {
        arch::SerialWrite("[touchpad-hid-selftest] FAIL (bit-decode)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2109u);
        return;
    }
    if (!SelfTestCompositorGestureTranslator())
    {
        arch::SerialWrite("[touchpad-hid-selftest] FAIL (gesture-xlat)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2109u);
        return;
    }
    if (!SelfTestMultiDeviceManager())
    {
        arch::SerialWrite("[touchpad-hid-selftest] FAIL (multi-dev)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2109u);
        return;
    }
    arch::SerialWrite("[touchpad-hid-selftest] PASS (ptp-desc, bit-decode, gesture-xlat, multi-dev)\n");
}

} // namespace duetos::drivers::input::touchpad
