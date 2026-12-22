#include "drivers/input/touchpad_pointer.h"

namespace duetos::drivers::input::touchpad
{

namespace
{

// Tracker units to pixels: 1/3, about 14 pixels per millimetre at slow speed.
constexpr i32 kPixelsPerUnitQ8 = 85;
constexpr i32 kMaxStep = 4096; // one frame never moves further than this

constexpr i32 Clamp(i32 v, i32 limit)
{
    return v > limit ? limit : (v < -limit ? -limit : v);
}

i32 ScaleMotion(i32 units, i32* rest)
{
    const i32 q8 = Clamp(units, kMaxStep) * kPixelsPerUnitQ8 + *rest;
    const i32 px = q8 / 256;
    *rest = q8 - px * 256;
    return px;
}

// HID short item tags with the size bits removed (HID 1.11, 6.2.2).
constexpr u8 kItemUsagePage = 0x04u;
constexpr u8 kItemUsage = 0x08u;
constexpr u8 kItemReportSize = 0x74u;
constexpr u8 kItemReportId = 0x84u;
constexpr u8 kItemReportCount = 0x94u;
constexpr u8 kItemPush = 0xA4u;
constexpr u8 kItemPop = 0xB4u;
constexpr u8 kItemInput = 0x80u;
constexpr u8 kItemOutput = 0x90u;
constexpr u8 kItemFeature = 0xB0u;
constexpr u8 kItemCollection = 0xA0u;
constexpr u8 kItemEndCollection = 0xC0u;
constexpr u8 kItemLong = 0xFEu;

struct Globals
{
    u32 page = 0u;
    u32 size = 0u;
    u32 count = 0u;
    u8 id = 0u;
};

} // namespace

bool FindInputModeFeature(const u8* desc, usize len, InputModeFeature* out) noexcept
{
    if (desc == nullptr || out == nullptr || len > kMaxPtpDescriptorBytes)
        return false;

    constexpr u32 kMaxFeatureBits = kMaxPtpReportBits;
    u16 bits_by_id[256] = {}; // feature bits seen so far, per report id
    Globals g{};
    Globals stack[kMaxPtpGlobalStackDepth] = {};
    u32 stack_depth = 0u;
    u32 usages[kMaxPtpLocalUsages] = {};
    u32 usage_count = 0u;
    bool found = false;
    InputModeFeature hit{};

    usize pos = 0u;
    while (pos < len)
    {
        const u8 prefix = desc[pos++];
        if (prefix == kItemLong)
        {
            if (len - pos < 2u || len - pos - 2u < desc[pos])
                return false;
            pos += 2u + desc[pos];
            continue;
        }
        const u32 size = (prefix & 3u) == 3u ? 4u : (prefix & 3u);
        if (len - pos < size)
            return false;
        u32 v = 0u;
        for (u32 i = 0u; i < size; ++i)
            v |= static_cast<u32>(desc[pos + i]) << (i * 8u);
        pos += size;

        switch (static_cast<u8>(prefix & 0xFCu))
        {
        case kItemUsagePage:
            g.page = v;
            break;
        case kItemReportSize:
            g.size = v;
            break;
        case kItemReportCount:
            g.count = v;
            break;
        case kItemReportId:
            if (v == 0u || v > 0xFFu)
                return false;
            g.id = static_cast<u8>(v);
            break;
        case kItemPush:
            if (stack_depth >= kMaxPtpGlobalStackDepth)
                return false;
            stack[stack_depth++] = g;
            break;
        case kItemPop:
            if (stack_depth == 0u)
                return false;
            g = stack[--stack_depth];
            break;
        case kItemUsage:
            // A four-byte usage carries its own page.
            if (usage_count < kMaxPtpLocalUsages)
                usages[usage_count++] = size == 4u ? v : ((g.page << 16u) | (v & 0xFFFFu));
            break;
        case kItemFeature:
        {
            if (g.size > kMaxFeatureBits || g.count > kMaxFeatureBits)
                return false;
            const u32 bits = g.size * g.count;
            const u32 before = bits_by_id[g.id];
            if (before + bits > kMaxFeatureBits)
                return false;
            constexpr u32 kWant = (static_cast<u32>(kHidUsagePageDigitizers) << 16u) | kHidUsageInputMode;
            for (u32 i = 0u; !found && i < usage_count && i < g.count; ++i)
            {
                if (usages[i] != kWant || g.size < 2u || g.size > 32u)
                    continue;
                hit.report_id = g.id;
                hit.bit_offset = static_cast<u16>(before + i * g.size);
                hit.bit_size = static_cast<u8>(g.size);
                found = true;
            }
            bits_by_id[g.id] = static_cast<u16>(before + bits);
            usage_count = 0u;
            break;
        }
        case kItemInput:
        case kItemOutput:
        case kItemCollection:
        case kItemEndCollection:
            usage_count = 0u; // local items end at every main item
            break;
        default:
            break;
        }
    }

    const u32 bytes = (static_cast<u32>(bits_by_id[hit.report_id]) + 7u) / 8u;
    if (!found || bytes > kMaxInputModeReportBytes)
        return false;
    hit.report_bytes = static_cast<u8>(bytes);
    *out = hit;
    return true;
}

u32 BuildInputModePayload(const InputModeFeature& feature, u8* out, u32 cap) noexcept
{
    const u32 end = static_cast<u32>(feature.bit_offset) + feature.bit_size;
    if (out == nullptr || feature.report_bytes == 0u || feature.report_bytes > cap || feature.bit_size < 2u ||
        end > static_cast<u32>(feature.report_bytes) * 8u)
        return 0u;
    for (u32 i = 0u; i < feature.report_bytes; ++i)
        out[i] = 0u;
    for (u32 i = 0u; i < 2u; ++i) // the value 3 has two bits
    {
        const u32 bit = feature.bit_offset + i;
        if (((kInputModeTouchpad >> i) & 1u) != 0u)
            out[bit / 8u] = static_cast<u8>(out[bit / 8u] | (1u << (bit % 8u)));
    }
    return feature.report_bytes;
}

CompositorGestureConfig DefaultTouchpadGestures() noexcept
{
    CompositorGestureConfig cfg{};
    cfg.natural_scroll = true;
    cfg.scroll_divisor = 120;
    return cfg;
}

u32 TouchpadPointer::Translate(const CompositorGestureAction& action, const TouchpadFrame& frame,
                               MousePacket (&out)[kMaxPackets]) noexcept
{
    u8 fingers = 0u;
    for (u8 i = 0u; i < frame.contact_count && i < kMaxTouchpadContacts; ++i)
        fingers = static_cast<u8>(fingers + (frame.contacts[i].tip_switch ? 1u : 0u));

    const u8 was_held = m_held;
    if (!frame.button_down)
        m_held = 0u;
    else if (m_held == 0u)
        m_held = fingers >= 2u ? kMouseButtonRight : kMouseButtonLeft;

    MousePacket p{};
    p.buttons = m_held;
    switch (action.kind)
    {
    case CompositorActionKind::CursorMove:
        p.dx = ScaleMotion(action.dx, &m_rest_x);
        p.dy = ScaleMotion(action.dy, &m_rest_y);
        break;
    case CompositorActionKind::SmoothScroll:
        // The action counts down as positive, a wheel counts up as positive.
        p.dz = Clamp(-Clamp(action.dy, kMaxStep), kMaxStep);
        break;
    case CompositorActionKind::ClickLeft:
    case CompositorActionKind::ClickRight:
        out[0] = p;
        out[0].buttons = static_cast<u8>(
            m_held | (action.kind == CompositorActionKind::ClickLeft ? kMouseButtonLeft : kMouseButtonRight));
        out[1] = p;
        return 2u;
    default:
        break;
    }
    if (p.dx == 0 && p.dy == 0 && p.dz == 0 && m_held == was_held)
        return 0u;
    out[0] = p;
    return 1u;
}

bool TouchpadPointer::Reset(MousePacket* out) noexcept
{
    const bool release = m_held != 0u;
    m_held = 0u;
    m_rest_x = 0;
    m_rest_y = 0;
    if (release && out != nullptr)
        *out = MousePacket{};
    return release;
}

} // namespace duetos::drivers::input::touchpad
