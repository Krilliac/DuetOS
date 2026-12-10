#include "net/bluetooth/hid_report_desc.h"

#include "drivers/input/hid_gamepad.h"

namespace duetos::net::bluetooth
{

namespace
{

// Item tags (HID 1.11 section 6.2.2.4 / 6.2.2.7 / 6.2.2.8), already
// shifted down from the prefix byte (tag = prefix >> 4).
constexpr u8 kTypeMain = 0u;
constexpr u8 kTypeGlobal = 1u;
constexpr u8 kTypeLocal = 2u;

constexpr u8 kMainInput = 0x8u;
constexpr u8 kMainOutput = 0x9u;
constexpr u8 kMainCollection = 0xAu;
constexpr u8 kMainFeature = 0xBu;
constexpr u8 kMainEndCollection = 0xCu;

constexpr u8 kGlobUsagePage = 0x0u;
constexpr u8 kGlobLogicalMin = 0x1u;
constexpr u8 kGlobLogicalMax = 0x2u;
constexpr u8 kGlobPhysicalMin = 0x3u;
constexpr u8 kGlobPhysicalMax = 0x4u;
constexpr u8 kGlobUnitExponent = 0x5u;
constexpr u8 kGlobUnit = 0x6u;
constexpr u8 kGlobReportSize = 0x7u;
constexpr u8 kGlobReportId = 0x8u;
constexpr u8 kGlobReportCount = 0x9u;
constexpr u8 kGlobPush = 0xAu;
constexpr u8 kGlobPop = 0xBu;

constexpr u8 kLocUsage = 0x0u;
constexpr u8 kLocUsageMin = 0x1u;
constexpr u8 kLocUsageMax = 0x2u;
constexpr u8 kLocDelimiter = 0xAu;

constexpr u8 kLongItemPrefix = 0xFEu;
constexpr u8 kCollectionApplication = 0x01u;

struct GlobalState
{
    u16 usage_page;
    i32 logical_min;
    i32 logical_max;
    bool logical_min_negative;
    u32 report_size;
    u32 report_count;
    u8 report_id;
};

// One queued local usage. `extended` usages carry their own page in the
// high half; the rest resolve against the Usage Page in force when the
// main item is processed.
struct LocalUsage
{
    u32 value;
    bool extended;
};

struct LocalState
{
    LocalUsage usages[kHidMaxLocalUsages];
    u32 usage_count;
    u32 usage_min;
    u32 usage_max;
    bool has_min;
    bool has_max;
    bool min_extended;
    bool max_extended;
    bool overflow;
};

struct ParserState
{
    GlobalState global;
    GlobalState stack[kHidMaxGlobalStack];
    u32 stack_depth;
    LocalState local;
    u32 collection_depth;
    u8 app_stack[kHidMaxCollectionDepth]; // app index active at each depth
    u8 current_app;
    bool saw_report_id;
    bool saw_data_without_id;
};

void ResetLocal(LocalState& l)
{
    l.usage_count = 0u;
    l.usage_min = 0u;
    l.usage_max = 0u;
    l.has_min = false;
    l.has_max = false;
    l.min_extended = false;
    l.max_extended = false;
    l.overflow = false;
}

u32 ReadItemUnsigned(const u8* p, u32 size)
{
    u32 v = 0u;
    for (u32 i = 0u; i < size; ++i)
        v |= static_cast<u32>(p[i]) << (8u * i);
    return v;
}

i32 SignExtend(u32 v, u32 bits)
{
    if (bits == 0u || bits >= 32u)
        return static_cast<i32>(v);
    const u32 sign = 1u << (bits - 1u);
    const u32 mask = (1u << bits) - 1u;
    v &= mask;
    if ((v & sign) != 0u)
        return static_cast<i32>(v | ~mask);
    return static_cast<i32>(v);
}

HidReportInfo* FindReport(HidReportMap& map, HidReportType type, u8 id)
{
    for (u32 i = 0u; i < map.report_count; ++i)
    {
        if (map.reports[i].type == type && map.reports[i].report_id == id)
            return &map.reports[i];
    }
    return nullptr;
}

const HidReportInfo* FindReportConst(const HidReportMap& map, HidReportType type, u8 id)
{
    for (u32 i = 0u; i < map.report_count; ++i)
    {
        if (map.reports[i].type == type && map.reports[i].report_id == id)
            return &map.reports[i];
    }
    return nullptr;
}

HidAppKind ClassifyApp(u16 page, u16 usage)
{
    if (page == kHidPageGenericDesktop)
    {
        switch (usage)
        {
        case kHidUsageKeyboard:
        case kHidUsageKeypad:
            return HidAppKind::Keyboard;
        case kHidUsageMouse:
        case kHidUsagePointer:
            return HidAppKind::Mouse;
        case kHidUsageGamepad:
            return HidAppKind::Gamepad;
        case kHidUsageJoystick:
            return HidAppKind::Joystick;
        default:
            return HidAppKind::Other;
        }
    }
    if (page == kHidPageConsumer)
        return HidAppKind::Consumer;
    return HidAppKind::Other;
}

// Resolve a queued usage to (page, id) using the main-item-time page.
void ResolveUsage(u32 value, bool extended, u16 cur_page, u16* page, u16* id)
{
    if (extended)
    {
        *page = static_cast<u16>(value >> 16);
        *id = static_cast<u16>(value & 0xFFFFu);
    }
    else
    {
        *page = cur_page;
        *id = static_cast<u16>(value & 0xFFFFu);
    }
}

bool AppendField(HidReportMap& map, const HidField& f)
{
    if (map.field_count >= kHidMaxFields)
        return false;
    map.fields[map.field_count++] = f;
    return true;
}

// Process one Input/Output/Feature main item: account its bits against the
// report and record the data-carrying fields.
bool HandleDataItem(HidReportMap& map, ParserState& st, HidReportType type, u32 data)
{
    const GlobalState& g = st.global;
    // HandleGlobal already bounds report_size <= 32 and report_count <=
    // 0xFFFF. A zero-width item carries no bits and no data.
    if (g.report_size == 0u || g.report_count == 0u)
        return true;
    if (!st.saw_report_id)
        st.saw_data_without_id = true;

    HidReportInfo* rep = FindReport(map, type, g.report_id);
    if (rep == nullptr)
    {
        if (map.report_count >= kHidMaxReports)
            return false;
        rep = &map.reports[map.report_count++];
        rep->type = type;
        rep->report_id = g.report_id;
        rep->bits = 0u;
    }
    const u32 field_bits = g.report_size * g.report_count; // <= 32 * 0xFFFF, no overflow
    const u32 limit_bits = kHidMaxReportBytes * 8u;
    if (field_bits > limit_bits || rep->bits > limit_bits - field_bits)
        return false;
    const u32 base = rep->bits;
    rep->bits += field_bits;

    const u16 flags = static_cast<u16>(data & 0x1FFu);
    if ((flags & kHidMainConstant) != 0u)
        return true; // padding / constant: advances the cursor only

    HidField f{};
    f.type = type;
    f.report_id = g.report_id;
    f.report_size = static_cast<u8>(g.report_size);
    f.app_index = st.current_app;
    f.flags = flags;
    f.logical_min = g.logical_min;
    f.logical_max = g.logical_max;

    const LocalState& l = st.local;
    const bool is_var = (flags & kHidMainVariable) != 0u;

    if (l.has_min && l.has_max)
    {
        u16 pmin = 0u, umin = 0u, pmax = 0u, umax = 0u;
        ResolveUsage(l.usage_min, l.min_extended, g.usage_page, &pmin, &umin);
        ResolveUsage(l.usage_max, l.max_extended, g.usage_page, &pmax, &umax);
        if (pmin != pmax || umax < umin)
            return false;
        f.usage_page = pmin;
        f.usage_min = umin;
        f.usage_max = umax;
        f.report_count = static_cast<u16>(g.report_count);
        f.bit_offset = base;
        return AppendField(map, f);
    }

    if (l.usage_count == 0u)
    {
        // Data item with no usage: keep it addressable (vendor data).
        f.usage_page = g.usage_page;
        f.usage_min = 0u;
        f.usage_max = 0u;
        f.report_count = static_cast<u16>(g.report_count);
        f.bit_offset = base;
        return AppendField(map, f);
    }

    if (is_var)
    {
        // Split per element: element i takes usage i, the last usage
        // repeats for any surplus elements (HID 1.11 section 6.2.2.8).
        for (u32 i = 0u; i < g.report_count; ++i)
        {
            const u32 ui = (i < l.usage_count) ? i : (l.usage_count - 1u);
            u16 page = 0u, id = 0u;
            ResolveUsage(l.usages[ui].value, l.usages[ui].extended, g.usage_page, &page, &id);
            // Merge a run of consecutive usages on the same page into one
            // field so a 104-bit NKRO bitmap stays one entry.
            if (map.field_count > 0u && i > 0u)
            {
                HidField& prev = map.fields[map.field_count - 1u];
                if (prev.type == type && prev.report_id == g.report_id && prev.usage_page == page &&
                    prev.report_size == f.report_size && prev.flags == flags && prev.usage_max != 0xFFFFu &&
                    static_cast<u32>(prev.usage_max) + 1u == id &&
                    prev.bit_offset + static_cast<u32>(prev.report_count) * g.report_size == base + i * g.report_size &&
                    prev.logical_min == g.logical_min && prev.logical_max == g.logical_max)
                {
                    prev.usage_max = id;
                    ++prev.report_count;
                    continue;
                }
            }
            HidField e = f;
            e.usage_page = page;
            e.usage_min = id;
            e.usage_max = id;
            e.report_count = 1u;
            e.bit_offset = base + i * g.report_size;
            if (!AppendField(map, e))
                return false;
        }
        return true;
    }

    // Array with an explicit usage list: representable only when the list
    // is a contiguous run on one page (the shape real descriptors use).
    u16 page0 = 0u, id0 = 0u;
    ResolveUsage(l.usages[0].value, l.usages[0].extended, g.usage_page, &page0, &id0);
    u16 last = id0;
    for (u32 i = 1u; i < l.usage_count; ++i)
    {
        u16 page = 0u, id = 0u;
        ResolveUsage(l.usages[i].value, l.usages[i].extended, g.usage_page, &page, &id);
        if (page != page0 || last == 0xFFFFu || id != static_cast<u16>(last + 1u))
        {
            // Non-contiguous array list: keep only the contiguous prefix.
            break;
        }
        last = id;
    }
    f.usage_page = page0;
    f.usage_min = id0;
    f.usage_max = last;
    f.report_count = static_cast<u16>(g.report_count);
    f.bit_offset = base;
    return AppendField(map, f);
}

bool HandleCollection(HidReportMap& map, ParserState& st, u32 data)
{
    if (st.collection_depth >= kHidMaxCollectionDepth)
        return false;
    st.app_stack[st.collection_depth] = st.current_app;
    ++st.collection_depth;
    if ((data & 0xFFu) == kCollectionApplication)
    {
        u16 page = st.global.usage_page;
        u16 usage = 0u;
        if (st.local.usage_count > 0u)
            ResolveUsage(st.local.usages[0].value, st.local.usages[0].extended, st.global.usage_page, &page, &usage);
        if (map.app_count < kHidMaxApps)
        {
            HidAppCollection& a = map.apps[map.app_count];
            a.usage_page = page;
            a.usage = usage;
            a.kind = ClassifyApp(page, usage);
            st.current_app = static_cast<u8>(map.app_count);
            ++map.app_count;
        }
        else
        {
            st.current_app = kHidNoApp;
        }
    }
    return true;
}

bool HandleGlobal(ParserState& st, u8 tag, u32 raw, u32 size)
{
    GlobalState& g = st.global;
    switch (tag)
    {
    case kGlobUsagePage:
        g.usage_page = static_cast<u16>(raw & 0xFFFFu);
        return true;
    case kGlobLogicalMin:
        g.logical_min = SignExtend(raw, size * 8u);
        g.logical_min_negative = g.logical_min < 0;
        return true;
    case kGlobLogicalMax:
        // A non-negative Logical Minimum means the maximum is meant as an
        // unsigned quantity (0..255 encoded as 0xFF in one byte).
        if (g.logical_min_negative)
            g.logical_max = SignExtend(raw, size * 8u);
        else
            g.logical_max = (raw > 0x7FFFFFFFu) ? 0x7FFFFFFF : static_cast<i32>(raw);
        return true;
    case kGlobPhysicalMin:
    case kGlobPhysicalMax:
    case kGlobUnitExponent:
    case kGlobUnit:
        return true; // parsed for completeness; scaling is not applied
    case kGlobReportSize:
        if (raw > 32u)
            return false;
        g.report_size = raw;
        return true;
    case kGlobReportId:
        if (raw == 0u || raw > 0xFFu)
            return false; // Report ID 0 is reserved
        g.report_id = static_cast<u8>(raw);
        st.saw_report_id = true;
        return true;
    case kGlobReportCount:
        if (raw > 0xFFFFu)
            return false;
        g.report_count = raw;
        return true;
    case kGlobPush:
        if (st.stack_depth >= kHidMaxGlobalStack)
            return false;
        st.stack[st.stack_depth++] = g;
        return true;
    case kGlobPop:
        if (st.stack_depth == 0u)
            return false;
        g = st.stack[--st.stack_depth];
        return true;
    default:
        return true; // reserved global tags are ignored per spec
    }
}

void HandleLocal(ParserState& st, u8 tag, u32 raw, u32 size)
{
    LocalState& l = st.local;
    const bool extended = (size == 4u);
    switch (tag)
    {
    case kLocUsage:
        if (l.usage_count < kHidMaxLocalUsages)
        {
            l.usages[l.usage_count].value = raw;
            l.usages[l.usage_count].extended = extended;
            ++l.usage_count;
        }
        else
        {
            l.overflow = true;
        }
        break;
    case kLocUsageMin:
        l.usage_min = raw;
        l.has_min = true;
        l.min_extended = extended;
        break;
    case kLocUsageMax:
        l.usage_max = raw;
        l.has_max = true;
        l.max_extended = extended;
        break;
    case kLocDelimiter:
    default:
        // Designator/string indices and delimiters carry no layout
        // information; alternate usages inside a delimiter set are all
        // queued and the first one wins for element 0.
        break;
    }
}

} // namespace

bool HidParseReportDescriptor(const u8* desc, u32 len, HidReportMap* out)
{
    if (out == nullptr)
        return false;
    out->valid = false;
    out->uses_report_ids = false;
    out->error_offset = 0u;
    out->field_count = 0u;
    out->report_count = 0u;
    out->app_count = 0u;
    if (desc == nullptr || len == 0u || len > kHidMaxDescriptorBytes)
        return false;

    ParserState st{};
    st.current_app = kHidNoApp;
    ResetLocal(st.local);

    u32 off = 0u;
    while (off < len)
    {
        const u8 prefix = desc[off];
        if (prefix == kLongItemPrefix)
        {
            // Long item: {0xFE, bDataSize, bLongItemTag, data...}.
            if (len - off < 3u)
            {
                out->error_offset = off;
                return false;
            }
            const u32 dsize = desc[off + 1u];
            if (len - off - 3u < dsize)
            {
                out->error_offset = off;
                return false;
            }
            off += 3u + dsize;
            continue;
        }
        const u32 size_code = prefix & 0x3u;
        const u32 size = (size_code == 3u) ? 4u : size_code;
        const u8 type = static_cast<u8>((prefix >> 2) & 0x3u);
        const u8 tag = static_cast<u8>(prefix >> 4);
        if (len - off - 1u < size)
        {
            out->error_offset = off;
            return false;
        }
        const u32 raw = ReadItemUnsigned(desc + off + 1u, size);

        bool ok = true;
        if (type == kTypeMain)
        {
            switch (tag)
            {
            case kMainInput:
                ok = HandleDataItem(*out, st, HidReportType::Input, raw);
                break;
            case kMainOutput:
                ok = HandleDataItem(*out, st, HidReportType::Output, raw);
                break;
            case kMainFeature:
                ok = HandleDataItem(*out, st, HidReportType::Feature, raw);
                break;
            case kMainCollection:
                ok = HandleCollection(*out, st, raw);
                break;
            case kMainEndCollection:
                if (st.collection_depth == 0u)
                {
                    ok = false;
                }
                else
                {
                    --st.collection_depth;
                    st.current_app = st.app_stack[st.collection_depth];
                }
                break;
            default:
                ok = false; // reserved main item
                break;
            }
            ResetLocal(st.local); // locals never outlive a main item
        }
        else if (type == kTypeGlobal)
        {
            ok = HandleGlobal(st, tag, raw, size);
        }
        else if (type == kTypeLocal)
        {
            HandleLocal(st, tag, raw, size);
        }
        else
        {
            ok = false; // type 3 is reserved (only valid as the long-item prefix)
        }
        if (!ok)
        {
            out->error_offset = off;
            return false;
        }
        off += 1u + size;
    }

    if (st.collection_depth != 0u)
    {
        out->error_offset = len;
        return false;
    }
    // Mixing ID-less data items with Report IDs makes the ID byte
    // ambiguous; HID 1.11 section 6.2.2.7 forbids it.
    if (st.saw_report_id && st.saw_data_without_id)
    {
        out->error_offset = len;
        return false;
    }
    out->uses_report_ids = st.saw_report_id;
    out->valid = true;
    return true;
}

u32 HidReportBits(const HidReportMap& map, HidReportType type, u8 report_id)
{
    const HidReportInfo* r = FindReportConst(map, type, report_id);
    return (r != nullptr) ? r->bits : 0u;
}

HidAppKind HidInputReportKind(const HidReportMap& map, u8 report_id)
{
    for (u32 i = 0u; i < map.field_count; ++i)
    {
        const HidField& f = map.fields[i];
        if (f.type == HidReportType::Input && f.report_id == report_id && f.app_index < map.app_count)
            return map.apps[f.app_index].kind;
    }
    return HidAppKind::Unknown;
}

bool HidFindInputReport(const HidReportMap& map, HidAppKind kind, u8* out_id)
{
    if (out_id == nullptr)
        return false;
    for (u32 i = 0u; i < map.field_count; ++i)
    {
        const HidField& f = map.fields[i];
        if (f.type == HidReportType::Input && f.app_index < map.app_count && map.apps[f.app_index].kind == kind)
        {
            *out_id = f.report_id;
            return true;
        }
    }
    return false;
}

bool HidExtractUnsigned(const u8* data, u32 len, u32 bit_offset, u32 bit_size, u32* out)
{
    if (data == nullptr || out == nullptr || bit_size == 0u || bit_size > 32u)
        return false;
    if (len > 0x1FFFFFFFu || bit_offset > len * 8u || bit_size > len * 8u - bit_offset)
        return false;
    u64 acc = 0u;
    const u32 first_byte = bit_offset / 8u;
    const u32 last_byte = (bit_offset + bit_size - 1u) / 8u;
    for (u32 b = first_byte; b <= last_byte; ++b)
        acc |= static_cast<u64>(data[b]) << (8u * (b - first_byte));
    acc >>= (bit_offset % 8u);
    const u64 mask = (bit_size == 32u) ? 0xFFFFFFFFull : ((1ull << bit_size) - 1ull);
    *out = static_cast<u32>(acc & mask);
    return true;
}

bool HidExtractSigned(const u8* data, u32 len, u32 bit_offset, u32 bit_size, i32* out)
{
    if (out == nullptr)
        return false;
    u32 raw = 0u;
    if (!HidExtractUnsigned(data, len, bit_offset, bit_size, &raw))
        return false;
    *out = SignExtend(raw, bit_size);
    return true;
}

u16 HidFieldUsageAt(const HidField& f, u32 index)
{
    const u32 u = static_cast<u32>(f.usage_min) + index;
    return (u > f.usage_max) ? f.usage_max : static_cast<u16>(u);
}

namespace
{

bool ReadFieldValue(const HidField& f, const u8* payload, u32 len, u32 index, i32* out)
{
    const u32 off = f.bit_offset + index * f.report_size;
    if (f.logical_min < 0)
        return HidExtractSigned(payload, len, off, f.report_size, out);
    u32 raw = 0u;
    if (!HidExtractUnsigned(payload, len, off, f.report_size, &raw))
        return false;
    *out = (raw > 0x7FFFFFFFu) ? 0x7FFFFFFF : static_cast<i32>(raw);
    return true;
}

bool PayloadLongEnough(const HidReportMap& map, u8 report_id, u32 len)
{
    const u32 bits = HidReportBits(map, HidReportType::Input, report_id);
    return bits != 0u && len * 8u >= bits && len <= kHidMaxReportBytes;
}

// Array element value -> usage, or 0 when the slot is empty / out of range.
u16 ArrayUsage(const HidField& f, i32 value)
{
    if (value < f.logical_min || value > f.logical_max)
        return 0u;
    const i64 idx = static_cast<i64>(value) - static_cast<i64>(f.logical_min);
    const i64 usage = static_cast<i64>(f.usage_min) + idx;
    if (usage > static_cast<i64>(f.usage_max))
        return 0u;
    return static_cast<u16>(usage);
}

} // namespace

bool HidDecodeKeyboardInput(const HidReportMap& map, u8 report_id, const u8* payload, u32 len, u8 out_boot[8],
                            bool* out_overflow)
{
    if (out_boot == nullptr || payload == nullptr || !map.valid)
        return false;
    if (out_overflow != nullptr)
        *out_overflow = false;
    if (!PayloadLongEnough(map, report_id, len))
        return false;

    u8 boot[8] = {};
    u32 nkeys = 0u;
    bool any = false;
    bool overflow = false;

    auto add_usage = [&](u16 usage) -> bool
    {
        if (usage >= 0xE0u && usage <= 0xE7u)
        {
            boot[0] = static_cast<u8>(boot[0] | (1u << (usage - 0xE0u)));
            return true;
        }
        if (usage == 0x01u)
            return false; // ErrorRollOver: phantom state
        if (usage < 0x04u || usage > 0xFFu)
            return true; // reserved / POST fail / undefined: ignore
        for (u32 k = 0u; k < nkeys; ++k)
        {
            if (boot[2u + k] == usage)
                return true;
        }
        if (nkeys < 6u)
            boot[2u + nkeys++] = static_cast<u8>(usage);
        else
            overflow = true;
        return true;
    };

    for (u32 i = 0u; i < map.field_count; ++i)
    {
        const HidField& f = map.fields[i];
        if (f.type != HidReportType::Input || f.report_id != report_id || f.usage_page != kHidPageKeyboard)
            continue;
        if (f.app_index < map.app_count && map.apps[f.app_index].kind != HidAppKind::Keyboard)
            continue;
        any = true;
        const bool is_var = (f.flags & kHidMainVariable) != 0u;
        for (u32 e = 0u; e < f.report_count; ++e)
        {
            i32 v = 0;
            if (!ReadFieldValue(f, payload, len, e, &v))
                return false;
            if (is_var)
            {
                if (v != 0 && !add_usage(HidFieldUsageAt(f, e)))
                    return false;
            }
            else
            {
                const u16 usage = ArrayUsage(f, v);
                if (usage != 0u && !add_usage(usage))
                    return false;
            }
        }
    }
    if (!any)
        return false;
    for (u32 i = 0u; i < 8u; ++i)
        out_boot[i] = boot[i];
    if (out_overflow != nullptr)
        *out_overflow = overflow;
    return true;
}

bool HidDecodeMouseInput(const HidReportMap& map, u8 report_id, const u8* payload, u32 len, HidMouseInput* out)
{
    if (out == nullptr || payload == nullptr || !map.valid)
        return false;
    *out = {};
    if (!PayloadLongEnough(map, report_id, len))
        return false;

    bool any = false;
    for (u32 i = 0u; i < map.field_count; ++i)
    {
        const HidField& f = map.fields[i];
        if (f.type != HidReportType::Input || f.report_id != report_id)
            continue;
        if (f.app_index < map.app_count && map.apps[f.app_index].kind != HidAppKind::Mouse)
            continue;
        const bool is_var = (f.flags & kHidMainVariable) != 0u;
        const bool rel = (f.flags & kHidMainRelative) != 0u;
        for (u32 e = 0u; e < f.report_count; ++e)
        {
            i32 v = 0;
            if (!ReadFieldValue(f, payload, len, e, &v))
                return false;
            const u16 usage = is_var ? HidFieldUsageAt(f, e) : ArrayUsage(f, v);
            if (f.usage_page == kHidPageButton)
            {
                if (usage >= 1u && usage <= 5u && (is_var ? (v != 0) : true))
                    out->buttons = static_cast<u8>(out->buttons | (1u << (usage - 1u)));
                any = true;
                continue;
            }
            if (!is_var)
                continue;
            if (f.usage_page == kHidPageGenericDesktop)
            {
                if (usage == kHidUsageX || usage == kHidUsageY)
                {
                    if (!rel)
                        out->absolute = true;
                    if (usage == kHidUsageX)
                        out->dx = v;
                    else
                        out->dy = v;
                    any = true;
                }
                else if (usage == kHidUsageWheel)
                {
                    out->wheel = v;
                    out->has_wheel = true;
                    any = true;
                }
            }
            else if (f.usage_page == kHidPageConsumer && usage == kHidUsageConsumerAcPan)
            {
                out->pan = v;
                out->has_pan = true;
                any = true;
            }
        }
    }
    return any;
}

bool HidBuildGamepadLayout(const HidReportMap& map, drivers::input::HidGamepadLayout* out)
{
    using drivers::input::GamepadReportField;
    if (out == nullptr)
        return false;
    *out = {};
    if (!map.valid)
        return false;
    u8 rid = 0u;
    if (!HidFindInputReport(map, HidAppKind::Gamepad, &rid) && !HidFindInputReport(map, HidAppKind::Joystick, &rid))
        return false;

    auto fill = [](GamepadReportField& dst, const HidField& f, u32 elem)
    {
        dst.present = true;
        dst.is_signed = f.logical_min < 0;
        dst.bit_size = f.report_size;
        dst.bit_offset = f.bit_offset + elem * f.report_size;
        dst.logical_min = f.logical_min;
        dst.logical_max = f.logical_max;
    };

    bool buttons_done = false;
    u32 rumble_seen = 0u;
    for (u32 i = 0u; i < map.field_count; ++i)
    {
        const HidField& f = map.fields[i];
        const bool is_var = (f.flags & kHidMainVariable) != 0u;
        if (f.type == HidReportType::Output && f.usage_page == kHidPagePid && is_var)
        {
            for (u32 e = 0u; e < f.report_count && rumble_seen < 2u; ++e)
            {
                if (HidFieldUsageAt(f, e) != kHidUsagePidMagnitude)
                    continue;
                if (rumble_seen == 0u)
                {
                    fill(out->rumble_left, f, e);
                    out->rumble_report_id = f.report_id;
                    out->rumble_report_size_bits = HidReportBits(map, HidReportType::Output, f.report_id);
                }
                else if (f.report_id == out->rumble_report_id)
                {
                    fill(out->rumble_right, f, e);
                }
                ++rumble_seen;
            }
            continue;
        }
        if (f.type != HidReportType::Input || f.report_id != rid || !is_var)
            continue;
        for (u32 e = 0u; e < f.report_count; ++e)
        {
            const u16 usage = HidFieldUsageAt(f, e);
            if (f.usage_page == kHidPageGenericDesktop)
            {
                switch (usage)
                {
                case kHidUsageX:
                    fill(out->x, f, e);
                    break;
                case kHidUsageY:
                    fill(out->y, f, e);
                    break;
                case kHidUsageZ:
                    fill(out->z, f, e);
                    break;
                case kHidUsageRx:
                    fill(out->rx, f, e);
                    break;
                case kHidUsageRy:
                    fill(out->ry, f, e);
                    break;
                case kHidUsageRz:
                    fill(out->rz, f, e);
                    break;
                case kHidUsageHatSwitch:
                    fill(out->hat, f, e);
                    break;
                default:
                    break;
                }
            }
            else if (f.usage_page == kHidPageGenericDevice && usage == kHidUsageBatteryStrength)
            {
                fill(out->battery, f, e);
            }
        }
        if (f.usage_page == kHidPageButton && !buttons_done && f.report_size == 1u)
        {
            out->button_offset_bits = f.bit_offset;
            out->button_count = f.report_count;
            buttons_done = true;
        }
    }
    out->rumble_present = rumble_seen > 0u;
    out->report_id = rid;
    out->report_size_bits = HidReportBits(map, HidReportType::Input, rid);
    out->valid = true;
    return true;
}

} // namespace duetos::net::bluetooth
