#pragma once

#include "util/types.h"

/*
 * Registry text in version 1 hives.
 *
 * From version 2 on, REG_SZ, REG_EXPAND_SZ and REG_MULTI_SZ data is UTF-8
 * (userland/libs/common/duet_reg_text.h; the DLLs convert for their callers).
 * Before that the 64-bit DLLs stored whatever they were given: UTF-16 from a W
 * or Nt function, single bytes from an A function or a 32-bit program. Nothing
 * in the file says which, so the bytes have to. That is a judgement: a few
 * bytes, or text without its usual terminator, can be good text both ways.
 * RegistryHiveSave therefore keeps the version 1 file.
 *
 * Pure functions, no locks: called by RegistryHiveLoad and by host tests.
 */

namespace duetos::subsystems::win32::registry::detail
{

constexpr bool RegTypeIsText(u32 type)
{
    return type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */ || type == 7 /* REG_MULTI_SZ */;
}

// How unlikely a character is in registry text, roughly in bits. The two
// readings of a value explain the same bytes, so the sums can be compared: two
// ASCII letters (10) are likelier than the Chinese character with these bytes
// (13), and that is likelier than a letter and an accented one (13, 14), let
// alone a control byte.
inline constexpr u32 kTextCostAfterEnd = 20; // a byte that is not 0 behind the end of the string
inline constexpr u32 kTextCostSlack = 5;     // anything at all behind it
inline constexpr u32 kTextCostNoEnd = 6;     // a REG_MULTI_SZ without its end

constexpr bool TextIsAsciiLetter(u32 c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

constexpr u32 LegacyByteCost(u32 b)
{
    if (TextIsAsciiLetter(b) || (b >= '0' && b <= '9') || b == ' ' || b == '\\' || b == 0)
        return 5;
    if ((b >= 0x20 && b < 0x7F) || b == '\t' || b == '\r' || b == '\n')
        return 6;
    if (b >= 0xA0)
        return 8;
    return b >= 0x80 ? 10 : 20;
}

constexpr u32 LegacyUnitCost(u32 c)
{
    struct Range
    {
        u32 last;
        u32 cost;
    };
    constexpr Range kRanges[] = {
        {0x9F, 20},   {0xFF, 8},    {0x24F, 9},   {0x36F, 14},  {0x52F, 7},   {0xE7F, 8},   {0x1FFF, 14}, {0x22FF, 10},
        {0x2FFF, 20}, {0x302F, 10}, {0x303F, 20}, {0x30FF, 12}, {0x33FF, 24}, {0x4DBF, 20}, {0x4DFF, 24}, {0x9FFF, 13},
        {0xABFF, 24}, {0xD7A3, 12}, {0xD7FF, 24}, {0xDFFF, 11}, {0xFEFF, 24}, {0xFFEF, 10}, {0xFFFF, 24},
    };
    if (c < 0x7F)
        return LegacyByteCost(c);
    for (const Range& r : kRanges)
    {
        if (c <= r.last)
            return r.cost;
    }
    return 24;
}

/// The cost of data[0..size) as text of `width` bytes a character.
constexpr u32 LegacyTextCost(u32 type, const u8* data, u32 size, u32 width)
{
    const u32 count = size / width;
    const auto at = [&](u32 i) { return width == 1 ? u32{data[i]} : u32{data[2 * i]} | (u32{data[2 * i + 1]} << 8); };
    const bool multi = type == 7;
    u32 cost = 0;
    u32 end = 0;          // characters up to and including the end of the text
    bool closed = !multi; // the usual end is there
    u32 script = 0;       // 1 ASCII letters, 2 others; a change inside one string is unusual
    for (; end < count; ++end)
    {
        const u32 c = at(end);
        if (c == 0 && (!multi || end == 0 || at(end - 1) == 0))
        {
            ++end;
            closed = true;
            break;
        }
        cost += width == 1 ? LegacyByteCost(c) : LegacyUnitCost(c);
        // Half of a surrogate pair is no character.
        if (c >= 0xD800 && c < 0xE000)
        {
            const bool high = c < 0xDC00;
            const u32 other = high ? (end + 1 < count ? at(end + 1) : 0) : (end > 0 ? at(end - 1) : 0);
            if (other < (high ? 0xDC00u : 0xD800u) || other > (high ? 0xDFFFu : 0xDBFFu))
                cost += 13;
        }
        const u32 now = TextIsAsciiLetter(c) ? 1 : (c < 0x100 || (c >= 0x2000 && c < 0x3040)) ? 0 : 2;
        if (width == 2 && now != 0)
        {
            if (script != 0 && script != now)
                cost += 3;
            script = now;
        }
        if (c == 0)
            script = 0;
    }
    if (!closed)
        cost += at(count - 1) == 0 ? kTextCostNoEnd / 2 : kTextCostNoEnd;
    if (end < count)
        cost += kTextCostSlack;
    for (u32 i = end * width; i < size; ++i)
        cost += data[i] != 0 ? kTextCostAfterEnd : 0;
    return cost;
}

/// Whether version 1 text is UTF-16 rather than single bytes.
constexpr bool LegacyTextIsUtf16(u32 type, const u8* data, u32 size)
{
    if (size < 2 || (size & 1) != 0)
        return false;
    // One 0, as the last byte: a terminated string of bytes.
    u32 first_zero = 0;
    while (first_zero < size && data[first_zero] != 0)
        ++first_zero;
    if (first_zero == size - 1)
        return false;
    u32 bytes_cost = LegacyTextCost(type, data, size, 1);
    if (first_zero == size)
    {
        // No end to go by, so accented letters say a little more.
        for (u32 i = 0; i < size; ++i)
            bytes_cost += data[i] >= 0x80 ? 2 : 0;
    }
    return LegacyTextCost(type, data, size, 2) <= bytes_cost;
}

/// Windows-1252, 0x80..0x9F; the five bytes it leaves undefined stay U+0081 and
/// so on, as in userland/libs/common/duet_reg_text.h.
constexpr u32 LegacyByteToUnicode(u8 b)
{
    constexpr u16 kHigh[32] = {
        0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
    };
    return (b >= 0x80 && b < 0xA0) ? kHigh[b - 0x80] : b;
}

/// Turn the version 1 text in data[0..size) into UTF-8 in place, using `scratch`
/// (as large as `cap`). Returns the new size, at most three times the old; above
/// `cap` it did not fit and data is unchanged. A lone surrogate keeps its own
/// three-byte form, so nothing is lost.
constexpr u32 LegacyTextToStore(u32 type, u8* data, u32 size, u32 cap, u8* scratch)
{
    u32 pos = 0;
    const auto put = [&](u32 b)
    {
        if (pos < cap)
            scratch[pos] = static_cast<u8>(b);
        ++pos;
    };
    const u32 width = LegacyTextIsUtf16(type, data, size) ? 2 : 1;
    for (u32 i = 0; i + width <= size; i += width)
    {
        u32 c = width == 1 ? LegacyByteToUnicode(data[i]) : u32{data[i]} | (u32{data[i + 1]} << 8);
        if (width == 2 && c >= 0xD800 && c < 0xDC00 && i + 3 < size)
        {
            const u32 low = static_cast<u32>(data[i + 2]) | (static_cast<u32>(data[i + 3]) << 8);
            if (low >= 0xDC00 && low < 0xE000)
            {
                c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00);
                i += 2;
            }
        }
        if (c < 0x80)
        {
            put(c);
            continue;
        }
        if (c < 0x800)
        {
            put(0xC0 | (c >> 6));
        }
        else
        {
            if (c < 0x10000)
            {
                put(0xE0 | (c >> 12));
            }
            else
            {
                put(0xF0 | (c >> 18));
                put(0x80 | ((c >> 12) & 0x3F));
            }
            put(0x80 | ((c >> 6) & 0x3F));
        }
        put(0x80 | (c & 0x3F));
    }
    for (u32 i = 0; i < pos && pos <= cap; ++i)
        data[i] = scratch[i];
    return pos;
}

} // namespace duetos::subsystems::win32::registry::detail
