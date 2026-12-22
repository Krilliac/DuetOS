#pragma once

#include "util/types.h"

/*
 * DuetOS -- `_CRS` decoders for a device on an I2C bus and for its controller.
 *
 * Pure readers of one evaluated resource template (ACPI 6.5, 6.4): the first
 * I2cSerialBus descriptor (6.4.3.8.2.1) and the first Memory32Fixed
 * descriptor (6.4.3.4). Every length is checked against the buffer, and a
 * template without an End Tag is refused as a whole.
 *
 * Context: any. No locks, no allocation.
 */

namespace duetos::acpi
{

inline constexpr u32 kAmlSerialSourceCap = 64;

struct AmlCrsI2cSerialBus
{
    u16 address = 0;
    bool ten_bit = false;
    u32 speed_hz = 0;
    char controller[kAmlSerialSourceCap] = {}; // resource source as written, e.g. "\_SB.PCI0.I2C1"
};

namespace detail
{

struct CrsItem
{
    u32 body = 0; // offset of the first byte after tag and length
    u32 len = 0;  // bytes in the body
    u8 tag = 0;
    bool end = false;
};

// Decode the item at `pos`. False when it does not fit in the buffer.
constexpr bool CrsItemAt(const u8* buf, u32 len, u32 pos, CrsItem* out)
{
    if (pos >= len)
        return false;
    CrsItem it{};
    it.tag = buf[pos];
    if ((it.tag & 0x80u) == 0u)
    {
        it.len = it.tag & 0x07u;
        it.body = pos + 1u;
        it.end = ((it.tag >> 3u) & 0x0Fu) == 0x0Fu;
    }
    else
    {
        if (len - pos < 3u)
            return false;
        it.len = static_cast<u32>(buf[pos + 1u]) | (static_cast<u32>(buf[pos + 2u]) << 8u);
        it.body = pos + 3u;
    }
    if (it.len > len - it.body)
        return false;
    *out = it;
    return true;
}

// First item with `tag`; also requires that the walk reaches an End Tag.
constexpr bool CrsFindFirst(const u8* buf, u32 len, u8 tag, CrsItem* out)
{
    if (buf == nullptr || out == nullptr)
        return false;
    bool found = false;
    u32 pos = 0;
    CrsItem it{};
    while (CrsItemAt(buf, len, pos, &it))
    {
        if (it.end)
            return found;
        if (!found && it.tag == tag)
        {
            *out = it;
            found = true;
        }
        pos = it.body + it.len;
    }
    return false;
}

constexpr u32 CrsU16(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u);
}
constexpr u32 CrsU32(const u8* p)
{
    return CrsU16(p) | (CrsU16(p + 2) << 16u);
}

} // namespace detail

/// First GenericSerialBus descriptor of the template, when it is a
/// controller-initiated I2C connection with a resource source name.
constexpr bool AmlParseCrsI2cSerialBus(const u8* buf, u32 len, AmlCrsI2cSerialBus* out)
{
    detail::CrsItem it{};
    if (out == nullptr || !detail::CrsFindFirst(buf, len, 0x8Eu, &it))
        return false;
    // Body: revision, source index, bus type, general flags, type flags(2),
    // type revision, type data length(2), then speed(4) and address(2).
    constexpr u32 kTypeData = 9u;
    if (it.len < kTypeData + 6u)
        return false;
    const u8* b = buf + it.body;
    constexpr u8 kBusTypeI2c = 1u;
    constexpr u8 kDeviceInitiated = 1u << 0u;
    if (b[2] != kBusTypeI2c || (b[3] & kDeviceInitiated) != 0u)
        return false;
    const u32 type_len = detail::CrsU16(b + 7);
    if (type_len < 6u || type_len > it.len - kTypeData)
        return false;

    AmlCrsI2cSerialBus v{};
    v.ten_bit = (b[4] & 1u) != 0u;
    v.speed_hz = detail::CrsU32(b + kTypeData);
    v.address = static_cast<u16>(detail::CrsU16(b + kTypeData + 4u));
    u32 n = 0;
    bool terminated = false;
    for (u32 i = kTypeData + type_len; i < it.len; ++i)
    {
        if (b[i] == 0u)
        {
            terminated = true;
            break;
        }
        if (n + 1u >= kAmlSerialSourceCap)
            return false; // a cut-off name could match another controller
        v.controller[n++] = static_cast<char>(b[i]);
    }
    if (!terminated || n == 0u)
        return false;
    *out = v;
    return true;
}

/// First Memory32Fixed descriptor of the template.
constexpr bool AmlParseCrsMemory32Fixed(const u8* buf, u32 len, u32* out_base, u32* out_size)
{
    detail::CrsItem it{};
    if (out_base == nullptr || out_size == nullptr || !detail::CrsFindFirst(buf, len, 0x86u, &it) || it.len < 9u)
        return false;
    const u8* b = buf + it.body;
    *out_base = detail::CrsU32(b + 1);
    *out_size = detail::CrsU32(b + 5);
    return *out_base != 0u && *out_size != 0u;
}

} // namespace duetos::acpi
