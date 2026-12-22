#pragma once

// aml_bytecode_builder.h -- small helpers that spell AML by hand for host
// tests of the method interpreter and of code that reads ACPI devices.

#include "util/types.h"

#include <cstdio>
#include <initializer_list>
#include <string>
#include <vector>

namespace duetos::aml_test
{

using Bytes = std::vector<u8>;

inline Bytes Cat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}

inline Bytes Seg(const char* seg4)
{
    Bytes v;
    for (u32 i = 0; i < 4u; ++i)
        v.push_back(static_cast<u8>(seg4[i]));
    return v;
}

// Smallest encoding of an integer constant.
inline Bytes Int(u64 v)
{
    if (v <= 1u)
        return {static_cast<u8>(v)};
    if (v <= 0xFFu)
        return {0x0A, static_cast<u8>(v)};
    if (v <= 0xFFFFu)
        return {0x0B, static_cast<u8>(v & 0xFFu), static_cast<u8>(v >> 8u)};
    return {0x0C, static_cast<u8>(v & 0xFFu), static_cast<u8>((v >> 8u) & 0xFFu), static_cast<u8>((v >> 16u) & 0xFFu),
            static_cast<u8>((v >> 24u) & 0xFFu)};
}

inline Bytes Str(const char* s)
{
    Bytes v{0x0D};
    for (; *s != '\0'; ++s)
        v.push_back(static_cast<u8>(*s));
    v.push_back(0);
    return v;
}

// `op` + PkgLength + payload (one- or two-byte PkgLength).
inline Bytes Pkg(u8 op, const Bytes& payload)
{
    Bytes v{op};
    const usize one = payload.size() + 1u;
    if (one <= 0x3Fu)
    {
        v.push_back(static_cast<u8>(one));
    }
    else
    {
        const usize two = payload.size() + 2u;
        v.push_back(static_cast<u8>(0x40u | (two & 0x0Fu)));
        v.push_back(static_cast<u8>((two >> 4u) & 0xFFu));
    }
    v.insert(v.end(), payload.begin(), payload.end());
    return v;
}

inline Bytes Buf(const Bytes& data)
{
    return Pkg(0x11, Cat({Int(data.size()), data}));
}
inline Bytes Name(const char* seg4, const Bytes& value)
{
    return Cat({{0x08}, Seg(seg4), value});
}
inline Bytes Return(const Bytes& v)
{
    return Cat({{0xA4}, v});
}
inline Bytes If(const Bytes& pred, const Bytes& body)
{
    return Pkg(0xA0, Cat({pred, body}));
}
inline Bytes LEqual(const Bytes& a, const Bytes& b)
{
    return Cat({{0x93}, a, b});
}
inline Bytes Store(const Bytes& v, const Bytes& target)
{
    return Cat({{0x70}, v, target});
}

// GUID 3CDFF6F7-4267-4555-AD05-B30A3D8938DE as ToUUID() stores it.
inline Bytes HidI2cUuid()
{
    return {0xF7, 0xF6, 0xDF, 0x3C, 0x67, 0x42, 0x55, 0x45, 0xAD, 0x05, 0xB3, 0x0A, 0x3D, 0x89, 0x38, 0xDE};
}

inline Bytes EndTag()
{
    return {0x79, 0x00};
}

// I2cSerialBusV2 descriptor without an End Tag (ACPI 6.5, 6.4.3.8.2.1).
inline Bytes I2cSerialBus(u16 addr, u32 hz, const char* source, u8 general_flags = 0x02u, u16 type_flags = 0u)
{
    Bytes body{0x02, 0x00, 0x01, general_flags, static_cast<u8>(type_flags & 0xFFu), static_cast<u8>(type_flags >> 8u),
               0x01, 0x06, 0x00};
    for (u32 i = 0; i < 4u; ++i)
        body.push_back(static_cast<u8>((hz >> (i * 8u)) & 0xFFu));
    body.push_back(static_cast<u8>(addr & 0xFFu));
    body.push_back(static_cast<u8>(addr >> 8u));
    for (const char* s = source; *s != '\0'; ++s)
        body.push_back(static_cast<u8>(*s));
    body.push_back(0);
    Bytes out{0x8E, static_cast<u8>(body.size() & 0xFFu), static_cast<u8>(body.size() >> 8u)};
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

// Extended Interrupt descriptor (level, active low, exclusive) for one GSI.
inline Bytes ExtInterrupt(u32 gsi)
{
    return {0x89, 0x06, 0x00, 0x05, 0x01, static_cast<u8>(gsi & 0xFFu), static_cast<u8>((gsi >> 8u) & 0xFFu), 0x00,
            0x00};
}

inline Bytes Memory32Fixed(u32 base, u32 size)
{
    Bytes v{0x86, 0x09, 0x00, 0x01};
    for (u32 i = 0; i < 4u; ++i)
        v.push_back(static_cast<u8>((base >> (i * 8u)) & 0xFFu));
    for (u32 i = 0; i < 4u; ++i)
        v.push_back(static_cast<u8>((size >> (i * 8u)) & 0xFFu));
    return v;
}

} // namespace duetos::aml_test
