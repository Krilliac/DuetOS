#pragma once

#include "util/types.h"

/*
 * Little-endian and byte helpers shared by security/seal_key.cpp and
 * security/seal_store.cpp only. Not an API; include nowhere else.
 */

namespace duetos::security::seal::seal_internal
{

inline constexpr u32 kNonceBytes = 12;

inline void PutU16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
}

inline void PutU32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}

inline void PutU64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}

inline u16 GetU16(const u8* p)
{
    return static_cast<u16>(u16(p[0]) | (u16(p[1]) << 8));
}

inline u32 GetU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

inline u64 GetU64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= u64(p[i]) << (8 * i);
    return v;
}

inline void Copy(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

inline void Zero(u8* dst, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = 0;
}

} // namespace duetos::security::seal::seal_internal
