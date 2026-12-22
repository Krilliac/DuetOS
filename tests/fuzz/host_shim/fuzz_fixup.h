// DuetOS fuzz harness helpers: checksum fix-ups for custom mutators.
//
// A parser that verifies a CRC or an additive checksum before it reads
// anything else rejects nearly every mutated input at that gate, so the code
// behind it is never fuzzed. The harnesses that need it define
// LLVMFuzzerCustomMutator, let libFuzzer mutate the bytes, and then repair
// the checksums here. The kernel's check stays as it is and stays exercised:
// each mutator leaves a share of the inputs unrepaired.
//
// Header-only, no state, no allocation. Thread affinity: none.
#pragma once

#include "util/types.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);

namespace fuzzfix
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

inline u32 Be32(const u8* p)
{
    return (u32(p[0]) << 24) | (u32(p[1]) << 16) | (u32(p[2]) << 8) | u32(p[3]);
}
inline void PutBe32(u8* p, u32 v)
{
    p[0] = u8(v >> 24);
    p[1] = u8(v >> 16);
    p[2] = u8(v >> 8);
    p[3] = u8(v);
}
inline u32 Le32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
inline u64 Le64(const u8* p)
{
    return u64(Le32(p)) | (u64(Le32(p + 4)) << 32);
}
inline void PutLe32(u8* p, u32 v)
{
    p[0] = u8(v);
    p[1] = u8(v >> 8);
    p[2] = u8(v >> 16);
    p[3] = u8(v >> 24);
}

// CRC-32 (IEEE, reflected). Its own copy, so a bug in kernel/util/crc32.cpp
// cannot be hidden by a fix-up that shares it.
inline u32 Crc32(const u8* p, usize n)
{
    u32 c = 0xFFFFFFFFu;
    for (usize i = 0; i < n; ++i)
    {
        c ^= p[i];
        for (int k = 0; k < 8; ++k)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

// Make the n bytes at p sum to 0 mod 256 through the byte at `at`.
inline void FixSum8(u8* p, usize n, usize at)
{
    if (at >= n)
        return;
    u8 sum = 0;
    p[at] = 0;
    for (usize i = 0; i < n; ++i)
        sum = u8(sum + p[i]);
    p[at] = u8(0u - sum);
}

// A zlib stream made only of stored blocks: repair LEN/NLEN and the Adler-32
// trailer. Any other stream is left alone.
inline void FixStoredZlib(u8* p, usize n)
{
    if (n < 11)
        return;
    usize off = 2;
    u32 a = 1;
    u32 b = 0;
    for (;;)
    {
        if (off + 5 > n || (p[off] & 0x06u) != 0)
            return;
        const bool last = (p[off] & 1u) != 0;
        usize len = usize(p[off + 1]) | (usize(p[off + 2]) << 8);
        off += 5;
        if (off + 4 > n)
            return;
        if (len > n - 4 - off)
        {
            len = n - 4 - off;
            p[off - 4] = u8(len);
            p[off - 3] = u8(len >> 8);
        }
        p[off - 2] = u8(~p[off - 4]);
        p[off - 1] = u8(~p[off - 3]);
        for (usize i = 0; i < len; ++i)
        {
            a = (a + p[off + i]) % 65521u;
            b = (b + a) % 65521u;
        }
        off += len;
        if (last)
            break;
    }
    PutBe32(p + off, (b << 16) | a);
}

// Repair every chunk CRC of a PNG, and the stored-block zlib stream of a
// stand-alone IDAT / fdAT.
inline void FixPng(u8* p, usize n)
{
    static constexpr u8 kSig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    if (n < 8 + 12 + 13)
        return;
    std::memcpy(p, kSig, 8);
    usize off = 8;
    while (off + 12 <= n)
    {
        const u32 len = Be32(p + off);
        if (len > n - off - 12)
            return;
        if (std::memcmp(p + off + 4, "IDAT", 4) == 0)
            FixStoredZlib(p + off + 8, len);
        else if (std::memcmp(p + off + 4, "fdAT", 4) == 0 && len > 4)
            FixStoredZlib(p + off + 12, len - 4);
        PutBe32(p + off + 8 + len, Crc32(p + off + 4, usize(len) + 4));
        off += 12 + usize(len);
    }
}

} // namespace fuzzfix
