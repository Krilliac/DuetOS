#pragma once

#include "util/types.h"

/*
 * DuetOS - 802.11 CCMP / GCMP header (IEEE 802.11-2020 12.5.3.2 / 12.5.5.2);
 * the 8-byte layout is identical for both ciphers.
 *   [0]=PN0 [1]=PN1 [2]=Rsvd(0) [3]=KeyId byte [4]=PN2 [5]=PN3 [6]=PN4 [7]=PN5
 * KeyId byte: bit5 ExtIV=1, bits6..7 = key id (always 0 for the pairwise key).
 */

namespace duetos::net::wireless
{

inline constexpr u32 kExtIvHeaderBytes = 8;
inline constexpr u8 kExtIvKeyIdByte = 0x20;
inline constexpr u64 kExtIvPnMax = 0xFFFFFFFFFFFFULL;

inline void WriteExtIvHeader(u8* h, u64 pn)
{
    h[0] = static_cast<u8>(pn & 0xFF);
    h[1] = static_cast<u8>((pn >> 8) & 0xFF);
    h[2] = 0x00;
    h[3] = kExtIvKeyIdByte;
    h[4] = static_cast<u8>((pn >> 16) & 0xFF);
    h[5] = static_cast<u8>((pn >> 24) & 0xFF);
    h[6] = static_cast<u8>((pn >> 32) & 0xFF);
    h[7] = static_cast<u8>((pn >> 40) & 0xFF);
}

inline u64 ReadExtIvPn(const u8* h)
{
    return static_cast<u64>(h[0]) | (static_cast<u64>(h[1]) << 8) | (static_cast<u64>(h[4]) << 16) |
           (static_cast<u64>(h[5]) << 24) | (static_cast<u64>(h[6]) << 32) | (static_cast<u64>(h[7]) << 40);
}

} // namespace duetos::net::wireless
