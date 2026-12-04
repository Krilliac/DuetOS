#pragma once

// DuetOS — DIB <-> off-screen-surface transfer.
//
// WHAT
//   The two syscalls that move pixel DATA (as opposed to draw
//   commands) between a ring-3 PE and a kernel-owned GDI bitmap:
//   SYS_GDI_SET_DIBITS and SYS_GDI_GET_DIBITS. Between them they back
//   gdi32!CreateBitmap, !CreateDIBitmap, !SetDIBits, !GetDIBits and
//   the flush half of !CreateDIBSection.
//
// WHY A SEPARATE TU
//   gdi_objects.cpp is already the handle registry plus ~25 draw
//   entry points. Device-independent-bitmap format conversion is a
//   different job -- row padding, bit depth, and the bottom-up /
//   top-down origin -- and it is the one part of the GDI surface that
//   reads a guest buffer whose size the guest itself describes.
//
// THE SHAPE OF THE RISK
//   A PE hands us a pointer, a width, a signed height, a bit depth,
//   and a byte count, and asks us to interpret them together. Every
//   one of those is attacker-chosen, and they interact: the byte
//   count that makes a 32bpp buffer safe leaves a 24bpp read of the
//   same rectangle four bytes short on the last row. All the
//   arithmetic therefore goes through gdi_surface_math.h, which is
//   hosted-tested, and the transfer walks ONE row at a time with a
//   bounded staging buffer rather than mapping the guest range.
//
// Context: kernel, process context (CopyFromUser / CopyToUser may
// fault). Not callable from IRQ.

#include "arch/x86_64/traps.h"
#include "util/types.h"

namespace duetos::subsystems::win32
{

// Syscall `r8` format word for SYS_GDI_SET_DIBITS / SYS_GDI_GET_DIBITS:
//   bits 0..15  = bit depth (16, 24, or 32)
//   bit  16     = kDibFormatRgb565Flag (valid ONLY when bpp == 16; selects
//                 BI_BITFIELDS R5-G6-B5 instead of BI_RGB X1-R5-G5-B5)
//   bits 17..31 = reserved, must be zero (fail closed on unknown flags).
inline constexpr u32 kDibFormatBppMask = 0xFFFFu;
inline constexpr u32 kDibFormatRgb565Flag = 0x10000u;
inline constexpr u32 kDibFormatValidFlags = kDibFormatRgb565Flag;

inline constexpr u32 kDibMask565R = 0x0000F800u;
inline constexpr u32 kDibMask565G = 0x000007E0u;
inline constexpr u32 kDibMask565B = 0x0000001Fu;

struct DibPixelFormat
{
    u32 bpp;
    bool rgb565;
};

/// Decode and validate the raw `r8` format word from SYS_GDI_*_DIBITS.
/// Rejects unknown upper bits, unsupported bit depths, or `kDibFormatRgb565Flag`
/// set on non-16bpp formats.
constexpr bool DibDecodeFormatWord(u64 raw_r8, DibPixelFormat* out)
{
    if (out == nullptr || (raw_r8 >> 32) != 0u)
        return false;
    const u32 word = static_cast<u32>(raw_r8);
    const u32 flags = word & ~kDibFormatBppMask;
    if ((flags & ~kDibFormatValidFlags) != 0u)
        return false;
    const u32 bpp = word & kDibFormatBppMask;
    if (bpp != 16u && bpp != 24u && bpp != 32u)
        return false;
    const bool rgb565 = (flags & kDibFormatRgb565Flag) != 0u;
    if (rgb565 && bpp != 16u)
        return false;
    out->bpp = bpp;
    out->rgb565 = rgb565;
    return true;
}

/// Unpack one 16bpp BI_RGB (X1-R5-G5-B5) pixel to 0x00RRGGBB with high-bit
/// replication so 0x1F maps to 0xFF.
constexpr u32 DibUnpackRgb555(u16 v)
{
    const u32 r5 = (static_cast<u32>(v) >> 10) & 0x1Fu;
    const u32 g5 = (static_cast<u32>(v) >> 5) & 0x1Fu;
    const u32 b5 = static_cast<u32>(v) & 0x1Fu;
    const u32 r = (r5 << 3) | (r5 >> 2);
    const u32 g = (g5 << 3) | (g5 >> 2);
    const u32 b = (b5 << 3) | (b5 >> 2);
    return (r << 16) | (g << 8) | b;
}

/// Pack one 0x00RRGGBB pixel to 16bpp BI_RGB (X1-R5-G5-B5).
constexpr u16 DibPackRgb555(u32 rgb)
{
    const u32 r5 = ((rgb >> 16) & 0xFFu) >> 3;
    const u32 g5 = ((rgb >> 8) & 0xFFu) >> 3;
    const u32 b5 = (rgb & 0xFFu) >> 3;
    return static_cast<u16>((r5 << 10) | (g5 << 5) | b5);
}

/// Unpack one 16bpp BI_BITFIELDS (R5-G6-B5: 0xF800 / 0x07E0 / 0x001F) pixel to
/// 0x00RRGGBB with high-bit replication so 0xFFFF maps to 0x00FFFFFF.
constexpr u32 DibUnpackRgb565(u16 v)
{
    const u32 r5 = (static_cast<u32>(v) >> 11) & 0x1Fu;
    const u32 g6 = (static_cast<u32>(v) >> 5) & 0x3Fu;
    const u32 b5 = static_cast<u32>(v) & 0x1Fu;
    const u32 r = (r5 << 3) | (r5 >> 2);
    const u32 g = (g6 << 2) | (g6 >> 4);
    const u32 b = (b5 << 3) | (b5 >> 2);
    return (r << 16) | (g << 8) | b;
}

/// Pack one 0x00RRGGBB pixel to 16bpp BI_BITFIELDS (R5-G6-B5).
constexpr u16 DibPackRgb565(u32 rgb)
{
    const u32 r5 = ((rgb >> 16) & 0xFFu) >> 3;
    const u32 g6 = ((rgb >> 8) & 0xFFu) >> 2;
    const u32 b5 = (rgb & 0xFFu) >> 3;
    return static_cast<u16>((r5 << 11) | (g6 << 5) | b5);
}

/// Unpack one DIB scanline (`count` pixels) into 0x00RRGGBB surface pixels.
inline void DibUnpackRow(const u8* src, u32* dst, u32 count, u32 bpp, bool rgb565)
{
    if (bpp == 32u)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            const u32 b = src[i * 4u + 0u];
            const u32 g = src[i * 4u + 1u];
            const u32 r = src[i * 4u + 2u];
            dst[i] = (r << 16) | (g << 8) | b;
        }
        return;
    }
    if (bpp == 24u)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            const u32 b = src[i * 3u + 0u];
            const u32 g = src[i * 3u + 1u];
            const u32 r = src[i * 3u + 2u];
            dst[i] = (r << 16) | (g << 8) | b;
        }
        return;
    }
    if (rgb565)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            const u16 v =
                static_cast<u16>(static_cast<u32>(src[i * 2u + 0u]) | (static_cast<u32>(src[i * 2u + 1u]) << 8));
            dst[i] = DibUnpackRgb565(v);
        }
        return;
    }
    for (u32 i = 0u; i < count; ++i)
    {
        const u16 v = static_cast<u16>(static_cast<u32>(src[i * 2u + 0u]) | (static_cast<u32>(src[i * 2u + 1u]) << 8));
        dst[i] = DibUnpackRgb555(v);
    }
}

/// Pack `count` 0x00RRGGBB surface pixels into one DIB scanline.
inline void DibPackRow(const u32* src, u8* dst, u32 count, u32 bpp, bool rgb565)
{
    if (bpp == 32u)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            const u32 v = src[i];
            dst[i * 4u + 0u] = static_cast<u8>(v & 0xFFu);
            dst[i * 4u + 1u] = static_cast<u8>((v >> 8) & 0xFFu);
            dst[i * 4u + 2u] = static_cast<u8>((v >> 16) & 0xFFu);
            dst[i * 4u + 3u] = 0xFFu;
        }
        return;
    }
    if (bpp == 24u)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            const u32 v = src[i];
            dst[i * 3u + 0u] = static_cast<u8>(v & 0xFFu);
            dst[i * 3u + 1u] = static_cast<u8>((v >> 8) & 0xFFu);
            dst[i * 3u + 2u] = static_cast<u8>((v >> 16) & 0xFFu);
        }
        return;
    }
    if (rgb565)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            const u16 packed = DibPackRgb565(src[i]);
            dst[i * 2u + 0u] = static_cast<u8>(packed & 0xFFu);
            dst[i * 2u + 1u] = static_cast<u8>((packed >> 8) & 0xFFu);
        }
        return;
    }
    for (u32 i = 0u; i < count; ++i)
    {
        const u16 packed = DibPackRgb555(src[i]);
        dst[i * 2u + 0u] = static_cast<u8>(packed & 0xFFu);
        dst[i * 2u + 1u] = static_cast<u8>((packed >> 8) & 0xFFu);
    }
}

// Syscall dispatchers.
void DoGdiSetDiBits(arch::TrapFrame* frame);
void DoGdiGetDiBits(arch::TrapFrame* frame);

} // namespace duetos::subsystems::win32
