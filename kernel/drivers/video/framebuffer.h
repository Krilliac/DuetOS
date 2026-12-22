#pragma once

#include "util/types.h"

/*
 * DuetOS — linear framebuffer driver, v0.
 *
 * First direct-to-pixel graphics primitive in the tree. Consumes the
 * Multiboot2 framebuffer tag (type 8) GRUB hands over on boot, maps
 * the linear framebuffer into the kernel MMIO arena, and exposes the
 * minimum ops every higher-level surface (console font rasterizer,
 * splash screen, compositor later) will need:
 *
 *   - `FramebufferInit(multiboot_info_phys)` — parses tag, validates
 *     "direct RGB" shape, MapMmios the pixel buffer. Safe to call
 *     when no tag is present: leaves the driver `Available() == false`
 *     and returns silently.
 *   - `FramebufferClear(rgb)` / `FramebufferFillRect(x, y, w, h, rgb)` /
 *     `FramebufferPutPixel(x, y, rgb)` — the classic trio; all
 *     coordinate-clipped, no panics on out-of-range.
 *   - Accessors for info the console layer needs (width in pixels,
 *     height in pixels, pitch in bytes).
 *
 * Scope limits that will be fixed in later commits:
 *   - Assumes BPP = 32 (8:8:8:8 with one reserved byte). Some real
 *     VBE modes hand back 24-bit packed, and EFI GOP sometimes
 *     reports 15 or 16 bit. Unsupported depths log + disable the
 *     driver rather than guessing.
 *   - Assumes the firmware placed red/green/blue in the classic
 *     A=24 / R=16 / G=8 / B=0 arrangement (QEMU std-vga, BGA, most
 *     Intel iGPUs). Different masks will render with swapped colour
 *     channels — visible but functional, and fixable by reading the
 *     colour-info trailer once a real machine forces the issue.
 *   - No back buffer / no double buffering. Every draw lands in the
 *     live framebuffer. Fine for boot splash + kernel panic display;
 *     the compositor will install its own off-screen buffer chain.
 *   - No dirty-rect tracking. Redraws are full-rect. The cost is
 *     a handful of MB/s at 1024x768x32, well inside the PCIe budget
 *     for the devices we care about.
 *   - No cursor / blinking text / scrolling. Those land with the
 *     framebuffer console on top of this driver.
 *
 * Context: kernel. Init runs once AFTER `PagingInit` (uses MapMmio)
 * and BEFORE any subsystem wants to draw. Drawing is IRQ-safe in
 * principle (writes to MMIO), but drawing from an IRQ handler on
 * a slow framebuffer will cause visible scheduling jitter; keep
 * draw calls in task context unless the panic path specifically
 * needs them.
 */

namespace duetos::drivers::video
{

struct FramebufferInfo
{
    void* virt; // kernel-virtual pointer into the MMIO arena
    u64 phys;   // physical base the firmware handed us
    u32 width;  // pixels
    u32 height; // pixels
    u32 pitch;  // bytes per scanline (>= width * bytes_per_pixel)
    u8 bpp;     // bits per pixel (32 or 24-bit packed fallback)
    u8 _pad[3];
};

// ---------------------------------------------------------------------------
// Color-channel packing, >4 GiB geometry validation, PAT WC math, and HiDPI
// scaling — pure constexpr helpers shared by framebuffer.cpp and host tests.
// ---------------------------------------------------------------------------

struct FramebufferColorLayout
{
    u8 bpp;
    u8 red_pos;
    u8 red_size;
    u8 green_pos;
    u8 green_size;
    u8 blue_pos;
    u8 blue_size;
    bool is_native_bgrx;
};

constexpr FramebufferColorLayout FramebufferDefaultBgrxLayout()
{
    return {32U, 16U, 8U, 8U, 8U, 0U, 8U, true};
}

constexpr FramebufferColorLayout FramebufferRgbxLayout()
{
    return {32U, 0U, 8U, 8U, 8U, 16U, 8U, false};
}

constexpr bool FramebufferColorLayoutValid(const FramebufferColorLayout& layout)
{
    if (layout.bpp != 32U && layout.bpp != 24U)
    {
        return false;
    }
    if (layout.red_size == 0U || layout.green_size == 0U || layout.blue_size == 0U)
    {
        return false;
    }
    if (layout.red_size > 16U || layout.green_size > 16U || layout.blue_size > 16U)
    {
        return false;
    }
    const u32 bpp32 = static_cast<u32>(layout.bpp);
    if (static_cast<u32>(layout.red_pos) + static_cast<u32>(layout.red_size) > bpp32 ||
        static_cast<u32>(layout.green_pos) + static_cast<u32>(layout.green_size) > bpp32 ||
        static_cast<u32>(layout.blue_pos) + static_cast<u32>(layout.blue_size) > bpp32)
    {
        return false;
    }
    const u64 r_mask = ((1ULL << layout.red_size) - 1ULL) << layout.red_pos;
    const u64 g_mask = ((1ULL << layout.green_size) - 1ULL) << layout.green_pos;
    const u64 b_mask = ((1ULL << layout.blue_size) - 1ULL) << layout.blue_pos;
    if ((r_mask & g_mask) != 0ULL || (r_mask & b_mask) != 0ULL || (g_mask & b_mask) != 0ULL)
    {
        return false;
    }
    return true;
}

constexpr FramebufferColorLayout FramebufferMakeColorLayout(u8 bpp, u8 red_pos, u8 red_size, u8 green_pos,
                                                            u8 green_size, u8 blue_pos, u8 blue_size)
{
    if (red_size == 0U && green_size == 0U && blue_size == 0U)
    {
        if (bpp == 24U)
        {
            return {24U, 16U, 8U, 8U, 8U, 0U, 8U, false};
        }
        return FramebufferDefaultBgrxLayout();
    }
    const bool native_bgrx = (bpp == 32U && red_pos == 16U && red_size == 8U && green_pos == 8U && green_size == 8U &&
                              blue_pos == 0U && blue_size == 8U);
    return {bpp, red_pos, red_size, green_pos, green_size, blue_pos, blue_size, native_bgrx};
}

namespace detail
{

constexpr u32 ScaleChannel8ToBits(u32 ch8, u8 bits)
{
    if (bits == 8U)
    {
        return ch8 & 0xFFU;
    }
    if (bits == 0U || bits > 16U)
    {
        return 0U;
    }
    if (bits < 8U)
    {
        return (ch8 & 0xFFU) >> (8U - static_cast<u32>(bits));
    }
    const u32 extra = static_cast<u32>(bits - 8U);
    const u32 c = ch8 & 0xFFU;
    return (c << extra) | (c >> (8U - extra));
}

constexpr u32 ScaleChannelBitsTo8(u32 raw, u8 bits)
{
    if (bits == 8U)
    {
        return raw & 0xFFU;
    }
    if (bits == 0U || bits > 16U)
    {
        return 0U;
    }
    if (bits > 8U)
    {
        return (raw >> (static_cast<u32>(bits) - 8U)) & 0xFFU;
    }
    const u32 mask = (1U << static_cast<u32>(bits)) - 1U;
    const u32 v = raw & mask;
    u32 out = v << (8U - static_cast<u32>(bits));
    u32 fill_shift = static_cast<u32>(bits);
    while (fill_shift < 8U)
    {
        out |= out >> fill_shift;
        fill_shift <<= 1;
    }
    return out & 0xFFU;
}

} // namespace detail

/// Pack canonical DuetOS `0xAARRGGBB` / `0x00RRGGBB` into the hardware pixel
/// word described by `layout` (BGRA/BGRX, RGBA/RGBX, 24-bit packed, or
/// arbitrary 32-bit RGB channel masks).
constexpr u32 FramebufferPackColor(u32 argb8888, const FramebufferColorLayout& layout)
{
    if (layout.is_native_bgrx)
    {
        return argb8888 & 0x00FFFFFFU;
    }
    if (!FramebufferColorLayoutValid(layout))
    {
        return argb8888 & 0x00FFFFFFU;
    }
    const u32 r = detail::ScaleChannel8ToBits((argb8888 >> 16) & 0xFFU, layout.red_size);
    const u32 g = detail::ScaleChannel8ToBits((argb8888 >> 8) & 0xFFU, layout.green_size);
    const u32 b = detail::ScaleChannel8ToBits(argb8888 & 0xFFU, layout.blue_size);
    return (r << layout.red_pos) | (g << layout.green_pos) | (b << layout.blue_pos);
}

/// Unpack a raw hardware pixel word described by `layout` back to canonical
/// `0x00RRGGBB`.
constexpr u32 FramebufferUnpackColor(u32 packed, const FramebufferColorLayout& layout)
{
    if (layout.is_native_bgrx)
    {
        return packed & 0x00FFFFFFU;
    }
    if (!FramebufferColorLayoutValid(layout))
    {
        return packed & 0x00FFFFFFU;
    }
    const u32 r_mask = static_cast<u32>((1ULL << layout.red_size) - 1ULL);
    const u32 g_mask = static_cast<u32>((1ULL << layout.green_size) - 1ULL);
    const u32 b_mask = static_cast<u32>((1ULL << layout.blue_size) - 1ULL);
    const u32 r = detail::ScaleChannelBitsTo8((packed >> layout.red_pos) & r_mask, layout.red_size);
    const u32 g = detail::ScaleChannelBitsTo8((packed >> layout.green_pos) & g_mask, layout.green_size);
    const u32 b = detail::ScaleChannelBitsTo8((packed >> layout.blue_pos) & b_mask, layout.blue_size);
    return (r << 16) | (g << 8) | b;
}

inline constexpr u64 kFramebufferMaxBytes = 256ULL * 1024ULL * 1024ULL;
inline constexpr u64 kFramebufferMaxPhysAddr = 0x000FFFFFFFFFFFFFULL; // 52-bit PA ceiling

struct FramebufferGeometryValidation
{
    bool valid;
    u64 total_bytes;
    u32 bytes_per_pixel;
    bool above_4gib;
};

/// Overflow-safe validation of firmware framebuffer geometry and 64-bit
/// physical base (supports >4 GiB 64-bit BARs up to 52-bit PA).
constexpr FramebufferGeometryValidation ValidateFramebufferGeometry(u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    FramebufferGeometryValidation res{};
    if (phys == 0ULL || width == 0U || height == 0U || (bpp != 32U && bpp != 24U))
    {
        return res;
    }
    const u32 bytes_per_pixel = static_cast<u32>(bpp / 8U);
    const u64 min_pitch = static_cast<u64>(width) * static_cast<u64>(bytes_per_pixel);
    if (static_cast<u64>(pitch) < min_pitch)
    {
        return res;
    }
    if (bpp == 32U && (pitch & 3U) != 0U)
    {
        return res;
    }
    if (static_cast<u64>(pitch) > (~0ULL / static_cast<u64>(height)))
    {
        return res;
    }
    const u64 total_bytes = static_cast<u64>(pitch) * static_cast<u64>(height);
    if (total_bytes == 0ULL || total_bytes > kFramebufferMaxBytes)
    {
        return res;
    }
    if (total_bytes > (~0ULL - phys))
    {
        return res;
    }
    const u64 phys_end = phys + total_bytes;
    if (phys_end > kFramebufferMaxPhysAddr + 1ULL)
    {
        return res;
    }

    res.valid = true;
    res.total_bytes = total_bytes;
    res.bytes_per_pixel = bytes_per_pixel;
    res.above_4gib = (phys >= 0x100000000ULL) || (phys_end > 0x100000000ULL);
    return res;
}

// x86_64 PAT (Page Attribute Table) Write-Combining helpers.
inline constexpr u32 kMsrIa32Pat = 0x277U;
inline constexpr u8 kPatTypeUc = 0x00U;
inline constexpr u8 kPatTypeWc = 0x01U;
inline constexpr u8 kPatTypeWt = 0x04U;
inline constexpr u8 kPatTypeWp = 0x05U;
inline constexpr u8 kPatTypeWb = 0x06U;
inline constexpr u8 kPatTypeUcMinus = 0x07U;
// PA6 (PAT=1, PCD=1, PWT=0) resets to UC- (0x07) architecturally, so any CPU
// without the WC entry falls back safely to UC- rather than WB. APs load it
// during bring-up (arch/x86_64/pat.h).
inline constexpr u8 kPatWcSlotIndex = 6U;

constexpr u64 PatEncodeSlot(u64 pat_msr, u8 slot, u8 mem_type)
{
    if (slot >= 8U)
    {
        return pat_msr;
    }
    const u64 shift = static_cast<u64>(slot) * 8ULL;
    const u64 mask = ~(0xFFULL << shift);
    return (pat_msr & mask) | (static_cast<u64>(mem_type) << shift);
}

constexpr u8 PatDecodeSlot(u64 pat_msr, u8 slot)
{
    if (slot >= 8U)
    {
        return 0U;
    }
    return static_cast<u8>((pat_msr >> (static_cast<u64>(slot) * 8ULL)) & 0xFFULL);
}

constexpr u8 PatFindWcSlot(u64 pat_msr)
{
    for (u8 slot = 4U; slot < 8U; ++slot)
    {
        if (PatDecodeSlot(pat_msr, slot) == kPatTypeWc)
        {
            return slot;
        }
    }
    for (u8 slot = 1U; slot < 4U; ++slot)
    {
        if (PatDecodeSlot(pat_msr, slot) == kPatTypeWc)
        {
            return slot;
        }
    }
    return 0xFFU;
}

constexpr u64 PatSlotToPteFlags4K(u8 slot)
{
    constexpr u64 kPwt = 1ULL << 3;
    constexpr u64 kPcd = 1ULL << 4;
    constexpr u64 kPat = 1ULL << 7;
    u64 flags = 0ULL;
    if ((slot & 1U) != 0U)
    {
        flags |= kPwt;
    }
    if ((slot & 2U) != 0U)
    {
        flags |= kPcd;
    }
    if ((slot & 4U) != 0U)
    {
        flags |= kPat;
    }
    return flags;
}

// HiDPI integer UI scale threshold.
inline constexpr u32 kFramebufferHiDpiWidthThreshold = 2200U;

/// Pure HiDPI integer UI scale factor: 1 for < 2200 px wide, 2 for >= 2200 px
/// wide (e.g. 2560x1440 / 3840x2160 4K panels).
constexpr u32 FramebufferComputeDpiScale(u32 width)
{
    return (width >= kFramebufferHiDpiWidthThreshold) ? 2U : 1U;
}

// ---------------------------------------------------------------------------
// Pure integer subpixel anti-aliasing coverage math (zero FPU, constexpr).
//
// Shared by `framebuffer.cpp`, `shadow.cpp`, `desktop_icons.cpp`, and hosted
// unit tests (`tests/host/test_shadow_atlas.cpp`). All corner-radius math uses
// `r1 = radius - 1` so solid interiors match `RoundedCornerRowInset` in
// `backdrop_blur.h` bit-for-bit with a smooth 1-pixel alpha-blended AA fringe.
// ---------------------------------------------------------------------------

/// Exact integer floor square root of a 64-bit unsigned value (zero FPU).
constexpr u32 AaIsqrtU64(u64 v)
{
    if (v == 0ULL)
    {
        return 0U;
    }
    u64 res = 0ULL;
    u64 bit = 1ULL << 62;
    while (bit > v)
    {
        bit >>= 2;
    }
    while (bit != 0ULL)
    {
        if (v >= res + bit)
        {
            v -= res + bit;
            res = (res >> 1) + bit;
        }
        else
        {
            res >>= 1;
        }
        bit >>= 2;
    }
    return static_cast<u32>(res);
}

/// Coverage (0..255) for a filled rounded-rect corner pixel at offset `(dx, dy)`
/// from the outer corner (`0 <= dx <= r1`, `0 <= dy <= r1`, where `r1 = radius - 1`).
/// Pixels with `vx^2 + vy^2 <= r1^2` return 255 (exact match with
/// `RoundedCornerRowInset`), pixels with `d >= r1 + 1` return 0, and pixels in
/// the 1-px outer fringe `(r1, r1 + 1)` ramp smoothly from 255 to 0.
constexpr u8 AaRoundFillCoverage(u32 dx, u32 dy, u32 r1)
{
    if (r1 == 0U || dx >= r1 || dy >= r1)
    {
        return 255U;
    }
    const u64 vx = static_cast<u64>(r1 - dx);
    const u64 vy = static_cast<u64>(r1 - dy);
    const u64 d2 = vx * vx + vy * vy;
    const u64 r1_sq = static_cast<u64>(r1) * static_cast<u64>(r1);
    if (d2 <= r1_sq)
    {
        return 255U;
    }
    const u64 r_out = static_cast<u64>(r1) + 1ULL;
    if (d2 >= r_out * r_out)
    {
        return 0U;
    }
    const u32 d_q8 = AaIsqrtU64(d2 << 16);
    const u32 out_q8 = static_cast<u32>(r_out) << 8;
    if (d_q8 >= out_q8)
    {
        return 0U;
    }
    const u32 cov = ((out_q8 - d_q8) * 255U + 128U) >> 8;
    return static_cast<u8>((cov > 255U) ? 255U : cov);
}

/// Coverage (0..255) for a 1-px anti-aliased rounded-rect corner outline
/// centered on radius `r1 = radius - 1` (`0 <= dx <= r1`, `0 <= dy <= r1`).
/// Joins straight 1-px edges at `dx == 0, dy == r1` and `dx == r1, dy == 0`
/// with coverage 255 and ramps smoothly across `(r1 - 1, r1 + 1)`.
constexpr u8 AaRoundStrokeCoverage(u32 dx, u32 dy, u32 r1)
{
    if (r1 == 0U)
    {
        return (dx == 0U || dy == 0U) ? 255U : 0U;
    }
    if (dx > r1 || dy > r1)
    {
        return 0U;
    }
    const u64 vx = static_cast<u64>(r1 - dx);
    const u64 vy = static_cast<u64>(r1 - dy);
    const u64 d2 = vx * vx + vy * vy;
    const u64 r_out = static_cast<u64>(r1) + 1ULL;
    if (d2 >= r_out * r_out)
    {
        return 0U;
    }
    if (r1 > 1U)
    {
        const u64 r_in = static_cast<u64>(r1 - 1U);
        if (d2 <= r_in * r_in)
        {
            return 0U;
        }
    }
    const u32 d_q8 = AaIsqrtU64(d2 << 16);
    const u32 r1_q8 = r1 << 8;
    const u32 ad_q8 = (d_q8 >= r1_q8) ? (d_q8 - r1_q8) : (r1_q8 - d_q8);
    if (ad_q8 >= 256U)
    {
        return 0U;
    }
    const u32 cov = ((256U - ad_q8) * 255U + 128U) >> 8;
    return static_cast<u8>((cov > 255U) ? 255U : cov);
}

/// Coverage (0..255) for a 1-px anti-aliased circle outline of integer `radius`
/// at offset `(abs_dx, abs_dy)` from the circle centre.
constexpr u8 AaCircleStrokeCoverage(u32 abs_dx, u32 abs_dy, u32 radius)
{
    if (radius == 0U)
    {
        return (abs_dx == 0U && abs_dy == 0U) ? 255U : 0U;
    }
    const u64 d2 =
        static_cast<u64>(abs_dx) * static_cast<u64>(abs_dx) + static_cast<u64>(abs_dy) * static_cast<u64>(abs_dy);
    const u64 r_out = static_cast<u64>(radius) + 1ULL;
    if (d2 >= r_out * r_out)
    {
        return 0U;
    }
    if (radius > 1U)
    {
        const u64 r_in = static_cast<u64>(radius - 1U);
        if (d2 <= r_in * r_in)
        {
            return 0U;
        }
    }
    const u32 d_q8 = AaIsqrtU64(d2 << 16);
    const u32 r_q8 = radius << 8;
    const u32 ad_q8 = (d_q8 >= r_q8) ? (d_q8 - r_q8) : (r_q8 - d_q8);
    if (ad_q8 >= 256U)
    {
        return 0U;
    }
    const u32 cov = ((256U - ad_q8) * 255U + 128U) >> 8;
    return static_cast<u8>((cov > 255U) ? 255U : cov);
}

/// Coverage (0..255) for a filled anti-aliased circle of integer `radius` at
/// offset `(abs_dx, abs_dy)` from the circle centre. Interior `d <= radius - 0.5`
/// returns 255; outer fringe `(radius - 0.5, radius + 0.5)` ramps smoothly to 0.
constexpr u8 AaCircleFillCoverage(u32 abs_dx, u32 abs_dy, u32 radius)
{
    if (radius == 0U)
    {
        return (abs_dx == 0U && abs_dy == 0U) ? 255U : 0U;
    }
    const u64 d2 =
        static_cast<u64>(abs_dx) * static_cast<u64>(abs_dx) + static_cast<u64>(abs_dy) * static_cast<u64>(abs_dy);
    const u64 r_out = static_cast<u64>(radius) + 1ULL;
    if (d2 >= r_out * r_out)
    {
        return 0U;
    }
    if (radius > 1U)
    {
        const u64 r_in = static_cast<u64>(radius - 1U);
        if (d2 <= r_in * r_in)
        {
            return 255U;
        }
    }
    const u32 d_q8 = AaIsqrtU64(d2 << 16);
    const u32 inner_q8 = (radius << 8) - 128U;
    const u32 outer_q8 = (radius << 8) + 128U;
    if (d_q8 <= inner_q8)
    {
        return 255U;
    }
    if (d_q8 >= outer_q8)
    {
        return 0U;
    }
    const u32 cov = ((outer_q8 - d_q8) * 255U + 128U) >> 8;
    return static_cast<u8>((cov > 255U) ? 255U : cov);
}

/// Axis-aligned dirty-rect that pixel-write primitives accumulate
/// during a compose pass. The compose-end blit and the virtio-gpu
/// present hook consult this so they only touch the changed pixels
/// instead of the whole surface.
///
/// `valid == false` means "no pixels written this frame" — the
/// hook short-circuits. Otherwise the rect is already clipped to
/// the framebuffer bounds.
///
/// The union math lives in `Extend` so the framebuffer driver and
/// the host unit test (`tests/host/test_damage_rect.cpp`) share
/// one canonical implementation. `Extend` is `constexpr` + has no
/// kernel dependencies — the only thing it touches is its own
/// fields.
struct DamageRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
    bool valid;

    /// Extend this rect to cover `(rx, ry, rw, rh)`. The added
    /// rect is treated as exclusive (right edge is `rx + rw`,
    /// bottom edge is `ry + rh`). No-op on zero `rw` or `rh`. The
    /// first non-empty `Extend` after a `Reset` (or on a default-
    /// constructed `DamageRect`) populates the union; subsequent
    /// calls grow it monotonically.
    ///
    /// Caller is responsible for keeping `rx + rw` and `ry + rh`
    /// within `u32` range — the framebuffer driver clips to the
    /// surface bounds before calling this so the addition can't
    /// overflow.
    constexpr void Extend(u32 rx, u32 ry, u32 rw, u32 rh)
    {
        if (rw == 0 || rh == 0)
            return;
        const u32 rx1 = rx + rw;
        const u32 ry1 = ry + rh;
        if (!valid)
        {
            x = rx;
            y = ry;
            w = rw;
            h = rh;
            valid = true;
            return;
        }
        const u32 x1 = x + w;
        const u32 y1 = y + h;
        const u32 nx0 = (rx < x) ? rx : x;
        const u32 ny0 = (ry < y) ? ry : y;
        const u32 nx1 = (rx1 > x1) ? rx1 : x1;
        const u32 ny1 = (ry1 > y1) ? ry1 : y1;
        x = nx0;
        y = ny0;
        w = nx1 - nx0;
        h = ny1 - ny0;
    }

    /// Drop the union. After this, `Extend` rebuilds from scratch.
    constexpr void Reset()
    {
        x = 0;
        y = 0;
        w = 0;
        h = 0;
        valid = false;
    }
};

/// Height of one damage band, in scanlines. The surface is sliced
/// into fixed horizontal bands so vertically-separated changes stay
/// separate rects instead of fusing into one near-fullscreen flush.
constexpr u32 kDamageBandHeight = 64;
/// Band-array capacity — covers surfaces up to 4096 px tall.
constexpr u32 kDamageMaxRects = 64;
/// Above this many dirty bands the present path falls back to a
/// single bbox flush: one large transfer beats dozens of per-band
/// backend round-trips.
constexpr u32 kDamageCoalesceBands = 6;

/// Banded damage accumulator — the multi-rect present path's math.
///
/// `FramebufferEndCompose` feeds this twice per frame: once with each
/// changed scanline span found by the shadow-vs-snapshot content diff,
/// and once with each forced snapshot-invalidation rect (pixels a
/// direct-to-live writer touched, which the diff cannot see). Both
/// sources land in the same band array, so the present hook flushes
/// one tight rect per band that actually changed.
///
/// Why bands: before this split, every changed pixel collapsed into
/// ONE bounding box, so a taskbar clock tick (bottom-right) plus a
/// centred widget repaint fused into a near-fullscreen virtio-gpu
/// `TRANSFER_TO_HOST_2D` every compose — the "D1" flicker.
///
/// Pure math with no kernel dependencies, so the framebuffer driver
/// and the host unit test (`tests/host/test_damage_bands.cpp`) share
/// one implementation — the same contract `DamageRect::Extend` has.
struct DamageBandSet
{
    /// Per-band tight rect. Only the first `Compact()` return value
    /// entries are meaningful to a consumer.
    DamageRect bands[kDamageMaxRects];
    /// Union of everything added since `Reset` — what single-rect
    /// backends, the coalesce fallback, and RenderStats consume.
    DamageRect bbox;
    /// Bands in play for the surface height passed to `Reset`.
    u32 band_count;
    /// A rect reached past `band_count` (surface taller than the band
    /// array covers). Consumers must fall back to a single `bbox`
    /// flush, because the per-band list no longer covers every pixel.
    bool overflow;

    /// Re-arm for a surface `surface_height` scanlines tall. Clears
    /// every band, the union, and the overflow flag.
    constexpr void Reset(u32 surface_height)
    {
        const u32 needed = (surface_height + kDamageBandHeight - 1U) / kDamageBandHeight;
        band_count = (needed < kDamageMaxRects) ? needed : kDamageMaxRects;
        for (u32 i = 0; i < kDamageMaxRects; ++i)
            bands[i].Reset();
        bbox.Reset();
        overflow = false;
    }

    /// Add `(x, y, w, h)` — right/bottom edges exclusive, same as
    /// `DamageRect::Extend`. The rect is sliced at band boundaries and
    /// each covered band is extended by its own slice, so a tall rect
    /// never inflates the bands it only partially crosses. No-op on an
    /// empty rect. The caller clips to the surface first.
    constexpr void Add(u32 x, u32 y, u32 w, u32 h)
    {
        if (w == 0 || h == 0)
            return;
        bbox.Extend(x, y, w, h);
        const u32 y_end = y + h;
        const u32 first = y / kDamageBandHeight;
        const u32 last = (y_end - 1U) / kDamageBandHeight;
        for (u32 b = first; b <= last; ++b)
        {
            if (b >= band_count)
            {
                overflow = true;
                return;
            }
            const u32 band_y0 = b * kDamageBandHeight;
            const u32 band_y1 = band_y0 + kDamageBandHeight;
            const u32 slice_y0 = (y > band_y0) ? y : band_y0;
            const u32 slice_y1 = (y_end < band_y1) ? y_end : band_y1;
            bands[b].Extend(x, slice_y0, w, slice_y1 - slice_y0);
        }
    }

    /// Move the dirty bands to the front of `bands` and return how
    /// many there are. Clears the tail so the call is idempotent —
    /// a second `Compact()` with no intervening `Add` returns the
    /// same count and leaves the same array.
    constexpr u32 Compact()
    {
        u32 dirty = 0;
        for (u32 b = 0; b < band_count; ++b)
        {
            if (!bands[b].valid)
                continue;
            if (b != dirty)
                bands[dirty] = bands[b];
            ++dirty;
        }
        for (u32 b = dirty; b < band_count; ++b)
            bands[b].Reset();
        return dirty;
    }
};

/// Parse the Multiboot2 framebuffer tag from the info struct at
/// `multiboot_info_phys`, validate that it's a direct-RGB 32-bpp
/// linear framebuffer, and MapMmio the pixel buffer. Idempotent:
/// second call is a no-op. If GRUB didn't provide a tag or the tag
/// describes an unsupported mode, logs the reason to the serial
/// console and leaves the driver `Available() == false`. The
/// surface it binds (address, geometry, colour layout) is copied so a
/// later `FramebufferReinit` can bind it again. Boot only: the
/// Multiboot2 info is read through the low identity map.
void FramebufferInit(uptr multiboot_info_phys);

/// Bind the boot surface again from the copy the first
/// FramebufferInit took; it does not read the Multiboot2 info, so it
/// is safe at runtime. Used by the driver fault-domain registry to
/// drive the surface through a teardown + re-init. Leaves the driver
/// disabled when boot found no usable framebuffer. Idempotent until
/// the next `FramebufferTeardown`. The caller holds CompositorLock
/// when a compositor may be running.
void FramebufferReinit();

/// Drop the active framebuffer surface so a subsequent
/// `FramebufferReinit` runs cleanly: clears Available(), zeroes
/// the cached info, drops the present-hook + compose state, and
/// resets the init-once guard. The compose shadow and the presented
/// snapshot are freed, unless a compose is in flight (callers hold
/// CompositorLock, so none is). The MMIO mapping leaks (the arena
/// is a bump allocator); see FramebufferRebind for the same
/// caveat. Idempotent.
void FramebufferTeardown();

/// Free + drop the offscreen compose shadow + presented-frame
/// snapshot buffers so the next `FramebufferBeginCompose` re-allocates
/// them at the CURRENT `FramebufferGet()` geometry. Required after a
/// runtime resolution change (`FramebufferRebindExternal` to a
/// different width/height): the shadow + snapshot are sized to the
/// geometry that was live when compose first ran, and a stale-sized
/// shadow either reads out-of-bounds (new res larger) or mis-blits
/// (new res smaller). No-op while a compose pass is active (the
/// caller must not be mid-frame) and when no shadow exists yet.
/// Returns the freed pages to the frame allocator. `FramebufferTeardown`
/// calls it too, unless a compose is in flight.
void FramebufferDropComposeBuffers();

/// True if init found a usable framebuffer and drawing is permitted.
bool FramebufferAvailable();

/// Snapshot of the live framebuffer parameters. Valid for the whole
/// uptime once Init has returned; framebuffer parameters don't
/// change after boot.
FramebufferInfo FramebufferGet();

/// Active hardware pixel channel layout parsed from Multiboot2 tag 8 (or
/// default BGRX when rebound to a standard 32-bpp software/virtio scanout).
FramebufferColorLayout FramebufferGetColorLayout();

/// Integer UI scale factor for the active framebuffer: 1 when unavailable or
/// width < 2200 px; 2 when width >= 2200 px (4K / HiDPI panels).
u32 FramebufferDpiScale();

/// Safely program x86_64 PAT Write-Combining (WC) on the active MMIO-mapped
/// framebuffer pages. CPUID-gated and fault-recoverable via `ReadMsrSafe` /
/// `WriteMsrSafe`: returns false and leaves the framebuffer safely UC on
/// unsupported CPUs / hypervisors without ever panicking.
bool FramebufferEnableWriteCombining();

/// True iff PAT Write-Combining is currently active on the live framebuffer.
bool FramebufferWriteCombiningEnabled();

/// Fill the entire surface with `rgb` (0x00RRGGBB). No-op if
/// !Available().
void FramebufferClear(u32 rgb);

/// Write one pixel. Out-of-range coordinates silently drop — callers
/// that care are expected to clip up front. No-op if !Available().
void FramebufferPutPixel(u32 x, u32 y, u32 rgb);

/// Read one pixel from the LIVE framebuffer at (x, y). Returns
/// `0` for out-of-range coordinates or `!Available()`. Bypasses
/// the compose shadow buffer — callers that need "what was just
/// written this compose pass" use FramebufferReadComposePixel or
/// finish their pass + EndCompose first.
u32 FramebufferReadPixel(u32 x, u32 y);

/// Read one pixel from the active compose target (`g_shadow_base`
/// while `FramebufferComposeActive()` is true, falling back to the
/// live framebuffer in direct mode). Returns `0` on out-of-range or
/// `!Available()`. Unlike `FramebufferReadPixel`, this sees windows
/// and shadows already painted earlier in the current compose pass.
u32 FramebufferReadComposePixel(u32 x, u32 y);

struct RoundedCornerUnderlay;

/// Apply a bounded integer frosted-glass backdrop blur plus optional
/// straight-alpha tint (`tint_argb`, 0xAARRGGBB) to `[x, x+w) x [y, y+h)`
/// in the RAM compose shadow buffer. When `corner_radius > 1`, preserves
/// pixels outside the four rounded corner arcs.
///
/// Never performs slow MMIO reads: if `!FramebufferComposeActive()`,
/// skips the blur pass, applies only `tint_argb` (if non-zero alpha) via
/// `FramebufferBlendRoundRect`, and returns `false`. Caller holds
/// `CompositorLock()`.
bool FramebufferApplyBackdropBlur(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 passes, u32 tint_argb,
                                  u32 corner_radius = 0u);

/// Snapshot the real underlying compose-shadow pixels outside the four
/// rounded corner arcs of `(x, y, w, h)` into `*out` so they can be
/// restored after a window's chrome and content paint (preserving lower
/// windows, icons, gadgets, and drop shadows instead of bare wallpaper).
/// Returns `false` if compose shadow is inactive or nothing was captured.
bool FramebufferCaptureCornerUnderlay(u32 x, u32 y, u32 w, u32 h, u32 radius, RoundedCornerUnderlay* out);

/// Restore corner underlay pixels previously captured with
/// `FramebufferCaptureCornerUnderlay` back onto the compose shadow and
/// extend frame damage accordingly.
void FramebufferRestoreCornerUnderlay(const RoundedCornerUnderlay& saved);

/// Alpha-blend one pixel using src-over. `argb` is 0xAARRGGBB. The
/// high byte is the source alpha (0..255). Fast paths handle
/// `alpha == 0` (no-op) and `alpha == 0xFF` (opaque write).
/// Out-of-range coordinates silently drop; no-op if !Available().
/// The pixel-write goes through the same compose / direct-MMIO
/// selector as `FramebufferPutPixel`, and the damage rect is
/// extended to cover `(x, y, 1, 1)`.
void FramebufferBlendPixel(u32 x, u32 y, u32 argb);

/// Fill the axis-aligned rect [x, x+w) x [y, y+h) with `rgb`.
/// Clipped to the surface; passing a rect that's entirely off-screen
/// is a silent no-op. No-op if !Available().
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb);

/// Draw the OUTLINE of the rect [x, x+w) x [y, y+h) with
/// `thickness` pixels of border in `rgb`. Interior is untouched.
/// Clipped; no-op on empty dimensions or !Available().
void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32 rgb, u32 thickness);

/// Alpha-blend the rect [x, x+w) x [y, y+h) with `argb`. The
/// high byte of `argb` is the alpha channel (0..255); the lower
/// 24 bits are the source RGB (0xAARRGGBB layout to mirror what
/// callers already construct for `FramebufferFillRect`). The
/// blend is over the current framebuffer pixels using 8-bit
/// straight-alpha "src-over" arithmetic with /255 rounding:
///
///   out = src * alpha + dst * (255 - alpha)   (per channel)
///
/// Fast-paths alpha == 0 (no-op) and alpha == 0xFF (delegates
/// to `FramebufferFillRect`). Clipped; no-op on empty dimensions
/// or !Available().
///
/// Cost: one read + one write per covered pixel. For chrome use
/// (titlebar washes, hover tints, accent bars) the painted
/// surface is small enough that the cost is negligible. Avoid
/// blending the whole framebuffer in a hot loop.
void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb);

/// Alpha-blend a `w × h` ARGB8888 source bitmap onto the live
/// surface at `(x, y)`. `src_rgba` is row-major; `src_pitch_px`
/// is the row stride in PIXELS (= u32 count, not bytes), allowing
/// a clipped subrect of a larger source. The blend is Porter-Duff
/// "src over dst" — pixels with `(src >> 24) & 0xFF == 0` are
/// skipped entirely (the sparse-atlas fast path the soft-shadow
/// renderer relies on). Returns the count of pixels actually
/// blended (non-zero alpha after clipping); 0 on no-op.
///
/// Routes through the compose shadow when active, matching
/// `FramebufferBlendFill`. Clipped to the surface; an entirely
/// off-screen rect fires `KBP_PROBE(kBlendRangeOob)` and returns 0.
///
/// No-op if `!Available()` or `src_rgba == nullptr`. Long-term
/// the shadow-atlas renderer is the only chrome caller; ad-hoc
/// per-pixel work should still go through `FramebufferBlendPixel`.
usize FramebufferBlendRgba(u32 x, u32 y, u32 w, u32 h, const u32* src_rgba, u32 src_pitch_px);

/// Fill [x, x+w) x [y, y+h) with a vertical linear gradient
/// from `top_rgb` at row y to `bot_rgb` at row y+h-1. Both
/// colours are 0x00RRGGBB. Each scanline gets one interpolated
/// shade — there is no horizontal gradient, no diagonal, no
/// multi-stop. Used for focus titlebars, Start-menu header,
/// the prototype's wallpaper sky band.
///
/// Clipped; no-op on empty dimensions or !Available(). When
/// h == 1 the function devolves to `FramebufferFillRect` with
/// `top_rgb`.
void FramebufferFillRectGradient(u32 x, u32 y, u32 w, u32 h, u32 top_rgb, u32 bot_rgb);

/// Fill the axis-aligned rect [x, x+w) x [y, y+h) with `rgb`
/// using rounded corners of `radius` pixels. Radius is clamped
/// to `min(w, h) / 2` (so a square rect with radius == w/2 is a
/// circle); a radius of 0 devolves to `FramebufferFillRect`.
/// The corner curve is rendered as the largest set of pixels in
/// the corner radius-square whose squared distance to the
/// corner-arc centre is ≤ radius². Pixel-aligned, no
/// anti-aliasing — anti-aliasing is a follow-on once the
/// compositor has a real off-screen mask.
///
/// Clipped; no-op on empty dimensions or !Available().
void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb);

/// Translucent sibling of `FramebufferFillRoundRect`: same corner
/// geometry, but each row is composited with `FramebufferBlendFill`
/// so the surface underneath reads through. `argb` carries the alpha
/// in its top byte, matching `FramebufferBlendFill`.
///
/// This is what an Aurora glass surface needs and neither existing
/// primitive provides — `FillRoundRect` is opaque and `BlendFill` is
/// square. Clipped; no-op on empty dimensions or !Available().
void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 argb);

/// Outline-only sibling of `FramebufferFillRoundRect`. Paints a
/// 1-pixel rounded-rect border in `rgb`. Same radius clamping
/// rules as the fill primitive. Interior is untouched. Used by
/// chrome paths that want a soft outline without an inner fill
/// (taskbar tab borders, button outlines).
///
/// Clipped; no-op on empty dimensions or !Available().
void FramebufferDrawRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb);

/// One-pixel line from (x0, y0) to (x1, y1) inclusive in `rgb`, for
/// chrome details (close-button "X" glyphs, chevrons, simple icons).
///
/// Horizontal and vertical lines are a crisp run of opaque pixels. Any
/// other slope is anti-aliased from each pixel's distance to the segment
/// (`AaStrokeLine` in `aa_stroke.h`, integer only), exact diagonals
/// included: the line's own pixels are opaque and their neighbours carry
/// a soft fringe.
///
/// Clipped to the surface, and only the visible part is walked, so
/// off-screen segments cost nothing. An endpoint more than
/// `kAaMaxLineCoord` from the origin draws nothing.
///
/// No-op if `!Available()`.
void FramebufferDrawLine(i32 x0, i32 y0, i32 x1, i32 y1, u32 rgb);

/// Midpoint-circle outline at center `(cx, cy)` with integer
/// `radius` in `rgb`. One-pixel border, eight-octant symmetric
/// plot — pixel-aligned, no anti-aliasing. Coordinates can be
/// negative; off-surface plots are silently dropped.
///
/// Degenerate radii: `0` is a single pixel at the center,
/// negative radius is a no-op. No-op if `!Available()`.
void FramebufferDrawCircle(i32 cx, i32 cy, u32 radius, u32 rgb);

/// Solid-filled circle at `(cx, cy)` of integer `radius`,
/// painted via per-row spans (one `FramebufferFillRect` per
/// scanline) using the integer test `dx² + dy² ≤ r²`. Same
/// degenerate-radius rules as `FramebufferDrawCircle`.
///
/// No-op if `!Available()`.
void FramebufferFillCircle(i32 cx, i32 cy, u32 radius, u32 rgb);

/// "Punch" the four corners of an axis-aligned rect so a chrome
/// path that already painted a rectangular surface ends up
/// looking rounded. For each of the four `radius × radius`
/// corner squares, every pixel whose squared distance to the
/// corner-arc centre is GREATER than `radius²` (i.e. lives
/// "outside" the curve) gets overpainted with `punch_rgb`. The
/// curve itself + the body interior are left untouched.
///
/// Caller is expected to pass a `punch_rgb` that visually
/// matches the surface AROUND the chrome (typically the
/// desktop's gradient mid-tone). A perfect colour match would
/// require per-pixel sampling of the underlying surface; this
/// primitive accepts a single colour as the "good enough"
/// approximation until a real compositor mask lands.
///
/// `radius == 0` is a no-op (rectangular chrome stays
/// rectangular). Radius is clamped to `min(w, h) / 2`. Clipped;
/// no-op on empty dimensions or `!Available()`.
void FramebufferPunchCorners(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 punch_rgb);

/// Stroke a circular arc: the part of the ring of `radius` around
/// `(cx, cy)` from `start_deg` for `sweep_deg` degrees, in `rgb`,
/// anti-aliased on its inner and outer edge and at both ends (integer
/// coverage, no floating point; `AaStrokeArc` in `aa_stroke.h`).
///
/// `thickness` is the ring's width in pixels (clamped to 64). An odd
/// thickness is centred on `radius`; an even one sits half a pixel further
/// out, so a 2 px ring covers `radius` and `radius + 1`.
///
/// Angles are whole degrees, 0 = positive X (3 o'clock), increasing
/// clockwise on the Y-down framebuffer (the SVG convention). `sweep_deg`
/// may be negative (the arc runs the other way from `start_deg`); 360 or
/// more draws the full ring.
///
/// Cost follows the ring's visible area, not its bounding box: each row is
/// walked only where the ring crosses it. `radius` is clamped to the larger
/// framebuffer dimension. No-op if `!Available()`, `radius <= 0` or
/// `thickness == 0`.
void FramebufferStrokeArc(i32 cx, i32 cy, i32 radius, i32 start_deg, i32 sweep_deg, u32 thickness, u32 rgb);

/// Path-op tag for `FramebufferStrokePath`. The op carries 0–3
/// `(x, y)` pairs depending on the tag.
enum class PathOp : u8
{
    Move = 0,  // pts[0] = new pen position; no stroke drawn
    Line = 1,  // pts[0] = endpoint; line stroked from current pen
    Cubic = 2, // pts[0] = cp1, pts[1] = cp2, pts[2] = end
    Close = 3, // straight stroke from pen to subpath start
};

struct PathPoint
{
    i32 x;
    i32 y;
};

struct PathSegment
{
    PathOp op;
    // Only the first `n` entries are meaningful, where
    // `n = OpPoints(op)`. Caller can leave the rest zeroed.
    PathPoint pts[3];
};

/// Stroke a sequence of path segments at `thickness` pixels in
/// `rgb`. Cubic Bezier segments are flattened with adaptive de
/// Casteljau subdivision (depth-capped at 8) until each leaf
/// segment's chord deviation is <= 1 pixel, then stroked as line
/// segments. `Close` strokes from the current pen back to the most
/// recent `Move`. A bare `Line`/`Cubic`/`Close` without a preceding
/// `Move` implicitly anchors at `(0, 0)`.
///
/// Each straight piece is anti-aliased with round caps
/// (`AaStrokeLine`), true to `thickness` at any angle. Axis-aligned
/// pieces stay a crisp rectangle with the square ends a
/// `thickness`-square pen leaves. `thickness` is clamped to 64.
///
/// Cost is bounded by the sum of segment lengths in pixels
/// times `thickness`: fine for chrome / wallpaper geometry,
/// not intended for blitting bulk imagery.
///
/// `thickness == 0` or `count == 0` is a no-op. No-op if
/// `!Available()` or `segments == nullptr`.
void FramebufferStrokePath(const PathSegment* segments, u32 count, u32 thickness, u32 rgb);

/// Soft "drop shadow" for a window or panel. Paints a
/// `depth`-pixel-wide alpha-blended L-shape along the right
/// and bottom edges of the rect at `(x, y, w, h)`, using black
/// at `start_alpha` fading linearly to 0 at the outer edge of
/// the band. The original rect content is NOT touched — the
/// shadow lives entirely outside the rect, in the L-shaped
/// region [x+w, x+w+depth) × [y+depth, y+h+depth) ∪
/// [x+depth, x+w+depth) × [y+h, y+h+depth).
///
/// Cost: ~depth × (w + h) alpha-blended pixels. At depth=4 the
/// budget is trivial even for the desktop-sized chrome path.
/// Clipped; no-op on empty dimensions, depth==0, or !Available().
void FramebufferDropShadow(u32 x, u32 y, u32 w, u32 h, u32 depth, u8 start_alpha);

/// Copy `src_w × src_h` BGRA8888 pixels into the framebuffer at
/// `(dst_x, dst_y)`. `src` is a kernel-side pointer to a row-major
/// pixel buffer with `src_pitch_px` u32-pixels per row (allowing a
/// clipped subrect of a larger source). Out-of-range destination
/// coordinates are clipped; an entirely off-screen blit is a silent
/// no-op. No-op if `!Available()` or `src == nullptr`. The
/// compositor uses this to replay a window's recorded BitBlt
/// primitives; user code reaches it via SYS_GDI_BITBLT.
void FramebufferBlit(u32 dst_x, u32 dst_y, const u32* src, u32 src_w, u32 src_h, u32 src_pitch_px);

/// Draw one 8x8 glyph at (x, y) using the built-in bitmap font.
/// `fg` is the ink colour; `bg` is painted behind the glyph cell
/// so text appears on a clean background rather than alpha-blended.
/// Unmapped characters render as a placeholder box (see font8x8.h).
void FramebufferDrawChar(u32 x, u32 y, char ch, u32 fg, u32 bg);

/// Draw a NUL-terminated string at (x, y). Cell advance is 8 px
/// per glyph. No wrapping, no newline handling — the caller
/// controls layout. Stops at the first NUL or when the next cell
/// would exceed the framebuffer width.
void FramebufferDrawString(u32 x, u32 y, const char* text, u32 fg, u32 bg);

/// Transparent variants: plot only set foreground glyph pixels and
/// leave background pixels untouched so text overlays cleanly over
/// arbitrary FillRect/gradient backgrounds (Win32 GDI TextOut, dialogs).
void FramebufferDrawCharTransparent(u32 x, u32 y, char ch, u32 fg);
void FramebufferDrawStringTransparent(u32 x, u32 y, const char* text, u32 fg);

/// Draw `text` at (x, y) with each font pixel rendered as a
/// `scale x scale` block — integer-scaled bitmap font. `scale=1`
/// is identical to FramebufferDrawString; scale=2 produces a
/// 16x16 cell; scale=4 a 32x32 cell. Useful for chrome titles
/// at the prototype's larger sizes (14 / 18 px) without
/// shipping a full TTF rasterizer. Bilinear smoothing isn't
/// applied — pixels stay crisp, the result reads as an
/// "8-bit / chunky" font. Cell advance is 8*scale px.
///
/// Capped at scale=8 so a hostile arg can't overflow into the
/// framebuffer. Stops at NUL or when the next cell would
/// exceed framebuffer width.
void FramebufferDrawStringScaled(u32 x, u32 y, const char* text, u32 fg, u32 bg, u32 scale);

/// The same without a background: only the ink is painted.
void FramebufferDrawStringScaledTransparent(u32 x, u32 y, const char* text, u32 fg, u32 scale);

/// Pixel width of `text` rendered at scale (i.e. strlen * 8 *
/// scale, bounded). NUL-safe.
u32 StringPixelWidthScaled(const char* text, u32 scale);

/// Exercise the draw path at boot: clear to black, draw coloured
/// corner swatches + a framing rectangle. Visible proof that the
/// firmware handoff + Mmio map + pixel store all work end-to-end.
/// No-op if !Available().
void FramebufferSelfTest();

/// Boot-time round-trip self-test for the alpha-blend primitives.
/// Paints a known pixel, blends a 100%-alpha fill (must replace),
/// blends a 50%-alpha fill (must land near the midpoint), restores
/// the saved pixel. PASS line emits to COM1; FAIL fires
/// `KBP_PROBE(kBlendRangeOob)` and emits a sentinel so the boot-
/// log analyzer can detect a blend-math regression without a visual
/// inspection. SKIPs cleanly when `!Available()` or while a compose
/// pass is active (live-FB read-back is the wrong target then).
void BlendSelfTest();

/// Returns true iff the last BlendSelfTest() call passed. Used by
/// the boot bringup's tactility umbrella aggregator to emit a
/// single [tactility-selftest] PASS line when every sub-test
/// passed (spec §8.2). False until BlendSelfTest has run; false
/// for SKIP or FAIL outcomes.
bool BlendSelfTestPassed();

/// Re-bind the framebuffer driver to a new physical base +
/// dimensions. Called after a GPU-side mode-set (Bochs VBE,
/// future Intel/AMD/NVIDIA modeset) so the compositor paints at
/// the new resolution. MapMmios a fresh virtual alias — the old
/// mapping is leaked (arena is a bump allocator, 512 MiB wide,
/// cheap). Rejects non-32-bpp modes + insane pitches. Returns
/// false on validation failure or MMIO-arena exhaustion.
///
/// Does NOT re-initialize overlay widgets (taskbar Y position,
/// cursor/clock placement) — they stay at their boot-time
/// coordinates. Callers that care about chrome alignment need
/// to rebuild it explicitly after this call succeeds.
bool FramebufferRebind(u64 phys, u32 width, u32 height, u32 pitch, u8 bpp);

/// Rebind to an already-mapped kernel VA — the external-memory
/// variant. Unlike `FramebufferRebind` this doesn't call `MapMmio`
/// (the caller already has the VA), so it's the right primitive for
/// a framebuffer that lives in ordinary RAM (virtio-gpu backing,
/// future guest-owned double-buffer, etc.). `virt` must remain
/// valid for the lifetime of the framebuffer. Returns false on
/// invalid geometry.
bool FramebufferRebindExternal(void* virt, u64 phys, u32 width, u32 height, u32 pitch, u8 bpp);

// Present hook. A backend driver (today: virtio-gpu) can register a
// function that runs at the end of `FramebufferPresent()`; the
// compositor calls that function as the last step of every
// `DesktopCompose` pass. For in-place framebuffers (firmware
// handoff, Bochs VBE) there's nothing to do — the hook stays null
// and `FramebufferPresent()` is a no-op. For virtio-gpu the hook
// runs TRANSFER_TO_HOST_2D + RESOURCE_FLUSH so the host sees the
// new guest pixels.
//
// The hook receives a damage rect already clipped to the surface.
// If `damage.valid == false` the hook should skip the flush — the
// compositor wrote nothing this pass, so re-uploading the whole
// scanout would just burn PCIe bandwidth.
//
// IMPORTANT: a single `FramebufferPresent()` may invoke the hook
// MORE THAN ONCE — once per disjoint dirty rect when the content
// diff found spatially-separated changes (e.g. the taskbar clock
// and a centred widget land in different bands and flush as small
// independent rects instead of one fused near-fullscreen rect).
// Each call is a fully-formed, surface-clipped rect; the hook must
// be safe to call repeatedly within one present and must not assume
// it sees the whole frame's damage in one shot.
using FramebufferPresentFn = void (*)(const DamageRect& damage);
void FramebufferSetPresentHook(FramebufferPresentFn fn);
void FramebufferPresent();

/// Send one rectangle of the live surface to the present hook now, outside
/// the compositor's damage accounting. For writers that draw on the live
/// surface between composes: the mouse pointer, the security guard's prompt.
/// No-op without a hook (firmware framebuffer, Bochs VBE) and during a
/// compose, whose pixels are not on the live surface yet. The caller owns
/// the live surface (CompositorLock, or the guard's exclusive prompt).
void FramebufferPresentRect(u32 x, u32 y, u32 w, u32 h);

/// Manually extend the damage union by `(x, y, w, h)`. Called
/// internally by every pixel-write primitive after it clips its
/// rect to the surface; advanced callers (a backend that paints
/// straight into the live framebuffer behind the primitive API)
/// can call this themselves so the next `FramebufferPresent`
/// flushes their pixels too. Out-of-range / empty rects are a
/// silent no-op.
void FramebufferAddDamage(u32 x, u32 y, u32 w, u32 h);

/// Snapshot the current damage union. Returns `valid == false`
/// when nothing was written since the last reset. The compositor
/// uses this to size partial-region flushes.
DamageRect FramebufferReadDamage();

/// Drop the current damage rect — call after a full present has
/// pushed every dirty pixel to the screen. `FramebufferEndCompose`
/// + `FramebufferPresent` invoke this themselves; explicit callers
/// only need it if they bypass the standard compose-end flow.
void FramebufferResetDamage();

/// Tell the compositor that some external writer (typically the
/// cursor sprite driven by `MouseReaderTask`) has mutated the LIVE
/// framebuffer at the given rect, bypassing the offscreen compose
/// shadow + snapshot tracking. The next `EndCompose` will
/// FORCE-BLIT the offscreen contents at these rects to live,
/// regardless of the diff-scan elision (which would otherwise miss
/// the divergence because the snapshot still reflects the
/// pre-mutation state).
///
/// Background: Pass A's frame elision compares the offscreen
/// shadow against a "last-blitted-state" snapshot and only blits
/// where they differ. That tracks compose-side changes perfectly
/// but is blind to direct-to-live writes. Without this hook a
/// cursor that wrote to live FB at position P would never be
/// erased on the next compose — the offscreen at P matches the
/// snapshot at P (both "wallpaper", because the previous compose
/// blitted wallpaper there and the offscreen now also paints
/// wallpaper there), so the diff scan elides the blit and the
/// cursor pixels left on live FB stay.
///
/// The forced rects are ALSO folded into the damage the following
/// `FramebufferPresent` publishes, so a present-hook backend
/// (virtio-gpu) uploads them too. That fold is load-bearing, not
/// belt-and-braces: the force-blit re-syncs the snapshot at each
/// rect, which makes the content diff report those pixels as
/// unchanged, so without the fold the forced blit would land on the
/// live surface and never reach the host scanout. A frame whose only
/// change is a forced rect therefore still presents (it is not a
/// "clean" frame).
///
/// Call this ONLY for writes that actually landed on the live
/// surface — i.e. while `FramebufferComposeActive()` is false. A
/// primitive issued during a compose pass targets the shadow, is
/// already covered by the ordinary damage union + content diff, and
/// posting an invalidation for it costs a redundant blit + snapshot
/// sync and defeats idle-frame elision.
///
/// Up to 8 rects accumulate between composes; overflow merges
/// into the smallest enclosing union. No-op outside compose-aware
/// callers.
void FramebufferInvalidateSnapshot(u32 x, u32 y, u32 w, u32 h);

/// Force the next `FramebufferEndCompose` to take the conservative
/// "full shadow→live blit + full snapshot resync" path instead of
/// the diff-elided fast path. Equivalent to the state after a
/// fresh `FramebufferRebindExternal`. Used by paths where a
/// caller knows the snapshot has drifted but can't enumerate the
/// affected rects (e.g. menu close, where the menu's tactility
/// drop-shadow has scribbled live pixels that aren't tracked in
/// the per-frame damage rect).
void FramebufferDropSnapshot();

/// Give the screen to one painter (the image guard's prompt,
/// security/guard_prompt_screen.h). While it is held, every primitive in
/// this header and every compose pass writes nothing, except between
/// FramebufferHoldPaintBegin and FramebufferHoldPaintEnd. Everything a
/// program can reach the screen with goes through these primitives, so
/// nothing can cover the holder. Caller holds CompositorLock; the panic
/// screen alone releases the hold without it.
void FramebufferHoldScreen(bool held);
bool FramebufferScreenHeld();
void FramebufferHoldPaintBegin();
void FramebufferHoldPaintEnd();
/// True from FramebufferHoldPaintEnd until the hold ends, the framebuffer
/// moves to another surface or its pixels are lost: what the holder painted is on the screen.
/// Lock-free.
bool FramebufferHoldPainted();
/// The live surface no longer shows what was painted (the adapter was off, or
/// something else owned its memory): the next frame, or the holder of the
/// screen, paints every pixel again. FramebufferInvalidateSnapshot does
/// nothing while the screen is held. A driver that wakes its adapter calls this
/// before DPMS reports On. Without the compositor lock it reaches the holder
/// for sure, but a compose that is running may still finish its snapshot.
void FramebufferPixelsLost();
/// How often that happened, a new or removed surface and a released hold
/// included: whatever makes FramebufferHoldPainted false counts, so that a
/// holder which was painted again in the meantime can tell. Lock-free.
u64 FramebufferPixelsLostCount();

/// Begin an offscreen compose pass. While compose is active every
/// pixel-write primitive in this header (`FramebufferPutPixel`,
/// `FillRect`, `Blit`, `FramebufferBlendFill`, `FillRectGradient`
/// and every primitive that lowers onto them) targets a shadow
/// buffer in normal RAM instead of the live MMIO framebuffer. Reads
/// inside `FramebufferBlendFill` likewise read the shadow, so per-pixel
/// `src-over` blending finally composites against whatever was
/// painted earlier in the same compose pass — which is what the
/// "real compositor" calls in `widget.cpp::DesktopCompose` need to
/// do true per-window alpha instead of the post-paint black overlay
/// dim that v0 ships.
///
/// Lazy-allocates the shadow buffer (4 bytes per pixel,
/// tightly-packed pitch = `width * 4`) on first call. If the
/// physical allocator can't satisfy the request, logs the failure
/// to COM1 and stays in direct-to-MMIO mode — every primitive then
/// behaves exactly as before this change. `FramebufferComposeActive`
/// reports the resolved state.
///
/// Idempotent: a second `BeginCompose` without a matching
/// `EndCompose` is a no-op. No-op if `!Available()`.
void FramebufferBeginCompose();

/// End the offscreen compose pass started by `FramebufferBeginCompose`.
/// Copies the shadow buffer to the live framebuffer row by row
/// (handling the live framebuffer's pitch padding) so the painted
/// frame appears on screen. Does NOT call `FramebufferPresent` —
/// callers that want the virtio-gpu flush hook to fire issue a
/// `FramebufferPresent()` call after this returns. No-op if compose
/// is not active.
void FramebufferEndCompose();

/// True between matched `BeginCompose` / `EndCompose` calls AND the
/// shadow buffer is live (i.e. the allocator succeeded). False
/// otherwise — including the "compose was requested but the
/// allocator failed and we silently fell back to direct mode"
/// case, which is observable to higher layers.
bool FramebufferComposeActive();

} // namespace duetos::drivers::video
