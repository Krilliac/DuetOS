#pragma once

#include "util/types.h"

/*
 * DuetOS - absolute pointer positions (USB tablets, touch screens, pen
 * tablets, the usb-tablet most VM managers attach).
 *
 * The driver cannot turn a position into a delta on its own: the cursor is
 * clamped at the screen edge, scaled by the sensitivity setting and moved by
 * other devices and programs, so a delta against the last reported position
 * drifts. A MousePacket therefore carries the position (`absolute`, `abs_x`,
 * `abs_y`, normalised to 0..65535 over the screen) and the mouse reader turns
 * it into the delta from the live cursor when it handles the packet.
 *
 * The templates are pure (no globals, no allocation) so the host tests run
 * the shipped code.
 */

namespace duetos::drivers::input
{

struct MousePacket;

inline constexpr u32 kPointerAbsMax = 0xFFFF;

/// Scale `raw` from the field's logical range to 0..kPointerAbsMax. False
/// when the range is empty or `raw` is outside it: HID 1.11 6.2.2.5 calls
/// that the null state (pen out of range, no contact), which is no position.
constexpr bool PointerAbsNormalize(i64 raw, i64 logical_min, i64 logical_max, u16* out)
{
    if (out == nullptr || logical_max <= logical_min || raw < logical_min || raw > logical_max)
        return false;
    const u64 span = static_cast<u64>(logical_max - logical_min);
    const u64 offset = static_cast<u64>(raw - logical_min);
    *out = static_cast<u16>((offset * kPointerAbsMax + span / 2) / span);
    return true;
}

/// Pixel under a normalised position on an axis of `extent` pixels.
constexpr u32 PointerAbsToPixel(u16 norm, u32 extent)
{
    if (extent <= 1)
        return 0;
    return static_cast<u32>((static_cast<u64>(norm) * (extent - 1) + kPointerAbsMax / 2) / kPointerAbsMax);
}

/// Fold `next` into `acc`, two packets the mouse reader handles as one. A
/// newer position replaces everything before it; motion after a position adds
/// to it. Packet types without positions (test doubles) are left alone.
/// Returns true when `acc` took the position, so `next`'s delta is spent.
template <typename PacketT> constexpr bool PointerAbsFold(PacketT& acc, const PacketT& next)
{
    if constexpr (requires { next.absolute; })
    {
        if (next.absolute)
        {
            acc.absolute = true;
            acc.abs_x = next.abs_x;
            acc.abs_y = next.abs_y;
            acc.dx = next.dx;
            acc.dy = next.dy;
            return true;
        }
    }
    return false;
}

/// The packet with `dx` / `dy` replaced by the move from the cursor position
/// to the reported one. Relative packets are returned unchanged. `absolute`
/// stays set so the reader skips the sensitivity scale.
template <typename PacketT>
constexpr PacketT ResolveAbsolutePacket(PacketT p, u32 cursor_x, u32 cursor_y, u32 width, u32 height)
{
    if (!p.absolute || width == 0 || height == 0)
        return p;
    p.dx += static_cast<i32>(PointerAbsToPixel(p.abs_x, width)) - static_cast<i32>(cursor_x);
    p.dy += static_cast<i32>(PointerAbsToPixel(p.abs_y, height)) - static_cast<i32>(cursor_y);
    return p;
}

/// ResolveAbsolutePacket against the live cursor and framebuffer. Task
/// context, mouse reader only (it is the one consumer that moves the cursor
/// for a packet).
MousePacket ResolvePointerPacket(const MousePacket& p);

} // namespace duetos::drivers::input
