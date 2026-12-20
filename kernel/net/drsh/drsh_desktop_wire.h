#pragma once

#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "util/types.h"

namespace duetos::net::drsh::desktop_wire
{

inline constexpr u8 kTileBlit = 0;
inline constexpr u8 kFrameStart = 1;
inline constexpr u8 kFrameEnd = 2;
inline constexpr u8 kInputKey = 3;
inline constexpr u8 kInputMouse = 4;
inline constexpr u8 kResizeAck = 5;
inline constexpr u8 kDesktopKind = 1;

// ChannelOpen capability flags (optional 6th payload byte).
/// Client understands partial frames: the server may send only changed
/// tiles in a frame whose FrameStart carries kFrameFlagPartial.
inline constexpr u8 kOpenFlagPartialFrames = 0x01;
inline constexpr u8 kOpenFlagsKnown = kOpenFlagPartialFrames;

// FrameStart flags byte (payload offset 6).
/// "Partial": the tiles in this frame update the previous frame in place;
/// pixels not covered by a tile keep their previous value. Only ever sent
/// to a client that set kOpenFlagPartialFrames, never for the first frame
/// or after a size change.
inline constexpr u8 kFrameFlagPartial = 0x01;

struct DesktopOpenRequest
{
    u16 width; // 0 with height=0 requests native dimensions
    u16 height;
    u8 flags; // kOpenFlag* capability bits (unknown bits are dropped)
};

struct KeyInput
{
    u16 code;
    u8 modifiers;
    bool pressed;
};

/// Decode the exact desktop InputKey payload:
///   subtype(1) | code_le(2) | modifiers(1) | pressed(1)
/// Rejects malformed lengths and non-boolean pressed values so a corrupt or
/// mismatched client cannot inject shifted fields into the keyboard queue.
inline bool DecodeKeyInput(const u8* payload, u32 length, KeyInput* out)
{
    if (payload == nullptr || out == nullptr || length != 5 || payload[0] != kInputKey || payload[4] > 1)
        return false;
    out->code = static_cast<u16>(static_cast<u16>(payload[1]) | (static_cast<u16>(payload[2]) << 8));
    out->modifiers = payload[3];
    out->pressed = payload[4] != 0;
    return true;
}

/// Desktop ChannelOpen payloads are either the legacy one-byte kind or
/// kind(1) | requested_width_be(2) | requested_height_be(2).  The latter
/// lets a controller request a bounded downscaled stream before the server
/// emits its first framebuffer, avoiding a multi-megabyte native frame.
/// A 6-byte form appends a capability-flags byte; there width and height
/// are either both zero (native) or both non-zero. Legacy forms carry no
/// flags (flags = 0), so the server keeps sending complete frames.
inline bool DecodeOpenRequest(const u8* payload, u32 length, DesktopOpenRequest* out)
{
    if (payload == nullptr || out == nullptr || length < 1 || payload[0] != kDesktopKind)
        return false;
    if (length == 1)
    {
        *out = DesktopOpenRequest{};
        return true;
    }
    if (length != 5 && length != 6)
        return false;
    const u16 width = static_cast<u16>((static_cast<u16>(payload[1]) << 8) | payload[2]);
    const u16 height = static_cast<u16>((static_cast<u16>(payload[3]) << 8) | payload[4]);
    if (length == 5)
    {
        if (width == 0 || height == 0)
            return false;
    }
    else if ((width == 0) != (height == 0))
    {
        return false;
    }
    out->width = width;
    out->height = height;
    out->flags = (length == 6) ? static_cast<u8>(payload[5] & kOpenFlagsKnown) : 0;
    return true;
}

/// FNV-1a 64-bit parameters used for the per-block change hash.
inline constexpr u64 kFnvOffset = 0xCBF29CE484222325ULL;
inline constexpr u64 kFnvPrime = 0x00000100000001B3ULL;

inline u32 ScaleCoordinate(u32 position, u32 output_extent, u32 source_extent)
{
    if (output_extent <= 1 || source_extent <= 1)
        return 0;
    if (position >= output_extent)
        return source_extent - 1u;
    return static_cast<u32>((static_cast<u64>(position) * (source_extent - 1u)) / (output_extent - 1u));
}

inline bool FitsWireDimensions(u32 width, u32 height)
{
    return width > 0 && height > 0 && width <= 0xFFFFu && height <= 0xFFFFu;
}

inline i8 MouseDeltaStep(i32 remaining)
{
    if (remaining > 127)
        return 127;
    if (remaining < -128)
        return -128;
    return static_cast<i8>(remaining);
}

/// The key event a drsh desktop client's InputKey becomes: provenance Remote,
/// so the reader tasks dispatch it on the Remote line (never the local
/// console's).
inline duetos::drivers::input::KeyEvent MakeRemoteKeyEvent(const KeyInput& in)
{
    duetos::drivers::input::KeyEvent ev{};
    ev.code = in.code;
    ev.modifiers = in.modifiers;
    ev.is_release = !in.pressed;
    ev.source = duetos::drivers::input::InputSource::Remote;
    return ev;
}

/// One step of a drsh desktop client's InputMouse delta, tagged Remote.
inline duetos::drivers::input::MousePacket MakeRemoteMousePacket(u8 buttons, i32 dx, i32 dy)
{
    duetos::drivers::input::MousePacket pk{};
    pk.buttons = buttons;
    pk.dx = dx;
    pk.dy = dy;
    pk.source = duetos::drivers::input::InputSource::Remote;
    return pk;
}

/// ResizeAck payload: subtype(1) == kResizeAck | width_be(2) | height_be(2).
inline constexpr u32 kResizeAckPayloadBytes = 5;

/// Upper bounds a non-reset ResizeAck request must satisfy. The server binds
/// its kMaxResize* constants (drsh_desktop.cpp NegotiateDesktopResizeAck);
/// tests and tests/fuzz/fuzz_drsh_wire.cpp may pass any bounds.
struct ResizeLimits
{
    u32 max_width;
    u32 max_height;
    u64 max_pixels;
};

/// Negotiate the client viewport from a ResizeAck payload. (0, 0) resets to
/// the native framebuffer; non-zero dimensions must lie within
/// [1..max_width] x [1..max_height] and the pixel cap, and are clamped to the
/// native framebuffer so the server never upscales or allocates unbounded
/// frame geometry. Returns false WITHOUT touching the outputs on any invalid
/// input.
inline bool NegotiateResizeAck(const u8* payload, u32 length, u32 source_width, u32 source_height,
                               const ResizeLimits& limits, u32* cur_width, u32* cur_height, bool* geometry_changed)
{
    if (payload == nullptr || cur_width == nullptr || cur_height == nullptr || length != kResizeAckPayloadBytes ||
        payload[0] != kResizeAck)
        return false;
    if (!FitsWireDimensions(source_width, source_height))
        return false;

    const u16 req_w = static_cast<u16>((static_cast<u16>(payload[1]) << 8) | payload[2]);
    const u16 req_h = static_cast<u16>((static_cast<u16>(payload[3]) << 8) | payload[4]);

    u32 next_w = 0;
    u32 next_h = 0;
    if (req_w == 0 && req_h == 0)
    {
        next_w = source_width;
        next_h = source_height;
    }
    else if (req_w == 0 || req_h == 0)
    {
        return false; // half-zero dimensions are invalid
    }
    else
    {
        if (req_w > limits.max_width || req_h > limits.max_height ||
            (static_cast<u64>(req_w) * static_cast<u64>(req_h)) > limits.max_pixels)
            return false;
        next_w = (req_w < source_width) ? static_cast<u32>(req_w) : source_width;
        next_h = (req_h < source_height) ? static_cast<u32>(req_h) : source_height;
    }

    if (!FitsWireDimensions(next_w, next_h) ||
        (static_cast<u64>(next_w) * static_cast<u64>(next_h)) > limits.max_pixels)
        return false;

    const bool changed = (next_w != *cur_width || next_h != *cur_height);
    *cur_width = next_w;
    *cur_height = next_h;
    if (geometry_changed != nullptr)
        *geometry_changed = changed;
    return true;
}

} // namespace duetos::net::drsh::desktop_wire
