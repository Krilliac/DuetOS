// DuetOS - DRSH desktop-channel wire decoder fuzz harness.
//
// The DRSH desktop channel turns remote-peer bytes into keyboard events
// (DecodeKeyInput), a stream geometry (DecodeOpenRequest, NegotiateResizeAck)
// and mouse packets (the MouseDeltaStep split loop in drsh_desktop.cpp
// HandleInputMouse). All of it is header-only in
// kernel/net/drsh/drsh_desktop_wire.h. Every ACCEPTED decode is checked
// against its documented contract: exact payload lengths, no upscaling past
// the native framebuffer, the pixel cap, and a rejected ResizeAck leaving the
// viewport untouched.
//
// One input feeds every check; each reads the prefix it needs:
//   DecodeKeyInput / DecodeOpenRequest  whole input as the payload
//   mouse split                         i16 BE dx | i16 BE dy
//   ScaleCoordinate                     u32 LE position | output | source
//   NegotiateResizeAck                  u32 LE src_w | src_h | max_w | max_h |
//                                       u64 LE max_pixels | u16 LE cur_w | cur_h |
//                                       payload (rest of the input)
// The resize bounds are fuzzed (the server binds its kMaxResize* values), so
// the invariants hold for every bound, not one.
// Seeds: tests/fuzz/seeds/gen_drsh_wire_seeds.py.

#include "net/drsh/drsh_desktop_wire.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

namespace
{

namespace dw = duetos::net::drsh::desktop_wire;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

[[noreturn]] void Violation(const char* what)
{
    std::fprintf(stderr, "fuzz_drsh_wire: contract violation: %s\n", what);
    std::abort();
}

u16 Le16(const u8* p)
{
    return static_cast<u16>(p[0] | (p[1] << 8));
}

u32 Le32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u64 Le64(const u8* p)
{
    return static_cast<u64>(Le32(p)) | (static_cast<u64>(Le32(p + 4)) << 32);
}

u16 Be16(const u8* p)
{
    return static_cast<u16>((p[0] << 8) | p[1]);
}

void CheckKeyInput(const u8* p, u32 n)
{
    dw::KeyInput key{0xFFFF, 0xFF, true};
    if (!dw::DecodeKeyInput(p, n, &key))
        return;
    if (n != 5 || p[0] != dw::kInputKey || p[4] > 1)
        Violation("InputKey accepted a malformed payload");
    if (key.code != Le16(p + 1) || key.modifiers != p[3] || key.pressed != (p[4] != 0))
        Violation("InputKey fields do not match the wire bytes");
}

void CheckOpenRequest(const u8* p, u32 n)
{
    dw::DesktopOpenRequest req{0xBEEF, 0xBEEF, 0xFF};
    if (!dw::DecodeOpenRequest(p, n, &req))
        return;
    if ((n != 1 && n != 5 && n != 6) || p[0] != dw::kDesktopKind)
        Violation("ChannelOpen accepted a malformed payload");
    if ((req.flags & ~dw::kOpenFlagsKnown) != 0)
        Violation("ChannelOpen passed unknown capability bits");
    if (n == 1 && (req.width != 0 || req.height != 0 || req.flags != 0))
        Violation("legacy ChannelOpen not native and flagless");
    if (n == 5 && (req.width == 0 || req.height == 0 || req.flags != 0))
        Violation("5-byte ChannelOpen with a zero dimension or flags");
    if (n == 6 && (req.width == 0) != (req.height == 0))
        Violation("6-byte ChannelOpen with a half-zero size");
    if (n != 1 && (req.width != Be16(p + 1) || req.height != Be16(p + 3)))
        Violation("ChannelOpen size does not match the wire bytes");
}

// Mirrors HandleInputMouse: split an i16 delta into i8 PS/2 steps. Every step
// must make progress and the loop must end within ceil(32767 / 127) packets.
void CheckMouseSplit(const u8* p, u32 n)
{
    if (n < 4)
        return;
    i32 remaining_x = static_cast<std::int16_t>(Be16(p));
    i32 remaining_y = static_cast<std::int16_t>(Be16(p + 2));
    u32 steps = 0;
    do
    {
        const i32 dx = dw::MouseDeltaStep(remaining_x);
        const i32 dy = dw::MouseDeltaStep(remaining_y);
        if ((remaining_x != 0 && dx == 0) || (remaining_y != 0 && dy == 0))
            Violation("mouse split made no progress");
        remaining_x -= dx;
        remaining_y -= dy;
        if (++steps > 260)
            Violation("mouse split did not terminate");
    } while (remaining_x != 0 || remaining_y != 0);
}

void CheckScale(const u8* p, u32 n)
{
    if (n < 12)
        return;
    const u32 position = Le32(p);
    const u32 output_extent = Le32(p + 4);
    const u32 source_extent = Le32(p + 8);
    const u32 scaled = dw::ScaleCoordinate(position, output_extent, source_extent);
    if (output_extent <= 1 || source_extent <= 1)
    {
        if (scaled != 0)
            Violation("degenerate ScaleCoordinate not 0");
        return;
    }
    if (scaled >= source_extent)
        Violation("scaled coordinate outside the source framebuffer");
}

void CheckResizeAck(const u8* p, u32 n)
{
    constexpr u32 kParamBytes = 28;
    if (n < kParamBytes)
        return;
    const u32 source_width = Le32(p);
    const u32 source_height = Le32(p + 4);
    const dw::ResizeLimits limits{Le32(p + 8), Le32(p + 12), Le64(p + 16)};
    const u32 start_width = Le16(p + 24);
    const u32 start_height = Le16(p + 26);
    const u8* payload = p + kParamBytes;
    const u32 plen = n - kParamBytes;

    u32 width = start_width;
    u32 height = start_height;
    bool changed = false;
    if (!dw::NegotiateResizeAck(payload, plen, source_width, source_height, limits, &width, &height, &changed))
    {
        if (width != start_width || height != start_height)
            Violation("rejected ResizeAck mutated the viewport");
        return;
    }
    if (plen != dw::kResizeAckPayloadBytes || payload[0] != dw::kResizeAck)
        Violation("ResizeAck accepted a malformed payload");
    if (!dw::FitsWireDimensions(width, height) || width > source_width || height > source_height)
        Violation("ResizeAck geometry outside the native framebuffer");
    if (static_cast<u64>(width) * height > limits.max_pixels)
        Violation("ResizeAck geometry over the pixel cap");
    const u32 req_w = Be16(payload + 1);
    const u32 req_h = Be16(payload + 3);
    if (req_w == 0 && req_h == 0)
    {
        if (width != source_width || height != source_height)
            Violation("ResizeAck (0,0) did not reset to native");
    }
    else if (req_w == 0 || req_h == 0 || width > req_w || height > req_h || req_w > limits.max_width ||
             req_h > limits.max_height)
    {
        Violation("ResizeAck accepted an out-of-bounds request");
    }
    if (changed != (width != start_width || height != start_height))
        Violation("ResizeAck geometry_changed flag is wrong");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > 4096)
        return 0;
    const auto* p = reinterpret_cast<const u8*>(data);
    const auto n = static_cast<u32>(size);
    CheckKeyInput(p, n);
    CheckOpenRequest(p, n);
    CheckMouseSplit(p, n);
    CheckScale(p, n);
    CheckResizeAck(p, n);
    return 0;
}
