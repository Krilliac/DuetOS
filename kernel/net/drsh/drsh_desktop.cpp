#include "net/drsh/drsh_internal.h"
#include "net/drsh/drsh_desktop_wire.h"
#include "util/compiler.h"

#include "drivers/input/ps2kbd.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"

/*
 * DRSH — desktop channel.
 *
 * Streams the live framebuffer to the client as tile updates and
 * accepts input events (keyboard + mouse) that get injected into
 * the kernel's input queues. This is the "remote desktop" half of
 * the service — analogous in shape to RFB/VNC's framebuffer-update
 * messages, but encoded for our protocol's frame size.
 *
 * Wire payload for kDrshFrameChannelData on this channel:
 *
 *   First byte = sub-type:
 *     0  TileBlit       — server -> client; one rect of raw BGRA pixels
 *     1  FrameStart     — server -> client; header describing a frame
 *                          { width(2 BE) | height(2 BE) | bpp | flags }
 *     2  FrameEnd       — server -> client; marks the end of a frame
 *     3  InputKey       — client -> server; { code(2 LE) | mods | press(1) }
 *     4  InputMouse     — client -> server; { dx(i16 BE) | dy(i16 BE) | buttons }
 *     5  ResizeAck      — client -> server; { width(2 BE) | height(2 BE) }
 *                          negotiate client viewport downscale (0,0 resets
 *                          to native framebuffer; clamped to native & 4K
 *                          bounds and triggers an immediate frame retransmit).
 *
 * Frame format on the wire (TileBlit payload):
 *   u16 x_be | u16 y_be | u16 w_be | u16 h_be | u8 pixels[w*h*4]
 *   pixels are BGRA8888 in source-framebuffer order, packed (no
 *   pitch padding). One tile is capped at a width*height that fits
 *   within kDrshMaxPayload - 8 bytes of header.
 *
 * Notes and v0 limitations (the open one is tagged GAP, so a future audit knows where to look):
 *   - Changed-tile streaming is opt-in. A client that sets
 *     kOpenFlagPartialFrames in ChannelOpen (6-byte open payload) gets
 *     frames whose FrameStart flags byte carries kFrameFlagPartial and
 *     which hold only the 64x64 blocks whose FNV-1a hash changed since
 *     the previous frame; every other pixel keeps its previous value.
 *     The first frame, any frame after a viewport change, and every
 *     kFullFrameInterval-th frame are complete (flag clear). Legacy
 *     clients (no flag) always receive complete frames.
 *   - The wire format is always BGRA8888 (FrameStart bpp=32). The source
 *     framebuffer may be 32-bit BGRX (copied verbatim), any other valid
 *     32-bit channel-mask layout (e.g. RGBX), or 24-bit packed; those are
 *     converted per pixel through the framebuffer's colour layout, with
 *     alpha forced to 0xFF. A framebuffer whose bpp is not 24/32 or whose
 *     layout is invalid is refused cleanly (FrameStart with bpp=0, then
 *     close). The framebuffer driver exposes no 16-bit mode.
 *   - GAP: mouse events go via MouseInjectPacket (PS/2 shape) — exact
 *     deltas, not absolute coordinates. Suits an RFB-style "send relative
 *     deltas" client; an absolute-pointer client would need a follow-up.
 */

namespace duetos::net::drsh::internal
{

namespace
{

constexpr u8 kSubTileBlit = desktop_wire::kTileBlit;
constexpr u8 kSubFrameStart = desktop_wire::kFrameStart;
constexpr u8 kSubFrameEnd = desktop_wire::kFrameEnd;
constexpr u8 kSubInputKey = desktop_wire::kInputKey;
constexpr u8 kSubInputMouse = desktop_wire::kInputMouse;
constexpr u8 kSubResizeAck = desktop_wire::kResizeAck;

// Largest tile a single frame can carry, in pixels. Header is 8
// bytes (sub-type byte + 4 u16 coords + sub-byte adjustment). We
// leave 8 bytes of slack so we never split a row mid-byte.
constexpr u32 kTileHdrBytes = 1 + 8; // sub-type + (x,y,w,h)
constexpr u32 kMaxPixelsPerTile = (kDrshMaxPayload - kTileHdrBytes) / 4;

// Wire tile geometry: maximise pixels-per-tile without exceeding the
// per-frame payload budget. kMaxPixelsPerTile = (4096-9)/4 = 1021.
// 32 wide x 30 tall = 960 pixels < 1021; the tail rows / cols of a
// region are emitted as smaller tiles.
constexpr u32 kTileW = 32;
constexpr u32 kTileH = 30;
static_assert(kTileW * kTileH <= kMaxPixelsPerTile, "tile too big for one DRSH frame");

// Change-detection block (output pixels). Each block is hashed per
// frame; a changed block is sent as one or more wire tiles.
constexpr u32 kBlockSize = 64;
// A complete frame is forced at least this often in partial mode, so a
// client that missed or mis-applied an update resynchronises.
constexpr u32 kFullFrameInterval = 120;

// Safe desktop resize bounds matching the desktop client's 4K pixel ceiling.
constexpr u32 kMaxResizeWidth = 3840;
constexpr u32 kMaxResizeHeight = 2160;
constexpr u64 kMaxResizePixels = static_cast<u64>(kMaxResizeWidth) * kMaxResizeHeight;
constexpr u32 kResizeAckBytes = 5; // subtype(1) | width_be(2) | height_be(2)

inline void WriteU16Be(u8* dst, u16 v)
{
    dst[0] = static_cast<u8>((v >> 8) & 0xFFu);
    dst[1] = static_cast<u8>(v & 0xFFu);
}

inline u16 ReadU16Be(const u8* src)
{
    return static_cast<u16>((static_cast<u16>(src[0]) << 8) | static_cast<u16>(src[1]));
}

inline i16 ReadI16Be(const u8* src)
{
    return static_cast<i16>(ReadU16Be(src));
}

bool SendFrameStart(DrshTransport& t, DrshSession& s, u8 channel_id, u32 w, u32 h, u8 bpp, u8 flags = 0)
{
    u8 buf[8];
    buf[0] = kSubFrameStart;
    WriteU16Be(&buf[1], static_cast<u16>(w));
    WriteU16Be(&buf[3], static_cast<u16>(h));
    buf[5] = bpp;
    buf[6] = flags; // kFrameFlagPartial or 0
    buf[7] = 0;
    return SendFrame(t, s, kDrshFrameChannelData, channel_id, buf, sizeof(buf));
}

bool SendFrameEnd(DrshTransport& t, DrshSession& s, u8 channel_id)
{
    u8 b = kSubFrameEnd;
    return SendFrame(t, s, kDrshFrameChannelData, channel_id, &b, 1);
}

// Source framebuffer pixel format, resolved once per session.
struct SourceFormat
{
    u32 bytes_per_pixel; // 3 or 4
    bool native_bgra;    // 32-bit BGRX: copy 4 bytes verbatim
    duetos::drivers::video::FramebufferColorLayout layout;
};

// Decode the pixel at `src` into BGRA8888 bytes at `dst[0..3]`.
inline void ConvertPixelToBgra(const u8* src, const SourceFormat& fmt, u8* dst)
{
    if (fmt.native_bgra)
    {
        dst[0] = src[0];
        dst[1] = src[1];
        dst[2] = src[2];
        dst[3] = src[3];
        return;
    }
    u32 raw = 0;
    for (u32 k = 0; k < fmt.bytes_per_pixel; ++k)
        raw |= static_cast<u32>(src[k]) << (8u * k);
    const u32 rgb = duetos::drivers::video::FramebufferUnpackColor(raw, fmt.layout);
    dst[0] = static_cast<u8>(rgb & 0xFFu);
    dst[1] = static_cast<u8>((rgb >> 8) & 0xFFu);
    dst[2] = static_cast<u8>((rgb >> 16) & 0xFFu);
    dst[3] = 0xFFu;
}

bool SendTile(DrshTransport& t, DrshSession& s, u8 channel_id, u16 x, u16 y, u16 w, u16 h, const u8* fb_base,
              u32 fb_pitch, const SourceFormat& fmt, u32 source_width, u32 source_height, u32 output_width,
              u32 output_height, u8* payload)
{
    u32 off = 0;
    payload[off++] = kSubTileBlit;
    WriteU16Be(&payload[off], x);
    off += 2;
    WriteU16Be(&payload[off], y);
    off += 2;
    WriteU16Be(&payload[off], w);
    off += 2;
    WriteU16Be(&payload[off], h);
    off += 2;
    // Copy pixels row-by-row and nearest-neighbour scale from the native
    // framebuffer into the dimensions negotiated in ChannelOpen. Native-size
    // requests naturally map each output coordinate to itself.
    for (u32 row = 0; row < h; ++row)
    {
        const u32 source_y = desktop_wire::ScaleCoordinate(static_cast<u32>(y) + row, output_height, source_height);
        for (u32 col = 0; col < w; ++col)
        {
            const u32 source_x = desktop_wire::ScaleCoordinate(static_cast<u32>(x) + col, output_width, source_width);
            const u8* src =
                fb_base + static_cast<u64>(source_y) * fb_pitch + static_cast<u64>(source_x) * fmt.bytes_per_pixel;
            ConvertPixelToBgra(src, fmt, &payload[off + col * 4u]);
        }
        off += static_cast<u32>(w) * 4u;
    }
    return SendFrame(t, s, kDrshFrameChannelData, channel_id, payload, off);
}

// Per-session block hash table. Heap-allocated by Resize, released by the
// destructor (every return path of the service). Thread affinity: owned by
// the one DesktopChannelService invocation; never shared.
class BlockHashTable
{
  public:
    BlockHashTable() = default;
    BlockHashTable(const BlockHashTable&) = delete;
    BlockHashTable& operator=(const BlockHashTable&) = delete;
    ~BlockHashTable() { Release(); }

    // (Re)size for an output viewport. Returns false (table left empty,
    // caller falls back to complete frames) on overflow or OOM.
    bool Resize(u32 out_w, u32 out_h)
    {
        Release();
        const u32 bx = (out_w + kBlockSize - 1) / kBlockSize;
        const u32 by = (out_h + kBlockSize - 1) / kBlockSize;
        if (bx == 0 || by == 0 || bx > 0xFFFFu || by > 0xFFFFu)
            return false;
        const u64 count = static_cast<u64>(bx) * by;
        void* mem = duetos::mm::KMalloc(count * sizeof(u64));
        if (mem == nullptr)
            return false;
        hashes_ = static_cast<u64*>(mem);
        for (u64 i = 0; i < count; ++i)
            hashes_[i] = 0;
        blocks_x_ = bx;
        blocks_y_ = by;
        return true;
    }

    bool Ready() const { return hashes_ != nullptr; }
    u32 BlocksX() const { return blocks_x_; }
    u32 BlocksY() const { return blocks_y_; }

    // Store `h` for block (bx, by); returns true iff it differs from the
    // previous value.
    bool Update(u32 bx, u32 by, u64 h)
    {
        u64& slot = hashes_[static_cast<u64>(by) * blocks_x_ + bx];
        const bool changed = (slot != h);
        slot = h;
        return changed;
    }

  private:
    void Release()
    {
        if (hashes_ != nullptr)
            duetos::mm::KFree(hashes_);
        hashes_ = nullptr;
        blocks_x_ = 0;
        blocks_y_ = 0;
    }

    u64* hashes_ = nullptr;
    u32 blocks_x_ = 0;
    u32 blocks_y_ = 0;
};

// FNV-1a over the raw source bytes that feed the output block.
DUETOS_NO_SANITIZE_WRAP u64 HashBlock(const u8* fb_base, u32 fb_pitch, const SourceFormat& fmt, u32 source_width,
                                      u32 source_height, u32 output_width, u32 output_height, u32 bx, u32 by, u32 bw,
                                      u32 bh)
{
    u64 h = desktop_wire::kFnvOffset;
    for (u32 row = 0; row < bh; ++row)
    {
        const u32 source_y = desktop_wire::ScaleCoordinate(by + row, output_height, source_height);
        for (u32 col = 0; col < bw; ++col)
        {
            const u32 source_x = desktop_wire::ScaleCoordinate(bx + col, output_width, source_width);
            const u8* src =
                fb_base + static_cast<u64>(source_y) * fb_pitch + static_cast<u64>(source_x) * fmt.bytes_per_pixel;
            for (u32 k = 0; k < fmt.bytes_per_pixel; ++k)
                h = (h ^ src[k]) * desktop_wire::kFnvPrime;
        }
    }
    return h;
}

// Send the output rectangle [x0,x1) x [y0,y1) as non-overlapping wire tiles.
// Returns false if the transport failed or a stop was requested.
bool SendRegion(DrshTransport& t, DrshSession& s, u8 channel_id, u32 x0, u32 y0, u32 x1, u32 y1, const u8* fb_base,
                u32 fb_pitch, const SourceFormat& fmt, u32 source_width, u32 source_height, u32 output_width,
                u32 output_height, u8* payload, volatile bool* stop_requested)
{
    for (u32 y = y0; y < y1; y += kTileH)
    {
        const u32 th = (y + kTileH > y1) ? (y1 - y) : kTileH;
        for (u32 x = x0; x < x1; x += kTileW)
        {
            if (stop_requested != nullptr && *stop_requested)
                return false;
            const u32 tw = (x + kTileW > x1) ? (x1 - x) : kTileW;
            if (!SendTile(t, s, channel_id, static_cast<u16>(x), static_cast<u16>(y), static_cast<u16>(tw),
                          static_cast<u16>(th), fb_base, fb_pitch, fmt, source_width, source_height, output_width,
                          output_height, payload))
                return false;
        }
    }
    return true;
}

void HandleInputKey(const u8* p, u32 plen)
{
    desktop_wire::KeyInput input{};
    if (!desktop_wire::DecodeKeyInput(p, plen, &input))
        return;
    duetos::drivers::input::KeyEvent ev{};
    ev.code = input.code;
    ev.modifiers = input.modifiers;
    ev.is_release = !input.pressed;
    duetos::drivers::input::KeyboardInjectEvent(ev);
}

// Mouse injection requires a PS/2-style 3-byte packet shape. The
// PS/2 driver's MouseInjectPacket lives in drivers/input/ps2mouse.h;
// we forward-declare and bridge to keep this TU's includes minimal.
} // namespace

} // namespace duetos::net::drsh::internal

namespace duetos::drivers::input
{
struct MousePacket
{
    u8 buttons;
    i8 dx;
    i8 dy;
};
void MouseInjectPacket(const MousePacket& p);
} // namespace duetos::drivers::input

namespace duetos::net::drsh::internal
{

namespace
{

void HandleInputMouse(const u8* p, u32 plen)
{
    if (plen < 6)
        return;
    i32 remaining_x = ReadI16Be(&p[1]);
    i32 remaining_y = ReadI16Be(&p[3]);
    const u8 buttons = p[5];
    // Preserve the full i16 wire delta across the PS/2 driver's i8 packet
    // shape. Repeating the same button mask does not create extra edges.
    do
    {
        duetos::drivers::input::MousePacket pk{};
        pk.buttons = buttons;
        pk.dx = desktop_wire::MouseDeltaStep(remaining_x);
        pk.dy = desktop_wire::MouseDeltaStep(remaining_y);
        duetos::drivers::input::MouseInjectPacket(pk);
        remaining_x -= pk.dx;
        remaining_y -= pk.dy;
    } while (remaining_x != 0 || remaining_y != 0);
}

} // namespace

// Pure, host-testable ResizeAck wire parser & viewport negotiation helper.
// Payload shape: subtype(1) == kResizeAck | width_be(2) | height_be(2).
// (0, 0) resets to native framebuffer dimensions; non-zero dimensions must
// lie within [1..kMaxResizeWidth] x [1..kMaxResizeHeight] and are clamped to
// the native framebuffer so the server never upscales or allocates unbounded
// frame geometry. Returns false without mutating outputs on any invalid input.
bool NegotiateDesktopResizeAck(const u8* payload, u32 plen, u32 source_width, u32 source_height, u32* cur_width,
                               u32* cur_height, bool* geometry_changed);

bool NegotiateDesktopResizeAck(const u8* payload, u32 plen, u32 source_width, u32 source_height, u32* cur_width,
                               u32* cur_height, bool* geometry_changed)
{
    if (payload == nullptr || cur_width == nullptr || cur_height == nullptr || plen != kResizeAckBytes ||
        payload[0] != kSubResizeAck)
    {
        return false;
    }
    if (!desktop_wire::FitsWireDimensions(source_width, source_height))
    {
        return false;
    }

    const u16 req_w = ReadU16Be(&payload[1]);
    const u16 req_h = ReadU16Be(&payload[3]);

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
        if (req_w > kMaxResizeWidth || req_h > kMaxResizeHeight ||
            (static_cast<u64>(req_w) * static_cast<u64>(req_h)) > kMaxResizePixels)
        {
            return false;
        }
        next_w = (req_w < source_width) ? static_cast<u32>(req_w) : source_width;
        next_h = (req_h < source_height) ? static_cast<u32>(req_h) : source_height;
    }

    if (!desktop_wire::FitsWireDimensions(next_w, next_h) ||
        (static_cast<u64>(next_w) * static_cast<u64>(next_h)) > kMaxResizePixels)
    {
        return false;
    }

    const bool changed = (next_w != *cur_width || next_h != *cur_height);
    *cur_width = next_w;
    *cur_height = next_h;
    if (geometry_changed != nullptr)
    {
        *geometry_changed = changed;
    }
    return true;
}

bool DesktopChannelService(DrshTransport& t, DrshSession& s, u8 channel_id, u16 requested_width, u16 requested_height,
                           volatile bool* stop_requested, u8 open_flags)
{
    const auto fb = duetos::drivers::video::FramebufferGet();
    const auto color_layout = duetos::drivers::video::FramebufferGetColorLayout();
    const bool format_ok = duetos::drivers::video::FramebufferAvailable() && (fb.bpp == 32 || fb.bpp == 24) &&
                           color_layout.bpp == fb.bpp &&
                           duetos::drivers::video::FramebufferColorLayoutValid(color_layout);
    if (!format_ok)
    {
        // Refuse cleanly: tell the client the framebuffer isn't a
        // shape we can stream, then close.
        (void)SendFrameStart(t, s, channel_id, 0, 0, 0);
        (void)SendFrame(t, s, kDrshFrameChannelClose, channel_id, nullptr, 0);
        return true;
    }

    const u32 source_width = fb.width;
    const u32 source_height = fb.height;
    u32 width =
        requested_width == 0 ? source_width : ((requested_width < source_width) ? requested_width : source_width);
    u32 height =
        requested_height == 0 ? source_height : ((requested_height < source_height) ? requested_height : source_height);
    if (!desktop_wire::FitsWireDimensions(width, height))
    {
        (void)SendFrameStart(t, s, channel_id, 0, 0, 0);
        (void)SendFrame(t, s, kDrshFrameChannelClose, channel_id, nullptr, 0);
        return true;
    }
    const u32 pitch = fb.pitch;
    SourceFormat fmt{};
    fmt.bytes_per_pixel = static_cast<u32>(fb.bpp) / 8u;
    fmt.native_bgra = (fb.bpp == 32 && color_layout.is_native_bgrx);
    fmt.layout = color_layout;
    const u8* fb_base = reinterpret_cast<const u8*>(fb.virt);
    bool dirty_retransmit = false;

    // Partial-frame state (only used when the client opted in).
    const bool partial_ok = (open_flags & desktop_wire::kOpenFlagPartialFrames) != 0;
    BlockHashTable block_hashes;
    u32 hashed_width = 0;
    u32 hashed_height = 0;
    bool need_full = true;
    u32 frames_since_full = 0;

    // One staging buffer per session. A function-static buffer would let two
    // authenticated desktop workers corrupt each other's encrypted tiles.
    u8 payload[kDrshMaxPayload];

    // ----------------------------- Main desktop loop.
    // Server pushes one full frame, then drains inbound control/input frames.
    while (true)
    {
        if (stop_requested != nullptr && *stop_requested)
            return false;
        // Resolve this frame's mode. Partial updates need the hash table to
        // match the current viewport; anything else forces a complete frame.
        bool track_changes = false;
        if (partial_ok)
        {
            if (!block_hashes.Ready() || hashed_width != width || hashed_height != height)
            {
                hashed_width = width;
                hashed_height = height;
                (void)block_hashes.Resize(width, height);
                need_full = true;
            }
            track_changes = block_hashes.Ready();
        }
        const bool send_partial = track_changes && !need_full && frames_since_full < kFullFrameInterval;

        if (!SendFrameStart(t, s, channel_id, width, height, 32, send_partial ? desktop_wire::kFrameFlagPartial : 0))
            return false;

        // ----- Push a full frame (or, in partial mode, only changed blocks) as tiles.
        if (!track_changes)
        {
            if (!SendRegion(t, s, channel_id, 0, 0, width, height, fb_base, pitch, fmt, source_width, source_height,
                            width, height, payload, stop_requested))
                return false;
        }
        else
        {
            for (u32 byi = 0; byi < block_hashes.BlocksY(); ++byi)
            {
                const u32 y0 = byi * kBlockSize;
                const u32 y1 = (y0 + kBlockSize > height) ? height : (y0 + kBlockSize);
                for (u32 bxi = 0; bxi < block_hashes.BlocksX(); ++bxi)
                {
                    if (stop_requested != nullptr && *stop_requested)
                        return false;
                    const u32 x0 = bxi * kBlockSize;
                    const u32 x1 = (x0 + kBlockSize > width) ? width : (x0 + kBlockSize);
                    const u64 h = HashBlock(fb_base, pitch, fmt, source_width, source_height, width, height, x0, y0,
                                            x1 - x0, y1 - y0);
                    const bool changed = block_hashes.Update(bxi, byi, h);
                    if (send_partial && !changed)
                        continue;
                    if (!SendRegion(t, s, channel_id, x0, y0, x1, y1, fb_base, pitch, fmt, source_width, source_height,
                                    width, height, payload, stop_requested))
                        return false;
                }
            }
            frames_since_full = send_partial ? frames_since_full + 1 : 0;
            need_full = false;
        }
        if (!SendFrameEnd(t, s, channel_id))
            return false;

        // Drain inbound frames until we handle one ChannelData frame (or close),
        // so Ping / Pong does not re-transmit an entire full-screen framebuffer.
        while (stop_requested == nullptr || !*stop_requested)
        {
            u32 plen = 0;
            u8 type = 0;
            u8 chan = 0;
            if (!RecvFrame(t, s, &type, &chan, payload, &plen))
                return false;
            if (type == kDrshFramePing && (chan == channel_id || chan == kDrshChannelControl))
            {
                if (!SendFrame(t, s, kDrshFramePong, kDrshChannelControl, nullptr, 0))
                    return false;
                continue;
            }
            if (chan != channel_id)
                return false;
            if (type == kDrshFrameChannelClose)
            {
                KLOG_INFO("net/drsh", "desktop channel: close requested by client");
                return true;
            }
            if (type != kDrshFrameChannelData || plen == 0)
                continue;
            switch (payload[0])
            {
            case kSubInputKey:
                HandleInputKey(payload, plen);
                break;
            case kSubInputMouse:
                HandleInputMouse(payload, plen);
                break;
            case kSubResizeAck:
            {
                bool changed = false;
                if (NegotiateDesktopResizeAck(payload, plen, source_width, source_height, &width, &height, &changed))
                {
                    if (changed)
                    {
                        dirty_retransmit = true;
                        need_full = true;
                        KLOG_INFO_A2V(duetos::core::LogArea::Net, "net/drsh", "desktop channel: resize negotiated",
                                      "width", width, "height", height);
                    }
                    else
                    {
                        KLOG_DEBUG_A(duetos::core::LogArea::Net, "net/drsh",
                                     "desktop channel: resize ack matches active viewport");
                    }
                }
                else
                {
                    KLOG_WARN_AV(duetos::core::LogArea::Net, "net/drsh",
                                 "desktop channel: rejected invalid ResizeAck payload", plen);
                }
                break;
            }
            default:
                // Unknown sub-type: ignore.
                break;
            }
            break;
        }
        if (dirty_retransmit)
        {
            dirty_retransmit = false;
            continue;
        }
        // Yield a tick so we don't full-rate stream when nothing
        // is moving on the framebuffer.
        duetos::sched::SchedSleepTicks(2);
    }
    return false;
}

} // namespace duetos::net::drsh::internal
