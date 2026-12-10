#pragma once

#include "util/types.h"

/*
 * DuetOS — Remote Desktop (RDP-compatible) wire protocol codec.
 *
 * Freestanding, zero-allocation, strictly bounds-checked codecs for:
 *   1. TPKT (RFC 1006) + X.224 (ISO 8073) Connection Request / Confirm
 *      with optional MS-RDPBCGR RDP Negotiation Request/Response/Failure.
 *   2. MCS Connect-Initial / Connect-Response and Domain-MCSPDU
 *      AttachUser / ChannelJoin Request & Confirm frames.
 *   3. Dirty framebuffer tile encoder/decoder (`RdpTileHeader`) with
 *      raw and packetized RLE compression for BGRA32 (4 Bpp) and
 *      RGB565 (2 Bpp), enforcing strict decompression bounds against
 *      crafted run lengths and integer overflow.
 *   4. MS-RDPBCGR Fast-Path keyboard scancode & pointer
 *      (move / left / right / middle / wheel) input PDU codec.
 */

namespace duetos::net::rdp
{

inline constexpr u8 kTpktVersion = 0x03u;
inline constexpr usize kTpktHeaderBytes = 4u;
inline constexpr usize kX224DataHeaderBytes = 3u;
inline constexpr usize kX224ConnFixedBytes = 7u;
inline constexpr usize kRdpNegBlockBytes = 8u;

inline constexpr u8 kX224TpduConnReq = 0xE0u;
inline constexpr u8 kX224TpduConnCfm = 0xD0u;
inline constexpr u8 kX224TpduData = 0xF0u;
inline constexpr u8 kX224DataEot = 0x80u;

inline constexpr u8 kRdpNegReqType = 0x01u;
inline constexpr u8 kRdpNegRspType = 0x02u;
inline constexpr u8 kRdpNegFailType = 0x03u;

inline constexpr u32 kRdpProtoRdp = 0x00000000u;
inline constexpr u32 kRdpProtoSsl = 0x00000001u;
inline constexpr u32 kRdpProtoHybrid = 0x00000002u;

inline constexpr u8 kRdpMaxChannels = 8u;
inline constexpr u16 kRdpMaxFbDim = 8192u;
inline constexpr u16 kRdpMaxTileDim = 256u;
inline constexpr u32 kRdpMaxTilePixels = 65536u;
inline constexpr usize kRdpTileHeaderWireBytes = 16u;

inline constexpr u8 kRdpMaxInputEvents = 15u;

// Keyboard fast-path event flags (MS-RDPBCGR 2.2.8.1.2.2.1).
inline constexpr u8 kRdpKeyRelease = 0x01u;
inline constexpr u8 kRdpKeyExtended = 0x02u;
inline constexpr u8 kRdpKeyExtended1 = 0x04u;

// Pointer event flags (MS-RDPBCGR 2.2.8.1.1.3.1.1.3).
inline constexpr u16 kRdpPtrWheelMask = 0x00FFu;
inline constexpr u16 kRdpPtrWheelNeg = 0x0100u;
inline constexpr u16 kRdpPtrWheel = 0x0200u;
inline constexpr u16 kRdpPtrMove = 0x0800u;
inline constexpr u16 kRdpPtrLeft = 0x1000u;
inline constexpr u16 kRdpPtrRight = 0x2000u;
inline constexpr u16 kRdpPtrMiddle = 0x4000u;
inline constexpr u16 kRdpPtrDown = 0x8000u;

struct X224ConnectionPdu
{
    u8 tpdu_type; // kX224TpduConnReq or kX224TpduConnCfm
    u16 dst_ref;
    u16 src_ref;
    u8 class_opt;
    bool has_rdp_neg;
    u8 neg_type; // kRdpNegReqType, kRdpNegRspType, or kRdpNegFailType
    u8 neg_flags;
    u32 protocols; // requestedProtocols / selectedProtocol / failureCode
};

struct McsConnectPdu
{
    bool is_response;
    u8 result; // 0 = rt-successful
    u16 desktop_width;
    u16 desktop_height;
    u16 color_depth_bpp; // 16 or 32
    u16 max_channels;
    u16 max_users;
    u32 max_pdu_size;
    u8 channel_count;
    u16 channel_ids[kRdpMaxChannels];
};

enum class McsChannelOp : u8
{
    AttachUserReq = 0x28u,
    AttachUserCfm = 0x2Eu,
    ChannelJoinReq = 0x38u,
    ChannelJoinCfm = 0x3Eu,
};

struct McsChannelPdu
{
    McsChannelOp op;
    u8 result;
    u16 initiator_id;
    u16 channel_id;
    u16 joined_channel_id;
};

enum class RdpPixelFormat : u8
{
    Rgb565 = 1u,
    Bgra32 = 2u,
};

enum class RdpTileEncoding : u8
{
    RawRgb565 = 0x01u,
    RawBgra32 = 0x02u,
    RleRgb565 = 0x11u,
    RleBgra32 = 0x12u,
};

struct RdpTileHeader
{
    u16 x;
    u16 y;
    u16 w;
    u16 h;
    RdpTileEncoding encoding;
    u8 flags;
    u16 reserved;
    u32 payload_len;
};

enum class RdpInputKind : u8
{
    KeyboardScancode = 0u,
    Pointer = 1u,
};

struct RdpInputEvent
{
    RdpInputKind kind;
    u8 scancode;
    u8 kbd_flags;
    u16 ptr_flags;
    u16 x;
    u16 y;
    i16 wheel_delta; // signed [-256, 255] when (ptr_flags & kRdpPtrWheel) != 0
};

struct RdpFastPathInputPdu
{
    u8 event_count;
    RdpInputEvent events[kRdpMaxInputEvents];
};

/// Encode a TPKT + X.224 Connection Request or Confirm PDU.
bool EncodeX224ConnectionPdu(const X224ConnectionPdu& pdu, u8* out, usize out_cap, usize* out_len);

/// Decode and strictly validate a TPKT + X.224 Connection Request or Confirm PDU.
bool DecodeX224ConnectionPdu(const u8* buf, usize buf_len, X224ConnectionPdu* out);

/// Encode a TPKT + X.224 Data + MCS Connect-Initial / Connect-Response PDU.
bool EncodeMcsConnectPdu(const McsConnectPdu& pdu, u8* out, usize out_cap, usize* out_len);

/// Decode and strictly validate a TPKT + X.224 Data + MCS Connect PDU.
bool DecodeMcsConnectPdu(const u8* buf, usize buf_len, McsConnectPdu* out);

/// Encode a TPKT + X.224 Data + MCS AttachUser / ChannelJoin PDU.
bool EncodeMcsChannelPdu(const McsChannelPdu& pdu, u8* out, usize out_cap, usize* out_len);

/// Decode and strictly validate a TPKT + X.224 Data + MCS AttachUser / ChannelJoin PDU.
bool DecodeMcsChannelPdu(const u8* buf, usize buf_len, McsChannelPdu* out);

/// Bytes per pixel for `fmt` (2 for Rgb565, 4 for Bgra32, 0 for invalid).
u32 RdpBytesPerPixel(RdpPixelFormat fmt);

/// Encode a dirty framebuffer tile (`w * h` contiguous pixels) into wire format
/// (`RdpTileHeader` + raw or RLE-compressed payload).
bool EncodeRdpTile(u16 x, u16 y, u16 w, u16 h, RdpPixelFormat fmt, bool use_rle, const u8* pixels, usize pixels_len,
                   u8* out, usize out_cap, usize* out_len);

/// Decode a wire framebuffer tile into `out_hdr` and `out_pixels[0..*out_pixels_len)`.
/// Enforces strict run-length, overflow, and exact pixel-count bounds validation.
bool DecodeRdpTile(const u8* wire, usize wire_len, RdpTileHeader* out_hdr, u8* out_pixels, usize out_pixels_cap,
                   usize* out_pixels_len);

/// Copy a decoded tile's pixel buffer into a destination framebuffer with full
/// rectangle and stride bounds checking.
bool ApplyRdpTileToFramebuffer(const RdpTileHeader& hdr, const u8* tile_pixels, usize tile_pixels_len, u8* fb, u16 fb_w,
                               u16 fb_h, u32 fb_stride_bytes);

/// Encode a Fast-Path keyboard scancode / pointer input PDU.
bool EncodeFastPathInputPdu(const RdpFastPathInputPdu& pdu, u8* out, usize out_cap, usize* out_len);

/// Decode and strictly validate a Fast-Path keyboard scancode / pointer input PDU.
bool DecodeFastPathInputPdu(const u8* buf, usize buf_len, RdpFastPathInputPdu* out);

} // namespace duetos::net::rdp
