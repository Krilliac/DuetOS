#include "net/rdp_proto.h"

namespace duetos::net::rdp
{

namespace
{

inline u16 LoadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

inline void StoreBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

inline u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline void CopyBytes(u8* dst, const u8* src, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

inline bool PixelEqual(const u8* a, const u8* b, u32 bpp)
{
    for (u32 i = 0u; i < bpp; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

bool WriteTpktHeader(u8* out, usize total_len)
{
    if (total_len < kTpktHeaderBytes || total_len > 0xFFFFu)
    {
        return false;
    }
    out[0] = kTpktVersion;
    out[1] = 0x00u;
    StoreBe16(out + 2u, static_cast<u16>(total_len));
    return true;
}

bool ReadTpktHeader(const u8* buf, usize buf_len, usize* out_tpkt_len)
{
    if (buf == nullptr || out_tpkt_len == nullptr || buf_len < kTpktHeaderBytes)
    {
        return false;
    }
    if (buf[0] != kTpktVersion || buf[1] != 0x00u)
    {
        return false;
    }
    const usize tpkt_len = static_cast<usize>(LoadBe16(buf + 2u));
    if (tpkt_len < kTpktHeaderBytes || tpkt_len > buf_len)
    {
        return false;
    }
    *out_tpkt_len = tpkt_len;
    return true;
}

void WriteX224DataHeader(u8* out)
{
    out[0] = 0x02u;
    out[1] = kX224TpduData;
    out[2] = kX224DataEot;
}

bool CheckX224DataHeader(const u8* p)
{
    return p[0] == 0x02u && p[1] == kX224TpduData && p[2] == kX224DataEot;
}

bool EncodingInfo(RdpTileEncoding enc, u32* out_bpp, bool* out_is_rle)
{
    switch (enc)
    {
    case RdpTileEncoding::RawRgb565:
        *out_bpp = 2u;
        *out_is_rle = false;
        return true;
    case RdpTileEncoding::RawBgra32:
        *out_bpp = 4u;
        *out_is_rle = false;
        return true;
    case RdpTileEncoding::RleRgb565:
        *out_bpp = 2u;
        *out_is_rle = true;
        return true;
    case RdpTileEncoding::RleBgra32:
        *out_bpp = 4u;
        *out_is_rle = true;
        return true;
    default:
        return false;
    }
}

bool EncodeRlePixels(const u8* pixels, u32 total_pixels, u32 bpp, u8* out, usize out_cap, usize* out_len)
{
    usize dst = 0u;
    u32 idx = 0u;
    while (idx < total_pixels)
    {
        // Measure identical pixel run starting at `idx`, capped at 128 pixels.
        u32 run = 1u;
        const u8* p0 = pixels + static_cast<usize>(idx) * bpp;
        while (idx + run < total_pixels && run < 128u &&
               PixelEqual(p0, pixels + static_cast<usize>(idx + run) * bpp, bpp))
        {
            ++run;
        }

        if (run >= 2u)
        {
            const usize need = 1u + static_cast<usize>(bpp);
            if (out_cap - dst < need)
            {
                return false;
            }
            out[dst++] = static_cast<u8>(0x80u | static_cast<u8>(run - 1u));
            CopyBytes(out + dst, p0, bpp);
            dst += bpp;
            idx += run;
        }
        else
        {
            // Accumulate literal run until a repeat of >= 2 starts or 128 pixels reached.
            const u32 lit_start = idx;
            u32 lit_count = 1u;
            ++idx;
            while (idx < total_pixels && lit_count < 128u)
            {
                if (idx + 1u < total_pixels && PixelEqual(pixels + static_cast<usize>(idx) * bpp,
                                                          pixels + static_cast<usize>(idx + 1u) * bpp, bpp))
                {
                    break;
                }
                ++lit_count;
                ++idx;
            }
            const usize raw_bytes = static_cast<usize>(lit_count) * bpp;
            if (out_cap - dst < 1u + raw_bytes)
            {
                return false;
            }
            out[dst++] = static_cast<u8>(lit_count - 1u);
            CopyBytes(out + dst, pixels + static_cast<usize>(lit_start) * bpp, raw_bytes);
            dst += raw_bytes;
        }
    }

    *out_len = dst;
    return true;
}

bool DecodeRlePixels(const u8* payload, usize payload_len, u32 total_pixels, u32 bpp, u8* out_pixels,
                     usize out_pixels_cap)
{
    const usize expected_bytes = static_cast<usize>(total_pixels) * bpp;
    if (out_pixels_cap < expected_bytes)
    {
        return false;
    }

    usize src = 0u;
    u32 written_pixels = 0u;
    while (src < payload_len)
    {
        const u8 ctrl = payload[src++];
        const bool is_repeat = (ctrl & 0x80u) != 0u;
        const u32 run_len = static_cast<u32>(ctrl & 0x7Fu) + 1u;

        // Bounds check BEFORE writing a single byte (prevents crafted run-length overruns).
        if (run_len > total_pixels - written_pixels)
        {
            return false;
        }

        if (is_repeat)
        {
            if (payload_len - src < bpp)
            {
                return false;
            }
            const u8* px = payload + src;
            src += bpp;
            for (u32 r = 0u; r < run_len; ++r)
            {
                CopyBytes(out_pixels + static_cast<usize>(written_pixels + r) * bpp, px, bpp);
            }
        }
        else
        {
            const usize need_bytes = static_cast<usize>(run_len) * bpp;
            if (payload_len - src < need_bytes)
            {
                return false;
            }
            CopyBytes(out_pixels + static_cast<usize>(written_pixels) * bpp, payload + src, need_bytes);
            src += need_bytes;
        }
        written_pixels += run_len;
    }

    // Must decode the exact expected tile pixel count (rejects under-decoded streams).
    return written_pixels == total_pixels;
}

} // namespace

bool EncodeX224ConnectionPdu(const X224ConnectionPdu& pdu, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;

    if (pdu.tpdu_type != kX224TpduConnReq && pdu.tpdu_type != kX224TpduConnCfm)
    {
        return false;
    }
    if (pdu.has_rdp_neg)
    {
        if (pdu.tpdu_type == kX224TpduConnReq && pdu.neg_type != kRdpNegReqType)
        {
            return false;
        }
        if (pdu.tpdu_type == kX224TpduConnCfm && pdu.neg_type != kRdpNegRspType && pdu.neg_type != kRdpNegFailType)
        {
            return false;
        }
    }

    const usize var_len = pdu.has_rdp_neg ? kRdpNegBlockBytes : 0u;
    const usize total_len = kTpktHeaderBytes + kX224ConnFixedBytes + var_len;
    if (out_cap < total_len)
    {
        return false;
    }
    if (!WriteTpktHeader(out, total_len))
    {
        return false;
    }

    // X.224 fixed header: LI excludes the LI byte itself (6 + var_len).
    out[4] = static_cast<u8>(6u + var_len);
    out[5] = pdu.tpdu_type;
    StoreBe16(out + 6u, pdu.dst_ref);
    StoreBe16(out + 8u, pdu.src_ref);
    out[10] = pdu.class_opt;

    if (pdu.has_rdp_neg)
    {
        out[11] = pdu.neg_type;
        out[12] = pdu.neg_flags;
        StoreLe16(out + 13u, static_cast<u16>(kRdpNegBlockBytes));
        StoreLe32(out + 15u, pdu.protocols);
    }

    *out_len = total_len;
    return true;
}

bool DecodeX224ConnectionPdu(const u8* buf, usize buf_len, X224ConnectionPdu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = {};

    usize tpkt_len = 0u;
    if (!ReadTpktHeader(buf, buf_len, &tpkt_len))
    {
        return false;
    }
    if (tpkt_len < kTpktHeaderBytes + kX224ConnFixedBytes)
    {
        return false;
    }

    const u8 li = buf[4];
    if (li < 6u || static_cast<usize>(li) + 5u != tpkt_len)
    {
        return false;
    }

    const u8 tpdu_type = buf[5];
    if (tpdu_type != kX224TpduConnReq && tpdu_type != kX224TpduConnCfm)
    {
        return false;
    }

    out->tpdu_type = tpdu_type;
    out->dst_ref = LoadBe16(buf + 6u);
    out->src_ref = LoadBe16(buf + 8u);
    out->class_opt = buf[10];

    const usize var_len = tpkt_len - (kTpktHeaderBytes + kX224ConnFixedBytes);
    if (var_len == 0u)
    {
        out->has_rdp_neg = false;
        return true;
    }
    if (var_len != kRdpNegBlockBytes)
    {
        *out = {};
        return false;
    }

    const u8 neg_type = buf[11];
    const u8 neg_flags = buf[12];
    const u16 neg_len = LoadLe16(buf + 13u);
    if (neg_len != kRdpNegBlockBytes)
    {
        *out = {};
        return false;
    }
    if (tpdu_type == kX224TpduConnReq && neg_type != kRdpNegReqType)
    {
        *out = {};
        return false;
    }
    if (tpdu_type == kX224TpduConnCfm && neg_type != kRdpNegRspType && neg_type != kRdpNegFailType)
    {
        *out = {};
        return false;
    }

    out->has_rdp_neg = true;
    out->neg_type = neg_type;
    out->neg_flags = neg_flags;
    out->protocols = LoadLe32(buf + 15u);
    return true;
}

bool EncodeMcsConnectPdu(const McsConnectPdu& pdu, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;

    if (pdu.desktop_width == 0u || pdu.desktop_height == 0u || pdu.desktop_width > kRdpMaxFbDim ||
        pdu.desktop_height > kRdpMaxFbDim)
    {
        return false;
    }
    if (pdu.color_depth_bpp != 16u && pdu.color_depth_bpp != 32u)
    {
        return false;
    }
    if (pdu.channel_count > kRdpMaxChannels)
    {
        return false;
    }

    // Body: 16 fixed bytes + 2 bytes per channel ID (max 32 bytes, fits in 1-byte BER length).
    const usize body_len = 16u + static_cast<usize>(pdu.channel_count) * 2u;
    const usize ber_hdr_len = 3u; // 0x7F, 0x65|0x66, 1-byte definite length (< 128)
    const usize total_len = kTpktHeaderBytes + kX224DataHeaderBytes + ber_hdr_len + body_len;
    if (out_cap < total_len)
    {
        return false;
    }
    if (!WriteTpktHeader(out, total_len))
    {
        return false;
    }

    WriteX224DataHeader(out + kTpktHeaderBytes);
    usize pos = kTpktHeaderBytes + kX224DataHeaderBytes;
    out[pos++] = 0x7Fu;
    out[pos++] = pdu.is_response ? 0x66u : 0x65u;
    out[pos++] = static_cast<u8>(body_len);

    out[pos++] = pdu.is_response ? pdu.result : 0u;
    out[pos++] = pdu.channel_count;
    StoreLe16(out + pos, pdu.desktop_width);
    pos += 2u;
    StoreLe16(out + pos, pdu.desktop_height);
    pos += 2u;
    StoreLe16(out + pos, pdu.color_depth_bpp);
    pos += 2u;
    StoreLe16(out + pos, pdu.max_channels);
    pos += 2u;
    StoreLe16(out + pos, pdu.max_users);
    pos += 2u;
    StoreLe32(out + pos, pdu.max_pdu_size);
    pos += 4u;

    for (u8 i = 0u; i < pdu.channel_count; ++i)
    {
        StoreLe16(out + pos, pdu.channel_ids[i]);
        pos += 2u;
    }

    *out_len = total_len;
    return true;
}

bool DecodeMcsConnectPdu(const u8* buf, usize buf_len, McsConnectPdu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = {};

    usize tpkt_len = 0u;
    if (!ReadTpktHeader(buf, buf_len, &tpkt_len))
    {
        return false;
    }
    const usize min_hdr = kTpktHeaderBytes + kX224DataHeaderBytes + 3u;
    if (tpkt_len < min_hdr)
    {
        return false;
    }
    if (!CheckX224DataHeader(buf + kTpktHeaderBytes))
    {
        return false;
    }

    usize pos = kTpktHeaderBytes + kX224DataHeaderBytes;
    if (buf[pos] != 0x7Fu || (buf[pos + 1u] != 0x65u && buf[pos + 1u] != 0x66u))
    {
        return false;
    }
    const bool is_response = (buf[pos + 1u] == 0x66u);
    pos += 2u;

    // Decode definite BER length (short form < 128, or 1/2-byte long form).
    const u8 len_b0 = buf[pos++];
    usize body_len = 0u;
    if ((len_b0 & 0x80u) == 0u)
    {
        body_len = static_cast<usize>(len_b0);
    }
    else if (len_b0 == 0x81u)
    {
        if (tpkt_len - pos < 1u)
        {
            return false;
        }
        body_len = static_cast<usize>(buf[pos++]);
    }
    else if (len_b0 == 0x82u)
    {
        if (tpkt_len - pos < 2u)
        {
            return false;
        }
        body_len = static_cast<usize>(LoadBe16(buf + pos));
        pos += 2u;
    }
    else
    {
        return false;
    }

    if (body_len < 16u || tpkt_len - pos != body_len)
    {
        return false;
    }

    const u8 result = buf[pos++];
    const u8 ch_count = buf[pos++];
    if (ch_count > kRdpMaxChannels)
    {
        return false;
    }
    if (body_len != 16u + static_cast<usize>(ch_count) * 2u)
    {
        return false;
    }

    const u16 width = LoadLe16(buf + pos);
    pos += 2u;
    const u16 height = LoadLe16(buf + pos);
    pos += 2u;
    const u16 bpp = LoadLe16(buf + pos);
    pos += 2u;
    const u16 max_ch = LoadLe16(buf + pos);
    pos += 2u;
    const u16 max_usr = LoadLe16(buf + pos);
    pos += 2u;
    const u32 max_pdu = LoadLe32(buf + pos);
    pos += 4u;

    if (width == 0u || height == 0u || width > kRdpMaxFbDim || height > kRdpMaxFbDim)
    {
        return false;
    }
    if (bpp != 16u && bpp != 32u)
    {
        return false;
    }

    out->is_response = is_response;
    out->result = result;
    out->desktop_width = width;
    out->desktop_height = height;
    out->color_depth_bpp = bpp;
    out->max_channels = max_ch;
    out->max_users = max_usr;
    out->max_pdu_size = max_pdu;
    out->channel_count = ch_count;
    for (u8 i = 0u; i < ch_count; ++i)
    {
        out->channel_ids[i] = LoadLe16(buf + pos);
        pos += 2u;
    }

    return true;
}

bool EncodeMcsChannelPdu(const McsChannelPdu& pdu, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;

    usize mcs_len = 0u;
    switch (pdu.op)
    {
    case McsChannelOp::AttachUserReq:
        mcs_len = 1u;
        break;
    case McsChannelOp::AttachUserCfm:
        mcs_len = 4u;
        break;
    case McsChannelOp::ChannelJoinReq:
        mcs_len = 5u;
        break;
    case McsChannelOp::ChannelJoinCfm:
        mcs_len = 8u;
        break;
    default:
        return false;
    }

    const usize total_len = kTpktHeaderBytes + kX224DataHeaderBytes + mcs_len;
    if (out_cap < total_len)
    {
        return false;
    }
    if (!WriteTpktHeader(out, total_len))
    {
        return false;
    }

    WriteX224DataHeader(out + kTpktHeaderBytes);
    usize pos = kTpktHeaderBytes + kX224DataHeaderBytes;
    out[pos++] = static_cast<u8>(pdu.op);

    switch (pdu.op)
    {
    case McsChannelOp::AttachUserReq:
        break;
    case McsChannelOp::AttachUserCfm:
        out[pos++] = pdu.result;
        StoreBe16(out + pos, pdu.initiator_id);
        break;
    case McsChannelOp::ChannelJoinReq:
        StoreBe16(out + pos, pdu.initiator_id);
        StoreBe16(out + pos + 2u, pdu.channel_id);
        break;
    case McsChannelOp::ChannelJoinCfm:
        out[pos++] = pdu.result;
        StoreBe16(out + pos, pdu.initiator_id);
        StoreBe16(out + pos + 2u, pdu.channel_id);
        StoreBe16(out + pos + 4u, pdu.joined_channel_id);
        break;
    }

    *out_len = total_len;
    return true;
}

bool DecodeMcsChannelPdu(const u8* buf, usize buf_len, McsChannelPdu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = {};

    usize tpkt_len = 0u;
    if (!ReadTpktHeader(buf, buf_len, &tpkt_len))
    {
        return false;
    }
    const usize prefix_len = kTpktHeaderBytes + kX224DataHeaderBytes;
    if (tpkt_len < prefix_len + 1u || !CheckX224DataHeader(buf + kTpktHeaderBytes))
    {
        return false;
    }

    const usize mcs_len = tpkt_len - prefix_len;
    const u8* mcs = buf + prefix_len;
    const u8 op = mcs[0];

    if (op == static_cast<u8>(McsChannelOp::AttachUserReq))
    {
        if (mcs_len != 1u)
        {
            return false;
        }
        out->op = McsChannelOp::AttachUserReq;
        return true;
    }
    if (op == static_cast<u8>(McsChannelOp::AttachUserCfm))
    {
        if (mcs_len != 4u)
        {
            return false;
        }
        out->op = McsChannelOp::AttachUserCfm;
        out->result = mcs[1];
        out->initiator_id = LoadBe16(mcs + 2u);
        return true;
    }
    if (op == static_cast<u8>(McsChannelOp::ChannelJoinReq))
    {
        if (mcs_len != 5u)
        {
            return false;
        }
        out->op = McsChannelOp::ChannelJoinReq;
        out->initiator_id = LoadBe16(mcs + 1u);
        out->channel_id = LoadBe16(mcs + 3u);
        return true;
    }
    if (op == static_cast<u8>(McsChannelOp::ChannelJoinCfm))
    {
        if (mcs_len != 8u)
        {
            return false;
        }
        out->op = McsChannelOp::ChannelJoinCfm;
        out->result = mcs[1];
        out->initiator_id = LoadBe16(mcs + 2u);
        out->channel_id = LoadBe16(mcs + 4u);
        out->joined_channel_id = LoadBe16(mcs + 6u);
        return true;
    }

    return false;
}

u32 RdpBytesPerPixel(RdpPixelFormat fmt)
{
    switch (fmt)
    {
    case RdpPixelFormat::Rgb565:
        return 2u;
    case RdpPixelFormat::Bgra32:
        return 4u;
    default:
        return 0u;
    }
}

bool EncodeRdpTile(u16 x, u16 y, u16 w, u16 h, RdpPixelFormat fmt, bool use_rle, const u8* pixels, usize pixels_len,
                   u8* out, usize out_cap, usize* out_len)
{
    if (pixels == nullptr || out == nullptr || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;

    const u32 bpp = RdpBytesPerPixel(fmt);
    if (bpp == 0u || w == 0u || h == 0u || w > kRdpMaxTileDim || h > kRdpMaxTileDim)
    {
        return false;
    }
    if (static_cast<u32>(x) + static_cast<u32>(w) > 0xFFFFu || static_cast<u32>(y) + static_cast<u32>(h) > 0xFFFFu)
    {
        return false;
    }

    const u32 total_pixels = static_cast<u32>(w) * static_cast<u32>(h);
    const usize expected_pixel_bytes = static_cast<usize>(total_pixels) * bpp;
    if (total_pixels > kRdpMaxTilePixels || pixels_len != expected_pixel_bytes)
    {
        return false;
    }
    if (out_cap < kRdpTileHeaderWireBytes)
    {
        return false;
    }

    RdpTileEncoding enc = RdpTileEncoding::RawBgra32;
    if (fmt == RdpPixelFormat::Rgb565)
    {
        enc = use_rle ? RdpTileEncoding::RleRgb565 : RdpTileEncoding::RawRgb565;
    }
    else
    {
        enc = use_rle ? RdpTileEncoding::RleBgra32 : RdpTileEncoding::RawBgra32;
    }

    usize payload_len = 0u;
    if (use_rle)
    {
        if (!EncodeRlePixels(pixels, total_pixels, bpp, out + kRdpTileHeaderWireBytes,
                             out_cap - kRdpTileHeaderWireBytes, &payload_len))
        {
            return false;
        }
    }
    else
    {
        if (out_cap - kRdpTileHeaderWireBytes < expected_pixel_bytes)
        {
            return false;
        }
        CopyBytes(out + kRdpTileHeaderWireBytes, pixels, expected_pixel_bytes);
        payload_len = expected_pixel_bytes;
    }

    StoreLe16(out + 0u, x);
    StoreLe16(out + 2u, y);
    StoreLe16(out + 4u, w);
    StoreLe16(out + 6u, h);
    out[8] = static_cast<u8>(enc);
    out[9] = 0u;
    StoreLe16(out + 10u, 0u);
    StoreLe32(out + 12u, static_cast<u32>(payload_len));

    *out_len = kRdpTileHeaderWireBytes + payload_len;
    return true;
}

bool DecodeRdpTile(const u8* wire, usize wire_len, RdpTileHeader* out_hdr, u8* out_pixels, usize out_pixels_cap,
                   usize* out_pixels_len)
{
    if (out_hdr == nullptr || out_pixels == nullptr || out_pixels_len == nullptr)
    {
        return false;
    }
    *out_hdr = {};
    *out_pixels_len = 0u;

    if (wire == nullptr || wire_len < kRdpTileHeaderWireBytes)
    {
        return false;
    }

    RdpTileHeader hdr{};
    hdr.x = LoadLe16(wire + 0u);
    hdr.y = LoadLe16(wire + 2u);
    hdr.w = LoadLe16(wire + 4u);
    hdr.h = LoadLe16(wire + 6u);
    hdr.encoding = static_cast<RdpTileEncoding>(wire[8]);
    hdr.flags = wire[9];
    hdr.reserved = LoadLe16(wire + 10u);
    hdr.payload_len = LoadLe32(wire + 12u);

    if (hdr.flags != 0u || hdr.reserved != 0u)
    {
        return false;
    }
    if (hdr.w == 0u || hdr.h == 0u || hdr.w > kRdpMaxTileDim || hdr.h > kRdpMaxTileDim)
    {
        return false;
    }
    if (static_cast<u32>(hdr.x) + static_cast<u32>(hdr.w) > 0xFFFFu ||
        static_cast<u32>(hdr.y) + static_cast<u32>(hdr.h) > 0xFFFFu)
    {
        return false;
    }

    u32 bpp = 0u;
    bool is_rle = false;
    if (!EncodingInfo(hdr.encoding, &bpp, &is_rle))
    {
        return false;
    }

    // Overflow-safe check of payload bounds against wire buffer.
    if (static_cast<usize>(hdr.payload_len) > wire_len - kRdpTileHeaderWireBytes)
    {
        return false;
    }

    const u32 total_pixels = static_cast<u32>(hdr.w) * static_cast<u32>(hdr.h);
    if (total_pixels > kRdpMaxTilePixels)
    {
        return false;
    }
    const usize expected_pixel_bytes = static_cast<usize>(total_pixels) * bpp;
    if (out_pixels_cap < expected_pixel_bytes)
    {
        return false;
    }

    const u8* payload = wire + kRdpTileHeaderWireBytes;
    if (is_rle)
    {
        if (!DecodeRlePixels(payload, static_cast<usize>(hdr.payload_len), total_pixels, bpp, out_pixels,
                             out_pixels_cap))
        {
            return false;
        }
    }
    else
    {
        if (static_cast<usize>(hdr.payload_len) != expected_pixel_bytes)
        {
            return false;
        }
        CopyBytes(out_pixels, payload, expected_pixel_bytes);
    }

    *out_hdr = hdr;
    *out_pixels_len = expected_pixel_bytes;
    return true;
}

bool ApplyRdpTileToFramebuffer(const RdpTileHeader& hdr, const u8* tile_pixels, usize tile_pixels_len, u8* fb, u16 fb_w,
                               u16 fb_h, u32 fb_stride_bytes)
{
    if (tile_pixels == nullptr || fb == nullptr || fb_w == 0u || fb_h == 0u || hdr.w == 0u || hdr.h == 0u)
    {
        return false;
    }
    u32 bpp = 0u;
    bool is_rle = false;
    if (!EncodingInfo(hdr.encoding, &bpp, &is_rle))
    {
        return false;
    }
    if (static_cast<u32>(hdr.x) + static_cast<u32>(hdr.w) > static_cast<u32>(fb_w) ||
        static_cast<u32>(hdr.y) + static_cast<u32>(hdr.h) > static_cast<u32>(fb_h))
    {
        return false;
    }
    const u32 min_stride = static_cast<u32>(fb_w) * bpp;
    if (fb_stride_bytes < min_stride)
    {
        return false;
    }
    const usize row_bytes = static_cast<usize>(hdr.w) * bpp;
    const usize total_bytes = row_bytes * static_cast<usize>(hdr.h);
    if (tile_pixels_len != total_bytes)
    {
        return false;
    }

    for (u16 row = 0u; row < hdr.h; ++row)
    {
        const usize dst_off = static_cast<usize>(static_cast<u32>(hdr.y) + static_cast<u32>(row)) * fb_stride_bytes +
                              static_cast<usize>(hdr.x) * bpp;
        CopyBytes(fb + dst_off, tile_pixels + static_cast<usize>(row) * row_bytes, row_bytes);
    }
    return true;
}

bool EncodeFastPathInputPdu(const RdpFastPathInputPdu& pdu, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;

    if (pdu.event_count == 0u || pdu.event_count > kRdpMaxInputEvents)
    {
        return false;
    }

    // Pass 1: validate events and compute exact event payload size.
    usize events_bytes = 0u;
    for (u8 i = 0u; i < pdu.event_count; ++i)
    {
        const RdpInputEvent& ev = pdu.events[i];
        if (ev.kind == RdpInputKind::KeyboardScancode)
        {
            if ((ev.kbd_flags & static_cast<u8>(~(kRdpKeyRelease | kRdpKeyExtended | kRdpKeyExtended1))) != 0u)
            {
                return false;
            }
            events_bytes += 2u;
        }
        else if (ev.kind == RdpInputKind::Pointer)
        {
            if ((ev.ptr_flags & 0x0400u) != 0u)
            {
                return false;
            }
            if ((ev.ptr_flags & kRdpPtrWheel) != 0u)
            {
                if (ev.wheel_delta < -256 || ev.wheel_delta > 255)
                {
                    return false;
                }
                if ((ev.ptr_flags & (kRdpPtrLeft | kRdpPtrRight | kRdpPtrMiddle | kRdpPtrDown)) != 0u)
                {
                    return false;
                }
            }
            else
            {
                if ((ev.ptr_flags & 0x01FFu) != 0u)
                {
                    return false;
                }
                if ((ev.ptr_flags & (kRdpPtrMove | kRdpPtrLeft | kRdpPtrRight | kRdpPtrMiddle)) == 0u)
                {
                    return false;
                }
            }
            events_bytes += 7u;
        }
        else
        {
            return false;
        }
    }

    // Header: 1 byte fpInputHeader + 1 or 2 bytes length.
    const usize hdr_bytes = (2u + events_bytes <= 127u) ? 2u : 3u;
    const usize total_len = hdr_bytes + events_bytes;
    if (total_len > 16383u || out_cap < total_len)
    {
        return false;
    }

    usize pos = 0u;
    // action=0 (bits 0..1), numEvents (bits 2..5), flags=0 (bits 6..7).
    out[pos++] = static_cast<u8>(static_cast<u8>(pdu.event_count & 0x0Fu) << 2u);
    if (hdr_bytes == 2u)
    {
        out[pos++] = static_cast<u8>(total_len);
    }
    else
    {
        out[pos++] = static_cast<u8>(0x80u | ((total_len >> 8u) & 0x7Fu));
        out[pos++] = static_cast<u8>(total_len & 0xFFu);
    }

    for (u8 i = 0u; i < pdu.event_count; ++i)
    {
        const RdpInputEvent& ev = pdu.events[i];
        if (ev.kind == RdpInputKind::KeyboardScancode)
        {
            // eventCode = 0x00 (bits 5..7), eventFlags = kbd_flags (bits 0..4).
            out[pos++] = static_cast<u8>(ev.kbd_flags & 0x07u);
            out[pos++] = ev.scancode;
        }
        else
        {
            // eventCode = 0x01 (bits 5..7), eventFlags = 0 (bits 0..4).
            out[pos++] = static_cast<u8>(0x01u << 5u);
            u16 wire_flags = static_cast<u16>(ev.ptr_flags & static_cast<u16>(~0x01FFu));
            if ((ev.ptr_flags & kRdpPtrWheel) != 0u)
            {
                const u16 delta9 = static_cast<u16>(static_cast<u16>(ev.wheel_delta) & 0x01FFu);
                wire_flags = static_cast<u16>(wire_flags | delta9);
            }
            StoreLe16(out + pos, wire_flags);
            StoreLe16(out + pos + 2u, ev.x);
            StoreLe16(out + pos + 4u, ev.y);
            pos += 6u;
        }
    }

    *out_len = total_len;
    return true;
}

bool DecodeFastPathInputPdu(const u8* buf, usize buf_len, RdpFastPathInputPdu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = {};

    if (buf == nullptr || buf_len < 2u)
    {
        return false;
    }

    const u8 fp_hdr = buf[0];
    const u8 action = static_cast<u8>(fp_hdr & 0x03u);
    const u8 num_events = static_cast<u8>((fp_hdr >> 2u) & 0x0Fu);
    const u8 fp_flags = static_cast<u8>((fp_hdr >> 6u) & 0x03u);
    if (action != 0u || fp_flags != 0u || num_events == 0u || num_events > kRdpMaxInputEvents)
    {
        return false;
    }

    usize pos = 1u;
    usize pdu_len = 0u;
    if ((buf[pos] & 0x80u) == 0u)
    {
        pdu_len = static_cast<usize>(buf[pos++]);
    }
    else
    {
        if (buf_len < 3u)
        {
            return false;
        }
        const usize hi = static_cast<usize>(buf[pos++] & 0x7Fu);
        const usize lo = static_cast<usize>(buf[pos++]);
        pdu_len = (hi << 8u) | lo;
    }

    if (pdu_len < pos || pdu_len > buf_len)
    {
        return false;
    }

    for (u8 i = 0u; i < num_events; ++i)
    {
        if (pos >= pdu_len)
        {
            *out = {};
            return false;
        }
        const u8 ev_hdr = buf[pos++];
        const u8 ev_code = static_cast<u8>((ev_hdr >> 5u) & 0x07u);
        const u8 ev_flags = static_cast<u8>(ev_hdr & 0x1Fu);

        RdpInputEvent& ev = out->events[i];
        ev = {};

        if (ev_code == 0x00u)
        {
            if ((ev_flags & static_cast<u8>(~(kRdpKeyRelease | kRdpKeyExtended | kRdpKeyExtended1))) != 0u)
            {
                *out = {};
                return false;
            }
            if (pdu_len - pos < 1u)
            {
                *out = {};
                return false;
            }
            ev.kind = RdpInputKind::KeyboardScancode;
            ev.kbd_flags = ev_flags;
            ev.scancode = buf[pos++];
        }
        else if (ev_code == 0x01u)
        {
            if (ev_flags != 0u || pdu_len - pos < 6u)
            {
                *out = {};
                return false;
            }
            const u16 wire_flags = LoadLe16(buf + pos);
            const u16 px = LoadLe16(buf + pos + 2u);
            const u16 py = LoadLe16(buf + pos + 4u);
            pos += 6u;

            if ((wire_flags & 0x0400u) != 0u)
            {
                *out = {};
                return false;
            }

            ev.kind = RdpInputKind::Pointer;
            ev.x = px;
            ev.y = py;
            if ((wire_flags & kRdpPtrWheel) != 0u)
            {
                if ((wire_flags & (kRdpPtrLeft | kRdpPtrRight | kRdpPtrMiddle | kRdpPtrDown)) != 0u)
                {
                    *out = {};
                    return false;
                }
                const u16 raw9 = static_cast<u16>(wire_flags & 0x01FFu);
                if ((raw9 & kRdpPtrWheelNeg) != 0u)
                {
                    ev.wheel_delta = static_cast<i16>(raw9 | 0xFE00u);
                }
                else
                {
                    ev.wheel_delta = static_cast<i16>(raw9);
                }
                ev.ptr_flags = static_cast<u16>(wire_flags & static_cast<u16>(~0x01FFu));
            }
            else
            {
                if ((wire_flags & 0x01FFu) != 0u ||
                    (wire_flags & (kRdpPtrMove | kRdpPtrLeft | kRdpPtrRight | kRdpPtrMiddle)) == 0u)
                {
                    *out = {};
                    return false;
                }
                ev.ptr_flags = wire_flags;
                ev.wheel_delta = 0;
            }
        }
        else
        {
            *out = {};
            return false;
        }
    }

    // Must consume the exact declared fast-path PDU length.
    if (pos != pdu_len)
    {
        *out = {};
        return false;
    }

    out->event_count = num_events;
    return true;
}

} // namespace duetos::net::rdp
