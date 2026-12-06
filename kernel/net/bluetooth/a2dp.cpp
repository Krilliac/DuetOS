#include "net/bluetooth/a2dp.h"

namespace duetos::net::bluetooth
{

namespace
{

u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | static_cast<u16>(p[1]));
}

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

void WriteBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void WriteBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void CopyMem(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

bool HasSingleBit(u8 v)
{
    return v != 0u && (v & static_cast<u8>(v - 1u)) == 0u;
}

} // namespace

// ---------------------------------------------------------------------------
// AVDTP Signaling Codecs
// ---------------------------------------------------------------------------

bool AvdtpEncodeSignalPacket(const AvdtpSignalHeader& hdr, const u8* payload, u32 payload_len, u8* out, u32 out_cap,
                             u32* out_len)
{
    if (out == nullptr || out_len == nullptr || hdr.tx_label > 0x0Fu || hdr.signal_id > 0x3Fu)
        return false;
    *out_len = 0u;
    if (payload_len > 0u && payload == nullptr)
        return false;

    u32 hlen = 1u;
    if (hdr.packet_type == AvdtpPacketType::Single)
        hlen = 2u;
    else if (hdr.packet_type == AvdtpPacketType::Start)
        hlen = 3u;

    if (out_cap < hlen || payload_len > out_cap - hlen)
        return false;

    out[0] = static_cast<u8>(((hdr.tx_label & 0x0Fu) << 4) | ((static_cast<u8>(hdr.packet_type) & 0x03u) << 2) |
                             (static_cast<u8>(hdr.message_type) & 0x03u));
    if (hdr.packet_type == AvdtpPacketType::Single)
    {
        out[1] = static_cast<u8>(hdr.signal_id & 0x3Fu);
    }
    else if (hdr.packet_type == AvdtpPacketType::Start)
    {
        if (hdr.num_signal_packets < 2u)
            return false;
        out[1] = hdr.num_signal_packets;
        out[2] = static_cast<u8>(hdr.signal_id & 0x3Fu);
    }
    if (payload_len > 0u)
        CopyMem(out + hlen, payload, payload_len);
    *out_len = hlen + payload_len;
    return true;
}

bool AvdtpDecodeSignalPacket(const u8* buf, u32 buf_len, AvdtpSignalHeader* out)
{
    if (out == nullptr || buf == nullptr || buf_len < 1u)
        return false;
    *out = {};
    out->tx_label = static_cast<u8>((buf[0] >> 4) & 0x0Fu);
    out->packet_type = static_cast<AvdtpPacketType>((buf[0] >> 2) & 0x03u);
    out->message_type = static_cast<AvdtpMessageType>(buf[0] & 0x03u);

    u32 hlen = 1u;
    if (out->packet_type == AvdtpPacketType::Single)
    {
        if (buf_len < 2u)
            return false;
        out->signal_id = static_cast<u8>(buf[1] & 0x3Fu);
        hlen = 2u;
    }
    else if (out->packet_type == AvdtpPacketType::Start)
    {
        if (buf_len < 3u || buf[1] < 2u)
            return false;
        out->num_signal_packets = buf[1];
        out->signal_id = static_cast<u8>(buf[2] & 0x3Fu);
        hlen = 3u;
    }
    out->payload_len = buf_len - hlen;
    out->payload = (out->payload_len > 0u) ? (buf + hlen) : nullptr;
    return true;
}

bool AvdtpEncodeDiscoverRsp(u8 tx_label, const AvdtpSeidInfo* seps, u32 count, u8* out, u32 out_cap, u32* out_len)
{
    if (seps == nullptr || count == 0u || count > 16u)
        return false;
    u8 body[32];
    for (u32 i = 0; i < count; ++i)
    {
        if (seps[i].seid == 0u || seps[i].seid > 62u)
            return false;
        body[i * 2u] = static_cast<u8>((static_cast<u32>(seps[i].seid) << 2) | (seps[i].in_use ? 0x02u : 0x00u));
        body[i * 2u + 1u] = static_cast<u8>(((seps[i].media_type & 0x0Fu) << 4) | ((seps[i].tsep & 0x01u) << 3));
    }
    AvdtpSignalHeader hdr{};
    hdr.tx_label = tx_label;
    hdr.packet_type = AvdtpPacketType::Single;
    hdr.message_type = AvdtpMessageType::ResponseAccept;
    hdr.signal_id = kAvdtpSigDiscover;
    return AvdtpEncodeSignalPacket(hdr, body, count * 2u, out, out_cap, out_len);
}

bool AvdtpDecodeDiscoverRsp(const u8* payload, u32 payload_len, AvdtpSeidInfo* out_seps, u32 max_seps, u32* out_count)
{
    if (out_seps == nullptr || out_count == nullptr || payload == nullptr || payload_len < 2u ||
        (payload_len % 2u) != 0u)
        return false;
    const u32 n = payload_len / 2u;
    if (n > max_seps)
        return false;
    for (u32 i = 0; i < n; ++i)
    {
        const u8 b0 = payload[i * 2u];
        const u8 b1 = payload[i * 2u + 1u];
        const u8 seid = static_cast<u8>((b0 >> 2) & 0x3Fu);
        if (seid == 0u || seid > 62u)
            return false;
        out_seps[i].seid = seid;
        out_seps[i].in_use = (b0 & 0x02u) != 0u;
        out_seps[i].media_type = static_cast<u8>((b1 >> 4) & 0x0Fu);
        out_seps[i].tsep = static_cast<u8>((b1 >> 3) & 0x01u);
    }
    *out_count = n;
    return true;
}

bool AvdtpEncodeSbcCapabilities(const SbcCodecIe& sbc, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 10u)
        return false;
    if (sbc.min_bitpool < kSbcMinBitpoolLimit || sbc.max_bitpool > kSbcMaxBitpoolLimit ||
        sbc.min_bitpool > sbc.max_bitpool)
        return false;
    // Service Category 0x01 (Media Transport, LOSC=0) + 0x07 (Media Codec, LOSC=6, SBC)
    out[0] = kAvdtpCatMediaTransport;
    out[1] = 0u;
    out[2] = kAvdtpCatMediaCodec;
    out[3] = 6u;
    out[4] = static_cast<u8>(kA2dpMediaTypeAudio << 4);
    out[5] = kA2dpCodecSbc;
    out[6] = static_cast<u8>((sbc.freq_mask & 0xF0u) | (sbc.mode_mask & 0x0Fu));
    out[7] = static_cast<u8>((sbc.blocks_mask & 0xF0u) | (sbc.subbands_mask & 0x0Cu) | (sbc.alloc_mask & 0x03u));
    out[8] = sbc.min_bitpool;
    out[9] = sbc.max_bitpool;
    *out_len = 10u;
    return true;
}

bool AvdtpDecodeSbcCapabilities(const u8* payload, u32 payload_len, bool* has_media_transport, bool* has_sbc,
                                SbcCodecIe* out_sbc)
{
    if (payload == nullptr || payload_len < 2u || has_media_transport == nullptr || has_sbc == nullptr ||
        out_sbc == nullptr)
        return false;
    *has_media_transport = false;
    *has_sbc = false;
    *out_sbc = {};

    u32 off = 0u;
    while (off < payload_len)
    {
        if (off + 2u > payload_len)
            return false;
        const u8 cat = payload[off];
        const u8 losc = payload[off + 1u];
        off += 2u;
        if (off + losc > payload_len)
            return false;

        if (cat == kAvdtpCatMediaTransport)
        {
            if (losc != 0u)
                return false;
            *has_media_transport = true;
        }
        else if (cat == kAvdtpCatMediaCodec)
        {
            if (losc < 2u)
                return false;
            const u8 media_type = static_cast<u8>((payload[off] >> 4) & 0x0Fu);
            const u8 codec_type = payload[off + 1u];
            if (media_type == kA2dpMediaTypeAudio && codec_type == kA2dpCodecSbc)
            {
                if (losc != 6u)
                    return false;
                const u8 b2 = payload[off + 2u];
                const u8 b3 = payload[off + 3u];
                const u8 min_bp = payload[off + 4u];
                const u8 max_bp = payload[off + 5u];
                if (min_bp < kSbcMinBitpoolLimit || max_bp > kSbcMaxBitpoolLimit || min_bp > max_bp)
                    return false;
                out_sbc->freq_mask = static_cast<u8>(b2 & 0xF0u);
                out_sbc->mode_mask = static_cast<u8>(b2 & 0x0Fu);
                out_sbc->blocks_mask = static_cast<u8>(b3 & 0xF0u);
                out_sbc->subbands_mask = static_cast<u8>(b3 & 0x0Cu);
                out_sbc->alloc_mask = static_cast<u8>(b3 & 0x03u);
                out_sbc->min_bitpool = min_bp;
                out_sbc->max_bitpool = max_bp;
                *has_sbc = true;
            }
        }
        off += losc;
    }
    return true;
}

bool AvdtpEncodeSetConfigurationCmd(u8 tx_label, const AvdtpSetConfigCmd& cmd, u8* out, u32 out_cap, u32* out_len)
{
    if (cmd.acp_seid == 0u || cmd.acp_seid > 62u || cmd.int_seid == 0u || cmd.int_seid > 62u || !cmd.has_sbc)
        return false;
    u8 body[16];
    body[0] = static_cast<u8>(cmd.acp_seid << 2);
    body[1] = static_cast<u8>(cmd.int_seid << 2);
    u32 cap_len = 0u;
    if (!AvdtpEncodeSbcCapabilities(cmd.sbc, body + 2, sizeof(body) - 2u, &cap_len))
        return false;

    AvdtpSignalHeader hdr{};
    hdr.tx_label = tx_label;
    hdr.packet_type = AvdtpPacketType::Single;
    hdr.message_type = AvdtpMessageType::Command;
    hdr.signal_id = kAvdtpSigSetConfiguration;
    return AvdtpEncodeSignalPacket(hdr, body, 2u + cap_len, out, out_cap, out_len);
}

bool AvdtpDecodeSetConfigurationCmd(const u8* payload, u32 payload_len, AvdtpSetConfigCmd* out)
{
    if (out == nullptr || payload == nullptr || payload_len < 4u)
        return false;
    *out = {};
    const u8 acp = static_cast<u8>((payload[0] >> 2) & 0x3Fu);
    const u8 inti = static_cast<u8>((payload[1] >> 2) & 0x3Fu);
    if (acp == 0u || acp > 62u || inti == 0u || inti > 62u)
        return false;
    out->acp_seid = acp;
    out->int_seid = inti;
    return AvdtpDecodeSbcCapabilities(payload + 2, payload_len - 2u, &out->has_media_transport, &out->has_sbc,
                                      &out->sbc);
}

bool AvdtpEncodeSeidPacket(u8 tx_label, AvdtpMessageType msg_type, u8 signal_id, u8 acp_seid, u8* out, u32 out_cap,
                           u32* out_len)
{
    AvdtpSignalHeader hdr{};
    hdr.tx_label = tx_label;
    hdr.packet_type = AvdtpPacketType::Single;
    hdr.message_type = msg_type;
    hdr.signal_id = signal_id;
    if (msg_type == AvdtpMessageType::ResponseAccept)
        return AvdtpEncodeSignalPacket(hdr, nullptr, 0u, out, out_cap, out_len);
    if (acp_seid == 0u || acp_seid > 62u)
        return false;
    const u8 body = static_cast<u8>(acp_seid << 2);
    return AvdtpEncodeSignalPacket(hdr, &body, 1u, out, out_cap, out_len);
}

bool AvdtpDecodeSeid(const u8* payload, u32 payload_len, u8* out_seid)
{
    if (out_seid == nullptr || payload == nullptr || payload_len < 1u)
        return false;
    const u8 seid = static_cast<u8>((payload[0] >> 2) & 0x3Fu);
    if (seid == 0u || seid > 62u)
        return false;
    *out_seid = seid;
    return true;
}

bool AvdtpEncodeReject(u8 tx_label, u8 signal_id, u8 error_code, bool has_category, u8 category, u8* out, u32 out_cap,
                       u32* out_len)
{
    u8 body[2];
    u32 blen = 0u;
    if (has_category)
    {
        body[0] = category;
        body[1] = error_code;
        blen = 2u;
    }
    else
    {
        body[0] = error_code;
        blen = 1u;
    }
    AvdtpSignalHeader hdr{};
    hdr.tx_label = tx_label;
    hdr.packet_type = AvdtpPacketType::Single;
    hdr.message_type = AvdtpMessageType::ResponseReject;
    hdr.signal_id = signal_id;
    return AvdtpEncodeSignalPacket(hdr, body, blen, out, out_cap, out_len);
}

bool AvdtpDecodeReject(const u8* payload, u32 payload_len, bool has_category, u8* out_category, u8* out_error_code)
{
    if (out_error_code == nullptr || payload == nullptr)
        return false;
    if (has_category)
    {
        if (payload_len != 2u || out_category == nullptr)
            return false;
        *out_category = payload[0];
        *out_error_code = payload[1];
        return true;
    }
    if (payload_len != 1u)
        return false;
    *out_error_code = payload[0];
    return true;
}

bool SbcConfigCompatible(const SbcCodecIe& caps, const SbcCodecIe& cfg)
{
    if (!HasSingleBit(cfg.freq_mask) || (cfg.freq_mask & caps.freq_mask) == 0u)
        return false;
    if (!HasSingleBit(cfg.mode_mask) || (cfg.mode_mask & caps.mode_mask) == 0u)
        return false;
    if (!HasSingleBit(cfg.blocks_mask) || (cfg.blocks_mask & caps.blocks_mask) == 0u)
        return false;
    if (!HasSingleBit(cfg.subbands_mask) || (cfg.subbands_mask & caps.subbands_mask) == 0u)
        return false;
    if (!HasSingleBit(cfg.alloc_mask) || (cfg.alloc_mask & caps.alloc_mask) == 0u)
        return false;
    if (cfg.min_bitpool < caps.min_bitpool || cfg.max_bitpool > caps.max_bitpool || cfg.min_bitpool > cfg.max_bitpool)
        return false;
    return true;
}

// ---------------------------------------------------------------------------
// RTP Header & SBC Media Payload Header
// ---------------------------------------------------------------------------

bool RtpEncodeHeader(const RtpHeader& hdr, const u8* payload, u32 payload_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || hdr.version != 2u || hdr.csrc_count > 15u || hdr.payload_type > 127u)
        return false;
    *out_len = 0u;
    if (payload_len > 0u && payload == nullptr)
        return false;
    const u32 hlen = 12u + static_cast<u32>(hdr.csrc_count) * 4u;
    if (out_cap < hlen || payload_len > out_cap - hlen)
        return false;
    out[0] = static_cast<u8>((2u << 6) | (hdr.padding ? 0x20u : 0u) | (hdr.extension ? 0x10u : 0u) |
                             (hdr.csrc_count & 0x0Fu));
    out[1] = static_cast<u8>((hdr.marker ? 0x80u : 0u) | (hdr.payload_type & 0x7Fu));
    WriteBe16(out + 2, hdr.sequence_number);
    WriteBe32(out + 4, hdr.timestamp);
    WriteBe32(out + 8, hdr.ssrc);
    for (u32 i = 12u; i < hlen; ++i)
        out[i] = 0u;
    if (payload_len > 0u)
        CopyMem(out + hlen, payload, payload_len);
    *out_len = hlen + payload_len;
    return true;
}

bool RtpDecodePacket(const u8* buf, u32 buf_len, RtpHeader* out)
{
    if (out == nullptr || buf == nullptr || buf_len < 12u)
        return false;
    *out = {};
    const u8 ver = static_cast<u8>((buf[0] >> 6) & 0x03u);
    if (ver != 2u)
        return false;
    const bool padding = (buf[0] & 0x20u) != 0u;
    const bool extension = (buf[0] & 0x10u) != 0u;
    const u8 cc = static_cast<u8>(buf[0] & 0x0Fu);
    u32 off = 12u + static_cast<u32>(cc) * 4u;
    if (off > buf_len)
        return false;
    if (extension)
    {
        if (off + 4u > buf_len)
            return false;
        const u16 ext_words = ReadBe16(buf + off + 2u);
        off += 4u;
        const u32 ext_bytes = static_cast<u32>(ext_words) * 4u;
        if (ext_bytes > buf_len - off)
            return false;
        off += ext_bytes;
    }

    u32 end = buf_len;
    if (padding)
    {
        if (end <= off)
            return false;
        const u8 pad_len = buf[end - 1u];
        if (pad_len == 0u || static_cast<u32>(pad_len) > end - off)
            return false;
        end -= pad_len;
    }

    out->version = ver;
    out->padding = padding;
    out->extension = extension;
    out->csrc_count = cc;
    out->marker = (buf[1] & 0x80u) != 0u;
    out->payload_type = static_cast<u8>(buf[1] & 0x7Fu);
    out->sequence_number = ReadBe16(buf + 2);
    out->timestamp = ReadBe32(buf + 4);
    out->ssrc = ReadBe32(buf + 8);
    out->payload_len = end - off;
    out->payload = (out->payload_len > 0u) ? (buf + off) : nullptr;
    return true;
}

bool SbcEncodeMediaPayloadHeader(bool fragmented, bool starting, bool last, u8 num_frames, u8* out_byte)
{
    if (out_byte == nullptr || num_frames > 0x0Fu)
        return false;
    if (!fragmented && (starting || last || num_frames == 0u))
        return false;
    *out_byte = static_cast<u8>((fragmented ? 0x80u : 0u) | (starting ? 0x40u : 0u) | (last ? 0x20u : 0u) |
                                (num_frames & 0x0Fu));
    return true;
}

bool SbcDecodeMediaPayloadHeader(const u8* buf, u32 buf_len, SbcMediaPayloadHeader* out)
{
    if (out == nullptr || buf == nullptr || buf_len < 1u)
        return false;
    *out = {};
    const u8 h = buf[0];
    out->fragmented = (h & 0x80u) != 0u;
    out->starting = (h & 0x40u) != 0u;
    out->last = (h & 0x20u) != 0u;
    out->num_frames = static_cast<u8>(h & 0x0Fu);
    if (!out->fragmented && out->num_frames == 0u)
        return false;
    out->data_len = buf_len - 1u;
    out->data = (out->data_len > 0u) ? (buf + 1) : nullptr;
    return true;
}

// ---------------------------------------------------------------------------
// SBC Frame Header, Length, Bitrate & CRC-8 (A2DP §12.9)
// ---------------------------------------------------------------------------

u8 SbcCrc8Bits(const u8* data, u32 num_bits)
{
    if (data == nullptr)
        return 0u;
    u8 crc = kSbcCrcInit;
    for (u32 bit_idx = 0; bit_idx < num_bits; ++bit_idx)
    {
        const u8 byte = data[bit_idx >> 3];
        const u8 shift = static_cast<u8>(7u - (bit_idx & 7u));
        const u8 bit = static_cast<u8>((byte >> shift) & 1u);
        const u8 msb = static_cast<u8>((crc >> 7) & 1u);
        crc = static_cast<u8>(crc << 1);
        if ((msb ^ bit) != 0u)
            crc ^= kSbcCrcPoly;
    }
    return crc;
}

u32 SbcCalcFrameBytes(SbcChannelMode mode, u8 blocks, u8 subbands, u8 bitpool)
{
    if (blocks != 4u && blocks != 8u && blocks != 12u && blocks != 16u)
        return 0u;
    if (subbands != 4u && subbands != 8u)
        return 0u;
    if (bitpool < kSbcMinBitpoolLimit || bitpool > kSbcMaxBitpoolLimit)
        return 0u;

    const u32 channels = (mode == SbcChannelMode::Mono) ? 1u : 2u;
    const u32 max_bp =
        (mode == SbcChannelMode::Mono || mode == SbcChannelMode::DualChannel) ? (16u * subbands) : (32u * subbands);
    if (bitpool > max_bp)
        return 0u;

    const u32 base = 4u + (4u * static_cast<u32>(subbands) * channels) / 8u;
    u32 payload_bits = 0u;
    if (mode == SbcChannelMode::Mono || mode == SbcChannelMode::DualChannel)
        payload_bits = static_cast<u32>(blocks) * channels * static_cast<u32>(bitpool);
    else if (mode == SbcChannelMode::Stereo)
        payload_bits = static_cast<u32>(blocks) * static_cast<u32>(bitpool);
    else // JointStereo
        payload_bits = static_cast<u32>(subbands) + static_cast<u32>(blocks) * static_cast<u32>(bitpool);

    return base + (payload_bits + 7u) / 8u;
}

u32 SbcCalcBitrateBps(u32 sample_rate_hz, u8 blocks, u8 subbands, u32 frame_bytes)
{
    const u32 spf = static_cast<u32>(blocks) * static_cast<u32>(subbands);
    if (sample_rate_hz == 0u || spf == 0u || frame_bytes == 0u)
        return 0u;
    return static_cast<u32>((8ULL * static_cast<u64>(frame_bytes) * static_cast<u64>(sample_rate_hz)) /
                            static_cast<u64>(spf));
}

bool SbcComputeFrameCrc8(const u8* frame, u32 frame_len, u8* out_crc)
{
    if (frame == nullptr || out_crc == nullptr || frame_len < 4u || frame[0] != kSbcSyncword)
        return false;
    const u8 h1 = frame[1];
    const auto mode = static_cast<SbcChannelMode>((h1 >> 2) & 0x03u);
    const u8 subbands = ((h1 & 0x01u) != 0u) ? 8u : 4u;
    const u8 channels = (mode == SbcChannelMode::Mono) ? 1u : 2u;

    // CRC-8 covers header byte 1 (8 bits) + header byte 2 (8 bits) +
    // optional joint bits (subbands bits) + scale factors (channels * subbands * 4 bits).
    const u32 tail_bits = ((mode == SbcChannelMode::JointStereo) ? static_cast<u32>(subbands) : 0u) +
                          static_cast<u32>(channels) * static_cast<u32>(subbands) * 4u;
    const u32 tail_bytes = (tail_bits + 7u) / 8u;
    if (frame_len < 4u + tail_bytes)
        return false;

    // Assemble contiguous bit buffer: max 2 + 9 = 11 bytes (88 bits).
    u8 crc_in[12] = {};
    crc_in[0] = frame[1];
    crc_in[1] = frame[2];
    CopyMem(crc_in + 2, frame + 4, tail_bytes);
    *out_crc = SbcCrc8Bits(crc_in, 16u + tail_bits);
    return true;
}

bool SbcParseFrameHeader(const u8* frame, u32 frame_len, bool verify_crc, SbcFrameHeader* out)
{
    if (out == nullptr || frame == nullptr || frame_len < 4u)
        return false;
    *out = {};
    if (frame[0] != kSbcSyncword)
        return false;

    static constexpr u32 kSampleRates[4] = {16000u, 32000u, 44100u, 48000u};
    static constexpr u8 kBlocks[4] = {4u, 8u, 12u, 16u};

    const u8 h1 = frame[1];
    const u32 sr = kSampleRates[(h1 >> 6) & 0x03u];
    const u8 blocks = kBlocks[(h1 >> 4) & 0x03u];
    const auto mode = static_cast<SbcChannelMode>((h1 >> 2) & 0x03u);
    const auto alloc = static_cast<SbcAllocMethod>((h1 >> 1) & 0x01u);
    const u8 subbands = ((h1 & 0x01u) != 0u) ? 8u : 4u;
    const u8 bitpool = frame[2];
    const u8 crc8 = frame[3];

    const u32 fbytes = SbcCalcFrameBytes(mode, blocks, subbands, bitpool);
    if (fbytes == 0u)
        return false;

    if (verify_crc)
    {
        if (frame_len < fbytes)
            return false;
        u8 expected_crc = 0u;
        if (!SbcComputeFrameCrc8(frame, frame_len, &expected_crc) || expected_crc != crc8)
            return false;
    }

    out->sample_rate_hz = sr;
    out->blocks = blocks;
    out->channel_mode = mode;
    out->channels = (mode == SbcChannelMode::Mono) ? 1u : 2u;
    out->alloc_method = alloc;
    out->subbands = subbands;
    out->bitpool = bitpool;
    out->crc8 = crc8;
    out->frame_bytes = fbytes;
    out->bitrate_bps = SbcCalcBitrateBps(sr, blocks, subbands, fbytes);
    return true;
}

// ---------------------------------------------------------------------------
// A2dpStreamEndpoint State Machine
// ---------------------------------------------------------------------------

void A2dpStreamEndpoint::Init(u8 local_seid, u8 tsep, const SbcCodecIe& capabilities)
{
    Reset();
    local_seid_ = (local_seid >= 1u && local_seid <= 62u) ? local_seid : 1u;
    tsep_ = tsep;
    capabilities_ = capabilities;
}

void A2dpStreamEndpoint::Reset()
{
    remote_seid_ = 0u;
    state_ = A2dpSepState::Idle;
    active_config_ = {};
    media_pkts_rx_ = 0u;
    frames_queued_total_ = 0u;
    frames_dropped_ = 0u;
    crc_errors_ = 0u;
    ClearRing();
}

void A2dpStreamEndpoint::ClearRing()
{
    ring_head_ = 0u;
    ring_count_ = 0u;
}

bool A2dpStreamEndpoint::HandleSignalingCommand(const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap, u32* rsp_len)
{
    if (cmd == nullptr || rsp == nullptr || rsp_len == nullptr)
        return false;
    *rsp_len = 0u;

    AvdtpSignalHeader hdr{};
    if (!AvdtpDecodeSignalPacket(cmd, cmd_len, &hdr) || hdr.packet_type != AvdtpPacketType::Single ||
        hdr.message_type != AvdtpMessageType::Command)
        return false;

    switch (hdr.signal_id)
    {
    case kAvdtpSigDiscover:
    {
        const AvdtpSeidInfo info{local_seid_, state_ != A2dpSepState::Idle, kA2dpMediaTypeAudio, tsep_};
        return AvdtpEncodeDiscoverRsp(hdr.tx_label, &info, 1u, rsp, rsp_cap, rsp_len);
    }
    case kAvdtpSigGetCapabilities:
    case kAvdtpSigGetAllCapabilities:
    {
        u8 seid = 0u;
        if (!AvdtpDecodeSeid(hdr.payload, hdr.payload_len, &seid) || seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, false, 0u, rsp, rsp_cap,
                                     rsp_len);
        u8 caps_buf[16];
        u32 caps_len = 0u;
        if (!AvdtpEncodeSbcCapabilities(capabilities_, caps_buf, sizeof(caps_buf), &caps_len))
            return false;
        AvdtpSignalHeader rh{};
        rh.tx_label = hdr.tx_label;
        rh.packet_type = AvdtpPacketType::Single;
        rh.message_type = AvdtpMessageType::ResponseAccept;
        rh.signal_id = hdr.signal_id;
        return AvdtpEncodeSignalPacket(rh, caps_buf, caps_len, rsp, rsp_cap, rsp_len);
    }
    case kAvdtpSigSetConfiguration:
    {
        AvdtpSetConfigCmd sc{};
        if (!AvdtpDecodeSetConfigurationCmd(hdr.payload, hdr.payload_len, &sc))
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadPayloadFormat, true, kAvdtpCatMediaCodec,
                                     rsp, rsp_cap, rsp_len);
        if (sc.acp_seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, true, kAvdtpCatMediaCodec, rsp,
                                     rsp_cap, rsp_len);
        if (state_ != A2dpSepState::Idle)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrSepInUse, true, kAvdtpCatMediaTransport, rsp,
                                     rsp_cap, rsp_len);
        if (!sc.has_media_transport || !sc.has_sbc || !SbcConfigCompatible(capabilities_, sc.sbc))
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrInvalidCapabilities, true,
                                     kAvdtpCatMediaCodec, rsp, rsp_cap, rsp_len);
        remote_seid_ = sc.int_seid;
        active_config_ = sc.sbc;
        state_ = A2dpSepState::Configured;
        return AvdtpEncodeSeidPacket(hdr.tx_label, AvdtpMessageType::ResponseAccept, hdr.signal_id, local_seid_, rsp,
                                     rsp_cap, rsp_len);
    }
    case kAvdtpSigOpen:
    {
        u8 seid = 0u;
        if (!AvdtpDecodeSeid(hdr.payload, hdr.payload_len, &seid) || seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, false, 0u, rsp, rsp_cap,
                                     rsp_len);
        if (state_ != A2dpSepState::Configured)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadState, false, 0u, rsp, rsp_cap, rsp_len);
        state_ = A2dpSepState::Open;
        return AvdtpEncodeSeidPacket(hdr.tx_label, AvdtpMessageType::ResponseAccept, hdr.signal_id, local_seid_, rsp,
                                     rsp_cap, rsp_len);
    }
    case kAvdtpSigStart:
    {
        u8 seid = 0u;
        if (!AvdtpDecodeSeid(hdr.payload, hdr.payload_len, &seid) || seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, true, static_cast<u8>(seid << 2),
                                     rsp, rsp_cap, rsp_len);
        if (state_ != A2dpSepState::Open && state_ != A2dpSepState::Suspended)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadState, true, static_cast<u8>(seid << 2),
                                     rsp, rsp_cap, rsp_len);
        state_ = A2dpSepState::Streaming;
        return AvdtpEncodeSeidPacket(hdr.tx_label, AvdtpMessageType::ResponseAccept, hdr.signal_id, local_seid_, rsp,
                                     rsp_cap, rsp_len);
    }
    case kAvdtpSigSuspend:
    {
        u8 seid = 0u;
        if (!AvdtpDecodeSeid(hdr.payload, hdr.payload_len, &seid) || seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, true, static_cast<u8>(seid << 2),
                                     rsp, rsp_cap, rsp_len);
        if (state_ != A2dpSepState::Streaming)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadState, true, static_cast<u8>(seid << 2),
                                     rsp, rsp_cap, rsp_len);
        state_ = A2dpSepState::Suspended;
        return AvdtpEncodeSeidPacket(hdr.tx_label, AvdtpMessageType::ResponseAccept, hdr.signal_id, local_seid_, rsp,
                                     rsp_cap, rsp_len);
    }
    case kAvdtpSigClose:
    {
        u8 seid = 0u;
        if (!AvdtpDecodeSeid(hdr.payload, hdr.payload_len, &seid) || seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, false, 0u, rsp, rsp_cap,
                                     rsp_len);
        if (state_ != A2dpSepState::Open && state_ != A2dpSepState::Streaming && state_ != A2dpSepState::Suspended)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadState, false, 0u, rsp, rsp_cap, rsp_len);
        state_ = A2dpSepState::Closing;
        ClearRing();
        return AvdtpEncodeSeidPacket(hdr.tx_label, AvdtpMessageType::ResponseAccept, hdr.signal_id, local_seid_, rsp,
                                     rsp_cap, rsp_len);
    }
    case kAvdtpSigAbort:
    {
        u8 seid = 0u;
        if (!AvdtpDecodeSeid(hdr.payload, hdr.payload_len, &seid) || seid != local_seid_)
            return AvdtpEncodeReject(hdr.tx_label, hdr.signal_id, kAvdtpErrBadAcpSeid, false, 0u, rsp, rsp_cap,
                                     rsp_len);
        state_ = A2dpSepState::Idle;
        remote_seid_ = 0u;
        active_config_ = {};
        ClearRing();
        return AvdtpEncodeSeidPacket(hdr.tx_label, AvdtpMessageType::ResponseAccept, hdr.signal_id, local_seid_, rsp,
                                     rsp_cap, rsp_len);
    }
    default:
    {
        AvdtpSignalHeader gr{};
        gr.tx_label = hdr.tx_label;
        gr.packet_type = AvdtpPacketType::Single;
        gr.message_type = AvdtpMessageType::GeneralReject;
        gr.signal_id = hdr.signal_id;
        return AvdtpEncodeSignalPacket(gr, nullptr, 0u, rsp, rsp_cap, rsp_len);
    }
    }
}

bool A2dpStreamEndpoint::FinalizeClose()
{
    if (state_ != A2dpSepState::Closing)
        return false;
    state_ = A2dpSepState::Idle;
    remote_seid_ = 0u;
    active_config_ = {};
    ClearRing();
    return true;
}

u32 A2dpStreamEndpoint::HandleMediaPacket(const u8* pkt, u32 pkt_len)
{
    if (state_ != A2dpSepState::Streaming || pkt == nullptr || pkt_len < 13u)
    {
        ++frames_dropped_;
        return 0u;
    }

    RtpHeader rtp{};
    if (!RtpDecodePacket(pkt, pkt_len, &rtp) || rtp.payload == nullptr || rtp.payload_len < 1u)
    {
        ++frames_dropped_;
        return 0u;
    }

    SbcMediaPayloadHeader mph{};
    if (!SbcDecodeMediaPayloadHeader(rtp.payload, rtp.payload_len, &mph) || mph.fragmented || mph.data == nullptr)
    {
        ++frames_dropped_;
        return 0u;
    }

    ++media_pkts_rx_;
    u32 queued = 0u;
    u32 off = 0u;
    for (u8 i = 0; i < mph.num_frames; ++i)
    {
        if (off >= mph.data_len)
        {
            ++frames_dropped_;
            break;
        }
        SbcFrameHeader fh{};
        if (!SbcParseFrameHeader(mph.data + off, mph.data_len - off, /*verify_crc=*/true, &fh))
        {
            // Distinguish CRC error from framing truncation for diagnostics.
            SbcFrameHeader no_crc{};
            if (SbcParseFrameHeader(mph.data + off, mph.data_len - off, /*verify_crc=*/false, &no_crc) &&
                no_crc.frame_bytes <= mph.data_len - off)
                ++crc_errors_;
            else
                ++frames_dropped_;
            break;
        }
        if (fh.frame_bytes > kA2dpMaxFrameBytes || fh.frame_bytes > mph.data_len - off)
        {
            ++frames_dropped_;
            break;
        }
        if (ring_count_ < kA2dpMaxQueuedFrames)
        {
            const u32 slot = (ring_head_ + ring_count_) % kA2dpMaxQueuedFrames;
            A2dpQueuedSbcFrame& q = ring_[slot];
            q.rtp_seq = rtp.sequence_number;
            q.rtp_timestamp = rtp.timestamp;
            q.header = fh;
            q.frame_len = static_cast<u16>(fh.frame_bytes);
            CopyMem(q.bytes, mph.data + off, fh.frame_bytes);
            ++ring_count_;
            ++frames_queued_total_;
            ++queued;
        }
        else
        {
            ++frames_dropped_;
        }
        off += fh.frame_bytes;
    }
    return queued;
}

bool A2dpStreamEndpoint::PopSbcFrame(A2dpQueuedSbcFrame* out)
{
    if (out == nullptr || ring_count_ == 0u)
        return false;
    *out = ring_[ring_head_];
    ring_head_ = (ring_head_ + 1u) % kA2dpMaxQueuedFrames;
    --ring_count_;
    return true;
}

} // namespace duetos::net::bluetooth
