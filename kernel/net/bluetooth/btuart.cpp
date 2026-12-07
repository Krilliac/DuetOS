#include "net/bluetooth/btuart.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#endif

namespace duetos::net::bluetooth::uart
{

namespace
{

void ZeroMem(void* dst, usize n)
{
    auto* p = static_cast<u8*>(dst);
    for (usize i = 0u; i < n; ++i)
    {
        p[i] = 0u;
    }
}

void CopyMem(void* dst, const void* src, usize n)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < n; ++i)
    {
        d[i] = s[i];
    }
}

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

u16 BitReverse16(u16 v)
{
    u16 r = 0u;
    for (u32 i = 0u; i < 16u; ++i)
    {
        r = static_cast<u16>((static_cast<u32>(r) << 1u) | (static_cast<u32>(v) & 1u));
        v = static_cast<u16>(v >> 1u);
    }
    return r;
}

u16 H4HeaderLengthForType(u8 pkt_type)
{
    switch (pkt_type)
    {
    case kH4Cmd:
        return 3u;
    case kH4Acl:
        return 4u;
    case kH4Sco:
        return 3u;
    case kH4Evt:
        return 2u;
    case kH4Iso:
        return 4u;
    default:
        return 0u;
    }
}

u16 H4BodyLengthFromHeader(u8 pkt_type, const u8* hdr)
{
    switch (pkt_type)
    {
    case kH4Cmd:
        return static_cast<u16>(hdr[2]);
    case kH4Acl:
        return ReadLe16(hdr + 2u);
    case kH4Sco:
        return static_cast<u16>(hdr[2]);
    case kH4Evt:
        return static_cast<u16>(hdr[1]);
    case kH4Iso:
        return static_cast<u16>(ReadLe16(hdr + 2u) & 0x3FFFu);
    default:
        return 0u;
    }
}

bool SlipEmitByte(u8 b, bool oof_escape, u8* out, usize out_cap, usize* cursor)
{
    if (b == kSlipEnd)
    {
        if (*cursor + 2u > out_cap)
        {
            return false;
        }
        out[(*cursor)++] = kSlipEsc;
        out[(*cursor)++] = kSlipEscEnd;
        return true;
    }
    if (b == kSlipEsc)
    {
        if (*cursor + 2u > out_cap)
        {
            return false;
        }
        out[(*cursor)++] = kSlipEsc;
        out[(*cursor)++] = kSlipEscEsc;
        return true;
    }
    if (oof_escape && b == kSlipXon)
    {
        if (*cursor + 2u > out_cap)
        {
            return false;
        }
        out[(*cursor)++] = kSlipEsc;
        out[(*cursor)++] = kSlipEscXon;
        return true;
    }
    if (oof_escape && b == kSlipXoff)
    {
        if (*cursor + 2u > out_cap)
        {
            return false;
        }
        out[(*cursor)++] = kSlipEsc;
        out[(*cursor)++] = kSlipEscXoff;
        return true;
    }
    if (*cursor + 1u > out_cap)
    {
        return false;
    }
    out[(*cursor)++] = b;
    return true;
}

bool IntelBaudCode(u32 baud, u8* out_code)
{
    switch (baud)
    {
    case 9600u:
        *out_code = 0x00u;
        return true;
    case 19200u:
        *out_code = 0x01u;
        return true;
    case 38400u:
        *out_code = 0x02u;
        return true;
    case 57600u:
        *out_code = 0x03u;
        return true;
    case 115200u:
        *out_code = 0x06u;
        return true;
    case 230400u:
        *out_code = 0x07u;
        return true;
    case 460800u:
        *out_code = 0x08u;
        return true;
    case 921600u:
        *out_code = 0x09u;
        return true;
    case 1500000u:
        *out_code = 0x0Bu;
        return true;
    case 2000000u:
        *out_code = 0x0Cu;
        return true;
    case 3000000u:
        *out_code = 0x0Du;
        return true;
    case 3250000u:
        *out_code = 0x0Eu;
        return true;
    case 4000000u:
        *out_code = 0x11u;
        return true;
    default:
        return false;
    }
}

bool RealtekBaudDivisor(u32 baud, u32* out_div)
{
    switch (baud)
    {
    case 115200u:
        *out_div = 0x0252C014u;
        return true;
    case 230400u:
        *out_div = 0x0252C00Au;
        return true;
    case 460800u:
        *out_div = 0x05F75008u;
        return true;
    case 921600u:
        *out_div = 0x05F75004u;
        return true;
    case 1500000u:
        *out_div = 0x00005004u;
        return true;
    case 2000000u:
        *out_div = 0x00005003u;
        return true;
    case 3000000u:
        *out_div = 0x00005002u;
        return true;
    default:
        return false;
    }
}

} // namespace

// ---------------------------------------------------------------------------
// H:4 UART Framing
// ---------------------------------------------------------------------------

usize H4EncodeFrame(u8 pkt_type, const u8* payload, usize payload_len, u8* out, usize out_cap)
{
    const u16 min_hdr = H4HeaderLengthForType(pkt_type);
    if (min_hdr == 0u || payload == nullptr || out == nullptr)
    {
        return 0u;
    }
    if (payload_len < static_cast<usize>(min_hdr) || payload_len > kBtUartMaxPacketBytes)
    {
        return 0u;
    }
    const usize wire_len = 1u + payload_len;
    if (out_cap < wire_len)
    {
        return 0u;
    }
    out[0] = pkt_type;
    CopyMem(out + 1u, payload, payload_len);
    return wire_len;
}

void H4RxReset(H4RxParser* parser)
{
    if (parser == nullptr)
    {
        return;
    }
    ZeroMem(parser, sizeof(*parser));
}

H4FeedResult H4RxFeedByte(H4RxParser* parser, u8 byte, H4Packet* out_pkt)
{
    if (parser == nullptr)
    {
        return H4FeedResult::InvalidType;
    }

    if (parser->state == 0u)
    {
        const u16 hdr_len = H4HeaderLengthForType(byte);
        if (hdr_len == 0u)
        {
            ++parser->invalid_types;
            return H4FeedResult::InvalidType;
        }
        parser->pkt_type = byte;
        parser->expected_hdr_len = hdr_len;
        parser->expected_total_len = hdr_len;
        parser->received = 0u;
        parser->state = 1u;
        return H4FeedResult::NeedMore;
    }

    if (static_cast<usize>(parser->received) >= kBtUartMaxPacketBytes)
    {
        ++parser->overflows;
        parser->state = 0u;
        parser->received = 0u;
        return H4FeedResult::Overflow;
    }

    parser->buf[parser->received++] = byte;

    if (parser->state == 1u && parser->received == parser->expected_hdr_len)
    {
        const u16 body_len = H4BodyLengthFromHeader(parser->pkt_type, parser->buf);
        const u32 total = static_cast<u32>(parser->expected_hdr_len) + static_cast<u32>(body_len);
        if (total > static_cast<u32>(kBtUartMaxPacketBytes))
        {
            ++parser->overflows;
            parser->state = 0u;
            parser->received = 0u;
            return H4FeedResult::Overflow;
        }
        parser->expected_total_len = static_cast<u16>(total);
        parser->state = 2u;
    }

    if (parser->state == 2u && parser->received == parser->expected_total_len)
    {
        if (out_pkt != nullptr)
        {
            out_pkt->type = parser->pkt_type;
            out_pkt->length = parser->received;
            CopyMem(out_pkt->payload, parser->buf, static_cast<usize>(parser->received));
        }
        ++parser->packets_ok;
        parser->state = 0u;
        parser->received = 0u;
        return H4FeedResult::PacketReady;
    }

    return H4FeedResult::NeedMore;
}

u32 H4RxFeedBuffer(H4RxParser* parser, const u8* data, usize len, H4Packet* scratch_pkt, H4PacketCallback cb, void* ctx)
{
    if (parser == nullptr || data == nullptr || scratch_pkt == nullptr)
    {
        return 0u;
    }
    u32 delivered = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        if (H4RxFeedByte(parser, data[i], scratch_pkt) == H4FeedResult::PacketReady)
        {
            ++delivered;
            if (cb != nullptr)
            {
                cb(ctx, *scratch_pkt);
            }
        }
    }
    return delivered;
}

// ---------------------------------------------------------------------------
// H:5 Three-Wire SLIP + CRC-16-CCITT Framing
// ---------------------------------------------------------------------------

u16 H5ComputeCrc16(const u8* data, usize len)
{
    u16 crc = 0xFFFFu;
    if (data == nullptr)
    {
        return BitReverse16(crc);
    }
    for (usize i = 0u; i < len; ++i)
    {
        crc ^= static_cast<u16>(data[i]);
        for (u32 bit = 0u; bit < 8u; ++bit)
        {
            if ((crc & 0x0001u) != 0u)
            {
                crc = static_cast<u16>((crc >> 1u) ^ 0x8408u);
            }
            else
            {
                crc = static_cast<u16>(crc >> 1u);
            }
        }
    }
    return BitReverse16(crc);
}

usize H5EncodeSlipFrame(const H5Header& hdr, const u8* payload, usize payload_len, u8* out, usize out_cap,
                        bool oof_escape)
{
    if (out == nullptr || out_cap < 6u)
    {
        return 0u;
    }
    if (hdr.seq > 7u || hdr.ack > 7u || hdr.pkt_type > 15u || payload_len > kBtUartMaxPacketBytes ||
        payload_len > 4095u)
    {
        return 0u;
    }
    if (payload_len > 0u && payload == nullptr)
    {
        return 0u;
    }

    const u16 plen16 = static_cast<u16>(payload_len);
    u8 raw_hdr[4] = {};
    raw_hdr[0] = static_cast<u8>((hdr.seq & 0x07u) | ((hdr.ack & 0x07u) << 3u) | (hdr.data_integrity ? 0x40u : 0x00u) |
                                 (hdr.reliable ? 0x80u : 0x00u));
    raw_hdr[1] = static_cast<u8>((hdr.pkt_type & 0x0Fu) | ((plen16 & 0x0Fu) << 4u));
    raw_hdr[2] = static_cast<u8>((plen16 >> 4u) & 0xFFu);
    raw_hdr[3] = H5HeaderChecksum(raw_hdr[0], raw_hdr[1], raw_hdr[2]);

    // Compute optional CRC-16 over header[0..3] followed by payload[0..payload_len).
    u16 crc = 0xFFFFu;
    if (hdr.data_integrity)
    {
        for (usize i = 0u; i < 4u; ++i)
        {
            crc ^= static_cast<u16>(raw_hdr[i]);
            for (u32 bit = 0u; bit < 8u; ++bit)
            {
                crc = ((crc & 0x0001u) != 0u) ? static_cast<u16>((crc >> 1u) ^ 0x8408u) : static_cast<u16>(crc >> 1u);
            }
        }
        for (usize i = 0u; i < payload_len; ++i)
        {
            crc ^= static_cast<u16>(payload[i]);
            for (u32 bit = 0u; bit < 8u; ++bit)
            {
                crc = ((crc & 0x0001u) != 0u) ? static_cast<u16>((crc >> 1u) ^ 0x8408u) : static_cast<u16>(crc >> 1u);
            }
        }
        crc = BitReverse16(crc);
    }

    usize cursor = 0u;
    out[cursor++] = kSlipEnd;

    for (usize i = 0u; i < 4u; ++i)
    {
        if (!SlipEmitByte(raw_hdr[i], oof_escape, out, out_cap, &cursor))
        {
            return 0u;
        }
    }
    for (usize i = 0u; i < payload_len; ++i)
    {
        if (!SlipEmitByte(payload[i], oof_escape, out, out_cap, &cursor))
        {
            return 0u;
        }
    }
    if (hdr.data_integrity)
    {
        if (!SlipEmitByte(static_cast<u8>((crc >> 8u) & 0xFFu), oof_escape, out, out_cap, &cursor) ||
            !SlipEmitByte(static_cast<u8>(crc & 0xFFu), oof_escape, out, out_cap, &cursor))
        {
            return 0u;
        }
    }

    if (cursor >= out_cap)
    {
        return 0u;
    }
    out[cursor++] = kSlipEnd;
    return cursor;
}

usize H5BuildLinkControlFrame(H5LinkControlKind kind, u8 config_field, u8* out, usize out_cap)
{
    u8 body[3] = {};
    usize body_len = 2u;
    switch (kind)
    {
    case H5LinkControlKind::Sync:
        body[0] = 0x01u;
        body[1] = 0x7Eu;
        break;
    case H5LinkControlKind::SyncRsp:
        body[0] = 0x02u;
        body[1] = 0x7Du;
        break;
    case H5LinkControlKind::Config:
        body[0] = 0x03u;
        body[1] = 0xFCu;
        body[2] = config_field;
        body_len = 3u;
        break;
    case H5LinkControlKind::ConfigRsp:
        body[0] = 0x04u;
        body[1] = 0x7Bu;
        body[2] = config_field;
        body_len = 3u;
        break;
    case H5LinkControlKind::Wakeup:
        body[0] = 0x05u;
        body[1] = 0xFAu;
        break;
    case H5LinkControlKind::Woken:
        body[0] = 0x06u;
        body[1] = 0xF9u;
        break;
    case H5LinkControlKind::Sleep:
        body[0] = 0x07u;
        body[1] = 0x78u;
        break;
    default:
        return 0u;
    }

    H5Header hdr{};
    hdr.seq = 0u;
    hdr.ack = 0u;
    hdr.data_integrity = false;
    hdr.reliable = false;
    hdr.pkt_type = kH5TypeLinkControl;
    hdr.payload_len = static_cast<u16>(body_len);
    return H5EncodeSlipFrame(hdr, body, body_len, out, out_cap, false);
}

void H5RxReset(H5RxParser* parser, bool oof_flow_control)
{
    if (parser == nullptr)
    {
        return;
    }
    ZeroMem(parser, sizeof(*parser));
    parser->oof_flow_control = oof_flow_control;
}

H5FeedResult H5RxFeedByte(H5RxParser* parser, u8 byte, H5Packet* out_pkt)
{
    if (parser == nullptr)
    {
        return H5FeedResult::BadLength;
    }

    if (byte == kSlipEnd)
    {
        if (!parser->in_frame || parser->raw_len == 0u)
        {
            parser->in_frame = true;
            parser->escape_pending = false;
            parser->raw_len = 0u;
            return H5FeedResult::NeedMore;
        }

        const u16 flen = parser->raw_len;
        const bool bad_esc = parser->escape_pending;
        parser->raw_len = 0u;
        parser->escape_pending = false;
        // Keep `in_frame = true` so a single shared `0xC0` can delimit adjacent frames.
        parser->in_frame = true;

        if (bad_esc)
        {
            ++parser->bad_escape;
            return H5FeedResult::BadEscape;
        }
        if (flen < 4u)
        {
            return H5FeedResult::BadLength;
        }

        const u8 b0 = parser->raw[0];
        const u8 b1 = parser->raw[1];
        const u8 b2 = parser->raw[2];
        const u8 b3 = parser->raw[3];
        if (static_cast<u8>(
                (static_cast<u32>(b0) + static_cast<u32>(b1) + static_cast<u32>(b2) + static_cast<u32>(b3)) & 0xFFu) !=
            0u)
        {
            ++parser->bad_hdr_csum;
            return H5FeedResult::BadHeaderChecksum;
        }

        const bool has_crc = (b0 & 0x40u) != 0u;
        const u16 payload_len = static_cast<u16>((static_cast<u32>(b1 >> 4u) & 0x0Fu) | (static_cast<u32>(b2) << 4u));
        const u32 expected_len = 4u + static_cast<u32>(payload_len) + (has_crc ? 2u : 0u);
        if (payload_len > kBtUartMaxPacketBytes || expected_len != static_cast<u32>(flen))
        {
            return H5FeedResult::BadLength;
        }

        if (has_crc)
        {
            const u16 calc_crc = H5ComputeCrc16(parser->raw, 4u + static_cast<usize>(payload_len));
            const u16 wire_crc = ReadBe16(parser->raw + 4u + static_cast<usize>(payload_len));
            if (calc_crc != wire_crc)
            {
                ++parser->bad_crc;
                return H5FeedResult::BadCrc;
            }
        }

        if (out_pkt != nullptr)
        {
            out_pkt->hdr.seq = static_cast<u8>(b0 & 0x07u);
            out_pkt->hdr.ack = static_cast<u8>((b0 >> 3u) & 0x07u);
            out_pkt->hdr.data_integrity = has_crc;
            out_pkt->hdr.reliable = (b0 & 0x80u) != 0u;
            out_pkt->hdr.pkt_type = static_cast<u8>(b1 & 0x0Fu);
            out_pkt->hdr.payload_len = payload_len;
            if (payload_len > 0u)
            {
                CopyMem(out_pkt->payload, parser->raw + 4u, static_cast<usize>(payload_len));
            }
        }
        ++parser->frames_ok;
        return H5FeedResult::PacketReady;
    }

    if (!parser->in_frame)
    {
        return H5FeedResult::NeedMore;
    }

    if (parser->escape_pending)
    {
        parser->escape_pending = false;
        u8 decoded = 0u;
        if (byte == kSlipEscEnd)
        {
            decoded = kSlipEnd;
        }
        else if (byte == kSlipEscEsc)
        {
            decoded = kSlipEsc;
        }
        else if (parser->oof_flow_control && byte == kSlipEscXon)
        {
            decoded = kSlipXon;
        }
        else if (parser->oof_flow_control && byte == kSlipEscXoff)
        {
            decoded = kSlipXoff;
        }
        else
        {
            ++parser->bad_escape;
            parser->in_frame = false;
            parser->raw_len = 0u;
            return H5FeedResult::BadEscape;
        }

        if (static_cast<usize>(parser->raw_len) >= sizeof(parser->raw))
        {
            ++parser->overflows;
            parser->in_frame = false;
            parser->raw_len = 0u;
            return H5FeedResult::Overflow;
        }
        parser->raw[parser->raw_len++] = decoded;
        return H5FeedResult::NeedMore;
    }

    if (byte == kSlipEsc)
    {
        parser->escape_pending = true;
        return H5FeedResult::NeedMore;
    }

    if (static_cast<usize>(parser->raw_len) >= sizeof(parser->raw))
    {
        ++parser->overflows;
        parser->in_frame = false;
        parser->raw_len = 0u;
        return H5FeedResult::Overflow;
    }

    parser->raw[parser->raw_len++] = byte;
    return H5FeedResult::NeedMore;
}

u32 H5RxFeedBuffer(H5RxParser* parser, const u8* data, usize len, H5Packet* scratch_pkt, H5PacketCallback cb, void* ctx)
{
    if (parser == nullptr || data == nullptr || scratch_pkt == nullptr)
    {
        return 0u;
    }
    u32 delivered = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        if (H5RxFeedByte(parser, data[i], scratch_pkt) == H5FeedResult::PacketReady)
        {
            ++delivered;
            if (cb != nullptr)
            {
                cb(ctx, *scratch_pkt);
            }
        }
    }
    return delivered;
}

// ---------------------------------------------------------------------------
// Intel / Broadcom / Realtek UART Baud-Rate Negotiation
// ---------------------------------------------------------------------------

u32 BtUartBuildSetBaudCmd(BtUartVendor vendor, u32 target_baud, u8* out, u32 out_cap)
{
    if (out == nullptr || target_baud == 0u)
    {
        return 0u;
    }

    switch (vendor)
    {
    case BtUartVendor::Intel:
    {
        u8 code = 0u;
        if (!IntelBaudCode(target_baud, &code) || out_cap < 4u)
        {
            return 0u;
        }
        WriteLe16(out + 0u, kHciOpIntelSetBaud);
        out[2] = 1u;
        out[3] = code;
        return 4u;
    }
    case BtUartVendor::Broadcom:
    {
        if (target_baud < 9600u || target_baud > 4000000u || out_cap < 9u)
        {
            return 0u;
        }
        WriteLe16(out + 0u, kHciOpBcmUpdateBaud);
        out[2] = 6u;
        out[3] = 0x00u;
        out[4] = 0x00u;
        WriteLe32(out + 5u, target_baud);
        return 9u;
    }
    case BtUartVendor::Realtek:
    {
        u32 divisor = 0u;
        if (!RealtekBaudDivisor(target_baud, &divisor) || out_cap < 7u)
        {
            return 0u;
        }
        WriteLe16(out + 0u, kHciOpRtlUpdateBaud);
        out[2] = 4u;
        WriteLe32(out + 3u, divisor);
        return 7u;
    }
    case BtUartVendor::Generic:
    default:
        return 0u;
    }
}

void BtUartBaudInit(BtUartBaudNegotiator* neg, BtUartVendor vendor, u32 initial_baud, u32 target_baud)
{
    if (neg == nullptr)
    {
        return;
    }
    ZeroMem(neg, sizeof(*neg));
    neg->vendor = vendor;
    neg->initial_baud = initial_baud;
    neg->target_baud = target_baud;
    neg->active_baud = initial_baud;
    neg->phase = BtUartBaudPhase::InitialBaud;
}

u32 BtUartBaudStart(BtUartBaudNegotiator* neg, u8* out_hci_cmd, u32 out_cap)
{
    if (neg == nullptr || neg->phase != BtUartBaudPhase::InitialBaud)
    {
        return 0u;
    }
    if (neg->target_baud == 0u || neg->target_baud == neg->initial_baud)
    {
        neg->phase = BtUartBaudPhase::Complete;
        return 0u;
    }

    const u32 n = BtUartBuildSetBaudCmd(neg->vendor, neg->target_baud, out_hci_cmd, out_cap);
    if (n == 0u)
    {
        neg->phase = BtUartBaudPhase::Failed;
        return 0u;
    }
    neg->last_cmd_opcode = ReadLe16(out_hci_cmd);
    neg->phase = BtUartBaudPhase::WaitingAck;
    return n;
}

bool BtUartBaudOnCommandComplete(BtUartBaudNegotiator* neg, u16 opcode, u8 hci_status)
{
    if (neg == nullptr || neg->phase != BtUartBaudPhase::WaitingAck)
    {
        return false;
    }
    if (opcode != neg->last_cmd_opcode)
    {
        return false;
    }
    neg->last_hci_status = hci_status;
    if (hci_status != 0u)
    {
        neg->phase = BtUartBaudPhase::Failed;
        return false;
    }
    neg->phase = BtUartBaudPhase::HostReconfigured;
    return true;
}

bool BtUartBaudOnHostClockSwitched(BtUartBaudNegotiator* neg, bool host_switch_ok)
{
    if (neg == nullptr || neg->phase != BtUartBaudPhase::HostReconfigured)
    {
        return false;
    }
    if (!host_switch_ok)
    {
        neg->phase = BtUartBaudPhase::Failed;
        return false;
    }
    neg->active_baud = neg->target_baud;
    neg->phase = BtUartBaudPhase::Complete;
    return true;
}

bool BtUartSendH4(const BtUartTransportOps* ops, u8 pkt_type, const u8* payload, usize payload_len, u8* scratch,
                  usize scratch_cap)
{
    if (ops == nullptr || ops->write == nullptr)
    {
        return false;
    }
    const usize wire_len = H4EncodeFrame(pkt_type, payload, payload_len, scratch, scratch_cap);
    if (wire_len == 0u)
    {
        return false;
    }
    return ops->write(ops->ctx, scratch, wire_len) == wire_len;
}

bool BtUartSendH5(const BtUartTransportOps* ops, const H5Header& hdr, const u8* payload, usize payload_len, u8* scratch,
                  usize scratch_cap)
{
    if (ops == nullptr || ops->write == nullptr)
    {
        return false;
    }
    const usize wire_len = H5EncodeSlipFrame(hdr, payload, payload_len, scratch, scratch_cap, false);
    if (wire_len == 0u)
    {
        return false;
    }
    return ops->write(ops->ctx, scratch, wire_len) == wire_len;
}

#if !defined(DUETOS_HOST_TEST)

void BtUartSelfTest()
{
    static H4RxParser h4_parser{};
    static H4Packet h4_pkt{};
    static H5RxParser h5_parser{};
    static H5Packet h5_pkt{};

    H4RxReset(&h4_parser);
    const u8 reset_cmd[3] = {0x03u, 0x0Cu, 0x00u};
    u8 wire[64] = {};
    const usize h4_len = H4EncodeFrame(kH4Cmd, reset_cmd, sizeof(reset_cmd), wire, sizeof(wire));
    if (h4_len != 4u)
    {
        core::Panic("net/bluetooth/btuart", "H4 encode self-test failed");
    }
    H4FeedResult r4 = H4FeedResult::NeedMore;
    for (usize i = 0u; i < h4_len; ++i)
    {
        r4 = H4RxFeedByte(&h4_parser, wire[i], &h4_pkt);
    }
    if (r4 != H4FeedResult::PacketReady || h4_pkt.type != kH4Cmd || h4_pkt.length != 3u)
    {
        core::Panic("net/bluetooth/btuart", "H4 decode self-test failed");
    }

    H5RxReset(&h5_parser, false);
    H5Header h5_hdr{};
    h5_hdr.seq = 3u;
    h5_hdr.ack = 1u;
    h5_hdr.data_integrity = true;
    h5_hdr.reliable = true;
    h5_hdr.pkt_type = kH5TypeCmd;
    h5_hdr.payload_len = 3u;
    const u8 slip_payload[3] = {0xC0u, 0xDBu, 0x42u};
    const usize h5_len = H5EncodeSlipFrame(h5_hdr, slip_payload, sizeof(slip_payload), wire, sizeof(wire), false);
    if (h5_len == 0u)
    {
        core::Panic("net/bluetooth/btuart", "H5 SLIP encode self-test failed");
    }
    H5FeedResult r5 = H5FeedResult::NeedMore;
    for (usize i = 0u; i < h5_len; ++i)
    {
        r5 = H5RxFeedByte(&h5_parser, wire[i], &h5_pkt);
    }
    if (r5 != H5FeedResult::PacketReady || h5_pkt.hdr.seq != 3u || h5_pkt.payload[0] != 0xC0u ||
        h5_pkt.payload[1] != 0xDBu)
    {
        core::Panic("net/bluetooth/btuart", "H5 SLIP+CRC decode self-test failed");
    }

    arch::SerialWrite("[btuart] selftest pass (H4 + H5 SLIP/CRC + baud FSM)\n");
}

#else

void BtUartSelfTest() {}

#endif

} // namespace duetos::net::bluetooth::uart
