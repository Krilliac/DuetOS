#include "net/bluetooth/rfcomm.h"

namespace duetos::net::bluetooth
{

namespace
{

// ETSI TS 07.10 Annex B CRC-8 lookup table: polynomial x^8 + x^2 + x + 1, reversed 0xE0.
constexpr u8 kRfcommFcsTable[256] = {
    0x00u, 0x91u, 0xE3u, 0x72u, 0x07u, 0x96u, 0xE4u, 0x75u, 0x0Eu, 0x9Fu, 0xEDu, 0x7Cu, 0x09u, 0x98u, 0xEAu, 0x7Bu,
    0x1Cu, 0x8Du, 0xFFu, 0x6Eu, 0x1Bu, 0x8Au, 0xF8u, 0x69u, 0x12u, 0x83u, 0xF1u, 0x60u, 0x15u, 0x84u, 0xF6u, 0x67u,
    0x38u, 0xA9u, 0xDBu, 0x4Au, 0x3Fu, 0xAEu, 0xDCu, 0x4Du, 0x36u, 0xA7u, 0xD5u, 0x44u, 0x31u, 0xA0u, 0xD2u, 0x43u,
    0x24u, 0xB5u, 0xC7u, 0x56u, 0x23u, 0xB2u, 0xC0u, 0x51u, 0x2Au, 0xBBu, 0xC9u, 0x58u, 0x2Du, 0xBCu, 0xCEu, 0x5Fu,
    0x70u, 0xE1u, 0x93u, 0x02u, 0x77u, 0xE6u, 0x94u, 0x05u, 0x7Eu, 0xEFu, 0x9Du, 0x0Cu, 0x79u, 0xE8u, 0x9Au, 0x0Bu,
    0x6Cu, 0xFDu, 0x8Fu, 0x1Eu, 0x6Bu, 0xFAu, 0x88u, 0x19u, 0x62u, 0xF3u, 0x81u, 0x10u, 0x65u, 0xF4u, 0x86u, 0x17u,
    0x48u, 0xD9u, 0xABu, 0x3Au, 0x4Fu, 0xDEu, 0xACu, 0x3Du, 0x46u, 0xD7u, 0xA5u, 0x34u, 0x41u, 0xD0u, 0xA2u, 0x33u,
    0x54u, 0xC5u, 0xB7u, 0x26u, 0x53u, 0xC2u, 0xB0u, 0x21u, 0x5Au, 0xCBu, 0xB9u, 0x28u, 0x5Du, 0xCCu, 0xBEu, 0x2Fu,
    0xE0u, 0x71u, 0x03u, 0x92u, 0xE7u, 0x76u, 0x04u, 0x95u, 0xEEu, 0x7Fu, 0x0Du, 0x9Cu, 0xE9u, 0x78u, 0x0Au, 0x9Bu,
    0xFCu, 0x6Du, 0x1Fu, 0x8Eu, 0xFBu, 0x6Au, 0x18u, 0x89u, 0xF2u, 0x63u, 0x11u, 0x80u, 0xF5u, 0x64u, 0x16u, 0x87u,
    0xD8u, 0x49u, 0x3Bu, 0xAAu, 0xDFu, 0x4Eu, 0x3Cu, 0xADu, 0xD6u, 0x47u, 0x35u, 0xA4u, 0xD1u, 0x40u, 0x32u, 0xA3u,
    0xC4u, 0x55u, 0x27u, 0xB6u, 0xC3u, 0x52u, 0x20u, 0xB1u, 0xCAu, 0x5Bu, 0x29u, 0xB8u, 0xCDu, 0x5Cu, 0x2Eu, 0xBFu,
    0x90u, 0x01u, 0x73u, 0xE2u, 0x97u, 0x06u, 0x74u, 0xE5u, 0x9Eu, 0x0Fu, 0x7Du, 0xECu, 0x99u, 0x08u, 0x7Au, 0xEBu,
    0x8Cu, 0x1Du, 0x6Fu, 0xFEu, 0x8Bu, 0x1Au, 0x68u, 0xF9u, 0x82u, 0x13u, 0x61u, 0xF0u, 0x85u, 0x14u, 0x66u, 0xF7u,
    0xA8u, 0x39u, 0x4Bu, 0xDAu, 0xAFu, 0x3Eu, 0x4Cu, 0xDDu, 0xA6u, 0x37u, 0x45u, 0xD4u, 0xA1u, 0x30u, 0x42u, 0xD3u,
    0xB4u, 0x25u, 0x57u, 0xC6u, 0xB3u, 0x22u, 0x50u, 0xC1u, 0xBAu, 0x2Bu, 0x59u, 0xC8u, 0xBDu, 0x2Cu, 0x5Eu, 0xCFu,
};

u8 FrameTypeToCtrl(RfcommFrameType t)
{
    switch (t)
    {
    case RfcommFrameType::Sabm:
        return kRfcommCtrlSabm;
    case RfcommFrameType::Ua:
        return kRfcommCtrlUa;
    case RfcommFrameType::Dm:
        return kRfcommCtrlDm;
    case RfcommFrameType::Disc:
        return kRfcommCtrlDisc;
    case RfcommFrameType::Uih:
        return kRfcommCtrlUih;
    default:
        return 0u;
    }
}

RfcommFrameType CtrlToFrameType(u8 ctrl_no_pf)
{
    switch (ctrl_no_pf)
    {
    case kRfcommCtrlSabm:
        return RfcommFrameType::Sabm;
    case kRfcommCtrlUa:
        return RfcommFrameType::Ua;
    case kRfcommCtrlDm:
        return RfcommFrameType::Dm;
    case kRfcommCtrlDisc:
        return RfcommFrameType::Disc;
    case kRfcommCtrlUih:
        return RfcommFrameType::Uih;
    default:
        return RfcommFrameType::Unknown;
    }
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void CopyMem(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

} // namespace

// ---------------------------------------------------------------------------
// FCS Implementation
// ---------------------------------------------------------------------------

u8 RfcommComputeFcs(const u8* data, u32 len)
{
    if (data == nullptr)
        return 0u;
    u8 crc = 0xFFu;
    for (u32 i = 0; i < len; ++i)
        crc = kRfcommFcsTable[crc ^ data[i]];
    return static_cast<u8>(0xFFu - crc);
}

bool RfcommVerifyFcs(const u8* data, u32 len, u8 fcs)
{
    if (data == nullptr || len == 0u)
        return false;
    u8 crc = 0xFFu;
    for (u32 i = 0; i < len; ++i)
        crc = kRfcommFcsTable[crc ^ data[i]];
    crc = kRfcommFcsTable[crc ^ fcs];
    return crc == 0xCFu;
}

// ---------------------------------------------------------------------------
// Frame Codec
// ---------------------------------------------------------------------------

bool RfcommEncodeFrame(const RfcommFrame& frame, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0;
    if (frame.dlci > kRfcommMaxDlci || frame.info_len > kRfcommMaxLengthField)
        return false;
    const u8 base_ctrl = FrameTypeToCtrl(frame.type);
    if (base_ctrl == 0u)
        return false;
    if (frame.info_len > 0u && frame.info == nullptr)
        return false;
    if (frame.type != RfcommFrameType::Uih && frame.info_len != 0u)
        return false; // SABM/UA/DM/DISC carry no info payload in RFCOMM

    const bool emit_credit = (frame.type == RfcommFrameType::Uih && frame.has_credits && frame.dlci != 0u);
    const bool pf = emit_credit ? true : frame.pf;
    const u32 len_bytes = (frame.info_len <= 127u) ? 1u : 2u;
    const u32 header_bytes = 2u + len_bytes;
    const u32 credit_bytes = emit_credit ? 1u : 0u;
    const u32 total = header_bytes + credit_bytes + static_cast<u32>(frame.info_len) + 1u;
    if (out_cap < total)
        return false;

    out[0] = RfcommMakeAddress(frame.dlci, frame.cr);
    out[1] = static_cast<u8>(base_ctrl | (pf ? kRfcommPfBit : 0u));
    if (len_bytes == 1u)
    {
        out[2] = static_cast<u8>((frame.info_len << 1) | kRfcommEaBit);
    }
    else
    {
        out[2] = static_cast<u8>((frame.info_len & 0x7Fu) << 1); // EA=0
        out[3] = static_cast<u8>((frame.info_len >> 7) & 0xFFu);
    }

    u32 pos = header_bytes;
    if (emit_credit)
        out[pos++] = frame.credits;
    if (frame.info_len > 0u)
    {
        CopyMem(out + pos, frame.info, frame.info_len);
        pos += frame.info_len;
    }

    // Spec FCS coverage: UIH covers Address+Control (2 bytes); non-UIH covers Address+Control+Length.
    const u32 fcs_cover = (frame.type == RfcommFrameType::Uih) ? 2u : header_bytes;
    out[pos++] = RfcommComputeFcs(out, fcs_cover);
    *out_len = pos;
    return true;
}

bool RfcommDecodeFrame(const u8* buf, u32 buf_len, RfcommFrame* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || buf_len < 4u)
        return false;

    const u8 addr = buf[0];
    if ((addr & kRfcommEaBit) == 0u)
        return false; // RFCOMM requires single-octet address with EA=1
    const u8 dlci = static_cast<u8>((addr >> 2) & 0x3Fu);
    if (dlci > kRfcommMaxDlci)
        return false;
    const bool cr = (addr & kRfcommCrBit) != 0u;

    const u8 ctrl = buf[1];
    const bool pf = (ctrl & kRfcommPfBit) != 0u;
    const RfcommFrameType ftype = CtrlToFrameType(static_cast<u8>(ctrl & ~kRfcommPfBit));
    if (ftype == RfcommFrameType::Unknown)
        return false;

    // Decode 1- or 2-byte EA Length.
    u16 info_len = 0;
    u32 len_bytes = 0;
    if ((buf[2] & kRfcommEaBit) != 0u)
    {
        info_len = static_cast<u16>(buf[2] >> 1);
        len_bytes = 1u;
    }
    else
    {
        if (buf_len < 5u)
            return false;
        info_len = static_cast<u16>((static_cast<u16>(buf[2] >> 1)) | (static_cast<u16>(buf[3]) << 7));
        len_bytes = 2u;
    }

    const u32 header_bytes = 2u + len_bytes;
    const bool has_credits = (ftype == RfcommFrameType::Uih && pf && dlci != 0u);
    const u32 credit_bytes = has_credits ? 1u : 0u;
    const u32 expected_total = header_bytes + credit_bytes + static_cast<u32>(info_len) + 1u;
    if (expected_total != buf_len)
        return false;

    const u32 fcs_cover = (ftype == RfcommFrameType::Uih) ? 2u : header_bytes;
    const u8 fcs = buf[buf_len - 1u];
    if (!RfcommVerifyFcs(buf, fcs_cover, fcs))
        return false;

    out->dlci = dlci;
    out->cr = cr;
    out->type = ftype;
    out->pf = pf;
    out->has_credits = has_credits;
    out->credits = has_credits ? buf[header_bytes] : 0u;
    out->info_len = info_len;
    out->info = (info_len > 0u) ? (buf + header_bytes + credit_bytes) : nullptr;
    return true;
}

// ---------------------------------------------------------------------------
// MUX Control Channel (DLCI 0) Codecs: PN & MSC
// ---------------------------------------------------------------------------

bool RfcommDecodeMuxHeader(const u8* buf, u32 buf_len, RfcommMuxHeader* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || buf_len < 2u)
        return false;
    if ((buf[0] & kRfcommEaBit) == 0u)
        return false;
    const u8 cmd_type = static_cast<u8>((buf[0] >> 2) & 0x3Fu);
    const bool cr = (buf[0] & kRfcommCrBit) != 0u;

    u16 val_len = 0;
    u32 hdr_len = 2u;
    if ((buf[1] & kRfcommEaBit) != 0u)
    {
        val_len = static_cast<u16>(buf[1] >> 1);
    }
    else
    {
        if (buf_len < 3u)
            return false;
        val_len = static_cast<u16>((static_cast<u16>(buf[1] >> 1)) | (static_cast<u16>(buf[2]) << 7));
        hdr_len = 3u;
    }
    if (hdr_len + static_cast<u32>(val_len) > buf_len)
        return false;

    out->cmd_type = cmd_type;
    out->cr = cr;
    out->length = val_len;
    out->value = (val_len > 0u) ? (buf + hdr_len) : nullptr;
    return true;
}

bool RfcommEncodePn(bool is_cmd, const RfcommPnMsg& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0;
    if (msg.dlci == 0u || msg.dlci > kRfcommMaxDlci || msg.max_frame_size == 0u || msg.max_frame_size > kRfcommMaxMtu)
        return false;
    if (out_cap < 10u)
        return false;
    out[0] = static_cast<u8>((kRfcommMuxTypePn << 2) | (is_cmd ? kRfcommCrBit : 0u) | kRfcommEaBit);
    out[1] = static_cast<u8>((8u << 1) | kRfcommEaBit); // length = 8
    out[2] = static_cast<u8>(msg.dlci & 0x3Fu);
    out[3] = static_cast<u8>(((msg.convergence & 0x0Fu) << 4) | (msg.frame_type & 0x0Fu));
    out[4] = static_cast<u8>(msg.priority & 0x3Fu);
    out[5] = msg.ack_timer;
    WriteLe16(out + 6, msg.max_frame_size);
    out[8] = msg.max_retrans;
    out[9] = static_cast<u8>(msg.initial_credits & 0x07u);
    *out_len = 10u;
    return true;
}

bool RfcommDecodePn(const u8* value, u16 value_len, RfcommPnMsg* out)
{
    if (out == nullptr || value == nullptr || value_len != 8u)
        return false;
    *out = {};
    const u8 dlci = static_cast<u8>(value[0] & 0x3Fu);
    if (dlci == 0u || dlci > kRfcommMaxDlci)
        return false;
    out->dlci = dlci;
    out->frame_type = static_cast<u8>(value[1] & 0x0Fu);
    out->convergence = static_cast<u8>((value[1] >> 4) & 0x0Fu);
    out->priority = static_cast<u8>(value[2] & 0x3Fu);
    out->ack_timer = value[3];
    out->max_frame_size = ReadLe16(value + 4);
    out->max_retrans = value[6];
    out->initial_credits = static_cast<u8>(value[7] & 0x07u);
    return out->max_frame_size > 0u;
}

bool RfcommEncodeMsc(bool is_cmd, const RfcommMscMsg& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0;
    if (msg.dlci == 0u || msg.dlci > kRfcommMaxDlci)
        return false;
    const u32 val_len = msg.has_break ? 3u : 2u;
    if (out_cap < 2u + val_len)
        return false;
    out[0] = static_cast<u8>((kRfcommMuxTypeMsc << 2) | (is_cmd ? kRfcommCrBit : 0u) | kRfcommEaBit);
    out[1] = static_cast<u8>((val_len << 1) | kRfcommEaBit);
    out[2] = static_cast<u8>((msg.dlci << 2) | kRfcommCrBit | kRfcommEaBit);
    out[3] = static_cast<u8>(msg.v24_signals | kRfcommV24Ea);
    if (msg.has_break)
        out[4] = static_cast<u8>(msg.break_signals | kRfcommEaBit);
    *out_len = 2u + val_len;
    return true;
}

bool RfcommDecodeMsc(const u8* value, u16 value_len, RfcommMscMsg* out)
{
    if (out == nullptr || value == nullptr || (value_len != 2u && value_len != 3u))
        return false;
    if ((value[0] & kRfcommEaBit) == 0u)
        return false;
    const u8 dlci = static_cast<u8>((value[0] >> 2) & 0x3Fu);
    if (dlci == 0u || dlci > kRfcommMaxDlci)
        return false;
    *out = {};
    out->dlci = dlci;
    out->v24_signals = value[1];
    if (value_len == 3u)
    {
        out->has_break = true;
        out->break_signals = value[2];
    }
    return true;
}

// ---------------------------------------------------------------------------
// RfcommMux Bounded Serial Session Manager
// ---------------------------------------------------------------------------

void RfcommMux::Reset(bool initiator)
{
    initiator_ = initiator;
    mux_open_ = false;
    tx_cb_ = nullptr;
    tx_ctx_ = nullptr;
    data_cb_ = nullptr;
    data_ctx_ = nullptr;
    fcs_errors_ = 0;
    malformed_frames_ = 0;
    for (u32 i = 0; i < kMaxRfcommSessions; ++i)
        sessions_[i] = {};
}

void RfcommMux::SetTxCallback(RfcommTxCallback cb, void* ctx)
{
    tx_cb_ = cb;
    tx_ctx_ = ctx;
}

void RfcommMux::SetDataCallback(RfcommDataCallback cb, void* ctx)
{
    data_cb_ = cb;
    data_ctx_ = ctx;
}

RfcommSession* RfcommMux::FindSessionMut(u8 dlci)
{
    for (u32 i = 0; i < kMaxRfcommSessions; ++i)
    {
        if (sessions_[i].live && sessions_[i].dlci == dlci)
            return &sessions_[i];
    }
    return nullptr;
}

RfcommSession* RfcommMux::FindOrAllocSession(u8 dlci)
{
    if (dlci == 0u || dlci > kRfcommMaxDlci)
        return nullptr;
    RfcommSession* existing = FindSessionMut(dlci);
    if (existing != nullptr)
        return existing;
    for (u32 i = 0; i < kMaxRfcommSessions; ++i)
    {
        if (!sessions_[i].live)
        {
            sessions_[i] = {};
            sessions_[i].live = true;
            sessions_[i].dlci = dlci;
            sessions_[i].state = RfcommDlcState::Closed;
            sessions_[i].max_frame_size = kRfcommDefaultMtu;
            sessions_[i].local_v24 = static_cast<u8>(kRfcommV24Ea | kRfcommV24Rtc | kRfcommV24Rtr | kRfcommV24Dv);
            return &sessions_[i];
        }
    }
    return nullptr;
}

bool RfcommMux::TransmitFrame(const RfcommFrame& f)
{
    if (tx_cb_ == nullptr)
        return true;
    u8 buf[kRfcommMaxMtu + 8u];
    u32 out_len = 0;
    if (!RfcommEncodeFrame(f, buf, sizeof(buf), &out_len))
        return false;
    return tx_cb_(tx_ctx_, buf, out_len);
}

bool RfcommMux::StartMux()
{
    RfcommFrame f{};
    f.dlci = kRfcommDlciMuxControl;
    f.cr = initiator_;
    f.type = RfcommFrameType::Sabm;
    f.pf = true;
    return TransmitFrame(f);
}

bool RfcommMux::SendPn(const RfcommPnMsg& pn)
{
    if (!mux_open_ || pn.dlci == 0u || pn.dlci > kRfcommMaxDlci || pn.max_frame_size == 0u ||
        pn.max_frame_size > kRfcommMaxMtu)
        return false;
    u8 mux_buf[16];
    u32 mux_len = 0;
    if (!RfcommEncodePn(true, pn, mux_buf, sizeof(mux_buf), &mux_len))
        return false;

    RfcommSession* s = FindOrAllocSession(pn.dlci);
    if (s == nullptr)
        return false;
    s->max_frame_size = pn.max_frame_size;
    if (pn.convergence == kRfcommPnClCreditReq)
    {
        s->credit_flow_enabled = true;
        s->local_credits = pn.initial_credits;
    }

    RfcommFrame f{};
    f.dlci = kRfcommDlciMuxControl;
    f.cr = initiator_;
    f.type = RfcommFrameType::Uih;
    f.pf = false;
    f.info = mux_buf;
    f.info_len = static_cast<u16>(mux_len);
    return TransmitFrame(f);
}

bool RfcommMux::OpenDlc(u8 dlci)
{
    if (!mux_open_ || dlci == 0u || dlci > kRfcommMaxDlci)
        return false;
    RfcommSession* s = FindOrAllocSession(dlci);
    if (s == nullptr)
        return false;
    s->state = RfcommDlcState::SabmSent;
    RfcommFrame f{};
    f.dlci = dlci;
    f.cr = initiator_;
    f.type = RfcommFrameType::Sabm;
    f.pf = true;
    return TransmitFrame(f);
}

bool RfcommMux::SendMsc(u8 dlci, u8 v24_signals)
{
    if (!mux_open_ || dlci == 0u || dlci > kRfcommMaxDlci)
        return false;
    RfcommSession* s = FindSessionMut(dlci);
    if (s != nullptr)
        s->local_v24 = static_cast<u8>(v24_signals | kRfcommV24Ea);
    u8 mux_buf[8];
    u32 mux_len = 0;
    const RfcommMscMsg msg{dlci, static_cast<u8>(v24_signals | kRfcommV24Ea), false, 0u};
    if (!RfcommEncodeMsc(true, msg, mux_buf, sizeof(mux_buf), &mux_len))
        return false;
    RfcommFrame f{};
    f.dlci = kRfcommDlciMuxControl;
    f.cr = initiator_;
    f.type = RfcommFrameType::Uih;
    f.pf = false;
    f.info = mux_buf;
    f.info_len = static_cast<u16>(mux_len);
    return TransmitFrame(f);
}

bool RfcommMux::SendData(u8 dlci, const u8* data, u16 len, u8 grant_credits)
{
    if (len > 0u && data == nullptr)
        return false;
    RfcommSession* s = FindSessionMut(dlci);
    if (s == nullptr || s->state != RfcommDlcState::Open || len > s->max_frame_size)
        return false;
    if (s->credit_flow_enabled && len > 0u)
    {
        if (s->remote_credits == 0u)
            return false;
    }
    RfcommFrame f{};
    f.dlci = dlci;
    f.cr = initiator_;
    f.type = RfcommFrameType::Uih;
    if (s->credit_flow_enabled && grant_credits > 0u)
    {
        f.pf = true;
        f.has_credits = true;
        f.credits = grant_credits;
    }
    f.info = data;
    f.info_len = len;
    if (!TransmitFrame(f))
        return false;
    if (s->credit_flow_enabled && len > 0u)
        --s->remote_credits;
    if (s->credit_flow_enabled && grant_credits > 0u)
    {
        const u32 sum = static_cast<u32>(s->local_credits) + static_cast<u32>(grant_credits);
        s->local_credits = (sum <= 65535u) ? static_cast<u16>(sum) : 65535u;
    }
    s->tx_bytes_total += len;
    return true;
}

bool RfcommMux::SendCredits(u8 dlci, u8 credits)
{
    if (credits == 0u)
        return false;
    RfcommSession* s = FindSessionMut(dlci);
    if (s == nullptr || s->state != RfcommDlcState::Open || !s->credit_flow_enabled)
        return false;
    RfcommFrame f{};
    f.dlci = dlci;
    f.cr = initiator_;
    f.type = RfcommFrameType::Uih;
    f.pf = true;
    f.has_credits = true;
    f.credits = credits;
    if (!TransmitFrame(f))
        return false;
    const u32 sum = static_cast<u32>(s->local_credits) + static_cast<u32>(credits);
    s->local_credits = (sum <= 65535u) ? static_cast<u16>(sum) : 65535u;
    return true;
}

bool RfcommMux::CloseDlc(u8 dlci)
{
    RfcommSession* s = FindSessionMut(dlci);
    if (s == nullptr)
        return false;
    s->state = RfcommDlcState::DiscSent;
    RfcommFrame f{};
    f.dlci = dlci;
    f.cr = initiator_;
    f.type = RfcommFrameType::Disc;
    f.pf = true;
    return TransmitFrame(f);
}

bool RfcommMux::HandleMuxControl(const u8* info, u16 info_len)
{
    RfcommMuxHeader mh{};
    if (!RfcommDecodeMuxHeader(info, info_len, &mh))
    {
        ++malformed_frames_;
        return false;
    }

    if (mh.cmd_type == kRfcommMuxTypePn)
    {
        RfcommPnMsg pn{};
        if (!RfcommDecodePn(mh.value, mh.length, &pn))
        {
            ++malformed_frames_;
            return false;
        }
        RfcommSession* s = FindOrAllocSession(pn.dlci);
        if (s == nullptr)
            return false;

        const u16 negotiated_mtu = (pn.max_frame_size <= kRfcommMaxMtu) ? pn.max_frame_size : kRfcommMaxMtu;
        s->max_frame_size = negotiated_mtu;
        if (mh.cr)
        {
            // Incoming PN command -> send PN response.
            RfcommPnMsg rsp = pn;
            rsp.max_frame_size = negotiated_mtu;
            if (pn.convergence == kRfcommPnClCreditReq)
            {
                s->credit_flow_enabled = true;
                s->remote_credits = pn.initial_credits;
                s->local_credits = 7u;
                rsp.convergence = kRfcommPnClCreditRsp;
                rsp.initial_credits = 7u;
            }
            u8 mux_buf[16];
            u32 mux_len = 0;
            if (RfcommEncodePn(false, rsp, mux_buf, sizeof(mux_buf), &mux_len))
            {
                RfcommFrame rf{};
                rf.dlci = kRfcommDlciMuxControl;
                rf.cr = initiator_;
                rf.type = RfcommFrameType::Uih;
                rf.info = mux_buf;
                rf.info_len = static_cast<u16>(mux_len);
                (void)TransmitFrame(rf);
            }
        }
        else
        {
            // Incoming PN response.
            if (pn.convergence == kRfcommPnClCreditRsp)
            {
                s->credit_flow_enabled = true;
                s->remote_credits = pn.initial_credits;
            }
        }
        return true;
    }

    if (mh.cmd_type == kRfcommMuxTypeMsc)
    {
        RfcommMscMsg msc{};
        if (!RfcommDecodeMsc(mh.value, mh.length, &msc))
        {
            ++malformed_frames_;
            return false;
        }
        RfcommSession* s = FindSessionMut(msc.dlci);
        if (s != nullptr)
            s->peer_v24 = msc.v24_signals;
        if (mh.cr)
        {
            // Echo MSC response.
            u8 mux_buf[8];
            u32 mux_len = 0;
            if (RfcommEncodeMsc(false, msc, mux_buf, sizeof(mux_buf), &mux_len))
            {
                RfcommFrame rf{};
                rf.dlci = kRfcommDlciMuxControl;
                rf.cr = initiator_;
                rf.type = RfcommFrameType::Uih;
                rf.info = mux_buf;
                rf.info_len = static_cast<u16>(mux_len);
                (void)TransmitFrame(rf);
            }
        }
        return true;
    }

    return true;
}

bool RfcommMux::HandleRxFrame(const u8* buf, u32 len)
{
    if (buf == nullptr || len < 4u)
    {
        ++malformed_frames_;
        return false;
    }
    RfcommFrame f{};
    if (!RfcommDecodeFrame(buf, len, &f))
    {
        // Distinguish FCS failure vs structural error for diagnostics.
        const u8 ctrl = buf[1];
        const RfcommFrameType ft = CtrlToFrameType(static_cast<u8>(ctrl & ~kRfcommPfBit));
        if (ft != RfcommFrameType::Unknown && (buf[0] & kRfcommEaBit) != 0u)
        {
            const u32 len_bytes = ((buf[2] & kRfcommEaBit) != 0u) ? 1u : 2u;
            const u32 fcs_cover = (ft == RfcommFrameType::Uih) ? 2u : (2u + len_bytes);
            if (fcs_cover < len && !RfcommVerifyFcs(buf, fcs_cover, buf[len - 1u]))
                ++fcs_errors_;
            else
                ++malformed_frames_;
        }
        else
        {
            ++malformed_frames_;
        }
        return false;
    }

    // DLCI 0: Multiplexer Control Channel
    if (f.dlci == kRfcommDlciMuxControl)
    {
        switch (f.type)
        {
        case RfcommFrameType::Sabm:
        {
            mux_open_ = true;
            RfcommFrame ua{};
            ua.dlci = kRfcommDlciMuxControl;
            ua.cr = !initiator_;
            ua.type = RfcommFrameType::Ua;
            ua.pf = true;
            (void)TransmitFrame(ua);
            return true;
        }
        case RfcommFrameType::Ua:
            mux_open_ = true;
            return true;
        case RfcommFrameType::Disc:
        {
            mux_open_ = false;
            for (u32 i = 0; i < kMaxRfcommSessions; ++i)
                sessions_[i] = {};
            RfcommFrame ua{};
            ua.dlci = kRfcommDlciMuxControl;
            ua.cr = !initiator_;
            ua.type = RfcommFrameType::Ua;
            ua.pf = true;
            (void)TransmitFrame(ua);
            return true;
        }
        case RfcommFrameType::Dm:
            mux_open_ = false;
            return true;
        case RfcommFrameType::Uih:
            return HandleMuxControl(f.info, f.info_len);
        default:
            return false;
        }
    }

    // Non-zero DLCI: Serial Data Link Connection
    switch (f.type)
    {
    case RfcommFrameType::Sabm:
    {
        RfcommSession* s = FindOrAllocSession(f.dlci);
        RfcommFrame rsp{};
        rsp.dlci = f.dlci;
        rsp.cr = !initiator_;
        rsp.pf = true;
        if (s == nullptr)
        {
            rsp.type = RfcommFrameType::Dm;
        }
        else
        {
            s->state = RfcommDlcState::Open;
            rsp.type = RfcommFrameType::Ua;
        }
        (void)TransmitFrame(rsp);
        return true;
    }
    case RfcommFrameType::Ua:
    {
        RfcommSession* s = FindSessionMut(f.dlci);
        if (s != nullptr)
        {
            if (s->state == RfcommDlcState::SabmSent)
                s->state = RfcommDlcState::Open;
            else if (s->state == RfcommDlcState::DiscSent)
                *s = {};
        }
        return true;
    }
    case RfcommFrameType::Disc:
    {
        RfcommSession* s = FindSessionMut(f.dlci);
        if (s != nullptr)
            *s = {};
        RfcommFrame ua{};
        ua.dlci = f.dlci;
        ua.cr = !initiator_;
        ua.type = RfcommFrameType::Ua;
        ua.pf = true;
        (void)TransmitFrame(ua);
        return true;
    }
    case RfcommFrameType::Dm:
    {
        RfcommSession* s = FindSessionMut(f.dlci);
        if (s != nullptr)
            *s = {};
        return true;
    }
    case RfcommFrameType::Uih:
    {
        RfcommSession* s = FindSessionMut(f.dlci);
        if (s == nullptr || s->state != RfcommDlcState::Open)
            return false;
        if (f.has_credits)
        {
            s->credit_flow_enabled = true;
            const u32 sum = static_cast<u32>(s->remote_credits) + static_cast<u32>(f.credits);
            s->remote_credits = (sum <= 65535u) ? static_cast<u16>(sum) : 65535u;
        }
        if (f.info_len > 0u && f.info != nullptr)
        {
            if (s->credit_flow_enabled && s->local_credits > 0u)
                --s->local_credits;
            s->rx_bytes_total += f.info_len;
            for (u32 i = 0; i < f.info_len; ++i)
            {
                if (s->rx_count < kRfcommRxBufBytes)
                {
                    const u32 tail = (s->rx_head + s->rx_count) % kRfcommRxBufBytes;
                    s->rx_ring[tail] = f.info[i];
                    ++s->rx_count;
                }
                else
                {
                    ++s->rx_overruns;
                }
            }
            if (data_cb_ != nullptr)
                data_cb_(data_ctx_, f.dlci, f.info, f.info_len);
        }
        return true;
    }
    default:
        return false;
    }
}

u32 RfcommMux::ReadSessionData(u8 dlci, u8* out, u32 max_len)
{
    if (out == nullptr || max_len == 0u)
        return 0u;
    RfcommSession* s = FindSessionMut(dlci);
    if (s == nullptr || s->rx_count == 0u)
        return 0u;
    const u32 take = (max_len < s->rx_count) ? max_len : s->rx_count;
    for (u32 i = 0; i < take; ++i)
    {
        out[i] = s->rx_ring[s->rx_head];
        s->rx_head = (s->rx_head + 1u) % kRfcommRxBufBytes;
    }
    s->rx_count -= take;
    return take;
}

u32 RfcommMux::SessionCount() const
{
    u32 count = 0;
    for (u32 i = 0; i < kMaxRfcommSessions; ++i)
    {
        if (sessions_[i].live)
            ++count;
    }
    return count;
}

const RfcommSession* RfcommMux::FindSession(u8 dlci) const
{
    for (u32 i = 0; i < kMaxRfcommSessions; ++i)
    {
        if (sessions_[i].live && sessions_[i].dlci == dlci)
            return &sessions_[i];
    }
    return nullptr;
}

} // namespace duetos::net::bluetooth
