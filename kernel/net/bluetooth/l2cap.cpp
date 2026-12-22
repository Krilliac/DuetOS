#include "net/bluetooth/l2cap.h"

namespace duetos::net::bluetooth
{

namespace
{

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

void CopyMem(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

constinit L2capMux g_l2cap_mux{};

} // namespace

// ---------------------------------------------------------------------------
// Frame Codecs (B-frame and LE K-frame)
// ---------------------------------------------------------------------------

bool L2capEncodeBasicFrame(u16 cid, const u8* payload, u16 payload_len, u16 max_mtu, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0;
    if (cid == kL2capCidNull || payload_len > max_mtu)
        return false;
    if (payload_len > 0u && payload == nullptr)
        return false;
    const u32 total = kL2capHeaderBytes + static_cast<u32>(payload_len);
    if (out_cap < total)
        return false;
    WriteLe16(out, payload_len);
    WriteLe16(out + 2, cid);
    if (payload_len > 0u)
        CopyMem(out + 4, payload, payload_len);
    *out_len = total;
    return true;
}

bool L2capDecodeBasicFrame(const u8* buf, u32 buf_len, u16 max_mtu, L2capBasicFrame* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || buf_len < kL2capHeaderBytes)
        return false;
    const u16 plen = ReadLe16(buf);
    const u16 cid = ReadLe16(buf + 2);
    if (cid == kL2capCidNull)
        return false;
    if (plen > max_mtu)
        return false;
    if (kL2capHeaderBytes + static_cast<u32>(plen) > buf_len)
        return false;
    out->cid = cid;
    out->length = plen;
    out->payload = (plen > 0u) ? (buf + 4) : nullptr;
    return true;
}

bool L2capEncodeLeKFrameFirst(u16 cid, u16 sdu_len, const u8* payload, u16 payload_len, u16 max_mps, u16 max_mtu,
                              u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0;
    if (cid < kL2capCidDynamicMin || sdu_len > max_mtu || payload_len > sdu_len)
        return false;
    if (max_mps < kL2capLeMinMps)
        return false;
    if (static_cast<u32>(payload_len) + 2u > static_cast<u32>(max_mps))
        return false;
    if (payload_len > 0u && payload == nullptr)
        return false;
    const u16 pdu_len = static_cast<u16>(payload_len + 2u);
    const u32 total = kL2capHeaderBytes + static_cast<u32>(pdu_len);
    if (out_cap < total)
        return false;
    WriteLe16(out, pdu_len);
    WriteLe16(out + 2, cid);
    WriteLe16(out + 4, sdu_len);
    if (payload_len > 0u)
        CopyMem(out + 6, payload, payload_len);
    *out_len = total;
    return true;
}

bool L2capDecodeLeKFrameFirst(const u8* buf, u32 buf_len, u16 max_mps, u16 max_mtu, L2capLeKFrame* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || buf_len < kL2capHeaderBytes + 2u)
        return false;
    const u16 pdu_len = ReadLe16(buf);
    const u16 cid = ReadLe16(buf + 2);
    if (cid < kL2capCidDynamicMin)
        return false;
    if (pdu_len < 2u || pdu_len > max_mps)
        return false;
    if (kL2capHeaderBytes + static_cast<u32>(pdu_len) > buf_len)
        return false;
    const u16 sdu_len = ReadLe16(buf + 4);
    const u16 payload_len = static_cast<u16>(pdu_len - 2u);
    if (sdu_len > max_mtu || payload_len > sdu_len)
        return false;
    out->cid = cid;
    out->pdu_length = pdu_len;
    out->sdu_length = sdu_len;
    out->is_first = true;
    out->payload = (payload_len > 0u) ? (buf + 6) : nullptr;
    out->payload_length = payload_len;
    return true;
}

bool L2capEncodeLeKFrameCont(u16 cid, const u8* payload, u16 payload_len, u16 max_mps, u8* out, u32 out_cap,
                             u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0;
    if (cid < kL2capCidDynamicMin || payload_len > max_mps || max_mps < kL2capLeMinMps)
        return false;
    if (payload_len > 0u && payload == nullptr)
        return false;
    const u32 total = kL2capHeaderBytes + static_cast<u32>(payload_len);
    if (out_cap < total)
        return false;
    WriteLe16(out, payload_len);
    WriteLe16(out + 2, cid);
    if (payload_len > 0u)
        CopyMem(out + 4, payload, payload_len);
    *out_len = total;
    return true;
}

bool L2capDecodeLeKFrameCont(const u8* buf, u32 buf_len, u16 max_mps, L2capLeKFrame* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || buf_len < kL2capHeaderBytes)
        return false;
    const u16 pdu_len = ReadLe16(buf);
    const u16 cid = ReadLe16(buf + 2);
    if (cid < kL2capCidDynamicMin || pdu_len > max_mps)
        return false;
    if (kL2capHeaderBytes + static_cast<u32>(pdu_len) > buf_len)
        return false;
    out->cid = cid;
    out->pdu_length = pdu_len;
    out->sdu_length = 0u;
    out->is_first = false;
    out->payload = (pdu_len > 0u) ? (buf + 4) : nullptr;
    out->payload_length = pdu_len;
    return true;
}

u32 L2capLeCreditFramesNeeded(u16 sdu_len, u16 mps)
{
    if (mps < kL2capLeMinMps)
        return 0u;
    const u16 first_cap = static_cast<u16>(mps - 2u);
    if (sdu_len <= first_cap)
        return 1u;
    const u32 rem = static_cast<u32>(sdu_len) - static_cast<u32>(first_cap);
    return 1u + (rem + static_cast<u32>(mps) - 1u) / static_cast<u32>(mps);
}

// ---------------------------------------------------------------------------
// Standalone LE Credit-Based SDU Reassembler
// ---------------------------------------------------------------------------

void L2capLeCreditReassembler::Reset(u16 local_cid, u16 local_mtu, u16 local_mps, u16 initial_credits)
{
    local_cid_ = local_cid;
    local_mtu_ = (local_mtu <= kL2capMaxMtu) ? local_mtu : kL2capMaxMtu;
    local_mps_ = (local_mps <= kL2capMaxMtu) ? local_mps : kL2capMaxMtu;
    local_credits_ = initial_credits;
    active_ = false;
    expected_len_ = 0u;
    received_len_ = 0u;
    completed_len_ = 0u;
}

bool L2capLeCreditReassembler::AddLocalCredits(u16 credits)
{
    if (credits == 0u)
        return true;
    const u32 sum = static_cast<u32>(local_credits_) + static_cast<u32>(credits);
    if (sum > 65535u)
        return false;
    local_credits_ = static_cast<u16>(sum);
    return true;
}

L2capLeReasmStatus L2capLeCreditReassembler::IngestPdu(const u8* pdu, u32 pdu_len)
{
    if (pdu == nullptr || pdu_len < kL2capHeaderBytes)
        return L2capLeReasmStatus::ErrorProtocol;
    if (local_credits_ == 0u)
        return L2capLeReasmStatus::ErrorNoCredit;

    const u16 decl_len = ReadLe16(pdu);
    const u16 cid = ReadLe16(pdu + 2);
    if (cid != local_cid_ || kL2capHeaderBytes + static_cast<u32>(decl_len) != pdu_len)
        return L2capLeReasmStatus::ErrorProtocol;

    if (!active_)
    {
        L2capLeKFrame kf{};
        if (!L2capDecodeLeKFrameFirst(pdu, pdu_len, local_mps_, local_mtu_, &kf))
            return L2capLeReasmStatus::ErrorProtocol;
        --local_credits_;
        if (kf.payload_length > 0u)
            CopyMem(buf_, kf.payload, kf.payload_length);
        if (kf.payload_length == kf.sdu_length)
        {
            completed_len_ = kf.sdu_length;
            return L2capLeReasmStatus::Complete;
        }
        active_ = true;
        expected_len_ = kf.sdu_length;
        received_len_ = kf.payload_length;
        return L2capLeReasmStatus::NeedMore;
    }

    L2capLeKFrame kf{};
    if (!L2capDecodeLeKFrameCont(pdu, pdu_len, local_mps_, &kf))
    {
        active_ = false;
        return L2capLeReasmStatus::ErrorProtocol;
    }
    if (kf.payload_length == 0u ||
        static_cast<u32>(received_len_) + static_cast<u32>(kf.payload_length) > static_cast<u32>(expected_len_))
    {
        active_ = false;
        return L2capLeReasmStatus::ErrorProtocol;
    }
    --local_credits_;
    CopyMem(buf_ + received_len_, kf.payload, kf.payload_length);
    received_len_ = static_cast<u16>(received_len_ + kf.payload_length);
    if (received_len_ == expected_len_)
    {
        active_ = false;
        completed_len_ = expected_len_;
        return L2capLeReasmStatus::Complete;
    }
    return L2capLeReasmStatus::NeedMore;
}

// ---------------------------------------------------------------------------
// ERTM 16-bit FCS, RFC Option, I-Frame / S-Frame Codecs, & State Machine
// ---------------------------------------------------------------------------

u16 L2capCrc16Fcs(const u8* data, u32 len)
{
    u16 crc = 0x0000u;
    if (data == nullptr)
        return crc;
    for (u32 i = 0u; i < len; ++i)
    {
        crc ^= static_cast<u16>(data[i]);
        for (u32 b = 0u; b < 8u; ++b)
        {
            if ((crc & 0x0001u) != 0u)
                crc = static_cast<u16>((crc >> 1u) ^ kL2capCrc16ReflectedPoly);
            else
                crc = static_cast<u16>(crc >> 1u);
        }
    }
    return crc;
}

bool L2capEncodeRfcOption(const L2capRfcOption& opt, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 11u)
        return false;
    *out_len = 0u;
    out[0] = kL2capOptRfc;
    out[1] = 9u;
    out[2] = opt.mode;
    out[3] = opt.tx_window_size;
    out[4] = opt.max_transmit;
    WriteLe16(out + 5, opt.retransmit_timeout_ms);
    WriteLe16(out + 7, opt.monitor_timeout_ms);
    WriteLe16(out + 9, opt.max_pdu_size);
    *out_len = 11u;
    return true;
}

bool L2capDecodeRfcOption(const u8* buf, u32 buf_len, L2capRfcOption* out)
{
    if (out == nullptr || buf == nullptr || buf_len < 11u)
        return false;
    *out = {};
    if (static_cast<u8>(buf[0] & ~kL2capOptHintMask) != kL2capOptRfc || buf[1] != 9u)
        return false;
    out->mode = buf[2];
    out->tx_window_size = buf[3];
    out->max_transmit = buf[4];
    out->retransmit_timeout_ms = ReadLe16(buf + 5);
    out->monitor_timeout_ms = ReadLe16(buf + 7);
    out->max_pdu_size = ReadLe16(buf + 9);
    return true;
}

bool L2capEncodeErtmIFrame(const L2capErtmIFrame& frame, u16 max_mps, u16 max_mtu, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0u;
    if (frame.cid < kL2capCidDynamicMin || frame.tx_seq >= kL2capErtmSeqMod || frame.req_seq >= kL2capErtmSeqMod)
        return false;
    if (frame.payload_length > 0u && frame.payload == nullptr)
        return false;

    const u32 sdu_hdr_bytes = (frame.sar == L2capErtmSar::Start) ? 2u : 0u;
    if (frame.sar == L2capErtmSar::Start)
    {
        if (frame.sdu_length > max_mtu || frame.payload_length > frame.sdu_length)
            return false;
    }
    if (sdu_hdr_bytes + static_cast<u32>(frame.payload_length) > static_cast<u32>(max_mps))
        return false;

    const u32 fcs_bytes = frame.has_fcs ? 2u : 0u;
    const u32 l2cap_payload_len = 2u + sdu_hdr_bytes + static_cast<u32>(frame.payload_length) + fcs_bytes;
    if (l2cap_payload_len > 65535u)
        return false;
    const u32 total = kL2capHeaderBytes + l2cap_payload_len;
    if (out_cap < total)
        return false;

    WriteLe16(out, static_cast<u16>(l2cap_payload_len));
    WriteLe16(out + 2, frame.cid);

    const u16 ctrl = static_cast<u16>((static_cast<u32>(frame.tx_seq & kL2capErtmSeqMask) << 1u) |
                                      (frame.final_bit ? 0x0080u : 0x0000u) |
                                      (static_cast<u32>(frame.req_seq & kL2capErtmSeqMask) << 8u) |
                                      (static_cast<u32>(static_cast<u8>(frame.sar) & 0x03u) << 14u));
    WriteLe16(out + 4, ctrl);

    u32 off = 6u;
    if (frame.sar == L2capErtmSar::Start)
    {
        WriteLe16(out + off, frame.sdu_length);
        off += 2u;
    }
    if (frame.payload_length > 0u)
    {
        CopyMem(out + off, frame.payload, frame.payload_length);
        off += frame.payload_length;
    }
    if (frame.has_fcs)
    {
        const u16 fcs = L2capCrc16Fcs(out, off);
        WriteLe16(out + off, fcs);
        off += 2u;
    }
    *out_len = off;
    return true;
}

bool L2capDecodeErtmIFrame(const u8* buf, u32 buf_len, u16 max_mps, u16 max_mtu, bool expect_fcs, L2capErtmIFrame* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    const u32 fcs_bytes = expect_fcs ? 2u : 0u;
    if (buf == nullptr || buf_len < kL2capHeaderBytes + 2u + fcs_bytes)
        return false;

    const u16 l2cap_len = ReadLe16(buf);
    const u16 cid = ReadLe16(buf + 2);
    if (cid < kL2capCidDynamicMin || kL2capHeaderBytes + static_cast<u32>(l2cap_len) != buf_len)
        return false;

    u16 wire_fcs = 0u;
    if (expect_fcs)
    {
        wire_fcs = ReadLe16(buf + buf_len - 2u);
        const u16 calc_fcs = L2capCrc16Fcs(buf, buf_len - 2u);
        if (wire_fcs != calc_fcs)
            return false;
    }

    const u16 ctrl = ReadLe16(buf + 4);
    if ((ctrl & 0x0001u) != 0u)
        return false; // S-frame, not I-frame

    const auto sar = static_cast<L2capErtmSar>((ctrl >> 14u) & 0x03u);
    u32 off = 6u;
    const u32 payload_end = buf_len - fcs_bytes;
    u16 sdu_len = 0u;
    if (sar == L2capErtmSar::Start)
    {
        if (off + 2u > payload_end)
            return false;
        sdu_len = ReadLe16(buf + off);
        off += 2u;
        const u32 plen = payload_end - off;
        if (sdu_len > max_mtu || plen > sdu_len || plen + 2u > max_mps)
            return false;
    }
    else
    {
        const u32 plen = payload_end - off;
        if (plen > max_mps)
            return false;
    }

    out->cid = cid;
    out->tx_seq = static_cast<u8>((ctrl >> 1u) & kL2capErtmSeqMask);
    out->final_bit = (ctrl & 0x0080u) != 0u;
    out->req_seq = static_cast<u8>((ctrl >> 8u) & kL2capErtmSeqMask);
    out->sar = sar;
    out->sdu_length = sdu_len;
    out->payload_length = static_cast<u16>(payload_end - off);
    out->payload = (out->payload_length > 0u) ? (buf + off) : nullptr;
    out->has_fcs = expect_fcs;
    out->fcs = wire_fcs;
    return true;
}

bool L2capEncodeErtmSFrame(const L2capErtmSFrame& frame, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return false;
    *out_len = 0u;
    if (frame.cid < kL2capCidDynamicMin || frame.req_seq >= kL2capErtmSeqMod)
        return false;

    const u32 fcs_bytes = frame.has_fcs ? 2u : 0u;
    const u16 l2cap_len = static_cast<u16>(2u + fcs_bytes);
    const u32 total = kL2capHeaderBytes + static_cast<u32>(l2cap_len);
    if (out_cap < total)
        return false;

    WriteLe16(out, l2cap_len);
    WriteLe16(out + 2, frame.cid);
    const u16 ctrl = static_cast<u16>(0x0001u | (static_cast<u32>(static_cast<u8>(frame.func) & 0x03u) << 2u) |
                                      (frame.poll_bit ? 0x0010u : 0x0000u) | (frame.final_bit ? 0x0080u : 0x0000u) |
                                      (static_cast<u32>(frame.req_seq & kL2capErtmSeqMask) << 8u));
    WriteLe16(out + 4, ctrl);

    u32 off = 6u;
    if (frame.has_fcs)
    {
        const u16 fcs = L2capCrc16Fcs(out, off);
        WriteLe16(out + off, fcs);
        off += 2u;
    }
    *out_len = off;
    return true;
}

bool L2capDecodeErtmSFrame(const u8* buf, u32 buf_len, bool expect_fcs, L2capErtmSFrame* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    const u32 fcs_bytes = expect_fcs ? 2u : 0u;
    const u32 expected_total = kL2capHeaderBytes + 2u + fcs_bytes;
    if (buf == nullptr || buf_len != expected_total)
        return false;

    const u16 l2cap_len = ReadLe16(buf);
    const u16 cid = ReadLe16(buf + 2);
    if (cid < kL2capCidDynamicMin || l2cap_len != static_cast<u16>(2u + fcs_bytes))
        return false;

    u16 wire_fcs = 0u;
    if (expect_fcs)
    {
        wire_fcs = ReadLe16(buf + buf_len - 2u);
        const u16 calc_fcs = L2capCrc16Fcs(buf, buf_len - 2u);
        if (wire_fcs != calc_fcs)
            return false;
    }

    const u16 ctrl = ReadLe16(buf + 4);
    if ((ctrl & 0x0001u) == 0u)
        return false; // I-frame, not S-frame
    if ((ctrl & 0xC062u) != 0u)
        return false; // Reserved S-frame control bits must be 0

    out->cid = cid;
    out->func = static_cast<L2capErtmSuperFunc>((ctrl >> 2u) & 0x03u);
    out->poll_bit = (ctrl & 0x0010u) != 0u;
    out->final_bit = (ctrl & 0x0080u) != 0u;
    out->req_seq = static_cast<u8>((ctrl >> 8u) & kL2capErtmSeqMask);
    out->has_fcs = expect_fcs;
    out->fcs = wire_fcs;
    return true;
}

bool L2capErtmChannel::Init(const L2capErtmConfig& cfg)
{
    Reset();
    if (cfg.local_cid < kL2capCidDynamicMin || cfg.remote_cid < kL2capCidDynamicMin)
        return false;
    if (cfg.tx_window == 0u || cfg.tx_window > kL2capErtmMaxTxWindow)
        return false;
    if (cfg.mps < 4u || cfg.mps > kL2capErtmMaxPduPayload)
        return false;
    if (cfg.mtu == 0u || cfg.mtu > kL2capErtmMaxSduBytes)
        return false;
    cfg_ = cfg;
    if (cfg_.max_transmit == 0u)
        cfg_.max_transmit = 3u;
    configured_ = true;
    return true;
}

void L2capErtmChannel::Reset()
{
    configured_ = false;
    failed_ = false;
    cfg_ = {};
    tx_cb_ = nullptr;
    tx_ctx_ = nullptr;
    sdu_cb_ = nullptr;
    sdu_ctx_ = nullptr;
    next_tx_seq_ = 0u;
    expected_ack_seq_ = 0u;
    expected_tx_seq_ = 0u;
    remote_busy_ = false;
    local_busy_ = false;
    rej_sent_ = false;
    for (u32 i = 0u; i < kL2capErtmMaxTxWindow; ++i)
        tx_slots_[i] = {};
    rx_reasm_active_ = false;
    rx_reasm_expected_ = 0u;
    rx_reasm_received_ = 0u;
    fcs_errors_ = 0u;
    retransmits_ = 0u;
    duplicate_frames_ = 0u;
    out_of_order_frames_ = 0u;
    tx_frames_ = 0u;
    rx_frames_ = 0u;
}

void L2capErtmChannel::SetTxCallback(L2capErtmTxCallback cb, void* ctx)
{
    tx_cb_ = cb;
    tx_ctx_ = ctx;
}

void L2capErtmChannel::SetSduCallback(L2capErtmSduCallback cb, void* ctx)
{
    sdu_cb_ = cb;
    sdu_ctx_ = ctx;
}

u8 L2capErtmChannel::UnackedCount() const
{
    return static_cast<u8>((next_tx_seq_ - expected_ack_seq_) & kL2capErtmSeqMask);
}

L2capErtmChannel::TxSlot* L2capErtmChannel::FindTxSlot(u8 seq)
{
    for (u32 i = 0u; i < kL2capErtmMaxTxWindow; ++i)
    {
        if (tx_slots_[i].live && tx_slots_[i].tx_seq == seq)
            return &tx_slots_[i];
    }
    return nullptr;
}

L2capErtmChannel::TxSlot* L2capErtmChannel::AllocTxSlot()
{
    for (u32 i = 0u; i < kL2capErtmMaxTxWindow; ++i)
    {
        if (!tx_slots_[i].live)
            return &tx_slots_[i];
    }
    return nullptr;
}

bool L2capErtmChannel::TransmitSlot(TxSlot& slot)
{
    if (tx_cb_ == nullptr)
        return false;
    L2capErtmIFrame f{};
    f.cid = cfg_.remote_cid;
    f.tx_seq = slot.tx_seq;
    f.req_seq = expected_tx_seq_;
    f.final_bit = false;
    f.sar = slot.sar;
    f.sdu_length = slot.sdu_len;
    f.payload = (slot.payload_len > 0u) ? slot.payload : nullptr;
    f.payload_length = slot.payload_len;
    f.has_fcs = cfg_.use_fcs;

    u8 pdu[kL2capHeaderBytes + 2u + 2u + kL2capErtmMaxPduPayload + 2u] = {};
    u32 pdu_len = 0u;
    if (!L2capEncodeErtmIFrame(f, cfg_.mps, cfg_.mtu, pdu, sizeof(pdu), &pdu_len))
        return false;
    ++slot.tx_count;
    ++tx_frames_;
    return tx_cb_(tx_ctx_, pdu, pdu_len);
}

bool L2capErtmChannel::SendSFrame(L2capErtmSuperFunc func, bool poll_bit, bool final_bit)
{
    if (!configured_ || tx_cb_ == nullptr)
        return false;
    L2capErtmSFrame sf{};
    sf.cid = cfg_.remote_cid;
    sf.func = func;
    sf.poll_bit = poll_bit;
    sf.final_bit = final_bit;
    sf.req_seq = expected_tx_seq_;
    sf.has_fcs = cfg_.use_fcs;

    u8 pdu[kL2capHeaderBytes + 4u] = {};
    u32 pdu_len = 0u;
    if (!L2capEncodeErtmSFrame(sf, pdu, sizeof(pdu), &pdu_len))
        return false;
    return tx_cb_(tx_ctx_, pdu, pdu_len);
}

bool L2capErtmChannel::SetLocalBusy(bool busy)
{
    if (!configured_)
        return false;
    local_busy_ = busy;
    return SendSFrame(busy ? L2capErtmSuperFunc::Rnr : L2capErtmSuperFunc::Rr, false, false);
}

bool L2capErtmChannel::SendSdu(const u8* sdu, u16 sdu_len)
{
    if (!configured_ || failed_ || remote_busy_ || tx_cb_ == nullptr)
        return false;
    if (sdu_len > cfg_.mtu || (sdu_len > 0u && sdu == nullptr))
        return false;

    u32 frames_needed = 1u;
    if (sdu_len > cfg_.mps)
    {
        const u16 start_cap = static_cast<u16>(cfg_.mps - 2u);
        const u32 rem = static_cast<u32>(sdu_len) - static_cast<u32>(start_cap);
        frames_needed = 1u + (rem + static_cast<u32>(cfg_.mps) - 1u) / static_cast<u32>(cfg_.mps);
    }
    if (static_cast<u32>(UnackedCount()) + frames_needed > static_cast<u32>(cfg_.tx_window))
        return false;

    if (frames_needed == 1u)
    {
        TxSlot* slot = AllocTxSlot();
        if (slot == nullptr)
            return false;
        *slot = {};
        slot->live = true;
        slot->tx_seq = next_tx_seq_;
        slot->sar = L2capErtmSar::Unsegmented;
        slot->sdu_len = sdu_len;
        slot->payload_len = sdu_len;
        if (sdu_len > 0u)
            CopyMem(slot->payload, sdu, sdu_len);
        next_tx_seq_ = static_cast<u8>((next_tx_seq_ + 1u) & kL2capErtmSeqMask);
        return TransmitSlot(*slot);
    }

    u16 off = 0u;
    for (u32 idx = 0u; idx < frames_needed; ++idx)
    {
        TxSlot* slot = AllocTxSlot();
        if (slot == nullptr)
            return false;
        *slot = {};
        slot->live = true;
        slot->tx_seq = next_tx_seq_;
        slot->sdu_len = sdu_len;
        u16 chunk_cap = cfg_.mps;
        if (idx == 0u)
        {
            slot->sar = L2capErtmSar::Start;
            chunk_cap = static_cast<u16>(cfg_.mps - 2u);
        }
        else if (idx + 1u == frames_needed)
        {
            slot->sar = L2capErtmSar::End;
        }
        else
        {
            slot->sar = L2capErtmSar::Continuation;
        }
        const u16 rem = static_cast<u16>(sdu_len - off);
        const u16 chunk = (rem <= chunk_cap) ? rem : chunk_cap;
        slot->payload_len = chunk;
        CopyMem(slot->payload, sdu + off, chunk);
        off = static_cast<u16>(off + chunk);
        next_tx_seq_ = static_cast<u8>((next_tx_seq_ + 1u) & kL2capErtmSeqMask);
        if (!TransmitSlot(*slot))
            return false;
    }
    return true;
}

bool L2capErtmChannel::ProcessAckSeq(u8 req_seq)
{
    const u8 unacked = UnackedCount();
    const u8 acked = static_cast<u8>((req_seq - expected_ack_seq_) & kL2capErtmSeqMask);
    if (acked > unacked)
        return false; // ReqSeq outside active TX window

    u8 seq = expected_ack_seq_;
    for (u8 i = 0u; i < acked; ++i)
    {
        TxSlot* s = FindTxSlot(seq);
        if (s != nullptr)
            *s = {};
        seq = static_cast<u8>((seq + 1u) & kL2capErtmSeqMask);
    }
    expected_ack_seq_ = req_seq;
    return true;
}

bool L2capErtmChannel::RetransmitFrom(u8 start_seq, bool single_only)
{
    const u8 unacked = UnackedCount();
    if (unacked == 0u)
        return true;

    const u8 offset = static_cast<u8>((start_seq - expected_ack_seq_) & kL2capErtmSeqMask);
    if (offset >= unacked)
        return false;

    u8 seq = start_seq;
    const u8 count = single_only ? 1u : static_cast<u8>(unacked - offset);
    for (u8 i = 0u; i < count; ++i)
    {
        TxSlot* slot = FindTxSlot(seq);
        if (slot != nullptr)
        {
            if (slot->tx_count >= cfg_.max_transmit)
            {
                failed_ = true;
                return false;
            }
            ++retransmits_;
            if (!TransmitSlot(*slot))
                return false;
        }
        seq = static_cast<u8>((seq + 1u) & kL2capErtmSeqMask);
    }
    return true;
}

bool L2capErtmChannel::OnRetransmitTimeout()
{
    if (!configured_ || failed_)
        return false;
    if (UnackedCount() == 0u)
        return true;
    return RetransmitFrom(expected_ack_seq_, true);
}

bool L2capErtmChannel::HandleRxPdu(const u8* pdu, u32 pdu_len)
{
    if (!configured_ || failed_ || pdu == nullptr)
        return false;
    const u32 fcs_bytes = cfg_.use_fcs ? 2u : 0u;
    if (pdu_len < kL2capHeaderBytes + 2u + fcs_bytes)
        return false;

    const u16 l2cap_len = ReadLe16(pdu);
    const u16 cid = ReadLe16(pdu + 2);
    if (cid != cfg_.local_cid || kL2capHeaderBytes + static_cast<u32>(l2cap_len) != pdu_len)
        return false;

    if (cfg_.use_fcs)
    {
        const u16 wire_fcs = ReadLe16(pdu + pdu_len - 2u);
        const u16 calc_fcs = L2capCrc16Fcs(pdu, pdu_len - 2u);
        if (wire_fcs != calc_fcs)
        {
            ++fcs_errors_;
            return false;
        }
    }

    const u16 ctrl = ReadLe16(pdu + 4);
    if ((ctrl & 0x0001u) != 0u)
    {
        // S-frame
        L2capErtmSFrame sf{};
        if (!L2capDecodeErtmSFrame(pdu, pdu_len, cfg_.use_fcs, &sf))
            return false;
        if (sf.func != L2capErtmSuperFunc::Srej || sf.final_bit)
        {
            if (!ProcessAckSeq(sf.req_seq))
                return false;
        }

        switch (sf.func)
        {
        case L2capErtmSuperFunc::Rr:
            remote_busy_ = false;
            if (sf.poll_bit)
                (void)SendSFrame(local_busy_ ? L2capErtmSuperFunc::Rnr : L2capErtmSuperFunc::Rr, false, true);
            break;
        case L2capErtmSuperFunc::Rnr:
            remote_busy_ = true;
            if (sf.poll_bit)
                (void)SendSFrame(local_busy_ ? L2capErtmSuperFunc::Rnr : L2capErtmSuperFunc::Rr, false, true);
            break;
        case L2capErtmSuperFunc::Rej:
            remote_busy_ = false;
            return RetransmitFrom(sf.req_seq, false);
        case L2capErtmSuperFunc::Srej:
            return RetransmitFrom(sf.req_seq, true);
        }
        return true;
    }

    // I-frame
    L2capErtmIFrame inf{};
    if (!L2capDecodeErtmIFrame(pdu, pdu_len, cfg_.mps, cfg_.mtu, cfg_.use_fcs, &inf))
        return false;
    if (!ProcessAckSeq(inf.req_seq))
        return false;

    if (local_busy_)
    {
        (void)SendSFrame(L2capErtmSuperFunc::Rnr, false, false);
        return false;
    }

    if (inf.tx_seq != expected_tx_seq_)
    {
        const u8 behind = static_cast<u8>((expected_tx_seq_ - inf.tx_seq) & kL2capErtmSeqMask);
        if (behind > 0u && behind < 32u)
        {
            ++duplicate_frames_;
            (void)SendSFrame(L2capErtmSuperFunc::Rr, false, false);
        }
        else
        {
            ++out_of_order_frames_;
            if (!rej_sent_)
            {
                rej_sent_ = true;
                (void)SendSFrame(cfg_.use_srej ? L2capErtmSuperFunc::Srej : L2capErtmSuperFunc::Rej, false, false);
            }
        }
        return false;
    }

    // In-order I-frame
    rej_sent_ = false;
    expected_tx_seq_ = static_cast<u8>((expected_tx_seq_ + 1u) & kL2capErtmSeqMask);
    ++rx_frames_;

    bool sdu_ready = false;
    const u8* ready_ptr = nullptr;
    u16 ready_len = 0u;

    switch (inf.sar)
    {
    case L2capErtmSar::Unsegmented:
        if (rx_reasm_active_)
        {
            rx_reasm_active_ = false;
            return false;
        }
        sdu_ready = true;
        ready_ptr = inf.payload;
        ready_len = inf.payload_length;
        break;
    case L2capErtmSar::Start:
        if (rx_reasm_active_ || inf.sdu_length > cfg_.mtu || inf.payload_length > inf.sdu_length)
        {
            rx_reasm_active_ = false;
            return false;
        }
        if (inf.payload_length > 0u)
            CopyMem(rx_reasm_buf_, inf.payload, inf.payload_length);
        rx_reasm_expected_ = inf.sdu_length;
        rx_reasm_received_ = inf.payload_length;
        rx_reasm_active_ = true;
        break;
    case L2capErtmSar::Continuation:
        if (!rx_reasm_active_ || inf.payload_length == 0u ||
            static_cast<u32>(rx_reasm_received_) + static_cast<u32>(inf.payload_length) >=
                static_cast<u32>(rx_reasm_expected_))
        {
            rx_reasm_active_ = false;
            return false;
        }
        CopyMem(rx_reasm_buf_ + rx_reasm_received_, inf.payload, inf.payload_length);
        rx_reasm_received_ = static_cast<u16>(rx_reasm_received_ + inf.payload_length);
        break;
    case L2capErtmSar::End:
        if (!rx_reasm_active_ || static_cast<u32>(rx_reasm_received_) + static_cast<u32>(inf.payload_length) !=
                                     static_cast<u32>(rx_reasm_expected_))
        {
            rx_reasm_active_ = false;
            return false;
        }
        if (inf.payload_length > 0u)
            CopyMem(rx_reasm_buf_ + rx_reasm_received_, inf.payload, inf.payload_length);
        rx_reasm_active_ = false;
        sdu_ready = true;
        ready_ptr = rx_reasm_buf_;
        ready_len = rx_reasm_expected_;
        break;
    }

    if (sdu_ready && sdu_cb_ != nullptr)
        sdu_cb_(sdu_ctx_, ready_ptr, ready_len);

    if (cfg_.auto_ack)
        (void)SendSFrame(L2capErtmSuperFunc::Rr, false, false);

    return true;
}

// ---------------------------------------------------------------------------
// Signaling Packet Codecs
// ---------------------------------------------------------------------------

bool L2capDecodeSigHeader(const u8* buf, u32 buf_len, L2capSigHeader* out, u32* consumed)
{
    if (out == nullptr || consumed == nullptr)
        return false;
    *out = {};
    *consumed = 0;
    if (buf == nullptr || buf_len < kL2capSigHeaderBytes)
        return false;
    const u8 code = buf[0];
    const u8 id = buf[1];
    const u16 len = ReadLe16(buf + 2);
    if (id == 0u)
        return false; // Vol 3 Part A §4: Identifier 0x00 is invalid
    if (kL2capSigHeaderBytes + static_cast<u32>(len) > buf_len)
        return false;
    out->code = code;
    out->identifier = id;
    out->length = len;
    out->data = (len > 0u) ? (buf + kL2capSigHeaderBytes) : nullptr;
    *consumed = kL2capSigHeaderBytes + static_cast<u32>(len);
    return true;
}

bool L2capEncodeSigPacket(u8 code, u8 identifier, const u8* data, u16 data_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || identifier == 0u)
        return false;
    *out_len = 0;
    if (data_len > 0u && data == nullptr)
        return false;
    const u32 total = kL2capSigHeaderBytes + static_cast<u32>(data_len);
    if (out_cap < total)
        return false;
    out[0] = code;
    out[1] = identifier;
    WriteLe16(out + 2, data_len);
    if (data_len > 0u)
        CopyMem(out + 4, data, data_len);
    *out_len = total;
    return true;
}

bool L2capEncodeCommandRejectRsp(u8 id, const L2capCommandRejectRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[6] = {};
    u16 body_len = 2u;
    WriteLe16(body, msg.reason);
    if (msg.reason == kL2capRejectMtuExceeded && msg.data_len == 2u)
    {
        WriteLe16(body + 2, msg.mtu);
        body_len = 4u;
    }
    else if (msg.reason == kL2capRejectInvalidCid && msg.data_len == 4u)
    {
        WriteLe16(body + 2, msg.local_cid);
        WriteLe16(body + 4, msg.remote_cid);
        body_len = 6u;
    }
    else if (msg.data_len != 0u)
    {
        return false;
    }
    return L2capEncodeSigPacket(kL2capSigCommandRejectRsp, id, body, body_len, out, out_cap, out_len);
}

bool L2capDecodeCommandRejectRsp(const u8* data, u16 len, L2capCommandRejectRsp* out)
{
    if (out == nullptr || data == nullptr || len < 2u)
        return false;
    *out = {};
    out->reason = ReadLe16(data);
    const u16 extra = static_cast<u16>(len - 2u);
    if (out->reason == kL2capRejectNotUnderstood)
    {
        if (extra != 0u)
            return false;
        out->data_len = 0u;
        return true;
    }
    if (out->reason == kL2capRejectMtuExceeded)
    {
        if (extra != 2u)
            return false;
        out->data_len = 2u;
        out->mtu = ReadLe16(data + 2);
        return true;
    }
    if (out->reason == kL2capRejectInvalidCid)
    {
        if (extra != 4u)
            return false;
        out->data_len = 4u;
        out->local_cid = ReadLe16(data + 2);
        out->remote_cid = ReadLe16(data + 4);
        return true;
    }
    return false;
}

bool L2capEncodeConnectionReq(u8 id, const L2capConnectionReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (msg.psm == 0u || msg.source_cid < kL2capCidDynamicMin)
        return false;
    u8 body[4];
    WriteLe16(body, msg.psm);
    WriteLe16(body + 2, msg.source_cid);
    return L2capEncodeSigPacket(kL2capSigConnectionReq, id, body, 4u, out, out_cap, out_len);
}

bool L2capDecodeConnectionReq(const u8* data, u16 len, L2capConnectionReq* out)
{
    if (out == nullptr || data == nullptr || len != 4u)
        return false;
    *out = {};
    out->psm = ReadLe16(data);
    out->source_cid = ReadLe16(data + 2);
    return true;
}

bool L2capEncodeConnectionRsp(u8 id, const L2capConnectionRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[8];
    WriteLe16(body, msg.dest_cid);
    WriteLe16(body + 2, msg.source_cid);
    WriteLe16(body + 4, msg.result);
    WriteLe16(body + 6, msg.status);
    return L2capEncodeSigPacket(kL2capSigConnectionRsp, id, body, 8u, out, out_cap, out_len);
}

bool L2capDecodeConnectionRsp(const u8* data, u16 len, L2capConnectionRsp* out)
{
    if (out == nullptr || data == nullptr || len != 8u)
        return false;
    *out = {};
    out->dest_cid = ReadLe16(data);
    out->source_cid = ReadLe16(data + 2);
    out->result = ReadLe16(data + 4);
    out->status = ReadLe16(data + 6);
    return true;
}

bool L2capEncodeConfigurationReq(u8 id, const L2capConfigurationReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[8];
    WriteLe16(body, msg.dest_cid);
    WriteLe16(body + 2, msg.flags);
    u16 body_len = 4u;
    if (msg.has_mtu)
    {
        body[4] = kL2capOptMtu;
        body[5] = 2u;
        WriteLe16(body + 6, msg.mtu);
        body_len = 8u;
    }
    return L2capEncodeSigPacket(kL2capSigConfigurationReq, id, body, body_len, out, out_cap, out_len);
}

bool L2capDecodeConfigurationReq(const u8* data, u16 len, L2capConfigurationReq* out)
{
    if (out == nullptr || data == nullptr || len < 4u)
        return false;
    *out = {};
    out->dest_cid = ReadLe16(data);
    out->flags = ReadLe16(data + 2);
    u32 off = 4u;
    while (off < len)
    {
        if (off + 2u > len)
            return false;
        const u8 opt_type = data[off];
        const u8 opt_len = data[off + 1u];
        off += 2u;
        if (off + opt_len > len)
            return false;
        const u8 base_type = static_cast<u8>(opt_type & ~kL2capOptHintMask);
        if (base_type == kL2capOptMtu)
        {
            if (opt_len != 2u)
                return false;
            out->has_mtu = true;
            out->mtu = ReadLe16(data + off);
        }
        else if ((opt_type & kL2capOptHintMask) == 0u)
        {
            out->has_unknown_mandatory_opt = true;
            out->unknown_opt_type = opt_type;
        }
        off += opt_len;
    }
    return true;
}

bool L2capEncodeConfigurationRsp(u8 id, const L2capConfigurationRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[10];
    WriteLe16(body, msg.source_cid);
    WriteLe16(body + 2, msg.flags);
    WriteLe16(body + 4, msg.result);
    u16 body_len = 6u;
    if (msg.has_mtu)
    {
        body[6] = kL2capOptMtu;
        body[7] = 2u;
        WriteLe16(body + 8, msg.mtu);
        body_len = 10u;
    }
    return L2capEncodeSigPacket(kL2capSigConfigurationRsp, id, body, body_len, out, out_cap, out_len);
}

bool L2capDecodeConfigurationRsp(const u8* data, u16 len, L2capConfigurationRsp* out)
{
    if (out == nullptr || data == nullptr || len < 6u)
        return false;
    *out = {};
    out->source_cid = ReadLe16(data);
    out->flags = ReadLe16(data + 2);
    out->result = ReadLe16(data + 4);
    u32 off = 6u;
    while (off < len)
    {
        if (off + 2u > len)
            return false;
        const u8 opt_type = data[off];
        const u8 opt_len = data[off + 1u];
        off += 2u;
        if (off + opt_len > len)
            return false;
        if (static_cast<u8>(opt_type & ~kL2capOptHintMask) == kL2capOptMtu)
        {
            if (opt_len != 2u)
                return false;
            out->has_mtu = true;
            out->mtu = ReadLe16(data + off);
        }
        off += opt_len;
    }
    return true;
}

bool L2capEncodeDisconnectionReq(u8 id, const L2capDisconnectionReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[4];
    WriteLe16(body, msg.dest_cid);
    WriteLe16(body + 2, msg.source_cid);
    return L2capEncodeSigPacket(kL2capSigDisconnectionReq, id, body, 4u, out, out_cap, out_len);
}

bool L2capDecodeDisconnectionReq(const u8* data, u16 len, L2capDisconnectionReq* out)
{
    if (out == nullptr || data == nullptr || len != 4u)
        return false;
    *out = {};
    out->dest_cid = ReadLe16(data);
    out->source_cid = ReadLe16(data + 2);
    return true;
}

bool L2capEncodeDisconnectionRsp(u8 id, const L2capDisconnectionRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[4];
    WriteLe16(body, msg.dest_cid);
    WriteLe16(body + 2, msg.source_cid);
    return L2capEncodeSigPacket(kL2capSigDisconnectionRsp, id, body, 4u, out, out_cap, out_len);
}

bool L2capDecodeDisconnectionRsp(const u8* data, u16 len, L2capDisconnectionRsp* out)
{
    if (out == nullptr || data == nullptr || len != 4u)
        return false;
    *out = {};
    out->dest_cid = ReadLe16(data);
    out->source_cid = ReadLe16(data + 2);
    return true;
}

bool L2capEncodeInformationReq(u8 id, const L2capInformationReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[2];
    WriteLe16(body, msg.info_type);
    return L2capEncodeSigPacket(kL2capSigInformationReq, id, body, 2u, out, out_cap, out_len);
}

bool L2capDecodeInformationReq(const u8* data, u16 len, L2capInformationReq* out)
{
    if (out == nullptr || data == nullptr || len != 2u)
        return false;
    *out = {};
    out->info_type = ReadLe16(data);
    return true;
}

bool L2capEncodeInformationRsp(u8 id, const L2capInformationRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (msg.data_len > 8u)
        return false;
    u8 body[12] = {};
    WriteLe16(body, msg.info_type);
    WriteLe16(body + 2, msg.result);
    if (msg.data_len > 0u)
        CopyMem(body + 4, msg.data, msg.data_len);
    return L2capEncodeSigPacket(kL2capSigInformationRsp, id, body, static_cast<u16>(4u + msg.data_len), out, out_cap,
                                out_len);
}

bool L2capDecodeInformationRsp(const u8* data, u16 len, L2capInformationRsp* out)
{
    if (out == nullptr || data == nullptr || len < 4u)
        return false;
    const u16 extra = static_cast<u16>(len - 4u);
    if (extra > 8u)
        return false;
    *out = {};
    out->info_type = ReadLe16(data);
    out->result = ReadLe16(data + 2);
    out->data_len = static_cast<u8>(extra);
    if (extra > 0u)
        CopyMem(out->data, data + 4, extra);
    return true;
}

bool L2capEncodeLeCreditConnReq(u8 id, const L2capLeCreditConnReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (msg.spsm == 0u || msg.source_cid < kL2capCidDynamicMin || msg.mtu < kL2capLeMinMtu || msg.mps < kL2capLeMinMps)
        return false;
    u8 body[10];
    WriteLe16(body, msg.spsm);
    WriteLe16(body + 2, msg.source_cid);
    WriteLe16(body + 4, msg.mtu);
    WriteLe16(body + 6, msg.mps);
    WriteLe16(body + 8, msg.initial_credits);
    return L2capEncodeSigPacket(kL2capSigLeCreditBasedConnReq, id, body, 10u, out, out_cap, out_len);
}

bool L2capDecodeLeCreditConnReq(const u8* data, u16 len, L2capLeCreditConnReq* out)
{
    if (out == nullptr || data == nullptr || len != 10u)
        return false;
    *out = {};
    out->spsm = ReadLe16(data);
    out->source_cid = ReadLe16(data + 2);
    out->mtu = ReadLe16(data + 4);
    out->mps = ReadLe16(data + 6);
    out->initial_credits = ReadLe16(data + 8);
    return true;
}

bool L2capEncodeLeCreditConnRsp(u8 id, const L2capLeCreditConnRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    u8 body[10];
    WriteLe16(body, msg.dest_cid);
    WriteLe16(body + 2, msg.mtu);
    WriteLe16(body + 4, msg.mps);
    WriteLe16(body + 6, msg.initial_credits);
    WriteLe16(body + 8, msg.result);
    return L2capEncodeSigPacket(kL2capSigLeCreditBasedConnRsp, id, body, 10u, out, out_cap, out_len);
}

bool L2capDecodeLeCreditConnRsp(const u8* data, u16 len, L2capLeCreditConnRsp* out)
{
    if (out == nullptr || data == nullptr || len != 10u)
        return false;
    *out = {};
    out->dest_cid = ReadLe16(data);
    out->mtu = ReadLe16(data + 2);
    out->mps = ReadLe16(data + 4);
    out->initial_credits = ReadLe16(data + 6);
    out->result = ReadLe16(data + 8);
    return true;
}

bool L2capEncodeFlowControlCreditInd(u8 id, const L2capFlowControlCreditInd& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (msg.cid < kL2capCidDynamicMin || msg.credits == 0u)
        return false;
    u8 body[4];
    WriteLe16(body, msg.cid);
    WriteLe16(body + 2, msg.credits);
    return L2capEncodeSigPacket(kL2capSigFlowControlCreditInd, id, body, 4u, out, out_cap, out_len);
}

bool L2capDecodeFlowControlCreditInd(const u8* data, u16 len, L2capFlowControlCreditInd* out)
{
    if (out == nullptr || data == nullptr || len != 4u)
        return false;
    *out = {};
    out->cid = ReadLe16(data);
    out->credits = ReadLe16(data + 2);
    return true;
}

// ---------------------------------------------------------------------------
// L2capMux implementation
// ---------------------------------------------------------------------------

void L2capMux::Reset()
{
    tx_cb_ = nullptr;
    tx_ctx_ = nullptr;
    param_cb_ = nullptr;
    param_ctx_ = nullptr;
    max_mtu_ = kL2capMaxMtu;
    next_sig_id_ = 1u;
    le_credit_seg_enabled_ = false;
    dropped_frames_ = 0;
    le_credit_overflow_disconnects_ = 0;
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
        channels_[i] = {};
    for (u32 i = 0; i < kL2capMaxFixedHandlers; ++i)
        fixed_handlers_[i] = {};
    for (u32 i = 0; i < kL2capMaxPsmHandlers; ++i)
        psm_handlers_[i] = {};
    for (u32 i = 0; i < kL2capMaxLeReasmSlots; ++i)
        le_reasm_slots_[i] = {};
}

void L2capMux::SetTxCallback(L2capTxCallback cb, void* ctx)
{
    tx_cb_ = cb;
    tx_ctx_ = ctx;
}

void L2capMux::SetConnParamCallback(L2capConnParamCallback cb, void* ctx)
{
    param_cb_ = cb;
    param_ctx_ = ctx;
}

void L2capMux::SetMaxMtu(u16 max_mtu)
{
    if (max_mtu < kL2capLeMinMtu)
        max_mtu = kL2capLeMinMtu;
    if (max_mtu > kL2capMaxMtu)
        max_mtu = kL2capMaxMtu;
    max_mtu_ = max_mtu;
}

u8 L2capMux::NextSigId()
{
    u8 id = next_sig_id_++;
    if (next_sig_id_ == 0u)
        next_sig_id_ = 1u;
    return (id == 0u) ? 1u : id;
}

u16 L2capMux::AllocLocalCid(u16 acl_handle) const
{
    for (u32 candidate = kL2capCidDynamicMin; candidate < kL2capCidDynamicMin + 256u; ++candidate)
    {
        const u16 cid = static_cast<u16>(candidate);
        bool taken = false;
        for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
        {
            if (channels_[i].live && channels_[i].acl_handle == acl_handle && channels_[i].local_cid == cid)
            {
                taken = true;
                break;
            }
        }
        if (!taken)
            return cid;
    }
    return kL2capCidNull;
}

L2capChannel* L2capMux::AllocChannelSlot()
{
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        if (!channels_[i].live)
            return &channels_[i];
    }
    return nullptr;
}

L2capChannel* L2capMux::FindChannelMut(u16 acl_handle, u16 local_cid)
{
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        if (channels_[i].live && channels_[i].acl_handle == acl_handle && channels_[i].local_cid == local_cid)
            return &channels_[i];
    }
    return nullptr;
}

L2capChannel* L2capMux::FindSignaledChannel(u16 acl_handle, u16 local_cid, bool le_signaling)
{
    L2capChannel* ch = FindChannelMut(acl_handle, local_cid);
    return (ch != nullptr && ch->is_le_credit == le_signaling) ? ch : nullptr;
}

L2capChannel* L2capMux::FindChannelBySigId(u16 acl_handle, u8 sig_id)
{
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        if (channels_[i].live && channels_[i].acl_handle == acl_handle && channels_[i].pending_sig_id == sig_id)
            return &channels_[i];
    }
    return nullptr;
}

const L2capMux::PsmEntry* L2capMux::FindPsmHandler(u16 psm) const
{
    for (u32 i = 0; i < kL2capMaxPsmHandlers; ++i)
    {
        if (psm_handlers_[i].live && psm_handlers_[i].psm == psm)
            return &psm_handlers_[i];
    }
    return nullptr;
}

const L2capMux::FixedEntry* L2capMux::FindFixedHandler(u16 cid) const
{
    for (u32 i = 0; i < kL2capMaxFixedHandlers; ++i)
    {
        if (fixed_handlers_[i].live && fixed_handlers_[i].cid == cid)
            return &fixed_handlers_[i];
    }
    return nullptr;
}

bool L2capMux::AllocLeReasmSlot(u16 acl_handle, u16 local_cid, u8* out_slot)
{
    if (out_slot == nullptr)
        return false;
    for (u32 i = 0u; i < kL2capMaxLeReasmSlots; ++i)
    {
        if (!le_reasm_slots_[i].live)
        {
            le_reasm_slots_[i] = {};
            le_reasm_slots_[i].live = true;
            le_reasm_slots_[i].acl_handle = acl_handle;
            le_reasm_slots_[i].local_cid = local_cid;
            *out_slot = static_cast<u8>(i);
            return true;
        }
    }
    return false;
}

void L2capMux::ReleaseLeReasmSlot(L2capChannel& ch)
{
    if (ch.le_reasm_active && ch.le_reasm_slot < kL2capMaxLeReasmSlots)
        le_reasm_slots_[ch.le_reasm_slot] = {};
    ch.le_reasm_active = false;
    ch.le_reasm_slot = 0u;
}

bool L2capMux::RegisterFixedHandler(u16 cid, L2capSduCallback cb, void* ctx)
{
    if (cb == nullptr || cid == kL2capCidNull || cid >= kL2capCidDynamicMin || cid == kL2capCidSignaling ||
        cid == kL2capCidLeSignaling)
        return false;
    for (u32 i = 0; i < kL2capMaxFixedHandlers; ++i)
    {
        if (fixed_handlers_[i].live && fixed_handlers_[i].cid == cid)
        {
            fixed_handlers_[i].cb = cb;
            fixed_handlers_[i].ctx = ctx;
            return true;
        }
    }
    for (u32 i = 0; i < kL2capMaxFixedHandlers; ++i)
    {
        if (!fixed_handlers_[i].live)
        {
            fixed_handlers_[i].live = true;
            fixed_handlers_[i].cid = cid;
            fixed_handlers_[i].cb = cb;
            fixed_handlers_[i].ctx = ctx;
            return true;
        }
    }
    return false;
}

void L2capMux::UnregisterFixedHandler(u16 cid)
{
    for (u32 i = 0; i < kL2capMaxFixedHandlers; ++i)
    {
        if (fixed_handlers_[i].live && fixed_handlers_[i].cid == cid)
            fixed_handlers_[i] = {};
    }
}

bool L2capMux::RegisterPsmHandler(u16 psm, L2capSduCallback cb, void* ctx)
{
    if (cb == nullptr || psm == 0u)
        return false;
    for (u32 i = 0; i < kL2capMaxPsmHandlers; ++i)
    {
        if (psm_handlers_[i].live && psm_handlers_[i].psm == psm)
        {
            psm_handlers_[i].cb = cb;
            psm_handlers_[i].ctx = ctx;
            return true;
        }
    }
    for (u32 i = 0; i < kL2capMaxPsmHandlers; ++i)
    {
        if (!psm_handlers_[i].live)
        {
            psm_handlers_[i].live = true;
            psm_handlers_[i].psm = psm;
            psm_handlers_[i].cb = cb;
            psm_handlers_[i].ctx = ctx;
            return true;
        }
    }
    return false;
}

void L2capMux::UnregisterPsmHandler(u16 psm)
{
    for (u32 i = 0; i < kL2capMaxPsmHandlers; ++i)
    {
        if (psm_handlers_[i].live && psm_handlers_[i].psm == psm)
            psm_handlers_[i] = {};
    }
}

bool L2capMux::SendSignaling(u16 acl_handle, u16 sig_cid, const u8* sig_pkt, u32 sig_len)
{
    if (tx_cb_ == nullptr || sig_pkt == nullptr || sig_len > max_mtu_)
        return false;
    u8 pdu[64];
    u32 pdu_len = 0;
    if (!L2capEncodeBasicFrame(sig_cid, sig_pkt, static_cast<u16>(sig_len), max_mtu_, pdu, sizeof(pdu), &pdu_len))
        return false;
    return tx_cb_(tx_ctx_, acl_handle, pdu, pdu_len);
}

bool L2capMux::OpenChannel(u16 acl_handle, u16 psm, u16 local_mtu, u16* out_local_cid)
{
    if (psm == 0u || local_mtu < kL2capBrEdrMinMtu || local_mtu > max_mtu_)
        return false;
    L2capChannel* ch = AllocChannelSlot();
    if (ch == nullptr)
        return false;
    const u16 lcid = AllocLocalCid(acl_handle);
    if (lcid == kL2capCidNull)
        return false;

    const u8 sig_id = NextSigId();
    *ch = {};
    ch->live = true;
    ch->is_le_credit = false;
    ch->state = L2capChannelState::WaitConnectRsp;
    ch->acl_handle = acl_handle;
    ch->psm = psm;
    ch->local_cid = lcid;
    ch->local_mtu = local_mtu;
    ch->remote_mtu = kL2capDefaultMtu;
    ch->pending_sig_id = sig_id;

    if (out_local_cid != nullptr)
        *out_local_cid = lcid;

    if (tx_cb_ != nullptr)
    {
        u8 sig[16];
        u32 sig_len = 0;
        const L2capConnectionReq req{psm, lcid};
        if (!L2capEncodeConnectionReq(sig_id, req, sig, sizeof(sig), &sig_len) ||
            !SendSignaling(acl_handle, kL2capCidSignaling, sig, sig_len))
        {
            *ch = {};
            return false;
        }
    }
    return true;
}

bool L2capMux::OpenLeCreditChannel(u16 acl_handle, u16 spsm, u16 local_mtu, u16 local_mps, u16 initial_credits,
                                   u16* out_local_cid)
{
    if (spsm == 0u || local_mtu < kL2capLeMinMtu || local_mtu > max_mtu_ || local_mps < kL2capLeMinMps ||
        local_mps > max_mtu_)
        return false;
    L2capChannel* ch = AllocChannelSlot();
    if (ch == nullptr)
        return false;
    const u16 lcid = AllocLocalCid(acl_handle);
    if (lcid == kL2capCidNull)
        return false;

    const u8 sig_id = NextSigId();
    *ch = {};
    ch->live = true;
    ch->is_le_credit = true;
    ch->state = L2capChannelState::WaitConnectRsp;
    ch->acl_handle = acl_handle;
    ch->psm = spsm;
    ch->local_cid = lcid;
    ch->local_mtu = local_mtu;
    ch->local_mps = local_mps;
    ch->local_credits = initial_credits;
    ch->pending_sig_id = sig_id;

    if (out_local_cid != nullptr)
        *out_local_cid = lcid;

    if (tx_cb_ != nullptr)
    {
        u8 sig[24];
        u32 sig_len = 0;
        const L2capLeCreditConnReq req{spsm, lcid, local_mtu, local_mps, initial_credits};
        if (!L2capEncodeLeCreditConnReq(sig_id, req, sig, sizeof(sig), &sig_len) ||
            !SendSignaling(acl_handle, kL2capCidLeSignaling, sig, sig_len))
        {
            *ch = {};
            return false;
        }
    }
    return true;
}

bool L2capMux::SendFlowControlCredits(u16 acl_handle, u16 local_cid, u16 credits)
{
    if (credits == 0u)
        return false;
    L2capChannel* ch = FindChannelMut(acl_handle, local_cid);
    if (ch == nullptr || !ch->is_le_credit || ch->state != L2capChannelState::Open)
        return false;
    if (static_cast<u32>(ch->local_credits) + static_cast<u32>(credits) > 65535u)
        return false;
    if (tx_cb_ != nullptr)
    {
        u8 sig[16];
        u32 sig_len = 0;
        const L2capFlowControlCreditInd ind{local_cid, credits};
        if (!L2capEncodeFlowControlCreditInd(NextSigId(), ind, sig, sizeof(sig), &sig_len))
            return false;
        if (!SendSignaling(acl_handle, kL2capCidLeSignaling, sig, sig_len))
            return false;
    }
    ch->local_credits = static_cast<u16>(ch->local_credits + credits);
    return true;
}

bool L2capMux::CloseChannel(u16 acl_handle, u16 local_cid)
{
    L2capChannel* ch = FindChannelMut(acl_handle, local_cid);
    if (ch == nullptr || ch->state == L2capChannelState::Closed)
        return false;
    ReleaseLeReasmSlot(*ch);
    const u16 sig_cid = ch->is_le_credit ? kL2capCidLeSignaling : kL2capCidSignaling;
    const u8 sig_id = NextSigId();
    ch->state = L2capChannelState::WaitDisconnectRsp;
    ch->pending_sig_id = sig_id;
    if (tx_cb_ != nullptr)
    {
        u8 sig[16];
        u32 sig_len = 0;
        const L2capDisconnectionReq req{ch->remote_cid, ch->local_cid};
        if (!L2capEncodeDisconnectionReq(sig_id, req, sig, sizeof(sig), &sig_len))
            return false;
        return SendSignaling(acl_handle, sig_cid, sig, sig_len);
    }
    return true;
}

bool L2capMux::SendSdu(u16 acl_handle, u16 local_cid, const u8* sdu, u16 sdu_len)
{
    if (tx_cb_ == nullptr)
        return false;
    L2capChannel* ch = FindChannelMut(acl_handle, local_cid);
    if (ch == nullptr || ch->state != L2capChannelState::Open || ch->remote_cid < kL2capCidDynamicMin)
        return false;
    if (sdu_len > ch->remote_mtu || sdu_len > max_mtu_)
        return false;

    u8 pdu[kL2capHeaderBytes + kL2capMaxMtu + 2u];
    u32 pdu_len = 0;
    if (ch->is_le_credit)
    {
        if (le_credit_seg_enabled_)
        {
            const u32 frames_needed = L2capLeCreditFramesNeeded(sdu_len, ch->remote_mps);
            if (frames_needed == 0u || static_cast<u32>(ch->remote_credits) < frames_needed)
                return false;
            const u16 first_cap = static_cast<u16>(ch->remote_mps - 2u);
            const u16 first_len = (sdu_len <= first_cap) ? sdu_len : first_cap;
            if (!L2capEncodeLeKFrameFirst(ch->remote_cid, sdu_len, sdu, first_len, ch->remote_mps, ch->remote_mtu, pdu,
                                          sizeof(pdu), &pdu_len))
                return false;
            if (!tx_cb_(tx_ctx_, acl_handle, pdu, pdu_len))
                return false;
            --ch->remote_credits;
            ++ch->tx_frames;

            u16 off = first_len;
            while (off < sdu_len)
            {
                const u16 rem = static_cast<u16>(sdu_len - off);
                const u16 chunk = (rem <= ch->remote_mps) ? rem : ch->remote_mps;
                if (!L2capEncodeLeKFrameCont(ch->remote_cid, sdu + off, chunk, ch->remote_mps, pdu, sizeof(pdu),
                                             &pdu_len))
                    return false;
                if (!tx_cb_(tx_ctx_, acl_handle, pdu, pdu_len))
                    return false;
                --ch->remote_credits;
                ++ch->tx_frames;
                off = static_cast<u16>(off + chunk);
            }
            return true;
        }
        if (ch->remote_credits == 0u)
            return false;
        if (!L2capEncodeLeKFrameFirst(ch->remote_cid, sdu_len, sdu, sdu_len, ch->remote_mps, ch->remote_mtu, pdu,
                                      sizeof(pdu), &pdu_len))
            return false;
    }
    else
    {
        if (!L2capEncodeBasicFrame(ch->remote_cid, sdu, sdu_len, ch->remote_mtu, pdu, sizeof(pdu), &pdu_len))
            return false;
    }
    if (!tx_cb_(tx_ctx_, acl_handle, pdu, pdu_len))
        return false;
    if (ch->is_le_credit)
        --ch->remote_credits;
    ++ch->tx_frames;
    return true;
}

bool L2capMux::SendFixedSdu(u16 acl_handle, u16 fixed_cid, const u8* sdu, u16 sdu_len)
{
    if (tx_cb_ == nullptr || fixed_cid == kL2capCidNull || fixed_cid >= kL2capCidDynamicMin)
        return false;
    u8 pdu[kL2capHeaderBytes + kL2capMaxMtu];
    u32 pdu_len = 0;
    if (!L2capEncodeBasicFrame(fixed_cid, sdu, sdu_len, max_mtu_, pdu, sizeof(pdu), &pdu_len))
        return false;
    return tx_cb_(tx_ctx_, acl_handle, pdu, pdu_len);
}

bool L2capMux::HandleAclSignaling(u16 acl_handle, const u8* payload, u16 len)
{
    if (payload == nullptr || len < kL2capSigHeaderBytes)
        return false;

    if (len > kL2capSignalingMtu)
    {
        // One Command Reject for the whole packet, carrying the MTU and the
        // identifier of its first command (section 4 and 4.1).
        const L2capCommandRejectRsp rej{kL2capRejectMtuExceeded, 2u, kL2capSignalingMtu, 0u, 0u};
        u8 rej_buf[16];
        u32 rej_len = 0;
        if (L2capEncodeCommandRejectRsp(payload[1], rej, rej_buf, sizeof(rej_buf), &rej_len))
            (void)SendSignaling(acl_handle, kL2capCidSignaling, rej_buf, rej_len);
        return false;
    }

    // Once a reply cannot be queued the rest of the packet is dropped: more
    // commands would only ask for more replies.
    bool replies_fit = true;
    u32 off = 0;
    while (off < len && replies_fit)
    {
        L2capSigHeader sh{};
        u32 consumed = 0;
        if (!L2capDecodeSigHeader(payload + off, static_cast<u32>(len) - off, &sh, &consumed))
            return false;
        off += consumed;

        u8 rsp_buf[32];
        u32 rsp_len = 0;

        switch (sh.code)
        {
        case kL2capSigConnectionReq:
        {
            L2capConnectionReq req{};
            if (!L2capDecodeConnectionReq(sh.data, sh.length, &req))
                return false;

            L2capConnectionRsp rsp{};
            rsp.source_cid = req.source_cid;
            bool dup_remote_cid = false;
            for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
            {
                if (channels_[i].live && channels_[i].acl_handle == acl_handle &&
                    channels_[i].remote_cid == req.source_cid)
                {
                    dup_remote_cid = true;
                    break;
                }
            }
            if (req.source_cid < kL2capCidDynamicMin)
            {
                rsp.dest_cid = 0u;
                rsp.result = kL2capConnResultInvalidSourceCid;
            }
            else if (dup_remote_cid)
            {
                rsp.dest_cid = 0u;
                rsp.result = kL2capConnResultSourceCidAllocated;
            }
            else if (FindPsmHandler(req.psm) == nullptr)
            {
                rsp.dest_cid = 0u;
                rsp.result = kL2capConnResultPsmNotSupported;
            }
            else
            {
                L2capChannel* ch = AllocChannelSlot();
                const u16 lcid = (ch != nullptr) ? AllocLocalCid(acl_handle) : kL2capCidNull;
                if (ch == nullptr || lcid == kL2capCidNull)
                {
                    rsp.dest_cid = 0u;
                    rsp.result = kL2capConnResultNoResources;
                }
                else
                {
                    *ch = {};
                    ch->live = true;
                    ch->is_le_credit = false;
                    ch->state = L2capChannelState::Config;
                    ch->acl_handle = acl_handle;
                    ch->psm = req.psm;
                    ch->local_cid = lcid;
                    ch->remote_cid = req.source_cid;
                    ch->local_mtu = (max_mtu_ < kL2capDefaultMtu) ? max_mtu_ : kL2capDefaultMtu;
                    ch->remote_mtu = kL2capDefaultMtu;
                    rsp.dest_cid = lcid;
                    rsp.result = kL2capConnResultSuccess;
                    rsp.status = 0u;

                    if (L2capEncodeConnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                        replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);

                    // Immediately initiate our local Configuration Request.
                    const L2capConfigurationReq cfg_req{ch->remote_cid, 0u, true, ch->local_mtu, false, 0u};
                    ch->pending_sig_id = NextSigId();
                    if (L2capEncodeConfigurationReq(ch->pending_sig_id, cfg_req, rsp_buf, sizeof(rsp_buf), &rsp_len))
                        replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len) && replies_fit;
                    break;
                }
            }
            if (L2capEncodeConnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigConnectionRsp:
        {
            L2capConnectionRsp rsp{};
            if (!L2capDecodeConnectionRsp(sh.data, sh.length, &rsp))
                return false;
            L2capChannel* ch = FindSignaledChannel(acl_handle, rsp.source_cid, /*le_signaling=*/false);
            if (ch == nullptr || ch->state != L2capChannelState::WaitConnectRsp)
                break;
            if (rsp.result == kL2capConnResultPending)
            {
                ch->remote_cid = rsp.dest_cid;
                break;
            }
            if (rsp.result != kL2capConnResultSuccess || rsp.dest_cid < kL2capCidDynamicMin)
            {
                *ch = {};
                break;
            }
            ch->remote_cid = rsp.dest_cid;
            ch->state = L2capChannelState::Config;
            ch->pending_sig_id = NextSigId();
            const L2capConfigurationReq cfg_req{ch->remote_cid, 0u, true, ch->local_mtu, false, 0u};
            if (L2capEncodeConfigurationReq(ch->pending_sig_id, cfg_req, rsp_buf, sizeof(rsp_buf), &rsp_len))
                replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigConfigurationReq:
        {
            L2capConfigurationReq req{};
            if (!L2capDecodeConfigurationReq(sh.data, sh.length, &req))
                return false;
            L2capChannel* ch = FindSignaledChannel(acl_handle, req.dest_cid, /*le_signaling=*/false);
            if (ch == nullptr || (ch->state != L2capChannelState::Config && ch->state != L2capChannelState::Open))
            {
                const u16 rcid = (ch != nullptr) ? ch->remote_cid : 0u;
                const L2capCommandRejectRsp rej{kL2capRejectInvalidCid, 4u, 0u, req.dest_cid, rcid};
                if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                    replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
                break;
            }
            L2capConfigurationRsp rsp{};
            rsp.source_cid = ch->remote_cid;
            rsp.flags = 0u;
            if (req.has_unknown_mandatory_opt)
            {
                rsp.result = kL2capConfigResultUnknownOptions;
            }
            else if (req.has_mtu && req.mtu < kL2capBrEdrMinMtu)
            {
                rsp.result = kL2capConfigResultUnacceptableParams;
                rsp.has_mtu = true;
                rsp.mtu = kL2capBrEdrMinMtu;
            }
            else
            {
                if (req.has_mtu)
                    ch->remote_mtu = (req.mtu <= max_mtu_) ? req.mtu : max_mtu_;
                rsp.result = kL2capConfigResultSuccess;
                rsp.has_mtu = req.has_mtu;
                rsp.mtu = ch->remote_mtu;
                ch->remote_config_done = true;
                if (ch->local_config_done && ch->remote_config_done)
                    ch->state = L2capChannelState::Open;
            }
            if (L2capEncodeConfigurationRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigConfigurationRsp:
        {
            L2capConfigurationRsp rsp{};
            if (!L2capDecodeConfigurationRsp(sh.data, sh.length, &rsp))
                return false;
            L2capChannel* ch = FindSignaledChannel(acl_handle, rsp.source_cid, /*le_signaling=*/false);
            if (ch == nullptr || ch->state != L2capChannelState::Config)
                break;
            if (rsp.result == kL2capConfigResultSuccess)
            {
                if (rsp.has_mtu && rsp.mtu >= kL2capBrEdrMinMtu && rsp.mtu <= ch->local_mtu)
                    ch->local_mtu = rsp.mtu;
                ch->local_config_done = true;
                if (ch->local_config_done && ch->remote_config_done)
                    ch->state = L2capChannelState::Open;
            }
            break;
        }
        case kL2capSigDisconnectionReq:
        {
            L2capDisconnectionReq req{};
            if (!L2capDecodeDisconnectionReq(sh.data, sh.length, &req))
                return false;
            L2capChannel* ch = FindSignaledChannel(acl_handle, req.dest_cid, /*le_signaling=*/false);
            if (ch != nullptr && ch->remote_cid == req.source_cid)
            {
                const L2capDisconnectionRsp rsp{ch->local_cid, ch->remote_cid};
                if (L2capEncodeDisconnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                    replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
                *ch = {};
            }
            else
            {
                const L2capCommandRejectRsp rej{kL2capRejectInvalidCid, 4u, 0u, req.dest_cid, req.source_cid};
                if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                    replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            }
            break;
        }
        case kL2capSigDisconnectionRsp:
        {
            L2capDisconnectionRsp rsp{};
            if (!L2capDecodeDisconnectionRsp(sh.data, sh.length, &rsp))
                return false;
            L2capChannel* ch = FindSignaledChannel(acl_handle, rsp.source_cid, /*le_signaling=*/false);
            if (ch != nullptr)
                *ch = {};
            break;
        }
        case kL2capSigInformationReq:
        {
            L2capInformationReq req{};
            if (!L2capDecodeInformationReq(sh.data, sh.length, &req))
                return false;
            L2capInformationRsp rsp{};
            rsp.info_type = req.info_type;
            if (req.info_type == kL2capInfoTypeExtendedFeatures)
            {
                rsp.result = kL2capInfoResultSuccess;
                rsp.data_len = 4u;
                WriteLe32(rsp.data, kL2capExtFeatFixedChannels);
            }
            else if (req.info_type == kL2capInfoTypeFixedChannels)
            {
                rsp.result = kL2capInfoResultSuccess;
                rsp.data_len = 8u;
                WriteLe64(rsp.data, kL2capFixedChannelsMask);
            }
            else if (req.info_type == kL2capInfoTypeConnectionlessMtu)
            {
                rsp.result = kL2capInfoResultSuccess;
                rsp.data_len = 2u;
                WriteLe16(rsp.data, max_mtu_);
            }
            else
            {
                rsp.result = kL2capInfoResultNotSupported;
                rsp.data_len = 0u;
            }
            if (L2capEncodeInformationRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigCommandRejectRsp:
        case kL2capSigInformationRsp:
            break;
        default:
        {
            const L2capCommandRejectRsp rej{kL2capRejectNotUnderstood, 0u, 0u, 0u, 0u};
            if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                replies_fit = SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        }
    }
    return replies_fit;
}

bool L2capMux::HandleLeSignaling(u16 acl_handle, const u8* payload, u16 len)
{
    if (payload == nullptr || len < kL2capSigHeaderBytes)
        return false;

    L2capSigHeader sh{};
    u32 consumed = 0;
    // LE Signaling packets carry exactly one command per L2CAP PDU (Vol 3 Part A §4).
    if (!L2capDecodeSigHeader(payload, len, &sh, &consumed) || consumed != len)
        return false;

    u8 rsp_buf[32];
    u32 rsp_len = 0;

    switch (sh.code)
    {
    case kL2capSigLeCreditBasedConnReq:
    {
        L2capLeCreditConnReq req{};
        if (!L2capDecodeLeCreditConnReq(sh.data, sh.length, &req))
            return false;

        L2capLeCreditConnRsp rsp{};
        bool dup_remote_cid = false;
        for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
        {
            if (channels_[i].live && channels_[i].acl_handle == acl_handle && channels_[i].remote_cid == req.source_cid)
            {
                dup_remote_cid = true;
                break;
            }
        }
        if (req.source_cid < kL2capCidDynamicMin)
        {
            rsp.result = kL2capLeConnResultInvalidSourceCid;
        }
        else if (dup_remote_cid)
        {
            rsp.result = kL2capLeConnResultSourceCidAllocated;
        }
        else if (req.mtu < kL2capLeMinMtu || req.mps < kL2capLeMinMps)
        {
            rsp.result = kL2capLeConnResultUnacceptableParams;
        }
        else if (FindPsmHandler(req.spsm) == nullptr)
        {
            rsp.result = kL2capLeConnResultSpsmNotSupported;
        }
        else
        {
            L2capChannel* ch = AllocChannelSlot();
            const u16 lcid = (ch != nullptr) ? AllocLocalCid(acl_handle) : kL2capCidNull;
            if (ch == nullptr || lcid == kL2capCidNull)
            {
                rsp.result = kL2capLeConnResultNoResources;
            }
            else
            {
                const u16 local_mtu = (req.mtu <= max_mtu_) ? req.mtu : max_mtu_;
                const u16 local_mps = (req.mps <= max_mtu_) ? req.mps : max_mtu_;
                const u16 init_credits = 8u;
                *ch = {};
                ch->live = true;
                ch->is_le_credit = true;
                ch->state = L2capChannelState::Open;
                ch->acl_handle = acl_handle;
                ch->psm = req.spsm;
                ch->local_cid = lcid;
                ch->remote_cid = req.source_cid;
                ch->local_mtu = local_mtu;
                ch->remote_mtu = req.mtu;
                ch->local_mps = local_mps;
                ch->remote_mps = req.mps;
                ch->local_credits = init_credits;
                ch->remote_credits = req.initial_credits;
                ch->local_config_done = true;
                ch->remote_config_done = true;

                rsp.dest_cid = lcid;
                rsp.mtu = local_mtu;
                rsp.mps = local_mps;
                rsp.initial_credits = init_credits;
                rsp.result = kL2capLeConnResultSuccess;
            }
        }
        if (L2capEncodeLeCreditConnRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
            (void)SendSignaling(acl_handle, kL2capCidLeSignaling, rsp_buf, rsp_len);
        return true;
    }
    case kL2capSigLeCreditBasedConnRsp:
    {
        L2capLeCreditConnRsp rsp{};
        if (!L2capDecodeLeCreditConnRsp(sh.data, sh.length, &rsp))
            return false;
        L2capChannel* ch = FindChannelBySigId(acl_handle, sh.identifier);
        if (ch == nullptr || !ch->is_le_credit || ch->state != L2capChannelState::WaitConnectRsp)
            return true;
        if (rsp.result != kL2capLeConnResultSuccess || rsp.dest_cid < kL2capCidDynamicMin || rsp.mtu < kL2capLeMinMtu ||
            rsp.mps < kL2capLeMinMps)
        {
            *ch = {};
            return true;
        }
        ch->remote_cid = rsp.dest_cid;
        ch->remote_mtu = rsp.mtu;
        ch->remote_mps = rsp.mps;
        ch->remote_credits = rsp.initial_credits;
        ch->local_config_done = true;
        ch->remote_config_done = true;
        ch->state = L2capChannelState::Open;
        ch->pending_sig_id = 0u;
        return true;
    }
    case kL2capSigFlowControlCreditInd:
    {
        L2capFlowControlCreditInd ind{};
        if (!L2capDecodeFlowControlCreditInd(sh.data, sh.length, &ind))
            return false;
        // Peer specifies its source CID (which is our remote_cid).
        L2capChannel* ch = nullptr;
        for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
        {
            if (channels_[i].live && channels_[i].acl_handle == acl_handle && channels_[i].is_le_credit &&
                channels_[i].remote_cid == ind.cid)
            {
                ch = &channels_[i];
                break;
            }
        }
        if (ch == nullptr || ch->state != L2capChannelState::Open)
            return true;
        if (ind.credits == 0u)
            return true; // Vol 3 Part A §4.24: zero-credit indication is ignored
        const u32 sum = static_cast<u32>(ch->remote_credits) + static_cast<u32>(ind.credits);
        if (sum > 65535u)
        {
            // Spec Vol 3 Part A §10.1: credit overflow MUST disconnect the channel.
            ++le_credit_overflow_disconnects_;
            (void)CloseChannel(acl_handle, ch->local_cid);
            return false;
        }
        ch->remote_credits = static_cast<u16>(sum);
        return true;
    }
    case kL2capSigDisconnectionReq:
    {
        L2capDisconnectionReq req{};
        if (!L2capDecodeDisconnectionReq(sh.data, sh.length, &req))
            return false;
        L2capChannel* ch = FindSignaledChannel(acl_handle, req.dest_cid, /*le_signaling=*/true);
        if (ch != nullptr && ch->remote_cid == req.source_cid)
        {
            const L2capDisconnectionRsp rsp{ch->local_cid, ch->remote_cid};
            if (L2capEncodeDisconnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                (void)SendSignaling(acl_handle, kL2capCidLeSignaling, rsp_buf, rsp_len);
            ReleaseLeReasmSlot(*ch);
            *ch = {};
        }
        else
        {
            const L2capCommandRejectRsp rej{kL2capRejectInvalidCid, 4u, 0u, req.dest_cid, req.source_cid};
            if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                (void)SendSignaling(acl_handle, kL2capCidLeSignaling, rsp_buf, rsp_len);
        }
        return true;
    }
    case kL2capSigDisconnectionRsp:
    {
        L2capDisconnectionRsp rsp{};
        if (!L2capDecodeDisconnectionRsp(sh.data, sh.length, &rsp))
            return false;
        L2capChannel* ch = FindSignaledChannel(acl_handle, rsp.source_cid, /*le_signaling=*/true);
        if (ch != nullptr)
        {
            ReleaseLeReasmSlot(*ch);
            *ch = {};
        }
        return true;
    }
    case kL2capSigCommandRejectRsp:
        return true;
    case kL2capSigConnParamUpdateReq:
        if (param_cb_ != nullptr && sh.length == 8u)
        {
            const L2capConnParamUpdateReq req{ReadLe16(sh.data), ReadLe16(sh.data + 2), ReadLe16(sh.data + 4),
                                              ReadLe16(sh.data + 6)};
            u8 result[2];
            WriteLe16(result, param_cb_(param_ctx_, acl_handle, req) ? 0u : 1u);
            if (L2capEncodeSigPacket(kL2capSigConnParamUpdateRsp, sh.identifier, result, sizeof(result), rsp_buf,
                                     sizeof(rsp_buf), &rsp_len))
                (void)SendSignaling(acl_handle, kL2capCidLeSignaling, rsp_buf, rsp_len);
            return true;
        }
        [[fallthrough]];
    default:
    {
        const L2capCommandRejectRsp rej{kL2capRejectNotUnderstood, 0u, 0u, 0u, 0u};
        if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
            (void)SendSignaling(acl_handle, kL2capCidLeSignaling, rsp_buf, rsp_len);
        return true;
    }
    }
}

bool L2capMux::HandleRxPdu(u16 acl_handle, const u8* pdu, u32 pdu_len)
{
    L2capBasicFrame frame{};
    if (!L2capDecodeBasicFrame(pdu, pdu_len, max_mtu_, &frame))
    {
        ++dropped_frames_;
        return false;
    }
    // Reject trailing garbage beyond the declared L2CAP length.
    if (kL2capHeaderBytes + static_cast<u32>(frame.length) != pdu_len)
    {
        ++dropped_frames_;
        return false;
    }

    if (frame.cid == kL2capCidSignaling)
    {
        if (!HandleAclSignaling(acl_handle, frame.payload, frame.length))
        {
            ++dropped_frames_;
            return false;
        }
        return true;
    }
    if (frame.cid == kL2capCidLeSignaling)
    {
        if (!HandleLeSignaling(acl_handle, frame.payload, frame.length))
        {
            ++dropped_frames_;
            return false;
        }
        return true;
    }

    if (frame.cid < kL2capCidDynamicMin)
    {
        const FixedEntry* fe = FindFixedHandler(frame.cid);
        if (fe == nullptr)
        {
            ++dropped_frames_;
            return false;
        }
        fe->cb(fe->ctx, acl_handle, frame.cid, 0u, frame.payload, frame.length);
        return true;
    }

    // Dynamic CID (>= 0x0040)
    L2capChannel* ch = FindChannelMut(acl_handle, frame.cid);
    if (ch == nullptr || ch->state != L2capChannelState::Open)
    {
        ++dropped_frames_;
        return false;
    }

    const u8* sdu = frame.payload;
    u32 sdu_len = frame.length;
    u8 reasm_copy[kL2capMaxMtu];
    if (ch->is_le_credit)
    {
        if (ch->local_credits == 0u)
        {
            ++dropped_frames_;
            (void)CloseChannel(acl_handle, ch->local_cid);
            return false;
        }
        if (le_credit_seg_enabled_)
        {
            if (!ch->le_reasm_active)
            {
                L2capLeKFrame kf{};
                if (!L2capDecodeLeKFrameFirst(pdu, pdu_len, ch->local_mps, ch->local_mtu, &kf))
                {
                    ++dropped_frames_;
                    (void)CloseChannel(acl_handle, ch->local_cid);
                    return false;
                }
                --ch->local_credits;
                if (kf.payload_length == kf.sdu_length)
                {
                    sdu = kf.payload;
                    sdu_len = kf.payload_length;
                }
                else
                {
                    u8 slot_idx = 0u;
                    if (!AllocLeReasmSlot(acl_handle, ch->local_cid, &slot_idx))
                    {
                        ++dropped_frames_;
                        (void)CloseChannel(acl_handle, ch->local_cid);
                        return false;
                    }
                    LeReasmSlot& rs = le_reasm_slots_[slot_idx];
                    if (kf.payload_length > 0u)
                        CopyMem(rs.buf, kf.payload, kf.payload_length);
                    rs.expected_len = kf.sdu_length;
                    rs.received_len = kf.payload_length;
                    ch->le_reasm_active = true;
                    ch->le_reasm_slot = slot_idx;
                    return true;
                }
            }
            else
            {
                L2capLeKFrame kf{};
                if (!L2capDecodeLeKFrameCont(pdu, pdu_len, ch->local_mps, &kf))
                {
                    ReleaseLeReasmSlot(*ch);
                    ++dropped_frames_;
                    (void)CloseChannel(acl_handle, ch->local_cid);
                    return false;
                }
                LeReasmSlot& rs = le_reasm_slots_[ch->le_reasm_slot];
                if (kf.payload_length == 0u || static_cast<u32>(rs.received_len) + static_cast<u32>(kf.payload_length) >
                                                   static_cast<u32>(rs.expected_len))
                {
                    ReleaseLeReasmSlot(*ch);
                    ++dropped_frames_;
                    (void)CloseChannel(acl_handle, ch->local_cid);
                    return false;
                }
                --ch->local_credits;
                CopyMem(rs.buf + rs.received_len, kf.payload, kf.payload_length);
                rs.received_len = static_cast<u16>(rs.received_len + kf.payload_length);
                if (rs.received_len < rs.expected_len)
                    return true;

                sdu_len = rs.expected_len;
                CopyMem(reasm_copy, rs.buf, sdu_len);
                ReleaseLeReasmSlot(*ch);
                sdu = reasm_copy;
            }
        }
        else
        {
            L2capLeKFrame kf{};
            if (!L2capDecodeLeKFrameFirst(pdu, pdu_len, ch->local_mps, ch->local_mtu, &kf))
            {
                ++dropped_frames_;
                return false;
            }
            // Single-PDU HandleRxPdu does not reassemble multi-segment LE K-frames;
            // reject segmented K-frames cleanly rather than delivering a truncated SDU.
            if (kf.payload_length != kf.sdu_length)
            {
                ++dropped_frames_;
                return false;
            }
            --ch->local_credits;
            sdu = kf.payload;
            sdu_len = kf.payload_length;
        }
    }
    else
    {
        if (frame.length > ch->local_mtu)
        {
            ++dropped_frames_;
            return false;
        }
    }

    ++ch->rx_frames;
    ch->rx_bytes += sdu_len;

    const PsmEntry* pe = FindPsmHandler(ch->psm);
    if (pe != nullptr)
        pe->cb(pe->ctx, acl_handle, ch->local_cid, ch->psm, sdu, sdu_len);
    return true;
}

void L2capMux::DropAclConnection(u16 acl_handle)
{
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        if (channels_[i].live && channels_[i].acl_handle == acl_handle)
        {
            ReleaseLeReasmSlot(channels_[i]);
            channels_[i] = {};
        }
    }
}

const L2capChannel* L2capMux::FindChannel(u16 acl_handle, u16 local_cid) const
{
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        if (channels_[i].live && channels_[i].acl_handle == acl_handle && channels_[i].local_cid == local_cid)
            return &channels_[i];
    }
    return nullptr;
}

u32 L2capMux::ChannelCount() const
{
    u32 count = 0;
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        if (channels_[i].live)
            ++count;
    }
    return count;
}

const L2capChannel* L2capMux::ChannelAt(u32 index) const
{
    if (index >= kL2capMaxDynamicChannels)
        return nullptr;
    return &channels_[index];
}

L2capMux& BtL2capGlobalMux()
{
    return g_l2cap_mux;
}

} // namespace duetos::net::bluetooth
