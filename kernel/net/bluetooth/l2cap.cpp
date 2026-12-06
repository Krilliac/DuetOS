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
    max_mtu_ = kL2capMaxMtu;
    next_sig_id_ = 1u;
    dropped_frames_ = 0;
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
        channels_[i] = {};
    for (u32 i = 0; i < kL2capMaxFixedHandlers; ++i)
        fixed_handlers_[i] = {};
    for (u32 i = 0; i < kL2capMaxPsmHandlers; ++i)
        psm_handlers_[i] = {};
}

void L2capMux::SetTxCallback(L2capTxCallback cb, void* ctx)
{
    tx_cb_ = cb;
    tx_ctx_ = ctx;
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

    u32 off = 0;
    while (off < len)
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
                        (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);

                    // Immediately initiate our local Configuration Request.
                    const L2capConfigurationReq cfg_req{ch->remote_cid, 0u, true, ch->local_mtu, false, 0u};
                    ch->pending_sig_id = NextSigId();
                    if (L2capEncodeConfigurationReq(ch->pending_sig_id, cfg_req, rsp_buf, sizeof(rsp_buf), &rsp_len))
                        (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
                    break;
                }
            }
            if (L2capEncodeConnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigConnectionRsp:
        {
            L2capConnectionRsp rsp{};
            if (!L2capDecodeConnectionRsp(sh.data, sh.length, &rsp))
                return false;
            L2capChannel* ch = FindChannelMut(acl_handle, rsp.source_cid);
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
                (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigConfigurationReq:
        {
            L2capConfigurationReq req{};
            if (!L2capDecodeConfigurationReq(sh.data, sh.length, &req))
                return false;
            L2capChannel* ch = FindChannelMut(acl_handle, req.dest_cid);
            if (ch == nullptr || ch->is_le_credit ||
                (ch->state != L2capChannelState::Config && ch->state != L2capChannelState::Open))
            {
                const u16 rcid = (ch != nullptr) ? ch->remote_cid : 0u;
                const L2capCommandRejectRsp rej{kL2capRejectInvalidCid, 4u, 0u, req.dest_cid, rcid};
                if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                    (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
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
                (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigConfigurationRsp:
        {
            L2capConfigurationRsp rsp{};
            if (!L2capDecodeConfigurationRsp(sh.data, sh.length, &rsp))
                return false;
            L2capChannel* ch = FindChannelMut(acl_handle, rsp.source_cid);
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
            L2capChannel* ch = FindChannelMut(acl_handle, req.dest_cid);
            if (ch != nullptr && ch->remote_cid == req.source_cid)
            {
                const L2capDisconnectionRsp rsp{ch->local_cid, ch->remote_cid};
                if (L2capEncodeDisconnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                    (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
                *ch = {};
            }
            else
            {
                const L2capCommandRejectRsp rej{kL2capRejectInvalidCid, 4u, 0u, req.dest_cid, req.source_cid};
                if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                    (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            }
            break;
        }
        case kL2capSigDisconnectionRsp:
        {
            L2capDisconnectionRsp rsp{};
            if (!L2capDecodeDisconnectionRsp(sh.data, sh.length, &rsp))
                return false;
            L2capChannel* ch = FindChannelMut(acl_handle, rsp.source_cid);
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
                (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        case kL2capSigCommandRejectRsp:
        case kL2capSigInformationRsp:
            break;
        default:
        {
            const L2capCommandRejectRsp rej{kL2capRejectNotUnderstood, 0u, 0u, 0u, 0u};
            if (L2capEncodeCommandRejectRsp(sh.identifier, rej, rsp_buf, sizeof(rsp_buf), &rsp_len))
                (void)SendSignaling(acl_handle, kL2capCidSignaling, rsp_buf, rsp_len);
            break;
        }
        }
    }
    return true;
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
        const u32 sum = static_cast<u32>(ch->remote_credits) + static_cast<u32>(ind.credits);
        if (sum > 65535u)
        {
            // Spec Vol 3 Part A §10.1: credit overflow MUST disconnect the channel.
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
        L2capChannel* ch = FindChannelMut(acl_handle, req.dest_cid);
        if (ch != nullptr && ch->remote_cid == req.source_cid)
        {
            const L2capDisconnectionRsp rsp{ch->local_cid, ch->remote_cid};
            if (L2capEncodeDisconnectionRsp(sh.identifier, rsp, rsp_buf, sizeof(rsp_buf), &rsp_len))
                (void)SendSignaling(acl_handle, kL2capCidLeSignaling, rsp_buf, rsp_len);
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
        L2capChannel* ch = FindChannelMut(acl_handle, rsp.source_cid);
        if (ch != nullptr)
            *ch = {};
        return true;
    }
    case kL2capSigCommandRejectRsp:
        return true;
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
    if (ch->is_le_credit)
    {
        if (ch->local_credits == 0u)
        {
            ++dropped_frames_;
            (void)CloseChannel(acl_handle, ch->local_cid);
            return false;
        }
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
            channels_[i] = {};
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
