#include "net/bluetooth/sco.h"

#include "net/bluetooth/hci.h"

namespace duetos::net::bluetooth
{

namespace
{

constexpr u16 kOcfSetupSyncConn = 0x0028u;
constexpr u16 kOcfAcceptSyncConn = 0x0029u;
constexpr u16 kOcfRejectSyncConn = 0x002Au;

// eSCO EV3 + SCO HV3 fallback; the four EDR eSCO types (bits 6..9) are
// "may not be used" bits, so setting them disables EDR packets.
constexpr u16 kPktHv3 = 0x0004u;
constexpr u16 kPktEv3 = 0x0008u;
constexpr u16 kPktNoEdr = 0x03C0u;

u32 BuildCmd(u8* out, u32 cap, u16 ocf, const u8* params, u32 plen)
{
    if (out == nullptr || params == nullptr || plen > kHciCmdMaxParamLen || cap < kHciCmdHeaderBytes + plen)
        return 0u;
    const u16 op = HciOpcode(kOgfLinkControl, ocf);
    out[0] = static_cast<u8>(op & 0xFFu);
    out[1] = static_cast<u8>(op >> 8);
    out[2] = static_cast<u8>(plen);
    for (u32 i = 0u; i < plen; ++i)
        out[kHciCmdHeaderBytes + i] = params[i];
    return kHciCmdHeaderBytes + plen;
}

void Put16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>(v >> 8);
}

void Put32(u8* p, u32 v)
{
    for (u32 i = 0u; i < 4u; ++i)
        p[i] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
}

u16 Get16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

// Shared tail of Setup / Accept: bandwidths, latency, voice, effort, types.
void PutParams(u8* p, const ScoParams& s)
{
    Put32(p, s.tx_bandwidth);
    Put32(p + 4, s.rx_bandwidth);
    Put16(p + 8, s.max_latency);
    Put16(p + 10, s.voice_setting);
    p[12] = s.retransmission_effort;
    Put16(p + 13, s.packet_types);
}

bool ParamsValid(const ScoParams& s)
{
    // Voice setting is a 10-bit field; at least one packet type must remain.
    if ((s.voice_setting & 0xFC00u) != 0u)
        return false;
    if ((s.packet_types & 0x003Fu) == 0u)
        return false;
    return s.retransmission_effort <= 0x02u || s.retransmission_effort == 0xFFu;
}

} // namespace

ScoParams ScoDefaultParams()
{
    ScoParams p{};
    p.tx_bandwidth = 8000u;
    p.rx_bandwidth = 8000u;
    p.max_latency = 0x0007u;
    p.voice_setting = kScoVoiceCvsd16;
    p.retransmission_effort = 0x01u;
    p.packet_types = static_cast<u16>(kPktHv3 | kPktEv3 | kPktNoEdr);
    return p;
}

u32 HciBuildSetupSyncConnection(u8* out, u32 cap, u16 acl_handle, const ScoParams& s)
{
    if (acl_handle > 0x0EFFu || !ParamsValid(s))
        return 0u;
    u8 p[17];
    Put16(p, acl_handle);
    PutParams(p + 2, s);
    return BuildCmd(out, cap, kOcfSetupSyncConn, p, 17u);
}

u32 HciBuildAcceptSyncConnection(u8* out, u32 cap, const u8 addr[6], const ScoParams& s)
{
    if (addr == nullptr || !ParamsValid(s))
        return 0u;
    u8 p[21];
    for (u32 i = 0u; i < 6u; ++i)
        p[i] = addr[i];
    PutParams(p + 6, s);
    return BuildCmd(out, cap, kOcfAcceptSyncConn, p, 21u);
}

u32 HciBuildRejectSyncConnection(u8* out, u32 cap, const u8 addr[6], u8 reason)
{
    // Allowed reasons: limited resources, security, unacceptable BD_ADDR.
    if (addr == nullptr || reason < kHciReasonRejectLimitedResources || reason > kHciReasonRejectUnacceptableAddr)
        return 0u;
    u8 p[7];
    for (u32 i = 0u; i < 6u; ++i)
        p[i] = addr[i];
    p[6] = reason;
    return BuildCmd(out, cap, kOcfRejectSyncConn, p, 7u);
}

bool ScoDecodeData(const u8* pkt, u32 len, ScoDataPacket* out)
{
    if (pkt == nullptr || out == nullptr || len < 3u)
        return false;
    const u16 hf = Get16(pkt);
    if ((hf >> 14) != 0u)
        return false; // RFU bits set
    const u8 n = pkt[2];
    if (static_cast<u32>(n) != len - 3u)
        return false;
    out->handle = static_cast<u16>(hf & 0x0FFFu);
    out->status = static_cast<u8>((hf >> 12) & 0x3u);
    out->len = n;
    out->data = (n > 0u) ? pkt + 3 : nullptr;
    return true;
}

u32 ScoEncodeData(u8* out, u32 cap, u16 handle, const u8* data, u32 len)
{
    if (out == nullptr || handle > 0x0EFFu || len > kScoMaxPayload || (len > 0u && data == nullptr) || cap < 3u + len)
        return 0u;
    Put16(out, handle);
    out[2] = static_cast<u8>(len);
    for (u32 i = 0u; i < len; ++i)
        out[3u + i] = data[i];
    return 3u + len;
}

u8 ScoUsbAltSetting(u32 links, bool sixteen_bit, bool transparent)
{
    if (links == 0u || links > 3u)
        return 0u;
    if (transparent)
        return links == 1u ? 1u : 0u; // one mSBC stream in alt 1
    if (!sixteen_bit)
        return static_cast<u8>(links); // 8-bit: alt n for n channels
    static constexpr u8 kAlt16[4] = {0u, 2u, 4u, 5u};
    return kAlt16[links];
}

void ScoIsochReassembler::Reset()
{
    have_ = 0u;
    want_ = 0u;
    dropped_ = 0u;
}

void ScoIsochReassembler::Feed(const u8* bytes, u32 len, PacketFn on_pkt, void* ctx)
{
    if (bytes == nullptr || len == 0u)
        return;
    u32 pos = 0u;
    while (pos < len)
    {
        if (have_ < kScoHeaderBytes)
        {
            buf_[have_++] = bytes[pos++];
            if (have_ < kScoHeaderBytes)
                continue;
            const u16 hf = Get16(buf_);
            if ((hf >> 14u) != 0u)
            {
                // RFU bits non-zero: drop leading byte and shift to resync.
                ++dropped_;
                buf_[0] = buf_[1];
                buf_[1] = buf_[2];
                have_ = 2u;
                continue;
            }
            want_ = kScoHeaderBytes + static_cast<u32>(buf_[2]);
            if (want_ == kScoHeaderBytes)
            {
                if (on_pkt != nullptr)
                    on_pkt(ctx, buf_, kScoHeaderBytes);
                have_ = 0u;
                want_ = 0u;
            }
            continue;
        }
        const u32 need = want_ - have_;
        const u32 avail = len - pos;
        const u32 take = (avail < need) ? avail : need;
        for (u32 i = 0u; i < take; ++i)
            buf_[have_ + i] = bytes[pos + i];
        have_ += take;
        pos += take;
        if (have_ == want_)
        {
            if (on_pkt != nullptr)
                on_pkt(ctx, buf_, want_);
            have_ = 0u;
            want_ = 0u;
        }
    }
}

u32 ScoIsochSegment(const u8* sco_pkt, u32 len, u32 isoch_mps, u32 offset, u8* out, u32 cap)
{
    if (sco_pkt == nullptr || out == nullptr || isoch_mps == 0u || cap == 0u || offset >= len)
        return 0u;
    u32 n = len - offset;
    if (n > isoch_mps)
        n = isoch_mps;
    if (n > cap)
        n = cap;
    for (u32 i = 0u; i < n; ++i)
        out[i] = sco_pkt[offset + i];
    return n;
}

void ScoManager::Init(const ScoHost& host, const ScoParams& params)
{
    host_ = host;
    params_ = params;
    rejected_ = 0u;
    for (u32 i = 0u; i < kScoMaxLinks; ++i)
        links_[i] = {};
}

bool ScoManager::Send(const u8* cmd, u32 len)
{
    return host_.send_cmd != nullptr && len != 0u && host_.send_cmd(host_.ctx, cmd, len);
}

bool ScoManager::Connect(u16 acl_handle)
{
    if (LinkCount() >= kScoMaxLinks)
        return false;
    u8 cmd[24];
    const u32 n = HciBuildSetupSyncConnection(cmd, sizeof(cmd), acl_handle, params_);
    return Send(cmd, n);
}

const ScoLink* ScoManager::Find(u16 handle) const
{
    for (u32 i = 0u; i < kScoMaxLinks; ++i)
    {
        if (links_[i].live && links_[i].handle == handle)
            return &links_[i];
    }
    return nullptr;
}

u32 ScoManager::LinkCount() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kScoMaxLinks; ++i)
        n += links_[i].live ? 1u : 0u;
    return n;
}

bool ScoManager::HandleEvent(const u8* evt, u32 len)
{
    if (evt == nullptr || len < 2u)
        return false;
    const u8 code = evt[0];
    const u32 plen = evt[1];
    if (plen > len - 2u)
        return false;
    const u8* p = evt + 2;
    switch (code)
    {
    case kEvtConnectionRequest:
    {
        if (plen < 10u)
            return false;
        const u8 type = p[9];
        if (type != kLinkTypeSco && type != kLinkTypeEsco)
            return false; // ACL requests belong to the classic connection path
        const bool ok = LinkCount() < kScoMaxLinks && host_.accept != nullptr && host_.accept(host_.ctx, p, type);
        u8 cmd[32];
        u32 n = 0u;
        if (ok)
        {
            n = HciBuildAcceptSyncConnection(cmd, sizeof(cmd), p, params_);
        }
        else
        {
            ++rejected_;
            const u8 reason =
                LinkCount() >= kScoMaxLinks ? kHciReasonRejectLimitedResources : kHciReasonRejectUnacceptableAddr;
            n = HciBuildRejectSyncConnection(cmd, sizeof(cmd), p, reason);
        }
        (void)Send(cmd, n);
        return true;
    }
    case kEvtSyncConnectionComplete:
    {
        if (plen < 17u)
            return true;
        if (p[0] != 0u)
            return true; // setup failed; nothing to track
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        if (Find(h) != nullptr || (p[9] != kLinkTypeSco && p[9] != kLinkTypeEsco))
            return true;
        for (u32 i = 0u; i < kScoMaxLinks; ++i)
        {
            if (links_[i].live)
                continue;
            ScoLink& l = links_[i];
            l = {};
            l.live = true;
            l.handle = h;
            for (u32 k = 0u; k < 6u; ++k)
                l.addr[k] = p[3u + k];
            l.link_type = p[9];
            l.tx_interval = p[10];
            l.retransmission_window = p[11];
            l.rx_packet_len = Get16(p + 12);
            l.tx_packet_len = Get16(p + 14);
            l.air_mode = p[16];
            if (host_.on_link != nullptr)
                host_.on_link(host_.ctx, l, true);
            return true;
        }
        return true; // no room: controller link stays untracked (host may disconnect)
    }
    case kEvtSyncConnectionChanged:
    {
        if (plen < 9u || p[0] != 0u)
            return true;
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        for (u32 i = 0u; i < kScoMaxLinks; ++i)
        {
            if (links_[i].live && links_[i].handle == h)
            {
                links_[i].tx_interval = p[3];
                links_[i].retransmission_window = p[4];
                links_[i].rx_packet_len = Get16(p + 5);
                links_[i].tx_packet_len = Get16(p + 7);
            }
        }
        return true;
    }
    case kEvtScoDisconnectionComplete:
    {
        if (plen < 4u || p[0] != 0u)
            return false;
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        for (u32 i = 0u; i < kScoMaxLinks; ++i)
        {
            if (links_[i].live && links_[i].handle == h)
            {
                const ScoLink gone = links_[i];
                links_[i] = {};
                if (host_.on_link != nullptr)
                    host_.on_link(host_.ctx, gone, false);
                return true;
            }
        }
        return false;
    }
    default:
        return false;
    }
}

bool ScoManager::HandleData(const u8* pkt, u32 len)
{
    ScoDataPacket d{};
    if (!ScoDecodeData(pkt, len, &d))
        return false;
    const ScoLink* l = Find(d.handle);
    if (l == nullptr)
        return false;
    if (d.len > l->rx_packet_len && l->rx_packet_len != 0u)
        return false; // longer than negotiated: drop
    if (host_.audio != nullptr && d.len > 0u)
        host_.audio(host_.ctx, d.handle, d.data, d.len, d.status);
    return true;
}

bool ScoManager::SendAudio(u16 handle, const u8* data, u32 len)
{
    if (host_.send_sco == nullptr || data == nullptr || len == 0u || len > kScoMaxPayload)
        return false;
    const ScoLink* l = Find(handle);
    if (l == nullptr)
        return false;
    if (l->tx_packet_len != 0u && len > l->tx_packet_len)
        return false;
    u8 pkt[kScoHeaderBytes + kScoMaxPayload];
    const u32 n = ScoEncodeData(pkt, static_cast<u32>(sizeof(pkt)), handle, data, len);
    if (n == 0u)
        return false;
    return host_.send_sco(host_.ctx, pkt, n);
}

} // namespace duetos::net::bluetooth
