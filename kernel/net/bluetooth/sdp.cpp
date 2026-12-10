#include "net/bluetooth/sdp.h"

namespace duetos::net::bluetooth
{

namespace
{

u16 Be16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | static_cast<u16>(p[1]));
}

u32 Be32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

void PutBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v >> 8);
    p[1] = static_cast<u8>(v & 0xFFu);
}

} // namespace

bool SdpParseElement(const u8* p, u32 len, SdpElement* out)
{
    if (p == nullptr || out == nullptr || len == 0u)
        return false;
    const u8 type = static_cast<u8>(p[0] >> 3);
    const u8 idx = static_cast<u8>(p[0] & 0x07u);
    u32 hdr = 1u;
    u32 size = 0u;
    switch (idx)
    {
    case 0:
        size = (type == kSdpTypeNil) ? 0u : 1u;
        break;
    case 1:
        size = 2u;
        break;
    case 2:
        size = 4u;
        break;
    case 3:
        size = 8u;
        break;
    case 4:
        size = 16u;
        break;
    case 5:
        if (len < 2u)
            return false;
        size = p[1];
        hdr = 2u;
        break;
    case 6:
        if (len < 3u)
            return false;
        size = Be16(p + 1);
        hdr = 3u;
        break;
    default: // 7
        if (len < 5u)
            return false;
        size = Be32(p + 1);
        hdr = 5u;
        break;
    }
    // Type / size-index pairings allowed by Vol 3 Part B section 3.3.
    switch (type)
    {
    case kSdpTypeNil:
        if (idx != 0u)
            return false;
        break;
    case kSdpTypeUint:
    case kSdpTypeSint:
        if (idx > 4u)
            return false;
        break;
    case kSdpTypeUuid:
        if (idx != 1u && idx != 2u && idx != 4u)
            return false;
        break;
    case kSdpTypeBool:
        if (idx != 0u)
            return false;
        break;
    case kSdpTypeText:
    case kSdpTypeSeq:
    case kSdpTypeAlt:
    case kSdpTypeUrl:
        if (idx < 5u)
            return false;
        break;
    default:
        return false; // reserved type
    }
    if (size > len - hdr)
        return false;
    out->type = type;
    out->header_len = hdr;
    out->data_len = size;
    out->data = p + hdr;
    return true;
}

bool SdpElementUint(const SdpElement& e, u32* out)
{
    if (out == nullptr || e.type != kSdpTypeUint || e.data == nullptr)
        return false;
    switch (e.data_len)
    {
    case 1u:
        *out = e.data[0];
        return true;
    case 2u:
        *out = Be16(e.data);
        return true;
    case 4u:
        *out = Be32(e.data);
        return true;
    default:
        return false;
    }
}

u32 SdpBuildServiceSearchAttributeReq(u8* out, u32 cap, u16 tid, u16 uuid16, u16 max_attr_bytes, u16 attr_lo,
                                      u16 attr_hi, const u8* cont, u32 cont_len)
{
    if (out == nullptr || cont_len > kSdpMaxContinuation || (cont_len > 0u && cont == nullptr) || attr_lo > attr_hi)
        return 0u;
    if (max_attr_bytes < 7u) // spec minimum (0x0007)
        return 0u;
    const u32 plen = 5u + 2u + 7u + 1u + cont_len;
    const u32 total = 5u + plen;
    if (cap < total)
        return 0u;
    u8* p = out;
    p[0] = kSdpServiceSearchAttributeReq;
    PutBe16(p + 1, tid);
    PutBe16(p + 3, static_cast<u16>(plen));
    p += 5;
    // ServiceSearchPattern: DES{UUID16}
    p[0] = 0x35u;
    p[1] = 0x03u;
    p[2] = 0x19u;
    PutBe16(p + 3, uuid16);
    p += 5;
    PutBe16(p, max_attr_bytes);
    p += 2;
    // AttributeIDList: DES{uint32 range lo..hi}
    p[0] = 0x35u;
    p[1] = 0x05u;
    p[2] = 0x0Au;
    PutBe16(p + 3, attr_lo);
    PutBe16(p + 5, attr_hi);
    p += 7;
    p[0] = static_cast<u8>(cont_len);
    for (u32 i = 0u; i < cont_len; ++i)
        p[1u + i] = cont[i];
    return total;
}

bool SdpFindAttribute(const u8* lists, u32 len, u16 attr_id, SdpElement* out)
{
    SdpElement outer{};
    if (!SdpParseElement(lists, len, &outer) || outer.type != kSdpTypeSeq || out == nullptr)
        return false;
    // Accept both shapes: DES{record DES{...}...} (ServiceSearchAttribute)
    // and a bare record DES{id, value, ...} (ServiceAttribute).
    u32 off = 0u;
    SdpElement first{};
    const bool nested =
        outer.data_len > 0u && SdpParseElement(outer.data, outer.data_len, &first) && first.type == kSdpTypeSeq;
    while (off < outer.data_len)
    {
        SdpElement rec{};
        const u8* rec_data = outer.data;
        u32 rec_len = outer.data_len;
        if (nested)
        {
            if (!SdpParseElement(outer.data + off, outer.data_len - off, &rec) || rec.type != kSdpTypeSeq)
                return false;
            off += rec.header_len + rec.data_len;
            rec_data = rec.data;
            rec_len = rec.data_len;
        }
        else
        {
            off = outer.data_len;
        }
        u32 a = 0u;
        while (a < rec_len)
        {
            SdpElement id{};
            SdpElement val{};
            if (!SdpParseElement(rec_data + a, rec_len - a, &id))
                return false;
            a += id.header_len + id.data_len;
            if (a >= rec_len || !SdpParseElement(rec_data + a, rec_len - a, &val))
                return false;
            a += val.header_len + val.data_len;
            u32 idv = 0u;
            if (id.data_len != 2u || !SdpElementUint(id, &idv))
                return false; // attribute IDs are uint16
            if (idv == attr_id)
            {
                *out = val;
                return true;
            }
        }
    }
    return false;
}

bool SdpExtractHidReportDescriptor(const SdpElement& list, const u8** desc, u32* desc_len)
{
    if (desc == nullptr || desc_len == nullptr || list.type != kSdpTypeSeq || list.data == nullptr)
        return false;
    u32 off = 0u;
    while (off < list.data_len)
    {
        SdpElement entry{};
        if (!SdpParseElement(list.data + off, list.data_len - off, &entry) || entry.type != kSdpTypeSeq)
            return false;
        off += entry.header_len + entry.data_len;
        SdpElement type{};
        SdpElement bytes{};
        if (!SdpParseElement(entry.data, entry.data_len, &type))
            return false;
        const u32 rest = type.header_len + type.data_len;
        if (rest >= entry.data_len || !SdpParseElement(entry.data + rest, entry.data_len - rest, &bytes))
            return false;
        u32 tv = 0u;
        if (!SdpElementUint(type, &tv))
            return false;
        if (tv == kSdpHidDescTypeReport && bytes.type == kSdpTypeText && bytes.data_len > 0u)
        {
            *desc = bytes.data;
            *desc_len = bytes.data_len;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// SdpClient
// ---------------------------------------------------------------------------

void SdpClient::Reset()
{
    // Field-wise: avoids a 5 KiB temporary on the kernel stack. acc_ is
    // overwritten before it is read (acc_len_ bounds every read).
    tx_ = nullptr;
    tx_ctx_ = nullptr;
    done_ = nullptr;
    done_ctx_ = nullptr;
    state_ = SdpClientState::Idle;
    tid_ = 0u;
    error_code_ = 0u;
    rounds_ = 0u;
    cont_len_ = 0u;
    acc_len_ = 0u;
}

void SdpClient::SetTx(SdpTxCallback tx, void* ctx)
{
    tx_ = tx;
    tx_ctx_ = ctx;
}

void SdpClient::SetComplete(SdpHidCompleteCallback cb, void* ctx)
{
    done_ = cb;
    done_ctx_ = ctx;
}

bool SdpClient::StartHidQuery()
{
    if (state_ == SdpClientState::WaitResponse || tx_ == nullptr)
        return false;
    rounds_ = 0u;
    cont_len_ = 0u;
    acc_len_ = 0u;
    error_code_ = 0u;
    return SendRequest();
}

bool SdpClient::SendRequest()
{
    u8 pdu[48];
    ++tid_;
    // Ask for as much per response as a default-MTU channel carries.
    const u32 n =
        SdpBuildServiceSearchAttributeReq(pdu, sizeof(pdu), tid_, kSdpUuidHid, kSdpMaxPdu - 16u,
                                          kSdpAttrHidDescriptorList, kSdpAttrHidDescriptorList, cont_, cont_len_);
    if (n == 0u || !tx_(tx_ctx_, pdu, n))
    {
        state_ = SdpClientState::Failed;
        return false;
    }
    state_ = SdpClientState::WaitResponse;
    return true;
}

void SdpClient::Finish(bool ok)
{
    state_ = ok ? SdpClientState::Done : SdpClientState::Failed;
    const u8* desc = nullptr;
    u32 desc_len = 0u;
    if (ok)
    {
        SdpElement list{};
        ok = SdpFindAttribute(acc_, acc_len_, kSdpAttrHidDescriptorList, &list) &&
             SdpExtractHidReportDescriptor(list, &desc, &desc_len);
        if (!ok)
            state_ = SdpClientState::Failed;
    }
    if (done_ != nullptr)
        done_(done_ctx_, ok, ok ? desc : nullptr, ok ? desc_len : 0u);
}

bool SdpClient::HandlePdu(const u8* pdu, u32 len)
{
    if (state_ != SdpClientState::WaitResponse || pdu == nullptr || len < 5u)
        return false;
    if (Be16(pdu + 1) != tid_)
        return false; // stale / forged transaction: ignore
    const u32 plen = Be16(pdu + 3);
    if (plen != len - 5u)
    {
        Finish(false);
        return false;
    }
    const u8* p = pdu + 5;
    if (pdu[0] == kSdpErrorRsp)
    {
        error_code_ = (plen >= 2u) ? Be16(p) : 0xFFFFu;
        Finish(false);
        return true;
    }
    if (pdu[0] != kSdpServiceSearchAttributeRsp || plen < 3u)
    {
        Finish(false);
        return false;
    }
    const u32 count = Be16(p);
    if (count > plen - 3u)
    {
        Finish(false);
        return false;
    }
    const u32 cont_len = p[2u + count];
    if (cont_len > kSdpMaxContinuation || 2u + count + 1u + cont_len != plen)
    {
        Finish(false);
        return false;
    }
    if (count > kSdpMaxAttrBytes - acc_len_)
    {
        Finish(false); // larger than any HID descriptor we accept
        return false;
    }
    for (u32 i = 0u; i < count; ++i)
        acc_[acc_len_ + i] = p[2u + i];
    acc_len_ += count;
    if (cont_len == 0u)
    {
        Finish(true);
        return state_ == SdpClientState::Done;
    }
    if (++rounds_ >= kSdpMaxRounds)
    {
        Finish(false);
        return false;
    }
    cont_len_ = static_cast<u8>(cont_len);
    for (u32 i = 0u; i < cont_len; ++i)
        cont_[i] = p[3u + count + i];
    return SendRequest();
}

} // namespace duetos::net::bluetooth
