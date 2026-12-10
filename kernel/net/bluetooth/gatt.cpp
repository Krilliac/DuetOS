#include "net/bluetooth/gatt.h"

#include "net/bluetooth/hid.h"

namespace duetos::net::bluetooth
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define GATT_NOINLINE __declspec(noinline)
#else
#define GATT_NOINLINE __attribute__((noinline))
#endif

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
// GattUuid
// ---------------------------------------------------------------------------

GattUuid GattUuid::From128(const u8 bytes[16])
{
    GattUuid u{};
    u.is_128 = true;
    if (bytes != nullptr)
        CopyMem(u.uuid128, bytes, 16u);
    return u;
}

bool GattUuid::Equals(const GattUuid& other) const
{
    if (is_128 != other.is_128)
        return false;
    if (!is_128)
        return uuid16 == other.uuid16;
    for (u32 i = 0; i < 16u; ++i)
    {
        if (uuid128[i] != other.uuid128[i])
            return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// ATT PDU Codecs
// ---------------------------------------------------------------------------

bool AttEncodeErrorRsp(const AttErrorRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 5u)
        return false;
    out[0] = kAttOpErrorRsp;
    out[1] = msg.req_opcode;
    WriteLe16(out + 2, msg.handle);
    out[4] = msg.error_code;
    *out_len = 5u;
    return true;
}

bool AttDecodeErrorRsp(const u8* pdu, u32 len, AttErrorRsp* out)
{
    if (out == nullptr || pdu == nullptr || len != 5u || pdu[0] != kAttOpErrorRsp)
        return false;
    out->req_opcode = pdu[1];
    out->handle = ReadLe16(pdu + 2);
    out->error_code = pdu[4];
    return true;
}

bool AttEncodeExchangeMtuReq(u16 client_mtu, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 3u || client_mtu < kAttDefaultMtu)
        return false;
    out[0] = kAttOpExchangeMtuReq;
    WriteLe16(out + 1, client_mtu);
    *out_len = 3u;
    return true;
}

bool AttDecodeExchangeMtuReq(const u8* pdu, u32 len, u16* out_mtu)
{
    if (out_mtu == nullptr || pdu == nullptr || len != 3u || pdu[0] != kAttOpExchangeMtuReq)
        return false;
    const u16 mtu = ReadLe16(pdu + 1);
    if (mtu < kAttDefaultMtu)
        return false;
    *out_mtu = mtu;
    return true;
}

bool AttEncodeExchangeMtuRsp(u16 server_mtu, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 3u || server_mtu < kAttDefaultMtu)
        return false;
    out[0] = kAttOpExchangeMtuRsp;
    WriteLe16(out + 1, server_mtu);
    *out_len = 3u;
    return true;
}

bool AttDecodeExchangeMtuRsp(const u8* pdu, u32 len, u16* out_mtu)
{
    if (out_mtu == nullptr || pdu == nullptr || len != 3u || pdu[0] != kAttOpExchangeMtuRsp)
        return false;
    const u16 mtu = ReadLe16(pdu + 1);
    if (mtu < kAttDefaultMtu)
        return false;
    *out_mtu = mtu;
    return true;
}

bool AttEncodeFindInfoReq(u16 start_handle, u16 end_handle, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 5u || start_handle == 0u || start_handle > end_handle)
        return false;
    out[0] = kAttOpFindInfoReq;
    WriteLe16(out + 1, start_handle);
    WriteLe16(out + 3, end_handle);
    *out_len = 5u;
    return true;
}

bool AttDecodeFindInfoReq(const u8* pdu, u32 len, AttHandleRange* out)
{
    if (out == nullptr || pdu == nullptr || len != 5u || pdu[0] != kAttOpFindInfoReq)
        return false;
    const u16 s = ReadLe16(pdu + 1);
    const u16 e = ReadLe16(pdu + 3);
    if (s == 0u || s > e)
        return false;
    out->start_handle = s;
    out->end_handle = e;
    return true;
}

bool AttEncodeFindInfoRsp(const AttFindInfoRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || msg.count == 0u || msg.count > kAttMaxParsedEntries)
        return false;
    const u32 stride = (msg.format == kAttFindInfoFmtUuid16) ? 4u : ((msg.format == kAttFindInfoFmtUuid128) ? 18u : 0u);
    if (stride == 0u)
        return false;
    const u32 total = 2u + msg.count * stride;
    if (out_cap < total)
        return false;
    out[0] = kAttOpFindInfoRsp;
    out[1] = msg.format;
    u32 pos = 2u;
    for (u32 i = 0; i < msg.count; ++i)
    {
        if (msg.entries[i].handle == 0u)
            return false;
        WriteLe16(out + pos, msg.entries[i].handle);
        pos += 2u;
        if (msg.format == kAttFindInfoFmtUuid16)
        {
            if (msg.entries[i].uuid.is_128)
                return false;
            WriteLe16(out + pos, msg.entries[i].uuid.uuid16);
            pos += 2u;
        }
        else
        {
            if (!msg.entries[i].uuid.is_128)
                return false;
            CopyMem(out + pos, msg.entries[i].uuid.uuid128, 16u);
            pos += 16u;
        }
    }
    *out_len = pos;
    return true;
}

bool AttDecodeFindInfoRsp(const u8* pdu, u32 len, AttFindInfoRsp* out)
{
    if (out == nullptr || pdu == nullptr || len < 6u || pdu[0] != kAttOpFindInfoRsp)
        return false;
    *out = {};
    const u8 fmt = pdu[1];
    const u32 stride = (fmt == kAttFindInfoFmtUuid16) ? 4u : ((fmt == kAttFindInfoFmtUuid128) ? 18u : 0u);
    if (stride == 0u)
        return false;
    const u32 body = len - 2u;
    if (body == 0u || (body % stride) != 0u)
        return false;
    const u32 n = body / stride;
    if (n > kAttMaxParsedEntries)
        return false;
    out->format = fmt;
    out->count = n;
    u32 pos = 2u;
    for (u32 i = 0; i < n; ++i)
    {
        out->entries[i].handle = ReadLe16(pdu + pos);
        if (out->entries[i].handle == 0u)
            return false;
        pos += 2u;
        if (fmt == kAttFindInfoFmtUuid16)
        {
            out->entries[i].uuid = GattUuid::From16(ReadLe16(pdu + pos));
            pos += 2u;
        }
        else
        {
            out->entries[i].uuid = GattUuid::From128(pdu + pos);
            pos += 16u;
        }
    }
    return true;
}

bool AttEncodeReadByGroupTypeReq(const AttReadByGroupTypeReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || msg.start_handle == 0u || msg.start_handle > msg.end_handle)
        return false;
    const u32 ulen = msg.group_uuid.is_128 ? 16u : 2u;
    if (out_cap < 5u + ulen)
        return false;
    out[0] = kAttOpReadByGroupTypeReq;
    WriteLe16(out + 1, msg.start_handle);
    WriteLe16(out + 3, msg.end_handle);
    if (msg.group_uuid.is_128)
        CopyMem(out + 5, msg.group_uuid.uuid128, 16u);
    else
        WriteLe16(out + 5, msg.group_uuid.uuid16);
    *out_len = 5u + ulen;
    return true;
}

bool AttDecodeReadByGroupTypeReq(const u8* pdu, u32 len, AttReadByGroupTypeReq* out)
{
    if (out == nullptr || pdu == nullptr || pdu[0] != kAttOpReadByGroupTypeReq || (len != 7u && len != 21u))
        return false;
    const u16 s = ReadLe16(pdu + 1);
    const u16 e = ReadLe16(pdu + 3);
    if (s == 0u || s > e)
        return false;
    *out = {};
    out->start_handle = s;
    out->end_handle = e;
    out->group_uuid = (len == 7u) ? GattUuid::From16(ReadLe16(pdu + 5)) : GattUuid::From128(pdu + 5);
    return true;
}

bool AttEncodeReadByGroupTypeRsp(const AttReadByGroupTypeRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || msg.count == 0u || msg.count > kAttMaxParsedEntries)
        return false;
    if (msg.entry_length < 6u)
        return false;
    const u16 vlen = static_cast<u16>(msg.entry_length - 4u);
    if (vlen > kAttMaxEntryValueBytes)
        return false;
    const u32 total = 2u + msg.count * static_cast<u32>(msg.entry_length);
    if (out_cap < total)
        return false;
    out[0] = kAttOpReadByGroupTypeRsp;
    out[1] = msg.entry_length;
    u32 pos = 2u;
    for (u32 i = 0; i < msg.count; ++i)
    {
        const auto& e = msg.entries[i];
        if (e.attr_handle == 0u || e.attr_handle > e.end_group_handle || e.value_len != vlen)
            return false;
        WriteLe16(out + pos, e.attr_handle);
        WriteLe16(out + pos + 2, e.end_group_handle);
        CopyMem(out + pos + 4, e.value, vlen);
        pos += msg.entry_length;
    }
    *out_len = pos;
    return true;
}

bool AttDecodeReadByGroupTypeRsp(const u8* pdu, u32 len, AttReadByGroupTypeRsp* out)
{
    if (out == nullptr || pdu == nullptr || len < 8u || pdu[0] != kAttOpReadByGroupTypeRsp)
        return false;
    *out = {};
    const u8 elen = pdu[1];
    if (elen < 6u)
        return false;
    const u16 vlen = static_cast<u16>(elen - 4u);
    if (vlen > kAttMaxEntryValueBytes)
        return false;
    const u32 body = len - 2u;
    if (body == 0u || (body % elen) != 0u)
        return false;
    const u32 n = body / elen;
    if (n > kAttMaxParsedEntries)
        return false;
    out->entry_length = elen;
    out->count = n;
    u32 pos = 2u;
    for (u32 i = 0; i < n; ++i)
    {
        const u16 ah = ReadLe16(pdu + pos);
        const u16 eh = ReadLe16(pdu + pos + 2);
        if (ah == 0u || ah > eh)
            return false;
        out->entries[i].attr_handle = ah;
        out->entries[i].end_group_handle = eh;
        out->entries[i].value_len = vlen;
        CopyMem(out->entries[i].value, pdu + pos + 4, vlen);
        pos += elen;
    }
    return true;
}

bool AttEncodeReadByTypeReq(const AttReadByTypeReq& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || msg.start_handle == 0u || msg.start_handle > msg.end_handle)
        return false;
    const u32 ulen = msg.attr_uuid.is_128 ? 16u : 2u;
    if (out_cap < 5u + ulen)
        return false;
    out[0] = kAttOpReadByTypeReq;
    WriteLe16(out + 1, msg.start_handle);
    WriteLe16(out + 3, msg.end_handle);
    if (msg.attr_uuid.is_128)
        CopyMem(out + 5, msg.attr_uuid.uuid128, 16u);
    else
        WriteLe16(out + 5, msg.attr_uuid.uuid16);
    *out_len = 5u + ulen;
    return true;
}

bool AttDecodeReadByTypeReq(const u8* pdu, u32 len, AttReadByTypeReq* out)
{
    if (out == nullptr || pdu == nullptr || pdu[0] != kAttOpReadByTypeReq || (len != 7u && len != 21u))
        return false;
    const u16 s = ReadLe16(pdu + 1);
    const u16 e = ReadLe16(pdu + 3);
    if (s == 0u || s > e)
        return false;
    *out = {};
    out->start_handle = s;
    out->end_handle = e;
    out->attr_uuid = (len == 7u) ? GattUuid::From16(ReadLe16(pdu + 5)) : GattUuid::From128(pdu + 5);
    return true;
}

bool AttEncodeReadByTypeRsp(const AttReadByTypeRsp& msg, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || msg.count == 0u || msg.count > kAttMaxParsedEntries)
        return false;
    if (msg.entry_length < 3u)
        return false;
    const u16 vlen = static_cast<u16>(msg.entry_length - 2u);
    if (vlen > kAttMaxEntryValueBytes)
        return false;
    const u32 total = 2u + msg.count * static_cast<u32>(msg.entry_length);
    if (out_cap < total)
        return false;
    out[0] = kAttOpReadByTypeRsp;
    out[1] = msg.entry_length;
    u32 pos = 2u;
    for (u32 i = 0; i < msg.count; ++i)
    {
        if (msg.entries[i].attr_handle == 0u || msg.entries[i].value_len != vlen)
            return false;
        WriteLe16(out + pos, msg.entries[i].attr_handle);
        CopyMem(out + pos + 2, msg.entries[i].value, vlen);
        pos += msg.entry_length;
    }
    *out_len = pos;
    return true;
}

bool AttDecodeReadByTypeRsp(const u8* pdu, u32 len, AttReadByTypeRsp* out)
{
    if (out == nullptr || pdu == nullptr || len < 5u || pdu[0] != kAttOpReadByTypeRsp)
        return false;
    *out = {};
    const u8 elen = pdu[1];
    if (elen < 3u)
        return false;
    const u16 vlen = static_cast<u16>(elen - 2u);
    if (vlen > kAttMaxEntryValueBytes)
        return false;
    const u32 body = len - 2u;
    if (body == 0u || (body % elen) != 0u)
        return false;
    const u32 n = body / elen;
    if (n > kAttMaxParsedEntries)
        return false;
    out->entry_length = elen;
    out->count = n;
    u32 pos = 2u;
    for (u32 i = 0; i < n; ++i)
    {
        const u16 ah = ReadLe16(pdu + pos);
        if (ah == 0u)
            return false;
        out->entries[i].attr_handle = ah;
        out->entries[i].value_len = vlen;
        CopyMem(out->entries[i].value, pdu + pos + 2, vlen);
        pos += elen;
    }
    return true;
}

bool AttEncodeReadReq(u16 handle, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 3u || handle == 0u)
        return false;
    out[0] = kAttOpReadReq;
    WriteLe16(out + 1, handle);
    *out_len = 3u;
    return true;
}

bool AttDecodeReadReq(const u8* pdu, u32 len, u16* out_handle)
{
    if (out_handle == nullptr || pdu == nullptr || len != 3u || pdu[0] != kAttOpReadReq)
        return false;
    const u16 h = ReadLe16(pdu + 1);
    if (h == 0u)
        return false;
    *out_handle = h;
    return true;
}

bool AttEncodeReadRsp(const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u + static_cast<u32>(value_len))
        return false;
    if (value_len > 0u && value == nullptr)
        return false;
    out[0] = kAttOpReadRsp;
    if (value_len > 0u)
        CopyMem(out + 1, value, value_len);
    *out_len = 1u + static_cast<u32>(value_len);
    return true;
}

bool AttDecodeReadRsp(const u8* pdu, u32 len, const u8** out_value, u16* out_value_len)
{
    if (out_value == nullptr || out_value_len == nullptr || pdu == nullptr || len < 1u || pdu[0] != kAttOpReadRsp)
        return false;
    if (len - 1u > kAttMaxMtu)
        return false;
    *out_value_len = static_cast<u16>(len - 1u);
    *out_value = (*out_value_len > 0u) ? (pdu + 1) : nullptr;
    return true;
}

bool AttEncodeReadBlobReq(u16 handle, u16 offset, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 5u || handle == 0u)
        return false;
    out[0] = kAttOpReadBlobReq;
    WriteLe16(out + 1, handle);
    WriteLe16(out + 3, offset);
    *out_len = 5u;
    return true;
}

bool AttDecodeReadBlobReq(const u8* pdu, u32 len, u16* out_handle, u16* out_offset)
{
    if (pdu == nullptr || out_handle == nullptr || out_offset == nullptr || len != 5u || pdu[0] != kAttOpReadBlobReq)
        return false;
    const u16 h = ReadLe16(pdu + 1);
    if (h == 0u)
        return false;
    *out_handle = h;
    *out_offset = ReadLe16(pdu + 3);
    return true;
}

bool AttEncodeReadBlobRsp(const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u + static_cast<u32>(value_len))
        return false;
    if (value_len > 0u && value == nullptr)
        return false;
    out[0] = kAttOpReadBlobRsp;
    if (value_len > 0u)
        CopyMem(out + 1, value, value_len);
    *out_len = 1u + static_cast<u32>(value_len);
    return true;
}

bool AttDecodeReadBlobRsp(const u8* pdu, u32 len, const u8** out_value, u16* out_value_len)
{
    if (out_value == nullptr || out_value_len == nullptr || pdu == nullptr || len < 1u || pdu[0] != kAttOpReadBlobRsp)
        return false;
    if (len - 1u > kAttMaxMtu)
        return false;
    *out_value_len = static_cast<u16>(len - 1u);
    *out_value = (*out_value_len > 0u) ? (pdu + 1) : nullptr;
    return true;
}

namespace
{

bool EncodeHandleValueOp(u8 opcode, u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || handle == 0u || out_cap < 3u + static_cast<u32>(value_len))
        return false;
    if (value_len > 0u && value == nullptr)
        return false;
    out[0] = opcode;
    WriteLe16(out + 1, handle);
    if (value_len > 0u)
        CopyMem(out + 3, value, value_len);
    *out_len = 3u + static_cast<u32>(value_len);
    return true;
}

bool DecodeHandleValueOp(u8 opcode, const u8* pdu, u32 len, AttHandleValue* out)
{
    if (out == nullptr || pdu == nullptr || len < 3u || pdu[0] != opcode)
        return false;
    const u16 h = ReadLe16(pdu + 1);
    if (h == 0u || (len - 3u) > kAttMaxMtu)
        return false;
    out->handle = h;
    out->value_len = static_cast<u16>(len - 3u);
    out->value = (out->value_len > 0u) ? (pdu + 3) : nullptr;
    return true;
}

} // namespace

bool AttEncodeWriteReq(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    return EncodeHandleValueOp(kAttOpWriteReq, handle, value, value_len, out, out_cap, out_len);
}

bool AttDecodeWriteReq(const u8* pdu, u32 len, AttHandleValue* out)
{
    return DecodeHandleValueOp(kAttOpWriteReq, pdu, len, out);
}

bool AttEncodeWriteRsp(u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u)
        return false;
    out[0] = kAttOpWriteRsp;
    *out_len = 1u;
    return true;
}

bool AttDecodeWriteRsp(const u8* pdu, u32 len)
{
    return pdu != nullptr && len == 1u && pdu[0] == kAttOpWriteRsp;
}

bool AttEncodeWriteCmd(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    return EncodeHandleValueOp(kAttOpWriteCmd, handle, value, value_len, out, out_cap, out_len);
}

bool AttDecodeWriteCmd(const u8* pdu, u32 len, AttHandleValue* out)
{
    return DecodeHandleValueOp(kAttOpWriteCmd, pdu, len, out);
}

bool AttEncodeHandleValueNtf(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    return EncodeHandleValueOp(kAttOpHandleValueNtf, handle, value, value_len, out, out_cap, out_len);
}

bool AttDecodeHandleValueNtf(const u8* pdu, u32 len, AttHandleValue* out)
{
    return DecodeHandleValueOp(kAttOpHandleValueNtf, pdu, len, out);
}

bool AttEncodeHandleValueInd(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len)
{
    return EncodeHandleValueOp(kAttOpHandleValueInd, handle, value, value_len, out, out_cap, out_len);
}

bool AttDecodeHandleValueInd(const u8* pdu, u32 len, AttHandleValue* out)
{
    return DecodeHandleValueOp(kAttOpHandleValueInd, pdu, len, out);
}

bool AttEncodeHandleValueCfm(u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u)
        return false;
    out[0] = kAttOpHandleValueCfm;
    *out_len = 1u;
    return true;
}

bool AttDecodeHandleValueCfm(const u8* pdu, u32 len)
{
    return pdu != nullptr && len == 1u && pdu[0] == kAttOpHandleValueCfm;
}

// ---------------------------------------------------------------------------
// GattServerTable
// ---------------------------------------------------------------------------

void GattServerTable::Clear()
{
    mtu_ = kAttDefaultMtu;
    next_handle_ = 1u;
    count_ = 0u;
    for (u32 i = 0; i < kGattServerMaxAttrs; ++i)
        attrs_[i] = {};
}

void GattServerTable::SetMtu(u16 mtu)
{
    if (mtu < kAttDefaultMtu)
        mtu = kAttDefaultMtu;
    if (mtu > kAttMaxMtu)
        mtu = kAttMaxMtu;
    mtu_ = mtu;
}

bool GattServerTable::AddAttribute(const GattUuid& type, u8 permissions, const u8* value, u16 value_len,
                                   u16* out_handle)
{
    if (count_ >= kGattServerMaxAttrs || value_len > kGattAttrMaxValueBytes || next_handle_ == 0u)
        return false;
    if (value_len > 0u && value == nullptr)
        return false;
    GattAttribute& a = attrs_[count_++];
    a = {};
    a.live = true;
    a.handle = next_handle_++;
    a.type = type;
    a.permissions = permissions;
    a.value_len = value_len;
    if (value_len > 0u)
        CopyMem(a.value, value, value_len);
    if (out_handle != nullptr)
        *out_handle = a.handle;
    return true;
}

bool GattServerTable::AddPrimaryService16(u16 service_uuid, u16* out_handle)
{
    u8 v[2];
    WriteLe16(v, service_uuid);
    return AddAttribute(GattUuid::From16(kGattUuidPrimaryService), kGattPermRead, v, 2u, out_handle);
}

bool GattServerTable::AddPrimaryService128(const u8 service_uuid128[16], u16* out_handle)
{
    if (service_uuid128 == nullptr)
        return false;
    return AddAttribute(GattUuid::From16(kGattUuidPrimaryService), kGattPermRead, service_uuid128, 16u, out_handle);
}

bool GattServerTable::AddCharacteristic16(u8 properties, u16 char_uuid, u8 value_perms, const u8* initial_val,
                                          u16 initial_len, u16* out_decl_handle, u16* out_val_handle)
{
    if (count_ + 2u > kGattServerMaxAttrs || initial_len > kGattAttrMaxValueBytes)
        return false;
    const u16 val_handle = static_cast<u16>(next_handle_ + 1u);
    u8 decl[5];
    decl[0] = properties;
    WriteLe16(decl + 1, val_handle);
    WriteLe16(decl + 3, char_uuid);
    if (!AddAttribute(GattUuid::From16(kGattUuidCharacteristic), kGattPermRead, decl, 5u, out_decl_handle))
        return false;
    return AddAttribute(GattUuid::From16(char_uuid), value_perms, initial_val, initial_len, out_val_handle);
}

bool GattServerTable::AddCccd(u16* out_cccd_handle)
{
    const u8 zero[2] = {0u, 0u};
    return AddAttribute(GattUuid::From16(kGattUuidCccd), static_cast<u8>(kGattPermRead | kGattPermWrite), zero, 2u,
                        out_cccd_handle);
}

const GattAttribute* GattServerTable::FindByHandle(u16 handle) const
{
    for (u32 i = 0; i < count_; ++i)
    {
        if (attrs_[i].live && attrs_[i].handle == handle)
            return &attrs_[i];
    }
    return nullptr;
}

bool GattServerTable::WriteValue(u16 handle, const u8* value, u16 value_len)
{
    if (value_len > kGattAttrMaxValueBytes || (value_len > 0u && value == nullptr))
        return false;
    for (u32 i = 0; i < count_; ++i)
    {
        if (attrs_[i].live && attrs_[i].handle == handle)
        {
            attrs_[i].value_len = value_len;
            if (value_len > 0u)
                CopyMem(attrs_[i].value, value, value_len);
            return true;
        }
    }
    return false;
}

u16 GattServerTable::ComputeGroupEndHandle(u32 attr_idx) const
{
    if (attr_idx >= count_)
        return 0u;
    for (u32 j = attr_idx + 1u; j < count_; ++j)
    {
        if (attrs_[j].type.Is16(kGattUuidPrimaryService) || attrs_[j].type.Is16(kGattUuidSecondaryService))
            return static_cast<u16>(attrs_[j].handle - 1u);
    }
    return attrs_[count_ - 1u].handle;
}

GATT_NOINLINE bool GattServerTable::HandleReadByGroupTypeReq(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap,
                                                             u32* rsp_len) const
{
    AttReadByGroupTypeReq r{};
    if (!AttDecodeReadByGroupTypeReq(req, req_len, &r))
    {
        const AttErrorRsp err{kAttOpReadByGroupTypeReq, 0u, kAttErrInvalidHandle};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }
    if (!r.group_uuid.Is16(kGattUuidPrimaryService) && !r.group_uuid.Is16(kGattUuidSecondaryService))
    {
        const AttErrorRsp err{kAttOpReadByGroupTypeReq, r.start_handle, kAttErrUnsupportedGroupType};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }

    AttReadByGroupTypeRsp out_rsp{};
    u16 locked_vlen = 0u;
    for (u32 i = 0; i < count_; ++i)
    {
        const GattAttribute& a = attrs_[i];
        if (!a.live || a.handle < r.start_handle || a.handle > r.end_handle)
            continue;
        if (!a.type.Equals(r.group_uuid))
            continue;
        if (a.value_len == 0u || a.value_len > kAttMaxEntryValueBytes)
            continue;
        if (out_rsp.count == 0u)
        {
            locked_vlen = a.value_len;
            out_rsp.entry_length = static_cast<u8>(4u + locked_vlen);
        }
        else if (a.value_len != locked_vlen)
        {
            break; // ATT requires identical entry lengths per response
        }
        if (out_rsp.count >= kAttMaxParsedEntries ||
            2u + (out_rsp.count + 1u) * static_cast<u32>(out_rsp.entry_length) > static_cast<u32>(mtu_))
            break;
        auto& ent = out_rsp.entries[out_rsp.count++];
        ent.attr_handle = a.handle;
        ent.end_group_handle = ComputeGroupEndHandle(i);
        ent.value_len = locked_vlen;
        CopyMem(ent.value, a.value, locked_vlen);
    }
    if (out_rsp.count == 0u)
    {
        const AttErrorRsp err{kAttOpReadByGroupTypeReq, r.start_handle, kAttErrAttributeNotFound};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }
    return AttEncodeReadByGroupTypeRsp(out_rsp, rsp, rsp_cap, rsp_len);
}

GATT_NOINLINE bool GattServerTable::HandleReadByTypeReq(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap,
                                                        u32* rsp_len) const
{
    AttReadByTypeReq r{};
    if (!AttDecodeReadByTypeReq(req, req_len, &r))
    {
        const AttErrorRsp err{kAttOpReadByTypeReq, 0u, kAttErrInvalidHandle};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }

    AttReadByTypeRsp out_rsp{};
    u16 locked_vlen = 0u;
    for (u32 i = 0; i < count_; ++i)
    {
        const GattAttribute& a = attrs_[i];
        if (!a.live || a.handle < r.start_handle || a.handle > r.end_handle)
            continue;
        if (!a.type.Equals(r.attr_uuid))
            continue;
        if ((a.permissions & kGattPermRead) == 0u)
        {
            if (out_rsp.count == 0u)
            {
                const AttErrorRsp err{kAttOpReadByTypeReq, a.handle, kAttErrReadNotPermitted};
                return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
            }
            break;
        }
        if (a.value_len == 0u || a.value_len > kAttMaxEntryValueBytes)
            continue;
        if (out_rsp.count == 0u)
        {
            locked_vlen = a.value_len;
            out_rsp.entry_length = static_cast<u8>(2u + locked_vlen);
        }
        else if (a.value_len != locked_vlen)
        {
            break;
        }
        if (out_rsp.count >= kAttMaxParsedEntries ||
            2u + (out_rsp.count + 1u) * static_cast<u32>(out_rsp.entry_length) > static_cast<u32>(mtu_))
            break;
        auto& ent = out_rsp.entries[out_rsp.count++];
        ent.attr_handle = a.handle;
        ent.value_len = locked_vlen;
        CopyMem(ent.value, a.value, locked_vlen);
    }
    if (out_rsp.count == 0u)
    {
        const AttErrorRsp err{kAttOpReadByTypeReq, r.start_handle, kAttErrAttributeNotFound};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }
    return AttEncodeReadByTypeRsp(out_rsp, rsp, rsp_cap, rsp_len);
}

GATT_NOINLINE bool GattServerTable::HandleFindInfoReq(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap,
                                                      u32* rsp_len) const
{
    AttHandleRange r{};
    if (!AttDecodeFindInfoReq(req, req_len, &r))
    {
        const AttErrorRsp err{kAttOpFindInfoReq, 0u, kAttErrInvalidHandle};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }
    AttFindInfoRsp out_rsp{};
    for (u32 i = 0; i < count_; ++i)
    {
        const GattAttribute& a = attrs_[i];
        if (!a.live || a.handle < r.start_handle || a.handle > r.end_handle)
            continue;
        const u8 fmt = a.type.is_128 ? kAttFindInfoFmtUuid128 : kAttFindInfoFmtUuid16;
        const u32 stride = a.type.is_128 ? 18u : 4u;
        if (out_rsp.count == 0u)
            out_rsp.format = fmt;
        else if (out_rsp.format != fmt)
            break;
        if (out_rsp.count >= kAttMaxParsedEntries || 2u + (out_rsp.count + 1u) * stride > static_cast<u32>(mtu_))
            break;
        out_rsp.entries[out_rsp.count].handle = a.handle;
        out_rsp.entries[out_rsp.count].uuid = a.type;
        ++out_rsp.count;
    }
    if (out_rsp.count == 0u)
    {
        const AttErrorRsp err{kAttOpFindInfoReq, r.start_handle, kAttErrAttributeNotFound};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }
    return AttEncodeFindInfoRsp(out_rsp, rsp, rsp_cap, rsp_len);
}

bool GattServerTable::HandleAttRequest(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap, u32* rsp_len)
{
    if (req == nullptr || req_len == 0u || rsp == nullptr || rsp_len == nullptr)
        return false;
    *rsp_len = 0u;

    const u8 op = req[0];
    switch (op)
    {
    case kAttOpExchangeMtuReq:
    {
        u16 client_mtu = 0u;
        if (!AttDecodeExchangeMtuReq(req, req_len, &client_mtu))
        {
            const AttErrorRsp err{op, 0u, kAttErrInvalidPdu};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        const u16 negotiated = (client_mtu < mtu_) ? client_mtu : mtu_;
        SetMtu(negotiated);
        return AttEncodeExchangeMtuRsp(mtu_, rsp, rsp_cap, rsp_len);
    }
    case kAttOpReadByGroupTypeReq:
        return HandleReadByGroupTypeReq(req, req_len, rsp, rsp_cap, rsp_len);
    case kAttOpReadByTypeReq:
        return HandleReadByTypeReq(req, req_len, rsp, rsp_cap, rsp_len);
    case kAttOpFindInfoReq:
        return HandleFindInfoReq(req, req_len, rsp, rsp_cap, rsp_len);
    case kAttOpReadReq:
    {
        u16 handle = 0u;
        if (!AttDecodeReadReq(req, req_len, &handle))
        {
            const AttErrorRsp err{op, 0u, kAttErrInvalidHandle};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        const GattAttribute* a = FindByHandle(handle);
        if (a == nullptr)
        {
            const AttErrorRsp err{op, handle, kAttErrInvalidHandle};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        if ((a->permissions & kGattPermRead) == 0u)
        {
            const AttErrorRsp err{op, handle, kAttErrReadNotPermitted};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        const u16 max_val = static_cast<u16>(mtu_ - 1u);
        const u16 send_len = (a->value_len <= max_val) ? a->value_len : max_val;
        return AttEncodeReadRsp(a->value, send_len, rsp, rsp_cap, rsp_len);
    }
    case kAttOpReadBlobReq:
    {
        u16 handle = 0u;
        u16 offset = 0u;
        if (!AttDecodeReadBlobReq(req, req_len, &handle, &offset))
        {
            const AttErrorRsp err{op, 0u, kAttErrInvalidPdu};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        const GattAttribute* a = FindByHandle(handle);
        if (a == nullptr)
        {
            const AttErrorRsp err{op, handle, kAttErrInvalidHandle};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        if ((a->permissions & kGattPermRead) == 0u)
        {
            const AttErrorRsp err{op, handle, kAttErrReadNotPermitted};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        if (offset > a->value_len)
        {
            const AttErrorRsp err{op, handle, kAttErrInvalidOffset};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        const u16 max_val = static_cast<u16>(mtu_ - 1u);
        const u16 remain = static_cast<u16>(a->value_len - offset);
        const u16 send_len = (remain <= max_val) ? remain : max_val;
        return AttEncodeReadBlobRsp(a->value + offset, send_len, rsp, rsp_cap, rsp_len);
    }
    case kAttOpWriteReq:
    {
        AttHandleValue hv{};
        if (!AttDecodeWriteReq(req, req_len, &hv))
        {
            const AttErrorRsp err{op, 0u, kAttErrInvalidPdu};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        const GattAttribute* a = FindByHandle(hv.handle);
        if (a == nullptr)
        {
            const AttErrorRsp err{op, hv.handle, kAttErrInvalidHandle};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        if ((a->permissions & kGattPermWrite) == 0u)
        {
            const AttErrorRsp err{op, hv.handle, kAttErrWriteNotPermitted};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        if (hv.value_len > kGattAttrMaxValueBytes)
        {
            const AttErrorRsp err{op, hv.handle, kAttErrInvalidAttrValueLen};
            return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
        }
        (void)WriteValue(hv.handle, hv.value, hv.value_len);
        return AttEncodeWriteRsp(rsp, rsp_cap, rsp_len);
    }
    case kAttOpWriteCmd:
    {
        AttHandleValue hv{};
        if (!AttDecodeWriteCmd(req, req_len, &hv))
            return false;
        const GattAttribute* a = FindByHandle(hv.handle);
        if (a != nullptr && (a->permissions & kGattPermWrite) != 0u && hv.value_len <= kGattAttrMaxValueBytes)
            (void)WriteValue(hv.handle, hv.value, hv.value_len);
        *rsp_len = 0u; // WRITE_CMD emits no response
        return true;
    }
    default:
    {
        const AttErrorRsp err{op, 0u, kAttErrRequestNotSupported};
        return AttEncodeErrorRsp(err, rsp, rsp_cap, rsp_len);
    }
    }
}

// ---------------------------------------------------------------------------
// GattClientSession Discovery State Machine
// ---------------------------------------------------------------------------

void GattClientSession::Reset(u16 acl_handle)
{
    acl_handle_ = acl_handle;
    mtu_ = kAttDefaultMtu;
    state_ = GattClientState::Idle;
    auto_bind_hid_ = true;
    tx_cb_ = nullptr;
    tx_ctx_ = nullptr;
    service_count_ = 0u;
    char_count_ = 0u;
    cursor_service_ = 0u;
    cursor_char_ = 0u;
    next_discover_handle_ = 1u;
    last_req_start_handle_ = 0u;
    battery_value_handle_ = 0u;
    battery_cccd_handle_ = 0u;
    has_battery_level_ = false;
    battery_level_ = 0u;
    hid_service_found_ = false;
    hid_boot_kbd_handle_ = 0u;
    hid_boot_kbd_cccd_ = 0u;
    hid_report_handle_ = 0u;
    hid_report_cccd_ = 0u;
    hid_bound_handle_ = 0u;
    hid_auto_bound_ = false;
    hid_map_bound_ = false;
    long_handle_ = 0u;
    long_len_ = 0u;
    report_map_len_ = 0u;
    op_ = PendingOp::None;
    op_handle_ = 0u;
    read_cb_ = nullptr;
    write_cb_ = nullptr;
    op_ctx_ = nullptr;
    for (u32 i = 0; i < kGattMaxDiscoveredServices; ++i)
        services_[i] = {};
    for (u32 i = 0; i < kGattMaxDiscoveredChars; ++i)
        chars_[i] = {};
}

void GattClientSession::SetTxCallback(GattTxCallback cb, void* ctx)
{
    tx_cb_ = cb;
    tx_ctx_ = ctx;
}

bool GattClientSession::SendPdu(const u8* pdu, u32 len)
{
    if (tx_cb_ == nullptr || pdu == nullptr || len == 0u)
        return false;
    return tx_cb_(tx_ctx_, acl_handle_, pdu, len);
}

bool GattClientSession::StartDiscovery(u16 desired_mtu)
{
    if (tx_cb_ == nullptr)
        return false;
    if (desired_mtu < kAttDefaultMtu)
        desired_mtu = kAttDefaultMtu;
    if (desired_mtu > kAttMaxMtu)
        desired_mtu = kAttMaxMtu;
    mtu_ = desired_mtu;
    service_count_ = 0u;
    char_count_ = 0u;
    cursor_service_ = 0u;
    cursor_char_ = 0u;
    next_discover_handle_ = 1u;
    last_req_start_handle_ = 0u;
    battery_value_handle_ = 0u;
    battery_cccd_handle_ = 0u;
    has_battery_level_ = false;
    battery_level_ = 0u;
    hid_service_found_ = false;
    hid_boot_kbd_handle_ = 0u;
    hid_boot_kbd_cccd_ = 0u;
    hid_report_handle_ = 0u;
    hid_report_cccd_ = 0u;
    hid_bound_handle_ = 0u;
    hid_auto_bound_ = false;
    hid_map_bound_ = false;
    long_handle_ = 0u;
    long_len_ = 0u;
    report_map_len_ = 0u;
    op_ = PendingOp::None;

    u8 pdu[8];
    u32 plen = 0u;
    if (!AttEncodeExchangeMtuReq(desired_mtu, pdu, sizeof(pdu), &plen))
        return false;
    state_ = GattClientState::ExchangeMtu;
    return SendPdu(pdu, plen);
}

void GattClientSession::FinalizeCharEndHandles()
{
    for (u32 i = 0; i < char_count_; ++i)
    {
        const u32 sidx = chars_[i].service_index;
        u16 end_h = (sidx < service_count_) ? services_[sidx].end_handle : chars_[i].value_handle;
        if (i + 1u < char_count_ && chars_[i + 1u].service_index == sidx && chars_[i + 1u].decl_handle > 1u)
        {
            const u16 before_next = static_cast<u16>(chars_[i + 1u].decl_handle - 1u);
            if (before_next < end_h)
                end_h = before_next;
        }
        chars_[i].end_handle = (end_h >= chars_[i].value_handle) ? end_h : chars_[i].value_handle;
    }
}

void GattClientSession::ClassifyDiscoveredHandles()
{
    for (u32 i = 0; i < service_count_; ++i)
    {
        if (services_[i].uuid.Is16(kGattUuidHidService))
            hid_service_found_ = true;
    }
    for (u32 i = 0; i < char_count_; ++i)
    {
        const auto& c = chars_[i];
        const bool in_bat =
            (c.service_index < service_count_) && services_[c.service_index].uuid.Is16(kGattUuidBatteryService);
        const bool in_hid =
            (c.service_index < service_count_) && services_[c.service_index].uuid.Is16(kGattUuidHidService);

        if (in_bat && c.uuid.Is16(kGattUuidBatteryLevel) && battery_value_handle_ == 0u)
        {
            battery_value_handle_ = c.value_handle;
            battery_cccd_handle_ = c.cccd_handle;
        }
        if (in_hid && c.uuid.Is16(kGattUuidBootKeyboardInput) && hid_boot_kbd_handle_ == 0u)
        {
            hid_boot_kbd_handle_ = c.value_handle;
            hid_boot_kbd_cccd_ = c.cccd_handle;
        }
        if (in_hid && c.uuid.Is16(kGattUuidHidReport) && (c.properties & (kGattPropNotify | kGattPropIndicate)) != 0u &&
            hid_report_handle_ == 0u)
        {
            hid_report_handle_ = c.value_handle;
            hid_report_cccd_ = c.cccd_handle;
        }
    }
}

bool GattClientSession::AdvanceToNextServiceChars()
{
    while (cursor_service_ < service_count_ && char_count_ < kGattMaxDiscoveredChars)
    {
        const auto& svc = services_[cursor_service_];
        if (next_discover_handle_ <= svc.end_handle)
        {
            u8 pdu[16];
            u32 plen = 0u;
            const AttReadByTypeReq req{next_discover_handle_, svc.end_handle,
                                       GattUuid::From16(kGattUuidCharacteristic)};
            if (!AttEncodeReadByTypeReq(req, pdu, sizeof(pdu), &plen))
            {
                state_ = GattClientState::Error;
                return false;
            }
            last_req_start_handle_ = next_discover_handle_;
            state_ = GattClientState::DiscoverCharacteristics;
            return SendPdu(pdu, plen);
        }
        ++cursor_service_;
        if (cursor_service_ < service_count_)
            next_discover_handle_ = services_[cursor_service_].start_handle;
    }

    FinalizeCharEndHandles();
    cursor_char_ = 0u;
    return AdvanceToNextCharDescriptors();
}

bool GattClientSession::AdvanceToNextCharDescriptors()
{
    while (cursor_char_ < char_count_)
    {
        const auto& ch = chars_[cursor_char_];
        // CCCD for anything that notifies; HID Reports also carry the
        // Report Reference descriptor (Output / Feature reports too).
        const bool wants_cccd = (ch.properties & (kGattPropNotify | kGattPropIndicate)) != 0u;
        if ((wants_cccd || IsHidReportChar(ch)) && ch.value_handle < ch.end_handle)
        {
            const u16 start_h = static_cast<u16>(ch.value_handle + 1u);
            u8 pdu[8];
            u32 plen = 0u;
            if (!AttEncodeFindInfoReq(start_h, ch.end_handle, pdu, sizeof(pdu), &plen))
            {
                state_ = GattClientState::Error;
                return false;
            }
            last_req_start_handle_ = start_h;
            state_ = GattClientState::DiscoverDescriptors;
            return SendPdu(pdu, plen);
        }
        ++cursor_char_;
    }

    ClassifyDiscoveredHandles();
    cursor_char_ = 0u;
    return AdvanceToNextReportRef();
}

bool GattClientSession::IsHidReportChar(const GattDiscoveredChar& c) const
{
    return c.service_index < service_count_ && services_[c.service_index].uuid.Is16(kGattUuidHidService) &&
           c.uuid.Is16(kGattUuidHidReport);
}

bool GattClientSession::IsHidInputReportChar(const GattDiscoveredChar& c) const
{
    // An Input Report notifies (HOGP 1.0 section 2.6.2); a Report without
    // a readable Report Reference is treated as Input only if it does.
    if (!IsHidReportChar(c) || (c.properties & (kGattPropNotify | kGattPropIndicate)) == 0u)
        return false;
    return !c.has_report_ref || c.report_type == kGattHidReportInput;
}

bool GattClientSession::IsHidInputHandle(u16 value_handle) const
{
    if (value_handle == 0u)
        return false;
    if (value_handle == hid_bound_handle_ || value_handle == hid_boot_kbd_handle_)
        return true;
    for (u32 i = 0; i < char_count_; ++i)
    {
        if (chars_[i].value_handle == value_handle && IsHidInputReportChar(chars_[i]))
            return true;
    }
    return false;
}

bool GattClientSession::AdvanceToNextReportRef()
{
    while (cursor_char_ < char_count_)
    {
        const auto& ch = chars_[cursor_char_];
        if (IsHidReportChar(ch) && ch.report_ref_handle != 0u)
        {
            u8 pdu[4];
            u32 plen = 0u;
            if (!AttEncodeReadReq(ch.report_ref_handle, pdu, sizeof(pdu), &plen))
            {
                state_ = GattClientState::Error;
                return false;
            }
            state_ = GattClientState::ReadReportRefs;
            return SendPdu(pdu, plen);
        }
        ++cursor_char_;
    }
    return StartReportMapRead();
}

bool GattClientSession::StartReportMapRead()
{
    report_map_len_ = 0u;
    for (u32 i = 0; i < char_count_; ++i)
    {
        const auto& c = chars_[i];
        if (c.service_index < service_count_ && services_[c.service_index].uuid.Is16(kGattUuidHidService) &&
            c.uuid.Is16(kGattUuidHidReportMap) && (c.properties & kGattPropRead) != 0u)
        {
            state_ = GattClientState::ReadReportMap;
            if (BeginLongRead(c.value_handle))
                return true;
            state_ = GattClientState::Error;
            return false;
        }
    }
    cursor_char_ = 0u;
    return AdvanceToNextCccdSubscribe();
}

bool GattClientSession::BeginLongRead(u16 handle)
{
    u8 pdu[4];
    u32 plen = 0u;
    if (!AttEncodeReadReq(handle, pdu, sizeof(pdu), &plen))
        return false;
    long_handle_ = handle;
    long_len_ = 0u;
    return SendPdu(pdu, plen);
}

int GattClientSession::ContinueLongRead(const u8* chunk, u16 chunk_len)
{
    if (chunk_len > 0u)
    {
        if (chunk == nullptr || static_cast<u32>(chunk_len) > kGattMaxLongValue - long_len_)
            return -1; // longer than any legal attribute value: hostile / broken
        CopyMem(long_buf_ + long_len_, chunk, chunk_len);
        long_len_ += chunk_len;
    }
    // A chunk shorter than ATT_MTU - 1 ends the value (Vol 3 Part G
    // section 4.8.3); so does reaching the 512-byte ceiling.
    if (chunk_len < static_cast<u16>(mtu_ - 1u) || long_len_ >= kGattMaxLongValue)
        return 0;
    u8 pdu[6];
    u32 plen = 0u;
    if (!AttEncodeReadBlobReq(long_handle_, static_cast<u16>(long_len_), pdu, sizeof(pdu), &plen) ||
        !SendPdu(pdu, plen))
        return -1;
    return 1;
}

bool GattClientSession::AdvanceToNextCccdSubscribe()
{
    while (cursor_char_ < char_count_)
    {
        const auto& ch = chars_[cursor_char_++];
        if (ch.cccd_handle == 0u)
            continue;
        const bool is_hid_input = IsHidInputReportChar(ch);
        const bool is_target = (ch.value_handle == hid_boot_kbd_handle_) || (ch.value_handle == hid_report_handle_) ||
                               (ch.value_handle == battery_value_handle_) || is_hid_input;
        if (!is_target)
            continue;
        const u16 cccd_bits = ((ch.properties & kGattPropNotify) != 0u) ? kGattCccdNotify : kGattCccdIndicate;
        u8 val[2];
        WriteLe16(val, cccd_bits);
        u8 pdu[8];
        u32 plen = 0u;
        if (!AttEncodeWriteReq(ch.cccd_handle, val, 2u, pdu, sizeof(pdu), &plen))
        {
            state_ = GattClientState::Error;
            return false;
        }
        state_ = GattClientState::SubscribeCccds;
        return SendPdu(pdu, plen);
    }

    if (battery_value_handle_ != 0u)
    {
        u8 pdu[8];
        u32 plen = 0u;
        if (!AttEncodeReadReq(battery_value_handle_, pdu, sizeof(pdu), &plen))
        {
            state_ = GattClientState::Error;
            return false;
        }
        state_ = GattClientState::ReadBattery;
        return SendPdu(pdu, plen);
    }

    return FinishDiscovery();
}

bool GattClientSession::FinishDiscovery()
{
    state_ = GattClientState::Ready;
    const u16 chosen_hid = (hid_boot_kbd_handle_ != 0u) ? hid_boot_kbd_handle_ : hid_report_handle_;
    if (auto_bind_hid_ && hid_service_found_ && chosen_hid != 0u)
    {
        auto reg = BtHidRegisterLeKeyboard(acl_handle_, chosen_hid);
        if (reg.has_value() || reg.error() == ::duetos::core::ErrorCode::AlreadyExists)
        {
            hid_bound_handle_ = chosen_hid;
            hid_auto_bound_ = true;
            if (has_battery_level_)
                (void)BtHidUpdateBatteryLevel(acl_handle_, battery_level_);
            BindHidReports();
        }
    }
    return true;
}

void GattClientSession::BindHidReports()
{
    // Hand the Report Map to the HID layer's generic parser and tell it
    // which notification handle carries which Report ID. A map that fails
    // to parse leaves the boot-protocol fast path in charge.
    if (report_map_len_ == 0u || !BtHidAttachReportMap(acl_handle_, report_map_, report_map_len_))
        return;
    hid_map_bound_ = true;
    for (u32 i = 0; i < char_count_; ++i)
    {
        const auto& c = chars_[i];
        if (IsHidInputReportChar(c))
            (void)BtHidMapReportHandle(acl_handle_, c.value_handle, c.has_report_ref ? c.report_id : 0u);
    }
}

bool GattClientSession::ReadCharacteristic(u16 handle, GattReadCallback cb, void* ctx)
{
    if (state_ != GattClientState::Ready || op_ != PendingOp::None || handle == 0u || cb == nullptr)
        return false;
    op_ = PendingOp::Read;
    op_handle_ = handle;
    read_cb_ = cb;
    op_ctx_ = ctx;
    if (!BeginLongRead(handle))
    {
        op_ = PendingOp::None;
        return false;
    }
    return true;
}

bool GattClientSession::WriteCharacteristic(u16 handle, const u8* value, u16 len, bool with_response,
                                            GattWriteCallback cb, void* ctx)
{
    if (state_ != GattClientState::Ready || handle == 0u || (len > 0u && value == nullptr))
        return false;
    if (static_cast<u32>(len) + 3u > mtu_)
        return false;
    u8 pdu[kAttMaxMtu];
    u32 plen = 0u;
    if (!with_response)
    {
        // Write Command needs no transaction slot.
        return AttEncodeWriteCmd(handle, value, len, pdu, sizeof(pdu), &plen) && SendPdu(pdu, plen);
    }
    if (op_ != PendingOp::None)
        return false;
    if (!AttEncodeWriteReq(handle, value, len, pdu, sizeof(pdu), &plen))
        return false;
    op_ = PendingOp::Write;
    op_handle_ = handle;
    write_cb_ = cb;
    op_ctx_ = ctx;
    if (!SendPdu(pdu, plen))
    {
        op_ = PendingOp::None;
        return false;
    }
    return true;
}

bool GattClientSession::HandleReadyPdu(const u8* pdu, u32 pdu_len)
{
    const u8 op = pdu[0];
    if (op_ == PendingOp::Read)
    {
        const u8* val = nullptr;
        u16 vlen = 0u;
        int r = -1;
        u8 err = 0u;
        if (op == kAttOpReadRsp && long_len_ == 0u && AttDecodeReadRsp(pdu, pdu_len, &val, &vlen))
        {
            r = ContinueLongRead(val, vlen);
        }
        else if (op == kAttOpReadBlobRsp && AttDecodeReadBlobRsp(pdu, pdu_len, &val, &vlen))
        {
            r = ContinueLongRead(val, vlen);
        }
        else if (op == kAttOpErrorRsp)
        {
            AttErrorRsp e{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &e))
                return false;
            // A Read Blob at exactly the end of the value is answered with
            // Attribute Not Long / Invalid Offset: the value is complete.
            if (e.req_opcode == kAttOpReadBlobReq &&
                (e.error_code == kAttErrAttributeNotLong || e.error_code == kAttErrInvalidOffset))
                r = 0;
            else
                err = (e.error_code != 0u) ? e.error_code : kAttErrUnlikelyError;
        }
        else
        {
            return false;
        }
        if (r == 1)
            return true;
        const GattReadCallback cb = read_cb_;
        void* ctx = op_ctx_;
        const u16 h = op_handle_;
        op_ = PendingOp::None;
        read_cb_ = nullptr;
        if (cb != nullptr)
        {
            if (err != 0u)
                cb(ctx, h, err, nullptr, 0u);
            else if (r < 0)
                cb(ctx, h, kAttErrUnlikelyError, nullptr, 0u);
            else
                cb(ctx, h, 0u, long_buf_, long_len_);
        }
        return err == 0u && r == 0;
    }
    if (op_ == PendingOp::Write)
    {
        u8 err = 0u;
        if (op == kAttOpWriteRsp)
        {
            if (!AttDecodeWriteRsp(pdu, pdu_len))
                return false;
        }
        else if (op == kAttOpErrorRsp)
        {
            AttErrorRsp e{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &e))
                return false;
            err = (e.error_code != 0u) ? e.error_code : kAttErrUnlikelyError;
        }
        else
        {
            return false;
        }
        const GattWriteCallback cb = write_cb_;
        void* ctx = op_ctx_;
        const u16 h = op_handle_;
        op_ = PendingOp::None;
        write_cb_ = nullptr;
        if (cb != nullptr)
            cb(ctx, h, err);
        return err == 0u;
    }
    return false; // unsolicited response
}

GATT_NOINLINE bool GattClientSession::HandlePrimaryServicesRsp(const u8* pdu, u32 pdu_len)
{
    AttReadByGroupTypeRsp rsp{};
    if (!AttDecodeReadByGroupTypeRsp(pdu, pdu_len, &rsp))
    {
        state_ = GattClientState::Error;
        return false;
    }
    u16 prev_end = 0u;
    for (u32 i = 0; i < rsp.count; ++i)
    {
        const auto& e = rsp.entries[i];
        if (e.attr_handle < last_req_start_handle_ || e.end_group_handle < e.attr_handle ||
            (i > 0u && e.attr_handle <= prev_end))
        {
            state_ = GattClientState::Error;
            return false;
        }
        prev_end = e.end_group_handle;
        if (service_count_ >= kGattMaxDiscoveredServices)
            continue;
        if (e.value_len != 2u && e.value_len != 16u)
        {
            state_ = GattClientState::Error;
            return false;
        }
        auto& s = services_[service_count_++];
        s.start_handle = e.attr_handle;
        s.end_handle = e.end_group_handle;
        s.uuid = (e.value_len == 2u) ? GattUuid::From16(ReadLe16(e.value)) : GattUuid::From128(e.value);
    }
    if (prev_end != 0u && prev_end < 0xFFFFu && service_count_ < kGattMaxDiscoveredServices)
    {
        const u16 next_start = static_cast<u16>(prev_end + 1u);
        u8 req_pdu[16];
        u32 rlen = 0u;
        const AttReadByGroupTypeReq req{next_start, 0xFFFFu, GattUuid::From16(kGattUuidPrimaryService)};
        if (AttEncodeReadByGroupTypeReq(req, req_pdu, sizeof(req_pdu), &rlen))
        {
            last_req_start_handle_ = next_start;
            return SendPdu(req_pdu, rlen);
        }
    }
    cursor_service_ = 0u;
    next_discover_handle_ = (service_count_ > 0u) ? services_[0].start_handle : 0xFFFFu;
    return AdvanceToNextServiceChars();
}

GATT_NOINLINE bool GattClientSession::HandleCharacteristicsRsp(const u8* pdu, u32 pdu_len)
{
    if (cursor_service_ >= service_count_)
    {
        state_ = GattClientState::Error;
        return false;
    }
    AttReadByTypeRsp rsp{};
    if (!AttDecodeReadByTypeRsp(pdu, pdu_len, &rsp))
    {
        state_ = GattClientState::Error;
        return false;
    }
    const u16 svc_end = services_[cursor_service_].end_handle;
    u16 prev_decl = 0u;
    for (u32 i = 0; i < rsp.count; ++i)
    {
        const auto& e = rsp.entries[i];
        if (e.attr_handle < last_req_start_handle_ || e.attr_handle > svc_end || (i > 0u && e.attr_handle <= prev_decl))
        {
            state_ = GattClientState::Error;
            return false;
        }
        prev_decl = e.attr_handle;
        // Characteristic declaration: [0]=props, [1..2]=val_handle, [3..]=UUID (2B or 16B).
        if (e.value_len != 5u && e.value_len != 19u)
        {
            state_ = GattClientState::Error;
            return false;
        }
        const u16 val_handle = ReadLe16(e.value + 1);
        if (val_handle == 0u)
        {
            state_ = GattClientState::Error;
            return false;
        }
        if (char_count_ >= kGattMaxDiscoveredChars)
            continue;
        auto& c = chars_[char_count_++];
        c = {};
        c.decl_handle = e.attr_handle;
        c.properties = e.value[0];
        c.value_handle = val_handle;
        c.service_index = static_cast<u8>(cursor_service_);
        c.uuid = (e.value_len == 5u) ? GattUuid::From16(ReadLe16(e.value + 3)) : GattUuid::From128(e.value + 3);
    }
    if (char_count_ >= kGattMaxDiscoveredChars)
    {
        cursor_service_ = service_count_;
        return AdvanceToNextServiceChars();
    }
    if (prev_decl != 0u && prev_decl < svc_end)
    {
        next_discover_handle_ = static_cast<u16>(prev_decl + 1u);
    }
    else
    {
        ++cursor_service_;
        if (cursor_service_ < service_count_)
            next_discover_handle_ = services_[cursor_service_].start_handle;
    }
    return AdvanceToNextServiceChars();
}

GATT_NOINLINE bool GattClientSession::HandleDescriptorsRsp(const u8* pdu, u32 pdu_len)
{
    if (cursor_char_ >= char_count_)
    {
        state_ = GattClientState::Error;
        return false;
    }
    AttFindInfoRsp rsp{};
    if (!AttDecodeFindInfoRsp(pdu, pdu_len, &rsp))
    {
        state_ = GattClientState::Error;
        return false;
    }
    const u16 ch_end = chars_[cursor_char_].end_handle;
    u16 prev_h = 0u;
    for (u32 i = 0; i < rsp.count; ++i)
    {
        const u16 h = rsp.entries[i].handle;
        if (h < last_req_start_handle_ || h > ch_end || (i > 0u && h <= prev_h))
        {
            state_ = GattClientState::Error;
            return false;
        }
        prev_h = h;
        if (rsp.entries[i].uuid.Is16(kGattUuidCccd))
            chars_[cursor_char_].cccd_handle = h;
        else if (rsp.entries[i].uuid.Is16(kGattUuidReportRef))
            chars_[cursor_char_].report_ref_handle = h;
    }
    const auto& cur = chars_[cursor_char_];
    const bool need_more = cur.cccd_handle == 0u || (IsHidReportChar(cur) && cur.report_ref_handle == 0u);
    if (need_more && prev_h != 0u && prev_h < ch_end)
    {
        const u16 next_h = static_cast<u16>(prev_h + 1u);
        u8 req_pdu[8];
        u32 rlen = 0u;
        if (AttEncodeFindInfoReq(next_h, ch_end, req_pdu, sizeof(req_pdu), &rlen))
        {
            last_req_start_handle_ = next_h;
            return SendPdu(req_pdu, rlen);
        }
    }
    ++cursor_char_;
    return AdvanceToNextCharDescriptors();
}

bool GattClientSession::HandleAttPdu(const u8* pdu, u32 pdu_len)
{
    if (pdu == nullptr || pdu_len == 0u)
        return false;

    const u8 op = pdu[0];

    // Asynchronous server-pushed Notifications & Indications can arrive in any state.
    if (op == kAttOpHandleValueNtf || op == kAttOpHandleValueInd)
    {
        AttHandleValue hv{};
        const bool ok = (op == kAttOpHandleValueNtf) ? AttDecodeHandleValueNtf(pdu, pdu_len, &hv)
                                                     : AttDecodeHandleValueInd(pdu, pdu_len, &hv);
        if (!ok)
            return false;
        if (op == kAttOpHandleValueInd)
        {
            u8 cfm[2];
            u32 clen = 0u;
            if (AttEncodeHandleValueCfm(cfm, sizeof(cfm), &clen))
                (void)SendPdu(cfm, clen);
        }
        if (battery_value_handle_ != 0u && hv.handle == battery_value_handle_ && hv.value_len >= 1u &&
            hv.value[0] <= 100u)
        {
            has_battery_level_ = true;
            battery_level_ = hv.value[0];
            (void)BtHidUpdateBatteryLevel(acl_handle_, battery_level_);
        }
        if (hid_auto_bound_ && (hv.handle == hid_bound_handle_ || (hid_map_bound_ && IsHidInputHandle(hv.handle))))
            (void)BtHidDeliverAttSdu(acl_handle_, pdu, pdu_len, /*emit_confirm=*/false);
        return true;
    }

    switch (state_)
    {
    case GattClientState::ExchangeMtu:
    {
        if (op == kAttOpExchangeMtuRsp)
        {
            u16 srv_mtu = 0u;
            if (!AttDecodeExchangeMtuRsp(pdu, pdu_len, &srv_mtu))
                return false;
            if (srv_mtu < mtu_)
                mtu_ = srv_mtu;
        }
        else if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            mtu_ = kAttDefaultMtu;
        }
        else
        {
            return false;
        }

        // Start Primary Service discovery (0x0001..0xFFFF, UUID 0x2800).
        u8 req_pdu[16];
        u32 rlen = 0u;
        const AttReadByGroupTypeReq req{0x0001u, 0xFFFFu, GattUuid::From16(kGattUuidPrimaryService)};
        if (!AttEncodeReadByGroupTypeReq(req, req_pdu, sizeof(req_pdu), &rlen))
        {
            state_ = GattClientState::Error;
            return false;
        }
        last_req_start_handle_ = 0x0001u;
        state_ = GattClientState::DiscoverPrimaryServices;
        return SendPdu(req_pdu, rlen);
    }

    case GattClientState::DiscoverPrimaryServices:
    {
        if (op == kAttOpReadByGroupTypeRsp)
            return HandlePrimaryServicesRsp(pdu, pdu_len);
        if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            if (err.error_code == kAttErrAttributeNotFound)
            {
                cursor_service_ = 0u;
                next_discover_handle_ = (service_count_ > 0u) ? services_[0].start_handle : 0xFFFFu;
                return AdvanceToNextServiceChars();
            }
            state_ = GattClientState::Error;
            return false;
        }
        return false;
    }

    case GattClientState::DiscoverCharacteristics:
    {
        if (op == kAttOpReadByTypeRsp)
            return HandleCharacteristicsRsp(pdu, pdu_len);
        if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            if (err.error_code == kAttErrAttributeNotFound)
            {
                ++cursor_service_;
                if (cursor_service_ < service_count_)
                    next_discover_handle_ = services_[cursor_service_].start_handle;
                return AdvanceToNextServiceChars();
            }
            state_ = GattClientState::Error;
            return false;
        }
        return false;
    }

    case GattClientState::DiscoverDescriptors:
    {
        if (op == kAttOpFindInfoRsp)
            return HandleDescriptorsRsp(pdu, pdu_len);
        if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            if (err.error_code == kAttErrAttributeNotFound)
            {
                ++cursor_char_;
                return AdvanceToNextCharDescriptors();
            }
            state_ = GattClientState::Error;
            return false;
        }
        return false;
    }

    case GattClientState::ReadReportRefs:
    {
        if (cursor_char_ >= char_count_)
        {
            state_ = GattClientState::Error;
            return false;
        }
        if (op == kAttOpReadRsp)
        {
            const u8* val = nullptr;
            u16 vlen = 0u;
            if (!AttDecodeReadRsp(pdu, pdu_len, &val, &vlen))
                return false;
            // Report Reference value: {Report ID, Report Type}.
            if (vlen >= 2u && val != nullptr && val[1] >= kGattHidReportInput && val[1] <= kGattHidReportFeature)
            {
                chars_[cursor_char_].has_report_ref = true;
                chars_[cursor_char_].report_id = val[0];
                chars_[cursor_char_].report_type = val[1];
            }
        }
        else if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
        }
        else
        {
            return false;
        }
        ++cursor_char_;
        return AdvanceToNextReportRef();
    }

    case GattClientState::ReadReportMap:
    {
        const u8* val = nullptr;
        u16 vlen = 0u;
        int r = -1;
        if (op == kAttOpReadRsp && long_len_ == 0u && AttDecodeReadRsp(pdu, pdu_len, &val, &vlen))
            r = ContinueLongRead(val, vlen);
        else if (op == kAttOpReadBlobRsp && AttDecodeReadBlobRsp(pdu, pdu_len, &val, &vlen))
            r = ContinueLongRead(val, vlen);
        else if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            const bool end_of_value =
                err.req_opcode == kAttOpReadBlobReq &&
                (err.error_code == kAttErrAttributeNotLong || err.error_code == kAttErrInvalidOffset);
            if (!end_of_value)
                long_len_ = 0u; // unreadable map: boot fast path only
            r = 0;
        }
        else
        {
            return false;
        }
        if (r == 1)
            return true;
        if (r == 0 && long_len_ > 0u)
        {
            CopyMem(report_map_, long_buf_, long_len_);
            report_map_len_ = long_len_;
        }
        else
        {
            report_map_len_ = 0u;
        }
        cursor_char_ = 0u;
        return AdvanceToNextCccdSubscribe();
    }

    case GattClientState::Ready:
        return HandleReadyPdu(pdu, pdu_len);

    case GattClientState::SubscribeCccds:
    {
        if (op == kAttOpWriteRsp)
        {
            if (!AttDecodeWriteRsp(pdu, pdu_len))
                return false;
            return AdvanceToNextCccdSubscribe();
        }
        if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            // Non-fatal: keep subscribing any remaining CCCDs.
            return AdvanceToNextCccdSubscribe();
        }
        return false;
    }

    case GattClientState::ReadBattery:
    {
        if (op == kAttOpReadRsp)
        {
            const u8* val = nullptr;
            u16 vlen = 0u;
            if (!AttDecodeReadRsp(pdu, pdu_len, &val, &vlen))
                return false;
            if (vlen >= 1u && val != nullptr && val[0] <= 100u)
            {
                has_battery_level_ = true;
                battery_level_ = val[0];
            }
            return FinishDiscovery();
        }
        if (op == kAttOpErrorRsp)
        {
            AttErrorRsp err{};
            if (!AttDecodeErrorRsp(pdu, pdu_len, &err))
                return false;
            return FinishDiscovery();
        }
        return false;
    }

    default:
        return false;
    }
}

} // namespace duetos::net::bluetooth
