// DuetOS - QUIC v1 / HTTP/3 / QPACK wire-codec fuzz harness.
//
// kernel/net/quic.cpp decodes bytes a remote QUIC peer controls: long and
// short headers, varints, the RFC 9000 19 frames it supports, transport
// parameters, HTTP/3 frames + SETTINGS, QPACK static indexed field lines
// and RFC 9001 packet protection. DNS over QUIC (kernel/net/doq.cpp) feeds
// it every datagram the resolver's peer, or anyone who can spoof it, sends.
//
// Input byte 0 selects the entry point (mode = b % 8, knobs = b / 8):
//   0  long header (bit 7 set): QuicParseLongHeader -> Length/token checks
//      -> QuicDeriveInitialSecrets(header DCID) -> QuicUnprotectInitialPacket
//      (knob bit0: server keys) -> frames on success.
//      short header (bit 7 clear): QuicParseShortHeader, DCID len = knobs % 21.
//   1  QuicDecodeFrame loop     2  QuicDecodeTransportParams
//   3  H3DecodeFrame loop + H3DecodeSettings
//   4  QpackDecodeStaticIndexedField loop + QpackStaticTableLookup
//   5  QuicDecodeVarInt round trip + QuicDecodePacketNumber
//   6  a packet as it is, under fixed keys: [dcid length][u16 largest
//      packet number][packet]. knobs % 3: 0 Handshake, 1 short, 2 Initial.
//   7  a packet the harness protects first, so that the code behind the AEAD
//      tag runs: [shape][dcid length][scid length][delta][u64 packet number]
//      [u16 position][mask][frames]; kind = knobs % 3 as in mode 6.
//      shape: bits 0-1 packet number length - 1, bits 2-3 reserved bits,
//      bit 4 key phase, bit 5 spin. mask != 0 flips bits of the finished
//      packet at `position`; such a packet must be refused.
//
// Every (pointer, length) a decoder returns must lie inside the bytes it
// consumed and is read byte by byte; inputs are exact-size heap copies so
// a 1-byte over-read hits the ASan redzone.
// Seeds: seeds/gen_quic_seeds.py. Mutation proof: drop the
// `payload_len > len - off` rejection in QuicParseLongHeader -> trap.

#include "fuzz_input.h"

#include "crypto/aes_gcm.h"
#include "net/quic.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

using namespace duetos;
using namespace duetos::net::quic;

namespace
{

void TouchSpan(const u8* p, usize n, const u8* base, usize base_len)
{
    if (n == 0)
        return;
    FUZZ_ASSERT(p != nullptr && p >= base && n <= base_len && static_cast<usize>(p - base) <= base_len - n);
    fuzzin::Touch(p, n);
}

void TouchCString(const char* s)
{
    FUZZ_ASSERT(s != nullptr);
    fuzzin::Touch(s, std::strlen(s));
}

void FuzzFrames(const u8* d, usize n)
{
    usize off = 0;
    while (off < n)
    {
        QuicFrame f{};
        usize used = 0;
        if (!QuicDecodeFrame(d + off, n - off, &f, &used))
            return;
        FUZZ_ASSERT(used > 0 && used <= n - off);
        FUZZ_ASSERT(f.ack_range_count <= kQuicMaxAckRanges);
        TouchSpan(f.data, f.data_len, d + off, used);
        TouchSpan(f.reason, f.reason_len, d + off, used);
        off += used;
    }
}

void FuzzInitial(const u8* d, usize n, u8 knobs)
{
    if (n != 0 && (d[0] & 0x80u) == 0)
    {
        // 1-RTT short header: the DCID length is connection state, not wire.
        QuicShortHeader sh{};
        usize sh_len = 0;
        if (QuicParseShortHeader(d, n, static_cast<u8>(knobs % (kQuicMaxCidLen + 1u)), &sh, &sh_len))
            FUZZ_ASSERT(sh_len <= n && sh.dcid.len <= kQuicMaxCidLen && sh.pn_offset <= n);
        return;
    }
    QuicLongHeader h{};
    usize header_len = 0;
    if (!QuicParseLongHeader(d, n, &h, &header_len))
        return;
    FUZZ_ASSERT(header_len <= n);
    FUZZ_ASSERT(h.dcid.len <= kQuicMaxCidLen && h.scid.len <= kQuicMaxCidLen);
    FUZZ_ASSERT(h.token_len <= kQuicMaxTokenLen);
    // Length of Initial / 0-RTT / Handshake must fit after the header:
    // exactly what the `payload_len > len - off` rejection enforces.
    if (h.type == QuicPacketType::Initial || h.type == QuicPacketType::ZeroRtt || h.type == QuicPacketType::Handshake)
    {
        FUZZ_ASSERT(h.payload_length <= n - header_len);
        FUZZ_ASSERT(h.pn_offset == header_len);
    }

    QuicInitialSecrets secrets{};
    if (!QuicDeriveInitialSecrets(h.dcid.bytes, h.dcid.len, &secrets))
        return;
    const QuicPacketKeys& keys = (knobs & 1u) != 0 ? secrets.server : secrets.client;
    std::vector<u8> plain(n == 0 ? 1 : n);
    usize plain_len = 0;
    u64 pn = 0;
    QuicLongHeader out_h{};
    if (QuicUnprotectInitialPacket(keys, d, n, /*largest_pn=*/0, &out_h, &pn, plain.data(), plain.size(), &plain_len))
    {
        FUZZ_ASSERT(plain_len <= plain.size());
        FuzzFrames(plain.data(), plain_len);
    }
}

// Fixed keys of modes 6 and 7; the seed generator repeats them.
constexpr QuicPacketKeys MakeKeys()
{
    QuicPacketKeys k{};
    for (u8 i = 0; i < kQuicKeyLen; ++i)
        k.key[i] = static_cast<u8>(0x10 + i);
    for (u8 i = 0; i < kQuicIvLen; ++i)
        k.iv[i] = static_cast<u8>(0x30 + i);
    for (u8 i = 0; i < kQuicHpLen; ++i)
        k.hp[i] = static_cast<u8>(0x50 + i);
    return k;
}
constexpr QuicPacketKeys kKeys = MakeKeys();

enum class Kind : u8
{
    Handshake,
    Short,
    Initial
};

struct Opened
{
    bool ok = false;
    bool violation = false;
    u64 pn = 0;
    QuicLongHeader lh{};
    QuicShortHeader sh{};
    std::vector<u8> plain; // cut to the reported length when ok
};

Opened Open(Kind kind, u8 dcid_len, const std::vector<u8>& pkt, u64 largest, usize cap)
{
    Opened o;
    o.plain.assign(cap == 0 ? 1 : cap, 0xA5);
    usize len = 0;
    if (kind == Kind::Short)
        o.ok = QuicUnprotectShortPacket(kKeys, dcid_len, pkt.data(), pkt.size(), largest, &o.sh, &o.pn, o.plain.data(),
                                        cap, &len, &o.violation);
    else
        o.ok = (kind == Kind::Handshake ? QuicUnprotectHandshakePacket : QuicUnprotectInitialPacket)(
            kKeys, pkt.data(), pkt.size(), largest, &o.lh, &o.pn, o.plain.data(), cap, &len, &o.violation);
    FUZZ_ASSERT(!(o.ok && o.violation));
    if (o.ok)
    {
        FUZZ_ASSERT(len <= cap && len <= pkt.size());
        o.plain.resize(len);
        o.plain.shrink_to_fit(); // the frame decoder must not see spare capacity
    }
    return o;
}

void FuzzUnprotectRaw(fuzzin::Cursor c, Kind kind)
{
    const u8 dcid_len = c.U8();
    const u64 largest = c.U16();
    const std::vector<u8> pkt(c.p, c.p + c.n);
    const Opened o = Open(kind, dcid_len, pkt, largest, pkt.size());
    if (!o.ok)
        return;
    if (kind == Kind::Short)
        FUZZ_ASSERT(o.sh.dcid.len == dcid_len && dcid_len <= kQuicMaxCidLen);
    else
        FUZZ_ASSERT(o.lh.type == (kind == Kind::Handshake ? QuicPacketType::Handshake : QuicPacketType::Initial));
    FuzzFrames(o.plain.data(), o.plain.size());
}

// The builders never set the reserved bits, so a peer that does has to be
// played here: open the header again, set them, and seal under the new AAD.
void SetReservedBits(std::vector<u8>& pkt, usize pn_offset, u64 pn, u8 bits, const std::vector<u8>& plain)
{
    u8 pn_len = 0;
    u32 truncated = 0;
    FUZZ_ASSERT(QuicUnprotectHeader(kKeys, pkt.data(), pkt.size(), pn_offset, &pn_len, &truncated));
    FUZZ_ASSERT(truncated == static_cast<u32>(pn & (0xFFFFFFFFull >> (32u - 8u * pn_len))));
    pkt[0] = static_cast<u8>(pkt[0] | bits);
    u8 nonce[kQuicIvLen];
    std::memcpy(nonce, kKeys.iv, sizeof nonce);
    for (u32 i = 0; i < 8; ++i)
        nonce[kQuicIvLen - 1 - i] = static_cast<u8>(nonce[kQuicIvLen - 1 - i] ^ (pn >> (8 * i)));
    const usize aad = pn_offset + pn_len;
    FUZZ_ASSERT(crypto::AesGcm128Encrypt(kKeys.key, nonce, pkt.data(), static_cast<u32>(aad), plain.data(),
                                         static_cast<u32>(plain.size()), pkt.data() + aad,
                                         pkt.data() + aad + plain.size()));
    FUZZ_ASSERT(QuicProtectHeader(kKeys, pkt.data(), pkt.size(), pn_offset));
}

void FuzzUnprotectSealed(fuzzin::Cursor c, Kind kind)
{
    const u8 shape = c.U8();
    const auto cid = [](u8 len, u8 first)
    {
        QuicConnectionId id{};
        id.len = static_cast<u8>(len % (kQuicMaxCidLen + 1u));
        for (u8 i = 0; i < id.len; ++i)
            id.bytes[i] = static_cast<u8>(first + i);
        return id;
    };
    const QuicConnectionId dcid = cid(c.U8(), 0xD0);
    const QuicConnectionId scid = cid(c.U8(), 0x50);
    const u64 delta = c.U8() & 0x7Fu; // inside the window of a 1-byte packet number
    u64 pn = 0;
    for (u32 i = 0; i < 4; ++i)
        pn |= static_cast<u64>(c.U16()) << (16 * i);
    pn &= kQuicMaxVarInt;
    const u64 largest = pn >= delta ? pn - delta : 0;
    const usize position = c.U16();
    const u8 mask = c.U8();
    const std::vector<u8> plain(c.p, c.p + c.n);
    const u8 pn_len = static_cast<u8>((shape & 3u) + 1u);

    std::vector<u8> pkt(plain.size() + 96);
    usize len = 0;
    usize pn_offset = 0;
    bool sealed = false;
    if (kind == Kind::Short)
    {
        QuicShortHeader h{};
        h.dcid = dcid;
        h.key_phase = (shape & 16u) != 0;
        h.spin_bit = (shape & 32u) != 0;
        pn_offset = 1u + dcid.len;
        sealed = QuicProtectShortPacket(kKeys, h, pn, pn_len, plain.data(), plain.size(), pkt.data(), pkt.size(), &len);
    }
    else
    {
        QuicLongHeader h{};
        h.type = kind == Kind::Handshake ? QuicPacketType::Handshake : QuicPacketType::Initial;
        h.dcid = dcid;
        h.scid = scid;
        sealed = (kind == Kind::Handshake ? QuicProtectHandshakePacket : QuicProtectInitialPacket)(
            kKeys, h, pn, pn_len, plain.data(), plain.size(), pkt.data(), pkt.size(), &len);
        if (sealed)
            pn_offset = len - pn_len - plain.size() - kQuicAeadTagLen;
    }
    // Refused only when there is too little to take the header sample from.
    FUZZ_ASSERT(sealed == (pn_len + plain.size() >= 4));
    if (!sealed)
        return;
    pkt.resize(len);
    pkt.shrink_to_fit();
    const u8 reserved = static_cast<u8>(((shape >> 2) & 3u) << (kind == Kind::Short ? 3 : 2));
    if (reserved != 0)
        SetReservedBits(pkt, pn_offset, pn, reserved, plain);
    pkt[position % len] = static_cast<u8>(pkt[position % len] ^ mask);

    const Opened o = Open(kind, dcid.len, pkt, largest, plain.size());
    if (mask != 0)
    {
        FUZZ_ASSERT(!o.ok && !o.violation);
        return;
    }
    if (reserved != 0)
    {
        // Authentic, but a protocol violation: reported, and nothing handed out.
        FUZZ_ASSERT(!o.ok && o.violation);
        FUZZ_ASSERT(std::all_of(o.plain.begin(), o.plain.begin() + static_cast<std::ptrdiff_t>(plain.size()),
                                [](u8 b) { return b == 0; }));
        return;
    }
    FUZZ_ASSERT(o.ok && o.pn == pn && o.plain == plain);
    const QuicConnectionId& got = kind == Kind::Short ? o.sh.dcid : o.lh.dcid;
    FUZZ_ASSERT(got.len == dcid.len && std::memcmp(got.bytes, dcid.bytes, dcid.len) == 0);
    if (kind == Kind::Short)
        FUZZ_ASSERT(o.sh.key_phase == ((shape & 16u) != 0) && o.sh.pn_len == pn_len);
    FuzzFrames(o.plain.data(), o.plain.size());
}

void FuzzTransportParams(const u8* d, usize n)
{
    QuicTransportParams tp{};
    if (QuicDecodeTransportParams(d, n, &tp))
    {
        // Re-encoding what we decoded must not overflow its buffer.
        u8 enc[1024];
        usize w = 0;
        if (QuicEncodeTransportParams(tp, enc, sizeof enc, &w))
            FUZZ_ASSERT(w <= sizeof enc);
    }
}

void FuzzH3(const u8* d, usize n)
{
    usize off = 0;
    while (off < n)
    {
        H3Frame f{};
        usize used = 0;
        if (!H3DecodeFrame(d + off, n - off, &f, &used))
            break;
        FUZZ_ASSERT(used > 0 && used <= n - off);
        FUZZ_ASSERT(f.length <= used);
        TouchSpan(f.payload, static_cast<usize>(f.length), d + off, used);
        if (f.type == kH3FrameSettings)
        {
            H3Settings s{};
            if (H3DecodeSettings(f.payload, static_cast<usize>(f.length), &s))
                FUZZ_ASSERT(s.count <= kH3MaxSettings);
        }
        off += used;
    }
    H3Settings raw{};
    if (H3DecodeSettings(d, n, &raw))
        FUZZ_ASSERT(raw.count <= kH3MaxSettings);
}

void FuzzQpack(const u8* d, usize n)
{
    usize off = 0;
    while (off < n)
    {
        u32 index = 0;
        usize used = 0;
        if (!QpackDecodeStaticIndexedField(d + off, n - off, &index, &used))
            break;
        FUZZ_ASSERT(used > 0 && used <= n - off);
        QpackHeaderEntry e{};
        if (QpackStaticTableLookup(index, &e))
        {
            TouchCString(e.name);
            TouchCString(e.value);
        }
        off += used;
    }
    if (n >= 2)
    {
        QpackHeaderEntry e{};
        if (QpackStaticTableLookup((static_cast<u32>(d[0]) << 8) | d[1], &e))
        {
            TouchCString(e.name);
            TouchCString(e.value);
        }
    }
}

void FuzzVarIntAndPn(const u8* d, usize n)
{
    u64 v = 0;
    usize used = 0;
    if (QuicDecodeVarInt(d, n, &v, &used))
    {
        FUZZ_ASSERT(used >= 1 && used <= 8 && used <= n && v <= kQuicMaxVarInt);
        u8 enc[8] = {};
        usize w = 0;
        FUZZ_ASSERT(QuicEncodeVarInt(v, enc, sizeof(enc), &w));
        FUZZ_ASSERT(w == QuicVarIntEncodedLen(v) && w <= used);
        u64 v2 = 0;
        usize used2 = 0;
        FUZZ_ASSERT(QuicDecodeVarInt(enc, w, &v2, &used2) && v2 == v && used2 == w);
    }
    if (n >= 13)
    {
        u64 largest = 0;
        for (usize i = 0; i < 8; ++i)
            largest = (largest << 8) | d[i];
        largest &= kQuicMaxVarInt;
        const u32 truncated =
            (static_cast<u32>(d[8]) << 24) | (static_cast<u32>(d[9]) << 16) | (static_cast<u32>(d[10]) << 8) | d[11];
        static constexpr u8 kBits[4] = {8, 16, 24, 32};
        (void)QuicDecodePacketNumber(largest, truncated, kBits[d[12] & 3u]);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1 || size > 4096)
        return 0;
    const u8 mode = static_cast<u8>(data[0] % 8u);
    const u8 knobs = static_cast<u8>(data[0] / 8u);
    // Exact-size heap copy so a 1-byte over-read hits the ASan redzone.
    std::vector<u8> body(data + 1, data + size);
    const u8* p = body.empty() ? nullptr : body.data();
    const usize n = body.size();
    switch (mode)
    {
    case 0:
        FuzzInitial(p, n, knobs);
        break;
    case 1:
        FuzzFrames(p, n);
        break;
    case 2:
        FuzzTransportParams(p, n);
        break;
    case 3:
        FuzzH3(p, n);
        break;
    case 4:
        FuzzQpack(p, n);
        break;
    case 5:
        FuzzVarIntAndPn(p, n);
        break;
    case 6:
        FuzzUnprotectRaw(fuzzin::Cursor{p, n}, static_cast<Kind>(knobs % 3u));
        break;
    default:
        FuzzUnprotectSealed(fuzzin::Cursor{p, n}, static_cast<Kind>(knobs % 3u));
        break;
    }
    return 0;
}
