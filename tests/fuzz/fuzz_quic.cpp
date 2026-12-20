// DuetOS - QUIC v1 / HTTP/3 / QPACK wire-codec fuzz harness.
//
// kernel/net/quic.cpp decodes bytes a remote QUIC peer controls: long and
// short headers, varints, the RFC 9000 19 frames it supports, transport
// parameters, HTTP/3 frames + SETTINGS, QPACK static indexed field lines
// and RFC 9001 Initial packet protection. No production path feeds
// network bytes to it yet (net_adv_selftest and host tests only); this
// harness lands first.
//
// Input byte 0 selects the entry point (mode = b % 6, knobs = b / 6):
//   0  long header (bit 7 set): QuicParseLongHeader -> Length/token checks
//      -> QuicDeriveInitialSecrets(header DCID) -> QuicUnprotectInitialPacket
//      (knob bit0: server keys) -> frames on success.
//      short header (bit 7 clear): QuicParseShortHeader, DCID len = knobs % 21.
//   1  QuicDecodeFrame loop     2  QuicDecodeTransportParams
//   3  H3DecodeFrame loop + H3DecodeSettings
//   4  QpackDecodeStaticIndexedField loop + QpackStaticTableLookup
//   5  QuicDecodeVarInt round trip + QuicDecodePacketNumber
//
// Every (pointer, length) a decoder returns must lie inside the bytes it
// consumed and is read byte by byte; inputs are exact-size heap copies so
// a 1-byte over-read hits the ASan redzone.
// Seeds: seeds/gen_quic_seeds.py. Mutation proof: drop the
// `payload_len > len - off` rejection in QuicParseLongHeader -> trap.

#include "fuzz_input.h"

#include "net/quic.h"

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
    const u8 mode = static_cast<u8>(data[0] % 6u);
    const u8 knobs = static_cast<u8>(data[0] / 6u);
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
    default:
        FuzzVarIntAndPn(p, n);
        break;
    }
    return 0;
}
