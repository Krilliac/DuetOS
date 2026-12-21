// QUIC v1 wire codec and RFC 9001 Initial / Handshake / 1-RTT packet protection,
// consumed by DNS-over-QUIC (kernel/net/doq.{h,cpp} behind kernel/net/name_resolver_kernel.cpp).
// GAP: single-query client scope only — no 0-RTT early data, Retry token handling, key-phase
// rotation, connection migration, congestion control, or server-side QUIC listener.

#include "net/quic.h"

#include "crypto/aes.h"
#include "crypto/aes_gcm.h"
#include "crypto/hkdf.h"
#include "crypto/wipe.h"

namespace duetos::net::quic
{

namespace
{

inline u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

inline void StoreBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

inline void CopyMem(u8* dst, const u8* src, usize n)
{
    for (usize i = 0; i < n; ++i)
        dst[i] = src[i];
}

inline void ZeroMem(u8* dst, usize n)
{
    for (usize i = 0; i < n; ++i)
        dst[i] = 0;
}

inline void BuildAeadNonce(const u8 iv[kQuicIvLen], u64 packet_number, u8 out_nonce[kQuicIvLen])
{
    for (u32 i = 0; i < kQuicIvLen; ++i)
        out_nonce[i] = iv[i];
    // RFC 9001 §5.3: left-pad 64-bit big-endian packet_number with zeros to 12 bytes, then XOR.
    for (u32 i = 0; i < 8u; ++i)
    {
        const u32 shift = (7u - i) * 8u;
        out_nonce[4u + i] = static_cast<u8>(out_nonce[4u + i] ^ static_cast<u8>((packet_number >> shift) & 0xFFu));
    }
}

inline bool EncodeVarIntParam(u64 id, u64 val, u8* out, usize cap, usize* off)
{
    const usize vlen = QuicVarIntEncodedLen(val);
    if (vlen == 0)
        return false;
    usize w = 0;
    if (!QuicEncodeVarInt(id, out + *off, cap - *off, &w))
        return false;
    *off += w;
    if (!QuicEncodeVarInt(static_cast<u64>(vlen), out + *off, cap - *off, &w))
        return false;
    *off += w;
    if (!QuicEncodeVarInt(val, out + *off, cap - *off, &w))
        return false;
    *off += w;
    return true;
}

inline bool EncodeBytesParam(u64 id, const u8* bytes, usize blen, u8* out, usize cap, usize* off)
{
    usize w = 0;
    if (!QuicEncodeVarInt(id, out + *off, cap - *off, &w))
        return false;
    *off += w;
    if (!QuicEncodeVarInt(static_cast<u64>(blen), out + *off, cap - *off, &w))
        return false;
    *off += w;
    if (blen > cap - *off)
        return false;
    if (blen > 0)
        CopyMem(out + *off, bytes, blen);
    *off += blen;
    return true;
}

inline bool DecodeExactVarIntValue(const u8* buf, usize len, u64* out_val)
{
    usize consumed = 0;
    if (!QuicDecodeVarInt(buf, len, out_val, &consumed))
        return false;
    return consumed == len;
}

// RFC 9204 Appendix A — Complete QPACK Static Table (99 entries).
constexpr QpackHeaderEntry kQpackStaticTable[99] = {
    {":authority", ""},                                                                   // 0
    {":path", "/"},                                                                       // 1
    {"age", "0"},                                                                         // 2
    {"content-disposition", ""},                                                          // 3
    {"content-length", "0"},                                                              // 4
    {"cookie", ""},                                                                       // 5
    {"date", ""},                                                                         // 6
    {"etag", ""},                                                                         // 7
    {"if-modified-since", ""},                                                            // 8
    {"if-none-match", ""},                                                                // 9
    {"last-modified", ""},                                                                // 10
    {"link", ""},                                                                         // 11
    {"location", ""},                                                                     // 12
    {"referer", ""},                                                                      // 13
    {"set-cookie", ""},                                                                   // 14
    {":method", "CONNECT"},                                                               // 15
    {":method", "DELETE"},                                                                // 16
    {":method", "GET"},                                                                   // 17
    {":method", "HEAD"},                                                                  // 18
    {":method", "OPTIONS"},                                                               // 19
    {":method", "POST"},                                                                  // 20
    {":method", "PUT"},                                                                   // 21
    {":scheme", "http"},                                                                  // 22
    {":scheme", "https"},                                                                 // 23
    {":status", "103"},                                                                   // 24
    {":status", "200"},                                                                   // 25
    {":status", "304"},                                                                   // 26
    {":status", "404"},                                                                   // 27
    {":status", "503"},                                                                   // 28
    {"accept", "*/*"},                                                                    // 29
    {"accept", "application/dns-message"},                                                // 30
    {"accept-encoding", "gzip, deflate, br"},                                             // 31
    {"accept-ranges", "bytes"},                                                           // 32
    {"access-control-allow-headers", "cache-control"},                                    // 33
    {"access-control-allow-headers", "content-type"},                                     // 34
    {"access-control-allow-origin", "*"},                                                 // 35
    {"cache-control", "max-age=0"},                                                       // 36
    {"cache-control", "max-age=2592000"},                                                 // 37
    {"cache-control", "max-age=604800"},                                                  // 38
    {"cache-control", "no-cache"},                                                        // 39
    {"cache-control", "no-store"},                                                        // 40
    {"cache-control", "public, max-age=31536000"},                                        // 41
    {"content-encoding", "br"},                                                           // 42
    {"content-encoding", "gzip"},                                                         // 43
    {"content-type", "application/dns-message"},                                          // 44
    {"content-type", "application/javascript"},                                           // 45
    {"content-type", "application/json"},                                                 // 46
    {"content-type", "application/x-www-form-urlencoded"},                                // 47
    {"content-type", "image/gif"},                                                        // 48
    {"content-type", "image/jpeg"},                                                       // 49
    {"content-type", "image/png"},                                                        // 50
    {"content-type", "text/css"},                                                         // 51
    {"content-type", "text/html; charset=utf-8"},                                         // 52
    {"content-type", "text/plain"},                                                       // 53
    {"content-type", "text/plain;charset=utf-8"},                                         // 54
    {"range", "bytes=0-"},                                                                // 55
    {"strict-transport-security", "max-age=31536000"},                                    // 56
    {"strict-transport-security", "max-age=31536000; includesubdomains"},                 // 57
    {"strict-transport-security", "max-age=31536000; includesubdomains; preload"},        // 58
    {"vary", "accept-encoding"},                                                          // 59
    {"vary", "origin"},                                                                   // 60
    {"x-content-type-options", "nosniff"},                                                // 61
    {"x-xss-protection", "1; mode=block"},                                                // 62
    {":status", "100"},                                                                   // 63
    {":status", "204"},                                                                   // 64
    {":status", "206"},                                                                   // 65
    {":status", "302"},                                                                   // 66
    {":status", "400"},                                                                   // 67
    {":status", "403"},                                                                   // 68
    {":status", "421"},                                                                   // 69
    {":status", "425"},                                                                   // 70
    {":status", "500"},                                                                   // 71
    {"accept-language", ""},                                                              // 72
    {"access-control-allow-credentials", "FALSE"},                                        // 73
    {"access-control-allow-credentials", "TRUE"},                                         // 74
    {"access-control-allow-headers", "*"},                                                // 75
    {"access-control-allow-methods", "get"},                                              // 76
    {"access-control-allow-methods", "get, post, options"},                               // 77
    {"access-control-allow-methods", "options"},                                          // 78
    {"access-control-expose-headers", "content-length"},                                  // 79
    {"access-control-request-headers", "content-type"},                                   // 80
    {"access-control-request-method", "get"},                                             // 81
    {"access-control-request-method", "post"},                                            // 82
    {"alt-svc", "clear"},                                                                 // 83
    {"authorization", ""},                                                                // 84
    {"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"}, // 85
    {"early-data", "1"},                                                                  // 86
    {"expect-ct", ""},                                                                    // 87
    {"forwarded", ""},                                                                    // 88
    {"if-range", ""},                                                                     // 89
    {"origin", ""},                                                                       // 90
    {"purpose", "prefetch"},                                                              // 91
    {"server", ""},                                                                       // 92
    {"timing-allow-origin", "*"},                                                         // 93
    {"upgrade-insecure-requests", "1"},                                                   // 94
    {"user-agent", ""},                                                                   // 95
    {"x-forwarded-for", ""},                                                              // 96
    {"x-frame-options", "deny"},                                                          // 97
    {"x-frame-options", "sameorigin"},                                                    // 98
};

} // namespace

// ---------------------------------------------------------------------------
// RFC 9000 §16 Variable-Length Integers
// ---------------------------------------------------------------------------

bool QuicDecodeVarInt(const u8* buf, usize len, u64* out_val, usize* out_consumed)
{
    if (buf == nullptr || out_val == nullptr || out_consumed == nullptr || len == 0)
        return false;

    const u8 prefix = static_cast<u8>(buf[0] >> 6);
    const usize encoded_len = static_cast<usize>(1u) << prefix; // 1, 2, 4, or 8
    if (len < encoded_len)
        return false;

    u64 val = static_cast<u64>(buf[0] & 0x3Fu);
    for (usize i = 1; i < encoded_len; ++i)
        val = (val << 8) | static_cast<u64>(buf[i]);

    *out_val = val;
    *out_consumed = encoded_len;
    return true;
}

bool QuicEncodeVarInt(u64 val, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr)
        return false;
    const usize needed = QuicVarIntEncodedLen(val);
    if (needed == 0 || cap < needed)
        return false;

    if (needed == 1u)
    {
        out[0] = static_cast<u8>(val & 0x3Fu);
    }
    else if (needed == 2u)
    {
        out[0] = static_cast<u8>(0x40u | ((val >> 8) & 0x3Fu));
        out[1] = static_cast<u8>(val & 0xFFu);
    }
    else if (needed == 4u)
    {
        out[0] = static_cast<u8>(0x80u | ((val >> 24) & 0x3Fu));
        out[1] = static_cast<u8>((val >> 16) & 0xFFu);
        out[2] = static_cast<u8>((val >> 8) & 0xFFu);
        out[3] = static_cast<u8>(val & 0xFFu);
    }
    else
    {
        out[0] = static_cast<u8>(0xC0u | ((val >> 56) & 0x3Fu));
        out[1] = static_cast<u8>((val >> 48) & 0xFFu);
        out[2] = static_cast<u8>((val >> 40) & 0xFFu);
        out[3] = static_cast<u8>((val >> 32) & 0xFFu);
        out[4] = static_cast<u8>((val >> 24) & 0xFFu);
        out[5] = static_cast<u8>((val >> 16) & 0xFFu);
        out[6] = static_cast<u8>((val >> 8) & 0xFFu);
        out[7] = static_cast<u8>(val & 0xFFu);
    }

    *out_written = needed;
    return true;
}

// ---------------------------------------------------------------------------
// RFC 9000 §17 Long & Short Headers
// ---------------------------------------------------------------------------

bool QuicParseLongHeader(const u8* buf, usize len, QuicLongHeader* out, usize* out_header_len)
{
    if (buf == nullptr || out == nullptr || out_header_len == nullptr || len < 7u)
        return false;

    const u8 first = buf[0];
    if ((first & 0x80u) == 0)
        return false; // Not a Long Header

    *out = QuicLongHeader{};
    out->first_byte = first;
    out->version = LoadBe32(buf + 1u);

    usize off = 5u;
    if (off >= len)
        return false;
    const u8 dcid_len = buf[off++];
    if (dcid_len > kQuicMaxCidLen || dcid_len > len - off)
        return false;
    out->dcid.len = dcid_len;
    if (dcid_len > 0)
        CopyMem(out->dcid.bytes, buf + off, dcid_len);
    off += dcid_len;

    if (off >= len)
        return false;
    const u8 scid_len = buf[off++];
    if (scid_len > kQuicMaxCidLen || scid_len > len - off)
        return false;
    out->scid.len = scid_len;
    if (scid_len > 0)
        CopyMem(out->scid.bytes, buf + off, scid_len);
    off += scid_len;

    // Version Negotiation packet (RFC 9000 §17.2.1): version == 0.
    if (out->version == kQuicVersionNegotiation)
    {
        const usize rem = len - off;
        if (rem < 4u || (rem % 4u) != 0)
            return false;
        const usize count = rem / 4u;
        if (count > kQuicMaxVnVersions)
            return false;
        out->type = QuicPacketType::VersionNegotiation;
        out->supported_version_count = static_cast<u32>(count);
        for (usize i = 0; i < count; ++i)
            out->supported_versions[i] = LoadBe32(buf + off + i * 4u);
        *out_header_len = len;
        return true;
    }

    // QUIC v1 Long Header requires Fixed Bit (0x40) == 1 (RFC 9000 §17.2).
    if ((first & 0x40u) == 0)
        return false;

    const u8 type_bits = static_cast<u8>((first >> 4) & 0x03u);
    out->pn_len = static_cast<u8>((first & 0x03u) + 1u);

    if (type_bits == 0u)
    {
        out->type = QuicPacketType::Initial;
        u64 token_len = 0;
        usize consumed = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &token_len, &consumed))
            return false;
        off += consumed;
        if (token_len > kQuicMaxTokenLen || token_len > len - off)
            return false;
        out->token_len = static_cast<u32>(token_len);
        if (token_len > 0)
            CopyMem(out->token, buf + off, static_cast<usize>(token_len));
        off += static_cast<usize>(token_len);

        u64 payload_len = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &payload_len, &consumed))
            return false;
        off += consumed;
        if (payload_len > len - off)
            return false;
        out->payload_length = payload_len;
        out->pn_offset = off;
        *out_header_len = off;
        return true;
    }

    if (type_bits == 1u || type_bits == 2u)
    {
        out->type = (type_bits == 1u) ? QuicPacketType::ZeroRtt : QuicPacketType::Handshake;
        u64 payload_len = 0;
        usize consumed = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &payload_len, &consumed))
            return false;
        off += consumed;
        if (payload_len > len - off)
            return false;
        out->payload_length = payload_len;
        out->pn_offset = off;
        *out_header_len = off;
        return true;
    }

    // Retry (type_bits == 3u, RFC 9000 §17.2.5)
    out->type = QuicPacketType::Retry;
    if (len - off < kQuicRetryIntegrityTagLen)
        return false;
    const usize retry_token_len = (len - off) - kQuicRetryIntegrityTagLen;
    if (retry_token_len > kQuicMaxTokenLen)
        return false;
    out->token_len = static_cast<u32>(retry_token_len);
    if (retry_token_len > 0)
        CopyMem(out->token, buf + off, retry_token_len);
    off += retry_token_len;
    CopyMem(out->retry_integrity_tag, buf + off, kQuicRetryIntegrityTagLen);
    *out_header_len = len;
    return true;
}

bool QuicBuildLongHeader(const QuicLongHeader& hdr, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr)
        return false;
    if (hdr.dcid.len > kQuicMaxCidLen || hdr.scid.len > kQuicMaxCidLen)
        return false;

    usize off = 0;
    if (hdr.type == QuicPacketType::VersionNegotiation)
    {
        if (hdr.supported_version_count == 0 || hdr.supported_version_count > kQuicMaxVnVersions)
            return false;
        const usize needed = 7u + hdr.dcid.len + hdr.scid.len + static_cast<usize>(hdr.supported_version_count) * 4u;
        if (cap < needed)
            return false;
        out[off++] = static_cast<u8>(0x80u | (hdr.first_byte & 0x7Fu));
        StoreBe32(out + off, kQuicVersionNegotiation);
        off += 4u;
        out[off++] = hdr.dcid.len;
        if (hdr.dcid.len > 0)
            CopyMem(out + off, hdr.dcid.bytes, hdr.dcid.len);
        off += hdr.dcid.len;
        out[off++] = hdr.scid.len;
        if (hdr.scid.len > 0)
            CopyMem(out + off, hdr.scid.bytes, hdr.scid.len);
        off += hdr.scid.len;
        for (u32 i = 0; i < hdr.supported_version_count; ++i)
        {
            StoreBe32(out + off, hdr.supported_versions[i]);
            off += 4u;
        }
        *out_written = off;
        return true;
    }

    if (hdr.version == kQuicVersionNegotiation)
        return false;

    u8 type_bits = 0;
    switch (hdr.type)
    {
    case QuicPacketType::Initial:
        type_bits = 0u;
        break;
    case QuicPacketType::ZeroRtt:
        type_bits = 1u;
        break;
    case QuicPacketType::Handshake:
        type_bits = 2u;
        break;
    case QuicPacketType::Retry:
        type_bits = 3u;
        break;
    default:
        return false;
    }

    if (cap < 7u + hdr.dcid.len + hdr.scid.len)
        return false;

    u8 first = static_cast<u8>(0xC0u | (static_cast<u32>(type_bits) << 4));
    if (hdr.type == QuicPacketType::Retry)
    {
        first = static_cast<u8>(first | (hdr.first_byte & 0x0Fu));
    }
    else
    {
        if (hdr.pn_len < 1u || hdr.pn_len > 4u)
            return false;
        first = static_cast<u8>(first | static_cast<u8>((hdr.pn_len - 1u) & 0x03u));
    }

    out[off++] = first;
    StoreBe32(out + off, hdr.version);
    off += 4u;
    out[off++] = hdr.dcid.len;
    if (hdr.dcid.len > 0)
        CopyMem(out + off, hdr.dcid.bytes, hdr.dcid.len);
    off += hdr.dcid.len;
    out[off++] = hdr.scid.len;
    if (hdr.scid.len > 0)
        CopyMem(out + off, hdr.scid.bytes, hdr.scid.len);
    off += hdr.scid.len;

    if (hdr.type == QuicPacketType::Initial)
    {
        if (hdr.token_len > kQuicMaxTokenLen)
            return false;
        usize w = 0;
        if (!QuicEncodeVarInt(hdr.token_len, out + off, cap - off, &w))
            return false;
        off += w;
        if (hdr.token_len > cap - off)
            return false;
        if (hdr.token_len > 0)
            CopyMem(out + off, hdr.token, hdr.token_len);
        off += hdr.token_len;
        if (!QuicEncodeVarInt(hdr.payload_length, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (hdr.type == QuicPacketType::ZeroRtt || hdr.type == QuicPacketType::Handshake)
    {
        usize w = 0;
        if (!QuicEncodeVarInt(hdr.payload_length, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    // Retry
    if (hdr.token_len > kQuicMaxTokenLen)
        return false;
    if (static_cast<usize>(hdr.token_len) + kQuicRetryIntegrityTagLen > cap - off)
        return false;
    if (hdr.token_len > 0)
        CopyMem(out + off, hdr.token, hdr.token_len);
    off += hdr.token_len;
    CopyMem(out + off, hdr.retry_integrity_tag, kQuicRetryIntegrityTagLen);
    off += kQuicRetryIntegrityTagLen;
    *out_written = off;
    return true;
}

bool QuicParseShortHeader(const u8* buf, usize len, u8 dcid_len, QuicShortHeader* out, usize* out_header_len)
{
    if (buf == nullptr || out == nullptr || out_header_len == nullptr)
        return false;
    if (dcid_len > kQuicMaxCidLen || len < static_cast<usize>(1u) + dcid_len)
        return false;

    const u8 first = buf[0];
    if ((first & 0x80u) != 0)
        return false; // Long Header bit set
    if ((first & 0x40u) == 0)
        return false; // Fixed Bit must be 1 (RFC 9000 §17.3.1)

    *out = QuicShortHeader{};
    out->first_byte = first;
    out->spin_bit = ((first & 0x20u) != 0);
    out->key_phase = ((first & 0x04u) != 0);
    out->pn_len = static_cast<u8>((first & 0x03u) + 1u);
    out->dcid.len = dcid_len;
    if (dcid_len > 0)
        CopyMem(out->dcid.bytes, buf + 1u, dcid_len);
    out->pn_offset = static_cast<usize>(1u) + dcid_len;
    *out_header_len = out->pn_offset;
    return true;
}

bool QuicBuildShortHeader(const QuicShortHeader& hdr, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr)
        return false;
    if (hdr.dcid.len > kQuicMaxCidLen || hdr.pn_len < 1u || hdr.pn_len > 4u)
        return false;
    const usize needed = static_cast<usize>(1u) + hdr.dcid.len;
    if (cap < needed)
        return false;

    u8 first = 0x40u; // Short Header (bit 7 = 0) + Fixed Bit (bit 6 = 1)
    if (hdr.spin_bit)
        first = static_cast<u8>(first | 0x20u);
    if (hdr.key_phase)
        first = static_cast<u8>(first | 0x04u);
    first = static_cast<u8>(first | static_cast<u8>((hdr.pn_len - 1u) & 0x03u));

    out[0] = first;
    if (hdr.dcid.len > 0)
        CopyMem(out + 1u, hdr.dcid.bytes, hdr.dcid.len);
    *out_written = needed;
    return true;
}

// ---------------------------------------------------------------------------
// RFC 9000 Appendix A.3 Packet Number Decoding
// ---------------------------------------------------------------------------

u64 QuicDecodePacketNumber(u64 largest_pn, u32 truncated_pn, u8 pn_nbits)
{
    if (pn_nbits != 8u && pn_nbits != 16u && pn_nbits != 24u && pn_nbits != 32u)
        return largest_pn;

    const u64 expected_pn = largest_pn + 1ULL;
    const u64 pn_win = 1ULL << pn_nbits;
    const u64 pn_hwin = pn_win >> 1;
    const u64 pn_mask = pn_win - 1ULL;

    const u64 candidate_pn = (expected_pn & ~pn_mask) | (static_cast<u64>(truncated_pn) & pn_mask);
    if (expected_pn >= pn_hwin && candidate_pn <= expected_pn - pn_hwin && candidate_pn < (1ULL << 62) - pn_win)
    {
        return candidate_pn + pn_win;
    }
    if (candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win)
    {
        return candidate_pn - pn_win;
    }
    return candidate_pn;
}

// ---------------------------------------------------------------------------
// RFC 9000 §19 Frame Codec
// ---------------------------------------------------------------------------

bool QuicDecodeFrame(const u8* buf, usize len, QuicFrame* out, usize* out_consumed)
{
    if (buf == nullptr || out == nullptr || out_consumed == nullptr || len == 0)
        return false;

    *out = QuicFrame{};
    u64 frame_type = 0;
    usize off = 0;
    usize c = 0;
    if (!QuicDecodeVarInt(buf, len, &frame_type, &c))
        return false;
    off += c;
    out->type = frame_type;

    if (frame_type == kQuicFramePadding)
    {
        usize run = 1u;
        while (off < len && buf[off] == 0x00u)
        {
            ++off;
            ++run;
        }
        out->padding_len = run;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFramePing || frame_type == kQuicFrameHandshakeDone)
    {
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameAck || frame_type == kQuicFrameAckEcn)
    {
        u64 range_count = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->largest_acked, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->ack_delay, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &range_count, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->first_ack_range, &c))
            return false;
        off += c;
        if (out->first_ack_range > out->largest_acked)
            return false;
        if (range_count > kQuicMaxAckRanges)
            return false;

        u64 smallest = out->largest_acked - out->first_ack_range;
        out->ack_range_count = static_cast<u32>(range_count);
        for (u32 i = 0; i < out->ack_range_count; ++i)
        {
            if (!QuicDecodeVarInt(buf + off, len - off, &out->ack_ranges[i].gap, &c))
                return false;
            off += c;
            if (!QuicDecodeVarInt(buf + off, len - off, &out->ack_ranges[i].ack_range_length, &c))
                return false;
            off += c;
            // RFC 9000 §19.3.1: smallest >= gap + 2 and resulting range stays >= 0.
            if (smallest < out->ack_ranges[i].gap + 2ULL)
                return false;
            const u64 next_largest = smallest - out->ack_ranges[i].gap - 2ULL;
            if (out->ack_ranges[i].ack_range_length > next_largest)
                return false;
            smallest = next_largest - out->ack_ranges[i].ack_range_length;
        }

        if (frame_type == kQuicFrameAckEcn)
        {
            out->has_ecn = true;
            if (!QuicDecodeVarInt(buf + off, len - off, &out->ect0_count, &c))
                return false;
            off += c;
            if (!QuicDecodeVarInt(buf + off, len - off, &out->ect1_count, &c))
                return false;
            off += c;
            if (!QuicDecodeVarInt(buf + off, len - off, &out->ecn_ce_count, &c))
                return false;
            off += c;
        }
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameResetStream)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->stream_id, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->error_code, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->final_size, &c))
            return false;
        off += c;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameStopSending)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->stream_id, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->error_code, &c))
            return false;
        off += c;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameCrypto)
    {
        u64 data_len = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->offset, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &data_len, &c))
            return false;
        off += c;
        if (data_len > len - off)
            return false;
        out->data = buf + off;
        out->data_len = static_cast<usize>(data_len);
        off += out->data_len;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameNewToken)
    {
        u64 tlen = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &tlen, &c))
            return false;
        off += c;
        // RFC 9000 §19.7: empty NEW_TOKEN is a FRAME_ENCODING_ERROR.
        if (tlen == 0u || tlen > len - off)
            return false;
        out->data = buf + off;
        out->data_len = static_cast<usize>(tlen);
        off += out->data_len;
        *out_consumed = off;
        return true;
    }

    if (frame_type >= kQuicFrameStreamBase && frame_type <= kQuicFrameStreamMax)
    {
        out->stream_has_offset = ((frame_type & 0x04u) != 0);
        out->stream_has_length = ((frame_type & 0x02u) != 0);
        out->stream_fin = ((frame_type & 0x01u) != 0);

        if (!QuicDecodeVarInt(buf + off, len - off, &out->stream_id, &c))
            return false;
        off += c;

        if (out->stream_has_offset)
        {
            if (!QuicDecodeVarInt(buf + off, len - off, &out->offset, &c))
                return false;
            off += c;
        }

        usize slen = 0;
        if (out->stream_has_length)
        {
            u64 vlen = 0;
            if (!QuicDecodeVarInt(buf + off, len - off, &vlen, &c))
                return false;
            off += c;
            if (vlen > len - off)
                return false;
            slen = static_cast<usize>(vlen);
        }
        else
        {
            slen = len - off;
        }

        out->data = buf + off;
        out->data_len = slen;
        off += slen;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameMaxData || frame_type == kQuicFrameDataBlocked)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->max_data, &c))
            return false;
        off += c;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameMaxStreamData || frame_type == kQuicFrameStreamDataBlocked)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->stream_id, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->max_data, &c))
            return false;
        off += c;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameMaxStreamsBidi || frame_type == kQuicFrameMaxStreamsUni ||
        frame_type == kQuicFrameStreamsBlockedBidi || frame_type == kQuicFrameStreamsBlockedUni)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->max_streams, &c))
            return false;
        // RFC 9000 §19.11 / §19.14: stream limit MUST NOT exceed 2^60.
        if (out->max_streams > (1ULL << 60))
            return false;
        off += c;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameNewConnectionId)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->sequence_number, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &out->retire_prior_to, &c))
            return false;
        off += c;
        // RFC 9000 §19.15: Retire Prior To MUST NOT exceed Sequence Number.
        if (out->retire_prior_to > out->sequence_number)
            return false;
        if (len - off < 1u)
            return false;
        const u8 cid_len = buf[off++];
        if (cid_len == 0u || cid_len > kQuicMaxCidLen)
            return false;
        if (len - off < static_cast<usize>(cid_len) + 16u)
            return false;
        out->new_cid.len = cid_len;
        for (u8 i = 0; i < cid_len; ++i)
            out->new_cid.bytes[i] = buf[off++];
        for (u32 i = 0; i < 16u; ++i)
            out->stateless_reset_token[i] = buf[off++];
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameRetireConnectionId)
    {
        if (!QuicDecodeVarInt(buf + off, len - off, &out->sequence_number, &c))
            return false;
        off += c;
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFramePathChallenge || frame_type == kQuicFramePathResponse)
    {
        if (len - off < 8u)
            return false;
        for (u32 i = 0; i < 8u; ++i)
            out->path_data[i] = buf[off++];
        *out_consumed = off;
        return true;
    }

    if (frame_type == kQuicFrameConnectionCloseTransport || frame_type == kQuicFrameConnectionCloseApp)
    {
        out->is_app_close = (frame_type == kQuicFrameConnectionCloseApp);
        if (!QuicDecodeVarInt(buf + off, len - off, &out->error_code, &c))
            return false;
        off += c;
        if (!out->is_app_close)
        {
            if (!QuicDecodeVarInt(buf + off, len - off, &out->trigger_frame_type, &c))
                return false;
            off += c;
        }
        u64 rlen = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &rlen, &c))
            return false;
        off += c;
        if (rlen > len - off)
            return false;
        out->reason = buf + off;
        out->reason_len = static_cast<usize>(rlen);
        off += out->reason_len;
        *out_consumed = off;
        return true;
    }

    return false;
}

bool QuicEncodeFrame(const QuicFrame& frame, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr)
        return false;

    usize off = 0;
    usize w = 0;

    if (frame.type == kQuicFramePadding)
    {
        const usize n = (frame.padding_len == 0) ? 1u : frame.padding_len;
        if (cap < n)
            return false;
        ZeroMem(out, n);
        *out_written = n;
        return true;
    }

    if (frame.type == kQuicFramePing || frame.type == kQuicFrameHandshakeDone)
    {
        if (!QuicEncodeVarInt(frame.type, out, cap, &w))
            return false;
        *out_written = w;
        return true;
    }

    if (frame.type == kQuicFrameAck || frame.type == kQuicFrameAckEcn)
    {
        const u64 ftype = (frame.has_ecn || frame.type == kQuicFrameAckEcn) ? kQuicFrameAckEcn : kQuicFrameAck;
        if (frame.ack_range_count > kQuicMaxAckRanges || frame.first_ack_range > frame.largest_acked)
            return false;
        if (!QuicEncodeVarInt(ftype, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.largest_acked, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.ack_delay, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.ack_range_count, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.first_ack_range, out + off, cap - off, &w))
            return false;
        off += w;
        for (u32 i = 0; i < frame.ack_range_count; ++i)
        {
            if (!QuicEncodeVarInt(frame.ack_ranges[i].gap, out + off, cap - off, &w))
                return false;
            off += w;
            if (!QuicEncodeVarInt(frame.ack_ranges[i].ack_range_length, out + off, cap - off, &w))
                return false;
            off += w;
        }
        if (ftype == kQuicFrameAckEcn)
        {
            if (!QuicEncodeVarInt(frame.ect0_count, out + off, cap - off, &w))
                return false;
            off += w;
            if (!QuicEncodeVarInt(frame.ect1_count, out + off, cap - off, &w))
                return false;
            off += w;
            if (!QuicEncodeVarInt(frame.ecn_ce_count, out + off, cap - off, &w))
                return false;
            off += w;
        }
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameCrypto)
    {
        if (frame.data_len > 0 && frame.data == nullptr)
            return false;
        if (!QuicEncodeVarInt(kQuicFrameCrypto, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.offset, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(static_cast<u64>(frame.data_len), out + off, cap - off, &w))
            return false;
        off += w;
        if (frame.data_len > cap - off)
            return false;
        if (frame.data_len > 0)
            CopyMem(out + off, frame.data, frame.data_len);
        off += frame.data_len;
        *out_written = off;
        return true;
    }

    if (frame.type >= kQuicFrameStreamBase && frame.type <= kQuicFrameStreamMax)
    {
        if (frame.data_len > 0 && frame.data == nullptr)
            return false;
        u64 ftype = kQuicFrameStreamBase;
        const bool has_off = frame.stream_has_offset || (frame.offset != 0);
        if (has_off)
            ftype |= 0x04u;
        if (frame.stream_has_length)
            ftype |= 0x02u;
        if (frame.stream_fin)
            ftype |= 0x01u;

        if (!QuicEncodeVarInt(ftype, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.stream_id, out + off, cap - off, &w))
            return false;
        off += w;
        if (has_off)
        {
            if (!QuicEncodeVarInt(frame.offset, out + off, cap - off, &w))
                return false;
            off += w;
        }
        if (frame.stream_has_length)
        {
            if (!QuicEncodeVarInt(static_cast<u64>(frame.data_len), out + off, cap - off, &w))
                return false;
            off += w;
        }
        if (frame.data_len > cap - off)
            return false;
        if (frame.data_len > 0)
            CopyMem(out + off, frame.data, frame.data_len);
        off += frame.data_len;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameResetStream)
    {
        if (!QuicEncodeVarInt(kQuicFrameResetStream, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.stream_id, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.error_code, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.final_size, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameStopSending)
    {
        if (!QuicEncodeVarInt(kQuicFrameStopSending, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.stream_id, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.error_code, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameNewToken)
    {
        if (frame.data_len == 0 || frame.data == nullptr)
            return false;
        if (!QuicEncodeVarInt(kQuicFrameNewToken, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(static_cast<u64>(frame.data_len), out + off, cap - off, &w))
            return false;
        off += w;
        if (frame.data_len > cap - off)
            return false;
        CopyMem(out + off, frame.data, frame.data_len);
        off += frame.data_len;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameMaxData || frame.type == kQuicFrameDataBlocked)
    {
        if (!QuicEncodeVarInt(frame.type, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.max_data, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameMaxStreamData || frame.type == kQuicFrameStreamDataBlocked)
    {
        if (!QuicEncodeVarInt(frame.type, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.stream_id, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.max_data, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameMaxStreamsBidi || frame.type == kQuicFrameMaxStreamsUni ||
        frame.type == kQuicFrameStreamsBlockedBidi || frame.type == kQuicFrameStreamsBlockedUni)
    {
        if (frame.max_streams > (1ULL << 60))
            return false;
        if (!QuicEncodeVarInt(frame.type, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.max_streams, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameNewConnectionId)
    {
        if (frame.retire_prior_to > frame.sequence_number || frame.new_cid.len == 0 ||
            frame.new_cid.len > kQuicMaxCidLen)
            return false;
        if (!QuicEncodeVarInt(kQuicFrameNewConnectionId, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.sequence_number, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.retire_prior_to, out + off, cap - off, &w))
            return false;
        off += w;
        if (cap - off < 1u + static_cast<usize>(frame.new_cid.len) + 16u)
            return false;
        out[off++] = frame.new_cid.len;
        CopyMem(out + off, frame.new_cid.bytes, frame.new_cid.len);
        off += frame.new_cid.len;
        CopyMem(out + off, frame.stateless_reset_token, 16u);
        off += 16u;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameRetireConnectionId)
    {
        if (!QuicEncodeVarInt(kQuicFrameRetireConnectionId, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.sequence_number, out + off, cap - off, &w))
            return false;
        off += w;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFramePathChallenge || frame.type == kQuicFramePathResponse)
    {
        if (!QuicEncodeVarInt(frame.type, out + off, cap - off, &w))
            return false;
        off += w;
        if (cap - off < 8u)
            return false;
        CopyMem(out + off, frame.path_data, 8u);
        off += 8u;
        *out_written = off;
        return true;
    }

    if (frame.type == kQuicFrameConnectionCloseTransport || frame.type == kQuicFrameConnectionCloseApp)
    {
        if (frame.reason_len > 0 && frame.reason == nullptr)
            return false;
        const bool app = frame.is_app_close || (frame.type == kQuicFrameConnectionCloseApp);
        const u64 ftype = app ? kQuicFrameConnectionCloseApp : kQuicFrameConnectionCloseTransport;
        if (!QuicEncodeVarInt(ftype, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(frame.error_code, out + off, cap - off, &w))
            return false;
        off += w;
        if (!app)
        {
            if (!QuicEncodeVarInt(frame.trigger_frame_type, out + off, cap - off, &w))
                return false;
            off += w;
        }
        if (!QuicEncodeVarInt(static_cast<u64>(frame.reason_len), out + off, cap - off, &w))
            return false;
        off += w;
        if (frame.reason_len > cap - off)
            return false;
        if (frame.reason_len > 0)
            CopyMem(out + off, frame.reason, frame.reason_len);
        off += frame.reason_len;
        *out_written = off;
        return true;
    }

    return false;
}

// ---------------------------------------------------------------------------
// RFC 9000 §18 Transport Parameters TLV Codec
// ---------------------------------------------------------------------------

bool QuicDecodeTransportParams(const u8* buf, usize len, QuicTransportParams* out)
{
    if (out == nullptr || (buf == nullptr && len > 0))
        return false;

    *out = QuicTransportParams{};
    usize off = 0;

    while (off < len)
    {
        u64 id = 0;
        u64 plen = 0;
        usize c = 0;
        if (!QuicDecodeVarInt(buf + off, len - off, &id, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(buf + off, len - off, &plen, &c))
            return false;
        off += c;
        if (plen > len - off)
            return false;

        const u8* val = buf + off;
        const usize vlen = static_cast<usize>(plen);
        off += vlen;

        switch (id)
        {
        case kTpOriginalDestinationConnectionId:
            if (out->has_original_dcid || vlen > kQuicMaxCidLen)
                return false;
            out->has_original_dcid = true;
            out->original_dcid.len = static_cast<u8>(vlen);
            if (vlen > 0)
                CopyMem(out->original_dcid.bytes, val, vlen);
            break;

        case kTpMaxIdleTimeout:
            if (out->has_max_idle_timeout || !DecodeExactVarIntValue(val, vlen, &out->max_idle_timeout))
                return false;
            out->has_max_idle_timeout = true;
            break;

        case kTpStatelessResetToken:
            if (out->has_stateless_reset_token || vlen != kQuicStatelessResetTokenLen)
                return false;
            out->has_stateless_reset_token = true;
            CopyMem(out->stateless_reset_token, val, kQuicStatelessResetTokenLen);
            break;

        case kTpMaxUdpPayloadSize:
            if (out->has_max_udp_payload_size || !DecodeExactVarIntValue(val, vlen, &out->max_udp_payload_size))
                return false;
            if (out->max_udp_payload_size < 1200u)
                return false;
            out->has_max_udp_payload_size = true;
            break;

        case kTpInitialMaxData:
            if (out->has_initial_max_data || !DecodeExactVarIntValue(val, vlen, &out->initial_max_data))
                return false;
            out->has_initial_max_data = true;
            break;

        case kTpInitialMaxStreamDataBidiLocal:
            if (out->has_initial_max_stream_data_bidi_local ||
                !DecodeExactVarIntValue(val, vlen, &out->initial_max_stream_data_bidi_local))
                return false;
            out->has_initial_max_stream_data_bidi_local = true;
            break;

        case kTpInitialMaxStreamDataBidiRemote:
            if (out->has_initial_max_stream_data_bidi_remote ||
                !DecodeExactVarIntValue(val, vlen, &out->initial_max_stream_data_bidi_remote))
                return false;
            out->has_initial_max_stream_data_bidi_remote = true;
            break;

        case kTpInitialMaxStreamDataUni:
            if (out->has_initial_max_stream_data_uni ||
                !DecodeExactVarIntValue(val, vlen, &out->initial_max_stream_data_uni))
                return false;
            out->has_initial_max_stream_data_uni = true;
            break;

        case kTpInitialMaxStreamsBidi:
            if (out->has_initial_max_streams_bidi || !DecodeExactVarIntValue(val, vlen, &out->initial_max_streams_bidi))
                return false;
            if (out->initial_max_streams_bidi > (1ULL << 60))
                return false;
            out->has_initial_max_streams_bidi = true;
            break;

        case kTpInitialMaxStreamsUni:
            if (out->has_initial_max_streams_uni || !DecodeExactVarIntValue(val, vlen, &out->initial_max_streams_uni))
                return false;
            if (out->initial_max_streams_uni > (1ULL << 60))
                return false;
            out->has_initial_max_streams_uni = true;
            break;

        case kTpAckDelayExponent:
            if (out->has_ack_delay_exponent || !DecodeExactVarIntValue(val, vlen, &out->ack_delay_exponent))
                return false;
            if (out->ack_delay_exponent > 20u)
                return false;
            out->has_ack_delay_exponent = true;
            break;

        case kTpMaxAckDelay:
            if (out->has_max_ack_delay || !DecodeExactVarIntValue(val, vlen, &out->max_ack_delay))
                return false;
            if (out->max_ack_delay >= 16384u)
                return false;
            out->has_max_ack_delay = true;
            break;

        case kTpDisableActiveMigration:
            if (out->disable_active_migration || vlen != 0)
                return false;
            out->disable_active_migration = true;
            break;

        case kTpActiveConnectionIdLimit:
            if (out->has_active_connection_id_limit ||
                !DecodeExactVarIntValue(val, vlen, &out->active_connection_id_limit))
                return false;
            if (out->active_connection_id_limit < 2u)
                return false;
            out->has_active_connection_id_limit = true;
            break;

        case kTpInitialSourceConnectionId:
            if (out->has_initial_scid || vlen > kQuicMaxCidLen)
                return false;
            out->has_initial_scid = true;
            out->initial_scid.len = static_cast<u8>(vlen);
            if (vlen > 0)
                CopyMem(out->initial_scid.bytes, val, vlen);
            break;

        case kTpRetrySourceConnectionId:
            if (out->has_retry_scid || vlen > kQuicMaxCidLen)
                return false;
            out->has_retry_scid = true;
            out->retry_scid.len = static_cast<u8>(vlen);
            if (vlen > 0)
                CopyMem(out->retry_scid.bytes, val, vlen);
            break;

        default:
            // RFC 9000 §18.1: unknown transport parameters MUST be ignored.
            break;
        }
    }

    return true;
}

bool QuicEncodeTransportParams(const QuicTransportParams& params, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr)
        return false;

    usize off = 0;

    if (params.has_original_dcid)
    {
        if (params.original_dcid.len > kQuicMaxCidLen)
            return false;
        if (!EncodeBytesParam(kTpOriginalDestinationConnectionId, params.original_dcid.bytes, params.original_dcid.len,
                              out, cap, &off))
            return false;
    }
    if (params.has_max_idle_timeout)
    {
        if (!EncodeVarIntParam(kTpMaxIdleTimeout, params.max_idle_timeout, out, cap, &off))
            return false;
    }
    if (params.has_stateless_reset_token)
    {
        if (!EncodeBytesParam(kTpStatelessResetToken, params.stateless_reset_token, kQuicStatelessResetTokenLen, out,
                              cap, &off))
            return false;
    }
    if (params.has_max_udp_payload_size)
    {
        if (params.max_udp_payload_size < 1200u)
            return false;
        if (!EncodeVarIntParam(kTpMaxUdpPayloadSize, params.max_udp_payload_size, out, cap, &off))
            return false;
    }
    if (params.has_initial_max_data)
    {
        if (!EncodeVarIntParam(kTpInitialMaxData, params.initial_max_data, out, cap, &off))
            return false;
    }
    if (params.has_initial_max_stream_data_bidi_local)
    {
        if (!EncodeVarIntParam(kTpInitialMaxStreamDataBidiLocal, params.initial_max_stream_data_bidi_local, out, cap,
                               &off))
            return false;
    }
    if (params.has_initial_max_stream_data_bidi_remote)
    {
        if (!EncodeVarIntParam(kTpInitialMaxStreamDataBidiRemote, params.initial_max_stream_data_bidi_remote, out, cap,
                               &off))
            return false;
    }
    if (params.has_initial_max_stream_data_uni)
    {
        if (!EncodeVarIntParam(kTpInitialMaxStreamDataUni, params.initial_max_stream_data_uni, out, cap, &off))
            return false;
    }
    if (params.has_initial_max_streams_bidi)
    {
        if (params.initial_max_streams_bidi > (1ULL << 60))
            return false;
        if (!EncodeVarIntParam(kTpInitialMaxStreamsBidi, params.initial_max_streams_bidi, out, cap, &off))
            return false;
    }
    if (params.has_initial_max_streams_uni)
    {
        if (params.initial_max_streams_uni > (1ULL << 60))
            return false;
        if (!EncodeVarIntParam(kTpInitialMaxStreamsUni, params.initial_max_streams_uni, out, cap, &off))
            return false;
    }
    if (params.has_ack_delay_exponent)
    {
        if (params.ack_delay_exponent > 20u)
            return false;
        if (!EncodeVarIntParam(kTpAckDelayExponent, params.ack_delay_exponent, out, cap, &off))
            return false;
    }
    if (params.has_max_ack_delay)
    {
        if (params.max_ack_delay >= 16384u)
            return false;
        if (!EncodeVarIntParam(kTpMaxAckDelay, params.max_ack_delay, out, cap, &off))
            return false;
    }
    if (params.disable_active_migration)
    {
        if (!EncodeBytesParam(kTpDisableActiveMigration, nullptr, 0, out, cap, &off))
            return false;
    }
    if (params.has_active_connection_id_limit)
    {
        if (params.active_connection_id_limit < 2u)
            return false;
        if (!EncodeVarIntParam(kTpActiveConnectionIdLimit, params.active_connection_id_limit, out, cap, &off))
            return false;
    }
    if (params.has_initial_scid)
    {
        if (params.initial_scid.len > kQuicMaxCidLen)
            return false;
        if (!EncodeBytesParam(kTpInitialSourceConnectionId, params.initial_scid.bytes, params.initial_scid.len, out,
                              cap, &off))
            return false;
    }
    if (params.has_retry_scid)
    {
        if (params.retry_scid.len > kQuicMaxCidLen)
            return false;
        if (!EncodeBytesParam(kTpRetrySourceConnectionId, params.retry_scid.bytes, params.retry_scid.len, out, cap,
                              &off))
            return false;
    }

    *out_written = off;
    return true;
}

// ---------------------------------------------------------------------------
// RFC 9001 §5 Initial Keys, Header Protection & Payload AEAD
// ---------------------------------------------------------------------------

bool QuicHkdfExpandLabel(const u8 secret[kQuicSecretLen], const char* label, u8* out, u32 out_len)
{
    if (secret == nullptr || label == nullptr || out == nullptr || out_len == 0 || out_len > 0xFFFFu)
        return false;

    constexpr u32 kPrefixLen = 6u; // "tls13 "
    constexpr u32 kMaxLabelLen = 32u;
    u32 label_len = 0;
    while (label[label_len] != '\0')
    {
        if (++label_len > kMaxLabelLen)
            return false;
    }

    // RFC 8446 §7.1 HkdfLabel with empty context:
    //   uint16 length || uint8 len("tls13 " + label) || "tls13 " || label || uint8 0
    u8 info[2u + 1u + kPrefixLen + kMaxLabelLen + 1u];
    crypto::ScopeWipe wipe_info{info, sizeof(info)};
    u32 o = 0;
    info[o++] = static_cast<u8>((out_len >> 8) & 0xFFu);
    info[o++] = static_cast<u8>(out_len & 0xFFu);
    info[o++] = static_cast<u8>(kPrefixLen + label_len);
    static constexpr char kPrefix[kPrefixLen + 1u] = "tls13 ";
    for (u32 i = 0; i < kPrefixLen; ++i)
        info[o++] = static_cast<u8>(kPrefix[i]);
    for (u32 i = 0; i < label_len; ++i)
        info[o++] = static_cast<u8>(label[i]);
    info[o++] = 0u; // empty context

    return crypto::HkdfSha256Expand(secret, info, o, out, out_len);
}

bool QuicDerivePacketKeys(const u8 secret[kQuicSecretLen], QuicPacketKeys* out_keys)
{
    if (secret == nullptr || out_keys == nullptr)
        return false;
    if (!QuicHkdfExpandLabel(secret, "quic key", out_keys->key, kQuicKeyLen))
        return false;
    if (!QuicHkdfExpandLabel(secret, "quic iv", out_keys->iv, kQuicIvLen))
        return false;
    if (!QuicHkdfExpandLabel(secret, "quic hp", out_keys->hp, kQuicHpLen))
        return false;
    return true;
}

bool QuicDeriveInitialSecrets(const u8* dcid, usize dcid_len, QuicInitialSecrets* out)
{
    if (out == nullptr)
        return false;
    if (dcid_len > kQuicMaxCidLen || (dcid == nullptr && dcid_len > 0))
    {
        QuicWipeInitialSecrets(out);
        return false;
    }

    if (!crypto::HkdfSha256Extract(kQuicV1InitialSalt, kQuicInitialSaltLen, dcid, static_cast<u32>(dcid_len),
                                   out->initial_secret))
    {
        QuicWipeInitialSecrets(out);
        return false;
    }

    if (!QuicHkdfExpandLabel(out->initial_secret, "client in", out->client_initial_secret, kQuicSecretLen))
    {
        QuicWipeInitialSecrets(out);
        return false;
    }
    if (!QuicHkdfExpandLabel(out->initial_secret, "server in", out->server_initial_secret, kQuicSecretLen))
    {
        QuicWipeInitialSecrets(out);
        return false;
    }

    if (!QuicDerivePacketKeys(out->client_initial_secret, &out->client))
    {
        QuicWipeInitialSecrets(out);
        return false;
    }
    if (!QuicDerivePacketKeys(out->server_initial_secret, &out->server))
    {
        QuicWipeInitialSecrets(out);
        return false;
    }

    return true;
}

void QuicWipePacketKeys(QuicPacketKeys* keys)
{
    if (keys != nullptr)
        crypto::VolatileZero(keys, sizeof(QuicPacketKeys));
}

void QuicWipeInitialSecrets(QuicInitialSecrets* secrets)
{
    if (secrets != nullptr)
        crypto::VolatileZero(secrets, sizeof(QuicInitialSecrets));
}

bool QuicComputeHeaderProtectionMask(const u8 hp_key[kQuicHpLen], const u8 sample[kQuicHpSampleLen], u8 out_mask[5])
{
    if (hp_key == nullptr || sample == nullptr || out_mask == nullptr)
        return false;

    crypto::AesCtx aes{};
    u8 block[crypto::kAesBlockBytes] = {};
    crypto::ScopeWipe wipe_aes{&aes, sizeof(aes)};
    crypto::ScopeWipe wipe_blk{block, sizeof(block)};

    crypto::AesKeyExpand128(aes, hp_key);
    crypto::AesEncryptBlock(aes, sample, block);
    for (u32 i = 0; i < 5u; ++i)
        out_mask[i] = block[i];
    return true;
}

bool QuicUnprotectHeader(const QuicPacketKeys& keys, u8* packet, usize packet_len, usize pn_offset, u8* out_pn_len,
                         u32* out_truncated_pn)
{
    if (packet == nullptr || out_pn_len == nullptr || out_truncated_pn == nullptr)
        return false;
    if (pn_offset == 0 || pn_offset > packet_len)
        return false;
    // RFC 9001 §5.4.2: sample is 16 bytes starting at pn_offset + 4.
    if (packet_len - pn_offset < 4u + kQuicHpSampleLen)
        return false;

    u8 mask[5] = {};
    crypto::ScopeWipe wipe_mask{mask, sizeof(mask)};
    if (!QuicComputeHeaderProtectionMask(keys.hp, packet + pn_offset + 4u, mask))
        return false;

    const bool is_long = ((packet[0] & 0x80u) != 0);
    if (is_long)
        packet[0] = static_cast<u8>(packet[0] ^ (mask[0] & 0x0Fu));
    else
        packet[0] = static_cast<u8>(packet[0] ^ (mask[0] & 0x1Fu));

    // RFC 9000 §17.2 / §17.3.1: reserved bits MUST be 0 after header protection removal.
    const u8 reserved_mask = is_long ? 0x0Cu : 0x18u;
    if ((packet[0] & reserved_mask) != 0)
        return false;

    const u8 pn_len = static_cast<u8>((packet[0] & 0x03u) + 1u);
    u32 trunc_pn = 0;
    for (u8 i = 0; i < pn_len; ++i)
    {
        packet[pn_offset + i] = static_cast<u8>(packet[pn_offset + i] ^ mask[1u + i]);
        trunc_pn = (trunc_pn << 8) | static_cast<u32>(packet[pn_offset + i]);
    }

    *out_pn_len = pn_len;
    *out_truncated_pn = trunc_pn;
    return true;
}

bool QuicProtectHeader(const QuicPacketKeys& keys, u8* packet, usize packet_len, usize pn_offset)
{
    if (packet == nullptr || pn_offset == 0 || pn_offset > packet_len)
        return false;
    if (packet_len - pn_offset < 4u + kQuicHpSampleLen)
        return false;

    const bool is_long = ((packet[0] & 0x80u) != 0);
    const u8 pn_len = static_cast<u8>((packet[0] & 0x03u) + 1u);

    u8 mask[5] = {};
    crypto::ScopeWipe wipe_mask{mask, sizeof(mask)};
    if (!QuicComputeHeaderProtectionMask(keys.hp, packet + pn_offset + 4u, mask))
        return false;

    if (is_long)
        packet[0] = static_cast<u8>(packet[0] ^ (mask[0] & 0x0Fu));
    else
        packet[0] = static_cast<u8>(packet[0] ^ (mask[0] & 0x1Fu));

    for (u8 i = 0; i < pn_len; ++i)
        packet[pn_offset + i] = static_cast<u8>(packet[pn_offset + i] ^ mask[1u + i]);

    return true;
}

namespace
{

bool ProtectLongPacketImpl(QuicPacketType expected_type, const QuicPacketKeys& keys, const QuicLongHeader& hdr,
                           u64 packet_number, u8 pn_len, const u8* plaintext, usize plaintext_len, u8* out_packet,
                           usize out_cap, usize* out_packet_len)
{
    if (out_packet == nullptr || out_packet_len == nullptr)
        return false;
    if (plaintext == nullptr && plaintext_len > 0)
        return false;
    if (hdr.type != expected_type || hdr.version != kQuicVersion1)
        return false;
    if (pn_len < 1u || pn_len > 4u)
        return false;
    if (plaintext_len > 0x7FFFFFFFu)
        return false;

    // Header protection needs 16-byte sample starting at pn_offset + 4, so
    // pn_len + plaintext_len + 16 >= 20 => plaintext_len + pn_len >= 4.
    const usize payload_len = static_cast<usize>(pn_len) + plaintext_len + kQuicAeadTagLen;
    if (payload_len < 4u + kQuicHpSampleLen)
        return false;

    QuicLongHeader wire_hdr = hdr;
    wire_hdr.pn_len = pn_len;
    wire_hdr.payload_length = static_cast<u64>(payload_len);

    usize hdr_len = 0;
    if (!QuicBuildLongHeader(wire_hdr, out_packet, out_cap, &hdr_len))
        return false;
    if (payload_len > out_cap - hdr_len)
        return false;

    const usize pn_offset = hdr_len;
    for (u8 i = 0; i < pn_len; ++i)
    {
        const u32 shift = static_cast<u32>(pn_len - 1u - i) * 8u;
        out_packet[pn_offset + i] = static_cast<u8>((packet_number >> shift) & 0xFFu);
    }

    const usize aad_len = pn_offset + pn_len;
    u8 nonce[kQuicIvLen] = {};
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    BuildAeadNonce(keys.iv, packet_number, nonce);

    u8* ct_dst = out_packet + aad_len;
    u8* tag_dst = ct_dst + plaintext_len;
    const u8 dummy = 0;
    if (!crypto::AesGcm128Encrypt(keys.key, nonce, out_packet, static_cast<u32>(aad_len),
                                  plaintext_len > 0 ? plaintext : &dummy, static_cast<u32>(plaintext_len), ct_dst,
                                  tag_dst))
        return false;

    const usize total_len = hdr_len + payload_len;
    if (!QuicProtectHeader(keys, out_packet, total_len, pn_offset))
        return false;

    *out_packet_len = total_len;
    return true;
}

bool UnprotectLongPacketImpl(QuicPacketType expected_type, const QuicPacketKeys& keys, const u8* packet,
                             usize packet_len, u64 largest_pn, QuicLongHeader* out_hdr, u64* out_packet_number,
                             u8* out_plaintext, usize out_cap, usize* out_plaintext_len, bool* out_protocol_violation)
{
    if (out_protocol_violation != nullptr)
        *out_protocol_violation = false;
    if (packet == nullptr || out_hdr == nullptr || out_packet_number == nullptr || out_plaintext == nullptr ||
        out_plaintext_len == nullptr)
        return false;

    QuicLongHeader hdr{};
    usize hdr_len = 0;
    if (!QuicParseLongHeader(packet, packet_len, &hdr, &hdr_len))
        return false;
    if (hdr.type != expected_type || hdr.version != kQuicVersion1)
        return false;

    const usize pn_offset = hdr.pn_offset;
    if (hdr.payload_length < 4u + kQuicHpSampleLen)
        return false;
    if (hdr.payload_length > packet_len - pn_offset)
        return false;

    // Copy header + up to 4 PN bytes into scratch so we never mutate caller's packet.
    // Max possible Initial header before PN: 1 + 4 + 1 + 20 + 1 + 20 + 8 + 256 + 8 = 319 bytes.
    constexpr usize kHdrScratchCap = 512u;
    if (pn_offset + 4u > kHdrScratchCap)
        return false;
    u8 hdr_scratch[kHdrScratchCap] = {};
    crypto::ScopeWipe wipe_scratch{hdr_scratch, sizeof(hdr_scratch)};
    CopyMem(hdr_scratch, packet, pn_offset + 4u);

    u8 mask[5] = {};
    crypto::ScopeWipe wipe_mask{mask, sizeof(mask)};
    if (!QuicComputeHeaderProtectionMask(keys.hp, packet + pn_offset + 4u, mask))
        return false;

    hdr_scratch[0] = static_cast<u8>(hdr_scratch[0] ^ (mask[0] & 0x0Fu));

    const u8 pn_len = static_cast<u8>((hdr_scratch[0] & 0x03u) + 1u);
    if (hdr.payload_length < static_cast<u64>(pn_len) + kQuicAeadTagLen)
        return false;

    u32 truncated_pn = 0;
    for (u8 i = 0; i < pn_len; ++i)
    {
        hdr_scratch[pn_offset + i] = static_cast<u8>(hdr_scratch[pn_offset + i] ^ mask[1u + i]);
        truncated_pn = (truncated_pn << 8) | static_cast<u32>(hdr_scratch[pn_offset + i]);
    }

    const u64 full_pn = QuicDecodePacketNumber(largest_pn, truncated_pn, static_cast<u8>(pn_len * 8u));

    const usize aad_len = pn_offset + pn_len;
    const usize ct_len = static_cast<usize>(hdr.payload_length) - pn_len - kQuicAeadTagLen;
    if (ct_len > out_cap || ct_len > 0x7FFFFFFFu)
        return false;

    u8 nonce[kQuicIvLen] = {};
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    BuildAeadNonce(keys.iv, full_pn, nonce);

    const u8* ct_ptr = packet + aad_len;
    const u8* tag_ptr = ct_ptr + ct_len;
    if (!crypto::AesGcm128Decrypt(keys.key, nonce, hdr_scratch, static_cast<u32>(aad_len), ct_ptr,
                                  static_cast<u32>(ct_len), tag_ptr, out_plaintext))
        return false;

    // RFC 9001 §5.4.1 / RFC 9000 §17.2: check reserved bits only after AEAD verification.
    if ((hdr_scratch[0] & 0x0Cu) != 0)
    {
        crypto::VolatileZero(out_plaintext, ct_len);
        if (out_protocol_violation != nullptr)
            *out_protocol_violation = true;
        return false;
    }

    hdr.first_byte = hdr_scratch[0];
    hdr.pn_len = pn_len;
    *out_hdr = hdr;
    *out_packet_number = full_pn;
    *out_plaintext_len = ct_len;
    return true;
}

} // namespace

bool QuicProtectInitialPacket(const QuicPacketKeys& keys, const QuicLongHeader& hdr, u64 packet_number, u8 pn_len,
                              const u8* plaintext, usize plaintext_len, u8* out_packet, usize out_cap,
                              usize* out_packet_len)
{
    return ProtectLongPacketImpl(QuicPacketType::Initial, keys, hdr, packet_number, pn_len, plaintext, plaintext_len,
                                 out_packet, out_cap, out_packet_len);
}

bool QuicUnprotectInitialPacket(const QuicPacketKeys& keys, const u8* packet, usize packet_len, u64 largest_pn,
                                QuicLongHeader* out_hdr, u64* out_packet_number, u8* out_plaintext, usize out_cap,
                                usize* out_plaintext_len, bool* out_protocol_violation)
{
    return UnprotectLongPacketImpl(QuicPacketType::Initial, keys, packet, packet_len, largest_pn, out_hdr,
                                   out_packet_number, out_plaintext, out_cap, out_plaintext_len,
                                   out_protocol_violation);
}

bool QuicProtectHandshakePacket(const QuicPacketKeys& keys, const QuicLongHeader& hdr, u64 packet_number, u8 pn_len,
                                const u8* plaintext, usize plaintext_len, u8* out_packet, usize out_cap,
                                usize* out_packet_len)
{
    return ProtectLongPacketImpl(QuicPacketType::Handshake, keys, hdr, packet_number, pn_len, plaintext, plaintext_len,
                                 out_packet, out_cap, out_packet_len);
}

bool QuicUnprotectHandshakePacket(const QuicPacketKeys& keys, const u8* packet, usize packet_len, u64 largest_pn,
                                  QuicLongHeader* out_hdr, u64* out_packet_number, u8* out_plaintext, usize out_cap,
                                  usize* out_plaintext_len, bool* out_protocol_violation)
{
    return UnprotectLongPacketImpl(QuicPacketType::Handshake, keys, packet, packet_len, largest_pn, out_hdr,
                                   out_packet_number, out_plaintext, out_cap, out_plaintext_len,
                                   out_protocol_violation);
}

bool QuicProtectShortPacket(const QuicPacketKeys& keys, const QuicShortHeader& hdr, u64 packet_number, u8 pn_len,
                            const u8* plaintext, usize plaintext_len, u8* out_packet, usize out_cap,
                            usize* out_packet_len)
{
    if (out_packet == nullptr || out_packet_len == nullptr)
        return false;
    if (plaintext == nullptr && plaintext_len > 0)
        return false;
    if (pn_len < 1u || pn_len > 4u || hdr.dcid.len > kQuicMaxCidLen)
        return false;
    if (plaintext_len > 0x7FFFFFFFu)
        return false;

    const usize payload_len = static_cast<usize>(pn_len) + plaintext_len + kQuicAeadTagLen;
    if (payload_len < 4u + kQuicHpSampleLen)
        return false;

    QuicShortHeader wire_hdr = hdr;
    wire_hdr.pn_len = pn_len;

    usize hdr_len = 0;
    if (!QuicBuildShortHeader(wire_hdr, out_packet, out_cap, &hdr_len))
        return false;
    if (payload_len > out_cap - hdr_len)
        return false;

    const usize pn_offset = hdr_len;
    for (u8 i = 0; i < pn_len; ++i)
    {
        const u32 shift = static_cast<u32>(pn_len - 1u - i) * 8u;
        out_packet[pn_offset + i] = static_cast<u8>((packet_number >> shift) & 0xFFu);
    }

    const usize aad_len = pn_offset + pn_len;
    u8 nonce[kQuicIvLen] = {};
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    BuildAeadNonce(keys.iv, packet_number, nonce);

    u8* ct_dst = out_packet + aad_len;
    u8* tag_dst = ct_dst + plaintext_len;
    const u8 dummy = 0;
    if (!crypto::AesGcm128Encrypt(keys.key, nonce, out_packet, static_cast<u32>(aad_len),
                                  plaintext_len > 0 ? plaintext : &dummy, static_cast<u32>(plaintext_len), ct_dst,
                                  tag_dst))
        return false;

    const usize total_len = hdr_len + payload_len;
    if (!QuicProtectHeader(keys, out_packet, total_len, pn_offset))
        return false;

    *out_packet_len = total_len;
    return true;
}

bool QuicUnprotectShortPacket(const QuicPacketKeys& keys, u8 dcid_len, const u8* packet, usize packet_len,
                              u64 largest_pn, QuicShortHeader* out_hdr, u64* out_packet_number, u8* out_plaintext,
                              usize out_cap, usize* out_plaintext_len, bool* out_protocol_violation)
{
    if (out_protocol_violation != nullptr)
        *out_protocol_violation = false;
    if (packet == nullptr || out_hdr == nullptr || out_packet_number == nullptr || out_plaintext == nullptr ||
        out_plaintext_len == nullptr)
        return false;

    QuicShortHeader hdr{};
    usize hdr_len = 0;
    if (!QuicParseShortHeader(packet, packet_len, dcid_len, &hdr, &hdr_len))
        return false;

    const usize pn_offset = hdr.pn_offset;
    if (packet_len - pn_offset < 4u + kQuicHpSampleLen)
        return false;

    // Max Short Header before PN is 1 + kQuicMaxCidLen(20) = 21 bytes; +4 PN bytes = 25 <= 32.
    constexpr usize kShortScratchCap = 32u;
    if (pn_offset + 4u > kShortScratchCap)
        return false;
    u8 hdr_scratch[kShortScratchCap] = {};
    crypto::ScopeWipe wipe_scratch{hdr_scratch, sizeof(hdr_scratch)};
    CopyMem(hdr_scratch, packet, pn_offset + 4u);

    u8 mask[5] = {};
    crypto::ScopeWipe wipe_mask{mask, sizeof(mask)};
    if (!QuicComputeHeaderProtectionMask(keys.hp, packet + pn_offset + 4u, mask))
        return false;

    // RFC 9001 §5.4.1: Short Header masks low 5 bits (reserved 0x18 + key_phase 0x04 + pn_len 0x03).
    hdr_scratch[0] = static_cast<u8>(hdr_scratch[0] ^ (mask[0] & 0x1Fu));

    const u8 pn_len = static_cast<u8>((hdr_scratch[0] & 0x03u) + 1u);
    const usize body_len = packet_len - pn_offset;
    if (body_len < static_cast<usize>(pn_len) + kQuicAeadTagLen)
        return false;

    u32 truncated_pn = 0;
    for (u8 i = 0; i < pn_len; ++i)
    {
        hdr_scratch[pn_offset + i] = static_cast<u8>(hdr_scratch[pn_offset + i] ^ mask[1u + i]);
        truncated_pn = (truncated_pn << 8) | static_cast<u32>(hdr_scratch[pn_offset + i]);
    }

    const u64 full_pn = QuicDecodePacketNumber(largest_pn, truncated_pn, static_cast<u8>(pn_len * 8u));

    const usize aad_len = pn_offset + pn_len;
    const usize ct_len = body_len - pn_len - kQuicAeadTagLen;
    if (ct_len > out_cap || ct_len > 0x7FFFFFFFu)
        return false;

    u8 nonce[kQuicIvLen] = {};
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    BuildAeadNonce(keys.iv, full_pn, nonce);

    const u8* ct_ptr = packet + aad_len;
    const u8* tag_ptr = ct_ptr + ct_len;
    if (!crypto::AesGcm128Decrypt(keys.key, nonce, hdr_scratch, static_cast<u32>(aad_len), ct_ptr,
                                  static_cast<u32>(ct_len), tag_ptr, out_plaintext))
        return false;

    // RFC 9001 §5.4.1 / RFC 9000 §17.3.1: check reserved bits strictly after AEAD verification.
    if ((hdr_scratch[0] & 0x18u) != 0)
    {
        crypto::VolatileZero(out_plaintext, ct_len);
        if (out_protocol_violation != nullptr)
            *out_protocol_violation = true;
        return false;
    }

    hdr.first_byte = hdr_scratch[0];
    hdr.spin_bit = ((hdr_scratch[0] & 0x20u) != 0);
    hdr.key_phase = ((hdr_scratch[0] & 0x04u) != 0);
    hdr.pn_len = pn_len;
    *out_hdr = hdr;
    *out_packet_number = full_pn;
    *out_plaintext_len = ct_len;
    return true;
}

// ---------------------------------------------------------------------------
// RFC 9114 HTTP/3 Framing & RFC 9204 QPACK Static Table
// ---------------------------------------------------------------------------

bool H3DecodeFrame(const u8* buf, usize len, H3Frame* out, usize* out_consumed)
{
    if (buf == nullptr || out == nullptr || out_consumed == nullptr || len == 0)
        return false;

    u64 ftype = 0;
    u64 flen = 0;
    usize off = 0;
    usize c = 0;
    if (!QuicDecodeVarInt(buf, len, &ftype, &c))
        return false;
    off += c;

    // RFC 9114 §7.2.8: HTTP/2 frame types reserved and MUST be treated as H3_FRAME_UNEXPECTED.
    if (ftype == 0x02u || ftype == 0x06u || ftype == 0x08u || ftype == 0x09u)
        return false;

    if (!QuicDecodeVarInt(buf + off, len - off, &flen, &c))
        return false;
    off += c;
    if (flen > len - off)
        return false;

    out->type = ftype;
    out->length = flen;
    out->payload = buf + off;
    *out_consumed = off + static_cast<usize>(flen);
    return true;
}

bool H3EncodeFrame(u64 type, const u8* payload, usize payload_len, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr)
        return false;
    if (payload == nullptr && payload_len > 0)
        return false;
    if (type == 0x02u || type == 0x06u || type == 0x08u || type == 0x09u)
        return false;

    usize off = 0;
    usize w = 0;
    if (!QuicEncodeVarInt(type, out + off, cap - off, &w))
        return false;
    off += w;
    if (!QuicEncodeVarInt(static_cast<u64>(payload_len), out + off, cap - off, &w))
        return false;
    off += w;
    if (payload_len > cap - off)
        return false;
    if (payload_len > 0)
        CopyMem(out + off, payload, payload_len);
    off += payload_len;
    *out_written = off;
    return true;
}

bool H3DecodeSettings(const u8* payload, usize len, H3Settings* out)
{
    if (out == nullptr || (payload == nullptr && len > 0))
        return false;

    *out = H3Settings{};
    usize off = 0;
    while (off < len)
    {
        u64 id = 0;
        u64 val = 0;
        usize c = 0;
        if (!QuicDecodeVarInt(payload + off, len - off, &id, &c))
            return false;
        off += c;
        if (!QuicDecodeVarInt(payload + off, len - off, &val, &c))
            return false;
        off += c;

        // RFC 9114 §7.2.4.1: HTTP/2 settings identifiers 0x02..0x05 are forbidden.
        if (id >= 0x02u && id <= 0x05u)
            return false;

        // Reject duplicate setting identifiers.
        for (u32 i = 0; i < out->count; ++i)
        {
            if (out->entries[i].id == id)
                return false;
        }
        if (out->count >= kH3MaxSettings)
            return false;
        out->entries[out->count++] = H3Setting{id, val};
    }
    return true;
}

bool H3EncodeSettings(const H3Settings& settings, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr || settings.count > kH3MaxSettings)
        return false;

    usize off = 0;
    usize w = 0;
    for (u32 i = 0; i < settings.count; ++i)
    {
        const u64 id = settings.entries[i].id;
        if (id >= 0x02u && id <= 0x05u)
            return false;
        if (!QuicEncodeVarInt(id, out + off, cap - off, &w))
            return false;
        off += w;
        if (!QuicEncodeVarInt(settings.entries[i].value, out + off, cap - off, &w))
            return false;
        off += w;
    }
    *out_written = off;
    return true;
}

bool QpackStaticTableLookup(u32 index, QpackHeaderEntry* out)
{
    if (out == nullptr || index >= 99u)
        return false;
    *out = kQpackStaticTable[index];
    return true;
}

bool QpackEncodeStaticIndexedField(u32 index, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr || index >= 99u || cap == 0)
        return false;

    // RFC 9204 §4.5.2 Indexed Field Line with static bit T=1: `11xxxxxx` (6-bit prefix).
    constexpr u32 kPrefixMax = 63u;
    if (index < kPrefixMax)
    {
        out[0] = static_cast<u8>(0xC0u | index);
        *out_written = 1u;
        return true;
    }

    if (cap < 2u)
        return false;
    out[0] = static_cast<u8>(0xC0u | kPrefixMax);
    u32 rem = index - kPrefixMax; // 0..35 for static table (fits in 1 continuation byte)
    out[1] = static_cast<u8>(rem & 0x7Fu);
    *out_written = 2u;
    return true;
}

bool QpackDecodeStaticIndexedField(const u8* buf, usize len, u32* out_index, usize* out_consumed)
{
    if (buf == nullptr || out_index == nullptr || out_consumed == nullptr || len == 0)
        return false;
    // Must have pattern `11xxxxxx` (Indexed Field Line, Static table T=1).
    if ((buf[0] & 0xC0u) != 0xC0u)
        return false;

    constexpr u32 kPrefixMax = 63u;
    u32 val = static_cast<u32>(buf[0] & 0x3Fu);
    if (val < kPrefixMax)
    {
        *out_index = val;
        *out_consumed = 1u;
        return true;
    }

    usize off = 1u;
    u32 shift = 0;
    while (off < len)
    {
        const u8 b = buf[off++];
        if (shift >= 28u)
            return false; // overflow guard
        val += static_cast<u32>(b & 0x7Fu) << shift;
        if (val >= 99u)
            return false; // out of static table range
        if ((b & 0x80u) == 0)
        {
            *out_index = val;
            *out_consumed = off;
            return true;
        }
        shift += 7u;
    }
    return false; // truncated continuation
}

} // namespace duetos::net::quic
