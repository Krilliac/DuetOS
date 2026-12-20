#include "net/net_adv_selftest.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "net/doh.h"
#include "net/mdns.h"
#include "net/quic.h"

namespace duetos::net
{

namespace
{

void EmitPass(const char* label)
{
    arch::SerialWrite("[net-adv-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[net-adv-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xF0A8u);
}

bool BytesEqual(const u8* a, const u8* b, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

bool CStrEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    usize i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
            return false;
        ++i;
    }
    return a[i] == b[i];
}

#if defined(_MSC_VER) && !defined(__clang__)
#define NET_ADV_NOINLINE __declspec(noinline)
#else
#define NET_ADV_NOINLINE __attribute__((noinline))
#endif

// ---------------------------------------------------------------------------
// 1. RFC 9001 Appendix A.1 / A.2 Client Initial KAT
// ---------------------------------------------------------------------------
NET_ADV_NOINLINE bool TestQuicInitialVector()
{
    using namespace duetos::net::quic;

    static constexpr u8 kRfc9001Dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    static constexpr u8 kExpInitSec[32] = {
        0x7d, 0xb5, 0xdf, 0x06, 0xe7, 0xa6, 0x9e, 0x43, 0x24, 0x96, 0xad, 0xed, 0xb0, 0x08, 0x51, 0x92,
        0x35, 0x95, 0x22, 0x15, 0x96, 0xae, 0x2a, 0xe9, 0xfb, 0x81, 0x15, 0xc1, 0xe9, 0xed, 0x0a, 0x44,
    };
    static constexpr u8 kExpClientSec[32] = {
        0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03, 0x23, 0xc4,
        0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35, 0x7a, 0xea,
    };
    static constexpr u8 kExpClientKey[16] = {
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    };
    static constexpr u8 kExpClientIv[12] = {
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    };
    static constexpr u8 kExpClientHp[16] = {
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2,
    };
    static constexpr u8 kExpServerKey[16] = {
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37,
    };

    QuicInitialSecrets secrets{};
    if (!QuicDeriveInitialSecrets(kRfc9001Dcid, sizeof(kRfc9001Dcid), &secrets))
        return false;
    if (!BytesEqual(secrets.initial_secret, kExpInitSec, 32u) ||
        !BytesEqual(secrets.client_initial_secret, kExpClientSec, 32u) ||
        !BytesEqual(secrets.client.key, kExpClientKey, 16u) || !BytesEqual(secrets.client.iv, kExpClientIv, 12u) ||
        !BytesEqual(secrets.client.hp, kExpClientHp, 16u) || !BytesEqual(secrets.server.key, kExpServerKey, 16u))
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    // RFC 9001 Appendix A.2 Client Initial CRYPTO frame (245 bytes).
    static constexpr u8 kRfc9001ClientHelloCrypto[245] = {
        0x06, 0x00, 0x40, 0xf1, 0x01, 0x00, 0x00, 0xed, 0x03, 0x03, 0xeb, 0xf8, 0xfa, 0x56, 0xf1, 0x29, 0x39, 0xb9,
        0x58, 0x4a, 0x38, 0x96, 0x47, 0x2e, 0xc4, 0x0b, 0xb8, 0x63, 0xcf, 0xd3, 0xe8, 0x68, 0x04, 0xfe, 0x3a, 0x47,
        0xf0, 0x6a, 0x2b, 0x69, 0x48, 0x4c, 0x00, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00, 0x00, 0xc0, 0x00,
        0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
        0x6d, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04, 0x61, 0x6c, 0x70, 0x6e, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x93, 0x70, 0xb2, 0xc9, 0xca, 0xa4,
        0x7f, 0xba, 0xba, 0xf4, 0x55, 0x9f, 0xed, 0xba, 0x75, 0x3d, 0xe1, 0x71, 0xfa, 0x71, 0xf5, 0x0f, 0x1c, 0xe1,
        0x5d, 0x43, 0xe9, 0x94, 0xec, 0x74, 0xd7, 0x48, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00,
        0x10, 0x00, 0x0e, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x00,
        0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01, 0x00, 0x39, 0x00, 0x32, 0x04, 0x08, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x05, 0x04, 0x80, 0x00, 0xff, 0xff, 0x07, 0x04, 0x80, 0x00, 0xff,
        0xff, 0x08, 0x01, 0x10, 0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x09, 0x01, 0x10, 0x0f, 0x08, 0x83, 0x94, 0xc8,
        0xf0, 0x3e, 0x51, 0x57, 0x08, 0x06, 0x04, 0x80, 0x00, 0xff, 0xff,
    };

    // Exact RFC 9001 Appendix A.2 expected protected prefix (38 bytes) and 16-byte GCM tag.
    static constexpr u8 kExpWirePrefix[38] = {
        0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57,
        0x08, 0x00, 0x00, 0x44, 0x9e, 0x7b, 0x9a, 0xec, 0x34, 0xd1, 0xb1, 0xc9, 0x8d,
        0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b,
    };
    static constexpr u8 kExpWireTag[16] = {
        0xe2, 0x21, 0xaf, 0x44, 0x86, 0x00, 0x18, 0xab, 0x08, 0x56, 0x97, 0x2e, 0x19, 0x4c, 0xd9, 0x34,
    };

    static u8 plaintext[1162];
    static u8 protected_pkt[1200];
    static u8 decrypted[1162];
    for (usize i = 0; i < sizeof(plaintext); ++i)
        plaintext[i] = (i < sizeof(kRfc9001ClientHelloCrypto)) ? kRfc9001ClientHelloCrypto[i] : 0u;

    QuicLongHeader hdr{};
    hdr.type = QuicPacketType::Initial;
    hdr.version = kQuicVersion1;
    hdr.dcid.len = 8u;
    for (usize i = 0; i < 8u; ++i)
        hdr.dcid.bytes[i] = kRfc9001Dcid[i];

    usize protected_len = 0;
    if (!QuicProtectInitialPacket(secrets.client, hdr, /*packet_number=*/2u, /*pn_len=*/4u, plaintext,
                                  sizeof(plaintext), protected_pkt, sizeof(protected_pkt), &protected_len))
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    if (protected_len != 1200u || !BytesEqual(protected_pkt, kExpWirePrefix, sizeof(kExpWirePrefix)) ||
        !BytesEqual(protected_pkt + 1200u - 16u, kExpWireTag, 16u))
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    // Unprotect + decrypt back and decode CRYPTO + PADDING frames.
    QuicLongHeader dec_hdr{};
    u64 dec_pn = 0;
    usize dec_len = 0;
    if (!QuicUnprotectInitialPacket(secrets.client, protected_pkt, protected_len, /*largest_pn=*/0u, &dec_hdr, &dec_pn,
                                    decrypted, sizeof(decrypted), &dec_len))
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    if (dec_pn != 2u || dec_hdr.pn_len != 4u || dec_len != sizeof(plaintext) ||
        !BytesEqual(decrypted, plaintext, sizeof(plaintext)))
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    QuicFrame f_crypto{};
    usize consumed = 0;
    if (!QuicDecodeFrame(decrypted, dec_len, &f_crypto, &consumed) || f_crypto.type != kQuicFrameCrypto ||
        f_crypto.offset != 0u || f_crypto.data_len != 241u || consumed != 245u)
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    QuicFrame f_pad{};
    usize pad_consumed = 0;
    if (!QuicDecodeFrame(decrypted + consumed, dec_len - consumed, &f_pad, &pad_consumed) ||
        f_pad.type != kQuicFramePadding || f_pad.padding_len != 917u || consumed + pad_consumed != dec_len)
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    // Tampered tag MUST fail authentication.
    protected_pkt[1199] ^= 0x01u;
    if (QuicUnprotectInitialPacket(secrets.client, protected_pkt, protected_len, 0u, &dec_hdr, &dec_pn, decrypted,
                                   sizeof(decrypted), &dec_len))
    {
        QuicWipeInitialSecrets(&secrets);
        return false;
    }

    QuicWipeInitialSecrets(&secrets);
    return true;
}

// ---------------------------------------------------------------------------
// 2. QUIC / HTTP3 Frame & Transport Parameter Round-Trips
// ---------------------------------------------------------------------------
NET_ADV_NOINLINE bool TestQuicH3Frames()
{
    using namespace duetos::net::quic;

    // Varint round-trip (1, 2, 4, 8 bytes).
    static constexpr u64 kVarInts[4] = {37u, 15293u, 494878333u, 151288809941952652ULL};
    static constexpr usize kVarLens[4] = {1u, 2u, 4u, 8u};
    for (usize i = 0; i < 4u; ++i)
    {
        u8 buf[8] = {};
        usize w = 0;
        u64 val = 0;
        usize c = 0;
        if (!QuicEncodeVarInt(kVarInts[i], buf, sizeof(buf), &w) || w != kVarLens[i])
            return false;
        if (!QuicDecodeVarInt(buf, w, &val, &c) || val != kVarInts[i] || c != w)
            return false;
    }

    // RFC 9000 Appendix A.3 packet number decode.
    if (QuicDecodePacketNumber(0xa82f30eaULL, 0x9b32u, 16u) != 0xa82f9b32ULL)
        return false;

    // STREAM frame round-trip.
    static constexpr u8 kPayload[5] = {'h', 'e', 'l', 'l', 'o'};
    QuicFrame sf{};
    sf.type = kQuicFrameStreamBase;
    sf.stream_id = 4u;
    sf.offset = 128u;
    sf.data = kPayload;
    sf.data_len = sizeof(kPayload);
    sf.stream_has_offset = true;
    sf.stream_has_length = true;
    sf.stream_fin = true;

    u8 fbuf[64] = {};
    usize fw = 0;
    if (!QuicEncodeFrame(sf, fbuf, sizeof(fbuf), &fw))
        return false;
    QuicFrame dec_sf{};
    usize fc = 0;
    if (!QuicDecodeFrame(fbuf, fw, &dec_sf, &fc) || fc != fw || dec_sf.stream_id != 4u || dec_sf.offset != 128u ||
        !dec_sf.stream_fin || dec_sf.data_len != 5u || !BytesEqual(dec_sf.data, kPayload, 5u))
        return false;

    // Transport parameters round-trip.
    QuicTransportParams tp{};
    tp.has_max_idle_timeout = true;
    tp.max_idle_timeout = 30000u;
    tp.has_initial_max_data = true;
    tp.initial_max_data = 1048576u;
    tp.disable_active_migration = true;

    u8 tpbuf[128] = {};
    usize tpw = 0;
    if (!QuicEncodeTransportParams(tp, tpbuf, sizeof(tpbuf), &tpw))
        return false;
    QuicTransportParams dec_tp{};
    if (!QuicDecodeTransportParams(tpbuf, tpw, &dec_tp) || !dec_tp.has_max_idle_timeout ||
        dec_tp.max_idle_timeout != 30000u || !dec_tp.has_initial_max_data || dec_tp.initial_max_data != 1048576u ||
        !dec_tp.disable_active_migration)
        return false;

    // HTTP/3 SETTINGS + DATA frame + QPACK static table.
    H3Settings h3s{};
    h3s.entries[0] = {kH3SettingMaxFieldSectionSize, 16384u};
    h3s.entries[1] = {kH3SettingQpackMaxTableCapacity, 0u};
    h3s.count = 2u;

    u8 spayload[32] = {};
    usize splen = 0;
    if (!H3EncodeSettings(h3s, spayload, sizeof(spayload), &splen))
        return false;

    u8 h3wire[64] = {};
    usize h3w = 0;
    if (!H3EncodeFrame(kH3FrameSettings, spayload, splen, h3wire, sizeof(h3wire), &h3w))
        return false;

    H3Frame h3f{};
    usize h3c = 0;
    if (!H3DecodeFrame(h3wire, h3w, &h3f, &h3c) || h3c != h3w || h3f.type != kH3FrameSettings)
        return false;

    H3Settings dec_h3s{};
    if (!H3DecodeSettings(h3f.payload, static_cast<usize>(h3f.length), &dec_h3s) || dec_h3s.count != 2u ||
        dec_h3s.entries[0].value != 16384u)
        return false;

    QpackHeaderEntry qe{};
    if (!QpackStaticTableLookup(17u, &qe) || !CStrEqual(qe.name, ":method") || !CStrEqual(qe.value, "GET"))
        return false;
    if (!QpackStaticTableLookup(44u, &qe) || !CStrEqual(qe.name, "content-type") ||
        !CStrEqual(qe.value, "application/dns-message"))
        return false;

    return true;
}

// ---------------------------------------------------------------------------
// 3. mDNS `.local` Query/Reply + Compression-Loop Rejection
// ---------------------------------------------------------------------------
NET_ADV_NOINLINE bool TestMdnsCodecAndResponder()
{
    using namespace duetos::net::mdns;

    static constexpr u8 kHostIp4[4] = {192u, 168u, 1u, 42u};
    static constexpr u8 kHostIp6[16] = {
        0xfeu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u,
    };
    static constexpr u8 kTxt[7] = {6u, 'p', 'a', 't', 'h', '=', '/'};

    // Keep large responder/packet structs off the 16 KiB kernel boot stack.
    static MdnsResponder resp;
    static MdnsPacket reply;
    if (!resp.Init("duetos.local", kHostIp4, kHostIp6))
        return false;
    if (!resp.RegisterService("_http._tcp.local", "DuetOS._http._tcp.local", 8080u, kTxt, sizeof(kTxt)))
        return false;

    // Query A for duetos.local.
    u8 qbuf[128] = {};
    usize qlen = 0;
    if (!MdnsBuildQuery("duetos.local", kDnsTypeA, false, qbuf, sizeof(qbuf), &qlen))
        return false;

    u8 rbuf[512] = {};
    usize rlen = 0;
    if (!resp.HandleQuery(qbuf, qlen, rbuf, sizeof(rbuf), &rlen))
        return false;

    if (!MdnsDecodePacket(rbuf, rlen, &reply) || reply.answer_count != 1u || reply.answers[0].type != kDnsTypeA ||
        !reply.answers[0].cache_flush || !BytesEqual(reply.answers[0].ipv4, kHostIp4, 4u))
        return false;

    // The same query from a source port other than 5353 is a legacy unicast query (RFC 6762 6.7):
    // the reply echoes the ID and the question, caps the TTL at 10 s and carries no cache-flush bit.
    qbuf[0] = 0x5au;
    qbuf[1] = 0xa5u;
    if (!resp.HandleQueryFrom(qbuf, qlen, 40000u, rbuf, sizeof(rbuf), &rlen))
        return false;
    if (!MdnsDecodePacket(rbuf, rlen, &reply) || reply.header.id != 0x5aa5u || reply.question_count != 1u ||
        reply.questions[0].unicast_response || reply.answer_count != 1u || reply.answers[0].type != kDnsTypeA ||
        reply.answers[0].cache_flush || reply.answers[0].ttl == 0u || reply.answers[0].ttl > 10u)
        return false;

    // Query PTR for _http._tcp.local.
    if (!MdnsBuildQuery("_http._tcp.local", kDnsTypePtr, false, qbuf, sizeof(qbuf), &qlen))
        return false;
    if (!resp.HandleQuery(qbuf, qlen, rbuf, sizeof(rbuf), &rlen))
        return false;
    if (!MdnsDecodePacket(rbuf, rlen, &reply) || reply.answer_count != 1u || reply.answers[0].type != kDnsTypePtr ||
        reply.answers[0].cache_flush || !MdnsNamesEqual(reply.answers[0].target, "DuetOS._http._tcp.local") ||
        reply.additional_count < 3u)
        return false;

    // Crafted cyclic compression pointer (self-loop at offset 12: 0xC0 0x0C) MUST be rejected.
    static constexpr u8 kCyclicPkt[18] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
    };
    if (MdnsDecodePacket(kCyclicPkt, sizeof(kCyclicPkt), &reply))
        return false;

    return true;
}

// ---------------------------------------------------------------------------
// 4. DoH RFC 8484 GET + POST Loopback Transport Round-Trip
// ---------------------------------------------------------------------------
struct LoopbackDohServer
{
    u8 rx[1024] = {};
    usize rx_len = 0;
    u8 tx[512] = {};
    usize tx_len = 0;
    usize tx_pos = 0;
    bool built_response = false;
};

bool BuildLoopbackDohResponse(LoopbackDohServer* srv)
{
    using namespace duetos::net::doh;

    // Extract DNS query wire bytes from either GET /dns-query?dns=... or POST /dns-query body.
    u8 dns_req[256] = {};
    usize dns_req_len = 0;

    if (srv->rx_len >= 4u && srv->rx[0] == 'G' && srv->rx[1] == 'E' && srv->rx[2] == 'T' && srv->rx[3] == ' ')
    {
        // Locate "?dns=" and extract until space.
        usize start = 0;
        for (usize i = 4u; i + 5u < srv->rx_len; ++i)
        {
            if (srv->rx[i] == '?' && srv->rx[i + 1u] == 'd' && srv->rx[i + 2u] == 'n' && srv->rx[i + 3u] == 's' &&
                srv->rx[i + 4u] == '=')
            {
                start = i + 5u;
                break;
            }
        }
        if (start == 0)
            return false;
        usize end = start;
        while (end < srv->rx_len && srv->rx[end] != ' ' && srv->rx[end] != '&')
            ++end;
        if (!DohBase64UrlDecode(reinterpret_cast<const char*>(srv->rx + start), end - start, dns_req, sizeof(dns_req),
                                &dns_req_len))
            return false;
    }
    else if (srv->rx_len >= 5u && srv->rx[0] == 'P' && srv->rx[1] == 'O' && srv->rx[2] == 'S' && srv->rx[3] == 'T' &&
             srv->rx[4] == ' ')
    {
        // Find "\r\n\r\n".
        usize body_off = 0;
        for (usize i = 0; i + 3u < srv->rx_len; ++i)
        {
            if (srv->rx[i] == '\r' && srv->rx[i + 1u] == '\n' && srv->rx[i + 2u] == '\r' && srv->rx[i + 3u] == '\n')
            {
                body_off = i + 4u;
                break;
            }
        }
        if (body_off == 0 || body_off >= srv->rx_len)
            return false;
        dns_req_len = srv->rx_len - body_off;
        if (dns_req_len > sizeof(dns_req))
            return false;
        for (usize i = 0; i < dns_req_len; ++i)
            dns_req[i] = srv->rx[body_off + i];
    }
    else
    {
        return false;
    }

    if (dns_req_len < 17u)
        return false;

    // Inspect QTYPE (last 4 bytes before end of single-question query: QTYPE[2], QCLASS[2]).
    const u16 qtype = static_cast<u16>((static_cast<u16>(dns_req[dns_req_len - 4u]) << 8) | dns_req[dns_req_len - 3u]);

    // Build wire DNS response echoing header + question + 1 answer (compressed pointer 0xC0 0x0C).
    u8 dns_resp[256] = {};
    usize dlen = dns_req_len;
    for (usize i = 0; i < dns_req_len; ++i)
        dns_resp[i] = dns_req[i];
    dns_resp[2] = 0x81u; // QR=1, RD=1
    dns_resp[3] = 0x80u; // RA=1, RCODE=0
    dns_resp[6] = 0x00u;
    dns_resp[7] = 0x01u; // ANCOUNT=1

    // Answer: pointer to offset 12 (0xC0 0x0C), type, class IN, TTL=300, rdlen, rdata.
    dns_resp[dlen++] = 0xC0u;
    dns_resp[dlen++] = 0x0Cu;
    dns_resp[dlen++] = static_cast<u8>((qtype >> 8) & 0xFFu);
    dns_resp[dlen++] = static_cast<u8>(qtype & 0xFFu);
    dns_resp[dlen++] = 0x00u;
    dns_resp[dlen++] = 0x01u; // IN
    dns_resp[dlen++] = 0x00u;
    dns_resp[dlen++] = 0x00u;
    dns_resp[dlen++] = 0x01u;
    dns_resp[dlen++] = 0x2Cu; // TTL = 300

    if (qtype == static_cast<u16>(DohRecordType::A))
    {
        dns_resp[dlen++] = 0x00u;
        dns_resp[dlen++] = 0x04u;
        dns_resp[dlen++] = 93u;
        dns_resp[dlen++] = 184u;
        dns_resp[dlen++] = 216u;
        dns_resp[dlen++] = 34u;
    }
    else if (qtype == static_cast<u16>(DohRecordType::AAAA))
    {
        static constexpr u8 kIp6[16] = {
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46,
        };
        dns_resp[dlen++] = 0x00u;
        dns_resp[dlen++] = 0x10u;
        for (usize i = 0; i < 16u; ++i)
            dns_resp[dlen++] = kIp6[i];
    }
    else
    {
        return false;
    }

    // Wrap in HTTP/1.1 200 OK response with Content-Type: application/dns-message.
    static constexpr char kHdrPrefix[] = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ";
    usize p = 0;
    for (usize i = 0; kHdrPrefix[i] != '\0'; ++i)
        srv->tx[p++] = static_cast<u8>(kHdrPrefix[i]);

    // Decimal length.
    char rev[12];
    usize rn = 0;
    usize tmp = dlen;
    while (tmp > 0)
    {
        rev[rn++] = static_cast<char>('0' + (tmp % 10u));
        tmp /= 10u;
    }
    for (usize i = 0; i < rn; ++i)
        srv->tx[p++] = static_cast<u8>(rev[rn - 1u - i]);

    static constexpr char kHdrEnd[] = "\r\n\r\n";
    for (usize i = 0; kHdrEnd[i] != '\0'; ++i)
        srv->tx[p++] = static_cast<u8>(kHdrEnd[i]);
    for (usize i = 0; i < dlen; ++i)
        srv->tx[p++] = dns_resp[i];

    srv->tx_len = p;
    srv->tx_pos = 0;
    srv->built_response = true;
    return true;
}

i64 LoopbackWrite(void* ctx, const u8* buf, u32 len)
{
    auto* srv = static_cast<LoopbackDohServer*>(ctx);
    if (srv->rx_len + len > sizeof(srv->rx))
        return -1;
    for (u32 i = 0; i < len; ++i)
        srv->rx[srv->rx_len++] = buf[i];
    return static_cast<i64>(len);
}

i64 LoopbackRead(void* ctx, u8* buf, u32 len)
{
    auto* srv = static_cast<LoopbackDohServer*>(ctx);
    if (!srv->built_response)
    {
        if (!BuildLoopbackDohResponse(srv))
            return -1;
    }
    if (srv->tx_pos >= srv->tx_len)
        return 0;
    const usize avail = srv->tx_len - srv->tx_pos;
    const usize take = (len < avail) ? static_cast<usize>(len) : avail;
    for (usize i = 0; i < take; ++i)
        buf[i] = srv->tx[srv->tx_pos + i];
    srv->tx_pos += take;
    return static_cast<i64>(take);
}

NET_ADV_NOINLINE bool TestDohLoopback()
{
    using namespace duetos::net::doh;

    // 1. DoH GET /dns-query?dns=... for A record.
    {
        LoopbackDohServer srv{};
        http::HttpTransport transport{LoopbackRead, LoopbackWrite, &srv};
        DohRequestConfig cfg{};
        cfg.host = "dns.duetos.local";
        cfg.path = "/dns-query";
        cfg.method = DohMethod::Get;
        cfg.txid = 0u;

        DohDnsResponse resp{};
        u16 status = 0;
        if (DohResolve(cfg, "example.com", DohRecordType::A, &transport, &resp, &status) != DohStatus::Ok)
            return false;
        static constexpr u8 kExpIp4[4] = {93u, 184u, 216u, 34u};
        if (status != 200u || resp.rcode != 0u || resp.ipv4_count != 1u || !BytesEqual(resp.ipv4_addrs[0], kExpIp4, 4u))
            return false;
    }

    // 2. DoH POST /dns-query for AAAA record.
    {
        LoopbackDohServer srv{};
        http::HttpTransport transport{LoopbackRead, LoopbackWrite, &srv};
        DohRequestConfig cfg{};
        cfg.host = "dns.duetos.local";
        cfg.path = "/dns-query";
        cfg.method = DohMethod::Post;
        cfg.txid = 0u;

        DohDnsResponse resp{};
        u16 status = 0;
        if (DohResolve(cfg, "example.com", DohRecordType::AAAA, &transport, &resp, &status) != DohStatus::Ok)
            return false;
        static constexpr u8 kExpIp6[16] = {
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46,
        };
        if (status != 200u || resp.rcode != 0u || resp.ipv6_count != 1u ||
            !BytesEqual(resp.ipv6_addrs[0], kExpIp6, 16u))
            return false;
    }

    return true;
}

} // namespace

void NetAdvSelfTest()
{
    if (!TestQuicInitialVector())
    {
        EmitFail("quic-rfc9001-initial");
        return;
    }
    EmitPass("quic-rfc9001-initial");

    if (!TestQuicH3Frames())
    {
        EmitFail("quic-h3-frames");
        return;
    }
    EmitPass("quic-h3-frames");

    if (!TestMdnsCodecAndResponder())
    {
        EmitFail("mdns-local-responder");
        return;
    }
    EmitPass("mdns-local-responder");

    if (!TestDohLoopback())
    {
        EmitFail("doh-get-post-loopback");
        return;
    }
    EmitPass("doh-get-post-loopback");

    EmitPass("all");
}

} // namespace duetos::net
