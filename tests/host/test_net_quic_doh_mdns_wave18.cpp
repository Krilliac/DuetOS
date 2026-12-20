// tests/host/test_net_quic_doh_mdns_wave18.cpp
//
// Wave 18 host regression test suite covering Advanced Network Protocols Phase 2:
//   1. QUIC v1 (RFC 9000/9001): variable-length integers (valid + malformed/truncated),
//      Long & Short headers, packet number decoding (Appendix A.3), QUIC frames,
//      Transport Parameters TLV, RFC 9001 Appendix A.1/A.2 Client Initial KAT
//      (key derivation, header protection, AES-128-GCM protect/unprotect, tamper rejection).
//   2. HTTP/3 (RFC 9114) & QPACK Static Table (RFC 9204): DATA/HEADERS/CANCEL_PUSH/
//      SETTINGS/GOAWAY framing, forbidden H2 frame/setting rejection, static table lookup
//      and indexed field codec.
//   3. mDNS (RFC 6762): A/AAAA/PTR/SRV/TXT wire codec, cache-flush bit (0x8000),
//      compression pointer-loop / OOB / >16-jump rejection, and `duetos.local` responder.
//   4. DNS-over-HTTPS (RFC 8484): unpadded base64url (RFC 4648 §5), wire DNS A/AAAA
//      query/response codec, GET/POST + chunked round-trips over `HttpTransport`.
//   5. Boot self-test `NetAdvSelfTest()` serial log verification.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/doh.h"
#include "net/mdns.h"
#include "net/net_adv_selftest.h"
#include "net/quic.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net;

bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// ===========================================================================
// 1. QUIC VarInts (RFC 9000 §16 / Appendix A.1)
// ===========================================================================
void TestQuicVarInts()
{
    using namespace quic;

    // RFC 9000 Appendix A.1 vectors.
    {
        const u8 v1[1] = {0x25};
        const u8 v2[2] = {0x7b, 0xbd};
        const u8 v4[4] = {0x9d, 0x7f, 0x3e, 0x7d};
        const u8 v8[8] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c};
        const u8 v2_nonmin[2] = {0x40, 0x25}; // non-minimal encoding of 37

        u64 val = 0;
        usize c = 0;
        EXPECT_TRUE(QuicDecodeVarInt(v1, sizeof(v1), &val, &c));
        EXPECT_EQ(val, 37ULL);
        EXPECT_EQ(c, 1u);

        EXPECT_TRUE(QuicDecodeVarInt(v2, sizeof(v2), &val, &c));
        EXPECT_EQ(val, 15293ULL);
        EXPECT_EQ(c, 2u);

        EXPECT_TRUE(QuicDecodeVarInt(v4, sizeof(v4), &val, &c));
        EXPECT_EQ(val, 494878333ULL);
        EXPECT_EQ(c, 4u);

        EXPECT_TRUE(QuicDecodeVarInt(v8, sizeof(v8), &val, &c));
        EXPECT_EQ(val, 151288809941952652ULL);
        EXPECT_EQ(c, 8u);

        EXPECT_TRUE(QuicDecodeVarInt(v2_nonmin, sizeof(v2_nonmin), &val, &c));
        EXPECT_EQ(val, 37ULL);
        EXPECT_EQ(c, 2u);
    }

    // Boundary values round-trip.
    const u64 boundaries[] = {
        0ULL, 1ULL, 63ULL, 64ULL, 16383ULL, 16384ULL, 1073741823ULL, 1073741824ULL, kQuicMaxVarInt,
    };
    const usize expected_lens[] = {1u, 1u, 1u, 2u, 2u, 4u, 4u, 8u, 8u};
    for (usize i = 0; i < sizeof(boundaries) / sizeof(boundaries[0]); ++i)
    {
        u8 buf[8] = {};
        usize w = 0;
        EXPECT_TRUE(QuicEncodeVarInt(boundaries[i], buf, sizeof(buf), &w));
        EXPECT_EQ(w, expected_lens[i]);
        u64 dec = 0;
        usize c = 0;
        EXPECT_TRUE(QuicDecodeVarInt(buf, w, &dec, &c));
        EXPECT_EQ(dec, boundaries[i]);
        EXPECT_EQ(c, w);
    }

    // Malformed / truncated / overflow rejections.
    {
        u64 val = 0;
        usize c = 0;
        const u8 trunc2[1] = {0x40};
        const u8 trunc4[3] = {0x80, 0x00, 0x01};
        const u8 trunc8[7] = {0xC0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};

        EXPECT_FALSE(QuicDecodeVarInt(nullptr, 1u, &val, &c));
        EXPECT_FALSE(QuicDecodeVarInt(trunc2, 0u, &val, &c));
        EXPECT_FALSE(QuicDecodeVarInt(trunc2, sizeof(trunc2), &val, &c));
        EXPECT_FALSE(QuicDecodeVarInt(trunc4, sizeof(trunc4), &val, &c));
        EXPECT_FALSE(QuicDecodeVarInt(trunc8, sizeof(trunc8), &val, &c));

        u8 small[4] = {};
        usize w = 0;
        EXPECT_FALSE(QuicEncodeVarInt(kQuicMaxVarInt + 1ULL, small, sizeof(small), &w));
        EXPECT_FALSE(QuicEncodeVarInt(16384ULL, small, 3u, &w));
        EXPECT_FALSE(QuicEncodeVarInt(kQuicMaxVarInt, small, 4u, &w));
    }
}

// ===========================================================================
// 2. QUIC Long & Short Headers + Packet Number Decode
// ===========================================================================
void TestQuicHeadersAndPn()
{
    using namespace quic;

    // Long Header: Handshake, 0-RTT, Retry, VersionNegotiation round-trips.
    {
        QuicLongHeader h{};
        h.type = QuicPacketType::Handshake;
        h.version = kQuicVersion1;
        h.dcid.len = 4u;
        h.dcid.bytes[0] = 0xAA;
        h.dcid.bytes[1] = 0xBB;
        h.dcid.bytes[2] = 0xCC;
        h.dcid.bytes[3] = 0xDD;
        h.scid.len = 2u;
        h.scid.bytes[0] = 0x11;
        h.scid.bytes[1] = 0x22;
        h.pn_len = 2u;
        h.payload_length = 4u;

        u8 pkt[64] = {};
        usize hlen = 0;
        EXPECT_TRUE(QuicBuildLongHeader(h, pkt, sizeof(pkt), &hlen));
        // Append 4 dummy payload bytes so length check passes.
        QuicLongHeader parsed{};
        usize phlen = 0;
        EXPECT_TRUE(QuicParseLongHeader(pkt, hlen + 4u, &parsed, &phlen));
        EXPECT_EQ(phlen, hlen);
        EXPECT_EQ(parsed.type, QuicPacketType::Handshake);
        EXPECT_EQ(parsed.dcid.len, 4u);
        EXPECT_EQ(parsed.scid.len, 2u);
        EXPECT_EQ(parsed.pn_len, 2u);
        EXPECT_EQ(parsed.payload_length, 4ULL);

        // Truncated payload rejected.
        EXPECT_FALSE(QuicParseLongHeader(pkt, hlen + 3u, &parsed, &phlen));
    }

    // Retry packet round-trip.
    {
        QuicLongHeader r{};
        r.type = QuicPacketType::Retry;
        r.version = kQuicVersion1;
        r.dcid.len = 3u;
        r.dcid.bytes[0] = 1;
        r.dcid.bytes[1] = 2;
        r.dcid.bytes[2] = 3;
        r.token_len = 5u;
        for (u32 i = 0; i < 5u; ++i)
            r.token[i] = static_cast<u8>(0xA0u + i);
        for (u32 i = 0; i < 16u; ++i)
            r.retry_integrity_tag[i] = static_cast<u8>(i + 1u);

        u8 pkt[64] = {};
        usize w = 0;
        EXPECT_TRUE(QuicBuildLongHeader(r, pkt, sizeof(pkt), &w));
        QuicLongHeader pr{};
        usize ph = 0;
        EXPECT_TRUE(QuicParseLongHeader(pkt, w, &pr, &ph));
        EXPECT_EQ(pr.type, QuicPacketType::Retry);
        EXPECT_EQ(pr.token_len, 5u);
        EXPECT_TRUE(BytesEq(pr.token, r.token, 5u));
        EXPECT_TRUE(BytesEq(pr.retry_integrity_tag, r.retry_integrity_tag, 16u));

        // Retry shorter than 16-byte integrity tag rejected.
        EXPECT_FALSE(QuicParseLongHeader(pkt, w - 6u, &pr, &ph));
    }

    // Version Negotiation round-trip.
    {
        QuicLongHeader vn{};
        vn.type = QuicPacketType::VersionNegotiation;
        vn.version = kQuicVersionNegotiation;
        vn.dcid.len = 4u;
        vn.scid.len = 4u;
        vn.supported_version_count = 2u;
        vn.supported_versions[0] = kQuicVersion1;
        vn.supported_versions[1] = 0x6b3343cfu; // QUIC v2

        u8 pkt[64] = {};
        usize w = 0;
        EXPECT_TRUE(QuicBuildLongHeader(vn, pkt, sizeof(pkt), &w));
        QuicLongHeader pvn{};
        usize ph = 0;
        EXPECT_TRUE(QuicParseLongHeader(pkt, w, &pvn, &ph));
        EXPECT_EQ(pvn.type, QuicPacketType::VersionNegotiation);
        EXPECT_EQ(pvn.supported_version_count, 2u);
        EXPECT_EQ(pvn.supported_versions[0], kQuicVersion1);
        EXPECT_EQ(pvn.supported_versions[1], 0x6b3343cfu);

        // Non-multiple-of-4 trailing bytes rejected.
        EXPECT_FALSE(QuicParseLongHeader(pkt, w - 1u, &pvn, &ph));
    }

    // Reject oversized CID (> 20 bytes) and missing fixed bit (0x40).
    {
        u8 bad_cid[40] = {};
        bad_cid[0] = 0xC0u;
        bad_cid[4] = 0x01u;
        bad_cid[5] = 21u; // > kQuicMaxCidLen (20)
        QuicLongHeader out{};
        usize hl = 0;
        EXPECT_FALSE(QuicParseLongHeader(bad_cid, sizeof(bad_cid), &out, &hl));

        u8 bad_fixed[20] = {};
        bad_fixed[0] = 0x80u; // fixed bit 0x40 missing
        bad_fixed[4] = 0x01u;
        EXPECT_FALSE(QuicParseLongHeader(bad_fixed, sizeof(bad_fixed), &out, &hl));
    }

    // Short Header (1-RTT) round-trip + negative checks.
    {
        QuicShortHeader sh{};
        sh.spin_bit = true;
        sh.key_phase = true;
        sh.pn_len = 3u;
        sh.dcid.len = 8u;
        for (u8 i = 0; i < 8u; ++i)
            sh.dcid.bytes[i] = static_cast<u8>(0x10u + i);

        u8 buf[32] = {};
        usize w = 0;
        EXPECT_TRUE(QuicBuildShortHeader(sh, buf, sizeof(buf), &w));
        EXPECT_EQ(w, 9u);

        QuicShortHeader psh{};
        usize ph = 0;
        EXPECT_TRUE(QuicParseShortHeader(buf, w, 8u, &psh, &ph));
        EXPECT_EQ(ph, 9u);
        EXPECT_TRUE(psh.spin_bit);
        EXPECT_TRUE(psh.key_phase);
        EXPECT_EQ(psh.pn_len, 3u);
        EXPECT_TRUE(BytesEq(psh.dcid.bytes, sh.dcid.bytes, 8u));

        // Reject Long-Header bit set, missing fixed bit, or CID > 20.
        buf[0] |= 0x80u;
        EXPECT_FALSE(QuicParseShortHeader(buf, w, 8u, &psh, &ph));
        buf[0] = 0x00u;
        EXPECT_FALSE(QuicParseShortHeader(buf, w, 8u, &psh, &ph));
        buf[0] = 0x40u;
        EXPECT_FALSE(QuicParseShortHeader(buf, sizeof(buf), 21u, &psh, &ph));
    }

    // RFC 9000 Appendix A.3 Packet Number Decoding.
    EXPECT_EQ(QuicDecodePacketNumber(0xa82f30eaULL, 0x9b32u, 16u), 0xa82f9b32ULL);
    EXPECT_EQ(QuicDecodePacketNumber(0x0000ffffULL, 0x0001u, 16u), 0x00010001ULL);
    EXPECT_EQ(QuicDecodePacketNumber(0x00010000ULL, 0xfffeu, 16u), 0x0000fffeULL);
    EXPECT_EQ(QuicDecodePacketNumber(0ULL, 2u, 32u), 2ULL);
    EXPECT_EQ(QuicDecodePacketNumber(250ULL, 5u, 8u), 261ULL);
}

// ===========================================================================
// 3. QUIC Frames & Transport Parameters
// ===========================================================================
void TestQuicFramesAndTransportParams()
{
    using namespace quic;

    // ACK with ECN + extra range.
    {
        QuicFrame f{};
        f.type = kQuicFrameAckEcn;
        f.has_ecn = true;
        f.largest_acked = 100u;
        f.ack_delay = 25u;
        f.first_ack_range = 10u;
        f.ack_range_count = 1u;
        f.ack_ranges[0] = {2u, 5u};
        f.ect0_count = 42u;
        f.ect1_count = 1u;
        f.ecn_ce_count = 3u;

        u8 buf[64] = {};
        usize w = 0;
        EXPECT_TRUE(QuicEncodeFrame(f, buf, sizeof(buf), &w));
        QuicFrame d{};
        usize c = 0;
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &d, &c));
        EXPECT_EQ(c, w);
        EXPECT_TRUE(d.has_ecn);
        EXPECT_EQ(d.largest_acked, 100ULL);
        EXPECT_EQ(d.ack_range_count, 1u);
        EXPECT_EQ(d.ack_ranges[0].gap, 2ULL);
        EXPECT_EQ(d.ack_ranges[0].ack_range_length, 5ULL);
        EXPECT_EQ(d.ect0_count, 42ULL);

        // Reject underflowing ACK gap/range per RFC 9000 §19.3.1.
        QuicFrame underflow_ack = f;
        underflow_ack.type = kQuicFrameAck;
        underflow_ack.has_ecn = false;
        underflow_ack.largest_acked = 10u;
        underflow_ack.first_ack_range = 8u; // smallest = 2
        underflow_ack.ack_range_count = 1u;
        underflow_ack.ack_ranges[0] = {5u, 0u}; // gap + 2 = 7 > smallest (2)
        u8 bad_buf[64] = {};
        usize bad_w = 0;
        EXPECT_TRUE(QuicEncodeFrame(underflow_ack, bad_buf, sizeof(bad_buf), &bad_w));
        QuicFrame bad_dec{};
        usize bad_c = 0;
        EXPECT_FALSE(QuicDecodeFrame(bad_buf, bad_w, &bad_dec, &bad_c));
        EXPECT_EQ(d.ecn_ce_count, 3ULL);
    }

    // PING, MAX_DATA, CONNECTION_CLOSE (transport & app), HANDSHAKE_DONE.
    {
        const u8 reason[] = "idle timeout";
        QuicFrame cc{};
        cc.type = kQuicFrameConnectionCloseTransport;
        cc.error_code = 0x0au;
        cc.trigger_frame_type = kQuicFrameCrypto;
        cc.reason = reason;
        cc.reason_len = sizeof(reason) - 1u;

        u8 buf[64] = {};
        usize w = 0;
        EXPECT_TRUE(QuicEncodeFrame(cc, buf, sizeof(buf), &w));
        QuicFrame dcc{};
        usize c = 0;
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dcc, &c));
        EXPECT_EQ(c, w);
        EXPECT_FALSE(dcc.is_app_close);
        EXPECT_EQ(dcc.error_code, 0x0aULL);
        EXPECT_EQ(dcc.trigger_frame_type, kQuicFrameCrypto);
        EXPECT_EQ(dcc.reason_len, cc.reason_len);
        EXPECT_TRUE(BytesEq(dcc.reason, reason, cc.reason_len));

        // Truncated CONNECTION_CLOSE rejected.
        EXPECT_FALSE(QuicDecodeFrame(buf, w - 1u, &dcc, &c));

        QuicFrame hd{};
        hd.type = kQuicFrameHandshakeDone;
        EXPECT_TRUE(QuicEncodeFrame(hd, buf, sizeof(buf), &w));
        EXPECT_EQ(w, 1u);
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dcc, &c));
        EXPECT_EQ(dcc.type, kQuicFrameHandshakeDone);

        QuicFrame md{};
        md.type = kQuicFrameMaxData;
        md.max_data = 0x100000ULL;
        EXPECT_TRUE(QuicEncodeFrame(md, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dcc, &c));
        EXPECT_EQ(dcc.max_data, 0x100000ULL);
    }

    // Transport parameters: RFC 9001 A.2 real 50-byte ClientHello transport parameters!
    {
        static constexpr u8 kRfc9001Tp[50] = {
            0x04, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x05, 0x04, 0x80, 0x00, 0xff, 0xff, 0x07,
            0x04, 0x80, 0x00, 0xff, 0xff, 0x08, 0x01, 0x10, 0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x09, 0x01, 0x10,
            0x0f, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x06, 0x04, 0x80, 0x00, 0xff, 0xff,
        };
        QuicTransportParams tp{};
        EXPECT_TRUE(QuicDecodeTransportParams(kRfc9001Tp, sizeof(kRfc9001Tp), &tp));
        EXPECT_TRUE(tp.has_initial_max_data);
        EXPECT_EQ(tp.initial_max_data, kQuicMaxVarInt);
        EXPECT_EQ(tp.initial_max_stream_data_bidi_local, 65535ULL);
        EXPECT_EQ(tp.initial_max_stream_data_bidi_remote, 65535ULL);
        EXPECT_EQ(tp.initial_max_stream_data_uni, 65535ULL);
        EXPECT_EQ(tp.initial_max_streams_bidi, 16ULL);
        EXPECT_EQ(tp.initial_max_streams_uni, 16ULL);
        EXPECT_EQ(tp.max_idle_timeout, 30000ULL);
        EXPECT_TRUE(tp.has_initial_scid);
        EXPECT_EQ(tp.initial_scid.len, 8u);
        EXPECT_EQ(tp.initial_scid.bytes[0], 0x83u);

        // Unknown extension ID skipped; invalid max_udp_payload_size < 1200 rejected; duplicate rejected.
        const u8 unknown_tp[] = {0x40, 0x42, 0x02, 0xde, 0xad};
        EXPECT_TRUE(QuicDecodeTransportParams(unknown_tp, sizeof(unknown_tp), &tp));

        const u8 bad_udp_sz[] = {0x03, 0x02, 0x44, 0x00}; // 1024 < 1200
        EXPECT_FALSE(QuicDecodeTransportParams(bad_udp_sz, sizeof(bad_udp_sz), &tp));

        const u8 dup_tp[] = {0x01, 0x01, 0x10, 0x01, 0x01, 0x20};
        EXPECT_FALSE(QuicDecodeTransportParams(dup_tp, sizeof(dup_tp), &tp));
    }
}

// ===========================================================================
// 4. RFC 9001 Appendix A.1 / A.2 Initial Keys + Decrypt KAT
// ===========================================================================
void TestQuicRfc9001InitialKat()
{
    using namespace quic;

    static constexpr u8 kDcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    static constexpr u8 kExpServerSec[32] = {
        0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd, 0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44, 0xcc, 0x81,
        0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d, 0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda, 0x95, 0x1b,
    };
    static constexpr u8 kExpServerIv[12] = {
        0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e,
    };
    static constexpr u8 kExpServerHp[16] = {
        0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76, 0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14,
    };

    QuicInitialSecrets sec{};
    EXPECT_TRUE(QuicDeriveInitialSecrets(kDcid, sizeof(kDcid), &sec));
    EXPECT_TRUE(BytesEq(sec.server_initial_secret, kExpServerSec, 32u));
    EXPECT_TRUE(BytesEq(sec.server.iv, kExpServerIv, 12u));
    EXPECT_TRUE(BytesEq(sec.server.hp, kExpServerHp, 16u));

    // Verify RFC 9001 Appendix A.2 header protection mask directly.
    static constexpr u8 kSample[16] = {
        0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b,
    };
    static constexpr u8 kExpMask[5] = {0x43, 0x7b, 0x9a, 0xec, 0x36};
    u8 mask[5] = {};
    EXPECT_TRUE(QuicComputeHeaderProtectionMask(sec.client.hp, kSample, mask));
    EXPECT_TRUE(BytesEq(mask, kExpMask, 5u));

    // Round-trip Initial protect + unprotect + tamper detection.
    QuicLongHeader hdr{};
    hdr.type = QuicPacketType::Initial;
    hdr.version = kQuicVersion1;
    hdr.dcid.len = 8u;
    std::memcpy(hdr.dcid.bytes, kDcid, 8u);

    u8 pt[32] = {0x01}; // PING + 31 bytes PADDING
    u8 pkt[128] = {};
    usize pkt_len = 0;
    EXPECT_TRUE(QuicProtectInitialPacket(sec.client, hdr, 7ULL, 2u, pt, sizeof(pt), pkt, sizeof(pkt), &pkt_len));

    QuicLongHeader dhdr{};
    u64 dpn = 0;
    u8 dec[64] = {};
    usize dlen = 0;
    EXPECT_TRUE(QuicUnprotectInitialPacket(sec.client, pkt, pkt_len, 0ULL, &dhdr, &dpn, dec, sizeof(dec), &dlen));
    EXPECT_EQ(dpn, 7ULL);
    EXPECT_EQ(dhdr.pn_len, 2u);
    EXPECT_EQ(dlen, sizeof(pt));
    EXPECT_TRUE(BytesEq(dec, pt, sizeof(pt)));

    // Wrong key (server keys on client packet) MUST fail.
    EXPECT_FALSE(QuicUnprotectInitialPacket(sec.server, pkt, pkt_len, 0ULL, &dhdr, &dpn, dec, sizeof(dec), &dlen));

    // Tampered header byte (AAD) MUST fail.
    pkt[5] ^= 0x01u;
    EXPECT_FALSE(QuicUnprotectInitialPacket(sec.client, pkt, pkt_len, 0ULL, &dhdr, &dpn, dec, sizeof(dec), &dlen));
    pkt[5] ^= 0x01u;

    // Truncated packet (too short for HP sample) MUST fail.
    EXPECT_FALSE(QuicUnprotectInitialPacket(sec.client, pkt, 20u, 0ULL, &dhdr, &dpn, dec, sizeof(dec), &dlen));

    QuicWipeInitialSecrets(&sec);
}

// ===========================================================================
// 5. HTTP/3 Framing (RFC 9114) & QPACK Static Table (RFC 9204)
// ===========================================================================
void TestHttp3AndQpack()
{
    using namespace quic;

    // DATA, HEADERS, CANCEL_PUSH, GOAWAY frames.
    const u8 body[] = "duetos-h3";
    u8 wire[64] = {};
    usize w = 0;
    EXPECT_TRUE(H3EncodeFrame(kH3FrameData, body, sizeof(body) - 1u, wire, sizeof(wire), &w));
    H3Frame f{};
    usize c = 0;
    EXPECT_TRUE(H3DecodeFrame(wire, w, &f, &c));
    EXPECT_EQ(c, w);
    EXPECT_EQ(f.type, kH3FrameData);
    EXPECT_EQ(f.length, sizeof(body) - 1u);
    EXPECT_TRUE(BytesEq(f.payload, body, sizeof(body) - 1u));

    // GOAWAY & CANCEL_PUSH with varint IDs.
    u8 id_buf[8] = {};
    usize id_len = 0;
    EXPECT_TRUE(QuicEncodeVarInt(12u, id_buf, sizeof(id_buf), &id_len));
    EXPECT_TRUE(H3EncodeFrame(kH3FrameGoaway, id_buf, id_len, wire, sizeof(wire), &w));
    EXPECT_TRUE(H3DecodeFrame(wire, w, &f, &c));
    EXPECT_EQ(f.type, kH3FrameGoaway);
    EXPECT_TRUE(H3EncodeFrame(kH3FrameCancelPush, id_buf, id_len, wire, sizeof(wire), &w));
    EXPECT_TRUE(H3DecodeFrame(wire, w, &f, &c));
    EXPECT_EQ(f.type, kH3FrameCancelPush);

    // Forbidden HTTP/2 frame types (0x02, 0x06, 0x08, 0x09) rejected.
    const u8 bad_h2_frame[2] = {0x02, 0x00};
    EXPECT_FALSE(H3DecodeFrame(bad_h2_frame, sizeof(bad_h2_frame), &f, &c));
    EXPECT_FALSE(H3EncodeFrame(0x06u, nullptr, 0u, wire, sizeof(wire), &w));

    // Forbidden HTTP/2 settings (0x02..0x05) & duplicate setting ID rejected.
    const u8 bad_h2_setting[2] = {0x02, 0x01};
    H3Settings s{};
    EXPECT_FALSE(H3DecodeSettings(bad_h2_setting, sizeof(bad_h2_setting), &s));

    const u8 dup_setting[4] = {0x06, 0x10, 0x06, 0x20};
    EXPECT_FALSE(H3DecodeSettings(dup_setting, sizeof(dup_setting), &s));

    // QPACK static table lookup & indexed field codec (1-byte < 63 and 2-byte >= 63).
    QpackHeaderEntry e{};
    EXPECT_TRUE(QpackStaticTableLookup(0u, &e));
    EXPECT_STREQ(e.name, ":authority");
    EXPECT_TRUE(QpackStaticTableLookup(25u, &e));
    EXPECT_STREQ(e.name, ":status");
    EXPECT_STREQ(e.value, "200");
    EXPECT_TRUE(QpackStaticTableLookup(30u, &e));
    EXPECT_STREQ(e.name, "accept");
    EXPECT_STREQ(e.value, "application/dns-message");
    EXPECT_TRUE(QpackStaticTableLookup(98u, &e));
    EXPECT_STREQ(e.name, "x-frame-options");
    EXPECT_STREQ(e.value, "sameorigin");
    EXPECT_FALSE(QpackStaticTableLookup(99u, &e));

    const u32 test_indices[] = {0u, 17u, 30u, 44u, 62u, 63u, 71u, 98u};
    for (u32 idx : test_indices)
    {
        u8 qbuf[4] = {};
        usize qw = 0;
        EXPECT_TRUE(QpackEncodeStaticIndexedField(idx, qbuf, sizeof(qbuf), &qw));
        u32 dec_idx = 0;
        usize qc = 0;
        EXPECT_TRUE(QpackDecodeStaticIndexedField(qbuf, qw, &dec_idx, &qc));
        EXPECT_EQ(dec_idx, idx);
        EXPECT_EQ(qc, qw);
    }
}

// ===========================================================================
// 6. mDNS (RFC 6762) Codec, Pointer-Loop Attacks & Responder Registry
// ===========================================================================
void TestMdns()
{
    using namespace mdns;

    EXPECT_TRUE(MdnsIsLocalDomain("duetos.local"));
    EXPECT_TRUE(MdnsIsLocalDomain("DUETOS.LOCAL."));
    EXPECT_TRUE(MdnsIsLocalDomain("_http._tcp.local"));
    EXPECT_FALSE(MdnsIsLocalDomain("local"));
    EXPECT_FALSE(MdnsIsLocalDomain(".local"));
    EXPECT_FALSE(MdnsIsLocalDomain("example.com"));

    // Valid backward compression pointer test.
    {
        // Header (12B): QDCOUNT=2
        // Offset 12: 6 "duetos" 5 "local" 0 (14 bytes -> offset 26), QTYPE=A, QCLASS=IN (4B -> offset 30)
        // Offset 30: 3 "api" 0xC0 0x0C (6 bytes -> offset 36), QTYPE=AAAA, QCLASS=IN|QU (4B -> offset 40)
        const u8 pkt[] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 6,    'd',
            'u',  'e',  't',  'o',  's',  5,    'l',  'o',  'c',  'a',  'l',  0,    0x00, 0x01,
            0x00, 0x01, 3,    'a',  'p',  'i',  0xC0, 0x0C, 0x00, 0x1C, 0x80, 0x01,
        };
        MdnsPacket dec{};
        EXPECT_TRUE(MdnsDecodePacket(pkt, sizeof(pkt), &dec));
        EXPECT_EQ(dec.question_count, 2u);
        EXPECT_STREQ(dec.questions[0].name, "duetos.local");
        EXPECT_FALSE(dec.questions[0].unicast_response);
        EXPECT_STREQ(dec.questions[1].name, "api.duetos.local");
        EXPECT_EQ(dec.questions[1].qtype, kDnsTypeAaaa);
        EXPECT_TRUE(dec.questions[1].unicast_response);
    }

    // Crafted malicious compression pointer attacks — ALL must fail cleanly with zero OOB!
    {
        MdnsPacket bad{};

        // 1. Direct self-loop: offset 12 -> 12
        const u8 self_loop[] = {
            0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        };
        EXPECT_FALSE(MdnsDecodePacket(self_loop, sizeof(self_loop), &bad));

        // 2. Mutual 2-cycle: offset 12 -> 18, offset 18 -> 12
        const u8 mutual_cycle[] = {
            0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x12, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C,
        };
        EXPECT_FALSE(MdnsDecodePacket(mutual_cycle, sizeof(mutual_cycle), &bad));

        // 3. Forward jump into DNS header (< 12)
        const u8 hdr_jump[] = {
            0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x00, 0x00, 0x01, 0x00, 0x01,
        };
        EXPECT_FALSE(MdnsDecodePacket(hdr_jump, sizeof(hdr_jump), &bad));

        // 4. Out-of-bounds jump target past end of packet
        const u8 oob_jump[] = {
            0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0x00, 0x01, 0x00, 0x01,
        };
        EXPECT_FALSE(MdnsDecodePacket(oob_jump, sizeof(oob_jump), &bad));

        // 5. Chain of 17 pointers (> max_jumps = 16)
        std::vector<u8> deep_chain(12u + 18u * 2u + 5u, 0u);
        deep_chain[5] = 1u; // QDCOUNT = 1
        // Offset 12 points to 18 (after QTYPE/QCLASS), then 18->20->22...->50 (17 jumps total) -> 0x00
        deep_chain[12] = 0xC0u;
        deep_chain[13] = 18u;
        deep_chain[15] = 1u;
        deep_chain[17] = 1u;
        for (usize j = 0; j < 16u; ++j)
        {
            const usize pos = 18u + j * 2u;
            const usize nxt = pos + 2u;
            deep_chain[pos] = 0xC0u;
            deep_chain[pos + 1u] = static_cast<u8>(nxt);
        }
        deep_chain[18u + 16u * 2u] = 0x00u;
        EXPECT_FALSE(MdnsDecodePacket(deep_chain.data(), deep_chain.size(), &bad));

        // 6. Truncated 1-byte pointer at end
        const u8 trunc_ptr[] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0};
        EXPECT_FALSE(MdnsDecodePacket(trunc_ptr, sizeof(trunc_ptr), &bad));

        // 7. Reserved label type (0x40 / 0x80)
        const u8 bad_tag[] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x41, 'a', 0, 0, 1, 0, 1};
        EXPECT_FALSE(MdnsDecodePacket(bad_tag, sizeof(bad_tag), &bad));
    }

    // Responder: A, AAAA, ANY, PTR, SRV, TXT, DNS-SD meta-query, unregister.
    {
        const u8 ip4[4] = {10u, 0u, 2u, 15u};
        const u8 ip6[16] = {0xfdu, 0x00u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42u};
        const u8 txt[] = {5u, 'v', 'e', 'r', '=', '1', 6u, 'o', 's', '=', 'd', 'u', 'e'};

        MdnsResponder r{};
        EXPECT_TRUE(r.Init("duetos.local", ip4, ip6));
        EXPECT_TRUE(r.RegisterService("_ssh._tcp.local", "DuetBox._ssh._tcp.local", 22u, txt, sizeof(txt)));
        EXPECT_EQ(r.ServiceCount(), 1u);

        u8 q[128] = {};
        usize ql = 0;
        u8 rep[512] = {};
        usize rl = 0;
        MdnsPacket dec{};

        // ANY query for duetos.local -> both A and AAAA with cache-flush bit set.
        EXPECT_TRUE(MdnsBuildQuery("DUETOS.LOCAL", kDnsTypeAny, false, q, sizeof(q), &ql));
        EXPECT_TRUE(r.HandleQuery(q, ql, rep, sizeof(rep), &rl));
        EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
        EXPECT_EQ(dec.answer_count, 2u);
        EXPECT_TRUE(dec.answers[0].cache_flush);
        EXPECT_TRUE(dec.answers[1].cache_flush);

        // DNS-SD meta-query -> PTR to _ssh._tcp.local.
        EXPECT_TRUE(MdnsBuildQuery("_services._dns-sd._udp.local", kDnsTypePtr, false, q, sizeof(q), &ql));
        EXPECT_TRUE(r.HandleQuery(q, ql, rep, sizeof(rep), &rl));
        EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
        EXPECT_EQ(dec.answer_count, 1u);
        EXPECT_STREQ(dec.answers[0].target, "_ssh._tcp.local");
        EXPECT_FALSE(dec.answers[0].cache_flush);

        // SRV query for instance -> SRV answer + A/AAAA additionals.
        EXPECT_TRUE(MdnsBuildQuery("DuetBox._ssh._tcp.local", kDnsTypeSrv, false, q, sizeof(q), &ql));
        EXPECT_TRUE(r.HandleQuery(q, ql, rep, sizeof(rep), &rl));

        // Registering >=5 services of the same PTR type caps additionals at kMdnsMaxAdditionals (8)
        // so MdnsDecodePacket can still parse the reply cleanly.
        MdnsResponder r_many{};
        EXPECT_TRUE(r_many.Init("duetos.local", ip4, ip6));
        EXPECT_TRUE(r_many.RegisterService("_http._tcp.local", "S1._http._tcp.local", 80u, txt, sizeof(txt)));
        EXPECT_TRUE(r_many.RegisterService("_http._tcp.local", "S2._http._tcp.local", 81u, txt, sizeof(txt)));
        EXPECT_TRUE(r_many.RegisterService("_http._tcp.local", "S3._http._tcp.local", 82u, txt, sizeof(txt)));
        EXPECT_TRUE(r_many.RegisterService("_http._tcp.local", "S4._http._tcp.local", 83u, txt, sizeof(txt)));
        EXPECT_TRUE(r_many.RegisterService("_http._tcp.local", "S5._http._tcp.local", 84u, txt, sizeof(txt)));
        u8 big_rep[1500] = {};
        usize big_rl = 0;
        EXPECT_TRUE(MdnsBuildQuery("_http._tcp.local", kDnsTypePtr, false, q, sizeof(q), &ql));
        EXPECT_TRUE(r_many.HandleQuery(q, ql, big_rep, sizeof(big_rep), &big_rl));
        MdnsPacket big_dec{};
        EXPECT_TRUE(MdnsDecodePacket(big_rep, big_rl, &big_dec));
        EXPECT_EQ(big_dec.answer_count, 5u);
        EXPECT_TRUE(big_dec.additional_count <= kMdnsMaxAdditionals);
        EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
        EXPECT_EQ(dec.answer_count, 1u);
        EXPECT_EQ(dec.answers[0].type, kDnsTypeSrv);
        EXPECT_EQ(dec.answers[0].srv_port, 22u);
        EXPECT_STREQ(dec.answers[0].target, "duetos.local");
        EXPECT_EQ(dec.additional_count, 2u);

        // Unregister removes service.
        EXPECT_TRUE(r.UnregisterService("DuetBox._ssh._tcp.local"));
        EXPECT_EQ(r.ServiceCount(), 0u);
        EXPECT_FALSE(r.HandleQuery(q, ql, rep, sizeof(rep), &rl));
    }
}

// ===========================================================================
// 7. DoH (RFC 8484): Base64url + GET / POST / Chunked / Negative Tests
// ===========================================================================
struct MockHttpPipe
{
    std::string captured_request;
    std::vector<u8> canned_response;
    usize read_pos = 0;
};

i64 MockWrite(void* ctx, const u8* buf, u32 len)
{
    auto* p = static_cast<MockHttpPipe*>(ctx);
    p->captured_request.append(reinterpret_cast<const char*>(buf), len);
    return static_cast<i64>(len);
}

i64 MockRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<MockHttpPipe*>(ctx);
    if (p->read_pos >= p->canned_response.size())
        return 0;
    const usize avail = p->canned_response.size() - p->read_pos;
    const usize take = (len < avail) ? static_cast<usize>(len) : avail;
    std::memcpy(buf, p->canned_response.data() + p->read_pos, take);
    p->read_pos += take;
    return static_cast<i64>(take);
}

void TestDoh()
{
    using namespace doh;

    // RFC 4648 §5 unpadded base64url round-trip including bytes producing '-' and '_'.
    {
        const u8 raw[4] = {0xfbu, 0xffu, 0xbfu, 0x42u}; // standard base64 "+/+/" -> base64url "-_-_"
        char enc[16] = {};
        usize elen = 0;
        EXPECT_TRUE(DohBase64UrlEncode(raw, sizeof(raw), enc, sizeof(enc), &elen));
        EXPECT_EQ(elen, 6u);
        EXPECT_STREQ(enc, "-_-_Qg");

        u8 dec[16] = {};
        usize dlen = 0;
        EXPECT_TRUE(DohBase64UrlDecode(enc, elen, dec, sizeof(dec), &dlen));
        EXPECT_EQ(dlen, sizeof(raw));
        EXPECT_TRUE(BytesEq(dec, raw, sizeof(raw)));

        // Reject padded '=', standard '+'/'/', invalid length %4==1, and non-zero trailing bits.
        EXPECT_FALSE(DohBase64UrlDecode("QQ==", 4u, dec, sizeof(dec), &dlen));
        EXPECT_FALSE(DohBase64UrlDecode("+/+/", 4u, dec, sizeof(dec), &dlen));
        EXPECT_FALSE(DohBase64UrlDecode("A", 1u, dec, sizeof(dec), &dlen));
        EXPECT_FALSE(DohBase64UrlDecode("AB", 2u, dec, sizeof(dec), &dlen)); // low 4 bits of 'B' (1) != 0
    }

    // Build a canned DNS A response for example.com -> 1.1.1.1 & 1.0.0.1.
    u8 dns_q[128] = {};
    usize dns_qlen = 0;
    EXPECT_TRUE(DohBuildDnsQuery("example.com", DohRecordType::A, 0u, dns_q, sizeof(dns_q), &dns_qlen));

    std::vector<u8> dns_a_resp(dns_q, dns_q + dns_qlen);
    dns_a_resp[2] = 0x81u;
    dns_a_resp[3] = 0x80u;
    dns_a_resp[7] = 2u;                                                             // ANCOUNT = 2
    const u8 ans1[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x00, 0x3C, 0, 4, 1, 1, 1, 1}; // TTL=60
    const u8 ans2[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x00, 0x1E, 0, 4, 1, 0, 0, 1}; // TTL=30
    dns_a_resp.insert(dns_a_resp.end(), ans1, ans1 + sizeof(ans1));
    dns_a_resp.insert(dns_a_resp.end(), ans2, ans2 + sizeof(ans2));

    // 1. GET /dns-query?dns=... with Content-Length.
    {
        MockHttpPipe pipe{};
        std::string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: " +
                          std::to_string(dns_a_resp.size()) + "\r\n\r\n";
        pipe.canned_response.assign(hdr.begin(), hdr.end());
        pipe.canned_response.insert(pipe.canned_response.end(), dns_a_resp.begin(), dns_a_resp.end());

        http::HttpTransport t{MockRead, MockWrite, &pipe};
        DohRequestConfig cfg{};
        cfg.host = "cloudflare-dns.com";
        cfg.path = "/dns-query";
        cfg.method = DohMethod::Get;

        DohDnsResponse resp{};
        u16 status = 0;
        EXPECT_EQ(DohResolve(cfg, "example.com", DohRecordType::A, &t, &resp, &status), DohStatus::Ok);
        EXPECT_EQ(status, 200u);
        EXPECT_EQ(resp.ipv4_count, 2u);
        EXPECT_EQ(resp.min_ttl, 30u);
        EXPECT_EQ(resp.ipv4_addrs[0][0], 1u);
        EXPECT_EQ(resp.ipv4_addrs[0][3], 1u);
        EXPECT_EQ(resp.ipv4_addrs[1][1], 0u);
        EXPECT_TRUE(pipe.captured_request.find("GET /dns-query?dns=") == 0u);
        EXPECT_TRUE(pipe.captured_request.find("Accept: application/dns-message\r\n") != std::string::npos);
    }

    // 2. POST /dns-query with Transfer-Encoding: chunked response.
    {
        MockHttpPipe pipe{};
        char hexbuf[16];
        std::snprintf(hexbuf, sizeof(hexbuf), "%x", static_cast<unsigned>(dns_a_resp.size()));
        std::string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message; charset=binary\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n";
        pipe.canned_response.assign(hdr.begin(), hdr.end());
        pipe.canned_response.insert(pipe.canned_response.end(), hexbuf, hexbuf + std::strlen(hexbuf));
        pipe.canned_response.push_back('\r');
        pipe.canned_response.push_back('\n');
        pipe.canned_response.insert(pipe.canned_response.end(), dns_a_resp.begin(), dns_a_resp.end());
        const char tail[] = "\r\n0\r\n\r\n";
        pipe.canned_response.insert(pipe.canned_response.end(), tail, tail + sizeof(tail) - 1u);

        http::HttpTransport t{MockRead, MockWrite, &pipe};
        DohRequestConfig cfg{};
        cfg.host = "dns.google";
        cfg.path = "/dns-query";
        cfg.method = DohMethod::Post;

        DohDnsResponse resp{};
        EXPECT_EQ(DohResolve(cfg, "example.com", DohRecordType::A, &t, &resp), DohStatus::Ok);
        EXPECT_EQ(resp.ipv4_count, 2u);
        EXPECT_TRUE(pipe.captured_request.find("POST /dns-query HTTP/1.1\r\n") == 0u);
        EXPECT_TRUE(pipe.captured_request.find("Content-Type: application/dns-message\r\n") != std::string::npos);
    }

    // 2a. Content-Length framing must be unambiguous: two fields that disagree are rejected whichever
    //     comes last (the old parser silently took the last one); identical repeats are fine.
    {
        const auto run = [&](const std::string& first, const std::string& second)
        {
            MockHttpPipe p{};
            const std::string hdr =
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: " + first +
                "\r\nContent-Length: " + second + "\r\n\r\n";
            p.canned_response.assign(hdr.begin(), hdr.end());
            p.canned_response.insert(p.canned_response.end(), dns_a_resp.begin(), dns_a_resp.end());
            http::HttpTransport t{MockRead, MockWrite, &p};
            DohRequestConfig cfg{};
            cfg.host = "dns.google";
            cfg.path = "/dns-query";
            cfg.method = DohMethod::Post;
            DohDnsResponse resp{};
            return DohResolve(cfg, "example.com", DohRecordType::A, &t, &resp);
        };
        const std::string real = std::to_string(dns_a_resp.size());
        const std::string shorter = std::to_string(dns_a_resp.size() - 16u);
        const std::string longer = std::to_string(dns_a_resp.size() + 16u);
        EXPECT_EQ(run(shorter, real), DohStatus::HttpProtocolError); // last one matches the body
        EXPECT_EQ(run(real, shorter), DohStatus::HttpProtocolError); // first one matches the body
        EXPECT_EQ(run(real, longer), DohStatus::HttpProtocolError);
        EXPECT_EQ(run(real, real), DohStatus::Ok);
    }

    // 2b. A complete Content-Length body followed by a transport error (TLS bare FIN) still resolves.
    {
        MockHttpPipe pipe3{};
        std::string hdr3 = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: " +
                           std::to_string(dns_a_resp.size()) + "\r\n\r\n";
        pipe3.canned_response.assign(hdr3.begin(), hdr3.end());
        pipe3.canned_response.insert(pipe3.canned_response.end(), dns_a_resp.begin(), dns_a_resp.end());
        auto fin_read = [](void* ctx, u8* buf, u32 len) -> i64
        {
            auto* p = static_cast<MockHttpPipe*>(ctx);
            if (p->read_pos >= p->canned_response.size())
                return -1; // bare FIN after body
            const usize avail = p->canned_response.size() - p->read_pos;
            const usize take = (len < avail) ? static_cast<usize>(len) : avail;
            std::memcpy(buf, p->canned_response.data() + p->read_pos, take);
            p->read_pos += take;
            return static_cast<i64>(take);
        };
        http::HttpTransport t3{fin_read, MockWrite, &pipe3};
        DohRequestConfig cfg3{};
        cfg3.host = "dns.google";
        cfg3.path = "/dns-query";
        cfg3.method = DohMethod::Post;
        DohDnsResponse r3{};
        EXPECT_EQ(DohResolve(cfg3, "example.com", DohRecordType::A, &t3, &r3), DohStatus::Ok);
        EXPECT_EQ(r3.ipv4_count, 2u);
    }

    // 2c. Transfer-Encoding: chunked wins over a (bogus, tiny) Content-Length (RFC 9112 6.3): the reader
    // must keep going until the chunked stream ends, even when the body trickles in one byte at a time.
    {
        MockHttpPipe pipe4{};
        char hexbuf4[16];
        std::snprintf(hexbuf4, sizeof(hexbuf4), "%x", static_cast<unsigned>(dns_a_resp.size()));
        std::string hdr4 = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                           "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
        pipe4.canned_response.assign(hdr4.begin(), hdr4.end());
        pipe4.canned_response.insert(pipe4.canned_response.end(), hexbuf4, hexbuf4 + std::strlen(hexbuf4));
        pipe4.canned_response.push_back('\r');
        pipe4.canned_response.push_back('\n');
        pipe4.canned_response.insert(pipe4.canned_response.end(), dns_a_resp.begin(), dns_a_resp.end());
        const char tail4[] = "\r\n0\r\n\r\n";
        pipe4.canned_response.insert(pipe4.canned_response.end(), tail4, tail4 + sizeof(tail4) - 1u);
        auto byte_read = [](void* ctx, u8* buf, u32 len) -> i64
        {
            auto* p = static_cast<MockHttpPipe*>(ctx);
            if (len == 0 || p->read_pos >= p->canned_response.size())
                return 0;
            buf[0] = p->canned_response[p->read_pos++];
            return 1;
        };
        http::HttpTransport t4{byte_read, MockWrite, &pipe4};
        DohRequestConfig cfg4{};
        cfg4.host = "dns.google";
        cfg4.path = "/dns-query";
        cfg4.method = DohMethod::Post;
        DohDnsResponse r4{};
        EXPECT_EQ(DohResolve(cfg4, "example.com", DohRecordType::A, &t4, &r4), DohStatus::Ok);
        EXPECT_EQ(r4.ipv4_count, 2u);
    }

    // 3. Negative DoH tests: HTTP 404, wrong Content-Type, header CRLF injection, cyclic DNS response.
    {
        MockHttpPipe pipe{};
        const char r404[] =
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n";
        pipe.canned_response.assign(r404, r404 + sizeof(r404) - 1u);
        http::HttpTransport t{MockRead, MockWrite, &pipe};
        DohRequestConfig cfg{};
        DohDnsResponse resp{};
        u16 status = 0;
        EXPECT_EQ(DohResolve(cfg, "example.com", DohRecordType::A, &t, &resp, &status), DohStatus::HttpStatusError);
        EXPECT_EQ(status, 404u);

        MockHttpPipe pipe2{};
        const char badct[] = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nhi";
        pipe2.canned_response.assign(badct, badct + sizeof(badct) - 1u);
        http::HttpTransport t2{MockRead, MockWrite, &pipe2};
        EXPECT_EQ(DohResolve(cfg, "example.com", DohRecordType::A, &t2, &resp), DohStatus::BadContentType);

        DohRequestConfig bad_cfg{};
        bad_cfg.host = "evil.com\r\nX-Injected: 1";
        EXPECT_EQ(DohResolve(bad_cfg, "example.com", DohRecordType::A, &t2, &resp), DohStatus::EncodeError);

        // Cyclic DNS response packet rejected by DohParseDnsResponse.
        const u8 cyclic_resp[] = {
            0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        };
        EXPECT_FALSE(DohParseDnsResponse(cyclic_resp, sizeof(cyclic_resp), &resp));

        // Oversized transport->read return must fail with TransportReadError rather than overflow resp_len.
        auto overread = [](void*, u8*, u32 cap) -> i64 { return static_cast<i64>(cap) + 64; };
        auto noop_write = [](void*, const u8*, u32 len) -> i64 { return static_cast<i64>(len); };
        http::HttpTransport bad_t{overread, noop_write, nullptr};
        EXPECT_EQ(DohResolve(cfg, "example.com", DohRecordType::A, &bad_t, &resp), DohStatus::TransportReadError);
    }
}

// ===========================================================================
// 8. Boot Self-Test `NetAdvSelfTest()`
// ===========================================================================
void TestBootSelfTest()
{
    g_crypto_serial.clear();
    NetAdvSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[net-adv-selftest] PASS (quic-rfc9001-initial)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[net-adv-selftest] PASS (quic-h3-frames)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[net-adv-selftest] PASS (mdns-local-responder)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[net-adv-selftest] PASS (doh-get-post-loopback)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[net-adv-selftest] PASS (all)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestQuicVarInts();
    TestQuicHeadersAndPn();
    TestQuicFramesAndTransportParams();
    TestQuicRfc9001InitialKat();
    TestHttp3AndQpack();
    TestMdns();
    TestDoh();
    TestBootSelfTest();
    return duetos_host_test::finish_main("test_net_quic_doh_mdns_wave18");
}
