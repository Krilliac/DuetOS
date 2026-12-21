// tests/host/test_net_doq.cpp
//
// Host regression & security test suite for Track E (L13b-quic-caller):
//   - RFC 9001 QUIC Handshake & 1-RTT Short Header AEAD + header protection
//   - RFC 9001 TLS 1.3 QUIC CRYPTO-frame seam (ALPN, quic_transport_parameters, level checks)
//   - RFC 9250 DNS-over-QUIC framing and end-to-end loopback against a real in-process
//     RFC 9000/9001/9250 server (ECDSA-P256 + RSA-PSS, real X.509 VerifyWithAnchor,
//     HRR, out-of-order CRYPTO & STREAM fragmentation, retry monotonicity, session wipe)
//   - Adversarial security negatives (null verifier, wrong hostname, untrusted root, expired
//     cert, ALPN mismatch/omission, missing/mismatched transport params, tampered CertVerify/
//     Finished/AEAD tags, Initial plaintext injection, Handshake STREAM injection, 1-RTT
//     key-phase bit, duplicate PN replay, CONNECTION_CLOSE, non-zero DNS TXID, trailing bytes)
//   - Pure resolver policy routing & precedence (Literal > Mdns > Doq > Doh > Udp).

#include "crypto_host_shims.h"
#include "doq_test_server.h"
#include "host_test_helper.h"

#include "crypto/aes_gcm.h"
#include "net/doh.h"
#include "net/doq.h"
#include "net/name_resolver.h"
#include "net/quic.h"
#include "net/tls13.h"
#include "net/x509_verify.h"

#include <cstdlib>
#include <cstring>
#include <memory>

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace doq_test;

doq::DoqEntropy DeterministicEntropy(u8 seed = 0x11u)
{
    doq::DoqEntropy e{};
    for (u32 i = 0; i < tls::kClientRandomBytes; ++i)
        e.client_random[i] = static_cast<u8>(seed + i);
    for (u32 i = 0; i < tls::kTls13X25519Bytes; ++i)
        e.x25519_private[i] = static_cast<u8>(seed + 0x40u + i);
    for (u32 i = 0; i < doq::kDoqCidLen; ++i)
    {
        e.initial_dcid[i] = static_cast<u8>(0x80u + seed + i);
        e.client_scid[i] = static_cast<u8>(0x20u + seed + i);
    }
    return e;
}

bool AllZero(const void* p, usize n)
{
    const auto* b = static_cast<const u8*>(p);
    for (usize i = 0; i < n; ++i)
    {
        if (b[i] != 0u)
            return false;
    }
    return true;
}

// ===========================================================================
// 1. QUIC Handshake & 1-RTT Short Header AEAD + Header Protection
// ===========================================================================
void TestQuicHandshakeAndShortProtection()
{
    using namespace quic;

    u8 secret[kQuicSecretLen] = {};
    for (u32 i = 0; i < kQuicSecretLen; ++i)
        secret[i] = static_cast<u8>(0x31u + i);
    QuicPacketKeys keys{};
    EXPECT_TRUE(QuicDerivePacketKeys(secret, &keys));

    // Handshake packet protect/unprotect round-trip.
    {
        QuicLongHeader hdr{};
        hdr.type = QuicPacketType::Handshake;
        hdr.version = kQuicVersion1;
        hdr.dcid.len = 8;
        hdr.scid.len = 8;
        for (u8 i = 0; i < 8; ++i)
        {
            hdr.dcid.bytes[i] = static_cast<u8>(0x10u + i);
            hdr.scid.bytes[i] = static_cast<u8>(0x90u + i);
        }
        static constexpr u8 kPlain[12] = {0x06, 0x00, 0x08, 'h', 's', 'c', 'r', 'y', 'p', 't', 'o', '!'};
        u8 pkt[128] = {};
        usize pkt_len = 0;
        EXPECT_TRUE(QuicProtectHandshakePacket(keys, hdr, 7u, 2u, kPlain, sizeof(kPlain), pkt, sizeof(pkt), &pkt_len));

        // Initial unprotect must reject a Handshake packet.
        QuicLongHeader out_hdr{};
        u64 out_pn = 0;
        u8 out_pt[64] = {};
        usize out_pt_len = 0;
        EXPECT_FALSE(
            QuicUnprotectInitialPacket(keys, pkt, pkt_len, 0u, &out_hdr, &out_pn, out_pt, sizeof(out_pt), &out_pt_len));

        // Handshake unprotect succeeds with exact PN and plaintext.
        EXPECT_TRUE(QuicUnprotectHandshakePacket(keys, pkt, pkt_len, 5u, &out_hdr, &out_pn, out_pt, sizeof(out_pt),
                                                 &out_pt_len));
        EXPECT_EQ(out_pn, 7u);
        EXPECT_EQ(out_hdr.type, QuicPacketType::Handshake);
        EXPECT_EQ(out_pt_len, sizeof(kPlain));
        EXPECT_EQ(std::memcmp(out_pt, kPlain, sizeof(kPlain)), 0);

        // Tampered tag must fail.
        u8 bad_pkt[128] = {};
        std::memcpy(bad_pkt, pkt, pkt_len);
        bad_pkt[pkt_len - 1u] ^= 0x80u;
        EXPECT_FALSE(QuicUnprotectHandshakePacket(keys, bad_pkt, pkt_len, 5u, &out_hdr, &out_pn, out_pt, sizeof(out_pt),
                                                  &out_pt_len));
    }

    // 1-RTT Short Header protect/unprotect round-trip + tamper + key_phase + reserved bits.
    {
        QuicShortHeader shdr{};
        shdr.dcid.len = 8;
        shdr.spin_bit = true;
        shdr.key_phase = false;
        for (u8 i = 0; i < 8; ++i)
            shdr.dcid.bytes[i] = static_cast<u8>(0x55u + i);

        static constexpr u8 kPlain[10] = {0x0B, 0x00, 0x07, 'd', 'o', 'q', '-', 'd', 'n', 's'};
        u8 pkt[128] = {};
        usize pkt_len = 0;
        EXPECT_TRUE(QuicProtectShortPacket(keys, shdr, 42u, 2u, kPlain, sizeof(kPlain), pkt, sizeof(pkt), &pkt_len));

        QuicShortHeader out_shdr{};
        u64 out_pn = 0;
        u8 out_pt[64] = {};
        usize out_pt_len = 0;
        EXPECT_TRUE(QuicUnprotectShortPacket(keys, 8u, pkt, pkt_len, 40u, &out_shdr, &out_pn, out_pt, sizeof(out_pt),
                                             &out_pt_len));
        EXPECT_EQ(out_pn, 42u);
        EXPECT_TRUE(out_shdr.spin_bit);
        EXPECT_FALSE(out_shdr.key_phase);
        EXPECT_EQ(out_pt_len, sizeof(kPlain));
        EXPECT_EQ(std::memcmp(out_pt, kPlain, sizeof(kPlain)), 0);

        // Wrong DCID length or tampered AEAD tag must fail.
        EXPECT_FALSE(QuicUnprotectShortPacket(keys, 4u, pkt, pkt_len, 40u, &out_shdr, &out_pn, out_pt, sizeof(out_pt),
                                              &out_pt_len));
        u8 bad_pkt[128] = {};
        std::memcpy(bad_pkt, pkt, pkt_len);
        bad_pkt[pkt_len - 1u] ^= 0x01u;
        EXPECT_FALSE(QuicUnprotectShortPacket(keys, 8u, bad_pkt, pkt_len, 40u, &out_shdr, &out_pn, out_pt,
                                              sizeof(out_pt), &out_pt_len));

        // Authenticated packet with key_phase=1 reports key_phase=true.
        shdr.key_phase = true;
        EXPECT_TRUE(QuicProtectShortPacket(keys, shdr, 43u, 2u, kPlain, sizeof(kPlain), pkt, sizeof(pkt), &pkt_len));
        EXPECT_TRUE(QuicUnprotectShortPacket(keys, 8u, pkt, pkt_len, 42u, &out_shdr, &out_pn, out_pt, sizeof(out_pt),
                                             &out_pt_len));
        EXPECT_TRUE(out_shdr.key_phase);

        // PN widths 1, 2, 3, and 4 bytes across Handshake and Short Header packets.
        const u64 test_pns[4] = {0x12u, 0x1234u, 0x123456u, 0x12345678u};
        for (u8 w = 1u; w <= 4u; ++w)
        {
            const u64 pn_val = test_pns[w - 1u];
            shdr.key_phase = false;
            EXPECT_TRUE(
                QuicProtectShortPacket(keys, shdr, pn_val, w, kPlain, sizeof(kPlain), pkt, sizeof(pkt), &pkt_len));
            std::memset(out_pt, 0, sizeof(out_pt));
            EXPECT_TRUE(QuicUnprotectShortPacket(keys, 8u, pkt, pkt_len, pn_val > 0 ? pn_val - 1u : 0u, &out_shdr,
                                                 &out_pn, out_pt, sizeof(out_pt), &out_pt_len));
            EXPECT_EQ(out_pn, pn_val);
            EXPECT_EQ(out_pt_len, sizeof(kPlain));
            EXPECT_EQ(std::memcmp(out_pt, kPlain, sizeof(kPlain)), 0);

            QuicLongHeader lhdr{};
            lhdr.type = QuicPacketType::Handshake;
            lhdr.version = kQuicVersion1;
            lhdr.dcid = shdr.dcid;
            lhdr.scid = shdr.dcid;
            EXPECT_TRUE(
                QuicProtectHandshakePacket(keys, lhdr, pn_val, w, kPlain, sizeof(kPlain), pkt, sizeof(pkt), &pkt_len));
            QuicLongHeader out_lhdr{};
            std::memset(out_pt, 0, sizeof(out_pt));
            EXPECT_TRUE(QuicUnprotectHandshakePacket(keys, pkt, pkt_len, pn_val > 0 ? pn_val - 1u : 0u, &out_lhdr,
                                                     &out_pn, out_pt, sizeof(out_pt), &out_pt_len));
            EXPECT_EQ(out_pn, pn_val);
            EXPECT_EQ(out_pt_len, sizeof(kPlain));
            EXPECT_EQ(std::memcmp(out_pt, kPlain, sizeof(kPlain)), 0);
        }

        // Authenticated 1-RTT packet with non-zero reserved bits (0x18) must fail AND wipe out_pt.
        {
            u8 crafted[128] = {};
            const usize pn_off = 1u + shdr.dcid.len;
            const u8 pn_len = 2u;
            const u64 pn_val = 99u;
            crafted[0] = static_cast<u8>(0x40u | 0x18u | (pn_len - 1u)); // Fixed=1, Reserved=11 (illegal!)
            std::memcpy(crafted + 1u, shdr.dcid.bytes, shdr.dcid.len);
            crafted[pn_off] = static_cast<u8>((pn_val >> 8) & 0xFFu);
            crafted[pn_off + 1u] = static_cast<u8>(pn_val & 0xFFu);
            const usize aad_len = pn_off + pn_len;
            u8 nonce[kQuicIvLen] = {};
            std::memcpy(nonce, keys.iv, kQuicIvLen);
            for (u32 b = 0; b < 8u; ++b)
                nonce[kQuicIvLen - 1u - b] ^= static_cast<u8>((pn_val >> (b * 8u)) & 0xFFu);
            u8* ct = crafted + aad_len;
            u8* tag = ct + sizeof(kPlain);
            EXPECT_TRUE(crypto::AesGcm128Encrypt(keys.key, nonce, crafted, static_cast<u32>(aad_len), kPlain,
                                                 sizeof(kPlain), ct, tag));
            u8 mask[5] = {};
            EXPECT_TRUE(QuicComputeHeaderProtectionMask(keys.hp, crafted + pn_off + 4u, mask));
            crafted[0] ^= static_cast<u8>(mask[0] & 0x1Fu);
            for (u8 i = 0; i < pn_len; ++i)
                crafted[pn_off + i] ^= mask[1u + i];
            const usize crafted_len = aad_len + sizeof(kPlain) + kQuicAeadTagLen;
            std::memset(out_pt, 0xCC, sizeof(out_pt));
            EXPECT_FALSE(QuicUnprotectShortPacket(keys, shdr.dcid.len, crafted, crafted_len, 98u, &out_shdr, &out_pn,
                                                  out_pt, sizeof(out_pt), &out_pt_len));
            EXPECT_TRUE(AllZero(out_pt, sizeof(kPlain)));
        }
    }

    // QuicDeriveInitialSecrets must wipe `out` on invalid DCID length.
    {
        QuicInitialSecrets sec{};
        std::memset(&sec, 0x5Au, sizeof(sec));
        u8 big_dcid[24] = {};
        EXPECT_FALSE(QuicDeriveInitialSecrets(big_dcid, sizeof(big_dcid), &sec));
        EXPECT_TRUE(AllZero(&sec, sizeof(sec)));
    }

    // RFC 9000 §19 extended control-frame codec round-trips + malformed rejections.
    {
        u8 buf[96] = {};
        usize w = 0;
        usize c = 0;
        QuicFrame dec{};

        QuicFrame ncid{};
        ncid.type = kQuicFrameNewConnectionId;
        ncid.sequence_number = 2;
        ncid.retire_prior_to = 1;
        ncid.new_cid.len = 8;
        for (u8 i = 0; i < 8; ++i)
            ncid.new_cid.bytes[i] = static_cast<u8>(0x20u + i);
        for (u32 i = 0; i < 16; ++i)
            ncid.stateless_reset_token[i] = static_cast<u8>(0xA0u + i);
        EXPECT_TRUE(QuicEncodeFrame(ncid, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dec, &c));
        EXPECT_EQ(c, w);
        EXPECT_EQ(dec.type, kQuicFrameNewConnectionId);
        EXPECT_EQ(dec.sequence_number, 2u);
        EXPECT_EQ(dec.retire_prior_to, 1u);
        EXPECT_EQ(dec.new_cid.len, 8u);
        // Reject retire_prior_to > sequence_number (RFC 9000 §19.15).
        static constexpr u8 kBadNcid[22] = {0x18, 0x01, 0x02, 0x01, 0xAA, 0, 0, 0, 0, 0, 0,
                                            0,    0,    0,    0,    0,    0, 0, 0, 0, 0, 0};
        EXPECT_FALSE(QuicDecodeFrame(kBadNcid, sizeof(kBadNcid), &dec, &c));

        // Reject empty NEW_TOKEN (RFC 9000 §19.7).
        static constexpr u8 kEmptyTok[2] = {0x07, 0x00};
        EXPECT_FALSE(QuicDecodeFrame(kEmptyTok, sizeof(kEmptyTok), &dec, &c));

        // RESET_STREAM + STOP_SENDING + PATH_CHALLENGE round-trip.
        QuicFrame rs{};
        rs.type = kQuicFrameResetStream;
        rs.stream_id = 0;
        rs.error_code = 7;
        rs.final_size = 128;
        EXPECT_TRUE(QuicEncodeFrame(rs, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dec, &c));
        EXPECT_EQ(dec.final_size, 128u);

        // STOP_SENDING + PATH_RESPONSE + MAX_STREAMS 2^60 boundary + CID len 0/21 + truncated reset token.
        QuicFrame ss{};
        ss.type = kQuicFrameStopSending;
        ss.stream_id = 0;
        ss.error_code = 9;
        EXPECT_TRUE(QuicEncodeFrame(ss, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dec, &c));
        EXPECT_EQ(dec.type, kQuicFrameStopSending);
        EXPECT_EQ(dec.error_code, 9u);

        QuicFrame pr{};
        pr.type = kQuicFramePathResponse;
        for (u32 i = 0; i < 8; ++i)
            pr.path_data[i] = static_cast<u8>(0x60u + i);
        EXPECT_TRUE(QuicEncodeFrame(pr, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dec, &c));
        EXPECT_EQ(std::memcmp(dec.path_data, pr.path_data, 8), 0);

        QuicFrame ms_ok{};
        ms_ok.type = kQuicFrameMaxStreamsBidi;
        ms_ok.max_streams = (1ULL << 60);
        EXPECT_TRUE(QuicEncodeFrame(ms_ok, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dec, &c));
        EXPECT_EQ(dec.max_streams, (1ULL << 60));
        // Over 2^60 must fail both encode and decode.
        ms_ok.max_streams = (1ULL << 60) + 1ULL;
        EXPECT_FALSE(QuicEncodeFrame(ms_ok, buf, sizeof(buf), &w));
        static constexpr u8 kMsTooBig[9] = {0x12, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
        EXPECT_FALSE(QuicDecodeFrame(kMsTooBig, sizeof(kMsTooBig), &dec, &c));

        // NEW_CONNECTION_ID with CID len 0, CID len 21, or truncated 15-byte reset token must fail.
        static constexpr u8 kZeroCid[20] = {0x18, 0x01, 0x00, 0x00};
        EXPECT_FALSE(QuicDecodeFrame(kZeroCid, sizeof(kZeroCid), &dec, &c));
        u8 big_cid_frame[48] = {0x18, 0x01, 0x00, 21u};
        EXPECT_FALSE(QuicDecodeFrame(big_cid_frame, sizeof(big_cid_frame), &dec, &c));
        static constexpr u8 kShortToken[20] = {0x18, 0x01, 0x00, 0x01, 0xAA};
        EXPECT_FALSE(QuicDecodeFrame(kShortToken, sizeof(kShortToken), &dec, &c));

        QuicFrame pc{};
        pc.type = kQuicFramePathChallenge;
        for (u32 i = 0; i < 8; ++i)
            pc.path_data[i] = static_cast<u8>(0x50u + i);
        EXPECT_TRUE(QuicEncodeFrame(pc, buf, sizeof(buf), &w));
        EXPECT_TRUE(QuicDecodeFrame(buf, w, &dec, &c));
        EXPECT_EQ(std::memcmp(dec.path_data, pc.path_data, 8), 0);
        EXPECT_FALSE(QuicDecodeFrame(buf, w - 1u, &dec, &c));
    }

    QuicWipePacketKeys(&keys);
}

// ===========================================================================
// 2. RFC 9250 2-byte Length-Prefixed Framing
// ===========================================================================
void TestDoqStreamFraming()
{
    u8 dns[12] = {0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0};
    u8 framed[32] = {};
    usize flen = 0;
    EXPECT_TRUE(doq::DoqEncodeStreamMessage(dns, sizeof(dns), framed, sizeof(framed), &flen));
    EXPECT_EQ(flen, 14u);
    EXPECT_EQ(framed[0], 0u);
    EXPECT_EQ(framed[1], 12u);

    const u8* out_dns = nullptr;
    usize out_len = 0;
    EXPECT_TRUE(doq::DoqDecodeStreamMessage(framed, flen, &out_dns, &out_len));
    EXPECT_EQ(out_len, 12u);
    EXPECT_EQ(std::memcmp(out_dns, dns, 12u), 0);

    // Reject truncated, trailing byte, too short (<12), and declared > max.
    EXPECT_FALSE(doq::DoqDecodeStreamMessage(framed, flen - 1u, &out_dns, &out_len));
    framed[flen] = 0xAAu;
    EXPECT_FALSE(doq::DoqDecodeStreamMessage(framed, flen + 1u, &out_dns, &out_len));
    u8 too_short[13] = {0, 11};
    EXPECT_FALSE(doq::DoqDecodeStreamMessage(too_short, sizeof(too_short), &out_dns, &out_len));
    EXPECT_FALSE(doq::DoqEncodeStreamMessage(dns, 11u, framed, sizeof(framed), &flen));
}

// ===========================================================================
// 3. Full RFC 9250 Loopback Handshake + Positive Cases
// ===========================================================================
void TestDoqLoopbackSuccessAndVariants()
{
    auto session = std::make_unique<doq::DoqSession>();
    auto server = std::make_unique<DoqTestServer>();
    const doq::DoqDatagramTransport tr{InMemoryDoqSend, InMemoryDoqRecv, server.get()};

    // 3a. ECDSA-P256 + REAL x509::VerifyWithAnchor (A record) + session wipe check.
    {
        server->Reset(ServerConfig{});
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x11u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "example.com", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(vctx.calls, 1u);
        EXPECT_TRUE(server->client_initial_len >= 1200u); // RFC 9000 sec 14.1
        EXPECT_STREQ(server->observed_sni.c_str(), "tls13-ec.duetos.test");
        EXPECT_STREQ(server->observed_alpn.c_str(), "doq");
        EXPECT_TRUE(server->observed_client_tp_valid);
        EXPECT_TRUE(server->client_fin_verified);
        EXPECT_TRUE(server->close_received);
        EXPECT_EQ(server->close_error_code, doq::kDoqErrorNoError);
        EXPECT_EQ(rsp.txid, 0u);
        EXPECT_EQ(rsp.rcode, 0u);
        EXPECT_EQ(rsp.ipv4_count, 1u);
        EXPECT_EQ(std::memcmp(rsp.ipv4_addrs[0], server->cfg.answer_ipv4, 4u), 0);
        // RFC 9250 §5.4 / RFC 8467: 1-RTT DoQ query plaintext padded to a 128-byte block multiple.
        EXPECT_TRUE(server->last_1rtt_plain_len >= doq::kDoqQueryPaddingBlock);
        EXPECT_EQ(server->last_1rtt_plain_len % doq::kDoqQueryPaddingBlock, 0u);
        // Secrets and scratch wiped unconditionally before DoqResolve returns.
        EXPECT_TRUE(AllZero(session.get(), sizeof(doq::DoqSession)));
    }

    // 3g. B1: Multi-packet server cert flight gated on client Handshake ACK (RFC 9000 §8.1).
    {
        ServerConfig sc{};
        sc.gate_hs_flight_on_ack = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x77u);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "ack-gated.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_TRUE(server->hs_acks_seen >= 1u);
        EXPECT_EQ(server->hs_pings_seen, 0u); // immediate progress ACK, zero timeouts
        EXPECT_TRUE(server->client_fin_verified);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3h. B1+I2+I8: Entire Handshake flight withheld until client sends timeout PING probe while hs_keys_ready.
    {
        ServerConfig sc{};
        sc.withhold_all_hs_until_probe = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x78u);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "hs-probe.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_TRUE(server->hs_pings_seen >= 1u);
        EXPECT_TRUE(server->client_fin_verified);
    }

    // 3i. B2: Lost Client Finished + pre-confirmation 1-RTT NEW_CONNECTION_ID/NEW_TOKEN:
    //     client MUST keep Handshake keys + client_fin_msg and retransmit Finished on retry.
    {
        ServerConfig sc{};
        sc.drop_first_client_fin_and_send_preconfirm_ncid = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x79u);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "preconfirm-ncid.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_TRUE(server->dropped_first_fin);
        EXPECT_TRUE(server->client_fin_verified);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3j. B3: Duplicate Handshake packet (same PN) is silently discarded without re-feeding TLS
    //     (RFC 9000 §12.3), AND fresh-PN consistent Handshake PTO retransmission succeeds.
    {
        ServerConfig sc{};
        sc.replay_hs_packet = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x7Au);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "dup-pn.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(vctx.calls, 1u);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }
    {
        ServerConfig sc{};
        sc.retransmit_hs_crypto_after_fin = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x7Bu);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "pto-hs.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(vctx.calls, 1u);
    }

    // 3k. B4 + IMPORTANT #7 + B6 + IMPORTANT #8: Conforming 1-RTT control frames, NewSessionTicket,
    //     case-insensitive DNS QNAME echo, and coalesced unavailable-key Handshake before Initial.
    {
        ServerConfig sc{};
        sc.send_1rtt_control_frames = true;
        sc.send_1rtt_new_session_ticket = true;
        sc.uppercase_dns_qname = true;
        sc.coalesce_bad_hs_before_init = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x7Cu);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "control-frames.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3l. B1: Standalone reordered Handshake-before-Initial, early 1-RTT-before-Handshake, and
    //     tampered 1-RTT followed by valid 1-RTT all discard gracefully and succeed (RFC 9000 §12.2).
    {
        ServerConfig sc{};
        sc.standalone_reorder_hs_before_init = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x7Du);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "reorder-hs.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }
    {
        ServerConfig sc{};
        sc.standalone_early_1rtt_before_hs = true;
        sc.tamper_then_valid_1rtt = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x7Eu);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "early-1rtt.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3m. B3+B4: Multi-ticket server emitting > 4800 B cumulative across 6 valid RFC 8446 §4.6.1
    //     NewSessionTicket messages (including valid early_data=0xffffffff) before DNS answer.
    {
        ServerConfig sc{};
        sc.send_multi_nst_over_4k = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x7Fu);
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "multi-nst.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3b. AAAA query over non-coalesced Initial + Handshake packets.
    {
        ServerConfig sc{};
        sc.coalesce_init_hs = false;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x22u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "ipv6.example", doh::DohRecordType::AAAA, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.ipv6_count, 1u);
        EXPECT_EQ(std::memcmp(rsp.ipv6_addrs[0], sc.answer_ipv6, 16u), 0);
    }

    // 3c. RSA-PSS CertificateVerify + real x509::VerifyWithAnchor("tls13-rsa.duetos.test").
    {
        ServerConfig sc{};
        sc.use_rsa = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-rsa.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x33u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "rsa.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(vctx.calls, 1u);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3d. HelloRetryRequest (cookie + synthetic message_hash + ClientHello2).
    {
        ServerConfig sc{};
        sc.send_hrr = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x44u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "hrr.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_TRUE(server->hrr_sent);
        EXPECT_EQ(server->initial_dgrams_seen, 2u);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3e. Fragmented & out-of-order Handshake CRYPTO + fragmented & out-of-order 1-RTT STREAM 0.
    {
        ServerConfig sc{};
        sc.fragment_hs_crypto = true;
        sc.fragment_stream_resp = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x55u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "frag.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3f. Dropped first Initial packet -> bounded retry with monotonic PN (never reusing PN=0).
    {
        ServerConfig sc{};
        sc.drop_first_initial = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x66u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "retry.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(server->initial_dgrams_seen, 2u);
        EXPECT_EQ(server->last_cli_init_pn, 1u);
        EXPECT_EQ(rsp.ipv4_count, 1u);
    }

    // 3g. Valid NXDOMAIN answer returns Ok with rcode == 3, ipv4_count == 0.
    {
        ServerConfig sc{};
        sc.answer_nxdomain = true;
        server->Reset(sc);
        AnchorVerifyCtx vctx{kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = "tls13-ec.duetos.test";
        cfg.cert_verify = RealX509AnchorVerify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x77u);

        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "nx.example", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::Ok);
        EXPECT_EQ(rsp.rcode, 3u);
        EXPECT_EQ(rsp.ipv4_count, 0u);
    }
}

// ===========================================================================
// 4. Adversarial Security Negatives (ALL MUST FAIL CLOSED)
// ===========================================================================
void TestDoqSecurityNegatives()
{
    auto session = std::make_unique<doq::DoqSession>();
    auto server = std::make_unique<DoqTestServer>();
    const doq::DoqDatagramTransport tr{InMemoryDoqSend, InMemoryDoqRecv, server.get()};

    auto run_case = [&](const ServerConfig& sc, const char* sni, const u8* anchor, u32 anchor_len, u64 now_unix,
                        tls::Tls13CertVerifyFn custom_verify = RealX509AnchorVerify) -> doq::DoqStatus
    {
        server->Reset(sc);
        AnchorVerifyCtx vctx{anchor, anchor_len, now_unix, 0, nullptr, nullptr};
        doq::DoqConfig cfg{};
        cfg.sni_host = sni;
        cfg.cert_verify = custom_verify;
        cfg.cert_verify_ctx = &vctx;
        cfg.entropy = DeterministicEntropy(0x99u);
        doh::DohDnsResponse rsp{};
        const doq::DoqStatus st = doq::DoqResolve(session.get(), cfg, "sec.example", doh::DohRecordType::A, &tr, &rsp);
        EXPECT_TRUE(AllZero(session.get(), sizeof(doq::DoqSession)));
        return st;
    };

    // Null cert verifier -> fail closed before sending any datagram.
    EXPECT_EQ(
        run_case(ServerConfig{}, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix, nullptr),
        doq::DoqStatus::CertVerifyError);
    EXPECT_EQ(server->initial_dgrams_seen, 0u);

    // Wrong hostname against real X.509 VerifyWithAnchor.
    EXPECT_EQ(run_case(ServerConfig{}, "evil.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
              doq::DoqStatus::CertVerifyError);

    // Untrusted root (different CA verifying EC cert).
    EXPECT_EQ(run_case(ServerConfig{}, "tls13-ec.duetos.test", kUntrustedRootCaDer, sizeof(kUntrustedRootCaDer),
                       kTestNowUnix),
              doq::DoqStatus::CertVerifyError);

    // Expired cert timestamp (year 2050 > 2046 notAfter).
    EXPECT_EQ(run_case(ServerConfig{}, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), 2524608000ull),
              doq::DoqStatus::CertVerifyError);

    // ALPN mismatch ("h3" instead of "doq").
    {
        ServerConfig sc{};
        sc.reply_alpn = "h3";
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::AlpnMismatch);
    }

    // Missing ALPN extension in EncryptedExtensions -> AlpnMismatch.
    {
        ServerConfig sc{};
        sc.omit_alpn = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::AlpnMismatch);
    }

    // Missing quic_transport_parameters in EncryptedExtensions.
    {
        ServerConfig sc{};
        sc.omit_quic_tp = true;
        EXPECT_NE(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::Ok);
    }

    // Mismatched original_destination_connection_id in server transport params (RFC 9000 sec 7.3).
    {
        ServerConfig sc{};
        sc.bad_orig_dcid_tp = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
        EXPECT_FALSE(server->client_fin_verified); // aborted BEFORE sending Client Finished
    }

    // Mismatched initial_source_connection_id in server transport params (RFC 9000 sec 7.3).
    {
        ServerConfig sc{};
        sc.bad_initial_scid_tp = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
        EXPECT_FALSE(server->client_fin_verified);
    }

    // Server advertises 0 bidirectional streams.
    {
        ServerConfig sc{};
        sc.zero_bidi_streams_tp = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // Tampered CertificateVerify signature.
    {
        ServerConfig sc{};
        sc.tamper_cert_verify = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::CertVerifyError);
    }

    // Tampered Server Finished MAC.
    {
        ServerConfig sc{};
        sc.tamper_server_finished = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }

    // Plaintext EncryptedExtensions injected into Initial CRYPTO (RFC 9001 sec 4.1.3).
    {
        ServerConfig sc{};
        sc.inject_ee_in_initial = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }

    // STREAM frame smuggled in Handshake packet (RFC 9000 Table 3).
    {
        ServerConfig sc{};
        sc.send_stream_in_handshake = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // Tampered Initial / Handshake / 1-RTT AEAD tags: RFC 9000 §12.2 / RFC 9001 §5.5 discards
    // undecryptable packets without aborting, terminating cleanly at bounded Timeout.
    {
        ServerConfig sc{};
        sc.tamper_initial_tag = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::Timeout);
    }
    {
        ServerConfig sc{};
        sc.tamper_hs_tag = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::Timeout);
    }
    {
        ServerConfig sc{};
        sc.tamper_1rtt_tag = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::Timeout);
    }

    // B2: Coalesced authenticated Initial with non-zero reserved bits (0x0C) ahead of valid
    //     Initial + Handshake MUST abort with QuicProtocolError (never silently discard!).
    {
        ServerConfig sc{};
        sc.coalesce_reserved_bit_init_before_valid = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // B4: Malformed NewSessionTicket body & illegal early_data max_early_data_size != 0xffffffff.
    {
        ServerConfig sc{};
        sc.send_malformed_nst = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }
    {
        ServerConfig sc{};
        sc.send_nst_bad_early_data = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }

    // I4: ACK for an unsent Handshake packet number rejected (RFC 9000 §13.1).
    {
        ServerConfig sc{};
        sc.send_unsent_ack_pn = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // I5: MAX_STREAM_DATA for non-zero stream rejected (RFC 9250 §4.2 / §4.3.3).
    {
        ServerConfig sc{};
        sc.send_max_stream_data_stream4 = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // Unexpected 1-RTT key_phase bit set.
    {
        ServerConfig sc{};
        sc.set_1rtt_key_phase = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // Extra new Handshake CRYPTO bytes after Server Finished -> QuicProtocolError.
    {
        ServerConfig sc{};
        sc.send_extra_hs_crypto_after_fin = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // B4: NEW_CONNECTION_ID smuggled in Handshake packet (RFC 9000 Table 3) -> QuicProtocolError;
    //     RESET_STREAM for stream 0 in 1-RTT -> ConnectionClosed.
    {
        ServerConfig sc{};
        sc.send_ncid_in_handshake = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }
    {
        ServerConfig sc{};
        sc.send_1rtt_reset_stream0 = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::ConnectionClosed);
    }

    // B5: Out-of-order buffered CRYPTO bytes past ServerHello / Server Finished (RFC 9001 §4.1.3).
    {
        ServerConfig sc{};
        sc.inject_ooo_init_trailing = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }
    {
        ServerConfig sc{};
        sc.inject_ooo_hs_trailing = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // B6: DNS response Question / OPCODE / TC mismatch -> DnsDecodeError.
    {
        ServerConfig sc{};
        sc.wrong_dns_qname = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::DnsDecodeError);
    }
    {
        ServerConfig sc{};
        sc.wrong_dns_qtype = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::DnsDecodeError);
    }
    {
        ServerConfig sc{};
        sc.set_dns_tc = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::DnsDecodeError);
    }
    {
        ServerConfig sc{};
        sc.set_dns_opcode = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::DnsDecodeError);
    }

    // IMPORTANT #1 / #2: SessionGuard wipes dirty session even on early validation errors,
    // and DoqResolve rejects IP-literal / trailing-dot SNI per RFC 6066 §3.
    {
        std::memset(session.get(), 0xA5, sizeof(doq::DoqSession));
        doq::DoqConfig cfg{};
        cfg.sni_host = "9.9.9.9";
        cfg.cert_verify = RealX509AnchorVerify;
        doh::DohDnsResponse rsp{};
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "example.com", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::InvalidArgument);
        EXPECT_TRUE(AllZero(session.get(), sizeof(doq::DoqSession)));

        std::memset(session.get(), 0x5A, sizeof(doq::DoqSession));
        cfg.sni_host = "tls13-ec.duetos.test.";
        EXPECT_EQ(doq::DoqResolve(session.get(), cfg, "example.com", doh::DohRecordType::A, &tr, &rsp),
                  doq::DoqStatus::InvalidArgument);
        EXPECT_TRUE(AllZero(session.get(), sizeof(doq::DoqSession)));
    }

    // IMPORTANT #3: Non-empty Server Initial token rejected (RFC 9000 §17.2.2).
    {
        ServerConfig sc{};
        sc.send_nonempty_server_init_token = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::QuicProtocolError);
    }

    // IMPORTANT #4: HRR selecting already-offered x25519 in QUIC mode rejected (RFC 8446 §4.2.8).
    {
        ServerConfig sc{};
        sc.send_hrr_x25519 = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }

    // IMPORTANT #7: Forbidden 1-RTT CRYPTO post-handshake KeyUpdate / CertificateRequest rejected.
    {
        ServerConfig sc{};
        sc.send_1rtt_key_update = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }
    {
        ServerConfig sc{};
        sc.send_1rtt_cert_request = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::TlsHandshakeError);
    }

    // Server sends CONNECTION_CLOSE.
    {
        ServerConfig sc{};
        sc.send_close_on_initial = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::ConnectionClosed);
    }

    // Non-zero DNS response TXID (violates RFC 9250 sec 4.2.1).
    {
        ServerConfig sc{};
        sc.send_nonzero_dns_txid = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::FramingError);
    }

    // Trailing extra byte after RFC 9250 2-byte length-prefixed DNS message.
    {
        ServerConfig sc{};
        sc.trailing_stream_bytes = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::FramingError);
    }

    // Silent server -> bounded timeout.
    {
        ServerConfig sc{};
        sc.silent = true;
        EXPECT_EQ(run_case(sc, "tls13-ec.duetos.test", kTestRootCaDer, sizeof(kTestRootCaDer), kTestNowUnix),
                  doq::DoqStatus::Timeout);
        EXPECT_EQ(server->initial_dgrams_seen, 1u + doq::kDoqDefaultMaxRetries);
    }
}

// ===========================================================================
// 5. Pure Resolver Policy, Precedence & Counters
// ===========================================================================
void TestResolverDoqPolicy()
{
    namespace res = duetos::net::resolver;

    // Default policy: DoQ off, strict by default, port 853.
    res::ResolverPolicy p{};
    EXPECT_FALSE(p.doq_enabled);
    EXPECT_FALSE(p.doq_fallback_udp);
    EXPECT_EQ(p.doq_port, 853u);
    EXPECT_FALSE(res::DoqPolicyUsable(p));

    // Usable validation rejects zero IP, port 0, empty host, whitespace/CTL in host.
    p.doq_server_ipv4[0] = 9;
    p.doq_server_ipv4[1] = 9;
    p.doq_server_ipv4[2] = 9;
    p.doq_server_ipv4[3] = 9;
    std::snprintf(p.doq_host, sizeof(p.doq_host), "dns.quad9.net");
    EXPECT_TRUE(res::DoqPolicyUsable(p));
    p.doq_port = 0;
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    p.doq_port = 53; // RFC 9250 §4.1.1 MUST NOT use port 53
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    p.doq_port = 853;
    std::snprintf(p.doq_host, sizeof(p.doq_host), "bad host");
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host), "9.9.9.9"); // RFC 6066 §3 IP literal
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host), "01.02.03.04"); // leading-zero IPv4 literal
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host), "-bad.example"); // leading hyphen
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host), "bad_.example"); // non-LDH underscore
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host),
                  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example"); // 64-byte label
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host), "dns.quad9.net."); // trailing dot
    EXPECT_FALSE(res::DoqPolicyUsable(p));
    std::snprintf(p.doq_host, sizeof(p.doq_host), "dns.quad9.net");

    // Precedence: Literal > Mdns > Doq > Doh > Udp.
    p.doq_enabled = true;
    p.doh_enabled = true;
    u8 lit[4] = {};
    EXPECT_EQ(res::RouteForName(p, "192.0.2.1", lit), res::ResolveRoute::Literal);
    EXPECT_EQ(res::RouteForName(p, "printer.local", lit), res::ResolveRoute::Mdns);
    EXPECT_EQ(res::RouteForName(p, "example.com", lit), res::ResolveRoute::Doq);
    p.doq_enabled = false;
    EXPECT_EQ(res::RouteForName(p, "example.com", lit), res::ResolveRoute::Doh);

    // Strict DoQ failure (null backend) refuses with 0 UDP fallback.
    p.doq_enabled = true;
    p.doq_fallback_udp = false;
    res::ResolverCounters c{};
    DnsRoute r = res::Decide(p, "secret.example", nullptr, nullptr, &c);
    EXPECT_EQ(r.kind, DnsRouteKind::Refused);
    EXPECT_EQ(c.doq_failed, 1u);
    EXPECT_EQ(c.refused, 1u);
    EXPECT_EQ(c.udp, 0u);

    // Explicit fallback on DoQ failure routes to UDP.
    p.doq_fallback_udp = true;
    r = res::Decide(p, "public.example", nullptr, nullptr, &c);
    EXPECT_EQ(r.kind, DnsRouteKind::Udp);
    EXPECT_EQ(c.doq_failed, 2u);
    EXPECT_EQ(c.doq_fallback, 1u);
    EXPECT_EQ(c.udp, 1u);

    // Valid negative DoQ answer is final even when fallback is enabled.
    auto neg_resolve = [](void*, const res::ResolverPolicy&, const char*, doh::DohDnsResponse* out) -> doq::DoqStatus
    {
        *out = doh::DohDnsResponse{};
        out->rcode = 3u;
        return doq::DoqStatus::Ok;
    };
    const res::DoqBackend neg_backend{neg_resolve, nullptr};
    r = res::Decide(p, "nx.example", nullptr, &neg_backend, &c);
    EXPECT_EQ(r.kind, DnsRouteKind::Refused);
    EXPECT_EQ(c.doq_negative, 1u);
    EXPECT_EQ(c.udp, 1u); // unchanged - no plaintext leak
}

} // namespace

// Hosted probe stub for tls13.cpp / x509_verify.cpp.
namespace duetos::mm
{
void* KMalloc(u64 size)
{
    return std::malloc(static_cast<size_t>(size));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

int main()
{
    TestQuicHandshakeAndShortProtection();
    TestDoqStreamFraming();
    TestDoqLoopbackSuccessAndVariants();
    TestDoqSecurityNegatives();
    TestResolverDoqPolicy();
    return ::duetos_host_test::finish_main("net_doq");
}
