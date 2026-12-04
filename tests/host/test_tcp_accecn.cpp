// Covers: kernel/net/tcp_accecn.h (RFC 9768 Accurate ECN pure-logic engine:
// §3.1.2 Table 2 handshake matrix, classic RFC 3168 fallback, 3-bit ACE
// packing/wrapping, 24-bit byte counters & wrap-safe delta detection,
// Kind 172/174 option encode/decode, and hostile/malformed option bounds).

#include "host_test_helper.h"
#include "net/tcp_accecn.h"

#include <cstring>

namespace
{

using namespace duetos;
using namespace duetos::net::tcp;

void TestFlagPackUnpackPreservation()
{
    // Verify all 8 ACE values across every valid TCP data offset (5..15)
    // and every combination of lower 6 TCP flags (FIN..URG).
    constexpr u8 kOtherFlags[] = {0x00u, 0x02u, 0x10u, 0x12u, 0x18u, 0x3Fu};
    for (u8 off_words = 5u; off_words <= 15u; ++off_words)
    {
        for (u8 other : kOtherFlags)
        {
            for (u8 ace = 0u; ace < 8u; ++ace)
            {
                u8 b12 = u8((u32(off_words) << 4) | 0x0Au); // also set reserved bits 1 & 3
                u8 b13 = u8(other | 0xC0u);                 // pre-dirty CWR/ECE
                AccEcnPackFlags(b12, b13, ace);

                EXPECT_EQ(u8(b12 & 0xFEu), u8((u32(off_words) << 4) | 0x0Au));
                EXPECT_EQ(u8(b13 & 0x3Fu), other);
                EXPECT_EQ(AccEcnUnpackAce(b12, b13), ace);

                EXPECT_EQ((b12 & kTcpFlagAe) != 0u, (ace & 0x04u) != 0u);
                EXPECT_EQ((b13 & kTcpFlagCwr) != 0u, (ace & 0x02u) != 0u);
                EXPECT_EQ((b13 & kTcpFlagEce) != 0u, (ace & 0x01u) != 0u);
            }
        }
    }

    // Active-open SYN flags must be (AE=1, CWR=1, ECE=1) == 0b111.
    EXPECT_EQ(AccEcnSynFlags(), 0x07u);
}

void TestTable2PassiveOpenMatrix()
{
    // Exhaustive RFC 9768 §3.1.2 Table 2 matrix: all 8 SYN ACE values x all 4 IP ECN codepoints.
    constexpr u8 kExpectedForAccEcnSyn[4] = {
        kAceFeedbackNotEct, // 00 Not-ECT -> 010
        kAceFeedbackEct1,   // 01 ECT(1)  -> 011
        kAceFeedbackEct0,   // 10 ECT(0)  -> 100
        kAceFeedbackCe,     // 11 CE      -> 110
    };

    for (u8 syn_ace = 0u; syn_ace < 8u; ++syn_ace)
    {
        for (u8 ip_ecn = 0u; ip_ecn < 4u; ++ip_ecn)
        {
            const u8 synack = AccEcnSynAckAce(syn_ace, ip_ecn);
            const AccEcnMode mode = AccEcnServerModeForSyn(syn_ace);

            AccEcnState srv{};
            AccEcnInitServerOnSyn(srv, syn_ace, ip_ecn);
            EXPECT_EQ(srv.mode, mode);
            EXPECT_EQ(srv.synack_ace, synack);

            if (syn_ace == kAceSynRequest)
            {
                EXPECT_EQ(mode, AccEcnMode::Accurate);
                EXPECT_EQ(synack, kExpectedForAccEcnSyn[ip_ecn]);
                EXPECT_EQ(srv.syn_ce_seen, ip_ecn == kIpEcnCe);
                EXPECT_EQ(srv.r_cep, kAccEcnInitialCep); // SYN CE not added to r_cep
                EXPECT_TRUE(srv.option_pending);
                // Pure-SYN byte counter update per §3.2.3.2
                EXPECT_EQ(srv.r_e0b, kAccEcnInitialE0b + (ip_ecn == kIpEcnEct0 ? 1u : 0u));
                EXPECT_EQ(srv.r_e1b, kAccEcnInitialE1b + (ip_ecn == kIpEcnEct1 ? 1u : 0u));
                EXPECT_EQ(srv.r_ceb, kAccEcnInitialCeb + (ip_ecn == kIpEcnCe ? 1u : 0u));
            }
            else if (syn_ace == kAceClassicSyn)
            {
                EXPECT_EQ(mode, AccEcnMode::Classic);
                EXPECT_EQ(synack, kAceClassicSynAck);
            }
            else
            {
                EXPECT_EQ(mode, AccEcnMode::Off);
                EXPECT_EQ(synack, kAceNoEcn);
            }
        }
    }
}

void TestTable2ClientAndServerHandshakeCompletion()
{
    // Exhaustive client-side completion over all 8 SYN-ACK ACE values x 4 IP ECN codepoints.
    constexpr u8 kExpectedFinalAck[4] = {
        kAceFeedbackNotEct,
        kAceFeedbackEct1,
        kAceFeedbackEct0,
        kAceFeedbackCe,
    };

    for (u8 synack_ace = 0u; synack_ace < 8u; ++synack_ace)
    {
        for (u8 synack_ip_ecn = 0u; synack_ip_ecn < 4u; ++synack_ip_ecn)
        {
            AccEcnState cli{};
            AccEcnInitClientSyn(cli);
            const AccEcnMode mode = AccEcnCompleteClientHandshake(cli, synack_ace, synack_ip_ecn);

            if (synack_ace == kAceFeedbackNotEct || synack_ace == kAceFeedbackEct1 || synack_ace == kAceFeedbackEct0 ||
                synack_ace == kAceFeedbackCe)
            {
                EXPECT_EQ(mode, AccEcnMode::Accurate);
                EXPECT_EQ(cli.handshake, AccEcnHandshake::ClientAckPending);
                EXPECT_EQ(cli.final_ack_ace, kExpectedFinalAck[synack_ip_ecn]);
                EXPECT_EQ(cli.syn_ce_seen, synack_ace == kAceFeedbackCe);
                EXPECT_EQ(cli.synack_ce_seen, synack_ip_ecn == kIpEcnCe);
                EXPECT_TRUE(cli.option_pending);
            }
            else if (synack_ace == kAceClassicSynAck)
            {
                EXPECT_EQ(mode, AccEcnMode::Classic);
                EXPECT_EQ(cli.handshake, AccEcnHandshake::Established);
                EXPECT_FALSE(cli.option_pending);
            }
            else
            {
                // 000, 101 (reserved), 111 (invalid/middlebox) -> Off
                EXPECT_EQ(mode, AccEcnMode::Off);
                EXPECT_EQ(cli.handshake, AccEcnHandshake::Established);
                EXPECT_FALSE(cli.option_pending);
            }
        }
    }

    // Server completion over all 8 3WHS final ACK ACE values (valid feedback vs bleaching).
    for (u8 ack_ace = 0u; ack_ace < 8u; ++ack_ace)
    {
        AccEcnState srv{};
        AccEcnInitServerOnSyn(srv, kAceSynRequest, kIpEcnNotEct);
        AccEcnOption peer_opt{};
        peer_opt.has_e0b = true;
        peer_opt.has_ceb = true;
        peer_opt.has_e1b = true;
        peer_opt.e0b = 10u;
        peer_opt.ceb = 20u;
        peer_opt.e1b = 30u;

        const bool ok = AccEcnCompleteServerHandshake(srv, ack_ace, true, peer_opt);
        if (AccEcnIsValidHandshakeFeedback(ack_ace))
        {
            EXPECT_TRUE(ok);
            EXPECT_EQ(srv.mode, AccEcnMode::Accurate);
            EXPECT_EQ(srv.handshake, AccEcnHandshake::Established);
            EXPECT_EQ(srv.synack_ce_seen, ack_ace == kAceFeedbackCe);
            EXPECT_EQ(srv.s_e0b, 10u);
            EXPECT_EQ(srv.s_ceb, 20u);
            EXPECT_EQ(srv.s_e1b, 30u);
        }
        else
        {
            // Bleached or invalid 3WHS ACK disables AccECN cleanly.
            EXPECT_FALSE(ok);
            EXPECT_EQ(srv.mode, AccEcnMode::Off);
            EXPECT_EQ(srv.handshake, AccEcnHandshake::Established);
        }
    }
}

void TestCounterIncrementAndWraparound()
{
    AccEcnState rx{};
    AccEcnInitServerOnSyn(rx, kAceSynRequest, kIpEcnNotEct);
    AccEcnOption none{};
    EXPECT_TRUE(AccEcnCompleteServerHandshake(rx, kAceFeedbackNotEct, false, none));

    // Verify RFC 9768 initial seeds.
    EXPECT_EQ(rx.r_cep, 5u);
    EXPECT_EQ(rx.s_cep, 5u);
    EXPECT_EQ(rx.r_e0b, 1u);
    EXPECT_EQ(rx.r_ceb, 5u);
    EXPECT_EQ(rx.r_e1b, 1u);

    // Drive 20 CE packets through receiver and feed 3-bit ACE (without option)
    // to sender, verifying every single wrap across 7 -> 0.
    AccEcnState tx = rx;
    for (u32 step = 1u; step <= 20u; ++step)
    {
        AccEcnOnRxPacket(rx, kIpEcnCe, 1000u);
        EXPECT_EQ(rx.r_cep, 5u + step);
        EXPECT_EQ(rx.r_ceb, 5u + step * 1000u);

        const u8 ace3 = u8(rx.r_cep & 0x07u);
        EXPECT_TRUE(AccEcnOnRxAck(tx, ace3, false, none, 1u));
        EXPECT_EQ(tx.last_delta_cep, 1u);
        EXPECT_EQ(tx.s_cep, rx.r_cep);

        // Duplicate ACK carrying same ACE must NOT report new CE.
        EXPECT_FALSE(AccEcnOnRxAck(tx, ace3, false, none, 0u));
        EXPECT_EQ(tx.last_delta_cep, 0u);
    }

    // Multi-packet jump across 3-bit boundary: s_cep=25 (1 mod 8) -> ace3=0 (delta=7).
    EXPECT_EQ(tx.s_cep & 0x07u, 1u);
    EXPECT_TRUE(AccEcnOnRxAck(tx, 0u, false, none, 7u));
    EXPECT_EQ(tx.last_delta_cep, 7u);
    EXPECT_EQ(tx.s_cep, 32u);

    // 24-bit byte counter wraparound across 0x00FFFFFF -> 0x00000000.
    rx.r_e0b = 0x00FFFF00u;
    rx.r_e1b = 0x00FFFF80u;
    rx.r_ceb = 0x00FFFFF0u;
    AccEcnOnRxPacket(rx, kIpEcnEct0, 0x200u);
    EXPECT_EQ(rx.r_e0b, 0x00000100u);
    EXPECT_FALSE(rx.emit_order1);

    AccEcnOnRxPacket(rx, kIpEcnEct1, 0x100u);
    EXPECT_EQ(rx.r_e1b, 0x00000080u);
    EXPECT_TRUE(rx.emit_order1);

    AccEcnOnRxPacket(rx, kIpEcnCe, 0x20u);
    EXPECT_EQ(rx.r_ceb, 0x00000010u);

    // Not-ECT packets do not touch any counter.
    const u32 snap_cep = rx.r_cep;
    const u32 snap_e0b = rx.r_e0b;
    const u32 snap_e1b = rx.r_e1b;
    const u32 snap_ceb = rx.r_ceb;
    AccEcnOnRxPacket(rx, kIpEcnNotEct, 1460u);
    EXPECT_EQ(rx.r_cep, snap_cep);
    EXPECT_EQ(rx.r_e0b, snap_e0b);
    EXPECT_EQ(rx.r_e1b, snap_e1b);
    EXPECT_EQ(rx.r_ceb, snap_ceb);
}

void TestOptionPreferredWrapDetectionAndStaleRejection()
{
    AccEcnState tx{};
    tx.mode = AccEcnMode::Accurate;
    tx.handshake = AccEcnHandshake::Established;

    // 1. Exact multiple-of-8 CE packet wrap: ace3 stays 5 (delta_ace == 0),
    // but 24-bit option CEB increased by 8 * 1460 bytes -> caught!
    AccEcnOption opt{};
    opt.has_e0b = true;
    opt.has_ceb = true;
    opt.has_e1b = true;
    opt.e0b = tx.s_e0b;
    opt.ceb = (tx.s_ceb + 8u * 1460u) & kAccEcnByteMask;
    opt.e1b = tx.s_e1b;

    EXPECT_TRUE(AccEcnOnRxAck(tx, 5u, true, opt, 8u));
    EXPECT_TRUE(tx.last_wrap_possible);
    EXPECT_EQ(tx.last_delta_cep, 8u);
    EXPECT_EQ(tx.last_delta_ceb, 8u * 1460u);
    EXPECT_EQ(tx.s_cep, 13u);
    EXPECT_EQ(tx.s_ceb, opt.ceb);

    // 2. Stale / reordered option whose CEB went backwards must be ignored.
    AccEcnOption stale = opt;
    stale.ceb = kAccEcnInitialCeb;
    EXPECT_FALSE(AccEcnOnRxAck(tx, 6u, true, stale, 1u));
    EXPECT_EQ(tx.s_ceb, opt.ceb);
    EXPECT_EQ(tx.s_cep, 13u);

    // 3. 24-bit CEB counter wrapping across 0xFFFFFF -> forward delta accepted.
    tx.s_ceb = 0x00FFFF00u;
    opt.ceb = 0x00000100u; // +512 bytes mod 2^24
    EXPECT_TRUE(AccEcnOnRxAck(tx, u8((tx.s_cep + 1u) & 7u), true, opt, 1u));
    EXPECT_EQ(tx.last_delta_ceb, 512u);
    EXPECT_EQ(tx.last_delta_cep, 1u);
    EXPECT_EQ(tx.s_ceb, 0x00000100u);

    // 4. Option present with CEB unchanged (d_ceb == 0) while ACE stepped by 1
    // (e.g., pure ACK marked CE): keeps s_cep synced without false data-CE reaction.
    const u32 before_cep = tx.s_cep;
    EXPECT_FALSE(AccEcnOnRxAck(tx, u8((before_cep + 1u) & 7u), true, opt, 0u));
    EXPECT_EQ(tx.s_cep, before_cep + 1u);

    // 5. Partial option without CEB (len=5, only e0b) falls back to 3-bit ACE.
    AccEcnOption partial{};
    partial.has_e0b = true;
    partial.e0b = (tx.s_e0b + 2920u) & kAccEcnByteMask;
    const u32 before_partial_cep = tx.s_cep;
    EXPECT_TRUE(AccEcnOnRxAck(tx, u8((before_partial_cep + 2u) & 7u), true, partial, 2u));
    EXPECT_EQ(tx.last_delta_cep, 2u);
    EXPECT_EQ(tx.s_cep, before_partial_cep + 2u);
    EXPECT_EQ(tx.s_e0b, partial.e0b);
}

void TestOptionEncodeDecodeAndMalformedBounds()
{
    AccEcnState st{};
    st.mode = AccEcnMode::Accurate;
    st.r_e0b = 0x00123456u;
    st.r_ceb = 0x00789ABCu;
    st.r_e1b = 0x00DEF012u;

    // Capacity guards.
    u8 buf[40]{};
    EXPECT_EQ(AccEcnBuildOption(st, false, nullptr, 40u), 0u);
    EXPECT_EQ(AccEcnBuildOption(st, false, buf, 10u), 0u);

    // Order 0 (Kind 172): EE0B, ECEB, EE1B.
    EXPECT_EQ(AccEcnBuildOption(st, false, buf, 11u), 11u);
    EXPECT_EQ(buf[0], kOptAccEcn0);
    EXPECT_EQ(buf[1], 11u);
    AccEcnOption dec{};
    EXPECT_TRUE(AccEcnParseOption(buf, 11u, dec));
    EXPECT_FALSE(dec.order1);
    EXPECT_TRUE(dec.has_e0b);
    EXPECT_TRUE(dec.has_ceb);
    EXPECT_TRUE(dec.has_e1b);
    EXPECT_EQ(dec.e0b, 0x00123456u);
    EXPECT_EQ(dec.ceb, 0x00789ABCu);
    EXPECT_EQ(dec.e1b, 0x00DEF012u);

    // Order 1 (Kind 174): EE1B, ECEB, EE0B.
    EXPECT_EQ(AccEcnBuildOption(st, true, buf, 11u), 11u);
    EXPECT_EQ(buf[0], kOptAccEcn1);
    EXPECT_EQ(buf[1], 11u);
    EXPECT_TRUE(AccEcnParseOption(buf, 11u, dec));
    EXPECT_TRUE(dec.order1);
    EXPECT_TRUE(dec.has_e0b);
    EXPECT_TRUE(dec.has_ceb);
    EXPECT_TRUE(dec.has_e1b);
    EXPECT_EQ(dec.e0b, 0x00123456u);
    EXPECT_EQ(dec.ceb, 0x00789ABCu);
    EXPECT_EQ(dec.e1b, 0x00DEF012u);

    // Partial valid RFC 9768 lengths: 2, 5, 8.
    const u8 opt2[] = {kOptAccEcn0, 2u};
    EXPECT_TRUE(AccEcnParseOption(opt2, sizeof(opt2), dec));
    EXPECT_FALSE(dec.has_e0b);
    EXPECT_FALSE(dec.has_ceb);
    EXPECT_FALSE(dec.has_e1b);

    const u8 opt5_order1[] = {1u, kOptAccEcn1, 5u, 0xAAu, 0xBBu, 0xCCu};
    EXPECT_TRUE(AccEcnParseOption(opt5_order1, sizeof(opt5_order1), dec));
    EXPECT_TRUE(dec.order1);
    EXPECT_FALSE(dec.has_e0b);
    EXPECT_FALSE(dec.has_ceb);
    EXPECT_TRUE(dec.has_e1b);
    EXPECT_EQ(dec.e1b, 0x00AABBCCu);

    const u8 opt8_order0[] = {1u, 1u, kOptAccEcn0, 8u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u};
    EXPECT_TRUE(AccEcnParseOption(opt8_order0, sizeof(opt8_order0), dec));
    EXPECT_FALSE(dec.order1);
    EXPECT_TRUE(dec.has_e0b);
    EXPECT_TRUE(dec.has_ceb);
    EXPECT_FALSE(dec.has_e1b);
    EXPECT_EQ(dec.e0b, 0x00010203u);
    EXPECT_EQ(dec.ceb, 0x00040506u);

    // Hostile / malformed lengths (0, 1, 3, 4, 6, 7, 9, 10, 12, 255) must not parse as valid.
    constexpr u8 kBadLens[] = {0u, 1u, 3u, 4u, 6u, 7u, 9u, 10u, 12u, 255u};
    for (u8 bad_len : kBadLens)
    {
        u8 hostile[20]{};
        hostile[0] = kOptAccEcn0;
        hostile[1] = bad_len;
        EXPECT_FALSE(AccEcnParseOption(hostile, sizeof(hostile), dec));
    }

    // Truncated option header & truncated payload must fail closed.
    const u8 trunc1[] = {kOptAccEcn0};
    EXPECT_FALSE(AccEcnParseOption(trunc1, sizeof(trunc1), dec));
    const u8 trunc2[] = {kOptAccEcn0, 11u, 1u, 2u, 3u, 4u};
    EXPECT_FALSE(AccEcnParseOption(trunc2, sizeof(trunc2), dec));

    // EOL stops walk before trailing AccECN option.
    const u8 after_eol[] = {0u, kOptAccEcn0, 2u};
    EXPECT_FALSE(AccEcnParseOption(after_eol, sizeof(after_eol), dec));

    // NOP flood exceeding kAccEcnOptGuard terminates safely without finding trailing option.
    u8 nop_flood[80];
    std::memset(nop_flood, 1, sizeof(nop_flood));
    nop_flood[70] = kOptAccEcn0;
    nop_flood[71] = 2u;
    EXPECT_FALSE(AccEcnParseOption(nop_flood, sizeof(nop_flood), dec));

    // Embedded AccECN after MSS + Timestamps parses cleanly.
    u8 realistic[32]{};
    realistic[0] = 2u; // MSS
    realistic[1] = 4u;
    realistic[2] = 0x05u;
    realistic[3] = 0xB4u;
    realistic[4] = 8u; // Timestamp
    realistic[5] = 10u;
    realistic[14] = 1u; // NOP
    EXPECT_EQ(AccEcnBuildOption(st, false, realistic + 15u, 17u), 11u);
    EXPECT_TRUE(AccEcnParseOption(realistic, 26u, dec));
    EXPECT_EQ(dec.e0b, 0x00123456u);
    EXPECT_EQ(dec.ceb, 0x00789ABCu);
    EXPECT_EQ(dec.e1b, 0x00DEF012u);
}

} // namespace

int main()
{
    TestFlagPackUnpackPreservation();
    TestTable2PassiveOpenMatrix();
    TestTable2ClientAndServerHandshakeCompletion();
    TestCounterIncrementAndWraparound();
    TestOptionPreferredWrapDetectionAndStaleRejection();
    TestOptionEncodeDecodeAndMalformedBounds();
    return ::duetos_host_test::finish_main("tcp_accecn");
}
