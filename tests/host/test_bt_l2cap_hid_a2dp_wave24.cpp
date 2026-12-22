// tests/host/test_bt_l2cap_hid_a2dp_wave24.cpp
//
// Wave 24 Track 12 host regression test suite covering Bluetooth 4.2-5.4 depth:
//   - kernel/net/bluetooth/l2cap.{h,cpp}: LE Credit-Based Connection Mode (0x14/0x15/0x16),
//     K-frame SDU segmentation (TX) & reassembly (RX) with MPS/MTU bounds checks,
//     credit overflow (>65535) mandatory disconnect, ERTM I-frame/S-frame codecs +
//     16-bit CRC-16/IBM (poly 0x8005 reflected 0xA001) FCS + sliding TX/RX window,
//     retransmit queue, REJ/SREJ/RNR/RR, and duplicate/out-of-order rejection.
//   - kernel/net/bluetooth/hid.{h,cpp}: Classic HID dual-channel (PSM 0x0011 Control +
//     PSM 0x0013 Interrupt) state machine, HIDP transaction codecs (HANDSHAKE, HID_CONTROL
//     SUSPEND/EXIT_SUSPEND/VIRTUAL_CABLE_UNPLUG, GET_REPORT, SET_REPORT, GET_PROTOCOL,
//     SET_PROTOCOL), NKRO keyboard report decoder (>6 simultaneous keys), 5-button high-DPI
//     mouse (16-bit X/Y + wheel + AC-Pan), gamepad report parser, and reconnect backoff FSM.
//   - kernel/net/bluetooth/a2dp.{h,cpp}: AVDTP v1.3 GET_ALL_CAPABILITIES (0x0C),
//     RECONFIGURE (0x05), DELAYREPORT (0x0D, 1/10 ms units), MPEG-2,4 AAC (0x02) alongside
//     SBC (0x00) negotiation, RTP + SBC fragmented & multi-frame aggregation, and bounded
//     jitter/pacing ring buffer (`A2dpMediaPacer`) tracking underrun/overrun/PTS.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "net/bluetooth/a2dp.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "sync/spinlock.h"

#include <cstring>
#include <vector>

// ---------------------------------------------------------------------------
// Hosted shims for kernel spinlock, klog, and PS/2 keyboard map/sink
// ---------------------------------------------------------------------------
namespace
{

duetos::u32 g_kbd_events_injected = 0u;
duetos::drivers::input::KeyEvent g_last_kbd_event{};

const char* GetUsLowerMap()
{
    static char map[256] = {};
    static bool init = false;
    if (!init)
    {
        map[0x1E] = 'a';
        map[0x30] = 'b';
        map[0x2E] = 'c';
        map[0x20] = 'd';
        map[0x12] = 'e';
        map[0x21] = 'f';
        map[0x22] = 'g';
        map[0x23] = 'h';
        map[0x17] = 'i';
        map[0x24] = 'j';
        map[0x25] = 'k';
        map[0x26] = 'l';
        map[0x32] = 'm';
        map[0x31] = 'n';
        map[0x18] = 'o';
        map[0x19] = 'p';
        map[0x10] = 'q';
        map[0x13] = 'r';
        map[0x1F] = 's';
        map[0x14] = 't';
        map[0x16] = 'u';
        map[0x2F] = 'v';
        map[0x11] = 'w';
        map[0x2D] = 'x';
        map[0x15] = 'y';
        map[0x2C] = 'z';
        init = true;
    }
    return map;
}

const char* GetUsUpperMap()
{
    static char map[256] = {};
    static bool init = false;
    if (!init)
    {
        const char* lower = GetUsLowerMap();
        for (int i = 0; i < 256; ++i)
            map[i] = (lower[i] >= 'a' && lower[i] <= 'z') ? static_cast<char>(lower[i] - 'a' + 'A') : lower[i];
        init = true;
    }
    return map;
}

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::input
{
const char* Ps2KeyboardActiveLowerMap()
{
    return GetUsLowerMap();
}
const char* Ps2KeyboardActiveUpperMap()
{
    return GetUsUpperMap();
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Ps2KeyboardActiveLowerMap(), Ps2KeyboardActiveUpperMap(), nullptr};
    return map;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_last_kbd_event = ev;
    ++g_kbd_events_injected;
}
} // namespace duetos::drivers::input

namespace
{

using namespace duetos;
using namespace duetos::net::bluetooth;

bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// ===========================================================================
// 1. L2CAP LE Credit-Based Segmentation / Reassembly & Credit Overflow
// ===========================================================================
void TestL2capLeCreditSegmentationAndOverflow()
{
    // Frame-count math across MPS boundaries.
    EXPECT_EQ(L2capLeCreditFramesNeeded(0u, 22u), 0u);   // MPS < 23 rejected
    EXPECT_EQ(L2capLeCreditFramesNeeded(0u, 23u), 1u);   // empty SDU -> 1 first K-frame
    EXPECT_EQ(L2capLeCreditFramesNeeded(21u, 23u), 1u);  // exact first_cap = mps - 2
    EXPECT_EQ(L2capLeCreditFramesNeeded(22u, 23u), 2u);  // 21 + 1
    EXPECT_EQ(L2capLeCreditFramesNeeded(100u, 32u), 4u); // 30 + 32 + 32 + 6

    // Standalone L2capLeCreditReassembler: 3-segment SDU + MPS/MTU/credit enforcement.
    {
        static L2capLeCreditReassembler reasm{};
        reasm.Reset(0x0040u, 128u, 32u, 3u);

        u8 sdu[80] = {};
        for (u32 i = 0u; i < sizeof(sdu); ++i)
            sdu[i] = static_cast<u8>((i * 7u) ^ 0xA5u);

        u8 pdu[64] = {};
        u32 plen = 0u;
        // Seg 1: 30 bytes (first_cap = 32 - 2)
        EXPECT_TRUE(L2capEncodeLeKFrameFirst(0x0040u, 80u, sdu, 30u, 32u, 128u, pdu, sizeof(pdu), &plen));
        EXPECT_EQ(reasm.IngestPdu(pdu, plen), L2capLeReasmStatus::NeedMore);
        EXPECT_TRUE(reasm.InProgress());
        EXPECT_EQ(reasm.LocalCredits(), 2u);

        // Seg 2: 32 bytes
        EXPECT_TRUE(L2capEncodeLeKFrameCont(0x0040u, sdu + 30u, 32u, 32u, pdu, sizeof(pdu), &plen));
        EXPECT_EQ(reasm.IngestPdu(pdu, plen), L2capLeReasmStatus::NeedMore);
        EXPECT_EQ(reasm.LocalCredits(), 1u);

        // Seg 3: 18 bytes -> Complete!
        EXPECT_TRUE(L2capEncodeLeKFrameCont(0x0040u, sdu + 62u, 18u, 32u, pdu, sizeof(pdu), &plen));
        EXPECT_EQ(reasm.IngestPdu(pdu, plen), L2capLeReasmStatus::Complete);
        EXPECT_FALSE(reasm.InProgress());
        EXPECT_EQ(reasm.LocalCredits(), 0u);
        EXPECT_EQ(reasm.SduLength(), 80u);
        EXPECT_TRUE(BytesEq(reasm.SduData(), sdu, 80u));

        // Next K-frame with 0 credits -> ErrorNoCredit.
        EXPECT_TRUE(L2capEncodeLeKFrameFirst(0x0040u, 4u, sdu, 4u, 32u, 128u, pdu, sizeof(pdu), &plen));
        EXPECT_EQ(reasm.IngestPdu(pdu, plen), L2capLeReasmStatus::ErrorNoCredit);

        // Credit overflow > 65535 rejected cleanly.
        EXPECT_TRUE(reasm.AddLocalCredits(60000u));
        EXPECT_FALSE(reasm.AddLocalCredits(6000u));
        EXPECT_EQ(reasm.LocalCredits(), 60000u);

        // SDU length > local_mtu rejected as ErrorProtocol.
        EXPECT_TRUE(L2capEncodeLeKFrameFirst(0x0040u, 200u, sdu, 20u, 32u, 256u, pdu, sizeof(pdu), &plen));
        EXPECT_EQ(reasm.IngestPdu(pdu, plen), L2capLeReasmStatus::ErrorProtocol);
    }

    // End-to-end L2capMux loopback with segmented K-frames (0x14 / 0x15 / 0x16) + overflow disconnect.
    {
        struct MuxPeer
        {
            L2capMux* other;
            u32 sdu_rx_count;
            std::vector<u8> last_sdu;
        };

        static L2capMux mux_a{};
        static L2capMux mux_b{};
        mux_a.Reset();
        mux_b.Reset();
        mux_a.SetLeCreditSegmentationEnabled(true);
        mux_b.SetLeCreditSegmentationEnabled(true);

        MuxPeer pa{&mux_b, 0u, {}};
        MuxPeer pb{&mux_a, 0u, {}};

        auto tx = [](void* ctx, u16 acl, const u8* pdu, u32 len) -> bool
        { return static_cast<MuxPeer*>(ctx)->other->HandleRxPdu(acl, pdu, len); };
        auto on_sdu = [](void* ctx, u16, u16, u16, const u8* sdu, u32 sdu_len)
        {
            auto* p = static_cast<MuxPeer*>(ctx);
            ++p->sdu_rx_count;
            p->last_sdu.assign(sdu, sdu + sdu_len);
        };

        mux_a.SetTxCallback(tx, &pa);
        mux_b.SetTxCallback(tx, &pb);
        EXPECT_TRUE(mux_b.RegisterPsmHandler(0x0088u, on_sdu, &pb));

        u16 a_cid = 0u;
        EXPECT_TRUE(mux_a.OpenLeCreditChannel(0x0030u, 0x0088u, 256u, 32u, 6u, &a_cid));
        const L2capChannel* ch_a = mux_a.FindChannel(0x0030u, a_cid);
        EXPECT_TRUE(ch_a != nullptr && ch_a->state == L2capChannelState::Open);
        if (ch_a == nullptr)
            return;
        // Peer B grants 8 initial credits; MPS = 32 -> 100-byte SDU needs 4 K-frames (30+32+32+6).
        EXPECT_EQ(ch_a->remote_credits, 8u);

        u8 big_sdu[100] = {};
        for (u32 i = 0u; i < sizeof(big_sdu); ++i)
            big_sdu[i] = static_cast<u8>((i * 13u) + 5u);

        EXPECT_TRUE(mux_a.SendSdu(0x0030u, a_cid, big_sdu, static_cast<u16>(sizeof(big_sdu))));
        EXPECT_EQ(ch_a->remote_credits, 4u);
        EXPECT_EQ(pb.sdu_rx_count, 1u);
        EXPECT_EQ(pb.last_sdu.size(), sizeof(big_sdu));
        EXPECT_TRUE(BytesEq(pb.last_sdu.data(), big_sdu, sizeof(big_sdu)));

        // Send another 100-byte SDU -> uses remaining 4 credits -> 0 credits left.
        EXPECT_TRUE(mux_a.SendSdu(0x0030u, a_cid, big_sdu, static_cast<u16>(sizeof(big_sdu))));
        EXPECT_EQ(ch_a->remote_credits, 0u);
        EXPECT_EQ(pb.sdu_rx_count, 2u);

        // Insufficient credits (need 4, have 2 after partial replenish) fails atomically without draining credits.
        const L2capChannel* ch_b = mux_b.FindChannel(0x0030u, ch_a->remote_cid);
        EXPECT_TRUE(ch_b != nullptr);
        if (ch_b == nullptr)
            return;
        const u16 b_cid = ch_b->local_cid;
        EXPECT_TRUE(mux_b.SendFlowControlCredits(0x0030u, b_cid, 2u));
        EXPECT_EQ(ch_a->remote_credits, 2u);
        EXPECT_FALSE(mux_a.SendSdu(0x0030u, a_cid, big_sdu, static_cast<u16>(sizeof(big_sdu))));
        EXPECT_EQ(ch_a->remote_credits, 2u); // unchanged!
        EXPECT_EQ(pb.sdu_rx_count, 2u);

        // Replenish 2 more credits -> total 4 -> third 100-byte segmented SDU succeeds!
        EXPECT_TRUE(mux_b.SendFlowControlCredits(0x0030u, b_cid, 2u));
        EXPECT_TRUE(mux_a.SendSdu(0x0030u, a_cid, big_sdu, static_cast<u16>(sizeof(big_sdu))));
        EXPECT_EQ(pb.sdu_rx_count, 3u);

        // Credit overflow (>65535) via LE_FLOW_CONTROL_CREDIT_IND (0x16) MUST disconnect per BT Core 5.4 §10.1.
        EXPECT_TRUE(mux_b.SendFlowControlCredits(0x0030u, b_cid, 100u));
        EXPECT_EQ(ch_a->remote_credits, 100u);

        u8 sig[16] = {};
        u32 slen = 0u;
        u8 pdu[32] = {};
        u32 plen = 0u;
        const L2capFlowControlCreditInd ovf{b_cid, 65500u};
        EXPECT_TRUE(L2capEncodeFlowControlCreditInd(7u, ovf, sig, sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidLeSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        EXPECT_FALSE(mux_a.HandleRxPdu(0x0030u, pdu, plen));
        EXPECT_EQ(mux_a.LeCreditOverflowDisconnects(), 1u);
        EXPECT_EQ(mux_a.FindChannel(0x0030u, a_cid), nullptr);
    }
}

// LE credit channels are managed on CID 0x0005. Classic signalling (CID 0x0001)
// must not reach them, or their shared reassembly slots leak; nor the reverse.
void TestClassicSignalingCannotTouchLeCreditChannels()
{
    struct Peer
    {
        L2capMux* other;
        std::vector<u8> last_sdu;
    };
    static L2capMux client{};
    static L2capMux server{};
    client.Reset();
    server.Reset();
    client.SetLeCreditSegmentationEnabled(true);
    server.SetLeCreditSegmentationEnabled(true);
    Peer pc{&server, {}};
    Peer ps{&client, {}};
    auto tx = [](void* ctx, u16 acl, const u8* pdu, u32 len) -> bool
    { return static_cast<Peer*>(ctx)->other->HandleRxPdu(acl, pdu, len); };
    client.SetTxCallback(tx, &pc);
    server.SetTxCallback(tx, &ps);
    EXPECT_TRUE(server.RegisterPsmHandler(
        0x0088u, [](void* ctx, u16, u16, u16, const u8* sdu, u32 len)
        { static_cast<Peer*>(ctx)->last_sdu.assign(sdu, sdu + len); }, &ps));

    constexpr u16 kAcl = 0x0030u;
    u8 sdu[100] = {};
    for (u32 i = 0u; i < sizeof(sdu); ++i)
        sdu[i] = static_cast<u8>(i + 1u);
    u8 pdu[128] = {};
    u32 plen = 0u;
    u8 sig[32] = {};
    u32 slen = 0u;

    for (u32 round = 0u; round < kL2capMaxLeReasmSlots; ++round)
    {
        u16 client_cid = 0u;
        EXPECT_TRUE(client.OpenLeCreditChannel(kAcl, 0x0088u, 256u, 32u, 6u, &client_cid));
        const L2capChannel* c = client.FindChannel(kAcl, client_cid);
        EXPECT_TRUE(c != nullptr);
        if (c == nullptr)
            return;
        const u16 server_cid = c->remote_cid;
        const L2capChannel* before = server.FindChannel(kAcl, server_cid);
        EXPECT_TRUE(before != nullptr);
        const u16 mtu_before = before != nullptr ? before->remote_mtu : u16{0};
        EXPECT_TRUE(mtu_before != 64u);

        // First part of a longer SDU: the server holds a reassembly slot now.
        EXPECT_TRUE(L2capEncodeLeKFrameFirst(server_cid, 100u, sdu, 30u, 32u, 256u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(server.HandleRxPdu(kAcl, pdu, plen));

        EXPECT_TRUE(
            L2capEncodeDisconnectionReq(9u, L2capDisconnectionReq{server_cid, client_cid}, sig, sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        (void)server.HandleRxPdu(kAcl, pdu, plen);
        EXPECT_TRUE(server.FindChannel(kAcl, server_cid) != nullptr);

        EXPECT_TRUE(
            L2capEncodeDisconnectionRsp(9u, L2capDisconnectionRsp{client_cid, server_cid}, sig, sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        (void)server.HandleRxPdu(kAcl, pdu, plen);
        EXPECT_TRUE(server.FindChannel(kAcl, server_cid) != nullptr);

        // Configuration is a classic-channel command as well.
        L2capConfigurationReq cfg{};
        cfg.dest_cid = server_cid;
        cfg.has_mtu = true;
        cfg.mtu = 64u;
        EXPECT_TRUE(L2capEncodeConfigurationReq(10u, cfg, sig, sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        (void)server.HandleRxPdu(kAcl, pdu, plen);
        const L2capChannel* sch = server.FindChannel(kAcl, server_cid);
        EXPECT_TRUE(sch != nullptr && sch->remote_mtu == mtu_before);

        (void)client.CloseChannel(kAcl, client_cid);
        EXPECT_TRUE(server.FindChannel(kAcl, server_cid) == nullptr);
    }

    // Every slot is free again: one more channel can still reassemble.
    u16 cid = 0u;
    EXPECT_TRUE(client.OpenLeCreditChannel(kAcl, 0x0088u, 256u, 32u, 6u, &cid));
    EXPECT_TRUE(client.SendSdu(kAcl, cid, sdu, static_cast<u16>(sizeof(sdu))));
    EXPECT_EQ(ps.last_sdu.size(), sizeof(sdu));
    EXPECT_TRUE(ps.last_sdu.size() == sizeof(sdu) && BytesEq(ps.last_sdu.data(), sdu, sizeof(sdu)));
}

// ===========================================================================
// 2. L2CAP ERTM Framing, 16-Bit FCS, Sliding Window, Retransmit & Reject
// ===========================================================================
void TestL2capErtmProtocol()
{
    // Standard CRC-16/IBM (ARC) check value for ASCII "123456789" is 0xBB3D.
    {
        const u8 vec[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
        EXPECT_EQ(L2capCrc16Fcs(vec, sizeof(vec)), 0xBB3Du);
    }

    // RFC option codec round-trip.
    {
        const L2capRfcOption opt{kL2capModeErtm, 6u, 5u, 2000u, 12000u, 256u};
        u8 wire[16] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(L2capEncodeRfcOption(opt, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 11u);
        L2capRfcOption dec{};
        EXPECT_TRUE(L2capDecodeRfcOption(wire, wlen, &dec));
        EXPECT_EQ(dec.mode, kL2capModeErtm);
        EXPECT_EQ(dec.tx_window_size, 6u);
        EXPECT_EQ(dec.max_transmit, 5u);
        EXPECT_EQ(dec.retransmit_timeout_ms, 2000u);
        EXPECT_EQ(dec.monitor_timeout_ms, 12000u);
        EXPECT_EQ(dec.max_pdu_size, 256u);
    }

    // I-frame & S-frame codecs + FCS bit-flip rejection.
    {
        const u8 msg[6] = {0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u};
        L2capErtmIFrame inf{};
        inf.cid = 0x0041u;
        inf.tx_seq = 17u;
        inf.req_seq = 5u;
        inf.final_bit = true;
        inf.sar = L2capErtmSar::Start;
        inf.sdu_length = 24u;
        inf.payload = msg;
        inf.payload_length = 6u;
        inf.has_fcs = true;

        u8 wire[32] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(L2capEncodeErtmIFrame(inf, 64u, 256u, wire, sizeof(wire), &wlen));
        // 4 (L2CAP hdr) + 2 (ctrl) + 2 (SDU len) + 6 (payload) + 2 (FCS) = 16
        EXPECT_EQ(wlen, 16u);

        L2capErtmIFrame dec{};
        EXPECT_TRUE(L2capDecodeErtmIFrame(wire, wlen, 64u, 256u, true, &dec));
        EXPECT_EQ(dec.cid, 0x0041u);
        EXPECT_EQ(dec.tx_seq, 17u);
        EXPECT_EQ(dec.req_seq, 5u);
        EXPECT_TRUE(dec.final_bit);
        EXPECT_EQ(dec.sar, L2capErtmSar::Start);
        EXPECT_EQ(dec.sdu_length, 24u);
        EXPECT_EQ(dec.payload_length, 6u);
        EXPECT_TRUE(BytesEq(dec.payload, msg, 6u));

        // Flip 1 bit in payload -> FCS mismatch MUST reject!
        wire[10] ^= 0x04u;
        EXPECT_FALSE(L2capDecodeErtmIFrame(wire, wlen, 64u, 256u, true, &dec));
        wire[10] ^= 0x04u;

        // Flip 1 bit in FCS -> MUST reject!
        wire[wlen - 1u] ^= 0x01u;
        EXPECT_FALSE(L2capDecodeErtmIFrame(wire, wlen, 64u, 256u, true, &dec));

        // S-frame round-trip across all 4 supervisory functions (RR, RNR, REJ, SREJ).
        const L2capErtmSuperFunc funcs[4] = {
            L2capErtmSuperFunc::Rr,
            L2capErtmSuperFunc::Rnr,
            L2capErtmSuperFunc::Rej,
            L2capErtmSuperFunc::Srej,
        };
        for (u32 i = 0u; i < 4u; ++i)
        {
            L2capErtmSFrame sf{0x0042u, funcs[i], (i & 1u) != 0u, (i & 2u) != 0u, static_cast<u8>(10u + i), true, 0u};
            EXPECT_TRUE(L2capEncodeErtmSFrame(sf, wire, sizeof(wire), &wlen));
            EXPECT_EQ(wlen, 8u);
            L2capErtmSFrame sdec{};
            EXPECT_TRUE(L2capDecodeErtmSFrame(wire, wlen, true, &sdec));
            EXPECT_EQ(sdec.func, funcs[i]);
            EXPECT_EQ(sdec.poll_bit, sf.poll_bit);
            EXPECT_EQ(sdec.final_bit, sf.final_bit);
            EXPECT_EQ(sdec.req_seq, sf.req_seq);
        }
    }

    // Two-peer ERTM sliding window: SAR reassembly, FCS corruption, drop+REJ retransmit,
    // duplicate rejection, RNR/RR flow control, SREJ selective retransmit, and max_transmit failure.
    {
        struct ErtmWire
        {
            L2capErtmChannel* peer;
            bool drop_next;
            bool corrupt_next;
            std::vector<std::vector<u8>> captured_pdus;
            std::vector<std::vector<u8>> rx_sdus;
        };

        static L2capErtmChannel ch_a{};
        static L2capErtmChannel ch_b{};
        const L2capErtmConfig cfg_a{0x0040u, 0x0050u, 4u, 3u, 16u, 128u, true, false, true};
        const L2capErtmConfig cfg_b{0x0050u, 0x0040u, 4u, 3u, 16u, 128u, true, false, true};
        EXPECT_TRUE(ch_a.Init(cfg_a));
        EXPECT_TRUE(ch_b.Init(cfg_b));

        ErtmWire wa{&ch_b, false, false, {}, {}};
        ErtmWire wb{&ch_a, false, false, {}, {}};

        auto wire_tx = [](void* ctx, const u8* pdu, u32 len) -> bool
        {
            auto* w = static_cast<ErtmWire*>(ctx);
            std::vector<u8> pkt(pdu, pdu + len);
            w->captured_pdus.push_back(pkt);
            if (w->drop_next)
            {
                w->drop_next = false;
                return true; // simulated RF packet loss
            }
            if (w->corrupt_next)
            {
                w->corrupt_next = false;
                pkt[len - 3u] ^= 0x80u; // bit flip before FCS
            }
            (void)w->peer->HandleRxPdu(pkt.data(), static_cast<u32>(pkt.size()));
            return true;
        };
        auto on_sdu = [](void* ctx, const u8* sdu, u32 len)
        { static_cast<ErtmWire*>(ctx)->rx_sdus.emplace_back(sdu, sdu + len); };

        ch_a.SetTxCallback(wire_tx, &wa);
        ch_a.SetSduCallback(on_sdu, &wa);
        ch_b.SetTxCallback(wire_tx, &wb);
        ch_b.SetSduCallback(on_sdu, &wb);

        // 1) Multi-segment SAR SDU (36 bytes over MPS=16 -> Start(14) + Cont(16) + End(6)).
        u8 sar_sdu[36] = {};
        for (u32 i = 0u; i < sizeof(sar_sdu); ++i)
            sar_sdu[i] = static_cast<u8>(0xC0u + i);
        EXPECT_TRUE(ch_a.SendSdu(sar_sdu, static_cast<u16>(sizeof(sar_sdu))));
        EXPECT_EQ(ch_a.UnackedCount(), 0u);
        EXPECT_EQ(ch_a.NextTxSeq(), 3u);
        EXPECT_EQ(wb.rx_sdus.size(), 1u);
        EXPECT_EQ(wb.rx_sdus[0].size(), sizeof(sar_sdu));
        EXPECT_TRUE(BytesEq(wb.rx_sdus[0].data(), sar_sdu, sizeof(sar_sdu)));

        // 2) FCS-corrupted I-frame is rejected and counted; retransmit timer recovers it cleanly!
        const u8 msg_fcs[5] = {'F', 'C', 'S', 'O', 'K'};
        wa.corrupt_next = true;
        EXPECT_TRUE(ch_a.SendSdu(msg_fcs, sizeof(msg_fcs)));
        EXPECT_EQ(ch_b.FcsErrors(), 1u);
        EXPECT_EQ(ch_a.UnackedCount(), 1u);
        EXPECT_EQ(wb.rx_sdus.size(), 1u);
        // Retransmit timeout resends clean frame -> delivered & ACKed!
        EXPECT_TRUE(ch_a.OnRetransmitTimeout());
        EXPECT_EQ(ch_a.Retransmits(), 1u);
        EXPECT_EQ(ch_a.UnackedCount(), 0u);
        EXPECT_EQ(wb.rx_sdus.size(), 2u);
        EXPECT_TRUE(BytesEq(wb.rx_sdus[1].data(), msg_fcs, sizeof(msg_fcs)));

        // 3) Packet loss + out-of-order rejection -> REJ triggers Go-Back-N retransmit of both frames!
        const u8 m1[4] = {'S', 'E', 'Q', '1'};
        const u8 m2[4] = {'S', 'E', 'Q', '2'};
        wa.drop_next = true;
        EXPECT_TRUE(ch_a.SendSdu(m1, sizeof(m1))); // TxSeq 4 dropped!
        EXPECT_EQ(ch_a.UnackedCount(), 1u);
        // TxSeq 5 arrives out-of-order -> B rejects & sends REJ(ReqSeq=4) -> A retransmits 4 & 5!
        EXPECT_TRUE(ch_a.SendSdu(m2, sizeof(m2)));
        EXPECT_TRUE(ch_b.OutOfOrderFrames() >= 1u);
        EXPECT_TRUE(ch_a.Retransmits() >= 3u); // retransmitted 4 and 5
        EXPECT_EQ(ch_a.UnackedCount(), 0u);
        EXPECT_EQ(wb.rx_sdus.size(), 4u);
        EXPECT_TRUE(BytesEq(wb.rx_sdus[2].data(), m1, sizeof(m1)));
        EXPECT_TRUE(BytesEq(wb.rx_sdus[3].data(), m2, sizeof(m2)));

        // 4) Duplicate I-frame replay is rejected cleanly without duplicate SDU delivery.
        const std::vector<u8> dup_pkt = wa.captured_pdus.back();
        EXPECT_FALSE(ch_b.HandleRxPdu(dup_pkt.data(), static_cast<u32>(dup_pkt.size())));
        EXPECT_EQ(ch_b.DuplicateFrames(), 1u);
        EXPECT_EQ(wb.rx_sdus.size(), 4u);

        // 5) RNR pauses sender; RR resumes sender.
        EXPECT_TRUE(ch_b.SetLocalBusy(true));
        EXPECT_TRUE(ch_a.IsRemoteBusy());
        EXPECT_FALSE(ch_a.SendSdu(m1, sizeof(m1)));
        EXPECT_TRUE(ch_b.SetLocalBusy(false));
        EXPECT_FALSE(ch_a.IsRemoteBusy());
        EXPECT_TRUE(ch_a.SendSdu(m1, sizeof(m1)));
        EXPECT_EQ(wb.rx_sdus.size(), 5u);

        // 6) SREJ (F=0) selectively retransmits a single unacked frame without acking earlier frames.
        const u32 tx_before_srej = static_cast<u32>(wa.captured_pdus.size());
        wa.drop_next = true;
        EXPECT_TRUE(ch_a.SendSdu(m1, sizeof(m1))); // TxSeq 7 dropped
        wa.drop_next = true;
        EXPECT_TRUE(ch_a.SendSdu(m2, sizeof(m2))); // TxSeq 8 dropped
        EXPECT_EQ(ch_a.UnackedCount(), 2u);
        const u8 seq_second = static_cast<u8>((ch_a.ExpectedAckSeq() + 1u) & kL2capErtmSeqMask);
        L2capErtmSFrame srej{0x0040u, L2capErtmSuperFunc::Srej, false, false, seq_second, true, 0u};
        u8 srej_wire[16] = {};
        u32 srej_len = 0u;
        EXPECT_TRUE(L2capEncodeErtmSFrame(srej, srej_wire, sizeof(srej_wire), &srej_len));
        // Deliver SREJ directly to A while dropping A's retransmit so B doesn't auto-REJ.
        wa.drop_next = true;
        EXPECT_TRUE(ch_a.HandleRxPdu(srej_wire, srej_len));
        EXPECT_EQ(ch_a.UnackedCount(), 2u); // earlier unacked frame NOT falsely acked!
        EXPECT_EQ(wa.captured_pdus.size(), tx_before_srej + 3u);

        // 7) Exhausting max_transmit (3) on repeated timeouts marks channel failed.
        wa.drop_next = true;
        EXPECT_TRUE(ch_a.OnRetransmitTimeout()); // tx_count 2
        wa.drop_next = true;
        EXPECT_TRUE(ch_a.OnRetransmitTimeout());  // tx_count 3
        EXPECT_FALSE(ch_a.OnRetransmitTimeout()); // exceeds max_transmit=3 -> Failed!
        EXPECT_TRUE(ch_a.IsFailed());
    }
}

// ===========================================================================
// 3. Bluetooth Classic HID Dual-Channel, Transaction Codecs, Decoders & Backoff
// ===========================================================================
void TestBtHidDualChannelAndDecoders()
{
    // HIDP transaction codecs round-trips & hostile validation.
    {
        u8 buf[32] = {};
        u32 len = 0u;

        // HANDSHAKE
        u8 hs = 0xFFu;
        EXPECT_TRUE(HidpEncodeHandshake(kHidpHandshakeSuccessful, buf, sizeof(buf), &len));
        EXPECT_EQ(len, 1u);
        EXPECT_TRUE(HidpDecodeHandshake(buf, len, &hs));
        EXPECT_EQ(hs, kHidpHandshakeSuccessful);
        EXPECT_FALSE(HidpEncodeHandshake(0x09u, buf, sizeof(buf), &len)); // reserved code rejected

        // HID_CONTROL (SUSPEND / EXIT_SUSPEND / VIRTUAL_CABLE_UNPLUG)
        const u8 ops[3] = {kHidpCtrlSuspend, kHidpCtrlExitSuspend, kHidpCtrlVirtualCableUnplug};
        for (u32 i = 0u; i < 3u; ++i)
        {
            u8 op = 0xFFu;
            EXPECT_TRUE(HidpEncodeHidControl(ops[i], buf, sizeof(buf), &len));
            EXPECT_TRUE(HidpDecodeHidControl(buf, len, &op));
            EXPECT_EQ(op, ops[i]);
        }

        // GET_REPORT with Report ID + BufferSize
        const HidpGetReportCmd gr_in{kHidpReportTypeFeature, true, 0x05u, true, 64u};
        EXPECT_TRUE(HidpEncodeGetReport(gr_in, buf, sizeof(buf), &len));
        EXPECT_EQ(len, 4u);
        HidpGetReportCmd gr_out{};
        EXPECT_TRUE(HidpDecodeGetReport(buf, len, true, &gr_out));
        EXPECT_EQ(gr_out.report_type, kHidpReportTypeFeature);
        EXPECT_TRUE(gr_out.has_report_id);
        EXPECT_EQ(gr_out.report_id, 0x05u);
        EXPECT_TRUE(gr_out.has_buffer_size);
        EXPECT_EQ(gr_out.buffer_size, 64u);

        // SET_REPORT
        const u8 led_rep[2] = {0x01u, 0x07u};
        EXPECT_TRUE(HidpEncodeSetReport(kHidpReportTypeOutput, led_rep, sizeof(led_rep), buf, sizeof(buf), &len));
        EXPECT_EQ(len, 3u);
        u8 rt = 0u;
        const u8* dptr = nullptr;
        u32 dlen = 0u;
        EXPECT_TRUE(HidpDecodeSetReport(buf, len, &rt, &dptr, &dlen));
        EXPECT_EQ(rt, kHidpReportTypeOutput);
        EXPECT_EQ(dlen, 2u);
        EXPECT_TRUE(BytesEq(dptr, led_rep, 2u));

        // GET_PROTOCOL / SET_PROTOCOL
        EXPECT_TRUE(HidpEncodeGetProtocol(buf, sizeof(buf), &len));
        EXPECT_TRUE(HidpDecodeGetProtocol(buf, len));
        BtHidProtocolMode mode = BtHidProtocolMode::Report;
        EXPECT_TRUE(HidpEncodeSetProtocol(BtHidProtocolMode::Boot, buf, sizeof(buf), &len));
        EXPECT_TRUE(HidpDecodeSetProtocol(buf, len, &mode));
        EXPECT_EQ(mode, BtHidProtocolMode::Boot);
    }

    // Classic HID Dual-Channel (PSM 0x0011 Control + PSM 0x0013 Interrupt) State Machine.
    {
        struct HidCap
        {
            u16 last_psm = 0u;
            u16 last_cid = 0u;
            std::vector<u8> last_ctrl_tx;
            u32 input_reports = 0u;
            std::vector<u8> last_input;
        } cap{};

        static BtHidClassicSession sess{};
        sess.Init(0x0070u, BtHidProtocolMode::Report, BtHidReconnectConfig{500u, 8000u, 4u});
        auto tx = [](void* ctx, u16, u16 cid, u16 psm, const u8* sdu, u32 slen) -> bool
        {
            auto* c = static_cast<HidCap*>(ctx);
            c->last_psm = psm;
            c->last_cid = cid;
            c->last_ctrl_tx.assign(sdu, sdu + slen);
            return true;
        };
        auto on_in = [](void* ctx, u16, const u8* rep, u32 rlen)
        {
            auto* c = static_cast<HidCap*>(ctx);
            ++c->input_reports;
            c->last_input.assign(rep, rep + rlen);
        };
        sess.SetTxCallback(tx, &cap);
        sess.SetInputCallback(on_in, &cap);

        // Open Control (PSM 0x0011), then Interrupt (PSM 0x0013).
        EXPECT_TRUE(sess.OnChannelOpened(kL2capPsmHidControl, 0x0041u));
        EXPECT_EQ(sess.State(), BtHidSessionState::ControlOpenOnly);
        EXPECT_TRUE(sess.OnChannelOpened(kL2capPsmHidInterrupt, 0x0042u));
        EXPECT_EQ(sess.State(), BtHidSessionState::Active);
        EXPECT_EQ(sess.DesiredProtocol(), BtHidProtocolMode::Report);
        EXPECT_EQ(sess.Reconnect().State(), BtHidReconnectState::Connected);

        // SET_PROTOCOL(Boot) -> HANDSHAKE(SUCCESSFUL).
        EXPECT_TRUE(sess.RequestSetProtocol(BtHidProtocolMode::Boot));
        EXPECT_EQ(cap.last_psm, kL2capPsmHidControl);
        EXPECT_EQ(cap.last_cid, 0x0041u);
        EXPECT_EQ(sess.PendingControlOp(), BtHidPendingControlOp::SetProtocol);
        u8 rsp[16] = {};
        u32 rlen = 0u;
        EXPECT_TRUE(HidpEncodeHandshake(kHidpHandshakeSuccessful, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(sess.HandleControlSdu(rsp, rlen));
        EXPECT_EQ(sess.PendingControlOp(), BtHidPendingControlOp::None);
        EXPECT_EQ(sess.ActiveProtocol(), BtHidProtocolMode::Boot);

        // GET_PROTOCOL -> DATA(Other, Report=1).
        EXPECT_TRUE(sess.RequestGetProtocol());
        const u8 proto_rep = 0x01u;
        EXPECT_TRUE(HidpEncodeData(kHidpReportTypeOther, &proto_rep, 1u, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(sess.HandleControlSdu(rsp, rlen));
        EXPECT_EQ(sess.ActiveProtocol(), BtHidProtocolMode::Report);

        // GET_REPORT -> DATA(Feature, {0xAA, 0xBB, 0xCC}).
        const HidpGetReportCmd gr{kHidpReportTypeFeature, true, 0x02u, false, 0u};
        EXPECT_TRUE(sess.RequestGetReport(gr));
        const u8 feat[3] = {0xAAu, 0xBBu, 0xCCu};
        EXPECT_TRUE(HidpEncodeData(kHidpReportTypeFeature, feat, sizeof(feat), rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(sess.HandleControlSdu(rsp, rlen));
        EXPECT_EQ(sess.LastGetReportLen(), 3u);
        EXPECT_TRUE(BytesEq(sess.LastGetReportData(), feat, 3u));

        // SET_REPORT -> HANDSHAKE(SUCCESSFUL).
        EXPECT_TRUE(sess.RequestSetReport(kHidpReportTypeOutput, feat, 2u));
        EXPECT_TRUE(HidpEncodeHandshake(kHidpHandshakeSuccessful, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(sess.HandleControlSdu(rsp, rlen));
        EXPECT_EQ(sess.LastHandshakeResult(), kHidpHandshakeSuccessful);

        // SUSPEND blocks Interrupt DATA; EXIT_SUSPEND resumes Interrupt DATA.
        EXPECT_TRUE(sess.SendSuspend());
        EXPECT_EQ(sess.State(), BtHidSessionState::Suspended);
        u8 int_sdu[12] = {};
        u32 int_len = 0u;
        const u8 kbd_pay[8] = {0u, 0u, 0x04u, 0u, 0u, 0u, 0u, 0u};
        EXPECT_TRUE(HidpEncodeData(kHidpReportTypeInput, kbd_pay, sizeof(kbd_pay), int_sdu, sizeof(int_sdu), &int_len));
        EXPECT_FALSE(sess.HandleInterruptSdu(int_sdu, int_len));
        EXPECT_EQ(cap.input_reports, 0u);

        EXPECT_TRUE(sess.SendExitSuspend());
        EXPECT_EQ(sess.State(), BtHidSessionState::Active);
        EXPECT_TRUE(sess.HandleInterruptSdu(int_sdu, int_len));
        EXPECT_EQ(cap.input_reports, 1u);
        EXPECT_EQ(cap.last_input.size(), 8u);

        // Remote VIRTUAL_CABLE_UNPLUG unplugs session and disables reconnect permanently.
        EXPECT_TRUE(HidpEncodeHidControl(kHidpCtrlVirtualCableUnplug, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(sess.HandleControlSdu(rsp, rlen));
        EXPECT_EQ(sess.State(), BtHidSessionState::Unplugged);
        EXPECT_EQ(sess.Reconnect().State(), BtHidReconnectState::DisabledUnplugged);
        EXPECT_FALSE(sess.OnChannelOpened(kL2capPsmHidControl, 0x0045u));
    }

    // NKRO Keyboard Report Decoder (10 simultaneous keys -> zero 6KRO rollover!).
    {
        // Report ID 0x01 + modifiers (LeftShift 0x02 | LeftCtrl 0x01) + 16-byte bitmap (128 usages).
        u8 rep1[18] = {};
        rep1[0] = 0x01u;
        rep1[1] = 0x03u;
        // Set 10 simultaneous keys: usages 0x04 ('a') through 0x0D ('j').
        for (u8 u = 0x04u; u <= 0x0Du; ++u)
            rep1[2u + (u >> 3u)] = static_cast<u8>(rep1[2u + (u >> 3u)] | static_cast<u8>(1u << (u & 7u)));

        BtHidNkroReport r1{};
        EXPECT_TRUE(BtHidDecodeNkroKeyboardReport(rep1, sizeof(rep1), true, &r1));
        EXPECT_TRUE(r1.has_report_id);
        EXPECT_EQ(r1.report_id, 0x01u);
        EXPECT_EQ(r1.modifiers, 0x03u);
        EXPECT_EQ(r1.pressed_count, 10u);
        for (u8 u = 0x04u; u <= 0x0Du; ++u)
            EXPECT_TRUE(BtHidNkroIsUsagePressed(r1, u));

        // Transition: release 'a' (0x04) & 'b' (0x05), press 'k' (0x0E) & 'l' (0x0F), clear Ctrl.
        u8 rep2[18] = {};
        std::memcpy(rep2, rep1, sizeof(rep1));
        rep2[1] = 0x02u;
        rep2[2u + (0x04u >> 3u)] = static_cast<u8>(rep2[2u + (0x04u >> 3u)] & ~static_cast<u8>(1u << 4u));
        rep2[2u + (0x05u >> 3u)] = static_cast<u8>(rep2[2u + (0x05u >> 3u)] & ~static_cast<u8>(1u << 5u));
        rep2[2u + (0x0Eu >> 3u)] = static_cast<u8>(rep2[2u + (0x0Eu >> 3u)] | static_cast<u8>(1u << 6u));
        rep2[2u + (0x0Fu >> 3u)] = static_cast<u8>(rep2[2u + (0x0Fu >> 3u)] | static_cast<u8>(1u << 7u));

        BtHidNkroReport r2{};
        EXPECT_TRUE(BtHidDecodeNkroKeyboardReport(rep2, sizeof(rep2), true, &r2));
        EXPECT_EQ(r2.pressed_count, 10u);

        BtHidNkroKeyEdge edges[16] = {};
        const u32 n = BtHidDiffNkroKeyboard(r1, r2, edges, 16u);
        // 1 modifier edge + 2 releases (0x04, 0x05) + 2 presses (0x0E, 0x0F) = 5 edges.
        EXPECT_EQ(n, 5u);
        EXPECT_TRUE(edges[0].is_modifier_only);
        EXPECT_EQ(edges[1].usage, 0x04u);
        EXPECT_TRUE(edges[1].is_release);
        EXPECT_EQ(edges[2].usage, 0x05u);
        EXPECT_TRUE(edges[2].is_release);
        EXPECT_EQ(edges[3].usage, 0x0Eu);
        EXPECT_FALSE(edges[3].is_release);
        EXPECT_EQ(edges[4].usage, 0x0Fu);
        EXPECT_FALSE(edges[4].is_release);
    }

    // 5-Button High-DPI Mouse Decoder (16-bit X/Y + wheel + AC-Pan).
    {
        // Full 9-byte high-res report with Report ID (10 bytes total):
        // buttons = Left|Back|Forward (0x19), dx = -1200 (0xFB50), dy = +2400 (0x0960),
        // wheel = -120 (0xFF88), ac_pan = +240 (0x00F0).
        const u8 m9[10] = {0x02u, 0xF9u, 0x50u, 0xFBu, 0x60u, 0x09u, 0x88u, 0xFFu, 0xF0u, 0x00u};
        BtHidMouseReport mr{};
        EXPECT_TRUE(BtHidDecodeHighDpiMouseReport(m9, sizeof(m9), true, &mr));
        EXPECT_TRUE(mr.has_report_id);
        EXPECT_EQ(mr.report_id, 0x02u);
        EXPECT_EQ(mr.buttons, static_cast<u8>(kBtHidMouseBtnLeft | kBtHidMouseBtnBack | kBtHidMouseBtnForward));
        EXPECT_EQ(mr.dx, -1200);
        EXPECT_EQ(mr.dy, 2400);
        EXPECT_EQ(mr.wheel, -120);
        EXPECT_EQ(mr.ac_pan, 240);

        // Compact 7-byte report without Report ID: 8-bit signed wheel=-3, ac_pan=+4.
        const u8 m7[7] = {0x07u, 0x00u, 0x80u, 0xFFu, 0x7Fu, 0xFDu, 0x04u};
        EXPECT_TRUE(BtHidDecodeHighDpiMouseReport(m7, sizeof(m7), false, &mr));
        EXPECT_EQ(mr.buttons, static_cast<u8>(kBtHidMouseBtnLeft | kBtHidMouseBtnRight | kBtHidMouseBtnMiddle));
        EXPECT_EQ(mr.dx, -32768);
        EXPECT_EQ(mr.dy, 32767);
        EXPECT_EQ(mr.wheel, -3);
        EXPECT_EQ(mr.ac_pan, 4);

        // Truncated mouse report rejected.
        EXPECT_FALSE(BtHidDecodeHighDpiMouseReport(m7, 6u, false, &mr));
    }

    // Gamepad Report Parser + UB-safe deadzone.
    {
        // Report ID 0x03 + 13-byte payload:
        // buttons = 0x3010, hat = 3 (SE = Down|Right), LT = 200, RT = 255,
        // LX = -32768, LY = 1500, RX = 16384, RY = -16384.
        const u8 gp[14] = {
            0x03u, 0x10u, 0x30u, 0x03u, 200u, 255u, 0x00u, 0x80u, 0xDCu, 0x05u, 0x00u, 0x40u, 0x00u, 0xC0u,
        };
        BtHidGamepadReport gr{};
        EXPECT_TRUE(BtHidDecodeGamepadReport(gp, sizeof(gp), true, &gr));
        EXPECT_EQ(gr.report_id, 0x03u);
        EXPECT_EQ(gr.buttons, 0x3010u);
        EXPECT_EQ(gr.hat, 3u);
        EXPECT_EQ(gr.dpad_mask, static_cast<u8>(kBtHidDpadDown | kBtHidDpadRight));
        EXPECT_EQ(gr.left_trigger, 200u);
        EXPECT_EQ(gr.right_trigger, 255u);
        EXPECT_EQ(gr.thumb_lx, -32768);
        EXPECT_EQ(gr.thumb_ly, 1500);
        EXPECT_EQ(gr.thumb_rx, 16384);
        EXPECT_EQ(gr.thumb_ry, -16384);

        EXPECT_EQ(BtHidGamepadApplyDeadzone(gr.thumb_lx, 4096u), -32768);
        EXPECT_EQ(BtHidGamepadApplyDeadzone(gr.thumb_ly, 4096u), 0);
        EXPECT_EQ(BtHidGamepadApplyDeadzone(gr.thumb_rx, 4096u), 16384);
        EXPECT_FALSE(BtHidDecodeGamepadReport(gp, 10u, true, &gr));
    }

    // Automatic Reconnect Backoff State Machine.
    {
        BtHidReconnectBackoff bo{};
        bo.Init(BtHidReconnectConfig{500u, 1500u, 4u});
        bo.OnLinkLost(1000u);
        EXPECT_EQ(bo.State(), BtHidReconnectState::Scheduled);
        EXPECT_EQ(bo.NextRetryMs(), 1500u);
        EXPECT_FALSE(bo.PollShouldReconnect(1499u));
        EXPECT_TRUE(bo.PollShouldReconnect(1500u));
        EXPECT_EQ(bo.State(), BtHidReconnectState::Connecting);

        // Attempt 2 -> delay doubles to 1000 ms.
        bo.OnReconnectFailed(1500u);
        EXPECT_EQ(bo.AttemptCount(), 2u);
        EXPECT_EQ(bo.CurrentDelayMs(), 1000u);
        EXPECT_EQ(bo.NextRetryMs(), 2500u);
        EXPECT_TRUE(bo.PollShouldReconnect(2500u));

        // Attempt 3 -> capped at max_delay_ms = 1500 ms.
        bo.OnReconnectFailed(2500u);
        EXPECT_EQ(bo.AttemptCount(), 3u);
        EXPECT_EQ(bo.CurrentDelayMs(), 1500u);
        EXPECT_TRUE(bo.PollShouldReconnect(4000u));

        // Attempt 4 -> final attempt -> Exhausted on failure.
        bo.OnReconnectFailed(4000u);
        EXPECT_EQ(bo.AttemptCount(), 4u);
        EXPECT_TRUE(bo.PollShouldReconnect(5500u));
        bo.OnReconnectFailed(5500u);
        EXPECT_EQ(bo.State(), BtHidReconnectState::Exhausted);
        EXPECT_FALSE(bo.PollShouldReconnect(99999u));

        // Successful reconnect resets attempts & delay.
        bo.OnConnected();
        EXPECT_EQ(bo.State(), BtHidReconnectState::Connected);
        EXPECT_EQ(bo.AttemptCount(), 0u);
        EXPECT_EQ(bo.CurrentDelayMs(), 500u);
    }

    // Existing kernel BtHidSelfTest() remains 100% compatible!
    BtHidSelfTest();
}

// ===========================================================================
// 4. A2DP / AVDTP v1.3 (GET_ALL_CAPABILITIES, RECONFIGURE, DELAYREPORT, AAC)
//    + RTP/SBC Fragmentation & Multi-Frame Aggregation + A2dpMediaPacer
// ===========================================================================
void BuildValidSbcFrame(u8 out[119], u8 seed)
{
    // 44.1 kHz, 16 blocks, JointStereo, Loudness, 8 subbands, bitpool 53 -> 119 bytes.
    out[0] = kSbcSyncword;
    out[1] = static_cast<u8>((2u << 6u) | (3u << 4u) | (3u << 2u) | (0u << 1u) | 1u);
    out[2] = 53u;
    for (u32 i = 4u; i < 119u; ++i)
        out[i] = static_cast<u8>((i * 5u) ^ seed);
    u8 crc = 0u;
    EXPECT_TRUE(SbcComputeFrameCrc8(out, 119u, &crc));
    out[3] = crc;
}

void TestA2dpAvdtpV13AndPacer()
{
    // AAC Codec IE encode/decode & compatibility checks.
    {
        const AacCodecIe aac_caps{static_cast<u8>(kAacObjMpeg2Lc | kAacObjMpeg4Lc),
                                  static_cast<u16>(kAacFreq44100 | kAacFreq48000), kAacChannelsAll, true, 320000u};
        const AacCodecIe aac_ok{kAacObjMpeg4Lc, kAacFreq48000, kAacChannels2, true, 256000u};
        const AacCodecIe aac_bad_rate{kAacObjMpeg4Lc, kAacFreq96000, kAacChannels2, true, 256000u};
        const AacCodecIe aac_bad_bps{kAacObjMpeg4Lc, kAacFreq48000, kAacChannels2, true, 400000u};

        EXPECT_TRUE(AacConfigCompatible(aac_caps, aac_ok));
        EXPECT_FALSE(AacConfigCompatible(aac_caps, aac_bad_rate));
        EXPECT_FALSE(AacConfigCompatible(aac_caps, aac_bad_bps));

        u8 wire[24] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(AvdtpEncodeAacCapabilities(aac_ok, true, true, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 14u); // MT(2) + AAC(10) + DelayReporting(2)

        AvdtpCapabilities dec{};
        EXPECT_TRUE(AvdtpDecodeCapabilities(wire, wlen, &dec));
        EXPECT_TRUE(dec.has_media_transport);
        EXPECT_TRUE(dec.has_delay_reporting);
        EXPECT_TRUE(dec.has_aac);
        EXPECT_FALSE(dec.has_sbc);
        EXPECT_EQ(dec.aac.object_type_mask, kAacObjMpeg4Lc);
        EXPECT_EQ(dec.aac.sample_rate_mask, kAacFreq48000);
        EXPECT_EQ(dec.aac.channels_mask, kAacChannels2);
        EXPECT_TRUE(dec.aac.vbr);
        EXPECT_EQ(dec.aac.bit_rate_bps, 256000u);
    }

    // AVDTP v1.3 GET_CAPABILITIES vs GET_ALL_CAPABILITIES, AAC + SBC SET_CONFIGURATION,
    // RECONFIGURE (0x05), and DELAYREPORT (0x0D).
    {
        static A2dpStreamEndpoint sep{};
        const SbcCodecIe sbc_caps{kSbcFreqAll, kSbcModeAll, kSbcBlocksAll, kSbcSubbandsAll, kSbcAllocAll, 2u, 53u};
        const AacCodecIe aac_caps{kAacObjMpeg4Lc, static_cast<u16>(kAacFreq44100 | kAacFreq48000), kAacChannels2, true,
                                  320000u};
        sep.Init(2u, kA2dpTsepSink, sbc_caps);
        sep.SetAacCapabilities(aac_caps);
        sep.SetDelayReportingSupported(true);

        u8 cmd[48] = {};
        u32 clen = 0u;
        u8 rsp[48] = {};
        u32 rlen = 0u;
        AvdtpSignalHeader sh{};

        // GET_CAPABILITIES (0x02): includes MT + SBC + AAC, omits Delay Reporting.
        EXPECT_TRUE(AvdtpEncodeSeidPacket(1u, AvdtpMessageType::Command, kAvdtpSigGetCapabilities, 2u, cmd, sizeof(cmd),
                                          &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseAccept);
        AvdtpCapabilities c_basic{};
        EXPECT_TRUE(AvdtpDecodeCapabilities(sh.payload, sh.payload_len, &c_basic));
        EXPECT_TRUE(c_basic.has_media_transport && c_basic.has_sbc && c_basic.has_aac);
        EXPECT_FALSE(c_basic.has_delay_reporting);

        // GET_ALL_CAPABILITIES (0x0C): includes MT + SBC + AAC + Delay Reporting!
        EXPECT_TRUE(AvdtpEncodeSeidPacket(2u, AvdtpMessageType::Command, kAvdtpSigGetAllCapabilities, 2u, cmd,
                                          sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseAccept);
        AvdtpCapabilities c_all{};
        EXPECT_TRUE(AvdtpDecodeCapabilities(sh.payload, sh.payload_len, &c_all));
        EXPECT_TRUE(c_all.has_media_transport && c_all.has_sbc && c_all.has_aac && c_all.has_delay_reporting);

        // DELAYREPORT in Idle state -> Reject with BadState!
        EXPECT_TRUE(AvdtpEncodeDelayReportCmd(3u, 2u, 150u, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseReject);
        u8 err = 0u;
        EXPECT_TRUE(AvdtpDecodeReject(sh.payload, sh.payload_len, false, nullptr, &err));
        EXPECT_EQ(err, kAvdtpErrBadState);

        // SET_CONFIGURATION selecting AAC + Delay Reporting!
        AvdtpFullSetConfigCmd sc{};
        sc.acp_seid = 2u;
        sc.int_seid = 5u;
        sc.avdtp_caps.has_media_transport = true;
        sc.avdtp_caps.has_delay_reporting = true;
        sc.avdtp_caps.has_aac = true;
        sc.avdtp_caps.aac = AacCodecIe{kAacObjMpeg4Lc, kAacFreq48000, kAacChannels2, true, 256000u};
        EXPECT_TRUE(AvdtpEncodeFullSetConfigurationCmd(4u, sc, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_EQ(sep.State(), A2dpSepState::Configured);
        EXPECT_TRUE(sep.DelayReportingConfigured());
        EXPECT_EQ(sep.ActiveCodec(), A2dpCodecKind::Aac);
        EXPECT_EQ(sep.ActiveAacConfig().bit_rate_bps, 256000u);

        // DELAYREPORT (0x0D) in Configured state (185 = 18.5 ms presentation delay) -> Accept!
        EXPECT_TRUE(AvdtpEncodeDelayReportCmd(5u, 2u, 185u, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseAccept);
        EXPECT_TRUE(sep.HasDelayReport());
        EXPECT_EQ(sep.ReportedDelayTenthsMs(), 185u);
        EXPECT_EQ(sep.DelayReportsRx(), 1u);

        // OPEN -> RECONFIGURE (0x05) to SBC 44.1 kHz JointStereo!
        EXPECT_TRUE(AvdtpEncodeSeidPacket(6u, AvdtpMessageType::Command, kAvdtpSigOpen, 2u, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_EQ(sep.State(), A2dpSepState::Open);

        // RECONFIGURE with forbidden Media Transport category -> Reject with InvalidCapabilities!
        AvdtpReconfigureCmd bad_rc{};
        bad_rc.acp_seid = 2u;
        bad_rc.avdtp_caps.has_media_transport = true;
        bad_rc.avdtp_caps.has_sbc = true;
        bad_rc.avdtp_caps.sbc =
            SbcCodecIe{kSbcFreq44100, kSbcModeJointStereo, kSbcBlocks16, kSbcSubbands8, kSbcAllocLoudness, 2u, 53u};
        EXPECT_TRUE(AvdtpEncodeReconfigureCmd(7u, bad_rc, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseReject);
        u8 bad_cat = 0u;
        EXPECT_TRUE(AvdtpDecodeReject(sh.payload, sh.payload_len, true, &bad_cat, &err));
        EXPECT_EQ(bad_cat, kAvdtpCatMediaTransport);
        EXPECT_EQ(err, kAvdtpErrInvalidCapabilities);

        // Valid RECONFIGURE (application Media Codec only) -> switches Open SEP to SBC!
        AvdtpReconfigureCmd good_rc{};
        good_rc.acp_seid = 2u;
        good_rc.avdtp_caps.has_sbc = true;
        good_rc.avdtp_caps.sbc = bad_rc.avdtp_caps.sbc;
        EXPECT_TRUE(AvdtpEncodeReconfigureCmd(8u, good_rc, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseAccept);
        EXPECT_EQ(sep.ActiveCodec(), A2dpCodecKind::Sbc);
        EXPECT_EQ(sep.ActiveConfig().freq_mask, kSbcFreq44100);

        // START -> Streaming -> RECONFIGURE while Streaming rejected with BadState!
        EXPECT_TRUE(AvdtpEncodeSeidPacket(9u, AvdtpMessageType::Command, kAvdtpSigStart, 2u, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_EQ(sep.State(), A2dpSepState::Streaming);

        EXPECT_TRUE(AvdtpEncodeReconfigureCmd(10u, good_rc, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseReject);

        // RTP + SBC multi-frame aggregation (3 frames packed in 1 RTP packet).
        u8 f1[119] = {};
        u8 f2[119] = {};
        u8 f3[119] = {};
        BuildValidSbcFrame(f1, 0x11u);
        BuildValidSbcFrame(f2, 0x22u);
        BuildValidSbcFrame(f3, 0x33u);
        const u8* fptrs[3] = {f1, f2, f3};
        const u16 flens[3] = {119u, 119u, 119u};
        u8 agg_rtp[400] = {};
        u32 agg_len = 0u;
        EXPECT_TRUE(A2dpPackSbcMultiFrameRtp(96u, 500u, 10000u, 0xCAFEBABEu, fptrs, flens, 3u, agg_rtp, sizeof(agg_rtp),
                                             &agg_len));
        EXPECT_EQ(sep.HandleMediaPacket(agg_rtp, agg_len), 3u);
        EXPECT_EQ(sep.QueuedFrameCount(), 3u);

        // RTP + SBC fragmented delivery (119-byte frame split across 3 RTP packets: 40 + 40 + 39).
        u8 frag_rtp[80] = {};
        u32 frag_len = 0u;
        EXPECT_TRUE(A2dpBuildSbcFragmentRtp(96u, 501u, 10384u, 0xCAFEBABEu, true, false, 3u, f1, 40u, frag_rtp,
                                            sizeof(frag_rtp), &frag_len));
        EXPECT_EQ(sep.HandleMediaPacket(frag_rtp, frag_len), 0u); // start buffered

        EXPECT_TRUE(A2dpBuildSbcFragmentRtp(96u, 502u, 10384u, 0xCAFEBABEu, false, false, 2u, f1 + 40u, 40u, frag_rtp,
                                            sizeof(frag_rtp), &frag_len));
        EXPECT_EQ(sep.HandleMediaPacket(frag_rtp, frag_len), 0u); // continuation buffered

        EXPECT_TRUE(A2dpBuildSbcFragmentRtp(96u, 503u, 10384u, 0xCAFEBABEu, false, true, 1u, f1 + 80u, 39u, frag_rtp,
                                            sizeof(frag_rtp), &frag_len));
        EXPECT_EQ(sep.HandleMediaPacket(frag_rtp, frag_len), 1u); // reassembled + CRC verified + queued!
        EXPECT_EQ(sep.FragmentedFramesReassembled(), 1u);
        EXPECT_EQ(sep.QueuedFrameCount(), 4u);

        // Fragmented packet with sequence gap is dropped cleanly.
        EXPECT_TRUE(A2dpBuildSbcFragmentRtp(96u, 510u, 10512u, 0xCAFEBABEu, true, false, 2u, f2, 60u, frag_rtp,
                                            sizeof(frag_rtp), &frag_len));
        EXPECT_EQ(sep.HandleMediaPacket(frag_rtp, frag_len), 0u);
        EXPECT_TRUE(A2dpBuildSbcFragmentRtp(96u, 512u /*gap!*/, 10512u, 0xCAFEBABEu, false, true, 1u, f2 + 60u, 59u,
                                            frag_rtp, sizeof(frag_rtp), &frag_len));
        EXPECT_EQ(sep.HandleMediaPacket(frag_rtp, frag_len), 0u);
        EXPECT_EQ(sep.FragmentedFramesReassembled(), 1u);

        // Drain all 4 queued frames and verify the 4th matches f1 byte-for-byte.
        static A2dpQueuedSbcFrame popped{};
        for (u32 i = 0u; i < 4u; ++i)
            EXPECT_TRUE(sep.PopSbcFrame(&popped));
        EXPECT_EQ(popped.frame_len, 119u);
        EXPECT_TRUE(BytesEq(popped.bytes, f1, 119u));
    }

    // Bounded Jitter / Pacing Ring Buffer (`A2dpMediaPacer`): PTS, underrun, overrun, seq gap.
    {
        static A2dpMediaPacer pacer{};
        // 48 kHz, 128 samples/frame (2666 us/frame), target = 3 frames, delay = 150 tenths ms (15000 us).
        EXPECT_TRUE(pacer.Init(A2dpPacerConfig{48000u, 3u, 150u}));
        EXPECT_FALSE(pacer.IsPrimed());

        const u8 payload[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
        EXPECT_TRUE(pacer.PushFrame(10u, 1000u, 128u, 100000ULL, payload, sizeof(payload)));
        EXPECT_FALSE(pacer.IsPrimed());
        EXPECT_TRUE(pacer.PushFrame(11u, 1128u, 128u, 102666ULL, payload, sizeof(payload)));
        EXPECT_FALSE(pacer.IsPrimed());

        static A2dpPacedFrame pf{};
        // Polling before primed does NOT count as an underrun.
        EXPECT_FALSE(pacer.PollNextFrame(200000ULL, &pf));
        EXPECT_EQ(pacer.Underruns(), 0u);

        // 3rd frame primes the jitter buffer!
        EXPECT_TRUE(pacer.PushFrame(12u, 1256u, 128u, 105332ULL, payload, sizeof(payload)));
        EXPECT_TRUE(pacer.IsPrimed());
        EXPECT_EQ(pacer.BufferedFrames(), 3u);
        // Frame 0 PTS = rx(100000) + jitter(2 * 2666 = 5332) + delay(15000) = 120332 us.
        EXPECT_EQ(pacer.NextPresentationTimeUs(), 120332ULL);
        EXPECT_FALSE(pacer.PollNextFrame(120331ULL, &pf)); // not yet due

        EXPECT_TRUE(pacer.PollNextFrame(120332ULL, &pf));
        EXPECT_EQ(pf.rtp_seq, 10u);
        EXPECT_EQ(pf.presentation_time_us, 120332ULL);

        EXPECT_TRUE(pacer.PollNextFrame(123000ULL, &pf));
        EXPECT_EQ(pf.rtp_seq, 11u);
        EXPECT_TRUE(pacer.PollNextFrame(126000ULL, &pf));
        EXPECT_EQ(pf.rtp_seq, 12u);
        EXPECT_EQ(pacer.FramesPlayed(), 3u);

        // Polling empty buffer while primed triggers underrun & clears primed!
        EXPECT_FALSE(pacer.PollNextFrame(130000ULL, &pf));
        EXPECT_EQ(pacer.Underruns(), 1u);
        EXPECT_FALSE(pacer.IsPrimed());

        // Dynamic presentation delay update + sequence gap + ring overrun tracking.
        pacer.SetPresentationDelayTenthsMs(200u); // 20.0 ms
        EXPECT_EQ(pacer.PresentationDelayTenthsMs(), 200u);
        EXPECT_TRUE(pacer.PushFrame(15u /*gap: expected 13*/, 1640u, 128u, 130000ULL, payload, sizeof(payload)));
        EXPECT_EQ(pacer.SeqGaps(), 1u);

        // Fill remaining 31 slots to capacity (32), then push 2 more -> 2 overruns!
        for (u32 i = 1u; i < kA2dpPacerMaxFrames; ++i)
        {
            EXPECT_TRUE(pacer.PushFrame(static_cast<u16>(15u + i), 1640u + i * 128u, 128u, 130000ULL + i * 2666ULL,
                                        payload, sizeof(payload)));
        }
        EXPECT_EQ(pacer.BufferedFrames(), kA2dpPacerMaxFrames);
        EXPECT_FALSE(pacer.PushFrame(50u, 6000u, 128u, 220000ULL, payload, sizeof(payload)));
        EXPECT_FALSE(pacer.PushFrame(51u, 6128u, 128u, 222666ULL, payload, sizeof(payload)));
        EXPECT_EQ(pacer.Overruns(), 2u);
    }
}

} // namespace

int main()
{
    TestL2capLeCreditSegmentationAndOverflow();
    TestClassicSignalingCannotTouchLeCreditChannels();
    TestL2capErtmProtocol();
    TestBtHidDualChannelAndDecoders();
    TestA2dpAvdtpV13AndPacer();
    return ::duetos_host_test::finish_main("bt_l2cap_hid_a2dp_wave24");
}
