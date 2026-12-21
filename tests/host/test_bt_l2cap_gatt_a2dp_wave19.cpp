// tests/host/test_bt_l2cap_gatt_a2dp_wave19.cpp
//
// Wave 19 host regression test suite covering Bluetooth Upper Stack:
//   - kernel/net/bluetooth/l2cap.{h,cpp}: B-frame & LE K-frame codecs, signaling packets
//     (COMMAND_REJECT_RSP, CONNECTION_REQ/RSP, CONFIGURATION_REQ/RSP, DISCONNECTION_REQ/RSP,
//      INFORMATION_REQ/RSP, LE_CREDIT_BASED_CONNECTION_REQ/RSP, FLOW_CONTROL_CREDIT_IND),
//     channel state machine, credit overflow disconnect, hostile/truncated bounds checks.
//   - kernel/net/bluetooth/rfcomm.{h,cpp}: TS 07.10 frame codec (Address, Control, 1/2-byte
//     EA Length, UIH P/F=1 credits), CRC-8 FCS (poly 0xE0) exact byte subsets & corruption
//     rejection, DLCI 0 PN/MSC codecs, 8-session bounded serial manager & ring overrun safety.
//   - kernel/net/bluetooth/gatt.{h,cpp}: ATT PDU codecs (16-bit & 128-bit UUIDs), zero-heap
//     GattServerTable permission checks, GattClientSession full discovery over L2capMux
//     (Primary Services 0x2800, Characteristics 0x2803, CCCDs 0x2902, Battery 0x180F/0x2A19,
//      HOGP 0x1812/0x2A22/0x2A4D) + auto-bind into BtHidRegisterLeKeyboard.
//   - kernel/net/bluetooth/a2dp.{h,cpp}: AVDTP v1.3 signaling (Single/Start/Continue/End,
//     all Signal IDs), SBC Media Codec IE, RTP + SBC payload + 4-byte 0x9C frame header +
//     frame length/bitrate + CRC-8 (x^8+x^4+x^3+x^2+1), SEP state machine & bounded ring.
//   - kernel/net/bluetooth/hid.{h,cpp}: BtHidSelfTest(), L2CAP PSM/HIDP/ATT dispatch,
//     and HOGP battery level updates.
//   - kernel/net/bluetooth/bt_stack_selftest.{h,cpp}: BtUpperStackSelfTest() serial output.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "net/bluetooth/a2dp.h"
#include "net/bluetooth/bt_stack_selftest.h"
#include "net/bluetooth/gatt.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "net/bluetooth/rfcomm.h"
#include "sync/spinlock.h"

#include <cstring>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Hosted shims for kernel spinlock, klog, and PS/2 keyboard map/sink
// ---------------------------------------------------------------------------
namespace
{

duetos::u32 g_kbd_events_injected = 0u;
duetos::drivers::input::KeyEvent g_last_kbd_event{};

// Minimal US QWERTY set-1 scancode map matching kernel/drivers/input/ps2kbd.cpp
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
    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// ===========================================================================
// 1. L2CAP Basic/LE-Credit Frame Codecs, Signaling, & L2capMux
// ===========================================================================
void TestL2capCodecsAndHostile()
{
    // Basic frame round-trip.
    {
        const u8 payload[5] = {0x11u, 0x22u, 0x33u, 0x44u, 0x55u};
        u8 wire[32] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(L2capEncodeBasicFrame(kL2capCidAtt, payload, sizeof(payload), 64u, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 9u);

        L2capBasicFrame dec{};
        EXPECT_TRUE(L2capDecodeBasicFrame(wire, wlen, 64u, &dec));
        EXPECT_EQ(dec.cid, kL2capCidAtt);
        EXPECT_EQ(dec.length, 5u);
        EXPECT_TRUE(BytesEq(dec.payload, payload, 5u));

        // Oversized (> MTU), truncated, null CID, null buffers rejected.
        EXPECT_FALSE(L2capDecodeBasicFrame(wire, wlen, 4u, &dec));
        EXPECT_FALSE(L2capDecodeBasicFrame(wire, wlen - 1u, 64u, &dec));
        EXPECT_FALSE(L2capDecodeBasicFrame(wire, 3u, 64u, &dec));
        EXPECT_FALSE(L2capDecodeBasicFrame(nullptr, wlen, 64u, &dec));
        EXPECT_FALSE(L2capEncodeBasicFrame(kL2capCidNull, payload, 5u, 64u, wire, sizeof(wire), &wlen));
        EXPECT_FALSE(L2capEncodeBasicFrame(kL2capCidAtt, payload, 5u, 4u, wire, sizeof(wire), &wlen));
    }

    // LE Credit-Based K-frame (First + Continuation) + hostile checks.
    {
        const u8 part1[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
        const u8 part2[3] = {0xEEu, 0xFFu, 0x01u};
        u8 wire[32] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(L2capEncodeLeKFrameFirst(0x0040u, 7u, part1, sizeof(part1), 32u, 64u, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 10u);

        L2capLeKFrame kf{};
        EXPECT_TRUE(L2capDecodeLeKFrameFirst(wire, wlen, 32u, 64u, &kf));
        EXPECT_TRUE(kf.is_first);
        EXPECT_EQ(kf.cid, 0x0040u);
        EXPECT_EQ(kf.sdu_length, 7u);
        EXPECT_EQ(kf.payload_length, 4u);
        EXPECT_TRUE(BytesEq(kf.payload, part1, 4u));

        // SDU > max_mtu or fixed CID rejected.
        EXPECT_FALSE(L2capDecodeLeKFrameFirst(wire, wlen, 32u, 6u, &kf));
        EXPECT_FALSE(L2capEncodeLeKFrameFirst(kL2capCidAtt, 7u, part1, 4u, 32u, 64u, wire, sizeof(wire), &wlen));

        // Continuation K-frame.
        EXPECT_TRUE(L2capEncodeLeKFrameCont(0x0040u, part2, sizeof(part2), 32u, wire, sizeof(wire), &wlen));
        EXPECT_TRUE(L2capDecodeLeKFrameCont(wire, wlen, 32u, &kf));
        EXPECT_FALSE(kf.is_first);
        EXPECT_EQ(kf.payload_length, 3u);
        EXPECT_TRUE(BytesEq(kf.payload, part2, 3u));
    }

    // Signaling packet round-trips.
    {
        u8 buf[32] = {};
        u32 len = 0u;
        L2capSigHeader sh{};
        u32 consumed = 0u;

        // COMMAND_REJECT_RSP (all 3 reasons).
        const L2capCommandRejectRsp rej_mtu{kL2capRejectMtuExceeded, 2u, 512u, 0u, 0u};
        EXPECT_TRUE(L2capEncodeCommandRejectRsp(1u, rej_mtu, buf, sizeof(buf), &len));
        EXPECT_TRUE(L2capDecodeSigHeader(buf, len, &sh, &consumed));
        EXPECT_EQ(sh.code, kL2capSigCommandRejectRsp);
        L2capCommandRejectRsp dec_rej{};
        EXPECT_TRUE(L2capDecodeCommandRejectRsp(sh.data, sh.length, &dec_rej));
        EXPECT_EQ(dec_rej.reason, kL2capRejectMtuExceeded);
        EXPECT_EQ(dec_rej.mtu, 512u);

        const L2capCommandRejectRsp rej_cid{kL2capRejectInvalidCid, 4u, 0u, 0x0041u, 0x0052u};
        EXPECT_TRUE(L2capEncodeCommandRejectRsp(2u, rej_cid, buf, sizeof(buf), &len));
        EXPECT_TRUE(L2capDecodeSigHeader(buf, len, &sh, &consumed));
        EXPECT_TRUE(L2capDecodeCommandRejectRsp(sh.data, sh.length, &dec_rej));
        EXPECT_EQ(dec_rej.local_cid, 0x0041u);
        EXPECT_EQ(dec_rej.remote_cid, 0x0052u);

        // Identifier 0 rejected.
        buf[1] = 0u;
        EXPECT_FALSE(L2capDecodeSigHeader(buf, len, &sh, &consumed));

        // CONFIGURATION_REQ with MTU + hint option vs unknown mandatory option.
        const L2capConfigurationReq cfg{0x0040u, 0u, true, 512u, false, 0u};
        EXPECT_TRUE(L2capEncodeConfigurationReq(3u, cfg, buf, sizeof(buf), &len));
        EXPECT_TRUE(L2capDecodeSigHeader(buf, len, &sh, &consumed));
        L2capConfigurationReq dec_cfg{};
        EXPECT_TRUE(L2capDecodeConfigurationReq(sh.data, sh.length, &dec_cfg));
        EXPECT_TRUE(dec_cfg.has_mtu);
        EXPECT_EQ(dec_cfg.mtu, 512u);
        EXPECT_FALSE(dec_cfg.has_unknown_mandatory_opt);

        // Unknown mandatory option (0x04, len 1) sets flag; hint (0x84) ignored.
        const u8 cfg_mandatory[7] = {0x40u, 0x00u, 0x00u, 0x00u, 0x04u, 0x01u, 0xAAu};
        EXPECT_TRUE(L2capDecodeConfigurationReq(cfg_mandatory, sizeof(cfg_mandatory), &dec_cfg));
        EXPECT_TRUE(dec_cfg.has_unknown_mandatory_opt);
        const u8 cfg_hint[7] = {0x40u, 0x00u, 0x00u, 0x00u, 0x84u, 0x01u, 0xAAu};
        EXPECT_TRUE(L2capDecodeConfigurationReq(cfg_hint, sizeof(cfg_hint), &dec_cfg));
        EXPECT_FALSE(dec_cfg.has_unknown_mandatory_opt);

        // INFORMATION_REQ / RSP.
        const L2capInformationReq ireq{kL2capInfoTypeFixedChannels};
        EXPECT_TRUE(L2capEncodeInformationReq(4u, ireq, buf, sizeof(buf), &len));
        EXPECT_TRUE(L2capDecodeSigHeader(buf, len, &sh, &consumed));
        L2capInformationReq dec_ireq{};
        EXPECT_TRUE(L2capDecodeInformationReq(sh.data, sh.length, &dec_ireq));
        EXPECT_EQ(dec_ireq.info_type, kL2capInfoTypeFixedChannels);

        // LE_CREDIT_BASED_CONNECTION_REQ / RSP & FLOW_CONTROL_CREDIT_IND.
        const L2capLeCreditConnReq lcreq{0x0080u, 0x0040u, 256u, 128u, 4u};
        EXPECT_TRUE(L2capEncodeLeCreditConnReq(5u, lcreq, buf, sizeof(buf), &len));
        EXPECT_TRUE(L2capDecodeSigHeader(buf, len, &sh, &consumed));
        L2capLeCreditConnReq dec_lcreq{};
        EXPECT_TRUE(L2capDecodeLeCreditConnReq(sh.data, sh.length, &dec_lcreq));
        EXPECT_EQ(dec_lcreq.spsm, 0x0080u);
        EXPECT_EQ(dec_lcreq.initial_credits, 4u);

        const L2capFlowControlCreditInd fc{0x0040u, 10u};
        EXPECT_TRUE(L2capEncodeFlowControlCreditInd(6u, fc, buf, sizeof(buf), &len));
        EXPECT_TRUE(L2capDecodeSigHeader(buf, len, &sh, &consumed));
        L2capFlowControlCreditInd dec_fc{};
        EXPECT_TRUE(L2capDecodeFlowControlCreditInd(sh.data, sh.length, &dec_fc));
        EXPECT_EQ(dec_fc.cid, 0x0040u);
        EXPECT_EQ(dec_fc.credits, 10u);
    }
}

void TestL2capMuxStateMachine()
{
    struct Peer
    {
        L2capMux* other;
        u32 fixed_rx = 0u;
        u32 psm_rx = 0u;
        std::vector<u8> last_tx;
    };

    L2capMux a{};
    L2capMux b{};
    a.Reset();
    b.Reset();
    Peer pa{&b, 0u, 0u, {}};
    Peer pb{&a, 0u, 0u, {}};

    auto tx = [](void* ctx, u16 h, const u8* pdu, u32 len) -> bool
    {
        auto* p = static_cast<Peer*>(ctx);
        p->last_tx.assign(pdu, pdu + len);
        return p->other->HandleRxPdu(h, pdu, len);
    };
    auto on_fixed = [](void* ctx, u16, u16, u16, const u8*, u32) { ++static_cast<Peer*>(ctx)->fixed_rx; };
    auto on_psm = [](void* ctx, u16, u16, u16, const u8*, u32) { ++static_cast<Peer*>(ctx)->psm_rx; };

    a.SetTxCallback(tx, &pa);
    b.SetTxCallback(tx, &pb);
    EXPECT_TRUE(b.RegisterFixedHandler(kL2capCidSmp, on_fixed, &pb));
    EXPECT_TRUE(b.RegisterPsmHandler(kL2capPsmAvdtp, on_psm, &pb));
    EXPECT_TRUE(b.RegisterPsmHandler(0x0081u, on_psm, &pb));

    // Fixed CID dispatch (SMP 0x0006).
    const u8 smp_req[2] = {0x01u, 0x03u};
    EXPECT_TRUE(a.SendFixedSdu(0x0010u, kL2capCidSmp, smp_req, sizeof(smp_req)));
    EXPECT_EQ(pb.fixed_rx, 1u);

    // Unregistered PSM is rejected cleanly and channel returns to closed.
    u16 bad_cid = 0u;
    EXPECT_TRUE(a.OpenChannel(0x0010u, 0x0099u, 256u, &bad_cid));
    EXPECT_EQ(a.FindChannel(0x0010u, bad_cid), nullptr);

    // Registered PSM opens -> exchanges config -> sends data -> closes.
    u16 av_cid = 0u;
    EXPECT_TRUE(a.OpenChannel(0x0010u, kL2capPsmAvdtp, 512u, &av_cid));
    const L2capChannel* ch = a.FindChannel(0x0010u, av_cid);
    EXPECT_TRUE(ch != nullptr);
    if (ch == nullptr)
        return;
    EXPECT_EQ(ch->state, L2capChannelState::Open);
    EXPECT_TRUE(a.SendSdu(0x0010u, av_cid, smp_req, sizeof(smp_req)));
    EXPECT_EQ(pb.psm_rx, 1u);

    // LE Credit-Based channel: exhaust credits, replenish, then overflow -> disconnect!
    u16 le_cid = 0u;
    EXPECT_TRUE(a.OpenLeCreditChannel(0x0011u, 0x0081u, 128u, 64u, 2u, &le_cid));
    const L2capChannel* le_ch = a.FindChannel(0x0011u, le_cid);
    EXPECT_TRUE(le_ch != nullptr);
    if (le_ch == nullptr)
        return;
    EXPECT_EQ(le_ch->state, L2capChannelState::Open);
    EXPECT_EQ(le_ch->remote_credits, 8u); // peer B grants 8 initial credits
    for (u32 i = 0; i < 8u; ++i)
        EXPECT_TRUE(a.SendSdu(0x0011u, le_cid, smp_req, sizeof(smp_req)));
    EXPECT_FALSE(a.SendSdu(0x0011u, le_cid, smp_req, sizeof(smp_req))); // 0 credits -> blocked

    // Peer B replenishes 2 credits to A.
    const L2capChannel* b_le = b.ChannelAt(0u);
    EXPECT_TRUE(b_le != nullptr);
    if (b_le == nullptr)
        return;
    u16 b_le_cid = 0u;
    for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
    {
        const L2capChannel* c = b.ChannelAt(i);
        if (c != nullptr && c->live && c->acl_handle == 0x0011u)
            b_le_cid = c->local_cid;
    }
    EXPECT_TRUE(b.SendFlowControlCredits(0x0011u, b_le_cid, 2u));
    EXPECT_TRUE(a.SendSdu(0x0011u, le_cid, smp_req, sizeof(smp_req)));
    EXPECT_EQ(pb.psm_rx, 10u);

    // Overflowing peer credits (>65535) disconnects the LE channel.
    u8 ovf_sig[16] = {};
    u32 ovf_sig_len = 0u;
    const L2capFlowControlCreditInd ovf_ind{b_le_cid, 65535u};
    EXPECT_TRUE(L2capEncodeFlowControlCreditInd(9u, ovf_ind, ovf_sig, sizeof(ovf_sig), &ovf_sig_len));
    u8 ovf_pdu[32] = {};
    u32 ovf_pdu_len = 0u;
    EXPECT_TRUE(L2capEncodeBasicFrame(kL2capCidLeSignaling, ovf_sig, static_cast<u16>(ovf_sig_len), 64u, ovf_pdu,
                                      sizeof(ovf_pdu), &ovf_pdu_len));
    EXPECT_FALSE(a.HandleRxPdu(0x0011u, ovf_pdu, ovf_pdu_len));
    EXPECT_EQ(a.FindChannel(0x0011u, le_cid), nullptr);

    // INFORMATION_REQ for Extended Features & Fixed Channels.
    u8 ireq_sig[16] = {};
    u32 ireq_len = 0u;
    EXPECT_TRUE(L2capEncodeInformationReq(10u, L2capInformationReq{kL2capInfoTypeFixedChannels}, ireq_sig,
                                          sizeof(ireq_sig), &ireq_len));
    u8 ireq_pdu[32] = {};
    u32 ireq_pdu_len = 0u;
    EXPECT_TRUE(L2capEncodeBasicFrame(kL2capCidSignaling, ireq_sig, static_cast<u16>(ireq_len), 64u, ireq_pdu,
                                      sizeof(ireq_pdu), &ireq_pdu_len));
    EXPECT_TRUE(b.HandleRxPdu(0x0010u, ireq_pdu, ireq_pdu_len));
    L2capBasicFrame irsp_frame{};
    EXPECT_TRUE(L2capDecodeBasicFrame(pb.last_tx.data(), static_cast<u32>(pb.last_tx.size()), 64u, &irsp_frame));
    L2capSigHeader irsp_sh{};
    u32 c = 0u;
    EXPECT_TRUE(L2capDecodeSigHeader(irsp_frame.payload, irsp_frame.length, &irsp_sh, &c));
    EXPECT_EQ(irsp_sh.code, kL2capSigInformationRsp);
    L2capInformationRsp irsp{};
    EXPECT_TRUE(L2capDecodeInformationRsp(irsp_sh.data, irsp_sh.length, &irsp));
    EXPECT_EQ(irsp.result, kL2capInfoResultSuccess);
    EXPECT_EQ(irsp.data_len, 8u);

    a.DropAclConnection(0x0010u);
    EXPECT_EQ(a.ChannelCount(), 0u);
}

// ===========================================================================
// 2. RFCOMM TS 07.10 Frame Codec, FCS, PN/MSC, & 8-Session Manager
// ===========================================================================
void TestRfcommProtocol()
{
    // Verify exact FCS coverage:
    //   - UIH covers ONLY Address + Control (2 bytes).
    //   - SABM covers Address + Control + Length (3 bytes).
    {
        const u8 msg1[4] = {'A', 'B', 'C', 'D'};
        const u8 msg2[4] = {'W', 'X', 'Y', 'Z'};
        RfcommFrame f1{4u, true, RfcommFrameType::Uih, false, false, 0u, msg1, 4u};
        RfcommFrame f2{4u, true, RfcommFrameType::Uih, false, false, 0u, msg2, 4u};
        u8 b1[16] = {};
        u8 b2[16] = {};
        u32 l1 = 0u;
        u32 l2 = 0u;
        EXPECT_TRUE(RfcommEncodeFrame(f1, b1, sizeof(b1), &l1));
        EXPECT_TRUE(RfcommEncodeFrame(f2, b2, sizeof(b2), &l2));
        EXPECT_EQ(l1, l2);
        // Same Address + Control -> identical UIH FCS even with different payloads!
        EXPECT_EQ(b1[l1 - 1u], b2[l2 - 1u]);
        EXPECT_TRUE(RfcommVerifyFcs(b1, 2u, b1[l1 - 1u]));

        // Flipping Address breaks FCS; decoding fails.
        b1[0] ^= 0x04u;
        RfcommFrame dec{};
        EXPECT_FALSE(RfcommDecodeFrame(b1, l1, &dec));

        // Non-UIH (SABM) covers 3 bytes (Address + Control + Length).
        RfcommFrame sabm{0u, true, RfcommFrameType::Sabm, true, false, 0u, nullptr, 0u};
        EXPECT_TRUE(RfcommEncodeFrame(sabm, b1, sizeof(b1), &l1));
        EXPECT_EQ(l1, 4u);
        EXPECT_TRUE(RfcommVerifyFcs(b1, 3u, b1[3]));
        EXPECT_TRUE(RfcommDecodeFrame(b1, l1, &dec));
        EXPECT_EQ(dec.type, RfcommFrameType::Sabm);
        EXPECT_TRUE(dec.pf);
    }

    // 2-byte EA length (> 127 bytes) + UIH P/F=1 credit byte.
    {
        u8 big[200];
        for (u32 i = 0; i < sizeof(big); ++i)
            big[i] = static_cast<u8>(i ^ 0x5Au);
        RfcommFrame f{6u, true, RfcommFrameType::Uih, true, true, 5u, big, sizeof(big)};
        u8 wire[220] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(RfcommEncodeFrame(f, wire, sizeof(wire), &wlen));
        // 1(addr) + 1(ctrl) + 2(len) + 1(credits) + 200(info) + 1(fcs) = 206
        EXPECT_EQ(wlen, 206u);
        RfcommFrame dec{};
        EXPECT_TRUE(RfcommDecodeFrame(wire, wlen, &dec));
        EXPECT_EQ(dec.dlci, 6u);
        EXPECT_TRUE(dec.pf);
        EXPECT_TRUE(dec.has_credits);
        EXPECT_EQ(dec.credits, 5u);
        EXPECT_EQ(dec.info_len, 200u);
        EXPECT_TRUE(BytesEq(dec.info, big, 200u));

        // Pure 0-byte credit-grant UIH (P/F=1, info_len=0).
        RfcommFrame cg{6u, true, RfcommFrameType::Uih, true, true, 3u, nullptr, 0u};
        EXPECT_TRUE(RfcommEncodeFrame(cg, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 5u);
        EXPECT_TRUE(RfcommDecodeFrame(wire, wlen, &dec));
        EXPECT_TRUE(dec.has_credits);
        EXPECT_EQ(dec.credits, 3u);
        EXPECT_EQ(dec.info_len, 0u);
    }

    // PN & MSC codec round-trips + break octet.
    {
        u8 buf[16] = {};
        u32 len = 0u;
        RfcommMuxHeader mh{};

        const RfcommPnMsg pn{10u, 0u, kRfcommPnClCreditReq, 7u, 0u, 330u, 0u, 6u};
        EXPECT_TRUE(RfcommEncodePn(true, pn, buf, sizeof(buf), &len));
        EXPECT_TRUE(RfcommDecodeMuxHeader(buf, len, &mh));
        EXPECT_EQ(mh.cmd_type, kRfcommMuxTypePn);
        EXPECT_TRUE(mh.cr);
        RfcommPnMsg dec_pn{};
        EXPECT_TRUE(RfcommDecodePn(mh.value, mh.length, &dec_pn));
        EXPECT_EQ(dec_pn.dlci, 10u);
        EXPECT_EQ(dec_pn.max_frame_size, 330u);
        EXPECT_EQ(dec_pn.initial_credits, 6u);

        const RfcommMscMsg msc{10u, static_cast<u8>(kRfcommV24Ea | kRfcommV24Rtc | kRfcommV24Rtr), true, 0x03u};
        EXPECT_TRUE(RfcommEncodeMsc(true, msc, buf, sizeof(buf), &len));
        EXPECT_TRUE(RfcommDecodeMuxHeader(buf, len, &mh));
        EXPECT_EQ(mh.cmd_type, kRfcommMuxTypeMsc);
        RfcommMscMsg dec_msc{};
        EXPECT_TRUE(RfcommDecodeMsc(mh.value, mh.length, &dec_msc));
        EXPECT_EQ(dec_msc.dlci, 10u);
        EXPECT_TRUE(dec_msc.has_break);
        EXPECT_EQ(dec_msc.break_signals, 0x03u);
    }

    // 8-session manager saturation + ring overrun safety.
    {
        RfcommMux cli{};
        RfcommMux srv{};
        cli.Reset(true);
        srv.Reset(false);
        auto fwd = [](void* ctx, const u8* f, u32 flen) -> bool
        { return static_cast<RfcommMux*>(ctx)->HandleRxFrame(f, flen); };
        cli.SetTxCallback(fwd, &srv);
        srv.SetTxCallback(fwd, &cli);

        EXPECT_TRUE(cli.StartMux());
        for (u8 i = 1u; i <= kMaxRfcommSessions; ++i)
            EXPECT_TRUE(cli.OpenDlc(RfcommMakeDlci(i, 0u)));
        EXPECT_EQ(cli.SessionCount(), kMaxRfcommSessions);
        EXPECT_EQ(srv.SessionCount(), kMaxRfcommSessions);
        // 9th session fails cleanly without overflowing table.
        EXPECT_FALSE(cli.OpenDlc(RfcommMakeDlci(9u, 0u)));

        // Overfill RX ring (512 bytes) on DLCI 2 to verify bounded drop + overrun count.
        const u8 dlci2 = RfcommMakeDlci(1u, 0u);
        u8 chunk[120];
        std::memset(chunk, 0x41, sizeof(chunk));
        for (u32 k = 0; k < 6u; ++k)
            EXPECT_TRUE(cli.SendData(dlci2, chunk, sizeof(chunk)));
        const RfcommSession* s2 = srv.FindSession(dlci2);
        EXPECT_TRUE(s2 != nullptr);
        if (s2 == nullptr)
            return;
        EXPECT_EQ(s2->rx_count, kRfcommRxBufBytes);
        EXPECT_EQ(s2->rx_overruns, 6u * 120u - kRfcommRxBufBytes);
    }
}

// ===========================================================================
// 3. ATT / GATT Discovery over L2CAP + Battery + HOGP Auto-Bind + HID
// ===========================================================================
void TestGattAndHidIntegration()
{
    // ATT PDU codecs (16-bit & 128-bit UUIDs + hostile rejection).
    {
        u8 buf[64] = {};
        u32 len = 0u;
        const u8 custom_uuid128[16] = {
            0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu,
            0x10u, 0x32u, 0x54u, 0x76u, 0x98u, 0xBAu, 0xDCu, 0xFEu,
        };
        const AttReadByGroupTypeReq greq{0x0001u, 0xFFFFu, GattUuid::From128(custom_uuid128)};
        EXPECT_TRUE(AttEncodeReadByGroupTypeReq(greq, buf, sizeof(buf), &len));
        EXPECT_EQ(len, 21u);
        AttReadByGroupTypeReq dec_greq{};
        EXPECT_TRUE(AttDecodeReadByGroupTypeReq(buf, len, &dec_greq));
        EXPECT_TRUE(dec_greq.group_uuid.Equals(greq.group_uuid));

        // Hostile: handle 0, start > end, truncated PDU.
        EXPECT_FALSE(AttEncodeReadReq(0u, buf, sizeof(buf), &len));
        EXPECT_FALSE(AttEncodeFindInfoReq(0x0010u, 0x0005u, buf, sizeof(buf), &len));
        EXPECT_FALSE(AttDecodeReadByGroupTypeReq(buf, 10u, &dec_greq));
        u16 bad_mtu = 0u;
        const u8 low_mtu[3] = {kAttOpExchangeMtuReq, 10u, 0u};
        EXPECT_FALSE(AttDecodeExchangeMtuReq(low_mtu, sizeof(low_mtu), &bad_mtu));
    }

    // End-to-end GATT Discovery over L2capMux CID 0x0004 -> Battery + HOGP auto-bind!
    {
        struct StackPair
        {
            L2capMux cli_l2;
            L2capMux srv_l2;
            GattServerTable srv_gatt;
            GattClientSession cli_gatt;
            u32 cfm_received = 0u;
        };
        StackPair sp{};
        sp.cli_l2.Reset();
        sp.srv_l2.Reset();
        sp.srv_gatt.Clear();
        sp.srv_gatt.SetMtu(185u);

        // Populate a 128-bit custom service + Battery (0x180F) + HID (0x1812).
        const u8 vendor_svc_uuid[16] = {0x9Eu, 0xCAu, 0xDCu, 0x24u, 0x0Eu, 0xE5u, 0xA9u, 0xE0u,
                                        0x93u, 0xF3u, 0xA3u, 0xB5u, 0x01u, 0x00u, 0x40u, 0x6Eu};
        u16 h = 0u;
        u16 bat_val = 0u;
        u16 bat_cccd = 0u;
        u16 boot_val = 0u;
        u16 boot_cccd = 0u;
        u16 rep_val = 0u;
        u16 rep_cccd = 0u;
        const u8 bat_pct[1] = {91u};
        const u8 zeros[8] = {};

        EXPECT_TRUE(sp.srv_gatt.AddPrimaryService128(vendor_svc_uuid, &h));
        EXPECT_TRUE(sp.srv_gatt.AddPrimaryService16(kGattUuidBatteryService, &h));
        EXPECT_TRUE(sp.srv_gatt.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify),
                                                    kGattUuidBatteryLevel, kGattPermRead, bat_pct, 1u, &h, &bat_val));
        EXPECT_TRUE(sp.srv_gatt.AddCccd(&bat_cccd));
        EXPECT_TRUE(sp.srv_gatt.AddPrimaryService16(kGattUuidHidService, &h));
        EXPECT_TRUE(sp.srv_gatt.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropIndicate),
                                                    kGattUuidBootKeyboardInput, kGattPermRead, zeros, 8u, &h,
                                                    &boot_val));
        EXPECT_TRUE(sp.srv_gatt.AddCccd(&boot_cccd));
        EXPECT_TRUE(sp.srv_gatt.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify),
                                                    kGattUuidHidReport, kGattPermRead, zeros, 8u, &h, &rep_val));
        EXPECT_TRUE(sp.srv_gatt.AddCccd(&rep_cccd));

        // Wire L2CAP muxes to each other.
        auto cli_l2_tx = [](void* ctx, u16 acl, const u8* pdu, u32 len) -> bool
        { return static_cast<StackPair*>(ctx)->srv_l2.HandleRxPdu(acl, pdu, len); };
        auto srv_l2_tx = [](void* ctx, u16 acl, const u8* pdu, u32 len) -> bool
        { return static_cast<StackPair*>(ctx)->cli_l2.HandleRxPdu(acl, pdu, len); };
        sp.cli_l2.SetTxCallback(cli_l2_tx, &sp);
        sp.srv_l2.SetTxCallback(srv_l2_tx, &sp);

        // Wire fixed CID 0x0004 on server -> GattServerTable, on client -> GattClientSession.
        auto srv_att_rx = [](void* ctx, u16 acl, u16, u16, const u8* sdu, u32 sdu_len)
        {
            auto* p = static_cast<StackPair*>(ctx);
            if (AttDecodeHandleValueCfm(sdu, sdu_len))
            {
                ++p->cfm_received;
                return;
            }
            u8 rsp[256] = {};
            u32 rsp_len = 0u;
            if (p->srv_gatt.HandleAttRequest(sdu, sdu_len, rsp, sizeof(rsp), &rsp_len) && rsp_len > 0u)
                (void)p->srv_l2.SendFixedSdu(acl, kL2capCidAtt, rsp, static_cast<u16>(rsp_len));
        };
        auto cli_att_rx = [](void* ctx, u16, u16, u16, const u8* sdu, u32 sdu_len)
        { (void)static_cast<StackPair*>(ctx)->cli_gatt.HandleAttPdu(sdu, sdu_len); };

        EXPECT_TRUE(sp.srv_l2.RegisterFixedHandler(kL2capCidAtt, srv_att_rx, &sp));
        EXPECT_TRUE(sp.cli_l2.RegisterFixedHandler(kL2capCidAtt, cli_att_rx, &sp));

        constexpr u16 kAcl = 0x0055u;
        BtHidInit();
        BtHidUnregister(kAcl);
        g_kbd_events_injected = 0u;

        sp.cli_gatt.Reset(kAcl);
        auto cli_gatt_tx = [](void* ctx, u16 acl, const u8* pdu, u32 len) -> bool
        { return static_cast<StackPair*>(ctx)->cli_l2.SendFixedSdu(acl, kL2capCidAtt, pdu, static_cast<u16>(len)); };
        sp.cli_gatt.SetTxCallback(cli_gatt_tx, &sp);

        EXPECT_TRUE(sp.cli_gatt.StartDiscovery(247u));
        EXPECT_EQ(sp.cli_gatt.State(), GattClientState::Ready);
        EXPECT_EQ(sp.cli_gatt.Mtu(), 185u);
        EXPECT_EQ(sp.cli_gatt.ServiceCount(), 3u); // vendor 128-bit + Battery + HID
        EXPECT_TRUE(sp.cli_gatt.HasBatteryService());
        EXPECT_EQ(sp.cli_gatt.BatteryLevel(), 91u);
        EXPECT_TRUE(sp.cli_gatt.HasHidService());
        EXPECT_TRUE(sp.cli_gatt.HidAutoBound());
        EXPECT_EQ(sp.cli_gatt.HidBoundHandle(), boot_val);

        // Verify Indication CCCD (0x0002) was written for Boot Keyboard Input!
        const GattAttribute* bcccd = sp.srv_gatt.FindByHandle(boot_cccd);
        EXPECT_TRUE(bcccd != nullptr);
        if (bcccd == nullptr)
            return;
        EXPECT_EQ(bcccd->value_len, 2u);
        EXPECT_EQ(bcccd->value[0], 0x02u);

        // Push an ATT Handle Value Indication carrying key 'a' (usage 0x04) from server -> L2CAP -> GATT -> BtHid!
        const u8 press_a[8] = {0u, 0u, 0x04u, 0u, 0u, 0u, 0u, 0u};
        u8 ind[16] = {};
        u32 ind_len = 0u;
        EXPECT_TRUE(AttEncodeHandleValueInd(boot_val, press_a, sizeof(press_a), ind, sizeof(ind), &ind_len));
        EXPECT_TRUE(sp.srv_l2.SendFixedSdu(kAcl, kL2capCidAtt, ind, static_cast<u16>(ind_len)));
        EXPECT_EQ(g_kbd_events_injected, 1u);
        EXPECT_EQ(g_last_kbd_event.code, static_cast<u16>('a'));
        EXPECT_EQ(sp.cfm_received, 1u); // GATT client sent ATT Handle Value Confirmation back!

        // Push Battery Level Notification (91% -> 62%).
        const u8 bat_new[1] = {62u};
        u8 ntf[8] = {};
        u32 ntf_len = 0u;
        EXPECT_TRUE(AttEncodeHandleValueNtf(bat_val, bat_new, 1u, ntf, sizeof(ntf), &ntf_len));
        EXPECT_TRUE(sp.srv_l2.SendFixedSdu(kAcl, kL2capCidAtt, ntf, static_cast<u16>(ntf_len)));
        EXPECT_EQ(sp.cli_gatt.BatteryLevel(), 62u);
        u8 hid_bat = 0u;
        EXPECT_TRUE(BtHidGetBatteryLevel(kAcl, &hid_bat));
        EXPECT_EQ(hid_bat, 62u);
        EXPECT_FALSE(BtHidUpdateBatteryLevel(kAcl, 101u)); // >100% rejected

        // Classic HIDP over L2CAP dynamic PSM 0x0013 via BtHidAttachToL2capMux!
        BtHidAttachToL2capMux(sp.srv_l2);
        u16 hid_lcid = 0u;
        EXPECT_TRUE(sp.cli_l2.OpenChannel(0x0056u, kL2capPsmHidInterrupt, 128u, &hid_lcid));
        u16 srv_hid_cid = 0u;
        for (u32 i = 0; i < kL2capMaxDynamicChannels; ++i)
        {
            const L2capChannel* c = sp.srv_l2.ChannelAt(i);
            if (c != nullptr && c->live && c->acl_handle == 0x0056u && c->psm == kL2capPsmHidInterrupt)
                srv_hid_cid = c->local_cid;
        }
        EXPECT_NE(srv_hid_cid, 0u);
        EXPECT_TRUE(BtHidRegisterClassicKeyboard(0x0056u, srv_hid_cid).has_value());
        const u8 hidp_z[9] = {kHidpHdrDataInput, 0u, 0u, 0x1Du, 0u, 0u, 0u, 0u, 0u};
        EXPECT_TRUE(sp.cli_l2.SendSdu(0x0056u, hid_lcid, hidp_z, sizeof(hidp_z)));
        EXPECT_EQ(g_kbd_events_injected, 2u);
        EXPECT_EQ(g_last_kbd_event.code, static_cast<u16>('z'));

        BtHidUnregister(kAcl);
        BtHidUnregister(0x0056u);
    }

    // Existing kernel BtHidSelfTest() stays 100% green!
    BtHidSelfTest();
}

// ===========================================================================
// 4. A2DP / AVDTP v1.3 Signaling, SBC Header + CRC-8, & SEP State Machine
// ===========================================================================
void TestA2dpAvdtpAndSbc()
{
    // AVDTP Start / Continue / End fragmented packet codecs.
    {
        u8 buf[32] = {};
        u32 len = 0u;
        const u8 chunk[4] = {1u, 2u, 3u, 4u};
        AvdtpSignalHeader start_h{
            7u, AvdtpPacketType::Start, AvdtpMessageType::Command, 3u, kAvdtpSigGetAllCapabilities, nullptr, 0u};
        EXPECT_TRUE(AvdtpEncodeSignalPacket(start_h, chunk, 4u, buf, sizeof(buf), &len));
        EXPECT_EQ(len, 7u);
        AvdtpSignalHeader dec{};
        EXPECT_TRUE(AvdtpDecodeSignalPacket(buf, len, &dec));
        EXPECT_EQ(dec.tx_label, 7u);
        EXPECT_EQ(dec.packet_type, AvdtpPacketType::Start);
        EXPECT_EQ(dec.num_signal_packets, 3u);
        EXPECT_EQ(dec.signal_id, kAvdtpSigGetAllCapabilities);
        EXPECT_EQ(dec.payload_len, 4u);

        AvdtpSignalHeader cont_h{7u, AvdtpPacketType::Continue, AvdtpMessageType::Command, 0u, 0u, nullptr, 0u};
        EXPECT_TRUE(AvdtpEncodeSignalPacket(cont_h, chunk, 4u, buf, sizeof(buf), &len));
        EXPECT_EQ(len, 5u);
        EXPECT_TRUE(AvdtpDecodeSignalPacket(buf, len, &dec));
        EXPECT_EQ(dec.packet_type, AvdtpPacketType::Continue);
        EXPECT_EQ(dec.payload_len, 4u);

        AvdtpSignalHeader end_h{7u, AvdtpPacketType::End, AvdtpMessageType::Command, 0u, 0u, nullptr, 0u};
        EXPECT_TRUE(AvdtpEncodeSignalPacket(end_h, chunk, 2u, buf, sizeof(buf), &len));
        EXPECT_EQ(len, 3u);
        EXPECT_TRUE(AvdtpDecodeSignalPacket(buf, len, &dec));
        EXPECT_EQ(dec.packet_type, AvdtpPacketType::End);
        EXPECT_EQ(dec.payload_len, 2u);
    }

    // SBC frame-byte-length & bitrate formulas across all 4 channel modes.
    {
        // JointStereo, 16 blocks, 8 subbands, bitpool 53, 44.1 kHz -> 119 bytes, 327993 bps
        const u32 js_len = SbcCalcFrameBytes(SbcChannelMode::JointStereo, 16u, 8u, 53u);
        EXPECT_EQ(js_len, 119u);
        EXPECT_EQ(SbcCalcBitrateBps(44100u, 16u, 8u, js_len), 327993u);

        // Stereo, 16 blocks, 8 subbands, bitpool 53 -> 4 + 8 + (16*53)/8 = 118 bytes
        EXPECT_EQ(SbcCalcFrameBytes(SbcChannelMode::Stereo, 16u, 8u, 53u), 118u);

        // Mono, 16 blocks, 8 subbands, bitpool 32 -> 4 + 4 + (16*1*32)/8 = 72 bytes
        EXPECT_EQ(SbcCalcFrameBytes(SbcChannelMode::Mono, 16u, 8u, 32u), 72u);

        // DualChannel, 8 blocks, 4 subbands, bitpool 20 -> 4 + 4 + (8*2*20)/8 = 48 bytes
        EXPECT_EQ(SbcCalcFrameBytes(SbcChannelMode::DualChannel, 8u, 4u, 20u), 48u);

        // Out-of-spec bitpool rejected (Mono 4 subbands max = 64).
        EXPECT_EQ(SbcCalcFrameBytes(SbcChannelMode::Mono, 16u, 4u, 65u), 0u);
        EXPECT_EQ(SbcCalcFrameBytes(SbcChannelMode::Stereo, 16u, 8u, 1u), 0u);
    }

    // SBC CRC-8 bit-level sensitivity (header byte 1, bitpool, join bits, scale factors).
    {
        u8 frame[128] = {};
        frame[0] = kSbcSyncword;
        frame[1] = static_cast<u8>((3u << 6) | (3u << 4) | (3u << 2) | (1u << 1) | 1u); // 48kHz, 16b, JS, SNR, 8sb
        frame[2] = 51u;
        for (u32 i = 4u; i < 115u; ++i)
            frame[i] = static_cast<u8>(0xA5u ^ i);
        u8 crc = 0u;
        EXPECT_TRUE(SbcComputeFrameCrc8(frame, 115u, &crc));
        frame[3] = crc;

        SbcFrameHeader fh{};
        EXPECT_TRUE(SbcParseFrameHeader(frame, 115u, true, &fh));
        EXPECT_EQ(fh.sample_rate_hz, 48000u);
        EXPECT_EQ(fh.channel_mode, SbcChannelMode::JointStereo);
        EXPECT_EQ(fh.alloc_method, SbcAllocMethod::Snr);
        EXPECT_EQ(fh.frame_bytes, 115u);

        // Flip 1 bit in header byte 1 -> CRC fails.
        frame[1] ^= 0x02u;
        EXPECT_FALSE(SbcParseFrameHeader(frame, 115u, true, &fh));
        frame[1] ^= 0x02u;

        // Flip 1 bit in join/scale-factor region (byte 4 + 8 = byte 12) -> CRC fails.
        frame[12] ^= 0x01u;
        EXPECT_FALSE(SbcParseFrameHeader(frame, 115u, true, &fh));
        frame[12] ^= 0x01u;

        // Flip 1 bit AFTER scale factors (byte 13 = audio samples) -> header CRC still passes!
        frame[13] ^= 0x01u;
        EXPECT_TRUE(SbcParseFrameHeader(frame, 115u, true, &fh));

        // Wrong syncword rejected.
        frame[0] = 0x9Du;
        EXPECT_FALSE(SbcParseFrameHeader(frame, 115u, false, &fh));
    }

    // RTP hostile padding/version/extension bounds checks.
    {
        RtpHeader r{};
        const u8 bad_ver[12] = {0x40u, 96u, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0};
        EXPECT_FALSE(RtpDecodePacket(bad_ver, sizeof(bad_ver), &r));

        const u8 bad_pad_zero[14] = {0xA0u, 96u, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xAAu, 0x00u};
        EXPECT_FALSE(RtpDecodePacket(bad_pad_zero, sizeof(bad_pad_zero), &r));

        const u8 bad_pad_huge[14] = {0xA0u, 96u, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xAAu, 0x10u};
        EXPECT_FALSE(RtpDecodePacket(bad_pad_huge, sizeof(bad_pad_huge), &r));

        const u8 bad_ext_trunc[14] = {0x90u, 96u, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x00u, 0x00u};
        EXPECT_FALSE(RtpDecodePacket(bad_ext_trunc, sizeof(bad_ext_trunc), &r));
    }

    // A2dpStreamEndpoint full state machine + ring overflow + CRC error accounting.
    {
        A2dpStreamEndpoint sep{};
        const SbcCodecIe caps{kSbcFreqAll, kSbcModeAll, kSbcBlocksAll, kSbcSubbandsAll, kSbcAllocAll, 2u, 53u};
        sep.Init(1u, kA2dpTsepSink, caps);

        u8 cmd[32] = {};
        u32 cmd_len = 0u;
        u8 rsp[32] = {};
        u32 rsp_len = 0u;
        AvdtpSignalHeader sh{};

        // OPEN before SET_CONFIGURATION -> Reject with BadState.
        EXPECT_TRUE(
            AvdtpEncodeSeidPacket(1u, AvdtpMessageType::Command, kAvdtpSigOpen, 1u, cmd, sizeof(cmd), &cmd_len));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rsp_len, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseReject);
        u8 err_code = 0u;
        EXPECT_TRUE(AvdtpDecodeReject(sh.payload, sh.payload_len, false, nullptr, &err_code));
        EXPECT_EQ(err_code, kAvdtpErrBadState);

        // GET_ALL_CAPABILITIES.
        EXPECT_TRUE(AvdtpEncodeSeidPacket(2u, AvdtpMessageType::Command, kAvdtpSigGetAllCapabilities, 1u, cmd,
                                          sizeof(cmd), &cmd_len));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len));
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rsp_len, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseAccept);
        bool has_mt = false;
        bool has_sbc = false;
        SbcCodecIe dec_caps{};
        EXPECT_TRUE(AvdtpDecodeSbcCapabilities(sh.payload, sh.payload_len, &has_mt, &has_sbc, &dec_caps));
        EXPECT_TRUE(has_mt && has_sbc);
        EXPECT_EQ(dec_caps.max_bitpool, 53u);

        // SET_CONFIGURATION -> OPEN -> START.
        const SbcCodecIe cfg{kSbcFreq44100, kSbcModeMono, kSbcBlocks4, kSbcSubbands4, kSbcAllocLoudness, 2u, 16u};
        EXPECT_TRUE(
            AvdtpEncodeSetConfigurationCmd(3u, AvdtpSetConfigCmd{1u, 1u, true, true, cfg}, cmd, sizeof(cmd), &cmd_len));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len));
        EXPECT_EQ(sep.State(), A2dpSepState::Configured);

        EXPECT_TRUE(
            AvdtpEncodeSeidPacket(4u, AvdtpMessageType::Command, kAvdtpSigOpen, 1u, cmd, sizeof(cmd), &cmd_len));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len));
        EXPECT_EQ(sep.State(), A2dpSepState::Open);

        // Build small valid Mono 4-block 4-subband bitpool-16 SBC frame: 4 + 2 + (4*1*16)/8 = 14 bytes!
        u8 sbc[14] = {};
        sbc[0] = kSbcSyncword;
        sbc[1] = static_cast<u8>((2u << 6) | (0u << 4) | (0u << 2) | (0u << 1) | 0u);
        sbc[2] = 16u;
        for (u32 i = 4u; i < 14u; ++i)
            sbc[i] = static_cast<u8>(i);
        u8 crc = 0u;
        EXPECT_TRUE(SbcComputeFrameCrc8(sbc, sizeof(sbc), &crc));
        sbc[3] = crc;

        // Wrap 2 SBC frames per RTP packet.
        u8 rtp_pl[1u + 2u * 14u] = {};
        EXPECT_TRUE(SbcEncodeMediaPayloadHeader(false, false, false, 2u, &rtp_pl[0]));
        std::memcpy(rtp_pl + 1u, sbc, 14u);
        std::memcpy(rtp_pl + 15u, sbc, 14u);
        u8 rtp[64] = {};
        u32 rtp_len = 0u;
        RtpHeader rh{};
        rh.version = 2u;
        rh.payload_type = 96u;
        rh.sequence_number = 100u;
        rh.timestamp = 512u;
        rh.ssrc = 0xDEADBEEFu;
        EXPECT_TRUE(RtpEncodeHeader(rh, rtp_pl, sizeof(rtp_pl), rtp, sizeof(rtp), &rtp_len));

        // Media dropped while Open (not Streaming).
        EXPECT_EQ(sep.HandleMediaPacket(rtp, rtp_len), 0u);

        // Transition to Streaming and pump 9 packets (18 frames > ring cap 16).
        EXPECT_TRUE(
            AvdtpEncodeSeidPacket(5u, AvdtpMessageType::Command, kAvdtpSigStart, 1u, cmd, sizeof(cmd), &cmd_len));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len));
        EXPECT_EQ(sep.State(), A2dpSepState::Streaming);

        for (u32 i = 0; i < 9u; ++i)
            (void)sep.HandleMediaPacket(rtp, rtp_len);
        EXPECT_EQ(sep.QueuedFrameCount(), kA2dpMaxQueuedFrames);
        EXPECT_EQ(sep.MediaFramesQueued(), 16u);
        EXPECT_TRUE(sep.MediaFramesDropped() >= 2u);

        // Bad CRC frame (rtp_pl[0]=MPH, rtp_pl[1..4]=sbc[0..3], so rtp_pl[4]=CRC-8) increments crc_errors.
        rtp_pl[4] ^= 0xFFu;
        EXPECT_TRUE(RtpEncodeHeader(rh, rtp_pl, sizeof(rtp_pl), rtp, sizeof(rtp), &rtp_len));
        EXPECT_EQ(sep.HandleMediaPacket(rtp, rtp_len), 0u);
        EXPECT_EQ(sep.CrcErrors(), 1u);

        // ABORT returns directly to Idle and clears ring.
        EXPECT_TRUE(
            AvdtpEncodeSeidPacket(6u, AvdtpMessageType::Command, kAvdtpSigAbort, 1u, cmd, sizeof(cmd), &cmd_len));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len));
        EXPECT_EQ(sep.State(), A2dpSepState::Idle);
        EXPECT_EQ(sep.QueuedFrameCount(), 0u);
    }
}

// ===========================================================================
// 5. Cycle 1 Review Hardening Fixes (IMPORTANT #5-#7 & NIT #5-#8)
// ===========================================================================
void TestCycle1HardeningFixes()
{
    // IMPORTANT #5: GattClientSession + BtHidSetAclSink emits ATT 0x1E ONLY ONCE.
    {
        static u32 g_sink_confirms = 0u;
        g_sink_confirms = 0u;
        auto acl_sink = [](const u8* pkt, u32 len)
        {
            if (len >= 9u && pkt[8] == kAttOpHandleValueCfm)
                ++g_sink_confirms;
        };

        struct TxCap
        {
            u32 gatt_confirms = 0u;
        } cap{};
        auto gatt_tx = [](void* ctx, u16, const u8* pdu, u32 len) -> bool
        {
            if (AttDecodeHandleValueCfm(pdu, len))
                ++static_cast<TxCap*>(ctx)->gatt_confirms;
            return true;
        };

        constexpr u16 kAcl = 0x0061u;
        BtHidInit();
        BtHidUnregister(kAcl);
        BtHidSetAclSink(acl_sink);

        GattServerTable srv{};
        srv.Clear();
        srv.SetMtu(64u);
        u16 h = 0u;
        u16 kbd_val = 0u;
        const u8 zeros[8] = {};
        EXPECT_TRUE(srv.AddPrimaryService16(kGattUuidHidService, &h));
        EXPECT_TRUE(srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropIndicate),
                                            kGattUuidBootKeyboardInput, kGattPermRead, zeros, 8u, &h, &kbd_val));
        EXPECT_TRUE(srv.AddCccd(&h));

        GattClientSession cli{};
        cli.Reset(kAcl);
        struct Loop
        {
            GattServerTable* s;
            GattClientSession* c;
            TxCap* cap;
        } lp{&srv, &cli, &cap};
        auto loop_tx = [](void* ctx, u16, const u8* pdu, u32 len) -> bool
        {
            auto* l = static_cast<Loop*>(ctx);
            if (AttDecodeHandleValueCfm(pdu, len))
            {
                ++l->cap->gatt_confirms;
                return true;
            }
            u8 rsp[128] = {};
            u32 rlen = 0u;
            if (!l->s->HandleAttRequest(pdu, len, rsp, sizeof(rsp), &rlen))
                return false;
            return (rlen == 0u) ? true : l->c->HandleAttPdu(rsp, rlen);
        };
        cli.SetTxCallback(loop_tx, &lp);
        EXPECT_TRUE(cli.StartDiscovery(64u));
        EXPECT_EQ(cli.State(), GattClientState::Ready);
        EXPECT_TRUE(cli.HidAutoBound());

        // Deliver ATT Indication through GattClientSession -> must emit 1 CFM via GATT TX and 0 via BtHid ACL sink!
        cli.SetTxCallback(gatt_tx, &cap);
        const u8 press_c[8] = {0u, 0u, 0x06u, 0u, 0u, 0u, 0u, 0u};
        u8 ind[16] = {};
        u32 ind_len = 0u;
        EXPECT_TRUE(AttEncodeHandleValueInd(kbd_val, press_c, sizeof(press_c), ind, sizeof(ind), &ind_len));
        EXPECT_TRUE(cli.HandleAttPdu(ind, ind_len));
        EXPECT_EQ(cap.gatt_confirms, 1u);
        EXPECT_EQ(g_sink_confirms, 0u);

        // Direct BtHidDeliverAttSdu with default emit_confirm=true still emits via ACL sink; emit_confirm=false suppresses.
        EXPECT_TRUE(BtHidDeliverAttSdu(kAcl, ind, ind_len, false));
        EXPECT_EQ(g_sink_confirms, 0u);
        EXPECT_TRUE(BtHidDeliverAttSdu(kAcl, ind, ind_len, true));
        EXPECT_EQ(g_sink_confirms, 1u);

        BtHidSetAclSink(nullptr);
        BtHidUnregister(kAcl);
    }

    // IMPORTANT #6: Non-monotonic GATT handles & value_handle==0 fail closed to Error.
    {
        auto noop_tx = [](void*, u16, const u8*, u32) -> bool { return true; };

        // (a) Non-monotonic Primary Services (stale handle < last_req_start_handle_).
        GattClientSession cli{};
        cli.Reset(0x0062u);
        cli.SetAutoBindHid(false);
        cli.SetTxCallback(noop_tx, nullptr);
        EXPECT_TRUE(cli.StartDiscovery(64u));
        u8 pdu[32] = {};
        u32 plen = 0u;
        EXPECT_TRUE(AttEncodeExchangeMtuRsp(64u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(cli.HandleAttPdu(pdu, plen));
        EXPECT_EQ(cli.State(), GattClientState::DiscoverPrimaryServices);

        // First page: handles 0x0001..0x0005 -> client requests start 0x0006.
        AttReadByGroupTypeRsp gr{};
        gr.entry_length = 6u;
        gr.count = 1u;
        gr.entries[0].attr_handle = 0x0001u;
        gr.entries[0].end_group_handle = 0x0005u;
        gr.entries[0].value_len = 2u;
        gr.entries[0].value[0] = 0x0Fu;
        gr.entries[0].value[1] = 0x18u;
        EXPECT_TRUE(AttEncodeReadByGroupTypeRsp(gr, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(cli.HandleAttPdu(pdu, plen));
        // Hostile second page repeating handle 0x0005 (< 0x0006) -> must error!
        gr.entries[0].attr_handle = 0x0005u;
        gr.entries[0].end_group_handle = 0x0005u;
        EXPECT_TRUE(AttEncodeReadByGroupTypeRsp(gr, pdu, sizeof(pdu), &plen));
        EXPECT_FALSE(cli.HandleAttPdu(pdu, plen));
        EXPECT_EQ(cli.State(), GattClientState::Error);

        // (b) Characteristic declaration with value_handle == 0 -> must error!
        cli.Reset(0x0063u);
        cli.SetAutoBindHid(false);
        cli.SetTxCallback(noop_tx, nullptr);
        EXPECT_TRUE(cli.StartDiscovery(64u));
        EXPECT_TRUE(AttEncodeExchangeMtuRsp(64u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(cli.HandleAttPdu(pdu, plen));
        gr.entries[0].attr_handle = 0x0001u;
        gr.entries[0].end_group_handle = 0xFFFFu;
        EXPECT_TRUE(AttEncodeReadByGroupTypeRsp(gr, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(cli.HandleAttPdu(pdu, plen));
        EXPECT_EQ(cli.State(), GattClientState::DiscoverCharacteristics);

        AttReadByTypeRsp tr{};
        tr.entry_length = 7u;
        tr.count = 1u;
        tr.entries[0].attr_handle = 0x0002u;
        tr.entries[0].value_len = 5u;
        tr.entries[0].value[0] = kGattPropRead;
        tr.entries[0].value[1] = 0x00u; // value_handle == 0 (invalid!)
        tr.entries[0].value[2] = 0x00u;
        tr.entries[0].value[3] = 0x19u;
        tr.entries[0].value[4] = 0x2Au;
        EXPECT_TRUE(AttEncodeReadByTypeRsp(tr, pdu, sizeof(pdu), &plen));
        EXPECT_FALSE(cli.HandleAttPdu(pdu, plen));
        EXPECT_EQ(cli.State(), GattClientState::Error);
    }

    // IMPORTANT #7 & NIT #6: L2CAP segmented K-frame, ConfigReq gating, credit TX failure, dup remote CID, DiscReq source_cid.
    {
        struct Capture
        {
            bool allow_tx = true;
            u32 sdu_rx = 0u;
            std::vector<u8> last_tx;
        } cap{};

        L2capMux mux{};
        mux.Reset();
        auto tx = [](void* ctx, u16, const u8* pdu, u32 len) -> bool
        {
            auto* c = static_cast<Capture*>(ctx);
            if (!c->allow_tx)
                return false;
            c->last_tx.assign(pdu, pdu + len);
            return true;
        };
        auto on_sdu = [](void* ctx, u16, u16, u16, const u8*, u32) { ++static_cast<Capture*>(ctx)->sdu_rx; };
        mux.SetTxCallback(tx, &cap);
        EXPECT_TRUE(mux.RegisterPsmHandler(0x0082u, on_sdu, &cap));
        EXPECT_TRUE(mux.RegisterPsmHandler(kL2capPsmRfcomm, on_sdu, &cap));

        // Open incoming LE credit channel (remote source_cid = 0x0050).
        u8 sig[32] = {};
        u32 slen = 0u;
        u8 pdu[64] = {};
        u32 plen = 0u;
        EXPECT_TRUE(L2capEncodeLeCreditConnReq(1u, L2capLeCreditConnReq{0x0082u, 0x0050u, 128u, 64u, 4u}, sig,
                                               sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidLeSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(mux.HandleRxPdu(0x0020u, pdu, plen));

        const L2capChannel* le_ch = mux.FindChannel(0x0020u, 0x0040u);
        EXPECT_TRUE(le_ch != nullptr && le_ch->state == L2capChannelState::Open);
        if (le_ch == nullptr)
            return;
        const u16 lcid = le_ch->local_cid;

        // Duplicate remote source_cid 0x0050 rejected with SourceCidAllocated.
        EXPECT_TRUE(L2capEncodeLeCreditConnReq(2u, L2capLeCreditConnReq{0x0082u, 0x0050u, 128u, 64u, 4u}, sig,
                                               sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidLeSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(mux.HandleRxPdu(0x0020u, pdu, plen));
        L2capBasicFrame bf{};
        L2capSigHeader sh{};
        u32 consumed = 0u;
        L2capLeCreditConnRsp lcrsp{};
        EXPECT_TRUE(L2capDecodeBasicFrame(cap.last_tx.data(), static_cast<u32>(cap.last_tx.size()), 256u, &bf));
        EXPECT_TRUE(L2capDecodeSigHeader(bf.payload, bf.length, &sh, &consumed));
        EXPECT_TRUE(L2capDecodeLeCreditConnRsp(sh.data, sh.length, &lcrsp));
        EXPECT_EQ(lcrsp.result, kL2capLeConnResultSourceCidAllocated);

        // Segmented LE K-frame (sdu_len=10, payload_len=4) rejected, credits unchanged, PSM callback not invoked.
        const u8 frag[4] = {1u, 2u, 3u, 4u};
        const u16 credits_before = le_ch->local_credits;
        EXPECT_TRUE(L2capEncodeLeKFrameFirst(lcid, 10u, frag, 4u, 64u, 128u, pdu, sizeof(pdu), &plen));
        EXPECT_FALSE(mux.HandleRxPdu(0x0020u, pdu, plen));
        EXPECT_EQ(cap.sdu_rx, 0u);
        EXPECT_EQ(le_ch->local_credits, credits_before);

        // BR/EDR CONFIGURATION_REQ targeting LE-credit channel rejected with CommandReject.
        EXPECT_TRUE(L2capEncodeConfigurationReq(3u, L2capConfigurationReq{lcid, 0u, true, 128u, false, 0u}, sig,
                                                sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(mux.HandleRxPdu(0x0020u, pdu, plen));
        EXPECT_TRUE(L2capDecodeBasicFrame(cap.last_tx.data(), static_cast<u32>(cap.last_tx.size()), 256u, &bf));
        EXPECT_TRUE(L2capDecodeSigHeader(bf.payload, bf.length, &sh, &consumed));
        EXPECT_EQ(sh.code, kL2capSigCommandRejectRsp);

        // Failed TX does NOT mutate local_credits or remote_credits.
        cap.allow_tx = false;
        const u16 rcred_before = le_ch->remote_credits;
        EXPECT_FALSE(mux.SendFlowControlCredits(0x0020u, lcid, 3u));
        EXPECT_EQ(le_ch->local_credits, credits_before);
        EXPECT_FALSE(mux.SendSdu(0x0020u, lcid, frag, 4u));
        EXPECT_EQ(le_ch->remote_credits, rcred_before);
        cap.allow_tx = true;

        // DISCONNECTION_REQ with wrong source_cid does NOT close the channel.
        EXPECT_TRUE(L2capEncodeDisconnectionReq(4u, L2capDisconnectionReq{lcid, 0x0099u}, sig, sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidLeSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(mux.HandleRxPdu(0x0020u, pdu, plen));
        EXPECT_TRUE(mux.FindChannel(0x0020u, lcid) != nullptr);

        // BR/EDR WaitConnectRsp channel rejects premature CONFIGURATION_REQ.
        u16 br_cid = 0u;
        EXPECT_TRUE(mux.OpenChannel(0x0020u, kL2capPsmRfcomm, 256u, &br_cid));
        EXPECT_TRUE(L2capEncodeConfigurationReq(5u, L2capConfigurationReq{br_cid, 0u, true, 128u, false, 0u}, sig,
                                                sizeof(sig), &slen));
        EXPECT_TRUE(
            L2capEncodeBasicFrame(kL2capCidSignaling, sig, static_cast<u16>(slen), 256u, pdu, sizeof(pdu), &plen));
        EXPECT_TRUE(mux.HandleRxPdu(0x0020u, pdu, plen));
        const L2capChannel* br_ch = mux.FindChannel(0x0020u, br_cid);
        EXPECT_TRUE(br_ch != nullptr && br_ch->state == L2capChannelState::WaitConnectRsp);
    }

    // NIT #5: AVDTP START/SUSPEND reject encodes (seid << 2) & overflow-safe encode bounds.
    {
        A2dpStreamEndpoint sep{};
        const SbcCodecIe caps{kSbcFreqAll, kSbcModeAll, kSbcBlocksAll, kSbcSubbandsAll, kSbcAllocAll, 2u, 53u};
        sep.Init(3u, kA2dpTsepSink, caps);
        u8 cmd[16] = {};
        u32 clen = 0u;
        u8 rsp[16] = {};
        u32 rlen = 0u;
        EXPECT_TRUE(AvdtpEncodeSeidPacket(1u, AvdtpMessageType::Command, kAvdtpSigStart, 3u, cmd, sizeof(cmd), &clen));
        EXPECT_TRUE(sep.HandleSignalingCommand(cmd, clen, rsp, sizeof(rsp), &rlen));
        AvdtpSignalHeader sh{};
        EXPECT_TRUE(AvdtpDecodeSignalPacket(rsp, rlen, &sh));
        EXPECT_EQ(sh.message_type, AvdtpMessageType::ResponseReject);
        u8 acp_byte = 0u;
        u8 err_code = 0u;
        EXPECT_TRUE(AvdtpDecodeReject(sh.payload, sh.payload_len, true, &acp_byte, &err_code));
        EXPECT_EQ(acp_byte, static_cast<u8>(3u << 2));
        EXPECT_EQ(err_code, kAvdtpErrBadState);

        // Overflow payload_len must be rejected cleanly without wrapping u32 addition.
        const u8 dummy = 0u;
        EXPECT_FALSE(AvdtpEncodeSignalPacket(sh, &dummy, 0xFFFFFFFFu, rsp, sizeof(rsp), &rlen));
        RtpHeader rh{};
        rh.version = 2u;
        EXPECT_FALSE(RtpEncodeHeader(rh, &dummy, 0xFFFFFFFFu, rsp, sizeof(rsp), &rlen));
    }

    // NIT #7: RFCOMM SendPn validates max_frame_size before allocating session & saturates local_credits.
    {
        RfcommMux cli{};
        RfcommMux srv{};
        cli.Reset(true);
        srv.Reset(false);
        auto fwd = [](void* ctx, const u8* f, u32 flen) -> bool
        { return static_cast<RfcommMux*>(ctx)->HandleRxFrame(f, flen); };
        cli.SetTxCallback(fwd, &srv);
        srv.SetTxCallback(fwd, &cli);
        EXPECT_TRUE(cli.StartMux());

        RfcommPnMsg bad_pn{4u, 0u, kRfcommPnClCreditReq, 7u, 0u, 0u /*invalid*/, 0u, 4u};
        EXPECT_FALSE(cli.SendPn(bad_pn));
        EXPECT_EQ(cli.SessionCount(), 0u); // must not have allocated a session!

        RfcommPnMsg good_pn{4u, 0u, kRfcommPnClCreditReq, 7u, 0u, 128u, 0u, 7u};
        EXPECT_TRUE(cli.SendPn(good_pn));
        EXPECT_TRUE(cli.OpenDlc(4u));
        // Push credits past 65535 -> saturates cleanly at 65535 without wrapping.
        for (u32 i = 0; i < 260u; ++i)
            EXPECT_TRUE(cli.SendCredits(4u, 255u));
        const RfcommSession* s = cli.FindSession(4u);
        EXPECT_TRUE(s != nullptr && s->local_credits == 65535u);
    }

    // NIT #8: MTU-247 ATT responses carrying > 8 entries (e.g. 16 entries) decode cleanly.
    {
        static AttFindInfoRsp fi{};
        fi = {};
        fi.format = kAttFindInfoFmtUuid16;
        fi.count = 16u;
        for (u32 i = 0; i < 16u; ++i)
        {
            fi.entries[i].handle = static_cast<u16>(i + 1u);
            fi.entries[i].uuid = GattUuid::From16(static_cast<u16>(0x2900u + i));
        }
        u8 wire[128] = {};
        u32 wlen = 0u;
        EXPECT_TRUE(AttEncodeFindInfoRsp(fi, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 2u + 16u * 4u);
        static AttFindInfoRsp dec{};
        EXPECT_TRUE(AttDecodeFindInfoRsp(wire, wlen, &dec));
        EXPECT_EQ(dec.count, 16u);
        EXPECT_EQ(dec.entries[15].handle, 16u);
        EXPECT_EQ(dec.entries[15].uuid.uuid16, 0x290Fu);
    }
}

// ===========================================================================
// 6. Boot Self-Test `BtUpperStackSelfTest()` Serial Verification
// ===========================================================================
void TestBtUpperStackSelfTest()
{
    g_crypto_serial.clear();
    BtUpperStackSelfTest();
    EXPECT_NE(g_crypto_serial.find("[bt-upper-selftest] PASS (l2cap-mux-signaling)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[bt-upper-selftest] PASS (rfcomm-ts0710-fcs)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[bt-upper-selftest] PASS (gatt-hogp-discovery)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[bt-upper-selftest] PASS (a2dp-avdtp-sbc)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[bt-upper-selftest] PASS (all)"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestL2capCodecsAndHostile();
    TestL2capMuxStateMachine();
    TestRfcommProtocol();
    TestGattAndHidIntegration();
    TestA2dpAvdtpAndSbc();
    TestCycle1HardeningFixes();
    TestBtUpperStackSelfTest();
    return ::duetos_host_test::finish_main("bt_l2cap_gatt_a2dp_wave19");
}
