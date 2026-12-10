#include "net/bluetooth/bt_stack_selftest.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "net/bluetooth/a2dp.h"
#include "net/bluetooth/gatt.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "net/bluetooth/rfcomm.h"

namespace duetos::net::bluetooth
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define BT_UPPER_NOINLINE __declspec(noinline)
#else
#define BT_UPPER_NOINLINE __attribute__((noinline))
#endif

void EmitPass(const char* label)
{
    arch::SerialWrite("[bt-upper-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[bt-upper-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB719u);
}

bool BytesEq(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 1. L2CAP Basic/LE-Credit Framing, Signaling, & Loopback Mux
// ---------------------------------------------------------------------------
struct L2capLoopbackCtx
{
    L2capMux* peer;
    u32 sdu_rx_count;
    u16 last_psm;
    u32 last_sdu_len;
    u8 last_sdu[32];
};

bool L2capLoopbackTx(void* ctx, u16 acl_handle, const u8* pdu, u32 pdu_len)
{
    auto* c = static_cast<L2capLoopbackCtx*>(ctx);
    return (c->peer != nullptr) ? c->peer->HandleRxPdu(acl_handle, pdu, pdu_len) : false;
}

void L2capLoopbackSdu(void* ctx, u16, u16, u16 psm, const u8* sdu, u32 sdu_len)
{
    auto* c = static_cast<L2capLoopbackCtx*>(ctx);
    ++c->sdu_rx_count;
    c->last_psm = psm;
    c->last_sdu_len = sdu_len;
    const u32 copy = (sdu_len <= sizeof(c->last_sdu)) ? sdu_len : static_cast<u32>(sizeof(c->last_sdu));
    for (u32 i = 0; i < copy; ++i)
        c->last_sdu[i] = sdu[i];
}

BT_UPPER_NOINLINE bool TestL2capMuxLoopback()
{
    static L2capMux mux_a;
    static L2capMux mux_b;
    mux_a.Reset();
    mux_b.Reset();

    L2capLoopbackCtx ctx_a{&mux_b, 0u, 0u, 0u, {}};
    L2capLoopbackCtx ctx_b{&mux_a, 0u, 0u, 0u, {}};
    mux_a.SetTxCallback(L2capLoopbackTx, &ctx_a);
    mux_b.SetTxCallback(L2capLoopbackTx, &ctx_b);

    if (!mux_b.RegisterPsmHandler(kL2capPsmRfcomm, L2capLoopbackSdu, &ctx_b))
        return false;
    if (!mux_a.RegisterPsmHandler(kL2capPsmRfcomm, L2capLoopbackSdu, &ctx_a))
        return false;

    u16 lcid = 0u;
    if (!mux_a.OpenChannel(0x0040u, kL2capPsmRfcomm, 256u, &lcid))
        return false;
    const L2capChannel* ch = mux_a.FindChannel(0x0040u, lcid);
    if (ch == nullptr || ch->state != L2capChannelState::Open)
        return false;

    static constexpr u8 kMsg[6] = {'D', 'U', 'E', 'T', 'B', 'T'};
    if (!mux_a.SendSdu(0x0040u, lcid, kMsg, sizeof(kMsg)))
        return false;
    if (ctx_b.sdu_rx_count != 1u || ctx_b.last_psm != kL2capPsmRfcomm || ctx_b.last_sdu_len != sizeof(kMsg) ||
        !BytesEq(ctx_b.last_sdu, kMsg, sizeof(kMsg)))
        return false;

    // LE Credit-Based channel + credit flow control.
    if (!mux_b.RegisterPsmHandler(0x0080u, L2capLoopbackSdu, &ctx_b))
        return false;
    u16 le_cid = 0u;
    if (!mux_a.OpenLeCreditChannel(0x0041u, 0x0080u, 128u, 64u, 4u, &le_cid))
        return false;
    const L2capChannel* le_ch = mux_a.FindChannel(0x0041u, le_cid);
    if (le_ch == nullptr || le_ch->state != L2capChannelState::Open || !le_ch->is_le_credit)
        return false;
    if (!mux_a.SendSdu(0x0041u, le_cid, kMsg, sizeof(kMsg)))
        return false;
    if (ctx_b.sdu_rx_count != 2u || ctx_b.last_psm != 0x0080u)
        return false;

    // Hostile truncated frame rejected.
    const u8 trunc[3] = {0x04u, 0x00u, 0x04u};
    if (mux_a.HandleRxPdu(0x0040u, trunc, sizeof(trunc)))
        return false;

    if (!mux_a.CloseChannel(0x0040u, lcid))
        return false;
    if (mux_a.FindChannel(0x0040u, lcid) != nullptr)
        return false;
    return true;
}

// ---------------------------------------------------------------------------
// 2. RFCOMM TS 07.10 Frame Codec, FCS, PN, MSC, & Session Manager
// ---------------------------------------------------------------------------
bool RfcommPeerTx(void* ctx, const u8* frame, u32 frame_len)
{
    return static_cast<RfcommMux*>(ctx)->HandleRxFrame(frame, frame_len);
}

BT_UPPER_NOINLINE bool TestRfcommLoopback()
{
    static RfcommMux client;
    static RfcommMux server;
    client.Reset(true);
    server.Reset(false);
    client.SetTxCallback(RfcommPeerTx, &server);
    server.SetTxCallback(RfcommPeerTx, &client);

    if (!client.StartMux() || !client.IsMuxOpen() || !server.IsMuxOpen())
        return false;

    const u8 dlci = RfcommMakeDlci(2u, 0u); // server channel 2, initiator dir=0 -> DLCI 4
    RfcommPnMsg pn{};
    pn.dlci = dlci;
    pn.convergence = kRfcommPnClCreditReq;
    pn.priority = 7u;
    pn.max_frame_size = 256u;
    pn.initial_credits = 5u;
    if (!client.SendPn(pn))
        return false;
    if (!client.OpenDlc(dlci))
        return false;

    const RfcommSession* cs = client.FindSession(dlci);
    const RfcommSession* ss = server.FindSession(dlci);
    if (cs == nullptr || ss == nullptr || cs->state != RfcommDlcState::Open || ss->state != RfcommDlcState::Open)
        return false;

    if (!client.SendMsc(dlci, static_cast<u8>(kRfcommV24Rtc | kRfcommV24Rtr | kRfcommV24Dv)))
        return false;
    if ((ss->peer_v24 & kRfcommV24Rtr) == 0u)
        return false;

    static constexpr u8 kSerialMsg[10] = {'A', 'T', '+', 'C', 'G', 'M', 'M', '\r', '\n', 0u};
    if (!client.SendData(dlci, kSerialMsg, sizeof(kSerialMsg), /*grant_credits=*/2u))
        return false;

    u8 rx[16] = {};
    const u32 got = server.ReadSessionData(dlci, rx, sizeof(rx));
    if (got != sizeof(kSerialMsg) || !BytesEq(rx, kSerialMsg, sizeof(kSerialMsg)))
        return false;

    // Bit-flipped FCS MUST be rejected and counted.
    u8 bad[8] = {};
    u32 bad_len = 0u;
    RfcommFrame f{};
    f.dlci = dlci;
    f.cr = true;
    f.type = RfcommFrameType::Sabm;
    f.pf = true;
    if (!RfcommEncodeFrame(f, bad, sizeof(bad), &bad_len))
        return false;
    bad[bad_len - 1u] ^= 0x01u;
    if (server.HandleRxFrame(bad, bad_len) || server.FcsErrorCount() == 0u)
        return false;

    return client.CloseDlc(dlci) && client.FindSession(dlci) == nullptr;
}

// ---------------------------------------------------------------------------
// 3. ATT/GATT Discovery Client + Battery Service + HOGP Auto-Bind
// ---------------------------------------------------------------------------
struct GattLoopbackCtx
{
    GattServerTable* server;
    GattClientSession* client;
};

bool GattLoopbackClientTx(void* ctx, u16, const u8* pdu, u32 pdu_len)
{
    auto* c = static_cast<GattLoopbackCtx*>(ctx);
    u8 rsp[128] = {};
    u32 rsp_len = 0u;
    if (!c->server->HandleAttRequest(pdu, pdu_len, rsp, sizeof(rsp), &rsp_len))
        return false;
    if (rsp_len == 0u)
        return true;
    return c->client->HandleAttPdu(rsp, rsp_len);
}

BT_UPPER_NOINLINE bool TestGattHogpDiscovery()
{
    static GattServerTable srv;
    static GattClientSession cli;
    srv.Clear();
    srv.SetMtu(128u);

    // Populate Battery Service (0x180F / 0x2A19) + HOGP Service (0x1812 / 0x2A22 / 0x2A4D).
    u16 h = 0u;
    u16 bat_val = 0u;
    u16 bat_cccd = 0u;
    u16 boot_kbd_val = 0u;
    u16 boot_kbd_cccd = 0u;
    u16 report_val = 0u;
    u16 report_cccd = 0u;
    const u8 bat_init[1] = {87u};
    const u8 empty_rep[8] = {};

    if (!srv.AddPrimaryService16(kGattUuidBatteryService, &h))
        return false;
    if (!srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify), kGattUuidBatteryLevel, kGattPermRead,
                                 bat_init, 1u, &h, &bat_val))
        return false;
    if (!srv.AddCccd(&bat_cccd))
        return false;

    if (!srv.AddPrimaryService16(kGattUuidHidService, &h))
        return false;
    if (!srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify), kGattUuidBootKeyboardInput,
                                 kGattPermRead, empty_rep, 8u, &h, &boot_kbd_val))
        return false;
    if (!srv.AddCccd(&boot_kbd_cccd))
        return false;
    if (!srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify), kGattUuidHidReport, kGattPermRead,
                                 empty_rep, 8u, &h, &report_val))
        return false;
    if (!srv.AddCccd(&report_cccd))
        return false;

    constexpr u16 kTestAclHandle = 0x0077u;
    BtHidInit();
    BtHidUnregister(kTestAclHandle);

    cli.Reset(kTestAclHandle);
    GattLoopbackCtx ctx{&srv, &cli};
    cli.SetTxCallback(GattLoopbackClientTx, &ctx);

    if (!cli.StartDiscovery(128u))
    {
        BtHidUnregister(kTestAclHandle);
        return false;
    }

    u8 hid_bat = 0u;
    const bool ok = (cli.State() == GattClientState::Ready) && (cli.Mtu() == 128u) && cli.HasBatteryService() &&
                    cli.HasBatteryLevel() && (cli.BatteryLevel() == 87u) && cli.HasHidService() &&
                    (cli.HidBootKeyboardHandle() == boot_kbd_val) && (cli.HidReportHandle() == report_val) &&
                    cli.HidAutoBound() && (cli.HidBoundHandle() == boot_kbd_val) &&
                    BtHidGetBatteryLevel(kTestAclHandle, &hid_bat) && (hid_bat == 87u);

    // Verify server CCCD was written with Notify=0x0001.
    const GattAttribute* cccd_attr = srv.FindByHandle(boot_kbd_cccd);
    const bool cccd_ok = (cccd_attr != nullptr && cccd_attr->value_len == 2u && cccd_attr->value[0] == 0x01u &&
                          cccd_attr->value[1] == 0x00u);

    BtHidUnregister(kTestAclHandle);
    return ok && cccd_ok;
}

// ---------------------------------------------------------------------------
// 4. A2DP / AVDTP v1.3 Signaling + RTP/SBC Media Ring + CRC-8
// ---------------------------------------------------------------------------
BT_UPPER_NOINLINE bool TestA2dpAvdtpSbc()
{
    static A2dpStreamEndpoint sep;
    const SbcCodecIe caps{kSbcFreqAll, kSbcModeAll, kSbcBlocksAll, kSbcSubbandsAll, kSbcAllocAll, 2u, 53u};
    sep.Init(1u, kA2dpTsepSink, caps);

    u8 cmd[32] = {};
    u32 cmd_len = 0u;
    u8 rsp[32] = {};
    u32 rsp_len = 0u;
    AvdtpSignalHeader sh{};

    // DISCOVER
    AvdtpSignalHeader dh{1u, AvdtpPacketType::Single, AvdtpMessageType::Command, 0u, kAvdtpSigDiscover, nullptr, 0u};
    if (!AvdtpEncodeSignalPacket(dh, nullptr, 0u, cmd, sizeof(cmd), &cmd_len) ||
        !sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len) ||
        !AvdtpDecodeSignalPacket(rsp, rsp_len, &sh) || sh.message_type != AvdtpMessageType::ResponseAccept)
        return false;

    // SET_CONFIGURATION (44.1 kHz, JointStereo, 16 blocks, 8 subbands, Loudness, bitpool 2..53)
    const SbcCodecIe cfg{kSbcFreq44100, kSbcModeJointStereo, kSbcBlocks16, kSbcSubbands8, kSbcAllocLoudness, 2u, 53u};
    const AvdtpSetConfigCmd sc{1u, 2u, true, true, cfg};
    if (!AvdtpEncodeSetConfigurationCmd(2u, sc, cmd, sizeof(cmd), &cmd_len) ||
        !sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len) ||
        sep.State() != A2dpSepState::Configured)
        return false;

    // OPEN -> START
    if (!AvdtpEncodeSeidPacket(3u, AvdtpMessageType::Command, kAvdtpSigOpen, 1u, cmd, sizeof(cmd), &cmd_len) ||
        !sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len) || sep.State() != A2dpSepState::Open)
        return false;
    if (!AvdtpEncodeSeidPacket(4u, AvdtpMessageType::Command, kAvdtpSigStart, 1u, cmd, sizeof(cmd), &cmd_len) ||
        !sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len) || sep.State() != A2dpSepState::Streaming)
        return false;

    // Construct a valid 119-byte SBC frame (44.1 kHz, 16 blocks, JointStereo, Loudness, 8 subbands, bitpool 53).
    u8 sbc_frame[128] = {};
    sbc_frame[0] = kSbcSyncword;
    sbc_frame[1] = static_cast<u8>((2u << 6) | (3u << 4) | (3u << 2) | (0u << 1) | 1u); // 0xBD
    sbc_frame[2] = 53u;
    for (u32 i = 4u; i < 119u; ++i)
        sbc_frame[i] = static_cast<u8>(i * 3u);
    u8 crc = 0u;
    if (!SbcComputeFrameCrc8(sbc_frame, 119u, &crc))
        return false;
    sbc_frame[3] = crc;

    // Wrap in RTP + 1-byte SBC Media Payload Header (1 frame).
    u8 rtp_payload[120] = {};
    if (!SbcEncodeMediaPayloadHeader(false, false, false, 1u, &rtp_payload[0]))
        return false;
    for (u32 i = 0u; i < 119u; ++i)
        rtp_payload[1u + i] = sbc_frame[i];

    u8 rtp_pkt[140] = {};
    u32 rtp_len = 0u;
    RtpHeader rh{};
    rh.version = 2u;
    rh.payload_type = 96u;
    rh.sequence_number = 42u;
    rh.timestamp = 1280u;
    rh.ssrc = 0x11223344u;
    if (!RtpEncodeHeader(rh, rtp_payload, 120u, rtp_pkt, sizeof(rtp_pkt), &rtp_len))
        return false;

    if (sep.HandleMediaPacket(rtp_pkt, rtp_len) != 1u || sep.QueuedFrameCount() != 1u)
        return false;

    static A2dpQueuedSbcFrame popped;
    if (!sep.PopSbcFrame(&popped) || popped.frame_len != 119u || popped.header.sample_rate_hz != 44100u ||
        popped.header.bitrate_bps != 327993u || popped.rtp_seq != 42u)
        return false;

    // SUSPEND -> CLOSE -> FinalizeClose -> Idle.
    if (!AvdtpEncodeSeidPacket(5u, AvdtpMessageType::Command, kAvdtpSigSuspend, 1u, cmd, sizeof(cmd), &cmd_len) ||
        !sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len) || sep.State() != A2dpSepState::Suspended)
        return false;
    if (!AvdtpEncodeSeidPacket(6u, AvdtpMessageType::Command, kAvdtpSigClose, 1u, cmd, sizeof(cmd), &cmd_len) ||
        !sep.HandleSignalingCommand(cmd, cmd_len, rsp, sizeof(rsp), &rsp_len) || sep.State() != A2dpSepState::Closing)
        return false;
    return sep.FinalizeClose() && sep.State() == A2dpSepState::Idle;
}

} // namespace

void BtUpperStackSelfTest()
{
    if (!TestL2capMuxLoopback())
    {
        EmitFail("l2cap-mux-signaling");
        return;
    }
    EmitPass("l2cap-mux-signaling");

    if (!TestRfcommLoopback())
    {
        EmitFail("rfcomm-ts0710-fcs");
        return;
    }
    EmitPass("rfcomm-ts0710-fcs");

    if (!TestGattHogpDiscovery())
    {
        EmitFail("gatt-hogp-discovery");
        return;
    }
    EmitPass("gatt-hogp-discovery");

    if (!TestA2dpAvdtpSbc())
    {
        EmitFail("a2dp-avdtp-sbc");
        return;
    }
    EmitPass("a2dp-avdtp-sbc");

    EmitPass("all");
}

} // namespace duetos::net::bluetooth
