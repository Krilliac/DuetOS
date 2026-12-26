// DuetOS - Bluetooth host stack fuzz harness: what a remote Bluetooth device
// sends once the controller has delivered the packet.
//
// fuzz_bt_hci covers HCI events and the boot-keyboard path of hid.cpp. The
// protocols above it (net/bluetooth/{l2cap,sdp,rfcomm,gatt,smp,a2dp,ssp,
// le_conn,hid_report_desc}.cpp) had no harness, although every one of them
// parses radio bytes, most of them before the peer is authenticated.
//
// Input: byte 0 = protocol (value % 9), byte 1 = options, then records
//   [op][u8 length][payload]     (op bit 7 set: length is u16 LE)
// Each protocol object lives for one input, so a run is a conversation.
//
//   0 L2CAP multiplexer      1 L2CAP ERTM channel     2 SDP client
//   3 RFCOMM multiplexer     4 GATT client + server   5 SMP initiator
//   6 A2DP / AVDTP / RTP     7 LE manager + SSP       8 HID report descriptor
//
// Values a real peer computes from what we sent are filled in by the harness
// when the record asks for it (op bit 6): the SDP transaction id, the RFCOMM
// and ERTM check sequences and the pairing confirm / check values. Without
// that the parsers behind them would never see a byte.
// Every (pointer, length) a decoder returns is read, records are exact-size
// heap copies, so a 1-byte over-read hits the ASan redzone.
// A Secure Connections and a legacy pairing have to complete at startup, or the
// harness stops: without that nothing behind the pairing checks would run.
// Seeds: seeds/gen_bt_host_seeds.py.

#include "fuzz_input.h"

#include "drivers/input/hid_gamepad.h"
#include "net/bluetooth/a2dp.h"
#include "net/bluetooth/gatt.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/hid_report_desc.h"
#include "net/bluetooth/l2cap.h"
#include "net/bluetooth/le_conn.h"
#include "net/bluetooth/rfcomm.h"
#include "net/bluetooth/sdp.h"
#include "net/bluetooth/smp.h"
#include "net/bluetooth/smp_crypto.h"
#include "net/bluetooth/ssp.h"

#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

using Bytes = std::vector<u8>;
constexpr u16 kHandle = 0x0040;
constexpr u32 kMaxRecords = 24;

struct Record
{
    u8 op;
    bool fix;
    Bytes v;
    const u8* p() const { return v.data(); }
    u32 n() const { return static_cast<u32>(v.size()); }
};

bool Next(fuzzin::Cursor& cur, Record* r)
{
    if (cur.n < 2)
        return false;
    const u8 op = cur.U8();
    const usize want = (op & 0x80u) != 0 ? cur.U16() : cur.U8();
    const u8* p = nullptr;
    const usize n = cur.Take(want, &p);
    r->op = static_cast<u8>(op & 0x3Fu);
    r->fix = (op & 0x40u) != 0;
    r->v = Bytes(p, p + n);
    return true;
}

void OnSdu(void*, u16, u16, u16, const u8* sdu, u32 len)
{
    fuzzin::Touch(sdu, len);
}
bool OnL2capTx(void*, u16, const u8* pdu, u32 len)
{
    FUZZ_ASSERT(len >= 4 && len <= kL2capMaxMtu + 4u);
    fuzzin::Touch(pdu, len);
    return true;
}

// Wrap `r` as the L2CAP PDU for `cid`.
Bytes Pdu(u16 cid, const Record& r)
{
    Bytes f = {static_cast<u8>(r.n()), static_cast<u8>(r.n() >> 8), static_cast<u8>(cid), static_cast<u8>(cid >> 8)};
    f.insert(f.end(), r.v.begin(), r.v.end());
    f.shrink_to_fit();
    return f;
}

void FuzzL2cap(u8 opt, fuzzin::Cursor cur)
{
    static L2capMux mux;
    mux.Reset();
    mux.SetTxCallback(&OnL2capTx, nullptr);
    mux.SetLeCreditSegmentationEnabled((opt & 1u) != 0);
    FUZZ_ASSERT(mux.RegisterFixedHandler(kL2capCidAtt, &OnSdu, nullptr));
    FUZZ_ASSERT(mux.RegisterPsmHandler(0x0001, &OnSdu, nullptr));
    FUZZ_ASSERT(mux.RegisterPsmHandler(0x0080, &OnSdu, nullptr));
    u16 cid = 0;
    (void)mux.OpenChannel(kHandle, 0x0001, 672, &cid);
    if ((opt & 2u) != 0)
        (void)mux.OpenLeCreditChannel(kHandle, 0x0080, 512, 64, 8, &cid);
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        const L2capChannel* ch = mux.ChannelCount() != 0 ? mux.ChannelAt((r.op >> 3u) % mux.ChannelCount()) : nullptr;
        switch (r.op & 7u)
        {
        case 0:
            (void)mux.HandleRxPdu(kHandle, r.p(), r.n());
            break;
        case 1:
        {
            const Bytes f = Pdu(kL2capCidSignaling, r);
            (void)mux.HandleRxPdu(kHandle, f.data(), static_cast<u32>(f.size()));
            break;
        }
        case 2:
        {
            const Bytes f = Pdu(kL2capCidLeSignaling, r);
            (void)mux.HandleRxPdu(kHandle, f.data(), static_cast<u32>(f.size()));
            break;
        }
        case 3:
        {
            const Bytes f = Pdu(ch != nullptr ? ch->local_cid : u16(0x40), r);
            (void)mux.HandleRxPdu(ch != nullptr ? ch->acl_handle : kHandle, f.data(), static_cast<u32>(f.size()));
            break;
        }
        case 4:
            if (ch != nullptr && r.n() <= kL2capMaxMtu)
                (void)mux.SendSdu(ch->acl_handle, ch->local_cid, r.p(), static_cast<u16>(r.n()));
            break;
        case 5:
            if (ch != nullptr)
                (void)mux.CloseChannel(ch->acl_handle, ch->local_cid);
            break;
        case 6:
            if (ch != nullptr && r.n() != 0)
                (void)mux.SendFlowControlCredits(ch->acl_handle, ch->local_cid, r.v[0]);
            break;
        default:
            if (r.n() == 0)
                mux.DropAclConnection(kHandle);
            else
                (void)mux.OpenChannel(kHandle, 0x0001, 672, &cid);
            break;
        }
        FUZZ_ASSERT(mux.ChannelCount() <= kL2capMaxDynamicChannels);
    }
}

bool OnRawTx(void*, const u8* p, u32 n)
{
    fuzzin::Touch(p, n);
    return true;
}
void OnRawSdu(void*, const u8* p, u32 n)
{
    FUZZ_ASSERT(n <= kL2capErtmMaxSduBytes);
    fuzzin::Touch(p, n);
}

void FuzzErtm(u8 opt, fuzzin::Cursor cur)
{
    static L2capErtmChannel ch;
    ch.Reset();
    L2capErtmConfig cfg{};
    cfg.local_cid = 0x40;
    cfg.remote_cid = 0x41;
    cfg.tx_window = static_cast<u8>(1u + (opt & 7u));
    cfg.max_transmit = 3;
    cfg.mps = (opt & 0x20u) != 0 ? 64 : kL2capErtmMaxPduPayload;
    cfg.mtu = (opt & 0x40u) != 0 ? 200 : kL2capErtmMaxSduBytes;
    cfg.use_fcs = (opt & 8u) != 0;
    cfg.use_srej = (opt & 0x10u) != 0;
    cfg.auto_ack = true;
    if (!ch.Init(cfg))
        return;
    ch.SetTxCallback(&OnRawTx, nullptr);
    ch.SetSduCallback(&OnRawSdu, nullptr);
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        switch (r.op & 7u)
        {
        case 4:
            if (r.n() <= 0xFFFFu)
                (void)ch.SendSdu(r.p(), static_cast<u16>(r.n()));
            break;
        case 5:
            (void)ch.OnRetransmitTimeout();
            break;
        case 6:
            (void)ch.SetLocalBusy((r.op & 8u) != 0);
            break;
        case 7:
        {
            L2capRfcOption o{};
            (void)L2capDecodeRfcOption(r.p(), r.n(), &o);
            (void)ch.HandleRxPdu(r.p(), r.n());
            break;
        }
        default:
        {
            // [length][our cid][control ...][fcs]
            Record body = r;
            if (cfg.use_fcs)
                body.v.insert(body.v.end(), 2, 0);
            Bytes f = Pdu(cfg.local_cid, body);
            if (cfg.use_fcs && r.fix)
            {
                const u16 fcs = L2capCrc16Fcs(f.data(), static_cast<u32>(f.size() - 2));
                f[f.size() - 2] = static_cast<u8>(fcs);
                f[f.size() - 1] = static_cast<u8>(fcs >> 8);
            }
            (void)ch.HandleRxPdu(f.data(), static_cast<u32>(f.size()));
            break;
        }
        }
        FUZZ_ASSERT(ch.UnackedCount() <= kL2capErtmMaxTxWindow);
    }
}

bool OnSdpTx(void* ctx, const u8* p, u32 n)
{
    FUZZ_ASSERT(n >= 5 && n <= kSdpMaxPdu);
    std::memcpy(ctx, p + 1, 2);
    return true;
}
void OnSdpDone(void*, bool ok, const u8* desc, u32 n)
{
    if (ok)
        fuzzin::Touch(desc, n);
}

void FuzzSdp(u8, fuzzin::Cursor cur)
{
    static SdpClient sdp;
    u8 tid[2] = {};
    sdp.Reset();
    sdp.SetTx(&OnSdpTx, tid);
    sdp.SetComplete(&OnSdpDone, nullptr);
    (void)sdp.StartHidQuery();
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        if ((r.op & 7u) == 7u)
        {
            SdpElement e{};
            if (SdpParseElement(r.p(), r.n(), &e))
            {
                FUZZ_ASSERT(e.header_len <= r.n() && e.data_len <= r.n() - e.header_len);
                fuzzin::Touch(e.data, e.data_len);
                u32 v = 0;
                (void)SdpElementUint(e, &v);
                const u8* d = nullptr;
                u32 dn = 0;
                if (SdpExtractHidReportDescriptor(e, &d, &dn))
                    fuzzin::Touch(d, dn);
            }
            if (SdpFindAttribute(r.p(), r.n(), kSdpAttrHidDescriptorList, &e))
                fuzzin::Touch(e.data, e.data_len);
            continue;
        }
        if ((r.op & 7u) == 6u && sdp.State() != SdpClientState::WaitResponse)
            (void)sdp.StartHidQuery();
        if (r.fix && r.n() >= 3)
            std::memcpy(r.v.data() + 1, tid, 2);
        (void)sdp.HandlePdu(r.p(), r.n());
    }
}

void OnRfcommData(void*, u8, const u8* p, u32 n)
{
    fuzzin::Touch(p, n);
}

void FuzzRfcomm(u8 opt, fuzzin::Cursor cur)
{
    static RfcommMux mux;
    mux.Reset((opt & 1u) != 0);
    mux.SetTxCallback(&OnRawTx, nullptr);
    if ((opt & 2u) != 0)
        mux.SetDataCallback(&OnRfcommData, nullptr);
    if ((opt & 1u) != 0)
        (void)mux.StartMux();
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        const u8 dlci = r.n() != 0 ? static_cast<u8>(r.v[0] >> 2u) : u8(2);
        switch (r.op & 7u)
        {
        case 4:
            (void)mux.OpenDlc(dlci);
            break;
        case 5:
            if (r.n() > 1)
                (void)mux.SendData(dlci, r.p() + 1, static_cast<u16>(r.n() - 1), static_cast<u8>(r.op >> 3u));
            break;
        case 6:
        {
            u8 out[64];
            FUZZ_ASSERT(mux.ReadSessionData(dlci, out, sizeof out) <= sizeof out);
            break;
        }
        case 7:
            (void)mux.CloseDlc(dlci);
            break;
        default:
            // The FCS covers address + control, plus the length octets on
            // everything but UIH (0xEF / 0xFF).
            if (r.fix && r.n() >= 3)
            {
                const bool uih = (r.v[1] & 0xEFu) == 0xEFu;
                const u32 cover = uih ? 2u : (r.v[2] & 1u) != 0 ? 3u : 4u;
                const u8 fcs = RfcommComputeFcs(r.p(), cover <= r.n() ? cover : r.n());
                r.v.push_back(fcs);
                r.v.shrink_to_fit();
            }
            (void)mux.HandleRxFrame(r.p(), r.n());
            break;
        }
    }
}

bool OnAttTx(void*, u16, const u8* p, u32 n)
{
    fuzzin::Touch(p, n);
    return true;
}
void OnGattRead(void*, u16, u8 err, const u8* v, u32 n)
{
    if (err == 0)
        fuzzin::Touch(v, n);
}
void OnGattWrite(void*, u16, u8) {}

void FuzzGatt(u8 opt, fuzzin::Cursor cur)
{
    static GattClientSession cli;
    static GattServerTable srv;
    BtHidInit();
    cli.Reset(kHandle);
    cli.SetTxCallback(&OnAttTx, nullptr);
    (void)cli.StartDiscovery();
    srv.Clear();
    u16 h = 0;
    u16 h2 = 0;
    const u8 val[20] = {1, 2, 3};
    FUZZ_ASSERT(srv.AddPrimaryService16(0x180F, &h));
    FUZZ_ASSERT(srv.AddCharacteristic16(0x1A, 0x2A19, kGattPermRead | kGattPermWrite, val, sizeof val, &h, &h2));
    FUZZ_ASSERT(srv.AddCccd(&h));
    if ((opt & 1u) != 0)
        FUZZ_ASSERT(srv.AddPrimaryService128(val, &h));
    Record r;
    for (u32 i = 0; i < 64 && Next(cur, &r); ++i)
    {
        switch (r.op & 3u)
        {
        case 0:
        case 1:
            (void)cli.HandleAttPdu(r.p(), r.n());
            FUZZ_ASSERT(cli.ServiceCount() <= kGattMaxDiscoveredServices);
            FUZZ_ASSERT(cli.CharCount() <= kGattMaxDiscoveredChars);
            FUZZ_ASSERT(cli.HidReportMapLen() <= kGattMaxLongValue);
            break;
        case 2:
        {
            // Exact-size response buffer: a reply longer than the MTU it was
            // given is an overflow of the caller's frame.
            const std::unique_ptr<u8[]> rsp(new u8[srv.Mtu()]);
            u32 n = 0;
            if (srv.HandleAttRequest(r.p(), r.n(), rsp.get(), srv.Mtu(), &n))
                FUZZ_ASSERT(n <= srv.Mtu());
            break;
        }
        default:
            if ((r.op & 4u) != 0)
                (void)cli.ReadCharacteristic(static_cast<u16>(r.op >> 3u), &OnGattRead, nullptr);
            else if (r.n() <= 0xFFFFu)
                (void)cli.WriteCharacteristic(1, r.p(), static_cast<u16>(r.n()), (r.op & 8u) != 0, &OnGattWrite,
                                              nullptr);
            break;
        }
    }
    BtHidUnregister(kHandle);
}

// The peer's half of a pairing. Its private key is 1, so its public key is
// the curve's base point and the shared secret is our public x coordinate:
// the harness needs no curve arithmetic of its own. Its random is all 0x55.
struct SmpPeer
{
    u8 preq[7];
    u8 pres[7];
    u8 our_x[32];
    u8 our_random[16];
    bool sc;
    bool passkey_used;
    u32 passkey;
    u32 round;
    bool enc;
};
constexpr u8 kPeerRandom[16] = {0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
                                0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55};
constexpr u8 kBaseX[32] = {0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6,
                           0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb,
                           0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96};
constexpr SmpAddress kSmpUs{kBdAddrPublic, {1, 2, 3, 4, 5, 6}};
SmpAddress g_smp_them{kBdAddrPublic, {6, 5, 4, 3, 2, 0xC1}};

bool OnSmpTx(void* ctx, u16, const u8* p, u32 n)
{
    auto& peer = *static_cast<SmpPeer*>(ctx);
    if (n == 7 && p[0] == kSmpPairingRequest)
        std::memcpy(peer.preq, p, 7);
    if (n == 65 && p[0] == kSmpPairingPublicKey)
    {
        peer.sc = true;
        SmpReverse(peer.our_x, p + 1, 32);
    }
    if (n == 17 && p[0] == kSmpPairingRandom)
    {
        SmpReverse(peer.our_random, p + 1, 16);
        ++peer.round;
    }
    return true;
}
bool OnSmpEncrypt(void* ctx, u16, const u8*, u16, const u8*)
{
    static_cast<SmpPeer*>(ctx)->enc = true;
    return true;
}
void PasskeyBytes(const SmpPeer& peer, u8 out[16])
{
    std::memset(out, 0, 16);
    for (u32 i = 0; i < 4 && peer.passkey_used; ++i)
        out[12 + i] = static_cast<u8>(peer.passkey >> (24u - 8u * i));
}

// Confirm, random or DHKey check as an honest peer would compute it.
void HonestSmpValue(const SmpPeer& peer, u8 code, u8 wire[16])
{
    u8 v[16];
    std::memcpy(v, kPeerRandom, 16);
    if (code == kSmpPairingConfirm && peer.sc)
    {
        const u8 z = peer.passkey_used ? static_cast<u8>(0x80u | ((peer.passkey >> (peer.round & 31u)) & 1u)) : u8(0);
        SmpF4(kBaseX, peer.our_x, kPeerRandom, z, v);
    }
    else if (code == kSmpPairingConfirm)
    {
        u8 tk[16], preq[7], pres[7], ia[6], ra[6];
        PasskeyBytes(peer, tk);
        SmpReverse(preq, peer.preq, 7);
        SmpReverse(pres, peer.pres, 7);
        SmpReverse(ia, kSmpUs.addr, 6);
        SmpReverse(ra, g_smp_them.addr, 6);
        SmpC1(tk, kPeerRandom, preq, pres, kSmpUs.type, g_smp_them.type, ia, ra, v);
    }
    else if (code == kSmpPairingDhKeyCheck)
    {
        u8 a[7] = {kSmpUs.type}, b[7] = {g_smp_them.type};
        SmpReverse(a + 1, kSmpUs.addr, 6);
        SmpReverse(b + 1, g_smp_them.addr, 6);
        u8 mackey[16], ltk[16], r[16];
        SmpF5(peer.our_x, peer.our_random, kPeerRandom, a, b, mackey, ltk);
        PasskeyBytes(peer, r);
        const u8 iocap[3] = {peer.pres[3], peer.pres[2], peer.pres[1]};
        SmpF6(mackey, kPeerRandom, peer.our_random, r, iocap, b, a, v);
    }
    SmpReverse(wire, v, 16);
}
void SmpRandom(void*, u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        b[i] = static_cast<u8>(0x31u + i);
}
void OnSmpNumber(void*, u16, u32 v)
{
    FUZZ_ASSERT(v <= 999999u);
}
void OnSmpShowPasskey(void* ctx, u16, u32 v)
{
    FUZZ_ASSERT(v <= 999999u);
    static_cast<SmpPeer*>(ctx)->passkey = v;
    static_cast<SmpPeer*>(ctx)->passkey_used = true;
}
void OnSmpAskPasskey(void* ctx, u16)
{
    static_cast<SmpPeer*>(ctx)->passkey = 271828;
    static_cast<SmpPeer*>(ctx)->passkey_used = true;
}
void OnSmpApprove(void*, u16) {}
u32 g_paired = 0; // pairings that completed, over all inputs
void OnSmpDone(void*, u16, u8 reason, const SmpBond* b)
{
    g_paired += reason == 0;
    if (b != nullptr)
        fuzzin::Touch(b, sizeof *b);
}

// op & 7: 0..3 PDU from the peer (fix: honest value for confirm, random and
// DHKey check), 4 honest confirm + random rounds [count], 5 encryption
// changed [status], 6 user confirms (bit 3: refuses) or, with bit 4, pairs again
// (bit 3: re-pairing allowed), 7 user types the passkey.
void FuzzSmp(u8 opt, fuzzin::Cursor cur)
{
    static SmpSession s;
    static SmpBondStore store;
    SmpPeer peer{};
    SmpHost host{};
    host.ctx = &peer;
    host.send_pdu = &OnSmpTx;
    host.start_encryption = &OnSmpEncrypt;
    host.random = &SmpRandom;
    host.numeric_comparison = &OnSmpNumber;
    host.display_passkey = &OnSmpShowPasskey;
    host.request_passkey = &OnSmpAskPasskey;
    host.approve_just_works = &OnSmpApprove;
    host.complete = &OnSmpDone;
    g_smp_them.type = static_cast<u8>(opt & 1u);
    SmpPolicy pol = SmpDefaultPolicy();
    pol.allow_legacy = true;
    pol.min_key_size = 7;
    pol.io_capability = static_cast<u8>((opt >> 1u) % 5u);
    store.Clear();
    s = SmpSession{};
    s.Init(kHandle, kSmpUs, g_smp_them, pol, &host, &store);
    (void)s.StartPairing();
    const auto deliver = [&](const u8* p, u32 n)
    {
        (void)s.HandlePdu(p, n);
        if (peer.enc)
        {
            peer.enc = false;
            s.OnEncryptionChanged(0, true);
        }
    };
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        switch (r.op & 7u)
        {
        case 4:
            for (u32 k = 0; k < (r.n() != 0 ? r.v[0] % 21u : 1u); ++k)
            {
                for (const u8 code : {kSmpPairingConfirm, kSmpPairingRandom})
                {
                    u8 pdu[17] = {code};
                    HonestSmpValue(peer, code, pdu + 1);
                    deliver(pdu, sizeof pdu);
                }
            }
            break;
        case 5:
            s.OnEncryptionChanged(r.n() != 0 ? r.v[0] : u8(0), true);
            break;
        case 6:
            if ((r.op & 0x10u) != 0)
            {
                // The same peer pairs again: the stored bond may only be
                // replaced by policy and by an equal or stronger one.
                store.SetAllowRepair((r.op & 8u) != 0);
                peer = SmpPeer{};
                (void)s.StartPairing();
                break;
            }
            (void)s.UserConfirm((r.op & 8u) == 0);
            break;
        case 7:
            (void)s.UserPasskey(peer.passkey);
            break;
        default:
            if (r.n() == 7 && r.v[0] == kSmpPairingResponse)
                std::memcpy(peer.pres, r.p(), 7);
            if (r.fix && r.n() == 17)
                HonestSmpValue(peer, r.v[0], r.v.data() + 1);
            deliver(r.p(), r.n());
            break;
        }
    }
    s.Tick(1);
    s.Tick(kSmpTimeoutMs + 2u);
    FUZZ_ASSERT(store.Count() <= kSmpMaxBonds);
    if (const SmpBond* bond = store.Find(g_smp_them))
        fuzzin::Touch(bond, sizeof *bond);
}

// Put the right CRC-8 into every SBC frame of an unfragmented media packet.
void FixSbcCrcs(Bytes* v)
{
    u32 off = 13; // RTP header + payload header
    SbcFrameHeader h{};
    while (off + 4 <= v->size() && SbcParseFrameHeader(v->data() + off, static_cast<u32>(v->size() - off), false, &h))
    {
        u8 crc = 0;
        if (h.frame_bytes == 0 || h.frame_bytes > v->size() - off ||
            !SbcComputeFrameCrc8(v->data() + off, h.frame_bytes, &crc))
            return;
        (*v)[off + 3] = crc;
        off += h.frame_bytes;
    }
}

void FuzzA2dp(u8 opt, fuzzin::Cursor cur)
{
    static A2dpStreamEndpoint ep;
    ep = A2dpStreamEndpoint{};
    const SbcCodecIe sbc{0xF0, 0x0F, 0xF0, 0x0C, 0x03, 2, 53}; // every bit, in wire position
    ep.Init(1, kA2dpTsepSink, sbc);
    if ((opt & 1u) != 0)
    {
        AacCodecIe aac{};
        aac.object_type_mask = 0x80;
        aac.sample_rate_mask = 0x0180;
        aac.channels_mask = kAacChannelsAll;
        aac.vbr = true;
        ep.SetAacCapabilities(aac);
    }
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        switch (r.op & 7u)
        {
        case 0:
        case 1:
        {
            u8 rsp[128];
            u32 n = 0;
            if (ep.HandleSignalingCommand(r.p(), r.n(), rsp, sizeof rsp, &n))
                FUZZ_ASSERT(n <= sizeof rsp);
            break;
        }
        case 2:
        case 3:
        {
            if (r.fix)
                FixSbcCrcs(&r.v);
            (void)ep.HandleMediaPacket(r.p(), r.n());
            FUZZ_ASSERT(ep.QueuedFrameCount() <= kA2dpMaxQueuedFrames);
            A2dpQueuedSbcFrame f;
            while ((r.op & 8u) != 0 && ep.PopSbcFrame(&f))
                FUZZ_ASSERT(f.frame_len <= sizeof f.bytes);
            break;
        }
        case 4:
        {
            RtpHeader h{};
            if (RtpDecodePacket(r.p(), r.n(), &h))
            {
                fuzzin::Touch(h.payload, h.payload_len);
                SbcMediaPayloadHeader m{};
                if (SbcDecodeMediaPayloadHeader(h.payload, h.payload_len, &m))
                    fuzzin::Touch(m.data, m.data_len);
            }
            SbcFrameHeader s{};
            (void)SbcParseFrameHeader(r.p(), r.n(), r.fix, &s);
            break;
        }
        case 5:
        {
            AvdtpSeidInfo seps[4];
            u32 count = 0;
            if (AvdtpDecodeDiscoverRsp(r.p(), r.n(), seps, 4, &count))
                FUZZ_ASSERT(count <= 4);
            AvdtpCapabilities caps{};
            (void)AvdtpDecodeCapabilities(r.p(), r.n(), &caps);
            bool mt = false;
            bool has = false;
            SbcCodecIe ie{};
            (void)AvdtpDecodeSbcCapabilities(r.p(), r.n(), &mt, &has, &ie);
            break;
        }
        case 6:
        {
            AvdtpSetConfigCmd c1{};
            (void)AvdtpDecodeSetConfigurationCmd(r.p(), r.n(), &c1);
            AvdtpFullSetConfigCmd c2{};
            (void)AvdtpDecodeFullSetConfigurationCmd(r.p(), r.n(), &c2);
            AvdtpReconfigureCmd c3{};
            (void)AvdtpDecodeReconfigureCmd(r.p(), r.n(), &c3);
            u8 a = 0;
            u8 b = 0;
            u16 d = 0;
            (void)AvdtpDecodeReject(r.p(), r.n(), r.fix, &a, &b);
            (void)AvdtpDecodeDelayReportCmd(r.p(), r.n(), &a, &d);
            break;
        }
        default:
            (void)ep.FinalizeClose();
            break;
        }
    }
}

bool OnHciCmd(void*, const u8* c, u32 n)
{
    FUZZ_ASSERT(n >= 3 && c[2] == n - 3u);
    fuzzin::Touch(c, n);
    return true;
}
void OnSspConfirm(void*, const u8*, u16, u32) {}
void OnSspPasskey(void*, const u8*, u32) {}
void OnSspAsk(void*, const u8*) {}
void OnSspOutcome(void*, const u8*, u16, SspOutcome, u8) {}
void OnSspApprove(void*, const u8*, u16) {}

void FuzzManagers(u8 opt, fuzzin::Cursor cur)
{
    static LeConnManager le;
    static SspManager ssp;
    le.Reset();
    le.SetCommandSink(&OnHciCmd, nullptr);
    (void)le.StartScan(true, 0x60, 0x30, true);
    ssp = SspManager{};
    SspPolicy pol = SspDefaultPolicy();
    pol.require_mitm = (opt & 1u) != 0;
    ssp.Init(SspHost{nullptr, &OnHciCmd, &OnSspConfirm, &OnSspPasskey, &OnSspAsk, &OnSspOutcome, &OnSspApprove}, pol);
    const u8 addr[6] = {1, 2, 3, 4, 5, 6};
    ssp.OnClassicConnected(kHandle, addr);
    Record r;
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        switch (r.op & 7u)
        {
        case 4:
        {
            LeAdvData ad{};
            (void)LeParseAdvData(r.p(), r.n(), &ad);
            FUZZ_ASSERT(ad.name_len <= kLeMaxNameBytes && ad.uuid16_count <= kLeMaxUuid16);
            break;
        }
        case 5:
            if (le.ScanResultCount() != 0)
                (void)le.Connect(le.ScanResultAt(0)->addr, LeDefaultConnParams());
            break;
        case 6:
            (void)ssp.UserConfirm(addr, (r.op & 8u) == 0);
            (void)ssp.UserPasskey(addr, true, 123456);
            break;
        case 7:
            (void)ssp.Authenticate(kHandle);
            break;
        default:
            if (r.fix && r.n() >= 2)
                r.v[1] = static_cast<u8>(r.n() - 2);
            (void)le.HandleEvent(r.p(), r.n());
            (void)ssp.HandleEvent(r.p(), r.n());
            break;
        }
    }
}

void FuzzHidDescriptor(u8, fuzzin::Cursor cur)
{
    static HidReportMap map;
    Record r;
    if (!Next(cur, &r))
        return;
    const bool ok = HidParseReportDescriptor(r.p(), r.n(), &map);
    FUZZ_ASSERT(map.field_count <= kHidMaxFields && map.report_count <= kHidMaxReports && map.app_count <= kHidMaxApps);
    if (!ok)
        return;
    drivers::input::HidGamepadLayout pad{};
    (void)HidBuildGamepadLayout(map, &pad);
    for (u32 i = 0; i < kMaxRecords && Next(cur, &r); ++i)
    {
        const u8 id = map.report_count != 0 ? map.reports[r.op % map.report_count].report_id : u8(0);
        u8 boot[8];
        bool over = false;
        (void)HidDecodeKeyboardInput(map, id, r.p(), r.n(), boot, &over);
        HidMouseInput m{};
        (void)HidDecodeMouseInput(map, id, r.p(), r.n(), &m);
        HidpTransaction t{};
        if (HidpDecodeTransaction(r.p(), r.n(), &t))
            fuzzin::Touch(t.payload, t.payload_len);
        HidpGetReportCmd g{};
        (void)HidpDecodeGetReport(r.p(), r.n(), r.fix, &g);
        BtHidNkroReport nk{};
        (void)BtHidDecodeNkroKeyboardReport(r.p(), r.n(), r.fix, &nk);
        BtHidMouseReport mr{};
        (void)BtHidDecodeHighDpiMouseReport(r.p(), r.n(), r.fix, &mr);
        BtHidGamepadReport gr{};
        (void)BtHidDecodeGamepadReport(r.p(), r.n(), r.fix, &gr);
    }
}

void CheckGoodPairings()
{
    // The base point's y coordinate, little endian as on the wire.
    constexpr u8 kBaseYWire[32] = {0xf5, 0x51, 0xbf, 0x37, 0x68, 0x40, 0xb6, 0xcb, 0xce, 0x5e, 0x31,
                                   0x6b, 0x57, 0x33, 0xce, 0x2b, 0x16, 0x9e, 0x0f, 0x7c, 0x4a, 0xeb,
                                   0xe7, 0x8e, 0x9b, 0x7f, 0x1a, 0xfe, 0xe2, 0x42, 0xe3, 0x4f};
    constexpr u8 kFix = 0x40;
    const auto record = [](Bytes* to, u8 op, const Bytes& v)
    {
        to->push_back(op);
        to->push_back(static_cast<u8>(v.size()));
        to->insert(to->end(), v.begin(), v.end());
    };
    const auto value = [](u8 code)
    {
        Bytes v(17);
        v[0] = code;
        return v;
    };
    // Just Works, our capability DisplayYesNo (options 2), the peer has none.
    Bytes sc{5, 2};
    record(&sc, 0, {kSmpPairingResponse, 3, 0, 9, 16, 0, 0}); // Secure Connections, no keys to distribute
    record(&sc, 6, {});                                       // the user agrees
    Bytes key(65);
    key[0] = kSmpPairingPublicKey;
    SmpReverse(key.data() + 1, kBaseX, 32);
    std::memcpy(key.data() + 33, kBaseYWire, 32);
    record(&sc, 0, key);
    record(&sc, 4, {1}); // confirm and random
    record(&sc, kFix, value(kSmpPairingDhKeyCheck));

    Bytes legacy{5, 2};
    record(&legacy, 0, {kSmpPairingResponse, 3, 0, 1, 16, 0, 0});
    record(&legacy, 6, {});
    record(&legacy, 4, {1});
    for (const Bytes& input : {sc, legacy})
    {
        g_paired = 0;
        LLVMFuzzerTestOneInput(input.data(), input.size());
        FUZZ_ASSERT(g_paired == 1);
    }
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    CheckGoodPairings();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 4096)
        return 0;
    const u8 opt = data[1];
    const fuzzin::Cursor cur{data + 2, size - 2};
    switch (data[0] % 9u)
    {
    case 0:
        FuzzL2cap(opt, cur);
        break;
    case 1:
        FuzzErtm(opt, cur);
        break;
    case 2:
        FuzzSdp(opt, cur);
        break;
    case 3:
        FuzzRfcomm(opt, cur);
        break;
    case 4:
        FuzzGatt(opt, cur);
        break;
    case 5:
        FuzzSmp(opt, cur);
        break;
    case 6:
        FuzzA2dp(opt, cur);
        break;
    case 7:
        FuzzManagers(opt, cur);
        break;
    default:
        FuzzHidDescriptor(opt, cur);
        break;
    }
    return 0;
}
