// tests/host/test_bt_smp.cpp
//
// End-to-end tests for the SMP initiator in kernel/net/bluetooth/smp.{h,cpp}
// against a responder simulated here from the spec toolbox functions:
//   - LE Secure Connections Just Works, Numeric Comparison (accept/reject),
//     Passkey Entry (initiator displays), key distribution (IRK + identity
//     address + CSRK), bonding, bonded re-encryption, RPA resolution.
//   - Legacy pairing refused by default; legacy Just Works when allowed.
//   - Hostile responder: tampered confirm, tampered DHKey check, debug
//     public key, off-curve key, reflected key, short key size, wrong PDU
//     lengths, unexpected PDUs, out-of-order key distribution, timeout.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/bluetooth/smp.h"

#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net::bluetooth;

// Fail the expectation and leave the current void test function.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_TRUE(cond);                                                                                             \
        if (!(cond))                                                                                                   \
            return;                                                                                                    \
    } while (0)

namespace
{

using Pdu = std::vector<u8>;

struct World;

// ---------------------------------------------------------------------------
// Simulated responder (peripheral)
// ---------------------------------------------------------------------------

struct Responder
{
    // Configuration
    u8 io = kSmpIoNoInputNoOutput;
    u8 auth = kSmpAuthBonding | kSmpAuthSc;
    u8 max_key = 16;
    u8 resp_dist = kSmpDistIdKey | kSmpDistSignKey;
    bool legacy = false;
    bool use_debug_key = false;
    bool tamper_confirm = false;
    bool tamper_dhcheck = false;
    bool off_curve_key = false;
    bool reflect_key = false;
    bool keys_out_of_order = false;

    // State
    u8 preq[7] = {};
    u8 pres[7] = {};
    u8 priv[32] = {};
    P256PublicKey pk{};
    P256PublicKey peer_pk{};
    u8 dhkey[32] = {};
    u8 na[16] = {};
    u8 nb[16] = {};
    u8 peer_confirm[16] = {};
    u8 ltk[16] = {}; // spec order
    u32 passkey = 0;
    u32 round = 0;
    u8 tk[16] = {};
    u8 srand[16] = {};
    u8 legacy_ltk[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                         0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x01};
    u8 irk[16] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    u8 csrk[16] = {0xA5, 0xA5, 0xA5, 0xA5, 0x5A, 0x5A, 0x5A, 0x5A, 0xC3, 0xC3, 0xC3, 0xC3, 0x3C, 0x3C, 0x3C, 0x3C};
    SmpAddress identity{kBdAddrPublic, {0x01, 0x02, 0x03, 0x04, 0x05, 0x06}};
    bool failed_rx = false;
    u8 failed_reason = 0;
};

struct World
{
    SmpSession session;
    SmpBondStore store;
    SmpHost host{};
    Responder r;
    SmpAddress central{kBdAddrPublic, {0xCE, 0xBF, 0x37, 0x37, 0x12, 0x56}};
    SmpAddress peripheral{kBdAddrPublic, {0xC1, 0xCF, 0x2D, 0x70, 0x13, 0xA7}};
    std::vector<Pdu> to_resp;
    std::vector<Pdu> to_init;
    u32 rng = 1;
    bool enc_started = false;
    u8 enc_ltk[16] = {};
    u16 enc_ediv = 0xFFFF;
    u32 nc_value = 0xFFFFFFFFu;
    u32 shown_passkey = 0xFFFFFFFFu;
    bool passkey_requested = false;
    int completions = 0;
    u8 complete_status = 0xFF;
    // Just Works approval: asked count, and whether Pump answers yes.
    int jw_asked = 0;
    bool auto_approve_jw = true;
    bool complete_had_bond = false;
    bool complete_bond_approved = false;
    bool complete_bond_authenticated = false;
};

World* g_w = nullptr;

void Rand(u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        g_w->rng = g_w->rng * 1103515245u + 12345u;
        b[i] = static_cast<u8>(g_w->rng >> 16);
    }
}

bool HostSend(void*, u16, const u8* pdu, u32 len)
{
    g_w->to_resp.emplace_back(pdu, pdu + len);
    return true;
}

bool HostEncrypt(void*, u16, const u8 ltk[16], u16 ediv, const u8*)
{
    g_w->enc_started = true;
    std::memcpy(g_w->enc_ltk, ltk, 16);
    g_w->enc_ediv = ediv;
    return true;
}

void HostRandom(void*, u8* buf, u32 len)
{
    Rand(buf, len);
}

void HostNc(void*, u16, u32 v)
{
    g_w->nc_value = v;
}

void HostShowPasskey(void*, u16, u32 p)
{
    g_w->shown_passkey = p;
    g_w->r.passkey = p; // the "user" types it on the peripheral
}

void HostRequestPasskey(void*, u16)
{
    g_w->passkey_requested = true;
}

void HostComplete(void*, u16, u8 status, const SmpBond* bond)
{
    ++g_w->completions;
    g_w->complete_status = status;
    g_w->complete_had_bond = bond != nullptr;
    g_w->complete_bond_approved = bond != nullptr && bond->user_approved;
    g_w->complete_bond_authenticated = bond != nullptr && bond->authenticated;
}

void AddrSpec(const SmpAddress& a, u8 out[7])
{
    out[0] = a.type;
    SmpReverse(out + 1, a.addr, 6);
}

void Emit(const u8* p, u32 n)
{
    g_w->to_init.emplace_back(p, p + n);
}

void EmitValue(u8 code, const u8 spec[16])
{
    u8 p[17];
    p[0] = code;
    SmpReverse(p + 1, spec, 16);
    Emit(p, 17);
}

u8 RoundBit(const Responder& r)
{
    return static_cast<u8>(0x80u | ((r.passkey >> r.round) & 1u));
}

bool IsPasskey(const Responder& r)
{
    return r.passkey != 0u || g_w->shown_passkey != 0xFFFFFFFFu;
}

void ResponderSendKeys()
{
    Responder& r = g_w->r;
    if (r.legacy)
    {
        u8 enc[17];
        enc[0] = kSmpEncryptionInformation;
        std::memcpy(enc + 1, r.legacy_ltk, 16);
        u8 cid[11] = {kSmpCentralIdentification, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8};
        if (r.keys_out_of_order)
        {
            Emit(cid, sizeof(cid));
            Emit(enc, sizeof(enc));
        }
        else
        {
            Emit(enc, sizeof(enc));
            Emit(cid, sizeof(cid));
        }
    }
    if ((r.resp_dist & kSmpDistIdKey) != 0u)
    {
        u8 idi[17];
        idi[0] = kSmpIdentityInformation;
        std::memcpy(idi + 1, r.irk, 16);
        u8 ida[8];
        ida[0] = kSmpIdentityAddressInformation;
        ida[1] = r.identity.type;
        std::memcpy(ida + 2, r.identity.addr, 6);
        if (r.keys_out_of_order && !r.legacy)
        {
            Emit(ida, sizeof(ida));
            Emit(idi, sizeof(idi));
        }
        else
        {
            Emit(idi, sizeof(idi));
            Emit(ida, sizeof(ida));
        }
    }
    if ((r.resp_dist & kSmpDistSignKey) != 0u)
    {
        u8 si[17];
        si[0] = kSmpSigningInformation;
        std::memcpy(si + 1, r.csrk, 16);
        Emit(si, sizeof(si));
    }
}

void ResponderHandle(const Pdu& p)
{
    Responder& r = g_w->r;
    const u8 code = p[0];
    u8 a[7], b[7];
    AddrSpec(g_w->central, a);
    AddrSpec(g_w->peripheral, b);
    switch (code)
    {
    case kSmpPairingRequest:
    {
        std::memcpy(r.preq, p.data(), 7);
        r.pres[0] = kSmpPairingResponse;
        r.pres[1] = r.io;
        r.pres[2] = 0;
        r.pres[3] = r.legacy ? static_cast<u8>(r.auth & ~kSmpAuthSc) : r.auth;
        r.pres[4] = r.max_key;
        r.pres[5] = 0;
        r.pres[6] = static_cast<u8>(r.resp_dist & p[6]);
        if (r.legacy)
            r.pres[6] = static_cast<u8>(r.pres[6] | (kSmpDistEncKey & p[6]));
        Emit(r.pres, 7);
        break;
    }
    case kSmpPairingPublicKey:
    {
        SmpReverse(r.peer_pk.x, p.data() + 1, 32);
        SmpReverse(r.peer_pk.y, p.data() + 33, 32);
        if (r.use_debug_key)
        {
            const char* d = "3f49f6d4a3c55f3874c9b3e3d2103f504aff607beb40b7995899b8a6cd3c1abd";
            for (u32 i = 0; i < 32; ++i)
            {
                auto nib = [](char c) -> u8 { return static_cast<u8>((c >= 'a') ? (c - 'a' + 10) : (c - '0')); };
                r.priv[i] = static_cast<u8>((nib(d[2 * i]) << 4) | nib(d[2 * i + 1]));
            }
        }
        else
        {
            do
            {
                Rand(r.priv, 32);
            } while (!P256PrivateKeyValid(r.priv));
        }
        P256DerivePublicKey(r.priv, &r.pk);
        P256PublicKey send = r.pk;
        if (r.off_curve_key)
            send.y[31] ^= 0x01;
        if (r.reflect_key)
            send = r.peer_pk;
        u8 out[65];
        out[0] = kSmpPairingPublicKey;
        SmpReverse(out + 1, send.x, 32);
        SmpReverse(out + 33, send.y, 32);
        Emit(out, 65);
        P256Ecdh(r.priv, r.peer_pk, r.dhkey);
        if (!IsPasskey(r))
        {
            Rand(r.nb, 16);
            u8 cb[16];
            SmpF4(r.pk.x, r.peer_pk.x, r.nb, 0, cb);
            if (r.tamper_confirm)
                cb[0] ^= 0x01;
            EmitValue(kSmpPairingConfirm, cb);
        }
        break;
    }
    case kSmpPairingConfirm:
    {
        SmpReverse(r.peer_confirm, p.data() + 1, 16);
        if (r.legacy)
        {
            Rand(r.srand, 16);
            u8 preq_s[7], pres_s[7], ia[6], ra[6], c[16];
            SmpReverse(preq_s, r.preq, 7);
            SmpReverse(pres_s, r.pres, 7);
            SmpReverse(ia, g_w->central.addr, 6);
            SmpReverse(ra, g_w->peripheral.addr, 6);
            SmpC1(r.tk, r.srand, preq_s, pres_s, g_w->central.type, g_w->peripheral.type, ia, ra, c);
            EmitValue(kSmpPairingConfirm, c);
        }
        else
        {
            // Passkey round i: commit Cbi.
            Rand(r.nb, 16);
            u8 cb[16];
            SmpF4(r.pk.x, r.peer_pk.x, r.nb, RoundBit(r), cb);
            if (r.tamper_confirm && r.round == 7)
                cb[3] ^= 0x40;
            EmitValue(kSmpPairingConfirm, cb);
        }
        break;
    }
    case kSmpPairingRandom:
    {
        SmpReverse(r.na, p.data() + 1, 16);
        if (r.legacy)
        {
            u8 preq_s[7], pres_s[7], ia[6], ra[6], c[16];
            SmpReverse(preq_s, r.preq, 7);
            SmpReverse(pres_s, r.pres, 7);
            SmpReverse(ia, g_w->central.addr, 6);
            SmpReverse(ra, g_w->peripheral.addr, 6);
            SmpC1(r.tk, r.na, preq_s, pres_s, g_w->central.type, g_w->peripheral.type, ia, ra, c);
            EXPECT_TRUE(SmpEqual16(c, r.peer_confirm));
            EmitValue(kSmpPairingRandom, r.srand);
            u8 stk[16];
            SmpS1(r.tk, r.srand, r.na, stk);
            std::memcpy(r.ltk, stk, 16);
            break;
        }
        if (IsPasskey(r))
        {
            u8 ca[16];
            SmpF4(r.peer_pk.x, r.pk.x, r.na, RoundBit(r), ca);
            EXPECT_TRUE(SmpEqual16(ca, r.peer_confirm));
            ++r.round;
        }
        EmitValue(kSmpPairingRandom, r.nb);
        break;
    }
    case kSmpPairingDhKeyCheck:
    {
        u8 mackey[16];
        SmpF5(r.dhkey, r.na, r.nb, a, b, mackey, r.ltk);
        u8 rv[16] = {};
        if (IsPasskey(r))
        {
            rv[12] = static_cast<u8>(r.passkey >> 24);
            rv[13] = static_cast<u8>(r.passkey >> 16);
            rv[14] = static_cast<u8>(r.passkey >> 8);
            rv[15] = static_cast<u8>(r.passkey);
        }
        const u8 ioa[3] = {r.preq[3], r.preq[2], r.preq[1]};
        const u8 iob[3] = {r.pres[3], r.pres[2], r.pres[1]};
        u8 ea[16], ea_rx[16];
        SmpF6(mackey, r.na, r.nb, rv, ioa, a, b, ea);
        SmpReverse(ea_rx, p.data() + 1, 16);
        EXPECT_TRUE(SmpEqual16(ea, ea_rx));
        u8 eb[16];
        SmpF6(mackey, r.nb, r.na, rv, iob, b, a, eb);
        if (r.tamper_dhcheck)
            eb[15] ^= 0x01;
        EmitValue(kSmpPairingDhKeyCheck, eb);
        break;
    }
    case kSmpPairingFailed:
        r.failed_rx = true;
        r.failed_reason = p[1];
        break;
    default:
        break;
    }
}

// Pump PDUs both ways until quiet. Encryption is "completed" by the
// controller as soon as the session asks for it.
void Pump(World& w)
{
    for (int guard = 0; guard < 400; ++guard)
    {
        bool progress = false;
        while (!w.to_resp.empty())
        {
            Pdu p = w.to_resp.front();
            w.to_resp.erase(w.to_resp.begin());
            ResponderHandle(p);
            progress = true;
        }
        while (!w.to_init.empty())
        {
            Pdu p = w.to_init.front();
            w.to_init.erase(w.to_init.begin());
            w.session.HandlePdu(p.data(), static_cast<u32>(p.size()));
            progress = true;
        }
        if (w.session.State() == SmpState::WaitJustWorksApproval && w.auto_approve_jw)
        {
            EXPECT_TRUE(w.session.UserConfirm(true));
            progress = true;
        }
        if (w.enc_started && w.session.State() == SmpState::WaitEncryption)
        {
            w.session.OnEncryptionChanged(0, true);
            if (w.session.State() == SmpState::KeyDistribution)
                ResponderSendKeys();
            progress = true;
        }
        if (!progress)
            return;
    }
}

void HostApproveJw(void*, u16)
{
    ++g_w->jw_asked;
}

void Setup(World& w, const SmpPolicy& pol)
{
    g_w = &w;
    w.host.ctx = nullptr;
    w.host.send_pdu = HostSend;
    w.host.start_encryption = HostEncrypt;
    w.host.random = HostRandom;
    w.host.numeric_comparison = HostNc;
    w.host.display_passkey = HostShowPasskey;
    w.host.request_passkey = HostRequestPasskey;
    w.host.approve_just_works = HostApproveJw;
    w.host.complete = HostComplete;
    w.store.Clear();
    w.session.Init(0x0040, w.central, w.peripheral, pol, &w.host, &w.store);
}

World* NewWorld()
{
    static World* w = nullptr;
    delete w;
    w = new World();
    return w;
}

void TestScJustWorks()
{
    World& w = *NewWorld();
    Setup(w, SmpDefaultPolicy());
    w.session.Tick(1000);
    EXPECT_TRUE(w.session.StartPairing());
    Pump(w);
    EXPECT_TRUE(w.session.State() == SmpState::Paired);
    EXPECT_TRUE(w.session.Method() == SmpMethod::JustWorks);
    EXPECT_TRUE(w.session.SecureConnections());
    EXPECT_EQ(w.complete_status, 0);
    EXPECT_EQ(w.completions, 1);
    // HCI LTK (LSB first) equals the responder's f5 LTK reversed.
    u8 ltk_hci[16];
    SmpReverse(ltk_hci, w.r.ltk, 16);
    EXPECT_EQ(std::memcmp(ltk_hci, w.enc_ltk, 16), 0);
    EXPECT_EQ(w.enc_ediv, 0);
    // Bond stored with identity + CSRK, unauthenticated (Just Works).
    EXPECT_EQ(w.store.Count(), 1u);
    const SmpBond* b = w.store.Find(w.peripheral);
    EXPECT_TRUE(b != nullptr);
    if (b != nullptr)
    {
        EXPECT_TRUE(b->has_ltk && b->has_identity && b->has_csrk);
        EXPECT_FALSE(b->authenticated);
        EXPECT_TRUE(b->secure_connections);
        EXPECT_EQ(b->key_size, 16);
        EXPECT_EQ(std::memcmp(b->irk, w.r.irk, 16), 0);
        EXPECT_EQ(std::memcmp(b->csrk, w.r.csrk, 16), 0);
        EXPECT_EQ(std::memcmp(b->ltk, ltk_hci, 16), 0);
    }
    EXPECT_TRUE(w.store.Find(w.r.identity) != nullptr);

    // Resolvable private address generated from the peer IRK resolves.
    {
        u8 irk_spec[16];
        SmpReverse(irk_spec, w.r.irk, 16);
        u8 prand[3] = {0x5A, 0x12, 0x34};
        u8 hash[3];
        SmpAh(irk_spec, prand, hash);
        SmpAddress rpa{kBdAddrRandom, {hash[2], hash[1], hash[0], prand[2], prand[1], prand[0]}};
        EXPECT_TRUE(w.store.Find(rpa) != nullptr);
        rpa.addr[0] ^= 0x01;
        EXPECT_TRUE(w.store.Find(rpa) == nullptr);
    }

    // Reconnect: StartSecurity re-encrypts from the bond, no pairing PDUs.
    w.enc_started = false;
    w.completions = 0;
    std::memset(w.enc_ltk, 0, 16);
    w.session.Init(0x0041, w.central, w.peripheral, SmpDefaultPolicy(), &w.host, &w.store);
    EXPECT_TRUE(w.session.StartSecurity());
    EXPECT_TRUE(w.to_resp.empty());
    EXPECT_TRUE(w.enc_started);
    EXPECT_EQ(std::memcmp(w.enc_ltk, ltk_hci, 16), 0);
    w.session.OnEncryptionChanged(0, true);
    EXPECT_TRUE(w.session.State() == SmpState::Paired);
    EXPECT_EQ(w.completions, 1);

    // Failed bonded re-encryption reports a local failure.
    w.session.Init(0x0042, w.central, w.peripheral, SmpDefaultPolicy(), &w.host, &w.store);
    EXPECT_TRUE(w.session.StartSecurity());
    w.session.OnEncryptionChanged(0x06, false);
    EXPECT_TRUE(w.session.State() == SmpState::Failed);
    EXPECT_EQ(w.session.FailReason(), kSmpErrLocalEncryptionFailed);
}

void TestScNumericComparison()
{
    for (int accept = 0; accept < 2; ++accept)
    {
        World& w = *NewWorld();
        w.r.io = kSmpIoDisplayYesNo;
        w.r.auth = kSmpAuthBonding | kSmpAuthSc | kSmpAuthMitm;
        Setup(w, SmpDefaultPolicy());
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.Method() == SmpMethod::NumericComparison);
        EXPECT_TRUE(w.session.State() == SmpState::WaitUserConfirm);
        // Both sides compute the same six digits.
        const u32 vb = SmpG2(w.r.peer_pk.x, w.r.pk.x, w.r.na, w.r.nb);
        EXPECT_EQ(w.nc_value, vb);
        EXPECT_TRUE(w.nc_value < 1000000u);
        EXPECT_TRUE(w.session.UserConfirm(accept != 0));
        Pump(w);
        if (accept != 0)
        {
            EXPECT_TRUE(w.session.State() == SmpState::Paired);
            const SmpBond* b = w.store.Find(w.peripheral);
            EXPECT_TRUE(b != nullptr && b->authenticated);
        }
        else
        {
            EXPECT_TRUE(w.session.State() == SmpState::Failed);
            EXPECT_TRUE(w.r.failed_rx);
            EXPECT_EQ(w.r.failed_reason, kSmpErrNumericComparisonFailed);
            EXPECT_EQ(w.store.Count(), 0u);
        }
    }
}

void TestScPasskeyDisplay()
{
    World& w = *NewWorld();
    w.r.io = kSmpIoKeyboardOnly; // a keyboard: we display, it types
    w.r.auth = kSmpAuthBonding | kSmpAuthSc | kSmpAuthMitm;
    Setup(w, SmpDefaultPolicy());
    EXPECT_TRUE(w.session.StartPairing());
    Pump(w);
    EXPECT_TRUE(w.session.Method() == SmpMethod::PasskeyDisplay);
    EXPECT_TRUE(w.shown_passkey < 1000000u);
    EXPECT_EQ(w.r.round, kSmpPasskeyRounds);
    EXPECT_TRUE(w.session.State() == SmpState::Paired);
    const SmpBond* b = w.store.Find(w.peripheral);
    EXPECT_TRUE(b != nullptr && b->authenticated);

    // A responder that mis-commits on round 7 is caught.
    World& w2 = *NewWorld();
    w2.r.io = kSmpIoKeyboardOnly;
    w2.r.auth = kSmpAuthBonding | kSmpAuthSc | kSmpAuthMitm;
    w2.r.tamper_confirm = true;
    Setup(w2, SmpDefaultPolicy());
    EXPECT_TRUE(w2.session.StartPairing());
    Pump(w2);
    EXPECT_TRUE(w2.session.State() == SmpState::Failed);
    EXPECT_EQ(w2.session.FailReason(), kSmpErrConfirmValueFailed);
}

void TestScPasskeyInput()
{
    // Responder DisplayOnly, we KeyboardOnly: we input the passkey.
    World& w = *NewWorld();
    w.r.io = kSmpIoDisplayOnly;
    w.r.auth = kSmpAuthBonding | kSmpAuthSc | kSmpAuthMitm;
    w.r.passkey = 123456;
    SmpPolicy pol = SmpDefaultPolicy();
    pol.io_capability = kSmpIoKeyboardOnly;
    Setup(w, pol);
    EXPECT_TRUE(w.session.StartPairing());
    Pump(w);
    EXPECT_TRUE(w.passkey_requested);
    EXPECT_TRUE(w.session.State() == SmpState::WaitUserPasskey);
    EXPECT_FALSE(w.session.UserConfirm(true)); // wrong question
    EXPECT_TRUE(w.session.UserPasskey(123456));
    Pump(w);
    EXPECT_TRUE(w.session.State() == SmpState::Paired);
    EXPECT_TRUE(w.session.Method() == SmpMethod::PasskeyInput);
}

void TestLegacy()
{
    // Default policy refuses a legacy-only peer.
    {
        World& w = *NewWorld();
        w.r.legacy = true;
        Setup(w, SmpDefaultPolicy());
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), kSmpErrAuthRequirements);
        EXPECT_TRUE(w.r.failed_rx);
        EXPECT_FALSE(w.enc_started);
    }
    // Allowed by policy: legacy Just Works, STK then distributed LTK.
    {
        World& w = *NewWorld();
        w.r.legacy = true;
        w.r.resp_dist = kSmpDistIdKey;
        SmpPolicy pol = SmpDefaultPolicy();
        pol.allow_legacy = true;
        Setup(w, pol);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Paired);
        EXPECT_FALSE(w.session.SecureConnections());
        u8 stk_hci[16];
        SmpReverse(stk_hci, w.r.ltk, 16);
        EXPECT_EQ(std::memcmp(stk_hci, w.enc_ltk, 16), 0);
        const SmpBond* b = w.store.Find(w.peripheral);
        EXPECT_TRUE(b != nullptr);
        if (b != nullptr)
        {
            EXPECT_EQ(std::memcmp(b->ltk, w.r.legacy_ltk, 16), 0);
            EXPECT_EQ(b->ediv, 0x1234);
            EXPECT_EQ(b->rand[0], 1);
            EXPECT_FALSE(b->secure_connections);
        }
    }
    // Legacy keys out of order -> fail.
    {
        World& w = *NewWorld();
        w.r.legacy = true;
        w.r.keys_out_of_order = true;
        SmpPolicy pol = SmpDefaultPolicy();
        pol.allow_legacy = true;
        Setup(w, pol);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.store.Count(), 0u);
    }
}

void TestHostile()
{
    struct Case
    {
        const char* name;
        void (*arm)(Responder&);
        u8 expect;
    };
    const Case cases[] = {
        {"tampered confirm", [](Responder& r) { r.tamper_confirm = true; }, kSmpErrConfirmValueFailed},
        {"tampered dhkey check", [](Responder& r) { r.tamper_dhcheck = true; }, kSmpErrDhKeyCheckFailed},
        {"debug key", [](Responder& r) { r.use_debug_key = true; }, kSmpErrAuthRequirements},
        {"off-curve key", [](Responder& r) { r.off_curve_key = true; }, kSmpErrDhKeyCheckFailed},
        {"reflected key", [](Responder& r) { r.reflect_key = true; }, kSmpErrInvalidParameters},
        {"short key", [](Responder& r) { r.max_key = 7; }, kSmpErrEncryptionKeySize},
        {"id keys out of order", [](Responder& r) { r.keys_out_of_order = true; }, kSmpErrUnspecified},
    };
    for (const Case& c : cases)
    {
        World& w = *NewWorld();
        c.arm(w.r);
        Setup(w, SmpDefaultPolicy());
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        if (w.session.State() != SmpState::Failed || w.session.FailReason() != c.expect)
            std::fprintf(stderr, "case '%s': state=%d reason=0x%02x\n", c.name, static_cast<int>(w.session.State()),
                         w.session.FailReason());
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), c.expect);
        EXPECT_EQ(w.store.Count(), 0u);
    }

    // require_mitm refuses Just Works.
    {
        World& w = *NewWorld();
        SmpPolicy pol = SmpDefaultPolicy();
        pol.require_mitm = true;
        Setup(w, pol);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_EQ(w.session.FailReason(), kSmpErrAuthRequirements);
    }

    // Wrong-length / unexpected / unknown PDUs.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        EXPECT_TRUE(w.session.StartPairing());
        w.to_resp.clear();
        const u8 shortrsp[3] = {kSmpPairingResponse, 0x03, 0x00};
        EXPECT_FALSE(w.session.HandlePdu(shortrsp, sizeof(shortrsp)));
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), kSmpErrInvalidParameters);

        World& w2 = *NewWorld();
        Setup(w2, SmpDefaultPolicy());
        EXPECT_TRUE(w2.session.StartPairing());
        u8 rnd[17] = {kSmpPairingRandom};
        EXPECT_FALSE(w2.session.HandlePdu(rnd, sizeof(rnd))); // random before response
        EXPECT_TRUE(w2.session.State() == SmpState::Failed);

        World& w3 = *NewWorld();
        Setup(w3, SmpDefaultPolicy());
        const u8 unk[2] = {0x7F, 0x00};
        EXPECT_FALSE(w3.session.HandlePdu(unk, sizeof(unk)));
        REQUIRE(!w3.to_resp.empty());
        EXPECT_EQ(w3.to_resp.back()[1], kSmpErrCommandNotSupported);
        EXPECT_FALSE(w3.session.HandlePdu(nullptr, 0));

        // Response that tries to make us distribute keys.
        World& w4 = *NewWorld();
        Setup(w4, SmpDefaultPolicy());
        EXPECT_TRUE(w4.session.StartPairing());
        const u8 greedy[7] = {
            kSmpPairingResponse, kSmpIoNoInputNoOutput, 0, kSmpAuthSc | kSmpAuthBonding, 16, kSmpDistIdKey, 0};
        EXPECT_FALSE(w4.session.HandlePdu(greedy, sizeof(greedy)));
        EXPECT_EQ(w4.session.FailReason(), kSmpErrInvalidParameters);
        // Response with key size 6 is malformed.
        World& w5 = *NewWorld();
        Setup(w5, SmpDefaultPolicy());
        EXPECT_TRUE(w5.session.StartPairing());
        const u8 tiny[7] = {kSmpPairingResponse, kSmpIoNoInputNoOutput, 0, kSmpAuthSc, 6, 0, 0};
        EXPECT_FALSE(w5.session.HandlePdu(tiny, sizeof(tiny)));
        EXPECT_TRUE(w5.session.State() == SmpState::Failed);
    }

    // Timeout: 30 s without progress fails and locks the session.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        w.session.Tick(5000);
        EXPECT_TRUE(w.session.StartPairing());
        w.session.Tick(5000 + kSmpTimeoutMs - 1);
        EXPECT_TRUE(w.session.State() == SmpState::WaitPairingResponse);
        w.session.Tick(5000 + kSmpTimeoutMs);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), kSmpErrLocalTimeout);
        Pump(w);
        EXPECT_FALSE(w.enc_started);
        const u8 rsp[7] = {kSmpPairingResponse, 3, 0, kSmpAuthSc, 16, 0, 0};
        EXPECT_FALSE(w.session.HandlePdu(rsp, sizeof(rsp)));
    }

    // Timer contract bt_host relies on (periodic Tick + Tick before any
    // handler): a long idle gap before pairing does not count against the
    // 30 s window.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        for (u64 t = 1000; t <= 200000; t += 250)
            w.session.Tick(t); // idle: nothing pending, nothing expires
        EXPECT_TRUE(w.session.State() == SmpState::Idle);
        EXPECT_TRUE(w.session.StartPairing());
        w.session.Tick(200000 + kSmpTimeoutMs - 1);
        EXPECT_TRUE(w.session.State() == SmpState::WaitPairingResponse);
        w.session.Tick(200000 + kSmpTimeoutMs);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), kSmpErrLocalTimeout);
    }
    // Without the pre-handler Tick the session clock is stale: the request
    // is stamped with the old time and the next periodic tick expires it
    // early. This is the ordering hazard bt_host avoids by ticking first.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        w.session.Tick(1000);
        EXPECT_TRUE(w.session.StartPairing()); // stamped at 1000, real time later
        w.session.Tick(1000 + kSmpTimeoutMs + 250);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
    }

    // Peer Pairing Failed mid-procedure.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        EXPECT_TRUE(w.session.StartPairing());
        const u8 pf[2] = {kSmpPairingFailed, kSmpErrPairingNotSupported};
        EXPECT_TRUE(w.session.HandlePdu(pf, sizeof(pf)));
        EXPECT_EQ(w.session.FailReason(), kSmpErrPairingNotSupported);
    }
}

void TestPduHelpers()
{
    SmpPairingParams p{kSmpIoKeyboardDisplay, 0, kSmpAuthSc | kSmpAuthBonding, 16, 0, 7};
    u8 out[7];
    EXPECT_TRUE(SmpEncodePairing(kSmpPairingRequest, p, out));
    EXPECT_EQ(out[0], kSmpPairingRequest);
    SmpPairingParams q{};
    EXPECT_TRUE(SmpDecodePairing(out, 7, kSmpPairingRequest, &q));
    EXPECT_EQ(q.resp_key_dist, 7);
    EXPECT_FALSE(SmpDecodePairing(out, 6, kSmpPairingRequest, &q));
    EXPECT_FALSE(SmpDecodePairing(out, 7, kSmpPairingResponse, &q));
    out[1] = 9; // bad IO capability
    EXPECT_FALSE(SmpDecodePairing(out, 7, kSmpPairingRequest, &q));
    EXPECT_FALSE(SmpEncodePairing(0x03, p, out));
    EXPECT_EQ(SmpPduLength(kSmpPairingPublicKey), 65u);
    EXPECT_EQ(SmpPduLength(0x42), 0u);

    SmpBondStore st;
    st.Clear();
    SmpBond b{};
    EXPECT_TRUE(st.Store(b) == SmpBondStoreResult::Invalid);
    for (u32 i = 0; i < kSmpMaxBonds + 1; ++i)
    {
        b.valid = true;
        b.peer.type = kBdAddrPublic;
        b.peer.addr[0] = static_cast<u8>(i);
        const SmpBondStoreResult r = st.Store(b);
        EXPECT_TRUE(r == (i < kSmpMaxBonds ? SmpBondStoreResult::Stored : SmpBondStoreResult::Full));
    }
    EXPECT_EQ(st.Count(), kSmpMaxBonds);
    SmpAddress a{kBdAddrPublic, {3, 0, 0, 0, 0, 0}};
    EXPECT_TRUE(st.Remove(a));
    EXPECT_EQ(st.Count(), kSmpMaxBonds - 1u);
    EXPECT_TRUE(st.Find(a) == nullptr);
    EXPECT_TRUE(st.At(kSmpMaxBonds) == nullptr);
}

SmpBond MakeBond(u8 link_lsb, bool auth, bool sc, u8 key_size, u8 ltk_fill)
{
    SmpBond b{};
    b.valid = true;
    b.peer.type = kBdAddrRandom;
    b.peer.addr[0] = link_lsb;
    b.peer.addr[5] = 0x7A; // RPA-looking link address
    b.has_identity = true;
    b.identity.type = kBdAddrPublic;
    b.identity.addr[0] = 0x11;
    b.identity.addr[5] = 0x66;
    b.has_ltk = true;
    std::memset(b.ltk, ltk_fill, 16);
    b.key_size = key_size;
    b.authenticated = auth;
    b.secure_connections = sc;
    return b;
}

void TestBondReplacementPolicy()
{
    SmpBondStore st;
    st.Clear();
    EXPECT_FALSE(st.AllowRepair());
    const SmpBond strong = MakeBond(0x01, true, true, 16, 0xAA);
    EXPECT_TRUE(st.Store(strong) == SmpBondStoreResult::Stored);
    const SmpAddress id = strong.identity;

    // Re-pairing disallowed (default): even an equal bond is refused.
    const SmpBond equal = MakeBond(0x02, true, true, 16, 0xBB);
    EXPECT_TRUE(st.Store(equal) == SmpBondStoreResult::RepairDisallowed);
    EXPECT_EQ(st.Conflicts(), 1u);
    EXPECT_EQ(st.Find(id)->ltk[0], 0xAA);

    st.SetAllowRepair(true);
    // Weaker on each axis, matched only by identity (new link address):
    // refused, old LTK kept.
    const SmpBond weak_jw = MakeBond(0x03, false, true, 16, 0xCC);
    const SmpBond weak_legacy = MakeBond(0x04, true, false, 16, 0xCD);
    const SmpBond weak_key = MakeBond(0x05, true, true, 7, 0xCE);
    EXPECT_TRUE(st.Store(weak_jw) == SmpBondStoreResult::Weaker);
    EXPECT_TRUE(st.Store(weak_legacy) == SmpBondStoreResult::Weaker);
    EXPECT_TRUE(st.Store(weak_key) == SmpBondStoreResult::Weaker);
    EXPECT_TRUE(st.LastConflict() == SmpBondStoreResult::Weaker);
    EXPECT_EQ(st.Count(), 1u);
    EXPECT_EQ(st.Find(id)->ltk[0], 0xAA);
    // Same check when matched by link address.
    SmpBond weak_same_link = MakeBond(0x01, false, false, 7, 0xCF);
    weak_same_link.has_identity = false;
    EXPECT_TRUE(st.Store(weak_same_link) == SmpBondStoreResult::Weaker);
    EXPECT_EQ(st.Find(strong.peer)->ltk[0], 0xAA);

    // Equal-or-stronger re-pair with policy allowing it: accepted, old
    // entry replaced (no duplicate).
    EXPECT_TRUE(st.Store(equal) == SmpBondStoreResult::Stored);
    EXPECT_EQ(st.Count(), 1u);
    EXPECT_EQ(st.Find(id)->ltk[0], 0xBB);
    EXPECT_TRUE(st.Find(strong.peer) == nullptr);
    EXPECT_TRUE(st.Find(equal.peer) != nullptr);

    // A weak bond may be upgraded by a stronger one.
    SmpBondStore st2;
    st2.Clear();
    st2.SetAllowRepair(true);
    EXPECT_TRUE(st2.Store(weak_jw) == SmpBondStoreResult::Stored);
    EXPECT_TRUE(st2.Store(strong) == SmpBondStoreResult::Stored);
    EXPECT_EQ(st2.Find(id)->ltk[0], 0xAA);
    EXPECT_EQ(st2.Count(), 1u);
}

// End to end: an attacker re-pairs with Just Works under a bonded
// device's identity address; the session fails with a bond conflict and
// the stored authenticated LTK survives.
// Just Works is unauthenticated: a nearby attacker advertising as a
// keyboard would pair silently. It must wait for an explicit user yes.
void TestJustWorksNeedsApproval()
{
    // Not approved yet: the session parks, nothing is encrypted or stored.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        w.auto_approve_jw = false;
        w.session.Tick(1000);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::WaitJustWorksApproval);
        EXPECT_EQ(w.jw_asked, 1);
        EXPECT_FALSE(w.enc_started);
        EXPECT_EQ(w.store.Count(), 0u);
        // User says no: Pairing Failed goes out, no keys, no bond.
        EXPECT_TRUE(w.session.UserConfirm(false));
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), kSmpErrAuthRequirements);
        EXPECT_FALSE(w.to_resp.empty());
        if (!w.to_resp.empty())
        {
            EXPECT_EQ(w.to_resp.back()[0], kSmpPairingFailed);
        }
        Pump(w);
        EXPECT_FALSE(w.enc_started);
        EXPECT_EQ(w.store.Count(), 0u);
        EXPECT_FALSE(w.session.UserConfirm(true)); // too late
    }
    // Unanswered approval expires with the 30 s SMP timer.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        w.auto_approve_jw = false;
        w.session.Tick(1000);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        w.session.Tick(1000 + kSmpTimeoutMs);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_FALSE(w.enc_started);
    }
    // A host with no approval UI cannot complete Just Works at all.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        w.host.approve_just_works = nullptr;
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Failed);
        EXPECT_EQ(w.session.FailReason(), kSmpErrAuthRequirements);
        EXPECT_EQ(w.store.Count(), 0u);
    }
    // Approved: bonds, and the bond remembers the approval (but is not
    // claimed to be MITM-authenticated). A reconnect re-encrypts with it.
    {
        World& w = *NewWorld();
        Setup(w, SmpDefaultPolicy());
        w.auto_approve_jw = false;
        w.session.Tick(1000);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.UserConfirm(true));
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Paired);
        EXPECT_EQ(w.complete_status, 0);
        EXPECT_TRUE(w.complete_bond_approved);
        EXPECT_FALSE(w.complete_bond_authenticated);
        const SmpBond* b = w.store.Find(w.peripheral);
        EXPECT_TRUE(b != nullptr && b->user_approved && !b->authenticated);

        w.session.Init(0x0041, w.central, w.peripheral, SmpDefaultPolicy(), &w.host, &w.store);
        w.enc_started = false;
        w.complete_bond_approved = false;
        w.session.Tick(2000);
        EXPECT_TRUE(w.session.StartSecurity());
        EXPECT_TRUE(w.enc_started);
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Paired);
        EXPECT_EQ(w.jw_asked, 1); // no second prompt on reconnect
        EXPECT_TRUE(w.complete_bond_approved);
    }
    // Policy off (explicit opt-out): legacy behaviour, no prompt.
    {
        World& w = *NewWorld();
        SmpPolicy pol = SmpDefaultPolicy();
        pol.confirm_just_works = false;
        Setup(w, pol);
        w.auto_approve_jw = false;
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Paired);
        EXPECT_EQ(w.jw_asked, 0);
        EXPECT_FALSE(w.complete_bond_approved);
    }
}

void TestBondHijackRefused()
{
    World& w = *NewWorld();
    w.r.io = kSmpIoDisplayYesNo;
    w.r.auth = kSmpAuthBonding | kSmpAuthSc | kSmpAuthMitm;
    Setup(w, SmpDefaultPolicy());
    w.store.SetAllowRepair(true);
    EXPECT_TRUE(w.session.StartPairing());
    Pump(w);
    EXPECT_TRUE(w.session.UserConfirm(true));
    Pump(w);
    REQUIRE(w.session.State() == SmpState::Paired);
    const SmpBond* good = w.store.Find(w.r.identity);
    REQUIRE(good != nullptr && good->authenticated);
    u8 good_ltk[16];
    std::memcpy(good_ltk, good->ltk, 16);

    // Attacker: Just Works (NoInputNoOutput), same identity address,
    // different link address.
    SmpBondStore saved = w.store;
    World& a = *NewWorld();
    a.peripheral.addr[0] ^= 0x55;
    Setup(a, SmpDefaultPolicy()); // Setup clears the store...
    a.store = saved;              // ...so restore the victim's bonds.
    a.store.SetAllowRepair(true);
    EXPECT_TRUE(a.session.StartPairing());
    Pump(a);
    EXPECT_TRUE(a.session.State() == SmpState::Failed);
    EXPECT_EQ(a.session.FailReason(), kSmpErrLocalBondConflict);
    EXPECT_EQ(a.complete_status, kSmpErrLocalBondConflict);
    const SmpBond* kept = a.store.Find(a.r.identity);
    REQUIRE(kept != nullptr);
    EXPECT_EQ(std::memcmp(kept->ltk, good_ltk, 16), 0);
    EXPECT_TRUE(kept->authenticated);
    EXPECT_EQ(a.store.Conflicts(), 1u);
}

} // namespace

// A second pairing on the same link (the peer's Security Request asks for an
// upgrade, bt_host keeps one session per link) starts with no keys received:
// what the first one left behind must neither refuse nor stand in for them.
void TestPairAgainOnSameLink()
{
    for (const bool legacy : {false, true})
    {
        World& w = *NewWorld();
        w.r.legacy = legacy;
        SmpPolicy pol = SmpDefaultPolicy();
        pol.allow_legacy = true;
        Setup(w, pol);
        w.store.SetAllowRepair(true);
        EXPECT_TRUE(w.session.StartPairing());
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Paired);

        w.enc_started = false;
        w.r.irk[0] ^= 0xFF;
        w.r.legacy_ltk[0] ^= 0xFF;
        const u8 want_mitm[2] = {kSmpSecurityRequest, static_cast<u8>(kSmpAuthBonding | kSmpAuthMitm | kSmpAuthSc)};
        EXPECT_TRUE(w.session.HandlePdu(want_mitm, sizeof want_mitm));
        Pump(w);
        EXPECT_TRUE(w.session.State() == SmpState::Paired);
        EXPECT_EQ(w.completions, 2);
        EXPECT_EQ(w.complete_status, 0);
        const SmpBond* b = w.store.Find(w.peripheral);
        EXPECT_TRUE(b != nullptr);
        if (b != nullptr)
        {
            EXPECT_TRUE(b->has_ltk && b->has_identity && b->has_csrk);
            EXPECT_EQ(std::memcmp(b->irk, w.r.irk, 16), 0);
            if (legacy)
                EXPECT_EQ(std::memcmp(b->ltk, w.r.legacy_ltk, 16), 0);
        }
    }
}

int main()
{
    TestPduHelpers();
    TestScJustWorks();
    TestScNumericComparison();
    TestScPasskeyDisplay();
    TestScPasskeyInput();
    TestLegacy();
    TestHostile();
    TestBondReplacementPolicy();
    TestBondHijackRefused();
    TestPairAgainOnSameLink();
    TestJustWorksNeedsApproval();
    return duetos_host_test::finish_main("bt_smp");
}
