// tests/host/test_bt_ssp.cpp
//
// Host tests for kernel/net/bluetooth/ssp.{h,cpp}: BR/EDR Secure Simple
// Pairing host-side event handling. Drives the controller event sequence
// for Just Works, Numeric Comparison and Passkey Notification pairings,
// then the bond-table policy (debug / legacy / unauthenticated keys,
// downgrade and spoofed re-pair refusal), PIN refusal, link-key replies,
// authentication -> encryption -> key-size (KNOB) checks, and malformed
// events.

#include "host_test_helper.h"

#include <fstream>
#include <sstream>
#include <string>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

#include "net/bluetooth/hci.h"
#include "net/bluetooth/ssp.h"

#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

struct Rec
{
    std::vector<std::vector<u8>> cmds;
    int confirms = 0;
    u16 confirm_handle = 0;
    u32 confirm_value = 0;
    int displays = 0;
    u32 displayed = 0;
    int passkey_reqs = 0;
    int jw_approvals = 0;
    u16 jw_handle = 0;
    std::vector<SspOutcome> outcomes;
} g;

bool SendCmd(void*, const u8* c, u32 n)
{
    g.cmds.emplace_back(c, c + n);
    return true;
}

SspHost Host()
{
    SspHost h{};
    h.send_cmd = SendCmd;
    h.confirm = [](void*, const u8*, u16 handle, u32 v)
    {
        ++g.confirms;
        g.confirm_handle = handle;
        g.confirm_value = v;
    };
    h.display_passkey = [](void*, const u8*, u32 v)
    {
        ++g.displays;
        g.displayed = v;
    };
    h.request_passkey = [](void*, const u8*) { ++g.passkey_reqs; };
    h.outcome = [](void*, const u8*, u16, SspOutcome o, u8) { g.outcomes.push_back(o); };
    h.approve_just_works = [](void*, const u8*, u16 handle)
    {
        ++g.jw_approvals;
        g.jw_handle = handle;
    };
    return h;
}

const u8 kAddr[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

u16 Op(const std::vector<u8>& c)
{
    return static_cast<u16>(c[0] | (c[1] << 8));
}

u16 LinkOp(u16 ocf)
{
    return HciOpcode(kOgfLinkControl, ocf);
}

std::vector<u8> Evt(u8 code, std::vector<u8> params)
{
    std::vector<u8> e = {code, static_cast<u8>(params.size())};
    e.insert(e.end(), params.begin(), params.end());
    return e;
}

std::vector<u8> AddrPlus(std::vector<u8> tail)
{
    std::vector<u8> v(kAddr, kAddr + 6);
    v.insert(v.end(), tail.begin(), tail.end());
    return v;
}

bool Feed(SspManager& m, const std::vector<u8>& e)
{
    return m.HandleEvent(e.data(), static_cast<u32>(e.size()));
}

std::vector<u8> LinkKeyNotif(u8 type, u8 fill)
{
    std::vector<u8> t(16, fill);
    t.push_back(type);
    return Evt(kEvtLinkKeyNotification, AddrPlus(t));
}

void TestBuilders()
{
    u8 b[16];
    EXPECT_EQ(HciBuildWriteSimplePairingMode(b, sizeof(b), true), 4u);
    EXPECT_EQ(Op(std::vector<u8>(b, b + 4)), HciOpcode(kOgfHostController, 0x0056));
    EXPECT_EQ(b[3], 1);
    EXPECT_EQ(HciBuildWriteScHostSupport(b, sizeof(b), true), 4u);
    EXPECT_EQ(b[0], 0x7A);
    EXPECT_EQ(HciBuildAuthenticationRequested(b, sizeof(b), 0x0042), 5u);
    EXPECT_EQ(b[0], 0x11);
    EXPECT_EQ(b[1], 0x04);
    EXPECT_EQ(HciBuildSetConnectionEncryption(b, sizeof(b), 0x0042, true), 6u);
    EXPECT_EQ(b[5], 1);
    EXPECT_EQ(HciBuildReadEncryptionKeySize(b, sizeof(b), 0x0042), 5u);
    EXPECT_EQ(b[0], 0x08);
    EXPECT_EQ(b[1], 0x14);
    EXPECT_EQ(HciBuildAuthenticationRequested(b, sizeof(b), 0x0F00), 0u);
    EXPECT_EQ(HciBuildAuthenticationRequested(b, 4, 0x0001), 0u);
}

void TestJustWorksMouse()
{
    g = {};
    static SspManager m;
    m.Init(Host(), SspDefaultPolicy());
    EXPECT_TRUE(m.ConfigureController());
    EXPECT_EQ(g.cmds.size(), 2u);
    g.cmds.clear();
    m.OnClassicConnected(0x0042, kAddr);
    EXPECT_TRUE(m.Authenticate(0x0042));
    EXPECT_FALSE(m.Authenticate(0x0099));
    EXPECT_TRUE(Feed(m, Evt(kEvtLinkKeyRequest, AddrPlus({}))));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x000C)); // no bond yet: negative
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityRequest, AddrPlus({}))));
    const auto& io = g.cmds.back();
    EXPECT_EQ(Op(io), LinkOp(0x002B));
    EXPECT_EQ(io[3 + 6], kSspIoDisplayYesNo);
    EXPECT_EQ(io[3 + 8], 0x05); // general bonding + MITM requested
    // Mouse: NoInputNoOutput -> Just Works -> needs the user's yes (review
    // S8: same approval as LE SMP Just Works, never an automatic accept).
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoNoInputNoOutput, 0, 0x04}))));
    const size_t before_jw = g.cmds.size();
    EXPECT_TRUE(Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({0x40, 0xE2, 0x01, 0x00}))));
    EXPECT_EQ(g.cmds.size(), before_jw); // no reply until the user answers
    EXPECT_EQ(g.jw_approvals, 1);
    EXPECT_EQ(g.jw_handle, 0x0042);
    EXPECT_EQ(g.confirms, 0);
    EXPECT_FALSE(m.UserConfirmHandle(0x0099, true)); // unknown handle
    EXPECT_TRUE(m.UserConfirmHandle(0x0042, true));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002C));
    EXPECT_FALSE(m.UserConfirmHandle(0x0042, true)); // no longer pending
    EXPECT_TRUE(Feed(m, Evt(kEvtSimplePairingComplete, {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66})));
    EXPECT_TRUE(Feed(m, LinkKeyNotif(kLinkKeyUnauthP256, 0xA5)));
    EXPECT_EQ(m.BondCount(), 1u);
    EXPECT_TRUE(!g.outcomes.empty() && g.outcomes.back() == SspOutcome::Paired);
    // Authentication Complete -> Set Connection Encryption.
    EXPECT_TRUE(Feed(m, Evt(kEvtAuthenticationComplete, {0x00, 0x42, 0x00})));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x0013));
    // Encryption Change on -> Read Encryption Key Size.
    EXPECT_TRUE(Feed(m, Evt(kEvtSspEncryptionChange, {0x00, 0x42, 0x00, 0x01})));
    EXPECT_EQ(Op(g.cmds.back()), HciOpcode(kOgfStatus, 0x0008));
    // Key size 16 accepted.
    const u16 rek = HciOpcode(kOgfStatus, 0x0008);
    (void)Feed(m, Evt(kEvtSspCommandComplete,
                      {1, static_cast<u8>(rek & 0xFF), static_cast<u8>(rek >> 8), 0x00, 0x42, 0x00, 16}));
    EXPECT_TRUE(g.outcomes.back() == SspOutcome::Encrypted);
    // KNOB: 1-byte key -> disconnect.
    g.cmds.clear();
    (void)Feed(m, Evt(kEvtSspCommandComplete,
                      {1, static_cast<u8>(rek & 0xFF), static_cast<u8>(rek >> 8), 0x00, 0x42, 0x00, 1}));
    EXPECT_TRUE(g.outcomes.back() == SspOutcome::WeakEncryption);
    EXPECT_TRUE(!g.cmds.empty() && Op(g.cmds.back()) == LinkOp(0x0006));
    // Reconnect: Link Key Request now answered with the stored key.
    g.cmds.clear();
    EXPECT_TRUE(Feed(m, Evt(kEvtLinkKeyRequest, AddrPlus({}))));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x000B));
    EXPECT_EQ(g.cmds.back()[3 + 6], 0xA5);
    // Encryption Change for an untracked (LE) handle is not consumed.
    EXPECT_FALSE(Feed(m, Evt(kEvtSspEncryptionChange, {0x00, 0x77, 0x00, 0x01})));
}

// Lane B leftover (cycle 2): classic Numeric Comparison uses the same
// user-confirm flow as Just Works. The host is told the ACL handle with the
// six digits, `bt confirm <handle> yes|no` (UserConfirmHandle) answers it,
// and bt_host wires a real confirm callback (it used to install nullptr,
// so every classic NC pairing was refused).
void TestNumericComparisonByHandle()
{
    g = {};
    static SspManager m;
    m.Init(Host(), SspDefaultPolicy());
    m.OnClassicConnected(0x0042, kAddr);
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoDisplayYesNo, 0, 0x05}))));
    EXPECT_TRUE(Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({0x3F, 0x42, 0x0F, 0x00})))); // 999999
    EXPECT_EQ(g.confirms, 1);
    EXPECT_EQ(g.confirm_handle, static_cast<u16>(0x0042));
    EXPECT_EQ(g.confirm_value, 999999u);
    const size_t before = g.cmds.size();
    EXPECT_TRUE(m.UserConfirmHandle(0x0042, true));
    EXPECT_EQ(g.cmds.size(), before + 1);
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002C));    // User Confirmation Request Reply
    EXPECT_FALSE(m.UserConfirmHandle(0x0042, true)); // answered once
    // Untracked link: still offered to the host, flagged with 0xFFFF.
    m.OnClassicDisconnected(0x0042); // also drops the pairing state
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoDisplayYesNo, 0, 0x05}))));
    EXPECT_TRUE(Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({1, 0, 0, 0}))));
    EXPECT_EQ(g.confirms, 2);
    EXPECT_EQ(g.confirm_handle, static_cast<u16>(0xFFFF));

    // bt_host installs a confirm callback for classic SSP.
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/kernel/net/bluetooth/bt_host.cpp", std::ios::binary);
    EXPECT_TRUE(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string host = ss.str();
    EXPECT_TRUE(host.find("sh.confirm = nullptr") == std::string::npos);
    EXPECT_TRUE(host.find("sh.confirm = SspConfirm;") != std::string::npos);
}

void TestNumericComparisonAndPasskey()
{
    g = {};
    static SspManager m;
    m.Init(Host(), SspDefaultPolicy());
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityRequest, AddrPlus({}))));
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoDisplayYesNo, 0, 0x05}))));
    EXPECT_TRUE(Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({0x40, 0xE2, 0x01, 0x00})))); // 123456
    EXPECT_EQ(g.confirms, 1);
    EXPECT_EQ(g.confirm_value, 123456u);
    const size_t before = g.cmds.size();
    EXPECT_TRUE(m.UserConfirm(kAddr, false));
    EXPECT_EQ(g.cmds.size(), before + 1);
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002D));
    EXPECT_FALSE(m.UserConfirm(kAddr, true)); // no longer pending

    // NC without UI: rejected rather than silently accepted.
    SspHost noui = Host();
    noui.confirm = nullptr;
    m.Init(noui, SspDefaultPolicy());
    (void)Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoDisplayYesNo, 0, 0x05})));
    (void)Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({1, 0, 0, 0})));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002D));

    // Keyboard: Passkey Notification shown to the user.
    m.Init(Host(), SspDefaultPolicy());
    EXPECT_TRUE(Feed(m, Evt(kEvtUserPasskeyNotification, AddrPlus({0x3F, 0x42, 0x0F, 0x00})))); // 999999
    EXPECT_EQ(g.displays, 1);
    EXPECT_EQ(g.displayed, 999999u);
    // Passkey request -> UI -> reply; out-of-range passkey -> negative.
    EXPECT_TRUE(Feed(m, Evt(kEvtUserPasskeyRequest, AddrPlus({}))));
    EXPECT_EQ(g.passkey_reqs, 1);
    EXPECT_TRUE(m.UserPasskey(kAddr, true, 1234));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002E));
    EXPECT_EQ(g.cmds.back()[3 + 6], 0xD2);
    EXPECT_TRUE(Feed(m, Evt(kEvtUserPasskeyRequest, AddrPlus({}))));
    EXPECT_TRUE(m.UserPasskey(kAddr, true, 1000000));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002F));

    // Just Works declined by the user: negative reply.
    m.Init(Host(), SspDefaultPolicy());
    g.jw_approvals = 0;
    (void)Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoNoInputNoOutput, 0, 0x00})));
    (void)Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({1, 0, 0, 0})));
    EXPECT_EQ(g.jw_approvals, 1);
    EXPECT_EQ(g.jw_handle, 0xFFFF); // link not tracked in this manager
    EXPECT_TRUE(m.UserConfirm(kAddr, false));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002D));

    // Just Works with no approval UI: refused (fail closed, like LE).
    SspHost nojw = Host();
    nojw.approve_just_works = nullptr;
    m.Init(nojw, SspDefaultPolicy());
    (void)Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoNoInputNoOutput, 0, 0x00})));
    (void)Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({1, 0, 0, 0})));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002D));

    // Just Works with require_mitm: refused.
    SspPolicy strict = SspDefaultPolicy();
    strict.require_mitm = true;
    m.Init(Host(), strict);
    (void)Feed(m, Evt(kEvtIoCapabilityResponse, AddrPlus({kSspIoNoInputNoOutput, 0, 0x00})));
    (void)Feed(m, Evt(kEvtUserConfirmationRequest, AddrPlus({1, 0, 0, 0})));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002D));
}

void TestKeyPolicy()
{
    g = {};
    static SspManager m;
    m.Init(Host(), SspDefaultPolicy());
    m.OnClassicConnected(0x0042, kAddr);
    // Debug key: refused, link dropped.
    EXPECT_TRUE(Feed(m, LinkKeyNotif(kLinkKeyDebugCombination, 0x01)));
    EXPECT_EQ(m.BondCount(), 0u);
    EXPECT_TRUE(g.outcomes.back() == SspOutcome::RejectedKey);
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x0006));
    // Legacy combination key: refused by default.
    EXPECT_TRUE(Feed(m, LinkKeyNotif(kLinkKeyCombination, 0x02)));
    EXPECT_EQ(m.BondCount(), 0u);
    EXPECT_FALSE(m.KeyTypeAllowed(0x09)); // unknown type
    // PIN request: always negative.
    EXPECT_TRUE(Feed(m, Evt(kEvtPinCodeRequest, AddrPlus({}))));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x000E));

    // Legacy allowed by policy.
    SspPolicy legacy = SspDefaultPolicy();
    legacy.allow_legacy = true;
    m.SetPolicy(legacy);
    EXPECT_TRUE(m.KeyTypeAllowed(kLinkKeyCombination));
    // P-256 only policy rejects P-192.
    SspPolicy sc = SspDefaultPolicy();
    sc.require_p256 = true;
    m.SetPolicy(sc);
    EXPECT_FALSE(m.KeyTypeAllowed(kLinkKeyAuthP192));
    EXPECT_TRUE(m.KeyTypeAllowed(kLinkKeyUnauthP256));
    // A bond whose type no longer meets policy is not handed out.
    m.SetPolicy(SspDefaultPolicy());
    u8 key[16];
    std::memset(key, 0x33, sizeof(key));
    EXPECT_TRUE(m.StoreKey(kAddr, key, kLinkKeyAuthP192) == SspStoreResult::Stored);
    m.SetPolicy(sc);
    (void)Feed(m, Evt(kEvtLinkKeyRequest, AddrPlus({})));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x000C));
}

void TestBondHijack()
{
    g = {};
    static SspManager m;
    m.Init(Host(), SspDefaultPolicy());
    m.OnClassicConnected(0x0042, kAddr);
    u8 good[16];
    std::memset(good, 0x5A, sizeof(good));
    EXPECT_TRUE(m.StoreKey(kAddr, good, kLinkKeyAuthP256) == SspStoreResult::Stored);

    // A spoofer with the bonded address tries to pair: refused at IO cap.
    g.cmds.clear();
    EXPECT_TRUE(Feed(m, Evt(kEvtIoCapabilityRequest, AddrPlus({}))));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x0034));
    EXPECT_EQ(g.cmds.back()[3 + 6], 0x18);
    EXPECT_TRUE(g.outcomes.back() == SspOutcome::BondConflict);
    // Even if the controller produced a key anyway, the bond is kept.
    EXPECT_TRUE(Feed(m, LinkKeyNotif(kLinkKeyUnauthP192, 0xEE)));
    EXPECT_EQ(m.FindBond(kAddr)->key[0], 0x5A);
    EXPECT_EQ(m.FindBond(kAddr)->key_type, kLinkKeyAuthP256);
    EXPECT_TRUE(g.outcomes.back() == SspOutcome::BondConflict);
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x0006));
    EXPECT_TRUE(m.Conflicts() >= 2u);

    // Re-pair allowed: weaker still refused, equal / stronger accepted.
    SspPolicy repair = SspDefaultPolicy();
    repair.allow_repair = true;
    m.SetPolicy(repair);
    u8 weak[16];
    std::memset(weak, 0x01, sizeof(weak));
    EXPECT_TRUE(m.StoreKey(kAddr, weak, kLinkKeyUnauthP256) == SspStoreResult::Weaker);
    EXPECT_TRUE(m.StoreKey(kAddr, weak, kLinkKeyAuthP192) == SspStoreResult::Weaker);
    EXPECT_EQ(m.FindBond(kAddr)->key[0], 0x5A);
    u8 fresh[16];
    std::memset(fresh, 0x77, sizeof(fresh));
    EXPECT_TRUE(m.StoreKey(kAddr, fresh, kLinkKeyAuthP256) == SspStoreResult::Stored);
    EXPECT_EQ(m.FindBond(kAddr)->key[0], 0x77);
    EXPECT_EQ(m.BondCount(), 1u);
    // IO cap request for a bonded device proceeds when re-pair allowed.
    (void)Feed(m, Evt(kEvtIoCapabilityRequest, AddrPlus({})));
    EXPECT_EQ(Op(g.cmds.back()), LinkOp(0x002B));
    m.RemoveBond(kAddr);
    EXPECT_EQ(m.BondCount(), 0u);
    // Table full.
    for (u8 i = 0; i < kSspMaxBonds; ++i)
    {
        const u8 a[6] = {i, 1, 2, 3, 4, 5};
        EXPECT_TRUE(m.StoreKey(a, fresh, kLinkKeyAuthP256) == SspStoreResult::Stored);
    }
    EXPECT_TRUE(m.StoreKey(kAddr, fresh, kLinkKeyAuthP256) == SspStoreResult::Full);
}

void TestMalformed()
{
    g = {};
    static SspManager m;
    m.Init(Host(), SspDefaultPolicy());
    m.OnClassicConnected(0x0042, kAddr);
    // Declared length past buffer.
    const u8 lie[] = {kEvtLinkKeyNotification, 23, 1, 2, 3};
    EXPECT_FALSE(m.HandleEvent(lie, sizeof(lie)));
    // Short events of every kind are consumed without commands or bonds.
    const u8 codes[] = {kEvtIoCapabilityRequest,    kEvtIoCapabilityResponse,    kEvtUserConfirmationRequest,
                        kEvtUserPasskeyRequest,     kEvtUserPasskeyNotification, kEvtSimplePairingComplete,
                        kEvtPinCodeRequest,         kEvtLinkKeyRequest,          kEvtLinkKeyNotification,
                        kEvtAuthenticationComplete, kEvtSspEncryptionChange,     kEvtSspCommandComplete};
    for (u8 code : codes)
    {
        for (u8 n = 0; n < 5; ++n)
        {
            std::vector<u8> e = {code, n};
            for (u8 i = 0; i < n; ++i)
                e.push_back(0x42);
            (void)m.HandleEvent(e.data(), static_cast<u32>(e.size()));
        }
    }
    EXPECT_EQ(g.cmds.size(), 0u);
    EXPECT_EQ(m.BondCount(), 0u);
    EXPECT_FALSE(m.HandleEvent(nullptr, 0));
    // Disconnect clears the link; later auth events for it are not ours.
    m.OnClassicDisconnected(0x0042);
    EXPECT_FALSE(Feed(m, Evt(kEvtAuthenticationComplete, {0x00, 0x42, 0x00})));
}

} // namespace

int main()
{
    TestBuilders();
    TestJustWorksMouse();
    TestNumericComparisonAndPasskey();
    TestNumericComparisonByHandle();
    TestKeyPolicy();
    TestBondHijack();
    TestMalformed();
    return duetos_host_test::finish_main("bt_ssp");
}
