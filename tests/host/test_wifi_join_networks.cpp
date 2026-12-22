// test_wifi_join_networks.cpp - a station scanning for and joining the networks
// a real street holds: the real beacon parser (with its Rust frame walker),
// scan table, MLME and 4-way handshake against software access points.

#include "crypto_host_shims.h"
#include "host_test_helper.h"
#include "net/wireless/mlme.h"
#include "net/wireless/test/fake_ap.h"
#include "net/wireless/wdev.h"
#include "time/tick.h"

#include <cstring>
#include <initializer_list>

// The hosted Rust staticlib names this symbol although it is built panic=abort.
extern "C" void rust_eh_personality();
extern "C" void rust_eh_personality() {}

namespace duetos::core
{
u64 RandomU64()
{
    static u64 state = 0x9E3779B97F4A7C15ull;
    state = state * 6364136223846793005ull + 1442695040888963407ull;
    return state ^ (state >> 29);
}

void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = static_cast<u8>(RandomU64() >> 24);
}

bool RandomIsSeeded();
bool RandomIsSeeded()
{
    return true;
}
} // namespace duetos::core

namespace
{
// Runs inside MlmeScanAndWait's wait loop: what the radio does meanwhile.
void (*g_on_yield)() = nullptr;
} // namespace

namespace duetos::sched
{
void SchedYield()
{
    if (g_on_yield != nullptr)
        g_on_yield();
}
} // namespace duetos::sched

namespace
{

using namespace duetos;
using namespace duetos::net::wireless;
using duetos::core::ErrorCode;

constexpr u8 kStaMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x66};
constexpr char kPass[] = "correct horse battery";

// The station's driver: hands frames to one fake AP and records the calls.
struct Rig
{
    test::FakeAp ap;
    WirelessDevice wdev;
    u32 assoc_calls;
    WirelessAssocRequest assoc;
    WirelessKeyInstallRequest pairwise;
    u32 pairwise_installs;
    WirelessKeyInstallRequest group;
    u32 group_installs;
};

Rig g_rig;

Rig* RigOf(WirelessDevice* wdev)
{
    return static_cast<Rig*>(wdev->ops.drv_ctx);
}

core::Result<void> OpAssociate(WirelessDevice* wdev, const WirelessAssocRequest& req)
{
    ++RigOf(wdev)->assoc_calls;
    RigOf(wdev)->assoc = req;
    return {};
}

core::Result<void> OpInstallKey(WirelessDevice* wdev, const WirelessKeyInstallRequest& req)
{
    Rig* rig = RigOf(wdev);
    if (req.key_index == 0u)
    {
        rig->pairwise = req;
        ++rig->pairwise_installs;
    }
    else
    {
        rig->group = req;
        ++rig->group_installs;
    }
    return {};
}

core::Result<void> OpSendEapol(WirelessDevice* wdev, const u8* frame, u32 frame_len)
{
    Rig* rig = RigOf(wdev);
    if (rig->ap.state != test::FakeApState::SentM1)
        return test::FakeApProcessM4(&rig->ap, frame, frame_len);
    u8 m3[512] = {};
    auto r = test::FakeApProcessM2BuildM3(&rig->ap, frame, frame_len, m3, sizeof(m3));
    if (!r.has_value())
        return core::Err{r.error()};
    WirelessFrameRx rx{};
    rx.frame = m3;
    rx.frame_len = r.value();
    return WirelessDeliverEapol(wdev, rx);
}

Rig& FreshRig()
{
    g_rig = {};
    std::memcpy(g_rig.wdev.mac, kStaMac, 6);
    g_rig.wdev.op_state = WirelessOpState::Idle;
    g_rig.wdev.ops.drv_ctx = &g_rig;
    g_rig.wdev.ops.Associate = OpAssociate;
    g_rig.wdev.ops.InstallKey = OpInstallKey;
    g_rig.wdev.ops.SendEapolFrame = OpSendEapol;
    g_on_yield = nullptr;
    return g_rig;
}

void DeliverApBeacon(Rig& rig, i32 rssi_dbm)
{
    u8 frame[256] = {};
    WirelessFrameRx rx{};
    rx.frame = frame;
    rx.frame_len = test::FakeApBuildBeacon(&rig.ap, frame, sizeof(frame));
    rx.rssi_dbm = rssi_dbm;
    rx.channel = rig.ap.channel;
    EXPECT_TRUE(rx.frame_len > 0u);
    EXPECT_TRUE(WirelessDeliverBeacon(&rig.wdev, rx).has_value());
}

MlmeConnectRequest JoinRequest(const char* ssid, const char* pass)
{
    MlmeConnectRequest req{};
    req.ssid_len = static_cast<u8>(std::strlen(ssid));
    std::memcpy(req.ssid, ssid, req.ssid_len);
    std::memcpy(req.passphrase, pass, std::strlen(pass));
    return req;
}

core::Result<void> RunHandshake(Rig& rig)
{
    u8 m1[256] = {};
    auto r = test::FakeApBuildM1(&rig.ap, kStaMac, m1, sizeof(m1));
    EXPECT_TRUE(r.has_value());
    WirelessFrameRx rx{};
    rx.frame = m1;
    rx.frame_len = r.has_value() ? r.value() : 0u;
    return WirelessDeliverEapol(&rig.wdev, rx);
}

// ---------------------------------------------------------------------------
// Group key installation from message 3
// ---------------------------------------------------------------------------

// The GTK is installed with the sequence counter the AP announced, so frames
// it sent before we joined stay replays.
void TestGroupKeyInstalledWithItsCounter()
{
    Rig& rig = FreshRig();
    const u8 bssid[6] = {0x02, 0xAA, 0, 0, 0, 1};
    EXPECT_TRUE(test::FakeApInit(&rig.ap, "counter", kPass, bssid, 6).has_value());
    const u8 rsc[8] = {0x34, 0x12, 0, 0, 0, 0, 0, 0};
    std::memcpy(rig.ap.gtk_rsc, rsc, sizeof(rsc));
    DeliverApBeacon(rig, -50);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("counter", kPass)).has_value());
    EXPECT_TRUE(RunHandshake(rig).has_value());
    EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(rig.group_installs, 1u);
    EXPECT_EQ(static_cast<u32>(rig.group.key_index), 1u);
    EXPECT_EQ(std::memcmp(rig.group.key, test::FakeApInstalledGtk(&rig.ap), 16), 0);
    EXPECT_EQ(std::memcmp(rig.group.rsc, rsc, sizeof(rsc)), 0);
}

// Key ID 0 belongs to the pairwise key. A GTK KDE that names it must not
// replace the pairwise key in the driver.
void TestGroupKeyIdZeroKeepsPairwiseKey()
{
    Rig& rig = FreshRig();
    const u8 bssid[6] = {0x02, 0xAA, 0, 0, 0, 2};
    EXPECT_TRUE(test::FakeApInit(&rig.ap, "zero", kPass, bssid, 6).has_value());
    rig.ap.gtk_index = 0;
    DeliverApBeacon(rig, -50);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("zero", kPass)).has_value());
    EXPECT_TRUE(RunHandshake(rig).has_value());
    EXPECT_EQ(rig.pairwise_installs, 1u);
    EXPECT_EQ(rig.group_installs, 0u);
    EXPECT_EQ(std::memcmp(rig.pairwise.key, test::FakeApInstalledTk(&rig.ap), 16), 0);
}

// ---------------------------------------------------------------------------
// Choosing an access point when several share the network name
// ---------------------------------------------------------------------------

struct Bss
{
    const u8* ssid;
    u8 ssid_len;
    u8 bssid_low;     // BSSID 02:BB:00:00:00:<low>
    const u8* rsn_ie; // null = no RSN element
    u32 rsn_ie_len;
    u16 capability;
    i32 rssi_dbm;
};

void DeliverBss(WirelessDevice* wdev, const Bss& bss)
{
    u8 f[512] = {0x80, 0x00};
    std::memset(f + 4, 0xFF, 6);
    const u8 mac[6] = {0x02, 0xBB, 0, 0, 0, bss.bssid_low};
    std::memcpy(f + 10, mac, 6);
    std::memcpy(f + 16, mac, 6);
    f[32] = 100; // beacon interval
    f[34] = static_cast<u8>(bss.capability & 0xFFu);
    f[35] = static_cast<u8>(bss.capability >> 8u);
    u32 o = 36;
    f[o++] = kIeSsid;
    f[o++] = bss.ssid_len;
    std::memcpy(f + o, bss.ssid, bss.ssid_len);
    o += bss.ssid_len;
    f[o++] = kIeDsParamSet;
    f[o++] = 1;
    f[o++] = 6;
    if (bss.rsn_ie != nullptr)
    {
        std::memcpy(f + o, bss.rsn_ie, bss.rsn_ie_len);
        o += bss.rsn_ie_len;
    }
    WirelessFrameRx rx{};
    rx.frame = f;
    rx.frame_len = o;
    rx.rssi_dbm = bss.rssi_dbm;
    rx.channel = 6;
    EXPECT_TRUE(WirelessDeliverBeacon(wdev, rx).has_value());
}

// CCMP-128 RSN element with any number of AKMs.
struct Rsn
{
    u8 ie[128];
    u32 len;
};

Rsn MakeRsn(u16 capabilities, std::initializer_list<u8> akms)
{
    Rsn r{};
    const u8 head[] = {kIeRsn, 0, 1, 0, 0, 0x0F, 0xAC, kCipherCcmp128, 1, 0, 0, 0x0F, 0xAC, kCipherCcmp128};
    std::memcpy(r.ie, head, sizeof(head));
    r.len = sizeof(head);
    r.ie[r.len++] = static_cast<u8>(akms.size());
    r.ie[r.len++] = 0;
    for (const u8 a : akms)
    {
        const u8 suite[4] = {0, 0x0F, 0xAC, a};
        std::memcpy(r.ie + r.len, suite, 4);
        r.len += 4;
    }
    r.ie[r.len++] = static_cast<u8>(capabilities & 0xFFu);
    r.ie[r.len++] = static_cast<u8>(capabilities >> 8u);
    r.ie[1] = static_cast<u8>(r.len - 2u);
    return r;
}

Rsn MakeRsn(u16 capabilities, u8 akm)
{
    return MakeRsn(capabilities, {akm});
}

// The same element with six PMKIDs: longer than the copy the station keeps.
Rsn TooLongToCapture(Rsn r)
{
    const u8 pmkids[2] = {6, 0};
    std::memcpy(r.ie + r.len, pmkids, 2);
    r.len += 2u + 6u * 16u;
    r.ie[1] = static_cast<u8>(r.len - 2u);
    return r;
}

void DeliverNamed(WirelessDevice* wdev, const char* ssid, u8 bssid_low, const Rsn* rsn, i32 rssi_dbm = 0)
{
    Bss b{};
    b.ssid = reinterpret_cast<const u8*>(ssid);
    b.ssid_len = static_cast<u8>(std::strlen(ssid));
    b.bssid_low = bssid_low;
    b.rsn_ie = rsn != nullptr ? rsn->ie : nullptr;
    b.rsn_ie_len = rsn != nullptr ? rsn->len : 0u;
    b.capability = static_cast<u16>(kCapEss | (rsn != nullptr ? kCapPrivacy : 0u));
    b.rssi_dbm = rssi_dbm;
    DeliverBss(wdev, b);
}

bool JoinedBssid(const WirelessDevice& wdev, u8 bssid_low)
{
    const u8 mac[6] = {0x02, 0xBB, 0, 0, 0, bssid_low};
    return std::memcmp(wdev.connected_bssid, mac, 6) == 0;
}

// An entry this station cannot use must not end the search: enterprise-only,
// WEP, and an RSN element too long to check message 3 against.
void TestUnusableTwinIsSkipped()
{
    const Rsn enterprise = MakeRsn(0, kAkm8021x);
    const Rsn psk = MakeRsn(0, kAkmPsk);
    {
        Rig& rig = FreshRig();
        DeliverNamed(&rig.wdev, "home", 1, &enterprise);
        DeliverNamed(&rig.wdev, "home", 2, &psk);
        EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
        EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Handshaking);
        EXPECT_EQ(rig.assoc_calls, 1u);
        EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
        // Message 3 is checked against the chosen AP's element, not the twin's.
        EXPECT_EQ(rig.wdev.bss_rsn_ie_len, psk.len);
        EXPECT_EQ(std::memcmp(rig.wdev.bss_rsn_ie, psk.ie, psk.len), 0);
    }
    {
        Rig& rig = FreshRig();
        Bss wep{};
        wep.ssid = reinterpret_cast<const u8*>("home");
        wep.ssid_len = 4;
        wep.bssid_low = 1;
        wep.capability = kCapEss | kCapPrivacy;
        DeliverBss(&rig.wdev, wep);
        const Rsn oversized = TooLongToCapture(psk);
        DeliverNamed(&rig.wdev, "home", 2, &oversized);
        DeliverNamed(&rig.wdev, "home", 3, &psk);
        EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
        EXPECT_TRUE(JoinedBssid(rig.wdev, 3));
    }
    {
        // An open network asked for without a passphrase: a secured twin is
        // no reason to refuse it.
        Rig& rig = FreshRig();
        DeliverNamed(&rig.wdev, "cafe", 1, &psk);
        DeliverNamed(&rig.wdev, "cafe", 2, nullptr);
        EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("cafe", "")).has_value());
        EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Connected);
        EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
    }
    {
        // Only unusable entries: the reason of the first one is reported.
        Rig& rig = FreshRig();
        DeliverNamed(&rig.wdev, "work", 1, &enterprise);
        DeliverNamed(&rig.wdev, "work", 2, nullptr);
        auto r = MlmeConnect(&rig.wdev, JoinRequest("work", kPass));
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), ErrorCode::Unsupported);
        EXPECT_EQ(rig.assoc_calls, 0u);
    }
}

// Among usable entries SAE wins, whatever was heard first.
void TestSaePreferredOverPsk()
{
    const Rsn psk = MakeRsn(0, kAkmPsk);
    const Rsn sae = MakeRsn(kRsnCapMfpr | kRsnCapMfpc, kAkmSae);
    Rig& rig = FreshRig();
    rig.wdev.ops.verifies_mgmt_protection = true;
    DeliverNamed(&rig.wdev, "home", 1, &psk);
    DeliverNamed(&rig.wdev, "home", 2, &sae);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
    EXPECT_EQ(rig.wdev.active_akm, EapolAkmSuite::Sae);
    EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
}

// A driver without SAE next to a WPA3-only AP must not fall back to a PSK
// entry of the same name: a fake AP could collect a handshake there and guess
// the passphrase offline.
void TestNoPskFallbackBesideWpa3OnlyAp()
{
    const Rsn psk = MakeRsn(0, kAkmPsk);
    const Rsn sae = MakeRsn(kRsnCapMfpr | kRsnCapMfpc, kAkmSae);
    const Rsn transition_mfpr = MakeRsn(kRsnCapMfpr | kRsnCapMfpc, {kAkmPsk, kAkmSae});
    const Rsn* const kWpa3Only[] = {&sae, &transition_mfpr};
    for (const Rsn* wpa3 : kWpa3Only)
    {
        for (const bool psk_first : {false, true})
        {
            Rig& rig = FreshRig();
            if (psk_first)
                DeliverNamed(&rig.wdev, "home", 1, &psk);
            DeliverNamed(&rig.wdev, "home", 2, wpa3);
            if (!psk_first)
                DeliverNamed(&rig.wdev, "home", 1, &psk);
            auto r = MlmeConnect(&rig.wdev, JoinRequest("home", kPass));
            EXPECT_FALSE(r.has_value());
            if (!r.has_value())
                EXPECT_EQ(r.error(), ErrorCode::Unsupported);
            EXPECT_EQ(rig.assoc_calls, 0u);
        }
    }

    // A WPA3 network of another name has no say.
    Rig& rig = FreshRig();
    DeliverNamed(&rig.wdev, "neighbour", 2, &sae);
    DeliverNamed(&rig.wdev, "home", 1, &psk);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
    EXPECT_TRUE(JoinedBssid(rig.wdev, 1));
}

// The other WPA3-Personal AKMs, and SAE behind a long AKM list, name a WPA3
// network just as well, also for a driver that could do plain SAE.
void TestNoPskFallbackBesideOtherWpa3Akms()
{
    const u16 caps = kRsnCapMfpr | kRsnCapMfpc;
    const Rsn psk = MakeRsn(0, kAkmPsk);
    struct Case
    {
        Rsn wpa3;
        bool usable_with_pmf;
    };
    const Case kCases[] = {
        {MakeRsn(caps, kAkmFtSae), false},
        {MakeRsn(caps, kAkmSaeExtKey), false},
        {MakeRsn(caps, kAkmFtSaeExtKey), false},
        {MakeRsn(caps, {kAkm8021x, kAkmFt8021x, kAkm8021xSha256, kAkmFt8021xSha384, kAkmFtSae}), false},
        {MakeRsn(caps, {kAkm8021x, kAkmFt8021x, kAkm8021xSha256, kAkmFt8021xSha384, kAkmSae}), true},
    };
    for (const Case& c : kCases)
    {
        for (const bool pmf : {false, true})
        {
            Rig& rig = FreshRig();
            rig.wdev.ops.verifies_mgmt_protection = pmf;
            DeliverNamed(&rig.wdev, "home", 2, &c.wpa3);
            DeliverNamed(&rig.wdev, "home", 1, &psk);
            EXPECT_TRUE(rig.wdev.scan_results[0].security == WirelessSecurity::Wpa3 ||
                        rig.wdev.scan_results[0].security == WirelessSecurity::Wpa3Ent);
            auto r = MlmeConnect(&rig.wdev, JoinRequest("home", kPass));
            EXPECT_EQ(rig.assoc_calls, 0u); // no association with the PSK twin
            if (pmf && c.usable_with_pmf)
            {
                EXPECT_TRUE(r.has_value());
                EXPECT_EQ(rig.wdev.active_akm, EapolAkmSuite::Sae);
                EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
                continue;
            }
            EXPECT_FALSE(r.has_value());
            if (!r.has_value())
                EXPECT_EQ(r.error(), ErrorCode::Unsupported);
        }
    }

    // An 802.1X access point with a long list is no WPA3-Personal network.
    const Rsn enterprise = MakeRsn(0, {kAkm8021x, kAkmFt8021x, kAkm8021xSha256, kAkmFt8021xSha384, kAkmFils});
    Rig& rig = FreshRig();
    DeliverNamed(&rig.wdev, "home", 2, &enterprise);
    DeliverNamed(&rig.wdev, "home", 1, &psk);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
    EXPECT_TRUE(JoinedBssid(rig.wdev, 1));
}

// The security label looks at the whole AKM list, and only at suites with the
// standard's OUI.
void TestSecurityLabelOfLongAkmLists()
{
    struct Case
    {
        Rsn rsn;
        WirelessSecurity label;
    };
    Case cases[] = {
        {MakeRsn(0, {kAkmPsk, kAkmFtPsk, kAkmPskSha256, kAkmTdls, kAkmOwe}), WirelessSecurity::Wpa3},
        {MakeRsn(0, {kAkmPsk, kAkmFtPsk, kAkmPskSha256, kAkmTdls, kAkm8021x}), WirelessSecurity::Wpa2Ent},
        {MakeRsn(0, {kAkmPsk, kAkmFtPsk, kAkmPskSha256, kAkmSae, kAkmFils}), WirelessSecurity::Wpa3Ent},
        {MakeRsn(0, {kAkmPsk, kAkmFtPsk, kAkmPskSha256, kAkmTdls, kAkmApPeerKey}), WirelessSecurity::Wpa2},
        {MakeRsn(0, {kAkmPsk, kAkm8021x}), WirelessSecurity::Wpa2},
    };
    cases[4].rsn.ie[20] = 0x50; // the second suite becomes a vendor's 00-50-AC:1
    for (const Case& c : cases)
    {
        Rig& rig = FreshRig();
        DeliverNamed(&rig.wdev, "home", 1, &c.rsn);
        EXPECT_EQ(rig.wdev.scan_results[0].security, c.label);
    }
}

// ---------------------------------------------------------------------------
// The scan table and the end of a scan
// ---------------------------------------------------------------------------

const BeaconParsed* FindEntry(const WirelessDevice& wdev, const char* ssid)
{
    for (u32 i = 0; i < wdev.scan_result_count; ++i)
        if (std::strcmp(wdev.scan_results[i].ssid, ssid) == 0)
            return &wdev.scan_results[i];
    return nullptr;
}

bool HasBssid(const WirelessDevice& wdev, u8 bssid_low)
{
    for (u32 i = 0; i < wdev.scan_result_count; ++i)
        if (wdev.scan_results[i].bssid[5] == bssid_low)
            return true;
    return false;
}

void TestStrongNetworkReplacesWeakest()
{
    const Rsn psk = MakeRsn(0, kAkmPsk);
    Rig& rig = FreshRig();
    for (u32 i = 0; i < kWdevMaxScanResults; ++i)
    {
        time::g_host_ticks = 100u + i;
        DeliverNamed(&rig.wdev, "noise", static_cast<u8>(i), &psk, -90);
    }
    // Heard again: BSSID 0 is now the most recently seen of the weak ones.
    time::g_host_ticks = 500;
    DeliverNamed(&rig.wdev, "noise", 0, &psk, -90);
    DeliverNamed(&rig.wdev, "home", 200, &psk, -40);
    EXPECT_NE(FindEntry(rig.wdev, "home"), nullptr);
    EXPECT_EQ(rig.wdev.scan_result_count, kWdevMaxScanResults);
    EXPECT_TRUE(HasBssid(rig.wdev, 0));
    EXPECT_FALSE(HasBssid(rig.wdev, 1)); // the oldest of equally weak ones went

    // Not stronger than the weakest entry: nothing is replaced.
    DeliverNamed(&rig.wdev, "late", 201, &psk, -90);
    DeliverNamed(&rig.wdev, "faint", 202, &psk, -95);
    EXPECT_EQ(FindEntry(rig.wdev, "late"), nullptr);
    EXPECT_EQ(FindEntry(rig.wdev, "faint"), nullptr);

    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
    EXPECT_TRUE(JoinedBssid(rig.wdev, 200));
    time::g_host_ticks = 0;
}

// Among equally good entries the stronger signal wins.
void TestStrongerApOfSameNetworkIsJoined()
{
    const Rsn psk = MakeRsn(0, kAkmPsk);
    Rig& rig = FreshRig();
    DeliverNamed(&rig.wdev, "home", 1, &psk, -80);
    DeliverNamed(&rig.wdev, "home", 2, &psk, -45);
    DeliverNamed(&rig.wdev, "home", 3, &psk, -60);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
    EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
}

// A later beacon of a stored access point must not make the table say less
// than it did: the name, or that the network is a WPA3 one.
void TestStoredEntryIsNotWeakened()
{
    const u16 caps = kRsnCapMfpr | kRsnCapMfpc;
    const Rsn psk = MakeRsn(0, kAkmPsk);
    const Rsn sae = MakeRsn(caps, kAkmSae);
    const Rsn ft_sae = MakeRsn(caps, kAkmFtSae);
    const u8 zeros[4] = {};
    // Both ways to hide a name: no octets, or as many NULs as it has octets.
    for (const u8 hidden_len : {u8{0}, u8{4}})
    {
        Rig& rig = FreshRig();
        Bss hidden{};
        hidden.ssid = zeros;
        hidden.ssid_len = hidden_len;
        hidden.bssid_low = 1;
        hidden.rsn_ie = psk.ie;
        hidden.rsn_ie_len = psk.len;
        hidden.capability = kCapEss | kCapPrivacy;
        hidden.rssi_dbm = -70;
        DeliverBss(&rig.wdev, hidden);
        EXPECT_TRUE(rig.wdev.scan_results[0].hidden_ssid);
        DeliverNamed(&rig.wdev, "home", 1, &psk, -60); // probe response: now the name is known
        DeliverBss(&rig.wdev, hidden);
        EXPECT_EQ(rig.wdev.scan_result_count, 1u);
        EXPECT_EQ(rig.wdev.scan_results[0].rssi_dbm, -70);
        EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
        EXPECT_TRUE(JoinedBssid(rig.wdev, 1));
    }

    // Same access point and name, weaker security: the first claim stands.
    {
        Rig& rig = FreshRig();
        DeliverNamed(&rig.wdev, "home", 1, &ft_sae);
        DeliverNamed(&rig.wdev, "home", 1, &psk);
        EXPECT_FALSE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
        EXPECT_EQ(rig.assoc_calls, 0u);
    }
    {
        Rig& rig = FreshRig();
        rig.wdev.ops.verifies_mgmt_protection = true;
        DeliverNamed(&rig.wdev, "home", 1, &sae);
        DeliverNamed(&rig.wdev, "home", 1, &ft_sae);
        EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
        EXPECT_EQ(rig.wdev.active_akm, EapolAkmSuite::Sae);
    }

    // A forged beacon with the real access point's address and another name,
    // before or after the real one, must not hide it from the choice.
    for (const bool forged_first : {false, true})
    {
        for (const Rsn* forged : {&psk, &sae})
        {
            Rig& rig = FreshRig();
            rig.wdev.ops.verifies_mgmt_protection = true;
            if (forged_first)
                DeliverNamed(&rig.wdev, "zzz", 2, forged);
            DeliverNamed(&rig.wdev, "home", 2, &sae);
            if (!forged_first)
                DeliverNamed(&rig.wdev, "zzz", 2, forged);
            DeliverNamed(&rig.wdev, "home", 1, &psk);
            EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
            EXPECT_EQ(rig.wdev.active_akm, EapolAkmSuite::Sae);
            EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
        }
    }
}

// A forged beacon can copy the address and the name of the real access point.
// One that offers PSK beside WPA3 must not take the place of a WPA3 element
// that leaves no PSK to join with, whichever is heard last.
void TestCopiedBssidDoesNotOpenPsk()
{
    const u16 pmf_required = kRsnCapMfpr | kRsnCapMfpc;
    struct Case
    {
        bool driver_verifies_pmf;
        Rsn real;
        Rsn forged;
    };
    const Rsn psk_sae = MakeRsn(0, {kAkmPsk, kAkmSae});
    const Case kCases[] = {
        {false, MakeRsn(pmf_required, kAkmSae), psk_sae},
        {false, MakeRsn(pmf_required, kAkmFtSae), psk_sae},
        {false, MakeRsn(pmf_required, kAkmSaeExtKey), psk_sae},
        {false, MakeRsn(pmf_required, kAkmFtSaeExtKey), psk_sae},
        // Lists PSK too, but demands the PMF this driver cannot do.
        {false, MakeRsn(pmf_required, {kAkmPsk, kAkmSae}), psk_sae},
        // Would allow PSK, but message 3 could not be checked against it.
        {false, TooLongToCapture(psk_sae), psk_sae},
        {true, MakeRsn(pmf_required, kAkmFtSae), MakeRsn(0, {kAkmPsk, kAkmFtSae})},
        {true, MakeRsn(pmf_required, kAkmSaeExtKey), MakeRsn(0, {kAkmPsk, kAkmSaeExtKey})},
        {true, MakeRsn(pmf_required, kAkmFtSaeExtKey), MakeRsn(kRsnCapMfpc, {kAkmPskSha256, kAkmFtSaeExtKey})},
    };
    for (const Case& c : kCases)
    {
        for (const bool forged_first : {false, true})
        {
            for (const bool name_the_bssid : {false, true})
            {
                Rig& rig = FreshRig();
                rig.wdev.ops.verifies_mgmt_protection = c.driver_verifies_pmf;
                DeliverNamed(&rig.wdev, "home", 2, forged_first ? &c.forged : &c.real);
                DeliverNamed(&rig.wdev, "home", 2, forged_first ? &c.real : &c.forged);
                MlmeConnectRequest req = JoinRequest("home", kPass);
                if (name_the_bssid)
                    std::memcpy(req.desired_bssid, rig.wdev.scan_results[0].bssid, 6);
                auto r = MlmeConnect(&rig.wdev, req);
                EXPECT_FALSE(r.has_value());
                if (!r.has_value())
                    EXPECT_EQ(r.error(), ErrorCode::Unsupported);
                EXPECT_EQ(rig.assoc_calls, 0u);
            }
        }
    }

    // A real network in transition mode is still joined with WPA2-PSK by a
    // driver without SAE.
    Rig& rig = FreshRig();
    DeliverNamed(&rig.wdev, "home", 2, &psk_sae);
    DeliverNamed(&rig.wdev, "home", 2, &psk_sae);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
    EXPECT_EQ(rig.wdev.active_akm, EapolAkmSuite::Psk);
}

Rsn g_scan_rsn;
u32 g_scan_id;

// What a driver keeps of a scan request to report its end later.
void RememberScan(const WirelessScanRequest& req)
{
    g_scan_id = req.scan_id;
}

// A scan for one network: its entry survives any number of stronger strangers
// and gets in although the table is full of them.
void TestDirectedScanKeepsWantedNetwork()
{
    for (const bool wanted_first : {true, false})
    {
        Rig& rig = FreshRig();
        g_scan_rsn = MakeRsn(0, kAkmPsk);
        static bool s_wanted_first;
        s_wanted_first = wanted_first;
        rig.wdev.ops.Scan = [](WirelessDevice* w, const WirelessScanRequest& issued) -> core::Result<void>
        {
            RememberScan(issued);
            if (s_wanted_first)
                DeliverNamed(w, "home", 200, &g_scan_rsn, -85);
            for (u32 i = 0; i < 2u * kWdevMaxScanResults; ++i)
                DeliverNamed(w, "noise", static_cast<u8>(i), &g_scan_rsn, -30);
            if (!s_wanted_first)
                DeliverNamed(w, "home", 200, &g_scan_rsn, -85);
            // The same AP's beacon that hides the name adds nothing.
            DeliverNamed(w, "", 200, &g_scan_rsn, -85);
            WirelessDeliverScanComplete(w, g_scan_id);
            return {};
        };
        WirelessScanRequest req{};
        std::strcpy(req.ssid_filter, "home");
        time::g_host_tick_step = 1;
        EXPECT_TRUE(MlmeScanAndWait(&rig.wdev, req, 50).has_value());
        time::g_host_tick_step = 0;
        time::g_host_ticks = 0;
        EXPECT_NE(FindEntry(rig.wdev, "home"), nullptr);
    }
}

// The wanted network's WPA3 entry gets in, however weak, although a full table
// holds stronger WPA2 entries of the same name: it is what rules those out.
void TestDirectedScanKeepsEveryWpa3Akm()
{
    for (const u8 akm : {kAkmSae, kAkmFtSae, kAkmSaeExtKey, kAkmFtSaeExtKey})
    {
        Rig& rig = FreshRig();
        const Rsn psk = MakeRsn(0, kAkmPsk);
        const Rsn wpa3 = MakeRsn(kRsnCapMfpr | kRsnCapMfpc, akm);
        WirelessScanRequest req{};
        std::strcpy(req.ssid_filter, "home");
        WirelessScanBegin(&rig.wdev, req);
        for (u32 i = 0; i < kWdevMaxScanResults; ++i)
            DeliverNamed(&rig.wdev, "home", static_cast<u8>(i), &psk, -30);
        DeliverNamed(&rig.wdev, "home", 200, &wpa3, -85);
        EXPECT_TRUE(HasBssid(rig.wdev, 200));
        EXPECT_FALSE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
        EXPECT_EQ(rig.assoc_calls, 0u);
    }
}

// A flood of strong forged entries that offer PSK beside SAE must not push the
// one entry out that says the wanted network is WPA3 only.
void TestDirectedScanKeepsWpa3OnlyEntryInFlood()
{
    const Rsn forged = MakeRsn(0, {kAkmPsk, kAkmSae});
    for (const u8 akm : {kAkmSae, kAkmFtSae, kAkmSaeExtKey, kAkmFtSaeExtKey})
    {
        for (const bool real_first : {true, false})
        {
            Rig& rig = FreshRig();
            const Rsn real = MakeRsn(kRsnCapMfpr | kRsnCapMfpc, akm);
            WirelessScanRequest req{};
            std::strcpy(req.ssid_filter, "home");
            WirelessScanBegin(&rig.wdev, req);
            if (real_first)
                DeliverNamed(&rig.wdev, "home", 200, &real, -85);
            for (u32 i = 0; i < 2u * kWdevMaxScanResults; ++i)
                DeliverNamed(&rig.wdev, "home", static_cast<u8>(i), &forged, -30);
            if (!real_first)
                DeliverNamed(&rig.wdev, "home", 200, &real, -85);
            EXPECT_TRUE(HasBssid(rig.wdev, 200));
            EXPECT_FALSE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
            EXPECT_EQ(rig.assoc_calls, 0u);
        }
    }
}

// With a driver that does SAE the forged entries count as much as the real one
// and can push it out. Still no WPA2-PSK join comes of it: a PSK-only fake does
// not get into the table, and the station tries SAE.
void TestFloodOnSaeDriverNeverOpensPsk()
{
    const Rsn forged = MakeRsn(0, {kAkmPsk, kAkmSae});
    const Rsn psk = MakeRsn(0, kAkmPsk);
    for (const u8 akm : {kAkmSae, kAkmFtSae, kAkmSaeExtKey, kAkmFtSaeExtKey})
    {
        for (const bool real_first : {true, false})
        {
            Rig& rig = FreshRig();
            rig.wdev.ops.verifies_mgmt_protection = true;
            const Rsn real = MakeRsn(kRsnCapMfpr | kRsnCapMfpc, akm);
            WirelessScanRequest req{};
            std::strcpy(req.ssid_filter, "home");
            WirelessScanBegin(&rig.wdev, req);
            if (real_first)
                DeliverNamed(&rig.wdev, "home", 200, &real, -85);
            for (u32 i = 0; i < 2u * kWdevMaxScanResults; ++i)
                DeliverNamed(&rig.wdev, "home", static_cast<u8>(i), &forged, -30);
            if (!real_first)
                DeliverNamed(&rig.wdev, "home", 200, &real, -85);
            DeliverNamed(&rig.wdev, "home", 201, &psk, -10);
            EXPECT_FALSE(HasBssid(rig.wdev, 201));
            EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest("home", kPass)).has_value());
            EXPECT_EQ(rig.wdev.active_akm, EapolAkmSuite::Sae);
            EXPECT_EQ(rig.assoc_calls, 0u);
        }
    }
}

u32 g_yields;

// A driver that reports beacons as it hears them: the first one must not end
// the wait, the driver's own "scan complete" (or the timeout) must.
void TestScanWaitsForTheWholeScan()
{
    for (const bool driver_completes : {true, false})
    {
        Rig& rig = FreshRig();
        g_scan_rsn = MakeRsn(0, kAkmPsk);
        g_yields = 0;
        rig.wdev.ops.Scan = [](WirelessDevice* w, const WirelessScanRequest& issued) -> core::Result<void>
        {
            RememberScan(issued);
            DeliverNamed(w, "first", 1, &g_scan_rsn, -50);
            return {};
        };
        static bool s_completes;
        s_completes = driver_completes;
        g_on_yield = []
        {
            ++g_yields;
            if (g_yields == 5u)
                DeliverNamed(&g_rig.wdev, "second", 2, &g_scan_rsn, -50);
            if (g_yields == 8u && s_completes)
                WirelessDeliverScanComplete(&g_rig.wdev, g_scan_id);
        };
        time::g_host_tick_step = 1;
        EXPECT_TRUE(MlmeScanAndWait(&rig.wdev, WirelessScanRequest{}, 50).has_value());
        time::g_host_tick_step = 0;
        time::g_host_ticks = 0;
        g_on_yield = nullptr;
        EXPECT_EQ(rig.wdev.scan_result_count, 2u);
        EXPECT_NE(FindEntry(rig.wdev, "second"), nullptr);
        EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Idle);
        if (driver_completes)
            EXPECT_EQ(g_yields, 8u);
        else
            EXPECT_TRUE(g_yields > 8u);
    }
}

// A driver that reports the end of a scan we already gave up on must not end
// the one that is running now.
void TestLateCompletionOfAnEarlierScan()
{
    Rig& rig = FreshRig();
    g_scan_rsn = MakeRsn(0, kAkmPsk);
    rig.wdev.ops.Scan = [](WirelessDevice*, const WirelessScanRequest& issued) -> core::Result<void>
    {
        RememberScan(issued);
        return {};
    };
    time::g_host_tick_step = 1;
    EXPECT_TRUE(MlmeScanAndWait(&rig.wdev, WirelessScanRequest{}, 5).has_value()); // times out
    static u32 s_first_scan;
    s_first_scan = g_scan_id;
    g_yields = 0;
    g_on_yield = []
    {
        ++g_yields;
        if (g_yields == 1u)
            WirelessDeliverScanComplete(&g_rig.wdev, s_first_scan);
        if (g_yields == 5u)
            DeliverNamed(&g_rig.wdev, "home", 1, &g_scan_rsn, -50);
        if (g_yields == 8u)
            WirelessDeliverScanComplete(&g_rig.wdev, g_scan_id);
    };
    EXPECT_TRUE(MlmeScanAndWait(&rig.wdev, WirelessScanRequest{}, 50).has_value());
    time::g_host_tick_step = 0;
    time::g_host_ticks = 0;
    g_on_yield = nullptr;
    EXPECT_EQ(g_yields, 8u);
    EXPECT_EQ(rig.wdev.scan_result_count, 1u);
}

// ---------------------------------------------------------------------------
// An SSID is 0..32 arbitrary octets (IEEE 802.11-2020 9.4.2.2)
// ---------------------------------------------------------------------------

const char* DisplayName(const BeaconParsed& entry)
{
    // Dependent access: null while the entry has no separate display text.
    return [](const auto& e) -> const char*
    {
        if constexpr (requires { e.ssid_display; })
            return e.ssid_display;
        else
            return nullptr;
    }(entry);
}

void TestNonAsciiNetworkIsJoined()
{
    const char cafe[] = "Caf\xC3\xA9";
    Rig& rig = FreshRig();
    const u8 bssid[6] = {0x02, 0xAA, 0, 0, 0, 9};
    EXPECT_TRUE(test::FakeApInit(&rig.ap, cafe, kPass, bssid, 6).has_value());
    DeliverApBeacon(rig, -50);
    EXPECT_EQ(rig.wdev.scan_result_count, 1u);
    EXPECT_EQ(static_cast<u32>(rig.wdev.scan_results[0].ssid_length), 5u);
    EXPECT_EQ(std::memcmp(rig.wdev.scan_results[0].ssid, cafe, 5), 0);
    const char* shown = DisplayName(rig.wdev.scan_results[0]);
    EXPECT_TRUE(shown != nullptr && std::strcmp(shown, "Caf??") == 0);

    EXPECT_TRUE(MlmeConnect(&rig.wdev, JoinRequest(cafe, kPass)).has_value());
    // The same octets go into the association request and the PSK salt (a wrong
    // salt fails the AP's check of message 2).
    EXPECT_EQ(static_cast<u32>(rig.assoc.ssid_len), 5u);
    EXPECT_EQ(std::memcmp(rig.assoc.ssid, cafe, 5), 0);
    EXPECT_TRUE(rig.wdev.op_state == WirelessOpState::Handshaking && RunHandshake(rig).has_value());
    EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Connected);

    // The replacement text is for people only: it names no network.
    EXPECT_FALSE(MlmeConnect(&rig.wdev, JoinRequest("Caf??", kPass)).has_value());
}

// Bytes that would be harmful in a log or a menu stay out of the display text,
// and do not merge two networks into one.
void TestControlBytesInName()
{
    const Rsn psk = MakeRsn(0, kAkmPsk);
    Rig& rig = FreshRig();
    const u8 with_nul[3] = {'a', 0x00, 'b'};
    const u8 with_esc[3] = {'a', 0x1B, 'b'};
    Bss b{};
    b.ssid = with_nul;
    b.ssid_len = 3;
    b.bssid_low = 1;
    b.rsn_ie = psk.ie;
    b.rsn_ie_len = psk.len;
    b.capability = kCapEss | kCapPrivacy;
    DeliverBss(&rig.wdev, b);
    b.ssid = with_esc;
    b.bssid_low = 2;
    DeliverBss(&rig.wdev, b);
    for (u32 i = 0; i < 2u; ++i)
    {
        const char* shown = DisplayName(rig.wdev.scan_results[i]);
        EXPECT_TRUE(shown != nullptr && std::strcmp(shown, "a?b") == 0);
    }
    MlmeConnectRequest req = JoinRequest("", kPass);
    req.ssid_len = 3;
    std::memcpy(req.ssid, with_esc, 3);
    EXPECT_TRUE(MlmeConnect(&rig.wdev, req).has_value());
    EXPECT_TRUE(JoinedBssid(rig.wdev, 2));
}

} // namespace

int main()
{
    TestGroupKeyInstalledWithItsCounter();
    TestGroupKeyIdZeroKeepsPairwiseKey();
    TestUnusableTwinIsSkipped();
    TestSaePreferredOverPsk();
    TestNoPskFallbackBesideWpa3OnlyAp();
    TestNoPskFallbackBesideOtherWpa3Akms();
    TestSecurityLabelOfLongAkmLists();
    TestStrongNetworkReplacesWeakest();
    TestStrongerApOfSameNetworkIsJoined();
    TestStoredEntryIsNotWeakened();
    TestCopiedBssidDoesNotOpenPsk();
    TestDirectedScanKeepsWantedNetwork();
    TestDirectedScanKeepsEveryWpa3Akm();
    TestDirectedScanKeepsWpa3OnlyEntryInFlood();
    TestFloodOnSaeDriverNeverOpensPsk();
    TestScanWaitsForTheWholeScan();
    TestLateCompletionOfAnEarlierScan();
    TestNonAsciiNetworkIsJoined();
    TestControlBytesInName();
    return ::duetos_host_test::finish_main("wifi_join_networks");
}
