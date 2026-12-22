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

} // namespace

int main()
{
    TestGroupKeyInstalledWithItsCounter();
    TestGroupKeyIdZeroKeepsPairwiseKey();
    return ::duetos_host_test::finish_main("wifi_join_networks");
}
