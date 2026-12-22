// tests/host/test_bt_le_conn.cpp
//
// Host tests for kernel/net/bluetooth/le_conn.{h,cpp}: HCI LE command
// encodings, advertising report + AD parsing, the scan -> connect ->
// encrypt -> disconnect lifecycle of LeConnManager, cancel races, and
// malformed / truncated controller events.

#include "host_test_helper.h"

#include "net/bluetooth/hci.h"
#include "net/bluetooth/le_conn.h"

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

std::vector<std::vector<u8>> g_cmds;
bool g_sink_ok = true;

bool Sink(void*, const u8* cmd, u32 len)
{
    g_cmds.emplace_back(cmd, cmd + len);
    return g_sink_ok;
}

struct Seen
{
    int adv = 0;
    int connected = 0;
    int failed = 0;
    u8 failed_status = 0;
    int disconnected = 0;
    u8 disc_reason = 0;
    int enc = 0;
    bool enc_on = false;
    u16 last_handle = 0;
} g_seen;

u16 Op(const std::vector<u8>& c)
{
    return static_cast<u16>(c[0] | (c[1] << 8));
}

std::vector<u8> Evt(u8 code, std::vector<u8> params)
{
    std::vector<u8> e;
    e.push_back(code);
    e.push_back(static_cast<u8>(params.size()));
    e.insert(e.end(), params.begin(), params.end());
    return e;
}

std::vector<u8> AdvEvt(u8 evt_type, const u8 addr[6], std::vector<u8> ad, i8 rssi)
{
    std::vector<u8> p = {kLeSubEvtAdvertisingReport, 1, evt_type, 0x01};
    p.insert(p.end(), addr, addr + 6);
    p.push_back(static_cast<u8>(ad.size()));
    p.insert(p.end(), ad.begin(), ad.end());
    p.push_back(static_cast<u8>(rssi));
    return Evt(kEvtLeMetaEvent, p);
}

std::vector<u8> ConnEvt(u8 status, u16 handle, const u8 addr[6])
{
    std::vector<u8> p = {kLeSubEvtConnectionComplete,  status, static_cast<u8>(handle & 0xFF),
                         static_cast<u8>(handle >> 8), 0x00,   0x01};
    p.insert(p.end(), addr, addr + 6);
    const u8 tail[7] = {0x0C, 0x00, 0x00, 0x00, 0x90, 0x01, 0x00};
    p.insert(p.end(), tail, tail + 7);
    return Evt(kEvtLeMetaEvent, p);
}

void TestBuilders()
{
    u8 b[64];
    EXPECT_EQ(HciBuildSetEventMask(b, sizeof(b), kHciEventMaskDuetOs), 11u);
    EXPECT_EQ(b[0], 0x01);
    EXPECT_EQ(b[1], 0x0C);
    EXPECT_EQ(b[2], 8);
    EXPECT_EQ(b[3 + 7] & 0x20, 0x20); // LE Meta (bit 61)
    EXPECT_EQ(HciBuildLeSetEventMask(b, sizeof(b), kLeEventMaskDuetOs), 11u);
    EXPECT_EQ(b[1], 0x20);
    EXPECT_EQ(b[3], 0x1F);
    EXPECT_EQ(b[4], 0x02);

    const LeAddress peer{1, {0x11, 0x22, 0x33, 0x44, 0x55, 0xC6}};
    EXPECT_EQ(HciBuildLeCreateConnection(b, sizeof(b), 0x60, 0x30, peer, 0, 6, 12, 0, 400), 28u);
    EXPECT_EQ(b[0], 0x0D);
    EXPECT_EQ(b[1], 0x20);
    EXPECT_EQ(b[3 + 5], 1);                                                                         // peer type
    EXPECT_EQ(b[3 + 11], 0xC6);                                                                     // peer addr MSB
    EXPECT_EQ(b[3 + 19], 0x90);                                                                     // timeout LSB
    EXPECT_EQ(HciBuildLeCreateConnection(b, sizeof(b), 0x30, 0x60, peer, 0, 6, 12, 0, 400), 0u);    // window > interval
    EXPECT_EQ(HciBuildLeCreateConnection(b, sizeof(b), 0x60, 0x30, peer, 0, 12, 6, 0, 400), 0u);    // min > max
    EXPECT_EQ(HciBuildLeCreateConnection(b, sizeof(b), 0x60, 0x30, peer, 0, 6, 0x0C80, 4, 10), 0u); // timeout too short
    EXPECT_EQ(HciBuildLeCreateConnection(b, 10, 0x60, 0x30, peer, 0, 6, 12, 0, 400), 0u);           // no room

    EXPECT_EQ(HciBuildLeCreateConnectionCancel(b, sizeof(b)), 3u);
    EXPECT_EQ(b[0], 0x0E);
    EXPECT_EQ(HciBuildDisconnect(b, sizeof(b), 0x0040, 0x13), 6u);
    EXPECT_EQ(b[0], 0x06);
    EXPECT_EQ(b[1], 0x04);
    EXPECT_EQ(b[5], 0x13);
    EXPECT_EQ(HciBuildDisconnect(b, sizeof(b), 0x0F00, 0x13), 0u);

    u8 ltk[16], rnd[8];
    for (u32 i = 0; i < 16; ++i)
        ltk[i] = static_cast<u8>(0xA0 + i);
    for (u32 i = 0; i < 8; ++i)
        rnd[i] = static_cast<u8>(i);
    EXPECT_EQ(HciBuildLeEnableEncryption(b, sizeof(b), 0x0041, rnd, 0x1234, ltk), 31u);
    EXPECT_EQ(b[0], 0x19);
    EXPECT_EQ(b[3], 0x41);
    EXPECT_EQ(b[3 + 2 + 7], 7);
    EXPECT_EQ(b[3 + 10], 0x34);
    EXPECT_EQ(b[3 + 12], 0xA0);
    EXPECT_EQ(b[3 + 27], 0xAF);
}

void TestAdParsing()
{
    const u8 ad[] = {0x02, 0x01, 0x06,                                    // flags
                     0x05, 0x03, 0x12, 0x18, 0x0F, 0x18,                  // UUIDs 0x1812 HID, 0x180F battery
                     0x03, 0x19, 0xC1, 0x03,                              // appearance 0x03C1 keyboard
                     0x08, 0x09, 'K',  'e',  'y',  'b',  0x01, 'r', 'd'}; // name with a control byte
    LeAdvData d{};
    EXPECT_TRUE(LeParseAdvData(ad, sizeof(ad), &d));
    EXPECT_TRUE(d.has_flags && d.flags == 0x06);
    EXPECT_EQ(d.uuid16_count, 2);
    EXPECT_TRUE(LeAdvHasUuid16(d, 0x1812));
    EXPECT_FALSE(LeAdvHasUuid16(d, 0x180A));
    EXPECT_TRUE(d.has_appearance && d.appearance == 0x03C1);
    EXPECT_STREQ(d.name, "Keyb?rd");
    EXPECT_TRUE(d.name_complete);

    // Overrunning structure: earlier fields kept, walk reports failure.
    const u8 bad[] = {0x02, 0x01, 0x05, 0x09, 0x09, 'a'};
    LeAdvData e{};
    EXPECT_FALSE(LeParseAdvData(bad, sizeof(bad), &e));
    EXPECT_TRUE(e.has_flags);
    // Odd-length UUID list ignores the trailing byte.
    const u8 odd[] = {0x04, 0x02, 0x12, 0x18, 0xFF};
    LeAdvData f{};
    EXPECT_TRUE(LeParseAdvData(odd, sizeof(odd), &f));
    EXPECT_EQ(f.uuid16_count, 1);
    // Zero-length terminator.
    const u8 term[] = {0x00, 0xFF, 0xFF};
    LeAdvData g{};
    EXPECT_TRUE(LeParseAdvData(term, sizeof(term), &g));
    // A shortened name never replaces a complete one.
    const u8 names[] = {0x03, 0x09, 'A', 'B', 0x02, 0x08, 'Z'};
    LeAdvData h{};
    EXPECT_TRUE(LeParseAdvData(names, sizeof(names), &h));
    EXPECT_STREQ(h.name, "AB");
}

void TestLifecycle()
{
    g_cmds.clear();
    g_seen = {};
    static LeConnManager m;
    m.Reset();
    m.SetCommandSink(Sink, nullptr);
    LeConnListener l{};
    l.on_adv = [](void*, const LeScanResult&) { ++g_seen.adv; };
    l.on_connected = [](void*, const LeConnection& c)
    {
        ++g_seen.connected;
        g_seen.last_handle = c.handle;
    };
    l.on_connect_failed = [](void*, u8 s)
    {
        ++g_seen.failed;
        g_seen.failed_status = s;
    };
    l.on_disconnected = [](void*, u16, u8 r)
    {
        ++g_seen.disconnected;
        g_seen.disc_reason = r;
    };
    l.on_encryption = [](void*, u16, u8, bool on)
    {
        ++g_seen.enc;
        g_seen.enc_on = on;
    };
    m.SetListener(l);

    EXPECT_TRUE(m.ConfigureController());
    EXPECT_EQ(g_cmds.size(), 2u);

    g_cmds.clear();
    EXPECT_TRUE(m.StartScan(true, 0x60, 0x30, true));
    EXPECT_TRUE(m.State() == LeManagerState::Scanning);
    REQUIRE(g_cmds.size() == 2u);
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLeController, kOcfLeSetScanParameters));
    EXPECT_EQ(g_cmds[0][3], kLeScanTypeActive);
    EXPECT_EQ(Op(g_cmds[1]), HciOpcode(kOgfLeController, kOcfLeSetScanEnable));
    EXPECT_FALSE(m.StartScan(true, 0x30, 0x60, true)); // window > interval

    const u8 kbd[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0xC6};
    auto adv = AdvEvt(kLeAdvInd, kbd, {0x02, 0x01, 0x06, 0x03, 0x03, 0x12, 0x18}, -40);
    EXPECT_TRUE(m.HandleEvent(adv.data(), static_cast<u32>(adv.size())));
    auto rsp = AdvEvt(kLeAdvScanRsp, kbd, {0x04, 0x09, 'K', 'B', 'D'}, -42);
    EXPECT_TRUE(m.HandleEvent(rsp.data(), static_cast<u32>(rsp.size())));
    EXPECT_EQ(g_seen.adv, 2);
    EXPECT_EQ(m.ScanResultCount(), 1u);
    const LeScanResult* r = m.ScanResultAt(0);
    REQUIRE(r != nullptr);
    EXPECT_TRUE(r->connectable);
    EXPECT_TRUE(LeAdvHasUuid16(r->ad, 0x1812));
    EXPECT_STREQ(r->ad.name, "KBD");
    EXPECT_EQ(r->rssi, -42);

    // Fill and overflow the result table: oldest entry is evicted.
    for (u32 i = 0; i < kLeMaxScanResults + 2; ++i)
    {
        const u8 a[6] = {static_cast<u8>(i), 0x10, 0x20, 0x30, 0x40, 0xC0};
        auto e = AdvEvt(kLeAdvNonconnInd, a, {}, -80);
        m.HandleEvent(e.data(), static_cast<u32>(e.size()));
    }
    EXPECT_EQ(m.ScanResultCount(), kLeMaxScanResults);
    const LeAddress kbd_addr{1, {0x01, 0x02, 0x03, 0x04, 0x05, 0xC6}};
    EXPECT_TRUE(m.FindScanResult(kbd_addr) == nullptr);

    // Connect stops the scan first.
    g_cmds.clear();
    EXPECT_TRUE(m.Connect(kbd_addr, LeDefaultConnParams()));
    REQUIRE(g_cmds.size() == 2u);
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLeController, kOcfLeSetScanEnable));
    EXPECT_EQ(g_cmds[0][3], 0);
    EXPECT_EQ(Op(g_cmds[1]), HciOpcode(kOgfLeController, kOcfLeCreateConnection));
    EXPECT_TRUE(m.State() == LeManagerState::Connecting);
    EXPECT_FALSE(m.Connect(kbd_addr, LeDefaultConnParams())); // already connecting

    auto ce = ConnEvt(0, 0x0040, kbd);
    EXPECT_TRUE(m.HandleEvent(ce.data(), static_cast<u32>(ce.size())));
    EXPECT_EQ(g_seen.connected, 1);
    EXPECT_EQ(g_seen.last_handle, 0x0040);
    EXPECT_TRUE(m.State() == LeManagerState::Idle);
    const LeConnection* c = m.Find(0x0040);
    REQUIRE(c != nullptr);
    EXPECT_EQ(c->interval, 0x000C);
    EXPECT_EQ(c->supervision_timeout, 0x0190);
    EXPECT_TRUE(m.FindByPeer(kbd_addr) == c);
    EXPECT_FALSE(m.Connect(kbd_addr, LeDefaultConnParams())); // already connected
    // Duplicate completion for the same handle ignored.
    const u64 bad0 = m.MalformedEvents();
    m.HandleEvent(ce.data(), static_cast<u32>(ce.size()));
    EXPECT_EQ(m.ConnectionCount(), 1u);
    EXPECT_EQ(m.MalformedEvents(), bad0 + 1);

    // Connection update.
    auto upd =
        Evt(kEvtLeMetaEvent, {kLeSubEvtConnectionUpdateComplete, 0, 0x40, 0x00, 0x18, 0x00, 0x02, 0x00, 0x20, 0x03});
    EXPECT_TRUE(m.HandleEvent(upd.data(), static_cast<u32>(upd.size())));
    EXPECT_EQ(m.Find(0x0040)->interval, 0x0018);
    EXPECT_EQ(m.Find(0x0040)->latency, 2);

    // Encryption.
    g_cmds.clear();
    u8 ltk[16] = {}, rnd[8] = {};
    EXPECT_TRUE(m.StartEncryption(0x0040, ltk, 0, rnd));
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLeController, kOcfLeEnableEncryption));
    EXPECT_FALSE(m.StartEncryption(0x0099, ltk, 0, rnd));
    auto enc = Evt(kEvtEncryptionChange, {0x00, 0x40, 0x00, 0x01});
    EXPECT_TRUE(m.HandleEvent(enc.data(), static_cast<u32>(enc.size())));
    EXPECT_TRUE(g_seen.enc_on);
    EXPECT_TRUE(m.Find(0x0040)->encrypted);
    auto enc_fail = Evt(kEvtEncryptionChange, {0x06, 0x40, 0x00, 0x00});
    EXPECT_TRUE(m.HandleEvent(enc_fail.data(), static_cast<u32>(enc_fail.size())));
    EXPECT_FALSE(g_seen.enc_on);
    EXPECT_FALSE(m.Find(0x0040)->encrypted); // fail-closed: encryption error clears state (gm:s28:00)
    auto refresh = Evt(kEvtEncryptionKeyRefreshComplete, {0x00, 0x40, 0x00});
    EXPECT_TRUE(m.HandleEvent(refresh.data(), static_cast<u32>(refresh.size())));
    EXPECT_TRUE(m.Find(0x0040)->encrypted);
    EXPECT_EQ(g_seen.enc, 3);
    auto refresh_fail = Evt(kEvtEncryptionKeyRefreshComplete, {0x06, 0x40, 0x00});
    EXPECT_TRUE(m.HandleEvent(refresh_fail.data(), static_cast<u32>(refresh_fail.size())));
    EXPECT_FALSE(g_seen.enc_on);
    EXPECT_FALSE(m.Find(0x0040)->encrypted);
    EXPECT_EQ(g_seen.enc, 4);

    // LTK request (peripheral role only) is negatively replied.
    g_cmds.clear();
    auto ltkreq = Evt(kEvtLeMetaEvent, {kLeSubEvtLtkRequest, 0x40, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00});
    EXPECT_TRUE(m.HandleEvent(ltkreq.data(), static_cast<u32>(ltkreq.size())));
    REQUIRE(g_cmds.size() == 1u);
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLeController, kOcfLeLtkRequestNegativeReply));

    // Disconnect.
    g_cmds.clear();
    EXPECT_TRUE(m.Disconnect(0x0040, kHciReasonRemoteUserTerminated));
    EXPECT_FALSE(m.Disconnect(0x0077, kHciReasonRemoteUserTerminated));
    auto dc = Evt(kEvtDisconnectionComplete, {0x00, 0x40, 0x00, 0x16});
    EXPECT_TRUE(m.HandleEvent(dc.data(), static_cast<u32>(dc.size())));
    EXPECT_EQ(g_seen.disconnected, 1);
    EXPECT_EQ(g_seen.disc_reason, 0x16);
    EXPECT_EQ(m.ConnectionCount(), 0u);
    // Unknown handle disconnect is not ours.
    EXPECT_FALSE(m.HandleEvent(dc.data(), static_cast<u32>(dc.size())));
}

void TestCancelAndFailures()
{
    g_cmds.clear();
    g_seen = {};
    static LeConnManager m;
    m.Reset();
    m.SetCommandSink(Sink, nullptr);
    LeConnListener l{};
    l.on_connect_failed = [](void*, u8 s)
    {
        ++g_seen.failed;
        g_seen.failed_status = s;
    };
    l.on_connected = [](void*, const LeConnection&) { ++g_seen.connected; };
    m.SetListener(l);
    const LeAddress peer{0, {1, 2, 3, 4, 5, 6}};
    EXPECT_FALSE(m.CancelConnect());
    EXPECT_TRUE(m.Connect(peer, LeDefaultConnParams()));
    EXPECT_TRUE(m.CancelConnect());
    EXPECT_TRUE(m.State() == LeManagerState::Cancelling);
    auto ce = ConnEvt(kHciStatusUnknownConnectionId, 0, peer.addr);
    EXPECT_TRUE(m.HandleEvent(ce.data(), static_cast<u32>(ce.size())));
    EXPECT_EQ(g_seen.failed, 1);
    EXPECT_EQ(g_seen.failed_status, kHciStatusUnknownConnectionId);
    EXPECT_TRUE(m.State() == LeManagerState::Idle);
    EXPECT_EQ(m.ConnectionCount(), 0u);

    // Command Status error for Create Connection (0x0D: limited resources).
    EXPECT_TRUE(m.Connect(peer, LeDefaultConnParams()));
    const u16 op = HciOpcode(kOgfLeController, kOcfLeCreateConnection);
    auto cs = Evt(kEvtCommandStatus, {0x0D, 1, static_cast<u8>(op & 0xFF), static_cast<u8>(op >> 8)});
    EXPECT_TRUE(m.HandleEvent(cs.data(), static_cast<u32>(cs.size())));
    EXPECT_EQ(g_seen.failed, 2);
    EXPECT_TRUE(m.State() == LeManagerState::Idle);

    // Command Disallowed: a forgotten attempt is stopped so the next one can start.
    EXPECT_TRUE(m.Connect(peer, LeDefaultConnParams()));
    g_cmds.clear();
    auto busy = Evt(kEvtCommandStatus, {0x0C, 1, static_cast<u8>(op & 0xFF), static_cast<u8>(op >> 8)});
    EXPECT_TRUE(m.HandleEvent(busy.data(), static_cast<u32>(busy.size())));
    REQUIRE(g_cmds.size() == 1u);
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLeController, kOcfLeCreateConnectionCancel));

    // Deadline: a refused cancel (queue full) is tried again on the next tick.
    m.Tick(1000);
    EXPECT_TRUE(m.Connect(peer, LeDefaultConnParams(), 500));
    m.Tick(1499);
    EXPECT_TRUE(m.State() == LeManagerState::Connecting);
    g_sink_ok = false;
    m.Tick(1500);
    EXPECT_TRUE(m.State() == LeManagerState::Connecting);
    g_sink_ok = true;
    m.Tick(1600);
    EXPECT_TRUE(m.State() == LeManagerState::Cancelling);
    // The link won the race against the cancel: it counts.
    auto won = ConnEvt(0, 0x0021, peer.addr);
    EXPECT_TRUE(m.HandleEvent(won.data(), static_cast<u32>(won.size())));
    EXPECT_TRUE(m.State() == LeManagerState::Idle);
    EXPECT_EQ(m.ConnectionCount(), 1u);
    auto gone = Evt(kEvtDisconnectionComplete, {0x00, 0x21, 0x00, 0x13});
    EXPECT_TRUE(m.HandleEvent(gone.data(), static_cast<u32>(gone.size())));

    // Transport refusal propagates.
    g_sink_ok = false;
    EXPECT_FALSE(m.Connect(peer, LeDefaultConnParams()));
    EXPECT_TRUE(m.State() == LeManagerState::Idle);
    g_sink_ok = true;

    // Table full: extra connection is refused with Disconnect.
    for (u16 h = 1; h <= kLeMaxConnections; ++h)
    {
        const u8 a[6] = {static_cast<u8>(h), 0, 0, 0, 0, 0};
        auto e = ConnEvt(0, h, a);
        m.HandleEvent(e.data(), static_cast<u32>(e.size()));
    }
    EXPECT_EQ(m.ConnectionCount(), kLeMaxConnections);
    g_cmds.clear();
    const u8 a5[6] = {0x55, 0, 0, 0, 0, 0};
    auto e5 = ConnEvt(0, 0x0055, a5);
    m.HandleEvent(e5.data(), static_cast<u32>(e5.size()));
    EXPECT_EQ(m.ConnectionCount(), kLeMaxConnections);
    REQUIRE(g_cmds.size() == 1u);
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLinkControl, kOcfDisconnect));
}

void TestMalformed()
{
    static LeConnManager m;
    m.Reset();
    m.SetCommandSink(Sink, nullptr);
    // Declared length past buffer.
    const u8 lying[] = {kEvtLeMetaEvent, 40, kLeSubEvtConnectionComplete, 0};
    EXPECT_FALSE(m.HandleEvent(lying, sizeof(lying)));
    EXPECT_EQ(m.MalformedEvents(), 1u);
    // Short connection complete.
    auto shortc = Evt(kEvtLeMetaEvent, {kLeSubEvtConnectionComplete, 0, 0x40, 0x00});
    EXPECT_TRUE(m.HandleEvent(shortc.data(), static_cast<u32>(shortc.size())));
    EXPECT_EQ(m.ConnectionCount(), 0u);
    // Advertising report whose data_len overruns.
    auto badadv = Evt(kEvtLeMetaEvent, {kLeSubEvtAdvertisingReport, 1, 0, 0, 1, 2, 3, 4, 5, 6, 30, 0x02, 0x01});
    EXPECT_TRUE(m.HandleEvent(badadv.data(), static_cast<u32>(badadv.size())));
    EXPECT_EQ(m.ScanResultCount(), 0u);
    // num_reports = 0 / too many.
    auto zero = Evt(kEvtLeMetaEvent, {kLeSubEvtAdvertisingReport, 0});
    m.HandleEvent(zero.data(), static_cast<u32>(zero.size()));
    EXPECT_EQ(m.ScanResultCount(), 0u);
    // Two reports in one event.
    std::vector<u8> two = {kLeSubEvtAdvertisingReport, 2};
    const u8 r1[] = {kLeAdvInd, 0, 1, 1, 1, 1, 1, 1, 0, static_cast<u8>(-50)};
    const u8 r2[] = {kLeAdvInd, 0, 2, 2, 2, 2, 2, 2, 3, 0x02, 0x01, 0x06, static_cast<u8>(-60)};
    two.insert(two.end(), r1, r1 + sizeof(r1));
    two.insert(two.end(), r2, r2 + sizeof(r2));
    auto e2 = Evt(kEvtLeMetaEvent, two);
    EXPECT_TRUE(m.HandleEvent(e2.data(), static_cast<u32>(e2.size())));
    EXPECT_EQ(m.ScanResultCount(), 2u);
    // Enhanced connection complete.
    std::vector<u8> enh = {kLeSubEvtEnhancedConnectionComplete, 0, 0x42, 0x00, 0x00, 0x02, 9, 9, 9, 9, 9, 0xC9};
    for (int i = 0; i < 12; ++i)
        enh.push_back(0);
    const u8 tail[7] = {0x06, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00};
    enh.insert(enh.end(), tail, tail + 7);
    LeConnectionCompleteEvt cc{};
    EXPECT_TRUE(LeParseConnectionComplete(enh.data(), static_cast<u32>(enh.size()), &cc));
    EXPECT_EQ(cc.handle, 0x0042);
    EXPECT_EQ(cc.peer.type, 2);
    EXPECT_EQ(cc.interval, 6);
    EXPECT_EQ(cc.supervision_timeout, 100);
    EXPECT_FALSE(LeParseConnectionComplete(enh.data(), 30, &cc));
    // Fuzz-ish: every truncation of a valid adv event is handled.
    auto good = AdvEvt(kLeAdvInd, r1 + 2, {0x02, 0x01, 0x06, 0x05, 0x09, 'a', 'b', 'c', 'd'}, -30);
    for (u32 cut = 0; cut < good.size(); ++cut)
    {
        std::vector<u8> t(good.begin(), good.begin() + cut);
        if (t.size() >= 2)
            t[1] = static_cast<u8>(t.size() - 2);
        (void)m.HandleEvent(t.empty() ? nullptr : t.data(), static_cast<u32>(t.size()));
    }
    EXPECT_FALSE(m.HandleEvent(nullptr, 0));
}

// Only the result of the last scan command says whether the controller scans.
void TestScanResults()
{
    g_cmds.clear();
    g_sink_ok = true;
    LeConnManager m;
    m.Reset();
    m.SetCommandSink(Sink, nullptr);
    m.Tick(1000u);
    auto done = [&](u16 ocf, u8 status)
    {
        const u16 op = HciOpcode(kOgfLeController, ocf);
        const auto e = Evt(kEvtCommandComplete, {1, static_cast<u8>(op & 0xFF), static_cast<u8>(op >> 8), status});
        (void)m.HandleEvent(e.data(), static_cast<u32>(e.size()));
    };
    EXPECT_TRUE(m.StartScan(true, 0x60, 0x30, true));
    EXPECT_TRUE(m.StartScan(false, 0x200, 0x30, false)); // restart: stop, parameters, start
    REQUIRE(g_cmds.size() == 5u);
    done(kOcfLeSetScanParameters, 0x0C);
    done(kOcfLeSetScanEnable, 0x0C);
    done(kOcfLeSetScanEnable, 0x0C); // the stop
    EXPECT_TRUE(m.State() == LeManagerState::Scanning);
    done(kOcfLeSetScanParameters, 0x00);
    done(kOcfLeSetScanEnable, 0x00);
    EXPECT_TRUE(m.State() == LeManagerState::Scanning);
    done(kOcfLeSetScanEnable, 0x00); // answers nothing
    EXPECT_TRUE(m.State() == LeManagerState::Scanning);

    // The final start is refused: idle, and no new start for a moment.
    EXPECT_TRUE(m.StartScan(true, 0x60, 0x30, true));
    done(kOcfLeSetScanEnable, 0x00);
    done(kOcfLeSetScanParameters, 0x00);
    done(kOcfLeSetScanEnable, 0x1F);
    EXPECT_TRUE(m.State() == LeManagerState::Idle);
    EXPECT_FALSE(m.StartScan(true, 0x60, 0x30, true));
    m.Tick(1500u);
    EXPECT_FALSE(m.StartScan(true, 0x60, 0x30, true));
    // The answer may be the only thing that got lost, so the retry and a
    // connection attempt both stop the scan first.
    g_cmds.clear();
    m.Tick(4000u);
    EXPECT_TRUE(m.StartScan(true, 0x60, 0x30, true));
    REQUIRE(g_cmds.size() == 3u);
    EXPECT_EQ(Op(g_cmds[0]), HciOpcode(kOgfLeController, kOcfLeSetScanEnable));
    EXPECT_EQ(g_cmds[0][3], 0);

    // A refused stop while idle changes nothing.
    done(kOcfLeSetScanEnable, 0x00);
    done(kOcfLeSetScanParameters, 0x00);
    done(kOcfLeSetScanEnable, 0x00);
    EXPECT_TRUE(m.StopScan());
    done(kOcfLeSetScanEnable, 0x0C);
    EXPECT_TRUE(m.State() == LeManagerState::Idle);
}

} // namespace

int main()
{
    TestBuilders();
    TestAdParsing();
    TestLifecycle();
    TestCancelAndFailures();
    TestMalformed();
    TestScanResults();
    return duetos_host_test::finish_main("bt_le_conn");
}
