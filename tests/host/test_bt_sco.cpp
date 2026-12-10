// tests/host/test_bt_sco.cpp
//
// Host tests for kernel/net/bluetooth/sco.{h,cpp}: synchronous connection
// command encodings, incoming request accept/reject policy, link tracking
// through Sync Connection Complete / Changed / Disconnection Complete, the
// SCO data packet codec, the btusb alternate-setting table, and
// malformed events / packets.

#include "host_test_helper.h"

#include "net/bluetooth/hci.h"
#include "net/bluetooth/sco.h"

#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

struct Rec
{
    std::vector<std::vector<u8>> cmds;
    bool accept = true;
    int ups = 0;
    int downs = 0;
    int audio = 0;
    u32 audio_len = 0;
    u8 audio_status = 0;
} g;

bool Send(void*, const u8* c, u32 n)
{
    g.cmds.emplace_back(c, c + n);
    return true;
}

ScoHost Host()
{
    ScoHost h{};
    h.send_cmd = Send;
    h.accept = [](void*, const u8*, u8) { return g.accept; };
    h.on_link = [](void*, const ScoLink&, bool up)
    {
        if (up)
            ++g.ups;
        else
            ++g.downs;
    };
    h.audio = [](void*, u16, const u8*, u32 n, u8 st)
    {
        ++g.audio;
        g.audio_len = n;
        g.audio_status = st;
    };
    return h;
}

u16 Op(const std::vector<u8>& c)
{
    return static_cast<u16>(c[0] | (c[1] << 8));
}

std::vector<u8> Evt(u8 code, std::vector<u8> params)
{
    std::vector<u8> e = {code, static_cast<u8>(params.size())};
    e.insert(e.end(), params.begin(), params.end());
    return e;
}

const u8 kAddr[6] = {1, 2, 3, 4, 5, 6};

std::vector<u8> ConnReq(u8 type)
{
    std::vector<u8> p(kAddr, kAddr + 6);
    p.insert(p.end(), {0x04, 0x04, 0x24, type}); // class: audio headset
    return Evt(kEvtConnectionRequest, p);
}

std::vector<u8> SyncComplete(u8 status, u16 handle, u8 type, u16 rx_len)
{
    std::vector<u8> p = {status, static_cast<u8>(handle & 0xFF), static_cast<u8>(handle >> 8)};
    p.insert(p.end(), kAddr, kAddr + 6);
    p.insert(p.end(), {type, 0x06, 0x02, static_cast<u8>(rx_len & 0xFF), static_cast<u8>(rx_len >> 8), 0x3C, 0x00,
                       kScoAirModeCvsd});
    return Evt(kEvtSyncConnectionComplete, p);
}

void TestBuilders()
{
    u8 b[64];
    const ScoParams p = ScoDefaultParams();
    EXPECT_EQ(HciBuildSetupSyncConnection(b, sizeof(b), 0x0042, p), 20u);
    EXPECT_EQ(b[0], 0x28);
    EXPECT_EQ(b[1], 0x04);
    EXPECT_EQ(b[2], 17);
    EXPECT_EQ(b[3], 0x42);
    EXPECT_EQ(b[5], 0x40); // 8000 = 0x1F40 LE
    EXPECT_EQ(b[6], 0x1F);
    EXPECT_EQ(b[13], 0x07); // max latency
    EXPECT_EQ(b[15], 0x60); // voice setting
    EXPECT_EQ(b[17], 0x01); // retransmission effort
    EXPECT_EQ(b[18], 0xCC); // EV3 | HV3 | no-EDR bits
    EXPECT_EQ(b[19], 0x03);
    EXPECT_EQ(HciBuildAcceptSyncConnection(b, sizeof(b), kAddr, p), 24u);
    EXPECT_EQ(b[0], 0x29);
    EXPECT_EQ(b[3], 1);
    EXPECT_EQ(HciBuildRejectSyncConnection(b, sizeof(b), kAddr, kHciReasonRejectLimitedResources), 10u);
    EXPECT_EQ(b[9], 0x0D);
    EXPECT_EQ(HciBuildRejectSyncConnection(b, sizeof(b), kAddr, 0x13), 0u); // invalid reason
    ScoParams bad = p;
    bad.voice_setting = 0x0400;
    EXPECT_EQ(HciBuildSetupSyncConnection(b, sizeof(b), 0x0042, bad), 0u);
    bad = p;
    bad.packet_types = 0x03C0; // only "may not use" bits
    EXPECT_EQ(HciBuildSetupSyncConnection(b, sizeof(b), 0x0042, bad), 0u);
    bad = p;
    bad.retransmission_effort = 3;
    EXPECT_EQ(HciBuildSetupSyncConnection(b, sizeof(b), 0x0042, bad), 0u);
    EXPECT_EQ(HciBuildSetupSyncConnection(b, sizeof(b), 0x0F00, p), 0u);
    EXPECT_EQ(HciBuildSetupSyncConnection(b, 10, 0x0042, p), 0u);
}

void TestDataAndAlt()
{
    u8 pkt[300];
    const u8 pcm[48] = {1, 2, 3};
    EXPECT_EQ(ScoEncodeData(pkt, sizeof(pkt), 0x0101, pcm, sizeof(pcm)), 51u);
    ScoDataPacket d{};
    EXPECT_TRUE(ScoDecodeData(pkt, 51, &d));
    EXPECT_EQ(d.handle, 0x0101);
    EXPECT_EQ(d.len, 48);
    EXPECT_EQ(d.data[2], 3);
    EXPECT_FALSE(ScoDecodeData(pkt, 50, &d)); // length mismatch
    EXPECT_FALSE(ScoDecodeData(pkt, 2, &d));
    pkt[1] = static_cast<u8>(pkt[1] | 0x20); // packet status flag = 2
    EXPECT_TRUE(ScoDecodeData(pkt, 51, &d));
    EXPECT_EQ(d.status, 2);
    pkt[1] = static_cast<u8>(pkt[1] | 0x80); // RFU bit
    EXPECT_FALSE(ScoDecodeData(pkt, 51, &d));
    u8 big[256] = {};
    EXPECT_EQ(ScoEncodeData(pkt, sizeof(pkt), 1, big, 256), 0u);
    EXPECT_EQ(ScoEncodeData(pkt, 10, 1, pcm, 48), 0u);

    EXPECT_EQ(ScoUsbAltSetting(0, true, false), 0);
    EXPECT_EQ(ScoUsbAltSetting(1, false, false), 1);
    EXPECT_EQ(ScoUsbAltSetting(3, false, false), 3);
    EXPECT_EQ(ScoUsbAltSetting(1, true, false), 2);
    EXPECT_EQ(ScoUsbAltSetting(2, true, false), 4);
    EXPECT_EQ(ScoUsbAltSetting(3, true, false), 5);
    EXPECT_EQ(ScoUsbAltSetting(4, true, false), 0);
    EXPECT_EQ(ScoUsbAltSetting(1, true, true), 1);
    EXPECT_EQ(ScoUsbAltSetting(2, true, true), 0);
}

void TestManager()
{
    g = {};
    static ScoManager m;
    m.Init(Host(), ScoDefaultParams());
    EXPECT_TRUE(m.Connect(0x0042));
    EXPECT_EQ(Op(g.cmds.back()), HciOpcode(kOgfLinkControl, 0x0028));

    // Incoming eSCO accepted, ACL request not ours.
    EXPECT_TRUE(m.HandleEvent(ConnReq(kLinkTypeEsco).data(), 12));
    EXPECT_EQ(Op(g.cmds.back()), HciOpcode(kOgfLinkControl, 0x0029));
    const size_t n_before = g.cmds.size();
    EXPECT_FALSE(m.HandleEvent(ConnReq(kLinkTypeAcl).data(), 12));
    EXPECT_EQ(g.cmds.size(), n_before);
    // Policy says no -> reject with "unacceptable BD_ADDR".
    g.accept = false;
    EXPECT_TRUE(m.HandleEvent(ConnReq(kLinkTypeSco).data(), 12));
    EXPECT_EQ(Op(g.cmds.back()), HciOpcode(kOgfLinkControl, 0x002A));
    EXPECT_EQ(g.cmds.back()[9], kHciReasonRejectUnacceptableAddr);
    EXPECT_EQ(m.RejectedRequests(), 1u);
    g.accept = true;

    // Completion tracked; duplicate ignored; failure ignored.
    auto c1 = SyncComplete(0, 0x0101, kLinkTypeEsco, 60);
    EXPECT_TRUE(m.HandleEvent(c1.data(), static_cast<u32>(c1.size())));
    EXPECT_TRUE(m.HandleEvent(c1.data(), static_cast<u32>(c1.size())));
    auto cf = SyncComplete(0x0D, 0x0102, kLinkTypeEsco, 60);
    EXPECT_TRUE(m.HandleEvent(cf.data(), static_cast<u32>(cf.size())));
    EXPECT_EQ(m.LinkCount(), 1u);
    EXPECT_EQ(g.ups, 1);
    const ScoLink* l = m.Find(0x0101);
    EXPECT_TRUE(l != nullptr && l->rx_packet_len == 60 && l->air_mode == kScoAirModeCvsd);

    // Changed.
    auto ch = Evt(kEvtSyncConnectionChanged, {0x00, 0x01, 0x01, 0x0C, 0x04, 0x1E, 0x00, 0x1E, 0x00});
    EXPECT_TRUE(m.HandleEvent(ch.data(), static_cast<u32>(ch.size())));
    EXPECT_EQ(m.Find(0x0101)->rx_packet_len, 30);
    EXPECT_EQ(m.Find(0x0101)->tx_interval, 12);

    // Data: delivered; oversize (> negotiated 30) dropped; unknown handle dropped.
    u8 pkt[64];
    const u8 pcm[30] = {};
    u32 n = ScoEncodeData(pkt, sizeof(pkt), 0x0101, pcm, 30);
    EXPECT_TRUE(m.HandleData(pkt, n));
    EXPECT_EQ(g.audio, 1);
    EXPECT_EQ(g.audio_len, 30u);
    const u8 pcm40[40] = {};
    n = ScoEncodeData(pkt, sizeof(pkt), 0x0101, pcm40, 40);
    EXPECT_FALSE(m.HandleData(pkt, n));
    n = ScoEncodeData(pkt, sizeof(pkt), 0x0222, pcm, 30);
    EXPECT_FALSE(m.HandleData(pkt, n));
    EXPECT_EQ(g.audio, 1);

    // Table full -> new request rejected for limited resources, Connect refused.
    auto c2 = SyncComplete(0, 0x0103, kLinkTypeSco, 0);
    EXPECT_TRUE(m.HandleEvent(c2.data(), static_cast<u32>(c2.size())));
    EXPECT_EQ(m.LinkCount(), 2u);
    EXPECT_FALSE(m.Connect(0x0042));
    EXPECT_TRUE(m.HandleEvent(ConnReq(kLinkTypeEsco).data(), 12));
    EXPECT_EQ(g.cmds.back()[9], kHciReasonRejectLimitedResources);
    // SCO link (rx len 0): any payload length up to 255 delivered.
    n = ScoEncodeData(pkt, sizeof(pkt), 0x0103, pcm40, 40);
    EXPECT_TRUE(m.HandleData(pkt, n));

    // Disconnection.
    auto dc = Evt(kEvtScoDisconnectionComplete, {0x00, 0x01, 0x01, 0x13});
    EXPECT_TRUE(m.HandleEvent(dc.data(), static_cast<u32>(dc.size())));
    EXPECT_EQ(g.downs, 1);
    EXPECT_EQ(m.LinkCount(), 1u);
    EXPECT_FALSE(m.HandleEvent(dc.data(), static_cast<u32>(dc.size()))); // not ours anymore

    // Malformed: lying length, short events.
    const u8 lie[] = {kEvtSyncConnectionComplete, 17, 0};
    EXPECT_FALSE(m.HandleEvent(lie, sizeof(lie)));
    for (u8 code :
         {kEvtConnectionRequest, kEvtSyncConnectionComplete, kEvtSyncConnectionChanged, kEvtScoDisconnectionComplete})
    {
        for (u8 k = 0; k < 9; ++k)
        {
            std::vector<u8> e = {code, k};
            for (u8 i = 0; i < k; ++i)
                e.push_back(0);
            (void)m.HandleEvent(e.data(), static_cast<u32>(e.size()));
        }
    }
    EXPECT_EQ(m.LinkCount(), 1u);
    EXPECT_FALSE(m.HandleEvent(nullptr, 0));
}

} // namespace

int main()
{
    TestBuilders();
    TestDataAndAlt();
    TestManager();
    return duetos_host_test::finish_main("bt_sco");
}
