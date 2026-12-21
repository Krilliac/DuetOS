// Hosted regression test for Bluetooth SCO over USB isochronous endpoints (L16).
// Real code under test:
//   kernel/net/bluetooth/sco.{h,cpp}
//   kernel/drivers/usb/btusb.{h,cpp} (BtusbParseScoInterface, BtusbScoFindAlt)
//   kernel/drivers/usb/xhci_isoch_encode.h (XhciIsochRetireCount)

#include "host_test_helper.h"

#include "drivers/usb/btusb.h"
#include "drivers/usb/xhci_isoch_encode.h"
#include "net/bluetooth/sco.h"

#include <cstring>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::drivers::usb;
using namespace duetos::net::bluetooth;

void TestScoIsochReassembler()
{
    struct Capture
    {
        std::vector<std::vector<u8>> pkts;
    } cap{};

    auto on_pkt = [](void* ctx, const u8* pkt, u32 len)
    {
        auto* c = static_cast<Capture*>(ctx);
        c->pkts.emplace_back(pkt, pkt + len);
    };

    ScoIsochReassembler r;

    // Packet 1: handle 0x0012, status 0, 10 payload bytes (13 bytes total).
    // Packet 2: handle 0x0012, status 1 (0x1012), 6 payload bytes (9 bytes total).
    // Packet 3: handle 0x0012, status 0, 0 payload bytes (3 bytes total).
    u8 p1[13] = {0x12u, 0x00u, 10u};
    for (u32 i = 0u; i < 10u; ++i)
        p1[3u + i] = static_cast<u8>(0x20u + i);
    u8 p2[9] = {0x12u, 0x10u, 6u, 0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u};
    const u8 p3[3] = {0x12u, 0x00u, 0u};

    // Concatenate into a byte stream and feed in awkward USB isoch chunks:
    // 1 byte, 1 byte, 5 bytes (header split + mid-payload), 10 bytes (straddle
    // p1 -> p2), 8 bytes (remainder of p2 + all of p3).
    std::vector<u8> stream;
    stream.insert(stream.end(), p1, p1 + sizeof(p1));
    stream.insert(stream.end(), p2, p2 + sizeof(p2));
    stream.insert(stream.end(), p3, p3 + sizeof(p3));

    const u32 chunks[] = {1u, 1u, 5u, 10u, 8u};
    u32 off = 0u;
    for (u32 c : chunks)
    {
        r.Feed(stream.data() + off, c, on_pkt, &cap);
        off += c;
    }
    EXPECT_EQ(off, static_cast<u32>(stream.size()));
    EXPECT_EQ(r.Dropped(), 0u);
    EXPECT_EQ(cap.pkts.size(), 3u);
    if (cap.pkts.size() == 3u)
    {
        EXPECT_EQ(cap.pkts[0].size(), 13u);
        EXPECT_EQ(std::memcmp(cap.pkts[0].data(), p1, sizeof(p1)), 0);
        EXPECT_EQ(cap.pkts[1].size(), 9u);
        EXPECT_EQ(std::memcmp(cap.pkts[1].data(), p2, sizeof(p2)), 0);
        EXPECT_EQ(cap.pkts[2].size(), 3u);
        EXPECT_EQ(std::memcmp(cap.pkts[2].data(), p3, sizeof(p3)), 0);
    }

    // Corrupt RFU bits (bits 15:14 != 0) trigger byte-by-byte resync onto the next valid packet.
    // Use handle 0x00C2 (low byte 0xC2 has bits 7:6 == 3) so both {0xFF,0xC0} and {0xC0,0xC2}
    // fail the RFU check and drop 2 junk bytes before locking onto p_resync.
    cap.pkts.clear();
    const u8 p_resync[9] = {0xC2u, 0x00u, 6u, 0xB1u, 0xB2u, 0xB3u, 0xB4u, 0xB5u, 0xB6u};
    std::vector<u8> noisy = {0xFFu, 0xC0u};
    noisy.insert(noisy.end(), p_resync, p_resync + sizeof(p_resync));
    r.Feed(noisy.data(), static_cast<u32>(noisy.size()), on_pkt, &cap);
    EXPECT_EQ(r.Dropped(), 2u);
    EXPECT_EQ(cap.pkts.size(), 1u);
    if (cap.pkts.size() == 1u)
    {
        EXPECT_EQ(cap.pkts[0].size(), sizeof(p_resync));
        EXPECT_EQ(std::memcmp(cap.pkts[0].data(), p_resync, sizeof(p_resync)), 0);
    }

    // Reset clears both partial state and drop counter.
    r.Reset();
    EXPECT_EQ(r.Dropped(), 0u);
}

void TestScoIsochSegmentAndManagerRoundTrip()
{
    struct HostHarness
    {
        std::vector<u8> sent_sco;
        std::vector<u8> rx_audio;
        u16 rx_handle = 0u;
        u8 rx_status = 0xFFu;
    } h{};

    ScoHost host{};
    host.ctx = &h;
    host.send_cmd = [](void*, const u8*, u32) { return true; };
    host.accept = [](void*, const u8[6], u8) { return true; };
    host.audio = [](void* ctx, u16 handle, const u8* data, u32 len, u8 status)
    {
        auto* hh = static_cast<HostHarness*>(ctx);
        hh->rx_handle = handle;
        hh->rx_status = status;
        hh->rx_audio.assign(data, data + len);
    };
    host.send_sco = [](void* ctx, const u8* pkt, u32 len)
    {
        static_cast<HostHarness*>(ctx)->sent_sco.assign(pkt, pkt + len);
        return true;
    };

    ScoManager mgr;
    mgr.Init(host, ScoDefaultParams());

    // Bring up eSCO link handle 0x000B with tx/rx packet len 60.
    u8 sync_evt[19] = {};
    sync_evt[0] = kEvtSyncConnectionComplete;
    sync_evt[1] = 17u;
    sync_evt[2] = 0u; // status OK
    sync_evt[3] = 0x0Bu;
    sync_evt[4] = 0x00u; // handle 0x000B
    sync_evt[11] = kLinkTypeEsco;
    sync_evt[14] = 60u; // rx_packet_len
    sync_evt[16] = 60u; // tx_packet_len
    sync_evt[18] = kScoAirModeCvsd;
    EXPECT_TRUE(mgr.HandleEvent(sync_evt, sizeof(sync_evt)));
    EXPECT_EQ(mgr.LinkCount(), 1u);

    // Unknown handle and oversize (> tx_packet_len) rejected.
    u8 voice[60] = {};
    for (u32 i = 0u; i < 60u; ++i)
        voice[i] = static_cast<u8>(0x40u + i);
    u8 too_big[61] = {};
    EXPECT_FALSE(mgr.SendAudio(0x0099u, voice, sizeof(voice)));
    EXPECT_FALSE(mgr.SendAudio(0x000Bu, too_big, sizeof(too_big)));

    // Valid SendAudio encodes 63-byte HCI SCO packet, segment at 17-byte isoch MPS
    // (17 + 17 + 17 + 12 = 63), reassemble, and deliver via HandleData.
    EXPECT_TRUE(mgr.SendAudio(0x000Bu, voice, sizeof(voice)));
    EXPECT_EQ(h.sent_sco.size(), 63u);

    ScoIsochReassembler reasm;
    std::vector<u8> rebuilt;
    u32 off = 0u;
    u32 seg_count = 0u;
    u8 seg[32] = {};
    while (off < h.sent_sco.size())
    {
        const u32 n =
            ScoIsochSegment(h.sent_sco.data(), static_cast<u32>(h.sent_sco.size()), /*mps=*/17u, off, seg, sizeof(seg));
        EXPECT_TRUE(n > 0u && n <= 17u);
        ++seg_count;
        reasm.Feed(
            seg, n, [](void* ctx, const u8* pkt, u32 len)
            { static_cast<std::vector<u8>*>(ctx)->assign(pkt, pkt + len); }, &rebuilt);
        off += n;
    }
    EXPECT_EQ(seg_count, 4u);
    EXPECT_EQ(ScoIsochSegment(h.sent_sco.data(), static_cast<u32>(h.sent_sco.size()), 17u, off, seg, sizeof(seg)), 0u);
    EXPECT_EQ(rebuilt.size(), 63u);

    EXPECT_TRUE(mgr.HandleData(rebuilt.data(), static_cast<u32>(rebuilt.size())));
    EXPECT_EQ(h.rx_handle, 0x000Bu);
    EXPECT_EQ(h.rx_status, 0u);
    EXPECT_EQ(h.rx_audio.size(), sizeof(voice));
    if (h.rx_audio.size() == sizeof(voice))
        EXPECT_EQ(std::memcmp(h.rx_audio.data(), voice, sizeof(voice)), 0);
}

void TestBtusbParseScoInterface()
{
    // Config descriptor:
    //   - iface 0 alt 0: E0/01/01 (event + ACL bulk)
    //   - iface 1 alt 0: E0/01/01 (0 eps - idle)
    //   - iface 1 alt 1: E0/01/01 (isoch IN 0x83 mps=9, OUT 0x03 mps=9, bInterval=1)
    //   - iface 1 alt 2: E0/01/01 (isoch IN 0x83 mps=17, OUT 0x03 mps=17, bInterval=1)
    //   - iface 1 alt 3: E0/01/01 (incomplete - only IN ep, must be skipped)
    //   - iface 2 alt 1: FF/01/01 (vendor interface - must be ignored)
    const u8 cfg[] = {
        9,    2,    128,  0,    3,    1,    0,    0xC0, 50,   9,    4,    0,    0,  3,    0xE0, 0x01, 0x01, 0,    7,
        5,    0x81, 0x03, 16,   0,    1,    7,    5,    0x82, 0x02, 64,   0,    0,  7,    5,    0x02, 0x02, 64,   0,
        0,    9,    4,    1,    0,    0,    0xE0, 0x01, 0x01, 0,    9,    4,    1,  1,    2,    0xE0, 0x01, 0x01, 0,
        7,    5,    0x83, 0x01, 9,    0,    1,    7,    5,    0x03, 0x01, 9,    0,  1,    9,    4,    1,    2,    2,
        0xE0, 0x01, 0x01, 0,    7,    5,    0x83, 0x01, 17,   0,    1,    7,    5,  0x03, 0x01, 17,   0,    1,    9,
        4,    1,    3,    1,    0xE0, 0x01, 0x01, 0,    7,    5,    0x83, 0x01, 25, 0,    1,    9,    4,    2,    1,
        2,    0xFF, 0x01, 0x01, 0,    7,    5,    0x84, 0x01, 49,   0,    1,    7,  5,    0x04, 0x01, 49,   0,    1,
    };

    BtusbScoIface sco{};
    EXPECT_TRUE(BtusbParseScoInterface(cfg, static_cast<u32>(sizeof(cfg)), &sco));
    EXPECT_TRUE(sco.valid);
    EXPECT_EQ(sco.iface_num, 1u);
    EXPECT_EQ(sco.alt_count, 2u);

    const BtusbScoAlt* a1 = BtusbScoFindAlt(sco, 1u);
    EXPECT_TRUE(a1 != nullptr);
    if (a1 != nullptr)
    {
        EXPECT_EQ(a1->in_ep, 0x83u);
        EXPECT_EQ(a1->in_mps, 9u);
        EXPECT_EQ(a1->out_ep, 0x03u);
        EXPECT_EQ(a1->out_mps, 9u);
    }

    const BtusbScoAlt* a2 = BtusbScoFindAlt(sco, 2u);
    EXPECT_TRUE(a2 != nullptr);
    if (a2 != nullptr)
    {
        EXPECT_EQ(a2->in_mps, 17u);
        EXPECT_EQ(a2->out_mps, 17u);
        EXPECT_EQ(a2->in_interval, 1u);
    }

    EXPECT_TRUE(BtusbScoFindAlt(sco, 0u) == nullptr);
    EXPECT_TRUE(BtusbScoFindAlt(sco, 3u) == nullptr); // incomplete alt skipped
    EXPECT_TRUE(BtusbScoFindAlt(sco, 5u) == nullptr);

    // Truncated / empty config fails cleanly.
    EXPECT_FALSE(BtusbParseScoInterface(cfg, 4u, &sco));
    EXPECT_FALSE(sco.valid);
}

} // namespace

int main()
{
    TestScoIsochReassembler();
    TestScoIsochSegmentAndManagerRoundTrip();
    TestBtusbParseScoInterface();
    return duetos_host_test::finish_main("bt_sco_isoch");
}
