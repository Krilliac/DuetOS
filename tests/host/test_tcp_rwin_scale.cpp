// Covers: kernel/net/tcp.cpp, kernel/net/tcp_segment.cpp (net-tcp-rwin-scale):
//   - RFC 7323 window scaling on the receive side: offered on our SYN, echoed on a SYN+ACK only to a peer that offered
//     it, applied only when both ends sent it, never applied to the window of a SYN.
//   - The receive buffer grows while the application keeps up with a window-limited sender, so one connection is no
//     longer capped at 32 KiB per round trip.
//   - The advertised right edge never moves back (beyond the sub-unit rounding RFC 7323 2.4 allows).
//   - Out-of-order data is held for the whole window: one lost segment costs one retransmit.
//
// A model sender sits 50 ms (5 ticks) away. It sends whatever the advertised window allows, with no congestion control
// of its own, so the measured bytes in flight are exactly what our window permits.

#include "net/tcp_internal.h"
#include "tcp_wire_harness.h"
#include "time/tick.h" // w2i_tick_shim: controllable TickCount()

#include <algorithm>
#include <deque>
#include <random>

namespace
{

using namespace tcp_wire;

constexpr u32 kPeerIsn = 0xFFFFF000u; // the stream crosses the 2^32 wrap early
constexpr u32 kMss = 1460;
constexpr u32 kToPeerTicks = 2;
constexpr u32 kToHostTicks = 3;

u8 StreamByte(u32 offset)
{
    return u8((offset * 197u) ^ (offset >> 9));
}

struct TcpOpts
{
    bool wscale = false;
    u8 shift = 0;
    bool sack = false;
    bool ts = false;
    u32 sack_blocks = 0;
    u32 sack_left[4] = {};
    u32 sack_right[4] = {};
};

TcpOpts ParseTcpOpts(const Captured& c)
{
    TcpOpts o;
    const u8* tcp = c.bytes.data() + 14 + u32(c.bytes[14] & 0x0F) * 4;
    const u32 len = u32(tcp[12] >> 4) * 4 - 20;
    const u8* p = tcp + 20;
    for (u32 i = 0; i < len;)
    {
        if (p[i] == 1)
        {
            ++i;
            continue;
        }
        if (p[i] == 0 || i + 1 >= len || p[i + 1] < 2)
            break;
        if (p[i] == 3)
        {
            o.wscale = true;
            o.shift = p[i + 2];
        }
        o.sack |= p[i] == 4;
        o.ts |= p[i] == 8;
        if (p[i] == 5)
        {
            const auto be32 = [&](u32 at)
            { return (u32(p[at]) << 24) | (u32(p[at + 1]) << 16) | (u32(p[at + 2]) << 8) | p[at + 3]; };
            for (u32 b = 0; b < (u32(p[i + 1]) - 2) / 8 && b < 4; ++b)
            {
                o.sack_left[b] = be32(i + 2 + b * 8);
                o.sack_right[b] = be32(i + 6 + b * 8);
                o.sack_blocks = b + 1;
            }
        }
        i += p[i + 1];
    }
    return o;
}

u32 RawWindow(const Captured& c)
{
    const u8* tcp = c.bytes.data() + 14 + u32(c.bytes[14] & 0x0F) * 4;
    return (u32(tcp[14]) << 8) | tcp[15];
}

// The far end of one download.
struct Download
{
    tcp::TcbId id = tcp::kInvalidTcbId;
    u16 port = 0;
    u16 local_port = 0;
    u32 host_iss = 0;
    bool scale = false; // the peer sent the option
    u8 host_shift = 0;
    u32 syn_window = 0;
    TcpOpts syn_opts;

    u32 next = 0;  // next stream offset to send
    u32 acked = 0; // highest offset acknowledged
    u32 edge = 0;  // right edge the host granted, as a stream offset
    u32 max_in_flight = 0;
    u32 max_window = 0;
    u32 worst_edge_retreat = 0;
    u32 read_total = 0;
    bool corrupt = false;

    struct Wire
    {
        u64 at;
        u32 off;
        u32 len; // data to the host, or window field to the peer
    };
    std::deque<Wire> to_host;
    std::deque<Wire> to_peer;

    void SendAt(u32 off, u32 len)
    {
        std::vector<u8> data(len);
        for (u32 i = 0; i < len; ++i)
            data[i] = StreamByte(off + i);
        InjectTcp(kPeerIp, port, local_port, kPeerIsn + 1 + off, host_iss + 1, kAck, 65535, nullptr, 0, data.data(),
                  len);
    }

    // Move what the host transmitted since the last call onto the wire.
    void Collect(u64 now)
    {
        for (const Captured& c : g_frames)
        {
            const Seg s = Parse(c);
            if (s.tcp && s.dst_port == port && (s.flags & (kSyn | kRst)) == 0)
                to_peer.push_back({now + kToPeerTicks, s.ack - (kPeerIsn + 1), RawWindow(c)});
        }
        g_frames.clear();
    }

    void PeerReceives(u64 now)
    {
        while (!to_peer.empty() && to_peer.front().at <= now)
        {
            const Wire w = to_peer.front();
            to_peer.pop_front();
            const u32 window = w.len << (scale ? host_shift : 0);
            max_window = std::max(max_window, window);
            const u32 new_edge = w.off + window;
            if (new_edge < edge)
                worst_edge_retreat = std::max(worst_edge_retreat, edge - new_edge);
            edge = std::max(edge, new_edge);
            acked = std::max(acked, w.off);
        }
    }

    void Drain()
    {
        u8 buf[8192];
        i32 n = 0;
        while ((n = tcp::RecvNonblocking(id, buf, sizeof(buf))) > 0)
        {
            for (i32 i = 0; i < n; ++i)
                corrupt |= buf[i] != StreamByte(read_total + u32(i));
            read_total += u32(n);
        }
    }

    bool Open(u16 to_port, bool offer_scale)
    {
        port = to_port;
        scale = offer_scale;
        g_frames.clear();
        id = tcp::Connect(0, kPeerIp, port, 0);
        if (id == tcp::kInvalidTcbId || g_frames.empty())
            return false;
        const Seg syn = Parse(g_frames.front());
        syn_opts = ParseTcpOpts(g_frames.front());
        syn_window = RawWindow(g_frames.front());
        host_shift = syn_opts.shift;
        local_port = syn.src_port;
        host_iss = syn.seq;
        g_frames.clear();
        duetos::time::g_w2i_test_ticks += kToPeerTicks + kToHostTicks;
        const u8 with[12] = {2, 4, 0x05, 0xB4, 1, 3, 3, 7, 4, 2, 1, 1};
        const u8 without[8] = {2, 4, 0x05, 0xB4, 4, 2, 1, 1};
        InjectTcp(kPeerIp, port, local_port, kPeerIsn, host_iss + 1, kSyn | kAck, 65535, offer_scale ? with : without,
                  offer_scale ? sizeof(with) : sizeof(without), nullptr, 0);
        Collect(duetos::time::g_w2i_test_ticks);
        return tcp::GetState(id) == tcp::State::Established;
    }

    // Transfer up to stream offset `total`; returns the ticks it took.
    u64 Run(u32 total, u64 max_ticks)
    {
        const u64 start = duetos::time::g_w2i_test_ticks;
        while (read_total < total && duetos::time::g_w2i_test_ticks - start < max_ticks)
        {
            const u64 now = duetos::time::g_w2i_test_ticks;
            PeerReceives(now);
            while (next < total && next < edge)
            {
                const u32 len = std::min({kMss, total - next, edge - next});
                to_host.push_back({now + kToHostTicks, next, len});
                next += len;
            }
            max_in_flight = std::max(max_in_flight, next - acked);
            while (!to_host.empty() && to_host.front().at <= now)
            {
                SendAt(to_host.front().off, to_host.front().len);
                to_host.pop_front();
            }
            Drain();
            if (now % 5 == 0)
                tcp::TimerTick();
            Collect(now);
            ++duetos::time::g_w2i_test_ticks;
        }
        return duetos::time::g_w2i_test_ticks - start;
    }
};

void Prepare()
{
    ResetStack();
    duetos::time::g_w2i_test_ticks = 1000;
}

int TestWindowGrowsPastOneBufferPerRoundTrip()
{
    Prepare();
    Download d;
    ASSERT_TRUE(d.Open(8100, true));
    EXPECT_TRUE(d.syn_opts.wscale);
    EXPECT_EQ(d.syn_opts.shift, 4);
    EXPECT_EQ(d.syn_window, 32768u); // a SYN window is never scaled
    constexpr u32 kTotal = 8u * 1024u * 1024u;
    const u64 ticks = d.Run(kTotal, 5000);
    EXPECT_EQ(d.read_total, kTotal);
    EXPECT_FALSE(d.corrupt);
    EXPECT_TRUE(d.max_in_flight >= 256u * 1024u);
    // 32 KiB per 5-tick round trip needs 1280 ticks; the grown window needs a fraction of that.
    EXPECT_TRUE(ticks < 500);
    EXPECT_TRUE(d.worst_edge_retreat < 16u);
    if (d.max_in_flight < 256u * 1024u)
        std::printf("max in flight %u, ticks %llu\n", d.max_in_flight, static_cast<unsigned long long>(ticks));
    tcp::Abort(d.id);
    return 0;
}

int TestPeerWithoutScalingStaysUnscaled()
{
    Prepare();
    Download d;
    ASSERT_TRUE(d.Open(8101, false));
    constexpr u32 kTotal = 2u * 1024u * 1024u;
    (void)d.Run(kTotal, 5000);
    EXPECT_EQ(d.read_total, kTotal);
    EXPECT_FALSE(d.corrupt);
    // An unscaled peer reads the 16-bit field as bytes: a shifted value would show up as a tiny window here.
    EXPECT_TRUE(d.max_window <= 65535u);
    EXPECT_TRUE(d.max_window >= 32768u);
    EXPECT_TRUE(d.max_in_flight <= 65535u);
    EXPECT_TRUE(d.max_in_flight > 32768u); // it still grows as far as 16 bits reach
    EXPECT_EQ(d.worst_edge_retreat, 0u);
    tcp::Abort(d.id);
    return 0;
}

int TestSynAckEchoesOnlyWhatWasOffered()
{
    Prepare();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9800, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    const u8 mss_only[4] = {2, 4, 0x05, 0xB4};
    const u8 all[24] = {2, 4, 0x05, 0xB4, 1, 3, 3, 9, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 1, 1, 1};
    g_frames.clear();
    InjectTcp(kPeerIp, 50801, 9800, 100, 0, kSyn, 65535, mss_only, sizeof(mss_only), nullptr, 0);
    ASSERT_TRUE(g_frames.size() == 1u);
    TcpOpts o = ParseTcpOpts(g_frames[0]);
    EXPECT_FALSE(o.wscale);
    EXPECT_FALSE(o.sack);
    EXPECT_FALSE(o.ts);
    EXPECT_EQ(RawWindow(g_frames[0]), 32768u);

    g_frames.clear();
    InjectTcp(kPeerIp, 50802, 9800, 100, 0, kSyn, 65535, all, sizeof(all), nullptr, 0);
    ASSERT_TRUE(g_frames.size() == 1u);
    const Seg synack = Parse(g_frames[0]);
    o = ParseTcpOpts(g_frames[0]);
    EXPECT_TRUE(o.wscale);
    EXPECT_EQ(o.shift, 4);
    EXPECT_TRUE(o.sack);
    EXPECT_TRUE(o.ts);
    EXPECT_EQ(RawWindow(g_frames[0]), 32768u);
    // After the handshake the same window is sent scaled.
    InjectTcp(kPeerIp, 50802, 9800, 101, synack.seq + 1, kAck, 65535, nullptr, 0, nullptr, 0);
    const u8 two[2] = {'h', 'i'};
    g_frames.clear();
    InjectTcp(kPeerIp, 50802, 9800, 101, synack.seq + 1, kAck, 65535, nullptr, 0, two, 2);
    InjectTcp(kPeerIp, 50802, 9800, 103, synack.seq + 1, kAck, 65535, nullptr, 0, two,
              2); // second one is ACKed at once
    ASSERT_TRUE(!g_frames.empty());
    EXPECT_EQ(RawWindow(g_frames.back()), (32768u - 4u) >> 4);
    tcp::Close(lid);
    return 0;
}

// One lost segment in a full flight: everything behind it is kept and reported, the third duplicate ACK is on the wire
// without waiting for a timer, and only the lost segment has to be sent again.
int TestOneLossCostsOneRetransmit()
{
    Prepare();
    Download d;
    ASSERT_TRUE(d.Open(8102, true));
    u32 off = 2u * 1024u * 1024u;
    (void)d.Run(off, 5000);
    ASSERT_TRUE(d.read_total == off);

    g_frames.clear();
    constexpr u32 kSegs = 40;
    constexpr u32 kLost = 4;
    for (u32 i = 0; i < kSegs; ++i)
        if (i != kLost)
            d.SendAt(off + i * kMss, kMss);
    u32 dup_acks = 0;
    TcpOpts last;
    for (const Captured& c : g_frames)
    {
        const Seg s = Parse(c);
        if (s.tcp && s.dst_port == d.port && s.ack == kPeerIsn + 1 + off + kLost * kMss)
        {
            ++dup_acks;
            last = ParseTcpOpts(c);
        }
    }
    EXPECT_TRUE(dup_acks >= kSegs - kLost - 1);
    EXPECT_TRUE(last.sack_blocks >= 1u);
    EXPECT_EQ(last.sack_left[0], kPeerIsn + 1 + off + (kLost + 1) * kMss);
    EXPECT_EQ(last.sack_right[0], kPeerIsn + 1 + off + kSegs * kMss);

    g_frames.clear();
    d.SendAt(off + kLost * kMss, kMss);
    ASSERT_TRUE(!g_frames.empty());
    EXPECT_EQ(Parse(g_frames.back()).ack, kPeerIsn + 1 + off + kSegs * kMss);
    d.Drain();
    EXPECT_EQ(d.read_total, off + kSegs * kMss);
    EXPECT_FALSE(d.corrupt);
    tcp::Abort(d.id);
    return 0;
}

// Growth happens under the TCB lock: it moves the bytes in use, which includes out-of-order runs behind a hole, and
// not the rest of the old ring.
int TestGrowthMovesOnlyTheBytesInUse()
{
    Prepare();
    Download d;
    ASSERT_TRUE(d.Open(8104, true));
    constexpr u32 kHole = 24u * 1024u;
    constexpr u32 kRunEnd = 28u * 1024u;
    for (u32 off = 0; off < kHole; off += 1024)
        d.SendAt(off, 1024);
    for (u32 off = kHole + 2048; off < kRunEnd; off += 1024)
        d.SendAt(off, 1024);

    // A reader that takes 20000 bytes in one round trip.
    u8 buf[20000];
    const auto read = [&](u32 want)
    {
        const i32 n = tcp::RecvNonblocking(d.id, buf, want);
        for (i32 i = 0; i < n; ++i)
            d.corrupt |= buf[i] != StreamByte(d.read_total + u32(i));
        d.read_total += n > 0 ? u32(n) : 0u;
    };
    duetos::time::g_w2i_test_ticks += 5;
    read(1);
    read(20000);
    duetos::time::g_w2i_test_ticks += 5;
    ti::Tcb* const t = ti::TcbFromId(d.id);
    ASSERT_TRUE(t != nullptr && t->rcvbuf_cap == tcp::kRcvBufBytes);
    constexpr u8 kUnused = 0x5A;
    const u32 used = kRunEnd - d.read_total;
    for (u32 i = used; i < t->rcvbuf_cap; ++i)
        t->rcvbuf[(t->rcvbuf_tail + i) % t->rcvbuf_cap] = kUnused;
    read(1);
    ASSERT_TRUE(t->rcvbuf_cap == 2 * tcp::kRcvBufBytes);
    u32 copied = 0;
    for (u32 i = used; i < tcp::kRcvBufBytes; ++i)
        copied += t->rcvbuf[i] == kUnused ? 1u : 0u;
    EXPECT_TRUE(copied < (tcp::kRcvBufBytes - used) / 2);

    d.SendAt(kHole, 1024);
    d.SendAt(kHole + 1024, 1024);
    d.Drain();
    EXPECT_EQ(d.read_total, kRunEnd);
    EXPECT_FALSE(d.corrupt);
    tcp::Abort(d.id);
    return 0;
}

// RFC 2018 4: the first block names the segment that triggered this ACK.
int TestFirstSackBlockIsTheNewest()
{
    Prepare();
    Download d;
    ASSERT_TRUE(d.Open(8103, true));
    d.SendAt(10000, 100);
    d.SendAt(20000, 100);
    g_frames.clear();
    d.SendAt(5000, 100);
    ASSERT_TRUE(!g_frames.empty());
    const TcpOpts o = ParseTcpOpts(g_frames.back());
    EXPECT_EQ(o.sack_blocks, 3u);
    EXPECT_EQ(o.sack_left[0], kPeerIsn + 1 + 5000);
    EXPECT_EQ(o.sack_right[0], kPeerIsn + 1 + 5100);
    tcp::Abort(d.id);
    return 0;
}

// Remote peers decide how much growth is used, so all of it comes out of one budget. When that is spent a connection
// works on with the 32 KiB it started with, and closing the others gives the budget back.
int TestGrowthBudget()
{
    Prepare();
    constexpr u32 kTotal = 4u * 1024u * 1024u;
    const u32 before = tcp::internal::g_rcv_growth_bytes;
    std::vector<tcp::TcbId> grown;
    u32 starved = 0;
    for (u32 i = 0; i < 24; ++i)
    {
        Download d;
        ASSERT_TRUE(d.Open(u16(8300 + i), true));
        (void)d.Run(kTotal, 5000);
        EXPECT_EQ(d.read_total, kTotal);
        EXPECT_FALSE(d.corrupt);
        EXPECT_TRUE(tcp::internal::g_rcv_growth_bytes <= tcp::kRcvGrowthBudgetBytes);
        if (d.max_window == tcp::kRcvBufBytes)
            ++starved;
        grown.push_back(d.id);
    }
    EXPECT_TRUE(starved > 0);
    for (const tcp::TcbId id : grown)
    {
        tcp::Abort(id);
        tcp::Release(id);
    }
    for (u32 i = 0; i < 2000 && tcp::internal::g_rcv_growth_bytes != before; ++i)
    {
        duetos::time::g_w2i_test_ticks += 5;
        tcp::TimerTick();
    }
    EXPECT_EQ(tcp::internal::g_rcv_growth_bytes, before);
    return 0;
}

// Hostile segmentation: random overlap, duplication, reordering, out-of-window and tiny segments. Whatever arrives, the
// application must only ever see the true stream, and a clean resend must complete it.
int TestRandomSegmentationKeepsTheStream()
{
    std::mt19937 rng(20261221u);
    for (u32 round = 0; round < 60; ++round)
    {
        Prepare();
        Download d;
        ASSERT_TRUE(d.Open(u16(8200 + round), (round & 1) != 0));
        constexpr u32 kTotal = 200000;
        for (u32 i = 0; i < 1500; ++i)
        {
            const u32 kind = rng() % 8;
            const u32 base = d.read_total;
            const u32 len = kind < 3 ? 1 + rng() % 7 : 1 + rng() % kMss;
            u32 off = kind == 7 ? rng() : base + rng() % 40000;
            if (kind == 6)
                off = base - rng() % 3000; // old data, possibly overlapping rcv_nxt (may wrap below offset 0)
            if (kind == 5)
                off = base;
            d.SendAt(off, len);
            if (rng() % 5 == 0)
                d.Drain();
            if (rng() % 16 == 0)
                g_frames.clear();
        }
        // Clean resend of everything the reader has not seen.
        d.Drain();
        for (u32 guard = 0; d.read_total < kTotal && guard < 4000; ++guard)
        {
            d.SendAt(d.read_total, kMss);
            d.Drain();
        }
        EXPECT_TRUE(d.read_total >= kTotal);
        EXPECT_FALSE(d.corrupt);
        tcp::Abort(d.id);
        g_frames.clear();
    }
    return 0;
}

} // namespace

int main()
{
    if (TestWindowGrowsPastOneBufferPerRoundTrip() != 0)
        return 1;
    if (TestPeerWithoutScalingStaysUnscaled() != 0)
        return 1;
    if (TestSynAckEchoesOnlyWhatWasOffered() != 0)
        return 1;
    if (TestOneLossCostsOneRetransmit() != 0)
        return 1;
    if (TestFirstSackBlockIsTheNewest() != 0)
        return 1;
    if (TestGrowthMovesOnlyTheBytesInUse() != 0)
        return 1;
    if (TestGrowthBudget() != 0)
        return 1;
    if (TestRandomSegmentationKeepsTheStream() != 0)
        return 1;
    return ::duetos_host_test::finish_main("tcp_rwin_scale");
}
