// Covers: kernel/net/tcp.cpp, kernel/net/tcp_segment.cpp, kernel/net/stack.cpp
// What a remote peer can do to a connection it does not own:
//   ids        a TcbId names one connection for good, however often its slot is reused.
//   buckets    every slot of the table can sit in a hash chain, the last one included.
//   address    a TCP segment for an IPv4 address that is not ours reaches no listener and no connection.
//   liveness   a segment changes the peer MAC, TS.Recent and the keep-alive state only if its ACK is acceptable.
//   payload    data and FIN are taken only from a segment whose ACK is acceptable.
//   replies    the answers to unacceptable ACKs are bounded per connection.
//   reassembly data held beyond a gap does not outlive the in-order data that covers it.
//
// Drives the real stack through tcp_wire_harness.h. Single-threaded, no timer task.

#include "host_test_helper.h"
#include "tcp_wire_harness.h"
#include "time/tick.h" // w2i_tick_shim: controllable TickCount()

#include <cstring>
#include <vector>

namespace
{

using namespace tcp_wire;

// One established connection and its accept()ed id.
struct Conn
{
    Peer p;
    tcp::TcbId listener = tcp::kInvalidTcbId;
    tcp::TcbId id = tcp::kInvalidTcbId;
    u32 slot = tcp::kTcbCap;

    ti::Tcb& t() const { return ti::g_tcbs[slot]; }
};

bool OpenConn(Conn& c, u16 listen_port, u16 peer_port, u32 isn, bool ts = false)
{
    if (c.listener == tcp::kInvalidTcbId)
        c.listener = tcp::Listen(0, kAnyIp, listen_port, 8);
    c.p.port = peer_port;
    c.p.local_port = listen_port;
    c.p.ts = ts;
    if (c.listener == tcp::kInvalidTcbId || !Handshake(c.p, isn))
        return false;
    c.id = tcp::AcceptNonblocking(c.listener, nullptr, nullptr);
    return c.id != tcp::kInvalidTcbId && ti::DecodeId(c.id, &c.slot);
}

void CloseConn(Conn& c)
{
    tcp::Abort(c.id);
    tcp::Close(c.listener);
}

// -------------------------------------------------------------------
// An id whose connection is gone stays dead.
// -------------------------------------------------------------------
int TestIdNeverNamesAnotherConnection()
{
    ResetStack();
    Conn a;
    ASSERT_TRUE(OpenConn(a, 9000, 50000, 0x1000));
    // The peer resets the connection. Its owner has not looked at it since, so it still holds the id.
    a.p.Send(a.p.snd_nxt, a.p.host_iss + 1, kRst | kAck, 0, nullptr, 0);
    EXPECT_FALSE(tcp::Alive(a.id));

    // The slot serves other connections. The old id must never decode while one of them is in it.
    u32 same_slot = 0;
    u32 revived = 0;
    for (u32 n = 0; n < 1024; ++n)
    {
        const u16 port = u16(51000 + n);
        const u32 isn = 0x2000 + n * 0x100;
        InjectTcp(kPeerIp, port, 9000, isn, 0, kSyn, 65535, nullptr, 0, nullptr, 0);
        const u32 slot = ti::LookupExact(g_binding, kHostIp, 9000, kPeerIp, port);
        same_slot += (slot == a.slot) ? 1u : 0u;
        revived += tcp::Alive(a.id) ? 1u : 0u;
        InjectTcp(kPeerIp, port, 9000, isn + 1, 0, kRst, 0, nullptr, 0, nullptr, 0);
        g_frames.clear();
    }
    EXPECT_EQ(same_slot, 1024u); // the loop did reuse the slot
    EXPECT_EQ(revived, 0u);

    // The same through the public calls, for the use count at which a one-byte generation comes round again.
    Conn victim;
    ASSERT_TRUE(OpenConn(victim, 9001, 50001, 0x3000));
    victim.p.Send(victim.p.snd_nxt, victim.p.host_iss + 1, kRst | kAck, 0, nullptr, 0);
    for (u32 n = 0; n < 127; ++n)
    {
        InjectTcp(kPeerIp, u16(52000 + n), 9001, 0x100, 0, kSyn, 65535, nullptr, 0, nullptr, 0);
        InjectTcp(kPeerIp, u16(52000 + n), 9001, 0x101, 0, kRst, 0, nullptr, 0, nullptr, 0);
    }
    Conn other;
    other.listener = victim.listener;
    ASSERT_TRUE(OpenConn(other, 9001, 50002, 0x4000));
    EXPECT_EQ(other.slot, victim.slot);
    EXPECT_TRUE(other.id != victim.id);
    const std::vector<u8> secret = Pattern(64, 7);
    other.p.Send(other.p.snd_nxt, other.p.host_iss + 1, kAck, 65535, secret.data(), 64);
    u8 out[64] = {};
    EXPECT_EQ(tcp::RecvNonblocking(victim.id, out, sizeof(out)), -1);
    EXPECT_EQ(tcp::Send(victim.id, out, sizeof(out)), -1);
    tcp::Release(victim.id);
    EXPECT_TRUE(tcp::GetState(other.id) == tcp::State::Established);
    EXPECT_EQ(tcp::RecvNonblocking(other.id, out, sizeof(out)), 64);
    EXPECT_TRUE(std::memcmp(out, secret.data(), 64) == 0);

    // No generation the counter can reach within the life of a machine shares an id with an earlier one.
    u32 shared = 0;
    for (u32 bit = 0; bit < 48; ++bit)
        shared += ti::MakeId(3, u64(1) << bit) == ti::MakeId(3, 0) ? 1u : 0u;
    EXPECT_EQ(shared, 0u);

    CloseConn(other);
    tcp::Close(a.listener);
    return 0;
}

// -------------------------------------------------------------------
// The last slot of the table is a slot like any other.
// -------------------------------------------------------------------
int TestLastSlotKeepsItsHashChain()
{
    ResetStack();
    Conn a;
    ASSERT_TRUE(OpenConn(a, 9100, 50100, 0x1000));
    // Everything but the last slot is taken.
    std::vector<u32> filled;
    for (u32 i = 0; i + 1 < tcp::kTcbCap; ++i)
    {
        if (ti::g_tcbs[i].in_use)
            continue;
        ti::g_tcbs[i].in_use = true;
        ti::g_tcbs[i].initializing = true;
        filled.push_back(i);
    }
    EXPECT_EQ(ti::AllocSlot(), tcp::kTcbCap - 1);

    // A second connection in the same hash bucket as the first.
    const u32 bucket = ti::BucketHash(g_binding, kHostIp, 9100, kPeerIp, 50100);
    u16 port = 50101;
    while (ti::BucketHash(g_binding, kHostIp, 9100, kPeerIp, port) != bucket)
        ++port;
    Conn b;
    b.listener = a.listener;
    EXPECT_TRUE(OpenConn(b, 9100, port, 0x2000));
    EXPECT_EQ(b.slot, tcp::kTcbCap - 1);
    EXPECT_EQ(ti::LookupExact(g_binding, kHostIp, 9100, kPeerIp, port), tcp::kTcbCap - 1);

    // The first one still gets its data, and its peer no reset.
    const u8 hello[4] = {'h', 'e', 'y', '!'};
    g_frames.clear();
    a.p.Send(a.p.snd_nxt, a.p.host_iss + 1, kAck, 65535, hello, sizeof(hello));
    EXPECT_EQ(tcp::RecvPendingBytes(a.id), 4u);
    for (const Captured& c : g_frames)
        EXPECT_EQ(Parse(c).flags & kRst, 0);

    // Leaving the chain works from the last slot as well.
    tcp::Abort(b.id);
    EXPECT_EQ(ti::LookupExact(g_binding, kHostIp, 9100, kPeerIp, port), tcp::kTcbCap);
    EXPECT_EQ(ti::LookupExact(g_binding, kHostIp, 9100, kPeerIp, 50100), a.slot);

    for (const u32 i : filled)
    {
        ti::g_tcbs[i].in_use = false;
        ti::g_tcbs[i].initializing = false;
    }
    CloseConn(a);
    return 0;
}

// -------------------------------------------------------------------
// TCP answers only for the interface's own address.
// -------------------------------------------------------------------
int TestForeignDestinationIsNotOurs()
{
    ResetStack();
    const Ipv4Address foreign[] = {{{10, 0, 0, 99}}, {{10, 0, 0, 255}}, {{255, 255, 255, 255}}, {{224, 0, 0, 1}}};

    // An open port, no firewall rule: no answer of any kind, and no half-open child.
    Conn c;
    ASSERT_TRUE(OpenConn(c, 9200, 50200, 0x1000));
    const u32 tcbs = TcbsInUse();
    const u64 not_ours = tcp::StatsRead().dst_not_ours;
    for (const Ipv4Address& dst : foreign)
    {
        g_frames.clear();
        InjectTcp(kPeerIp, 50201, 9200, 0x2000, 0, kSyn, 65535, nullptr, 0, nullptr, 0, dst);
        InjectTcp(kPeerIp, 50202, 9299, 0x2000, 0, kSyn, 65535, nullptr, 0, nullptr, 0, dst); // closed port
        EXPECT_EQ(g_frames.size(), 0u);
        EXPECT_EQ(TcbsInUse(), tcbs);
        // Nor does it reach the connection with that port pair.
        const u8 byte = 'x';
        InjectTcp(kPeerIp, 50200, 9200, c.p.snd_nxt, c.p.host_iss + 1, kAck, 65535, nullptr, 0, &byte, 1, dst);
        EXPECT_EQ(tcp::RecvPendingBytes(c.id), 0u);
    }

    EXPECT_EQ(tcp::StatsRead().dst_not_ours - not_ours, 3u * 4u);

    // A deny rule for our own address holds, whatever destination the segment carries.
    firewall::Rule deny{};
    deny.active = true;
    deny.dir = firewall::Direction::Ingress;
    deny.proto = firewall::Proto::Tcp;
    deny.dst.addr = kHostIp;
    deny.dst.mask_bits = 32;
    deny.dst_port.lo = 9200;
    deny.dst_port.hi = 9200;
    deny.src_port.hi = 65535;
    deny.action = firewall::Action::Deny;
    const u32 rule = firewall::FwAdd(deny);
    ASSERT_TRUE(rule != firewall::kFwMaxRules);
    g_frames.clear();
    InjectTcp(kPeerIp, 50203, 9200, 0x3000, 0, kSyn, 65535, nullptr, 0, nullptr, 0);
    EXPECT_EQ(g_frames.size(), 0u); // the rule works
    InjectTcp(kPeerIp, 50203, 9200, 0x3000, 0, kSyn, 65535, nullptr, 0, nullptr, 0, foreign[0]);
    EXPECT_EQ(g_frames.size(), 0u);
    firewall::FwRemove(rule);

    // Our own address still works.
    InjectTcp(kPeerIp, 50204, 9200, 0x4000, 0, kSyn, 65535, nullptr, 0, nullptr, 0);
    EXPECT_EQ(g_frames.size(), 1u);
    CloseConn(c);
    return 0;
}

// An interface that has no address yet owns no destination, 0.0.0.0 included.
int TestInterfaceWithoutAddressTakesNothing()
{
    ResetStack();
    constexpr Ipv4Address kNoIp{};
    (void)NetStackUnbindInterface(g_binding, 100);
    g_binding = kInvalidNetInterfaceBinding;
    ASSERT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, kNoIp, RecordTx, nullptr, &g_binding));
    ArpInsert(0, kPeerIp, kPeerMac);
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9250, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    const u32 tcbs = TcbsInUse();
    const u64 not_ours = tcp::StatsRead().dst_not_ours;
    g_frames.clear();
    InjectTcp(kPeerIp, 50250, 9250, 0x1000, 0, kSyn, 65535, nullptr, 0, nullptr, 0, kNoIp);
    EXPECT_EQ(g_frames.size(), 0u);
    EXPECT_EQ(TcbsInUse(), tcbs);
    EXPECT_EQ(tcp::StatsRead().dst_not_ours - not_ours, 1u); // it got as far as TCP
    tcp::Close(lid);
    return 0;
}

// -------------------------------------------------------------------
// Segments with an unacceptable ACK change nothing.
// -------------------------------------------------------------------
const MacAddress kOtherMac{{0x52, 0x54, 0x00, 0x66, 0x66, 0x66}};

// Hand one segment to the connection as if it came from `mac`. `tsval` 0 leaves the timestamp option out.
void Deliver(const Conn& c, const MacAddress& mac, u32 seq, u32 ack, u8 flags, u32 tsval, const u8* data, u32 len)
{
    std::vector<u8> s(20 + (tsval != 0 ? 12u : 0u) + len, 0);
    const u32 head = u32(s.size()) - len;
    s[0] = u8(c.p.port >> 8);
    s[1] = u8(c.p.port);
    s[2] = u8(c.p.local_port >> 8);
    s[3] = u8(c.p.local_port);
    for (u32 i = 0; i < 4; ++i)
    {
        s[4 + i] = u8(seq >> (24 - 8 * i));
        s[8 + i] = u8(ack >> (24 - 8 * i));
        if (tsval != 0)
            s[24 + i] = u8(tsval >> (24 - 8 * i));
    }
    if (tsval != 0)
    {
        s[20] = 1;
        s[21] = 1;
        s[22] = 8;
        s[23] = 10;
    }
    s[12] = u8((head / 4) << 4);
    s[13] = flags;
    s[14] = 0xFF;
    s[15] = 0xFF;
    if (len > 0)
        std::memcpy(s.data() + head, data, len);
    ti::DeliverSegment(c.slot, mac, c.p.ip, s.data(), s.size(), u8(0));
}

// Put the send side at a point where an ACK can be too old as well as too new.
constexpr u32 kUna = 500000;
constexpr u32 kNxt = 504000;
constexpr u32 kMaxWnd = 65535;
void PlaceSendWindow(Conn& c)
{
    ti::Tcb& t = c.t();
    t.snd_una = kUna;
    t.snd_nxt = kNxt;
    t.snd_wnd = kMaxWnd;
    t.max_snd_wnd = kMaxWnd;
    t.snd_wl2 = kUna;
    g_frames.clear();
}

struct BadAck
{
    u8 flags;
    u32 ack;
    u32 replies; // RFC 9293 3.10.7.4: no ACK bit, dropped in silence; unacceptable ACK, answered with one
};
constexpr BadAck kBadAcks[] = {
    {0, kUna, 0}, {kAck, kNxt + 1, 1}, {kAck, kNxt + 0x40000000u, 1}, {kAck, kUna - kMaxWnd - 1, 1}};

int TestBadAckLeavesPeerStateAlone()
{
    for (const BadAck& bad : kBadAcks)
    {
        ResetStack();
        Conn c;
        ASSERT_TRUE(OpenConn(c, 9300, 50300, 0x1000, /*ts=*/true));
        PlaceSendWindow(c);
        ti::Tcb& t = c.t();
        const u32 r = t.rcv_nxt;
        ASSERT_TRUE(t.peer_supports_timestamps);
        t.ts_recent = 1000;
        t.keepalive_on = true;
        t.keepalive_unanswered = 3;
        t.keepalive_deadline = 77;
        const tcp::Stats before = tcp::StatsRead();

        Deliver(c, kOtherMac, r, bad.ack, bad.flags, 1000 + 0x40000000u, nullptr, 0);
        EXPECT_EQ(t.ts_recent, 1000u);
        EXPECT_TRUE(std::memcmp(t.peer_mac.octets, kPeerMac.octets, 6) == 0);
        EXPECT_EQ(t.keepalive_unanswered, 3);
        EXPECT_EQ(t.keepalive_deadline, 77u);
        const tcp::Stats after = tcp::StatsRead();
        EXPECT_EQ(after.ack_missing - before.ack_missing, 1u - bad.replies);
        EXPECT_EQ(after.ack_unacceptable - before.ack_unacceptable, bad.replies);
        EXPECT_EQ(g_frames.size(), bad.replies);
        if (bad.replies == 1 && g_frames.size() == 1)
        {
            const Seg s = Parse(g_frames[0]);
            EXPECT_EQ(s.flags & (kAck | kRst | kSyn | kFin), kAck);
            EXPECT_EQ(s.seq, kNxt);
            EXPECT_EQ(s.ack, r);
        }

        // The genuine peer is still heard, and its segment does refresh all three.
        const u8 data[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        Deliver(c, kOtherMac, r, kUna, kAck, 1001, data, sizeof(data));
        EXPECT_EQ(t.rcvbuf_count, 10u);
        EXPECT_EQ(t.ts_recent, 1001u);
        EXPECT_TRUE(std::memcmp(t.peer_mac.octets, kOtherMac.octets, 6) == 0);
        EXPECT_EQ(t.keepalive_unanswered, 0);
        CloseConn(c);
    }

    // Half-open: the ACK that does not acknowledge our SYN+ACK moves nothing either.
    ResetStack();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9310, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    Conn h;
    h.p.port = 50310;
    h.p.local_port = 9310;
    InjectTcp(kPeerIp, 50310, 9310, 0x1000, 0, kSyn, 65535, nullptr, 0, nullptr, 0);
    h.slot = ti::LookupExact(g_binding, kHostIp, 9310, kPeerIp, 50310);
    ASSERT_TRUE(h.slot != tcp::kTcbCap);
    Deliver(h, kOtherMac, 0x1001, h.t().snd_nxt + 5, kAck, 0, nullptr, 0);
    Deliver(h, kOtherMac, 0x1001, h.t().snd_nxt, 0, 0, nullptr, 0);
    EXPECT_TRUE(h.t().state == tcp::State::SynRcvd);
    EXPECT_TRUE(std::memcmp(h.t().peer_mac.octets, kPeerMac.octets, 6) == 0);
    Deliver(h, kPeerMac, 0x1001, h.t().snd_nxt, kAck, 0, nullptr, 0);
    EXPECT_TRUE(h.t().state == tcp::State::Established);
    tcp::Close(lid);
    return 0;
}

int TestBadAckDeliversNothing()
{
    const std::vector<u8> data = Pattern(16, 3);
    for (const BadAck& bad : kBadAcks)
    {
        ResetStack();
        Conn c;
        ASSERT_TRUE(OpenConn(c, 9400, 50400, 0x1000));
        PlaceSendWindow(c);
        ti::Tcb& t = c.t();
        const u32 r = t.rcv_nxt;

        Deliver(c, kPeerMac, r, bad.ack, bad.flags, 0, data.data(), 16); // in order
        EXPECT_EQ(t.rcvbuf_count, 0u);
        EXPECT_EQ(t.rcv_nxt, r);
        EXPECT_EQ(g_frames.size(), bad.replies);
        Deliver(c, kPeerMac, r + 100, bad.ack, bad.flags, 0, data.data(), 16); // beyond a gap
        EXPECT_EQ(t.oo_count, 0u);
        Deliver(c, kPeerMac, r, bad.ack, u8(bad.flags | kFin), 0, nullptr, 0);
        EXPECT_FALSE(t.peer_fin_seen);
        EXPECT_TRUE(t.state == tcp::State::Established);
        EXPECT_EQ(g_frames.size(), 3u * bad.replies);
        CloseConn(c);
    }

    // Both ends of the acceptable range, and a reordered segment with an ACK we have moved past.
    ResetStack();
    Conn c;
    ASSERT_TRUE(OpenConn(c, 9410, 50410, 0x1000));
    PlaceSendWindow(c);
    ti::Tcb& t = c.t();
    const u32 r = t.rcv_nxt;
    Deliver(c, kPeerMac, r, kUna - kMaxWnd, kAck, 0, data.data(), 16);
    EXPECT_EQ(t.rcvbuf_count, 16u);
    Deliver(c, kPeerMac, r + 16, kUna - 1, kAck, 0, data.data(), 16);
    EXPECT_EQ(t.rcvbuf_count, 32u);
    EXPECT_EQ(t.snd_una, kUna);
    Deliver(c, kPeerMac, r + 32, kNxt, kAck, 0, data.data(), 16);
    EXPECT_EQ(t.rcvbuf_count, 48u);
    // The same across the wrap of the sequence space.
    t.snd_una = 100;
    t.snd_nxt = 200;
    Deliver(c, kPeerMac, r + 48, 100u - kMaxWnd, kAck, 0, data.data(), 16);
    EXPECT_EQ(t.rcvbuf_count, 64u);
    Deliver(c, kPeerMac, r + 64, 99u - kMaxWnd, kAck, 0, data.data(), 16);
    EXPECT_EQ(t.rcvbuf_count, 64u);
    CloseConn(c);
    return 0;
}

// Two ends that disagree about the sequence space must not answer each other's ACKs for ever (RFC 5961 7).
int TestBadAckRepliesAreBounded()
{
    ResetStack();
    Conn c;
    ASSERT_TRUE(OpenConn(c, 9500, 50500, 0x1000));
    PlaceSendWindow(c);
    const u32 r = c.t().rcv_nxt;
    const u64 held_back = tcp::StatsRead().ack_replies_suppressed;
    for (u32 i = 0; i < 100; ++i)
        Deliver(c, kPeerMac, r, kNxt + 1, kAck, 0, nullptr, 0);
    EXPECT_EQ(g_frames.size(), 10u);
    time::g_w2i_test_ticks += 5 * time::kTickHz;
    for (u32 i = 0; i < 100; ++i)
        Deliver(c, kPeerMac, r, kNxt + 1, kAck, 0, nullptr, 0);
    EXPECT_EQ(g_frames.size(), 20u);
    EXPECT_EQ(tcp::StatsRead().ack_replies_suppressed - held_back, 180u);
    // Good data is still taken while replies are held back.
    const u8 byte = 'x';
    Deliver(c, kPeerMac, r, kUna, kAck, 0, &byte, 1);
    EXPECT_EQ(c.t().rcvbuf_count, 1u);
    CloseConn(c);
    return 0;
}

// Data held beyond a gap is released once in-order data has run past all of it, and is never delivered twice.
int TestHeldDataBelowTheEdgeIsReleased()
{
    ResetStack();
    Conn c;
    ASSERT_TRUE(OpenConn(c, 9600, 50600, 0x1000));
    ti::Tcb& t = c.t();
    const u32 r = t.rcv_nxt;
    const std::vector<u8> data = Pattern(1000, 5);
    Deliver(c, kPeerMac, r + 10, t.snd_una, kAck, 0, data.data() + 10, 5);
    EXPECT_EQ(t.oo_count, 1u);
    Deliver(c, kPeerMac, r, t.snd_una, kAck, 0, data.data(), 1000);
    EXPECT_EQ(t.rcv_nxt, r + 1000);
    EXPECT_EQ(t.oo_count, 0u);
    std::vector<u8> out(2000);
    EXPECT_EQ(tcp::RecvNonblocking(c.id, out.data(), 2000), 1000);
    EXPECT_TRUE(std::memcmp(out.data(), data.data(), 1000) == 0);
    CloseConn(c);
    return 0;
}

} // namespace

int main()
{
    if (TestIdNeverNamesAnotherConnection() != 0)
        return 1;
    if (TestLastSlotKeepsItsHashChain() != 0)
        return 1;
    if (TestForeignDestinationIsNotOurs() != 0)
        return 1;
    if (TestInterfaceWithoutAddressTakesNothing() != 0)
        return 1;
    if (TestBadAckLeavesPeerStateAlone() != 0)
        return 1;
    if (TestBadAckDeliversNothing() != 0)
        return 1;
    if (TestBadAckRepliesAreBounded() != 0)
        return 1;
    if (TestHeldDataBelowTheEdgeIsReleased() != 0)
        return 1;
    return ::duetos_host_test::finish_main("tcp_peer_state");
}
