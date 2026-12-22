// Covers: kernel/net/tcp.cpp, kernel/net/tcp_segment.cpp, kernel/net/socket.cpp
// (wave-2 deep-pass fixes, lane W2-I):
//   BS1  a loopback-bound TCP listener must never be reachable from the wire
//        (socket layer registers no NIC TCB for 127/8; the segment path only
//        matches a listener bound to the interface address or the wildcard;
//        127/8-source segments arriving on a NIC are dropped, RFC 1122
//        3.2.1.3(g)).
//   BS2  close() queues the FIN behind every unsent byte (RFC 9293 3.10.4),
//        including across a zero window that reopens later.
//   BS3  with timestamps (and SACK blocks) on, a full-sized data segment still
//        fits one 1514-byte Ethernet frame (RFC 9293 3.7.1 / RFC 6691) and
//        every committed byte reaches the wire.
//   BS4  a child the peer half-closed before accept() stays accept()able, its
//        data then EOF are readable, and a dead queued child is dropped, not
//        leaked.
//   BS12 only an ACK of our FIN (ack == snd_nxt) leaves FinWait1 / Closing /
//        LastAck; an ACK of the last data byte does not.
//   stack.cpp martians: 127/8 (IPv4) and ::1 / ::ffff:127/8 (IPv6) source or
//        destination arriving on a NIC is dropped before any transport.
//   orphans  a released TCB stuck in zero-window persist, or in FIN_WAIT_2,
//        is reset after a bound instead of pinning a slot forever.
//
// Drives the real stack through NetStackInjectRx and captures every frame
// the TX hook sees. Single-threaded: every injected frame is processed (and
// its replies transmitted) before NetStackInjectRx returns, and no TCP timer
// task runs in the host build, so the frame order is deterministic.

#include "host_test_helper.h"
#include "net/firewall.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"
#include "time/tick.h" // w2i_tick_shim: controllable TickCount()

#include <cstring>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net;
namespace ti = duetos::net::tcp::internal;

const MacAddress kHostMac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x05}};
const Ipv4Address kHostIp{{10, 0, 0, 5}};
const MacAddress kPeerMac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x20}};
const Ipv4Address kPeerIp{{10, 0, 0, 20}};
const Ipv4Address kLoopIp{{127, 0, 0, 1}};
const Ipv4Address kAnyIp{{0, 0, 0, 0}};

constexpr u8 kFin = 0x01;
constexpr u8 kSyn = 0x02;
constexpr u8 kRst = 0x04;
constexpr u8 kAck = 0x10;

struct Captured
{
    std::vector<u8> bytes;
};

std::vector<Captured> g_frames;
NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;

bool RecordTx(void*, u32, const void* frame, u64 frame_len)
{
    Captured c;
    c.bytes.assign(static_cast<const u8*>(frame), static_cast<const u8*>(frame) + frame_len);
    g_frames.push_back(c);
    return true;
}

// One parsed IPv4/TCP frame from the capture list.
struct Seg
{
    bool tcp = false;
    u64 frame_len = 0;
    Ipv4Address dst_ip{};
    u16 src_port = 0;
    u16 dst_port = 0;
    u32 seq = 0;
    u32 ack = 0;
    u8 flags = 0;
    u32 opt_len = 0;
    u32 payload_len = 0;
    const u8* payload = nullptr;
};

Seg Parse(const Captured& c)
{
    Seg s;
    const u8* b = c.bytes.data();
    s.frame_len = c.bytes.size();
    if (s.frame_len < 54 || b[12] != 0x08 || b[13] != 0x00 || b[23] != 6)
        return s;
    const u32 ihl = u32(b[14] & 0x0F) * 4;
    const u32 ip_total = (u32(b[16]) << 8) | b[17];
    const u8* tcp = b + 14 + ihl;
    const u32 doff = u32(tcp[12] >> 4) * 4;
    s.tcp = true;
    for (u32 i = 0; i < 4; ++i)
        s.dst_ip.octets[i] = b[30 + i];
    s.src_port = u16((u16(tcp[0]) << 8) | tcp[1]);
    s.dst_port = u16((u16(tcp[2]) << 8) | tcp[3]);
    s.seq = (u32(tcp[4]) << 24) | (u32(tcp[5]) << 16) | (u32(tcp[6]) << 8) | u32(tcp[7]);
    s.ack = (u32(tcp[8]) << 24) | (u32(tcp[9]) << 16) | (u32(tcp[10]) << 8) | u32(tcp[11]);
    s.flags = tcp[13];
    s.opt_len = doff - 20;
    s.payload_len = ip_total - ihl - doff;
    s.payload = tcp + doff;
    return s;
}

u16 TcpChecksum(Ipv4Address src_ip, Ipv4Address dst_ip, const u8* tcp, u32 tcp_len)
{
    u32 sum = 0;
    sum += (u32(src_ip.octets[0]) << 8) | src_ip.octets[1];
    sum += (u32(src_ip.octets[2]) << 8) | src_ip.octets[3];
    sum += (u32(dst_ip.octets[0]) << 8) | dst_ip.octets[1];
    sum += (u32(dst_ip.octets[2]) << 8) | dst_ip.octets[3];
    sum += 6u;
    sum += tcp_len;
    for (u32 i = 0; i + 1 < tcp_len; i += 2)
        sum += (u32(tcp[i]) << 8) | tcp[i + 1];
    if ((tcp_len & 1u) != 0)
        sum += u32(tcp[tcp_len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return u16(~sum & 0xFFFFu);
}

// Inject one peer -> host IPv4/TCP segment. `opts` length must be a multiple
// of 4. The TCP checksum is filled so the stack's verification runs.
void InjectTcp(Ipv4Address src_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 window, const u8* opts,
               u32 opts_len, const u8* payload, u32 payload_len, Ipv4Address dst_ip = kHostIp)
{
    std::vector<u8> f(14 + 20 + 20 + opts_len + payload_len, 0);
    for (u32 i = 0; i < 6; ++i)
    {
        f[i] = kHostMac.octets[i];
        f[6 + i] = kPeerMac.octets[i];
    }
    f[12] = 0x08;
    f[13] = 0x00;
    u8* ip = f.data() + 14;
    const u32 tcp_len = 20 + opts_len + payload_len;
    ip[0] = 0x45;
    ip[2] = u8((20 + tcp_len) >> 8);
    ip[3] = u8((20 + tcp_len) & 0xFF);
    ip[8] = 64;
    ip[9] = 6;
    for (u32 i = 0; i < 4; ++i)
    {
        ip[12 + i] = src_ip.octets[i];
        ip[16 + i] = dst_ip.octets[i];
    }
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ip_ck >> 8);
    ip[11] = u8(ip_ck & 0xFF);
    u8* tcp = ip + 20;
    tcp[0] = u8(src_port >> 8);
    tcp[1] = u8(src_port & 0xFF);
    tcp[2] = u8(dst_port >> 8);
    tcp[3] = u8(dst_port & 0xFF);
    for (u32 i = 0; i < 4; ++i)
    {
        tcp[4 + i] = u8(seq >> (24 - 8 * i));
        tcp[8 + i] = u8(ack >> (24 - 8 * i));
    }
    tcp[12] = u8(((20 + opts_len) / 4) << 4);
    tcp[13] = flags;
    tcp[14] = u8(window >> 8);
    tcp[15] = u8(window & 0xFF);
    if (opts_len > 0)
        std::memcpy(tcp + 20, opts, opts_len);
    if (payload_len > 0)
        std::memcpy(tcp + 20 + opts_len, payload, payload_len);
    const u16 ck = TcpChecksum(src_ip, dst_ip, tcp, tcp_len);
    tcp[16] = u8(ck >> 8);
    tcp[17] = u8(ck & 0xFF);
    NetStackInjectRx(g_binding, f.data(), f.size());
}

// The remote end of one connection, as seen from the test.
struct Peer
{
    Ipv4Address ip = kPeerIp;
    u16 port = 0;
    u16 local_port = 0;
    u32 snd_nxt = 0; // peer's next sequence number
    u32 host_iss = 0;
    bool ts = false;
    u32 tsval = 100;

    // Peer -> host segment carrying a TS option when negotiated.
    void Send(u32 seq, u32 ack, u8 flags, u16 window, const u8* payload, u32 len)
    {
        u8 opts[12] = {1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0};
        ++tsval;
        for (u32 i = 0; i < 4; ++i)
            opts[4 + i] = u8(tsval >> (24 - 8 * i));
        InjectTcp(ip, port, local_port, seq, ack, flags, window, ts ? opts : nullptr, ts ? 12u : 0u, payload, len);
    }
};

u32 TcbsInUse()
{
    u32 n = 0;
    for (u32 i = 0; i < tcp::kTcbCap; ++i)
        if (ti::g_tcbs[i].in_use)
            ++n;
    return n;
}

// Find the SYN|ACK the host sent to `p` among the frames captured from index
// `from`. Returns false if none was sent.
bool FindSynAck(const Peer& p, size_t from, u32* out_iss)
{
    for (size_t i = from; i < g_frames.size(); ++i)
    {
        const Seg s = Parse(g_frames[i]);
        if (s.tcp && s.dst_port == p.port && (s.flags & (kSyn | kAck)) == (kSyn | kAck))
        {
            *out_iss = s.seq;
            return true;
        }
    }
    return false;
}

// SYN (MSS 1460, SACK-permitted, optional timestamps) + final ACK.
bool Handshake(Peer& p, u32 peer_isn)
{
    const u8 syn_ts[16] = {2, 4, 0x05, 0xB4, 4, 2, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0};
    const u8 syn_plain[8] = {2, 4, 0x05, 0xB4, 4, 2, 1, 1};
    const size_t before = g_frames.size();
    if (p.ts)
        InjectTcp(p.ip, p.port, p.local_port, peer_isn, 0, kSyn, 65535, syn_ts, sizeof(syn_ts), nullptr, 0);
    else
        InjectTcp(p.ip, p.port, p.local_port, peer_isn, 0, kSyn, 65535, syn_plain, sizeof(syn_plain), nullptr, 0);
    if (!FindSynAck(p, before, &p.host_iss))
        return false;
    p.snd_nxt = peer_isn + 1;
    p.Send(p.snd_nxt, p.host_iss + 1, kAck, 65535, nullptr, 0);
    return true;
}

// Reassembles the host -> peer byte stream of one connection from the
// capture list and records frame-size / FIN-order facts.
struct StreamCheck
{
    std::vector<u8> data;
    std::vector<bool> have;
    size_t scanned = 0;
    u32 highest_end = 0; // highest seq offset (relative to iss+1) sent so far
    u64 max_frame = 0;
    u32 max_payload = 0;
    bool fin_seen = false;
    u32 fin_offset = 0;
    bool data_after_fin = false;

    explicit StreamCheck(u32 total) : data(total, 0), have(total, false) {}

    void Scan(const Peer& p)
    {
        for (; scanned < g_frames.size(); ++scanned)
        {
            const Seg s = Parse(g_frames[scanned]);
            if (!s.tcp || s.dst_port != p.port)
                continue;
            if (s.frame_len > max_frame)
                max_frame = s.frame_len;
            const u32 off = s.seq - (p.host_iss + 1);
            if (s.payload_len > 0)
            {
                if (fin_seen)
                    data_after_fin = true;
                if (s.payload_len > max_payload)
                    max_payload = s.payload_len;
                for (u32 i = 0; i < s.payload_len && off + i < data.size(); ++i)
                {
                    data[off + i] = s.payload[i];
                    have[off + i] = true;
                }
                if (off + s.payload_len > highest_end)
                    highest_end = off + s.payload_len;
            }
            if ((s.flags & kFin) != 0)
            {
                fin_seen = true;
                fin_offset = off + s.payload_len;
            }
        }
    }

    u32 ContiguousBytes() const
    {
        u32 n = 0;
        while (n < have.size() && have[n])
            ++n;
        return n;
    }
};

void ResetStack()
{
    static bool inited = false;
    if (g_binding.generation != 0)
    {
        (void)NetStackUnbindInterface(g_binding, 100);
        g_binding = kInvalidNetInterfaceBinding;
    }
    if (!inited)
    {
        NetStackInit();
        inited = true;
    }
    g_frames.clear();
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, kHostIp, RecordTx, nullptr, &g_binding));
    ArpInsert(0, kPeerIp, kPeerMac);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);
    firewall::ConntrackReset();
}

std::vector<u8> Pattern(u32 n, u32 salt)
{
    std::vector<u8> v(n);
    for (u32 i = 0; i < n; ++i)
        v[i] = u8((i * 131u + salt) ^ (i >> 8));
    return v;
}

// -------------------------------------------------------------------
// BS3: full-MSS segments with timestamps + SACK blocks fit 1514 bytes.
// -------------------------------------------------------------------
int TestBs3FullMssWithTimestampsFitsFrame()
{
    ResetStack();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9100, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    Peer p;
    p.port = 50100;
    p.local_port = 9100;
    p.ts = true;
    ASSERT_TRUE(Handshake(p, 0x1000));
    const tcp::TcbId child = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);

    // Out-of-order peer data so every host segment also wants a SACK block
    // (12 more option bytes on top of the 12-byte timestamp option).
    const u8 ooo[10] = {'o', 'o', 'o', 'o', 'o', 'o', 'o', 'o', 'o', 'o'};
    p.Send(p.snd_nxt + 500, p.host_iss + 1, kAck, 65535, ooo, sizeof(ooo));

    constexpr u32 kTotal = 10000;
    const std::vector<u8> data = Pattern(kTotal, 7);
    StreamCheck sc(kTotal);
    EXPECT_EQ(tcp::Send(child, data.data(), kTotal), static_cast<i32>(kTotal));
    for (u32 round = 0; round < 64 && sc.ContiguousBytes() < kTotal; ++round)
    {
        sc.Scan(p);
        // Cumulative ACK of everything sent so far opens cwnd for the rest.
        p.Send(p.snd_nxt, p.host_iss + 1 + sc.highest_end, kAck, 65535, nullptr, 0);
    }
    sc.Scan(p);
    EXPECT_EQ(sc.ContiguousBytes(), kTotal);
    EXPECT_TRUE(sc.max_frame <= 1514u);
    // RFC 6691: payload = MSS - per-segment option bytes (12-byte TS).
    EXPECT_TRUE(sc.max_payload <= 1460u - 12u);
    EXPECT_TRUE(sc.max_payload > 0u);
    EXPECT_TRUE(std::memcmp(sc.data.data(), data.data(), kTotal) == 0);

    tcp::Abort(child);
    tcp::Close(lid);
    return 0;
}

// -------------------------------------------------------------------
// BS2: close() with unsent bytes queues the FIN behind all of them.
// -------------------------------------------------------------------
int TestBs2CloseQueuesFinBehindData()
{
    ResetStack();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9200, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    Peer p;
    p.port = 50200;
    p.local_port = 9200;
    p.ts = true;
    ASSERT_TRUE(Handshake(p, 0x2000));
    const tcp::TcbId child = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);

    // 30 KB fits the 32 KB send buffer but is far past the initial
    // 4-MSS congestion window, so most of it is still unsent at close().
    constexpr u32 kTotal = 30000;
    const std::vector<u8> data = Pattern(kTotal, 3);
    StreamCheck sc(kTotal);
    EXPECT_EQ(tcp::Send(child, data.data(), kTotal), static_cast<i32>(kTotal));
    tcp::Close(child);
    sc.Scan(p);
    EXPECT_TRUE(sc.highest_end < kTotal);
    // Unsent data remains, so no FIN yet and the TCB is still ESTABLISHED.
    EXPECT_FALSE(sc.fin_seen);
    EXPECT_EQ(static_cast<int>(tcp::GetState(child)), static_cast<int>(tcp::State::Established));

    // Peer ACKs what it has but shuts its window: nothing more may go out,
    // including the FIN.
    const u32 ack_before_zero = p.host_iss + 1 + sc.highest_end;
    p.Send(p.snd_nxt, ack_before_zero, kAck, 0, nullptr, 0);
    const u32 sent_at_zero = sc.highest_end;
    sc.Scan(p);
    EXPECT_EQ(sc.highest_end, sent_at_zero);
    EXPECT_FALSE(sc.fin_seen);

    // Window reopens; keep ACKing until the FIN shows up.
    for (u32 round = 0; round < 128 && !sc.fin_seen; ++round)
    {
        p.Send(p.snd_nxt, p.host_iss + 1 + sc.highest_end, kAck, 65535, nullptr, 0);
        sc.Scan(p);
    }
    EXPECT_TRUE(sc.fin_seen);
    EXPECT_EQ(sc.ContiguousBytes(), kTotal);
    EXPECT_EQ(sc.fin_offset, kTotal); // FIN takes the sequence after the last byte
    EXPECT_FALSE(sc.data_after_fin);
    EXPECT_TRUE(std::memcmp(sc.data.data(), data.data(), kTotal) == 0);
    EXPECT_EQ(static_cast<int>(tcp::GetState(child)), static_cast<int>(tcp::State::FinWait1));

    tcp::Abort(child);
    tcp::Close(lid);
    return 0;
}

// -------------------------------------------------------------------
// BS4: peer half-close before accept(); dead queued child is not leaked.
// -------------------------------------------------------------------
int TestBs4HalfClosedChildIsAcceptable()
{
    ResetStack();
    const u32 in_use_start = TcbsInUse();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9300, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    Peer p;
    p.port = 50300;
    p.local_port = 9300;
    ASSERT_TRUE(Handshake(p, 0x3000));
    const u8 hello[5] = {'h', 'e', 'l', 'l', 'o'};
    p.Send(p.snd_nxt, p.host_iss + 1, kAck, 65535, hello, sizeof(hello));
    p.snd_nxt += sizeof(hello);
    p.Send(p.snd_nxt, p.host_iss + 1, kAck | kFin, 65535, nullptr, 0);
    p.snd_nxt += 1;

    EXPECT_EQ(tcp::BacklogCount(lid), 1u);
    Ipv4Address peer_ip{};
    u16 peer_port = 0;
    const tcp::TcbId child = tcp::AcceptNonblocking(lid, &peer_ip, &peer_port);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    EXPECT_EQ(peer_port, p.port);
    EXPECT_EQ(static_cast<int>(tcp::GetState(child)), static_cast<int>(tcp::State::CloseWait));
    u8 buf[16]{};
    EXPECT_EQ(tcp::RecvNonblocking(child, buf, sizeof(buf)), 5);
    EXPECT_TRUE(std::memcmp(buf, hello, sizeof(hello)) == 0);
    EXPECT_EQ(tcp::RecvNonblocking(child, buf, sizeof(buf)), 0); // orderly EOF
    tcp::Abort(child);

    // A queued child that is still allocated but in a state accept() must
    // not hand out is reset and freed when popped -- never left orphaned.
    Peer q;
    q.port = 50301;
    q.local_port = 9300;
    ASSERT_TRUE(Handshake(q, 0x3100));
    u32 qidx = tcp::kTcbCap;
    for (u32 i = 0; i < tcp::kTcbCap; ++i)
    {
        const ti::Tcb& t = ti::g_tcbs[i];
        if (t.in_use && !t.is_listener && t.local_port == 9300 && t.peer_port == q.port)
            qidx = i;
    }
    ASSERT_TRUE(qidx != tcp::kTcbCap);
    ti::g_tcbs[qidx].state = tcp::State::FinWait2;
    EXPECT_EQ(tcp::BacklogCount(lid), 0u);
    const size_t before = g_frames.size();
    EXPECT_EQ(tcp::AcceptNonblocking(lid, nullptr, nullptr), tcp::kInvalidTcbId);
    EXPECT_FALSE(ti::g_tcbs[qidx].in_use);
    bool rst_sent = false;
    for (size_t i = before; i < g_frames.size(); ++i)
    {
        const Seg s = Parse(g_frames[i]);
        if (s.tcp && s.dst_port == q.port && (s.flags & kRst) != 0)
            rst_sent = true;
    }
    EXPECT_TRUE(rst_sent);

    tcp::Close(lid);
    EXPECT_EQ(TcbsInUse(), in_use_start);
    return 0;
}

// Did the host answer `p`'s SYN (sent at capture index `from`) with a
// SYN|ACK, a RST, or nothing?
enum class SynReply
{
    None,
    SynAck,
    Rst
};

SynReply ReplyTo(const Peer& p, size_t from)
{
    SynReply r = SynReply::None;
    for (size_t i = from; i < g_frames.size(); ++i)
    {
        const Seg s = Parse(g_frames[i]);
        if (!s.tcp || s.dst_port != p.port)
            continue;
        if ((s.flags & (kSyn | kAck)) == (kSyn | kAck))
            return SynReply::SynAck;
        if ((s.flags & kRst) != 0)
            r = SynReply::Rst;
    }
    return r;
}

bool ListenerTcbOnPort(u16 port)
{
    for (u32 i = 0; i < tcp::kTcbCap; ++i)
    {
        const ti::Tcb& t = ti::g_tcbs[i];
        if (t.in_use && t.is_listener && t.local_port == port)
            return true;
    }
    return false;
}

// -------------------------------------------------------------------
// BS1: loopback-bound listeners are unreachable from the wire.
// -------------------------------------------------------------------
int TestBs1LoopbackListenerNotOnWire()
{
    ResetStack();
    const u8 syn_opts[8] = {2, 4, 0x05, 0xB4, 4, 2, 1, 1};

    // (a) Socket layer: bind 127.0.0.1 + listen registers no NIC TCB, and a
    //     LAN SYN to the interface address on that port is refused.
    const i32 srv = SocketAlloc(kSocketDomainInet, static_cast<u16>(kSocketTypeStream));
    ASSERT_TRUE(srv >= 0);
    EXPECT_TRUE(SocketBind(static_cast<u32>(srv), kLoopIp, 9401));
    EXPECT_TRUE(SocketListen(static_cast<u32>(srv), 4));
    EXPECT_FALSE(ListenerTcbOnPort(9401));
    const u32 in_use_a = TcbsInUse();
    Peer a;
    a.port = 50401;
    a.local_port = 9401;
    size_t before = g_frames.size();
    InjectTcp(a.ip, a.port, a.local_port, 0x4000, 0, kSyn, 65535, syn_opts, sizeof(syn_opts), nullptr, 0);
    EXPECT_EQ(static_cast<int>(ReplyTo(a, before)), static_cast<int>(SynReply::Rst));
    EXPECT_EQ(TcbsInUse(), in_use_a);
    SocketRelease(static_cast<u32>(srv));

    // (b) Segment path: even a listener TCB bound to 127.0.0.1 directly on
    //     the NIC does not match a SYN addressed to the interface address.
    const tcp::TcbId lb = tcp::Listen(0, kLoopIp, 9400, 4);
    ASSERT_TRUE(lb != tcp::kInvalidTcbId);
    const u32 in_use_b = TcbsInUse();
    Peer b;
    b.port = 50400;
    b.local_port = 9400;
    before = g_frames.size();
    InjectTcp(b.ip, b.port, b.local_port, 0x4100, 0, kSyn, 65535, syn_opts, sizeof(syn_opts), nullptr, 0);
    EXPECT_EQ(static_cast<int>(ReplyTo(b, before)), static_cast<int>(SynReply::Rst));
    EXPECT_EQ(TcbsInUse(), in_use_b);
    EXPECT_EQ(tcp::BacklogCount(lb), 0u);
    tcp::Close(lb);

    // (c) RFC 1122 martian: a 127/8 source arriving on the NIC is dropped
    //     without a reply, even against a wildcard listener...
    const tcp::TcbId wild = tcp::Listen(0, kAnyIp, 9402, 4);
    ASSERT_TRUE(wild != tcp::kInvalidTcbId);
    const u32 in_use_c = TcbsInUse();
    Peer m;
    m.ip = kLoopIp;
    m.port = 50402;
    m.local_port = 9402;
    before = g_frames.size();
    InjectTcp(m.ip, m.port, m.local_port, 0x4200, 0, kSyn, 65535, syn_opts, sizeof(syn_opts), nullptr, 0);
    EXPECT_EQ(g_frames.size(), before);
    EXPECT_EQ(TcbsInUse(), in_use_c);

    // ...while the same wildcard listener still serves a real LAN peer.
    Peer w;
    w.port = 50403;
    w.local_port = 9402;
    before = g_frames.size();
    InjectTcp(w.ip, w.port, w.local_port, 0x4300, 0, kSyn, 65535, syn_opts, sizeof(syn_opts), nullptr, 0);
    EXPECT_EQ(static_cast<int>(ReplyTo(w, before)), static_cast<int>(SynReply::SynAck));
    tcp::Close(wild);
    return 0;
}

// A connection accepted from the wire is charged to the listener's process,
// so a listener at its cap gets no further slot and the kernel still does.
int TestAcceptedWireChildIsCharged()
{
    ResetStack();
    constexpr duetos::u64 kPid = 77;
    const i32 srv = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPid);
    ASSERT_TRUE(srv >= 0);
    EXPECT_TRUE(SocketBind(static_cast<u32>(srv), kAnyIp, 9450));
    EXPECT_TRUE(SocketListen(static_cast<u32>(srv), 4));
    std::vector<i32> held;
    for (;;)
    {
        const i32 idx = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPid);
        if (idx < 0)
            break;
        held.push_back(idx);
    }
    ASSERT_TRUE(held.size() + 1 == kSocketPerOwnerCap);
    Peer p;
    p.port = 50450;
    p.local_port = 9450;
    ASSERT_TRUE(Handshake(p, 0x4500));
    Ipv4Address peer{};
    u16 port = 0;
    EXPECT_TRUE(SocketAcceptNonblocking(static_cast<u32>(srv), &peer, &port) < 0);
    const i32 kernel = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(kernel >= 0);
    if (kernel >= 0)
        SocketRelease(static_cast<u32>(kernel));
    // With a slot of its own free again, the same listener accepts.
    SocketRelease(static_cast<u32>(held.back()));
    held.pop_back();
    Peer q;
    q.port = 50451;
    q.local_port = 9450;
    ASSERT_TRUE(Handshake(q, 0x4600));
    const i32 child = SocketAcceptNonblocking(static_cast<u32>(srv), &peer, &port);
    EXPECT_TRUE(child >= 0);
    if (child >= 0)
        SocketRelease(static_cast<u32>(child));
    for (const i32 idx : held)
        SocketRelease(static_cast<u32>(idx));
    SocketRelease(static_cast<u32>(srv));
    return 0;
}

// -------------------------------------------------------------------
// BS12: only an ACK of our FIN (ack == snd_nxt) leaves FinWait1 /
// Closing / LastAck; an ACK of the last data byte does not.
// -------------------------------------------------------------------
int TestBs12OnlyFinAckRetiresFin()
{
    ResetStack();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9500, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    const u8 data[100]{};

    // (a) FinWait1 -> FinWait2 only on the FIN ACK; the FIN stays armed.
    Peer a;
    a.port = 50500;
    a.local_port = 9500;
    ASSERT_TRUE(Handshake(a, 0x5000));
    const tcp::TcbId ca = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(ca != tcp::kInvalidTcbId);
    EXPECT_EQ(tcp::Send(ca, data, sizeof(data)), 100);
    tcp::Close(ca);
    EXPECT_EQ(static_cast<int>(tcp::GetState(ca)), static_cast<int>(tcp::State::FinWait1));
    u32 ia = 0;
    ASSERT_TRUE(ti::DecodeId(ca, &ia));
    a.Send(a.snd_nxt, a.host_iss + 1 + 100, kAck, 65535, nullptr, 0); // data only
    EXPECT_EQ(static_cast<int>(tcp::GetState(ca)), static_cast<int>(tcp::State::FinWait1));
    EXPECT_TRUE(ti::g_tcbs[ia].rtx_deadline != 0);                    // FIN retransmit still armed
    a.Send(a.snd_nxt, a.host_iss + 1 + 101, kAck, 65535, nullptr, 0); // covers the FIN
    EXPECT_EQ(static_cast<int>(tcp::GetState(ca)), static_cast<int>(tcp::State::FinWait2));
    tcp::Abort(ca);

    // (b) Simultaneous close: peer FIN acking only our data -> Closing, and
    //     Closing -> TimeWait only once the FIN ACK arrives.
    Peer b;
    b.port = 50501;
    b.local_port = 9500;
    ASSERT_TRUE(Handshake(b, 0x5100));
    const tcp::TcbId cb = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(cb != tcp::kInvalidTcbId);
    EXPECT_EQ(tcp::Send(cb, data, sizeof(data)), 100);
    tcp::Close(cb);
    b.Send(b.snd_nxt, b.host_iss + 1 + 100, kAck | kFin, 65535, nullptr, 0);
    b.snd_nxt += 1;
    EXPECT_EQ(static_cast<int>(tcp::GetState(cb)), static_cast<int>(tcp::State::Closing));
    b.Send(b.snd_nxt, b.host_iss + 1 + 101, kAck, 65535, nullptr, 0);
    EXPECT_EQ(static_cast<int>(tcp::GetState(cb)), static_cast<int>(tcp::State::TimeWait));
    tcp::Abort(cb);

    // (c) LastAck -> Closed only on the FIN ACK.
    Peer c;
    c.port = 50502;
    c.local_port = 9500;
    ASSERT_TRUE(Handshake(c, 0x5200));
    const tcp::TcbId cc = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(cc != tcp::kInvalidTcbId);
    c.Send(c.snd_nxt, c.host_iss + 1, kAck | kFin, 65535, nullptr, 0);
    c.snd_nxt += 1;
    EXPECT_EQ(static_cast<int>(tcp::GetState(cc)), static_cast<int>(tcp::State::CloseWait));
    EXPECT_EQ(tcp::Send(cc, data, sizeof(data)), 100);
    tcp::Close(cc);
    EXPECT_EQ(static_cast<int>(tcp::GetState(cc)), static_cast<int>(tcp::State::LastAck));
    c.Send(c.snd_nxt, c.host_iss + 1 + 100, kAck, 65535, nullptr, 0); // data only
    EXPECT_TRUE(tcp::Alive(cc));
    EXPECT_EQ(static_cast<int>(tcp::GetState(cc)), static_cast<int>(tcp::State::LastAck));
    c.Send(c.snd_nxt, c.host_iss + 1 + 101, kAck, 65535, nullptr, 0); // covers the FIN
    EXPECT_FALSE(tcp::Alive(cc));

    tcp::Close(lid);
    return 0;
}

// Raw IPv6 frame (no transport: next header 59) from the peer MAC.
void InjectIpv6(const u8 (&src)[16], const u8 (&dst)[16])
{
    u8 f[14 + 40]{};
    for (u32 i = 0; i < 6; ++i)
    {
        f[i] = kHostMac.octets[i];
        f[6 + i] = kPeerMac.octets[i];
    }
    f[12] = 0x86;
    f[13] = 0xDD;
    f[14] = 0x60;
    f[14 + 6] = 59; // no next header
    f[14 + 7] = 64;
    std::memcpy(f + 14 + 8, src, 16);
    std::memcpy(f + 14 + 24, dst, 16);
    NetStackInjectRx(g_binding, f, sizeof(f));
}

// -------------------------------------------------------------------
// Martian loopback destinations arriving on a NIC are dropped before any
// transport sees them (RFC 1122 3.2.1.3(g), RFC 4291 2.5.3).
// -------------------------------------------------------------------
int TestMartianLoopbackDestinationsDropped()
{
    ResetStack();
    // IPv4: a LAN SYN addressed to 127.0.0.1 must not reach a wildcard
    // listener (the TCP layer only sees the interface address).
    const tcp::TcbId wild = tcp::Listen(0, kAnyIp, 9600, 4);
    ASSERT_TRUE(wild != tcp::kInvalidTcbId);
    const u8 syn_opts[8] = {2, 4, 0x05, 0xB4, 4, 2, 1, 1};
    const u32 in_use = TcbsInUse();
    size_t before = g_frames.size();
    InjectTcp(kPeerIp, 50600, 9600, 0x6000, 0, kSyn, 65535, syn_opts, sizeof(syn_opts), nullptr, 0, kLoopIp);
    EXPECT_EQ(g_frames.size(), before);
    EXPECT_EQ(TcbsInUse(), in_use);
    tcp::Close(wild);

    // IPv6: ::1 or ::ffff:127.0.0.1 in either address never reaches the
    // IPv6 layer; an ordinary link-local -> all-nodes frame does.
    const u8 loop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const u8 mapped127[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1};
    const u8 peer_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xFF, 0xFE, 0x12, 0x34, 0x20};
    const u8 all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const u64 rx0 = Ipv6StatsRead().rx_packets;
    InjectIpv6(peer_ll, loop6);
    InjectIpv6(peer_ll, mapped127);
    InjectIpv6(loop6, all_nodes);
    EXPECT_EQ(Ipv6StatsRead().rx_packets, rx0);
    InjectIpv6(peer_ll, all_nodes);
    EXPECT_EQ(Ipv6StatsRead().rx_packets, rx0 + 1);
    return 0;
}

void AdvanceTicksAndTick(u64 delta)
{
    duetos::time::g_w2i_test_ticks += delta;
    tcp::TimerTick();
}

bool RstTo(const Peer& p, size_t from)
{
    for (size_t i = from; i < g_frames.size(); ++i)
    {
        const Seg s = Parse(g_frames[i]);
        if (s.tcp && s.dst_port == p.port && (s.flags & kRst) != 0)
            return true;
    }
    return false;
}

// -------------------------------------------------------------------
// BS2 follow-ups: the Release() path defers the FIN too, and a FIN whose
// data is all sent waits for the peer to reopen a closed window.
// -------------------------------------------------------------------
int TestBs2ReleaseAndClosedWindowFin()
{
    ResetStack();
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9800, 4);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);

    // (a) Release() with unsent data: FIN only after the last byte.
    Peer a;
    a.port = 50800;
    a.local_port = 9800;
    ASSERT_TRUE(Handshake(a, 0x8000));
    const tcp::TcbId ca = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(ca != tcp::kInvalidTcbId);
    constexpr u32 kTotal = 20000;
    const std::vector<u8> data = Pattern(kTotal, 11);
    StreamCheck sc(kTotal);
    EXPECT_EQ(tcp::Send(ca, data.data(), kTotal), static_cast<i32>(kTotal));
    tcp::Release(ca); // last reference: implicit close
    sc.Scan(a);
    EXPECT_FALSE(sc.fin_seen);
    for (u32 round = 0; round < 128 && !sc.fin_seen; ++round)
    {
        a.Send(a.snd_nxt, a.host_iss + 1 + sc.highest_end, kAck, 65535, nullptr, 0);
        sc.Scan(a);
    }
    EXPECT_TRUE(sc.fin_seen);
    EXPECT_EQ(sc.ContiguousBytes(), kTotal);
    EXPECT_EQ(sc.fin_offset, kTotal);
    EXPECT_TRUE(std::memcmp(sc.data.data(), data.data(), kTotal) == 0);
    tcp::Abort(ca);

    // (b) All data sent and acked, then the peer shuts its window: close()
    //     must not push the FIN into the zero window; persist carries it.
    Peer b;
    b.port = 50801;
    b.local_port = 9800;
    ASSERT_TRUE(Handshake(b, 0x8100));
    const tcp::TcbId cb = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(cb != tcp::kInvalidTcbId);
    const u8 small[100]{};
    EXPECT_EQ(tcp::Send(cb, small, sizeof(small)), 100);
    b.Send(b.snd_nxt, b.host_iss + 1 + 100, kAck, 0, nullptr, 0);
    const size_t before = g_frames.size();
    tcp::Close(cb);
    StreamCheck sb(100);
    sb.scanned = before;
    sb.Scan(b);
    EXPECT_FALSE(sb.fin_seen);
    EXPECT_EQ(static_cast<int>(tcp::GetState(cb)), static_cast<int>(tcp::State::Established));
    u32 ib = 0;
    ASSERT_TRUE(ti::DecodeId(cb, &ib));
    EXPECT_TRUE(ti::g_tcbs[ib].persist_deadline != 0);
    b.Send(b.snd_nxt, b.host_iss + 1 + 100, kAck, 65535, nullptr, 0); // window update
    sb.Scan(b);
    EXPECT_TRUE(sb.fin_seen);
    EXPECT_EQ(sb.fin_offset, 100u);
    EXPECT_EQ(static_cast<int>(tcp::GetState(cb)), static_cast<int>(tcp::State::FinWait1));
    tcp::Abort(cb);

    tcp::Close(lid);
    return 0;
}

// -------------------------------------------------------------------
// Orphaned TCBs cannot pin a slot forever: persist against a zero window
// is bounded once nobody holds a reference, and so is FIN_WAIT_2.
// -------------------------------------------------------------------
int TestOrphanPersistAndFinWait2Bounded()
{
    ResetStack();
    duetos::time::g_w2i_test_ticks = 1000;
    constexpr u64 kBigStep = 100'000'000; // past any RTO / persist / FIN_WAIT_2 deadline
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, 9900, 8);
    ASSERT_TRUE(lid != tcp::kInvalidTcbId);
    const std::vector<u8> data = Pattern(20000, 5);

    // Two connections with unsent data behind a zero window, both closed;
    // only `orphan` is also released.
    Peer po, pk;
    po.port = 50900;
    pk.port = 50901;
    po.local_port = pk.local_port = 9900;
    ASSERT_TRUE(Handshake(po, 0x9000));
    const tcp::TcbId orphan = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(Handshake(pk, 0x9100));
    const tcp::TcbId kept = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(orphan != tcp::kInvalidTcbId && kept != tcp::kInvalidTcbId);
    StreamCheck so(20000), sk(20000);
    EXPECT_EQ(tcp::Send(orphan, data.data(), 20000), 20000);
    EXPECT_EQ(tcp::Send(kept, data.data(), 20000), 20000);
    so.Scan(po);
    sk.Scan(pk);
    po.Send(po.snd_nxt, po.host_iss + 1 + so.highest_end, kAck, 0, nullptr, 0);
    pk.Send(pk.snd_nxt, pk.host_iss + 1 + sk.highest_end, kAck, 0, nullptr, 0);
    tcp::Close(orphan);
    tcp::Close(kept);
    tcp::Release(orphan);
    size_t before = g_frames.size();
    for (u32 i = 0; i < tcp::kMaxRetries + 3 && tcp::Alive(orphan); ++i)
        AdvanceTicksAndTick(kBigStep);
    EXPECT_FALSE(tcp::Alive(orphan));
    EXPECT_TRUE(RstTo(po, before));
    // The referenced socket keeps probing while the peer stays alive.
    for (u32 i = 0; i < 2 * tcp::kMaxRetries; ++i)
        AdvanceTicksAndTick(kBigStep);
    EXPECT_TRUE(tcp::Alive(kept));
    EXPECT_EQ(static_cast<int>(tcp::GetState(kept)), static_cast<int>(tcp::State::Established));
    tcp::Abort(kept);

    // FIN_WAIT_2: our FIN acknowledged, the peer never sends its own.
    Peer fo, fk;
    fo.port = 50902;
    fk.port = 50903;
    fo.local_port = fk.local_port = 9900;
    ASSERT_TRUE(Handshake(fo, 0x9200));
    const tcp::TcbId fw_orphan = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(Handshake(fk, 0x9300));
    const tcp::TcbId fw_kept = tcp::AcceptNonblocking(lid, nullptr, nullptr);
    ASSERT_TRUE(fw_orphan != tcp::kInvalidTcbId && fw_kept != tcp::kInvalidTcbId);
    tcp::Close(fw_orphan);
    tcp::Close(fw_kept);
    fo.Send(fo.snd_nxt, fo.host_iss + 2, kAck, 65535, nullptr, 0); // acks the FIN
    fk.Send(fk.snd_nxt, fk.host_iss + 2, kAck, 65535, nullptr, 0);
    EXPECT_EQ(static_cast<int>(tcp::GetState(fw_orphan)), static_cast<int>(tcp::State::FinWait2));
    EXPECT_EQ(static_cast<int>(tcp::GetState(fw_kept)), static_cast<int>(tcp::State::FinWait2));
    tcp::Release(fw_orphan);
    before = g_frames.size();
    for (u32 i = 0; i < 4 && tcp::Alive(fw_orphan); ++i)
        AdvanceTicksAndTick(kBigStep);
    EXPECT_FALSE(tcp::Alive(fw_orphan));
    EXPECT_TRUE(RstTo(fo, before));
    EXPECT_TRUE(tcp::Alive(fw_kept));
    EXPECT_EQ(static_cast<int>(tcp::GetState(fw_kept)), static_cast<int>(tcp::State::FinWait2));
    tcp::Abort(fw_kept);

    tcp::Close(lid);
    duetos::time::g_w2i_test_ticks = 0;
    return 0;
}

} // namespace

int main()
{
    if (TestBs1LoopbackListenerNotOnWire() != 0)
        return 1;
    if (TestBs2CloseQueuesFinBehindData() != 0)
        return 1;
    if (TestBs3FullMssWithTimestampsFitsFrame() != 0)
        return 1;
    if (TestBs4HalfClosedChildIsAcceptable() != 0)
        return 1;
    if (TestAcceptedWireChildIsCharged() != 0)
        return 1;
    if (TestBs12OnlyFinAckRetiresFin() != 0)
        return 1;
    if (TestMartianLoopbackDestinationsDropped() != 0)
        return 1;
    if (TestBs2ReleaseAndClosedWindowFin() != 0)
        return 1;
    if (TestOrphanPersistAndFinWait2Bounded() != 0)
        return 1;
    return ::duetos_host_test::finish_main("tcp_w2i_close_mss_accept");
}
