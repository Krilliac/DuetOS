// Covers: kernel/net/tcp.cpp, kernel/net/tcp_segment.cpp, kernel/net/tcp_timer.cpp (lane L12):
//   - RFC 9293 3.7.4 Nagle: a sub-MSS tail waits for the ACK of data in flight unless TCP_NODELAY is set, and
//     switching NODELAY on releases the held tail.
//   - RFC 9293 3.8.6.2.1 MUST-38 sender SWS avoidance: no runt segment into a small window; the override timeout
//     (kSwsOverrideMs) releases a held tail when nothing is in flight.
//   - RFC 1122 4.2.3.6 keep-alive: no probe before the 2 h idle interval, then probes every 75 s, an acceptable
//     segment re-arms the idle deadline, and 9 unanswered probes reset and free the connection.
//
// Drives the real stack through NetStackInjectRx and captures every frame the TX hook sees. Single-threaded with a
// controllable tick clock (w2i_tick_shim).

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
const Ipv4Address kAnyIp{{0, 0, 0, 0}};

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
bool Handshake(Peer& p, u32 peer_isn, u16 win = 65535)
{
    const u8 syn_ts[16] = {2, 4, 0x05, 0xB4, 4, 2, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0};
    const u8 syn_plain[8] = {2, 4, 0x05, 0xB4, 4, 2, 1, 1};
    const size_t before = g_frames.size();
    if (p.ts)
        InjectTcp(p.ip, p.port, p.local_port, peer_isn, 0, kSyn, win, syn_ts, sizeof(syn_ts), nullptr, 0);
    else
        InjectTcp(p.ip, p.port, p.local_port, peer_isn, 0, kSyn, win, syn_plain, sizeof(syn_plain), nullptr, 0);
    if (!FindSynAck(p, before, &p.host_iss))
        return false;
    p.snd_nxt = peer_isn + 1;
    p.Send(p.snd_nxt, p.host_iss + 1, kAck, win, nullptr, 0);
    return true;
}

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


void AdvanceTicksAndTick(u64 delta)
{
    duetos::time::g_w2i_test_ticks += delta;
    tcp::TimerTick();
}

// Counts host -> peer frames of one connection from index `from`.
struct Counts
{
    u32 data_segs = 0;
    u32 data_bytes = 0;
    u32 max_data = 0;
    u32 probes = 0; // empty ACK at host_iss (= snd_una - 1 before any data)
    u32 rsts = 0;
};

Counts Count(const Peer& p, size_t from)
{
    Counts c;
    for (size_t i = from; i < g_frames.size(); ++i)
    {
        const Seg s = Parse(g_frames[i]);
        if (!s.tcp || s.dst_port != p.port)
            continue;
        if (s.payload_len > 0)
        {
            ++c.data_segs;
            c.data_bytes += s.payload_len;
            if (s.payload_len > c.max_data)
                c.max_data = s.payload_len;
        }
        else if ((s.flags & kRst) != 0)
            ++c.rsts;
        else if (s.flags == kAck && s.seq == p.host_iss)
            ++c.probes;
    }
    return c;
}

tcp::TcbId OpenChild(Peer& p, u16 listen_port, u16 peer_port, u32 isn, u16 win, tcp::TcbId* out_listener)
{
    ResetStack();
    duetos::time::g_w2i_test_ticks = 0;
    const tcp::TcbId lid = tcp::Listen(0, kAnyIp, listen_port, 4);
    if (lid == tcp::kInvalidTcbId)
        return tcp::kInvalidTcbId;
    p = Peer{};
    p.port = peer_port;
    p.local_port = listen_port;
    if (!Handshake(p, isn, win))
        return tcp::kInvalidTcbId;
    *out_listener = lid;
    return tcp::AcceptNonblocking(lid, nullptr, nullptr);
}

// -------------------------------------------------------------------
// Nagle (RFC 9293 3.7.4).
// -------------------------------------------------------------------
int TestNagleHoldsTailBehindUnackedData()
{
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    const tcp::TcbId child = OpenChild(p, 9300, 51300, 0x3000, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);

    const std::vector<u8> a = Pattern(100, 1);
    size_t mark = g_frames.size();
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    EXPECT_EQ(Count(p, mark).data_bytes, 100u); // nothing in flight: goes out at once

    mark = g_frames.size();
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    EXPECT_EQ(Count(p, mark).data_bytes, 0u); // first 100 B unacked: the tail is held

    // The ACK of the first flight releases it.
    p.Send(p.snd_nxt, p.host_iss + 1 + 100, kAck, 65535, nullptr, 0);
    EXPECT_EQ(Count(p, mark).data_bytes, 100u);

    tcp::Abort(child);
    tcp::Close(lid);
    return 0;
}

int TestNoDelayAndSetNoDelayRelease()
{
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    tcp::TcbId child = OpenChild(p, 9310, 51310, 0x3100, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    const std::vector<u8> a = Pattern(100, 2);

    // (e) TCP_NODELAY: both flights go out with the first unacked.
    EXPECT_TRUE(tcp::SetNoDelay(child, true));
    size_t mark = g_frames.size();
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    EXPECT_EQ(Count(p, mark).data_bytes, 200u);
    tcp::Abort(child);
    tcp::Close(lid);

    // Switching NODELAY on pushes a tail Nagle was holding.
    child = OpenChild(p, 9311, 51311, 0x3200, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    mark = g_frames.size();
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    EXPECT_EQ(Count(p, mark).data_bytes, 0u);
    EXPECT_TRUE(tcp::SetNoDelay(child, true));
    EXPECT_EQ(Count(p, mark).data_bytes, 100u);
    tcp::Abort(child);
    tcp::Close(lid);
    return 0;
}

// -------------------------------------------------------------------
// MUST-38 sender SWS avoidance + override timeout.
// -------------------------------------------------------------------
int TestSwsAvoidanceAndOverride()
{
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    // Peer window 3000: two full segments (2920) fit, the 80-byte remainder of the window is a runt.
    const tcp::TcbId child = OpenChild(p, 9320, 51320, 0x3300, 3000, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    EXPECT_TRUE(tcp::SetNoDelay(child, true)); // NODELAY must not bypass SWS avoidance

    constexpr u32 kTotal = 20000;
    const std::vector<u8> data = Pattern(kTotal, 5);
    size_t mark = g_frames.size();
    EXPECT_EQ(tcp::Send(child, data.data(), kTotal), static_cast<i32>(kTotal));
    Counts c = Count(p, mark);
    EXPECT_EQ(c.data_bytes, 2920u); // main sends 3000: the 80-byte runt goes out
    EXPECT_TRUE(c.max_data <= 1460u);

    // Ack everything with a 100-byte window: nothing in flight, usable 100 << Fs. Held until the override fires.
    mark = g_frames.size();
    p.Send(p.snd_nxt, p.host_iss + 1 + 2920, kAck, 100, nullptr, 0);
    EXPECT_EQ(Count(p, mark).data_bytes, 0u); // main sends a 100-byte runt here

    // Before the override timeout: still held.
    AdvanceTicksAndTick(tcp::internal::MsToTicks(100));
    EXPECT_EQ(Count(p, mark).data_bytes, 0u);
    // After kSwsOverrideMs: one segment is released.
    AdvanceTicksAndTick(tcp::internal::MsToTicks(600));
    c = Count(p, mark);
    EXPECT_EQ(c.data_bytes, 100u);

    tcp::Abort(child);
    tcp::Close(lid);
    duetos::time::g_w2i_test_ticks = 0;
    return 0;
}

// -------------------------------------------------------------------
// Keep-alive (RFC 1122 4.2.3.6): 2 h idle, 75 s interval, 9 probes, then RST + drop.
// -------------------------------------------------------------------
int TestKeepAliveBoundedGiveUp()
{
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    const tcp::TcbId child = OpenChild(p, 9330, 51330, 0x3400, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    EXPECT_TRUE(tcp::SetKeepAlive(child, true));
    EXPECT_TRUE(tcp::SetKeepAlive(child, true)); // idempotent: must not re-arm

    const u64 hour = tcp::internal::MsToTicks(3'600'000);
    size_t mark = g_frames.size();
    AdvanceTicksAndTick(hour); // 1 h idle: no probe yet (main probes after 60 s)
    EXPECT_EQ(Count(p, mark).probes, 0u);

    AdvanceTicksAndTick(hour + 1); // past 2 h
    EXPECT_EQ(Count(p, mark).probes, 1u);

    const u64 interval = tcp::internal::MsToTicks(75'000) + 1;
    for (u32 i = 0; i < 8; ++i)
        AdvanceTicksAndTick(interval);
    Counts c = Count(p, mark);
    EXPECT_EQ(c.probes, 9u);
    EXPECT_EQ(c.rsts, 0u);
    EXPECT_TRUE(tcp::Alive(child));

    AdvanceTicksAndTick(interval); // the 9 probes went unanswered: reset and free
    c = Count(p, mark);
    EXPECT_EQ(c.probes, 9u);
    EXPECT_EQ(c.rsts, 1u);
    EXPECT_FALSE(tcp::Alive(child));

    tcp::Close(lid);
    duetos::time::g_w2i_test_ticks = 0;
    return 0;
}

int TestKeepAliveReplyRearms()
{
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    const tcp::TcbId child = OpenChild(p, 9340, 51340, 0x3500, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    EXPECT_TRUE(tcp::SetKeepAlive(child, true));

    const u64 hour = tcp::internal::MsToTicks(3'600'000);
    const u64 interval = tcp::internal::MsToTicks(75'000) + 1;
    size_t mark = g_frames.size();
    AdvanceTicksAndTick(2 * hour + 1);
    EXPECT_EQ(Count(p, mark).probes, 1u);
    AdvanceTicksAndTick(interval);
    EXPECT_EQ(Count(p, mark).probes, 2u);

    // A live peer answers the probe with an ACK (pure ACK at SND.UNA, dup-ACK shaped): idle deadline re-armed and
    // the unanswered count forgotten.
    p.Send(p.snd_nxt, p.host_iss + 1, kAck, 65535, nullptr, 0);
    mark = g_frames.size();
    for (u32 i = 0; i < 20; ++i)
        AdvanceTicksAndTick(interval);
    EXPECT_EQ(Count(p, mark).probes, 0u); // 25 min later: still idle-quiet
    EXPECT_TRUE(tcp::Alive(child));

    // Keep-alive off: no probes however long it idles.
    EXPECT_TRUE(tcp::SetKeepAlive(child, false));
    mark = g_frames.size();
    AdvanceTicksAndTick(4 * hour);
    EXPECT_EQ(Count(p, mark).probes, 0u);

    tcp::Abort(child);
    tcp::Close(lid);
    duetos::time::g_w2i_test_ticks = 0;
    return 0;
}

// -------------------------------------------------------------------
// Sequence numbers pass 2^32 by design. This target is built with the
// unsigned-overflow sanitizer, as the x86_64-debug-san kernel is, so an
// unmarked wrap on these paths aborts the test.
// -------------------------------------------------------------------
int TestSequenceSpaceWraps()
{
    // Receive side: the peer's sequence passes 2^32 with data unread.
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    const tcp::TcbId child = OpenChild(p, 9310, 51310, 0xFFFFFFF0u, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    const std::vector<u8> a = Pattern(2000, 7);
    p.Send(p.snd_nxt, p.host_iss + 1, kAck, 65535, a.data(), 100);
    p.snd_nxt = 100u - 15u; // 0xFFFFFFF1 + 100, mod 2^32
    tcp::PollTokens tok = tcp::PollTokensRead(child);
    EXPECT_EQ(u32(tok.in >> 32), p.snd_nxt);
    EXPECT_EQ(u32(tok.in), 0xFFFFFFF1u);

    // Send side: move the connection to the end of the sequence space.
    constexpr u32 kBase = 0xFFFFFA00u;
    ti::Tcb* t = nullptr;
    for (ti::Tcb& c : ti::g_tcbs)
    {
        if (c.state == tcp::State::Established && c.peer_port == p.port)
            t = &c;
    }
    ASSERT_TRUE(t != nullptr);
    t->snd_una = kBase;
    t->snd_nxt = kBase;
    t->snd_wl2 = kBase; // or the next window update looks older than the last
    p.host_iss = kBase - 1u;

    // A shut window holds the bytes: queued up to lies past 2^32.
    p.Send(p.snd_nxt, kBase, kAck, 0, nullptr, 0);
    EXPECT_EQ(tcp::Send(child, a.data(), 2000), 2000);
    tok = tcp::PollTokensRead(child);
    EXPECT_EQ(u32(tok.out >> 32), kBase);
    EXPECT_EQ(u32(tok.out), 2000u - 1536u);

    // The window opens: two segments are cut, the second across the wrap.
    tcp::SetNoDelay(child, true);
    t->cc_algo = tcp::CcAlgo::Bbr;
    const size_t mark = g_frames.size();
    p.Send(p.snd_nxt, kBase, kAck, 65535, nullptr, 0);
    EXPECT_EQ(Count(p, mark).data_bytes, 2000u);
    EXPECT_EQ(t->snd_nxt, 2000u - 1536u);
    EXPECT_EQ(tcp::Send(child, a.data(), 10), 10); // in flight counted across the wrap
    // The first segment is acked, short of the wrap; then all of it.
    p.Send(p.snd_nxt, kBase + 1460u, kAck, 65535, nullptr, 0);
    EXPECT_EQ(t->snd_una, kBase + 1460u);
    p.Send(p.snd_nxt, 2010u - 1536u, kAck, 65535, nullptr, 0);
    EXPECT_EQ(t->snd_una, 2010u - 1536u);
    EXPECT_EQ(t->rtx_count, 0u);

    // The FIN takes the last number before the wrap.
    t->snd_una = 0xFFFFFFFFu;
    t->snd_nxt = 0xFFFFFFFFu;
    tcp::Close(child);
    EXPECT_EQ(t->snd_nxt, 0u);

    tcp::Abort(child);
    tcp::Close(lid);
    return 0;
}

// The peer chooses its own numbers: a SYN, a stray segment and a FIN at the
// last one, then our timers probing from number 0.
int TestPeerChosenWrapsAndProbes()
{
    Peer p;
    tcp::TcbId lid = tcp::kInvalidTcbId;
    const tcp::TcbId child = OpenChild(p, 9311, 51311, 0xFFFFFFFFu, 65535, &lid);
    ASSERT_TRUE(child != tcp::kInvalidTcbId);
    const std::vector<u8> a = Pattern(100, 9);

    // Nobody listens there: the RST acknowledges 0xFFFFFFFF + 1.
    InjectTcp(kPeerIp, 51399, 9999, 0xFFFFFFFFu, 0, kSyn, 65535, nullptr, 0, nullptr, 0);

    ti::Tcb* t = nullptr;
    for (ti::Tcb& c : ti::g_tcbs)
    {
        if (c.state == tcp::State::Established && c.peer_port == p.port)
            t = &c;
    }
    ASSERT_TRUE(t != nullptr);
    t->snd_una = 0;
    t->snd_nxt = 0;
    t->snd_wl2 = 0;
    p.host_iss = 0xFFFFFFFFu;

    // A shut window with data queued: the persist probe is at snd_una - 1.
    p.Send(p.snd_nxt, 0, kAck, 0, nullptr, 0);
    EXPECT_EQ(tcp::Send(child, a.data(), 100), 100);
    for (u32 i = 0; i < 200; ++i)
        AdvanceTicksAndTick(100);

    // The peer's FIN is the last number before the wrap.
    t->rcv_nxt = 0xFFFFFFFFu;
    p.Send(0xFFFFFFFFu, 0, kAck | 0x01, 0, nullptr, 0);
    EXPECT_EQ(t->rcv_nxt, 0u);

    tcp::Abort(child);
    tcp::Close(lid);
    return 0;
}

} // namespace

int main()
{
    if (TestPeerChosenWrapsAndProbes() != 0)
        return 1;
    if (TestSequenceSpaceWraps() != 0)
        return 1;
    if (TestNagleHoldsTailBehindUnackedData() != 0)
        return 1;
    if (TestNoDelayAndSetNoDelayRelease() != 0)
        return 1;
    if (TestSwsAvoidanceAndOverride() != 0)
        return 1;
    if (TestKeepAliveBoundedGiveUp() != 0)
        return 1;
    if (TestKeepAliveReplyRearms() != 0)
        return 1;
    return ::duetos_host_test::finish_main("tcp_nagle_keepalive");
}
