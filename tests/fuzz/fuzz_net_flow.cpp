// DuetOS - network stack fuzz harness for whole conversations.
//
// fuzz_net injects one raw frame per input into an idle stack. That covers
// the header parsers, but a random frame fails the first checksum and no
// client is waiting for an answer, so the DHCP, DNS and NTP reply parsers and
// nearly all of TCP after the SYN were never entered. Here an input is a
// conversation with a peer that knows what it is talking to: the harness
// reads what the stack transmits and lets a record ask for the value a real
// peer would echo (transaction ids, sequence numbers, checksums).
//
// Input: byte 0 = options (bit 0: ARP requests stay unanswered), then records
//   [op][u8 length][payload]          (op bit 7 set: length is u16 LE)
//   op & 0x0F, sub = (op >> 4) & 3, fix = op bit 6 (fill in checksums / ids):
//   0 raw Ethernet frame
//   1 UDP reply: sub 0 DHCP [yiaddr][options], 1 DNS [ancount][records],
//                2 NTP [48 bytes], 3 mDNS / raw DNS payload
//   2 TCP segment: [sel][flags][i16 dseq][i16 dack][u16 window][option bytes]
//                  options, data. sel & 3 = connection, bit 2 IPv6,
//                  bit 3 = a new peer connecting to port 80 (its port from the
//                  bits above); without it bit 4 = dack counts from what we
//                  acknowledged last, not from all the stack has sent, and so
//                  do the edges of a SACK option: dack 0 is then a duplicate
//                  ACK, the only way into fast recovery
//   3 IPv4 packet: [protocol][u16 flags/offset BE][option bytes] options, body
//   4 IPv6 packet: [next header][ext length] ext header, body (sub 1: to the
//                  all-nodes group)
//   5 clock: [u16 ticks], then the TCP timer pass
//   6 local program: [action][argument] (see AppAction)
// The interface is unbound and rebound for every input, which retires every
// connection, ARP entry and client transaction of the previous one. What
// outlives that is put back by ForgetInput, so that a crash reproduces from its
// input alone: the firewall (connection table, fragment admissions, denials),
// the TCP table with its port cursor and ISN secret, everything stack.cpp
// keeps (host_shim/netflow/stack_forget.cpp), the neighbour cache, the SLAAC
// table, the random numbers and the clock. Still carried over, and read by
// nothing an input reaches: the ticket counts of the locks, the wake sequence
// numbers of tcp_timer.cpp and socket.cpp (no socket is ever opened), and the
// IPv6 packet statistics.
// tests/host/test_fuzz_net_flow_order.cpp checks it with the seeds.
// Seeds: seeds/gen_net_flow_seeds.py.

#include "fuzz_input.h"

#include "net/firewall.h"
#include "net/ipv6_wire.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"
#include "sched/sched.h"
#include "time/tick.h"

#include <cstdint>
#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net;

constexpr u64 kFirstTick = 1000;
u64 g_fuzz_tick = kFirstTick;
// Set by tests/host/test_fuzz_net_flow_order.cpp to see what is transmitted.
void (*g_fuzz_on_tx)(const u8* frame, u64 len) = nullptr;

namespace duetos::core
{
extern u64 g_stub_random; // host_shim/net_stubs.cpp
}
namespace duetos::net
{
void FuzzRememberStack(); // host_shim/netflow/stack_forget.cpp
void FuzzForgetStack();
} // namespace duetos::net

namespace
{

using Bytes = std::vector<u8>;

constexpr MacAddress kMac{{0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}};
constexpr MacAddress kPeerMac{{0x52, 0x55, 0x0A, 0x00, 0x02, 0x02}};
constexpr Ipv4Address kIp{{10, 0, 2, 15}};
constexpr Ipv4Address kPeerIp{{10, 0, 2, 2}};
constexpr Ipv6Address kIp6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0xAA, 0xBB, 0xFF, 0xFE, 0xCC, 0xDD, 0xEE}};
constexpr Ipv6Address kPeerIp6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
constexpr Ipv6Address kAllNodes{{0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
constexpr u32 kMaxRecords = 48;

// One connection as the peer sees it.
struct Conn
{
    bool live;
    bool v6;
    u16 local;     // the stack's port
    u16 remote;    // ours
    u32 next_seq;  // what the stack expects from us
    u32 stack_end; // end of what the stack has sent
    u32 acked;     // highest acknowledgement we sent within that
    u32 resent;    // data segments the stack sent again from `acked`
};
Conn g_conn[4];
u32 g_conn_next = 0;

struct Clients
{
    u32 dhcp_xid;
    u16 dns_xid;
    u16 dns_port;
    Ipv4Address dns_server;
    Bytes dns_question;
    u8 ntp_cookie[8];
    u16 ntp_port;
    Ipv4Address ntp_server;
};
Clients g_cl;

bool g_answer_arp = true;
bool g_arp_pending = false;
Ipv4Address g_arp_target{};

NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;
tcp::TcbId g_ids[8];
u32 g_id_count = 0;
tcp::TcbId g_listen4 = tcp::kInvalidTcbId;
tcp::TcbId g_listen6 = tcp::kInvalidTcbId;
DnsQueryReceipt g_dns = kInvalidDnsQueryReceipt;
NtpQueryReceipt g_ntp = kInvalidNtpQueryReceipt;

u16 Be16(const u8* p)
{
    return static_cast<u16>((p[0] << 8) | p[1]);
}
u32 Be32(const u8* p)
{
    return (u32(p[0]) << 24) | (u32(p[1]) << 16) | (u32(p[2]) << 8) | p[3];
}
void Put16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v >> 8);
    p[1] = static_cast<u8>(v);
}
void Put32(u8* p, u32 v)
{
    Put16(p, static_cast<u16>(v >> 16));
    Put16(p + 2, static_cast<u16>(v));
}

u32 Sum(const u8* p, usize n, u32 acc)
{
    for (usize i = 0; i + 1 < n; i += 2)
        acc += Be16(p + i);
    if ((n & 1u) != 0)
        acc += u32(p[n - 1]) << 8;
    return acc;
}
u16 Fold(u32 acc)
{
    while ((acc >> 16) != 0)
        acc = (acc & 0xFFFFu) + (acc >> 16);
    return static_cast<u16>(~acc);
}

// Offset of the checksum field of an upper-layer protocol, 0 if it has none.
u32 ChecksumOffset(u8 proto)
{
    return proto == 6 ? 16u : proto == 17 ? 6u : proto == 58 || proto == 1 ? 2u : 0u;
}
void FixChecksum(u8 proto, bool v6, bool all_nodes, u8* l4, usize n)
{
    const u32 off = ChecksumOffset(proto);
    if (off == 0 || n < off + 2)
        return;
    Put16(l4 + off, 0);
    u32 acc = 0;
    if (v6)
        acc = Sum(kPeerIp6.octets, 16, Sum((all_nodes ? kAllNodes : kIp6).octets, 16, u32(n) + proto));
    else if (proto != 1)
        acc = Sum(kPeerIp.octets, 4, Sum(kIp.octets, 4, u32(n) + proto));
    Put16(l4 + off, Fold(Sum(l4, n, acc)));
}

void Inject(Bytes f)
{
    f.shrink_to_fit(); // exact-size copy: a 1-byte over-read hits the redzone
    NetStackInjectRx(g_binding, f.data(), f.size());
}

Bytes Ethernet(u16 type)
{
    Bytes f(kMac.octets, kMac.octets + 6);
    f.insert(f.end(), kPeerMac.octets, kPeerMac.octets + 6);
    f.push_back(static_cast<u8>(type >> 8));
    f.push_back(static_cast<u8>(type));
    return f;
}

void SendIpv4(u8 proto, Ipv4Address src, u16 frag, const u8* opts, u32 opt_len, const Bytes& body)
{
    opt_len &= ~3u;
    Bytes f = Ethernet(0x0800);
    f.resize(14 + 20 + opt_len);
    u8* ip = f.data() + 14;
    ip[0] = static_cast<u8>(0x40u | (5u + opt_len / 4u));
    Put16(ip + 2, static_cast<u16>(20 + opt_len + body.size()));
    Put16(ip + 4, 0x1234);
    Put16(ip + 6, frag);
    ip[8] = 64;
    ip[9] = proto;
    std::memcpy(ip + 12, src.octets, 4);
    std::memcpy(ip + 16, kIp.octets, 4);
    if (opt_len != 0)
        std::memcpy(ip + 20, opts, opt_len);
    Put16(ip + 10, Fold(Sum(ip, 20 + opt_len, 0)));
    f.insert(f.end(), body.begin(), body.end());
    Inject(std::move(f));
}

void SendIpv6(u8 next, bool all_nodes, const Bytes& body)
{
    Bytes f = Ethernet(0x86DD);
    f.resize(14 + 40);
    u8* ip = f.data() + 14;
    ip[0] = 0x60;
    Put16(ip + 4, static_cast<u16>(body.size()));
    ip[6] = next;
    ip[7] = 255;
    std::memcpy(ip + 8, kPeerIp6.octets, 16);
    std::memcpy(ip + 24, (all_nodes ? kAllNodes : kIp6).octets, 16);
    f.insert(f.end(), body.begin(), body.end());
    Inject(std::move(f));
}

void SendUdp(Ipv4Address src, u16 sport, u16 dport, const Bytes& payload)
{
    Bytes u(8);
    Put16(u.data(), sport);
    Put16(u.data() + 2, dport);
    Put16(u.data() + 4, static_cast<u16>(8 + payload.size()));
    u.insert(u.end(), payload.begin(), payload.end());
    if (std::memcmp(src.octets, kPeerIp.octets, 4) == 0)
        FixChecksum(17, false, false, u.data(), u.size()); // otherwise left 0: optional over IPv4
    SendIpv4(17, src, 0, nullptr, 0, u);
}

// --- What the stack transmitted ----------------------------------------------

void ObserveTcp(const u8* t, usize n, bool v6)
{
    if (n < 20)
        return;
    const u16 local = Be16(t);
    const u16 remote = Be16(t + 2);
    Conn* c = nullptr;
    for (Conn& k : g_conn)
        if (k.live && k.v6 == v6 && k.local == local && k.remote == remote)
            c = &k;
    if (c == nullptr)
    {
        c = &g_conn[g_conn_next++ % 4u];
        *c = Conn{true, v6, local, remote, 5000, 0, 0, 0};
    }
    const u32 hdr = u32(t[12] >> 4) * 4u;
    FUZZ_ASSERT(hdr >= 20 && hdr <= n);
    const u8 flags = t[13];
    const u32 seq = Be32(t + 4);
    const u32 end = seq + static_cast<u32>(n - hdr) + ((flags & 0x02u) != 0) + ((flags & 0x01u) != 0);
    if ((flags & 0x02u) != 0)
        c->acked = seq;
    else if (n > hdr && seq == c->acked && end - seq <= c->stack_end - seq)
        ++c->resent;
    // A segment sent again does not move the end back.
    if ((flags & 0x02u) != 0 || static_cast<i32>(end - c->stack_end) > 0)
        c->stack_end = end;
    if ((flags & 0x10u) != 0)
        c->next_seq = Be32(t + 8);
}

void ObserveUdp(const u8* ip, const u8* u, usize n)
{
    if (n < 8)
        return;
    const u16 sport = Be16(u);
    const u16 dport = Be16(u + 2);
    const u8* p = u + 8;
    const usize len = n - 8;
    if (dport == 67 && len >= 8)
        g_cl.dhcp_xid = Be32(p + 4);
    if (dport == 53 && len >= 12)
    {
        g_cl.dns_xid = Be16(p);
        g_cl.dns_port = sport;
        std::memcpy(g_cl.dns_server.octets, ip + 16, 4);
        g_cl.dns_question = Bytes(p + 12, p + len);
    }
    if (dport == 123 && len >= 48)
    {
        std::memcpy(g_cl.ntp_cookie, p + 40, 8);
        g_cl.ntp_port = sport;
        std::memcpy(g_cl.ntp_server.octets, ip + 16, 4);
    }
}

bool Tx(void*, u32, const void* frame, u64 len)
{
    const auto* f = static_cast<const u8*>(frame);
    fuzzin::Touch(f, len);
    if (g_fuzz_on_tx != nullptr)
        g_fuzz_on_tx(f, len);
    FUZZ_ASSERT(len >= 14 && len <= 1514);
    const u16 type = Be16(f + 12);
    if (type == 0x0806 && len >= 42 && Be16(f + 20) == 1)
    {
        g_arp_pending = true;
        std::memcpy(g_arp_target.octets, f + 38, 4);
    }
    if (type == 0x0800 && len >= 34)
    {
        const u32 ihl = u32(f[14] & 0x0Fu) * 4u;
        const usize total = Be16(f + 16);
        FUZZ_ASSERT(ihl >= 20 && total >= ihl && 14 + total <= len);
        if (f[23] == 6)
            ObserveTcp(f + 14 + ihl, total - ihl, false);
        if (f[23] == 17)
            ObserveUdp(f + 14, f + 14 + ihl, total - ihl);
    }
    if (type == 0x86DD && len >= 54 && f[20] == 6)
        ObserveTcp(f + 54, Be16(f + 18), true);
    return true;
}

} // namespace

// The stack sleeps while it waits for an ARP answer: that is when it arrives.
namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64 n)
{
    g_fuzz_tick += n != 0 ? n : 1;
    if (!g_arp_pending || !g_answer_arp)
        return;
    g_arp_pending = false;
    Bytes f = Ethernet(0x0806);
    f.insert(f.end(), {0, 1, 8, 0, 6, 4, 0, 2});
    f.insert(f.end(), kPeerMac.octets, kPeerMac.octets + 6);
    f.insert(f.end(), g_arp_target.octets, g_arp_target.octets + 4);
    f.insert(f.end(), kMac.octets, kMac.octets + 6);
    f.insert(f.end(), kIp.octets, kIp.octets + 4);
    Inject(std::move(f));
}
} // namespace duetos::sched

namespace
{

// --- Records -------------------------------------------------------------------

void UdpReply(u8 sub, bool fix, const Bytes& v)
{
    if (sub == 0)
    {
        // [yiaddr][options] behind a correct BOOTP header.
        Bytes m(240);
        if (fix)
        {
            m[0] = 2;
            m[1] = 1;
            m[2] = 6;
            Put32(m.data() + 4, g_cl.dhcp_xid);
            std::memcpy(m.data() + 28, kMac.octets, 6);
            Put32(m.data() + 236, 0x63825363u);
            if (v.size() >= 4)
            {
                std::memcpy(m.data() + 16, v.data(), 4);
                m.insert(m.end(), v.begin() + 4, v.end());
            }
            // The client insists on the size of its own message.
            if (m.size() < 304)
                m.resize(304);
        }
        else
        {
            m = v;
        }
        SendUdp(kPeerIp, 67, 68, m);
        return;
    }
    if (sub == 2)
    {
        Bytes m = v;
        if (fix && m.size() >= 48)
            std::memcpy(m.data() + 24, g_cl.ntp_cookie, 8);
        SendUdp(g_cl.ntp_server, 123, g_cl.ntp_port, m);
        return;
    }
    Bytes m;
    if (sub == 1 && !v.empty())
    {
        m = {0, 0, 0x81, 0x80, 0, 1, 0, v[0], 0, 0, 0, 0};
        m.insert(m.end(), g_cl.dns_question.begin(), g_cl.dns_question.end());
        m.insert(m.end(), v.begin() + 1, v.end());
    }
    else
    {
        m = v;
    }
    if (fix && m.size() >= 2)
        Put16(m.data(), g_cl.dns_xid);
    SendUdp(g_cl.dns_server, 53, g_cl.dns_port, m);
}

void TcpSegment(bool fix, fuzzin::Cursor cur)
{
    const u8 sel = cur.U8();
    const u8 flags = cur.U8();
    const i16 dseq = static_cast<i16>(cur.U16());
    const i16 dack = static_cast<i16>(cur.U16());
    const u16 window = cur.U16();
    const u32 opt_len = (u32(cur.U8()) % 41u) & ~3u;
    Conn* c = &g_conn[sel & 3u];
    if ((sel & 8u) != 0)
    {
        c = &g_conn[g_conn_next++ % 4u];
        *c = Conn{true, (sel & 4u) != 0, 80, static_cast<u16>(40000u + (sel >> 4u)), 5000, 0, 0, 0};
    }
    if (!c->live)
        return;
    const bool from_acked = (sel & 0x18u) == 0x10u;
    const u32 base = from_acked ? c->acked : c->stack_end;
    const u32 ack = base + static_cast<u32>(static_cast<i32>(dack));
    if ((flags & 0x10u) != 0 && ack - c->acked <= c->stack_end - c->acked)
        c->acked = ack;
    Bytes t(20);
    Put16(t.data(), c->remote);
    Put16(t.data() + 2, c->local);
    Put32(t.data() + 4, c->next_seq + static_cast<u32>(static_cast<i32>(dseq)));
    Put32(t.data() + 8, ack);
    t[12] = static_cast<u8>((5u + opt_len / 4u) << 4);
    t[13] = flags;
    Put16(t.data() + 14, window);
    const u8* p = nullptr;
    const usize got = cur.Take(opt_len, &p);
    t.insert(t.end(), p, p + got);
    t.resize(20 + opt_len);
    // SACK blocks and the timestamp echo are absolute in the wire format and
    // unguessable, so an SACK option names offsets from our view instead.
    if (fix)
    {
        for (usize i = 20; i + 1 < t.size();)
        {
            const u8 kind = t[i];
            const u8 len = t[i + 1];
            if (kind <= 1)
            {
                ++i;
                continue;
            }
            if (len < 2 || i + len > t.size())
                break;
            for (usize b = i + 2; kind == 5 && b + 8 <= i + len; b += 8)
            {
                for (const usize edge : {b, b + 4})
                {
                    const u32 off = Be32(&t[edge]) & 0xFFFFu;
                    Put32(&t[edge], from_acked ? base + off : base - off);
                }
            }
            i += len;
        }
    }
    const usize left = cur.Take(cur.n, &p);
    t.insert(t.end(), p, p + left);
    if (fix)
        FixChecksum(6, c->v6, false, t.data(), t.size());
    if (c->v6)
        SendIpv6(6, false, t);
    else
        SendIpv4(6, kPeerIp, 0x4000, nullptr, 0, t);
}

void AddId(tcp::TcbId id)
{
    if (id == tcp::kInvalidTcbId)
        return;
    if (g_id_count == 8)
    {
        tcp::Close(id);
        tcp::Release(id);
        return;
    }
    g_ids[g_id_count++] = id;
}

void AppAction(u8 action, u8 arg)
{
    const tcp::TcbId id = g_id_count != 0 ? g_ids[arg % g_id_count] : tcp::kInvalidTcbId;
    switch (action & 0x0Fu)
    {
    case 0:
        AddId(tcp::Connect(0, kPeerIp, static_cast<u16>(8000u + (arg & 3u)), 0));
        break;
    case 1:
        AddId(tcp::ConnectV6(0, kPeerIp6, static_cast<u16>(8000u + (arg & 3u)), 0, &kPeerMac));
        break;
    case 2:
    {
        const Bytes out(1u + u32(arg) * 32u, 0x5A);
        (void)tcp::Send(id, out.data(), static_cast<u32>(out.size()));
        break;
    }
    case 3:
    {
        u8 in[512];
        const i32 n = tcp::RecvNonblocking(id, in, sizeof in);
        FUZZ_ASSERT(n <= static_cast<i32>(sizeof in));
        if (n > 0)
            fuzzin::Touch(in, static_cast<usize>(n));
        break;
    }
    case 4:
        tcp::Close(id);
        break;
    case 5:
        tcp::Abort(id);
        break;
    case 6:
        (void)tcp::SetNoDelay(id, (arg & 0x80u) != 0);
        (void)tcp::SetKeepAlive(id, (arg & 0x40u) != 0);
        break;
    case 7:
    {
        Ipv4Address ip{};
        Ipv6Address ip6{};
        u16 port = 0;
        AddId(tcp::AcceptNonblocking(g_listen4, &ip, &port));
        AddId(tcp::AcceptNonblockingV6(g_listen6, &ip6, &port));
        break;
    }
    case 8:
        (void)DhcpStart(0);
        break;
    case 9:
        (void)NetDnsQueryA(0, Ipv4Address{{10, 0, 2, 3}}, (arg & 1u) != 0 ? "a.example.test" : "host", &g_dns);
        break;
    case 10:
        (void)NetNtpQuery(0, Ipv4Address{{10, 0, 2, 4}}, &g_ntp);
        break;
    case 11:
        NetPingArm(0x77, arg);
        (void)NetIcmpSendEcho(0, kPeerIp, 0x77, arg);
        break;
    default:
    {
        const DhcpLease lease = DhcpLeaseRead(0);
        FUZZ_ASSERT(!lease.valid || lease.prefix_length <= 32);
        (void)NetPingRead();
        (void)NetDnsResultRead(g_dns);
        (void)NetNtpResultRead(g_ntp);
        (void)tcp::GetState(id);
        (void)tcp::PeerClosed(id);
        FUZZ_ASSERT(tcp::RecvPendingBytes(id) <= tcp::kRcvBufBytes);
        FUZZ_ASSERT(tcp::SendFreeBytes(id) <= tcp::kSndBufBytes);
        break;
    }
    }
}

void Record(u8 op, const Bytes& v)
{
    const u8 sub = static_cast<u8>((op >> 4) & 3u);
    const bool fix = (op & 0x40u) != 0;
    switch (op & 0x0Fu)
    {
    case 0:
        Inject(v);
        break;
    case 1:
        UdpReply(sub, fix, v);
        break;
    case 2:
        TcpSegment(fix, fuzzin::Cursor{v.data(), v.size()});
        break;
    case 3:
    {
        fuzzin::Cursor c{v.data(), v.size()};
        const u8 proto = c.U8();
        const u16 frag = static_cast<u16>((c.U8() << 8) | c.U8());
        const u8* opts = nullptr;
        const usize opt_len = c.Take(c.U8() % 41u, &opts);
        Bytes body(c.p, c.p + c.n);
        if (fix)
            FixChecksum(proto, false, false, body.data(), body.size());
        SendIpv4(proto, kPeerIp, frag, opts, static_cast<u32>(opt_len), body);
        break;
    }
    case 4:
    {
        fuzzin::Cursor c{v.data(), v.size()};
        const u8 next = c.U8();
        const u8* ext = nullptr;
        const usize ext_len = c.Take(c.U8(), &ext);
        Bytes body(c.p, c.p + c.n);
        const bool all = sub == 1;
        if (fix)
            FixChecksum(ext_len != 0 ? ext[0] : next, true, all, body.data(), body.size());
        body.insert(body.begin(), ext, ext + ext_len);
        SendIpv6(next, all, body);
        break;
    }
    case 5:
        g_fuzz_tick += v.size() >= 2 ? static_cast<u64>(v[0] | (v[1] << 8)) : 5u;
        tcp::TimerTick();
        break;
    default:
        AppAction(v.empty() ? u8(15) : v[0], v.size() > 1 ? v[1] : u8(0));
        break;
    }
}

// Puts everything an input leaves behind back to what it was before the first
// one. Runs after the input, not before the next: what there is to wipe, and so
// which edges that takes, is then a matter of this input alone.
void ForgetInput()
{
    std::memset(g_conn, 0, sizeof g_conn);
    g_conn_next = 0;
    g_cl = Clients{};
    g_dns = kInvalidDnsQueryReceipt;
    g_ntp = kInvalidNtpQueryReceipt;
    g_arp_pending = false;
    g_arp_target = {};
    g_fuzz_tick = kFirstTick;
    core::g_stub_random = 0x9E3779B97F4A7C15ull;
    firewall::FwInit();
    ipv6::GlobalNdpReset();
    ipv6::GlobalSlaacReset();
    FuzzForgetStack();
    // A slot was used exactly when its generation moved; wiping all of them
    // (14 KiB each) would cost more than the input.
    for (tcp::internal::Tcb& t : tcp::internal::g_tcbs)
    {
        FUZZ_ASSERT(!t.in_use && t.sndbuf == nullptr && t.rcvbuf == nullptr && t.rtx_queue == nullptr);
        if (t.generation != 0)
            t = tcp::internal::Tcb{};
    }
    FUZZ_ASSERT(tcp::internal::g_rcv_growth_bytes == 0);
    tcp::internal::g_ephemeral_cursor = 49152;
    tcp::internal::g_initialised = false;
    tcp::Init(); // draws the ISN secret: after g_stub_random
}

void Bind()
{
    FUZZ_ASSERT(NetStackBindInterfaceOwned(0, kMac, kIp, &Tx, nullptr, &g_binding));
    g_listen4 = tcp::Listen(0, kIp, 80, 4);
    g_listen6 = tcp::ListenV6(0, kIp6, 80, 4);
    FUZZ_ASSERT(g_listen4 != tcp::kInvalidTcbId && g_listen6 != tcp::kInvalidTcbId);
}

void Unbind()
{
    for (u32 i = 0; i < g_id_count; ++i)
    {
        tcp::Close(g_ids[i]);
        tcp::Release(g_ids[i]);
    }
    g_id_count = 0;
    for (const tcp::TcbId l : {g_listen4, g_listen6})
    {
        FUZZ_ASSERT(tcp::BacklogCount(l) <= tcp::kListenBacklogMax);
        tcp::Close(l);
        tcp::Release(l);
    }
    FUZZ_ASSERT(NetStackUnbindInterface(g_binding, 1) == NetInterfaceUnbindResult::Unbound);
    // A connection slot that outlives its interface is a leak.
    FUZZ_ASSERT(tcp::StatsRead().tcbs_alive == 0);
}

// A peer that reports a hole three times gets the missing segment again. When
// the records above no longer add up to that, every seed still passes and the
// retransmit code is never entered, so say it here.
void CheckSackRecovery(bool v6)
{
    Bind();
    const auto segment = [v6](u8 sel, u8 flags, const Bytes& options)
    {
        Bytes v{static_cast<u8>(sel | (v6 ? 4u : 0u)), flags, 0, 0, 0, 0, 0x60, 0xEA, static_cast<u8>(options.size())};
        v.insert(v.end(), options.begin(), options.end());
        TcpSegment(true, fuzzin::Cursor{v.data(), v.size()});
    };
    AppAction(v6 ? 1 : 0, 0);
    segment(0, 0x12, {2, 4, 0x05, 0xB4, 4, 2, 1, 1}); // SYN+ACK: MSS 1460, SACK permitted
    AppAction(2, 255);
    AppAction(2, 255);
    for (u32 i = 0; i < 3; ++i)
    {
        FUZZ_ASSERT(g_conn[0].resent == 0);
        segment(0x10, 0x10, {1, 1, 5, 10, 0, 0, 0x05, 0xB4, 0, 0, 0x16, 0xD0}); // all but the first 1460 up to 5840
    }
    FUZZ_ASSERT(g_conn[0].resent == 1);
    Unbind();
    ForgetInput();
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    NetStackInit();
    FuzzRememberStack();
    ForgetInput();
    CheckSackRecovery(false);
    CheckSackRecovery(true);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1 || size > 4096)
        return 0;
    g_answer_arp = (data[0] & 1u) == 0;
    Bind();
    fuzzin::Cursor cur{data + 1, size - 1};
    for (u32 i = 0; i < kMaxRecords && cur.n >= 2; ++i)
    {
        const u8 op = cur.U8();
        const usize want = (op & 0x80u) != 0 ? cur.U16() : cur.U8();
        const u8* p = nullptr;
        const usize n = cur.Take(want, &p);
        Record(op, Bytes(p, p + n));
    }
    Unbind();
    ForgetInput();
    return 0;
}
