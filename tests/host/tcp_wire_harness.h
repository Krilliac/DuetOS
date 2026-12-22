#pragma once

// Host-test harness for the real TCP stack: injects peer frames through
// NetStackInjectRx, captures every frame the TX hook sees, and models the
// remote end of one connection. Single-threaded: a frame is processed and its
// replies captured before the inject call returns, and no TCP timer task runs
// in the host build, so the frame order is deterministic.

#include "host_test_helper.h"
#include "net/firewall.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"

#include <cstring>
#include <functional>
#include <vector>

namespace tcp_wire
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

inline std::vector<Captured> g_frames;
// Runs after each transmitted frame, inside the call that sent it: what another CPU does at that moment.
inline std::function<void()> g_after_tx;
inline NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;

inline bool RecordTx(void*, u32, const void* frame, u64 frame_len)
{
    Captured c;
    c.bytes.assign(static_cast<const u8*>(frame), static_cast<const u8*>(frame) + frame_len);
    g_frames.push_back(c);
    if (g_after_tx)
        g_after_tx();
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

inline Seg Parse(const Captured& c)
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

inline u16 TcpChecksum(Ipv4Address src_ip, Ipv4Address dst_ip, const u8* tcp, u32 tcp_len)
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
inline void InjectTcp(Ipv4Address src_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 window,
                      const u8* opts, u32 opts_len, const u8* payload, u32 payload_len, Ipv4Address dst_ip = kHostIp)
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

inline u32 TcbsInUse()
{
    u32 n = 0;
    for (u32 i = 0; i < tcp::kTcbCap; ++i)
        if (ti::g_tcbs[i].in_use)
            ++n;
    return n;
}

// Find the SYN|ACK the host sent to `p` among the frames captured from index
// `from`. Returns false if none was sent.
inline bool FindSynAck(const Peer& p, size_t from, u32* out_iss)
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
inline bool Handshake(Peer& p, u32 peer_isn)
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

inline void ResetStack()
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

inline std::vector<u8> Pattern(u32 n, u32 salt)
{
    std::vector<u8> v(n);
    for (u32 i = 0; i < n; ++i)
        v[i] = u8((i * 131u + salt) ^ (i >> 8));
    return v;
}

} // namespace tcp_wire
