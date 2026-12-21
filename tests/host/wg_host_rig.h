#pragma once
//
// wg_host_rig.h - one real DuetOS node (stack.cpp, socket.cpp, tcp*.cpp, firewall.cpp, wireguard.cpp
// and wireguard_udp.cpp, all unmodified) wired to a scripted WireGuard peer.
//
// The local node owns WireGuard interface kLocalWg and serves it through the real UDP transport
// (net/wireguard_udp.cpp). The remote peer is a second engine interface (kRemoteWg) the test drives
// directly through the datagram seam. Frames the node transmits land in RigTx: an outer WireGuard
// datagram to the peer endpoint is queued for the peer, anything else is classified so a test can
// assert that no cleartext packet to a tunnel-owned destination ever reached the wire.
//
// Include from exactly one TU per test executable: it defines the kernel symbols the transport
// needs on a host (scheduler entry points, the CSPRNG seam). The target must define
// DUETOS_HOST_TEST and DUETOS_NET_STUBS_EXTERNAL_SCHED.

#include "host_test_helper.h"

#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/wireguard.h"
#include "net/wireguard_udp.h"
#include "sched/sched.h"
#include "util/random.h"

#include <cstring>
#include <deque>
#include <vector>

namespace wg_rig
{

using namespace duetos;
using namespace duetos::net;

inline constexpr u32 kLocalWg = 0;
inline constexpr u32 kRemoteWg = 1;
inline constexpr Ipv4Address kOurIp{{10, 0, 0, 1}};
inline constexpr Ipv4Address kGatewayIp{{10, 0, 0, 254}};
inline constexpr Ipv4Address kPeerIp{{10, 0, 0, 2}};  // the peer's carrier (outer) address
inline constexpr Ipv4Address kOwnedIp{{10, 9, 0, 5}}; // inside the peer's AllowedIPs (10.9.0.0/24)
inline constexpr Ipv4Address kPlainIp{{10, 0, 0, 9}}; // on-link, not tunnel-owned
inline constexpr MacAddress kOurMac{{0x02, 0, 0, 0, 0, 1}};
inline constexpr MacAddress kPeerMac{{0x52, 0x54, 0, 0, 0, 2}};
inline constexpr MacAddress kGatewayMac{{0x52, 0x54, 0, 0, 0, 0xFE}};
inline constexpr MacAddress kPlainMac{{0x52, 0x54, 0, 0, 0, 9}};
inline constexpr u16 kLocalPort = 51820;
inline constexpr u16 kRemotePort = 51821;

struct Packet
{
    std::vector<u8> bytes;
};

struct Rig
{
    u64 now = 1000;
    bool sched_create_ok = true;
    u32 workers_created = 0;
    sched::TaskEntry worker_entry = nullptr;
    NetInterfaceBinding binding = kInvalidNetInterfaceBinding;

    std::deque<Packet> to_peer;     // outer WireGuard datagrams the node sent to the peer endpoint
    std::deque<Packet> to_node;     // Ethernet frames the peer wants delivered to the node
    std::vector<Packet> peer_inner; // inner packets the peer decrypted
    u32 clear_to_owned = 0;         // cleartext IPv4 frames to 10.9.0.0/24 seen on the wire (must stay 0)
    u32 clear_to_plain = 0;         // cleartext IPv4 frames to kPlainIp
    u32 outer_frames = 0;           // frames to the peer endpoint port
    u32 other_frames = 0;
    std::vector<Packet> frames; // every Ethernet frame the node transmitted, in order
    void (*on_tx_frame)(const u8* frame, u64 len) = nullptr;
};

inline Rig g_rig;

inline u16 Be16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | p[1]);
}

inline u16 Csum(const u8* data, u64 len, u32 seed = 0)
{
    u32 sum = seed;
    for (u64 i = 0; i + 1 < len; i += 2)
        sum += static_cast<u32>((data[i] << 8) | data[i + 1]);
    if ((len & 1u) != 0)
        sum += static_cast<u32>(data[len - 1] << 8);
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u16>(~sum & 0xFFFFu);
}

inline void PutIpv4(u8* ip, Ipv4Address src, Ipv4Address dst, u8 proto, u16 total)
{
    std::memset(ip, 0, 20);
    ip[0] = 0x45;
    ip[2] = static_cast<u8>(total >> 8);
    ip[3] = static_cast<u8>(total & 0xFF);
    ip[5] = 1;
    ip[8] = 64;
    ip[9] = proto;
    for (u32 i = 0; i < 4; ++i)
    {
        ip[12 + i] = src.octets[i];
        ip[16 + i] = dst.octets[i];
    }
    const u16 ck = Csum(ip, 20);
    ip[10] = static_cast<u8>(ck >> 8);
    ip[11] = static_cast<u8>(ck & 0xFF);
}

inline u32 PseudoSeed(Ipv4Address src, Ipv4Address dst, u8 proto, u16 l4_len)
{
    u32 sum = 0;
    sum += static_cast<u32>((src.octets[0] << 8) | src.octets[1]);
    sum += static_cast<u32>((src.octets[2] << 8) | src.octets[3]);
    sum += static_cast<u32>((dst.octets[0] << 8) | dst.octets[1]);
    sum += static_cast<u32>((dst.octets[2] << 8) | dst.octets[3]);
    sum += proto;
    sum += l4_len;
    return sum;
}

// Inner IPv4 UDP packet with an 8-byte payload.
inline std::vector<u8> InnerUdp(Ipv4Address src, Ipv4Address dst, u16 sport, u16 dport)
{
    std::vector<u8> p(20 + 8 + 8, 0);
    PutIpv4(p.data(), src, dst, 17, static_cast<u16>(p.size()));
    u8* u = p.data() + 20;
    u[0] = static_cast<u8>(sport >> 8);
    u[1] = static_cast<u8>(sport & 0xFF);
    u[2] = static_cast<u8>(dport >> 8);
    u[3] = static_cast<u8>(dport & 0xFF);
    u[5] = 16;
    for (u32 i = 0; i < 8; ++i)
        u[8 + i] = static_cast<u8>(0xA0 + i);
    return p;
}

// Inner ICMP echo request.
inline std::vector<u8> InnerEcho(Ipv4Address src, Ipv4Address dst, u16 id, u16 seq)
{
    std::vector<u8> p(20 + 8 + 8, 0);
    PutIpv4(p.data(), src, dst, 1, static_cast<u16>(p.size()));
    u8* c = p.data() + 20;
    c[0] = 8;
    c[4] = static_cast<u8>(id >> 8);
    c[5] = static_cast<u8>(id & 0xFF);
    c[6] = static_cast<u8>(seq >> 8);
    c[7] = static_cast<u8>(seq & 0xFF);
    const u16 ck = Csum(c, 16);
    c[2] = static_cast<u8>(ck >> 8);
    c[3] = static_cast<u8>(ck & 0xFF);
    return p;
}

// Inner TCP SYN carrying an MSS option.
inline std::vector<u8> InnerSyn(Ipv4Address src, Ipv4Address dst, u16 sport, u16 dport, u16 mss)
{
    std::vector<u8> p(20 + 24, 0);
    PutIpv4(p.data(), src, dst, 6, static_cast<u16>(p.size()));
    u8* t = p.data() + 20;
    t[0] = static_cast<u8>(sport >> 8);
    t[1] = static_cast<u8>(sport & 0xFF);
    t[2] = static_cast<u8>(dport >> 8);
    t[3] = static_cast<u8>(dport & 0xFF);
    t[4] = 0x11;
    t[5] = 0x22;
    t[6] = 0x33;
    t[7] = 0x44;
    t[12] = 0x60; // data offset 6 words
    t[13] = 0x02; // SYN
    t[14] = 0xFF;
    t[15] = 0xFF;
    t[20] = 2;
    t[21] = 4;
    t[22] = static_cast<u8>(mss >> 8);
    t[23] = static_cast<u8>(mss & 0xFF);
    const u16 ck = Csum(t, 24, PseudoSeed(src, dst, 6, 24));
    t[16] = static_cast<u8>(ck >> 8);
    t[17] = static_cast<u8>(ck & 0xFF);
    return p;
}

inline bool IsOwned(const u8* ip)
{
    return ip[16] == 10 && ip[17] == 9 && ip[18] == 0;
}

// NIC transmit hook of the node.
inline bool RigTx(void*, u32, const void* frame, u64 len)
{
    const auto* b = static_cast<const u8*>(frame);
    {
        Packet copy;
        copy.bytes.assign(b, b + len);
        g_rig.frames.push_back(std::move(copy));
    }
    if (len < 34 || b[12] != 0x08 || b[13] != 0x00)
    {
        ++g_rig.other_frames;
    }
    else
    {
        const u8* ip = b + 14;
        const u64 ihl = static_cast<u64>(ip[0] & 0x0F) * 4;
        const bool to_peer_ip = std::memcmp(ip + 16, kPeerIp.octets, 4) == 0;
        if (to_peer_ip && ip[9] == 17 && len >= 14 + ihl + 8 && Be16(ip + ihl + 2) == kRemotePort)
        {
            ++g_rig.outer_frames;
            const u16 udp_len = Be16(ip + ihl + 4);
            Packet p;
            p.bytes.assign(ip + ihl + 8, ip + ihl + udp_len);
            g_rig.to_peer.push_back(std::move(p));
        }
        else if (IsOwned(ip))
        {
            ++g_rig.clear_to_owned;
        }
        else if (std::memcmp(ip + 16, kPlainIp.octets, 4) == 0)
        {
            ++g_rig.clear_to_plain;
        }
        else
        {
            ++g_rig.other_frames;
        }
    }
    if (g_rig.on_tx_frame != nullptr)
        g_rig.on_tx_frame(b, len);
    return true;
}

// Peer-side sink: its outer datagrams become Ethernet frames for the node.
inline bool PeerSendUdp(void*, u32, Ipv4Address dst_ip, u16 dst_port, const u8* data, u64 len)
{
    Packet p;
    p.bytes.resize(14 + 20 + 8 + len);
    u8* f = p.bytes.data();
    std::memcpy(f, kOurMac.octets, 6);
    std::memcpy(f + 6, kPeerMac.octets, 6);
    f[12] = 0x08;
    f[13] = 0x00;
    PutIpv4(f + 14, kPeerIp, dst_ip, 17, static_cast<u16>(20 + 8 + len));
    u8* u = f + 34;
    u[0] = static_cast<u8>(kRemotePort >> 8);
    u[1] = static_cast<u8>(kRemotePort & 0xFF);
    u[2] = static_cast<u8>(dst_port >> 8);
    u[3] = static_cast<u8>(dst_port & 0xFF);
    u[4] = static_cast<u8>((8 + len) >> 8);
    u[5] = static_cast<u8>((8 + len) & 0xFF);
    u[6] = 0; // checksum omitted (RFC 768)
    u[7] = 0;
    std::memcpy(u + 8, data, len);
    g_rig.to_node.push_back(std::move(p));
    return true;
}

inline void PeerDeliverInner(void*, u32, u32, const u8* pkt, u64 len)
{
    Packet p;
    p.bytes.assign(pkt, pkt + len);
    g_rig.peer_inner.push_back(std::move(p));
}

inline constexpr wireguard::WgDatagramSink kPeerSink = {PeerSendUdp, PeerDeliverInner, nullptr};

// Move packets both ways and run the node's worker until nothing is left in flight.
inline void Pump()
{
    for (u32 round = 0; round < 64; ++round)
    {
        bool moved = false;
        wg_udp::WgUdpHostTestWorkerPass();
        while (!g_rig.to_peer.empty())
        {
            const Packet p = std::move(g_rig.to_peer.front());
            g_rig.to_peer.pop_front();
            (void)wireguard::InputDatagram(kRemoteWg, p.bytes.data(), p.bytes.size(), kOurIp, kLocalPort, g_rig.now,
                                           kPeerSink);
            moved = true;
        }
        while (!g_rig.to_node.empty())
        {
            const Packet p = std::move(g_rig.to_node.front());
            g_rig.to_node.pop_front();
            NetStackInjectRx(g_rig.binding, p.bytes.data(), p.bytes.size());
            moved = true;
        }
        wg_udp::WgUdpHostTestWorkerPass();
        if (!moved && g_rig.to_peer.empty() && g_rig.to_node.empty())
        {
            // One more pass may have produced output; stop only when a full round moved nothing.
            wg_udp::WgUdpHostTestWorkerPass();
            if (g_rig.to_peer.empty() && g_rig.to_node.empty())
                return;
        }
    }
}

// The peer encrypts one inner packet towards the node.
inline wireguard::WgStatus PeerSend(const std::vector<u8>& inner)
{
    return wireguard::SendInner(kRemoteWg, inner.data(), inner.size(), g_rig.now, kPeerSink);
}

// Engine state: local interface (served by the transport) and the scripted peer.
inline void SetupEngine()
{
    wireguard::Reset();
    u8 priv_a[wireguard::kWgKeyBytes];
    u8 priv_b[wireguard::kWgKeyBytes];
    for (u32 i = 0; i < wireguard::kWgKeyBytes; ++i)
    {
        priv_a[i] = static_cast<u8>(0x31u + i);
        priv_b[i] = static_cast<u8>(0x91u + i);
    }
    EXPECT_EQ(wireguard::CreateInterface(priv_a, kLocalPort), static_cast<i32>(kLocalWg));
    EXPECT_EQ(wireguard::CreateInterface(priv_b, kRemotePort), static_cast<i32>(kRemoteWg));
    u8 pub_a[wireguard::kWgKeyBytes];
    u8 pub_b[wireguard::kWgKeyBytes];
    EXPECT_TRUE(wireguard::GetInterfacePublicKey(kLocalWg, pub_a));
    EXPECT_TRUE(wireguard::GetInterfacePublicKey(kRemoteWg, pub_b));
    EXPECT_EQ(wireguard::AddPeer(kLocalWg, pub_b, nullptr, kPeerIp, kRemotePort), 0);
    EXPECT_EQ(wireguard::AddPeer(kRemoteWg, pub_a, nullptr, kOurIp, kLocalPort), 0);
    EXPECT_TRUE(wireguard::AddAllowedIp4(kLocalWg, 0, Ipv4Address{{10, 9, 0, 0}}, 24));
    EXPECT_TRUE(wireguard::AddAllowedIp4(kRemoteWg, 0, kOurIp, 32));
}

// Bring the stack up once: static address with a gateway, and every next hop already in ARP (the
// host tick never advances, so an unresolved ARP wait would not return).
inline void SetupStack()
{
    // The static configuration applies only to a driver that binds without an address of its own.
    NetStackInit("net.static=10.0.0.1/24 net.gateway=10.0.0.254");
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kOurMac, Ipv4Address{}, &RigTx, nullptr, &g_rig.binding));
    EXPECT_TRUE(InterfaceIpv4ConfigRead(0).source == Ipv4ConfigSource::Static);
    ArpInsert(0, kGatewayIp, kGatewayMac);
    ArpInsert(0, kPeerIp, kPeerMac);
    ArpInsert(0, kPlainIp, kPlainMac);
}

inline void ClearWire()
{
    g_rig.to_peer.clear();
    g_rig.to_node.clear();
    g_rig.peer_inner.clear();
    g_rig.clear_to_owned = 0;
    g_rig.clear_to_plain = 0;
    g_rig.outer_frames = 0;
    g_rig.other_frames = 0;
    g_rig.frames.clear();
}

} // namespace wg_rig

// --- kernel symbols the transport and the engine need on a host --------------------------------

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry entry, void*, const char*, TaskPriority)
{
    if (!wg_rig::g_rig.sched_create_ok)
        return TaskCreateResult{false, 0};
    ++wg_rig::g_rig.workers_created;
    wg_rig::g_rig.worker_entry = entry;
    return TaskCreateResult{true, 7};
}
void SchedSleepTicks(u64 ticks)
{
    wg_rig::g_rig.now += ticks;
}
u64 SchedNowTicks()
{
    return wg_rig::g_rig.now;
}
} // namespace duetos::sched

namespace duetos::core
{
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; buf != nullptr && i < len; ++i)
        p[i] = static_cast<u8>(RandomU64() >> 24);
}
bool RandomIsSeeded()
{
    return true;
}
} // namespace duetos::core
