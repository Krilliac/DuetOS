// Wave-3 deep-pass lane w3u-d2 (triage-D H2, socket layer) against the real
// kernel/net/{socket,stack,tcp*,ipv6,ipv6_wire}.cpp:
//
//   D-BS13 native IPv6 TCP: a pure IPv6 or dual-stack `[::]` listener gets an
//          IPv6 wire TCB and accept() hands out the IPv6 child; connect() to
//          a non-loopback IPv6 peer runs tcp::ConnectV6.
//   D-BS14 a port picked by bind() is the source port of the TCP connection
//          (IPv4 and IPv6) and getsockname() reports it.
//   D-BS15 a UDP datagram is accepted only when addressed to this host
//          (unicast, limited/directed broadcast, multicast); a socket bound
//          to a specific address takes only datagrams addressed to it.
//   D-BS16 a connected UDP socket takes datagrams only from its peer (wire
//          IPv4, IPv4-mapped on a dual-stack socket, IPv4 and IPv6 loopback).
//   D-BS17 IPv6 wire UDP uses an RFC 6724 source address and the neighbour's
//          or default router's MAC -- never ff:ff:ff:ff:ff:ff for unicast.
//   D-BS19 a local datagram larger than the receive slot is refused with
//          -EMSGSIZE and nothing is queued (AF_UNIX, IPv4/IPv6 loopback);
//          a wire datagram past one frame is fragmented on TX (L12); only one past the
//          IP length field (65507 / 65527 bytes) gets -EMSGSIZE.
//   Stream ownership: a listening, connected or TCB-holding stream socket
//          refuses a further connect()/listen() (the second TCB used to
//          overwrite the first and leak it); a dual-stack listener's IPv6
//          TCB (Socket::tcb6) is released on close and closed by shutdown;
//          a listen() whose wire TCB is refused fails instead of silently
//          serving loopback only.
//
// The interface is configured by the `net.static=` command line (prefix
// known, so directed broadcast is testable). Frames are injected with
// NetStackInjectRx / Ipv6HandleIncoming and every transmitted frame is
// captured. Blocking connects run on a helper thread while the main thread
// plays the peer.

#include "host_test_helper.h"
#include "net/firewall.h"
#include "net/ip_fragment.h"
#include "net/ipv6.h"
#include "net/ipv6_wire.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

extern "C" bool DuetosNetIfaceTx(::duetos::u32 iface_index, const void* frame, ::duetos::u64 frame_len);

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::ipv6;

const MacAddress kHostMac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x05}};
const MacAddress kPeerMac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x20}};
const MacAddress kRouterMac{{0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC}};
const MacAddress kBroadcastMac{{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};
const Ipv4Address kHostIp{{10, 0, 0, 5}};
const Ipv4Address kPeerIp{{10, 0, 0, 20}};
const Ipv4Address kOtherPeerIp{{10, 0, 0, 21}};
const Ipv4Address kForeignIp{{10, 0, 0, 99}};
const Ipv4Address kLimitedBcast{{255, 255, 255, 255}};
const Ipv4Address kSubnetBcast{{10, 0, 0, 255}};
const Ipv4Address kOtherSubnetBcast{{10, 0, 1, 255}};
const Ipv4Address kLoopIp{{127, 0, 0, 1}};
const Ipv4Address kAnyIp{{0, 0, 0, 0}};

constexpr u8 kSyn = 0x02;
constexpr u8 kAck = 0x10;
constexpr u8 kPsh = 0x08;

std::mutex g_frames_lock;
std::vector<std::vector<u8>> g_frames;
NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;

bool RecordTx(void*, u32, const void* frame, u64 frame_len)
{
    const auto* p = static_cast<const u8*>(frame);
    std::lock_guard<std::mutex> lock(g_frames_lock);
    g_frames.emplace_back(p, p + frame_len);
    return true;
}

size_t FrameCount()
{
    std::lock_guard<std::mutex> lock(g_frames_lock);
    return g_frames.size();
}

std::vector<u8> FrameAt(size_t i)
{
    std::lock_guard<std::mutex> lock(g_frames_lock);
    return g_frames[i];
}

void PutIp(u8* at, Ipv4Address ip)
{
    for (u32 i = 0; i < 4; ++i)
        at[i] = ip.octets[i];
}

// Inject one peer -> host IPv4/UDP datagram (UDP checksum 0 = omitted).
void InjectUdp4(Ipv4Address src, u16 sport, Ipv4Address dst, u16 dport, const char* text,
                const MacAddress& dst_mac = kHostMac)
{
    const u32 plen = static_cast<u32>(std::strlen(text));
    std::vector<u8> f(14 + 20 + 8 + plen, 0);
    std::memcpy(f.data(), dst_mac.octets, 6);
    std::memcpy(f.data() + 6, kPeerMac.octets, 6);
    f[12] = 0x08;
    u8* ip = f.data() + 14;
    ip[0] = 0x45;
    ip[2] = u8((28 + plen) >> 8);
    ip[3] = u8((28 + plen) & 0xFF);
    ip[8] = 64;
    ip[9] = 17;
    PutIp(ip + 12, src);
    PutIp(ip + 16, dst);
    const u16 ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ck >> 8);
    ip[11] = u8(ck & 0xFF);
    u8* udp = ip + 20;
    udp[0] = u8(sport >> 8);
    udp[1] = u8(sport & 0xFF);
    udp[2] = u8(dport >> 8);
    udp[3] = u8(dport & 0xFF);
    udp[4] = u8((8 + plen) >> 8);
    udp[5] = u8((8 + plen) & 0xFF);
    std::memcpy(udp + 8, text, plen);
    NetStackInjectRx(g_binding, f.data(), f.size());
}

u16 TcpChecksum4(Ipv4Address src_ip, Ipv4Address dst_ip, const u8* tcp, u32 tcp_len)
{
    u32 sum = (u32(src_ip.octets[0]) << 8 | src_ip.octets[1]) + (u32(src_ip.octets[2]) << 8 | src_ip.octets[3]) +
              (u32(dst_ip.octets[0]) << 8 | dst_ip.octets[1]) + (u32(dst_ip.octets[2]) << 8 | dst_ip.octets[3]) + 6u +
              tcp_len;
    for (u32 i = 0; i + 1 < tcp_len; i += 2)
        sum += (u32(tcp[i]) << 8) | tcp[i + 1];
    if ((tcp_len & 1u) != 0)
        sum += u32(tcp[tcp_len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return u16(~sum & 0xFFFFu);
}

// Inject one peer -> host IPv4/TCP segment (no options).
void InjectTcp4(Ipv4Address src, u16 sport, u16 dport, u32 seq, u32 ack, u8 flags, const char* text = "")
{
    const u32 plen = static_cast<u32>(std::strlen(text));
    std::vector<u8> f(14 + 20 + 20 + plen, 0);
    std::memcpy(f.data() + 54, text, plen);
    std::memcpy(f.data(), kHostMac.octets, 6);
    std::memcpy(f.data() + 6, kPeerMac.octets, 6);
    f[12] = 0x08;
    u8* ip = f.data() + 14;
    ip[0] = 0x45;
    ip[3] = u8(40 + plen);
    ip[8] = 64;
    ip[9] = 6;
    PutIp(ip + 12, src);
    PutIp(ip + 16, kHostIp);
    const u16 ick = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ick >> 8);
    ip[11] = u8(ick & 0xFF);
    u8* tcp = ip + 20;
    tcp[0] = u8(sport >> 8);
    tcp[1] = u8(sport & 0xFF);
    tcp[2] = u8(dport >> 8);
    tcp[3] = u8(dport & 0xFF);
    for (u32 i = 0; i < 4; ++i)
    {
        tcp[4 + i] = u8(seq >> (24 - 8 * i));
        tcp[8 + i] = u8(ack >> (24 - 8 * i));
    }
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14] = 0xFF;
    tcp[15] = 0xFF;
    const u16 ck = TcpChecksum4(src, kHostIp, tcp, 20 + plen);
    tcp[16] = u8(ck >> 8);
    tcp[17] = u8(ck & 0xFF);
    NetStackInjectRx(g_binding, f.data(), f.size());
}

struct Tcp4Seg
{
    bool ok = false;
    u16 sport = 0;
    u16 dport = 0;
    u32 seq = 0;
    u8 flags = 0;
};

Tcp4Seg ParseTcp4(const std::vector<u8>& b)
{
    Tcp4Seg s;
    if (b.size() < 54 || b[12] != 0x08 || b[13] != 0x00 || b[23] != 6)
        return s;
    const u8* tcp = b.data() + 14 + u32(b[14] & 0x0F) * 4;
    s.ok = true;
    s.sport = u16((u16(tcp[0]) << 8) | tcp[1]);
    s.dport = u16((u16(tcp[2]) << 8) | tcp[3]);
    s.seq = (u32(tcp[4]) << 24) | (u32(tcp[5]) << 16) | (u32(tcp[6]) << 8) | u32(tcp[7]);
    s.flags = tcp[13];
    return s;
}

// Non-blocking IPv4 datagram receive; returns the byte count or -11.
i64 Recv4(i32 idx, Ipv4Address* src = nullptr, u16* sport = nullptr)
{
    u8 buf[2048];
    u32 len = 0;
    Ipv4Address s{};
    u16 p = 0;
    const i64 rc = SocketRecvDgramEx(static_cast<u32>(idx), buf, sizeof(buf), &len, &s, &p, nullptr, nullptr, true);
    if (src != nullptr)
        *src = s;
    if (sport != nullptr)
        *sport = p;
    return rc;
}

i64 Recv6(i32 idx, Ipv6Address* src = nullptr)
{
    u8 buf[2048];
    u32 len = 0;
    Ipv6Address s{};
    u16 p = 0;
    const i64 rc = SocketRecvDgramExV6(static_cast<u32>(idx), buf, sizeof(buf), &len, &s, &p, true);
    if (src != nullptr)
        *src = s;
    return rc;
}

i32 Dgram4()
{
    const i32 s = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    if (s < 0)
    {
        std::fprintf(stderr, "FATAL: SocketAlloc dgram\n");
        std::exit(2);
    }
    return s;
}

i32 Alloc(u16 domain, u16 type)
{
    const i32 s = SocketAlloc(domain, type);
    if (s < 0)
    {
        std::fprintf(stderr, "FATAL: SocketAlloc\n");
        std::exit(2);
    }
    return s;
}

// D-BS15: only datagrams addressed to this host reach a socket.
void TestBs15UdpDestinationIsOurs()
{
    const i32 wild = Dgram4();
    EXPECT_TRUE(SocketBind(static_cast<u32>(wild), kAnyIp, 40100));
    InjectUdp4(kPeerIp, 6000, kHostIp, 40100, "uni");
    EXPECT_EQ(Recv4(wild), 3);
    InjectUdp4(kPeerIp, 6000, kForeignIp, 40100, "foreign");
    EXPECT_EQ(Recv4(wild), -11);
    InjectUdp4(kPeerIp, 6000, kLimitedBcast, 40100, "bcast", kBroadcastMac);
    EXPECT_EQ(Recv4(wild), 5);
    InjectUdp4(kPeerIp, 6000, kSubnetBcast, 40100, "dbcast", kBroadcastMac);
    EXPECT_EQ(Recv4(wild), 6);
    InjectUdp4(kPeerIp, 6000, kOtherSubnetBcast, 40100, "xbcast", kBroadcastMac);
    EXPECT_EQ(Recv4(wild), -11);
    InjectUdp4(kPeerIp, 6000, Ipv4Address{{224, 0, 0, 251}}, 40100, "mcast");
    EXPECT_EQ(Recv4(wild), 5);
    SocketRelease(static_cast<u32>(wild));

    // A socket bound to the interface address takes only unicast to it.
    const i32 bound = Dgram4();
    EXPECT_TRUE(SocketBind(static_cast<u32>(bound), kHostIp, 40101));
    InjectUdp4(kPeerIp, 6000, kLimitedBcast, 40101, "bcast", kBroadcastMac);
    EXPECT_EQ(Recv4(bound), -11);
    InjectUdp4(kPeerIp, 6000, kHostIp, 40101, "uni");
    EXPECT_EQ(Recv4(bound), 3);
    SocketRelease(static_cast<u32>(bound));
}

// D-BS16: a connected UDP socket only takes datagrams from its peer.
void TestBs16ConnectedUdpFiltersPeer()
{
    // Wire IPv4.
    const i32 s = Dgram4();
    EXPECT_TRUE(SocketBind(static_cast<u32>(s), kAnyIp, 40200));
    EXPECT_TRUE(SocketConnect(static_cast<u32>(s), kPeerIp, 6000));
    InjectUdp4(kOtherPeerIp, 6000, kHostIp, 40200, "spoof");
    EXPECT_EQ(Recv4(s), -11);
    InjectUdp4(kPeerIp, 6001, kHostIp, 40200, "port");
    EXPECT_EQ(Recv4(s), -11);
    InjectUdp4(kPeerIp, 6000, kHostIp, 40200, "peer");
    Ipv4Address src{};
    u16 sport = 0;
    EXPECT_EQ(Recv4(s, &src, &sport), 4);
    EXPECT_TRUE(src.octets[3] == 20 && sport == 6000);
    SocketRelease(static_cast<u32>(s));

    // Dual-stack AF_INET6 socket connected to an IPv4-mapped peer.
    const i32 d6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(d6), Ipv6Address{}, 40201));
    EXPECT_TRUE(SocketConnectV6(static_cast<u32>(d6), Ipv6AddressFromV4Mapped(kPeerIp), 6000));
    InjectUdp4(kOtherPeerIp, 6000, kHostIp, 40201, "spoof");
    EXPECT_EQ(Recv6(d6), -11);
    InjectUdp4(kPeerIp, 6000, kHostIp, 40201, "peer");
    EXPECT_EQ(Recv6(d6), 4);
    SocketRelease(static_cast<u32>(d6));

    // IPv4 loopback.
    const u8 msg[2] = {'h', 'i'};
    const i32 r = Dgram4();
    const i32 good = Dgram4();
    const i32 bad = Dgram4();
    EXPECT_TRUE(SocketBind(static_cast<u32>(r), kLoopIp, 40210));
    EXPECT_TRUE(SocketBind(static_cast<u32>(good), kLoopIp, 40211));
    EXPECT_TRUE(SocketBind(static_cast<u32>(bad), kLoopIp, 40212));
    EXPECT_TRUE(SocketConnect(static_cast<u32>(r), kLoopIp, 40211));
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(bad), kLoopIp, 40210, msg, 2), 2);
    EXPECT_EQ(Recv4(r), -11);
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(good), kLoopIp, 40210, msg, 2), 2);
    EXPECT_EQ(Recv4(r), 2);
    SocketRelease(static_cast<u32>(bad));
    SocketRelease(static_cast<u32>(good));
    SocketRelease(static_cast<u32>(r));

    // IPv6 loopback.
    const Ipv6Address lb6 = Ipv6AddressLoopback();
    const i32 r6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    const i32 good6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    const i32 bad6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(r6), lb6, 40220));
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(good6), lb6, 40221));
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(bad6), lb6, 40222));
    EXPECT_TRUE(SocketConnectV6(static_cast<u32>(r6), lb6, 40221));
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(bad6), lb6, 40220, msg, 2), 2);
    EXPECT_EQ(Recv6(r6), -11);
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(good6), lb6, 40220, msg, 2), 2);
    EXPECT_EQ(Recv6(r6), 2);
    SocketRelease(static_cast<u32>(bad6));
    SocketRelease(static_cast<u32>(good6));
    SocketRelease(static_cast<u32>(r6));
}

// D-BS19: an oversized local datagram is refused whole.
void TestBs19OversizedDatagramEmsgsize()
{
    static u8 big[2000];
    i32 a = -1;
    i32 b = -1;
    EXPECT_TRUE(SocketPairUnix(kSocketTypeDgram, &a, &b, 0));
    EXPECT_EQ(SocketSendUnixDgram(static_cast<u32>(a), nullptr, 0, big, sizeof(big)), -90);
    EXPECT_EQ(Recv4(b), -11);
    EXPECT_EQ(SocketSendUnixDgram(static_cast<u32>(a), nullptr, 0, big, kSocketDgramPayloadCap),
              static_cast<i64>(kSocketDgramPayloadCap));
    EXPECT_EQ(Recv4(b), static_cast<i64>(kSocketDgramPayloadCap));
    SocketRelease(static_cast<u32>(a));
    SocketRelease(static_cast<u32>(b));

    const i32 r = Dgram4();
    const i32 tx = Dgram4();
    EXPECT_TRUE(SocketBind(static_cast<u32>(r), kLoopIp, 40300));
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(tx), kLoopIp, 40300, big, sizeof(big)), -90);
    EXPECT_EQ(Recv4(r), -11);
    SocketRelease(static_cast<u32>(r));

    const i32 r6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    const i32 tx6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(r6), Ipv6AddressLoopback(), 40301));
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(tx6), Ipv6AddressLoopback(), 40301, big, sizeof(big)), -90);
    EXPECT_EQ(Recv6(r6), -11);
    SocketRelease(static_cast<u32>(r6));
    SocketRelease(static_cast<u32>(tx6));

    // Wire: one frame holds 1472 payload bytes; 1473 is fragmented (L12), only the protocol maximum is refused.
    const size_t before = FrameCount();
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(tx), kPeerIp, 7000, big, 1472), 1472);
    EXPECT_EQ(FrameCount(), before + 1);
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(tx), kPeerIp, 7000, big, 1473), 1473);
    EXPECT_EQ(FrameCount(), before + 3);
    SocketRelease(static_cast<u32>(tx));
}

// Wait (up to `limit`) for a frame at index >= from that `match` accepts.
template <typename Match>
bool WaitForFrame(size_t from, Match match, std::vector<u8>* out,
                  std::chrono::milliseconds limit = std::chrono::milliseconds(5000))
{
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline)
    {
        const size_t n = FrameCount();
        for (size_t i = from; i < n; ++i)
        {
            std::vector<u8> f = FrameAt(i);
            if (match(f))
            {
                *out = f;
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}

// D-BS14: the bound port is the IPv4 connection's source port.
void TestBs14ConnectUsesBoundPort()
{
    const i32 c = Alloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(c), kAnyIp, 45000));
    const size_t before = FrameCount();
    std::atomic<int> result{-1};
    std::thread connector([&] { result = SocketConnect(static_cast<u32>(c), kPeerIp, 80) ? 1 : 0; });
    std::vector<u8> syn_frame;
    const bool saw_syn = WaitForFrame(
        before,
        [](const std::vector<u8>& f)
        {
            const Tcp4Seg s = ParseTcp4(f);
            return s.ok && s.dport == 80 && (s.flags & (kSyn | kAck)) == kSyn;
        },
        &syn_frame);
    EXPECT_TRUE(saw_syn);
    if (!saw_syn)
    {
        std::fprintf(stderr, "FATAL: no SYN for the IPv4 connect\n");
        std::exit(1);
    }
    const Tcp4Seg syn = ParseTcp4(syn_frame);
    EXPECT_EQ(syn.sport, 45000u);
    InjectTcp4(kPeerIp, 80, syn.sport, 0x7000, syn.seq + 1, kSyn | kAck);
    connector.join();
    EXPECT_EQ(result.load(), 1);
    Ipv4Address lip{};
    u16 lport = 0;
    SocketGetLocal(static_cast<u32>(c), &lip, &lport);
    EXPECT_EQ(lport, 45000u);
    SocketRelease(static_cast<u32>(c));
}

// ---- IPv6 helpers ----------------------------------------------------

const Ipv6Address kPrefix64{{0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
const Ipv6Address kOffLinkPeer{{0x20, 0x01, 0x0D, 0xB8, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}};

void InjectTcp6(const Ipv6Address& src, const Ipv6Address& dst, u16 sport, u16 dport, u32 seq, u32 ack, u8 flags,
                const u8* payload = nullptr, usize payload_len = 0)
{
    u8 frame[256] = {};
    usize len = 0;
    EXPECT_TRUE(BuildIpv6TcpFrame(kPeerMac, kHostMac, src, dst, sport, dport, seq, ack, flags, 32768u, 64u, payload,
                                  payload_len, frame, sizeof(frame), &len));
    (void)Ipv6HandleIncoming(0u, frame, len);
}

bool ParseV6(const std::vector<u8>& f, ParsedIpv6WireFrame* out)
{
    return f.size() >= 54 && f[12] == 0x86 && f[13] == 0xDD &&
           ParseAndValidateIpv6Frame(f.data(), f.size(), out) == WireDemuxStatus::Ok;
}

// The host's IPv6 SYN|ACK to `peer_port` (index >= from), if any.
bool FindSynAck6(size_t from, u16 peer_port, ParsedIpv6WireFrame* out)
{
    for (size_t i = from; i < FrameCount(); ++i)
    {
        ParsedIpv6WireFrame p{};
        if (ParseV6(FrameAt(i), &p) && p.upper_proto == kIpProtoTcp && p.dst_port == peer_port &&
            (p.tcp_flags & (kSyn | kAck)) == (kSyn | kAck))
        {
            *out = p;
            return true;
        }
    }
    return false;
}

// Install a SLAAC global address and a default router (MAC kRouterMac).
void AnnounceRouter()
{
    const Ipv6Address all_nodes{{0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}};
    RouterAdvertisement ra{};
    ra.cur_hop_limit = 64u;
    ra.router_lifetime = 1800u;
    ra.has_source_lladdr = true;
    ra.source_lladdr = kRouterMac;
    ra.prefix_count = 1u;
    ra.prefixes[0] = RaPrefixInfo{kPrefix64, 64u, true, true, 7200u, 3600u};
    u8 frame[192] = {};
    usize len = 0;
    EXPECT_TRUE(BuildRouterAdvertisementFrame(kRouterMac, DeriveMulticastMac(all_nodes),
                                              DeriveLinkLocalFromMac(kRouterMac), all_nodes, ra, frame, sizeof(frame),
                                              &len));
    EXPECT_TRUE(Ipv6HandleIncoming(0u, frame, len));
    EXPECT_TRUE(Ipv6InterfaceHasAddress(0u, DeriveSlaacAddress(kPrefix64, kHostMac)));
}

// Complete a passive IPv6 handshake from `peer`:`peer_port` to `local`:port.
bool Handshake6(const Ipv6Address& peer, const Ipv6Address& local, u16 peer_port, u16 port, u32 isn, u32* out_host_iss)
{
    const size_t before = FrameCount();
    InjectTcp6(peer, local, peer_port, port, isn, 0, kSyn);
    ParsedIpv6WireFrame synack{};
    if (!FindSynAck6(before, peer_port, &synack))
        return false;
    InjectTcp6(peer, local, peer_port, port, isn + 1, synack.tcp_seq + 1, kAck);
    *out_host_iss = synack.tcp_seq;
    return true;
}

// D-BS13: IPv6 wire TCP listen / accept / connect through the socket layer.
void TestBs13NativeIpv6Tcp()
{
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(kHostMac);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(kPeerMac);

    // (a) IPV6_V6ONLY `[::]` listener: an IPv6 SYN is answered, accept()
    //     returns the IPv6 child, and data flows both ways.
    const i32 l6 = Alloc(kSocketDomainInet6, kSocketTypeStream);
    SocketSetIpv6V6Only(static_cast<u32>(l6), true);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(l6), Ipv6Address{}, 46000));
    EXPECT_TRUE(SocketListen(static_cast<u32>(l6), 4));
    u32 iss = 0;
    EXPECT_TRUE(Handshake6(peer_ll, our_ll, 51000, 46000, 0x1000, &iss));
    EXPECT_TRUE(SocketHasPendingAccept(static_cast<u32>(l6)));
    Ipv6Address acc_peer{};
    u16 acc_port = 0;
    const i32 child = SocketAcceptNonblockingV6(static_cast<u32>(l6), &acc_peer, &acc_port);
    EXPECT_TRUE(child >= 0);
    if (child >= 0)
    {
        EXPECT_TRUE(Ipv6AddressEqual(acc_peer, peer_ll));
        EXPECT_EQ(acc_port, 51000u);
        Ipv6Address name{};
        u16 name_port = 0;
        SocketGetSockNameV6(static_cast<u32>(child), &name, &name_port);
        EXPECT_TRUE(Ipv6AddressEqual(name, our_ll));
        EXPECT_EQ(name_port, 46000u);
        const u8 req[4] = {'p', 'i', 'n', 'g'};
        InjectTcp6(peer_ll, our_ll, 51000, 46000, 0x1001, iss + 1, kAck | kPsh, req, sizeof(req));
        u8 rx[16] = {};
        EXPECT_EQ(SocketRecvStreamNonblocking(static_cast<u32>(child), rx, sizeof(rx)), 4);
        EXPECT_EQ(std::memcmp(rx, req, 4), 0);
        const size_t before_tx = FrameCount();
        EXPECT_EQ(SocketSendStreamNonblocking(static_cast<u32>(child), req, sizeof(req)), 4);
        ParsedIpv6WireFrame out{};
        EXPECT_TRUE(FrameCount() > before_tx && ParseV6(FrameAt(before_tx), &out) && out.payload_len == 4u);
        SocketRelease(static_cast<u32>(child));
    }
    SocketRelease(static_cast<u32>(l6));

    // (b) Dual-stack `[::]` listener: IPv4 and IPv6 SYNs both reach it.
    const i32 ds = Alloc(kSocketDomainInet6, kSocketTypeStream);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(ds), Ipv6Address{}, 46001));
    EXPECT_TRUE(SocketListen(static_cast<u32>(ds), 4));
    EXPECT_TRUE(Handshake6(peer_ll, our_ll, 51001, 46001, 0x2000, &iss));
    const size_t before4 = FrameCount();
    InjectTcp4(kPeerIp, 51002, 46001, 0x3000, 0, kSyn);
    std::vector<u8> synack4;
    EXPECT_TRUE(WaitForFrame(
        before4,
        [](const std::vector<u8>& f)
        {
            const Tcp4Seg s = ParseTcp4(f);
            return s.ok && s.dport == 51002 && (s.flags & (kSyn | kAck)) == (kSyn | kAck);
        },
        &synack4));
    InjectTcp4(kPeerIp, 51002, 46001, 0x3001, ParseTcp4(synack4).seq + 1, kAck);
    u32 v6_children = 0;
    u32 v4_children = 0;
    for (int i = 0; i < 2; ++i)
    {
        Ipv6Address p{};
        u16 pp = 0;
        const i32 a = SocketAcceptNonblockingV6(static_cast<u32>(ds), &p, &pp);
        EXPECT_TRUE(a >= 0);
        if (a < 0)
            continue;
        if (Ipv6AddressEqual(p, peer_ll) && pp == 51001)
            ++v6_children;
        if (Ipv6AddressEqual(p, Ipv6AddressFromV4Mapped(kPeerIp)) && pp == 51002)
            ++v4_children;
        SocketRelease(static_cast<u32>(a));
    }
    EXPECT_EQ(v6_children, 1u);
    EXPECT_EQ(v4_children, 1u);
    SocketRelease(static_cast<u32>(ds));
}

// D-BS13 + D-BS14 (IPv6): connect() to a link-local peer runs the IPv6
// handshake from the bound port.
void TestBs13Bs14Ipv6Connect()
{
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(kHostMac);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(kPeerMac);
    EXPECT_TRUE(GlobalNdpUpsertReachable(0u, peer_ll, kPeerMac, 0u));
    const i32 c = Alloc(kSocketDomainInet6, kSocketTypeStream);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(c), Ipv6Address{}, 45001));
    const size_t before = FrameCount();
    std::atomic<int> result{-1};
    std::thread connector([&] { result = SocketConnectV6(static_cast<u32>(c), peer_ll, 443) ? 1 : 0; });
    std::vector<u8> syn_frame;
    const bool saw_syn = WaitForFrame(
        before,
        [](const std::vector<u8>& f)
        {
            ParsedIpv6WireFrame p{};
            return ParseV6(f, &p) && p.upper_proto == kIpProtoTcp && p.dst_port == 443 &&
                   (p.tcp_flags & (kSyn | kAck)) == kSyn;
        },
        &syn_frame);
    EXPECT_TRUE(saw_syn);
    if (!saw_syn)
    {
        // Old code returns false without a SYN; the thread is already done.
        connector.join();
        EXPECT_EQ(result.load(), 1);
        SocketRelease(static_cast<u32>(c));
        return;
    }
    ParsedIpv6WireFrame syn{};
    EXPECT_TRUE(ParseV6(syn_frame, &syn));
    EXPECT_EQ(syn.src_port, 45001u);
    EXPECT_TRUE(Ipv6AddressEqual(syn.ipv6.src, our_ll));
    InjectTcp6(peer_ll, our_ll, 443, syn.src_port, 0x9000, syn.tcp_seq + 1, kSyn | kAck);
    connector.join();
    EXPECT_EQ(result.load(), 1);
    Ipv6Address name{};
    u16 port = 0;
    SocketGetSockNameV6(static_cast<u32>(c), &name, &port);
    EXPECT_TRUE(Ipv6AddressEqual(name, our_ll));
    EXPECT_EQ(port, 45001u);
    SocketGetPeerNameV6(static_cast<u32>(c), &name, &port);
    EXPECT_TRUE(Ipv6AddressEqual(name, peer_ll));
    EXPECT_EQ(port, 443u);
    SocketRelease(static_cast<u32>(c));
}

// D-BS17: IPv6 wire UDP source address and next-hop MAC.
void TestBs17Ipv6UdpSourceAndMac()
{
    AnnounceRouter();
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(kHostMac);
    const Ipv6Address our_global = DeriveSlaacAddress(kPrefix64, kHostMac);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(kPeerMac);
    const u8 msg[3] = {'v', '6', '!'};
    const i32 s = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(s), Ipv6Address{}, 47000));

    // Off-link global destination: global source, default router's MAC.
    size_t before = FrameCount();
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s), kOffLinkPeer, 9999, msg, sizeof(msg)), 3);
    ParsedIpv6WireFrame p{};
    EXPECT_TRUE(FrameCount() == before + 1 && ParseV6(FrameAt(before), &p));
    if (FrameCount() == before + 1)
    {
        EXPECT_EQ(std::memcmp(FrameAt(before).data(), kRouterMac.octets, 6), 0);
        EXPECT_TRUE(Ipv6AddressEqual(p.ipv6.src, our_global));
    }

    // Link-local neighbour in the NDP cache: link-local source, its MAC.
    EXPECT_TRUE(GlobalNdpUpsertReachable(0u, peer_ll, kPeerMac, 0u));
    before = FrameCount();
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s), peer_ll, 9999, msg, sizeof(msg)), 3);
    EXPECT_TRUE(FrameCount() == before + 1 && ParseV6(FrameAt(before), &p));
    if (FrameCount() == before + 1)
    {
        EXPECT_EQ(std::memcmp(FrameAt(before).data(), kPeerMac.octets, 6), 0);
        EXPECT_TRUE(Ipv6AddressEqual(p.ipv6.src, our_ll));
    }

    // Unknown link-local neighbour: never an ff:ff.. unicast frame.
    const Ipv6Address stranger{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34}};
    before = FrameCount();
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s), stranger, 9999, msg, sizeof(msg)), -113);
    EXPECT_EQ(FrameCount(), before);
    SocketRelease(static_cast<u32>(s));
}

// ---- L12: UDP fragmentation on TX ---------------------------------------

u16 OnesSum(const u8* p, u32 n, u32 seed = 0)
{
    u32 sum = seed;
    for (u32 i = 0; i + 1 < n; i += 2)
        sum += (u32(p[i]) << 8) | p[i + 1];
    if ((n & 1u) != 0)
        sum += u32(p[n - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return u16(sum);
}

std::vector<u8> Pattern(u32 n)
{
    std::vector<u8> v(n);
    for (u32 i = 0; i < n; ++i)
        v[i] = u8((i * 131u + 7u) ^ (i >> 8));
    return v;
}

// Collects frames [from, FrameCount()) as IPv4 fragments of one datagram, checks the IP headers and
// reassembles the UDP datagram (header + payload) by offset. Returns the fragment count.
size_t ReassembleV4(size_t from, std::vector<u8>* udp, u16* ident_out)
{
    const size_t n = FrameCount();
    size_t count = 0;
    u16 ident = 0;
    for (size_t i = from; i < n; ++i, ++count)
    {
        const std::vector<u8> f = FrameAt(i);
        EXPECT_TRUE(f.size() >= 34 && f[12] == 0x08 && f[13] == 0x00 && f[14] == 0x45 && f[23] == 17);
        if (f.size() < 34)
            return 0;
        EXPECT_EQ(OnesSum(f.data() + 14, 20), 0xFFFFu); // valid per-fragment header checksum
        const u16 flags_off = u16((u16(f[20]) << 8) | f[21]);
        EXPECT_EQ(flags_off & 0x4000u, 0u); // DF clear
        const bool more = (flags_off & 0x2000u) != 0;
        const u32 off = u32(flags_off & 0x1FFFu) * 8u;
        EXPECT_EQ(more, i + 1 < n);
        const u16 id = u16((u16(f[18]) << 8) | f[19]);
        if (count == 0)
            ident = id;
        EXPECT_EQ(id, ident);
        const u32 total = (u32(f[16]) << 8) | f[17];
        EXPECT_EQ(u32(f.size()), 14u + total);
        EXPECT_EQ(off, u32(count) * 1480u);
        if (udp->size() < off + (total - 20))
            udp->resize(off + (total - 20));
        std::memcpy(udp->data() + off, f.data() + 34, total - 20);
    }
    *ident_out = ident;
    return count;
}

bool UdpChecksumOk(const u8* src, const u8* dst, u32 addr_len, const std::vector<u8>& udp)
{
    u32 seed = 0;
    for (u32 i = 0; i + 1 < addr_len; i += 2)
    {
        seed += (u32(src[i]) << 8) | src[i + 1];
        seed += (u32(dst[i]) << 8) | dst[i + 1];
    }
    seed += 17u + u32(udp.size());
    return OnesSum(udp.data(), u32(udp.size()), seed) == 0xFFFFu;
}

firewall::Rule DenyUdpEgressPort(u16 port)
{
    firewall::Rule r{};
    r.active = true;
    r.dir = firewall::Direction::Egress;
    r.action = firewall::Action::Deny;
    r.proto = firewall::Proto::Udp;
    r.src = {{0, 0, 0, 0}, 0};
    r.dst = {{0, 0, 0, 0}, 0};
    r.src_port = {0, 0xFFFFu};
    r.dst_port = {port, port};
    return r;
}

void TestL12UdpFragmentTx()
{
    AnnounceRouter();
    const std::vector<u8> big = Pattern(65527);
    const i32 s = Dgram4();

    // IPv4: 4000 bytes -> three fragments 1480 / 1480 / 1048 UDP bytes, same ID, valid checksums.
    size_t before = FrameCount();
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(s), kPeerIp, 7000, big.data(), 4000), 4000);
    EXPECT_EQ(FrameCount(), before + 3);
    std::vector<u8> udp;
    u16 ident = 0;
    EXPECT_EQ(ReassembleV4(before, &udp, &ident), 3u);
    EXPECT_EQ(udp.size(), 4008u);
    if (udp.size() == 4008)
    {
        EXPECT_EQ(std::memcmp(udp.data() + 8, big.data(), 4000), 0);
        EXPECT_EQ((u32(udp[4]) << 8) | udp[5], 4008u);
        EXPECT_EQ((u32(udp[2]) << 8) | udp[3], 7000u);
        EXPECT_TRUE(UdpChecksumOk(kHostIp.octets, kPeerIp.octets, 4, udp));
    }
    // 1473 bytes is the smallest datagram that needs two fragments.
    before = FrameCount();
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(s), kPeerIp, 7000, big.data(), 1473), 1473);
    EXPECT_EQ(FrameCount(), before + 2);

    // IPv4 protocol maximum: 65507 sends, 65508 is -EMSGSIZE and sends nothing.
    before = FrameCount();
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(s), kPeerIp, 7000, big.data(), 65507), 65507);
    EXPECT_EQ(FrameCount(), before + 45);
    before = FrameCount();
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(s), kPeerIp, 7000, big.data(), 65508), -90);
    EXPECT_EQ(FrameCount(), before);
    SocketRelease(static_cast<u32>(s));

    // IPv6: Fragment header (next header 44), offsets 0 / 1448 / 2896, shared 32-bit ID.
    const i32 s6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(s6), Ipv6Address{}, 47100));
    before = FrameCount();
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s6), kOffLinkPeer, 9999, big.data(), 4000), 4000);
    EXPECT_EQ(FrameCount(), before + 3);
    if (FrameCount() == before + 3)
    {
        std::vector<u8> udp6;
        u32 id0 = 0;
        for (size_t i = 0; i < 3; ++i)
        {
            const std::vector<u8> f = FrameAt(before + i);
            EXPECT_TRUE(f.size() >= 62 && f[12] == 0x86 && f[13] == 0xDD && f[20] == 44 && f[54] == 17);
            const u32 off = u32((u16(f[56]) << 8) | f[57]) & 0xFFF8u;
            const bool more = (f[57] & 1u) != 0;
            const u32 id = (u32(f[58]) << 24) | (u32(f[59]) << 16) | (u32(f[60]) << 8) | u32(f[61]);
            if (i == 0)
                id0 = id;
            EXPECT_EQ(id, id0);
            EXPECT_EQ(off, u32(i) * 1448u);
            EXPECT_EQ(more, i < 2);
            const u32 plen = (u32(f[18]) << 8) | f[19];
            EXPECT_EQ(u32(f.size()), 14u + 40u + plen);
            if (udp6.size() < off + (plen - 8))
                udp6.resize(off + (plen - 8));
            std::memcpy(udp6.data() + off, f.data() + 62, plen - 8);
        }
        EXPECT_EQ(udp6.size(), 4008u);
        if (udp6.size() == 4008)
        {
            EXPECT_EQ(std::memcmp(udp6.data() + 8, big.data(), 4000), 0);
            const std::vector<u8> f0 = FrameAt(before);
            EXPECT_TRUE(UdpChecksumOk(f0.data() + 22, f0.data() + 38, 16, udp6));
        }
    }
    before = FrameCount();
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s6), kOffLinkPeer, 9999, big.data(), 65528), -90);
    EXPECT_EQ(FrameCount(), before);
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s6), kOffLinkPeer, 9999, big.data(), 65527), 65527);
    SocketRelease(static_cast<u32>(s6));
}

// A fragmented datagram must not slip past a UDP port rule, and a later fragment's payload bytes must never be
// read as ports.
void TestL12FragmentsCannotBypassPortRules()
{
    const std::vector<u8> big = Pattern(4000);
    const u32 rule = firewall::FwAdd(DenyUdpEgressPort(7001));
    EXPECT_TRUE(rule != firewall::kFwMaxRules);

    // Denied port: the datagram is refused at fragment 0 and nothing reaches the wire.
    const i32 s = Dgram4();
    size_t before = FrameCount();
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(s), kPeerIp, 7001, big.data(), 4000), -101);
    EXPECT_EQ(FrameCount(), before);
    // Allowed port still goes out whole.
    EXPECT_EQ(SocketSendDgram(static_cast<u32>(s), kPeerIp, 7000, big.data(), 4000), 4000);
    EXPECT_EQ(FrameCount(), before + 3);
    SocketRelease(static_cast<u32>(s));

    // A forged non-first fragment (offset 185, MF clear) whose payload bytes look like an allowed port is
    // refused: no admitted first fragment carries its (src, dst, proto, ID).
    std::vector<u8> forged(14 + 20 + 100, 0);
    std::memcpy(forged.data(), kPeerMac.octets, 6);
    std::memcpy(forged.data() + 6, kHostMac.octets, 6);
    forged[12] = 0x08;
    forged[13] = 0x00;
    u8* ip = forged.data() + 14;
    ip[0] = 0x45;
    ip[2] = 0;
    ip[3] = 120;
    ip[4] = 0xAB;
    ip[5] = 0xCD;
    ip[6] = 0x00;
    ip[7] = 185; // offset 185 * 8 = 1480, MF clear
    ip[8] = 64;
    ip[9] = 17;
    PutIp(ip + 12, kHostIp);
    PutIp(ip + 16, kPeerIp);
    ip[20 + 2] = u8(7000 >> 8); // "dst port" bytes = an allowed port
    ip[20 + 3] = u8(7000 & 0xFF);
    before = FrameCount();
    EXPECT_FALSE(DuetosNetIfaceTx(0, forged.data(), forged.size()));
    EXPECT_EQ(FrameCount(), before);
    // Same for a denied-looking port: still refused (never reaches the wire either way).
    ip[20 + 2] = u8(7001 >> 8);
    ip[20 + 3] = u8(7001 & 0xFF);
    EXPECT_FALSE(DuetosNetIfaceTx(0, forged.data(), forged.size()));
    EXPECT_EQ(FrameCount(), before);

    // IPv6: the same denied port is refused for a fragmented datagram and sends zero frames.
    const i32 s6 = Alloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(s6), Ipv6Address{}, 47101));
    before = FrameCount();
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s6), kOffLinkPeer, 7001, big.data(), 4000), -101);
    EXPECT_EQ(FrameCount(), before);
    EXPECT_EQ(SocketSendtoV6(static_cast<u32>(s6), kOffLinkPeer, 7000, big.data(), 4000), 4000);
    EXPECT_EQ(FrameCount(), before + 3);
    SocketRelease(static_cast<u32>(s6));

    firewall::FwRemove(rule);
}

// ---- Stream-socket TCB ownership ---------------------------------------

bool IsSynTo(const std::vector<u8>& f, u16 port)
{
    const Tcp4Seg seg = ParseTcp4(f);
    return seg.ok && seg.dport == port && (seg.flags & (kSyn | kAck)) == kSyn;
}

bool IsSynAckTo(const std::vector<u8>& f, u16 port)
{
    const Tcp4Seg seg = ParseTcp4(f);
    return seg.ok && seg.dport == port && (seg.flags & (kSyn | kAck)) == (kSyn | kAck);
}

bool IsSyn6To(const std::vector<u8>& f, u16 port)
{
    ParsedIpv6WireFrame p{};
    return ParseV6(f, &p) && p.upper_proto == kIpProtoTcp && p.dst_port == port &&
           (p.tcp_flags & (kSyn | kAck)) == kSyn;
}

// IPv4 connect() on a helper thread while the main thread plays the peer.
// A connect that goes out answers its SYN so the thread always finishes.
// Returns {SYN seen, connect result}.
struct ConnectOutcome
{
    bool saw_syn;
    bool connected;
};

ConnectOutcome RunConnect4(i32 idx, Ipv4Address peer, u16 port, std::chrono::milliseconds syn_wait)
{
    const size_t before = FrameCount();
    std::atomic<int> result{-1};
    std::thread connector([&] { result = SocketConnect(static_cast<u32>(idx), peer, port) ? 1 : 0; });
    std::vector<u8> syn_frame;
    const bool saw_syn =
        WaitForFrame(before, [port](const std::vector<u8>& f) { return IsSynTo(f, port); }, &syn_frame, syn_wait);
    if (saw_syn)
    {
        const Tcp4Seg syn = ParseTcp4(syn_frame);
        InjectTcp4(peer, port, syn.sport, 0x7100, syn.seq + 1, kSyn | kAck);
    }
    connector.join();
    return ConnectOutcome{saw_syn, result.load() == 1};
}

ConnectOutcome RunConnect6(i32 idx, const Ipv6Address& peer, u16 port, std::chrono::milliseconds syn_wait)
{
    const size_t before = FrameCount();
    std::atomic<int> result{-1};
    std::thread connector([&] { result = SocketConnectV6(static_cast<u32>(idx), peer, port) ? 1 : 0; });
    std::vector<u8> syn_frame;
    const bool saw_syn =
        WaitForFrame(before, [port](const std::vector<u8>& f) { return IsSyn6To(f, port); }, &syn_frame, syn_wait);
    if (saw_syn)
    {
        ParsedIpv6WireFrame syn{};
        EXPECT_TRUE(ParseV6(syn_frame, &syn));
        InjectTcp6(peer, syn.ipv6.src, port, syn.src_port, 0x9100, syn.tcp_seq + 1, kSyn | kAck);
    }
    connector.join();
    return ConnectOutcome{saw_syn, result.load() == 1};
}

// Stream ownership: a listening or connected socket refuses a further
// connect() / listen(). The old code committed the new TCB over s.tcb
// without tcp::Release, so the first TCB (and its port) leaked for good.
void TestStreamSocketBusyRefusals()
{
    const auto kRefusedWait = std::chrono::milliseconds(300);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(kPeerMac);

    // (a) listen, then connect: refused with no SYN. The listener still
    //     answers SYNs, and once it is closed its port can be listened on.
    const i32 l = Alloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(l), kAnyIp, 46100));
    EXPECT_TRUE(SocketListen(static_cast<u32>(l), 4));
    ConnectOutcome out = RunConnect4(l, kPeerIp, 8080, kRefusedWait);
    EXPECT_FALSE(out.saw_syn);
    EXPECT_FALSE(out.connected);
    EXPECT_TRUE(SocketIsListening(static_cast<u32>(l)));
    size_t before = FrameCount();
    InjectTcp4(kPeerIp, 51100, 46100, 0x4000, 0, kSyn);
    std::vector<u8> frame;
    EXPECT_TRUE(WaitForFrame(before, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51100); }, &frame));
    SocketRelease(static_cast<u32>(l));
    const i32 l2 = Alloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(l2), kAnyIp, 46100));
    EXPECT_TRUE(SocketListen(static_cast<u32>(l2), 4));
    SocketRelease(static_cast<u32>(l2));

    // (b) connect, then connect again or listen: both refused, no SYN, and
    //     the first connection stays up.
    const i32 c = Alloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(c), kAnyIp, 45010));
    out = RunConnect4(c, kPeerIp, 80, std::chrono::milliseconds(5000));
    EXPECT_TRUE(out.saw_syn);
    EXPECT_TRUE(out.connected);
    out = RunConnect4(c, kOtherPeerIp, 81, kRefusedWait);
    EXPECT_FALSE(out.saw_syn);
    EXPECT_FALSE(out.connected);
    EXPECT_FALSE(SocketListen(static_cast<u32>(c), 4));
    EXPECT_TRUE(SocketIsConnected(static_cast<u32>(c)));
    Ipv4Address peer{};
    u16 peer_port = 0;
    SocketGetPeer(static_cast<u32>(c), &peer, &peer_port);
    EXPECT_TRUE(peer.octets[3] == kPeerIp.octets[3] && peer_port == 80);
    SocketRelease(static_cast<u32>(c));

    // (c) pure IPv6: listen, then connect is refused with no SYN, and the
    //     port can be listened on again after close.
    const i32 l6 = Alloc(kSocketDomainInet6, kSocketTypeStream);
    SocketSetIpv6V6Only(static_cast<u32>(l6), true);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(l6), Ipv6Address{}, 46101));
    EXPECT_TRUE(SocketListen(static_cast<u32>(l6), 4));
    out = RunConnect6(l6, peer_ll, 8443, kRefusedWait);
    EXPECT_FALSE(out.saw_syn);
    EXPECT_FALSE(out.connected);
    SocketRelease(static_cast<u32>(l6));
    const i32 l6b = Alloc(kSocketDomainInet6, kSocketTypeStream);
    SocketSetIpv6V6Only(static_cast<u32>(l6b), true);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(l6b), Ipv6Address{}, 46101));
    EXPECT_TRUE(SocketListen(static_cast<u32>(l6b), 4));

    // (d) a second IPv6 listener on a port the first holds: listen() fails
    //     (EADDRINUSE) instead of returning a loopback-only listener.
    const i32 l6c = Alloc(kSocketDomainInet6, kSocketTypeStream);
    SocketSetIpv6V6Only(static_cast<u32>(l6c), true);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(l6c), Ipv6Address{}, 46101));
    EXPECT_FALSE(SocketListen(static_cast<u32>(l6c), 4));
    EXPECT_FALSE(SocketIsListening(static_cast<u32>(l6c)));
    SocketRelease(static_cast<u32>(l6c));
    SocketRelease(static_cast<u32>(l6b));
}

// Socket::tcb6 ownership on a dual-stack `[::]` listener.
void TestDualStackTcb6Ownership()
{
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(kHostMac);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(kPeerMac);

    // (a) TestBs13NativeIpv6Tcp closed its dual-stack listener on 46001.
    //     A new one gets the port back and its IPv6 half accepts: a leaked
    //     old IPv6 TCB would refuse the listen, or keep answering SYNs into
    //     its own backlog where accept() never looks.
    const i32 ds = Alloc(kSocketDomainInet6, kSocketTypeStream);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(ds), Ipv6Address{}, 46001));
    EXPECT_TRUE(SocketListen(static_cast<u32>(ds), 4));
    u32 iss = 0;
    EXPECT_TRUE(Handshake6(peer_ll, our_ll, 51003, 46001, 0x5000, &iss));
    Ipv6Address p{};
    u16 pp = 0;
    const i32 a = SocketAcceptNonblockingV6(static_cast<u32>(ds), &p, &pp);
    EXPECT_TRUE(a >= 0);
    if (a >= 0)
    {
        EXPECT_TRUE(Ipv6AddressEqual(p, peer_ll));
        EXPECT_EQ(pp, 51003u);
        SocketRelease(static_cast<u32>(a));
    }
    SocketRelease(static_cast<u32>(ds));

    // (b) shutdown(SHUT_WR) on a dual-stack listener closes both halves:
    //     neither an IPv6 nor an IPv4 SYN is answered afterwards.
    const i32 ds2 = Alloc(kSocketDomainInet6, kSocketTypeStream);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(ds2), Ipv6Address{}, 46002));
    EXPECT_TRUE(SocketListen(static_cast<u32>(ds2), 4));
    EXPECT_TRUE(SocketShutdown(static_cast<u32>(ds2), 1));
    size_t before = FrameCount();
    InjectTcp6(peer_ll, our_ll, 51004, 46002, 0x6000, 0, kSyn);
    ParsedIpv6WireFrame synack6{};
    EXPECT_FALSE(FindSynAck6(before, 51004, &synack6));
    before = FrameCount();
    InjectTcp4(kPeerIp, 51005, 46002, 0x6100, 0, kSyn);
    std::vector<u8> frame;
    EXPECT_FALSE(WaitForFrame(
        before, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51005); }, &frame, std::chrono::milliseconds(200)));
    SocketRelease(static_cast<u32>(ds2));
}

std::atomic<u32> g_accept_poll_wakes{0};

void CountAcceptPollWake()
{
    g_accept_poll_wakes.fetch_add(1, std::memory_order_relaxed);
}

// Held patch w3u-d2 (H1): NotifyParentAccept invokes the post-unlock TCP
// accept-wake callback (SocketNotifyActivity) so both IPv4 and IPv6 children
// on a dual-stack listener advance SocketPollSequence and wake
// SocketPollWaitQueue / poll callbacks immediately.
void TestDualStackAcceptWake()
{
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(kHostMac);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(kPeerMac);
    SocketRegisterPollWakeCallback(&CountAcceptPollWake);

    const i32 ds = Alloc(kSocketDomainInet6, kSocketTypeStream);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(ds), Ipv6Address{}, 46003));
    EXPECT_TRUE(SocketListen(static_cast<u32>(ds), 4));

    // (a) IPv6 child hitting ESTABLISHED advances SocketPollSequence and fires
    //     the registered poll wake callback.
    const u64 seq0 = SocketPollSequence();
    const u32 wakes0 = g_accept_poll_wakes.load(std::memory_order_relaxed);
    u32 iss6 = 0;
    EXPECT_TRUE(Handshake6(peer_ll, our_ll, 51010, 46003, 0x7000, &iss6));
    EXPECT_TRUE(SocketPollSequence() > seq0);
    EXPECT_TRUE(g_accept_poll_wakes.load(std::memory_order_relaxed) > wakes0);

    Ipv6Address peer6{};
    u16 peer6_port = 0;
    const i32 a6 = SocketAcceptNonblockingV6(static_cast<u32>(ds), &peer6, &peer6_port);
    EXPECT_TRUE(a6 >= 0);
    if (a6 >= 0)
    {
        EXPECT_TRUE(Ipv6AddressEqual(peer6, peer_ll));
        EXPECT_EQ(peer6_port, 51010u);
        SocketRelease(static_cast<u32>(a6));
    }

    // (b) IPv4 child hitting ESTABLISHED on the same dual-stack listener also
    //     advances SocketPollSequence and fires the wake callback.
    const u64 seq1 = SocketPollSequence();
    const u32 wakes1 = g_accept_poll_wakes.load(std::memory_order_relaxed);
    const size_t before4 = FrameCount();
    InjectTcp4(kPeerIp, 51011, 46003, 0x8000, 0, kSyn);
    std::vector<u8> synack4_frame;
    EXPECT_TRUE(WaitForFrame(before4, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51011); }, &synack4_frame));
    const Tcp4Seg synack4 = ParseTcp4(synack4_frame);
    EXPECT_TRUE(synack4.ok);
    InjectTcp4(kPeerIp, 51011, 46003, 0x8001, synack4.seq + 1, kAck);
    EXPECT_TRUE(SocketPollSequence() > seq1);
    EXPECT_TRUE(g_accept_poll_wakes.load(std::memory_order_relaxed) > wakes1);

    Ipv4Address peer4{};
    u16 peer4_port = 0;
    const i32 a4 = SocketAcceptNonblocking(static_cast<u32>(ds), &peer4, &peer4_port);
    EXPECT_TRUE(a4 >= 0);
    if (a4 >= 0)
    {
        EXPECT_EQ(peer4_port, 51011u);
        SocketRelease(static_cast<u32>(a4));
    }

    // (c) Blocking SocketAcceptV6 on a helper thread wakes and accepts an IPv6
    //     child on the dual-stack listener.
    std::atomic<i32> accepted_idx{-1};
    Ipv6Address blocking_peer{};
    u16 blocking_port = 0;
    std::thread accepter([&] { accepted_idx = SocketAcceptV6(static_cast<u32>(ds), &blocking_peer, &blocking_port); });
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    u32 iss6b = 0;
    EXPECT_TRUE(Handshake6(peer_ll, our_ll, 51012, 46003, 0x7200, &iss6b));
    accepter.join();
    EXPECT_TRUE(accepted_idx.load() >= 0);
    if (accepted_idx.load() >= 0)
    {
        EXPECT_TRUE(Ipv6AddressEqual(blocking_peer, peer_ll));
        EXPECT_EQ(blocking_port, 51012u);
        SocketRelease(static_cast<u32>(accepted_idx.load()));
    }

    SocketRelease(static_cast<u32>(ds));
}

// w3s-e6: SocketPollEvents reports kFdWrite independently of kFdClose on a
// half-closed wire-TCP connection (CloseWait) so callers (netd, ws2_32) can
// still write an echo/reply after the peer FINs; local SHUT_WR or peer RST
// drops kFdWrite.
void TestWireTcpHalfCloseReportsFdWriteAndFdClose()
{
    constexpr u8 kFin = 0x01;
    constexpr u8 kRst = 0x04;
    constexpr u32 kFdWrite = 0x02u;
    constexpr u32 kFdClose = 0x20u;

    const i32 srv = Alloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(srv), kAnyIp, 46010));
    EXPECT_TRUE(SocketListen(static_cast<u32>(srv), 4));

    // (a) Half-close (peer FIN -> CloseWait): kFdClose | kFdWrite until SHUT_WR.
    const size_t before1 = FrameCount();
    InjectTcp4(kPeerIp, 51020, 46010, 0x9000, 0, kSyn);
    std::vector<u8> synack1_frame;
    EXPECT_TRUE(WaitForFrame(before1, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51020); }, &synack1_frame));
    const Tcp4Seg synack1 = ParseTcp4(synack1_frame);
    EXPECT_TRUE(synack1.ok);
    InjectTcp4(kPeerIp, 51020, 46010, 0x9001, synack1.seq + 1, kAck);

    Ipv4Address peer{};
    u16 peer_port = 0;
    const i32 c1 = SocketAcceptNonblocking(static_cast<u32>(srv), &peer, &peer_port);
    EXPECT_TRUE(c1 >= 0);
    if (c1 >= 0)
    {
        EXPECT_EQ(SocketPollEvents(static_cast<u32>(c1)), kFdWrite);
        // Peer sends FIN -> TCB enters CloseWait with free TX buffer.
        InjectTcp4(kPeerIp, 51020, 46010, 0x9001, synack1.seq + 1, kFin | kAck);
        EXPECT_EQ(SocketPollEvents(static_cast<u32>(c1)), kFdClose | kFdWrite);
        // The FIN alone: the peer may still read, so the connection is not gone.
        EXPECT_TRUE(SocketPeerClosed(static_cast<u32>(c1)));
        EXPECT_FALSE(SocketConnectionGone(static_cast<u32>(c1)));
        // Local SHUT_WR (how == 1): kFdWrite clears while kFdClose stays.
        EXPECT_TRUE(SocketShutdown(static_cast<u32>(c1), 1));
        EXPECT_EQ(SocketPollEvents(static_cast<u32>(c1)), kFdClose);
        SocketRelease(static_cast<u32>(c1));
    }

    // (b) Peer RST -> TCB Closed: SendFreeBytes() == 0, so kFdClose only.
    const size_t before2 = FrameCount();
    InjectTcp4(kPeerIp, 51021, 46010, 0x9100, 0, kSyn);
    std::vector<u8> synack2_frame;
    EXPECT_TRUE(WaitForFrame(before2, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51021); }, &synack2_frame));
    const Tcp4Seg synack2 = ParseTcp4(synack2_frame);
    EXPECT_TRUE(synack2.ok);
    InjectTcp4(kPeerIp, 51021, 46010, 0x9101, synack2.seq + 1, kAck);

    const i32 c2 = SocketAcceptNonblocking(static_cast<u32>(srv), &peer, &peer_port);
    EXPECT_TRUE(c2 >= 0);
    if (c2 >= 0)
    {
        EXPECT_EQ(SocketPollEvents(static_cast<u32>(c2)), kFdWrite);
        InjectTcp4(kPeerIp, 51021, 46010, 0x9101, synack2.seq + 1, kRst | kAck);
        EXPECT_EQ(SocketPollEvents(static_cast<u32>(c2)), kFdClose);
        EXPECT_TRUE(SocketConnectionGone(static_cast<u32>(c2)));
        SocketRelease(static_cast<u32>(c2));
    }

    // (c) FL-1223-drsh-fin: data sent after the peer's FIN tells a half-close
    //     from a close. A reader acknowledges it; a closed peer resets.
    const size_t before3 = FrameCount();
    InjectTcp4(kPeerIp, 51022, 46010, 0x9200, 0, kSyn);
    std::vector<u8> synack3_frame;
    EXPECT_TRUE(WaitForFrame(before3, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51022); }, &synack3_frame));
    const Tcp4Seg synack3 = ParseTcp4(synack3_frame);
    EXPECT_TRUE(synack3.ok);
    InjectTcp4(kPeerIp, 51022, 46010, 0x9201, synack3.seq + 1, kAck);

    const i32 c3 = SocketAcceptNonblocking(static_cast<u32>(srv), &peer, &peer_port);
    EXPECT_TRUE(c3 >= 0);
    if (c3 >= 0)
    {
        SocketPollState poll{};
        EXPECT_TRUE(SocketPollStateRead(static_cast<u32>(c3), &poll));
        EXPECT_FALSE(poll.peer_finished);
        InjectTcp4(kPeerIp, 51022, 46010, 0x9201, synack3.seq + 1, kFin | kAck);
        EXPECT_TRUE(SocketPollStateRead(static_cast<u32>(c3), &poll));
        EXPECT_TRUE(poll.peer_finished);

        const u8 probe[20] = {};
        EXPECT_EQ(SocketSendStreamNonblocking(static_cast<u32>(c3), probe, sizeof(probe)), 20);
        InjectTcp4(kPeerIp, 51022, 46010, 0x9202, synack3.seq + 21, kAck);
        EXPECT_FALSE(SocketConnectionGone(static_cast<u32>(c3)));

        EXPECT_EQ(SocketSendStreamNonblocking(static_cast<u32>(c3), probe, sizeof(probe)), 20);
        InjectTcp4(kPeerIp, 51022, 46010, 0x9202, synack3.seq + 21, kRst | kAck);
        EXPECT_TRUE(SocketConnectionGone(static_cast<u32>(c3)));
        EXPECT_TRUE(SocketSendStreamNonblocking(static_cast<u32>(c3), probe, sizeof(probe)) < 0);
        SocketRelease(static_cast<u32>(c3));
    }

    SocketRelease(static_cast<u32>(srv));
}

SocketPollState PollState(i32 idx)
{
    SocketPollState state{};
    EXPECT_TRUE(SocketPollStateRead(static_cast<u32>(idx), &state));
    return state;
}

// g-linux-events: the change tokens behind EPOLLET, on the real stack. Each
// arrival changes `in` even while older data is unread; an ACK or an idle
// connection changes nothing.
void TestPollStateTokens()
{
    const i32 udp = Dgram4();
    EXPECT_TRUE(SocketBind(static_cast<u32>(udp), kAnyIp, 46020));
    u64 last = PollState(udp).in;
    for (u32 i = 0; i < 3; ++i)
    {
        InjectUdp4(kPeerIp, 700, kHostIp, 46020, "x");
        EXPECT_NE(PollState(udp).in, last);
        last = PollState(udp).in;
    }
    EXPECT_EQ(PollState(udp).in, last);
    EXPECT_FALSE(PollState(udp).peer_finished);
    SocketRelease(static_cast<u32>(udp));

    const i32 srv = Alloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(srv), kAnyIp, 46021));
    EXPECT_TRUE(SocketListen(static_cast<u32>(srv), 4));
    const u64 no_caller = PollState(srv).in;
    const size_t before = FrameCount();
    InjectTcp4(kPeerIp, 51030, 46021, 0x9000, 0, kSyn);
    std::vector<u8> frame;
    EXPECT_TRUE(WaitForFrame(before, [](const std::vector<u8>& f) { return IsSynAckTo(f, 51030); }, &frame));
    const u32 ack = ParseTcp4(frame).seq + 1;
    EXPECT_EQ(PollState(srv).in, no_caller);
    InjectTcp4(kPeerIp, 51030, 46021, 0x9001, ack, kAck);
    EXPECT_NE(PollState(srv).in, no_caller);

    const i32 c = SocketAcceptNonblocking(static_cast<u32>(srv), nullptr, nullptr);
    EXPECT_TRUE(c >= 0);
    if (c >= 0)
    {
        const u32 conn = static_cast<u32>(c);
        const SocketPollState idle = PollState(c);
        InjectTcp4(kPeerIp, 51030, 46021, 0x9001, ack, kAck);
        EXPECT_EQ(PollState(c).in, idle.in);
        EXPECT_EQ(PollState(c).out, idle.out);
        InjectTcp4(kPeerIp, 51030, 46021, 0x9001, ack, kAck | kPsh, "abc");
        const SocketPollState first = PollState(c);
        EXPECT_NE(first.in, idle.in);
        EXPECT_EQ(first.out, idle.out);
        InjectTcp4(kPeerIp, 51030, 46021, 0x9004, ack, kAck | kPsh, "de");
        EXPECT_NE(PollState(c).in, first.in);
        const u8 reply[2] = {'o', 'k'};
        EXPECT_EQ(SocketSendStreamNonblocking(conn, reply, 2), 2);
        EXPECT_NE(PollState(c).out, idle.out);
        // The peer is done, its last bytes are not read yet.
        EXPECT_FALSE(PollState(c).peer_finished);
        InjectTcp4(kPeerIp, 51030, 46021, 0x9006, ack, 0x01 | kAck);
        EXPECT_TRUE(PollState(c).peer_finished);
        EXPECT_FALSE(SocketPeerClosed(conn));
        SocketRelease(conn);
    }
    SocketRelease(static_cast<u32>(srv));
}

} // namespace

int main()
{
    NetStackInit("net.static=10.0.0.5/24 net.static-iface=0");
    firewall::FwInit();
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);
    firewall::ConntrackReset();
    GlobalNdpReset();
    GlobalSlaacReset();
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, kAnyIp, RecordTx, nullptr, &g_binding));
    ArpInsert(0, kPeerIp, kPeerMac);
    ArpInsert(0, kOtherPeerIp, MacAddress{{0x52, 0x54, 0x00, 0x12, 0x34, 0x21}});

    TestBs15UdpDestinationIsOurs();
    TestBs16ConnectedUdpFiltersPeer();
    TestBs19OversizedDatagramEmsgsize();
    TestBs14ConnectUsesBoundPort();
    TestBs13NativeIpv6Tcp();
    TestBs13Bs14Ipv6Connect();
    TestBs17Ipv6UdpSourceAndMac();
    TestL12UdpFragmentTx();
    TestL12FragmentsCannotBypassPortRules();
    TestDualStackTcb6Ownership();
    TestDualStackAcceptWake();
    TestWireTcpHalfCloseReportsFdWriteAndFdClose();
    TestStreamSocketBusyRefusals();
    TestPollStateTokens();
    return ::duetos_host_test::finish_main("net_socket_w3u_d2");
}
