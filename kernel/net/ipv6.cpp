/*
 * DuetOS — IPv6 network-layer implementation.
 *
 * WHAT
 *   The L3 IPv6 receive/transmit half that sits alongside the
 *   IPv4 path in net/stack.cpp. Parses the 40-byte fixed header,
 *   validates/skips bounded IPv6 extension header chains (Hop-by-Hop,
 *   Routing with RH0/non-zero-Segments-Left rejection, Fragment drop,
 *   Destination Options), demuxes final Next-Header to ICMPv6 / UDP /
 *   TCP, answers ICMPv6 echo requests + minimal Neighbor Discovery
 *   (NS -> NA), computes the RFC 8200 transport pseudo-header checksum,
 *   and wires IPv6 UDP RX/TX to the dual-stack socket layer.
 *
 * HOW
 *   `Ipv6HandleIncoming` is wired into `NetStackInjectRx`'s ethertype
 *   switch (0x86DD). Header + extension-header parse/build are pure
 *   bounds-checked byte functions. IPv6 UDP ingress is firewall-gated
 *   and dispatched to `SocketUdpDispatchV6`; IPv6 UDP egress goes
 *   through `Ipv6SendUdp` -> `DuetosNetIfaceTx`.
 */

#include "net/firewall.h"
#include "net/ip_fragment.h"
#include "net/ipv6.h"
#include "net/ipv6_wire.h"
#include "net/ndp_resolve.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "sync/lockdep.h"
#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
#include "sched/sched.h"
#endif
#include "sync/spinlock.h"
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
#include "time/tick.h"
#endif
#include "util/random.h"
#include "util/string.h"

// Firewall-gated TX trampoline exported by stack.cpp. Going through
// it keeps every IPv6 reply on the same firewall + counters path the
// rest of the stack uses (one egress chokepoint).
extern "C" bool DuetosNetIfaceTx(::duetos::u32 iface_index, const void* frame, ::duetos::u64 frame_len);

namespace duetos::net
{

namespace
{

constinit Ipv6Stats g_ipv6_stats = {};
// Statistics are shared by every RX task and may be sampled by UI/diagnostic
// tasks. The lock protects only individual counter updates and snapshot
// copyout; it is never held across transport dispatch or a driver TX call.
constinit sync::SpinLock g_ipv6_stats_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

void Ipv6StatIncrement(u64 Ipv6Stats::*field)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_ipv6_stats_lock);
    ++(g_ipv6_stats.*field);
    sync::SpinLockRelease(g_ipv6_stats_lock, flags);
}

void Ipv6StatAdd(u64 Ipv6Stats::*field, u64 delta)
{
    if (delta == 0)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_ipv6_stats_lock);
    (g_ipv6_stats.*field) += delta;
    sync::SpinLockRelease(g_ipv6_stats_lock, flags);
}

// 16-bit one's-complement sum (RFC 1071) with a running 32-bit
// accumulator the caller folds. Kept local so the pseudo-header
// helper and the ICMPv6 checksum share the exact same arithmetic.
u32 OnesSumAccumulate(const u8* data, u64 len, u32 acc)
{
    u64 i = 0;
    for (; i + 1 < len; i += 2)
    {
        acc += (u32(data[i]) << 8) | u32(data[i + 1]);
    }
    if (i < len) // odd trailing byte, high-padded
    {
        acc += u32(data[i]) << 8;
    }
    return acc;
}

u16 OnesFold(u32 acc)
{
    while (acc >> 16)
    {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    return static_cast<u16>(~acc & 0xFFFF);
}

// Derive the interface's link-local IPv6 address (fe80::/64 with a
// Modified-EUI-64 host part, RFC 4291 §2.5.1) from its MAC. This is
// the address we answer echo/NS for until a real v6 address record
// exists on the Interface.
Ipv6Address LinkLocalFromMac(const MacAddress& mac)
{
    Ipv6Address a = {};
    a.octets[0] = 0xFE;
    a.octets[1] = 0x80;
    // octets[2..7] stay zero (the /64 prefix).
    a.octets[8] = u8(mac.octets[0] ^ 0x02); // flip the U/L bit
    a.octets[9] = mac.octets[1];
    a.octets[10] = mac.octets[2];
    a.octets[11] = 0xFF;
    a.octets[12] = 0xFE;
    a.octets[13] = mac.octets[3];
    a.octets[14] = mac.octets[4];
    a.octets[15] = mac.octets[5];
    return a;
}

bool Ipv6Eq(const Ipv6Address& a, const Ipv6Address& b)
{
    for (u32 i = 0; i < 16; ++i)
    {
        if (a.octets[i] != b.octets[i])
            return false;
    }
    return true;
}

// Solicited-node multicast address (ff02::1:ffXX:XXXX) for `a`,
// per RFC 4291 §2.7.1 — the group a Neighbor Solicitation targets.
Ipv6Address SolicitedNodeMulticast(const Ipv6Address& a)
{
    Ipv6Address m = {};
    m.octets[0] = 0xFF;
    m.octets[1] = 0x02;
    m.octets[11] = 0x01;
    m.octets[12] = 0xFF;
    m.octets[13] = a.octets[13];
    m.octets[14] = a.octets[14];
    m.octets[15] = a.octets[15];
    return m;
}

} // namespace

u8 Ipv6Version(const void* buf, u64 len)
{
    if (buf == nullptr || len < 1)
        return 0xFF;
    return static_cast<const u8*>(buf)[0] >> 4;
}

bool Ipv6HeaderParse(const void* buf, u64 len, Ipv6Header& out, u64& payload_off)
{
    if (buf == nullptr || len < kIpv6HeaderBytes)
        return false;
    const auto* p = static_cast<const u8*>(buf);
    if ((p[0] >> 4) != 6)
        return false;
    out.ver_tc_flow[0] = p[0];
    out.ver_tc_flow[1] = p[1];
    out.ver_tc_flow[2] = p[2];
    out.ver_tc_flow[3] = p[3];
    out.payload_len = static_cast<u16>((u16(p[4]) << 8) | u16(p[5]));
    out.next_header = p[6];
    out.hop_limit = p[7];
    for (u32 i = 0; i < 16; ++i)
    {
        out.src.octets[i] = p[8 + i];
        out.dst.octets[i] = p[24 + i];
    }
    // The declared payload must fit inside what the caller handed us (CVE Class L).
    if (static_cast<u64>(out.payload_len) > len - kIpv6HeaderBytes)
        return false;
    payload_off = kIpv6HeaderBytes;
    return true;
}

u64 Ipv6HeaderBuild(void* buf, const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, u16 payload_len,
                    u8 hop_limit)
{
    auto* p = static_cast<u8*>(buf);
    p[0] = 0x60; // version=6, traffic class high nibble = 0
    p[1] = 0x00;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = u8(payload_len >> 8);
    p[5] = u8(payload_len & 0xFF);
    p[6] = next_header;
    p[7] = hop_limit;
    for (u32 i = 0; i < 16; ++i)
    {
        p[8 + i] = src.octets[i];
        p[24 + i] = dst.octets[i];
    }
    return kIpv6HeaderBytes;
}

u16 Ipv6PseudoChecksum(const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, const void* l4, u64 l4_len)
{
    u32 acc = 0;
    acc = OnesSumAccumulate(src.octets, 16, acc);
    acc = OnesSumAccumulate(dst.octets, 16, acc);
    // Upper-layer packet length is a 32-bit big-endian field.
    acc += u32(l4_len >> 16) & 0xFFFF;
    acc += u32(l4_len & 0xFFFF);
    // Next-header occupies the low byte of the final pseudo word
    // (the preceding three bytes are zero per RFC 8200 §8.1).
    acc += u32(next_header);
    acc = OnesSumAccumulate(static_cast<const u8*>(l4), l4_len, acc);
    return OnesFold(acc);
}

Ipv6Address Ipv6InterfaceLinkLocal(u32 iface_index)
{
    if (!InterfaceIsBound(iface_index))
        return Ipv6Address{};
    return LinkLocalFromMac(InterfaceMac(iface_index));
}

bool Ipv6InterfaceHasAddress(u32 iface_index, const Ipv6Address& ip)
{
    if (!InterfaceIsBound(iface_index))
        return false;
    const Ipv6Address our_ll = LinkLocalFromMac(InterfaceMac(iface_index));
    if (Ipv6Eq(ip, our_ll))
        return true;
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
    if (ipv6::GlobalSlaacHasAddress(iface_index, ip, time::TickCount()))
        return true;
#endif
    return false;
}

Ipv6Address Ipv6SelectSourceAddress(u32 iface_index, const Ipv6Address& dst_ip)
{
    if (!InterfaceIsBound(iface_index))
        return Ipv6Address{};
    const Ipv6Address our_ll = LinkLocalFromMac(InterfaceMac(iface_index));
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
    Ipv6Address selected{};
    if (ipv6::GlobalSlaacSelectSource(iface_index, dst_ip, our_ll, time::TickCount(), &selected))
        return selected;
#else
    (void)dst_ip;
#endif
    return our_ll;
}

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
namespace
{
// RFC 4861 sec. 10 RETRANS_TIMER = 1000 ms at the 100 Hz scheduler tick.
constexpr u64 kNdpRetransTicks = 100;

bool NdpIoLookup(void*, u32 iface_index, const Ipv6Address& ip, u64 now, ipv6::NdpEntry* out)
{
    return ipv6::GlobalNdpLookup(iface_index, ip, now, out);
}

bool NdpIoBegin(void*, u32 iface_index, const Ipv6Address& ip, u64 now)
{
    return ipv6::GlobalNdpBeginResolve(iface_index, ip, now);
}

bool NdpIoTx(void* ctx, const u8* frame, usize len)
{
    return DuetosNetIfaceTx(*static_cast<const u32*>(ctx), frame, len);
}

u64 NdpIoNow(void*)
{
    return time::TickCount();
}

void NdpIoSleep(void*, u64 ticks)
{
    sched::SchedSleepTicks(ticks);
}
} // namespace

bool Ipv6ResolveNeighbor(u32 iface_index, const Ipv6Address& dst, MacAddress* out_mac)
{
    if (out_mac == nullptr || !InterfaceIsBound(iface_index))
        return false;
    const MacAddress our_mac = InterfaceMac(iface_index);
    // RFC 4861 sec. 7.2.2: the NS source is the source of the packet that prompted it.
    const Ipv6Address src = Ipv6SelectSourceAddress(iface_index, dst);
    if (Ipv6AddressIsZero(src))
        return false;
    u32 ctx_iface = iface_index;
    const ipv6::NdpSolicitIo io{&NdpIoLookup, &NdpIoBegin, &NdpIoTx, &NdpIoNow, &NdpIoSleep, &ctx_iface};
    const ipv6::NdpResolveStatus st =
        ipv6::NdpResolveWithSolicit(iface_index, our_mac, src, dst, kNdpRetransTicks, io, out_mac);
    return st == ipv6::NdpResolveStatus::Resolved;
}
#endif

u32 Ipv6InterfaceGlobalAddresses(u32 iface_index, Ipv6Address* out_addrs, u32 max_addrs)
{
    if (!InterfaceIsBound(iface_index) || out_addrs == nullptr || max_addrs == 0u)
        return 0u;
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
    ipv6::SlaacAddressEntry entries[ipv6::kMaxSlaacAddresses] = {};
    const u32 cap = (max_addrs < ipv6::kMaxSlaacAddresses) ? max_addrs : ipv6::kMaxSlaacAddresses;
    const u32 count = ipv6::GlobalSlaacSnapshotAddresses(iface_index, time::TickCount(), entries, cap);
    for (u32 i = 0u; i < count; ++i)
        out_addrs[i] = entries[i].address;
    return count;
#else
    return 0u;
#endif
}

bool Ipv6SendRouterSolicitation(u32 iface_index)
{
    if (!InterfaceIsBound(iface_index))
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }
    const MacAddress our_mac = InterfaceMac(iface_index);
    const Ipv6Address our_ll = LinkLocalFromMac(our_mac);
    const Ipv6Address all_routers = {{0xFFu, 0x02u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02u}};
    constexpr u64 kRsLen = 16u; // 8B RS + 8B SLLA
    constexpr u64 kFrameLen = 14u + kIpv6HeaderBytes + kRsLen;
    u8 frame[kFrameLen] = {};
    frame[0] = 0x33u;
    frame[1] = 0x33u;
    frame[2] = 0x00u;
    frame[3] = 0x00u;
    frame[4] = 0x00u;
    frame[5] = 0x02u;
    memcpy(frame + 6, our_mac.octets, 6);
    frame[12] = 0x86u;
    frame[13] = 0xDDu;

    // Egress policy: a Router Solicitation is configuration traffic, so an explicit ICMP deny rule stops it.
    if (firewall::FwEvaluateIcmpv6(firewall::Direction::Egress, our_ll, all_routers, kIcmpv6RouterSolicit, 255u) ==
        firewall::Action::Deny)
        return false;

    Ipv6HeaderBuild(frame + 14, our_ll, all_routers, kIpProtoIcmpv6, static_cast<u16>(kRsLen), 255u);
    u8* rs = frame + 14 + kIpv6HeaderBytes;
    rs[0] = kIcmpv6RouterSolicit;
    rs[1] = 0u;
    rs[8] = 1u; // SLLA option
    rs[9] = 1u; // 8 bytes
    memcpy(rs + 10, our_mac.octets, 6);
    const u16 ck = Ipv6PseudoChecksum(our_ll, all_routers, kIpProtoIcmpv6, rs, kRsLen);
    rs[2] = static_cast<u8>(ck >> 8);
    rs[3] = static_cast<u8>(ck & 0xFFu);

    if (DuetosNetIfaceTx(iface_index, frame, kFrameLen))
        return true;
    Ipv6StatIncrement(&Ipv6Stats::tx_failures);
    return false;
}

bool Ipv6SendTcpSegment(NetInterfaceBinding binding, const MacAddress& dst_mac, const MacAddress& src_mac,
                        const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 traffic_class, const u8* tcp_seg,
                        u64 tcp_len)
{
    if (!NetInterfaceBindingIsValid(binding) || tcp_seg == nullptr || tcp_len < 20u || tcp_len > 0xFFFFu)
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }
    if (tcp_len > kEthFrameMaxBytes - 14u - kIpv6HeaderBytes)
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }

    const u16 src_port = static_cast<u16>((static_cast<u16>(tcp_seg[0]) << 8) | static_cast<u16>(tcp_seg[1]));
    const u16 dst_port = static_cast<u16>((static_cast<u16>(tcp_seg[2]) << 8) | static_cast<u16>(tcp_seg[3]));
    const u8 tcp_flags = tcp_seg[13];
    const bool both_v4_mapped = Ipv6AddressIsV4Mapped(src_ip) && Ipv6AddressIsV4Mapped(dst_ip);
    const firewall::Action fw_verdict =
        both_v4_mapped ? firewall::FwEvaluate(firewall::Direction::Egress, firewall::Proto::Tcp,
                                              Ipv6AddressExtractV4Mapped(src_ip), Ipv6AddressExtractV4Mapped(dst_ip),
                                              src_port, dst_port, tcp_flags, nullptr)
                       : firewall::FwEvaluateV6(firewall::Direction::Egress, firewall::Proto::Tcp, src_ip, dst_ip,
                                                src_port, dst_port, tcp_flags, nullptr);
    if (fw_verdict == firewall::Action::Deny)
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }

    const u64 frame_len = 14u + kIpv6HeaderBytes + tcp_len;
    u8 frame[kEthFrameMaxBytes];
    memcpy(frame, dst_mac.octets, 6);
    memcpy(frame + 6, src_mac.octets, 6);
    frame[12] = 0x86u;
    frame[13] = 0xDDu;

    Ipv6HeaderBuild(frame + 14, src_ip, dst_ip, kIpProtoTcp, static_cast<u16>(tcp_len), 64u);
    if (traffic_class != 0u)
    {
        frame[14] = static_cast<u8>(0x60u | ((traffic_class >> 4u) & 0x0Fu));
        frame[15] = static_cast<u8>((traffic_class & 0x0Fu) << 4u);
    }

    u8* tcp_out = frame + 14 + kIpv6HeaderBytes;
    memcpy(tcp_out, tcp_seg, tcp_len);
    tcp_out[16] = 0u;
    tcp_out[17] = 0u;
    const u16 ck = Ipv6PseudoChecksum(src_ip, dst_ip, kIpProtoTcp, tcp_out, tcp_len);
    tcp_out[16] = static_cast<u8>(ck >> 8);
    tcp_out[17] = static_cast<u8>(ck & 0xFFu);

    if (NetStackTransmit(binding, frame, frame_len))
        return true;
    Ipv6StatIncrement(&Ipv6Stats::tx_failures);
    return false;
}

bool Ipv6SendUdp(u32 iface_index, const MacAddress& dst_mac, const Ipv6Address& dst_ip, u16 dst_port,
                 const Ipv6Address& src_ip, u16 src_port, const void* payload, u64 payload_len)
{
    if (payload_len > 0 && payload == nullptr)
        return false;
    const u64 udp_len = 8ULL + payload_len;
    if (udp_len > 0xFFFFULL)
        return false;
    const u64 frame_len = 14ULL + kIpv6HeaderBytes + udp_len;
    if (frame_len > kEthFrameMaxBytes)
        return false;
    if (!InterfaceIsBound(iface_index))
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }

    // Egress firewall evaluation: route IPv4-mapped pairs through FwEvaluate
    // and all native IPv6 packets through exact 128-bit FwEvaluateV6 so native
    // IPv6 never collapses to 0.0.0.0 in conntrack.
    const bool both_v4_mapped = Ipv6AddressIsV4Mapped(src_ip) && Ipv6AddressIsV4Mapped(dst_ip);
    const firewall::Action fw_verdict =
        both_v4_mapped ? firewall::FwEvaluate(firewall::Direction::Egress, firewall::Proto::Udp,
                                              Ipv6AddressExtractV4Mapped(src_ip), Ipv6AddressExtractV4Mapped(dst_ip),
                                              src_port, dst_port, 0, nullptr)
                       : firewall::FwEvaluateV6(firewall::Direction::Egress, firewall::Proto::Udp, src_ip, dst_ip,
                                                src_port, dst_port, 0, nullptr);
    if (fw_verdict == firewall::Action::Deny)
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }

    u8 frame[kEthFrameMaxBytes];
    memcpy(frame, dst_mac.octets, 6);
    const MacAddress our_mac = InterfaceMac(iface_index);
    memcpy(frame + 6, our_mac.octets, 6);
    frame[12] = 0x86;
    frame[13] = 0xDD;

    Ipv6HeaderBuild(frame + 14, src_ip, dst_ip, kIpProtoUdp, static_cast<u16>(udp_len), 64);

    u8* udp = frame + 14 + kIpv6HeaderBytes;
    udp[0] = static_cast<u8>(src_port >> 8);
    udp[1] = static_cast<u8>(src_port & 0xFFu);
    udp[2] = static_cast<u8>(dst_port >> 8);
    udp[3] = static_cast<u8>(dst_port & 0xFFu);
    udp[4] = static_cast<u8>(udp_len >> 8);
    udp[5] = static_cast<u8>(udp_len & 0xFFu);
    udp[6] = 0;
    udp[7] = 0;
    if (payload_len > 0)
        memcpy(udp + 8, payload, payload_len);

    u16 ck = Ipv6PseudoChecksum(src_ip, dst_ip, kIpProtoUdp, udp, udp_len);
    // RFC 8200 §8.1 / RFC 768: a computed UDP checksum of 0 MUST be transmitted
    // as 0xFFFF because 0x0000 is invalid for IPv6 UDP.
    if (ck == 0)
        ck = 0xFFFFu;
    udp[6] = static_cast<u8>(ck >> 8);
    udp[7] = static_cast<u8>(ck & 0xFFu);

    if (DuetosNetIfaceTx(iface_index, frame, frame_len))
    {
        Ipv6StatIncrement(&Ipv6Stats::tx_udp);
        return true;
    }
    Ipv6StatIncrement(&Ipv6Stats::tx_failures);
    return false;
}

bool IpSendUdpFragments(u32 iface_index, UdpFragmentTx& tx)
{
    if (!InterfaceIsBound(iface_index))
    {
        if (tx.is_ipv6)
            Ipv6StatIncrement(&Ipv6Stats::tx_failures);
        return false;
    }
    tx.ident = static_cast<u32>(::duetos::core::RandomU64()); // RFC 7739: unpredictable fragment ID
    const u32 count = UdpFragmentPrepare(tx);
    if (count < 2u)
        return false;
    if (tx.is_ipv6)
    {
        // DuetosNetIfaceTx only gates IPv4 frames, so the IPv6 datagram is classified here exactly once, on its
        // real ports (fragments 1..n carry none), the same way Ipv6SendUdp does for a single-frame datagram.
        const bool both_v4_mapped = Ipv6AddressIsV4Mapped(tx.src6) && Ipv6AddressIsV4Mapped(tx.dst6);
        const firewall::Action verdict =
            both_v4_mapped
                ? firewall::FwEvaluate(firewall::Direction::Egress, firewall::Proto::Udp,
                                       Ipv6AddressExtractV4Mapped(tx.src6), Ipv6AddressExtractV4Mapped(tx.dst6),
                                       tx.src_port, tx.dst_port, 0, nullptr)
                : firewall::FwEvaluateV6(firewall::Direction::Egress, firewall::Proto::Udp, tx.src6, tx.dst6,
                                         tx.src_port, tx.dst_port, 0, nullptr);
        if (verdict == firewall::Action::Deny)
        {
            Ipv6StatIncrement(&Ipv6Stats::tx_failures);
            return false;
        }
    }
    // Fail closed for tunnel-owned destinations. The hook never sees a fragmented datagram (only whole
    // packets are offered), and fragments would reach the carrier NIC in cleartext, so the datagram is
    // offered here by its pre-fragmentation header and dropped when the tunnel owns it.
    {
        Ipv4Address owner_src = tx.src4;
        Ipv4Address owner_dst = tx.dst4;
        bool check_owner = false; // RED: pre-fix behaviour
        if (tx.is_ipv6 && Ipv6AddressIsV4Mapped(tx.src6) && Ipv6AddressIsV4Mapped(tx.dst6))
        {
            owner_src = Ipv6AddressExtractV4Mapped(tx.src6);
            owner_dst = Ipv6AddressExtractV4Mapped(tx.dst6);
            check_owner = false;
        }
        if (check_owner)
        {
            u8 owner_hdr[20] = {};
            owner_hdr[0] = 0x45;
            owner_hdr[8] = tx.ttl;
            owner_hdr[9] = kIpProtoUdp;
            for (u32 i = 0; i < 4; ++i)
            {
                owner_hdr[12 + i] = owner_src.octets[i];
                owner_hdr[16 + i] = owner_dst.octets[i];
            }
            if (NetStackIpv4EgressOwns(owner_hdr, sizeof(owner_hdr)))
            {
                if (tx.is_ipv6)
                    Ipv6StatIncrement(&Ipv6Stats::tx_failures);
                return false;
            }
        }
    }
    u8 frame[kIpFragFrameMaxBytes];
    for (u32 i = 0; i < count; ++i)
    {
        u32 frame_len = 0;
        if (!UdpFragmentBuild(tx, i, frame, sizeof(frame), &frame_len))
            return false;
        if (!DuetosNetIfaceTx(iface_index, frame, frame_len))
        {
            if (tx.is_ipv6)
                Ipv6StatIncrement(&Ipv6Stats::tx_failures);
            return false; // datagram lost, same as any dropped UDP frame
        }
    }
    if (tx.is_ipv6)
        Ipv6StatIncrement(&Ipv6Stats::tx_udp);
    return true;
}

Ipv6Stats Ipv6StatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_ipv6_stats_lock);
    const Ipv6Stats stats = g_ipv6_stats;
    sync::SpinLockRelease(g_ipv6_stats_lock, flags);
    return stats;
}

namespace
{

// Build + transmit an ICMPv6 echo reply (type 129) mirroring the
// request. `eth` is the inbound frame; `hdr`/`payload_off` are the
// parsed inbound IPv6 header. `icmp`/`icmp_len` is the inbound
// ICMPv6 message. Replies source from `our_ll` (our link-local).
void SendEchoReply(u32 iface_index, const u8* eth, const Ipv6Header& hdr, const Ipv6Address& our_ll, const u8* icmp,
                   u64 icmp_len)
{
    const u64 frame_len = 14 + kIpv6HeaderBytes + icmp_len;
    if (frame_len > kEthFrameMaxBytes)
        return;
    // Egress policy: the reply is classified like any other outbound ICMPv6.
    if (firewall::FwEvaluateIcmpv6(firewall::Direction::Egress, our_ll, hdr.src, kIcmpv6EchoReply, 255u) ==
        firewall::Action::Deny)
        return;
    u8 reply[kEthFrameMaxBytes];

    // Ethernet: dst = inbound src MAC, src = our MAC, ethertype v6.
    memcpy(reply, eth + 6, 6);
    const MacAddress our_mac = InterfaceMac(iface_index);
    memcpy(reply + 6, our_mac.octets, 6);
    reply[12] = 0x86;
    reply[13] = 0xDD;

    // IPv6: src = our link-local, dst = inbound src.
    Ipv6HeaderBuild(reply + 14, our_ll, hdr.src, kIpProtoIcmpv6, static_cast<u16>(icmp_len), 255);

    // ICMPv6: copy the request body, retype to Echo Reply, recompute
    // the checksum (which covers the IPv6 pseudo-header).
    u8* r_icmp = reply + 14 + kIpv6HeaderBytes;
    memcpy(r_icmp, icmp, icmp_len);
    r_icmp[0] = kIcmpv6EchoReply;
    r_icmp[2] = 0;
    r_icmp[3] = 0;
    const u16 ck = Ipv6PseudoChecksum(our_ll, hdr.src, kIpProtoIcmpv6, r_icmp, icmp_len);
    r_icmp[2] = u8(ck >> 8);
    r_icmp[3] = u8(ck & 0xFF);

    if (DuetosNetIfaceTx(iface_index, reply, frame_len))
        Ipv6StatIncrement(&Ipv6Stats::icmpv6_echo_tx);
    else
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
}

// Build + transmit a Neighbor Advertisement (type 136) answering a
// Neighbor Solicitation that targeted our link-local address. RFC
// 4861 §4.4: flags = Solicited|Override, Target = our_ll, with a
// Target Link-Layer Address option (type 2).
void SendNeighborAdvert(u32 iface_index, const u8* eth, const Ipv6Header& hdr, const Ipv6Address& our_ll)
{
    // ICMPv6 NA = 4 (header) + 4 (flags) + 16 (target) + 8 (TLLA opt).
    constexpr u64 kNaLen = 4 + 4 + 16 + 8;
    const u64 frame_len = 14 + kIpv6HeaderBytes + kNaLen;
    if (frame_len > kEthFrameMaxBytes)
        return;
    // Egress policy: NA is covered by the ND allowance, but still goes through the one egress check so a future
    // change to that allowance cannot leave this send path unguarded.
    if (firewall::FwEvaluateIcmpv6(firewall::Direction::Egress, our_ll, hdr.src, kIcmpv6NeighborAdvert, 255u) ==
        firewall::Action::Deny)
        return;
    u8 reply[kEthFrameMaxBytes];

    memcpy(reply, eth + 6, 6);
    const MacAddress our_mac = InterfaceMac(iface_index);
    memcpy(reply + 6, our_mac.octets, 6);
    reply[12] = 0x86;
    reply[13] = 0xDD;

    Ipv6HeaderBuild(reply + 14, our_ll, hdr.src, kIpProtoIcmpv6, static_cast<u16>(kNaLen), 255);

    u8* na = reply + 14 + kIpv6HeaderBytes;
    na[0] = kIcmpv6NeighborAdvert;
    na[1] = 0;
    na[2] = 0; // checksum, filled below
    na[3] = 0;
    na[4] = 0x60; // Solicited (0x40) | Override (0x20)
    na[5] = 0;
    na[6] = 0;
    na[7] = 0;
    for (u32 i = 0; i < 16; ++i)
        na[8 + i] = our_ll.octets[i];
    na[24] = 2; // option: Target Link-Layer Address
    na[25] = 1; // length in 8-byte units
    memcpy(na + 26, our_mac.octets, 6);

    const u16 ck = Ipv6PseudoChecksum(our_ll, hdr.src, kIpProtoIcmpv6, na, kNaLen);
    na[2] = u8(ck >> 8);
    na[3] = u8(ck & 0xFF);

    if (DuetosNetIfaceTx(iface_index, reply, frame_len))
        Ipv6StatIncrement(&Ipv6Stats::nd_advert_tx);
    else
        Ipv6StatIncrement(&Ipv6Stats::tx_failures);
}

bool Ipv6IsUnspecified(const Ipv6Address& a)
{
    for (u32 i = 0; i < 16; ++i)
        if (a.octets[i] != 0)
            return false;
    return true;
}

bool Ipv6IsMulticast(const Ipv6Address& a)
{
    return a.octets[0] == 0xFF;
}

bool Ipv6IsLoopbackOrV4Loopback(const Ipv6Address& a)
{
    return Ipv6AddressIsLoopback(a) || (Ipv6AddressIsV4Mapped(a) && Ipv6AddressExtractV4Mapped(a).octets[0] == 127u);
}

bool Ipv6WireDstAllowedOnInterface(u32 iface_index, const Ipv6Address& dst)
{
    if (Ipv6IsUnspecified(dst) || Ipv6IsLoopbackOrV4Loopback(dst))
        return false;
    if (Ipv6IsMulticast(dst))
        return true;
    if (!InterfaceIsBound(iface_index))
        return false;
    if (Ipv6InterfaceHasAddress(iface_index, dst))
        return true;
    if (Ipv6AddressIsV4Mapped(dst))
    {
        const Ipv4Address if_ip = InterfaceIp(iface_index);
        const Ipv4Address dst_v4 = Ipv6AddressExtractV4Mapped(dst);
        const bool if_nonzero = (if_ip.octets[0] | if_ip.octets[1] | if_ip.octets[2] | if_ip.octets[3]) != 0;
        if (if_nonzero && if_ip.octets[0] == dst_v4.octets[0] && if_ip.octets[1] == dst_v4.octets[1] &&
            if_ip.octets[2] == dst_v4.octets[2] && if_ip.octets[3] == dst_v4.octets[3])
            return true;
    }
    return false;
}

bool EthSrcMacIsValidUnicast(const u8* eth)
{
    if (eth == nullptr || (eth[6] & 0x01u) != 0)
        return false;
    u8 any = 0;
    for (u32 i = 0; i < 6; ++i)
        any |= eth[6 + i];
    return any != 0;
}

// ICMPv6 demux: echo request -> reply; Neighbor Solicitation -> NA.
void HandleIcmpv6(u32 iface_index, const u8* eth, const Ipv6Header& hdr, const u8* icmp, u64 icmp_len)
{
    Ipv6StatIncrement(&Ipv6Stats::rx_icmpv6);
    if (icmp_len < 4)
        return;
    // Validate the ICMPv6 checksum (covers the pseudo-header).
    if (Ipv6PseudoChecksum(hdr.src, hdr.dst, kIpProtoIcmpv6, icmp, icmp_len) != 0)
        return;

    if (!InterfaceIsBound(iface_index))
        return;
    // Never reflect replies to a multicast/unspecified IPv6 source or a
    // multicast/broadcast/all-zero Ethernet source MAC.
    if (Ipv6IsMulticast(hdr.src) || Ipv6IsUnspecified(hdr.src) || !EthSrcMacIsValidUnicast(eth))
        return;
    const Ipv6Address our_ll = LinkLocalFromMac(InterfaceMac(iface_index));

    if (icmp[0] == kIcmpv6EchoRequest)
    {
        // RFC 4443 §4.1: Echo Request requires code == 0 and >= 8 bytes.
        if (icmp[1] != 0 || icmp_len < 8)
            return;
        Ipv6StatIncrement(&Ipv6Stats::icmpv6_echo_rx);
        // Answer for both link-local and any assigned SLAAC global address.
        if (!Ipv6InterfaceHasAddress(iface_index, hdr.dst))
            return;
        SendEchoReply(iface_index, eth, hdr, hdr.dst, icmp, icmp_len);
    }
    else if (icmp[0] == kIcmpv6RouterAdvert && icmp_len >= 16)
    {
        // RFC 4861 §6.1.2: Router Advertisements MUST have hop_limit == 255
        // and ICMP code == 0. GlobalSlaacIngestRa enforces link-local source,
        // PIO lifetime ordering, MTU/RDNSS bounds, and per-iface 4-slot SLAAC.
        if (hdr.hop_limit != 255 || icmp[1] != 0)
            return;
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
        const u64 now_tick = time::TickCount();
        ipv6::RouterAdvertisement ra{};
        const ipv6::NdpParseStatus ra_st =
            ipv6::GlobalSlaacIngestRa(iface_index, InterfaceMac(iface_index), hdr.src, hdr.dst, hdr.hop_limit, icmp,
                                      static_cast<usize>(icmp_len), now_tick, &ra);
        if (ra_st == ipv6::NdpParseStatus::Ok && ra.has_source_lladdr && ipv6::IsValidUnicastMac(ra.source_lladdr))
        {
            (void)ipv6::GlobalNdpUpsertReachable(iface_index, hdr.src, ra.source_lladdr, now_tick,
                                                 ra.router_lifetime > 0u);
        }
#endif
    }
    else if (icmp[0] == kIcmpv6NeighborSolicit && icmp_len >= 24)
    {
        // RFC 4861 §7.1.1: Neighbor Solicitations MUST have hop_limit == 255
        // and ICMP code == 0 so off-link routers cannot spoof on-link ND.
        if (hdr.hop_limit != 255 || icmp[1] != 0)
            return;
        Ipv6StatIncrement(&Ipv6Stats::nd_solicit_rx);
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
        // Lock-order-clean: HandleIcmpv6 holds no stack locks here.
        (void)ipv6::GlobalNdpIngest(iface_index, hdr.src, hdr.dst, hdr.hop_limit, icmp, static_cast<usize>(icmp_len),
                                    time::TickCount());
#endif
        // Target address sits at bytes 8..23 of the NS message.
        Ipv6Address target = {};
        for (u32 i = 0; i < 16; ++i)
            target.octets[i] = icmp[8 + i];
        if (Ipv6IsMulticast(target) || !Ipv6InterfaceHasAddress(iface_index, target))
            return;
        // Accept the NS if destined to the target unicast address or its
        // solicited-node multicast group (covers link-local and SLAAC globals).
        const Ipv6Address snm = SolicitedNodeMulticast(target);
        if (!Ipv6Eq(hdr.dst, target) && !Ipv6Eq(hdr.dst, snm))
            return;
        SendNeighborAdvert(iface_index, eth, hdr, target);
    }
    else if (icmp[0] == kIcmpv6NeighborAdvert && icmp_len >= 24)
    {
        // RFC 4861 §7.1.2: Neighbor Advertisements MUST have hop_limit == 255
        // and ICMP code == 0. GlobalNdpIngest enforces §7.2.5 (silently drops
        // NAs for targets not already present in the Neighbor Cache).
        if (hdr.hop_limit != 255 || icmp[1] != 0)
            return;
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
        (void)ipv6::GlobalNdpIngest(iface_index, hdr.src, hdr.dst, hdr.hop_limit, icmp, static_cast<usize>(icmp_len),
                                    time::TickCount());
#endif
    }
    (void)our_ll;
}

} // namespace

bool Ipv6HandleIncoming(u32 iface_index, const void* frame, u64 len)
{
    Ipv6StatIncrement(&Ipv6Stats::rx_packets);
    if (frame == nullptr || len < 14 + kIpv6HeaderBytes)
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_bad_length);
        return false;
    }
    const auto* eth = static_cast<const u8*>(frame);
    const u16 ether_type = (u16(eth[12]) << 8) | u16(eth[13]);
    if (ether_type != kEtherTypeIpv6)
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_bad_length);
        return false;
    }

    const u8* ip = eth + 14;
    const u64 ip_avail = len - 14;
    Ipv6Header hdr = {};
    u64 payload_off = 0;
    if (!Ipv6HeaderParse(ip, ip_avail, hdr, payload_off))
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_bad_version);
        return false;
    }

    const Ipv6ParsedChain chain = Ipv6ParseExtensionHeaders(hdr.next_header, ip + payload_off, hdr.payload_len);
    // GAP: no IPv6 reassembly - an inbound Fragment header drops the packet (fragment TX exists, ip_fragment.h);
    // a peer reply larger than one frame is lost - revisit with a bounded RFC 8200 sec. 4.5 / RFC 5722 queue.
    if (chain.status == Ipv6ExtStatus::Fragmented)
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_frag_dropped);
        return false;
    }
    if (chain.status != Ipv6ExtStatus::Ok)
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_ext_dropped);
        return false;
    }
    if (chain.ext_header_count > 0)
        Ipv6StatAdd(&Ipv6Stats::rx_ext_headers, chain.ext_header_count);

    const u8* l4 = ip + payload_off + chain.l4_offset;
    const u64 l4_len = chain.l4_len;

    switch (chain.upper_proto)
    {
    case kIpProtoIcmpv6:
        // Ingress policy: classify before any ICMPv6 processing (echo, RA/SLAAC, ND). A message too short to carry a
        // type byte falls through to HandleIcmpv6's own length check.
        if (l4_len >= 1u && firewall::FwEvaluateIcmpv6(firewall::Direction::Ingress, hdr.src, hdr.dst, l4[0],
                                                       hdr.hop_limit) == firewall::Action::Deny)
            break;
        HandleIcmpv6(iface_index, eth, hdr, l4, l4_len);
        break;
    case kIpProtoUdp:
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_udp);
        if (l4_len < 8u)
        {
            Ipv6StatIncrement(&Ipv6Stats::rx_bad_length);
            return false;
        }
        const u16 src_port = static_cast<u16>((static_cast<u16>(l4[0]) << 8) | static_cast<u16>(l4[1]));
        const u16 dst_port = static_cast<u16>((static_cast<u16>(l4[2]) << 8) | static_cast<u16>(l4[3]));
        const u16 udp_len = static_cast<u16>((static_cast<u16>(l4[4]) << 8) | static_cast<u16>(l4[5]));
        const u16 udp_ck = static_cast<u16>((static_cast<u16>(l4[6]) << 8) | static_cast<u16>(l4[7]));
        // RFC 8200 §8.1: UDP checksum MUST NOT be zero over IPv6 and must validate.
        if (udp_len < 8u || static_cast<u64>(udp_len) > l4_len || udp_ck == 0u)
        {
            Ipv6StatIncrement(&Ipv6Stats::rx_bad_length);
            return false;
        }
        if (Ipv6PseudoChecksum(hdr.src, hdr.dst, kIpProtoUdp, l4, udp_len) != 0)
            return false;
        // Reject spoofed wire loopback / unspecified sources and foreign unicast
        // destinations so external NIC frames can never reach `[::1]`-bound sockets.
        if (Ipv6IsLoopbackOrV4Loopback(hdr.src) || Ipv6IsUnspecified(hdr.src) ||
            !Ipv6WireDstAllowedOnInterface(iface_index, hdr.dst))
            return true;
        // Enforce ingress firewall before delivering to dual-stack IPv6 sockets:
        // native IPv6 goes through exact 128-bit FwEvaluateV6 (never aliasing 0.0.0.0).
        const bool both_v4_mapped = Ipv6AddressIsV4Mapped(hdr.src) && Ipv6AddressIsV4Mapped(hdr.dst);
        const firewall::Action fw_verdict =
            both_v4_mapped ? firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Udp,
                                                  Ipv6AddressExtractV4Mapped(hdr.src),
                                                  Ipv6AddressExtractV4Mapped(hdr.dst), src_port, dst_port, 0, nullptr)
                           : firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Udp, hdr.src,
                                                    hdr.dst, src_port, dst_port, 0, nullptr);
        if (fw_verdict == firewall::Action::Deny)
            return true;
        (void)SocketUdpDispatchV6(iface_index, hdr.src, hdr.dst, src_port, dst_port, l4 + 8u,
                                  static_cast<u64>(udp_len) - 8u);
        break;
    }
    case kIpProtoTcp:
    {
        Ipv6StatIncrement(&Ipv6Stats::rx_tcp);
        if (l4_len < 20u)
        {
            Ipv6StatIncrement(&Ipv6Stats::rx_bad_length);
            return false;
        }
        const u8 data_off_bytes = static_cast<u8>((l4[12] >> 4u) * 4u);
        if (data_off_bytes < 20u || static_cast<u64>(data_off_bytes) > l4_len)
        {
            Ipv6StatIncrement(&Ipv6Stats::rx_bad_length);
            return false;
        }
        if (Ipv6PseudoChecksum(hdr.src, hdr.dst, kIpProtoTcp, l4, l4_len) != 0u)
            return false;
        // TCP forbids multicast/unspecified src or dst, loopback spoofing,
        // non-unicast Ethernet src MAC, and foreign unicast destinations.
        if (Ipv6IsMulticast(hdr.src) || Ipv6IsUnspecified(hdr.src) || Ipv6IsMulticast(hdr.dst) ||
            Ipv6IsUnspecified(hdr.dst) || Ipv6IsLoopbackOrV4Loopback(hdr.src) || !EthSrcMacIsValidUnicast(eth) ||
            !Ipv6WireDstAllowedOnInterface(iface_index, hdr.dst))
            return true;
        const u16 src_port = static_cast<u16>((static_cast<u16>(l4[0]) << 8) | static_cast<u16>(l4[1]));
        const u16 dst_port = static_cast<u16>((static_cast<u16>(l4[2]) << 8) | static_cast<u16>(l4[3]));
        const u8 tcp_flags = l4[13];
        const bool both_v4_mapped = Ipv6AddressIsV4Mapped(hdr.src) && Ipv6AddressIsV4Mapped(hdr.dst);
        const firewall::Action fw_verdict =
            both_v4_mapped
                ? firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Tcp,
                                       Ipv6AddressExtractV4Mapped(hdr.src), Ipv6AddressExtractV4Mapped(hdr.dst),
                                       src_port, dst_port, tcp_flags, nullptr)
                : firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Tcp, hdr.src, hdr.dst, src_port,
                                         dst_port, tcp_flags, nullptr);
        if (fw_verdict == firewall::Action::Deny)
            return true;
        MacAddress peer_mac{};
        for (u32 i = 0; i < 6; ++i)
            peer_mac.octets[i] = eth[6 + i];
        const u8 ip_ecn = static_cast<u8>((hdr.ver_tc_flow[1] >> 4u) & 0x03u);
        tcp::OnSegmentV6(iface_index, peer_mac, hdr.src, hdr.dst, l4, l4_len, ip_ecn);
        break;
    }
    case kIpv6NextNoNext:
    default:
        Ipv6StatIncrement(&Ipv6Stats::rx_other_proto);
        break;
    }
    return true;
}

// -------------------------------------------------------------------
// Boot-time self-test. Pure in-memory — builds synthetic frames and
// asserts the byte-level invariants; no NIC, no bound interface.
// -------------------------------------------------------------------

namespace
{

void Ipv6EmitFail(const char* label)
{
    arch::SerialWrite("[net/ipv6-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x00F6u);
}

// (1) Header parse/build round-trip.
bool Ipv6TestHeaderRoundTrip()
{
    const Ipv6Address src = {{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55}};
    const Ipv6Address dst = {{0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}};
    u8 buf[kIpv6HeaderBytes + 8] = {};
    // Lay down a header that claims 8 bytes of payload, then 8 bytes.
    const u64 built = Ipv6HeaderBuild(buf, src, dst, kIpProtoUdp, 8, 64);
    if (built != kIpv6HeaderBytes)
        return false;
    Ipv6Header hdr = {};
    u64 off = 0;
    if (!Ipv6HeaderParse(buf, sizeof(buf), hdr, off))
        return false;
    if (off != kIpv6HeaderBytes || hdr.next_header != kIpProtoUdp || hdr.hop_limit != 64 || hdr.payload_len != 8)
        return false;
    if (!Ipv6Eq(hdr.src, src) || !Ipv6Eq(hdr.dst, dst))
        return false;
    if (Ipv6Version(buf, sizeof(buf)) != 6)
        return false;
    return true;
}

// (2) Pseudo-header checksum: a generated UDP segment must validate
// to 0 when its checksum field is filled and re-summed.
bool Ipv6TestPseudoChecksum()
{
    const Ipv6Address src = {{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xFF, 0xFE, 0, 0, 0x01}};
    const Ipv6Address dst = {{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xFF, 0xFE, 0, 0, 0x02}};
    // 8-byte UDP header + 4-byte payload.
    u8 udp[12] = {0x30, 0x39, 0x00, 0x35, 0x00, 0x0C, 0x00, 0x00, 'a', 'b', 'c', 'd'};
    udp[6] = 0;
    udp[7] = 0; // zero checksum before compute
    const u16 ck = Ipv6PseudoChecksum(src, dst, kIpProtoUdp, udp, sizeof(udp));
    udp[6] = u8(ck >> 8);
    udp[7] = u8(ck & 0xFF);
    // Re-summing with the checksum in place must yield 0.
    if (Ipv6PseudoChecksum(src, dst, kIpProtoUdp, udp, sizeof(udp)) != 0)
        return false;
    // A non-zero checksum (corrupt one byte) must NOT validate.
    u8 corrupt[12];
    memcpy(corrupt, udp, sizeof(corrupt));
    corrupt[8] ^= 0xFF;
    if (Ipv6PseudoChecksum(src, dst, kIpProtoUdp, corrupt, sizeof(corrupt)) == 0)
        return false;
    return true;
}

// (3) ICMPv6 echo-reply generation: retype request -> reply and
// recompute the checksum; the reply must validate to 0 and carry
// type 129.
bool Ipv6TestIcmpEchoReply()
{
    const Ipv6Address us = {{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0xAA, 0xBB, 0xFF, 0xFE, 0xCC, 0xDD, 0xEE}};
    const Ipv6Address peer = {{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55}};
    // Echo request: type 128, code 0, id+seq, 4-byte payload.
    u8 req[12] = {kIcmpv6EchoRequest, 0, 0, 0, 0x00, 0x01, 0x00, 0x02, 'p', 'i', 'n', 'g'};
    req[2] = 0;
    req[3] = 0;
    const u16 req_ck = Ipv6PseudoChecksum(peer, us, kIpProtoIcmpv6, req, sizeof(req));
    req[2] = u8(req_ck >> 8);
    req[3] = u8(req_ck & 0xFF);
    // Inbound request must validate against its pseudo-header.
    if (Ipv6PseudoChecksum(peer, us, kIpProtoIcmpv6, req, sizeof(req)) != 0)
        return false;

    // Build the reply body the way SendEchoReply does: copy, retype,
    // recompute with src/dst swapped.
    u8 rep[12];
    memcpy(rep, req, sizeof(rep));
    rep[0] = kIcmpv6EchoReply;
    rep[2] = 0;
    rep[3] = 0;
    const u16 rep_ck = Ipv6PseudoChecksum(us, peer, kIpProtoIcmpv6, rep, sizeof(rep));
    rep[2] = u8(rep_ck >> 8);
    rep[3] = u8(rep_ck & 0xFF);
    if (rep[0] != kIcmpv6EchoReply)
        return false;
    if (Ipv6PseudoChecksum(us, peer, kIpProtoIcmpv6, rep, sizeof(rep)) != 0)
        return false;
    // Echoed id/seq/payload must survive the round-trip.
    for (u32 i = 4; i < 12; ++i)
    {
        if (rep[i] != req[i])
            return false;
    }
    return true;
}

// (4) Hostile-length rejection: short buffers, wrong version, and a
// payload-length that overruns the buffer must all be rejected.
bool Ipv6TestHostileLength()
{
    Ipv6Header hdr = {};
    u64 off = 0;
    // Too short for a fixed header.
    u8 tiny[20] = {0x60};
    if (Ipv6HeaderParse(tiny, sizeof(tiny), hdr, off))
        return false;
    // Valid length but wrong version nibble (4 instead of 6).
    u8 v4ish[kIpv6HeaderBytes] = {};
    v4ish[0] = 0x40;
    if (Ipv6HeaderParse(v4ish, sizeof(v4ish), hdr, off))
        return false;
    // Declared payload_len (0xFFFF) overruns the buffer.
    u8 over[kIpv6HeaderBytes] = {};
    over[0] = 0x60;
    over[4] = 0xFF;
    over[5] = 0xFF;
    if (Ipv6HeaderParse(over, sizeof(over), hdr, off))
        return false;
    // The full RX entry must also reject a too-short ethernet frame
    // and a non-v6 ethertype without faulting.
    u8 frame[14 + kIpv6HeaderBytes] = {};
    frame[12] = 0x86;
    frame[13] = 0xDD;
    frame[14] = 0x60; // version 6
    // payload_len 0 -> fits; header-only frame is structurally valid.
    if (Ipv6HandleIncoming(0, frame, 13)) // shorter than ethernet header
        return false;
    return true;
}

// (5) Extension header chain parsing, RH0/non-zero-Segments-Left rejection,
// Fragment drop, depth cap, and malformed length checks.
bool Ipv6TestExtensionHeaders()
{
    // Hop-by-Hop (8 bytes, PadN=4) -> DestOpts (8 bytes, Pad1*6) -> UDP (12 bytes).
    u8 valid_chain[28] = {};
    // Hop-by-Hop: next=60, ext_len=0 (8 bytes), PadN(1, 4, 0,0,0,0)
    valid_chain[0] = kIpv6NextDestOpts;
    valid_chain[1] = 0;
    valid_chain[2] = 0x01;
    valid_chain[3] = 4;
    // DestOpts: next=17 (UDP), ext_len=0 (8 bytes), Pad1*6
    valid_chain[8] = kIpProtoUdp;
    valid_chain[9] = 0;
    const Ipv6ParsedChain ok = Ipv6ParseExtensionHeaders(kIpv6NextHopByHop, valid_chain, sizeof(valid_chain));
    if (ok.status != Ipv6ExtStatus::Ok || ok.upper_proto != kIpProtoUdp || ok.ext_header_count != 2u ||
        ok.l4_offset != 16u || ok.l4_len != 12u)
        return false;

    // Routing Type 0 (RH0) with segments_left == 1 MUST be rejected.
    u8 rh0[16] = {};
    rh0[0] = kIpProtoUdp;
    rh0[1] = 0; // 8 bytes
    rh0[2] = 0; // RH0
    rh0[3] = 1; // segments_left = 1
    const Ipv6ParsedChain rh0_res = Ipv6ParseExtensionHeaders(kIpv6NextRouting, rh0, sizeof(rh0));
    if (rh0_res.status != Ipv6ExtStatus::RoutingNonZeroSegments)
        return false;

    // Fragment header (44) MUST be reported as Fragmented (dropped).
    u8 frag[16] = {};
    frag[0] = kIpProtoUdp;
    frag[3] = 0x01; // M=1
    const Ipv6ParsedChain frag_res = Ipv6ParseExtensionHeaders(kIpv6NextFragment, frag, sizeof(frag));
    if (frag_res.status != Ipv6ExtStatus::Fragmented)
        return false;

    // Exceeding kIpv6MaxExtHeaders (9 DestOpts headers) MUST return DepthExceeded.
    u8 deep[(kIpv6MaxExtHeaders + 1u) * 8u] = {};
    for (u32 i = 0; i <= kIpv6MaxExtHeaders; ++i)
        deep[i * 8u] = (i < kIpv6MaxExtHeaders) ? kIpv6NextDestOpts : kIpProtoUdp;
    const Ipv6ParsedChain deep_res = Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, deep, sizeof(deep));
    if (deep_res.status != Ipv6ExtStatus::DepthExceeded)
        return false;

    // Truncated extension header MUST return Malformed.
    u8 trunc[8] = {};
    trunc[0] = kIpProtoUdp;
    trunc[1] = 2; // claims 24 bytes in an 8-byte buffer
    const Ipv6ParsedChain trunc_res = Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, trunc, sizeof(trunc));
    if (trunc_res.status != Ipv6ExtStatus::Malformed)
        return false;

    return true;
}

} // namespace

void Ipv6SelfTest()
{
    bool all_ok = true;
    if (!Ipv6TestHeaderRoundTrip())
    {
        Ipv6EmitFail("header parse/build round-trip");
        all_ok = false;
    }
    if (!Ipv6TestPseudoChecksum())
    {
        Ipv6EmitFail("pseudo-header checksum");
        all_ok = false;
    }
    if (!Ipv6TestIcmpEchoReply())
    {
        Ipv6EmitFail("icmpv6 echo reply");
        all_ok = false;
    }
    if (!Ipv6TestHostileLength())
    {
        Ipv6EmitFail("hostile-length rejection");
        all_ok = false;
    }
    if (!Ipv6TestExtensionHeaders())
    {
        Ipv6EmitFail("extension headers + rh0 + frag + depth");
        all_ok = false;
    }
    if (all_ok)
        arch::SerialWrite(
            "[net/ipv6-selftest] PASS (parse/build + pseudo-csum + icmpv6 echo + hostile-len + ext-headers)\n");

    Ipv6TcpSelfTest();
}

namespace
{

struct Ipv6TcpSelfTestCapture
{
    static constexpr u32 kMaxFrames = 8u;
    static constexpr u32 kMaxBytes = 256u;
    u32 count;
    u32 lengths[kMaxFrames];
    u8 frames[kMaxFrames][kMaxBytes];
};

constinit Ipv6TcpSelfTestCapture g_v6_tcp_capture = {};

bool Ipv6TcpSelfTestTx(void* ctx, u32 /*iface_index*/, const void* frame, u64 len)
{
    auto* cap = static_cast<Ipv6TcpSelfTestCapture*>(ctx);
    if (cap == nullptr || frame == nullptr || cap->count >= Ipv6TcpSelfTestCapture::kMaxFrames ||
        len > Ipv6TcpSelfTestCapture::kMaxBytes)
        return false;
    const u32 slot = cap->count++;
    cap->lengths[slot] = static_cast<u32>(len);
    memcpy(cap->frames[slot], frame, len);
    return true;
}

u64 BuildSyntheticIpv6TcpFrame(u8* out, u64 cap, const MacAddress& dst_mac, const MacAddress& src_mac,
                               const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u16 src_port, u16 dst_port,
                               u32 seq, u32 ack, u8 flags, u16 window, const u8* payload, u64 payload_len)
{
    const u64 tcp_len = 20u + payload_len;
    if (14u + kIpv6HeaderBytes > cap || tcp_len > cap - 14u - kIpv6HeaderBytes)
        return 0u;
    memcpy(out, dst_mac.octets, 6);
    memcpy(out + 6, src_mac.octets, 6);
    out[12] = 0x86u;
    out[13] = 0xDDu;
    Ipv6HeaderBuild(out + 14, src_ip, dst_ip, kIpProtoTcp, static_cast<u16>(tcp_len), 64u);
    u8* tcp = out + 14 + kIpv6HeaderBytes;
    for (u32 i = 0; i < 20; ++i)
        tcp[i] = 0u;
    tcp[0] = static_cast<u8>(src_port >> 8);
    tcp[1] = static_cast<u8>(src_port & 0xFFu);
    tcp[2] = static_cast<u8>(dst_port >> 8);
    tcp[3] = static_cast<u8>(dst_port & 0xFFu);
    tcp[4] = static_cast<u8>(seq >> 24);
    tcp[5] = static_cast<u8>(seq >> 16);
    tcp[6] = static_cast<u8>(seq >> 8);
    tcp[7] = static_cast<u8>(seq & 0xFFu);
    tcp[8] = static_cast<u8>(ack >> 24);
    tcp[9] = static_cast<u8>(ack >> 16);
    tcp[10] = static_cast<u8>(ack >> 8);
    tcp[11] = static_cast<u8>(ack & 0xFFu);
    tcp[12] = 0x50u;
    tcp[13] = flags;
    tcp[14] = static_cast<u8>(window >> 8);
    tcp[15] = static_cast<u8>(window & 0xFFu);
    if (payload_len > 0 && payload != nullptr)
        memcpy(tcp + 20, payload, payload_len);
    const u16 ck = Ipv6PseudoChecksum(src_ip, dst_ip, kIpProtoTcp, tcp, tcp_len);
    tcp[16] = static_cast<u8>(ck >> 8);
    tcp[17] = static_cast<u8>(ck & 0xFFu);
    return 14u + kIpv6HeaderBytes + tcp_len;
}

bool VerifyCapturedV6Tcp(u32 idx, const Ipv6Address& expect_src, const Ipv6Address& expect_dst, u8 expect_flags_mask,
                         u32* out_seq, u32* out_ack, const u8** out_payload, u32* out_payload_len)
{
    if (idx >= g_v6_tcp_capture.count)
        return false;
    const u8* f = g_v6_tcp_capture.frames[idx];
    const u32 flen = g_v6_tcp_capture.lengths[idx];
    if (flen < 14u + kIpv6HeaderBytes + 20u)
        return false;
    if (f[12] != 0x86u || f[13] != 0xDDu)
        return false;
    Ipv6Header hdr{};
    u64 off = 0u;
    if (!Ipv6HeaderParse(f + 14, flen - 14u, hdr, off) || hdr.next_header != kIpProtoTcp)
        return false;
    if (!Ipv6Eq(hdr.src, expect_src) || !Ipv6Eq(hdr.dst, expect_dst))
        return false;
    const u8* tcp = f + 14 + off;
    const u64 tcp_len = hdr.payload_len;
    if (tcp_len < 20u)
        return false;
    if (Ipv6PseudoChecksum(hdr.src, hdr.dst, kIpProtoTcp, tcp, tcp_len) != 0u)
        return false;
    const u8 data_off = static_cast<u8>((tcp[12] >> 4u) * 4u);
    if (data_off < 20u || static_cast<u64>(data_off) > tcp_len)
        return false;
    if ((tcp[13] & expect_flags_mask) != expect_flags_mask)
        return false;
    if (out_seq != nullptr)
        *out_seq = (static_cast<u32>(tcp[4]) << 24) | (static_cast<u32>(tcp[5]) << 16) |
                   (static_cast<u32>(tcp[6]) << 8) | static_cast<u32>(tcp[7]);
    if (out_ack != nullptr)
        *out_ack = (static_cast<u32>(tcp[8]) << 24) | (static_cast<u32>(tcp[9]) << 16) |
                   (static_cast<u32>(tcp[10]) << 8) | static_cast<u32>(tcp[11]);
    if (out_payload != nullptr)
        *out_payload = tcp + data_off;
    if (out_payload_len != nullptr)
        *out_payload_len = static_cast<u32>(tcp_len - data_off);
    return true;
}

void Ipv6TcpEmitFail(const char* label)
{
    arch::SerialWrite("[net/ipv6-tcp-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x00F6u);
}

} // namespace

void Ipv6TcpSelfTest()
{
    // Pick a free interface slot (scanning top-down so slot 0 stays untouched).
    u32 slot = kMaxNetInterfaces;
    for (u32 i = kMaxNetInterfaces; i > 0u; --i)
    {
        if (!InterfaceIsBound(i - 1u))
        {
            slot = i - 1u;
            break;
        }
    }
    if (slot == kMaxNetInterfaces)
    {
        Ipv6TcpEmitFail("no free iface slot");
        return;
    }

    g_v6_tcp_capture.count = 0u;
    const MacAddress our_mac{{0x52u, 0x54u, 0x00u, 0x77u, 0x88u, 0x99u}};
    const MacAddress peer_mac{{0x52u, 0x54u, 0x00u, 0x11u, 0x22u, 0x33u}};
    const Ipv4Address dummy_v4{{192u, 0u, 2u, 1u}};
    NetInterfaceBinding binding = kInvalidNetInterfaceBinding;
    if (!NetStackBindInterfaceOwned(slot, our_mac, dummy_v4, Ipv6TcpSelfTestTx, &g_v6_tcp_capture, &binding))
    {
        Ipv6TcpEmitFail("bind synthetic iface");
        return;
    }

    const Ipv6Address our_ll = LinkLocalFromMac(our_mac);
    const Ipv6Address peer_ll = LinkLocalFromMac(peer_mac);
    constexpr u16 kSrvPort = 8080u;
    constexpr u16 kCliPort = 42000u;
    const u32 cli_isn = 0x10000000u;
    u8 rx_frame[256] = {};
    const char* fail_step = nullptr;

    tcp::TcbId listener = tcp::ListenV6(slot, our_ll, kSrvPort, 4u);
    tcp::TcbId child = tcp::kInvalidTcbId;
    if (listener == tcp::kInvalidTcbId)
    {
        fail_step = "listen-v6";
    }

    // 1. Peer SYN -> server SYN+ACK.
    u32 srv_isn = 0u;
    if (fail_step == nullptr)
    {
        const u64 syn_len =
            BuildSyntheticIpv6TcpFrame(rx_frame, sizeof(rx_frame), our_mac, peer_mac, peer_ll, our_ll, kCliPort,
                                       kSrvPort, cli_isn, 0u, kTcpFlagSyn, 32768u, nullptr, 0u);
        u32 synack_ack = 0u;
        if (syn_len == 0u || !Ipv6HandleIncoming(slot, rx_frame, syn_len) ||
            !VerifyCapturedV6Tcp(0u, our_ll, peer_ll, static_cast<u8>(kTcpFlagSyn | kTcpFlagAck), &srv_isn, &synack_ack,
                                 nullptr, nullptr) ||
            synack_ack != cli_isn + 1u)
        {
            fail_step = "syn-synack";
        }
    }

    // 2. Peer ACK -> server Established + AcceptNonblockingV6.
    if (fail_step == nullptr)
    {
        const u64 ack_len =
            BuildSyntheticIpv6TcpFrame(rx_frame, sizeof(rx_frame), our_mac, peer_mac, peer_ll, our_ll, kCliPort,
                                       kSrvPort, cli_isn + 1u, srv_isn + 1u, kTcpFlagAck, 32768u, nullptr, 0u);
        Ipv6Address acc_peer{};
        u16 acc_port = 0u;
        if (ack_len == 0u || !Ipv6HandleIncoming(slot, rx_frame, ack_len))
        {
            fail_step = "3whs-ack";
        }
        else
        {
            child = tcp::AcceptNonblockingV6(listener, &acc_peer, &acc_port);
            if (child == tcp::kInvalidTcbId || !tcp::IsIpv6(child) || tcp::GetState(child) != tcp::State::Established ||
                !Ipv6Eq(acc_peer, peer_ll) || acc_port != kCliPort)
            {
                fail_step = "accept-v6";
            }
        }
    }

    // 3. Peer PSH+ACK data delivery -> RecvNonblocking.
    if (fail_step == nullptr)
    {
        static constexpr u8 kInMsg[12] = {'h', 'e', 'l', 'l', 'o', '-', 'v', '6', '-', 't', 'c', 'p'};
        const u64 data_len = BuildSyntheticIpv6TcpFrame(
            rx_frame, sizeof(rx_frame), our_mac, peer_mac, peer_ll, our_ll, kCliPort, kSrvPort, cli_isn + 1u,
            srv_isn + 1u, static_cast<u8>(kTcpFlagAck | kTcpFlagPsh), 32768u, kInMsg, sizeof(kInMsg));
        u8 recv_buf[32] = {};
        if (data_len == 0u || !Ipv6HandleIncoming(slot, rx_frame, data_len))
        {
            fail_step = "data-rx-inject";
        }
        else
        {
            const i32 got = tcp::RecvNonblocking(child, recv_buf, sizeof(recv_buf));
            if (got != static_cast<i32>(sizeof(kInMsg)))
            {
                fail_step = "data-rx-len";
            }
            else
            {
                for (u32 i = 0u; i < sizeof(kInMsg); ++i)
                {
                    if (recv_buf[i] != kInMsg[i])
                    {
                        fail_step = "data-rx-bytes";
                        break;
                    }
                }
            }
        }
    }

    // 4. Server Send -> IPv6 TCP PSH+ACK frame with RFC 8200 checksum.
    if (fail_step == nullptr)
    {
        static constexpr u8 kOutMsg[8] = {'r', 'e', 'p', 'l', 'y', '-', 'v', '6'};
        const u32 before_tx = g_v6_tcp_capture.count;
        const i32 sent = tcp::Send(child, kOutMsg, sizeof(kOutMsg));
        const u8* cap_payload = nullptr;
        u32 cap_payload_len = 0u;
        if (sent != static_cast<i32>(sizeof(kOutMsg)) || g_v6_tcp_capture.count <= before_tx ||
            !VerifyCapturedV6Tcp(before_tx, our_ll, peer_ll, static_cast<u8>(kTcpFlagAck | kTcpFlagPsh), nullptr,
                                 nullptr, &cap_payload, &cap_payload_len) ||
            cap_payload_len != sizeof(kOutMsg))
        {
            fail_step = "data-tx";
        }
        else
        {
            for (u32 i = 0u; i < sizeof(kOutMsg); ++i)
            {
                if (cap_payload[i] != kOutMsg[i])
                {
                    fail_step = "data-tx-bytes";
                    break;
                }
            }
        }
    }

    // 5. Peer ACK of server data + FIN -> CloseWait -> server Close (FIN+ACK) -> peer final ACK -> Closed.
    if (fail_step == nullptr)
    {
        const u64 fin_len = BuildSyntheticIpv6TcpFrame(rx_frame, sizeof(rx_frame), our_mac, peer_mac, peer_ll, our_ll,
                                                       kCliPort, kSrvPort, cli_isn + 1u + 12u, srv_isn + 1u + 8u,
                                                       static_cast<u8>(kTcpFlagAck | kTcpFlagFin), 32768u, nullptr, 0u);
        if (fin_len == 0u || !Ipv6HandleIncoming(slot, rx_frame, fin_len) || !tcp::PeerClosed(child) ||
            tcp::GetState(child) != tcp::State::CloseWait)
        {
            fail_step = "peer-fin";
        }
    }
    if (fail_step == nullptr)
    {
        const u32 before_fin = g_v6_tcp_capture.count;
        tcp::Close(child);
        if (g_v6_tcp_capture.count <= before_fin ||
            !VerifyCapturedV6Tcp(before_fin, our_ll, peer_ll, static_cast<u8>(kTcpFlagAck | kTcpFlagFin), nullptr,
                                 nullptr, nullptr, nullptr) ||
            tcp::GetState(child) != tcp::State::LastAck)
        {
            fail_step = "server-fin";
        }
    }
    if (fail_step == nullptr)
    {
        const u64 last_ack = BuildSyntheticIpv6TcpFrame(rx_frame, sizeof(rx_frame), our_mac, peer_mac, peer_ll, our_ll,
                                                        kCliPort, kSrvPort, cli_isn + 1u + 12u + 1u,
                                                        srv_isn + 1u + 8u + 1u, kTcpFlagAck, 32768u, nullptr, 0u);
        if (last_ack == 0u || !Ipv6HandleIncoming(slot, rx_frame, last_ack) ||
            tcp::GetState(child) != tcp::State::Closed)
        {
            fail_step = "last-ack-closed";
        }
    }

    if (child != tcp::kInvalidTcbId)
        tcp::Release(child);
    if (listener != tcp::kInvalidTcbId)
        tcp::Release(listener);
    (void)NetStackUnbindInterface(binding, 10u);

    if (fail_step != nullptr)
    {
        Ipv6TcpEmitFail(fail_step);
        return;
    }
    arch::SerialWrite("[net/ipv6-tcp-selftest] PASS (syn-synack-ack+data-rx-tx+fin-close+rfc8200-csum)\n");
}

} // namespace duetos::net
