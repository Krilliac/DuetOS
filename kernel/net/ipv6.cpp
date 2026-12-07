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
#include "net/ipv6_wire.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
#include "time/tick.h"
#endif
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
    // The declared payload must fit inside what the caller handed us.
    if (u64(out.payload_len) + kIpv6HeaderBytes > len)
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
    const Ipv6Address our_ll = LinkLocalFromMac(InterfaceMac(iface_index));
    if (Ipv6Eq(dst, our_ll))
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
        // Only answer if addressed to our link-local address.
        if (!Ipv6Eq(hdr.dst, our_ll))
            return;
        SendEchoReply(iface_index, eth, hdr, our_ll, icmp, icmp_len);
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
        if (Ipv6IsMulticast(target) || !Ipv6Eq(target, our_ll))
            return;
        // Accept the NS if destined to our LL or its solicited-node
        // multicast group.
        const Ipv6Address snm = SolicitedNodeMulticast(our_ll);
        if (!Ipv6Eq(hdr.dst, our_ll) && !Ipv6Eq(hdr.dst, snm))
            return;
        SendNeighborAdvert(iface_index, eth, hdr, our_ll);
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
        // Fail closed for on-wire IPv6 TCP until native IPv6-keyed TCBs exist.
        Ipv6StatIncrement(&Ipv6Stats::rx_tcp);
        break;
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
}

} // namespace duetos::net
