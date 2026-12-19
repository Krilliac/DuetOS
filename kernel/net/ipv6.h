#pragma once

#include "net/ipv6_wire.h"
#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS — IPv6 protocol-layer extensions (SLAAC RS/RA, per-interface global
 * address selection, and native IPv6 TCP TX/self-test surface).
 *
 * The core IPv6 header/stats/RX declarations live in net/stack.h; this header
 * adds the Wave 23 SLAAC and IPv6 TCP integration surface without modifying
 * stack.h.
 */

namespace duetos::net
{

inline constexpr u8 kIcmpv6RouterSolicit = 133u;
inline constexpr u8 kIcmpv6RouterAdvert = 134u;

/// Transmit an RFC 4861 Router Solicitation (type 133) from `iface_index`'s
/// link-local address to All-Routers multicast (`ff02::2`) with Hop Limit 255
/// and SLLA option. Returns false if `iface_index` is unbound or TX fails.
bool Ipv6SendRouterSolicitation(u32 iface_index);

/// True iff `ip` is a local unicast IPv6 address assigned to `iface_index`
/// (either its Modified EUI-64 link-local address or a live SLAAC global
/// unicast address learned from a validated Router Advertisement).
bool Ipv6InterfaceHasAddress(u32 iface_index, const Ipv6Address& ip);

/// Select the best IPv6 source address on `iface_index` for `dst_ip`: returns
/// link-local for link-local destinations, or a live SLAAC global address when
/// available for global unicast destinations (falling back to link-local).
Ipv6Address Ipv6SelectSourceAddress(u32 iface_index, const Ipv6Address& dst_ip);

/// Resolve an on-link IPv6 neighbour, sending RFC 4861 Neighbor Solicitations on a cache miss and waiting up to
/// 3 x 1 s for the NA. Sleeps: task context only, no spinlock held. Returns false when no NA arrives.
/// Not available in hosted builds (no scheduler to sleep on).
bool Ipv6ResolveNeighbor(u32 iface_index, const Ipv6Address& dst, MacAddress* out_mac);

/// Copy up to `max_addrs` live SLAAC global unicast addresses assigned to
/// `iface_index` into `out_addrs`. Returns the count written.
u32 Ipv6InterfaceGlobalAddresses(u32 iface_index, Ipv6Address* out_addrs, u32 max_addrs);

/// Build and transmit an Ethernet + IPv6 + TCP frame (ethertype 0x86DD) on
/// exact interface publication `binding` with mandatory RFC 8200 §8.1
/// pseudo-header TCP checksum and egress IPv6 firewall evaluation.
/// `tcp_seg` must contain a complete TCP header (>= 20 B) + optional payload;
/// its checksum bytes [16..17] are computed and filled on the transmitted frame.
bool Ipv6SendTcpSegment(NetInterfaceBinding binding, const MacAddress& dst_mac, const MacAddress& src_mac,
                        const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 traffic_class, const u8* tcp_seg,
                        u64 tcp_len);

/// Boot-time and hosted self-test verifying end-to-end IPv6 TCP (SYN ->
/// SYN-ACK -> ACK -> PSH+ACK data RX/TX -> FIN close) through
/// `Ipv6HandleIncoming` and `Ipv6SendTcpSegment` with RFC 8200 checksums.
/// Emits `[net/ipv6-tcp-selftest] PASS (...)` or `FAIL` + probe `0x00F6u`.
void Ipv6TcpSelfTest();

} // namespace duetos::net
