#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS - IPv4 multicast L2 mapping (RFC 1112 section 6.4).
 *
 * Pure helpers, no state. A class-D destination (224.0.0.0/4) is never ARP-resolved: its Ethernet
 * destination is 01:00:5e followed by the low 23 bits of the group address.
 */

namespace duetos::net
{

inline constexpr bool Ipv4IsMulticast(Ipv4Address ip)
{
    return (ip.octets[0] & 0xF0u) == 0xE0u;
}

inline constexpr MacAddress Ipv4MulticastMac(Ipv4Address group)
{
    return MacAddress{{0x01, 0x00, 0x5e, static_cast<u8>(group.octets[1] & 0x7Fu), group.octets[2], group.octets[3]}};
}

} // namespace duetos::net
