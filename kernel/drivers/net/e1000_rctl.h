#pragma once

#include "util/types.h"

/*
 * DuetOS - e1000 (82540EM / 82574L) receive-control word.
 *
 * WHAT
 *   The RCTL value the driver programs when it enables the receive
 *   datapath. Kept in a header-only, hardware-free unit so a host test
 *   can pin the exact bit set.
 */

namespace duetos::drivers::net
{

// RCTL bits (82540EM software developer's manual, section 13.4.22).
inline constexpr u32 kE1000RctlEn = 1u << 1;     // Receiver Enable
inline constexpr u32 kE1000RctlMpe = 1u << 4;    // Multicast Promiscuous Enable
inline constexpr u32 kE1000RctlBam = 1u << 15;   // Broadcast Accept Mode
inline constexpr u32 kE1000RctlSecrc = 1u << 26; // Strip Ethernet CRC
// RCTL.BSIZE bits 16..17 = 0b00 for 2048-byte buffers (with BSEX=0).

/// RCTL written by E1000EnableDatapath. The driver zeroes the multicast
/// table (MTA) on every reset, so without MPE the NIC drops every multicast
/// frame, including IPv6 Neighbor Solicitations to the solicited-node group
/// (33:33:ff:xx:xx:xx) and RAs to ff02::1. MPE accepts all multicast. GAP: the
/// stack has no multicast group-membership filter, so every LAN multicast
/// datagram reaches wildcard-bound UDP sockets. Unicast stays filtered
/// (UPE off).
constexpr u32 E1000RxControlWord()
{
    return kE1000RctlEn | kE1000RctlMpe | kE1000RctlBam | kE1000RctlSecrc;
}

} // namespace duetos::drivers::net
