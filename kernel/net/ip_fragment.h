#pragma once

/*
 * DuetOS - IPv4 / IPv6 fragmentation on transmit (RFC 791 sec. 3.2, RFC 8200 sec. 4.5) for UDP datagrams larger
 * than one Ethernet frame.
 *
 * UdpFragmentPrepare + UdpFragmentBuild are pure, allocation-free, header-only byte builders (host-tested by
 * tests/host/test_ip_fragment.cpp). IpSendUdpFragments (ipv6.cpp) is the kernel glue: a fresh unpredictable
 * fragment ID (RFC 7739), one firewall verdict for the whole datagram's real ports, then every fragment through
 * the DuetosNetIfaceTx egress chokepoint (IPv4 non-first fragments are admitted by the firewall's fragment
 * table, see firewall::FwEvaluateEgressIpv4).
 *
 * Thread affinity: pure functions; IpSendUdpFragments runs in task context (it may transmit up to 46 frames).
 *
 * GAP: no path-MTU discovery - fragments are sized for a 1500-byte link MTU and ICMP Packet Too Big /
 * Fragmentation Needed is not consumed - revisit with a PMTU cache.
 * GAP: no RX reassembly - an inbound fragmented datagram is still dropped (ipv6.cpp, stack.cpp), so a peer's
 * reply larger than one frame is lost - revisit with a bounded RFC 8200 sec. 4.5 / RFC 5722 reassembly queue.
 */

#include "net/stack.h"
#include "util/types.h"

namespace duetos::net
{

inline constexpr u32 kIpFragLinkMtu = 1500;
inline constexpr u32 kIpFragFrameMaxBytes = 14u + kIpFragLinkMtu;
inline constexpr u32 kIpv4FragPayloadMax = (kIpFragLinkMtu - 20u) & ~7u;      // 1480
inline constexpr u32 kIpv6FragPayloadMax = (kIpFragLinkMtu - 40u - 8u) & ~7u; // 1448
inline constexpr u32 kIpv4UdpMaxPayload = 0xFFFFu - 20u - 8u;                 // 65507
inline constexpr u32 kIpv6UdpMaxPayload = 0xFFFFu - 8u;                       // 65527

struct UdpFragmentTx
{
    MacAddress src_mac;
    MacAddress dst_mac;
    bool is_ipv6;
    Ipv4Address src4;
    Ipv4Address dst4;
    Ipv6Address src6;
    Ipv6Address dst6;
    u16 src_port;
    u16 dst_port;
    u32 ident; // IPv4 uses the low 16 bits
    u8 ttl;    // TTL / hop limit
    const u8* payload;
    u32 payload_len;
    u16 udp_checksum; // filled by UdpFragmentPrepare
};

namespace ip_fragment_detail
{

inline constexpr u32 kFragUdpHeaderLen = 8;
inline constexpr u8 kFragProtoUdp = 17;
inline constexpr u8 kFragIpv6NextHeader = 44;

inline void PutBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v >> 8);
    p[1] = static_cast<u8>(v & 0xFFu);
}

inline void PutBe32(u8* p, u32 v)
{
    PutBe16(p, static_cast<u16>(v >> 16));
    PutBe16(p + 2, static_cast<u16>(v & 0xFFFFu));
}

// RFC 1071 one's-complement sum; the u64 accumulator cannot overflow for <= 64 KiB.
inline u64 OnesAdd(const u8* p, u32 n, u64 acc)
{
    u32 i = 0;
    for (; i + 1 < n; i += 2)
        acc += (static_cast<u64>(p[i]) << 8) | p[i + 1];
    if (i < n)
        acc += static_cast<u64>(p[i]) << 8;
    return acc;
}

inline u16 OnesFold(u64 acc)
{
    while ((acc >> 16) != 0)
        acc = (acc & 0xFFFFu) + (acc >> 16);
    return static_cast<u16>(~acc & 0xFFFFu);
}

inline u32 FragPayloadMax(const UdpFragmentTx& tx)
{
    return tx.is_ipv6 ? kIpv6FragPayloadMax : kIpv4FragPayloadMax;
}

inline void BuildUdpHeader(const UdpFragmentTx& tx, u8 hdr[kFragUdpHeaderLen])
{
    PutBe16(hdr, tx.src_port);
    PutBe16(hdr + 2, tx.dst_port);
    PutBe16(hdr + 4, static_cast<u16>(kFragUdpHeaderLen + tx.payload_len));
    PutBe16(hdr + 6, tx.udp_checksum);
}

} // namespace ip_fragment_detail

// Validates `tx`, computes the whole-datagram UDP checksum into tx.udp_checksum and returns the fragment count
// (0 = invalid / too large). The count is 1 when the datagram fits a single frame.
inline u32 UdpFragmentPrepare(UdpFragmentTx& tx)
{
    using namespace ip_fragment_detail;
    const u32 max_payload = tx.is_ipv6 ? kIpv6UdpMaxPayload : kIpv4UdpMaxPayload;
    if ((tx.payload_len > 0 && tx.payload == nullptr) || tx.payload_len > max_payload)
        return 0;
    const u32 udp_len = kFragUdpHeaderLen + tx.payload_len;
    u64 acc = 0;
    if (tx.is_ipv6)
    {
        acc = OnesAdd(tx.src6.octets, 16, acc);
        acc = OnesAdd(tx.dst6.octets, 16, acc);
        acc += (udp_len >> 16) + (udp_len & 0xFFFFu);
    }
    else
    {
        acc = OnesAdd(tx.src4.octets, 4, acc);
        acc = OnesAdd(tx.dst4.octets, 4, acc);
        acc += udp_len;
    }
    acc += kFragProtoUdp;
    tx.udp_checksum = 0;
    u8 hdr[kFragUdpHeaderLen];
    BuildUdpHeader(tx, hdr);
    acc = OnesAdd(hdr, kFragUdpHeaderLen, acc);
    // The header is 8 bytes, so the payload starts word-aligned in the sum.
    acc = OnesAdd(tx.payload, tx.payload_len, acc);
    const u16 ck = OnesFold(acc);
    tx.udp_checksum = (ck == 0) ? 0xFFFFu : ck; // 0 means "no checksum" (forbidden for IPv6)
    const u32 per = FragPayloadMax(tx);
    return (udp_len + per - 1u) / per;
}

// Writes Ethernet frame `index` (0-based) of a prepared datagram into `out` (capacity `cap`).
inline bool UdpFragmentBuild(const UdpFragmentTx& tx, u32 index, u8* out, u32 cap, u32* out_len)
{
    using namespace ip_fragment_detail;
    if (out == nullptr || out_len == nullptr || index > 0xFFFFu)
        return false;
    const u32 udp_len = kFragUdpHeaderLen + tx.payload_len;
    const u32 per = FragPayloadMax(tx);
    const u32 offset = index * per; // multiple of 8 by construction
    if (offset >= udp_len)
        return false;
    const u32 frag_len = (udp_len - offset < per) ? (udp_len - offset) : per;
    const bool more = (offset + frag_len) < udp_len;
    const u32 ip_hdr_len = tx.is_ipv6 ? 48u : 20u; // IPv6 fixed header + Fragment header
    const u32 total = 14u + ip_hdr_len + frag_len;
    if (total > cap)
        return false;

    for (u32 i = 0; i < 6; ++i)
    {
        out[i] = tx.dst_mac.octets[i];
        out[6 + i] = tx.src_mac.octets[i];
    }
    PutBe16(out + 12, tx.is_ipv6 ? 0x86DDu : 0x0800u);
    u8* ip = out + 14;
    if (tx.is_ipv6)
    {
        ip[0] = 0x60;
        ip[1] = 0;
        ip[2] = 0;
        ip[3] = 0;
        PutBe16(ip + 4, static_cast<u16>(8u + frag_len));
        ip[6] = kFragIpv6NextHeader;
        ip[7] = tx.ttl;
        for (u32 i = 0; i < 16; ++i)
        {
            ip[8 + i] = tx.src6.octets[i];
            ip[24 + i] = tx.dst6.octets[i];
        }
        u8* fh = ip + 40;
        fh[0] = kFragProtoUdp;
        fh[1] = 0;
        // The offset field holds 8-octet units in bits 15..3, which equals the byte offset; M is bit 0.
        PutBe16(fh + 2, static_cast<u16>(offset | (more ? 1u : 0u)));
        PutBe32(fh + 4, tx.ident);
    }
    else
    {
        ip[0] = 0x45;
        ip[1] = 0;
        PutBe16(ip + 2, static_cast<u16>(20u + frag_len));
        PutBe16(ip + 4, static_cast<u16>(tx.ident & 0xFFFFu));
        PutBe16(ip + 6, static_cast<u16>((more ? 0x2000u : 0u) | (offset >> 3)));
        ip[8] = tx.ttl;
        ip[9] = kFragProtoUdp;
        ip[10] = 0;
        ip[11] = 0;
        for (u32 i = 0; i < 4; ++i)
        {
            ip[12 + i] = tx.src4.octets[i];
            ip[16 + i] = tx.dst4.octets[i];
        }
        PutBe16(ip + 10, OnesFold(OnesAdd(ip, 20, 0)));
    }

    u8 hdr[kFragUdpHeaderLen];
    BuildUdpHeader(tx, hdr);
    u8* data = ip + ip_hdr_len;
    for (u32 i = 0; i < frag_len; ++i)
    {
        const u32 pos = offset + i;
        data[i] = (pos < kFragUdpHeaderLen) ? hdr[pos] : tx.payload[pos - kFragUdpHeaderLen];
    }
    *out_len = total;
    return true;
}

// Prepare + classify + transmit every fragment of a datagram that does not fit one frame. Returns false when the
// fragment count is < 2, the firewall denies the datagram, or any frame fails to send. Defined in ipv6.cpp.
bool IpSendUdpFragments(u32 iface_index, UdpFragmentTx& tx);

} // namespace duetos::net
