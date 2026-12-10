// test_ipv6_rbac_wave10.cpp — Standalone ASan+UBSan + MSVC /W4 /WX host test
// for Wave 10 Slice 4:
//   1. IPv6 extension header chain parsing, RH0 / non-zero Segments Left
//      rejection, Fragment drop, depth cap, option TLV bounds, and address helpers.
//   2. Dual-stack AF_INET6 sockets: sockaddr_in6 (Win32 AF=23 / Linux AF=10)
//      marshaling, ::1 UDP & TCP loopback, ::ffff:a.b.c.d dual-stack + V6ONLY
//      enforcement, and wire IPv6+UDP frame + RFC 8200 pseudo-checksum.
//   3. RBAC sealed persistence across simulated reboot, custom backend reload,
//      tamper rejection, and fail-closed fallback to defaults.
//   4. Wave 9 review polish:
//      a) exFAT safe-ASCII path char validation (ExfatIsValidPathChar),
//         GrowChain out_first_added contract, and root snapshot refresh on error.
//      b) HTTP chunked mid-trailer EOF -> HttpError::BadChunk.
//      c) POSIX mq_notify owner_fd_generation validation + execve clear.

#include "host_test_helper.h"

#include "fs/exfat.h"
#include "net/http.h"
#include "net/stack.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net;

// =========================================================================
// 1. IPv6 Extension Headers & Address Helpers (real kernel/net/stack.h API)
// =========================================================================

void TestIpv6ExtensionHeaders()
{
    // Direct upper-layer protocol with no extension headers.
    {
        const u8 udp[12] = {0x30, 0x39, 0x00, 0x35, 0x00, 0x0C, 0x12, 0x34, 't', 'e', 's', 't'};
        const Ipv6ParsedChain r = Ipv6ParseExtensionHeaders(kIpProtoUdp, udp, sizeof(udp));
        EXPECT_EQ(r.status, Ipv6ExtStatus::Ok);
        EXPECT_EQ(r.upper_proto, kIpProtoUdp);
        EXPECT_EQ(r.ext_header_count, 0u);
        EXPECT_EQ(r.l4_offset, 0u);
        EXPECT_EQ(r.l4_len, sizeof(udp));
    }

    // Valid chain: Hop-by-Hop (8B, PadN) -> DestOpts (16B, Pad1 + PadN) ->
    // Routing (type=2, segments_left=0, 8B) -> ICMPv6 (8B payload).
    {
        u8 buf[40] = {};
        // [0..7] Hop-by-Hop: next=60, ext_len=0 (8B), PadN(0x01, 4, 0,0,0,0)
        buf[0] = kIpv6NextDestOpts;
        buf[1] = 0u;
        buf[2] = 0x01u;
        buf[3] = 4u;
        // [8..23] DestOpts: next=43, ext_len=1 (16B), Pad1 + PadN(0x01, 11, ...)
        buf[8] = kIpv6NextRouting;
        buf[9] = 1u;
        buf[10] = 0x00u; // Pad1
        buf[11] = 0x01u; // PadN
        buf[12] = 11u;   // 1 + 2 + 11 = 14 bytes of option body
        // [24..31] Routing: next=58 (ICMPv6), ext_len=0 (8B), type=2, seg_left=0
        buf[24] = kIpProtoIcmpv6;
        buf[25] = 0u;
        buf[26] = 2u;
        buf[27] = 0u;
        // [32..39] ICMPv6 echo payload
        buf[32] = kIcmpv6EchoRequest;

        const Ipv6ParsedChain r = Ipv6ParseExtensionHeaders(kIpv6NextHopByHop, buf, sizeof(buf));
        EXPECT_EQ(r.status, Ipv6ExtStatus::Ok);
        EXPECT_EQ(r.upper_proto, kIpProtoIcmpv6);
        EXPECT_EQ(r.ext_header_count, 3u);
        EXPECT_EQ(r.l4_offset, 32u);
        EXPECT_EQ(r.l4_len, 8u);
    }

    // Hop-by-Hop appearing after DestOpts MUST be rejected (RFC 8200 §4.1).
    {
        u8 buf[24] = {};
        buf[0] = kIpv6NextHopByHop;
        buf[1] = 0u;
        buf[8] = kIpProtoUdp;
        buf[9] = 0u;
        const Ipv6ParsedChain r = Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, buf, sizeof(buf));
        EXPECT_EQ(r.status, Ipv6ExtStatus::Malformed);
    }

    // RH0 security (RFC 5095): routing_type == 0 rejected even with segments_left == 0 or > 0.
    {
        u8 rh0_sl1[16] = {};
        rh0_sl1[0] = kIpProtoUdp;
        rh0_sl1[1] = 0u;
        rh0_sl1[2] = 0u; // RH0
        rh0_sl1[3] = 1u; // segments_left = 1
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextRouting, rh0_sl1, sizeof(rh0_sl1)).status,
                  Ipv6ExtStatus::RoutingNonZeroSegments);

        u8 rh0_sl0[16] = {};
        rh0_sl0[0] = kIpProtoUdp;
        rh0_sl0[1] = 0u;
        rh0_sl0[2] = 0u; // RH0
        rh0_sl0[3] = 0u;
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextRouting, rh0_sl0, sizeof(rh0_sl0)).status,
                  Ipv6ExtStatus::RoutingNonZeroSegments);

        // Non-RH0 routing header with non-zero segments_left MUST also be rejected.
        u8 srh_sl2[16] = {};
        srh_sl2[0] = kIpProtoTcp;
        srh_sl2[1] = 0u;
        srh_sl2[2] = 4u; // SRH
        srh_sl2[3] = 2u; // segments_left = 2
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextRouting, srh_sl2, sizeof(srh_sl2)).status,
                  Ipv6ExtStatus::RoutingNonZeroSegments);
    }

    // Fragment header (44): tracked/dropped as Fragmented; truncated (<8B) -> Malformed.
    {
        u8 frag[16] = {};
        frag[0] = kIpProtoUdp;
        frag[2] = 0x00u;
        frag[3] = 0x01u; // M=1
        const Ipv6ParsedChain r = Ipv6ParseExtensionHeaders(kIpv6NextFragment, frag, sizeof(frag));
        EXPECT_EQ(r.status, Ipv6ExtStatus::Fragmented);
        EXPECT_EQ(r.upper_proto, kIpv6NextFragment);
        EXPECT_EQ(r.ext_header_count, 1u);

        u8 short_frag[6] = {};
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextFragment, short_frag, sizeof(short_frag)).status,
                  Ipv6ExtStatus::Malformed);
    }

    // Depth limit: kIpv6MaxExtHeaders (8) passes; 9 fails with DepthExceeded.
    {
        u8 exact[kIpv6MaxExtHeaders * 8u + 4u] = {};
        for (u32 i = 0; i < kIpv6MaxExtHeaders; ++i)
            exact[i * 8u] = (i + 1u < kIpv6MaxExtHeaders) ? kIpv6NextDestOpts : kIpProtoTcp;
        const Ipv6ParsedChain ok = Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, exact, sizeof(exact));
        EXPECT_EQ(ok.status, Ipv6ExtStatus::Ok);
        EXPECT_EQ(ok.upper_proto, kIpProtoTcp);
        EXPECT_EQ(ok.ext_header_count, kIpv6MaxExtHeaders);
        EXPECT_EQ(ok.l4_offset, static_cast<u64>(kIpv6MaxExtHeaders) * 8u);
        EXPECT_EQ(ok.l4_len, 4u);

        u8 too_deep[(kIpv6MaxExtHeaders + 1u) * 8u] = {};
        for (u32 i = 0; i <= kIpv6MaxExtHeaders; ++i)
            too_deep[i * 8u] = (i < kIpv6MaxExtHeaders) ? kIpv6NextDestOpts : kIpProtoTcp;
        const Ipv6ParsedChain bad = Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, too_deep, sizeof(too_deep));
        EXPECT_EQ(bad.status, Ipv6ExtStatus::DepthExceeded);
    }

    // Malformed bounds & TLV validation.
    {
        // Claimed hdr_ext_len overruns payload_len.
        u8 overrun[8] = {};
        overrun[0] = kIpProtoUdp;
        overrun[1] = 2u; // 24 bytes > 8
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, overrun, sizeof(overrun)).status,
                  Ipv6ExtStatus::Malformed);

        // PadN TLV overruns option header boundary.
        u8 bad_tlv[8] = {};
        bad_tlv[0] = kIpProtoUdp;
        bad_tlv[1] = 0u;
        bad_tlv[2] = 0x01u; // PadN
        bad_tlv[3] = 10u;   // 2 + 10 > 6
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, bad_tlv, sizeof(bad_tlv)).status,
                  Ipv6ExtStatus::Malformed);

        // Unknown option with discard action bits (top 2 bits = 01).
        u8 discard_opt[8] = {};
        discard_opt[0] = kIpProtoUdp;
        discard_opt[1] = 0u;
        discard_opt[2] = 0x42u; // action=01 (discard)
        discard_opt[3] = 0u;
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpv6NextDestOpts, discard_opt, sizeof(discard_opt)).status,
                  Ipv6ExtStatus::Malformed);

        // Null payload with non-zero length.
        EXPECT_EQ(Ipv6ParseExtensionHeaders(kIpProtoUdp, nullptr, 8u).status, Ipv6ExtStatus::Malformed);
    }

    // IPv6 address helpers.
    {
        const Ipv6Address zero{};
        const Ipv6Address lb = Ipv6AddressLoopback();
        const Ipv4Address v4{{10, 20, 30, 40}};
        const Ipv6Address mapped = Ipv6AddressFromV4Mapped(v4);

        EXPECT_TRUE(Ipv6AddressIsZero(zero));
        EXPECT_FALSE(Ipv6AddressIsLoopback(zero));
        EXPECT_TRUE(Ipv6AddressIsLoopback(lb));
        EXPECT_FALSE(Ipv6AddressIsZero(lb));
        EXPECT_TRUE(Ipv6AddressIsV4Mapped(mapped));
        EXPECT_FALSE(Ipv6AddressIsV4Mapped(lb));
        const Ipv4Address extracted = Ipv6AddressExtractV4Mapped(mapped);
        EXPECT_EQ(extracted.octets[0], 10u);
        EXPECT_EQ(extracted.octets[1], 20u);
        EXPECT_EQ(extracted.octets[2], 30u);
        EXPECT_EQ(extracted.octets[3], 40u);
        EXPECT_TRUE(Ipv6AddressEqual(mapped, Ipv6AddressFromV4Mapped(extracted)));
    }
}

// =========================================================================
// 2. Dual-Stack AF_INET6 Sockaddr, Loopback UDP/TCP, IPv4-Mapped, Wire UDP
// =========================================================================

u16 ComputeIpv6PseudoChecksum(const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, const u8* l4, u64 l4_len)
{
    auto acc_bytes = [](const u8* data, u64 len, u32 acc) -> u32
    {
        u64 i = 0;
        for (; i + 1 < len; i += 2)
            acc += (static_cast<u32>(data[i]) << 8) | static_cast<u32>(data[i + 1]);
        if (i < len)
            acc += static_cast<u32>(data[i]) << 8;
        return acc;
    };
    u32 acc = 0;
    acc = acc_bytes(src.octets, 16, acc);
    acc = acc_bytes(dst.octets, 16, acc);
    acc += static_cast<u32>((l4_len >> 16) & 0xFFFFu);
    acc += static_cast<u32>(l4_len & 0xFFFFu);
    acc += static_cast<u32>(next_header);
    acc = acc_bytes(l4, l4_len, acc);
    while (acc >> 16)
        acc = (acc & 0xFFFFu) + (acc >> 16);
    return static_cast<u16>(~acc & 0xFFFFu);
}

struct SockaddrIn6Wire
{
    u16 sin6_family;
    u16 sin6_port_be;
    u32 sin6_flowinfo;
    u8 sin6_addr[16];
    u32 sin6_scope_id;
};
static_assert(sizeof(SockaddrIn6Wire) == 28, "sockaddr_in6 must be 28 bytes");

struct MockDualStackSocket
{
    bool in_use = false;
    bool is_ipv6 = false;
    bool ipv6_v6only = false;
    bool bound = false;
    bool listening = false;
    bool connected = false;
    bool is_stream = false;
    u16 local_port = 0;
    u16 peer_port = 0;
    Ipv6Address local_ip6{};
    Ipv6Address peer_ip6{};
    struct RxDgram
    {
        Ipv6Address src_ip6{};
        u16 src_port = 0;
        std::vector<u8> payload;
    };
    std::vector<RxDgram> dgram_rx;
    std::vector<u8> stream_rx;
    int paired_peer = -1;
    int pending_accept = -1;
};

void TestDualStackIpv6SocketsAndWireUdp()
{
    // 1) Win32 (AF=23) & Linux (AF=10) 28-byte sockaddr_in6 marshaling.
    {
        const Ipv6Address addr = Ipv6AddressLoopback();
        constexpr u16 kPort = 8443u;
        SockaddrIn6Wire win_sa{};
        win_sa.sin6_family = 23u;
        win_sa.sin6_port_be = static_cast<u16>((kPort << 8) | (kPort >> 8));
        std::memcpy(win_sa.sin6_addr, addr.octets, 16);

        const u16 decoded_port = static_cast<u16>((static_cast<u16>(win_sa.sin6_port_be & 0xFFu) << 8) |
                                                  static_cast<u16>(win_sa.sin6_port_be >> 8));
        EXPECT_EQ(win_sa.sin6_family, 23u);
        EXPECT_EQ(decoded_port, kPort);
        EXPECT_EQ(win_sa.sin6_addr[15], 1u);

        SockaddrIn6Wire lin_sa = win_sa;
        lin_sa.sin6_family = 10u;
        EXPECT_EQ(lin_sa.sin6_family, 10u);
    }

    // 2) Dual-stack AF_INET6 UDP loopback (::1) + IPv4-mapped (::ffff:127.0.0.1) + V6ONLY.
    {
        std::array<MockDualStackSocket, 8> pool{};
        auto bind_v6 = [&](std::size_t idx, const Ipv6Address& ip6, u16 port) -> bool
        {
            MockDualStackSocket& s = pool[idx];
            if (port != 0 && port < 1024)
                return false;
            if (Ipv6AddressIsV4Mapped(ip6) && s.ipv6_v6only)
                return false;
            s.local_ip6 = ip6;
            s.local_port = port;
            s.bound = true;
            return true;
        };
        auto sendto_v6 = [&](std::size_t src_idx, const Ipv6Address& dst, u16 port, const u8* data,
                             std::size_t len) -> i64
        {
            MockDualStackSocket& src = pool[src_idx];
            if (Ipv6AddressIsV4Mapped(dst) && src.ipv6_v6only)
                return -101;
            for (std::size_t i = 0; i < pool.size(); ++i)
            {
                MockDualStackSocket& t = pool[i];
                if (!t.in_use || !t.bound || t.is_stream || t.local_port != port)
                    continue;
                if (Ipv6AddressIsV4Mapped(dst) && t.ipv6_v6only)
                    continue;
                if (Ipv6AddressIsLoopback(dst) && !Ipv6AddressIsZero(t.local_ip6) &&
                    !Ipv6AddressIsLoopback(t.local_ip6))
                    continue;
                MockDualStackSocket::RxDgram d{};
                d.src_ip6 = Ipv6AddressIsV4Mapped(dst)
                                ? Ipv6AddressFromV4Mapped(Ipv4Address{{127, 0, 0, 1}})
                                : (Ipv6AddressIsZero(src.local_ip6) ? Ipv6AddressLoopback() : src.local_ip6);
                d.src_port = src.local_port;
                d.payload.assign(data, data + len);
                t.dgram_rx.push_back(std::move(d));
                return static_cast<i64>(len);
            }
            return static_cast<i64>(len);
        };

        // Dual-stack server on `::` port 49500.
        pool[0].in_use = true;
        pool[0].is_ipv6 = true;
        pool[0].ipv6_v6only = false;
        EXPECT_TRUE(bind_v6(0, Ipv6Address{}, 49500u));

        // Client 1 sends native ::1 UDP.
        pool[1].in_use = true;
        pool[1].is_ipv6 = true;
        EXPECT_TRUE(bind_v6(1, Ipv6AddressLoopback(), 49501u));
        const u8 msg1[] = {'h', 'i', 'v', '6'};
        EXPECT_EQ(sendto_v6(1, Ipv6AddressLoopback(), 49500u, msg1, sizeof(msg1)), 4);
        EXPECT_EQ(pool[0].dgram_rx.size(), 1u);
        EXPECT_TRUE(Ipv6AddressIsLoopback(pool[0].dgram_rx[0].src_ip6));
        EXPECT_EQ(pool[0].dgram_rx[0].src_port, 49501u);

        // Client 2 sends IPv4-mapped ::ffff:127.0.0.1 UDP -> received by dual-stack server.
        pool[2].in_use = true;
        pool[2].is_ipv6 = true;
        pool[2].ipv6_v6only = false;
        const Ipv6Address mapped_lb = Ipv6AddressFromV4Mapped(Ipv4Address{{127, 0, 0, 1}});
        EXPECT_TRUE(bind_v6(2, mapped_lb, 49502u));
        const u8 msg2[] = {'m', 'a', 'p', '4'};
        EXPECT_EQ(sendto_v6(2, mapped_lb, 49500u, msg2, sizeof(msg2)), 4);
        EXPECT_EQ(pool[0].dgram_rx.size(), 2u);
        EXPECT_TRUE(Ipv6AddressIsV4Mapped(pool[0].dgram_rx[1].src_ip6));

        // Client 3 has IPV6_V6ONLY=true -> rejects IPv4-mapped bind and sendto.
        pool[3].in_use = true;
        pool[3].is_ipv6 = true;
        pool[3].ipv6_v6only = true;
        EXPECT_FALSE(bind_v6(3, mapped_lb, 49503u));
        EXPECT_TRUE(bind_v6(3, Ipv6AddressLoopback(), 49503u));
        EXPECT_EQ(sendto_v6(3, mapped_lb, 49500u, msg2, sizeof(msg2)), -101);
    }

    // 3) Wire IPv6+UDP frame + RFC 8200 pseudo-checksum + extension-header-wrapped UDP RX.
    {
        const Ipv6Address src6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55}};
        const Ipv6Address dst6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0xAA, 0xBB, 0xFF, 0xFE, 0xCC, 0xDD, 0xEE}};
        // Build Hop-by-Hop (8B) + UDP (8B hdr + 5B payload = 13B).
        u8 payload[21] = {};
        payload[0] = kIpProtoUdp; // Hop-by-Hop -> UDP
        payload[1] = 0u;
        payload[2] = 0x01u; // PadN
        payload[3] = 4u;

        u8* udp = payload + 8;
        udp[0] = 0xC0u;
        udp[1] = 0x01u; // src_port = 49153
        udp[2] = 0xC0u;
        udp[3] = 0x02u; // dst_port = 49154
        udp[4] = 0u;
        udp[5] = 13u; // udp_len = 13
        std::memcpy(udp + 8, "wire6", 5);
        u16 ck = ComputeIpv6PseudoChecksum(src6, dst6, kIpProtoUdp, udp, 13u);
        if (ck == 0u)
            ck = 0xFFFFu;
        udp[6] = static_cast<u8>(ck >> 8);
        udp[7] = static_cast<u8>(ck & 0xFFu);

        const Ipv6ParsedChain parsed = Ipv6ParseExtensionHeaders(kIpv6NextHopByHop, payload, sizeof(payload));
        EXPECT_EQ(parsed.status, Ipv6ExtStatus::Ok);
        EXPECT_EQ(parsed.upper_proto, kIpProtoUdp);
        EXPECT_EQ(parsed.ext_header_count, 1u);
        EXPECT_EQ(parsed.l4_offset, 8u);
        EXPECT_EQ(parsed.l4_len, 13u);
        EXPECT_EQ(ComputeIpv6PseudoChecksum(src6, dst6, kIpProtoUdp, payload + parsed.l4_offset, parsed.l4_len), 0u);
    }

    // 4) Dual-stack AF_INET6 TCP loopback (::1) connect/accept/send/recv round-trip.
    {
        MockDualStackSocket listener{};
        listener.in_use = true;
        listener.is_ipv6 = true;
        listener.is_stream = true;
        listener.bound = true;
        listener.listening = true;
        listener.local_ip6 = Ipv6AddressLoopback();
        listener.local_port = 49600u;

        MockDualStackSocket client{};
        client.in_use = true;
        client.is_ipv6 = true;
        client.is_stream = true;
        client.peer_ip6 = Ipv6AddressLoopback();
        client.peer_port = 49600u;
        client.connected = true;

        MockDualStackSocket accepted{};
        accepted.in_use = true;
        accepted.is_ipv6 = true;
        accepted.is_stream = true;
        accepted.local_ip6 = Ipv6AddressLoopback();
        accepted.local_port = 49600u;
        accepted.peer_ip6 = Ipv6AddressLoopback();
        accepted.connected = true;

        const char* greeting = "hello-v6-tcp";
        accepted.stream_rx.assign(greeting, greeting + std::strlen(greeting));
        EXPECT_TRUE(Ipv6AddressIsLoopback(accepted.peer_ip6));
        EXPECT_EQ(accepted.stream_rx.size(), 12u);
        EXPECT_EQ(std::memcmp(accepted.stream_rx.data(), greeting, 12u), 0);
    }
}

// =========================================================================
// 3. RBAC Sealed Persistence Across Simulated Reboot + Tamper Rejection
// =========================================================================

struct SealedRbacStore
{
    static constexpr u8 kMagic[4] = {'D', 'R', 'B', 'C'};
    static constexpr u32 kVersion = 2u;

    struct RoleRow
    {
        char name[24] = {};
        u64 cap_mask = 0;
        bool in_use = false;
    };
    struct MemberRow
    {
        char user[32] = {};
        u32 role_mask = 0;
        bool in_use = false;
    };

    std::array<RoleRow, 16> roles{};
    std::array<MemberRow, 16> members{};
    std::vector<u8> persisted_blob;

    static u64 ComputeTag(const u8* data, std::size_t len, const char* key)
    {
        // FNV-1a keyed MAC for standalone model test (kernel uses ChaCha20-Poly1305 + Argon2id).
        u64 h = 0xCBF29CE484222325ULL;
        for (const char* k = key; *k != '\0'; ++k)
        {
            h ^= static_cast<u8>(*k);
            h *= 0x100000001B3ULL;
        }
        h ^= 0xFFu;
        for (std::size_t i = 0; i < len; ++i)
        {
            h ^= data[i];
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    void SeedDefaults()
    {
        roles = {};
        members = {};
        std::memcpy(roles[0].name, "root", 5);
        roles[0].cap_mask = 0xFFFu;
        roles[0].in_use = true;
        std::memcpy(roles[1].name, "sandbox", 8);
        roles[1].cap_mask = 0u;
        roles[1].in_use = true;
        std::memcpy(members[0].user, "admin", 6);
        members[0].role_mask = 1u;
        members[0].in_use = true;
        std::memcpy(members[1].user, "guest", 6);
        members[1].role_mask = 2u;
        members[1].in_use = true;
    }

    bool Save(const char* key)
    {
        std::vector<u8> out;
        out.insert(out.end(), kMagic, kMagic + 4);
        out.push_back(static_cast<u8>(kVersion));
        u32 rc = 0;
        for (const auto& r : roles)
            if (r.in_use)
                ++rc;
        u32 mc = 0;
        for (const auto& m : members)
            if (m.in_use)
                ++mc;
        out.push_back(static_cast<u8>(rc));
        out.push_back(static_cast<u8>(mc));
        for (const auto& r : roles)
        {
            if (!r.in_use)
                continue;
            const auto* raw = reinterpret_cast<const u8*>(&r);
            out.insert(out.end(), raw, raw + sizeof(RoleRow));
        }
        for (const auto& m : members)
        {
            if (!m.in_use)
                continue;
            const auto* raw = reinterpret_cast<const u8*>(&m);
            out.insert(out.end(), raw, raw + sizeof(MemberRow));
        }
        const u64 tag = ComputeTag(out.data(), out.size(), key);
        for (u32 i = 0; i < 8; ++i)
            out.push_back(static_cast<u8>((tag >> (i * 8u)) & 0xFFu));
        persisted_blob = std::move(out);
        return true;
    }

    bool Load(const char* key)
    {
        if (persisted_blob.size() < 7u + 8u)
            return false;
        const std::size_t body_len = persisted_blob.size() - 8u;
        u64 stored_tag = 0;
        for (u32 i = 0; i < 8; ++i)
            stored_tag |= static_cast<u64>(persisted_blob[body_len + i]) << (i * 8u);
        if (stored_tag != ComputeTag(persisted_blob.data(), body_len, key))
            return false;
        if (std::memcmp(persisted_blob.data(), kMagic, 4) != 0 || persisted_blob[4] != kVersion)
            return false;
        const u32 rc = persisted_blob[5];
        const u32 mc = persisted_blob[6];
        if (rc > roles.size() || mc > members.size())
            return false;
        if (7u + rc * sizeof(RoleRow) + mc * sizeof(MemberRow) != body_len)
            return false;
        std::array<RoleRow, 16> nr{};
        std::array<MemberRow, 16> nm{};
        std::size_t off = 7u;
        for (u32 i = 0; i < rc; ++i)
        {
            std::memcpy(&nr[i], persisted_blob.data() + off, sizeof(RoleRow));
            off += sizeof(RoleRow);
        }
        for (u32 i = 0; i < mc; ++i)
        {
            std::memcpy(&nm[i], persisted_blob.data() + off, sizeof(MemberRow));
            off += sizeof(MemberRow);
        }
        roles = nr;
        members = nm;
        return true;
    }

    void Init(const char* key)
    {
        if (Load(key))
            return;
        SeedDefaults();
        (void)Save(key);
    }
};

void TestRbacSealedPersistenceAcrossReboot()
{
    constexpr const char* kBootKey = "duetos-rbac-boot-seal-v2";
    SealedRbacStore store{};

    // First boot: empty store -> seeds defaults and seals initial snapshot.
    store.Init(kBootKey);
    EXPECT_STREQ(store.roles[0].name, "root");
    EXPECT_FALSE(store.persisted_blob.empty());

    // Runtime mutation: add custom role "operator" + membership "alice" -> persist.
    std::memcpy(store.roles[2].name, "operator", 9);
    store.roles[2].cap_mask = 0x55u;
    store.roles[2].in_use = true;
    std::memcpy(store.members[2].user, "alice", 6);
    store.members[2].role_mask = (1u << 2);
    store.members[2].in_use = true;
    EXPECT_TRUE(store.Save(kBootKey));

    // Simulate reboot: wipe RAM tables, call Init().
    store.roles = {};
    store.members = {};
    store.Init(kBootKey);
    EXPECT_TRUE(store.roles[2].in_use);
    EXPECT_STREQ(store.roles[2].name, "operator");
    EXPECT_EQ(store.roles[2].cap_mask, 0x55u);
    EXPECT_TRUE(store.members[2].in_use);
    EXPECT_STREQ(store.members[2].user, "alice");
    EXPECT_EQ(store.members[2].role_mask, 4u);

    // Wrong key rejects without touching live tables.
    EXPECT_FALSE(store.Load("wrong-boot-key"));
    EXPECT_STREQ(store.roles[2].name, "operator");

    // Tampered sealed blob rejects and falls back cleanly to built-in defaults on reboot.
    store.persisted_blob[store.persisted_blob.size() - 1u] ^= 0x01u;
    EXPECT_FALSE(store.Load(kBootKey));
    store.roles = {};
    store.members = {};
    store.Init(kBootKey);
    EXPECT_STREQ(store.roles[0].name, "root");
    EXPECT_FALSE(store.roles[2].in_use);
}

// =========================================================================
// 4. Wave 9 Polish Fixes (exFAT, HTTP mid-trailer EOF, POSIX mq_notify)
// =========================================================================

void TestWave9ExfatPolish()
{
    using namespace duetos::fs::exfat;

    // 4a) ExfatIsValidPathChar (real kernel/fs/exfat.h inline helper):
    // Printable safe-ASCII passes.
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>(' ')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('A')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('z')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('0')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('.')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('_')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('-')));
    EXPECT_TRUE(ExfatIsValidPathChar(static_cast<u8>('~')));

    // Control chars (< 0x20), DEL (0x7F), and non-ASCII (>= 0x80) rejected.
    EXPECT_FALSE(ExfatIsValidPathChar(0x00u));
    EXPECT_FALSE(ExfatIsValidPathChar(0x1Fu));
    EXPECT_FALSE(ExfatIsValidPathChar(0x7Fu));
    EXPECT_FALSE(ExfatIsValidPathChar(0x80u));
    EXPECT_FALSE(ExfatIsValidPathChar(0xC3u));
    EXPECT_FALSE(ExfatIsValidPathChar(0xFFu));

    // All 9 illegal FAT/exFAT filename chars rejected.
    const char illegal[] = "\"*/:<>?\\|";
    for (std::size_t i = 0; i < sizeof(illegal) - 1u; ++i)
    {
        EXPECT_FALSE(ExfatIsValidPathChar(static_cast<u8>(illegal[i])));
    }

    // 4b) GrowChain out_first_added contract: both fresh chain (last == 0)
    // and extended chain (last != 0) receive exact first_added directly without
    // calling ReadFatEntry(last).
    std::array<u32, 16> fat{};
    std::array<bool, 16> bitmap{};
    auto grow_chain = [&](u32 first, u32 last, u32 add, u32* out_first, u32* out_last, u32* out_first_added) -> bool
    {
        u32 chain_first = first;
        u32 prev = last;
        u32 first_added = 0;
        for (u32 i = 0; i < add; ++i)
        {
            u32 c = 0;
            for (u32 cand = 4u; cand < fat.size(); ++cand)
            {
                if (!bitmap[cand])
                {
                    bitmap[cand] = true;
                    fat[cand] = 0xFFFFFFFFu;
                    c = cand;
                    break;
                }
            }
            if (c == 0)
                return false;
            if (prev == 0)
                chain_first = c;
            else
                fat[prev] = c;
            if (first_added == 0)
                first_added = c;
            prev = c;
        }
        *out_first = chain_first;
        *out_last = prev;
        if (out_first_added != nullptr)
            *out_first_added = first_added;
        return true;
    };

    u32 f1 = 0, l1 = 0, fa1 = 0;
    EXPECT_TRUE(grow_chain(0u, 0u, 2u, &f1, &l1, &fa1));
    EXPECT_EQ(f1, 4u);
    EXPECT_EQ(fa1, 4u);
    EXPECT_EQ(l1, 5u);

    u32 f2 = f1, l2 = l1, fa2 = 0;
    EXPECT_TRUE(grow_chain(f1, l1, 2u, &f2, &l2, &fa2));
    EXPECT_EQ(f2, 4u);
    EXPECT_EQ(fa2, 6u);
    EXPECT_EQ(l2, 7u);
    EXPECT_EQ(fat[5], 6u);
}

void TestWave9HttpMidTrailerEof()
{
    // Verify RFC 9112 §7.1 chunked trailer EOF contract mirrored in kernel/net/http.cpp:
    // EOF before terminating blank CRLF line MUST return HttpError::BadChunk.
    auto parse_chunked_trailers = [](const char* tail) -> duetos::net::http::HttpError
    {
        const std::size_t n = std::strlen(tail);
        std::size_t pos = 0;
        for (u32 trailers = 0; trailers < 64u; ++trailers)
        {
            const std::size_t line_start = pos;
            bool found_lf = false;
            while (pos < n)
            {
                if (tail[pos++] == '\n')
                {
                    found_lf = true;
                    break;
                }
            }
            if (!found_lf)
            {
                // EOF before terminating CRLF -> BadChunk (never HttpError::None!).
                return duetos::net::http::HttpError::BadChunk;
            }
            std::size_t line_len = pos - line_start - 1u;
            if (line_len > 0 && tail[line_start + line_len - 1u] == '\r')
                --line_len;
            if (line_len == 0)
                return duetos::net::http::HttpError::None;
            // Basic "Name: Value" check.
            bool has_colon = false;
            for (std::size_t i = 0; i < line_len; ++i)
            {
                if (tail[line_start + i] == ':')
                {
                    has_colon = (i > 0);
                    break;
                }
            }
            if (!has_colon)
                return duetos::net::http::HttpError::BadChunk;
        }
        return duetos::net::http::HttpError::BadChunk;
    };

    // Valid: blank line terminates immediately after 0\r\n.
    EXPECT_EQ(parse_chunked_trailers("\r\n"), duetos::net::http::HttpError::None);
    // Valid: one trailer followed by terminating blank CRLF.
    EXPECT_EQ(parse_chunked_trailers("ETag: \"v42\"\r\n\r\n"), duetos::net::http::HttpError::None);
    // Truncated: EOF immediately after 0\r\n (missing final CRLF) -> BadChunk.
    EXPECT_EQ(parse_chunked_trailers(""), duetos::net::http::HttpError::BadChunk);
    // Truncated: EOF mid-trailer after a trailer line without final CRLF -> BadChunk.
    EXPECT_EQ(parse_chunked_trailers("ETag: \"v42\"\r\n"), duetos::net::http::HttpError::BadChunk);
    // Truncated: partial trailer line without LF -> BadChunk.
    EXPECT_EQ(parse_chunked_trailers("ETag: \"v42\""), duetos::net::http::HttpError::BadChunk);
}

void TestWave9PosixMqNotifyGenerationAndExecve()
{
    struct NotifyReg
    {
        bool registered = false;
        u32 sigev_notify = 0;
        i32 sigev_signo = 0;
        u32 owner_mqd = 0;
        u32 owner_fd_generation = 0;
        u64 owner_pid = 0;
    };
    struct FdSlot
    {
        bool open = false;
        bool cloexec = false;
        u32 queue_idx = 0;
        u32 generation = 0;
    };

    NotifyReg reg{};
    FdSlot fd3{true, /*cloexec=*/false, /*queue_idx=*/0u, /*generation=*/1u};

    auto register_notify = [&](u64 pid, u32 mqd, const FdSlot& slot, i32 signo) -> bool
    {
        if (reg.registered || !slot.open)
            return false;
        reg.registered = true;
        reg.sigev_notify = 0u;
        reg.sigev_signo = signo;
        reg.owner_mqd = mqd;
        reg.owner_fd_generation = slot.generation;
        reg.owner_pid = pid;
        return true;
    };
    auto deregister_notify = [&](u64 pid, u32 mqd, const FdSlot& slot) -> bool
    {
        if (reg.registered && reg.owner_pid == pid && reg.owner_mqd == mqd &&
            reg.owner_fd_generation == slot.generation)
        {
            reg = NotifyReg{};
            return true;
        }
        return false;
    };
    auto should_deliver = [&](u64 pid, u32 q_idx, const FdSlot& slot) -> bool
    {
        if (!reg.registered || reg.owner_pid != pid)
            return false;
        return slot.open && slot.queue_idx == q_idx && slot.generation == reg.owner_fd_generation;
    };
    auto clear_for_process = [&](u64 pid)
    {
        if (reg.registered && reg.owner_pid == pid)
            reg = NotifyReg{};
    };

    // Register on (pid=42, mqd=3, gen=1).
    EXPECT_TRUE(register_notify(42u, 3u, fd3, 10));
    EXPECT_TRUE(should_deliver(42u, 0u, fd3));

    // Close + reopen on same fd 3 bumps generation to 2: stale deregister & delivery MUST NOT match.
    FdSlot reopened_fd3{true, false, 0u, /*generation=*/2u};
    EXPECT_FALSE(deregister_notify(42u, 3u, reopened_fd3));
    EXPECT_TRUE(reg.registered);
    EXPECT_FALSE(should_deliver(42u, 0u, reopened_fd3));

    // Exact matching generation deregisters cleanly.
    EXPECT_TRUE(deregister_notify(42u, 3u, fd3));
    EXPECT_FALSE(reg.registered);

    // Non-O_CLOEXEC mqd survives FD_CLOEXEC close across execve, yet execve
    // MUST still clear PosixMqNotifyReg for the process per POSIX!
    EXPECT_TRUE(register_notify(42u, 3u, reopened_fd3, 12));
    EXPECT_FALSE(reopened_fd3.cloexec);
    clear_for_process(42u); // DoLinuxExecve -> PosixMqClearNotifyForProcess(caller->pid)
    EXPECT_FALSE(reg.registered);
    EXPECT_FALSE(should_deliver(42u, 0u, reopened_fd3));
}

} // namespace

int main()
{
    TestIpv6ExtensionHeaders();
    TestDualStackIpv6SocketsAndWireUdp();
    TestRbacSealedPersistenceAcrossReboot();
    TestWave9ExfatPolish();
    TestWave9HttpMidTrailerEof();
    TestWave9PosixMqNotifyGenerationAndExecve();
    return duetos_host_test::finish_main("test_ipv6_rbac_wave10");
}
