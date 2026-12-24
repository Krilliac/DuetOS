// tests/host/test_net_ipv6_http_wave23.cpp
//
// Covers:
//   - kernel/net/ipv6_wire.{h,cpp} (RFC 4861 RS/RA/PIO/MTU + RFC 8106 RDNSS + SLAAC table)
//   - kernel/net/ipv6.{h,cpp}      (RA ingestion, SLAAC global addr Echo/NS/TCP, Ipv6SendTcpSegment, Ipv6TcpSelfTest)
//   - kernel/net/tcp.{h,cpp}, kernel/net/tcp_segment.cpp (native IPv6 TCB + RFC 8200 TCP demux/TX)
//   - kernel/net/http.{h,cpp}, kernel/net/http_pool.{h,cpp} (keep-alive pool + RFC 7234/9111 cache)
//
// Compiles cleanly under both Clang-18 (`-Werror`) with full network stack
// (`DUETOS_ENABLE_IPV6_WIRE_HOOK=1`) and MSVC (`/W4 /WX`) in portable mode.

#include "host_test_helper.h"

#include "debug/probes.h"
#include "fs/fat32.h"
#include "net/http.h"
#include "net/http_pool.h"
#include "net/ipv6_wire.h"
#if defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
#include "net/firewall.h"
#include "net/ipv6.h"
#include "net/stack.h"
#include "net/tcp.h"
#endif

#include <cstring>
#include <string>
#include <vector>

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void*, u64)
{
    return -1;
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return false;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64)
{
    return -1;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char*, const char*, const void*, u64)
{
    return Fat32ReplaceStatus::Invalid;
}
} // namespace duetos::fs::fat32

#if !defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug
#endif

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::http;
using namespace duetos::net::ipv6;

void WriteBe16Local(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void WriteBe32Local(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void RecomputeIcmpv6Checksum(const Ipv6Address& src, const Ipv6Address& dst, u8* icmp, usize len)
{
    icmp[2] = 0u;
    icmp[3] = 0u;
    const u16 ck = ComputePseudoChecksum(src, dst, kIpProtoIcmpv6, icmp, len);
    WriteBe16Local(icmp + 2u, ck);
}

// =========================================================================
// 1. IPv6 SLAAC RS / RA / PIO / MTU / RDNSS & Bounded SLAAC Table
// =========================================================================

void TestIpv6SlaacRsRaAndRejections()
{
    const MacAddress host_mac{{0x52u, 0x54u, 0x00u, 0x12u, 0x34u, 0x56u}};
    const MacAddress rtr_mac{{0x52u, 0x54u, 0x00u, 0xAAu, 0xBBu, 0x01u}};
    const Ipv6Address host_ll = DeriveLinkLocalFromMac(host_mac);
    const Ipv6Address rtr_ll = DeriveLinkLocalFromMac(rtr_mac);
    const Ipv6Address all_nodes{{0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u}};
    const Ipv6Address all_rtrs = AllRoutersMulticastIp();
    const Ipv6Address prefix1{{0x20u, 0x01u, 0x0Du, 0xB8u, 0x00u, 0x01u, 0x00u, 0x01u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}};
    const Ipv6Address prefix2{{0x20u, 0x01u, 0x0Du, 0xB8u, 0x00u, 0x02u, 0x00u, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}};
    const Ipv6Address dns1{{0x20u, 0x01u, 0x48u, 0x60u, 0x48u, 0x60u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x88u, 0x88u}};
    const Ipv6Address dns2{{0x20u, 0x01u, 0x48u, 0x60u, 0x48u, 0x60u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x88u, 0x44u}};
    const Ipv6Address unspec{};

    // 1a. Router Solicitation (type 133) with specified src includes SLLA; unspecified omits SLLA.
    u8 rs_frame[128] = {};
    usize rs_len = 0u;
    EXPECT_TRUE(BuildRouterSolicitationFrame(host_mac, host_ll, rs_frame, sizeof(rs_frame), &rs_len));
    EXPECT_EQ(rs_len, kEthHeaderBytes + kIpv6FixedHeaderBytes + kNdpRsMinMessageBytes + kNdpOptLlAddrBytes);
    EXPECT_EQ(rs_frame[0], 0x33u);
    EXPECT_EQ(rs_frame[1], 0x33u);
    EXPECT_EQ(rs_frame[5], 0x02u);
    ParsedIpv6WireFrame rs_parsed{};
    EXPECT_EQ(ParseAndValidateIpv6Frame(rs_frame, rs_len, &rs_parsed), WireDemuxStatus::Ok);
    EXPECT_EQ(rs_parsed.upper_proto, kIpProtoIcmpv6);
    EXPECT_EQ(rs_parsed.icmpv6_type, ipv6::kIcmpv6RouterSolicit);
    EXPECT_EQ(rs_parsed.ipv6.hop_limit, 255u);
    EXPECT_TRUE(Ipv6AddressEqual(rs_parsed.ipv6.dst, all_rtrs));

    // Unspecified source MUST NOT include SLLA (RFC 4861 §4.1).
    u8 rs_icmp[32] = {};
    usize rs_icmp_len = 0u;
    EXPECT_FALSE(BuildRouterSolicitationIcmp(unspec, all_rtrs, &host_mac, rs_icmp, sizeof(rs_icmp), &rs_icmp_len));
    EXPECT_TRUE(BuildRouterSolicitationFrame(host_mac, unspec, rs_frame, sizeof(rs_frame), &rs_len));
    EXPECT_EQ(rs_len, kEthHeaderBytes + kIpv6FixedHeaderBytes + kNdpRsMinMessageBytes);

    // 1b. Router Advertisement (type 134) full round-trip: SLLA + 2 PIOs + MTU + 2 RDNSS servers.
    RouterAdvertisement ra_in{};
    ra_in.cur_hop_limit = 64u;
    ra_in.flags = static_cast<u8>(kNdpRaFlagManaged | kNdpRaFlagOther);
    ra_in.router_lifetime = 1800u;
    ra_in.reachable_time_ms = 30000u;
    ra_in.retrans_timer_ms = 1000u;
    ra_in.has_source_lladdr = true;
    ra_in.source_lladdr = rtr_mac;
    ra_in.prefix_count = 2u;
    ra_in.prefixes[0] = RaPrefixInfo{prefix1, 64u, true, true, 86400u, 14400u};
    ra_in.prefixes[1] = RaPrefixInfo{prefix2, 64u, true, false, 3600u, 1800u}; // A=0 (non-autonomous)
    ra_in.has_mtu = true;
    ra_in.mtu = 1480u;
    ra_in.rdnss.lifetime = 3600u;
    ra_in.rdnss.server_count = 2u;
    ra_in.rdnss.servers[0] = dns1;
    ra_in.rdnss.servers[1] = dns2;

    u8 ra_frame[256] = {};
    usize ra_frame_len = 0u;
    const MacAddress all_nodes_mac = DeriveMulticastMac(all_nodes);
    EXPECT_TRUE(BuildRouterAdvertisementFrame(rtr_mac, all_nodes_mac, rtr_ll, all_nodes, ra_in, ra_frame,
                                              sizeof(ra_frame), &ra_frame_len));

    u32 ra_cb_hits = 0u;
    NdpCache ndp{};
    ndp.Reset();
    WireDemuxCallbacks cbs{};
    cbs.ctx = &ra_cb_hits;
    cbs.on_ra = [](void* ctx, const ParsedIpv6WireFrame&, const RouterAdvertisement& r)
    {
        if (r.prefix_count == 2u && r.has_mtu && r.mtu == 1480u && r.rdnss.server_count == 2u)
        {
            ++(*static_cast<u32*>(ctx));
        }
    };
    ParsedIpv6WireFrame ra_parsed{};
    EXPECT_EQ(DemuxIpv6WireFrame(0u, ra_frame, ra_frame_len, 100u, &ndp, &cbs, &ra_parsed), WireDemuxStatus::Ok);
    EXPECT_EQ(ra_cb_hits, 1u);
    NdpEntry rtr_entry{};
    EXPECT_TRUE(ndp.Lookup(0u, rtr_ll, 101u, &rtr_entry));
    EXPECT_TRUE(rtr_entry.is_router);

    const u8* icmp_ptr = ra_frame + ra_parsed.payload_offset;
    const usize icmp_len = ra_parsed.payload_len;
    RouterAdvertisement ra_out{};
    EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, icmp_ptr, icmp_len, &ra_out), NdpParseStatus::Ok);
    EXPECT_EQ(ra_out.cur_hop_limit, 64u);
    EXPECT_EQ(ra_out.flags, static_cast<u8>(kNdpRaFlagManaged | kNdpRaFlagOther));
    EXPECT_EQ(ra_out.router_lifetime, 1800u);
    EXPECT_EQ(ra_out.reachable_time_ms, 30000u);
    EXPECT_EQ(ra_out.retrans_timer_ms, 1000u);
    EXPECT_TRUE(ra_out.has_source_lladdr);
    EXPECT_EQ(std::memcmp(ra_out.source_lladdr.octets, rtr_mac.octets, 6u), 0);
    EXPECT_EQ(ra_out.prefix_count, 2u);
    EXPECT_TRUE(Ipv6AddressEqual(ra_out.prefixes[0].prefix, prefix1));
    EXPECT_TRUE(ra_out.prefixes[0].on_link);
    EXPECT_TRUE(ra_out.prefixes[0].autonomous);
    EXPECT_EQ(ra_out.prefixes[0].valid_lifetime, 86400u);
    EXPECT_EQ(ra_out.prefixes[0].preferred_lifetime, 14400u);
    EXPECT_FALSE(ra_out.prefixes[1].autonomous);
    EXPECT_TRUE(ra_out.has_mtu);
    EXPECT_EQ(ra_out.mtu, 1480u);
    EXPECT_EQ(ra_out.rdnss.lifetime, 3600u);
    EXPECT_EQ(ra_out.rdnss.server_count, 2u);
    EXPECT_TRUE(Ipv6AddressEqual(ra_out.rdnss.servers[0], dns1));
    EXPECT_TRUE(Ipv6AddressEqual(ra_out.rdnss.servers[1], dns2));

    // 1c. Hostile RA parser rejections:
    std::vector<u8> raw(icmp_ptr, icmp_ptr + icmp_len);
    // Bad hop limit (64 != 255).
    EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 64u, raw.data(), raw.size(), &ra_out),
              NdpParseStatus::BadHopLimit);
    // Non-link-local source (2001:db8::1).
    Ipv6Address global_src = prefix1;
    global_src.octets[15] = 1u;
    EXPECT_EQ(ParseRouterAdvertisement(global_src, all_nodes, 255u, raw.data(), raw.size(), &ra_out),
              NdpParseStatus::InvalidSource);
    // Truncated RA (< 16 bytes).
    EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, raw.data(), 15u, &ra_out), NdpParseStatus::Truncated);
    // Non-zero ICMP code.
    {
        auto bad = raw;
        bad[1] = 1u;
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad.data(), bad.size());
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::BadCode);
    }
    // Corrupt checksum.
    {
        auto bad = raw;
        bad[7] ^= 0xFFu;
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::BadChecksum);
    }
    // Invalid PIO lifetime: preferred_lifetime > valid_lifetime -> InvalidLifetime.
    {
        auto bad = raw;
        const usize pio_off = kNdpRaMinMessageBytes + kNdpOptLlAddrBytes;
        WriteBe32Local(bad.data() + pio_off + 4u, 500u);  // valid = 500
        WriteBe32Local(bad.data() + pio_off + 8u, 1000u); // preferred = 1000 > valid
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad.data(), bad.size());
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::InvalidLifetime);
    }
    // PIO bad length (len=3 instead of 4) -> MalformedOption.
    {
        auto bad = raw;
        const usize pio_off = kNdpRaMinMessageBytes + kNdpOptLlAddrBytes;
        bad[pio_off + 1u] = 3u;
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad.data(), bad.size());
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::MalformedOption);
    }
    // Zero-length option trap -> MalformedOption.
    {
        auto bad = raw;
        bad[kNdpRaMinMessageBytes + 1u] = 0u;
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad.data(), bad.size());
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::MalformedOption);
    }
    // CVE Class L option overrun (option claims 200*8 = 1600 bytes) -> MalformedOption.
    {
        auto bad = raw;
        bad[kNdpRaMinMessageBytes + 1u] = 200u;
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad.data(), bad.size());
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::MalformedOption);
    }
    // MTU < 1280 -> MalformedOption.
    {
        auto bad = raw;
        const usize mtu_off = kNdpRaMinMessageBytes + kNdpOptLlAddrBytes + 2u * kNdpOptPioBytes;
        WriteBe32Local(bad.data() + mtu_off + 4u, 1200u);
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad.data(), bad.size());
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad.data(), bad.size(), &ra_out),
                  NdpParseStatus::MalformedOption);
    }
    // RDNSS invalid even length (len=4 -> 32 bytes, not 8 + 16*N) -> MalformedOption.
    {
        u8 bad_rdnss[kNdpRaMinMessageBytes + 32u] = {};
        bad_rdnss[0] = ipv6::kIcmpv6RouterAdvert;
        bad_rdnss[16] = kNdpOptRdnss;
        bad_rdnss[17] = 4u; // even length is illegal per RFC 8106 §5.1
        RecomputeIcmpv6Checksum(rtr_ll, all_nodes, bad_rdnss, sizeof(bad_rdnss));
        EXPECT_EQ(ParseRouterAdvertisement(rtr_ll, all_nodes, 255u, bad_rdnss, sizeof(bad_rdnss), &ra_out),
                  NdpParseStatus::MalformedOption);
    }

    // 1d. SLAAC derivation & bounded address table + expiration.
    SlaacTable slaac{};
    slaac.Reset();
    EXPECT_EQ(slaac.IngestRaPacket(0u, host_mac, rtr_ll, all_nodes, 255u, raw.data(), raw.size(), 1000u),
              NdpParseStatus::Ok);
    const Ipv6Address derived1 = DeriveSlaacAddress(prefix1, host_mac);
    const Ipv6Address derived2 = DeriveSlaacAddress(prefix2, host_mac);
    EXPECT_EQ(derived1.octets[0], 0x20u);
    EXPECT_EQ(derived1.octets[8], static_cast<u8>(host_mac.octets[0] ^ 0x02u));
    EXPECT_EQ(derived1.octets[11], 0xFFu);
    EXPECT_EQ(derived1.octets[12], 0xFEu);
    EXPECT_TRUE(slaac.HasAddress(0u, derived1, 1000u));
    EXPECT_FALSE(slaac.HasAddress(0u, derived2, 1000u)); // prefix2 had A=0

    // Fill the remaining 3 of kMaxSlaacAddresses (4). A default router's advertisement of which nothing is configured
    // still gets the one place beyond them, and the next such advertisement takes that place: never more than 5.
    for (u8 idx = 2u; idx <= 6u; ++idx)
    {
        RouterAdvertisement extra{};
        extra.router_ip = rtr_ll;
        extra.router_lifetime = 600u;
        extra.prefix_count = 1u;
        Ipv6Address px = prefix1;
        px.octets[7] = idx;
        extra.prefixes[0] = RaPrefixInfo{px, 64u, true, true, 100u, 50u};
        EXPECT_TRUE(slaac.ApplyRa(0u, host_mac, extra, 1000u));
    }
    SlaacAddressEntry snap[kSlaacTableSlots + 1u] = {};
    EXPECT_EQ(slaac.SnapshotAddresses(0u, 1000u, snap, kSlaacTableSlots + 1u), kSlaacTableSlots);
    for (u8 idx = 2u; idx <= 6u; ++idx)
    {
        Ipv6Address px = prefix1;
        px.octets[7] = idx;
        EXPECT_EQ(slaac.HasAddress(0u, DeriveSlaacAddress(px, host_mac), 1000u), idx != 5u);
    }

    // Source selection chooses matching /64 SLAAC global over link-local for global destinations.
    Ipv6Address dst_global = prefix1;
    dst_global.octets[15] = 0x99u;
    Ipv6Address chosen{};
    EXPECT_TRUE(slaac.SelectSourceAddress(0u, dst_global, host_ll, 1000u, &chosen));
    EXPECT_TRUE(Ipv6AddressEqual(chosen, derived1));
    EXPECT_TRUE(slaac.SelectSourceAddress(0u, rtr_ll, host_ll, 1000u, &chosen));
    EXPECT_TRUE(Ipv6AddressEqual(chosen, host_ll));

    // Aging past 100s (10,000 ticks) expires the 4 short-lived prefixes while keeping prefix1 (86400s).
    EXPECT_EQ(slaac.Age(1000u + 100u * kNdpTicksPerSecond), 4u);
    EXPECT_EQ(slaac.SnapshotAddresses(0u, 1000u + 100u * kNdpTicksPerSecond, snap, kSlaacTableSlots + 1u), 1u);
    EXPECT_TRUE(slaac.HasAddress(0u, derived1, 1000u + 100u * kNdpTicksPerSecond));

    // valid_lifetime == 0 deprecates an existing prefix; RFC 4862 5.5.3 (e) leaves the address valid for two hours.
    RouterAdvertisement withdraw{};
    withdraw.router_ip = rtr_ll;
    withdraw.router_lifetime = 0u;
    withdraw.prefix_count = 1u;
    withdraw.prefixes[0] = RaPrefixInfo{prefix1, 64u, true, true, 0u, 0u};
    EXPECT_TRUE(slaac.ApplyRa(0u, host_mac, withdraw, 2000u));
    EXPECT_TRUE(slaac.HasAddress(0u, derived1, 2000u));
    EXPECT_FALSE(slaac.HasAddress(0u, derived1, 2000u + 7200u * kNdpTicksPerSecond));

    // GlobalSlaac* round-trip + NetIpv6WireSelfTest().
    GlobalSlaacReset();
    EXPECT_EQ(GlobalSlaacIngestRa(0u, host_mac, rtr_ll, all_nodes, 255u, raw.data(), raw.size(), 50u),
              NdpParseStatus::Ok);
    EXPECT_TRUE(GlobalSlaacHasAddress(0u, derived1, 50u));
    GlobalSlaacReset();
    NetIpv6WireSelfTest();
}

// =========================================================================
// 2. Live Ipv6HandleIncoming RA -> SLAAC + IPv6 TCP Handshake & Data Flow
// =========================================================================

#if defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
struct CapturedFrame
{
    std::vector<u8> bytes;
};

struct WireCapture
{
    std::vector<CapturedFrame> frames;
};

bool CaptureTxCb(void* ctx, u32, const void* frame, u64 len)
{
    auto* cap = static_cast<WireCapture*>(ctx);
    const auto* p = static_cast<const u8*>(frame);
    cap->frames.push_back(CapturedFrame{std::vector<u8>(p, p + len)});
    return true;
}

void TestIpv6SlaacAndTcpFullStack()
{
    NetStackInit();
    firewall::FwInit();
    GlobalNdpReset();
    GlobalSlaacReset();

    const MacAddress our_mac{{0x52u, 0x54u, 0x00u, 0x33u, 0x44u, 0x55u}};
    const MacAddress rtr_mac{{0x52u, 0x54u, 0x00u, 0xAAu, 0xBBu, 0xCCu}};
    const MacAddress peer_mac{{0x52u, 0x54u, 0x00u, 0x66u, 0x77u, 0x88u}};
    const Ipv4Address our_v4{{10u, 0u, 2u, 15u}};
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(our_mac);
    const Ipv6Address rtr_ll = DeriveLinkLocalFromMac(rtr_mac);
    const Ipv6Address all_nodes{{0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u}};
    const Ipv6Address prefix64{{0x20u, 0x01u, 0x0Du, 0xB8u, 0x23u, 0x23u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}};
    const Ipv6Address our_slaac = DeriveSlaacAddress(prefix64, our_mac);
    const Ipv6Address peer_global = DeriveSlaacAddress(prefix64, peer_mac);

    WireCapture cap{};
    NetInterfaceBinding binding = kInvalidNetInterfaceBinding;
    EXPECT_TRUE(NetStackBindInterfaceOwned(0u, our_mac, our_v4, CaptureTxCb, &cap, &binding));

    // 2a. Ipv6SendRouterSolicitation emits valid RS to ff02::2 / 33:33:00:00:00:02.
    EXPECT_TRUE(Ipv6SendRouterSolicitation(0u));
    EXPECT_EQ(cap.frames.size(), 1u);
    if (!cap.frames.empty())
    {
        ParsedIpv6WireFrame rs_p{};
        EXPECT_EQ(ParseAndValidateIpv6Frame(cap.frames[0].bytes.data(), cap.frames[0].bytes.size(), &rs_p),
                  WireDemuxStatus::Ok);
        EXPECT_EQ(rs_p.icmpv6_type, ipv6::kIcmpv6RouterSolicit);
        EXPECT_EQ(rs_p.ipv6.hop_limit, 255u);
        EXPECT_TRUE(Ipv6AddressEqual(rs_p.ipv6.src, our_ll));
        EXPECT_TRUE(Ipv6AddressEqual(rs_p.ipv6.dst, AllRoutersMulticastIp()));
    }

    // 2b. Inject RA into Ipv6HandleIncoming -> SLAAC global address installed on iface 0.
    RouterAdvertisement ra{};
    ra.cur_hop_limit = 64u;
    ra.router_lifetime = 1800u;
    ra.has_source_lladdr = true;
    ra.source_lladdr = rtr_mac;
    ra.prefix_count = 1u;
    ra.prefixes[0] = RaPrefixInfo{prefix64, 64u, true, true, 7200u, 3600u};
    ra.has_mtu = true;
    ra.mtu = 1500u;
    u8 ra_frame[192] = {};
    usize ra_len = 0u;
    EXPECT_TRUE(BuildRouterAdvertisementFrame(rtr_mac, DeriveMulticastMac(all_nodes), rtr_ll, all_nodes, ra, ra_frame,
                                              sizeof(ra_frame), &ra_len));
    EXPECT_TRUE(Ipv6HandleIncoming(0u, ra_frame, ra_len));
    EXPECT_TRUE(Ipv6InterfaceHasAddress(0u, our_ll));
    EXPECT_TRUE(Ipv6InterfaceHasAddress(0u, our_slaac));
    Ipv6Address globals[kMaxSlaacAddresses] = {};
    EXPECT_EQ(Ipv6InterfaceGlobalAddresses(0u, globals, kMaxSlaacAddresses), 1u);
    EXPECT_TRUE(Ipv6AddressEqual(globals[0], our_slaac));

    // 2c. Echo Request and Neighbor Solicitation targeting our SLAAC global address are answered!
    {
        cap.frames.clear();
        u8 echo_frame[14 + 40 + 12] = {};
        std::memcpy(echo_frame, our_mac.octets, 6u);
        std::memcpy(echo_frame + 6u, peer_mac.octets, 6u);
        echo_frame[12] = 0x86u;
        echo_frame[13] = 0xDDu;
        Ipv6HeaderBuild(echo_frame + 14u, peer_global, our_slaac, kIpProtoIcmpv6, 12u, 64u);
        u8* icmp = echo_frame + 54u;
        icmp[0] = kIcmpv6EchoRequest;
        icmp[4] = 0x12u;
        icmp[5] = 0x34u;
        icmp[8] = 'v';
        icmp[9] = '6';
        icmp[10] = 'o';
        icmp[11] = 'k';
        RecomputeIcmpv6Checksum(peer_global, our_slaac, icmp, 12u);
        EXPECT_TRUE(Ipv6HandleIncoming(0u, echo_frame, sizeof(echo_frame)));
        EXPECT_EQ(cap.frames.size(), 1u);
        if (!cap.frames.empty())
        {
            ParsedIpv6WireFrame rep{};
            EXPECT_EQ(ParseAndValidateIpv6Frame(cap.frames[0].bytes.data(), cap.frames[0].bytes.size(), &rep),
                      WireDemuxStatus::Ok);
            EXPECT_EQ(rep.icmpv6_type, kIcmpv6EchoReply);
            EXPECT_TRUE(Ipv6AddressEqual(rep.ipv6.src, our_slaac));
            EXPECT_TRUE(Ipv6AddressEqual(rep.ipv6.dst, peer_global));
        }

        cap.frames.clear();
        u8 ns_frame[128] = {};
        usize ns_len = 0u;
        EXPECT_TRUE(
            BuildNeighborSolicitationFrame(peer_mac, peer_global, our_slaac, ns_frame, sizeof(ns_frame), &ns_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, ns_frame, ns_len));
        EXPECT_EQ(cap.frames.size(), 1u);
        if (!cap.frames.empty())
        {
            ParsedIpv6WireFrame na_p{};
            EXPECT_EQ(ParseAndValidateIpv6Frame(cap.frames[0].bytes.data(), cap.frames[0].bytes.size(), &na_p),
                      WireDemuxStatus::Ok);
            EXPECT_EQ(na_p.icmpv6_type, kIcmpv6NeighborAdvert);
            EXPECT_TRUE(Ipv6AddressEqual(na_p.ipv6.src, our_slaac));
        }
    }

    // 2d. Passive IPv6 TCP handshake + data RX/TX + FIN close on SLAAC global address via Ipv6HandleIncoming.
    {
        cap.frames.clear();
        const tcp::TcbId listener = tcp::ListenV6(0u, our_slaac, 9000u, 4u);
        EXPECT_NE(listener, tcp::kInvalidTcbId);
        EXPECT_TRUE(tcp::IsIpv6(listener));

        const u32 cli_isn = 0x20001000u;
        u8 seg[256] = {};
        usize seg_len = 0u;
        EXPECT_TRUE(BuildIpv6TcpFrame(peer_mac, our_mac, peer_global, our_slaac, 51234u, 9000u, cli_isn, 0u,
                                      kTcpFlagSyn, 32768u, 64u, nullptr, 0u, seg, sizeof(seg), &seg_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, seg, seg_len));
        EXPECT_EQ(cap.frames.size(), 1u);
        ParsedIpv6WireFrame synack{};
        if (!cap.frames.empty())
        {
            EXPECT_EQ(ParseAndValidateIpv6Frame(cap.frames[0].bytes.data(), cap.frames[0].bytes.size(), &synack),
                      WireDemuxStatus::Ok);
            EXPECT_EQ(synack.upper_proto, kIpProtoTcp);
            EXPECT_EQ(synack.src_port, 9000u);
            EXPECT_EQ(synack.dst_port, 51234u);
            EXPECT_EQ(synack.tcp_flags & static_cast<u8>(kTcpFlagSyn | kTcpFlagAck),
                      static_cast<u8>(kTcpFlagSyn | kTcpFlagAck));
            EXPECT_EQ(synack.tcp_ack, cli_isn + 1u);
            EXPECT_TRUE(Ipv6AddressEqual(synack.ipv6.src, our_slaac));
            EXPECT_TRUE(Ipv6AddressEqual(synack.ipv6.dst, peer_global));
        }

        // Complete 3WHS with ACK.
        EXPECT_TRUE(BuildIpv6TcpFrame(peer_mac, our_mac, peer_global, our_slaac, 51234u, 9000u, cli_isn + 1u,
                                      synack.tcp_seq + 1u, kTcpFlagAck, 32768u, 64u, nullptr, 0u, seg, sizeof(seg),
                                      &seg_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, seg, seg_len));

        Ipv6Address acc_ip{};
        u16 acc_port = 0u;
        const tcp::TcbId child = tcp::AcceptNonblockingV6(listener, &acc_ip, &acc_port);
        EXPECT_NE(child, tcp::kInvalidTcbId);
        EXPECT_TRUE(tcp::IsIpv6(child));
        EXPECT_EQ(tcp::GetState(child), tcp::State::Established);
        EXPECT_TRUE(Ipv6AddressEqual(acc_ip, peer_global));
        EXPECT_EQ(acc_port, 51234u);

        // Inbound PSH+ACK payload.
        const u8 req_data[9] = {'p', 'i', 'n', 'g', '-', 'v', '6', '!', '\n'};
        EXPECT_TRUE(BuildIpv6TcpFrame(peer_mac, our_mac, peer_global, our_slaac, 51234u, 9000u, cli_isn + 1u,
                                      synack.tcp_seq + 1u, static_cast<u8>(kTcpFlagAck | kTcpFlagPsh), 32768u, 64u,
                                      req_data, sizeof(req_data), seg, sizeof(seg), &seg_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, seg, seg_len));
        u8 rx_buf[32] = {};
        EXPECT_EQ(tcp::RecvNonblocking(child, rx_buf, sizeof(rx_buf)), static_cast<i32>(sizeof(req_data)));
        EXPECT_EQ(std::memcmp(rx_buf, req_data, sizeof(req_data)), 0);

        // Outbound Send over IPv6 -> valid RFC 8200 TCP frame.
        const u8 rep_data[7] = {'p', 'o', 'n', 'g', '-', 'v', '6'};
        const usize before_tx = cap.frames.size();
        EXPECT_EQ(tcp::Send(child, rep_data, sizeof(rep_data)), static_cast<i32>(sizeof(rep_data)));
        EXPECT_TRUE(cap.frames.size() > before_tx);
        if (cap.frames.size() > before_tx)
        {
            ParsedIpv6WireFrame tx_p{};
            const auto& f = cap.frames[before_tx].bytes;
            EXPECT_EQ(ParseAndValidateIpv6Frame(f.data(), f.size(), &tx_p), WireDemuxStatus::Ok);
            EXPECT_EQ(tx_p.upper_proto, kIpProtoTcp);
            EXPECT_EQ(tx_p.payload_len, sizeof(rep_data));
            EXPECT_EQ(std::memcmp(f.data() + tx_p.payload_offset, rep_data, sizeof(rep_data)), 0);
        }

        // Orderly FIN teardown.
        EXPECT_TRUE(BuildIpv6TcpFrame(
            peer_mac, our_mac, peer_global, our_slaac, 51234u, 9000u, cli_isn + 1u + static_cast<u32>(sizeof(req_data)),
            synack.tcp_seq + 1u + static_cast<u32>(sizeof(rep_data)), static_cast<u8>(kTcpFlagAck | kTcpFlagFin),
            32768u, 64u, nullptr, 0u, seg, sizeof(seg), &seg_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, seg, seg_len));
        EXPECT_TRUE(tcp::PeerClosed(child));
        EXPECT_EQ(tcp::GetState(child), tcp::State::CloseWait);

        tcp::Close(child);
        EXPECT_EQ(tcp::GetState(child), tcp::State::LastAck);
        EXPECT_TRUE(BuildIpv6TcpFrame(peer_mac, our_mac, peer_global, our_slaac, 51234u, 9000u,
                                      cli_isn + 2u + static_cast<u32>(sizeof(req_data)),
                                      synack.tcp_seq + 2u + static_cast<u32>(sizeof(rep_data)), kTcpFlagAck, 32768u,
                                      64u, nullptr, 0u, seg, sizeof(seg), &seg_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, seg, seg_len));
        EXPECT_EQ(tcp::GetState(child), tcp::State::Closed);

        tcp::Release(child);
        tcp::Release(listener);
    }

    // 2e. Active IPv6 TCP connect (`ConnectV6`) automatically selects SLAAC global source.
    {
        cap.frames.clear();
        const tcp::TcbId cli = tcp::ConnectV6(0u, peer_global, 443u, 0u, &peer_mac);
        EXPECT_NE(cli, tcp::kInvalidTcbId);
        EXPECT_EQ(tcp::GetState(cli), tcp::State::SynSent);
        Ipv6Address loc_ip{};
        u16 loc_port = 0u;
        EXPECT_TRUE(tcp::GetLocalEndpointV6(cli, &loc_ip, &loc_port));
        EXPECT_TRUE(Ipv6AddressEqual(loc_ip, our_slaac));
        EXPECT_EQ(cap.frames.size(), 1u);
        ParsedIpv6WireFrame syn_out{};
        if (!cap.frames.empty())
        {
            EXPECT_EQ(ParseAndValidateIpv6Frame(cap.frames[0].bytes.data(), cap.frames[0].bytes.size(), &syn_out),
                      WireDemuxStatus::Ok);
            EXPECT_EQ(syn_out.upper_proto, kIpProtoTcp);
            EXPECT_TRUE((syn_out.tcp_flags & kTcpFlagSyn) != 0u);
        }

        // Peer replies SYN+ACK -> client Established + sends 3WHS ACK.
        u8 sa_frame[128] = {};
        usize sa_len = 0u;
        const u32 srv_isn = 0x55000000u;
        EXPECT_TRUE(BuildIpv6TcpFrame(peer_mac, our_mac, peer_global, our_slaac, 443u, loc_port, srv_isn,
                                      syn_out.tcp_seq + 1u, static_cast<u8>(kTcpFlagSyn | kTcpFlagAck), 32768u, 64u,
                                      nullptr, 0u, sa_frame, sizeof(sa_frame), &sa_len));
        EXPECT_TRUE(Ipv6HandleIncoming(0u, sa_frame, sa_len));
        EXPECT_EQ(tcp::GetState(cli), tcp::State::Established);
        EXPECT_EQ(cap.frames.size(), 2u);
        tcp::Abort(cli);
        tcp::Release(cli);
    }

    // 2f. Unbind slot 0 and run boot-time Ipv6TcpSelfTest() cleanly.
    EXPECT_EQ(NetStackUnbindInterface(binding, 10u), NetInterfaceUnbindResult::Unbound);
    GlobalSlaacReset();
    GlobalNdpReset();
    Ipv6TcpSelfTest();
}
#endif

// =========================================================================
// 3. HTTP/1.1 Keep-Alive Connection Pool (Reuse, Headers, Limits, Stale EOF)
// =========================================================================

struct MockScriptedConn
{
    bool closed = false;
    bool stale_eof_next = false;
    bool write_fail_next = false;
    u32 id = 0u;
    std::string host;
    u16 port = 0u;
    bool https = false;
    std::vector<std::string> responses;
    std::vector<std::string> requests_seen;
    usize next_resp = 0u;
    usize read_pos = 0u;
    bool active_resp = false;
};

struct MockPoolHarness
{
    std::vector<MockScriptedConn*> conns;
    std::vector<std::vector<std::string>> script_queue;
    u32 connect_count = 0u;
    u32 close_count = 0u;

    ~MockPoolHarness()
    {
        for (MockScriptedConn* c : conns)
        {
            delete c;
        }
    }
};

i64 MockWrite(void* ctx, const u8* buf, u32 len)
{
    auto* c = static_cast<MockScriptedConn*>(ctx);
    if (c->closed || c->write_fail_next)
    {
        return -1;
    }
    c->requests_seen.emplace_back(reinterpret_cast<const char*>(buf), len);
    if (c->stale_eof_next)
    {
        c->active_resp = false;
        c->read_pos = 0u;
        return static_cast<i64>(len);
    }
    if (c->next_resp < c->responses.size())
    {
        c->active_resp = true;
        c->read_pos = 0u;
    }
    else
    {
        c->active_resp = false;
    }
    return static_cast<i64>(len);
}

i64 MockRead(void* ctx, u8* buf, u32 len)
{
    auto* c = static_cast<MockScriptedConn*>(ctx);
    if (c->closed || c->stale_eof_next || !c->active_resp || c->next_resp >= c->responses.size())
    {
        return 0;
    }
    const std::string& resp = c->responses[c->next_resp];
    if (c->read_pos >= resp.size())
    {
        return 0;
    }
    const usize avail = resp.size() - c->read_pos;
    const usize take = (static_cast<usize>(len) < avail) ? static_cast<usize>(len) : avail;
    std::memcpy(buf, resp.data() + c->read_pos, take);
    c->read_pos += take;
    if (c->read_pos == resp.size())
    {
        ++c->next_resp;
        c->active_resp = false;
    }
    return static_cast<i64>(take);
}

bool MockConnect(bool https, const char* host, u16 port, HttpTransport* out, void* ctx)
{
    auto* h = static_cast<MockPoolHarness*>(ctx);
    auto* c = new MockScriptedConn();
    c->id = h->connect_count++;
    c->https = https;
    c->host = host;
    c->port = port;
    if (c->id < h->script_queue.size())
    {
        c->responses = h->script_queue[c->id];
    }
    h->conns.push_back(c);
    out->read = MockRead;
    out->write = MockWrite;
    out->ctx = c;
    return true;
}

void MockClose(HttpTransport* tr, void* ctx)
{
    auto* h = static_cast<MockPoolHarness*>(ctx);
    if (tr != nullptr && tr->ctx != nullptr)
    {
        static_cast<MockScriptedConn*>(tr->ctx)->closed = true;
    }
    ++h->close_count;
}

void TestHttpKeepAlivePool()
{
    // 3a. Reuse across 3 sequential requests (CL + chunked + 204) on same origin -> 1 connect, 2 hits.
    {
        MockPoolHarness h{};
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nONE",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nTWO\r\n0\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n\r\n",
        });

        HttpConnectionPool pool{};
        pool.Reset(MockClose, &h);
        u8 body[64] = {};
        HttpResult res{};

        const char* urls[3] = {
            "http://example.com/1",
            "http://EXAMPLE.COM/2",
            "http://example.com/3",
        };
        for (u32 i = 0u; i < 3u; ++i)
        {
            HttpRequestSpec spec{};
            std::memcpy(spec.url, urls[i], std::strlen(urls[i]) + 1u);
            spec.body_buf = body;
            spec.body_cap = static_cast<u32>(sizeof(body));
            EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 100u + i, &res));
            EXPECT_TRUE(res.body_framing_complete);
        }
        EXPECT_EQ(h.connect_count, 1u);
        EXPECT_EQ(pool.Stats().pool_hits, 2u);
        EXPECT_EQ(pool.Stats().returns_pooled, 3u);
        EXPECT_EQ(pool.LiveCount(), 1u);
        EXPECT_TRUE(h.conns[0]->requests_seen[0].find("Connection: keep-alive") != std::string::npos);
        pool.CloseAll();
        EXPECT_EQ(h.close_count, 1u);
    }

    // 3b. Connection: close + Keep-Alive: max=2, timeout=10 + EOF-unframed rejection.
    {
        MockPoolHarness h{};
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 2\r\n\r\nNO",
        });
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=10, max=2\r\nContent-Length: 2\r\n\r\nK1",
            "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=10, max=2\r\nContent-Length: 2\r\n\r\nK2",
        });
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\n\r\nEOF_ONLY_BODY", // no CL, no TE -> unframed
        });

        HttpConnectionPool pool{};
        pool.Reset(MockClose, &h);
        u8 body[64] = {};
        HttpResult res{};
        HttpRequestSpec spec{};
        const char* url = "http://srv.local/x";
        std::memcpy(spec.url, url, std::strlen(url) + 1u);
        spec.body_buf = body;
        spec.body_cap = static_cast<u32>(sizeof(body));

        // Conn 0 sends Connection: close -> closed immediately, not pooled.
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 10u, &res));
        EXPECT_EQ(pool.LiveCount(), 0u);
        EXPECT_EQ(pool.Stats().closed_by_header, 1u);

        // Conn 1 sends max=2 -> pooled after req 1, closed after req 2.
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 11u, &res));
        EXPECT_EQ(pool.LiveCount(), 1u);
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 12u, &res));
        EXPECT_EQ(pool.LiveCount(), 0u);
        EXPECT_EQ(pool.Stats().closed_max_reached, 1u);

        // Conn 2 sends unframed read-to-EOF -> NOT pooled.
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 13u, &res));
        EXPECT_FALSE(res.body_framing_complete);
        EXPECT_EQ(pool.LiveCount(), 0u);
        EXPECT_EQ(pool.Stats().closed_unframed, 1u);
    }

    // 3c. Idle timeout expiry (`PurgeExpired` / `Acquire`) and transparent stale-EOF retry!
    {
        MockPoolHarness h{};
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=5\r\nContent-Length: 2\r\n\r\nOK",
        });
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nR1",
        });
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nRETRIED",
        });

        HttpConnectionPool pool{};
        pool.Reset(MockClose, &h);
        u8 body[64] = {};
        HttpResult res{};
        HttpRequestSpec spec{};
        const char* url = "http://retry.test/a";
        std::memcpy(spec.url, url, std::strlen(url) + 1u);
        spec.body_buf = body;
        spec.body_cap = static_cast<u32>(sizeof(body));

        // Req 1 at t=100 -> pooled with timeout=5.
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 100u, &res));
        EXPECT_EQ(pool.LiveCount(), 1u);

        // Req 2 at t=106 (>= 100+5) -> expired, opens conn 1 cleanly.
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 106u, &res));
        EXPECT_EQ(h.connect_count, 2u);
        EXPECT_EQ(pool.Stats().closed_expired, 1u);
        EXPECT_EQ(pool.LiveCount(), 1u);

        // Mark idle conn 1 as stale EOF before next request -> transparent retry opens conn 2!
        h.conns[1]->stale_eof_next = true;
        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 107u, &res));
        EXPECT_EQ(res.status_code, 200u);
        EXPECT_EQ(res.body_len, 7u);
        EXPECT_EQ(std::memcmp(body, "RETRIED", 7u), 0);
        EXPECT_EQ(h.connect_count, 3u);
        EXPECT_TRUE(h.conns[1]->closed);
        EXPECT_EQ(pool.Stats().stale_eof_retries, 1u);
        pool.CloseAll();
    }

    // 3d. Bounded capacity `kMaxPooledConns = 8` LRU eviction + scheme/port isolation.
    {
        MockPoolHarness h{};
        for (u32 i = 0u; i < kMaxPooledConns + 2u; ++i)
        {
            h.script_queue.push_back({"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"});
        }
        HttpConnectionPool pool{};
        pool.Reset(MockClose, &h);
        u8 body[32] = {};
        HttpResult res{};
        for (u32 i = 0u; i < kMaxPooledConns + 1u; ++i)
        {
            HttpRequestSpec spec{};
            std::string u = "http://host" + std::to_string(i) + ".test/";
            std::memcpy(spec.url, u.c_str(), u.size() + 1u);
            spec.body_buf = body;
            spec.body_cap = static_cast<u32>(sizeof(body));
            EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 10u + i, &res));
        }
        EXPECT_EQ(pool.LiveCount(), kMaxPooledConns);
        EXPECT_EQ(pool.Stats().evicted_lru, 1u);
        EXPECT_TRUE(h.conns[0]->closed);

        // Same host with https scheme MUST NOT reuse http pooled connection.
        HttpRequestSpec https_spec{};
        const char* hu = "https://host1.test/";
        std::memcpy(https_spec.url, hu, std::strlen(hu) + 1u);
        https_spec.body_buf = body;
        https_spec.body_cap = static_cast<u32>(sizeof(body));
        EXPECT_TRUE(HttpPooledRequest(&pool, https_spec, MockConnect, MockClose, &h, 50u, &res));
        EXPECT_EQ(pool.Stats().pool_hits, 0u);
        pool.CloseAll();
    }

    // 3e. Fallback caller on_close runs when pool->Release() rejects and pool->on_close is nullptr.
    {
        MockPoolHarness h{};
        h.script_queue.push_back({
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nBYE",
        });
        HttpConnectionPool pool{};
        pool.Reset(nullptr, nullptr);
        u8 body[32] = {};
        HttpResult res{};
        HttpRequestSpec spec{};
        const char* url = "http://fallback-close.test/";
        std::memcpy(spec.url, url, std::strlen(url) + 1u);
        spec.body_buf = body;
        spec.body_cap = static_cast<u32>(sizeof(body));

        EXPECT_TRUE(HttpPooledRequest(&pool, spec, MockConnect, MockClose, &h, 200u, &res));
        EXPECT_EQ(res.status_code, 200u);
        EXPECT_EQ(res.body_len, 3u);
        EXPECT_EQ(std::memcmp(body, "BYE", 3u), 0);
        EXPECT_EQ(pool.LiveCount(), 0u);
        EXPECT_EQ(pool.Stats().closed_by_header, 1u);
        EXPECT_EQ(h.close_count, 1u);
        EXPECT_TRUE(h.conns[0]->closed);
    }
}

// =========================================================================
// 4. RFC 7234 / 9111 Response Cache (Hit, 304 Revalidation, no-store, LRU)
// =========================================================================

void TestHttpRfc7234Cache()
{
    auto* pool = new HttpConnectionPool();
    auto* cache = new HttpResponseCache();
    MockPoolHarness h{};
    pool->Reset(MockClose, &h);
    cache->Reset();

    // Script:
    //   Conn 0 serves:
    //     [0] GET /doc  -> 200 max-age=20, must-revalidate, ETag "e1", body "DOC_V1"
    //     [1] GET /sec  -> 200 no-store, body "SECRET"
    //     [2] GET /sec  -> 200 no-store, body "SECRET2"
    //     [3] GET /nc   -> 200 no-cache, ETag "nc1", body "NOCACHE_BODY"
    //     [4] GET /nc   -> 304 Not Modified, ETag "nc1"
    //     [5] GET /doc  -> 304 Not Modified, max-age=60, ETag "e1"
    //     [6] POST /doc -> 200 OK, body "UPDATED"
    //     [7] GET /doc  -> 200 max-age=60, ETag "e2", body "DOC_V2"
    h.script_queue.push_back({
        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=20, must-revalidate\r\nETag: \"e1\"\r\nContent-Type: "
        "text/plain\r\nContent-Length: 6\r\n\r\nDOC_V1",
        "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 6\r\n\r\nSECRET",
        "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 7\r\n\r\nSECRET2",
        "HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"nc1\"\r\nContent-Length: 12\r\n\r\nNOCACHE_BODY",
        "HTTP/1.1 304 Not Modified\r\nETag: \"nc1\"\r\nCache-Control: no-cache\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\nETag: \"e1\"\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nUPDATED",
        "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: \"e2\"\r\nContent-Length: 6\r\n\r\nDOC_V2",
    });

    u8 body[128] = {};
    HttpResult res{};
    bool served_from_cache = false;

    auto make_get = [&](const char* url) -> HttpRequestSpec
    {
        HttpRequestSpec s{};
        std::memcpy(s.url, url, std::strlen(url) + 1u);
        s.method = HttpMethod::Get;
        s.body_buf = body;
        s.body_cap = static_cast<u32>(sizeof(body));
        return s;
    };

    // 4a. Cold GET /doc at t=100 -> stored in cache.
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/doc"), MockConnect, MockClose, &h,
                                        100u, &res, &served_from_cache));
    EXPECT_FALSE(served_from_cache);
    EXPECT_EQ(res.status_code, 200u);
    EXPECT_EQ(res.body_len, 6u);
    EXPECT_EQ(std::memcmp(body, "DOC_V1", 6u), 0);
    EXPECT_EQ(h.conns[0]->requests_seen.size(), 1u);

    // 4b. Fresh hit at t=115 (< 100+20) -> served from cache, ZERO new wire requests!
    std::memset(body, 0, sizeof(body));
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/doc"), MockConnect, MockClose, &h,
                                        115u, &res, &served_from_cache));
    EXPECT_TRUE(served_from_cache);
    EXPECT_EQ(res.status_code, 200u);
    EXPECT_EQ(res.body_len, 6u);
    EXPECT_EQ(std::memcmp(body, "DOC_V1", 6u), 0);
    EXPECT_STREQ(res.FindHeader("Content-Type"), "text/plain");
    EXPECT_EQ(h.conns[0]->requests_seen.size(), 1u);
    EXPECT_EQ(cache->Stats().fresh_hits, 1u);

    // 4c. Cache-Control: no-store NEVER caches -> both requests hit network.
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/sec"), MockConnect, MockClose, &h,
                                        116u, &res, &served_from_cache));
    EXPECT_FALSE(served_from_cache);
    EXPECT_EQ(std::memcmp(body, "SECRET", 6u), 0);
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/sec"), MockConnect, MockClose, &h,
                                        117u, &res, &served_from_cache));
    EXPECT_FALSE(served_from_cache);
    EXPECT_EQ(std::memcmp(body, "SECRET2", 7u), 0);
    EXPECT_EQ(cache->Stats().bypassed_no_store, 2u);

    // 4d. Cache-Control: no-cache stores entry but ALWAYS revalidates with If-None-Match -> 304 preserves body!
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/nc"), MockConnect, MockClose, &h, 118u,
                                        &res, &served_from_cache));
    EXPECT_FALSE(served_from_cache);
    EXPECT_EQ(std::memcmp(body, "NOCACHE_BODY", 12u), 0);

    std::memset(body, 0, sizeof(body));
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/nc"), MockConnect, MockClose, &h, 119u,
                                        &res, &served_from_cache));
    EXPECT_TRUE(served_from_cache);
    EXPECT_EQ(res.status_code, 200u);
    EXPECT_EQ(res.body_len, 12u);
    EXPECT_EQ(std::memcmp(body, "NOCACHE_BODY", 12u), 0);
    EXPECT_TRUE(h.conns[0]->requests_seen.back().find("If-None-Match: \"nc1\"") != std::string::npos);

    // 4e. Expired /doc at t=125 (>= 100+20) -> conditional If-None-Match -> 304 refreshes max-age=60!
    std::memset(body, 0, sizeof(body));
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/doc"), MockConnect, MockClose, &h,
                                        125u, &res, &served_from_cache));
    EXPECT_TRUE(served_from_cache);
    EXPECT_EQ(res.status_code, 200u);
    EXPECT_EQ(res.body_len, 6u);
    EXPECT_EQ(std::memcmp(body, "DOC_V1", 6u), 0);
    EXPECT_TRUE(h.conns[0]->requests_seen.back().find("If-None-Match: \"e1\"") != std::string::npos);
    EXPECT_EQ(cache->Stats().not_modified_304, 2u);

    // Refreshed /doc is now fresh at t=170 (< 125+60) with zero wire traffic!
    const usize reqs_before_hit = h.conns[0]->requests_seen.size();
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/doc"), MockConnect, MockClose, &h,
                                        170u, &res, &served_from_cache));
    EXPECT_TRUE(served_from_cache);
    EXPECT_EQ(h.conns[0]->requests_seen.size(), reqs_before_hit);

    // 4f. POST /doc bypasses cache AND invalidates cached GET /doc (RFC 7234 §4.4).
    HttpRequestSpec post_spec = make_get("http://cache.test/doc");
    post_spec.method = HttpMethod::Post;
    const u8 pbody[2] = {'g', 'o'};
    post_spec.body = pbody;
    post_spec.body_len = 2u;
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool, cache, post_spec, MockConnect, MockClose, &h, 171u, &res, &served_from_cache));
    EXPECT_FALSE(served_from_cache);
    EXPECT_EQ(std::memcmp(body, "UPDATED", 7u), 0);

    // Next GET /doc must miss cache and fetch DOC_V2.
    EXPECT_TRUE(HttpCachedPooledRequest(pool, cache, make_get("http://cache.test/doc"), MockConnect, MockClose, &h,
                                        172u, &res, &served_from_cache));
    EXPECT_FALSE(served_from_cache);
    EXPECT_EQ(std::memcmp(body, "DOC_V2", 6u), 0);
    EXPECT_EQ(h.connect_count, 1u); // All 8 wire requests rode the single keep-alive connection!

    // 4g. Bounded cache capacity (`kMaxCacheEntries = 16`) LRU eviction.
    cache->Reset();
    for (u32 i = 0u; i < kMaxCacheEntries + 2u; ++i)
    {
        HttpResult r{};
        r.status_code = 200u;
        r.header_count = 1u;
        std::memcpy(r.headers[0].name, "Cache-Control", 14u);
        std::memcpy(r.headers[0].value, "max-age=60", 11u);
        const std::string key = "http://lru.test/" + std::to_string(i);
        const u8 b[2] = {'o', 'k'};
        EXPECT_TRUE(cache->Store(HttpMethod::Get, key.c_str(), r, b, 2u, 100u + i));
    }
    EXPECT_EQ(cache->LiveCount(), kMaxCacheEntries);
    EXPECT_EQ(cache->Stats().evictions, 2u);
    EXPECT_EQ(cache->Lookup(HttpMethod::Get, "http://lru.test/0", 110u), HttpCacheLookupStatus::Miss);
    EXPECT_EQ(cache->Lookup(HttpMethod::Get, "http://lru.test/2", 110u), HttpCacheLookupStatus::FreshHit);

    // 4h. Bracketed IPv6 literal URL parsing + HttpPoolSelfTest().
    bool v6_https = false;
    char v6_host[kMaxHostLen] = {};
    u16 v6_port = 0u;
    char v6_path[kMaxPathLen] = {};
    EXPECT_TRUE(ParseUrl("http://[2001:db8::1]:8080/api", &v6_https, v6_host, static_cast<u32>(sizeof(v6_host)),
                         &v6_port, v6_path, static_cast<u32>(sizeof(v6_path))));
    EXPECT_FALSE(v6_https);
    EXPECT_STREQ(v6_host, "[2001:db8::1]");
    EXPECT_EQ(v6_port, 8080u);
    EXPECT_STREQ(v6_path, "/api");

    pool->CloseAll();
    delete cache;
    delete pool;

    HttpPoolSelfTest();
}

} // namespace

int main()
{
    TestIpv6SlaacRsRaAndRejections();
#if defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
    TestIpv6SlaacAndTcpFullStack();
#endif
    TestHttpKeepAlivePool();
    TestHttpRfc7234Cache();
    return ::duetos_host_test::finish_main("test_net_ipv6_http_wave23");
}
