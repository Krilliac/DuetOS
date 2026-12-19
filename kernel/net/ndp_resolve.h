#pragma once

/*
 * DuetOS - IPv6 Neighbor Discovery address resolution (RFC 4861 sec. 7.2.2).
 *
 * Pure resolver core: the caller injects the NDP cache access, TX, clock and sleep so hosted tests drive it
 * deterministically. The kernel wrapper is net::Ipv6ResolveNeighbor (ipv6.cpp). The loop sleeps through io.sleep:
 * never call it with a spinlock held or from IRQ context.
 */

#include "net/ipv6_wire.h"
#include "util/types.h"

namespace duetos::net::ipv6
{

// RFC 4861 sec. 10: MAX_MULTICAST_SOLICIT.
inline constexpr u32 kNdpResolveMaxSolicits = 3;

enum class NdpResolveStatus : u8
{
    Resolved = 0,
    BadArgument,
    BuildFailed,
    TxFailed,
    Timeout,
};

struct NdpSolicitIo
{
    bool (*lookup)(void* ctx, u32 iface_index, const Ipv6Address& ip, u64 now, NdpEntry* out_entry);
    bool (*begin_resolve)(void* ctx, u32 iface_index, const Ipv6Address& ip, u64 now);
    bool (*tx)(void* ctx, const u8* frame, usize len);
    u64 (*now)(void* ctx);
    void (*sleep)(void* ctx, u64 ticks);
    void* ctx;
};

namespace ndp_resolve_detail
{

inline bool MacIsUnicast(const MacAddress& mac)
{
    u8 any = 0;
    for (u32 i = 0; i < 6u; ++i)
        any = static_cast<u8>(any | mac.octets[i]);
    return (mac.octets[0] & 0x01u) == 0u && any != 0u;
}

inline bool CachedMac(const NdpSolicitIo& io, u32 iface_index, const Ipv6Address& target, MacAddress* out_mac)
{
    NdpEntry entry{};
    if (!io.lookup(io.ctx, iface_index, target, io.now(io.ctx), &entry) || !MacIsUnicast(entry.mac))
        return false;
    *out_mac = entry.mac;
    return true;
}

} // namespace ndp_resolve_detail

// Resolve `target` on `iface_index`. Returns Resolved immediately on a cache hit (Reachable / Stale); otherwise arms an
// Incomplete entry, sends up to kNdpResolveMaxSolicits NS frames, each followed by up to `retrans_ticks` one-tick polls
// of the cache. Only an Incomplete entry admits the solicited NA (forged NAs for unknown targets never insert), so the
// entry is armed before every solicitation.
inline NdpResolveStatus NdpResolveWithSolicit(u32 iface_index, const MacAddress& src_mac, const Ipv6Address& src_ip,
                                              const Ipv6Address& target, u64 retrans_ticks, const NdpSolicitIo& io,
                                              MacAddress* out_mac)
{
    if (out_mac == nullptr || io.lookup == nullptr || io.begin_resolve == nullptr || io.tx == nullptr ||
        io.now == nullptr || io.sleep == nullptr || retrans_ticks == 0)
        return NdpResolveStatus::BadArgument;

    u8 frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + kNdpMinMessageBytes + kNdpOptLlAddrBytes] = {};
    usize frame_len = 0;
    if (!BuildNeighborSolicitationFrame(src_mac, src_ip, target, frame, sizeof(frame), &frame_len))
        return NdpResolveStatus::BuildFailed;

    for (u32 attempt = 0; attempt < kNdpResolveMaxSolicits; ++attempt)
    {
        // Re-check first: an NA may have landed since the last poll, and re-arming would waste a round trip.
        if (ndp_resolve_detail::CachedMac(io, iface_index, target, out_mac))
            return NdpResolveStatus::Resolved;
        if (!io.begin_resolve(io.ctx, iface_index, target, io.now(io.ctx)))
            return NdpResolveStatus::Timeout; // table full of live peers: no NA could be admitted
        if (!io.tx(io.ctx, frame, frame_len))
            return NdpResolveStatus::TxFailed;
        for (u64 waited = 0; waited < retrans_ticks; ++waited)
        {
            io.sleep(io.ctx, 1);
            if (ndp_resolve_detail::CachedMac(io, iface_index, target, out_mac))
                return NdpResolveStatus::Resolved;
        }
    }
    return NdpResolveStatus::Timeout;
}

// Next-hop strategy for an IPv6 unicast destination after an NDP cache miss (RFC 4861 / RFC 4943).
enum class NextHopPlan : u8
{
    UseRouterMac,  // off-link, router MAC learned from its RA
    SolicitRouter, // off-link, router known but its MAC is not: solicit the router's address
    SolicitDst,    // link-local destination: always on-link, solicit it directly
    Fail,          // global destination with no default router: RFC 4943 forbids assuming on-link
};

inline NextHopPlan DecideIpv6NextHop(bool dst_link_local, bool has_router, bool has_router_mac)
{
    if (dst_link_local)
        return NextHopPlan::SolicitDst;
    if (!has_router)
        return NextHopPlan::Fail;
    return has_router_mac ? NextHopPlan::UseRouterMac : NextHopPlan::SolicitRouter;
}

} // namespace duetos::net::ipv6
