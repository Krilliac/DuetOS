#include "net/ipv6_wire.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::net::ipv6
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define IPV6_WIRE_NOINLINE __declspec(noinline)
#else
#define IPV6_WIRE_NOINLINE __attribute__((noinline))
#endif

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct NdpSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

class NdpLockGuard
{
  public:
    explicit NdpLockGuard(NdpSpinLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~NdpLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    NdpLockGuard(const NdpLockGuard&) = delete;
    NdpLockGuard& operator=(const NdpLockGuard&) = delete;

  private:
    NdpSpinLock& m_lock;
};

constinit NdpSpinLock g_ndp_lock = {};
#else
constinit sync::SpinLock g_ndp_lock = {};
using NdpLockGuard = sync::SpinLockGuard;
#endif

constinit NdpCache g_global_ndp_cache = {};
constinit NdpCache g_selftest_ndp_cache = {};

void ZeroBytes(void* dst, usize n)
{
    auto* p = static_cast<u8*>(dst);
    for (usize i = 0u; i < n; ++i)
    {
        p[i] = 0u;
    }
}

void CopyBytes(void* dst, const void* src, usize n)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < n; ++i)
    {
        d[i] = s[i];
    }
}

bool MacEqual(const MacAddress& a, const MacAddress& b)
{
    for (u32 i = 0u; i < 6u; ++i)
    {
        if (a.octets[i] != b.octets[i])
        {
            return false;
        }
    }
    return true;
}

u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

void WriteBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void WriteBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

u32 OnesAccumulate(const u8* data, usize len, u32 acc)
{
    usize i = 0u;
    for (; i + 1u < len; i += 2u)
    {
        acc += (static_cast<u32>(data[i]) << 8u) | static_cast<u32>(data[i + 1u]);
    }
    if (i < len)
    {
        acc += static_cast<u32>(data[i]) << 8u;
    }
    return acc;
}

u16 OnesFold(u32 acc)
{
    while ((acc >> 16u) != 0u)
    {
        acc = (acc & 0xFFFFu) + (acc >> 16u);
    }
    return static_cast<u16>(~acc & 0xFFFFu);
}

void WriteEthIpv6Prefix(u8* frame, const MacAddress& dst_mac, const MacAddress& src_mac, const Ipv6Address& src_ip,
                        const Ipv6Address& dst_ip, u8 next_header, u16 payload_len, u8 hop_limit)
{
    CopyBytes(frame, dst_mac.octets, 6u);
    CopyBytes(frame + 6u, src_mac.octets, 6u);
    WriteBe16(frame + 12u, kEtherTypeIpv6);

    u8* ip = frame + kEthHeaderBytes;
    ip[0] = 0x60u;
    ip[1] = 0x00u;
    ip[2] = 0x00u;
    ip[3] = 0x00u;
    WriteBe16(ip + 4u, payload_len);
    ip[6] = next_header;
    ip[7] = hop_limit;
    CopyBytes(ip + 8u, src_ip.octets, 16u);
    CopyBytes(ip + 24u, dst_ip.octets, 16u);
}

i32 FindEntrySlot(const NdpCache& cache, u32 iface_index, const Ipv6Address& ip)
{
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        const NdpEntry& e = cache.entries[i];
        if (e.in_use && e.iface_index == iface_index && Ipv6AddressEqual(e.ip, ip))
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

// Allocate a free slot or evict the oldest candidate (preferring Stale, then
// Incomplete, then Reachable) so a full cache stays strictly bounded at 16.
u32 AllocateOrEvictSlot(NdpCache& cache)
{
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        if (!cache.entries[i].in_use)
        {
            return i;
        }
    }

    auto state_priority = [](NdpState st) -> u32
    {
        switch (st)
        {
        case NdpState::Stale:
            return 0u;
        case NdpState::Incomplete:
            return 1u;
        case NdpState::Reachable:
            return 2u;
        case NdpState::Free:
            return 0u;
        }
        return 3u;
    };

    u32 victim = 0u;
    u32 victim_prio = state_priority(cache.entries[0].state);
    u64 victim_tick = cache.entries[0].last_updated_tick;
    for (u32 i = 1u; i < kMaxNdpEntries; ++i)
    {
        const u32 prio = state_priority(cache.entries[i].state);
        const u64 tick = cache.entries[i].last_updated_tick;
        if (prio < victim_prio || (prio == victim_prio && tick < victim_tick))
        {
            victim = i;
            victim_prio = prio;
            victim_tick = tick;
        }
    }
    ++cache.stats.evictions;
    return victim;
}

u64 SaturatingAdd(u64 a, u64 b)
{
    const u64 sum = a + b;
    return (sum < a) ? ~static_cast<u64>(0u) : sum;
}

bool IsLoopbackOrV4Loopback(const Ipv6Address& a)
{
    return Ipv6AddressIsLoopback(a) || (Ipv6AddressIsV4Mapped(a) && Ipv6AddressExtractV4Mapped(a).octets[0] == 127u);
}

WireDemuxStatus MapNdpStatusToWire(NdpParseStatus st)
{
    switch (st)
    {
    case NdpParseStatus::Ok:
        return WireDemuxStatus::Ok;
    case NdpParseStatus::Truncated:
        return WireDemuxStatus::BadL4Length;
    case NdpParseStatus::BadChecksum:
        return WireDemuxStatus::BadL4Checksum;
    case NdpParseStatus::BadHopLimit:
    case NdpParseStatus::BadCode:
    case NdpParseStatus::UnsupportedType:
    case NdpParseStatus::InvalidTarget:
    case NdpParseStatus::InvalidFlags:
    case NdpParseStatus::MalformedOption:
    case NdpParseStatus::InvalidOptionRule:
        return WireDemuxStatus::BadNdp;
    }
    return WireDemuxStatus::BadNdp;
}

} // namespace

// ---------------------------------------------------------------------------
// Addressing & Multicast Derivation Helpers
// ---------------------------------------------------------------------------

Ipv6Address DeriveLinkLocalFromMac(const MacAddress& mac)
{
    Ipv6Address ip{};
    ip.octets[0] = 0xFEu;
    ip.octets[1] = 0x80u;
    ip.octets[8] = static_cast<u8>(mac.octets[0] ^ 0x02u);
    ip.octets[9] = mac.octets[1];
    ip.octets[10] = mac.octets[2];
    ip.octets[11] = 0xFFu;
    ip.octets[12] = 0xFEu;
    ip.octets[13] = mac.octets[3];
    ip.octets[14] = mac.octets[4];
    ip.octets[15] = mac.octets[5];
    return ip;
}

Ipv6Address DeriveSolicitedNodeMulticastIp(const Ipv6Address& target)
{
    Ipv6Address m{};
    m.octets[0] = 0xFFu;
    m.octets[1] = 0x02u;
    m.octets[11] = 0x01u;
    m.octets[12] = 0xFFu;
    m.octets[13] = target.octets[13];
    m.octets[14] = target.octets[14];
    m.octets[15] = target.octets[15];
    return m;
}

MacAddress DeriveMulticastMac(const Ipv6Address& multicast_ip)
{
    MacAddress mac{};
    mac.octets[0] = 0x33u;
    mac.octets[1] = 0x33u;
    mac.octets[2] = multicast_ip.octets[12];
    mac.octets[3] = multicast_ip.octets[13];
    mac.octets[4] = multicast_ip.octets[14];
    mac.octets[5] = multicast_ip.octets[15];
    return mac;
}

MacAddress DeriveSolicitedNodeMulticastMac(const Ipv6Address& target)
{
    MacAddress mac{};
    mac.octets[0] = 0x33u;
    mac.octets[1] = 0x33u;
    mac.octets[2] = 0xFFu;
    mac.octets[3] = target.octets[13];
    mac.octets[4] = target.octets[14];
    mac.octets[5] = target.octets[15];
    return mac;
}

bool IsMulticastAddress(const Ipv6Address& ip)
{
    return ip.octets[0] == 0xFFu;
}

bool IsUnspecifiedAddress(const Ipv6Address& ip)
{
    return Ipv6AddressIsZero(ip);
}

bool IsValidUnicastMac(const MacAddress& mac)
{
    if ((mac.octets[0] & 0x01u) != 0u)
    {
        return false;
    }
    u8 any = 0u;
    for (u32 i = 0u; i < 6u; ++i)
    {
        any = static_cast<u8>(any | mac.octets[i]);
    }
    return any != 0u;
}

// ---------------------------------------------------------------------------
// RFC 8200 §8.1 Transport / ICMPv6 Pseudo-Header Checksum
// ---------------------------------------------------------------------------

u16 ComputePseudoChecksum(const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, const u8* payload,
                          usize payload_len)
{
    u32 acc = 0u;
    acc = OnesAccumulate(src.octets, 16u, acc);
    acc = OnesAccumulate(dst.octets, 16u, acc);
    const u32 len32 = static_cast<u32>(payload_len);
    acc += (len32 >> 16u) & 0xFFFFu;
    acc += len32 & 0xFFFFu;
    acc += static_cast<u32>(next_header);
    if (payload != nullptr && payload_len > 0u)
    {
        acc = OnesAccumulate(payload, payload_len, acc);
    }
    return OnesFold(acc);
}

u16 ComputeUdpChecksum(const Ipv6Address& src, const Ipv6Address& dst, const u8* udp_segment, usize udp_len)
{
    u16 ck = ComputePseudoChecksum(src, dst, kIpProtoUdp, udp_segment, udp_len);
    if (ck == 0u)
    {
        ck = 0xFFFFu;
    }
    return ck;
}

// ---------------------------------------------------------------------------
// RFC 4861 Neighbor Discovery (NS / NA) Builders & Strict Parser
// ---------------------------------------------------------------------------

bool BuildNeighborSolicitationIcmp(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, const Ipv6Address& target_ip,
                                   const MacAddress* src_mac_opt, u8* out_buf, usize out_cap, usize* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
    {
        return false;
    }
    if (IsMulticastAddress(target_ip) || IsUnspecifiedAddress(target_ip))
    {
        return false;
    }
    // RFC 4861 §4.3: DAD NS with unspecified `::` source MUST NOT include SLLA.
    if (IsUnspecifiedAddress(src_ip) && src_mac_opt != nullptr)
    {
        return false;
    }
    if (src_mac_opt != nullptr && !IsValidUnicastMac(*src_mac_opt))
    {
        return false;
    }

    const usize total_len = kNdpMinMessageBytes + (src_mac_opt != nullptr ? kNdpOptLlAddrBytes : 0u);
    if (total_len > out_cap)
    {
        return false;
    }

    ZeroBytes(out_buf, total_len);
    out_buf[0] = kIcmpv6NeighborSolicit;
    out_buf[1] = 0u; // code
    // bytes [2..3] = checksum (zero while computing)
    // bytes [4..7] = reserved (zero)
    CopyBytes(out_buf + 8u, target_ip.octets, 16u);
    if (src_mac_opt != nullptr)
    {
        out_buf[24] = kNdpOptSourceLlAddr;
        out_buf[25] = 1u; // length in units of 8 octets
        CopyBytes(out_buf + 26u, src_mac_opt->octets, 6u);
    }

    const u16 ck = ComputePseudoChecksum(src_ip, dst_ip, kIpProtoIcmpv6, out_buf, total_len);
    WriteBe16(out_buf + 2u, ck);
    *out_len = total_len;
    return true;
}

bool BuildNeighborSolicitationFrame(const MacAddress& src_mac, const Ipv6Address& src_ip, const Ipv6Address& target_ip,
                                    u8* out_frame, usize out_cap, usize* out_len)
{
    if (out_frame == nullptr || out_len == nullptr || !IsValidUnicastMac(src_mac))
    {
        return false;
    }
    if (IsMulticastAddress(target_ip) || IsUnspecifiedAddress(target_ip))
    {
        return false;
    }

    const Ipv6Address dst_ip = DeriveSolicitedNodeMulticastIp(target_ip);
    const MacAddress dst_mac = DeriveSolicitedNodeMulticastMac(target_ip);
    const MacAddress* slla = IsUnspecifiedAddress(src_ip) ? nullptr : &src_mac;
    const usize icmp_need = kNdpMinMessageBytes + (slla != nullptr ? kNdpOptLlAddrBytes : 0u);
    const usize hdr_bytes = kEthHeaderBytes + kIpv6FixedHeaderBytes;
    if (hdr_bytes > out_cap || icmp_need > out_cap - hdr_bytes)
    {
        return false;
    }

    usize icmp_len = 0u;
    if (!BuildNeighborSolicitationIcmp(src_ip, dst_ip, target_ip, slla, out_frame + hdr_bytes, out_cap - hdr_bytes,
                                       &icmp_len))
    {
        return false;
    }

    WriteEthIpv6Prefix(out_frame, dst_mac, src_mac, src_ip, dst_ip, kIpProtoIcmpv6, static_cast<u16>(icmp_len),
                       kNdpRequiredHopLimit);
    *out_len = hdr_bytes + icmp_len;
    return true;
}

bool BuildNeighborAdvertisementIcmp(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, const Ipv6Address& target_ip,
                                    u8 flags, const MacAddress* target_mac_opt, u8* out_buf, usize out_cap,
                                    usize* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
    {
        return false;
    }
    if (IsMulticastAddress(target_ip) || IsUnspecifiedAddress(target_ip))
    {
        return false;
    }
    const u8 masked_flags = static_cast<u8>(flags & kNdpNaFlagMask);
    // RFC 4861 §7.1.2: Solicited flag MUST be 0 if IP destination is multicast.
    if (IsMulticastAddress(dst_ip) && (masked_flags & kNdpNaFlagSolicited) != 0u)
    {
        return false;
    }
    if (target_mac_opt != nullptr && !IsValidUnicastMac(*target_mac_opt))
    {
        return false;
    }

    const usize total_len = kNdpMinMessageBytes + (target_mac_opt != nullptr ? kNdpOptLlAddrBytes : 0u);
    if (total_len > out_cap)
    {
        return false;
    }

    ZeroBytes(out_buf, total_len);
    out_buf[0] = kIcmpv6NeighborAdvert;
    out_buf[1] = 0u;
    out_buf[4] = masked_flags;
    CopyBytes(out_buf + 8u, target_ip.octets, 16u);
    if (target_mac_opt != nullptr)
    {
        out_buf[24] = kNdpOptTargetLlAddr;
        out_buf[25] = 1u;
        CopyBytes(out_buf + 26u, target_mac_opt->octets, 6u);
    }

    const u16 ck = ComputePseudoChecksum(src_ip, dst_ip, kIpProtoIcmpv6, out_buf, total_len);
    WriteBe16(out_buf + 2u, ck);
    *out_len = total_len;
    return true;
}

bool BuildNeighborAdvertisementFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                                     const Ipv6Address& dst_ip, const Ipv6Address& target_ip, u8 flags, u8* out_frame,
                                     usize out_cap, usize* out_len)
{
    if (out_frame == nullptr || out_len == nullptr || !IsValidUnicastMac(src_mac))
    {
        return false;
    }
    const usize hdr_bytes = kEthHeaderBytes + kIpv6FixedHeaderBytes;
    const usize icmp_need = kNdpMinMessageBytes + kNdpOptLlAddrBytes;
    if (hdr_bytes > out_cap || icmp_need > out_cap - hdr_bytes)
    {
        return false;
    }

    usize icmp_len = 0u;
    if (!BuildNeighborAdvertisementIcmp(src_ip, dst_ip, target_ip, flags, &src_mac, out_frame + hdr_bytes,
                                        out_cap - hdr_bytes, &icmp_len))
    {
        return false;
    }

    WriteEthIpv6Prefix(out_frame, dst_mac, src_mac, src_ip, dst_ip, kIpProtoIcmpv6, static_cast<u16>(icmp_len),
                       kNdpRequiredHopLimit);
    *out_len = hdr_bytes + icmp_len;
    return true;
}

NdpParseStatus ParseNdpMessage(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 hop_limit, const u8* icmp_buf,
                               usize icmp_len, NdpMessage* out_msg)
{
    if (out_msg != nullptr)
    {
        *out_msg = NdpMessage{};
    }
    if (hop_limit != kNdpRequiredHopLimit)
    {
        return NdpParseStatus::BadHopLimit;
    }
    if (icmp_buf == nullptr || kNdpMinMessageBytes > icmp_len)
    {
        return NdpParseStatus::Truncated;
    }
    if (icmp_buf[1] != 0u)
    {
        return NdpParseStatus::BadCode;
    }

    const u8 msg_type = icmp_buf[0];
    if (msg_type != kIcmpv6NeighborSolicit && msg_type != kIcmpv6NeighborAdvert)
    {
        return NdpParseStatus::UnsupportedType;
    }

    if (ComputePseudoChecksum(src_ip, dst_ip, kIpProtoIcmpv6, icmp_buf, icmp_len) != 0u)
    {
        return NdpParseStatus::BadChecksum;
    }

    NdpMessage msg{};
    msg.type = (msg_type == kIcmpv6NeighborSolicit) ? NdpType::NeighborSolicitation : NdpType::NeighborAdvertisement;
    msg.flags = (msg.type == NdpType::NeighborAdvertisement) ? static_cast<u8>(icmp_buf[4] & kNdpNaFlagMask) : 0u;
    CopyBytes(msg.target.octets, icmp_buf + 8u, 16u);

    if (IsMulticastAddress(msg.target) || IsUnspecifiedAddress(msg.target))
    {
        return NdpParseStatus::InvalidTarget;
    }
    if (msg.type == NdpType::NeighborAdvertisement && IsMulticastAddress(dst_ip) &&
        (msg.flags & kNdpNaFlagSolicited) != 0u)
    {
        return NdpParseStatus::InvalidFlags;
    }

    usize off = kNdpMinMessageBytes;
    u32 opt_count = 0u;
    while (off < icmp_len)
    {
        if (opt_count >= kMaxNdpOptions)
        {
            return NdpParseStatus::MalformedOption;
        }
        if (2u > icmp_len - off)
        {
            return NdpParseStatus::MalformedOption;
        }
        const u8 opt_type = icmp_buf[off];
        const u8 opt_units = icmp_buf[off + 1u];
        // RFC 4861 §7.1.1 / §7.1.2: zero-length option MUST be rejected (prevents infinite loop).
        if (opt_units == 0u)
        {
            return NdpParseStatus::MalformedOption;
        }
        const usize opt_bytes = static_cast<usize>(opt_units) * 8u;
        if (opt_bytes > icmp_len - off)
        {
            return NdpParseStatus::MalformedOption;
        }

        if (opt_type == kNdpOptSourceLlAddr)
        {
            if (opt_bytes != kNdpOptLlAddrBytes)
            {
                return NdpParseStatus::MalformedOption;
            }
            if (msg.type == NdpType::NeighborSolicitation && IsUnspecifiedAddress(src_ip))
            {
                return NdpParseStatus::InvalidOptionRule;
            }
            CopyBytes(msg.source_lladdr.octets, icmp_buf + off + 2u, 6u);
            msg.has_source_lladdr = true;
        }
        else if (opt_type == kNdpOptTargetLlAddr)
        {
            if (opt_bytes != kNdpOptLlAddrBytes)
            {
                return NdpParseStatus::MalformedOption;
            }
            CopyBytes(msg.target_lladdr.octets, icmp_buf + off + 2u, 6u);
            msg.has_target_lladdr = true;
        }

        off += opt_bytes;
        ++opt_count;
    }

    if (out_msg != nullptr)
    {
        *out_msg = msg;
    }
    return NdpParseStatus::Ok;
}

// ---------------------------------------------------------------------------
// Bounded Neighbor Cache (`kMaxNdpEntries = 16`)
// ---------------------------------------------------------------------------

void NdpCache::Reset()
{
    ZeroBytes(this, sizeof(*this));
}

bool NdpCache::Lookup(u32 iface_index, const Ipv6Address& ip, u64 now_tick, NdpEntry* out_entry)
{
    const i32 idx = FindEntrySlot(*this, iface_index, ip);
    if (idx < 0)
    {
        ++stats.lookups_miss;
        return false;
    }

    NdpEntry& e = entries[static_cast<u32>(idx)];
    if (e.state == NdpState::Reachable && now_tick > e.reachable_until_tick)
    {
        e.state = NdpState::Stale;
        e.last_updated_tick = now_tick;
        ++stats.transitions_stale;
    }

    if (out_entry != nullptr)
    {
        *out_entry = e;
    }
    if (e.state == NdpState::Incomplete || e.state == NdpState::Free)
    {
        ++stats.lookups_miss;
        return false;
    }
    ++stats.lookups_hit;
    return true;
}

bool NdpCache::BeginResolve(u32 iface_index, const Ipv6Address& ip, u64 now_tick)
{
    if (IsMulticastAddress(ip) || IsUnspecifiedAddress(ip))
    {
        return false;
    }
    const i32 idx = FindEntrySlot(*this, iface_index, ip);
    if (idx >= 0)
    {
        NdpEntry& e = entries[static_cast<u32>(idx)];
        if (e.state == NdpState::Incomplete)
        {
            ++e.solicit_probes;
            e.last_updated_tick = now_tick;
        }
        return true;
    }

    const u32 slot = AllocateOrEvictSlot(*this);
    NdpEntry& e = entries[slot];
    e = NdpEntry{};
    e.in_use = true;
    e.state = NdpState::Incomplete;
    e.iface_index = iface_index;
    e.ip = ip;
    e.last_updated_tick = now_tick;
    e.reachable_until_tick = 0u;
    e.solicit_probes = 1u;
    e.is_router = false;
    ++stats.inserts;
    return true;
}

bool NdpCache::UpsertReachable(u32 iface_index, const Ipv6Address& ip, const MacAddress& mac, u64 now_tick,
                               bool is_router, u64 reachable_ticks)
{
    if (IsMulticastAddress(ip) || IsUnspecifiedAddress(ip) || !IsValidUnicastMac(mac))
    {
        return false;
    }
    const i32 idx = FindEntrySlot(*this, iface_index, ip);
    u32 slot = 0u;
    const bool existed = (idx >= 0);
    if (existed)
    {
        slot = static_cast<u32>(idx);
    }
    else
    {
        slot = AllocateOrEvictSlot(*this);
    }

    NdpEntry& e = entries[slot];
    e.in_use = true;
    e.state = NdpState::Reachable;
    e.iface_index = iface_index;
    e.ip = ip;
    e.mac = mac;
    e.last_updated_tick = now_tick;
    e.reachable_until_tick = SaturatingAdd(now_tick, reachable_ticks);
    e.solicit_probes = 0u;
    e.is_router = is_router;
    if (existed)
    {
        ++stats.updates;
    }
    else
    {
        ++stats.inserts;
    }
    return true;
}

bool NdpCache::MarkStale(u32 iface_index, const Ipv6Address& ip, u64 now_tick)
{
    const i32 idx = FindEntrySlot(*this, iface_index, ip);
    if (idx < 0)
    {
        return false;
    }
    NdpEntry& e = entries[static_cast<u32>(idx)];
    if (e.state != NdpState::Reachable)
    {
        return false;
    }
    e.state = NdpState::Stale;
    e.last_updated_tick = now_tick;
    ++stats.transitions_stale;
    return true;
}

bool NdpCache::Remove(u32 iface_index, const Ipv6Address& ip)
{
    const i32 idx = FindEntrySlot(*this, iface_index, ip);
    if (idx < 0)
    {
        return false;
    }
    entries[static_cast<u32>(idx)] = NdpEntry{};
    return true;
}

u32 NdpCache::Age(u64 now_tick, u64 stale_expiry_ticks)
{
    u32 purged = 0u;
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        NdpEntry& e = entries[i];
        if (!e.in_use)
        {
            continue;
        }
        if (e.state == NdpState::Reachable && now_tick > e.reachable_until_tick)
        {
            e.state = NdpState::Stale;
            e.last_updated_tick = now_tick;
            ++stats.transitions_stale;
        }
        else if (e.state == NdpState::Stale && now_tick >= e.last_updated_tick &&
                 (now_tick - e.last_updated_tick) > stale_expiry_ticks)
        {
            e = NdpEntry{};
            ++purged;
        }
        else if (e.state == NdpState::Incomplete && now_tick >= e.last_updated_tick &&
                 (now_tick - e.last_updated_tick) > kNdpDefaultReachableTicks)
        {
            e = NdpEntry{};
            ++purged;
        }
    }
    return purged;
}

NdpParseStatus NdpCache::IngestNdpPacket(u32 iface_index, const Ipv6Address& src_ip, const Ipv6Address& dst_ip,
                                         u8 hop_limit, const u8* icmp_buf, usize icmp_len, u64 now_tick,
                                         NdpMessage* out_parsed)
{
    NdpMessage msg{};
    const NdpParseStatus st = ParseNdpMessage(src_ip, dst_ip, hop_limit, icmp_buf, icmp_len, &msg);
    if (st != NdpParseStatus::Ok)
    {
        ++stats.malformed_dropped;
        return st;
    }
    if (out_parsed != nullptr)
    {
        *out_parsed = msg;
    }

    if (msg.type == NdpType::NeighborSolicitation)
    {
        ++stats.ns_processed;
        // RFC 4861 §7.2.3: NS with SLLA records/updates the sender in STALE state.
        if (msg.has_source_lladdr && !IsUnspecifiedAddress(src_ip) && !IsMulticastAddress(src_ip) &&
            IsValidUnicastMac(msg.source_lladdr))
        {
            const i32 idx = FindEntrySlot(*this, iface_index, src_ip);
            if (idx < 0)
            {
                const u32 slot = AllocateOrEvictSlot(*this);
                NdpEntry& e = entries[slot];
                e = NdpEntry{};
                e.in_use = true;
                e.state = NdpState::Stale;
                e.iface_index = iface_index;
                e.ip = src_ip;
                e.mac = msg.source_lladdr;
                e.last_updated_tick = now_tick;
                e.reachable_until_tick = now_tick;
                ++stats.inserts;
            }
            else
            {
                NdpEntry& e = entries[static_cast<u32>(idx)];
                if (e.state == NdpState::Incomplete || !MacEqual(e.mac, msg.source_lladdr))
                {
                    e.mac = msg.source_lladdr;
                    e.state = NdpState::Stale;
                    e.last_updated_tick = now_tick;
                    e.reachable_until_tick = now_tick;
                    ++stats.updates;
                }
            }
        }
        return NdpParseStatus::Ok;
    }

    // Neighbor Advertisement (RFC 4861 §7.2.5)
    ++stats.na_processed;
    const i32 idx = FindEntrySlot(*this, iface_index, msg.target);
    if (idx < 0)
    {
        // RFC 4861 §7.2.5: If the target's Neighbor Cache entry does not exist,
        // silently discard the NA (never insert or evict legitimate neighbors).
        return NdpParseStatus::Ok;
    }

    const bool solicited = (msg.flags & kNdpNaFlagSolicited) != 0u;
    const bool override_flag = (msg.flags & kNdpNaFlagOverride) != 0u;
    const bool is_router = (msg.flags & kNdpNaFlagRouter) != 0u;

    NdpEntry& e = entries[static_cast<u32>(idx)];
    if (e.state == NdpState::Incomplete)
    {
        if (!msg.has_target_lladdr || !IsValidUnicastMac(msg.target_lladdr))
        {
            return NdpParseStatus::Ok;
        }
        e.mac = msg.target_lladdr;
        e.state = solicited ? NdpState::Reachable : NdpState::Stale;
        e.last_updated_tick = now_tick;
        e.reachable_until_tick = solicited ? SaturatingAdd(now_tick, kNdpDefaultReachableTicks) : now_tick;
        e.solicit_probes = 0u;
        e.is_router = is_router;
        ++stats.updates;
        return NdpParseStatus::Ok;
    }

    if (!msg.has_target_lladdr)
    {
        // RFC 4861 §7.2.5: No TLLAO on existing entry — preserve MAC, update
        // IsRouter, and refresh Reachable iff Solicited==1.
        e.is_router = is_router;
        e.last_updated_tick = now_tick;
        if (solicited)
        {
            e.state = NdpState::Reachable;
            e.reachable_until_tick = SaturatingAdd(now_tick, kNdpDefaultReachableTicks);
        }
        ++stats.updates;
        return NdpParseStatus::Ok;
    }
    if (!IsValidUnicastMac(msg.target_lladdr))
    {
        return NdpParseStatus::Ok;
    }

    const bool mac_changed = !MacEqual(e.mac, msg.target_lladdr);
    if (!override_flag && mac_changed)
    {
        // RFC 4861 §7.2.5: Override==0 with different MAC transitions Reachable -> Stale
        // without overwriting the cached MAC.
        if (e.state == NdpState::Reachable)
        {
            e.state = NdpState::Stale;
            e.last_updated_tick = now_tick;
            ++stats.transitions_stale;
        }
        return NdpParseStatus::Ok;
    }

    if (override_flag)
    {
        e.mac = msg.target_lladdr;
    }
    e.is_router = is_router;
    e.last_updated_tick = now_tick;
    if (solicited)
    {
        e.state = NdpState::Reachable;
        e.reachable_until_tick = SaturatingAdd(now_tick, kNdpDefaultReachableTicks);
    }
    else if (mac_changed)
    {
        e.state = NdpState::Stale;
        e.reachable_until_tick = now_tick;
        ++stats.transitions_stale;
    }
    ++stats.updates;
    return NdpParseStatus::Ok;
}

u32 NdpCache::Snapshot(NdpEntry* out_entries, u32 max_entries) const
{
    if (out_entries == nullptr || max_entries == 0u)
    {
        return 0u;
    }
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxNdpEntries && count < max_entries; ++i)
    {
        if (entries[i].in_use)
        {
            out_entries[count++] = entries[i];
        }
    }
    return count;
}

u32 NdpCache::LiveCount() const
{
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        if (entries[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

NdpCacheStats NdpCache::Stats() const
{
    return stats;
}

// ---------------------------------------------------------------------------
// Global Kernel NDP Cache Wrappers
// ---------------------------------------------------------------------------

void GlobalNdpReset()
{
    NdpLockGuard guard(g_ndp_lock);
    g_global_ndp_cache.Reset();
}

bool GlobalNdpLookup(u32 iface_index, const Ipv6Address& ip, u64 now_tick, NdpEntry* out_entry)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.Lookup(iface_index, ip, now_tick, out_entry);
}

bool GlobalNdpBeginResolve(u32 iface_index, const Ipv6Address& ip, u64 now_tick)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.BeginResolve(iface_index, ip, now_tick);
}

bool GlobalNdpUpsertReachable(u32 iface_index, const Ipv6Address& ip, const MacAddress& mac, u64 now_tick,
                              bool is_router, u64 reachable_ticks)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.UpsertReachable(iface_index, ip, mac, now_tick, is_router, reachable_ticks);
}

bool GlobalNdpMarkStale(u32 iface_index, const Ipv6Address& ip, u64 now_tick)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.MarkStale(iface_index, ip, now_tick);
}

u32 GlobalNdpAge(u64 now_tick, u64 stale_expiry_ticks)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.Age(now_tick, stale_expiry_ticks);
}

NdpParseStatus GlobalNdpIngest(u32 iface_index, const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 hop_limit,
                               const u8* icmp_buf, usize icmp_len, u64 now_tick, NdpMessage* out_parsed)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.IngestNdpPacket(iface_index, src_ip, dst_ip, hop_limit, icmp_buf, icmp_len, now_tick,
                                              out_parsed);
}

u32 GlobalNdpSnapshot(NdpEntry* out_entries, u32 max_entries)
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.Snapshot(out_entries, max_entries);
}

u32 GlobalNdpLiveCount()
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.LiveCount();
}

NdpCacheStats GlobalNdpStats()
{
    NdpLockGuard guard(g_ndp_lock);
    return g_global_ndp_cache.Stats();
}

// ---------------------------------------------------------------------------
// IPv6 Wire Frame Parser, Builders, & TCP/UDP/NDP Demux Validator
// ---------------------------------------------------------------------------

WireDemuxStatus ParseAndValidateIpv6Frame(const u8* frame, usize frame_len, ParsedIpv6WireFrame* out,
                                          bool allow_loopback)
{
    if (out != nullptr)
    {
        *out = ParsedIpv6WireFrame{};
    }
    if (frame == nullptr || kEthHeaderBytes > frame_len)
    {
        if (out != nullptr)
        {
            out->status = WireDemuxStatus::TruncatedEthernet;
        }
        return WireDemuxStatus::TruncatedEthernet;
    }

    ParsedIpv6WireFrame parsed{};
    CopyBytes(parsed.eth_dst.octets, frame, 6u);
    CopyBytes(parsed.eth_src.octets, frame + 6u, 6u);
    const u16 ethertype = ReadBe16(frame + 12u);
    if (ethertype != kEtherTypeIpv6)
    {
        parsed.status = WireDemuxStatus::BadEtherType;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::BadEtherType;
    }

    usize off = kEthHeaderBytes;
    if (kIpv6FixedHeaderBytes > frame_len - off)
    {
        parsed.status = WireDemuxStatus::TruncatedIpv6Header;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::TruncatedIpv6Header;
    }

    const u8* ip = frame + off;
    if ((ip[0] >> 4u) != 6u)
    {
        parsed.status = WireDemuxStatus::BadIpv6Version;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::BadIpv6Version;
    }

    CopyBytes(parsed.ipv6.ver_tc_flow, ip, 4u);
    parsed.ipv6.payload_len = ReadBe16(ip + 4u);
    parsed.ipv6.next_header = ip[6];
    parsed.ipv6.hop_limit = ip[7];
    CopyBytes(parsed.ipv6.src.octets, ip + 8u, 16u);
    CopyBytes(parsed.ipv6.dst.octets, ip + 24u, 16u);

    off += kIpv6FixedHeaderBytes;
    const usize ip_payload_len = static_cast<usize>(parsed.ipv6.payload_len);
    if (ip_payload_len > frame_len - off)
    {
        parsed.status = WireDemuxStatus::PayloadExceedsFrame;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::PayloadExceedsFrame;
    }

    // Reject multicast sources, unspecified destinations, and on-wire loopback
    // spoofing (native `::1` and IPv4-mapped `::ffff:127.0.0.0/104`) unless
    // the caller explicitly enables loopback frames.
    if (IsMulticastAddress(parsed.ipv6.src) || IsUnspecifiedAddress(parsed.ipv6.dst) ||
        (!allow_loopback && (IsLoopbackOrV4Loopback(parsed.ipv6.src) || IsLoopbackOrV4Loopback(parsed.ipv6.dst))))
    {
        parsed.status = WireDemuxStatus::InvalidAddress;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::InvalidAddress;
    }

    const Ipv6ParsedChain chain = Ipv6ParseExtensionHeaders(parsed.ipv6.next_header, frame + off, ip_payload_len);
    if (chain.status != Ipv6ExtStatus::Ok)
    {
        WireDemuxStatus st = WireDemuxStatus::ExtHeaderMalformed;
        if (chain.status == Ipv6ExtStatus::RoutingNonZeroSegments)
        {
            st = WireDemuxStatus::ExtHeaderRoutingRejected;
        }
        else if (chain.status == Ipv6ExtStatus::Fragmented)
        {
            st = WireDemuxStatus::ExtHeaderFragmentDropped;
        }
        else if (chain.status == Ipv6ExtStatus::DepthExceeded)
        {
            st = WireDemuxStatus::ExtHeaderDepthExceeded;
        }
        parsed.status = st;
        parsed.ext_header_count = chain.ext_header_count;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return st;
    }

    const usize chain_off = static_cast<usize>(chain.l4_offset);
    const usize l4_len = static_cast<usize>(chain.l4_len);
    if (chain_off > ip_payload_len || l4_len > ip_payload_len - chain_off)
    {
        parsed.status = WireDemuxStatus::ExtHeaderMalformed;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::ExtHeaderMalformed;
    }

    const usize l4_off = off + chain_off;
    const u8* l4 = frame + l4_off;
    parsed.ext_header_count = chain.ext_header_count;
    parsed.upper_proto = chain.upper_proto;
    parsed.l4_offset = l4_off;
    parsed.l4_len = l4_len;

    if (chain.upper_proto == kIpProtoUdp)
    {
        // Unspecified `::` source is only valid for ICMPv6 DAD, never UDP.
        if (IsUnspecifiedAddress(parsed.ipv6.src))
        {
            parsed.status = WireDemuxStatus::InvalidAddress;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::InvalidAddress;
        }
        if (kUdpHeaderBytes > l4_len)
        {
            parsed.status = WireDemuxStatus::BadL4Length;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Length;
        }
        const u16 src_port = ReadBe16(l4);
        const u16 dst_port = ReadBe16(l4 + 2u);
        const u16 udp_len = ReadBe16(l4 + 4u);
        const u16 udp_ck = ReadBe16(l4 + 6u);
        if (udp_len < kUdpHeaderBytes || static_cast<usize>(udp_len) > l4_len)
        {
            parsed.status = WireDemuxStatus::BadL4Length;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Length;
        }
        // RFC 8200 §8.1: zero UDP checksum is illegal over IPv6.
        if (udp_ck == 0u || ComputePseudoChecksum(parsed.ipv6.src, parsed.ipv6.dst, kIpProtoUdp, l4, udp_len) != 0u)
        {
            parsed.status = WireDemuxStatus::BadL4Checksum;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Checksum;
        }
        parsed.src_port = src_port;
        parsed.dst_port = dst_port;
        parsed.payload_offset = l4_off + kUdpHeaderBytes;
        parsed.payload_len = static_cast<usize>(udp_len) - kUdpHeaderBytes;
        parsed.status = WireDemuxStatus::Ok;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::Ok;
    }

    if (chain.upper_proto == kIpProtoTcp)
    {
        // TCP forbids unspecified `::` source and multicast `ff00::/8` destination.
        if (IsUnspecifiedAddress(parsed.ipv6.src) || IsMulticastAddress(parsed.ipv6.dst))
        {
            parsed.status = WireDemuxStatus::InvalidAddress;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::InvalidAddress;
        }
        if (kTcpMinHeaderBytes > l4_len)
        {
            parsed.status = WireDemuxStatus::BadL4Length;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Length;
        }
        const u8 data_off_words = static_cast<u8>((l4[12] >> 4u) & 0x0Fu);
        const usize tcp_hdr_bytes = static_cast<usize>(data_off_words) * 4u;
        if (tcp_hdr_bytes < kTcpMinHeaderBytes || tcp_hdr_bytes > l4_len)
        {
            parsed.status = WireDemuxStatus::BadTcpDataOffset;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadTcpDataOffset;
        }
        if (ComputePseudoChecksum(parsed.ipv6.src, parsed.ipv6.dst, kIpProtoTcp, l4, l4_len) != 0u)
        {
            parsed.status = WireDemuxStatus::BadL4Checksum;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Checksum;
        }
        parsed.src_port = ReadBe16(l4);
        parsed.dst_port = ReadBe16(l4 + 2u);
        parsed.tcp_seq = ReadBe32(l4 + 4u);
        parsed.tcp_ack = ReadBe32(l4 + 8u);
        parsed.tcp_data_offset_bytes = static_cast<u8>(tcp_hdr_bytes);
        parsed.tcp_flags = l4[13];
        parsed.tcp_window = ReadBe16(l4 + 14u);
        parsed.payload_offset = l4_off + tcp_hdr_bytes;
        parsed.payload_len = l4_len - tcp_hdr_bytes;
        parsed.status = WireDemuxStatus::Ok;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::Ok;
    }

    if (chain.upper_proto == kIpProtoIcmpv6)
    {
        if (kIcmpv6HeaderBytes > l4_len)
        {
            parsed.status = WireDemuxStatus::BadL4Length;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Length;
        }
        if (ComputePseudoChecksum(parsed.ipv6.src, parsed.ipv6.dst, kIpProtoIcmpv6, l4, l4_len) != 0u)
        {
            parsed.status = WireDemuxStatus::BadL4Checksum;
            if (out != nullptr)
            {
                *out = parsed;
            }
            return WireDemuxStatus::BadL4Checksum;
        }
        parsed.icmpv6_type = l4[0];
        parsed.icmpv6_code = l4[1];
        parsed.payload_offset = l4_off;
        parsed.payload_len = l4_len;
        parsed.status = WireDemuxStatus::Ok;
        if (out != nullptr)
        {
            *out = parsed;
        }
        return WireDemuxStatus::Ok;
    }

    parsed.status = WireDemuxStatus::UnsupportedUpperProto;
    if (out != nullptr)
    {
        *out = parsed;
    }
    return WireDemuxStatus::UnsupportedUpperProto;
}

WireDemuxStatus DemuxIpv6WireFrame(u32 iface_index, const u8* frame, usize frame_len, u64 now_tick, NdpCache* ndp_cache,
                                   const WireDemuxCallbacks* callbacks, ParsedIpv6WireFrame* out_parsed,
                                   bool allow_loopback)
{
    ParsedIpv6WireFrame parsed{};
    const WireDemuxStatus st = ParseAndValidateIpv6Frame(frame, frame_len, &parsed, allow_loopback);
    if (out_parsed != nullptr)
    {
        *out_parsed = parsed;
    }
    if (st != WireDemuxStatus::Ok)
    {
        return st;
    }

    if (parsed.upper_proto == kIpProtoUdp)
    {
        if (callbacks != nullptr && callbacks->on_udp != nullptr)
        {
            callbacks->on_udp(callbacks->ctx, parsed, frame + parsed.payload_offset, parsed.payload_len);
        }
        return WireDemuxStatus::Ok;
    }

    if (parsed.upper_proto == kIpProtoTcp)
    {
        if (callbacks != nullptr && callbacks->on_tcp != nullptr)
        {
            callbacks->on_tcp(callbacks->ctx, parsed, frame + parsed.payload_offset, parsed.payload_len);
        }
        return WireDemuxStatus::Ok;
    }

    if (parsed.upper_proto == kIpProtoIcmpv6 &&
        (parsed.icmpv6_type == kIcmpv6NeighborSolicit || parsed.icmpv6_type == kIcmpv6NeighborAdvert))
    {
        NdpMessage ndp{};
        NdpParseStatus ndp_st = NdpParseStatus::Ok;
        if (ndp_cache != nullptr)
        {
            ndp_st = ndp_cache->IngestNdpPacket(iface_index, parsed.ipv6.src, parsed.ipv6.dst, parsed.ipv6.hop_limit,
                                                frame + parsed.payload_offset, parsed.payload_len, now_tick, &ndp);
        }
        else
        {
            ndp_st = ParseNdpMessage(parsed.ipv6.src, parsed.ipv6.dst, parsed.ipv6.hop_limit,
                                     frame + parsed.payload_offset, parsed.payload_len, &ndp);
        }
        if (ndp_st != NdpParseStatus::Ok)
        {
            const WireDemuxStatus mapped = MapNdpStatusToWire(ndp_st);
            parsed.status = mapped;
            parsed.ndp_status = ndp_st;
            if (out_parsed != nullptr)
            {
                *out_parsed = parsed;
            }
            return mapped;
        }
        if (callbacks != nullptr && callbacks->on_ndp != nullptr)
        {
            callbacks->on_ndp(callbacks->ctx, parsed, ndp);
        }
    }
    return WireDemuxStatus::Ok;
}

bool BuildIpv6UdpFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                       const Ipv6Address& dst_ip, u16 src_port, u16 dst_port, u8 hop_limit, const u8* payload,
                       usize payload_len, u8* out_frame, usize out_cap, usize* out_len)
{
    if (out_frame == nullptr || out_len == nullptr || (payload_len > 0u && payload == nullptr))
    {
        return false;
    }
    if (payload_len > static_cast<usize>(0xFFFFu) - kUdpHeaderBytes)
    {
        return false;
    }
    const usize udp_len = kUdpHeaderBytes + payload_len;
    const usize hdr_bytes = kEthHeaderBytes + kIpv6FixedHeaderBytes;
    if (hdr_bytes > out_cap || udp_len > out_cap - hdr_bytes)
    {
        return false;
    }

    WriteEthIpv6Prefix(out_frame, dst_mac, src_mac, src_ip, dst_ip, kIpProtoUdp, static_cast<u16>(udp_len), hop_limit);
    u8* udp = out_frame + hdr_bytes;
    WriteBe16(udp, src_port);
    WriteBe16(udp + 2u, dst_port);
    WriteBe16(udp + 4u, static_cast<u16>(udp_len));
    udp[6] = 0u;
    udp[7] = 0u;
    if (payload_len > 0u)
    {
        CopyBytes(udp + kUdpHeaderBytes, payload, payload_len);
    }
    const u16 ck = ComputeUdpChecksum(src_ip, dst_ip, udp, udp_len);
    WriteBe16(udp + 6u, ck);
    *out_len = hdr_bytes + udp_len;
    return true;
}

bool BuildIpv6TcpFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                       const Ipv6Address& dst_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 window,
                       u8 hop_limit, const u8* payload, usize payload_len, u8* out_frame, usize out_cap, usize* out_len)
{
    if (out_frame == nullptr || out_len == nullptr || (payload_len > 0u && payload == nullptr))
    {
        return false;
    }
    if (payload_len > static_cast<usize>(0xFFFFu) - kTcpMinHeaderBytes)
    {
        return false;
    }
    const usize tcp_len = kTcpMinHeaderBytes + payload_len;
    const usize hdr_bytes = kEthHeaderBytes + kIpv6FixedHeaderBytes;
    if (hdr_bytes > out_cap || tcp_len > out_cap - hdr_bytes)
    {
        return false;
    }

    WriteEthIpv6Prefix(out_frame, dst_mac, src_mac, src_ip, dst_ip, kIpProtoTcp, static_cast<u16>(tcp_len), hop_limit);
    u8* tcp = out_frame + hdr_bytes;
    ZeroBytes(tcp, kTcpMinHeaderBytes);
    WriteBe16(tcp, src_port);
    WriteBe16(tcp + 2u, dst_port);
    WriteBe32(tcp + 4u, seq);
    WriteBe32(tcp + 8u, ack);
    tcp[12] = 0x50u; // data offset = 5 (20 bytes)
    tcp[13] = flags;
    WriteBe16(tcp + 14u, window);
    if (payload_len > 0u)
    {
        CopyBytes(tcp + kTcpMinHeaderBytes, payload, payload_len);
    }
    const u16 ck = ComputePseudoChecksum(src_ip, dst_ip, kIpProtoTcp, tcp, tcp_len);
    WriteBe16(tcp + 16u, ck);
    *out_len = hdr_bytes + tcp_len;
    return true;
}

// ---------------------------------------------------------------------------
// Boot-Time & Hosted Self-Test
// ---------------------------------------------------------------------------

namespace
{

void EmitSelfTestFail(const char* reason)
{
    arch::SerialWrite("[net-ipv6-wire-selftest] FAIL (");
    arch::SerialWrite(reason);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x220Au);
}

IPV6_WIRE_NOINLINE bool SelfTestAddressingAndNdp()
{
    const MacAddress our_mac{{0x52u, 0x54u, 0x00u, 0x12u, 0x34u, 0x56u}};
    const MacAddress peer_mac{{0x52u, 0x54u, 0x00u, 0xAAu, 0xBBu, 0xCCu}};
    const Ipv6Address our_ll = DeriveLinkLocalFromMac(our_mac);
    const Ipv6Address peer_ll = DeriveLinkLocalFromMac(peer_mac);

    if (our_ll.octets[0] != 0xFEu || our_ll.octets[1] != 0x80u || our_ll.octets[8] != 0x50u ||
        our_ll.octets[11] != 0xFFu || our_ll.octets[12] != 0xFEu || our_ll.octets[15] != 0x56u)
    {
        return false;
    }

    const Ipv6Address snm_ip = DeriveSolicitedNodeMulticastIp(peer_ll);
    const MacAddress snm_mac = DeriveSolicitedNodeMulticastMac(peer_ll);
    if (snm_ip.octets[0] != 0xFFu || snm_ip.octets[1] != 0x02u || snm_ip.octets[11] != 0x01u ||
        snm_ip.octets[12] != 0xFFu || snm_ip.octets[13] != 0xAAu || snm_ip.octets[14] != 0xBBu ||
        snm_ip.octets[15] != 0xCCu)
    {
        return false;
    }
    if (snm_mac.octets[0] != 0x33u || snm_mac.octets[1] != 0x33u || snm_mac.octets[2] != 0xFFu ||
        snm_mac.octets[3] != 0xAAu || snm_mac.octets[4] != 0xBBu || snm_mac.octets[5] != 0xCCu)
    {
        return false;
    }

    // NS frame round-trip.
    u8 frame[160] = {};
    usize frame_len = 0u;
    if (!BuildNeighborSolicitationFrame(our_mac, our_ll, peer_ll, frame, sizeof(frame), &frame_len))
    {
        return false;
    }
    if (frame_len != kEthHeaderBytes + kIpv6FixedHeaderBytes + kNdpMinMessageBytes + kNdpOptLlAddrBytes)
    {
        return false;
    }
    ParsedIpv6WireFrame parsed{};
    if (ParseAndValidateIpv6Frame(frame, frame_len, &parsed) != WireDemuxStatus::Ok ||
        parsed.upper_proto != kIpProtoIcmpv6 || parsed.icmpv6_type != kIcmpv6NeighborSolicit)
    {
        return false;
    }
    NdpMessage ns{};
    if (ParseNdpMessage(parsed.ipv6.src, parsed.ipv6.dst, parsed.ipv6.hop_limit, frame + parsed.payload_offset,
                        parsed.payload_len, &ns) != NdpParseStatus::Ok)
    {
        return false;
    }
    if (ns.type != NdpType::NeighborSolicitation || !Ipv6AddressEqual(ns.target, peer_ll) || !ns.has_source_lladdr ||
        !MacEqual(ns.source_lladdr, our_mac))
    {
        return false;
    }

    // Reject bad hop limit (254) and zero-length NDP option trap.
    if (ParseNdpMessage(parsed.ipv6.src, parsed.ipv6.dst, 254u, frame + parsed.payload_offset, parsed.payload_len,
                        &ns) != NdpParseStatus::BadHopLimit)
    {
        return false;
    }
    u8 bad_opt[32] = {};
    CopyBytes(bad_opt, frame + parsed.payload_offset, 32u);
    bad_opt[25] = 0u; // zero-length option
    bad_opt[2] = 0u;
    bad_opt[3] = 0u;
    const u16 bad_ck = ComputePseudoChecksum(parsed.ipv6.src, parsed.ipv6.dst, kIpProtoIcmpv6, bad_opt, 32u);
    WriteBe16(bad_opt + 2u, bad_ck);
    if (ParseNdpMessage(parsed.ipv6.src, parsed.ipv6.dst, 255u, bad_opt, 32u, &ns) != NdpParseStatus::MalformedOption)
    {
        return false;
    }

    // NA frame round-trip + cache ingestion.
    g_selftest_ndp_cache.Reset();
    if (!g_selftest_ndp_cache.BeginResolve(0u, peer_ll, 100u))
    {
        return false;
    }
    NdpEntry entry{};
    if (g_selftest_ndp_cache.Lookup(0u, peer_ll, 100u, &entry) || entry.state != NdpState::Incomplete)
    {
        return false;
    }
    if (!BuildNeighborAdvertisementFrame(peer_mac, our_mac, peer_ll, our_ll, peer_ll,
                                         static_cast<u8>(kNdpNaFlagSolicited | kNdpNaFlagOverride), frame,
                                         sizeof(frame), &frame_len))
    {
        return false;
    }
    if (DemuxIpv6WireFrame(0u, frame, frame_len, 105u, &g_selftest_ndp_cache, nullptr) != WireDemuxStatus::Ok)
    {
        return false;
    }
    if (!g_selftest_ndp_cache.Lookup(0u, peer_ll, 110u, &entry) || entry.state != NdpState::Reachable ||
        !MacEqual(entry.mac, peer_mac))
    {
        return false;
    }
    // Lazy aging to Stale after reachable window updates last_updated_tick.
    const u64 stale_tick = 105u + kNdpDefaultReachableTicks + 1u;
    if (!g_selftest_ndp_cache.Lookup(0u, peer_ll, stale_tick, &entry) || entry.state != NdpState::Stale ||
        entry.last_updated_tick != stale_tick)
    {
        return false;
    }

    // RFC 4861 §7.2.5: forged NAs for unknown targets MUST NOT insert or evict
    // existing Reachable neighbors.
    g_selftest_ndp_cache.Reset();
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        Ipv6Address ip = peer_ll;
        ip.octets[15] = static_cast<u8>(i + 1u);
        MacAddress mac = peer_mac;
        mac.octets[5] = static_cast<u8>(i + 1u);
        if (!g_selftest_ndp_cache.UpsertReachable(0u, ip, mac, 1000u + i))
        {
            return false;
        }
    }
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        Ipv6Address unknown_ip = peer_ll;
        unknown_ip.octets[14] = 0xEEu;
        unknown_ip.octets[15] = static_cast<u8>(i + 1u);
        u8 forged_na[40] = {};
        usize forged_len = 0u;
        if (!BuildNeighborAdvertisementIcmp(unknown_ip, our_ll, unknown_ip,
                                            static_cast<u8>(kNdpNaFlagSolicited | kNdpNaFlagOverride), &peer_mac,
                                            forged_na, sizeof(forged_na), &forged_len))
        {
            return false;
        }
        if (g_selftest_ndp_cache.IngestNdpPacket(0u, unknown_ip, our_ll, 255u, forged_na, forged_len, 1200u + i) !=
            NdpParseStatus::Ok)
        {
            return false;
        }
    }
    if (g_selftest_ndp_cache.LiveCount() != kMaxNdpEntries || g_selftest_ndp_cache.Stats().evictions != 0u)
    {
        return false;
    }

    // Bounded 16-entry cache eviction test (17th explicit upsert evicts 1).
    Ipv6Address ip17 = peer_ll;
    ip17.octets[15] = 0xFEu;
    MacAddress mac17 = peer_mac;
    mac17.octets[5] = 0xFEu;
    if (!g_selftest_ndp_cache.UpsertReachable(0u, ip17, mac17, 1300u))
    {
        return false;
    }
    if (g_selftest_ndp_cache.LiveCount() != kMaxNdpEntries || g_selftest_ndp_cache.Stats().evictions != 1u)
    {
        return false;
    }
    return true;
}

IPV6_WIRE_NOINLINE bool SelfTestWireDemuxAndGuards()
{
    const MacAddress smac{{0x52u, 0x54u, 0x00u, 0x11u, 0x22u, 0x33u}};
    const MacAddress dmac{{0x52u, 0x54u, 0x00u, 0x44u, 0x55u, 0x66u}};
    const Ipv6Address sip = DeriveLinkLocalFromMac(smac);
    const Ipv6Address dip = DeriveLinkLocalFromMac(dmac);
    const u8 payload[6] = {'d', 'u', 'e', 't', 'v', '6'};

    u8 frame[192] = {};
    usize flen = 0u;
    struct DemuxCounts
    {
        u32 udp = 0u;
        u32 tcp = 0u;
    } counts{};
    WireDemuxCallbacks cbs{};
    cbs.ctx = &counts;
    cbs.on_udp = [](void* ctx, const ParsedIpv6WireFrame& f, const u8* p, usize n)
    {
        auto* c = static_cast<DemuxCounts*>(ctx);
        if (f.src_port == 5000u && f.dst_port == 5353u && n == 6u && p[0] == 'd' && p[5] == '6')
        {
            ++c->udp;
        }
    };
    cbs.on_tcp = [](void* ctx, const ParsedIpv6WireFrame& f, const u8* p, usize n)
    {
        auto* c = static_cast<DemuxCounts*>(ctx);
        if (f.src_port == 44321u && f.dst_port == 443u && f.tcp_seq == 0x11223344u &&
            f.tcp_flags == static_cast<u8>(kTcpFlagPsh | kTcpFlagAck) && n == 6u && p[0] == 'd')
        {
            ++c->tcp;
        }
    };

    // Valid UDP + TCP frames.
    if (!BuildIpv6UdpFrame(smac, dmac, sip, dip, 5000u, 5353u, 64u, payload, sizeof(payload), frame, sizeof(frame),
                           &flen))
    {
        return false;
    }
    if (DemuxIpv6WireFrame(0u, frame, flen, 200u, nullptr, &cbs) != WireDemuxStatus::Ok || counts.udp != 1u)
    {
        return false;
    }
    if (!BuildIpv6TcpFrame(smac, dmac, sip, dip, 44321u, 443u, 0x11223344u, 0x55667788u,
                           static_cast<u8>(kTcpFlagPsh | kTcpFlagAck), 65535u, 64u, payload, sizeof(payload), frame,
                           sizeof(frame), &flen))
    {
        return false;
    }
    if (DemuxIpv6WireFrame(0u, frame, flen, 200u, nullptr, &cbs) != WireDemuxStatus::Ok || counts.tcp != 1u)
    {
        return false;
    }

    // Hostile RH0 routing header MUST be rejected.
    u8 rh0_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 16u] = {};
    WriteEthIpv6Prefix(rh0_frame, dmac, smac, sip, dip, kIpv6NextRouting, 16u, 64u);
    rh0_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 0u] = kIpProtoUdp;
    rh0_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 1u] = 0u; // 8 bytes
    rh0_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 2u] = 0u; // RH0
    rh0_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 3u] = 1u; // segments_left=1
    if (ParseAndValidateIpv6Frame(rh0_frame, sizeof(rh0_frame), nullptr) != WireDemuxStatus::ExtHeaderRoutingRejected)
    {
        return false;
    }

    // Hostile Fragment header MUST be dropped fail-closed.
    u8 frag_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 16u] = {};
    WriteEthIpv6Prefix(frag_frame, dmac, smac, sip, dip, kIpv6NextFragment, 16u, 64u);
    frag_frame[kEthHeaderBytes + kIpv6FixedHeaderBytes + 0u] = kIpProtoTcp;
    if (ParseAndValidateIpv6Frame(frag_frame, sizeof(frag_frame), nullptr) != WireDemuxStatus::ExtHeaderFragmentDropped)
    {
        return false;
    }

    // CVE Class L: payload_len exceeding frame bounds MUST be rejected.
    WriteBe16(frag_frame + kEthHeaderBytes + 4u, 0xFFFFu);
    if (ParseAndValidateIpv6Frame(frag_frame, sizeof(frag_frame), nullptr) != WireDemuxStatus::PayloadExceedsFrame)
    {
        return false;
    }

    return true;
}

} // namespace

IPV6_WIRE_NOINLINE void NetIpv6WireSelfTest()
{
    if (!SelfTestAddressingAndNdp())
    {
        EmitSelfTestFail("ndp-and-cache");
        return;
    }
    if (!SelfTestWireDemuxAndGuards())
    {
        EmitSelfTestFail("wire-tcp-udp-demux");
        return;
    }
    arch::SerialWrite(
        "[net-ipv6-wire-selftest] PASS (ndp-ns-na+solicited-mac+cache-16+wire-tcp-udp-demux+rh0-frag-guard)\n");
}

} // namespace duetos::net::ipv6
