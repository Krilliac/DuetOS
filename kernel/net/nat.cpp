#include "net/nat.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/compiler.h"

namespace duetos::net::nat
{

namespace
{

inline constexpr u8 kIcmpTypeEchoReply = 0;
inline constexpr u8 kIcmpTypeEchoRequest = 8;

inline u16 LoadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | static_cast<u16>(p[1]));
}

inline void StoreBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

inline u32 Ipv4ToHost(Ipv4Address a)
{
    return (static_cast<u32>(a.octets[0]) << 24) | (static_cast<u32>(a.octets[1]) << 16) |
           (static_cast<u32>(a.octets[2]) << 8) | static_cast<u32>(a.octets[3]);
}

inline bool IpEq(Ipv4Address a, Ipv4Address b)
{
    return a.octets[0] == b.octets[0] && a.octets[1] == b.octets[1] && a.octets[2] == b.octets[2] &&
           a.octets[3] == b.octets[3];
}

DUETOS_NO_SANITIZE_WRAP inline u32 PrefixMask(u8 prefix)
{
    if (prefix == 0)
        return 0u;
    if (prefix >= 32u)
        return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32u - prefix);
}

bool PrefixMatch(Ipv4Address net, u8 prefix, Ipv4Address addr)
{
    if (prefix > 32u)
        return false;
    const u32 mask = PrefixMask(prefix);
    return (Ipv4ToHost(net) & mask) == (Ipv4ToHost(addr) & mask);
}

bool SupportedProto(u8 proto)
{
    return proto == kIpProtoTcp || proto == kIpProtoUdp || proto == kIpProtoIcmp;
}

u64 TimeoutForPacket(u8 proto, u8 tcp_flags)
{
    if (proto == kIpProtoUdp)
        return kNatTimeoutUdpTicks;
    if (proto == kIpProtoIcmp)
        return kNatTimeoutIcmpTicks;
    if ((tcp_flags & (firewall::kTcpFin | firewall::kTcpRst)) != 0)
        return kNatTimeoutTcpFinTicks;
    if ((tcp_flags & firewall::kTcpSyn) != 0 && (tcp_flags & firewall::kTcpAck) == 0)
        return kNatTimeoutTcpSynTicks;
    return kNatTimeoutTcpEstTicks;
}

struct ParsedIpv4L4
{
    u32 ihl;
    u8 proto;
    u8 tcp_flags;
    Ipv4Address src_ip;
    Ipv4Address dst_ip;
    u16 src_port; // ICMP echo ID for ICMP
    u16 dst_port; // ICMP echo ID for ICMP
    bool is_icmp_echo;
};

bool ParsePacket(const u8* ip_pkt, u64 ip_len, ParsedIpv4L4& out)
{
    if (ip_pkt == nullptr || ip_len < 20u)
        return false;
    const u8 version = static_cast<u8>(ip_pkt[0] >> 4);
    const u32 ihl = static_cast<u32>(ip_pkt[0] & 0x0Fu) * 4u;
    if (version != 4u || ihl < 20u || static_cast<u64>(ihl) > ip_len)
        return false;
    const u16 total_len = LoadBe16(ip_pkt + 2);
    if (total_len < ihl || static_cast<u64>(total_len) > ip_len)
        return false;
    const u16 flags_frag = LoadBe16(ip_pkt + 6);
    if ((flags_frag & 0x1FFFu) != 0u)
        return false;

    const u8 proto = ip_pkt[9];
    if (!SupportedProto(proto))
        return false;

    const u64 l4_len = static_cast<u64>(total_len) - static_cast<u64>(ihl);
    const u8* l4 = ip_pkt + ihl;

    out.ihl = ihl;
    out.proto = proto;
    out.tcp_flags = 0;
    out.src_ip = {{ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]}};
    out.dst_ip = {{ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]}};
    out.src_port = 0;
    out.dst_port = 0;
    out.is_icmp_echo = false;

    if (proto == kIpProtoTcp)
    {
        if (l4_len < 20u)
            return false;
        out.src_port = LoadBe16(l4 + 0);
        out.dst_port = LoadBe16(l4 + 2);
        out.tcp_flags = l4[13];
        return true;
    }
    if (proto == kIpProtoUdp)
    {
        if (l4_len < 8u)
            return false;
        out.src_port = LoadBe16(l4 + 0);
        out.dst_port = LoadBe16(l4 + 2);
        return true;
    }
    if (proto == kIpProtoIcmp)
    {
        if (l4_len < 8u)
            return false;
        const u8 icmp_type = l4[0];
        if (icmp_type != kIcmpTypeEchoRequest && icmp_type != kIcmpTypeEchoReply)
            return false;
        const u16 echo_id = LoadBe16(l4 + 4);
        out.src_port = echo_id;
        out.dst_port = echo_id;
        out.is_icmp_echo = true;
        return true;
    }
    return false;
}

void RewritePacket(u8* ip_pkt, const ParsedIpv4L4& pkt, Ipv4Address new_src_ip, u16 new_src_port,
                   Ipv4Address new_dst_ip, u16 new_dst_port)
{
    u16 ip_csum = LoadBe16(ip_pkt + 10);
    if (!IpEq(pkt.src_ip, new_src_ip))
    {
        ip_csum = ChecksumUpdateIpv4(ip_csum, pkt.src_ip, new_src_ip);
        for (u32 i = 0; i < 4u; ++i)
            ip_pkt[12 + i] = new_src_ip.octets[i];
    }
    if (!IpEq(pkt.dst_ip, new_dst_ip))
    {
        ip_csum = ChecksumUpdateIpv4(ip_csum, pkt.dst_ip, new_dst_ip);
        for (u32 i = 0; i < 4u; ++i)
            ip_pkt[16 + i] = new_dst_ip.octets[i];
    }
    StoreBe16(ip_pkt + 10, ip_csum);

    u8* l4 = ip_pkt + pkt.ihl;
    if (pkt.proto == kIpProtoTcp)
    {
        u16 l4_csum = LoadBe16(l4 + 16);
        if (!IpEq(pkt.src_ip, new_src_ip))
            l4_csum = ChecksumUpdateIpv4(l4_csum, pkt.src_ip, new_src_ip);
        if (!IpEq(pkt.dst_ip, new_dst_ip))
            l4_csum = ChecksumUpdateIpv4(l4_csum, pkt.dst_ip, new_dst_ip);
        if (pkt.src_port != new_src_port)
        {
            l4_csum = ChecksumUpdate16(l4_csum, pkt.src_port, new_src_port);
            StoreBe16(l4 + 0, new_src_port);
        }
        if (pkt.dst_port != new_dst_port)
        {
            l4_csum = ChecksumUpdate16(l4_csum, pkt.dst_port, new_dst_port);
            StoreBe16(l4 + 2, new_dst_port);
        }
        StoreBe16(l4 + 16, l4_csum);
    }
    else if (pkt.proto == kIpProtoUdp)
    {
        u16 l4_csum = LoadBe16(l4 + 6);
        const bool had_csum = (l4_csum != 0u);
        if (had_csum)
        {
            if (!IpEq(pkt.src_ip, new_src_ip))
                l4_csum = ChecksumUpdateIpv4(l4_csum, pkt.src_ip, new_src_ip);
            if (!IpEq(pkt.dst_ip, new_dst_ip))
                l4_csum = ChecksumUpdateIpv4(l4_csum, pkt.dst_ip, new_dst_ip);
        }
        if (pkt.src_port != new_src_port)
        {
            if (had_csum)
                l4_csum = ChecksumUpdate16(l4_csum, pkt.src_port, new_src_port);
            StoreBe16(l4 + 0, new_src_port);
        }
        if (pkt.dst_port != new_dst_port)
        {
            if (had_csum)
                l4_csum = ChecksumUpdate16(l4_csum, pkt.dst_port, new_dst_port);
            StoreBe16(l4 + 2, new_dst_port);
        }
        if (had_csum)
        {
            // RFC 768: computed checksum of 0 is transmitted as 0xFFFF.
            if (l4_csum == 0u)
                l4_csum = 0xFFFFu;
            StoreBe16(l4 + 6, l4_csum);
        }
    }
    else if (pkt.proto == kIpProtoIcmp && pkt.is_icmp_echo)
    {
        // ICMP checksum covers only the ICMP message (no IPv4 pseudo-header).
        const u16 new_id = (new_src_port != pkt.src_port) ? new_src_port : new_dst_port;
        if (new_id != pkt.src_port)
        {
            u16 icmp_csum = LoadBe16(l4 + 2);
            icmp_csum = ChecksumUpdate16(icmp_csum, pkt.src_port, new_id);
            StoreBe16(l4 + 2, icmp_csum);
            StoreBe16(l4 + 4, new_id);
        }
    }
}

constinit NatRule g_rules[kNatMaxRules] = {};
constinit NatEntry g_conntrack[kNatMaxConntrack] = {};
constinit NatStats g_stats = {};
constinit u16 g_port_cursor = kNatPortPoolMin;
constinit sync::SpinLock g_nat_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

bool PortInUseLocked(u8 proto, Ipv4Address xlate_ip, u16 port, u64 now_ticks)
{
    for (u32 i = 0; i < kNatMaxConntrack; ++i)
    {
        const NatEntry& e = g_conntrack[i];
        if (!e.active || now_ticks >= e.expiry_ticks)
            continue;
        if (e.proto == proto && IpEq(e.xlate_src_ip, xlate_ip) && e.xlate_src_port == port)
            return true;
    }
    return false;
}

u16 AllocSnatPortLocked(u8 proto, Ipv4Address xlate_ip, u16 pool_lo, u16 pool_hi, u64 now_ticks)
{
    const u16 lo = (pool_lo == 0) ? kNatPortPoolMin : pool_lo;
    const u16 hi = (pool_hi == 0) ? ((lo <= kNatPortPoolMax) ? kNatPortPoolMax : static_cast<u16>(65535u)) : pool_hi;
    if (hi < lo)
        return 0;
    const u32 span = static_cast<u32>(hi) - static_cast<u32>(lo) + 1u;

    u16 start = g_port_cursor;
    if (start < lo || start > hi)
        start = lo;

    for (u32 offset = 0; offset < span; ++offset)
    {
        const u16 cand = static_cast<u16>(lo + ((static_cast<u32>(start - lo) + offset) % span));
        if (cand == 0)
            continue;
        if (!PortInUseLocked(proto, xlate_ip, cand, now_ticks))
        {
            g_port_cursor = (cand == hi) ? lo : static_cast<u16>(cand + 1u);
            return cand;
        }
    }
    return 0;
}

u32 AllocConntrackSlotLocked(u64 now_ticks)
{
    u32 free_idx = kNatMaxConntrack;
    u32 lru_idx = 0;
    u64 lru_ticks = ~0ULL;

    for (u32 i = 0; i < kNatMaxConntrack; ++i)
    {
        NatEntry& e = g_conntrack[i];
        if (e.active && now_ticks >= e.expiry_ticks)
        {
            e.active = false;
            ++g_stats.conntrack_gc_expired;
        }
        if (!e.active && free_idx == kNatMaxConntrack)
            free_idx = i;
        if (e.active && e.last_seen_ticks < lru_ticks)
        {
            lru_ticks = e.last_seen_ticks;
            lru_idx = i;
        }
    }

    if (free_idx != kNatMaxConntrack)
        return free_idx;
    ++g_stats.conntrack_evictions;
    return lru_idx;
}

bool CheckAddressGuardsLocked(Ipv4Address src_ip, Ipv4Address dst_ip)
{
    if (IsLoopbackIpv4(src_ip) || IsLoopbackIpv4(dst_ip))
    {
        ++g_stats.rejected_loopback;
        return false;
    }
    if (IsNonRoutableNatIpv4(src_ip) || IsNonRoutableNatIpv4(dst_ip))
    {
        ++g_stats.rejected_non_routable;
        return false;
    }
    return true;
}

// Reference full RFC 1071 checksum used only inside NatSelfTest to prove
// incremental RFC 1624 updates produce bit-identical checksums.
u16 FullChecksumTcpUdp(Ipv4Address src, Ipv4Address dst, u8 proto, const u8* l4, u64 l4_len)
{
    u32 sum = 0;
    sum += (static_cast<u32>(src.octets[0]) << 8) | src.octets[1];
    sum += (static_cast<u32>(src.octets[2]) << 8) | src.octets[3];
    sum += (static_cast<u32>(dst.octets[0]) << 8) | dst.octets[1];
    sum += (static_cast<u32>(dst.octets[2]) << 8) | dst.octets[3];
    sum += proto;
    sum += static_cast<u32>(l4_len);
    for (u64 i = 0; i + 1 < l4_len; i += 2)
        sum += (static_cast<u32>(l4[i]) << 8) | l4[i + 1];
    if ((l4_len & 1u) != 0)
        sum += static_cast<u32>(l4[l4_len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    u16 res = static_cast<u16>(~sum & 0xFFFFu);
    if (proto == kIpProtoUdp && res == 0u)
        res = 0xFFFFu;
    return res;
}

u16 FullIpv4Checksum(const u8* hdr, u32 ihl)
{
    u32 sum = 0;
    for (u32 i = 0; i + 1 < ihl; i += 2)
    {
        if (i == 10u)
            continue;
        sum += (static_cast<u32>(hdr[i]) << 8) | hdr[i + 1];
    }
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u16>(~sum & 0xFFFFu);
}

} // namespace

DUETOS_NO_SANITIZE_WRAP u16 ChecksumUpdate16(u16 old_csum, u16 old_val, u16 new_val)
{
    if (old_val == new_val)
        return old_csum;
    // RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m')
    u32 sum = static_cast<u32>(static_cast<u16>(~old_csum)) + static_cast<u32>(static_cast<u16>(~old_val)) +
              static_cast<u32>(new_val);
    sum = (sum & 0xFFFFu) + (sum >> 16);
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u16>(~sum & 0xFFFFu);
}

u16 ChecksumUpdate32(u16 old_csum, u32 old_val, u32 new_val)
{
    if (old_val == new_val)
        return old_csum;
    u16 c = ChecksumUpdate16(old_csum, static_cast<u16>(old_val >> 16), static_cast<u16>(new_val >> 16));
    return ChecksumUpdate16(c, static_cast<u16>(old_val & 0xFFFFu), static_cast<u16>(new_val & 0xFFFFu));
}

u16 ChecksumUpdateIpv4(u16 old_csum, Ipv4Address old_ip, Ipv4Address new_ip)
{
    return ChecksumUpdate32(old_csum, Ipv4ToHost(old_ip), Ipv4ToHost(new_ip));
}

bool IsLoopbackIpv4(Ipv4Address ip)
{
    return ip.octets[0] == 127u;
}

bool IsNonRoutableNatIpv4(Ipv4Address ip)
{
    const u8 a = ip.octets[0];
    const u8 b = ip.octets[1];
    if (a == 0u) // 0.0.0.0/8 unspecified
        return true;
    if (a == 127u) // 127.0.0.0/8 loopback
        return true;
    if (a == 169u && b == 254u) // 169.254.0.0/16 link-local
        return true;
    if (a >= 224u) // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved & broadcast
        return true;
    return false;
}

void NatInit()
{
    NatReset();
}

void NatReset()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    for (u32 i = 0; i < kNatMaxRules; ++i)
        g_rules[i] = NatRule{};
    for (u32 i = 0; i < kNatMaxConntrack; ++i)
        g_conntrack[i] = NatEntry{};
    g_stats = NatStats{};
    g_port_cursor = kNatPortPoolMin;
    sync::SpinLockRelease(g_nat_lock, flags);
}

u32 NatAddRule(const NatRule& rule)
{
    if (rule.match_prefix > 32u)
        return kNatMaxRules;
    if (rule.proto != 0u && !SupportedProto(rule.proto))
        return kNatMaxRules;
    if (IsNonRoutableNatIpv4(rule.xlate_ip))
        return kNatMaxRules;
    if (rule.xlate_port_lo != 0 && rule.xlate_port_hi != 0 && rule.xlate_port_lo > rule.xlate_port_hi)
        return kNatMaxRules;
    if (rule.type == NatType::Snat && rule.xlate_port_hi == 0 && rule.xlate_port_lo > kNatPortPoolMax)
        return kNatMaxRules;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    u32 idx = kNatMaxRules;
    for (u32 i = 0; i < kNatMaxRules; ++i)
    {
        if (!g_rules[i].active)
        {
            g_rules[i] = rule;
            g_rules[i].active = true;
            idx = i;
            break;
        }
    }
    sync::SpinLockRelease(g_nat_lock, flags);
    return idx;
}

void NatRemoveRule(u32 idx)
{
    if (idx >= kNatMaxRules)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    g_rules[idx] = NatRule{};
    sync::SpinLockRelease(g_nat_lock, flags);
}

NatResult NatTranslateEgress(u8* ip_pkt, u64 ip_len, u64 now_ticks)
{
    ParsedIpv4L4 pkt{};
    if (!ParsePacket(ip_pkt, ip_len, pkt))
        return NatResult::Untranslated;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    if (!CheckAddressGuardsLocked(pkt.src_ip, pkt.dst_ip))
    {
        sync::SpinLockRelease(g_nat_lock, flags);
        return NatResult::Dropped;
    }

    const u64 timeout = TimeoutForPacket(pkt.proto, pkt.tcp_flags);

    // 1. Check existing conntrack entries:
    //    a) Reverse-DNAT: internal server replying to external client.
    //    b) Existing SNAT forward flow.
    for (u32 i = 0; i < kNatMaxConntrack; ++i)
    {
        NatEntry& e = g_conntrack[i];
        if (!e.active)
            continue;
        if (now_ticks >= e.expiry_ticks)
        {
            e.active = false;
            ++g_stats.conntrack_gc_expired;
            continue;
        }
        if (e.proto != pkt.proto)
            continue;

        const bool dnat_rev_ports = (e.proto == kIpProtoIcmp)
                                        ? (pkt.src_port == e.xlate_dst_port)
                                        : (pkt.src_port == e.xlate_dst_port && pkt.dst_port == e.orig_src_port);
        if (e.type == NatType::Dnat && IpEq(pkt.src_ip, e.xlate_dst_ip) && IpEq(pkt.dst_ip, e.orig_src_ip) &&
            dnat_rev_ports)
        {
            e.last_seen_ticks = now_ticks;
            e.expiry_ticks = now_ticks + timeout;
            ++e.packets_rev;
            ++g_stats.reverse_translations;
            const Ipv4Address new_src_ip = e.orig_dst_ip;
            const u16 new_src_port = e.orig_dst_port;
            sync::SpinLockRelease(g_nat_lock, flags);
            RewritePacket(ip_pkt, pkt, new_src_ip, new_src_port, pkt.dst_ip, pkt.dst_port);
            return NatResult::Translated;
        }

        if (e.type == NatType::Snat && IpEq(pkt.src_ip, e.orig_src_ip) && pkt.src_port == e.orig_src_port &&
            IpEq(pkt.dst_ip, e.orig_dst_ip) && pkt.dst_port == e.orig_dst_port)
        {
            e.last_seen_ticks = now_ticks;
            e.expiry_ticks = now_ticks + timeout;
            ++e.packets_fwd;
            ++g_stats.snat_translations;
            const Ipv4Address new_src_ip = e.xlate_src_ip;
            const u16 new_src_port = e.xlate_src_port;
            sync::SpinLockRelease(g_nat_lock, flags);
            RewritePacket(ip_pkt, pkt, new_src_ip, new_src_port, pkt.dst_ip, pkt.dst_port);
            return NatResult::Translated;
        }
    }

    // 2. Match SNAT rules.
    for (u32 r = 0; r < kNatMaxRules; ++r)
    {
        const NatRule& rule = g_rules[r];
        if (!rule.active || rule.type != NatType::Snat)
            continue;
        if (rule.proto != 0u && rule.proto != pkt.proto)
            continue;
        if (!PrefixMatch(rule.match_ip, rule.match_prefix, pkt.src_ip))
            continue;
        if (rule.match_port != 0u && rule.match_port != pkt.src_port)
            continue;

        const u16 xlate_port =
            AllocSnatPortLocked(pkt.proto, rule.xlate_ip, rule.xlate_port_lo, rule.xlate_port_hi, now_ticks);
        if (xlate_port == 0u)
        {
            ++g_stats.port_alloc_failures;
            sync::SpinLockRelease(g_nat_lock, flags);
            return NatResult::Dropped;
        }

        const u32 slot = AllocConntrackSlotLocked(now_ticks);
        NatEntry& e = g_conntrack[slot];
        e = NatEntry{};
        e.active = true;
        e.type = NatType::Snat;
        e.proto = pkt.proto;
        e.tcp_flags_seen = pkt.tcp_flags;
        e.orig_src_ip = pkt.src_ip;
        e.orig_src_port = pkt.src_port;
        e.orig_dst_ip = pkt.dst_ip;
        e.orig_dst_port = pkt.dst_port;
        e.xlate_src_ip = rule.xlate_ip;
        e.xlate_src_port = xlate_port;
        e.xlate_dst_ip = pkt.dst_ip;
        e.xlate_dst_port = pkt.dst_port;
        e.last_seen_ticks = now_ticks;
        e.expiry_ticks = now_ticks + timeout;
        e.packets_fwd = 1;
        ++g_stats.conntrack_inserts;
        ++g_stats.snat_translations;

        const Ipv4Address new_src_ip = e.xlate_src_ip;
        const u16 new_src_port = e.xlate_src_port;
        sync::SpinLockRelease(g_nat_lock, flags);
        RewritePacket(ip_pkt, pkt, new_src_ip, new_src_port, pkt.dst_ip, pkt.dst_port);
        return NatResult::Translated;
    }

    sync::SpinLockRelease(g_nat_lock, flags);
    return NatResult::Untranslated;
}

NatResult NatTranslateEgress(u8* ip_pkt, u64 ip_len)
{
    return NatTranslateEgress(ip_pkt, ip_len, ::duetos::time::TickCount());
}

NatResult NatTranslateIngress(u8* ip_pkt, u64 ip_len, u64 now_ticks)
{
    ParsedIpv4L4 pkt{};
    if (!ParsePacket(ip_pkt, ip_len, pkt))
        return NatResult::Untranslated;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    if (!CheckAddressGuardsLocked(pkt.src_ip, pkt.dst_ip))
    {
        sync::SpinLockRelease(g_nat_lock, flags);
        return NatResult::Dropped;
    }

    const u64 timeout = TimeoutForPacket(pkt.proto, pkt.tcp_flags);

    // 1. Check existing conntrack entries:
    //    a) Reverse-SNAT: external reply returning to SNATted endpoint.
    //    b) Existing DNAT forward flow.
    for (u32 i = 0; i < kNatMaxConntrack; ++i)
    {
        NatEntry& e = g_conntrack[i];
        if (!e.active)
            continue;
        if (now_ticks >= e.expiry_ticks)
        {
            e.active = false;
            ++g_stats.conntrack_gc_expired;
            continue;
        }
        if (e.proto != pkt.proto)
            continue;

        const bool snat_rev_ports = (e.proto == kIpProtoIcmp)
                                        ? (pkt.dst_port == e.xlate_src_port)
                                        : (pkt.src_port == e.orig_dst_port && pkt.dst_port == e.xlate_src_port);
        if (e.type == NatType::Snat && IpEq(pkt.src_ip, e.orig_dst_ip) && IpEq(pkt.dst_ip, e.xlate_src_ip) &&
            snat_rev_ports)
        {
            e.last_seen_ticks = now_ticks;
            e.expiry_ticks = now_ticks + timeout;
            ++e.packets_rev;
            ++g_stats.reverse_translations;
            const Ipv4Address new_dst_ip = e.orig_src_ip;
            const u16 new_dst_port = e.orig_src_port;
            sync::SpinLockRelease(g_nat_lock, flags);
            RewritePacket(ip_pkt, pkt, pkt.src_ip, pkt.src_port, new_dst_ip, new_dst_port);
            return NatResult::Translated;
        }

        if (e.type == NatType::Dnat && IpEq(pkt.src_ip, e.orig_src_ip) && pkt.src_port == e.orig_src_port &&
            IpEq(pkt.dst_ip, e.orig_dst_ip) && pkt.dst_port == e.orig_dst_port)
        {
            e.last_seen_ticks = now_ticks;
            e.expiry_ticks = now_ticks + timeout;
            ++e.packets_fwd;
            ++g_stats.dnat_translations;
            const Ipv4Address new_dst_ip = e.xlate_dst_ip;
            const u16 new_dst_port = e.xlate_dst_port;
            sync::SpinLockRelease(g_nat_lock, flags);
            RewritePacket(ip_pkt, pkt, pkt.src_ip, pkt.src_port, new_dst_ip, new_dst_port);
            return NatResult::Translated;
        }
    }

    // 2. Match DNAT rules.
    for (u32 r = 0; r < kNatMaxRules; ++r)
    {
        const NatRule& rule = g_rules[r];
        if (!rule.active || rule.type != NatType::Dnat)
            continue;
        if (rule.proto != 0u && rule.proto != pkt.proto)
            continue;
        if (!PrefixMatch(rule.match_ip, rule.match_prefix, pkt.dst_ip))
            continue;
        if (rule.match_port != 0u && rule.match_port != pkt.dst_port)
            continue;

        const u16 target_port = (rule.xlate_port_lo != 0u) ? rule.xlate_port_lo : pkt.dst_port;
        const u32 slot = AllocConntrackSlotLocked(now_ticks);
        NatEntry& e = g_conntrack[slot];
        e = NatEntry{};
        e.active = true;
        e.type = NatType::Dnat;
        e.proto = pkt.proto;
        e.tcp_flags_seen = pkt.tcp_flags;
        e.orig_src_ip = pkt.src_ip;
        e.orig_src_port = pkt.src_port;
        e.orig_dst_ip = pkt.dst_ip;
        e.orig_dst_port = pkt.dst_port;
        e.xlate_src_ip = pkt.src_ip;
        e.xlate_src_port = pkt.src_port;
        e.xlate_dst_ip = rule.xlate_ip;
        e.xlate_dst_port = target_port;
        e.last_seen_ticks = now_ticks;
        e.expiry_ticks = now_ticks + timeout;
        e.packets_fwd = 1;
        ++g_stats.conntrack_inserts;
        ++g_stats.dnat_translations;

        const Ipv4Address new_dst_ip = e.xlate_dst_ip;
        const u16 new_dst_port = e.xlate_dst_port;
        sync::SpinLockRelease(g_nat_lock, flags);
        RewritePacket(ip_pkt, pkt, pkt.src_ip, pkt.src_port, new_dst_ip, new_dst_port);
        return NatResult::Translated;
    }

    sync::SpinLockRelease(g_nat_lock, flags);
    return NatResult::Untranslated;
}

NatResult NatTranslateIngress(u8* ip_pkt, u64 ip_len)
{
    return NatTranslateIngress(ip_pkt, ip_len, ::duetos::time::TickCount());
}

bool NatFirewallHook(firewall::Direction dir, u8* ip_pkt, u64 ip_len)
{
    const NatResult res =
        (dir == firewall::Direction::Egress) ? NatTranslateEgress(ip_pkt, ip_len) : NatTranslateIngress(ip_pkt, ip_len);
    return res != NatResult::Dropped;
}

u32 NatGc(u64 now_ticks)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    u32 reaped = 0;
    for (u32 i = 0; i < kNatMaxConntrack; ++i)
    {
        if (g_conntrack[i].active && now_ticks >= g_conntrack[i].expiry_ticks)
        {
            g_conntrack[i].active = false;
            ++reaped;
        }
    }
    g_stats.conntrack_gc_expired += reaped;
    sync::SpinLockRelease(g_nat_lock, flags);
    return reaped;
}

u32 NatConntrackSnapshot(NatEntry* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    u32 written = 0;
    for (u32 i = 0; i < kNatMaxConntrack && written < cap; ++i)
    {
        if (g_conntrack[i].active)
            out[written++] = g_conntrack[i];
    }
    sync::SpinLockRelease(g_nat_lock, flags);
    return written;
}

NatStats NatStatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_nat_lock);
    const NatStats snap = g_stats;
    sync::SpinLockRelease(g_nat_lock, flags);
    return snap;
}

void NatSelfTest()
{
    using arch::SerialWrite;

    NatReset();

    // 1. SNAT rule: 192.168.1.0/24 -> 203.0.113.5:[45000..45010].
    NatRule snat{};
    snat.type = NatType::Snat;
    snat.proto = kIpProtoTcp;
    snat.match_ip = {{192, 168, 1, 0}};
    snat.match_prefix = 24;
    snat.xlate_ip = {{203, 0, 113, 5}};
    snat.xlate_port_lo = 45000;
    snat.xlate_port_hi = 45010;
    if (NatAddRule(snat) >= kNatMaxRules)
    {
        SerialWrite("[net/nat-selftest] FAIL add-snat\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xFA01u);
        return;
    }

    // Build a 44-byte IPv4+TCP SYN packet: 192.168.1.10:51000 -> 198.51.100.2:443.
    u8 pkt[44] = {};
    pkt[0] = 0x45;
    StoreBe16(pkt + 2, 44);
    pkt[8] = 64;
    pkt[9] = kIpProtoTcp;
    pkt[12] = 192;
    pkt[13] = 168;
    pkt[14] = 1;
    pkt[15] = 10;
    pkt[16] = 198;
    pkt[17] = 51;
    pkt[18] = 100;
    pkt[19] = 2;
    StoreBe16(pkt + 10, FullIpv4Checksum(pkt, 20));
    StoreBe16(pkt + 20, 51000);
    StoreBe16(pkt + 22, 443);
    pkt[32] = 0x50;
    pkt[33] = firewall::kTcpSyn;
    pkt[40] = 'T';
    pkt[41] = 'E';
    pkt[42] = 'S';
    pkt[43] = 'T';
    StoreBe16(pkt + 36, FullChecksumTcpUdp({{192, 168, 1, 10}}, {{198, 51, 100, 2}}, kIpProtoTcp, pkt + 20, 24));

    if (NatTranslateEgress(pkt, sizeof(pkt), 100) != NatResult::Translated)
    {
        SerialWrite("[net/nat-selftest] FAIL snat-egress\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xFA02u);
        return;
    }
    const Ipv4Address new_src = {{pkt[12], pkt[13], pkt[14], pkt[15]}};
    const u16 new_sport = LoadBe16(pkt + 20);
    const u16 inc_ip_csum = LoadBe16(pkt + 10);
    const u16 inc_tcp_csum = LoadBe16(pkt + 36);
    StoreBe16(pkt + 36, 0);
    const u16 full_tcp_csum = FullChecksumTcpUdp(new_src, {{198, 51, 100, 2}}, kIpProtoTcp, pkt + 20, 24);
    StoreBe16(pkt + 36, inc_tcp_csum);
    if (!IpEq(new_src, {{203, 0, 113, 5}}) || new_sport < 45000 || new_sport > 45010 ||
        inc_ip_csum != FullIpv4Checksum(pkt, 20) || inc_tcp_csum != full_tcp_csum)
    {
        SerialWrite("[net/nat-selftest] FAIL snat-checksum\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xFA03u);
        return;
    }

    // 2. Reverse SNAT on inbound reply + GC expiry.
    u8 rev[44] = {};
    rev[0] = 0x45;
    StoreBe16(rev + 2, 44);
    rev[8] = 64;
    rev[9] = kIpProtoTcp;
    rev[12] = 198;
    rev[13] = 51;
    rev[14] = 100;
    rev[15] = 2;
    rev[16] = 203;
    rev[17] = 0;
    rev[18] = 113;
    rev[19] = 5;
    StoreBe16(rev + 10, FullIpv4Checksum(rev, 20));
    StoreBe16(rev + 20, 443);
    StoreBe16(rev + 22, new_sport);
    rev[32] = 0x50;
    rev[33] = firewall::kTcpSyn | firewall::kTcpAck;
    StoreBe16(rev + 36, FullChecksumTcpUdp({{198, 51, 100, 2}}, {{203, 0, 113, 5}}, kIpProtoTcp, rev + 20, 24));
    if (NatTranslateIngress(rev, sizeof(rev), 110) != NatResult::Translated ||
        !IpEq({{rev[16], rev[17], rev[18], rev[19]}}, {{192, 168, 1, 10}}) || LoadBe16(rev + 22) != 51000)
    {
        SerialWrite("[net/nat-selftest] FAIL snat-reverse\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xFA04u);
        return;
    }

    // 3. Loopback guard must drop 127.0.0.1 packets.
    u8 lo[28] = {};
    lo[0] = 0x45;
    StoreBe16(lo + 2, 28);
    lo[8] = 64;
    lo[9] = kIpProtoUdp;
    lo[12] = 127;
    lo[13] = 0;
    lo[14] = 0;
    lo[15] = 1;
    lo[16] = 198;
    lo[17] = 51;
    lo[18] = 100;
    lo[19] = 2;
    if (NatTranslateEgress(lo, sizeof(lo), 120) != NatResult::Dropped)
    {
        SerialWrite("[net/nat-selftest] FAIL loopback-guard\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xFA05u);
        return;
    }

    // 4. Idle timeout GC reaps the entry.
    if (NatGc(110 + kNatTimeoutTcpEstTicks + 1) != 1u)
    {
        SerialWrite("[net/nat-selftest] FAIL gc-expire\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xFA06u);
        return;
    }

    NatReset();
    SerialWrite("[net/nat-selftest] PASS (SNAT + reverse + RFC 1624 csum + loopback guard + GC)\n");
}

} // namespace duetos::net::nat
