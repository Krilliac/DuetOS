#pragma once

#include "net/firewall.h"
#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS — Stateful NAT / Conntrack Engine (SNAT + DNAT).
 *
 * Bounded static rule and conntrack translation tables guarded by an
 * IRQ-safe spinlock (zero logging while holding locks). Supports
 * TCP, UDP, and ICMP (echo ID) 5-tuple translation, dynamic port-pool
 * allocation, incremental RFC 1624 IPv4/TCP/UDP/ICMP checksum updates
 * (no full packet rescan), idle-timeout garbage collection, and
 * loopback / non-routable address guards.
 */

namespace duetos::net::nat
{

inline constexpr u32 kNatMaxRules = 16;
inline constexpr u32 kNatMaxConntrack = 128;
inline constexpr u16 kNatPortPoolMin = 40000;
inline constexpr u16 kNatPortPoolMax = 60999;

// Conntrack idle timeouts in 100 Hz kernel ticks.
inline constexpr u64 kNatTimeoutTcpEstTicks = 300ULL * 100ULL;
inline constexpr u64 kNatTimeoutTcpSynTicks = 30ULL * 100ULL;
inline constexpr u64 kNatTimeoutTcpFinTicks = 60ULL * 100ULL;
inline constexpr u64 kNatTimeoutUdpTicks = 60ULL * 100ULL;
inline constexpr u64 kNatTimeoutIcmpTicks = 30ULL * 100ULL;

enum class NatType : u8
{
    Snat = 0, // Source NAT (egress masquerade/pool)
    Dnat = 1, // Destination NAT (ingress port-forward)
};

enum class NatResult : u8
{
    Untranslated = 0, // No rule/conntrack match; packet untouched
    Translated = 1,   // Packet headers & checksums rewritten in place
    Dropped = 2,      // Rejected (malformed, loopback/non-routable, pool full)
};

struct NatRule
{
    bool active;
    NatType type;
    u8 proto; // 0 = Any (TCP/UDP/ICMP), 1 = ICMP, 6 = TCP, 17 = UDP
    u8 match_prefix;
    Ipv4Address match_ip;
    u16 match_port; // 0 = any port
    Ipv4Address xlate_ip;
    u16 xlate_port_lo; // 0 = default pool (SNAT) or keep port (DNAT)
    u16 xlate_port_hi; // 0 = single port (DNAT) or default pool max (SNAT)
};

struct NatEntry
{
    bool active;
    NatType type;
    u8 proto;
    u8 tcp_flags_seen;
    Ipv4Address orig_src_ip;
    u16 orig_src_port;
    Ipv4Address orig_dst_ip;
    u16 orig_dst_port;
    Ipv4Address xlate_src_ip;
    u16 xlate_src_port;
    Ipv4Address xlate_dst_ip;
    u16 xlate_dst_port;
    u64 last_seen_ticks;
    u64 expiry_ticks;
    u64 packets_fwd;
    u64 packets_rev;
};

struct NatStats
{
    u64 snat_translations;
    u64 dnat_translations;
    u64 reverse_translations;
    u64 conntrack_inserts;
    u64 conntrack_evictions;
    u64 conntrack_gc_expired;
    u64 rejected_loopback;
    u64 rejected_non_routable;
    u64 port_alloc_failures;
};

/// RFC 1624 Eq. 3 incremental one's-complement checksum update for a 16-bit word.
u16 ChecksumUpdate16(u16 old_csum, u16 old_val, u16 new_val);

/// RFC 1624 incremental checksum update for a 32-bit value (two 16-bit halves).
u16 ChecksumUpdate32(u16 old_csum, u32 old_val, u32 new_val);

/// RFC 1624 incremental checksum update for an IPv4 address change.
u16 ChecksumUpdateIpv4(u16 old_csum, Ipv4Address old_ip, Ipv4Address new_ip);

/// Loopback (`127.0.0.0/8`) and non-routable (`0.0.0.0/8`, `127.0.0.0/8`,
/// `169.254.0.0/16`, `224.0.0.0/4` multicast, `240.0.0.0/4` reserved/broadcast)
/// address predicates. RFC 1918 private LAN prefixes remain allowed for NAT.
bool IsLoopbackIpv4(Ipv4Address ip);
bool IsNonRoutableNatIpv4(Ipv4Address ip);

/// Initialize or reset all NAT rules, conntrack entries, and stats.
void NatInit();
void NatReset();

/// Install a NAT rule. Returns slot index in [0, kNatMaxRules), or
/// `kNatMaxRules` on capacity exhausted or invalid parameters/non-routable xlate_ip.
u32 NatAddRule(const NatRule& rule);
void NatRemoveRule(u32 idx);

/// Translate an outbound IPv4 packet in place (reverse-DNAT or SNAT).
NatResult NatTranslateEgress(u8* ip_pkt, u64 ip_len, u64 now_ticks);
NatResult NatTranslateEgress(u8* ip_pkt, u64 ip_len);

/// Translate an inbound IPv4 packet in place (reverse-SNAT or DNAT).
NatResult NatTranslateIngress(u8* ip_pkt, u64 ip_len, u64 now_ticks);
NatResult NatTranslateIngress(u8* ip_pkt, u64 ip_len);

/// Firewall integration hook matching `firewall::FwNatHookFn`.
/// Returns false iff NAT explicitly dropped the packet.
bool NatFirewallHook(firewall::Direction dir, u8* ip_pkt, u64 ip_len);

/// Expire idle conntrack entries with `now_ticks >= expiry_ticks`.
/// Returns the number of entries reaped.
u32 NatGc(u64 now_ticks);

/// Snapshot active conntrack entries and counters.
u32 NatConntrackSnapshot(NatEntry* out, u32 cap);
NatStats NatStatsRead();

/// Boot-time self-test covering SNAT/DNAT round-trip, RFC 1624 incremental
/// checksum verification against full RFC 1071 recompute, loopback/non-routable
/// rejection, and idle-timeout GC. Emits "[net/nat-selftest] PASS ...".
void NatSelfTest();

} // namespace duetos::net::nat
