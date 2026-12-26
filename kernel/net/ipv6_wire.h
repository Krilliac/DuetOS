#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS — Freestanding IPv6 Wire Protocol, RFC 4861 Neighbor Discovery (NDP),
 * Bounded Neighbor Cache, and IPv6 TCP/UDP Wire Frame Demux Validator.
 *
 * Implements:
 *   - RFC 4291 / RFC 2464 addressing helpers: Modified EUI-64 link-local
 *     derivation, solicited-node multicast IP (`ff02::1:ffXX:XXXX`), and
 *     multicast Ethernet MAC derivation (`33:33:ff:xx:xx:xx` / `33:33:xx:xx:xx:xx`).
 *   - RFC 8200 §8.1 / RFC 4443 §2.3 IPv6 pseudo-header 16-bit one's-complement
 *     checksum for ICMPv6, TCP, and UDP (mapping UDP 0x0000 -> 0xFFFF).
 *   - RFC 4861 Neighbor Discovery (Neighbor Solicitation type 135 & Neighbor
 *     Advertisement type 136) builders and strict parser enforcing hop-limit
 *     255, code 0, pseudo-header checksum, non-multicast target, solicited/
 *     multicast flag rules, SLLA-with-unspecified-source rules, zero-length
 *     option loop rejection, and CVE Class L bounds (`need > end - off`).
 *   - Bounded Neighbor Cache (`kMaxNdpEntries = 16`) with Incomplete,
 *     Reachable, and Stale states, aging, deterministic eviction, RFC 4861
 *     §7.2.3/§7.2.5 NS/NA ingestion, and a spinlock-guarded global kernel
 *     instance for shell/runtime diagnostics.
 *   - IPv6 Ethernet wire frame parser/demux validator for TCP, UDP, and
 *     ICMPv6 enforcing RFC 8200 extension header bounds (depth <= 8, RH0 and
 *     non-zero Segments Left rejection, Fragment header fail-closed drop)
 *     and CVE Class L length invariants throughout.
 *
 * Freestanding C++23: zero heap allocation, no STL, no floating point, and
 * all stack frames kept strictly < 2048 B.
 */

namespace duetos::net::ipv6
{

// ---------------------------------------------------------------------------
// Wire & Protocol Constants
// ---------------------------------------------------------------------------

inline constexpr usize kEthHeaderBytes = 14u;
inline constexpr usize kIpv6FixedHeaderBytes = 40u;
inline constexpr usize kIcmpv6HeaderBytes = 4u;
inline constexpr usize kNdpMinMessageBytes = 24u;   // 4B ICMPv6 + 4B flags/reserved + 16B target
inline constexpr usize kNdpRsMinMessageBytes = 8u;  // 4B ICMPv6 + 4B reserved (RFC 4861 §4.1)
inline constexpr usize kNdpRaMinMessageBytes = 16u; // 4B ICMPv6 + 12B RA fields (RFC 4861 §4.2)
inline constexpr usize kNdpOptLlAddrBytes = 8u;     // 1B type + 1B len(1) + 6B Ethernet MAC
inline constexpr usize kNdpOptPioBytes = 32u;       // 1B type + 1B len(4) + 30B PIO (RFC 4861 §4.6.2)
inline constexpr usize kNdpOptMtuBytes = 8u;        // 1B type + 1B len(1) + 2B rsvd + 4B MTU (RFC 4861 §4.6.4)
inline constexpr usize kNdpOptRdnssMinBytes = 24u;  // 1B type + 1B len(>=3,odd) + 2B rsvd + 4B life + >=16B addr
inline constexpr usize kUdpHeaderBytes = 8u;
inline constexpr usize kTcpMinHeaderBytes = 20u;

inline constexpr u8 kIcmpv6RouterSolicit = 133u; // RFC 4861 §4.1 Router Solicitation
inline constexpr u8 kIcmpv6RouterAdvert = 134u;  // RFC 4861 §4.2 Router Advertisement

inline constexpr u8 kNdpOptSourceLlAddr = 1u; // RFC 4861 §4.6.1 Source Link-Layer Address
inline constexpr u8 kNdpOptTargetLlAddr = 2u; // RFC 4861 §4.6.1 Target Link-Layer Address
inline constexpr u8 kNdpOptPrefixInfo = 3u;   // RFC 4861 §4.6.2 Prefix Information Option (PIO)
inline constexpr u8 kNdpOptMtu = 5u;          // RFC 4861 §4.6.4 MTU Option
inline constexpr u8 kNdpOptRdnss = 25u;       // RFC 8106 §5.1 Recursive DNS Server Option

inline constexpr u8 kNdpNaFlagRouter = 0x80u;    // R flag
inline constexpr u8 kNdpNaFlagSolicited = 0x40u; // S flag
inline constexpr u8 kNdpNaFlagOverride = 0x20u;  // O flag
inline constexpr u8 kNdpNaFlagMask = 0xE0u;

inline constexpr u8 kNdpRaFlagManaged = 0x80u; // RA Managed address configuration (M)
inline constexpr u8 kNdpRaFlagOther = 0x40u;   // RA Other configuration (O)
inline constexpr u8 kNdpRaFlagMask = 0xC0u;
inline constexpr u8 kNdpPioFlagOnLink = 0x80u;     // PIO On-link (L)
inline constexpr u8 kNdpPioFlagAutonomous = 0x40u; // PIO Autonomous address-configuration (A)

inline constexpr u8 kNdpRequiredHopLimit = 255u; // RFC 4861 §7.1.1 / §7.1.2 / §6.1.2

inline constexpr u32 kMaxNdpEntries = 16u;
inline constexpr u32 kMaxNdpOptions = 16u;
inline constexpr u32 kMaxRaPrefixes = 4u;
inline constexpr u32 kMaxRaRdnssServers = 4u;
inline constexpr u32 kMaxSlaacAddresses = 4u;                    // any advertisement may fill these
inline constexpr u32 kSlaacTableSlots = kMaxSlaacAddresses + 1u; // and one place that can be taken over
inline constexpr u32 kSlaacTwoHoursSecs = 7200u;                 // RFC 4862 §5.5.3 (e)
inline constexpr u32 kIpv6MinMtu = 1280u;
inline constexpr u64 kNdpTicksPerSecond = 100u;
inline constexpr u64 kNdpDefaultReachableTicks = 3000u; // 30 s at 100 Hz
inline constexpr u64 kNdpDefaultStaleTicks = 30000u;    // 300 s at 100 Hz

// ---------------------------------------------------------------------------
// Addressing & Multicast Derivation Helpers
// ---------------------------------------------------------------------------

/// Derive Modified EUI-64 link-local address (`fe80::/64`) from an Ethernet MAC
/// (RFC 4291 §2.5.1).
Ipv6Address DeriveLinkLocalFromMac(const MacAddress& mac);

/// Derive a SLAAC global unicast IPv6 address from a `/64` prefix and an
/// Ethernet MAC using Modified EUI-64 (RFC 4862 / RFC 4291 §2.5.1).
Ipv6Address DeriveSlaacAddress(const Ipv6Address& prefix64, const MacAddress& mac);

/// All-Routers link-local multicast IPv6 address (`ff02::2`, RFC 4291 §2.7.1).
Ipv6Address AllRoutersMulticastIp();

/// Derive the solicited-node multicast IPv6 address (`ff02::1:ffXX:XXXX`)
/// for `target` (RFC 4291 §2.7.1).
Ipv6Address DeriveSolicitedNodeMulticastIp(const Ipv6Address& target);

/// Map an IPv6 multicast address to its Ethernet multicast MAC
/// (`33:33:xx:xx:xx:xx`, RFC 2464 §7).
MacAddress DeriveMulticastMac(const Ipv6Address& multicast_ip);

/// Derive the solicited-node multicast Ethernet MAC (`33:33:ff:xx:xx:xx`)
/// directly from `target` (RFC 2464 §7 + RFC 4291 §2.7.1).
MacAddress DeriveSolicitedNodeMulticastMac(const Ipv6Address& target);

bool IsMulticastAddress(const Ipv6Address& ip);
bool IsUnspecifiedAddress(const Ipv6Address& ip);
bool IsLinkLocalAddress(const Ipv6Address& ip);
bool IsValidUnicastMac(const MacAddress& mac);

// ---------------------------------------------------------------------------
// RFC 8200 §8.1 Transport / ICMPv6 Pseudo-Header Checksum
// ---------------------------------------------------------------------------

/// Compute the 16-bit one's-complement checksum over the IPv6 pseudo-header
/// `(src, dst, payload_len, next_header)` + `payload[0..payload_len)`.
/// When verifying a received message with its checksum field intact, returns 0
/// iff the checksum is valid.
u16 ComputePseudoChecksum(const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, const u8* payload,
                          usize payload_len);

/// Compute an IPv6 UDP checksum, mapping a computed 0x0000 to 0xFFFF per
/// RFC 8200 §8.1 (a transmitted 0x0000 UDP checksum is illegal over IPv6).
u16 ComputeUdpChecksum(const Ipv6Address& src, const Ipv6Address& dst, const u8* udp_segment, usize udp_len);

// ---------------------------------------------------------------------------
// RFC 4861 Neighbor Discovery (NS / NA) Builders & Strict Parser
// ---------------------------------------------------------------------------

enum class NdpType : u8
{
    Unknown = 0u,
    RouterSolicitation = 133u,
    RouterAdvertisement = 134u,
    NeighborSolicitation = 135u,
    NeighborAdvertisement = 136u,
};

enum class NdpParseStatus : u8
{
    Ok = 0u,
    Truncated,
    BadHopLimit,
    BadCode,
    BadChecksum,
    UnsupportedType,
    InvalidTarget,     // Multicast target address forbidden by RFC 4861 §7.1.1/§7.1.2
    InvalidFlags,      // Solicited flag set on NA destined to multicast address
    MalformedOption,   // Zero-length option, bad len, > kMaxNdpOptions, bad MTU, or overrun
    InvalidOptionRule, // SLLA option present on NS/RS with unspecified `::` source
    InvalidSource,     // RA source IP is not link-local `fe80::/10` (RFC 4861 §6.1.2)
    InvalidLifetime,   // PIO preferred_lifetime > valid_lifetime (RFC 4861 §4.6.2)
};

struct NdpMessage
{
    NdpType type = NdpType::Unknown;
    u8 flags = 0u; // NA flags (R/S/O in top 3 bits); 0 for NS
    Ipv6Address target{};
    bool has_source_lladdr = false;
    MacAddress source_lladdr{};
    bool has_target_lladdr = false;
    MacAddress target_lladdr{};
};

/// Build a raw ICMPv6 Neighbor Solicitation (type 135) message into `out_buf`.
/// When `src_mac_opt != nullptr`, appends the Source Link-Layer Address option
/// (type 1); rejected if `src_ip` is unspecified `::` per RFC 4861 §4.3.
bool BuildNeighborSolicitationIcmp(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, const Ipv6Address& target_ip,
                                   const MacAddress* src_mac_opt, u8* out_buf, usize out_cap, usize* out_len);

/// Build a complete Ethernet + IPv6 + ICMPv6 Neighbor Solicitation frame
/// addressed to `target_ip`'s solicited-node multicast IP and `33:33:ff:xx:xx:xx`
/// Ethernet MAC with Hop Limit 255. Includes SLLA iff `src_ip` is specified.
bool BuildNeighborSolicitationFrame(const MacAddress& src_mac, const Ipv6Address& src_ip, const Ipv6Address& target_ip,
                                    u8* out_frame, usize out_cap, usize* out_len);

/// Build a raw ICMPv6 Neighbor Advertisement (type 136) message into `out_buf`.
/// When `target_mac_opt != nullptr`, appends the Target Link-Layer Address
/// option (type 2). Rejects multicast `target_ip` and `Solicited` on multicast `dst_ip`.
bool BuildNeighborAdvertisementIcmp(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, const Ipv6Address& target_ip,
                                    u8 flags, const MacAddress* target_mac_opt, u8* out_buf, usize out_cap,
                                    usize* out_len);

/// Build a complete Ethernet + IPv6 + ICMPv6 Neighbor Advertisement frame
/// with Hop Limit 255 and Target Link-Layer Address = `src_mac`.
bool BuildNeighborAdvertisementFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                                     const Ipv6Address& dst_ip, const Ipv6Address& target_ip, u8 flags, u8* out_frame,
                                     usize out_cap, usize* out_len);

/// Parse and strictly validate an inbound ICMPv6 NS/NA payload per RFC 4861
/// §7.1.1 and §7.1.2. All length checks use overflow-safe `need > end - off`.
NdpParseStatus ParseNdpMessage(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 hop_limit, const u8* icmp_buf,
                               usize icmp_len, NdpMessage* out_msg);

// ---------------------------------------------------------------------------
// RFC 4861 / RFC 4862 / RFC 8106 Router Discovery (RS / RA / PIO / MTU / RDNSS)
// & Bounded Per-Interface SLAAC Global Address Table
// ---------------------------------------------------------------------------

struct RaPrefixInfo
{
    Ipv6Address prefix{};
    u8 prefix_len = 0u;
    bool on_link = false;    // PIO L flag (0x80)
    bool autonomous = false; // PIO A flag (0x40)
    u32 valid_lifetime = 0u;
    u32 preferred_lifetime = 0u;
};

struct RaRdnssInfo
{
    u32 lifetime = 0u;
    u32 server_count = 0u;
    Ipv6Address servers[kMaxRaRdnssServers] = {};
};

struct RouterAdvertisement
{
    Ipv6Address router_ip{};
    u8 cur_hop_limit = 0u;
    u8 flags = 0u; // M (0x80), O (0x40)
    u16 router_lifetime = 0u;
    u32 reachable_time_ms = 0u;
    u32 retrans_timer_ms = 0u;
    bool has_source_lladdr = false;
    MacAddress source_lladdr{};
    bool has_mtu = false;
    u32 mtu = 0u;
    u32 prefix_count = 0u;
    RaPrefixInfo prefixes[kMaxRaPrefixes] = {};
    RaRdnssInfo rdnss{};
};

/// Build an ICMPv6 Router Solicitation (type 133) message into `out_buf`.
/// When `src_mac_opt != nullptr`, appends SLLA (type 1); rejected if `src_ip`
/// is unspecified `::` per RFC 4861 §4.1.
bool BuildRouterSolicitationIcmp(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, const MacAddress* src_mac_opt,
                                 u8* out_buf, usize out_cap, usize* out_len);

/// Build a complete Ethernet + IPv6 + ICMPv6 Router Solicitation frame sent to
/// All-Routers multicast (`ff02::2` / `33:33:00:00:00:02`) with Hop Limit 255.
/// Includes SLLA iff `src_ip` is specified.
bool BuildRouterSolicitationFrame(const MacAddress& src_mac, const Ipv6Address& src_ip, u8* out_frame, usize out_cap,
                                  usize* out_len);

/// Build an ICMPv6 Router Advertisement (type 134) message with optional SLLA,
/// PIO, MTU, and RDNSS options and a valid RFC 8200 pseudo-header checksum.
bool BuildRouterAdvertisementIcmp(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, const RouterAdvertisement& ra,
                                  u8* out_buf, usize out_cap, usize* out_len);

/// Build a complete Ethernet + IPv6 + ICMPv6 Router Advertisement frame with
/// Hop Limit 255.
bool BuildRouterAdvertisementFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                                   const Ipv6Address& dst_ip, const RouterAdvertisement& ra, u8* out_frame,
                                   usize out_cap, usize* out_len);

/// Parse and strictly validate an inbound ICMPv6 Router Advertisement (type 134)
/// per RFC 4861 §6.1.2, §4.6.2 (PIO), §4.6.4 (MTU), and RFC 8106 §5.1 (RDNSS).
/// Enforces Hop Limit 255, link-local `fe80::` source, code 0, pseudo-header
/// checksum, `preferred_lifetime <= valid_lifetime`, and CVE Class L bounds.
NdpParseStatus ParseRouterAdvertisement(const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 hop_limit,
                                        const u8* icmp_buf, usize icmp_len, RouterAdvertisement* out_ra);

struct SlaacAddressEntry
{
    bool in_use = false;
    Ipv6Address address{};
    Ipv6Address prefix{};
    Ipv6Address router_ip{}; // who announced the prefix; the last default router that did, if any
    u64 announced_ra = 0u;   // which accepted RA that was (SlaacInterfaceState::ra_accepted)
    u8 prefix_len = 64u;
    bool on_link = false;
    u32 valid_lifetime_s = 0u;
    u32 preferred_lifetime_s = 0u;
    u64 install_seq = 0u; // order of configuration on the interface; a refresh keeps it
    u64 valid_until_tick = 0u;
    u64 preferred_until_tick = 0u;
};

struct SlaacInterfaceState
{
    SlaacAddressEntry addresses[kSlaacTableSlots] = {};
    bool has_default_router = false;
    Ipv6Address default_router_ip{};
    bool has_default_router_mac = false;
    MacAddress default_router_mac{};
    u16 router_lifetime_s = 0u;
    u64 router_until_tick = 0u;
    u32 link_mtu = 1500u;
    u32 reachable_time_ms = 0u;
    u32 retrans_timer_ms = 0u;
    RaRdnssInfo rdnss{};
    u64 installs = 0u; // addresses configured so far, see SlaacAddressEntry::install_seq
    u64 ra_accepted = 0u;
    u64 ra_rejected = 0u;
};

struct SlaacTable
{
    SlaacInterfaceState ifaces[kMaxNetInterfaces] = {};

    void Reset();
    void ResetInterface(u32 iface_index);

    /// Apply an already-parsed RA to `iface_index`, deriving global unicast
    /// addresses from autonomous `/64` PIOs via `DeriveSlaacAddress(prefix,
    /// iface_mac)`. Lifetimes follow RFC 4862 §5.5.3 (e), two-hour rule
    /// included. The first `kMaxSlaacAddresses` (4) addresses go to whoever
    /// announces them and stay until they expire: an RA is not authenticated,
    /// so none may drop an address in use. One more place is for a default
    /// router none of whose preferred prefixes is configured, for its first
    /// one, so that senders who came earlier cannot keep it out. Only what
    /// sits in that place is replaced, by the next router in the same position.
    bool ApplyRa(u32 iface_index, const MacAddress& iface_mac, const RouterAdvertisement& ra, u64 now_tick);

    /// Parse, validate, and apply a raw inbound ICMPv6 RA message to `iface_index`.
    NdpParseStatus IngestRaPacket(u32 iface_index, const MacAddress& iface_mac, const Ipv6Address& src_ip,
                                  const Ipv6Address& dst_ip, u8 hop_limit, const u8* icmp_buf, usize icmp_len,
                                  u64 now_tick, RouterAdvertisement* out_ra = nullptr);

    /// True iff `ip` is currently assigned as a live (unexpired) SLAAC global
    /// unicast address on `iface_index`.
    bool HasAddress(u32 iface_index, const Ipv6Address& ip, u64 now_tick) const;

    /// Copy live SLAAC global addresses on `iface_index` into `out_entries`.
    u32 SnapshotAddresses(u32 iface_index, u64 now_tick, SlaacAddressEntry* out_entries, u32 max_entries) const;

    /// Select the best source IPv6 address for `dst_ip`: returns `link_local`
    /// for link-local destinations, or a live SLAAC global address (preferring
    /// a matching `/64` prefix or non-deprecated address) for global unicast.
    bool SelectSourceAddress(u32 iface_index, const Ipv6Address& dst_ip, const Ipv6Address& link_local, u64 now_tick,
                             Ipv6Address* out_src) const;

    bool GetInterfaceState(u32 iface_index, SlaacInterfaceState* out_state) const;

    /// Expire SLAAC addresses and default routers past their valid lifetime.
    u32 Age(u64 now_tick);
};

// Spinlock-guarded global per-interface SLAAC state (BSS-backed).
void GlobalSlaacReset();
void GlobalSlaacResetInterface(u32 iface_index);
NdpParseStatus GlobalSlaacIngestRa(u32 iface_index, const MacAddress& iface_mac, const Ipv6Address& src_ip,
                                   const Ipv6Address& dst_ip, u8 hop_limit, const u8* icmp_buf, usize icmp_len,
                                   u64 now_tick, RouterAdvertisement* out_ra = nullptr);
bool GlobalSlaacHasAddress(u32 iface_index, const Ipv6Address& ip, u64 now_tick);
u32 GlobalSlaacSnapshotAddresses(u32 iface_index, u64 now_tick, SlaacAddressEntry* out_entries, u32 max_entries);
bool GlobalSlaacSelectSource(u32 iface_index, const Ipv6Address& dst_ip, const Ipv6Address& link_local, u64 now_tick,
                             Ipv6Address* out_src);
bool GlobalSlaacGetInterfaceState(u32 iface_index, SlaacInterfaceState* out_state);
u32 GlobalSlaacAge(u64 now_tick);

// ---------------------------------------------------------------------------
// Bounded Neighbor Cache (`kMaxNdpEntries = 16`, Incomplete/Reachable/Stale)
// ---------------------------------------------------------------------------

enum class NdpState : u8
{
    Free = 0u,
    Incomplete = 1u,
    Reachable = 2u,
    Stale = 3u,
};

struct NdpEntry
{
    bool in_use = false;
    NdpState state = NdpState::Free;
    u32 iface_index = 0u;
    Ipv6Address ip{};
    MacAddress mac{};
    u64 last_updated_tick = 0u;
    u64 reachable_until_tick = 0u;
    u32 solicit_probes = 0u;
    bool is_router = false;
};

struct NdpCacheStats
{
    u64 lookups_hit = 0u;
    u64 lookups_miss = 0u;
    u64 inserts = 0u;
    u64 updates = 0u;
    u64 evictions = 0u;
    u64 transitions_stale = 0u;
    u64 ns_processed = 0u;
    u64 na_processed = 0u;
    u64 malformed_dropped = 0u;
};

struct NdpCache
{
    NdpEntry entries[kMaxNdpEntries] = {};
    NdpCacheStats stats = {};

    void Reset();

    /// Lookup `(iface_index, ip)` at `now_tick`. Lazily transitions expired
    /// `Reachable` entries to `Stale`. Returns `true` iff a resolved L2 MAC
    /// (`Reachable` or `Stale`) is present and copied to `*out_entry`.
    bool Lookup(u32 iface_index, const Ipv6Address& ip, u64 now_tick, NdpEntry* out_entry);

    /// Record an `Incomplete` resolution slot (or bump `solicit_probes` if
    /// already `Incomplete`). Existing `Reachable`/`Stale` entries are kept.
    bool BeginResolve(u32 iface_index, const Ipv6Address& ip, u64 now_tick);

    /// Insert or refresh a `Reachable` neighbor mapping for `(iface_index, ip)`.
    bool UpsertReachable(u32 iface_index, const Ipv6Address& ip, const MacAddress& mac, u64 now_tick,
                         bool is_router = false, u64 reachable_ticks = kNdpDefaultReachableTicks);

    /// Explicitly mark an existing `Reachable` entry `Stale`.
    bool MarkStale(u32 iface_index, const Ipv6Address& ip, u64 now_tick);

    /// Remove a neighbor entry if present.
    bool Remove(u32 iface_index, const Ipv6Address& ip);

    /// Transition expired `Reachable` entries to `Stale`, and purge `Stale`/
    /// `Incomplete` entries past their retention window. Returns entries purged.
    u32 Age(u64 now_tick, u64 stale_expiry_ticks = kNdpDefaultStaleTicks);

    /// Validate and ingest an inbound ICMPv6 NS/NA packet per RFC 4861 §7.2.3
    /// and §7.2.5.
    NdpParseStatus IngestNdpPacket(u32 iface_index, const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 hop_limit,
                                   const u8* icmp_buf, usize icmp_len, u64 now_tick, NdpMessage* out_parsed = nullptr);

    /// Copy live entries into `out_entries[0..max_entries)`. Returns count copied.
    u32 Snapshot(NdpEntry* out_entries, u32 max_entries) const;
    u32 LiveCount() const;
    NdpCacheStats Stats() const;
};

// Spinlock-guarded global kernel NDP cache (BSS-backed) for live shell / stack queries.
void GlobalNdpReset();
void GlobalNdpResetInterface(u32 iface_index);
bool GlobalNdpLookup(u32 iface_index, const Ipv6Address& ip, u64 now_tick, NdpEntry* out_entry);
bool GlobalNdpBeginResolve(u32 iface_index, const Ipv6Address& ip, u64 now_tick);
bool GlobalNdpUpsertReachable(u32 iface_index, const Ipv6Address& ip, const MacAddress& mac, u64 now_tick,
                              bool is_router = false, u64 reachable_ticks = kNdpDefaultReachableTicks);
bool GlobalNdpMarkStale(u32 iface_index, const Ipv6Address& ip, u64 now_tick);
u32 GlobalNdpAge(u64 now_tick, u64 stale_expiry_ticks = kNdpDefaultStaleTicks);
NdpParseStatus GlobalNdpIngest(u32 iface_index, const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 hop_limit,
                               const u8* icmp_buf, usize icmp_len, u64 now_tick, NdpMessage* out_parsed = nullptr);
u32 GlobalNdpSnapshot(NdpEntry* out_entries, u32 max_entries);
u32 GlobalNdpLiveCount();
NdpCacheStats GlobalNdpStats();

// ---------------------------------------------------------------------------
// IPv6 Wire Frame Parser, Builders, & TCP/UDP/NDP Demux Validator
// ---------------------------------------------------------------------------

enum class WireDemuxStatus : u8
{
    Ok = 0u,
    TruncatedEthernet,
    BadEtherType,
    TruncatedIpv6Header,
    BadIpv6Version,
    PayloadExceedsFrame,
    ExtHeaderMalformed,
    ExtHeaderRoutingRejected, // RH0 (type 0) or Segments Left != 0 rejected
    ExtHeaderFragmentDropped, // Fragment header (44) fail-closed drop
    ExtHeaderDepthExceeded,   // Extension header chain > kIpv6MaxExtHeaders (8)
    BadL4Length,
    BadL4Checksum,
    BadTcpDataOffset,
    InvalidAddress, // Multicast src, unspecified dst/L4 src, multicast TCP dst, or disallowed loopback
    UnsupportedUpperProto,
    BadNdp, // RFC 4861 NDP protocol/option validation failed (see ParsedIpv6WireFrame::ndp_status)
};

struct ParsedIpv6WireFrame
{
    WireDemuxStatus status = WireDemuxStatus::Ok;
    NdpParseStatus ndp_status = NdpParseStatus::Ok;
    MacAddress eth_dst{};
    MacAddress eth_src{};
    Ipv6Header ipv6{};
    u32 ext_header_count = 0u;
    u8 upper_proto = 0u;
    usize l4_offset = 0u;      // byte offset from start of Ethernet frame
    usize l4_len = 0u;         // validated upper-layer bytes inside IPv6 payload
    u16 src_port = 0u;         // TCP/UDP
    u16 dst_port = 0u;         // TCP/UDP
    usize payload_offset = 0u; // byte offset of L4 payload (or ICMPv6 msg) from Ethernet start
    usize payload_len = 0u;
    u32 tcp_seq = 0u;
    u32 tcp_ack = 0u;
    u8 tcp_data_offset_bytes = 0u;
    u8 tcp_flags = 0u;
    u16 tcp_window = 0u;
    u8 icmpv6_type = 0u;
    u8 icmpv6_code = 0u;
};

struct WireDemuxCallbacks
{
    void (*on_tcp)(void* ctx, const ParsedIpv6WireFrame& frame, const u8* payload, usize len) = nullptr;
    void (*on_udp)(void* ctx, const ParsedIpv6WireFrame& frame, const u8* payload, usize len) = nullptr;
    void (*on_ndp)(void* ctx, const ParsedIpv6WireFrame& frame, const NdpMessage& ndp) = nullptr;
    void (*on_ra)(void* ctx, const ParsedIpv6WireFrame& frame, const RouterAdvertisement& ra) = nullptr;
    void* ctx = nullptr;
};

/// Parse and strictly validate an Ethernet + IPv6 (+ bounded RFC 8200 extension
/// headers) + TCP/UDP/ICMPv6 wire frame. Rejects RH0, non-zero Segments Left,
/// Fragment headers, depth > 8, zero IPv6 UDP checksums, corrupt L4 checksums,
/// bad TCP data offsets, and CVE Class L length overruns (`need > end - off`).
WireDemuxStatus ParseAndValidateIpv6Frame(const u8* frame, usize frame_len, ParsedIpv6WireFrame* out,
                                          bool allow_loopback = false);

/// Parse, validate, ingest NDP into `ndp_cache` (when non-null and ICMPv6 NS/NA),
/// and dispatch TCP / UDP / NDP callbacks for one inbound Ethernet IPv6 frame.
WireDemuxStatus DemuxIpv6WireFrame(u32 iface_index, const u8* frame, usize frame_len, u64 now_tick, NdpCache* ndp_cache,
                                   const WireDemuxCallbacks* callbacks, ParsedIpv6WireFrame* out_parsed = nullptr,
                                   bool allow_loopback = false);

/// Build a valid Ethernet + IPv6 + UDP frame with RFC 8200 pseudo-header checksum.
bool BuildIpv6UdpFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                       const Ipv6Address& dst_ip, u16 src_port, u16 dst_port, u8 hop_limit, const u8* payload,
                       usize payload_len, u8* out_frame, usize out_cap, usize* out_len);

/// Build a valid Ethernet + IPv6 + TCP frame with RFC 8200 pseudo-header checksum.
bool BuildIpv6TcpFrame(const MacAddress& src_mac, const MacAddress& dst_mac, const Ipv6Address& src_ip,
                       const Ipv6Address& dst_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 window,
                       u8 hop_limit, const u8* payload, usize payload_len, u8* out_frame, usize out_cap,
                       usize* out_len);

/// Boot-time and hosted self-test exercising RFC 4861 NDP NS/NA build/parse,
/// solicited-node multicast IP/MAC derivation, bounded 16-entry Neighbor Cache
/// state transitions & eviction, and IPv6 wire TCP/UDP/extension-header demux.
/// Emits `[net-ipv6-wire-selftest] PASS (...)\n` or `FAIL` + probe `0x220Au`.
void NetIpv6WireSelfTest();

} // namespace duetos::net::ipv6
