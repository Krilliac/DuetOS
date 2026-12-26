#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS firewall — v0.
 *
 * A static rule table with first-match-wins evaluation and
 * configurable default policies per direction. Hooks live at
 * IPv4 ingress (`Ipv4HandleIncoming`) and IPv4 egress
 * (`IfaceTx` in the network stack); both pass the parsed
 * 5-tuple through `FwEvaluate` and drop the packet on a Deny
 * verdict.
 *
 * The cap that gates editing is `kCapNetAdmin`. Read access
 * (snapshot for the Network Status / Firewall app) is
 * unprivileged: the rule list is configuration, not secrets.
 *
 * Default policies at boot are Allow / Allow so adding the
 * subsystem does not break existing DHCP / DNS / TCP smoke
 * paths. Operators flip the inbound default to Deny once
 * their explicit allow-list covers the workloads that need
 * unsolicited inbound traffic.
 *
 * All public operations are IRQ-safe and thread-safe. One internal
 * spinlock publishes rules, counters, denial records, conntrack, and
 * rate-limit state as a coherent domain; readers receive complete snapshots.
 * Tick reads, klog output, and network callbacks stay outside that lock, and
 * denial notifications are enqueued under the lock for asynchronous delivery
 * by a dedicated worker task under CompositorLock (never on the packet path).
 */

namespace duetos::net::firewall
{

enum class Direction : u8
{
    Ingress = 0,
    Egress = 1,
};

enum class Proto : u8
{
    Any = 0,
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
};

enum class Action : u8
{
    Allow = 0,
    Deny = 1,
};

/// Rule capacity. Static for v0; promote to dynamic once a
/// real workload demands it.
inline constexpr u32 kFwMaxRules = 32;

/// IPv4 prefix: address + bit-count mask. mask_bits=0 matches
/// any address; mask_bits=32 matches exactly `addr`.
struct Ipv4Prefix
{
    Ipv4Address addr;
    u8 mask_bits;
};

/// Inclusive port range. lo=0 hi=0xFFFF matches any port.
/// Ignored when proto != Tcp / Udp.
struct PortRange
{
    u16 lo;
    u16 hi;
};

struct Rule
{
    bool active;
    bool is_ipv6;
    Direction dir;
    Proto proto;
    Ipv4Prefix src;
    Ipv4Prefix dst;
    Ipv6Address src_ip6;
    u8 src_prefix6;
    Ipv6Address dst_ip6;
    u8 dst_prefix6;
    PortRange src_port;
    PortRange dst_port;
    Action action;
    u64 hits;
    /// True for rules an operator installed as an *exception* — via
    /// `firewall except`, or a `fw-allow=` boot token. Only these
    /// are written to the exception store; rules a subsystem
    /// installs for itself (the AMT/IPMI blocks in
    /// `security/me_psp_guard.cpp`, say) are re-derived every boot
    /// and must not be persisted, or removing the subsystem would
    /// leave its rules behind forever.
    bool exception;
};

/// Explicit IPv6 CIDR/prefix firewall rule descriptor for `FwAddRuleV6`.
/// Prefix lengths must lie in `0..128` (`0` = wildcard `::/0`,
/// `128` = exact host match); values `> 128` are rejected.
struct FwRuleV6
{
    Direction dir;
    Proto proto;
    Ipv6Address src_ip6;
    u8 src_prefix6;
    Ipv6Address dst_ip6;
    u8 dst_prefix6;
    PortRange src_port;
    PortRange dst_port;
    Action action;
    bool exception;
};

/// Reset the rule table and default policies to v0 boot
/// state (Allow / Allow, no rules). Idempotent. Called from
/// `NetStackInit` so the module is live before the first
/// `Ipv4HandleIncoming` runs.
void FwInit();

/// Default policy for `dir` when no rule matches. Configurable
/// at runtime; readable without `kCapNetAdmin`.
Action FwDefaultPolicy(Direction dir);
void FwSetDefaultPolicy(Direction dir, Action action);

/// Add a rule to the table. Returns the rule index on success,
/// `kFwMaxRules` on capacity exhausted (or invalid IPv6 prefix > 128).
u32 FwAdd(const Rule& rule);

/// Add an explicit IPv6 CIDR/prefix rule (`is_ipv6 = true`). Rejects
/// `src_prefix6 > 128` or `dst_prefix6 > 128` by returning `kFwMaxRules`.
/// Returns the allocated rule index on success, or `kFwMaxRules` when full.
u32 FwAddRuleV6(const FwRuleV6& rule);

/// Mark every active IPv6 rule (`is_ipv6 == true`) inactive while leaving
/// IPv4 rules intact.
void FwClearRulesV6();

/// Overflow-safe 128-bit IPv6 CIDR prefix matcher (`0..128` bits).
/// Returns false whenever `prefix_bits > 128`.
bool Ipv6PrefixMatch(const Ipv6Address& prefix, u8 prefix_bits, const Ipv6Address& addr);

/// Mark a rule slot inactive. Out-of-range or already-inactive
/// indices are ignored.
void FwRemove(u32 index);

/// Toggle a rule's `active` flag. Useful for the editor surface.
void FwToggle(u32 index);

/// TCP flag bits as observed in the TCP header (offset 13).
/// Used by the conntrack state machine — see Firewall-Roadmap.md.
inline constexpr u8 kTcpFin = 0x01;
inline constexpr u8 kTcpSyn = 0x02;
inline constexpr u8 kTcpRst = 0x04;
inline constexpr u8 kTcpAck = 0x10;

/// Conntrack TCP state. Egress observation drives transitions:
/// NEW on first SYN, Established once a SYN+ACK or pure ACK has
/// flowed, FinWait after a FIN, Closed after RST. Per-state
/// expiry replaces the proto-based fixed TTL. UDP entries stay
/// in `Established` for their lifetime.
enum class TcpState : u8
{
    New = 0,
    Established = 1,
    FinWait = 2,
    Closed = 3,
};

const char* TcpStateName(TcpState s);

/// Evaluate one packet against the rule table. Returns the
/// resulting action and (optionally) the matching rule index.
/// `*matched_index` is `kFwMaxRules` when the default policy
/// fired. Increments the matched rule's hit counter. `tcp_flags`
/// is the TCP header's flag byte (offset 13) when proto==Tcp; it
/// drives the conntrack state transitions and is ignored for
/// other protocols. Denial notifications are queued under the
/// firewall lock and delivered asynchronously off the packet path
/// by the `fw-toast` worker task under `CompositorLock`.
Action FwEvaluate(Direction dir, Proto proto, Ipv4Address src_ip, Ipv4Address dst_ip, u16 src_port, u16 dst_port,
                  u8 tcp_flags, u32* matched_index);

/// Egress verdict for one IPv4 fragment (MF set or offset != 0). The offset-0 fragment holds the real L4 header
/// and is classified like any packet (`src_port`/`dst_port`/`tcp_flags` from it); when allowed, its
/// (src, dst, protocol, IP ID) is remembered for 10 s. A non-first fragment (`first_fragment == false`) has no L4
/// header, so its ports are never read: it is allowed only if the matching offset-0 fragment was allowed, else
/// denied. `proto`/ports of a non-first fragment are ignored. Fixed 16-entry table; thread-safe.
Action FwEvaluateEgressIpv4Fragment(u8 raw_proto, Ipv4Address src_ip, Ipv4Address dst_ip, u16 ident,
                                    bool first_fragment, Proto proto, u16 src_port, u16 dst_port, u8 tcp_flags,
                                    u32* matched_index);

/// Evaluate one native IPv6 packet against explicit IPv6 CIDR/prefix rules
/// (`is_ipv6 == true`), wildcard-IP port/proto rules, default policy, and
/// exact 128-bit IPv6 conntrack entries. Native IPv6 rules and conntrack
/// entries carry `is_ipv6 == true` and 128-bit addresses so they can never
/// alias IPv4 rules/conntrack or admit off-path peers under default-deny.
Action FwEvaluateV6(Direction dir, Proto proto, const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u16 src_port,
                    u16 dst_port, u8 tcp_flags = 0, u32* matched_index = nullptr);

/// Evaluate one native ICMPv6 message (`icmp_type` is its first byte, `hop_limit` the IPv6 header's). Neighbor
/// Solicitation/Advertisement with hop limit 255 are always allowed (the ND allowance: no rule or default policy
/// can deny address resolution). Router Solicitation/Advertisement/Redirect with hop limit 255 obey explicit
/// `Proto::Icmp` rules only; the default policy does not apply to them, so default-deny keeps SLAAC working.
/// Every other ICMPv6 message (echo, errors, ND with a bad hop limit) is `FwEvaluateV6(dir, Proto::Icmp, ...)`.
Action FwEvaluateIcmpv6(Direction dir, const Ipv6Address& src_ip, const Ipv6Address& dst_ip, u8 icmp_type, u8 hop_limit,
                        u32* matched_index = nullptr);

struct Stats
{
    u64 ingress_checked;
    u64 ingress_denied;
    u64 egress_checked;
    u64 egress_denied;
    u64 conntrack_inserts;
    u64 conntrack_hits;
    u64 conntrack_evictions;
};

Stats FwStatsRead();

/// Snapshot up to `cap` rules into `out`. Returns the number
/// written. Read-only — safe from any context.
u32 FwSnapshot(Rule* out, u32 cap);

// -------------------------------------------------------------
// Recent-denial ring. Bounded (32 slots); circular write,
// monotone read sequence so a consumer can detect wraparound.
// Surface for the kernel shell's `firewall log` command and
// for any future GUI pane that wants to render "why is this
// connection failing".
// -------------------------------------------------------------

inline constexpr u32 kFwLogCap = 32;

struct DenialRecord
{
    u64 sequence; // monotone; 0 means "slot empty" only when no record ever landed
    u64 ticks;    // scheduler-tick timestamp at the deny moment
    Direction dir;
    Proto proto;
    bool is_ipv6;
    Ipv4Address src_ip;
    Ipv4Address dst_ip;
    Ipv6Address src_ip6;
    Ipv6Address dst_ip6;
    u16 src_port;
    u16 dst_port;
    u32 matched_rule; // kFwMaxRules == default policy fired
};

/// Snapshot up to `cap` recent denials into `out` ordered
/// oldest-first. Returns the number written. Read-only.
u32 FwLogSnapshot(DenialRecord* out, u32 cap);

/// Total number of denials ever recorded (also the next
/// sequence number that would be assigned). Useful for tests
/// that need to detect "did any new denial land?".
u64 FwLogTotalCount();

// -------------------------------------------------------------
// Connection tracking (v0 — TCP / UDP only).
//
// On egress, when a TCP / UDP packet leaves through a bound
// interface, the firewall registers a conntrack entry keyed on
// (proto, local_ip, local_port, peer_ip, peer_port). On ingress,
// if no explicit rule matches, the firewall consults conntrack
// for the reverse-direction tuple before falling through to the
// default policy: a hit allows the packet, modeling "established
// connections are accepted" — the v0 minimum needed to flip the
// default-deny inbound default safely without breaking outbound-
// initiated TCP connect / UDP request-reply.
//
// Only a flow that this host opens gets an entry: not the reset
// or SYN+ACK that answers a peer, nor a packet whose return
// direction an ingress rule already decides (rules come first, so
// the entry would never be read). Capacity is fixed; a full table
// replaces expired and closed entries, then the least recently
// used one that is not established, and established TCP last. TTLs:
// kConntrackTtlTcp ≈ 5 minutes, kConntrackTtlUdp ≈ 60 seconds.
// Both refresh on each matching packet.
// -------------------------------------------------------------

inline constexpr u32 kConntrackCap = 64;
inline constexpr u32 kConntrackTtlTcpSecs = 300;
inline constexpr u32 kConntrackTtlUdpSecs = 60;

/// Conntrack TTL per state (seconds). Entries refresh to the
/// new state's TTL on every transition. Closed gets a short
/// drain so the slot recycles quickly after a clean teardown.
inline constexpr u32 kConntrackTtlNewSecs = 30;
inline constexpr u32 kConntrackTtlEstSecs = 300;
inline constexpr u32 kConntrackTtlFinSecs = 60;
inline constexpr u32 kConntrackTtlClosedSecs = 10;

struct ConntrackEntry
{
    bool active;
    bool is_ipv6;
    Proto proto;
    Ipv4Address local_ip;
    Ipv6Address local_ip6;
    u16 local_port;
    Ipv4Address peer_ip;
    Ipv6Address peer_ip6;
    u16 peer_port;
    u64 expiry_ticks;
    u64 last_use_ticks;
    TcpState tcp_state; // ignored when proto != Tcp
};

/// Snapshot up to `cap` active conntrack entries into `out`.
u32 ConntrackSnapshot(ConntrackEntry* out, u32 cap);

/// Reset the conntrack table. Idempotent — used by `FwInit`
/// and the `firewall reset` shell command.
void ConntrackReset();

// -------------------------------------------------------------
// Stateful NAT hook integration (net/nat.{h,cpp}).
//
// Registered as a function pointer so firewall and NAT keep
// independent IRQ-safe spinlocks with zero lock nesting:
//   - Ingress: PREROUTING NAT hook runs before `FwEvaluate`.
//   - Egress:  `FwEvaluate` runs first; POSTROUTING NAT hook runs
//              only for allowed packets.
// Hook returns false to request an explicit packet drop (e.g.,
// loopback/non-routable guard or exhausted port pool), true on
// Translated or Untranslated.
// -------------------------------------------------------------

using FwNatHookFn = bool (*)(Direction dir, u8* ip_pkt, u64 ip_len);

/// Register (or clear with nullptr) the packet-path NAT hook.
void FwRegisterNatHook(FwNatHookFn hook);

/// Inspect the currently registered NAT hook (nullptr if none).
FwNatHookFn FwGetNatHook();

/// Evaluate one raw IPv4 packet with PREROUTING/POSTROUTING NAT hooks
/// and firewall rule/conntrack filtering. Never holds `g_firewall_lock`
/// across the NAT hook callback.
Action FwEvaluatePacket(Direction dir, u8* ip_pkt, u64 ip_len, u32* matched_index = nullptr);

// -------------------------------------------------------------
// Operator exceptions.
//
// The image guard prompts synchronously because an image load can
// afford to block. A packet cannot: `FwEvaluate` runs on the
// receive path, and blocking it for a ten-second modal would turn
// any port scan into a system-wide stall. So the firewall's
// "prompt" is asynchronous — a denial raises a notification toast
// naming what was blocked, and the operator converts that denial
// into a standing allow afterwards. Same three ways in as the
// guard, same cap gate, same loud logging; only the timing of the
// question differs. See `wiki/security/Security-Exceptions.md`.
//
//   1. `firewall except <seq>` promotes a logged denial.
//   2. `firewall except add <spec>` takes a textual spec.
//   3. `fw-allow=<spec>[,<spec>...]` on the boot cmdline.
//
// Spec grammar lives in `net/fw_exception.h`.
// -------------------------------------------------------------

/// Promote the denial with the given 1-based `sequence` (as shown
/// by `FwLogSnapshot` / `firewall log`) into a standing allow rule
/// for that host, protocol and port. Returns false if the sequence has
/// already been overwritten in the ring, the packet was not ICMP, TCP or
/// UDP over IPv4 (no rule names it exactly), or the rule table is full.
/// On success `*out_index` receives the new rule's slot.
bool FwExceptionFromDenial(u64 sequence, u32* out_index);

/// Install an exception from a textual spec (see fw_exception.h).
/// Returns false on a malformed spec or a full rule table.
bool FwExceptionAdd(const char* spec, u32 len, u32* out_index);

/// Parse `fw-allow=` tokens out of `cmdline` and install them.
/// Called from `FwInit`. A nullptr cmdline installs nothing.
/// Logs loudly when anything is seeded — an operator reading the
/// boot log must be able to see that exceptions were in force.
void FwSeedExceptionsFromCmdline(const char* cmdline);

/// How many active rules are operator exceptions, and how many of
/// those came from the boot cmdline.
u32 FwExceptionCount();
u32 FwCmdlineSeededCount();

/// Number of queued denial notifications awaiting asynchronous delivery.
u32 FwPendingToastCount();

/// Drain up to `max_count` queued denial toasts (`0` = drain all) and deliver
/// them via `NotifyShowKind` under `CompositorLock`. Must only run in task
/// context (driven by the `fw-toast` worker or host tests), never from IRQ or
/// packet RX/TX paths. Returns the number of toasts delivered.
u32 FwDrainPendingToasts(u32 max_count = 0);

/// Boot-time self-test. Exercises add / match / miss / default
/// / hit-counter / mask matching, and both directions of the
/// exception path (an excepted tuple passes, a neighbouring
/// non-excepted one is still denied). Logs PASS/FAIL through
/// klog so a regression surfaces in the boot log.
void FwSelfTest();

} // namespace duetos::net::firewall
