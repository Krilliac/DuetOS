#pragma once

#include "util/types.h"

/*
 * DuetOS — Kernel network stack, v0 skeleton.
 *
 * This is the empty surface the NIC drivers (drivers/net/) plug
 * into. No packet I/O, no state machines — just the types, the
 * layering contract, and the init entry point. A future slice
 * fills each layer in:
 *
 *   Link / L2    : Ethernet II frame parse + MAC address handling
 *   Addressing   : ARP cache + resolution
 *   Network / L3 : IPv4 header + fragmentation
 *   Transport    : UDP (minimal), TCP (full state machine)
 *   Socket       : user-facing bind/connect/send/recv API
 *
 * Each layer owns its own file when it grows past ~300 lines.
 * Today the whole skeleton lives in stack.{h,cpp} so the
 * diff for the v0 shell stays small.
 *
 * Threading / lock ownership:
 *   - RX and ordinary tasks may enter the stack concurrently on different CPUs.
 *   - Interface publication, ARP, IPv4 stats, ICMP stats/ping, UDP demux/stats,
 *     DHCP, DNS, NTP, IPv6 stats, and the firewall use separate IRQ-save
 *     spinlocks. These locks are deliberately NEVER nested, so there is no
 *     stack-internal lock order to acquire incorrectly.
 *   - A protocol lock protects only its fixed-capacity table or transaction
 *     record. RX handlers, socket dispatch, TX callbacks, parsing, logging,
 *     scheduler waits, and cross-subsystem calls always run after it is dropped.
 *   - Multi-phase work snapshots an exact NetInterfaceBinding plus a protocol
 *     transaction token, drops the lock, then revalidates both before commit.
 *     Interface operation pins may span an unlocked phase; they are lifetime
 *     receipts, not spinlocks.
 *
 * Context: kernel. `NetStackInit` runs exactly once after the scheduler and
 * passive PCI enumeration, but before VirtIO or NIC activation can publish an
 * interface or deliver RX. Its built-in protocol/interface self-tests complete
 * synchronously inside that boundary. RX and ordinary tasks may enter the
 * initialized stack concurrently afterward.
 */

namespace duetos::net
{

// -------------------------------------------------------------------
// L2: Ethernet
// -------------------------------------------------------------------

struct MacAddress
{
    u8 octets[6];
};

struct EthernetHeader
{
    MacAddress dst;
    MacAddress src;
    u16 ether_type; // 0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6
};
static_assert(sizeof(EthernetHeader) == 14, "Ethernet header is exactly 14 bytes on the wire");

inline constexpr u16 kEtherTypeIpv4 = 0x0800;
inline constexpr u16 kEtherTypeArp = 0x0806;
inline constexpr u16 kEtherTypeIpv6 = 0x86DD;

// Maximum Ethernet frame this v0 stack accepts: 14-byte header +
// 1500-byte standard MTU payload. Used as the RX bounds clamp and
// as the size of on-stack frame scratch buffers in the L3/TCP
// paths. Single definition so the RX clamp, the ICMP reply cap,
// and every `u8 frame[...]` scratch buffer cannot drift apart.
inline constexpr u64 kEthFrameMaxBytes = 1514;

// -------------------------------------------------------------------
// L3: IPv4
// -------------------------------------------------------------------

struct Ipv4Address
{
    u8 octets[4];
};

struct Ipv4Header
{
    u8 ver_ihl;     // high 4 = version (4), low 4 = IHL in 32-bit words
    u8 tos;         // type of service / DSCP / ECN
    u16 total_len;  // big-endian
    u16 ident;      // big-endian
    u16 flags_frag; // big-endian, 3-bit flags + 13-bit offset
    u8 ttl;
    u8 protocol; // 0x01 ICMP, 0x06 TCP, 0x11 UDP
    u16 checksum;
    Ipv4Address src;
    Ipv4Address dst;
    // Options follow iff IHL > 5.
};
static_assert(sizeof(Ipv4Header) == 20, "IPv4 fixed header is 20 bytes");

inline constexpr u8 kIpProtoIcmp = 0x01;
inline constexpr u8 kIpProtoTcp = 0x06;
inline constexpr u8 kIpProtoUdp = 0x11;

// -------------------------------------------------------------------
// L3: IPv6 (fixed header, bounded extension header chains, ICMPv6,
// minimal ND, UDP/TCP pseudo-header checksum, and dual-stack socket
// TX/RX wiring — see net/ipv6.cpp).
//
// Scope: 40-byte fixed-header parse + build, bounded extension header
// chain validation/skipping (Hop-by-Hop 0, Routing 43 with RH0/non-zero
// Segments Left rejection, Fragment 44 tracked/dropped, Destination
// Options 60, max depth kIpv6MaxExtHeaders), ICMPv6 echo reply, minimal
// Neighbor Discovery (NS -> NA), RFC 8200 pseudo-header checksum, wire
// IPv6 UDP TX/RX wired to dual-stack sockets (net/socket.{h,cpp}).
//
// Deferred future slices: IPv6 fragment reassembly, full ND (RS/RA,
// DAD, redirect), SLAAC, MLD, and IPv6 routing tables.
// -------------------------------------------------------------------

struct Ipv6Address
{
    u8 octets[16];
};

inline constexpr bool Ipv6AddressIsZero(const Ipv6Address& a)
{
    for (u32 i = 0; i < 16; ++i)
    {
        if (a.octets[i] != 0)
            return false;
    }
    return true;
}

inline constexpr bool Ipv6AddressIsLoopback(const Ipv6Address& a)
{
    for (u32 i = 0; i < 15; ++i)
    {
        if (a.octets[i] != 0)
            return false;
    }
    return a.octets[15] == 1;
}

inline constexpr bool Ipv6AddressEqual(const Ipv6Address& a, const Ipv6Address& b)
{
    for (u32 i = 0; i < 16; ++i)
    {
        if (a.octets[i] != b.octets[i])
            return false;
    }
    return true;
}

inline constexpr bool Ipv6AddressIsV4Mapped(const Ipv6Address& a)
{
    for (u32 i = 0; i < 10; ++i)
    {
        if (a.octets[i] != 0)
            return false;
    }
    return a.octets[10] == 0xFF && a.octets[11] == 0xFF;
}

inline constexpr Ipv4Address Ipv6AddressExtractV4Mapped(const Ipv6Address& a)
{
    return Ipv4Address{{a.octets[12], a.octets[13], a.octets[14], a.octets[15]}};
}

inline constexpr Ipv6Address Ipv6AddressFromV4Mapped(Ipv4Address v4)
{
    return Ipv6Address{
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, v4.octets[0], v4.octets[1], v4.octets[2], v4.octets[3]}};
}

inline constexpr Ipv6Address Ipv6AddressLoopback()
{
    return Ipv6Address{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
}

// IPv6 fixed header (RFC 8200 §3). The first 32 bits pack
// version (4b) / traffic-class (8b) / flow-label (20b); we keep
// them as a big-endian word and only read the version nibble.
struct Ipv6Header
{
    u8 ver_tc_flow[4]; // big-endian: version | traffic class | flow label
    u16 payload_len;   // big-endian, length after this 40-byte header
    u8 next_header;    // 58 ICMPv6, 6 TCP, 17 UDP, or extension header
    u8 hop_limit;
    Ipv6Address src;
    Ipv6Address dst;
};
static_assert(sizeof(Ipv6Header) == 40, "IPv6 fixed header is 40 bytes");

inline constexpr u64 kIpv6HeaderBytes = 40;
inline constexpr u8 kIpProtoIcmpv6 = 58;

// IPv6 extension header Next-Header numbers (RFC 8200 §4).
inline constexpr u8 kIpv6NextHopByHop = 0;
inline constexpr u8 kIpv6NextRouting = 43;
inline constexpr u8 kIpv6NextFragment = 44;
inline constexpr u8 kIpv6NextNoNext = 59;
inline constexpr u8 kIpv6NextDestOpts = 60;
inline constexpr u32 kIpv6MaxExtHeaders = 8;

enum class Ipv6ExtStatus : u8
{
    Ok = 0,
    Malformed = 1,
    RoutingNonZeroSegments = 2, // RH0 (type 0) or non-zero Segments Left rejected
    Fragmented = 3,             // Fragment header (44) encountered and dropped
    DepthExceeded = 4,          // Chain exceeded kIpv6MaxExtHeaders
};

struct Ipv6ParsedChain
{
    Ipv6ExtStatus status;
    u8 upper_proto;       // final next_header after skipping extension headers
    u32 ext_header_count; // number of extension headers parsed
    u64 l4_offset;        // byte offset from start of IPv6 payload
    u64 l4_len;           // remaining bytes in IPv6 payload for L4
};

// ICMPv6 message types we act on (RFC 4443 / RFC 4861).
inline constexpr u8 kIcmpv6EchoRequest = 128;
inline constexpr u8 kIcmpv6EchoReply = 129;
inline constexpr u8 kIcmpv6NeighborSolicit = 135;
inline constexpr u8 kIcmpv6NeighborAdvert = 136;

// -------------------------------------------------------------------
// L3: ARP
// -------------------------------------------------------------------

struct ArpHeader
{
    u16 htype;       // 1 = Ethernet
    u16 ptype;       // 0x0800 = IPv4
    u8 hlen;         // 6
    u8 plen;         // 4
    u16 oper;        // 1 = request, 2 = reply
    MacAddress sha;  // sender hardware (MAC)
    Ipv4Address spa; // sender protocol (IPv4)
    MacAddress tha;  // target hardware
    Ipv4Address tpa; // target protocol
};
static_assert(sizeof(ArpHeader) == 28, "ARP-over-Ethernet/IPv4 packet is 28 bytes");

// -------------------------------------------------------------------
// L4: UDP / TCP
// -------------------------------------------------------------------

struct UdpHeader
{
    u16 src_port;
    u16 dst_port;
    u16 length; // header + payload, big-endian
    u16 checksum;
};
static_assert(sizeof(UdpHeader) == 8, "UDP header is 8 bytes");

struct TcpHeader
{
    u16 src_port;
    u16 dst_port;
    u32 seq;
    u32 ack;
    u8 data_off_reserved; // high 4 = data offset in 32-bit words
    u8 flags;             // CWR ECE URG ACK PSH RST SYN FIN
    u16 window;
    u16 checksum;
    u16 urgent_ptr;
};
static_assert(sizeof(TcpHeader) == 20, "TCP fixed header is 20 bytes");

inline constexpr u8 kTcpFlagFin = 0x01;
inline constexpr u8 kTcpFlagSyn = 0x02;
inline constexpr u8 kTcpFlagRst = 0x04;
inline constexpr u8 kTcpFlagPsh = 0x08;
inline constexpr u8 kTcpFlagAck = 0x10;

// -------------------------------------------------------------------
// Stack entry point + status
// -------------------------------------------------------------------

inline constexpr u32 kMaxNetInterfaces = 4;

/// Bring up the network stack and its protocol state. Parses optional static
/// IPv4 policy from `cmdline`, then walks the NIC table for diagnostics; each
/// hardware driver publishes its L2 binding asynchronously once that device's
/// TX/RX path is ready.
void NetStackInit(const char* cmdline = nullptr);

/// Size of the enumerable interface prefix: zero when no interface is bound,
/// otherwise one past the highest live slot. Driver-assigned indices may be
/// sparse, so callers must still test `InterfaceIsBound` for each slot.
u64 InterfaceCount();

/// True iff `NetStackBindInterface` has run for `iface_index`. The
/// driver-layer NIC table can have entries that aren't bound here
/// (probe-only NICs whose vendor driver isn't done yet).
bool InterfaceIsBound(u32 iface_index);

/// Bound IPv4 address for `iface_index`. Returns 0.0.0.0 if unbound or when a
/// dynamic interface has not completed DHCP. A selected static interface is
/// published with its configured address during bind.
Ipv4Address InterfaceIp(u32 iface_index);

enum class Ipv4ConfigSource : u8
{
    None = 0,
    Driver,
    Dhcp,
    Static,
};

struct Ipv4InterfaceConfig
{
    Ipv4ConfigSource source = Ipv4ConfigSource::None;
    Ipv4Address address{};
    u8 prefix_length = 0;
    Ipv4Address gateway{};
    Ipv4Address dns{};
};

enum class Ipv4ConfigRequirement : u8
{
    AddressOnly = 0,
    Gateway,
    Dns,
};

/// Atomic snapshot of the active IPv4 configuration for one bound interface.
/// Static configuration is distinct from DHCP so status surfaces never report
/// a fabricated lease. Unbound or out-of-range interfaces return source=None.
Ipv4InterfaceConfig InterfaceIpv4ConfigRead(u32 iface_index);

/// Lowest-index bound interface with a nonzero active IPv4 source. Returns
/// false and clears both outputs when no interface is configured.
bool ActiveIpv4ConfigRead(u32* out_iface_index, Ipv4InterfaceConfig* out_config,
                          Ipv4ConfigRequirement requirement = Ipv4ConfigRequirement::AddressOnly);

/// Select the lowest-index configured interface with a usable route to
/// `target`: an exact known-prefix on-link route wins, then a configured
/// gateway, then a legacy source whose prefix is unavailable.
bool Ipv4ConfigForTargetRead(Ipv4Address target, u32* out_iface_index, Ipv4InterfaceConfig* out_config);

/// Bound MAC for `iface_index`. Returns all-zero MAC if unbound.
MacAddress InterfaceMac(u32 iface_index);

/// Per-interface byte/packet counters. Bumped by the L2 RX
/// path (`NetStackInjectRx`) and the L3 TX helper (`IfaceTx`).
/// Read access is unprivileged — the Network Status app polls
/// these to render per-iface throughput and the firewall app
/// uses them to contextualise per-rule hit counters.
struct IfaceCounters
{
    u64 rx_packets;
    u64 rx_bytes;
    u64 tx_packets;
    u64 tx_bytes;
    u64 tx_dropped_firewall;
    u64 tx_dropped_unbound;
};

IfaceCounters InterfaceCountersRead(u32 iface_index);

/// Number of currently-cached, non-expired ARP entries. Useful for
/// shell `ifconfig` / `route` to indicate L2 reachability without
/// dumping the whole table.
u32 ArpEntryCount();

// -------------------------------------------------------------------
// ARP cache — skeleton API.
//
// A full implementation maps IPv4 addresses to Ethernet MAC
// addresses via ARP request/reply exchange. v0 includes cache
// lookups/inserts plus a minimal "send request + wait briefly"
// miss path used by DNS/TCP/NTP destination resolution.
//
// Design constraints:
//   - Fixed-capacity cache (no per-entry heap alloc in v0).
//   - Entries carry an expiry tick — defaults to 60 seconds, refreshed
//     on any ARP reply that matches.
//   - Lookup is O(chain length) — entries are threaded through hash
//     buckets keyed on (iface_index, ip). At cap 32 / 64 buckets the
//     average chain length is ~0.5; worst case under a degenerate
//     hash is still bounded by the cap.
// -------------------------------------------------------------------

inline constexpr u64 kArpCacheCap = 32;
inline constexpr u64 kArpHashSize = 64;               ///< Power of two; 2x the cache cap.
inline constexpr u8 kArpEntryNone = 0xFF;             ///< End-of-chain sentinel.
inline constexpr u64 kArpEntryTtlTicks = 60ULL * 100; // 60 s at 100 Hz

struct ArpEntry
{
    Ipv4Address ip;
    MacAddress mac;
    u64 expiry_ticks;       // 0 = slot free
    u64 binding_generation; // Exact netif generation that learned this mapping.
    u32 iface_index;        // L2 interface the entry belongs to
    u8 next_idx;            // chain link: index into g_arp_cache, or kArpEntryNone for tail
    u8 _pad[3];
};

/// Copy-out ARP lookup for concurrent RX/task callers. The copied entry is
/// tagged with the exact live interface generation observed by the operation.
/// Returns false on miss, expiry, stale generation, or a null output pointer.
/// Copy-out is the sole public lookup surface so eviction cannot race a
/// caller's dereference.
bool ArpLookup(u32 iface_index, Ipv4Address ip, ArpEntry* out_entry);

/// Boot self-test of the ARP receive-to-cache path: binds a temporary
/// interface (slot 2), feeds it a synthetic reply, checks the cache and
/// unbinds. Returns true when the path behaved. NetStackInit runs it once;
/// slot 2 must be vacant. Task context.
bool ArpCacheSelfTest();

/// Insert / refresh an ARP entry. Overwrites the matching slot if
/// present; otherwise evicts the oldest entry on the same iface.
void ArpInsert(u32 iface_index, Ipv4Address ip, MacAddress mac);

/// Process an incoming ARP packet (Ethernet + ARP payload, 42
/// bytes minimum). Skeleton: parses the header and, on a valid
/// IPv4-over-Ethernet reply, inserts into the cache. Returns
/// true if the cache was touched. The L2 RX path from the NIC
/// driver will call this once a driver actually hands us packets.
bool ArpHandleIncoming(u32 iface_index, const void* frame, u64 len);

/// Snapshot counters — boot-log + shell reporting.
struct ArpStats
{
    u64 lookups_hit;
    u64 lookups_miss;
    u64 inserts;
    u64 evictions;
    u64 rx_packets;
    u64 rx_rejects;
    u64 tx_requests;
    u64 tx_failures;
};
ArpStats ArpStatsRead();

// -------------------------------------------------------------------
// IPv4 header validation.
//
// Separate compute helper so both the L3 receive path and any unit
// test can share the same bit manipulation. The checksum is the
// classic 16-bit one's-complement sum over the header (options
// included); the carry folds back into the low 16 bits.
// -------------------------------------------------------------------

/// Compute the RFC 1071 16-bit one's-complement sum over a byte
/// buffer. `len` should typically be the IHL × 4 for an IPv4
/// header. The checksum field of the header must be zero when the
/// sum is computed over a packet we are generating; when validating
/// a received packet, leaving the field in place and comparing the
/// result to 0 is the correct check.
u16 Ipv4HeaderChecksum(const void* buf, u64 len);

/// Validate an IPv4 header: version=4, IHL>=5, total_length within
/// the buffer, checksum matches. Returns true iff the header passes
/// every gate. No payload parsing.
bool Ipv4HeaderValid(const void* buf, u64 len);

struct Ipv4Stats
{
    u64 rx_packets;
    u64 rx_bad_version;
    u64 rx_bad_ihl;
    u64 rx_bad_length;
    u64 rx_bad_checksum;
    u64 rx_udp;
    u64 rx_tcp;
    u64 rx_icmp;
    u64 rx_other_proto;
};

/// Process an incoming Ethernet+IPv4 frame. Returns true iff the
/// L3 path touched a counter (valid or rejected). Validates the
/// IPv4 header, classifies the protocol, updates per-proto
/// counters, and for ICMP echo requests builds + transmits a
/// matching echo reply via the registered TX hook.
bool Ipv4HandleIncoming(u32 iface_index, const void* frame, u64 len);

/// Coherent IRQ-safe copy of the IPv4 counters.
Ipv4Stats Ipv4StatsRead();

// -------------------------------------------------------------------
// NIC driver interface.
//
// Drivers call `NetStackBindInterface` once per NIC at bring-up
// time, passing their MAC, an IPv4 address to advertise, and a
// transmit trampoline. The stack then owns L2/L3 protocol
// handling: the driver's RX path just forwards raw ethernet
// frames via `NetStackInjectRx`, and protocol handlers reply
// through the bound TX trampoline.
//
// `NetTxFn` must be safe to call from the driver's RX task
// context (not from IRQ). Returns true on successful
// enqueue, false on ring-full / driver-not-ready.
// -------------------------------------------------------------------

using NetTxFn = bool (*)(u32 iface_index, const void* frame, u64 len);

/// Context-bearing transmit callback for restartable drivers. The stack
/// retains `driver_context` only while the exact binding receipt is live.
/// Unbind closes admission and drains every callback pin before clearing
/// either pointer, so a successful unbind is the driver's lifetime join.
using NetTxContextFn = bool (*)(void* driver_context, u32 iface_index, const void* frame, u64 len);

/// Exact identity of one publication in an interface slot. Generations never
/// repeat during a boot; zero is invalid. Drivers must retain this receipt and
/// present it for RX injection and unbind so delayed work from an old device
/// incarnation cannot act on a replacement bound at the same index.
struct NetInterfaceBinding
{
    u32 iface_index;
    u64 generation;
};

struct NetInterfaceSnapshot
{
    NetInterfaceBinding binding;
    MacAddress mac;
    Ipv4Address ip;
};

inline constexpr u32 kInvalidNetInterfaceIndex = ~u32(0);
inline constexpr NetInterfaceBinding kInvalidNetInterfaceBinding{kInvalidNetInterfaceIndex, 0};

inline constexpr bool NetInterfaceBindingIsValid(NetInterfaceBinding binding)
{
    return binding.iface_index != kInvalidNetInterfaceIndex && binding.generation != 0;
}

inline constexpr bool NetInterfaceBindingEqual(NetInterfaceBinding left, NetInterfaceBinding right)
{
    return left.iface_index == right.iface_index && left.generation == right.generation;
}

enum class NetInterfaceUnbindResult : u8
{
    Unbound = 0,   ///< Exact generation is fully drained and reset (also returned for an idempotent retry).
    StaleBinding,  ///< Receipt is invalid or names a different generation.
    DrainTimedOut, ///< Admission is closed, but callbacks remain pinned; retain/quarantine driver context.
};

/// Bind a NIC to the stack. `iface_index` must fit the fixed interface table
/// and name a vacant slot. `tx` is the driver's send trampoline. `mac` is the
/// local MAC (used as Ethernet src on every transmitted frame). `ip` is the
/// IPv4 address the stack will respond to for ARP / ICMP. Returns false if the
/// slot is unavailable, iface_index is out of range, or tx is null.
bool NetStackBindInterface(u32 iface_index, MacAddress mac, Ipv4Address ip, NetTxFn tx);

/// Publish a restartable NIC binding. `tx` and `driver_context` remain stable
/// until `NetStackUnbindInterface` returns Unbound. The slot must be vacant;
/// replacement-in-place is rejected so teardown can never be bypassed.
/// [ordinary task context; thread-safe]
bool NetStackBindInterfaceOwned(u32 iface_index, MacAddress mac, Ipv4Address ip, NetTxContextFn tx,
                                void* driver_context, NetInterfaceBinding* out_binding);

/// Acquire one lifetime pin on the current publication and atomically
/// snapshot its exact identity and addresses. The caller must release the
/// returned receipt exactly once with `NetStackReleaseInterface`. This is for
/// protocol objects that must publish generation-bearing state while driver
/// teardown is concurrently possible.
/// [ordinary task or RX task; thread-safe]
bool NetStackAcquireInterface(u32 iface_index, NetInterfaceSnapshot* out_snapshot);

/// Release a pin returned by `NetStackAcquireInterface`. The exact receipt
/// cannot become stale while its pin is held; invalid/mismatched receipts are
/// programming errors.
void NetStackReleaseInterface(NetInterfaceBinding binding);

/// Transmit only through the exact interface publication named by `binding`.
/// Delayed protocol work from an old generation fails closed after unbind or
/// rebind and can never invoke the replacement driver's callback.
bool NetStackTransmit(NetInterfaceBinding binding, const void* frame, u64 len);

/// Resolve the correct L2 next hop for `target` through one exact interface
/// generation. Static prefixes choose direct ARP or the configured gateway;
/// DHCP/legacy bindings retain their existing direct-then-gateway behavior.
bool NetResolveIpv4Destination(NetInterfaceBinding binding, Ipv4Address target, MacAddress* out_mac);

/// Close admission for an exact binding, wait at most `drain_timeout_ticks`
/// for already-admitted TX/RX operations, retire every TCP TCB owned by that
/// exact generation, then clear interface state and retire that generation's
/// ICMP ping, ARP, DHCP, DNS, and NTP records (including callback drains). On
/// DrainTimedOut the callback and context are deliberately retained with
/// admission closed; the owner may retry with the same receipt.
/// Must not be called from the binding's TX callback or RX dispatch context.
/// [ordinary task context; thread-safe]
NetInterfaceUnbindResult NetStackUnbindInterface(NetInterfaceBinding binding, u64 drain_timeout_ticks);

/// Inject a raw ethernet frame received by the NIC. The stack
/// parses the ethertype and dispatches to ARP or IPv4. Safe to
/// call from the driver's RX task. No-op when iface_index isn't
/// bound or no handler matches.
void NetStackInjectRx(u32 iface_index, const void* frame, u64 len);

/// Generation-checked RX ingress for restartable drivers. A delayed frame
/// carrying an old receipt is dropped even after the slot has been rebound.
/// [driver RX task; thread-safe]
void NetStackInjectRx(NetInterfaceBinding binding, const void* frame, u64 len);

struct IcmpStats
{
    u64 echo_requests_rx;
    u64 echo_replies_tx;
    u64 tx_failures;
    u64 echo_requests_tx;
    u64 echo_replies_rx;
};
/// Coherent IRQ-safe copy of the ICMP counters.
IcmpStats IcmpStatsRead();

/// Send one ICMP echo request to `dst_ip` via `iface_index`. Resolves
/// the correct L2 next hop, including a configured static gateway for
/// off-subnet targets. `id` + `seq` are echoed back by the peer so the
/// sender can match the reply.
/// Payload is 32 bytes of 0xA5 for easy visual identification.
bool NetIcmpSendEcho(u32 iface_index, Ipv4Address dst_ip, u16 id, u16 seq);

struct PingResult
{
    bool replied;
    u64 rtt_ticks; // scheduler ticks between send + reply
    Ipv4Address from;
};

/// Record the outgoing ID/seq so the RX path can match a reply.
/// Intended as a one-shot — caller sends, sleeps, reads. Concurrent callers
/// are data-race safe, but the newest arm intentionally supersedes the prior
/// single-outstanding transaction.
void NetPingArm(u16 id, u16 seq);

/// Poll the pending-reply state set by NetPingArm + an incoming
/// echo reply. `replied` is true iff NetPingArm was called and
/// a matching reply landed.
PingResult NetPingRead();

// -------------------------------------------------------------------
// DNS client (RFC 1035 subset — A-record queries only).
//
// `NetDnsQueryA` answers from the cache (net/dns_cache.h) or sends a
// UDP packet to the configured resolver from its own random port; the
// RX path validates the reply and stores its addresses. Up to
// kDnsSlots queries run at once and identical ones share a packet.
// `NetDnsResultRead(receipt)` reads exactly the caller's own lookup
// and `NetDnsResultWait(receipt, ticks)` sleeps until it is decided.
// A receipt holds a place in a small table that everybody shares, so
// whoever stops waiting gives it back (`DnsQueryHold`).
// -------------------------------------------------------------------

inline constexpr u32 kDnsMaxName = 253;

struct DnsResult
{
    bool resolved;
    Ipv4Address ip;
    // True when no answer will ever come for this receipt: the name does not
    // exist, the same owner asked for too many other names, it failed, or its interface
    // was rebound. A poller should stop waiting; asking again is allowed and,
    // for a name that does not exist, costs no packet.
    bool superseded;
    // With `superseded`: the resolver said that the name has no address.
    bool no_such_name = false;
    // With `superseded`: the resolver said that it cannot answer (SERVFAIL, REFUSED). Nothing is known about the name.
    bool server_failed = false;
};

/// Owner tag for kernel-internal DNS callers (shell, smoke, TLS revocation).
/// Userland-driven queries carry the requesting PID.
inline constexpr u64 kDnsOwnerKernel = 0;

/// Exact identity of one DNS query publication — the query receipt. The
/// interface generation prevents a receipt from crossing NIC restart/rebind;
/// the monotonic transaction id prevents a later query on the same binding
/// from satisfying an earlier caller; the owner ties the answer to the
/// principal that asked, so a receipt carrying another owner reads nothing.
/// A lookup decided without a packet (literal, DoH, cache) carries its result
/// in the receipt, so it takes no query slot.
enum class DnsReceiptKind : u8
{
    Query = 0,  ///< the answer is, or will be, in the query slot of `transaction`
    Answered,   ///< `answer` is final
    NoSuchName, ///< cached "no such name"
    Busy,       ///< not a receipt: refused because all places are taken. The same call may succeed a moment later.
};

struct DnsQueryReceipt
{
    NetInterfaceBinding binding;
    u64 transaction;
    u64 owner;
    DnsReceiptKind kind = DnsReceiptKind::Query;
    Ipv4Address answer = {};
};

inline constexpr DnsQueryReceipt kInvalidDnsQueryReceipt{kInvalidNetInterfaceBinding, 0, kDnsOwnerKernel};

inline constexpr bool DnsQueryReceiptIsValid(DnsQueryReceipt receipt)
{
    return NetInterfaceBindingIsValid(receipt.binding) && receipt.transaction != 0;
}

/// Send a DNS A-record query for `name` (NUL-terminated, max
/// kDnsMaxName chars) via `iface_index`. `resolver_ip` is the
/// DNS server (typically the DHCP-supplied value or 10.0.2.3 for
/// QEMU SLIRP). Returns false on oversized name, malformed
/// labels, interface missing, or unresolved L2 destination
/// after direct ARP + gateway fallback attempts, and for a process
/// when other processes' lookups fill the table: nobody's lookup is
/// dropped for another principal's.
///
/// Only the receipt-bearing overloads exist: a caller that holds no receipt
/// cannot tell its own answer from another caller's.
///
/// Receipt-bearing DNS query start on behalf of `owner` (a PID, or
/// kDnsOwnerKernel). `*out_receipt` is invalidated first and receives the
/// exact interface generation + transaction + owner only if the UDP binding
/// is live and TX succeeds. It may already read superseded: the owner's other
/// lookups can push it out at any time.
///
/// `*out_receipt` must be initialised: a receipt still in it is given up, as by
/// NetDnsQueryCancel, once the new one is taken. After false, its `kind` is
/// `Busy` if only the lack of a free place was in the way.
bool NetDnsQueryA(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, DnsQueryReceipt* out_receipt);

/// Receipt-bearing DNS query start for a kernel-internal caller
/// (owner = kDnsOwnerKernel).
bool NetDnsQueryA(u32 iface_index, Ipv4Address resolver_ip, const char* name, DnsQueryReceipt* out_receipt);

/// Where the system name-resolution policy sends one A lookup (net/name_resolver.h).
enum class DnsRouteKind : u8
{
    Udp = 0,  ///< plain RFC 1035 query to the caller's resolver (the default with no hook)
    Mdns,     ///< one-shot mDNS query to 224.0.0.251:5353 (RFC 6762 5.1); never to the unicast resolver
    Answered, ///< `answer` is final: an address literal or a DoH answer
    Refused,  ///< policy forbids the lookup (strict DoH failed, or a nested lookup during DoH)
};

struct DnsRoute
{
    DnsRouteKind kind = DnsRouteKind::Udp;
    Ipv4Address answer{};
};

/// The two halves of NetDnsQueryA, for a caller that may ask more than once for one lookup (NetDnsResolveA): the route
/// is decided once, so a retry neither counts nor starts an encrypted exchange again. May block, see DnsRouteFn.
DnsRoute NetDnsRouteFor(const char* name, u64 owner);
/// `route` must come from NetDnsRouteFor for the same name and lookup: a made-up one would bypass the policy, so only
/// NetDnsResolveA may call this (tools/test/check-resolver-wiring.sh).
bool NetDnsQueryRouted(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, const DnsRoute& route,
                       DnsQueryReceipt* out_receipt);

/// Called in the caller's task context, before any packet is built: once per NetDnsResolveA, and on every
/// NetDnsQueryA, so a caller that repeats that one asks again. May block (a DoH or DoQ exchange). `owner` is the
/// query's principal (a PID or kDnsOwnerKernel).
using DnsRouteFn = DnsRoute (*)(const char* name, u64 owner);

/// Install (or clear with nullptr) the route hook. With no hook every lookup is `Udp`.
void NetDnsSetRouteHook(DnsRouteFn fn);

/// Read only the result belonging to `receipt`. A stale interface generation,
/// superseded transaction, foreign owner, pending query, or invalid receipt
/// returns an unresolved result and can never expose another caller's
/// answer; `superseded` tells the caller its query will never complete.
DnsResult NetDnsResultRead(DnsQueryReceipt receipt);

/// NetDnsResultRead that first waits up to `max_ticks` for the lookup to be
/// decided. Task context, no locks held. Returns early if the task is killed.
DnsResult NetDnsResultWait(DnsQueryReceipt receipt, u64 max_ticks);

/// The holder of `*receipt` stops waiting; the receipt becomes invalid. The query ends, and its place is free for
/// others at once, when nobody else waits for it: another principal, or another receipt of the same one. No effect on
/// an answer that is already in. Task context, no locks held; may sleep.
void NetDnsQueryCancel(DnsQueryReceipt* receipt);

/// For a caller whose lookup was refused as Busy: sleep until some lookup is decided or given up (a place may be free
/// then), or `max_ticks` have passed, or the task is killed. A place can also free without an event (a lookup over its
/// time, a UDP port), so keep `max_ticks` short and try again. Task context, no locks held.
void NetDnsPlaceWait(u64 max_ticks);

/// Gives up whatever receipt the variable holds when the scope ends, so that no way out of a wait loop leaves a lookup
/// behind. A killed task in a system call unwinds through it too.
class DnsQueryHold
{
  public:
    explicit DnsQueryHold(DnsQueryReceipt& receipt) : m_receipt(receipt) {}
    ~DnsQueryHold() { NetDnsQueryCancel(&m_receipt); }
    DnsQueryHold(const DnsQueryHold&) = delete;
    DnsQueryHold& operator=(const DnsQueryHold&) = delete;

  private:
    DnsQueryReceipt& m_receipt;
};

/// Forget every cached answer. Answers to queries already on the wire still
/// reach their callers but are not cached. Called when the network
/// configuration, the resolver policy or the login session changes.
void NetDnsCacheFlush();

/// One cached name, for the shell listing.
struct DnsCacheView
{
    char name[kDnsMaxName + 1];
    u32 addr_count; ///< 0 = "no such name"
    Ipv4Address addrs[4];
    u32 ttl_secs;
};

/// Copy cache slot `index`; false when it holds nothing. `*out_slots` (optional) receives the number of slots.
/// Does not look at the login session: to show names to a user, call resolver::CacheRead (net/name_resolver.h).
bool NetDnsCacheRead(u32 index, DnsCacheView* out, u32* out_slots);

// -------------------------------------------------------------------
// NTP client (RFC 5905 subset — one-shot Transmit Timestamp read).
//
// Sends a 48-byte NTP v3 client packet and on reply captures the
// server's Transmit Timestamp. Converted from NTP epoch (1900) to
// Unix epoch (1970) by subtracting 2208988800. Does not attempt
// to write the RTC hardware — the result is exposed for callers
// that want a wall-clock synchronization source.
// -------------------------------------------------------------------

struct NtpResult
{
    bool synced;
    u64 unix_secs;       // seconds since 1970-01-01 UTC
    u32 fractional_secs; // NTP fraction (u32 fixed-point)
    u8 stratum;
};

/// Exact identity of one NTP query publication. See DnsQueryReceipt for the
/// generation/transaction isolation contract.
struct NtpQueryReceipt
{
    NetInterfaceBinding binding;
    u64 transaction;
};

inline constexpr NtpQueryReceipt kInvalidNtpQueryReceipt{kInvalidNetInterfaceBinding, 0};

inline constexpr bool NtpQueryReceiptIsValid(NtpQueryReceipt receipt)
{
    return NetInterfaceBindingIsValid(receipt.binding) && receipt.transaction != 0;
}

/// Send one NTP v3 client query to `server_ip:123`. Binds the stack's
/// fixed NTP client port and carries a random transmit-timestamp cookie
/// that the reply must echo. Returns false on interface binding miss or
/// unresolved L2 destination after ARP attempts. Compatibility form for
/// externally serialized callers.
bool NetNtpQuery(u32 iface_index, Ipv4Address server_ip);

/// Receipt-bearing NTP query start. The receipt is published only after the
/// exact UDP binding is live, TX succeeds, and no concurrent query replaced
/// this transaction.
bool NetNtpQuery(u32 iface_index, Ipv4Address server_ip, NtpQueryReceipt* out_receipt);

/// Snapshot of the latest NTP transaction. `synced` is true iff an exact
/// interface/transaction reply echoed the cookie and carried a valid
/// post-Unix-epoch Transmit Timestamp. Concurrent/restartable callers use the
/// receipt overload so a later query cannot satisfy an earlier waiter.
NtpResult NetNtpResultRead();

/// Read only the result for `receipt`; stale/superseded receipts fail closed.
NtpResult NetNtpResultRead(NtpQueryReceipt receipt);

// -------------------------------------------------------------------
// UDP send + receive dispatch.
//
// v0 design: a small registration table (capped at kUdpBindingsMax)
// maps local UDP ports to callbacks. `NetUdpBindRx` registers a
// handler; `NetStackInjectRx → Ipv4HandleIncoming → UDP dispatch`
// delivers every matching datagram. `NetUdpSend` builds an
// ethernet+IPv4+UDP frame from the given fields and pushes it out
// via the interface's bound TX trampoline. Checksums are computed
// per RFC 768 (UDP; the UDP checksum field is optional over IPv4
// but we always emit one for peers that require it).
// -------------------------------------------------------------------

// DHCP, NTP and other kernel services, plus one ephemeral port per DNS query slot.
inline constexpr u32 kUdpBindingsMax = 16;

using UdpRxFn = void (*)(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);

/// Bind a local UDP port to a receive handler. The handler fires
/// from the driver's RX task context (never from IRQ). Returns
/// false if the bindings table is full or the port is already
/// claimed by a different handler. Rebinding the same handler is idempotent.
/// A zero handler synchronously unbinds the port and drains callbacks already
/// snapshotted by RX; call unbind only from ordinary task context, never from
/// inside that port's handler.
bool NetUdpBindRx(u16 local_port, UdpRxFn handler);

/// Returns true if `local_port` is reserved for or currently bound by a
/// kernel-resident UDP service (DHCP client :68, NTP client :32123, or an
/// active NetUdpBindRx entry such as DNS). Used by SocketBind and
/// NetUdpDispatch so unprivileged sockets cannot hijack kernel UDP services.
bool NetUdpPortBoundByKernel(u16 local_port);

/// Build + transmit a UDP datagram. Fills in ethernet, IPv4, UDP
/// headers from interface state + caller args, computes
/// checksums, pushes via the interface's TX trampoline. `dst_mac`
/// is used verbatim — caller resolves ARP or passes broadcast
/// (0xFF × 6) for DHCP / link-local. Returns false if the
/// interface isn't bound or the frame exceeds the wire MTU.
bool NetUdpSend(u32 iface_index, const MacAddress& dst_mac, Ipv4Address dst_ip, u16 dst_port, Ipv4Address src_ip,
                u16 src_port, const void* payload, u64 payload_len);

/// Same as NetUdpSend but never offered to the tunnel egress hook. For the tunnel's own outer
/// datagrams (the carrier-bound packet must not be re-claimed by the tunnel it belongs to) and for
/// DHCP, which talks about the carrier's own address.
/// The interface firewall gate still applies.
bool NetUdpSendOuter(u32 iface_index, const MacAddress& dst_mac, Ipv4Address dst_ip, u16 dst_port, Ipv4Address src_ip,
                     u16 src_port, const void* payload, u64 payload_len);

/// Tunnel egress hooks. Installed as one static table (it must outlive the install).
///   owns:  header-only decision, `ip` holds at least the 20-byte IPv4 header. True when the
///          destination belongs to the tunnel; such traffic never leaves in cleartext.
///   claim: takes a packet `owns` accepted (full packet, checksums set). Must not block, must
///          not fail open: it returns true even when it has to drop the packet.
/// The stack evaluates the egress firewall on the inner packet between the two, so a Deny
/// drops the packet before the tunnel sees it. Called from the IPv4 output paths (UDP, ICMP
/// echo, ICMP echo reply, TCP, UDP fragments) with no stack lock held. DHCP and ARP never enter
/// the hooks. nullptr uninstalls.
struct Ipv4EgressHooks
{
    bool (*owns)(const u8* ip, u64 len);
    bool (*claim)(const u8* ip_packet, u64 len);
};
void NetStackSetIpv4EgressHook(const Ipv4EgressHooks* hooks);

/// True when the installed hooks own the destination in the IPv4 header at `ip_header` (false
/// when none). Used by paths that build packets in pieces (UDP fragments) and must fail closed.
bool NetStackIpv4EgressOwns(const u8* ip_header, u64 len);

/// Offer a fully built packet to the installed hooks: false when none owns it (transmit
/// normally), true when it was consumed (queued to the tunnel or dropped by firewall/overflow).
/// For stack-internal TX writers.
bool NetStackIpv4EgressClaim(const u8* ip_packet, u64 len);

/// Feed a decapsulated IPv4 packet into the IPv4 RX path as if it arrived on `iface_index`
/// (firewall + ICMP/UDP/TCP demux apply; the carrier ARP cache is never written from it).
/// Task context only. False on a malformed header or an unbound interface.
bool NetStackInjectIpv4(u32 iface_index, const u8* ip_packet, u64 len);

struct UdpStats
{
    u64 rx_packets;
    u64 rx_no_port;
    u64 tx_packets;
    u64 tx_failures;
};
UdpStats UdpStatsRead();

// -------------------------------------------------------------------
// DHCP client (RFC 2131, subset).
//
// Runs one DHCP transaction per interface on request:
//   DISCOVER → (wait for OFFER) → REQUEST → (wait for ACK) → bind
// On ACK, the interface's IP is rebound to the offered yiaddr and
// the ARP cache is seeded with the server's MAC. DhcpTick repeats lost
// messages, renews the lease and drops the address when it runs out.
// -------------------------------------------------------------------

struct DhcpLease
{
    bool valid;
    Ipv4Address ip;
    u8 prefix_length; ///< RFC 2132 option 1; zero when omitted or malformed.
    Ipv4Address router;
    Ipv4Address dns;
    Ipv4Address server;
    u32 lease_secs;
};

/// Kick off a DHCP transaction on `iface_index`. Non-blocking —
/// state advances inside the stack's UDP receive callbacks as
/// OFFER / ACK arrive. Safe to call after `NetStackBindInterface`
/// has run with a placeholder IP (typically 0.0.0.0). Returns
/// false when a transaction younger than 2 s is in progress (an older one is
/// replaced) or on a missing binding. A driver that refuses the first frame is
/// not a failure: DhcpTick sends it again. Returns true without
/// creating DHCP state when the interface is statically configured.
bool DhcpStart(u32 iface_index);

/// Do what is due now on every interface: resend
/// after 4, 8, 16, 32, 64 s; start over when a REQUEST got no answer three
/// times; renew at T1, rebind at T2, drop the address at expiry. Time asleep in
/// S3 counts. Task context, one caller, about once a second (NetHealthPoll).
void DhcpTick();

/// Active lease across all interfaces: the first valid lease scanning
/// from iface 0 upward (so the wired NIC wins when it has one). For
/// UI / shell / syscall consumers that just want "the IP this box is
/// using." Returns an invalid lease if no interface is bound.
DhcpLease DhcpLeaseRead();

/// Lease snapshot for a SPECIFIC `iface_index`. `valid` is true only
/// after a DHCP ACK bound a new IP on that interface. DHCP state is
/// per-interface, so each NIC's lease is independent — callers that
/// transmit on a particular NIC (net-smoke, ARP gateway resolution)
/// must read the iface they send on, not the active-lease scan.
/// Out-of-range indices return an invalid lease.
DhcpLease DhcpLeaseRead(u32 iface_index);

// -------------------------------------------------------------------
// TCP. The full multi-connection TCB state machine + retransmit +
// reassembly + sliding window lives in net/tcp.{h,cpp}. This header
// no longer exposes a v0 single-slot surface — every caller goes
// through the socket layer (net/socket.{h,cpp}) or directly through
// the tcp:: namespace.
// -------------------------------------------------------------------

// -------------------------------------------------------------------
// IPv6 protocol surface (implementation in net/ipv6.cpp).
// -------------------------------------------------------------------

/// Read the version nibble from an IPv6 fixed header laid out at
/// `buf` (>= 40 bytes). Returns 6 for a valid header, 0xFF if the
/// buffer is too short to read the first byte.
u8 Ipv6Version(const void* buf, u64 len);

/// Parse a 40-byte IPv6 fixed header from `buf` into `out`. Bounds-
/// checked: returns false if `len` < 40, the version nibble != 6,
/// or the declared payload length overruns the buffer. On success
/// `payload_off` is set to 40 (start of the next header) and the
/// caller can read `out.payload_len` bytes after it.
bool Ipv6HeaderParse(const void* buf, u64 len, Ipv6Header& out, u64& payload_off);

/// Build a 40-byte IPv6 fixed header into `buf` (must be >= 40
/// bytes). version=6, traffic class / flow label = 0. Returns the
/// header size (40) written.
u64 Ipv6HeaderBuild(void* buf, const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, u16 payload_len,
                    u8 hop_limit);

/// RFC 8200 §8.1 transport pseudo-header checksum over an IPv6
/// {src, dst, upper-layer length, next-header} prefix followed by
/// the L4 segment `l4`/`l4_len`. The L4 checksum field must be
/// zeroed in `l4` before calling when generating; when validating
/// a received segment, leave it in place and compare the result
/// to 0. Folds carries per RFC 1071.
u16 Ipv6PseudoChecksum(const Ipv6Address& src, const Ipv6Address& dst, u8 next_header, const void* l4, u64 l4_len);

/// Validate TLV option bounds inside an IPv6 Hop-by-Hop (0) or Destination
/// Options (60) extension header body (`opt_bytes`, length `opt_len`).
inline bool Ipv6ValidateOptionsHeaderTlvs(const u8* opt_bytes, u64 opt_len)
{
    u64 pos = 0;
    while (pos < opt_len)
    {
        const u8 opt_type = opt_bytes[pos];
        if (opt_type == 0x00u)
        {
            // RFC 8200 §4.2 Pad1: single byte, no length field.
            ++pos;
            continue;
        }
        if (pos + 2u > opt_len)
            return false;
        const u8 data_len = opt_bytes[pos + 1u];
        const u64 tlv_len = 2ULL + static_cast<u64>(data_len);
        if (pos + tlv_len > opt_len)
            return false;
        // PadN (0x01) is always skipped; unknown options with top 2 action bits
        // != 00 require discarding the packet per RFC 8200 §4.2.
        if (opt_type != 0x01u && (opt_type & 0xC0u) != 0u)
            return false;
        pos += tlv_len;
    }
    return true;
}

/// Parse, validate, and skip a bounded chain of IPv6 extension headers
/// (Hop-by-Hop 0, Routing 43, Fragment 44, Destination Options 60) starting at
/// `payload` (right after the 40-byte IPv6 fixed header). Enforces a strict
/// depth bound (`kIpv6MaxExtHeaders`), Hop-by-Hop placement at index 0 only,
/// option TLV bounds, RH0 (routing type 0) and non-zero Segments Left
/// rejection, and fail-closed tracking/drop of Fragment headers.
inline Ipv6ParsedChain Ipv6ParseExtensionHeaders(u8 initial_next_header, const void* payload, u64 payload_len)
{
    Ipv6ParsedChain res{};
    res.status = Ipv6ExtStatus::Ok;
    res.upper_proto = initial_next_header;
    res.ext_header_count = 0;
    res.l4_offset = 0;
    res.l4_len = payload_len;

    if (payload == nullptr && payload_len > 0)
    {
        res.status = Ipv6ExtStatus::Malformed;
        return res;
    }

    const auto* p = static_cast<const u8*>(payload);
    u8 cur_next = initial_next_header;
    u64 off = 0;
    u32 depth = 0;

    while (cur_next == kIpv6NextHopByHop || cur_next == kIpv6NextRouting || cur_next == kIpv6NextFragment ||
           cur_next == kIpv6NextDestOpts)
    {
        // RFC 8200 §4.1: Hop-by-Hop Options MUST immediately follow the fixed
        // IPv6 header (depth == 0) and may not appear later in the chain.
        if (cur_next == kIpv6NextHopByHop && depth > 0)
        {
            res.status = Ipv6ExtStatus::Malformed;
            res.upper_proto = cur_next;
            res.ext_header_count = depth;
            res.l4_offset = off;
            res.l4_len = payload_len - off;
            return res;
        }
        if (depth >= kIpv6MaxExtHeaders)
        {
            res.status = Ipv6ExtStatus::DepthExceeded;
            res.upper_proto = cur_next;
            res.ext_header_count = depth;
            res.l4_offset = off;
            res.l4_len = payload_len - off;
            return res;
        }
        if (off > payload_len || payload_len - off < 8u)
        {
            res.status = Ipv6ExtStatus::Malformed;
            res.upper_proto = cur_next;
            res.ext_header_count = depth;
            res.l4_offset = off;
            res.l4_len = (off <= payload_len) ? (payload_len - off) : 0;
            return res;
        }

        if (cur_next == kIpv6NextFragment)
        {
            // Fragment header (RFC 8200 §4.5): fixed 8 bytes. Fail closed by
            // tracking and dropping fragmented packets rather than reassembling.
            res.status = Ipv6ExtStatus::Fragmented;
            res.upper_proto = kIpv6NextFragment;
            res.ext_header_count = depth + 1u;
            res.l4_offset = off;
            res.l4_len = payload_len - off;
            return res;
        }

        const u8 next_hdr = p[off];
        const u8 hdr_ext_len = p[off + 1u];
        const u64 ext_bytes = (static_cast<u64>(hdr_ext_len) + 1ULL) * 8ULL;
        if (ext_bytes > payload_len - off)
        {
            res.status = Ipv6ExtStatus::Malformed;
            res.upper_proto = cur_next;
            res.ext_header_count = depth;
            res.l4_offset = off;
            res.l4_len = payload_len - off;
            return res;
        }

        if (cur_next == kIpv6NextRouting)
        {
            const u8 routing_type = p[off + 2u];
            const u8 segments_left = p[off + 3u];
            // RFC 5095 (RH0 deprecation) + RFC 8200 §4.4: reject Type 0 Routing
            // Headers outright and any Routing Header with non-zero Segments Left.
            if (routing_type == 0u || segments_left != 0u)
            {
                res.status = Ipv6ExtStatus::RoutingNonZeroSegments;
                res.upper_proto = cur_next;
                res.ext_header_count = depth;
                res.l4_offset = off;
                res.l4_len = payload_len - off;
                return res;
            }
        }
        else
        {
            // Hop-by-Hop (0) or Destination Options (60): validate TLV bounds.
            if (!Ipv6ValidateOptionsHeaderTlvs(p + off + 2u, ext_bytes - 2u))
            {
                res.status = Ipv6ExtStatus::Malformed;
                res.upper_proto = cur_next;
                res.ext_header_count = depth;
                res.l4_offset = off;
                res.l4_len = payload_len - off;
                return res;
            }
        }

        off += ext_bytes;
        cur_next = next_hdr;
        ++depth;
    }

    res.status = Ipv6ExtStatus::Ok;
    res.upper_proto = cur_next;
    res.ext_header_count = depth;
    res.l4_offset = off;
    res.l4_len = payload_len - off;
    return res;
}

/// Derive the Modified EUI-64 link-local address (`fe80::/64`) for a bound
/// interface from its MAC address. Returns `::` if the interface is unbound.
Ipv6Address Ipv6InterfaceLinkLocal(u32 iface_index);

/// Build and transmit an Ethernet + IPv6 + UDP frame (ethertype 0x86DD) with
/// mandatory RFC 8200 §8.1 pseudo-header UDP checksum (0x0000 -> 0xFFFF).
/// Evaluated against the egress firewall and sent via the unified interface TX
/// chokepoint.
bool Ipv6SendUdp(u32 iface_index, const MacAddress& dst_mac, const Ipv6Address& dst_ip, u16 dst_port,
                 const Ipv6Address& src_ip, u16 src_port, const void* payload, u64 payload_len);

struct Ipv6Stats
{
    u64 rx_packets;
    u64 rx_bad_length;
    u64 rx_bad_version;
    u64 rx_icmpv6;
    u64 rx_udp;
    u64 rx_tcp;
    u64 rx_other_proto;
    u64 rx_ext_headers;
    u64 rx_ext_dropped;
    u64 rx_frag_dropped;
    u64 icmpv6_echo_rx;
    u64 icmpv6_echo_tx;
    u64 nd_solicit_rx;
    u64 nd_advert_tx;
    u64 tx_udp;
    u64 tx_failures;
};

/// Coherent IRQ-safe copy of the IPv6 counters.
Ipv6Stats Ipv6StatsRead();

/// Process an incoming Ethernet+IPv6 frame (ethertype 0x86DD).
/// Validates the fixed header, demuxes Next-Header to ICMPv6 / UDP
/// / TCP, replies to ICMPv6 echo requests and Neighbor
/// Solicitations targeting a bound interface, and verifies the
/// transport pseudo-header checksum before handing UDP/TCP to the
/// shared demux. Returns true iff a counter was touched.
bool Ipv6HandleIncoming(u32 iface_index, const void* frame, u64 len);

/// Forget the SLAAC addresses, default router and neighbours learned on
/// `iface_index`. Called at unbind, after the last frame of that binding: what
/// one network announced must not be used on the next.
void Ipv6InterfaceReset(u32 iface_index);

/// Boot-time IPv6 self-test. Builds synthetic frames in memory and
/// asserts header parse/build round-trip, ICMPv6 echo-reply
/// generation, pseudo-header checksum, and hostile-length
/// rejection. Emits `[net/ipv6-selftest] PASS (...)`. Called from
/// the net self-test entry (net/tcp_selftest.cpp).
void Ipv6SelfTest();

} // namespace duetos::net
