/*
 * DuetOS — TCP/IP stack: implementation.
 *
 * Companion to stack.h — see there for the public socket-style
 * API (open / connect / send / recv / close) and the per-
 * connection state record.
 *
 * WHAT
 *   In-kernel implementation of Ethernet -> ARP -> IPv4 -> ICMP,
 *   UDP, and TCP. Receives packets from the driver layer
 *   (drivers/net/net.cpp), parses headers, demultiplexes by
 *   protocol + (saddr, sport, daddr, dport) tuple, and feeds
 *   the per-connection state machine.
 *
 * HOW
 *   Single big RX path: `NetStackInputPacket` walks Ethernet,
 *   IPv4, then per-protocol. TCP gets its own state machine
 *   (closed / syn-sent / established / fin-wait / ...) with
 *   one block per state in the dispatch switch. ARP cache,
 *   route table, and the connection table are flat arrays at
 *   v0 — the count is small enough that linear scan is faster
 *   than building hashes.
 *
 *   DHCP client + DNS resolver live here too; both are short
 *   state machines driven by the same RX path.
 *
 * WHY THIS FILE IS LARGE
 *   Each protocol's full RX + TX path lives here. TCP alone is
 *   ~600 lines (the state machine + retransmission timer +
 *   sequence-space bookkeeping). Splitting per-protocol is on
 *   the table once a per-protocol unit-test scaffold exists;
 *   for now they share helper functions and stay together.
 */

#include "net/stack.h"
#include "net/dns_cache.h"
#include "net/firewall.h"
#include "net/ipv4_multicast.h"
#include "net/removable_iface.h"
#include "net/socket.h"
#include "net/static_ipv4_config.h"
#include "net/tcp.h"
#include "net/wifi.h"
#include "parsers_rust.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "time/tick.h"
#include "log/klog.h"
#include "core/panic.h"
#include "drivers/net/net.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "time/realtime_floor.h"
#include "time/timekeeper.h"
#include "util/string.h"
#include "util/compiler.h"
#include "util/random.h"

#if defined(_MSC_VER)
#include <atomic>
#endif

namespace duetos::net
{

namespace
{

u64 g_interface_count = 0;
StaticIpv4Config g_static_ipv4_config{};
bool g_static_ipv4_enabled = false;

// ARP cache storage. Hash-bucketed lookup — entries are threaded
// through `g_arp_hash_heads` chains keyed on (iface_index, ip).
// 32 entries with 64 buckets keeps the average chain length under 1.
ArpEntry g_arp_cache[kArpCacheCap] = {};
// Bucket head indices into `g_arp_cache`; `kArpEntryNone` (0xFF)
// terminates a chain. Initialised to all-empty in NetStackInit
// — zero-init would alias to "head is entry 0", which is a bug.
u8 g_arp_hash_heads[kArpHashSize] = {};
ArpStats g_arp_stats = {};
// Protects the cache, hash chains, and ARP stats. Tagged with
// `kLockClassNetArp` for lockdep. No other stack lock may be acquired while
// this is held; callers copy state out before TX or waiting.
constinit sync::SpinLock g_arp_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassNetArp};
constinit Ipv4Stats g_ipv4_stats = {};
// IPv4 accounting is a separate publication domain. Keep this lock out of
// firewall evaluation and transport/RX callbacks: updates are tiny, and
// readers copy the complete snapshot before returning.
constinit sync::SpinLock g_ipv4_stats_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit IcmpStats g_icmp_stats = {};
// Protects ICMP accounting and the single outstanding ping transaction.
// Interface lifetime, ARP lookup, TX, and time reads all happen unlocked.
constinit sync::SpinLock g_icmp_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit const Ipv4EgressHooks* g_ipv4_egress_hook = nullptr;

void Ipv4StatIncrement(u64 Ipv4Stats::*field)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_ipv4_stats_lock);
    ++(g_ipv4_stats.*field);
    sync::SpinLockRelease(g_ipv4_stats_lock, flags);
}

void IcmpStatIncrement(u64 IcmpStats::*field)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_icmp_lock);
    ++(g_icmp_stats.*field);
    sync::SpinLockRelease(g_icmp_lock, flags);
}

namespace interface_lifetime
{

inline u64 LoadAcquire(const u64* value)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u64>(*const_cast<u64*>(value)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(value, __ATOMIC_ACQUIRE);
#endif
}

inline void StoreRelease(u64* value, u64 desired)
{
#if defined(_MSC_VER)
    std::atomic_ref<u64>(*value).store(desired, std::memory_order_release);
#else
    __atomic_store_n(value, desired, __ATOMIC_RELEASE);
#endif
}

inline bool CompareExchange(u64* value, u64* expected, u64 desired)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u64>(*value).compare_exchange_strong(*expected, desired, std::memory_order_acq_rel,
                                                                std::memory_order_acquire);
#else
    return __atomic_compare_exchange_n(value, expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
#endif
}

inline u64 FetchAdd(u64* value, u64 increment)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u64>(*value).fetch_add(increment, std::memory_order_relaxed);
#else
    return __atomic_fetch_add(value, increment, __ATOMIC_RELAXED);
#endif
}

struct alignas(8) OperationGate
{
    u64 state;
};

inline constexpr u64 kOpen = u64(1) << 63;
inline constexpr u64 kPinsMask = ~kOpen;

bool Open(OperationGate& gate)
{
    u64 expected = 0;
    return CompareExchange(&gate.state, &expected, kOpen);
}

bool TryPin(OperationGate& gate)
{
    u64 observed = LoadAcquire(&gate.state);
    while ((observed & kOpen) != 0)
    {
        if ((observed & kPinsMask) == kPinsMask)
            return false;
        u64 expected = observed;
        if (CompareExchange(&gate.state, &expected, observed + 1))
            return true;
        observed = expected;
    }
    return false;
}

void Close(OperationGate& gate)
{
    u64 observed = LoadAcquire(&gate.state);
    while ((observed & kOpen) != 0)
    {
        u64 expected = observed;
        if (CompareExchange(&gate.state, &expected, observed & kPinsMask))
            return;
        observed = expected;
    }
}

void Release(OperationGate& gate)
{
    u64 observed = LoadAcquire(&gate.state);
    while ((observed & kPinsMask) != 0)
    {
        u64 expected = observed;
        if (CompareExchange(&gate.state, &expected, observed - 1))
            return;
        observed = expected;
    }
    KASSERT(false, "net/stack", "interface operation pin underflow");
}

bool IsOpen(const OperationGate& gate)
{
    return (LoadAcquire(&gate.state) & kOpen) != 0;
}

u64 PinCount(const OperationGate& gate)
{
    return LoadAcquire(&gate.state) & kPinsMask;
}

} // namespace interface_lifetime

// Ping state — single-outstanding in v0. NetPingArm captures the
// id/seq + send tick; the ICMP path in Ipv4HandleIncoming stamps
// the reply tick + flips g_ping_replied when a matching reply
// lands.
constinit bool g_ping_pending = false;
constinit bool g_ping_replied = false;
constinit u16 g_ping_id = 0;
constinit u16 g_ping_seq = 0;
constinit u64 g_ping_send_ticks = 0;
constinit u64 g_ping_reply_ticks = 0;
constinit Ipv4Address g_ping_reply_ip = {};
constinit u32 g_ping_iface_index = kInvalidNetInterfaceIndex;
constinit u64 g_ping_binding_generation = 0;

// Per-interface binding populated by NetStackBindInterface.
// Keyed by iface_index; cap matches kMaxNics so every discovered
// NIC has a slot. Zero-valued `tx` marks an unbound slot —
// InjectRx will log but not respond.
constexpr u32 kMaxInterfaces = kMaxNetInterfaces;
struct Interface
{
    interface_lifetime::OperationGate operations;
    u64 generation;
    bool bound;
    bool retiring;
    MacAddress mac;
    Ipv4Address ip;
    Ipv4ConfigSource ipv4_source;
    u64 dhcp_transaction; // of the lease `ip` came with, while ipv4_source is Dhcp
    u8 prefix_length;
    Ipv4Address gateway;
    Ipv4Address dns;
    NetTxFn legacy_tx;
    NetTxContextFn context_tx;
    void* driver_context;
    IfaceCounters counters;
};
Interface g_interfaces[kMaxInterfaces] = {};

// Serialises bind/unbind publication metadata and count recomputation. Tagged
// with `kLockClassNetInterface` for lockdep. It is never held across a TX
// callback, RX dispatch, scheduler wait, or TCP lock. OperationGate pins keep
// an ordinary published row stable after this lock is dropped. During final
// unbind, `retiring` prevents replacement publication while exact-generation
// TCP state is retired without this lock held.
constinit sync::SpinLock g_interface_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassNetInterface};

struct InterfaceOperation
{
    u32 iface_index;
    u64 generation;
    MacAddress mac;
    Ipv4Address ip;
    Ipv4ConfigSource ipv4_source;
    u8 prefix_length;
    Ipv4Address gateway;
    Ipv4Address dns;
    NetTxFn legacy_tx;
    NetTxContextFn context_tx;
    void* driver_context;
};

bool InterfaceOperationAcquire(u32 iface_index, u64 expected_generation, InterfaceOperation& out)
{
    if (iface_index >= kMaxInterfaces)
        return false;
    Interface& ifc = g_interfaces[iface_index];
    if (!interface_lifetime::TryPin(ifc.operations))
        return false;

    // Once pinned, unbind may close admission but cannot clear or replace the
    // row until this receipt is released. The metadata lock additionally
    // serializes DHCP's live IP update with snapshots; callback/context and
    // generation are otherwise immutable for the publication's lifetime.
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_interface_lock);
    const u64 generation = interface_lifetime::LoadAcquire(&ifc.generation);
    if (expected_generation != 0 && generation != expected_generation)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        interface_lifetime::Release(ifc.operations);
        return false;
    }
    out.iface_index = iface_index;
    out.generation = generation;
    out.mac = ifc.mac;
    out.ip = ifc.ip;
    out.ipv4_source = ifc.ipv4_source;
    out.prefix_length = ifc.prefix_length;
    out.gateway = ifc.gateway;
    out.dns = ifc.dns;
    out.legacy_tx = ifc.legacy_tx;
    out.context_tx = ifc.context_tx;
    out.driver_context = ifc.driver_context;
    sync::SpinLockRelease(g_interface_lock, flags);
    return true;
}

void InterfaceOperationRelease(const InterfaceOperation& operation)
{
    KASSERT(operation.iface_index < kMaxInterfaces, "net/stack", "interface operation index invalid");
    interface_lifetime::Release(g_interfaces[operation.iface_index].operations);
}

class InterfaceOperationGuard
{
  public:
    explicit InterfaceOperationGuard(u32 iface_index, u64 expected_generation = 0)
        : m_acquired(InterfaceOperationAcquire(iface_index, expected_generation, m_operation))
    {
    }

    ~InterfaceOperationGuard()
    {
        if (m_acquired)
            InterfaceOperationRelease(m_operation);
    }

    InterfaceOperationGuard(const InterfaceOperationGuard&) = delete;
    InterfaceOperationGuard& operator=(const InterfaceOperationGuard&) = delete;

    explicit operator bool() const { return m_acquired; }
    const InterfaceOperation& operation() const { return m_operation; }

  private:
    InterfaceOperation m_operation{};
    bool m_acquired;
};

u64 InterfaceGenerationRead(u32 iface_index)
{
    if (iface_index >= kMaxInterfaces)
        return 0;
    return interface_lifetime::LoadAcquire(&g_interfaces[iface_index].generation);
}

bool InterfaceGenerationIsOpen(u32 iface_index, u64 generation)
{
    if (iface_index >= kMaxInterfaces || generation == 0)
        return false;
    Interface& ifc = g_interfaces[iface_index];
    return interface_lifetime::IsOpen(ifc.operations) && InterfaceGenerationRead(iface_index) == generation;
}

void InterfaceCountRecomputeLocked()
{
    g_interface_count = 0;
    for (u32 i = 0; i < kMaxInterfaces; ++i)
        if (g_interfaces[i].bound)
            g_interface_count = i + 1;
}

// Map an IP protocol number to the firewall's enum. Anything we
// don't recognise is treated as Any so a rule that targets only
// TCP / UDP / ICMP doesn't accidentally match an unknown proto.
firewall::Proto ToFwProto(u8 ip_proto)
{
    switch (ip_proto)
    {
    case 1:
        return firewall::Proto::Icmp;
    case 6:
        return firewall::Proto::Tcp;
    case 17:
        return firewall::Proto::Udp;
    default:
        return firewall::Proto::Any;
    }
}

// Egress firewall verdict for one IPv4 packet (header first, `ip_len` >= 20). Shared by the
// interface TX gate and the tunnel egress claim, so a packet a tunnel hook takes over is
// evaluated exactly once, on its inner addresses and ports, before it is queued.
firewall::Action Ipv4EgressFirewallVerdict(const u8* ip, u64 ip_len)
{
    Ipv4Address src_ip = {};
    Ipv4Address dst_ip = {};
    for (u64 i = 0; i < 4; ++i)
    {
        src_ip.octets[i] = ip[12 + i];
        dst_ip.octets[i] = ip[16 + i];
    }
    const firewall::Proto proto = ToFwProto(ip[9]);
    const u8 ihl = ip[0] & 0x0F;
    u16 src_port = 0;
    u16 dst_port = 0;
    u8 tcp_flags = 0;
    if ((proto == firewall::Proto::Tcp || proto == firewall::Proto::Udp) && ihl >= 5 && ip_len >= u64(ihl) * 4 + 4)
    {
        const u8* l4 = ip + u64(ihl) * 4;
        src_port = (u16(l4[0]) << 8) | u16(l4[1]);
        dst_port = (u16(l4[2]) << 8) | u16(l4[3]);
        // TCP flags byte sits at offset 13 of the TCP
        // header. UDP has no flags so leave tcp_flags=0.
        if (proto == firewall::Proto::Tcp && ip_len >= u64(ihl) * 4 + 14)
        {
            tcp_flags = l4[13];
        }
    }
    // A fragment (MF set or offset != 0) is classified through the fragment table: only the offset-0
    // fragment holds the L4 header, so ports are never read from a later one (they would be payload bytes
    // the sender chose, letting a datagram dodge a UDP/TCP port rule).
    const u16 frag_word = static_cast<u16>((u16(ip[6]) << 8) | u16(ip[7]));
    const bool is_fragment = (frag_word & 0x3FFFu) != 0; // MF (0x2000) or a non-zero offset
    const bool first_fragment = (frag_word & 0x1FFFu) == 0;
    if (is_fragment && !first_fragment)
    {
        src_port = 0;
        dst_port = 0;
        tcp_flags = 0;
    }
    return is_fragment
               ? firewall::FwEvaluateEgressIpv4Fragment(ip[9], src_ip, dst_ip,
                                                        static_cast<u16>((u16(ip[4]) << 8) | u16(ip[5])),
                                                        first_fragment, proto, src_port, dst_port, tcp_flags, nullptr)
               : firewall::FwEvaluate(firewall::Direction::Egress, proto, src_ip, dst_ip, src_port, dst_port, tcp_flags,
                                      nullptr);
}

// Egress helper: parse the ethernet+IPv4 header out of a frame
// already laid down by the per-protocol senders, run the firewall
// check, bump per-iface counters on accept, and forward to the
// driver's bound TX trampoline. Mirrors the rx side for symmetry —
// every TX site that previously called `ifc.tx` directly now goes
// through here so the firewall and counters can't be bypassed.
bool IfaceTxForGeneration(u32 iface_index, u64 expected_generation, const void* frame, u64 frame_len)
{
    if (iface_index >= kMaxInterfaces)
    {
        return false;
    }
    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(iface_index, expected_generation, operation))
    {
        // A closed gate has no generation that an entrant may safely charge:
        // teardown may already be clearing these counters and a replacement
        // may publish immediately afterwards. Do not touch per-binding state
        // unless the operation owns a lifetime pin.
        return false;
    }
    if (frame == nullptr || frame_len < 14)
    {
        InterfaceOperationRelease(operation);
        return false;
    }

    const auto* eth = static_cast<const u8*>(frame);
    const u16 ether_type = (u16(eth[12]) << 8) | u16(eth[13]);
    // Only IPv4 traffic is evaluated here (IPv6 evaluates in ipv6.cpp).
    // ARP / other ethertypes pass straight through; ARP is the L2
    // discovery mechanism the firewall depends on, denying it
    // would break every IPv4 path.
    if (ether_type == kEtherTypeIpv4 && frame_len >= 14 + 20)
    {
        if (Ipv4EgressFirewallVerdict(eth + 14, frame_len - 14) == firewall::Action::Deny)
        {
            interface_lifetime::FetchAdd(&g_interfaces[iface_index].counters.tx_dropped_firewall, 1);
            InterfaceOperationRelease(operation);
            return false;
        }
    }

    bool sent = false;
    if (operation.context_tx != nullptr)
    {
        sent = operation.context_tx(operation.driver_context, iface_index, frame, frame_len);
    }
    else if (operation.legacy_tx != nullptr)
    {
        sent = operation.legacy_tx(iface_index, frame, frame_len);
    }
    if (!sent)
    {
        InterfaceOperationRelease(operation);
        return false;
    }
    interface_lifetime::FetchAdd(&g_interfaces[iface_index].counters.tx_packets, 1);
    interface_lifetime::FetchAdd(&g_interfaces[iface_index].counters.tx_bytes, frame_len);
    InterfaceOperationRelease(operation);
    return true;
}

bool IfaceTx(u32 iface_index, const void* frame, u64 frame_len)
{
    return IfaceTxForGeneration(iface_index, /*expected_generation=*/0, frame, frame_len);
}

// UDP bindings. Fixed-cap table; v0 has a small number of ports
// (DHCP=68, DNS resolver later, custom apps); linear scan is
// fast enough.
struct UdpBinding
{
    bool in_use;
    bool closing;
    u16 port;
    UdpRxFn handler;
    u64 generation;
    u64 active_calls;
};
UdpBinding g_udp_bindings[kUdpBindingsMax] = {};
UdpStats g_udp_stats = {};
// Protects only the kernel UDP binding table and its stats. Socket dispatch
// and snapshotted handlers are always invoked after this lock is released.
constinit sync::SpinLock g_udp_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

inline constexpr u32 kInvalidUdpBindingSlot = ~u32(0);

struct UdpBindingReceipt
{
    u32 slot;
    u64 generation;
};

inline constexpr UdpBindingReceipt kInvalidUdpBindingReceipt{kInvalidUdpBindingSlot, 0};

struct UdpDispatchSnapshot
{
    UdpBindingReceipt receipt;
    UdpRxFn handler;
};

bool UdpBindingReceiptIsValid(UdpBindingReceipt receipt)
{
    return receipt.slot < kUdpBindingsMax && receipt.generation != 0;
}

void UdpStatIncrement(u64& counter)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    ++counter;
    sync::SpinLockRelease(g_udp_lock, flags);
}

bool UdpBindingBind(u16 port, UdpRxFn handler, UdpBindingReceipt* out_receipt)
{
    if (handler == nullptr || out_receipt == nullptr)
        return false;
    *out_receipt = kInvalidUdpBindingReceipt;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    for (u32 i = 0; i < kUdpBindingsMax; ++i)
    {
        UdpBinding& binding = g_udp_bindings[i];
        if (binding.port != port || (!binding.in_use && !binding.closing))
            continue;
        if (binding.in_use && !binding.closing && binding.handler == handler)
        {
            *out_receipt = UdpBindingReceipt{i, binding.generation};
            sync::SpinLockRelease(g_udp_lock, flags);
            return true;
        }
        sync::SpinLockRelease(g_udp_lock, flags);
        return false;
    }

    for (u32 i = 0; i < kUdpBindingsMax; ++i)
    {
        UdpBinding& binding = g_udp_bindings[i];
        if (binding.in_use || binding.closing || binding.active_calls != 0)
            continue;
        ++binding.generation;
        if (binding.generation == 0)
            ++binding.generation;
        binding.in_use = true;
        binding.closing = false;
        binding.port = port;
        binding.handler = handler;
        *out_receipt = UdpBindingReceipt{i, binding.generation};
        sync::SpinLockRelease(g_udp_lock, flags);
        return true;
    }
    sync::SpinLockRelease(g_udp_lock, flags);
    return false;
}

bool UdpBindingAcquire(u16 port, UdpDispatchSnapshot& out)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    for (u32 i = 0; i < kUdpBindingsMax; ++i)
    {
        UdpBinding& binding = g_udp_bindings[i];
        if (!binding.in_use || binding.closing || binding.port != port || binding.handler == nullptr)
            continue;
        if (binding.active_calls == ~u64(0))
        {
            sync::SpinLockRelease(g_udp_lock, flags);
            return false;
        }
        ++binding.active_calls;
        out.receipt = UdpBindingReceipt{i, binding.generation};
        out.handler = binding.handler;
        sync::SpinLockRelease(g_udp_lock, flags);
        return true;
    }
    sync::SpinLockRelease(g_udp_lock, flags);
    return false;
}

void UdpBindingRelease(UdpBindingReceipt receipt)
{
    KASSERT(UdpBindingReceiptIsValid(receipt), "net/udp", "invalid UDP callback receipt");
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    UdpBinding& binding = g_udp_bindings[receipt.slot];
    const bool valid = binding.generation == receipt.generation && binding.active_calls != 0;
    if (valid)
        --binding.active_calls;
    sync::SpinLockRelease(g_udp_lock, flags);
    KASSERT(valid, "net/udp", "stale UDP callback receipt");
}

void UdpBindingUnbindExact(UdpBindingReceipt receipt)
{
    if (!UdpBindingReceiptIsValid(receipt))
        return;

    for (;;)
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
        UdpBinding& binding = g_udp_bindings[receipt.slot];
        if (binding.generation != receipt.generation)
        {
            sync::SpinLockRelease(g_udp_lock, flags);
            return;
        }
        binding.in_use = false;
        binding.closing = true;
        if (binding.active_calls == 0)
        {
            binding.port = 0;
            binding.handler = nullptr;
            binding.closing = false;
            sync::SpinLockRelease(g_udp_lock, flags);
            return;
        }
        sync::SpinLockRelease(g_udp_lock, flags);
        sched::SchedSleepTicks(1);
    }
}

// A binding for `port` is live, or on its way out.
bool UdpBindingExists(u16 port)
{
    const sync::SpinLockGuard guard(g_udp_lock);
    for (const UdpBinding& binding : g_udp_bindings)
        if ((binding.in_use || binding.closing) && binding.port == port)
            return true;
    return false;
}

void UdpBindingUnbindPort(u16 port)
{
    UdpBindingReceipt receipt = kInvalidUdpBindingReceipt;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    for (u32 i = 0; i < kUdpBindingsMax; ++i)
    {
        const UdpBinding& binding = g_udp_bindings[i];
        if ((binding.in_use || binding.closing) && binding.port == port)
        {
            receipt = UdpBindingReceipt{i, binding.generation};
            break;
        }
    }
    sync::SpinLockRelease(g_udp_lock, flags);
    UdpBindingUnbindExact(receipt);
}

// DHCP client state. Single-interface in v0 — one transaction at
// a time across the whole stack. Tracks which interface owns the
// in-flight exchange so a stray OFFER/ACK for a different iface
// (not expected today, but cheap to guard) gets dropped.
struct DhcpState
{
    enum class Stage : u8
    {
        Idle = 0,
        Discovering,
        Requesting,
        CommittingAck,
        Acked,
        Renewing,  // past T1: asking the leasing server
        Rebinding, // past T2: asking any server
    };
    Stage stage;
    u32 iface_index;
    u64 binding_generation;
    u64 transaction;
    u32 xid;
    Ipv4Address offered_ip;
    Ipv4Address server_ip;
    MacAddress server_mac;
    u32 acked_xid;
    bool arp_seed_pending;
    DhcpLease lease; // valid while the address may be used, renewal included
    // DhcpNowTicks(). DhcpTick acts on them.
    u32 sends; // of the current message
    u64 started_tick;
    u64 last_tx_tick;
    u64 next_action_tick;
    u64 rebind_tick;
    // End of the address on the interface; 0 = none or endless. Outlives the
    // transaction: asking for a new lease must not make the old one eternal.
    u64 expiry_tick;
    u64 lease_transaction; // that brought the address on the interface
};
// Per-interface DHCP state. A single global slot used to be shared
// by every NIC, so the wired NIC (iface 0) and the wireless mock-ISP
// loopback (iface 3) raced for one lease — whichever completed first
// won, and net-smoke then read a lease that didn't belong to the
// interface it transmitted on. One DhcpState per interface lets each
// NIC hold and resolve its own lease independently.
DhcpState g_dhcp[kMaxInterfaces] = {};
u32 g_dhcp_next_xid[kMaxInterfaces] = {};
u64 g_dhcp_next_transaction[kMaxInterfaces] = {};
// Protects every DhcpState and both monotonic per-interface allocators. DHCP
// never holds this lock while touching the interface table, UDP demux, or TX.
constinit sync::SpinLock g_dhcp_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

bool IpEq(Ipv4Address a, Ipv4Address b)
{
    for (u64 i = 0; i < 4; ++i)
        if (a.octets[i] != b.octets[i])
            return false;
    return true;
}

u64 NowTicks()
{
    return ::duetos::time::TickCount();
}

bool IsZeroIp(Ipv4Address ip)
{
    return ip.octets[0] == 0 && ip.octets[1] == 0 && ip.octets[2] == 0 && ip.octets[3] == 0;
}

// True when `src` is a host inside the interface's own IPv4 subnet. An interface with no address
// or no known prefix has no on-link hosts (fail closed), matching the mDNS responder's rule.
bool MdnsSourceOnLink(const InterfaceOperation& operation, Ipv4Address src)
{
    if (IsZeroIp(operation.ip) || operation.prefix_length == 0 || operation.prefix_length > 32)
        return false;
    return Ipv4AddressSameSubnet(operation.ip, src, operation.prefix_length);
}

void ArpStatIncrement(u64& counter)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_arp_lock);
    ++counter;
    sync::SpinLockRelease(g_arp_lock, flags);
}

bool ArpLookupLocked(NetInterfaceBinding binding, Ipv4Address ip, u64 now, ArpEntry* out_entry);

} // namespace

bool ArpLookup(u32 iface_index, Ipv4Address ip, ArpEntry* out_entry)
{
    if (out_entry == nullptr)
        return false;
    *out_entry = {};
    const u64 binding_generation = InterfaceGenerationRead(iface_index);
    if (!InterfaceGenerationIsOpen(iface_index, binding_generation))
    {
        ArpStatIncrement(g_arp_stats.lookups_miss);
        return false;
    }
    const InterfaceOperationGuard interface_guard(iface_index, binding_generation);
    if (!interface_guard)
    {
        ArpStatIncrement(g_arp_stats.lookups_miss);
        return false;
    }
    const u64 now = NowTicks();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_arp_lock);
    const bool found = ArpLookupLocked(NetInterfaceBinding{iface_index, binding_generation}, ip, now, out_entry);
    sync::SpinLockRelease(g_arp_lock, flags);
    return found;
}

namespace
{

bool SendArpRequest(NetInterfaceBinding binding, Ipv4Address target_ip)
{
    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(binding.iface_index, binding.generation, operation))
        return false;
    if ((operation.context_tx == nullptr && operation.legacy_tx == nullptr) || IsZeroIp(operation.ip))
    {
        ArpStatIncrement(g_arp_stats.tx_failures);
        InterfaceOperationRelease(operation);
        return false;
    }

    u8 req[42] = {};
    memset(req, 0xFF, 6); // Ethernet broadcast dst
    memcpy(req + 6, operation.mac.octets, 6);
    req[12] = 0x08;
    req[13] = 0x06; // ARP
    req[14] = 0x00;
    req[15] = 0x01; // Ethernet
    req[16] = 0x08;
    req[17] = 0x00; // IPv4
    req[18] = 0x06;
    req[19] = 0x04;
    req[20] = 0x00;
    req[21] = 0x01; // request
    memcpy(req + 22, operation.mac.octets, 6);
    memcpy(req + 28, operation.ip.octets, 4);
    memcpy(req + 38, target_ip.octets, 4);

    ArpStatIncrement(g_arp_stats.tx_requests);
    const bool ok = IfaceTxForGeneration(binding.iface_index, binding.generation, req, sizeof(req));
    if (!ok)
        ArpStatIncrement(g_arp_stats.tx_failures);
    InterfaceOperationRelease(operation);
    return ok;
}

bool ArpResolveWithWait(NetInterfaceBinding binding, Ipv4Address ip, u64 per_try_timeout_ticks, u32 max_tries,
                        ArpEntry& out)
{
    if (ArpLookup(binding.iface_index, ip, &out) && out.binding_generation == binding.generation)
        return true;

    if (max_tries == 0)
        return false;

    for (u32 attempt = 0; attempt < max_tries; ++attempt)
    {
        if (!SendArpRequest(binding, ip))
            return false;

        const u64 start = NowTicks();
        while ((NowTicks() - start) < per_try_timeout_ticks)
        {
            duetos::sched::SchedSleepTicks(1);
            if (ArpLookup(binding.iface_index, ip, &out) && out.binding_generation == binding.generation)
                return true;
        }
    }
    return false;
}

bool ResolveL2Destination(const InterfaceOperation& operation, Ipv4Address target_ip, MacAddress& out_mac)
{
    // A class-D destination has no ARP owner: it maps straight to its group MAC (RFC 1112 6.4).
    if (Ipv4IsMulticast(target_ip))
    {
        out_mac = Ipv4MulticastMac(target_ip);
        return true;
    }
    const NetInterfaceBinding binding{operation.iface_index, operation.generation};
    if (operation.ipv4_source == Ipv4ConfigSource::Static)
    {
        Ipv4Address next_hop = target_ip;
        if (!Ipv4AddressSameSubnet(operation.ip, target_ip, operation.prefix_length))
        {
            if (Ipv4AddressIsZero(operation.gateway))
                return false;
            next_hop = operation.gateway;
        }
        ArpEntry entry{};
        if (!ArpResolveWithWait(binding, next_hop, /*per_try_timeout_ticks=*/10, /*max_tries=*/3, entry))
            return false;
        out_mac = entry.mac;
        return true;
    }

    const DhcpLease lease = DhcpLeaseRead(operation.iface_index);
    const Ipv4Address fallback_gw =
        lease.valid ? lease.router : Ipv4Address{{target_ip.octets[0], target_ip.octets[1], target_ip.octets[2], 2}};

    // First try direct destination resolution.
    ArpEntry entry{};
    if (ArpResolveWithWait(binding, target_ip, /*per_try_timeout_ticks=*/10, /*max_tries=*/3, entry))
    {
        out_mac = entry.mac;
        return true;
    }
    // Then try resolving the DHCP/default gateway.
    if (!ArpResolveWithWait(binding, fallback_gw, /*per_try_timeout_ticks=*/10, /*max_tries=*/3, entry))
        return false;
    out_mac = entry.mac;
    return true;
}

} // namespace

bool NetResolveIpv4Destination(NetInterfaceBinding binding, Ipv4Address target, MacAddress* out_mac)
{
    if (!NetInterfaceBindingIsValid(binding) || out_mac == nullptr)
        return false;
    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(binding.iface_index, binding.generation, operation))
        return false;
    const bool resolved = ResolveL2Destination(operation, target, *out_mac);
    InterfaceOperationRelease(operation);
    return resolved;
}

// Forward decls for UDP + DHCP + TCP helpers defined further down
// in the duetos::net namespace. Must sit OUTSIDE the anonymous
// namespace above or they'd name different functions than the
// ones at duetos::net scope.
void NetUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);
void NetUdpDispatchTo(u32 iface_index, Ipv4Address src_ip, Ipv4Address dst_ip, u16 src_port, u16 dst_port,
                      const void* payload, u64 len);
void DhcpOnUdp(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);
// True while a one-shot mDNS query is waiting for its answer on `dst_port` of this interface and
// `src_ip` is a host on that interface's own subnet.
bool DnsMdnsReplyExpected(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port);
// TCP RX dispatch lives in net/tcp.cpp now; the v0 single-slot
// state machine that used to be here is gone. Keep the forward
// reference to the public hook for the Ipv4HandleIncoming caller.

bool ArpCacheSelfTest()
{
    // Self-test the ARP cache by hand-building ARP replies and feeding them
    // through ArpHandleIncoming: the path from RX bytes to the cache without
    // a NIC. The handler only learns from a reply addressed to the bound IP,
    // so one reply names another target (must be rejected) and one names us
    // (must be cached).
    // Layout: 14-byte Ethernet header + 28-byte ARP payload, HTYPE=1,
    // PTYPE=0x0800, HLEN=6, PLEN=4, OPER=2.
    struct CacheSelfTestTx
    {
        static bool Fn(void*, u32, const void*, u64) { return true; }
    };
    const MacAddress cache_test_mac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x03}};
    const Ipv4Address cache_test_ip{{10, 0, 2, 15}};
    const MacAddress peer_mac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}};
    const Ipv4Address gateway_ip{{10, 0, 2, 2}};  // QEMU default gateway
    const Ipv4Address stranger_ip{{10, 0, 2, 3}}; // sender of the rejected reply
    NetInterfaceBinding cache_test_binding = kInvalidNetInterfaceBinding;
    KASSERT(NetStackBindInterfaceOwned(/*iface_index=*/2, cache_test_mac, cache_test_ip, &CacheSelfTestTx::Fn, nullptr,
                                       &cache_test_binding),
            "net/arp", "cache self-test interface bind failed");
    const u32 iface = cache_test_binding.iface_index;

    u8 frame[42] = {};
    const auto build_reply = [&frame, &cache_test_mac, &peer_mac](Ipv4Address sender, Ipv4Address target)
    {
        for (u32 i = 0; i < 6; ++i)
        {
            frame[i] = cache_test_mac.octets[i];      // Ethernet dst
            frame[6 + i] = peer_mac.octets[i];        // Ethernet src
            frame[22 + i] = peer_mac.octets[i];       // SHA
            frame[32 + i] = cache_test_mac.octets[i]; // THA
        }
        frame[12] = 0x08;
        frame[13] = 0x06; // ether_type = ARP
        frame[14] = 0x00;
        frame[15] = 0x01; // HTYPE = Ethernet
        frame[16] = 0x08;
        frame[17] = 0x00; // PTYPE = IPv4
        frame[18] = 6;    // HLEN
        frame[19] = 4;    // PLEN
        frame[20] = 0x00;
        frame[21] = 0x02; // OPER = reply
        for (u32 i = 0; i < 4; ++i)
        {
            frame[28 + i] = sender.octets[i]; // SPA
            frame[38 + i] = target.octets[i]; // TPA
        }
    };

    ArpEntry entry{};
    build_reply(stranger_ip, Ipv4Address{{10, 0, 2, 99}});
    const bool rejected = !ArpHandleIncoming(iface, frame, sizeof(frame)) && !ArpLookup(iface, stranger_ip, &entry);

    build_reply(gateway_ip, cache_test_ip);
    bool cached = ArpHandleIncoming(iface, frame, sizeof(frame)) && ArpLookup(iface, gateway_ip, &entry);
    for (u32 i = 0; cached && i < 6; ++i)
        cached = entry.mac.octets[i] == peer_mac.octets[i];

    KASSERT(NetStackUnbindInterface(cache_test_binding, /*drain_timeout_ticks=*/0) == NetInterfaceUnbindResult::Unbound,
            "net/arp", "cache self-test interface unbind failed");

    const bool passed = rejected && cached;
    if (!passed)
    {
        // "self-test FAILED" is a forbidden line in the boot smokes.
        arch::SerialWrite(cached ? "[arp] self-test FAILED (accepted a reply for another host)\n"
                                 : "[arp] self-test FAILED (reply for this host not cached)\n");
        core::Log(core::LogLevel::Error, "net/arp", "self-test FAILED");
        return false;
    }
    arch::SerialWrite("[arp] self-test OK — cached 10.0.2.2 -> ");
    for (u64 i = 0; i < 6; ++i)
    {
        if (i != 0)
            arch::SerialWrite(":");
        arch::SerialWriteHex(entry.mac.octets[i]);
    }
    arch::SerialWrite("\n");
    return true;
}

void NetStackInit(const char* cmdline)
{
    KLOG_TRACE_SCOPE("net/stack", "NetStackInit");
    static constinit bool s_done = false;
    KASSERT(!s_done, "net/stack", "NetStackInit called twice");
    s_done = true;

    const StaticIpv4ParseResult static_config = ParseStaticIpv4Config(cmdline);
    g_static_ipv4_config = {};
    g_static_ipv4_enabled = static_config.status == StaticIpv4ParseStatus::Valid;
    if (g_static_ipv4_enabled)
    {
        g_static_ipv4_config = static_config.config;
        arch::SerialWrite("[net-stack] static iface=");
        arch::SerialWriteHex(g_static_ipv4_config.iface_index);
        arch::SerialWrite(" ip=");
        for (u32 i = 0; i < 4; ++i)
        {
            if (i != 0)
                arch::SerialWrite(".");
            arch::SerialWriteHex(g_static_ipv4_config.address.octets[i]);
        }
        arch::SerialWrite(" prefix=");
        arch::SerialWriteHex(g_static_ipv4_config.prefix_length);
        arch::SerialWrite("\n");
    }
    else if (static_config.status == StaticIpv4ParseStatus::Invalid)
    {
        core::Log(core::LogLevel::Warn, "net/stack", "invalid static IPv4 boot configuration; using DHCP");
    }

    // Mark every ARP hash bucket empty. Zero-init would make every
    // bucket "point at entry 0" which is the wrong invariant — a
    // freshly-empty bucket must signal end-of-chain to ArpLookup.
    for (u32 i = 0; i < kArpHashSize; ++i)
    {
        g_arp_hash_heads[i] = kArpEntryNone;
    }
    for (u32 i = 0; i < kArpCacheCap; ++i)
    {
        g_arp_cache[i].next_idx = kArpEntryNone;
    }

    WifiInit();
    firewall::FwInit();
    tcp::Init();

    // Walk the driver-layer NIC table for a boot-log "would bind"
    // record. This scan is diagnostic only: it does NOT drive
    // InterfaceCount(). The real per-NIC binding happens later
    // (asynchronously, from each driver's bring-up / DHCP path) via
    // NetStackBindInterface, which is what advances g_interface_count.
    // Counting here would be a lie — these enumerated NICs aren't
    // bound yet, and the driver-assigned iface indices are sparse, so
    // a 0..n pre-count never matches the slots the drivers actually
    // populate. (This stale pre-count was the F-034 netstatus bug:
    // NicCount() was 0 at init, so the count stuck at 0 even after the
    // NICs bound.)
    const u64 n = drivers::net::NicCount();
    for (u64 i = 0; i < n; ++i)
    {
        drivers::net::NicInfo nic{};
        if (!drivers::net::NicSnapshot(i, &nic))
        {
            core::LogWithValue(core::LogLevel::Warn, "net/stack", "NIC snapshot unavailable during bind scan", i);
            continue;
        }
        arch::SerialWrite("[net-stack] would bind iface ");
        arch::SerialWriteHex(i);
        arch::SerialWrite(" to nic ");
        arch::SerialWriteHex(nic.bus);
        arch::SerialWrite(":");
        arch::SerialWriteHex(nic.device);
        arch::SerialWrite(".");
        arch::SerialWriteHex(nic.function);
        arch::SerialWrite(" (");
        arch::SerialWrite(nic.vendor);
        if (nic.family != nullptr)
        {
            arch::SerialWrite(" ");
            arch::SerialWrite(nic.family);
        }
        arch::SerialWrite(")\n");
    }

    core::LogWithValue(core::LogLevel::Info, "net/stack", "NICs enumerated (bind deferred to drivers)", n);
    if (n == 0)
    {
        // Expected: drivers bind their interfaces after the stack is up.
        core::Log(core::LogLevel::Info, "net/stack", "no NICs to bind — stack is up but silent");
    }
    else
    {
        core::Log(core::LogLevel::Warn, "net/stack", "stack bound but no packet I/O yet (skeleton slice)");
    }

    (void)ArpCacheSelfTest();

    // IPv4 self-test. Build a minimal Ethernet + IPv4 frame
    // carrying a 0-byte UDP payload and run it through
    // Ipv4HandleIncoming. The checksum is computed
    // programmatically so the test doesn't bake in magic
    // numbers.
    {
        const u64 baseline_rx_udp = Ipv4StatsRead().rx_udp;
        u8 frame[14 + 20 + 8] = {}; // eth + ip + udp
        // Ethernet.
        memset(frame, 0xFF, 6); // dst = bcast
        frame[6] = 0x52;
        frame[7] = 0x54;
        frame[8] = 0x00;
        frame[9] = 0x12;
        frame[10] = 0x34;
        frame[11] = 0x56;
        frame[12] = 0x08;
        frame[13] = 0x00; // ether_type = IPv4
        // IPv4 header (20 bytes, no options).
        u8* ip = frame + 14;
        ip[0] = 0x45; // version=4, IHL=5
        ip[1] = 0x00; // TOS
        ip[2] = 0x00;
        ip[3] = 28; // total length = 20 + 8
        ip[4] = 0x00;
        ip[5] = 0x01; // ident
        ip[6] = 0x00;
        ip[7] = 0x00; // flags + frag off
        ip[8] = 64;   // TTL
        ip[9] = kIpProtoUdp;
        // checksum left 0 initially
        ip[12] = 10;
        ip[13] = 0;
        ip[14] = 2;
        ip[15] = 2; // src 10.0.2.2
        ip[16] = 10;
        ip[17] = 0;
        ip[18] = 2;
        ip[19] = 15; // dst 10.0.2.15
        const u16 csum = Ipv4HeaderChecksum(ip, 20);
        ip[10] = u8(csum >> 8);
        ip[11] = u8(csum & 0xFF);
        // UDP header (8 bytes, payload 0 — won't be parsed in v0).
        // Leave at zeros.
        const bool ok = Ipv4HandleIncoming(0, frame, sizeof(frame));
        const Ipv4Stats s = Ipv4StatsRead();
        // Compare against the captured baseline rather than `== 1`
        // — the NIC RX path may already have classified one or more
        // UDP frames before the self-test runs (e.g. early ARP /
        // DHCP-style chatter on the QEMU user-net), so an absolute
        // count would produce a spurious "did not classify" warning.
        if (ok && s.rx_udp == baseline_rx_udp + 1)
        {
            arch::SerialWrite("[ipv4] self-test OK — UDP proto counted (rx_udp += 1)\n");
        }
        else
        {
            core::Log(core::LogLevel::Warn, "net/ipv4", "self-test: synthetic IPv4/UDP frame did not classify");
        }
    }

    // Protocol-reply self-tests. Bind iface index 1 to a capturing
    // TX hook, inject a synthetic ARP request, verify the captured
    // frame is a valid ARP reply with our MAC + IP. Then do the
    // same for an ICMP echo request. The exact receipt is unbound
    // at the end so a later real driver can safely reuse index 1.
    static u8 s_last_tx[1600];
    static u64 s_last_tx_len;
    struct SelfTestTx
    {
        static bool Fn(void* /*context*/, u32 /*iface*/, const void* frame, u64 len)
        {
            if (len > sizeof(s_last_tx))
                return false;
            memcpy(s_last_tx, frame, len);
            s_last_tx_len = len;
            return true;
        }
    };

    const MacAddress test_mac{{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02}};
    const Ipv4Address test_ip{{192, 168, 1, 1}};
    const MacAddress peer_mac{{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}};
    const Ipv4Address peer_ip{{192, 168, 1, 100}};
    NetInterfaceBinding selftest_binding = kInvalidNetInterfaceBinding;
    KASSERT(
        NetStackBindInterfaceOwned(/*iface_index=*/1, test_mac, test_ip, &SelfTestTx::Fn, nullptr, &selftest_binding),
        "net/stack", "reply self-test interface bind failed");

    // ARP request probe.
    {
        u8 req[42] = {};
        // Ethernet: broadcast dst, peer src, ARP ethertype.
        memset(req, 0xFF, 6);
        memcpy(req + 6, peer_mac.octets, 6);
        req[12] = 0x08;
        req[13] = 0x06;
        // ARP header: htype=1, ptype=0x0800, hlen=6, plen=4, oper=1.
        req[14] = 0x00;
        req[15] = 0x01;
        req[16] = 0x08;
        req[17] = 0x00;
        req[18] = 0x06;
        req[19] = 0x04;
        req[20] = 0x00;
        req[21] = 0x01;
        memcpy(req + 22, peer_mac.octets, 6);
        memcpy(req + 28, peer_ip.octets, 4);
        // THA zeros, TPA = our test IP.
        memcpy(req + 38, test_ip.octets, 4);

        s_last_tx_len = 0;
        NetStackInjectRx(selftest_binding, req, sizeof(req));

        const bool length_ok = (s_last_tx_len == 42);
        const bool oper_ok = length_ok && s_last_tx[21] == 0x02; // reply
        bool sender_ok = length_ok;
        for (u64 i = 0; i < 6 && sender_ok; ++i)
            sender_ok = (s_last_tx[22 + i] == test_mac.octets[i]);
        for (u64 i = 0; i < 4 && sender_ok; ++i)
            sender_ok = (s_last_tx[28 + i] == test_ip.octets[i]);
        if (length_ok && oper_ok && sender_ok)
            arch::SerialWrite("[arp] reply self-test OK — sender fields match our iface\n");
        else
            core::Log(core::LogLevel::Warn, "net/arp", "reply self-test: malformed reply captured");
    }

    // ICMP echo-request probe.
    {
        // 14 Ethernet + 20 IPv4 + 12 ICMP (8-byte hdr + 4-byte payload) = 46 bytes.
        u8 req[46] = {};
        for (u64 i = 0; i < 6; ++i)
            req[i] = test_mac.octets[i];
        for (u64 i = 0; i < 6; ++i)
            req[6 + i] = peer_mac.octets[i];
        req[12] = 0x08;
        req[13] = 0x00;
        // IPv4 header.
        req[14] = 0x45;             // v=4, IHL=5
        req[14 + 2] = 0x00;         // total_len hi
        req[14 + 3] = 0x20;         // total_len = 32 (20 IPv4 + 12 ICMP)
        req[14 + 8] = 0x40;         // TTL = 64
        req[14 + 9] = kIpProtoIcmp; // proto = 1
        for (u64 i = 0; i < 4; ++i)
            req[14 + 12 + i] = peer_ip.octets[i];
        for (u64 i = 0; i < 4; ++i)
            req[14 + 16 + i] = test_ip.octets[i];
        const u16 ip_ck = Ipv4HeaderChecksum(req + 14, 20);
        req[14 + 10] = u8(ip_ck >> 8);
        req[14 + 11] = u8(ip_ck & 0xFF);
        // ICMP at offset 34.
        req[34] = 0x08; // type = echo request
        req[34 + 4] = 0x00;
        req[34 + 5] = 0x01; // id = 1
        req[34 + 6] = 0x00;
        req[34 + 7] = 0x01; // seq = 1
        req[34 + 8] = 0xDE;
        req[34 + 9] = 0xAD; // payload
        req[34 + 10] = 0xBE;
        req[34 + 11] = 0xEF;
        const u16 icmp_ck = Ipv4HeaderChecksum(req + 34, 12);
        req[34 + 2] = u8(icmp_ck >> 8);
        req[34 + 3] = u8(icmp_ck & 0xFF);

        s_last_tx_len = 0;
        NetStackInjectRx(selftest_binding, req, sizeof(req));

        const bool length_ok = (s_last_tx_len == 46);
        const bool type_ok = length_ok && s_last_tx[34] == 0x00; // echo reply
        bool ips_swapped = length_ok;
        for (u64 i = 0; i < 4 && ips_swapped; ++i)
            ips_swapped = (s_last_tx[14 + 12 + i] == test_ip.octets[i]);
        for (u64 i = 0; i < 4 && ips_swapped; ++i)
            ips_swapped = (s_last_tx[14 + 16 + i] == peer_ip.octets[i]);
        if (length_ok && type_ok && ips_swapped)
            arch::SerialWrite("[icmp] echo-reply self-test OK — type=0, IPs swapped\n");
        else
            core::Log(core::LogLevel::Warn, "net/icmp", "echo-reply self-test: malformed reply captured");
    }

    KASSERT(NetStackUnbindInterface(selftest_binding, /*drain_timeout_ticks=*/0) == NetInterfaceUnbindResult::Unbound,
            "net/stack", "reply self-test interface unbind failed");
}

u64 InterfaceCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_interface_lock);
    const u64 count = g_interface_count;
    sync::SpinLockRelease(g_interface_lock, flags);
    return count;
}

bool InterfaceIsBound(u32 iface_index)
{
    if (iface_index >= kMaxInterfaces)
        return false;
    return interface_lifetime::IsOpen(g_interfaces[iface_index].operations);
}

Ipv4Address InterfaceIp(u32 iface_index)
{
    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(iface_index, /*expected_generation=*/0, operation))
        return Ipv4Address{};
    const Ipv4Address ip = operation.ip;
    InterfaceOperationRelease(operation);
    return ip;
}

Ipv4InterfaceConfig InterfaceIpv4ConfigRead(u32 iface_index)
{
    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(iface_index, /*expected_generation=*/0, operation))
        return {};
    const Ipv4InterfaceConfig config{.source = operation.ipv4_source,
                                     .address = operation.ip,
                                     .prefix_length = operation.prefix_length,
                                     .gateway = operation.gateway,
                                     .dns = operation.dns};
    InterfaceOperationRelease(operation);
    return config;
}

bool ActiveIpv4ConfigRead(u32* out_iface_index, Ipv4InterfaceConfig* out_config, Ipv4ConfigRequirement requirement)
{
    if (out_iface_index == nullptr || out_config == nullptr)
        return false;
    *out_iface_index = kInvalidNetInterfaceIndex;
    *out_config = {};
    const u64 count = InterfaceCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (!InterfaceIsBound(i))
            continue;
        const Ipv4InterfaceConfig candidate = InterfaceIpv4ConfigRead(i);
        if (candidate.source == Ipv4ConfigSource::None || Ipv4AddressIsZero(candidate.address))
            continue;
        if (requirement == Ipv4ConfigRequirement::Gateway && Ipv4AddressIsZero(candidate.gateway))
            continue;
        if (requirement == Ipv4ConfigRequirement::Dns)
        {
            if (Ipv4AddressIsZero(candidate.dns))
                continue;
            const bool dns_on_link = candidate.prefix_length != 0 &&
                                     Ipv4AddressSameSubnet(candidate.address, candidate.dns, candidate.prefix_length);
            if (candidate.prefix_length != 0 && !dns_on_link && Ipv4AddressIsZero(candidate.gateway))
                continue;
        }
        *out_iface_index = i;
        *out_config = candidate;
        return true;
    }
    return false;
}

bool Ipv4ConfigForTargetRead(Ipv4Address target, u32* out_iface_index, Ipv4InterfaceConfig* out_config)
{
    if (out_iface_index == nullptr || out_config == nullptr)
        return false;
    *out_iface_index = kInvalidNetInterfaceIndex;
    *out_config = {};
    const u64 count = InterfaceCount();
    bool built_in_gateway = false;
    bool built_in_server = false; // `target` is the gateway or DNS server of a built-in NIC
    for (u32 i = 0; i < count; ++i)
    {
        if (!InterfaceIsBound(i) || InterfaceIsRemovable(i, InterfaceGenerationRead(i)))
            continue;
        const Ipv4InterfaceConfig built_in = InterfaceIpv4ConfigRead(i);
        if (built_in.source == Ipv4ConfigSource::None || Ipv4AddressIsZero(built_in.address))
            continue;
        const bool has_gateway = !Ipv4AddressIsZero(built_in.gateway);
        built_in_gateway = built_in_gateway || has_gateway;
        if ((has_gateway || built_in.prefix_length == 0) &&
            (Ipv4AddressEqual(target, built_in.gateway) || Ipv4AddressEqual(target, built_in.dns)))
            built_in_server = true;
    }
    for (u32 pass = 0; pass < 3; ++pass)
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (!InterfaceIsBound(i))
                continue;
            const Ipv4InterfaceConfig candidate = InterfaceIpv4ConfigRead(i);
            if (candidate.source == Ipv4ConfigSource::None || Ipv4AddressIsZero(candidate.address))
                continue;
            const bool on_link = candidate.prefix_length != 0 &&
                                 Ipv4AddressSameSubnet(candidate.address, target, candidate.prefix_length);
            const bool has_gateway = !Ipv4AddressIsZero(candidate.gateway);
            const bool unknown_prefix = candidate.prefix_length == 0;
            if ((pass == 0 && !on_link) || (pass == 1 && (!has_gateway || on_link)) ||
                (pass == 2 && (!unknown_prefix || on_link || has_gateway)))
                continue;
            // A USB adapter's lease must not pull public addresses or the servers off the built-in network.
            if ((built_in_server || (built_in_gateway && !(on_link && Ipv4IsPrivateRange(target)))) &&
                InterfaceIsRemovable(i, InterfaceGenerationRead(i)))
                continue;
            *out_iface_index = i;
            *out_config = candidate;
            return true;
        }
    }
    return false;
}

MacAddress InterfaceMac(u32 iface_index)
{
    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(iface_index, /*expected_generation=*/0, operation))
        return MacAddress{};
    const MacAddress mac = operation.mac;
    InterfaceOperationRelease(operation);
    return mac;
}

u32 ArpEntryCount()
{
    const u64 now = NowTicks();
    ArpEntry entries[kArpCacheCap] = {};
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_arp_lock);
    for (u32 i = 0; i < kArpCacheCap; ++i)
        entries[i] = g_arp_cache[i];
    sync::SpinLockRelease(g_arp_lock, flags);

    u32 live = 0;
    for (const ArpEntry& e : entries)
    {
        if (e.expiry_ticks == 0)
            continue;
        if (now >= e.expiry_ticks)
            continue;
        if (!InterfaceGenerationIsOpen(e.iface_index, e.binding_generation))
            continue;
        ++live;
    }
    return live;
}

namespace
{

// Hash (iface, ip) → bucket index. Murmur-style 32-bit avalanche
// mixed against a Knuth-derived multiplier so adjacent IPs spread
// across buckets instead of clustering. With kArpHashSize a power
// of two we mask off the high bits.
DUETOS_NO_SANITIZE_WRAP inline u32 ArpHash(u32 iface, Ipv4Address ip)
{
    u32 h = (static_cast<u32>(ip.octets[0]) << 24) | (static_cast<u32>(ip.octets[1]) << 16) |
            (static_cast<u32>(ip.octets[2]) << 8) | static_cast<u32>(ip.octets[3]);
    h ^= iface * 0x9E3779B9u;
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    return h & (kArpHashSize - 1);
}

// Splice the entry at `idx` out of the bucket-`h` chain. Caller
// has already verified the entry IS in that chain (because it
// derived `h` from the entry's own (iface, ip)).
void ArpUnlinkFromBucket(u8 idx, u32 h)
{
    u8* link = &g_arp_hash_heads[h];
    while (*link != kArpEntryNone)
    {
        if (*link == idx)
        {
            *link = g_arp_cache[idx].next_idx;
            g_arp_cache[idx].next_idx = kArpEntryNone;
            return;
        }
        link = &g_arp_cache[*link].next_idx;
    }
}

bool ArpLookupLocked(NetInterfaceBinding binding, Ipv4Address ip, u64 now, ArpEntry* out_entry)
{
    const u32 h = ArpHash(binding.iface_index, ip);
    u8* link = &g_arp_hash_heads[h];
    u32 walked = 0;
    while (*link != kArpEntryNone && walked++ < kArpCacheCap)
    {
        const u8 idx = *link;
        if (idx >= kArpCacheCap)
        {
            *link = kArpEntryNone;
            break;
        }
        ArpEntry& entry = g_arp_cache[idx];
        if (entry.iface_index == binding.iface_index && entry.binding_generation == binding.generation &&
            IpEq(entry.ip, ip))
        {
            if (now >= entry.expiry_ticks)
            {
                *link = entry.next_idx;
                entry.next_idx = kArpEntryNone;
                entry.expiry_ticks = 0;
                ++g_arp_stats.lookups_miss;
                return false;
            }
            if (out_entry != nullptr)
                *out_entry = entry;
            ++g_arp_stats.lookups_hit;
            return true;
        }
        link = &entry.next_idx;
    }
    ++g_arp_stats.lookups_miss;
    return false;
}

bool IsValidArpMac(const MacAddress& mac)
{
    // Reject multicast / broadcast (LSB of first octet set) and all-zero MACs.
    if ((mac.octets[0] & 0x01u) != 0)
        return false;
    u8 any = 0;
    for (u32 i = 0; i < 6; ++i)
        any |= mac.octets[i];
    return any != 0;
}

bool IsValidArpIp(Ipv4Address ip)
{
    // Reject 0.0.0.0, 127.0.0.0/8 loopback, 224.0.0.0/4 multicast, and
    // 240.0.0.0/4 reserved/broadcast (incl. 255.255.255.255).
    if (IsZeroIp(ip))
        return false;
    const u8 first = ip.octets[0];
    if (first == 0 || first == 127 || first >= 224)
        return false;
    return true;
}

u16 L4PseudoChecksumRaw(Ipv4Address src, Ipv4Address dst, u8 proto, const u8* l4, u64 l4_len)
{
    u32 sum = 0;
    sum += (u32(src.octets[0]) << 8) | u32(src.octets[1]);
    sum += (u32(src.octets[2]) << 8) | u32(src.octets[3]);
    sum += (u32(dst.octets[0]) << 8) | u32(dst.octets[1]);
    sum += (u32(dst.octets[2]) << 8) | u32(dst.octets[3]);
    sum += u32(proto);
    sum += u32(l4_len);
    for (u64 i = 0; i + 1 < l4_len; i += 2)
        sum += (u32(l4[i]) << 8) | u32(l4[i + 1]);
    if ((l4_len & 1) != 0)
        sum += u32(l4[l4_len - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return u16(~sum & 0xFFFF);
}

} // namespace

void ArpInsert(u32 iface_index, Ipv4Address ip, MacAddress mac)
{
    if (!IsValidArpIp(ip) || !IsValidArpMac(mac))
        return;
    const u64 now = NowTicks();
    const u32 h = ArpHash(iface_index, ip);
    const u64 binding_generation = InterfaceGenerationRead(iface_index);
    if (!InterfaceGenerationIsOpen(iface_index, binding_generation))
        return;
    const InterfaceOperationGuard interface_guard(iface_index, binding_generation);
    if (!interface_guard)
        return;
    // Reject self-IP spoofing against the bound interface's own address.
    const InterfaceOperation& operation = interface_guard.operation();
    if (!IsZeroIp(operation.ip) && IpEq(ip, operation.ip))
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_arp_lock);

    // Refresh an existing entry if it's already on this bucket's chain.
    //
    // Bounded by `kArpCacheCap` iterations. If a race between the
    // rx-poll task and the bringup path's NetStackInit had left a
    // chain with a cycle (or simply pointing back into itself
    // through a stale next_idx during a concurrent unlink), this
    // for-loop used to spin forever with IRQs disabled — which on
    // a single-CPU TCG boot looked like "the timer just stopped
    // firing", because the watchdog couldn't run. The bound also
    // covers the more mundane corruption case (a u8 next_idx field
    // got clobbered by a wild write) by reaching the limit and
    // walking out. On a healthy chain the limit is never hit since
    // each bucket holds at most kArpCacheCap entries.
    u32 walked = 0;
    for (u8 idx = g_arp_hash_heads[h]; idx != kArpEntryNone && walked < kArpCacheCap;
         idx = g_arp_cache[idx].next_idx, ++walked)
    {
        if (idx >= kArpCacheCap)
        {
            // Bucket head or next_idx out of range — chain is
            // corrupted. Reset this bucket to empty and proceed
            // to the free-slot path. The lost entries leak space
            // until their TTLs expire; that's strictly better than
            // looping forever with IRQs disabled.
            g_arp_hash_heads[h] = kArpEntryNone;
            break;
        }
        ArpEntry& e = g_arp_cache[idx];
        if (e.iface_index == iface_index && e.binding_generation == binding_generation && IpEq(e.ip, ip))
        {
            e.mac = mac;
            e.expiry_ticks = now + kArpEntryTtlTicks;
            ++g_arp_stats.inserts;
            sync::SpinLockRelease(g_arp_lock, flags);
            return;
        }
    }

    // Find a free or expired slot. Linear scan over the cache —
    // 32 entries, runs at cache-miss frequency, not lookup frequency.
    u8 free_idx = kArpEntryNone;
    for (u32 i = 0; i < kArpCacheCap; ++i)
    {
        if (g_arp_cache[i].expiry_ticks == 0 || g_arp_cache[i].expiry_ticks <= now ||
            (g_arp_cache[i].iface_index == iface_index && g_arp_cache[i].binding_generation != binding_generation))
        {
            free_idx = static_cast<u8>(i);
            break;
        }
    }

    if (free_idx == kArpEntryNone)
    {
        // No free slot — evict the entry with the soonest expiry.
        u32 victim = 0;
        for (u32 i = 1; i < kArpCacheCap; ++i)
        {
            if (g_arp_cache[i].expiry_ticks < g_arp_cache[victim].expiry_ticks)
            {
                victim = i;
            }
        }
        // Splice victim out of its current bucket so we don't leave
        // a dangling chain link pointing at its repurposed slot.
        const ArpEntry& v = g_arp_cache[victim];
        if (v.expiry_ticks != 0)
        {
            ArpUnlinkFromBucket(static_cast<u8>(victim), ArpHash(v.iface_index, v.ip));
        }
        free_idx = static_cast<u8>(victim);
        ++g_arp_stats.evictions;
    }
    else if (g_arp_cache[free_idx].expiry_ticks != 0)
    {
        // Slot was an expired entry, not a never-used one — splice
        // it out of its old bucket before reusing.
        const ArpEntry& v = g_arp_cache[free_idx];
        ArpUnlinkFromBucket(free_idx, ArpHash(v.iface_index, v.ip));
    }

    // Initialise the slot and link onto the head of the new bucket.
    ArpEntry& e = g_arp_cache[free_idx];
    e.ip = ip;
    e.mac = mac;
    e.iface_index = iface_index;
    e.binding_generation = binding_generation;
    e.expiry_ticks = now + kArpEntryTtlTicks;
    e.next_idx = g_arp_hash_heads[h];
    g_arp_hash_heads[h] = free_idx;
    ++g_arp_stats.inserts;
    sync::SpinLockRelease(g_arp_lock, flags);
}

namespace
{

void ArpRetireBinding(NetInterfaceBinding binding)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_arp_lock);
    for (u32 i = 0; i < kArpCacheCap; ++i)
    {
        ArpEntry& entry = g_arp_cache[i];
        if (entry.expiry_ticks == 0 || entry.iface_index != binding.iface_index ||
            entry.binding_generation != binding.generation)
            continue;
        ArpUnlinkFromBucket(static_cast<u8>(i), ArpHash(entry.iface_index, entry.ip));
        entry = {};
        entry.next_idx = kArpEntryNone;
    }
    sync::SpinLockRelease(g_arp_lock, flags);
}

} // namespace

bool ArpHandleIncoming(u32 iface_index, const void* frame, u64 len)
{
    ArpStatIncrement(g_arp_stats.rx_packets);
    // Minimum: Ethernet header (14) + ARP payload (28) = 42 bytes.
    if (frame == nullptr || len < 42)
    {
        ArpStatIncrement(g_arp_stats.rx_rejects);
        return false;
    }
    const auto* eth = static_cast<const u8*>(frame);
    const u16 ether_type = u16(eth[12]) << 8 | u16(eth[13]);
    if (ether_type != kEtherTypeArp)
    {
        ArpStatIncrement(g_arp_stats.rx_rejects);
        return false;
    }
    const u8* arp = eth + 14;
    const u16 htype = (u16(arp[0]) << 8) | u16(arp[1]);
    const u16 ptype = (u16(arp[2]) << 8) | u16(arp[3]);
    const u8 hlen = arp[4];
    const u8 plen = arp[5];
    const u16 oper = (u16(arp[6]) << 8) | u16(arp[7]);
    // Only IPv4-over-Ethernet requests + replies are meaningful.
    if (htype != 1 || ptype != kEtherTypeIpv4 || hlen != 6 || plen != 4)
    {
        ArpStatIncrement(g_arp_stats.rx_rejects);
        return false;
    }
    MacAddress sha = {};
    for (u64 i = 0; i < 6; ++i)
        sha.octets[i] = arp[8 + i];
    Ipv4Address spa = {};
    for (u64 i = 0; i < 4; ++i)
        spa.octets[i] = arp[14 + i];
    Ipv4Address tpa = {};
    for (u64 i = 0; i < 4; ++i)
        tpa.octets[i] = arp[24 + i];

    if (!IsValidArpMac(sha) || !IsValidArpIp(spa))
    {
        ArpStatIncrement(g_arp_stats.rx_rejects);
        return false;
    }

    if (oper == 2 /* reply */)
    {
        const InterfaceOperationGuard interface_guard(iface_index);
        if (!interface_guard)
            return false;
        const InterfaceOperation& operation = interface_guard.operation();
        // Reject unsolicited / gratuitous replies not targeted at our bound IP,
        // and require on-subnet sender IP when a subnet prefix is configured.
        if (IsZeroIp(operation.ip) || !IpEq(tpa, operation.ip))
        {
            ArpStatIncrement(g_arp_stats.rx_rejects);
            return false;
        }
        if (operation.prefix_length != 0 && !Ipv4AddressSameSubnet(operation.ip, spa, operation.prefix_length))
        {
            ArpStatIncrement(g_arp_stats.rx_rejects);
            return false;
        }
        ArpInsert(iface_index, spa, sha);
        return true;
    }
    if (oper != 1 /* request */)
    {
        return false;
    }

    // ARP request: reply iff we own the target IP on a bound
    // interface. Also learn the requester's mapping so the next
    // L3 transmit path can cache-hit without doing its own ARP.
    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    if (!IpEq(tpa, operation.ip))
    {
        return false; // not asking about us
    }
    if (operation.prefix_length == 0 || Ipv4AddressSameSubnet(operation.ip, spa, operation.prefix_length))
        ArpInsert(iface_index, spa, sha);

    // Build the reply directly on the stack. 42-byte ethernet +
    // ARP frame — small enough that we don't bother with a heap
    // allocation. The controller's PSP will pad on the wire.
    u8 reply[42] = {};
    // Ethernet: dst = requester's MAC, src = our MAC,
    // ethertype = ARP (big-endian 0x0806).
    for (u64 i = 0; i < 6; ++i)
        reply[i] = sha.octets[i];
    for (u64 i = 0; i < 6; ++i)
        reply[6 + i] = operation.mac.octets[i];
    reply[12] = 0x08;
    reply[13] = 0x06;
    // ARP header: htype=1, ptype=0x0800, hlen=6, plen=4, oper=2.
    reply[14] = 0x00;
    reply[15] = 0x01;
    reply[16] = 0x08;
    reply[17] = 0x00;
    reply[18] = 0x06;
    reply[19] = 0x04;
    reply[20] = 0x00;
    reply[21] = 0x02; // reply
    // Sender (us).
    for (u64 i = 0; i < 6; ++i)
        reply[22 + i] = operation.mac.octets[i];
    for (u64 i = 0; i < 4; ++i)
        reply[28 + i] = operation.ip.octets[i];
    // Target (requester).
    for (u64 i = 0; i < 6; ++i)
        reply[32 + i] = sha.octets[i];
    for (u64 i = 0; i < 4; ++i)
        reply[38 + i] = spa.octets[i];

    (void)IfaceTx(iface_index, reply, sizeof(reply));
    return true;
}

ArpStats ArpStatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_arp_lock);
    const ArpStats stats = g_arp_stats;
    sync::SpinLockRelease(g_arp_lock, flags);
    return stats;
}

u16 Ipv4HeaderChecksum(const void* buf, u64 len)
{
    // Pure byte function — delegates to the duetos_net_parsers
    // Rust crate. Same RFC 1071 algorithm, but every arithmetic
    // step uses safe-Rust slice traversal so a malformed input
    // can't drive an index out of bounds.
    return ::duetos::net::parsers::duetos_parsers_ipv4_header_checksum(static_cast<const u8*>(buf),
                                                                       static_cast<usize>(len));
}

bool Ipv4HeaderValid(const void* buf, u64 len)
{
    // Delegate to the Rust crate: version + IHL + header-byte-count
    // + total_length + stored-checksum validation in checked-
    // arithmetic Rust. A hostile peer can't drive IHL or
    // total_length into an overflow that wraps to "fits the buffer".
    return ::duetos::net::parsers::duetos_parsers_ipv4_header_valid(static_cast<const u8*>(buf),
                                                                    static_cast<usize>(len));
}

static bool Ipv4HandleIncomingImpl(u32 iface_index, const void* frame, u64 len, bool injected)
{
    (void)iface_index;
    Ipv4StatIncrement(&Ipv4Stats::rx_packets);
    if (frame == nullptr || len < 14 + sizeof(Ipv4Header))
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_length);
        return false;
    }
    const auto* eth = static_cast<const u8*>(frame);
    const u16 ether_type = (u16(eth[12]) << 8) | u16(eth[13]);
    if (ether_type != kEtherTypeIpv4)
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_length);
        return false;
    }
    const u8* ip = eth + 14;
    const u64 ip_len = len - 14;
    const u8 version = ip[0] >> 4;
    const u8 ihl = ip[0] & 0x0F;
    if (version != 4)
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_version);
        return false;
    }
    if (ihl < 5 || u64(ihl) * 4 > ip_len)
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_ihl);
        return false;
    }
    const u16 total_len = (u16(ip[2]) << 8) | u16(ip[3]);
    if (total_len < u64(ihl) * 4 || total_len > ip_len)
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_length);
        return false;
    }
    if (Ipv4HeaderChecksum(ip, u64(ihl) * 4) != 0)
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_checksum);
        return false;
    }
    // GAP: no IPv4 reassembly - fragmented datagrams are dropped here while fragment TX exists (ip_fragment.h);
    // a peer reply larger than one frame is lost - revisit with a bounded RFC 791 reassembly queue.
    // Reject fragmented IPv4 datagrams (MF=1 or fragment offset != 0). Without
    // IPv4 reassembly, non-initial fragments carry payload bytes at offset 0..3
    // that would spoof L4 ports past the firewall and into TCP/UDP/ICMP parsers.
    const u16 frag_field = (u16(ip[6]) << 8) | u16(ip[7]);
    if ((frag_field & 0x3FFFu) != 0)
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_bad_length);
        return false;
    }
    // Firewall ingress check. Parse the 5-tuple needed by the
    // rule table: proto, src/dst IP, and (for TCP/UDP) src/dst
    // ports. Drop on Deny — the rest of the L3 path never sees
    // the packet, and per-rule hit counters / iface counters
    // accurately reflect what was filtered.
    Ipv4Address src_ip_hdr = {};
    Ipv4Address dst_ip_hdr = {};
    for (u64 i = 0; i < 4; ++i)
    {
        src_ip_hdr.octets[i] = ip[12 + i];
        dst_ip_hdr.octets[i] = ip[16 + i];
    }
    // RFC 1122 3.2.1.3(g): 127/8 never appears outside a host. Every caller
    // of this path is a physical NIC (loopback traffic stays in the socket
    // layer), so a 127/8 source or destination here is spoofed. Drop it
    // before the firewall and any transport handler sees it.
    if (src_ip_hdr.octets[0] == 127 || dst_ip_hdr.octets[0] == 127)
    {
        KLOG_ONCE_WARN_V("net/ipv4", "dropped martian 127/8 packet arriving on a NIC (iface)", iface_index);
        KLOG_DEBUG_V("net/ipv4", "martian 127/8 packet: src first octet", src_ip_hdr.octets[0]);
        KLOG_DEBUG_V("net/ipv4", "martian 127/8 packet: dst first octet", dst_ip_hdr.octets[0]);
        return false;
    }
    {
        const firewall::Proto fw_proto = ToFwProto(ip[9]);
        u16 src_port = 0;
        u16 dst_port = 0;
        u8 tcp_flags = 0;
        if ((fw_proto == firewall::Proto::Tcp || fw_proto == firewall::Proto::Udp) && total_len >= u16(ihl) * 4 + 4)
        {
            const u8* l4 = ip + u64(ihl) * 4;
            src_port = (u16(l4[0]) << 8) | u16(l4[1]);
            dst_port = (u16(l4[2]) << 8) | u16(l4[3]);
            if (fw_proto == firewall::Proto::Tcp && total_len >= u16(ihl) * 4 + 14)
            {
                tcp_flags = l4[13];
            }
        }
        // The answer to a one-shot mDNS query comes from the responder's own unicast address, not
        // from the group the query went to, so connection tracking of the outbound flow can never
        // match it. While such a query is outstanding, a UDP datagram from port 5353 to exactly its
        // ephemeral port is the expected reply and is not subject to the ingress default policy.
        // mDNS is link-local (RFC 6762 11): only a source inside the interface subnet qualifies.
        const bool mdns_reply = !injected && fw_proto == firewall::Proto::Udp &&
                                DnsMdnsReplyExpected(iface_index, src_ip_hdr, src_port, dst_port);
        const firewall::Action verdict = mdns_reply
                                             ? firewall::Action::Allow
                                             : firewall::FwEvaluate(firewall::Direction::Ingress, fw_proto, src_ip_hdr,
                                                                    dst_ip_hdr, src_port, dst_port, tcp_flags, nullptr);
        if (verdict == firewall::Action::Deny)
        {
            return false;
        }
    }
    // Auto-learn ARP only from valid unicast packets addressed to our bound
    // interface IP and originating on-subnet (when a prefix is known).
    // ArpInsert further rejects multicast/broadcast/zero/loopback/self entries.
    // A frame injected from the tunnel carries a synthetic source MAC and a peer-chosen source
    // address: it must never write the carrier link's ARP cache.
    if (!injected)
    {
        const InterfaceOperationGuard arp_guard(iface_index);
        if (arp_guard)
        {
            const InterfaceOperation& op = arp_guard.operation();
            const bool to_us = !IsZeroIp(op.ip) && IpEq(dst_ip_hdr, op.ip);
            const bool on_link = (op.prefix_length == 0) || Ipv4AddressSameSubnet(op.ip, src_ip_hdr, op.prefix_length);
            if (to_us && on_link)
            {
                MacAddress src_mac = {};
                for (u64 i = 0; i < 6; ++i)
                    src_mac.octets[i] = eth[6 + i];
                ArpInsert(iface_index, src_ip_hdr, src_mac);
            }
        }
    }
    const u8 proto = ip[9];
    switch (proto)
    {
    case kIpProtoUdp:
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_udp);
        // Dispatch to UDP layer. UDP header starts at ip +
        // ihl*4 and is always 8 bytes. Payload follows.
        const u64 ip_header_bytes = u64(ihl) * 4;
        if (total_len < ip_header_bytes + 8)
            break;
        const u8* udp = ip + ip_header_bytes;
        const u16 src_port = (u16(udp[0]) << 8) | u16(udp[1]);
        const u16 dst_port = (u16(udp[2]) << 8) | u16(udp[3]);
        const u16 udp_len = (u16(udp[4]) << 8) | u16(udp[5]);
        if (udp_len < 8 || udp_len > total_len - ip_header_bytes)
            break;
        // RFC 768: 0 means checksum omitted over IPv4; any non-zero checksum
        // must verify against the IPv4 pseudo-header + UDP segment.
        if ((udp[6] | udp[7]) != 0 && L4PseudoChecksumRaw(src_ip_hdr, dst_ip_hdr, kIpProtoUdp, udp, udp_len) != 0)
        {
            Ipv4StatIncrement(&Ipv4Stats::rx_bad_checksum);
            break;
        }
        // A packet decapsulated from a tunnel never reaches the DHCP client: a tunnel peer is not the
        // on-link DHCP server, and an answer from it could rebind the carrier address or replace the
        // recorded server MAC with the synthetic inject address.
        if (injected && (src_port == 67 || dst_port == 68))
        {
            break;
        }
        NetUdpDispatchTo(iface_index, src_ip_hdr, dst_ip_hdr, src_port, dst_port, udp + 8, udp_len - 8);
        // Honor stack.h's DHCP contract: if THIS frame was a DHCP ACK whose
        // random XID just passed validation and bound the interface IP inside
        // DhcpOnUdp, seed the on-link server's MAC into ARP (one-shot atomic
        // consumption). Passive/broadcast/wrong-XID IPv4 frames never seed ARP.
        if (src_port == 67 && dst_port == 68 && iface_index < kMaxInterfaces && udp_len >= 8 + 240)
        {
            const u8* dhcp_payload = udp + 8;
            const u32 frame_xid = (u32(dhcp_payload[4]) << 24) | (u32(dhcp_payload[5]) << 16) |
                                  (u32(dhcp_payload[6]) << 8) | u32(dhcp_payload[7]);
            bool seed_arp = false;
            Ipv4Address leased_ip = {};
            u8 leased_prefix = 0;
            MacAddress eth_src_mac = {};
            for (u64 i = 0; i < 6; ++i)
                eth_src_mac.octets[i] = eth[6 + i];
            const sync::IrqFlags dhcp_flags = sync::SpinLockAcquire(g_dhcp_lock);
            DhcpState& ds = g_dhcp[iface_index];
            if (!injected && ds.arp_seed_pending && ds.stage == DhcpState::Stage::Acked && ds.acked_xid == frame_xid)
            {
                ds.arp_seed_pending = false;
                ds.server_mac = eth_src_mac;
                leased_ip = ds.lease.ip;
                leased_prefix = ds.lease.prefix_length;
                seed_arp = true;
            }
            sync::SpinLockRelease(g_dhcp_lock, dhcp_flags);
            if (seed_arp && !injected)
            {
                const bool on_link =
                    (leased_prefix == 0) || Ipv4AddressSameSubnet(leased_ip, src_ip_hdr, leased_prefix);
                if (on_link)
                    ArpInsert(iface_index, src_ip_hdr, eth_src_mac);
            }
        }
        break;
    }
    case kIpProtoTcp:
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_tcp);
        // Parse + dispatch to the passive TCP handler. TCP starts
        // at the end of the IPv4 options (IHL × 4). Peer MAC is
        // whatever the ethernet header had as src.
        const u64 ip_header_bytes = u64(ihl) * 4;
        if (total_len < ip_header_bytes + 20)
            break;
        const u8* tcp = ip + ip_header_bytes;
        const u64 tcp_len = u64(total_len) - ip_header_bytes;
        // Verify non-zero TCP checksums (a 0 checksum may come from NIC RX
        // checksum offload or synthetic loopback fixtures).
        if ((tcp[16] | tcp[17]) != 0 && L4PseudoChecksumRaw(src_ip_hdr, dst_ip_hdr, kIpProtoTcp, tcp, tcp_len) != 0)
        {
            Ipv4StatIncrement(&Ipv4Stats::rx_bad_checksum);
            break;
        }
        MacAddress peer_mac = {};
        for (u64 i = 0; i < 6; ++i)
            peer_mac.octets[i] = eth[6 + i];
        // RFC 3168 / RFC 9768: thread the full 2-bit IP-layer ECN codepoint
        // (TOS bits 0..1: 00=Not-ECT, 01=ECT(1), 10=ECT(0), 11=CE) through
        // to TCP so AccECN and classic ECN fallback can track marks accurately.
        const u8 ip_ecn = ip[1] & 0x03u;
        tcp::OnSegment(iface_index, peer_mac, src_ip_hdr, dst_ip_hdr, tcp, tcp_len, ip_ecn);
        break;
    }
    case kIpProtoIcmp:
    {
        Ipv4StatIncrement(&Ipv4Stats::rx_icmp);
        // ICMP echo-reply path — only fire if this iface is bound
        // and the IPv4 destination matches our address (we don't
        // reply on behalf of other hosts). ICMP starts after the
        // IPv4 header options.
        const InterfaceOperationGuard interface_guard(iface_index);
        if (!interface_guard)
            break;
        const InterfaceOperation& operation = interface_guard.operation();
        if (!IpEq(dst_ip_hdr, operation.ip))
            break;

        const u64 ip_header_bytes = u64(ihl) * 4;
        if (total_len < ip_header_bytes + 8)
            break; // ICMP header alone is 8 bytes
        const u8* icmp = ip + ip_header_bytes;
        if (Ipv4HeaderChecksum(icmp, u64(total_len) - ip_header_bytes) != 0)
        {
            Ipv4StatIncrement(&Ipv4Stats::rx_bad_checksum);
            break;
        }

        // Echo Reply (type=0, code=0) — match against the pending ping
        // request. If id + seq match, stash the reply arrival
        // tick so the shell's wait loop can print the RTT.
        if (icmp[0] == 0x00)
        {
            if (icmp[1] != 0x00)
                break;
            const u16 id = (u16(icmp[4]) << 8) | u16(icmp[5]);
            const u16 seq = (u16(icmp[6]) << 8) | u16(icmp[7]);
            Ipv4Address src_ip = {};
            for (u64 i = 0; i < 4; ++i)
                src_ip.octets[i] = ip[12 + i];
            const u64 reply_ticks = NowTicks();
            const sync::IrqFlags ping_flags = sync::SpinLockAcquire(g_icmp_lock);
            if (g_ping_pending && g_ping_iface_index == iface_index &&
                g_ping_binding_generation == operation.generation && id == g_ping_id && seq == g_ping_seq)
            {
                g_ping_reply_ticks = reply_ticks;
                g_ping_reply_ip = src_ip;
                g_ping_replied = true;
                ++g_icmp_stats.echo_replies_rx;
            }
            sync::SpinLockRelease(g_icmp_lock, ping_flags);
            break;
        }

        if (icmp[0] != 0x08 /* Echo Request */ || icmp[1] != 0x00)
            break;

        // Refuse to reflect ICMP Echo Replies to non-unicast/martian source
        // IPs or multicast/broadcast/all-zero Ethernet source MACs.
        MacAddress req_src_mac = {};
        for (u64 i = 0; i < 6; ++i)
            req_src_mac.octets[i] = eth[6 + i];
        if (!IsValidArpIp(src_ip_hdr) || !IsValidArpMac(req_src_mac))
            break;

        IcmpStatIncrement(&IcmpStats::echo_requests_rx);

        // Build the reply into a stack buffer. Size = 14 (ethernet)
        // + total_len (copy of IPv4 + ICMP). Cap at the max ethernet
        // frame (header + MTU) so we never overflow.
        if (u64(total_len) + 14 > kEthFrameMaxBytes)
            break;
        // Deliberately uninitialized — the ethernet header, IPv4
        // header, and ICMP payload are all written below from the
        // 14 + total_len prefix. `= {}` would lower to a libc
        // memset call the freestanding linker can't resolve.
        u8 reply[kEthFrameMaxBytes];
        const u64 reply_len = u64(total_len) + 14;

        // Ethernet: swap src/dst, ethertype = IPv4.
        memcpy(reply, eth + 6, 6); // dst = incoming src
        memcpy(reply + 6, operation.mac.octets, 6);
        reply[12] = 0x08;
        reply[13] = 0x00;

        // Copy IPv4 header + ICMP payload.
        memcpy(reply + 14, ip, total_len);
        // Swap src/dst addresses.
        u8* r_ip = reply + 14;
        for (u64 i = 0; i < 4; ++i)
        {
            const u8 tmp = r_ip[12 + i];
            r_ip[12 + i] = r_ip[16 + i];
            r_ip[16 + i] = tmp;
        }
        // Reset TTL to something sane and recompute header checksum.
        r_ip[8] = 64;
        r_ip[10] = 0;
        r_ip[11] = 0;
        const u16 ip_ck = Ipv4HeaderChecksum(r_ip, ip_header_bytes);
        r_ip[10] = u8(ip_ck >> 8);
        r_ip[11] = u8(ip_ck & 0xFF);

        // ICMP: type from 8 (echo request) to 0 (echo reply);
        // recompute ICMP checksum (one's complement sum over the
        // whole ICMP message, checksum field zeroed during the
        // compute).
        u8* r_icmp = r_ip + ip_header_bytes;
        r_icmp[0] = 0x00;
        r_icmp[2] = 0;
        r_icmp[3] = 0;
        const u64 icmp_bytes = u64(total_len) - ip_header_bytes;
        const u16 icmp_ck = Ipv4HeaderChecksum(r_icmp, icmp_bytes);
        r_icmp[2] = u8(icmp_ck >> 8);
        r_icmp[3] = u8(icmp_ck & 0xFF);

        if (NetStackIpv4EgressClaim(r_ip, u64(total_len)) || IfaceTx(iface_index, reply, reply_len))
        {
            IcmpStatIncrement(&IcmpStats::echo_replies_tx);
        }
        else
        {
            IcmpStatIncrement(&IcmpStats::tx_failures);
        }
        break;
    }
    default:
        Ipv4StatIncrement(&Ipv4Stats::rx_other_proto);
        break;
    }
    return true;
}

Ipv4Stats Ipv4StatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_ipv4_stats_lock);
    const Ipv4Stats stats = g_ipv4_stats;
    sync::SpinLockRelease(g_ipv4_stats_lock, flags);
    return stats;
}

IcmpStats IcmpStatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_icmp_lock);
    const IcmpStats stats = g_icmp_stats;
    sync::SpinLockRelease(g_icmp_lock, flags);
    return stats;
}

// ---------------------------------------------------------------
// UDP layer
// ---------------------------------------------------------------

namespace
{

// 16-bit one's-complement sum over a pseudo-header + UDP segment.
// Used for UDP TX checksum generation. RFC 768: pseudo-header is
// {src_ip, dst_ip, 0, protocol, udp_length} all in network order.
u16 UdpChecksum(Ipv4Address src, Ipv4Address dst, const u8* udp, u64 udp_len)
{
    u32 sum = 0;
    // Pseudo-header.
    sum += (u32(src.octets[0]) << 8) | u32(src.octets[1]);
    sum += (u32(src.octets[2]) << 8) | u32(src.octets[3]);
    sum += (u32(dst.octets[0]) << 8) | u32(dst.octets[1]);
    sum += (u32(dst.octets[2]) << 8) | u32(dst.octets[3]);
    sum += kIpProtoUdp;
    sum += u32(udp_len);
    // UDP header + payload.
    for (u64 i = 0; i + 1 < udp_len; i += 2)
        sum += (u32(udp[i]) << 8) | u32(udp[i + 1]);
    if ((udp_len & 1) != 0)
        sum += u32(udp[udp_len - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    const u16 ck = u16(~sum & 0xFFFF);
    return ck == 0 ? u16(0xFFFF) : ck; // RFC: 0 is reserved
}

} // namespace

bool NetUdpPortBoundByKernel(u16 local_port)
{
    constexpr u16 kDhcpClientReservedPort = 68;
    constexpr u16 kNtpClientReservedPort = 32123;
    if (local_port == kDhcpClientReservedPort || local_port == kNtpClientReservedPort)
        return true;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    bool bound = false;
    for (u32 i = 0; i < kUdpBindingsMax; ++i)
    {
        if (g_udp_bindings[i].in_use && !g_udp_bindings[i].closing && g_udp_bindings[i].port == local_port)
        {
            bound = true;
            break;
        }
    }
    sync::SpinLockRelease(g_udp_lock, flags);
    return bound;
}

// Entry point for a datagram already known to be addressed to this host
// (hosted tests inject DHCP/DNS replies here): the destination is the
// interface's own address.
void NetUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len)
{
    Ipv4Address dst_ip{};
    {
        const InterfaceOperationGuard guard(iface_index);
        if (guard)
            dst_ip = guard.operation().ip;
    }
    NetUdpDispatchTo(iface_index, src_ip, dst_ip, src_port, dst_port, payload, len);
}

void NetUdpDispatchTo(u32 iface_index, Ipv4Address src_ip, Ipv4Address dst_ip, u16 src_port, u16 dst_port,
                      const void* payload, u64 len)
{
    UdpStatIncrement(g_udp_stats.rx_packets);
    // Drop frames whose iface_index is outside our interface table —
    // every UDP handler indexes g_interfaces[iface_index] without
    // its own bounds check, and the IP RX path does not gate UDP
    // on iface_index the way it does for ICMP. A driver bug or a
    // crafted IP frame with an unmapped iface index would otherwise
    // alias into adjacent kernel state.
    if (iface_index >= kMaxInterfaces)
    {
        UdpStatIncrement(g_udp_stats.rx_no_port);
        return;
    }
    // A null payload with a non-zero len would be a driver bug —
    // refuse rather than walk a null pointer in the handler.
    if (payload == nullptr && len != 0)
    {
        UdpStatIncrement(g_udp_stats.rx_no_port);
        return;
    }
    // RFC 1122 3.2.1.3 / 3.3.6 (D-BS15): a host accepts a datagram only when
    // it is addressed to it -- the interface's unicast address, limited
    // broadcast, the interface subnet's directed broadcast, or a multicast
    // group. Until the interface has an address (DHCP in progress) every
    // destination is accepted: RFC 2131 4.1 lets a server unicast the
    // OFFER/ACK to the yiaddr we do not own yet. A datagram for some other
    // host (a promiscuous/flooded frame carrying our MAC) has no local port.
    {
        const InterfaceOperationGuard guard(iface_index);
        if (!guard)
        {
            UdpStatIncrement(g_udp_stats.rx_no_port);
            return;
        }
        const InterfaceOperation& op = guard.operation();
        const bool unconfigured = IsZeroIp(op.ip);
        const bool limited_broadcast =
            dst_ip.octets[0] == 255 && dst_ip.octets[1] == 255 && dst_ip.octets[2] == 255 && dst_ip.octets[3] == 255;
        const bool multicast = (dst_ip.octets[0] & 0xF0u) == 0xE0u;
        bool directed_broadcast = false;
        if (!unconfigured && op.prefix_length > 0 && op.prefix_length < 31)
        {
            const u32 ip_word = (u32(op.ip.octets[0]) << 24) | (u32(op.ip.octets[1]) << 16) |
                                (u32(op.ip.octets[2]) << 8) | u32(op.ip.octets[3]);
            const u32 dst_word = (u32(dst_ip.octets[0]) << 24) | (u32(dst_ip.octets[1]) << 16) |
                                 (u32(dst_ip.octets[2]) << 8) | u32(dst_ip.octets[3]);
            const u32 host_mask = 0xFFFFFFFFu >> op.prefix_length;
            directed_broadcast =
                (dst_word & ~host_mask) == (ip_word & ~host_mask) && (dst_word & host_mask) == host_mask;
        }
        if (!unconfigured && !IpEq(dst_ip, op.ip) && !limited_broadcast && !multicast && !directed_broadcast)
        {
            KLOG_DEBUG_V("net/udp", "dropped datagram for a foreign destination (dst port)", dst_port);
            UdpStatIncrement(g_udp_stats.rx_no_port);
            return;
        }
    }
    // Kernel UDP services (DHCP/DNS/NTP) cannot be hijacked or blackholed by a
    // userland socket binding the same port; only hand off to the socket pool
    // when the destination port is not owned by a kernel UDP binding.
    if (!NetUdpPortBoundByKernel(dst_port) &&
        SocketUdpDispatch(iface_index, src_ip, dst_ip, src_port, dst_port, payload, len))
        return;
    UdpDispatchSnapshot snapshot{};
    if (!UdpBindingAcquire(dst_port, snapshot))
    {
        UdpStatIncrement(g_udp_stats.rx_no_port);
        return;
    }
    snapshot.handler(iface_index, src_ip, src_port, dst_port, payload, len);
    UdpBindingRelease(snapshot.receipt);
}

bool NetUdpBindRx(u16 local_port, UdpRxFn handler)
{
    if (handler == nullptr)
    {
        UdpBindingUnbindPort(local_port);
        return true;
    }
    // A datagram socket that already holds the port keeps it (the socket-side check only runs at
    // bind time), so a kernel service must not take a port a socket owns. Re-check after the
    // bind to close the window against a socket that bound in between.
    if (SocketUdpPortHeld(local_port))
        return false;
    UdpBindingReceipt receipt = kInvalidUdpBindingReceipt;
    if (!UdpBindingBind(local_port, handler, &receipt))
        return false;
    if (SocketUdpPortHeld(local_port))
    {
        UdpBindingUnbindPort(local_port);
        return false;
    }
    return true;
}

static bool NetUdpSendFrame(u32 iface_index, const MacAddress& dst_mac, Ipv4Address dst_ip, u16 dst_port,
                            Ipv4Address src_ip, u16 src_port, const void* payload, u64 payload_len,
                            bool offer_to_egress_hook)
{
    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    const u64 frame_len = 14 + 20 + 8 + payload_len;
    if (frame_len > kEthFrameMaxBytes || (payload == nullptr && payload_len != 0))
    {
        UdpStatIncrement(g_udp_stats.tx_failures);
        return false;
    }
    // Same stack-buffer trick as the ICMP reply: leave uninitialized
    // because every byte gets written below; `= {}` lowers to libc
    // memset in this freestanding TU.
    u8 frame[kEthFrameMaxBytes];

    // Ethernet.
    for (u64 i = 0; i < 6; ++i)
        frame[i] = dst_mac.octets[i];
    for (u64 i = 0; i < 6; ++i)
        frame[6 + i] = operation.mac.octets[i];
    frame[12] = 0x08;
    frame[13] = 0x00;

    // IPv4 header (20 bytes, no options).
    u8* ip = frame + 14;
    ip[0] = 0x45; // v=4, IHL=5
    ip[1] = 0x00;
    const u16 ip_total_len = u16(20 + 8 + payload_len);
    ip[2] = u8(ip_total_len >> 8);
    ip[3] = u8(ip_total_len & 0xFF);
    ip[4] = 0x00;
    ip[5] = 0x00; // ident
    ip[6] = 0x00;
    ip[7] = 0x00; // flags + frag off
    ip[8] = 64;
    ip[9] = kIpProtoUdp;
    ip[10] = 0;
    ip[11] = 0; // checksum placeholder
    for (u64 i = 0; i < 4; ++i)
        ip[12 + i] = src_ip.octets[i];
    for (u64 i = 0; i < 4; ++i)
        ip[16 + i] = dst_ip.octets[i];
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ip_ck >> 8);
    ip[11] = u8(ip_ck & 0xFF);

    // UDP header (8 bytes).
    u8* udp = ip + 20;
    udp[0] = u8(src_port >> 8);
    udp[1] = u8(src_port & 0xFF);
    udp[2] = u8(dst_port >> 8);
    udp[3] = u8(dst_port & 0xFF);
    const u16 udp_len = u16(8 + payload_len);
    udp[4] = u8(udp_len >> 8);
    udp[5] = u8(udp_len & 0xFF);
    udp[6] = 0;
    udp[7] = 0; // checksum placeholder

    // Payload.
    const auto* p = static_cast<const u8*>(payload);
    for (u64 i = 0; i < payload_len; ++i)
        udp[8 + i] = p[i];

    // UDP checksum (pseudo-header + header + payload).
    const u16 udp_ck = UdpChecksum(src_ip, dst_ip, udp, udp_len);
    udp[6] = u8(udp_ck >> 8);
    udp[7] = u8(udp_ck & 0xFF);

    if (offer_to_egress_hook && NetStackIpv4EgressClaim(ip, u64(ip_total_len)))
    {
        UdpStatIncrement(g_udp_stats.tx_packets);
        return true;
    }
    if (!IfaceTx(iface_index, frame, frame_len))
    {
        UdpStatIncrement(g_udp_stats.tx_failures);
        return false;
    }
    UdpStatIncrement(g_udp_stats.tx_packets);
    return true;
}

bool Ipv4HandleIncoming(u32 iface_index, const void* frame, u64 len)
{
    return Ipv4HandleIncomingImpl(iface_index, frame, len, false);
}

void NetStackSetIpv4EgressHook(const Ipv4EgressHooks* hooks)
{
    __atomic_store_n(&g_ipv4_egress_hook, hooks, __ATOMIC_RELEASE);
}

bool NetStackIpv4EgressOwns(const u8* ip_header, u64 len)
{
    const Ipv4EgressHooks* hooks = __atomic_load_n(&g_ipv4_egress_hook, __ATOMIC_ACQUIRE);
    return hooks != nullptr && ip_header != nullptr && len >= 20 && hooks->owns(ip_header, len);
}

bool NetStackIpv4EgressClaim(const u8* ip_packet, u64 len)
{
    const Ipv4EgressHooks* hooks = __atomic_load_n(&g_ipv4_egress_hook, __ATOMIC_ACQUIRE);
    if (hooks == nullptr || ip_packet == nullptr || len < 20 || !hooks->owns(ip_packet, len))
        return false;
    // The tunnel takes the packet before the interface gate runs, so the egress firewall is
    // evaluated here, on the inner addresses and ports. A Deny is a drop: the packet is still
    // reported as consumed so the caller never falls back to a cleartext transmit.
    if (Ipv4EgressFirewallVerdict(ip_packet, len) == firewall::Action::Deny)
        return true;
    return hooks->claim(ip_packet, len);
}

bool NetUdpSend(u32 iface_index, const MacAddress& dst_mac, Ipv4Address dst_ip, u16 dst_port, Ipv4Address src_ip,
                u16 src_port, const void* payload, u64 payload_len)
{
    return NetUdpSendFrame(iface_index, dst_mac, dst_ip, dst_port, src_ip, src_port, payload, payload_len, true);
}

bool NetUdpSendOuter(u32 iface_index, const MacAddress& dst_mac, Ipv4Address dst_ip, u16 dst_port, Ipv4Address src_ip,
                     u16 src_port, const void* payload, u64 payload_len)
{
    return NetUdpSendFrame(iface_index, dst_mac, dst_ip, dst_port, src_ip, src_port, payload, payload_len, false);
}

bool NetStackInjectIpv4(u32 iface_index, const u8* ip_packet, u64 len)
{
    if (ip_packet == nullptr || len < sizeof(Ipv4Header) || len + 14 > kEthFrameMaxBytes || (ip_packet[0] >> 4) != 4u)
        return false;
    // Wrap in a synthetic Ethernet header (dst = our MAC, src = a fixed locally administered
    // address) so the normal RX path applies. Replies are routed back by the egress hook.
    NetInterfaceSnapshot snap{};
    if (!NetStackAcquireInterface(iface_index, &snap))
        return false;
    u8 frame[kEthFrameMaxBytes];
    for (u64 i = 0; i < 6; ++i)
        frame[i] = snap.mac.octets[i];
    frame[6] = 0x02;
    frame[7] = 0x57;
    frame[8] = 0x47;
    frame[9] = 0x00;
    frame[10] = 0x00;
    frame[11] = 0x01;
    frame[12] = 0x08;
    frame[13] = 0x00;
    for (u64 i = 0; i < len; ++i)
        frame[14 + i] = ip_packet[i];
    NetStackReleaseInterface(snap.binding);
    return Ipv4HandleIncomingImpl(iface_index, frame, len + 14, true);
}

UdpStats UdpStatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_udp_lock);
    const UdpStats stats = g_udp_stats;
    sync::SpinLockRelease(g_udp_lock, flags);
    return stats;
}

// ---------------------------------------------------------------
// DHCP client (RFC 2131 subset: get a lease, keep it, give it up)
// ---------------------------------------------------------------

namespace
{

[[maybe_unused]] constexpr u32 kDhcpMagicCookie = 0x63825363;
constexpr u8 kDhcpOpRequest = 1;
constexpr u8 kDhcpOpReply = 2;
constexpr u8 kDhcpMsgDiscover = 1;
constexpr u8 kDhcpMsgOffer = 2;
constexpr u8 kDhcpMsgRequest = 3;
constexpr u8 kDhcpMsgAck = 5;
constexpr u8 kDhcpMsgNak = 6;
constexpr u8 kDhcpOptSubnetMask = 1;
constexpr u8 kDhcpOptRouter = 3;
constexpr u8 kDhcpOptDns = 6;
constexpr u8 kDhcpOptRequestedIp = 50;
constexpr u8 kDhcpOptLeaseTime = 51;
constexpr u8 kDhcpOptMsgType = 53;
constexpr u8 kDhcpOptServerId = 54;
constexpr u8 kDhcpOptParamList = 55;
constexpr u8 kDhcpOptRenewalTime = 58;
constexpr u8 kDhcpOptRebindingTime = 59;
constexpr u8 kDhcpOptEnd = 255;

// Fixed-layout BOOTP header (§2 of RFC 951). DHCP adds the magic
// cookie + options after the 236-byte BOOTP frame.
struct BootpHeader
{
    u8 op;
    u8 htype;
    u8 hlen;
    u8 hops;
    u32 xid;
    u16 secs;
    u16 flags;
    Ipv4Address ciaddr;
    Ipv4Address yiaddr;
    Ipv4Address siaddr;
    Ipv4Address giaddr;
    u8 chaddr[16];
    u8 sname[64];
    u8 file[128];
};
static_assert(sizeof(BootpHeader) == 236, "BOOTP header is 236 bytes");

constexpr u64 kDhcpFrameBytes = 236 + 4 + 64; // BOOTP + magic + options region

// Walk the option-byte stream looking for `opt_code`. On hit, sets
// `*out_data` + `*out_len` to the value bytes and returns true.
// Handles the DHCP `pad` (0) + `end` (255) short options.
//
// Implementation lives in the Rust crate `duetos_net_parsers` for
// bounds-checked slice traversal on attacker-controlled bytes; the
// C++ wrapper just adapts to the existing `u64` / `bool` types.
bool DhcpFindOption(const u8* opts, u64 opts_len, u8 opt_code, const u8** out_data, u8* out_len)
{
    using ::duetos::net::parsers::duetos_parsers_dhcp_find_option;
    if (opts == nullptr || out_data == nullptr || out_len == nullptr)
        return false;
    return duetos_parsers_dhcp_find_option(opts, static_cast<usize>(opts_len), opt_code, out_data, out_len);
}

// `ciaddr` is our own address, only for a renewal: we can then receive unicast,
// so the broadcast flag stays off.
void DhcpBuildPayload(u8* buf, u64 cap, u8 msg_type, u32 xid, const MacAddress& mac, bool include_requested_ip,
                      Ipv4Address requested_ip, Ipv4Address server_id, Ipv4Address ciaddr)
{
    KASSERT(cap >= kDhcpFrameBytes, "net/dhcp", "DhcpBuildPayload buffer too small");
    for (u64 i = 0; i < kDhcpFrameBytes; ++i)
        buf[i] = 0;
    auto* h = reinterpret_cast<BootpHeader*>(buf);
    h->op = kDhcpOpRequest;
    h->htype = 1; // Ethernet
    h->hlen = 6;
    h->hops = 0;
    // xid in big-endian — write byte-wise so host-endianness
    // quirks don't bite.
    u8* p = buf + 4;
    p[0] = u8(xid >> 24);
    p[1] = u8(xid >> 16);
    p[2] = u8(xid >> 8);
    p[3] = u8(xid);
    // flags = 0x8000 (broadcast) — tells the server to reply via
    // broadcast, which SLIRP honours and hardware normally does.
    buf[10] = IsZeroIp(ciaddr) ? 0x80 : 0x00;
    buf[11] = 0x00;
    for (u64 i = 0; i < 4; ++i)
        buf[12 + i] = ciaddr.octets[i];
    for (u64 i = 0; i < 6; ++i)
        buf[28 + i] = mac.octets[i];
    // Magic cookie.
    u8* cookie = buf + 236;
    cookie[0] = 0x63;
    cookie[1] = 0x82;
    cookie[2] = 0x53;
    cookie[3] = 0x63;
    // Options.
    u64 o = 240;
    auto put = [&](u8 code, u8 len, const u8* val)
    {
        buf[o++] = code;
        buf[o++] = len;
        for (u8 i = 0; i < len; ++i)
            buf[o++] = val[i];
    };
    const u8 msg_arr[1] = {msg_type};
    put(kDhcpOptMsgType, 1, msg_arr);
    if (include_requested_ip)
    {
        put(kDhcpOptRequestedIp, 4, requested_ip.octets);
        put(kDhcpOptServerId, 4, server_id.octets);
    }
    const u8 plist[4] = {kDhcpOptSubnetMask, kDhcpOptRouter, kDhcpOptDns, kDhcpOptLeaseTime};
    put(kDhcpOptParamList, 4, plist);
    buf[o++] = kDhcpOptEnd;
}

constexpr u64 kDhcpHz = ::duetos::arch::kTickFrequencyHz;
constexpr u64 kDhcpNever = ~u64(0);

// The clock of every DHCP deadline. TickCount() stands still in S3; the server
// goes on counting, so the time asleep belongs to the lease.
u64 DhcpNowTicks()
{
    return NowTicks() + ::duetos::time::BoottimeOffsetNs() / (1000000000ull / kDhcpHz);
}

constexpr u32 kDhcpEndlessLease = 0xFFFFFFFFu;
// A REQUEST nobody answers this often (28 s): the server that made the offer is
// gone or never was one. Start over, so that another server gets a chance.
constexpr u32 kDhcpRequestSends = 3;
// A user who asks again gets a new transaction once the old one is this old.
constexpr u64 kDhcpRestartAfter = 2 * kDhcpHz;
constexpr u64 kDhcpRenewMinWait = 60 * kDhcpHz; // RFC 2131 4.4.5

struct DhcpTxSnapshot
{
    NetInterfaceBinding binding;
    u64 transaction;
    u32 xid;
    Ipv4Address offered_ip;
    Ipv4Address server_ip;
    MacAddress server_mac;
    DhcpState::Stage stage;
    u32 sends;
};

DhcpTxSnapshot DhcpSnapshotLocked(const DhcpState& state)
{
    return DhcpTxSnapshot{.binding = NetInterfaceBinding{state.iface_index, state.binding_generation},
                          .transaction = state.transaction,
                          .xid = state.xid,
                          .offered_ip = state.offered_ip,
                          .server_ip = state.server_ip,
                          .server_mac = state.server_mac,
                          .stage = state.stage,
                          .sends = state.sends};
}

// RFC 2131 4.1: wait 4, 8, 16, 32, then 64 seconds, each moved by a random
// amount of up to one second either way. `sends` counts from 1.
u64 DhcpResendDelay(u32 sends, u64 random)
{
    const u32 step = sends < 5 ? sends : 5;
    return ((u64{2} << step) - 1) * kDhcpHz + random % (2 * kDhcpHz + 1);
}

// RFC 2131 4.4.5: half of the time that is left, but not less than a minute.
u64 DhcpRenewWait(u64 now, u64 deadline)
{
    const u64 left = deadline > now ? deadline - now : 0;
    const u64 wait = left / 2 > kDhcpRenewMinWait ? left / 2 : kDhcpRenewMinWait;
    return wait < left ? now + wait : deadline;
}

// Forget the exchange, but not when the address on the interface runs out.
void DhcpClearLocked(DhcpState& state, u32 iface_index, u64 generation)
{
    const bool same_binding = state.binding_generation == generation;
    const u64 expiry_tick = same_binding ? state.expiry_tick : 0;
    const u64 lease_transaction = same_binding ? state.lease_transaction : 0;
    state = {};
    state.iface_index = iface_index;
    state.binding_generation = generation;
    state.expiry_tick = expiry_tick;
    state.lease_transaction = lease_transaction;
}

// Give the state a new transaction number and xid, so that answers to older
// messages no longer fit.
void DhcpNewTransactionLocked(DhcpState& state, u64 random)
{
    u32 xid = static_cast<u32>(random);
    if (xid == 0)
        xid = 1;
    u32& next_xid = g_dhcp_next_xid[state.iface_index];
    if (xid == next_xid)
        xid = (xid == 0xFFFFFFFFu) ? 1u : (xid + 1u);
    next_xid = xid;
    u64& next_transaction = g_dhcp_next_transaction[state.iface_index];
    ++next_transaction;
    if (next_transaction == 0)
        ++next_transaction;
    state.transaction = next_transaction;
    state.xid = next_xid;
    state.sends = 0;
}

// Look for a server from scratch. The DISCOVER is due at once.
void DhcpDiscoverLocked(DhcpState& state, u32 iface_index, u64 generation, u64 now, u64 random)
{
    DhcpClearLocked(state, iface_index, generation);
    DhcpNewTransactionLocked(state, random);
    state.stage = DhcpState::Stage::Discovering;
    state.started_tick = now;
    state.next_action_tick = now;
}

// Record that the message for the current stage goes out now.
void DhcpNoteSendLocked(DhcpState& state, u64 now, u64 random)
{
    ++state.sends;
    state.last_tx_tick = now;
    if (state.stage == DhcpState::Stage::Renewing)
        state.next_action_tick = DhcpRenewWait(now, state.rebind_tick);
    else if (state.stage == DhcpState::Stage::Rebinding)
        state.next_action_tick = DhcpRenewWait(now, state.expiry_tick);
    else
        state.next_action_tick = now + DhcpResendDelay(state.sends, random);
}

// Take a leased address off the interface. Not when something else configured
// it in the meantime: a newer lease counts as that, even with the same address.
void DhcpDropAddress(u32 iface_index, u64 generation, u64 lease_transaction, const char* why)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_interface_lock);
    Interface& ifc = g_interfaces[iface_index];
    const bool ours = ifc.bound && InterfaceGenerationRead(iface_index) == generation &&
                      ifc.ipv4_source == Ipv4ConfigSource::Dhcp && ifc.dhcp_transaction == lease_transaction;
    if (ours)
    {
        ifc.ip = {};
        ifc.ipv4_source = Ipv4ConfigSource::None;
        ifc.prefix_length = 0;
        ifc.gateway = {};
        ifc.dns = {};
    }
    sync::SpinLockRelease(g_interface_lock, flags);
    if (!ours)
        return;
    NetDnsCacheFlush(); // the next address can come from another network
    core::LogWithValue(core::LogLevel::Warn, "net/dhcp", why, iface_index);
}

bool DhcpSendDiscover(const DhcpTxSnapshot& state)
{
    const InterfaceOperationGuard interface_guard(state.binding.iface_index, state.binding.generation);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    u8 payload[kDhcpFrameBytes];
    DhcpBuildPayload(payload, sizeof(payload), kDhcpMsgDiscover, state.xid, operation.mac, false, {}, {}, {});
    const MacAddress bcast_mac{{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};
    const Ipv4Address bcast_ip{{0xFF, 0xFF, 0xFF, 0xFF}};
    const Ipv4Address any_ip{{0, 0, 0, 0}};
    const bool sent = NetUdpSendOuter(state.binding.iface_index, bcast_mac, bcast_ip, /*dst_port=*/67, any_ip,
                                      /*src_port=*/68, payload, sizeof(payload));
    // A port without a cable asks once a minute for as long as the system runs.
    if (sent && state.sends <= 5)
        arch::SerialWrite("[dhcp] DISCOVER sent\n");
    return sent;
}

bool DhcpSendRequest(const DhcpTxSnapshot& state)
{
    const InterfaceOperationGuard interface_guard(state.binding.iface_index, state.binding.generation);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    u8 payload[kDhcpFrameBytes];
    // RFC 2131 4.3.2: a renewal carries our address in ciaddr and must not
    // carry options 50 and 54.
    const bool to_server = state.stage == DhcpState::Stage::Renewing;
    const bool extends = to_server || state.stage == DhcpState::Stage::Rebinding;
    const Ipv4Address our_ip = extends ? state.offered_ip : Ipv4Address{};
    DhcpBuildPayload(payload, sizeof(payload), kDhcpMsgRequest, state.xid, operation.mac, !extends, state.offered_ip,
                     state.server_ip, our_ip);
    const MacAddress bcast_mac{{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};
    const Ipv4Address bcast_ip{{0xFF, 0xFF, 0xFF, 0xFF}};
    const bool mac_known = IsValidArpMac(state.server_mac);
    const bool sent = NetUdpSendOuter(state.binding.iface_index, to_server && mac_known ? state.server_mac : bcast_mac,
                                      to_server ? state.server_ip : bcast_ip, /*dst_port=*/67, our_ip,
                                      /*src_port=*/68, payload, sizeof(payload));
    if (sent)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[dhcp] REQUEST sent for ");
        for (u64 i = 0; i < 4; ++i)
        {
            if (i != 0)
                arch::SerialWrite(".");
            arch::SerialWriteHex(state.offered_ip.octets[i]);
        }
        arch::SerialWrite("\n");
    }
    return sent;
}

} // namespace

void DhcpOnUdp(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len)
{
    // Relay agents may source the UDP datagram from an address other than the
    // selected server; DHCP option 54 is the canonical server identity below.
    (void)src_ip;
    if (iface_index >= kMaxInterfaces)
        return;
    // DHCP server replies are 67 -> 68. The UDP demux is shared by all
    // interfaces, so accepting an arbitrary source/destination port would let
    // unrelated traffic drive the client state machine.
    if (src_port != 67 || dst_port != 68)
        return;
    if (payload == nullptr || len < kDhcpFrameBytes)
        return;

    DhcpState snapshot{};
    sync::IrqFlags state_flags = sync::SpinLockAcquire(g_dhcp_lock);
    snapshot = g_dhcp[iface_index];
    sync::SpinLockRelease(g_dhcp_lock, state_flags);
    const bool extends = snapshot.stage == DhcpState::Stage::Renewing || snapshot.stage == DhcpState::Stage::Rebinding;
    if (snapshot.stage != DhcpState::Stage::Discovering && snapshot.stage != DhcpState::Stage::Requesting && !extends)
        return;
    const InterfaceOperationGuard interface_guard(iface_index, snapshot.binding_generation);
    if (!interface_guard)
        return;
    const InterfaceOperation& operation = interface_guard.operation();

    const auto* buf = static_cast<const u8*>(payload);
    if (buf[0] != kDhcpOpReply || buf[1] != 1 /* Ethernet */ || buf[2] != 6 /* MAC bytes */)
        return;
    for (u32 i = 0; i < 6; ++i)
        if (buf[28 + i] != operation.mac.octets[i])
            return;
    // Check xid matches this interface's in-flight transaction.
    const u32 xid = (u32(buf[4]) << 24) | (u32(buf[5]) << 16) | (u32(buf[6]) << 8) | u32(buf[7]);
    if (xid != snapshot.xid)
        return;
    // Magic cookie at offset 236.
    if (buf[236] != 0x63 || buf[237] != 0x82 || buf[238] != 0x53 || buf[239] != 0x63)
        return;
    const u8* opts = buf + 240;
    const u64 opts_len = len - 240;
    const u8* v = nullptr;
    u8 vl = 0;
    if (!DhcpFindOption(opts, opts_len, kDhcpOptMsgType, &v, &vl) || vl != 1)
        return;
    const u8 msg = v[0];

    if (!DhcpFindOption(opts, opts_len, kDhcpOptServerId, &v, &vl) || vl != 4)
        return;
    Ipv4Address server_id = {};
    for (u64 i = 0; i < 4; ++i)
        server_id.octets[i] = v[i];
    if (!IsValidArpIp(server_id))
        return;

    // A refusal has no yiaddr. It counts from the server we asked, and while
    // rebinding, which asks everybody, from any.
    if (msg == kDhcpMsgNak)
    {
        if (snapshot.stage == DhcpState::Stage::Discovering ||
            (snapshot.stage != DhcpState::Stage::Rebinding && !IpEq(server_id, snapshot.server_ip)))
            return;
        const u64 random = ::duetos::core::RandomU64();
        state_flags = sync::SpinLockAcquire(g_dhcp_lock);
        DhcpState& refused = g_dhcp[iface_index];
        const bool current_exchange = refused.transaction == snapshot.transaction &&
                                      refused.binding_generation == snapshot.binding_generation &&
                                      refused.stage == snapshot.stage;
        if (current_exchange)
        {
            // DhcpTick sends the DISCOVER: a server that refuses everything
            // must not get us to answer at wire speed.
            if (extends)
                refused.expiry_tick = 0;
            DhcpDiscoverLocked(refused, iface_index, snapshot.binding_generation, DhcpNowTicks(), random);
        }
        sync::SpinLockRelease(g_dhcp_lock, state_flags);
        if (current_exchange && extends)
            DhcpDropAddress(iface_index, snapshot.binding_generation, snapshot.lease_transaction,
                            "server took the lease back; address dropped, iface");
        return;
    }

    // yiaddr = your (client) IP, bytes 16..19 of BOOTP header.
    Ipv4Address yiaddr = {};
    for (u64 i = 0; i < 4; ++i)
        yiaddr.octets[i] = buf[16 + i];
    if (!IsValidArpIp(yiaddr))
        return;

    if (msg == kDhcpMsgOffer && snapshot.stage == DhcpState::Stage::Discovering)
    {
        const u64 random = ::duetos::core::RandomU64();
        state_flags = sync::SpinLockAcquire(g_dhcp_lock);
        DhcpState& current = g_dhcp[iface_index];
        if (current.transaction != snapshot.transaction || current.binding_generation != snapshot.binding_generation ||
            current.xid != snapshot.xid || current.stage != DhcpState::Stage::Discovering)
        {
            sync::SpinLockRelease(g_dhcp_lock, state_flags);
            return;
        }
        current.offered_ip = yiaddr;
        current.server_ip = server_id;
        current.stage = DhcpState::Stage::Requesting;
        current.sends = 0;
        DhcpNoteSendLocked(current, DhcpNowTicks(), random);
        const DhcpTxSnapshot request = DhcpSnapshotLocked(current);
        sync::SpinLockRelease(g_dhcp_lock, state_flags);

        (void)DhcpSendRequest(request); // DhcpTick repeats it
        return;
    }
    if (msg == kDhcpMsgAck && (snapshot.stage == DhcpState::Stage::Requesting || extends))
    {
        // The ACK must name the address we asked for and come from the server
        // we asked: the one of the OFFER, or the one that gave us the lease.
        // Rebinding asks every server.
        if ((snapshot.stage != DhcpState::Stage::Rebinding && !IpEq(server_id, snapshot.server_ip)) ||
            !IpEq(yiaddr, snapshot.offered_ip))
            return;
        DhcpLease lease{};
        lease.valid = true;
        lease.ip = yiaddr;
        lease.server = server_id;
        if (DhcpFindOption(opts, opts_len, kDhcpOptSubnetMask, &v, &vl))
        {
            if (vl != 4)
                return;
            const Ipv4Address mask{{v[0], v[1], v[2], v[3]}};
            // Wider than /8 would claim much of the internet as neighbours.
            if (!Ipv4PrefixLengthFromMask(mask, &lease.prefix_length) || lease.prefix_length < 8)
                return;
        }
        if (DhcpFindOption(opts, opts_len, kDhcpOptRouter, &v, &vl))
        {
            if (vl < 4 || (vl % 4) != 0)
                return;
            const Ipv4Address router{{v[0], v[1], v[2], v[3]}};
            if (!IsValidArpIp(router))
                return;
            lease.router = router;
        }
        if (DhcpFindOption(opts, opts_len, kDhcpOptDns, &v, &vl))
        {
            if (vl < 4 || (vl % 4) != 0)
                return;
            const Ipv4Address dns{{v[0], v[1], v[2], v[3]}};
            if (!IsValidArpIp(dns))
                return;
            lease.dns = dns;
        }
        if (DhcpFindOption(opts, opts_len, kDhcpOptLeaseTime, &v, &vl))
        {
            if (vl != 4)
                return;
            lease.lease_secs = (u32(v[0]) << 24) | (u32(v[1]) << 16) | (u32(v[2]) << 8) | u32(v[3]);
            if (lease.lease_secs == 0)
                return;
        }
        const bool endless = lease.lease_secs == 0 || lease.lease_secs == kDhcpEndlessLease;
        // RFC 2131 4.4.5 defaults, unless the server sent sensible times. They
        // count from the REQUEST, so ours never end after the server's.
        u64 renew_ticks = u64{lease.lease_secs} * kDhcpHz / 2;
        u64 rebind_ticks = u64{lease.lease_secs} * kDhcpHz * 7 / 8;
        const auto time_option = [&](u8 code, u64 otherwise)
        {
            const u8* o = nullptr;
            u8 o_len = 0;
            if (!DhcpFindOption(opts, opts_len, code, &o, &o_len) || o_len != 4)
                return otherwise;
            return u64{(u32(o[0]) << 24) | (u32(o[1]) << 16) | (u32(o[2]) << 8) | u32(o[3])} * kDhcpHz;
        };
        const u64 t1 = time_option(kDhcpOptRenewalTime, renew_ticks);
        const u64 t2 = time_option(kDhcpOptRebindingTime, rebind_ticks);
        if (t1 != 0 && t1 < t2 && t2 < u64{lease.lease_secs} * kDhcpHz)
        {
            renew_ticks = t1;
            rebind_ticks = t2;
        }

        state_flags = sync::SpinLockAcquire(g_dhcp_lock);
        DhcpState& current = g_dhcp[iface_index];
        if (current.transaction != snapshot.transaction || current.binding_generation != snapshot.binding_generation ||
            current.xid != snapshot.xid || current.stage != snapshot.stage ||
            !IpEq(current.server_ip, snapshot.server_ip) || !IpEq(current.offered_ip, snapshot.offered_ip))
        {
            sync::SpinLockRelease(g_dhcp_lock, state_flags);
            return;
        }
        current.stage = DhcpState::Stage::CommittingAck;
        sync::SpinLockRelease(g_dhcp_lock, state_flags);

        // Rebind the interface's IP so subsequent outbound traffic
        // uses the leased address.
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_interface_lock);
        Interface& ifc = g_interfaces[iface_index];
        const bool rebound = ifc.bound && InterfaceGenerationRead(iface_index) == snapshot.binding_generation &&
                             interface_lifetime::IsOpen(ifc.operations) && ifc.ipv4_source != Ipv4ConfigSource::Static;
        // The lease in use goes on with the same address, router and DNS server.
        // A changed subnet mask alone still counts as the same network.
        const bool same_network = extends && ifc.ipv4_source == Ipv4ConfigSource::Dhcp && IpEq(ifc.ip, yiaddr) &&
                                  IpEq(ifc.gateway, lease.router) && IpEq(ifc.dns, lease.dns);
        if (rebound)
        {
            ifc.ip = yiaddr;
            ifc.ipv4_source = Ipv4ConfigSource::Dhcp;
            ifc.dhcp_transaction = snapshot.transaction;
            ifc.prefix_length = lease.prefix_length;
            ifc.gateway = lease.router;
            ifc.dns = lease.dns;
        }
        sync::SpinLockRelease(g_interface_lock, flags);

        state_flags = sync::SpinLockAcquire(g_dhcp_lock);
        DhcpState& committed = g_dhcp[iface_index];
        if (committed.transaction == snapshot.transaction &&
            committed.binding_generation == snapshot.binding_generation &&
            committed.stage == DhcpState::Stage::CommittingAck)
        {
            if (rebound)
            {
                const u64 start = committed.last_tx_tick;
                committed.stage = DhcpState::Stage::Acked;
                committed.lease = lease;
                committed.server_ip = server_id;
                committed.acked_xid = snapshot.xid;
                committed.arp_seed_pending = true;
                committed.next_action_tick = endless ? kDhcpNever : start + renew_ticks;
                committed.rebind_tick = endless ? kDhcpNever : start + rebind_ticks;
                committed.expiry_tick = endless ? 0 : start + u64{lease.lease_secs} * kDhcpHz;
                committed.lease_transaction = snapshot.transaction;
            }
            else
            {
                committed = {};
                committed.iface_index = iface_index;
            }
        }
        sync::SpinLockRelease(g_dhcp_lock, state_flags);
        if (!rebound)
            return;
        // A new lease can mean another network behind the same addresses. A
        // renewed one does not, and comes at every half of the lease time.
        if (!same_network)
            NetDnsCacheFlush();

        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[dhcp] ACK bound ip=");
            for (u64 i = 0; i < 4; ++i)
            {
                if (i != 0)
                    arch::SerialWrite(".");
                arch::SerialWriteHex(yiaddr.octets[i]);
            }
            arch::SerialWrite(" router=");
            for (u64 i = 0; i < 4; ++i)
            {
                if (i != 0)
                    arch::SerialWrite(".");
                arch::SerialWriteHex(lease.router.octets[i]);
            }
            arch::SerialWrite(" lease_secs=");
            arch::SerialWriteHex(lease.lease_secs);
            arch::SerialWrite("\n");
        }
    }
}

bool DhcpStart(u32 iface_index)
{
    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    if (operation.ipv4_source == Ipv4ConfigSource::Static)
        return true;

    const u64 random = ::duetos::core::RandomU64();
    const u64 jitter = ::duetos::core::RandomU64();
    const u64 now = DhcpNowTicks();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dhcp_lock);
    DhcpState& state = g_dhcp[iface_index];
    const bool asking = state.stage == DhcpState::Stage::Discovering || state.stage == DhcpState::Stage::Requesting;
    if (state.stage == DhcpState::Stage::CommittingAck || (asking && now - state.started_tick < kDhcpRestartAfter))
    {
        sync::SpinLockRelease(g_dhcp_lock, flags);
        return false;
    }
    DhcpDiscoverLocked(state, iface_index, operation.generation, now, random);
    DhcpNoteSendLocked(state, now, jitter);
    const DhcpTxSnapshot snapshot = DhcpSnapshotLocked(state);
    sync::SpinLockRelease(g_dhcp_lock, flags);

    if (!NetUdpBindRx(/*local_port=*/68, DhcpOnUdp))
    {
        const sync::IrqFlags rollback_flags = sync::SpinLockAcquire(g_dhcp_lock);
        DhcpState& failed = g_dhcp[iface_index];
        if (failed.transaction == snapshot.transaction && failed.binding_generation == snapshot.binding.generation)
            DhcpClearLocked(failed, iface_index, snapshot.binding.generation);
        sync::SpinLockRelease(g_dhcp_lock, rollback_flags);
        return false;
    }
    (void)DhcpSendDiscover(snapshot); // DhcpTick repeats it
    return true;
}

namespace
{

void DhcpTickInterface(u32 iface_index, u64 now)
{
    using Stage = DhcpState::Stage;
    const auto expired = [now](const DhcpState& state) { return state.expiry_tick != 0 && now >= state.expiry_tick; };
    const auto due = [now](const DhcpState& state)
    { return state.stage != Stage::Idle && now >= state.next_action_tick; };

    sync::IrqFlags flags = sync::SpinLockAcquire(g_dhcp_lock);
    const DhcpState seen = g_dhcp[iface_index];
    sync::SpinLockRelease(g_dhcp_lock, flags);
    if (!expired(seen) && !due(seen))
        return;
    const u64 random = ::duetos::core::RandomU64();
    const u64 jitter = ::duetos::core::RandomU64();

    flags = sync::SpinLockAcquire(g_dhcp_lock);
    DhcpState& state = g_dhcp[iface_index];
    if (state.stage == Stage::CommittingAck || state.binding_generation != seen.binding_generation)
    {
        sync::SpinLockRelease(g_dhcp_lock, flags);
        return;
    }
    const bool drop = expired(state);
    const u64 expired_lease = state.lease_transaction;
    if (drop)
        state.expiry_tick = 0;
    const bool asking = state.stage == Stage::Discovering || state.stage == Stage::Requesting;
    if ((drop && !asking) || (state.stage == Stage::Requesting && due(state) && state.sends >= kDhcpRequestSends))
        DhcpDiscoverLocked(state, iface_index, seen.binding_generation, now, random);

    const bool send = due(state);
    if (send)
    {
        if (state.stage == Stage::Acked)
        {
            state.stage = Stage::Renewing;
            state.offered_ip = state.lease.ip;
            DhcpNewTransactionLocked(state, random);
        }
        if (state.stage == Stage::Renewing && now >= state.rebind_tick)
            state.stage = Stage::Rebinding;
        DhcpNoteSendLocked(state, now, jitter);
    }
    const DhcpTxSnapshot snapshot = DhcpSnapshotLocked(state);
    sync::SpinLockRelease(g_dhcp_lock, flags);

    if (drop)
        DhcpDropAddress(iface_index, seen.binding_generation, expired_lease, "lease ran out; address dropped, iface");
    if (send)
        (void)(snapshot.stage == Stage::Discovering ? DhcpSendDiscover(snapshot) : DhcpSendRequest(snapshot));
}

} // namespace

void DhcpTick()
{
    const u64 now = DhcpNowTicks();
    for (u32 i = 0; i < kMaxInterfaces; ++i)
        DhcpTickInterface(i, now);
}

DhcpLease DhcpLeaseRead(u32 iface_index)
{
    if (iface_index >= kMaxInterfaces)
        return DhcpLease{};

    sync::IrqFlags flags = sync::SpinLockAcquire(g_dhcp_lock);
    const DhcpState snapshot = g_dhcp[iface_index];
    sync::SpinLockRelease(g_dhcp_lock, flags);
    if (!snapshot.lease.valid)
        return DhcpLease{};
    const InterfaceOperationGuard interface_guard(iface_index, snapshot.binding_generation);
    if (!interface_guard)
        return DhcpLease{};

    flags = sync::SpinLockAcquire(g_dhcp_lock);
    const DhcpState& current = g_dhcp[iface_index];
    // A renewal may have started meanwhile; the lease is still the same.
    const bool unchanged = current.binding_generation == snapshot.binding_generation && current.lease.valid;
    const DhcpLease lease = unchanged ? current.lease : DhcpLease{};
    sync::SpinLockRelease(g_dhcp_lock, flags);
    return lease;
}

DhcpLease DhcpLeaseRead()
{
    // Active-lease scan: lowest iface index with a valid lease wins,
    // so the wired NIC (iface 0) is preferred over loopback/wireless
    // test interfaces when both are up.
    for (u32 i = 0; i < kMaxInterfaces; ++i)
    {
        const DhcpLease lease = DhcpLeaseRead(i);
        if (lease.valid)
            return lease;
    }
    return DhcpLease{};
}

// ---------------------------------------------------------------
// ICMP echo-request (ping) sender + wait-state accessors.
// ---------------------------------------------------------------

bool NetIcmpSendEcho(u32 iface_index, Ipv4Address dst_ip, u16 id, u16 seq)
{
    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    MacAddress dst_mac{};
    if (!ResolveL2Destination(operation, dst_ip, dst_mac))
        return false;

    // Build ethernet + IPv4 + ICMP echo request (14 + 20 + 8 + 32).
    constexpr u32 kPayloadBytes = 32;
    u8 frame[14 + 20 + 8 + kPayloadBytes];
    // Ethernet.
    for (u64 i = 0; i < 6; ++i)
        frame[i] = dst_mac.octets[i];
    for (u64 i = 0; i < 6; ++i)
        frame[6 + i] = operation.mac.octets[i];
    frame[12] = 0x08;
    frame[13] = 0x00;
    // IPv4.
    u8* ip = frame + 14;
    ip[0] = 0x45;
    ip[1] = 0x00;
    const u16 total_len = u16(20 + 8 + kPayloadBytes);
    ip[2] = u8(total_len >> 8);
    ip[3] = u8(total_len & 0xFF);
    ip[4] = 0x00;
    ip[5] = 0x01;
    ip[6] = 0x00;
    ip[7] = 0x00;
    ip[8] = 64;
    ip[9] = kIpProtoIcmp;
    ip[10] = 0;
    ip[11] = 0;
    for (u64 i = 0; i < 4; ++i)
        ip[12 + i] = operation.ip.octets[i];
    for (u64 i = 0; i < 4; ++i)
        ip[16 + i] = dst_ip.octets[i];
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ip_ck >> 8);
    ip[11] = u8(ip_ck & 0xFF);
    // ICMP.
    u8* icmp = ip + 20;
    icmp[0] = 0x08; // echo request
    icmp[1] = 0x00; // code
    icmp[2] = 0;    // checksum placeholder
    icmp[3] = 0;
    icmp[4] = u8(id >> 8);
    icmp[5] = u8(id & 0xFF);
    icmp[6] = u8(seq >> 8);
    icmp[7] = u8(seq & 0xFF);
    for (u32 i = 0; i < kPayloadBytes; ++i)
        icmp[8 + i] = 0xA5;
    const u16 icmp_ck = Ipv4HeaderChecksum(icmp, 8 + kPayloadBytes);
    icmp[2] = u8(icmp_ck >> 8);
    icmp[3] = u8(icmp_ck & 0xFF);

    sync::IrqFlags ping_flags = sync::SpinLockAcquire(g_icmp_lock);
    if (g_ping_pending && g_ping_id == id && g_ping_seq == seq)
    {
        g_ping_iface_index = iface_index;
        g_ping_binding_generation = operation.generation;
    }
    sync::SpinLockRelease(g_icmp_lock, ping_flags);
    if (NetStackIpv4EgressClaim(ip, u64(total_len)))
    {
        IcmpStatIncrement(&IcmpStats::echo_requests_tx);
        return true;
    }
    if (!IfaceTx(iface_index, frame, sizeof(frame)))
    {
        IcmpStatIncrement(&IcmpStats::tx_failures);
        return false;
    }
    IcmpStatIncrement(&IcmpStats::echo_requests_tx);
    return true;
}

void NetPingArm(u16 id, u16 seq)
{
    const u64 send_ticks = NowTicks();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_icmp_lock);
    g_ping_pending = true;
    g_ping_replied = false;
    g_ping_id = id;
    g_ping_seq = seq;
    g_ping_send_ticks = send_ticks;
    g_ping_reply_ticks = 0;
    g_ping_reply_ip = {};
    g_ping_iface_index = kInvalidNetInterfaceIndex;
    g_ping_binding_generation = 0;
    sync::SpinLockRelease(g_icmp_lock, flags);
}

PingResult NetPingRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_icmp_lock);
    PingResult r = {};
    r.replied = g_ping_replied;
    r.rtt_ticks = g_ping_replied ? (g_ping_reply_ticks - g_ping_send_ticks) : 0;
    r.from = g_ping_reply_ip;
    sync::SpinLockRelease(g_icmp_lock, flags);
    return r;
}

// ---------------------------------------------------------------
// DNS client: A records, kDnsSlots queries at once, answers cached.
// ---------------------------------------------------------------

namespace
{

constexpr u32 kDnsSlots = 8;
// Lookups one process may wait for. At the limit a new name costs the process its own oldest lookup.
constexpr u32 kDnsSlotsPerOwner = 4;
// Slots that processes may keep busy together. The rest is always there for the kernel's own lookups (certificate
// revocation among them), so no number of processes can hold those up.
constexpr u32 kDnsSlotsForProcesses = kDnsSlots - 2;
constexpr u32 kDnsWaitersMax = 8;                           // the last place is the kernel's
constexpr u64 kDnsResendTicks = kDnsTicksPerSecond;         // a repeated request sends a lost packet again after this
constexpr u64 kDnsQueryLifeTicks = 10 * kDnsTicksPerSecond; // for a caller that forgot NetDnsQueryCancel

enum class DnsPhase : u8
{
    Free = 0,
    Starting,   // claimed by one NetDnsQueryA that is binding its port
    Pending,    // on the wire
    Answered,   // result_ip is valid
    NoSuchName, // the resolver said so
    Failed,     // the resolver said that it cannot answer
};

// One principal waiting for a query. All its receipts for that query are the same, so they are counted: a thread that
// gives up must not end the wait of another thread.
struct DnsWaiter
{
    u64 transaction;
    u64 owner;
    u32 receipts;
};

// One query. ML-03: a reply is only accepted when it arrives from the resolver we queried, from UDP source port 53
// (5353 for mDNS), addressed to the random ephemeral port bound for this query, with its random transaction id and
// the exact question. A blind off-path spoofer has to guess id (16 bits) and port (~14 bits) together, and identical
// questions share one query, so asking repeatedly does not give more ids to hit (RFC 5452 5).
struct DnsSlot
{
    DnsPhase phase;
    // RFC 6762 5.1 one-shot: sent to 224.0.0.251:5353, answered from any on-link host's port 5353.
    bool mdns;
    u16 xid;
    u16 src_port; // 0 = no port bound
    u32 waiter_count;
    u32 query_name_len;
    u64 query;   // identity of this use of the slot; a later one is larger
    u64 decided; // place in the order of decided queries; 0 = not decided
    u64 started;
    u64 last_sent;
    u64 cache_epoch; // g_dns_cache_epoch when the query started; an older one must not fill the cache
    NetInterfaceBinding binding;
    Ipv4Address resolver_ip;
    Ipv4Address result_ip;
    UdpBindingReceipt udp_binding;
    DnsWaiter waiters[kDnsWaitersMax]; // oldest first
    u8 query_name[kDnsWireNameMax];    // lower case
};

// g_dns_lock protects everything below. UDP binding changes, ARP resolution, parsing, TX, and interface generation
// checks run unlocked.
constinit sync::SpinLock g_dns_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit DnsSlot g_dns_slots[kDnsSlots] = {};
constinit u64 g_dns_next_transaction = 0;
constinit DnsCache g_dns_cache = {};
constinit u64 g_dns_cache_epoch = 0;
// Bumped with every decided or abandoned query, before the wake (NetDnsResultWait).
constinit u64 g_dns_event_seq = 0;
constinit sched::WaitQueue g_dns_wait = {};

u64 DnsNextTransactionLocked()
{
    ++g_dns_next_transaction;
    if (g_dns_next_transaction == 0)
        ++g_dns_next_transaction;
    return g_dns_next_transaction;
}

// Call without g_dns_lock, after a change that can end somebody's wait.
void DnsSignal()
{
    __atomic_fetch_add(&g_dns_event_seq, 1, __ATOMIC_RELEASE);
    sched::WaitQueueWakeAll(&g_dns_wait);
}

bool DnsPhaseActive(DnsPhase phase)
{
    return phase == DnsPhase::Starting || phase == DnsPhase::Pending;
}

// The slot whose waiter list holds `transaction`, or nullptr.
DnsSlot* DnsFindTransactionLocked(u64 transaction, DnsWaiter* out_waiter)
{
    for (DnsSlot& slot : g_dns_slots)
    {
        if (slot.phase == DnsPhase::Free)
            continue;
        for (u32 i = 0; i < slot.waiter_count; ++i)
        {
            if (slot.waiters[i].transaction == transaction)
            {
                *out_waiter = slot.waiters[i];
                return &slot;
            }
        }
    }
    return nullptr;
}

// Processes other than `except` that wait in `slot`.
u32 DnsOtherProcessesLocked(const DnsSlot& slot, u64 except)
{
    u32 count = 0;
    for (u32 i = 0; i < slot.waiter_count; ++i)
        if (slot.waiters[i].owner != kDnsOwnerKernel && slot.waiters[i].owner != except)
            ++count;
    return count;
}

// Undecided queries that a process waits for.
u32 DnsProcessSlotsLocked()
{
    u32 count = 0;
    for (const DnsSlot& slot : g_dns_slots)
        if (DnsPhaseActive(slot.phase) && DnsOtherProcessesLocked(slot, kDnsOwnerKernel) != 0)
            ++count;
    return count;
}

// Take `owner` into the waiter list; the same owner always gets the same transaction. 0 = no place for another process.
u64 DnsJoinLocked(DnsSlot& slot, u64 owner)
{
    for (u32 i = 0; i < slot.waiter_count; ++i)
    {
        if (slot.waiters[i].owner == owner)
        {
            ++slot.waiters[i].receipts;
            return slot.waiters[i].transaction;
        }
    }
    if (owner != kDnsOwnerKernel)
    {
        const u32 processes = DnsOtherProcessesLocked(slot, kDnsOwnerKernel);
        // Joining a query that only the kernel waits for takes one of the processes' slots.
        if (processes == kDnsWaitersMax - 1 || (processes == 0 && DnsProcessSlotsLocked() >= kDnsSlotsForProcesses))
            return 0;
    }
    const DnsWaiter waiter{DnsNextTransactionLocked(), owner, 1};
    slot.waiters[slot.waiter_count++] = waiter;
    return waiter.transaction;
}

// `owner` stops waiting in `slot`; all its receipts read superseded from now on.
void DnsLeaveLocked(DnsSlot& slot, u64 owner)
{
    u32 kept = 0;
    for (u32 i = 0; i < slot.waiter_count; ++i)
        if (slot.waiters[i].owner != owner)
            slot.waiters[kept++] = slot.waiters[i];
    slot.waiter_count = kept;
}

// Pick the slot for a new query of `owner`, or nullptr to refuse it. An undecided query is given up only when `owner`
// alone waits for it: whatever one principal asks, the lookups of the others stay. `*out_ended`: an older lookup of
// `owner` ends, so whoever waits for it needs a DnsSignal.
DnsSlot* DnsPickSlotLocked(u64 owner, bool* out_ended)
{
    *out_ended = false;
    DnsSlot* reusable = nullptr; // free, else decided longest ago: its callers had the most time to read it
    DnsSlot* alone = nullptr;    // oldest query on the wire that only `owner` waits for
    DnsSlot* shared = nullptr;   // the same, with others
    u32 own_active = 0;
    for (DnsSlot& slot : g_dns_slots)
    {
        if (!DnsPhaseActive(slot.phase))
        {
            if (reusable == nullptr || slot.decided < reusable->decided)
                reusable = &slot;
            continue;
        }
        bool own = false;
        for (u32 i = 0; i < slot.waiter_count; ++i)
            own = own || slot.waiters[i].owner == owner;
        if (!own)
            continue;
        ++own_active;
        DnsSlot*& oldest = (slot.waiter_count == 1) ? alone : shared;
        if (slot.phase == DnsPhase::Pending && (oldest == nullptr || slot.query < oldest->query))
            oldest = &slot;
    }
    if (owner == kDnsOwnerKernel)
    {
        *out_ended = reusable == nullptr && alone != nullptr;
        return reusable != nullptr ? reusable : alone;
    }

    const bool room = DnsProcessSlotsLocked() < kDnsSlotsForProcesses;
    if (own_active < kDnsSlotsPerOwner)
        return room ? reusable : nullptr;
    if (alone != nullptr)
    {
        *out_ended = true;
        return alone;
    }
    // Leaving a query makes room only if no other process waits for it.
    if (shared == nullptr || reusable == nullptr || (!room && DnsOtherProcessesLocked(*shared, owner) != 0))
        return nullptr;
    DnsLeaveLocked(*shared, owner);
    *out_ended = true;
    return reusable;
}

// A slot gives up its port before the UDP binding goes, which happens without g_dns_lock. Until then the port is taken
// too: a new query would get that same binding and lose it a moment later. Takes g_udp_lock inside g_dns_lock.
bool DnsPortTakenLocked(u16 port, const DnsSlot* except)
{
    for (const DnsSlot& slot : g_dns_slots)
        if (&slot != except && slot.src_port == port)
            return true;
    return UdpBindingExists(port);
}

// Drop queries that are over their time. Before anything counts slots: they must not use up anybody's share.
void DnsExpireLocked(u64 now)
{
    for (DnsSlot& slot : g_dns_slots)
        if (slot.phase == DnsPhase::Pending && now - slot.started >= kDnsQueryLifeTicks)
            slot.phase = DnsPhase::Free;
}

// Collect the ports of queries that no longer need one. The ports cannot be unbound here (that may sleep) nor in
// DnsOnUdp (it would wait for itself), so the next lookup does it. `out` has room for kDnsSlots receipts.
u32 DnsCollectPortsLocked(UdpBindingReceipt* out)
{
    u32 count = 0;
    for (DnsSlot& slot : g_dns_slots)
    {
        if (DnsPhaseActive(slot.phase) || !UdpBindingReceiptIsValid(slot.udp_binding))
            continue;
        out[count++] = slot.udp_binding;
        slot.udp_binding = kInvalidUdpBindingReceipt;
        slot.src_port = 0;
    }
    return count;
}

bool DnsDecodeName(const u8* buf, u64 offset, u64 len, u8* out, u64 out_cap, u64* out_written, u64* out_next_offset)
{
    using ::duetos::net::parsers::duetos_parsers_dns_decode_name;
    if (buf == nullptr || out == nullptr || out_written == nullptr || out_next_offset == nullptr)
        return false;
    usize written = 0;
    usize next_offset = static_cast<usize>(len);
    const bool ok = duetos_parsers_dns_decode_name(buf, static_cast<usize>(offset), static_cast<usize>(len), out,
                                                   static_cast<usize>(out_cap), &written, &next_offset);
    *out_written = static_cast<u64>(written);
    *out_next_offset = static_cast<u64>(next_offset);
    return ok;
}

bool DnsWireNameEqualCi(const u8* a, u64 a_len, const u8* b, u64 b_len)
{
    if (a == nullptr || b == nullptr || a_len != b_len || a_len == 0)
        return false;
    u64 i = 0;
    while (i < a_len)
    {
        const u8 la = a[i];
        const u8 lb = b[i];
        if (la != lb || la > 63)
            return false;
        ++i;
        if (la == 0)
            return i == a_len;
        if (i + la > a_len)
            return false;
        for (u8 k = 0; k < la; ++k)
        {
            u8 ca = a[i + k];
            u8 cb = b[i + k];
            if (ca >= 'A' && ca <= 'Z')
                ca = static_cast<u8>(ca + ('a' - 'A'));
            if (cb >= 'A' && cb <= 'Z')
                cb = static_cast<u8>(cb + ('a' - 'A'));
            if (ca != cb)
                return false;
        }
        i += la;
    }
    return false;
}

void DnsOnUdp(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len)
{
    DnsSlot snapshot{};
    u32 slot_index = kDnsSlots;
    sync::IrqFlags state_flags = sync::SpinLockAcquire(g_dns_lock);
    for (u32 i = 0; i < kDnsSlots; ++i)
    {
        const DnsSlot& slot = g_dns_slots[i];
        if (slot.phase == DnsPhase::Pending && slot.src_port == dst_port && slot.binding.iface_index == iface_index)
        {
            snapshot = slot;
            slot_index = i;
            break;
        }
    }
    sync::SpinLockRelease(g_dns_lock, state_flags);
    if (slot_index == kDnsSlots || snapshot.query_name_len == 0)
        return;
    const InterfaceOperationGuard interface_guard(iface_index, snapshot.binding.generation);
    if (!interface_guard)
        return;
    // ML-03: reject spoofed / off-path replies. Only accept a
    // datagram that came from the resolver we asked, from the DNS
    // service port (53), addressed to the exact random ephemeral
    // port we bound for this query. Combined with the random xid
    // and Question/Answer validation below, an attacker must match
    // all tuple + protocol fields to be heard.
    // An mDNS one-shot is answered by whichever on-link host owns the name, from port 5353; the
    // random query ID, the ephemeral port and the question/owner checks below still apply.
    if (!snapshot.mdns && !IpEq(src_ip, snapshot.resolver_ip))
        return;
    // RFC 6762 11: an mDNS answer whose source is not on the local link is ignored. A routed
    // host must not be able to answer a .local name (unknown prefix: nothing is on-link).
    if (snapshot.mdns && !MdnsSourceOnLink(interface_guard.operation(), src_ip))
        return;
    if (src_port != (snapshot.mdns ? u16(5353) : u16(53)))
        return;
    if (dst_port != snapshot.src_port)
        return;
    if (payload == nullptr || len < 12)
        return;
    const auto* b = static_cast<const u8*>(payload);
    const u16 xid = (u16(b[0]) << 8) | u16(b[1]);
    if (xid != snapshot.xid)
        return;
    // Flags: QR=1 (response), OPCODE=0 (standard query), TC=0 (not truncated),
    // RCODE=0 (no error), 3 (no such name), 2 (SERVFAIL) or 5 (REFUSED).
    const u16 flags = (u16(b[2]) << 8) | u16(b[3]);
    const u16 rcode = u16(flags & 0x000Fu);
    // "I cannot answer": no better one will come from the resolver we asked. One mDNS host of many cannot say so.
    const bool server_failed = !snapshot.mdns && (rcode == 2 || rcode == 5);
    if ((flags & 0x8000u) == 0 || (flags & 0x7800u) != 0 || (flags & 0x0200u) != 0 ||
        (rcode != 0 && rcode != 3 && !server_failed))
        return;
    const u16 qdcount = (u16(b[4]) << 8) | u16(b[5]);
    const u16 ancount = (u16(b[6]) << 8) | u16(b[7]);
    // RFC 5452: require the echoed single question matching our exact query.
    if (qdcount != 1)
        return;
    // "No such name", or a name without an A record. Only the resolver we asked can say so (AA or RA set), not a
    // referral and not one mDNS host of many.
    const bool no_address = !server_failed && (rcode == 3 || ancount == 0);
    if (no_address && (snapshot.mdns || (flags & 0x0480u) == 0))
        return;

    u64 off = 12;
    u8 decoded_name[kDnsWireNameMax];
    u64 decoded_len = 0;
    if (!DnsDecodeName(b, off, len, decoded_name, sizeof(decoded_name), &decoded_len, &off))
        return;
    if (off + 4 > len)
        return;
    const u16 qtype = (u16(b[off]) << 8) | u16(b[off + 1]);
    const u16 qclass = (u16(b[off + 2]) << 8) | u16(b[off + 3]);
    if (qtype != 0x0001u || qclass != 0x0001u ||
        !DnsWireNameEqualCi(decoded_name, decoded_len, snapshot.query_name, snapshot.query_name_len))
        return;
    off += 4;

    // Follow valid CNAME chains safely while matching answer owner names.
    u8 expected_owner[kDnsWireNameMax];
    u64 expected_owner_len = snapshot.query_name_len;
    for (u64 k = 0; k < expected_owner_len; ++k)
        expected_owner[k] = snapshot.query_name[k];
    constexpr u32 kMaxCnameHops = 8;
    u32 cname_hops = 0;
    Ipv4Address addrs[kDnsCacheAddrs] = {};
    u32 addr_count = 0;
    u32 ttl_secs = ~u32(0); // the shortest of the records used

    // Walk answers looking for an IN A record matching the queried name (or
    // a validated CNAME target chain rooted at the queried name).
    const bool has_records = !server_failed && !no_address;
    for (u32 i = 0; has_records && i < ancount && off < len; ++i)
    {
        if (!DnsDecodeName(b, off, len, decoded_name, sizeof(decoded_name), &decoded_len, &off))
            return;
        if (off + 10 > len)
            return;
        const u16 type = (u16(b[off]) << 8) | u16(b[off + 1]);
        u16 rr_class = (u16(b[off + 2]) << 8) | u16(b[off + 3]);
        // RFC 6762 10.2: the top class bit of an mDNS record is the cache-flush flag, not class.
        if (snapshot.mdns)
            rr_class = u16(rr_class & 0x7FFFu);
        const u32 wire_ttl =
            (u32(b[off + 4]) << 24) | (u32(b[off + 5]) << 16) | (u32(b[off + 6]) << 8) | u32(b[off + 7]);
        const u32 rr_ttl = (wire_ttl & 0x80000000u) != 0 ? 0 : wire_ttl; // RFC 2181 8
        const u16 rdlen = (u16(b[off + 8]) << 8) | u16(b[off + 9]);
        const u64 rdata_off = off + 10;
        if (rdlen > len - rdata_off)
            return;
        off = rdata_off + rdlen;

        if (rr_class != 0x0001u || !DnsWireNameEqualCi(decoded_name, decoded_len, expected_owner, expected_owner_len))
            continue;

        if (type == 0x0005u /* CNAME */ && addr_count == 0)
        {
            if (cname_hops >= kMaxCnameHops)
                return;
            u8 cname_target[kDnsWireNameMax];
            u64 cname_len = 0;
            u64 cname_next = 0;
            if (!DnsDecodeName(b, rdata_off, len, cname_target, sizeof(cname_target), &cname_len, &cname_next) ||
                cname_next != rdata_off + rdlen)
                return;
            for (u64 k = 0; k < cname_len; ++k)
                expected_owner[k] = cname_target[k];
            expected_owner_len = cname_len;
            ++cname_hops;
            ttl_secs = (rr_ttl < ttl_secs) ? rr_ttl : ttl_secs;
            continue;
        }
        if (type == 0x0001u /* A */ && rdlen == 4)
        {
            Ipv4Address ip = {};
            for (u64 k = 0; k < 4; ++k)
                ip.octets[k] = b[rdata_off + k];
            // Reject unroutable 0.0.0.0/8, multicast 224.0.0.0/4, and
            // reserved/broadcast 240.0.0.0/4 A records.
            if (ip.octets[0] == 0 || ip.octets[0] >= 224)
                return;
            ttl_secs = (rr_ttl < ttl_secs) ? rr_ttl : ttl_secs;
            addrs[addr_count++] = ip;
            if (addr_count == kDnsCacheAddrs)
                break;
        }
    }
    if (has_records && addr_count == 0)
        return;

    state_flags = sync::SpinLockAcquire(g_dns_lock);
    DnsSlot& current = g_dns_slots[slot_index];
    const bool accepted = current.phase == DnsPhase::Pending && current.query == snapshot.query &&
                          NetInterfaceBindingEqual(current.binding, snapshot.binding) && current.xid == snapshot.xid &&
                          current.src_port == snapshot.src_port && IpEq(current.resolver_ip, snapshot.resolver_ip);
    if (accepted)
    {
        current.phase = server_failed ? DnsPhase::Failed : no_address ? DnsPhase::NoSuchName : DnsPhase::Answered;
        current.decided = DnsNextTransactionLocked();
        current.result_ip = addrs[0];
        // A failure says nothing about the name, so it is not remembered.
        if (!server_failed && !current.mdns && current.cache_epoch == g_dns_cache_epoch)
        {
            const DnsCacheKey key{current.binding, current.resolver_ip, current.query_name, current.query_name_len};
            if (no_address)
                g_dns_cache.InsertNoSuchName(key, NowTicks());
            else
                g_dns_cache.Insert(key, addrs, addr_count, ttl_secs, NowTicks());
        }
    }
    sync::SpinLockRelease(g_dns_lock, state_flags);
    if (accepted)
        DnsSignal();
}

// Encode `name` ("www.example.com") into DNS label format: each
// dot-separated component becomes a length byte followed by the
// component bytes; terminates with a 0 byte. Returns bytes
// written (including the terminator), or 0 on invalid input.
u32 EncodeDnsName(const char* name, u8* out, u32 cap)
{
    if (name == nullptr || out == nullptr || cap < 2 || name[0] == '\0' || name[0] == '.')
        return 0;
    const u32 max_wire = cap < kDnsWireNameMax ? cap : kDnsWireNameMax;
    u32 w = 0;
    u32 label_start = w;
    out[w++] = 0; // placeholder for first length byte
    u32 label_len = 0;
    for (u32 i = 0;; ++i)
    {
        const char c = name[i];
        if (c == '\0')
        {
            if (label_len == 0 || label_len > 63 || w >= max_wire)
                return 0;
            out[label_start] = u8(label_len);
            out[w++] = 0;
            return w;
        }
        if (c == '.')
        {
            if (label_len == 0 || label_len > 63)
                return 0;
            out[label_start] = u8(label_len);
            if (name[i + 1] == '\0')
            {
                // Single trailing FQDN dot: emit the root terminator once.
                if (w >= max_wire)
                    return 0;
                out[w++] = 0;
                return w;
            }
            label_start = w;
            if (w >= max_wire)
                return 0;
            out[w++] = 0; // placeholder
            label_len = 0;
            continue;
        }
        const u8 uc = static_cast<u8>(c);
        if (uc <= 0x20u || uc >= 0x7Fu)
            return 0;
        if (w >= max_wire)
            return 0;
        out[w++] = uc;
        ++label_len;
        if (label_len > 63)
            return 0;
    }
}

constinit DnsRouteFn g_dns_route_hook = nullptr;

// A complete query message: one question, type A, class IN. Returns the length.
u32 DnsBuildQuery(u8* out, u16 xid, bool mdns, const u8* name, u32 name_len)
{
    // Flags: RD=1 (request recursion), everything else 0. An mDNS query sets no flags.
    const u8 header[12] = {u8(xid >> 8), u8(xid & 0xFF), mdns ? u8(0x00) : u8(0x01), 0, 0, 1, 0, 0, 0, 0, 0, 0};
    memcpy(out, header, sizeof(header));
    memcpy(out + 12, name, name_len);
    const u8 tail[4] = {0, 1, 0, 1}; // QTYPE = 1 (A), QCLASS = 1 (IN)
    memcpy(out + 12 + name_len, tail, sizeof(tail));
    return 12 + name_len + 4;
}

} // namespace

bool DnsMdnsReplyExpected(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port)
{
    if (src_port != 5353 || dst_port == 0)
        return false;
    {
        // Taken and dropped before g_dns_lock: the two are never nested.
        const InterfaceOperationGuard interface_guard(iface_index);
        if (!interface_guard || !MdnsSourceOnLink(interface_guard.operation(), src_ip))
            return false;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dns_lock);
    bool expected = false;
    for (const DnsSlot& slot : g_dns_slots)
        expected = expected || (slot.phase == DnsPhase::Pending && slot.mdns &&
                                slot.binding.iface_index == iface_index && slot.src_port == dst_port);
    sync::SpinLockRelease(g_dns_lock, flags);
    return expected;
}

void NetDnsSetRouteHook(DnsRouteFn fn)
{
    __atomic_store_n(&g_dns_route_hook, fn, __ATOMIC_RELEASE);
}

DnsRoute NetDnsRouteFor(const char* name, u64 owner)
{
    if (name == nullptr)
        return DnsRoute{.kind = DnsRouteKind::Refused};
    const DnsRouteFn route_hook = __atomic_load_n(&g_dns_route_hook, __ATOMIC_ACQUIRE);
    return route_hook != nullptr ? route_hook(name, owner) : DnsRoute{};
}

bool NetDnsQueryRouted(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, const DnsRoute& route,
                       DnsQueryReceipt* out_receipt)
{
    if (out_receipt == nullptr)
        return false;
    // A caller that asks again gives up its older receipt, but only at the end: that keeps the query, and with it the
    // id and port, when it is the same name.
    DnsQueryReceipt older = *out_receipt;
    const DnsQueryHold give_up_older(older);
    *out_receipt = kInvalidDnsQueryReceipt;
    if (name == nullptr || route.kind == DnsRouteKind::Refused)
        return false;

    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();
    const NetInterfaceBinding binding{iface_index, operation.generation};

    if (route.kind == DnsRouteKind::Answered)
    {
        // Same sanity rule as a wire answer: no 0.0.0.0/8, multicast or reserved address.
        if (route.answer.octets[0] == 0 || route.answer.octets[0] >= 224)
            return false;
        const sync::IrqFlags answered_flags = sync::SpinLockAcquire(g_dns_lock);
        const u64 answered_transaction = DnsNextTransactionLocked();
        sync::SpinLockRelease(g_dns_lock, answered_flags);
        *out_receipt = DnsQueryReceipt{.binding = binding,
                                       .transaction = answered_transaction,
                                       .owner = owner,
                                       .kind = DnsReceiptKind::Answered,
                                       .answer = route.answer};
        return true;
    }
    const bool mdns = route.kind == DnsRouteKind::Mdns;
    if (mdns)
        resolver_ip = Ipv4Address{{224, 0, 0, 251}};
    const u16 resolver_port = mdns ? u16(5353) : u16(53);

    u8 wire_name[kDnsWireNameMax];
    const u32 name_len = EncodeDnsName(name, wire_name, sizeof(wire_name));
    if (name_len == 0)
        return false;
    DnsWireLower(wire_name, name_len);

    u8 qbuf[12 + kDnsWireNameMax + 4];
    MacAddress dst_mac = {};

    // A cached answer, or a query for the same name that is already out: no new query.
    // Call with g_dns_lock held. True when that settles it: `*out_receipt` is filled, or the query has no place for
    // another process (`refused`). resend_xid != 0 then asks for the packet again.
    bool refused = false;
    u16 resend_xid = 0;
    u16 resend_port = 0;
    const auto share = [&]() -> bool
    {
        const u64 now = NowTicks();
        DnsExpireLocked(now);
        Ipv4Address cached{};
        const DnsCacheHit hit =
            mdns ? DnsCacheHit::Miss
                 : g_dns_cache.Lookup(DnsCacheKey{binding, resolver_ip, wire_name, name_len}, now, &cached);
        if (hit != DnsCacheHit::Miss)
        {
            *out_receipt = DnsQueryReceipt{.binding = binding,
                                           .transaction = DnsNextTransactionLocked(),
                                           .owner = owner,
                                           .kind = hit == DnsCacheHit::Address ? DnsReceiptKind::Answered
                                                                               : DnsReceiptKind::NoSuchName,
                                           .answer = cached};
            return true;
        }
        for (DnsSlot& slot : g_dns_slots)
        {
            if (!DnsPhaseActive(slot.phase) || slot.mdns != mdns || slot.cache_epoch != g_dns_cache_epoch ||
                !NetInterfaceBindingEqual(slot.binding, binding) || !IpEq(slot.resolver_ip, resolver_ip) ||
                !DnsWireNameEqualCi(slot.query_name, slot.query_name_len, wire_name, name_len))
                continue;
            const u64 joined = DnsJoinLocked(slot, owner);
            if (joined == 0)
            {
                refused = true;
                out_receipt->kind = DnsReceiptKind::Busy;
                return true;
            }
            *out_receipt = DnsQueryReceipt{.binding = binding, .transaction = joined, .owner = owner};
            if (slot.phase == DnsPhase::Pending && now - slot.last_sent >= kDnsResendTicks)
            {
                slot.last_sent = now;
                resend_xid = slot.xid;
                resend_port = slot.src_port;
            }
            return true;
        }
        return false;
    };

    sync::IrqFlags state_flags = sync::SpinLockAcquire(g_dns_lock);
    bool shared = share();
    sync::SpinLockRelease(g_dns_lock, state_flags);
    if (shared && resend_xid == 0)
        return !refused;

    // Resolve the L2 destination. First try direct resolver IP;
    // on miss, resolve and use the gateway. (The mDNS group maps to its multicast MAC.)
    if (!ResolveL2Destination(operation, resolver_ip, dst_mac))
        return shared;
    if (shared)
    {
        // The packet or its answer was lost: the same question again, with the same id and port.
        const u32 again = DnsBuildQuery(qbuf, resend_xid, mdns, wire_name, name_len);
        (void)NetUdpSend(iface_index, dst_mac, resolver_ip, resolver_port, operation.ip, resend_port, qbuf, again);
        return true;
    }

    // ML-03: random transaction ID and random ephemeral source port in the IANA dynamic range (49152..65535), both
    // from the kernel CSPRNG. Together ~30 bits a blind spoofer must guess per attempt.
    constexpr u32 kPortBase = 49152;
    constexpr u32 kPortCount = 65536 - kPortBase;
    u16 xid = u16(::duetos::core::RandomU64() & 0xFFFF);
    if (xid == 0)
        xid = 0x1234;
    u32 port_offset = u32(::duetos::core::RandomU64() % kPortCount);

    UdpBindingReceipt old_ports[kDnsSlots + 1]; // finished queries, and the one replaced
    state_flags = sync::SpinLockAcquire(g_dns_lock);
    shared = share(); // somebody may have asked while the MAC was being resolved
    if (shared)
    {
        sync::SpinLockRelease(g_dns_lock, state_flags);
        return !refused;
    }
    const u64 now = NowTicks();
    u32 old_count = DnsCollectPortsLocked(old_ports);
    bool ended = false;
    DnsSlot* const picked = DnsPickSlotLocked(owner, &ended);
    if (picked == nullptr)
    {
        sync::SpinLockRelease(g_dns_lock, state_flags);
        for (u32 i = 0; i < old_count; ++i)
            UdpBindingUnbindExact(old_ports[i]);
        out_receipt->kind = DnsReceiptKind::Busy;
        return false;
    }
    DnsSlot& slot = *picked;
    if (UdpBindingReceiptIsValid(slot.udp_binding))
        old_ports[old_count++] = slot.udp_binding;
    // Two queries on one port would share a binding, and ending one would end the other.
    while (DnsPortTakenLocked(u16(kPortBase + port_offset), picked))
        port_offset = (port_offset + 1) % kPortCount;
    const u16 sport = u16(kPortBase + port_offset);
    const u64 transaction = DnsNextTransactionLocked();
    slot = {};
    slot.phase = DnsPhase::Starting;
    slot.mdns = mdns;
    slot.xid = xid;
    slot.src_port = sport;
    slot.query = transaction;
    slot.waiters[0] = DnsWaiter{transaction, owner, 1};
    slot.waiter_count = 1;
    slot.started = now;
    slot.last_sent = now;
    slot.cache_epoch = g_dns_cache_epoch;
    slot.binding = binding;
    slot.resolver_ip = resolver_ip;
    slot.udp_binding = kInvalidUdpBindingReceipt;
    slot.query_name_len = name_len;
    memcpy(slot.query_name, wire_name, name_len);
    sync::SpinLockRelease(g_dns_lock, state_flags);
    // Only for a lookup that ended: this one may still be refused below, and a signal for nothing would wake every
    // caller in NetDnsPlaceWait, each to be refused and to wake the others in turn.
    if (ended)
        DnsSignal();

    // The UDP demux table is small: give back the ports of finished queries before taking a new one.
    for (u32 i = 0; i < old_count; ++i)
        UdpBindingUnbindExact(old_ports[i]);
    UdpBindingReceipt udp_binding = kInvalidUdpBindingReceipt;
    // Without an RX slot, sending would drop the reply with no handler: fail the query instead.
    const bool bound = UdpBindingBind(sport, DnsOnUdp, &udp_binding);
    state_flags = sync::SpinLockAcquire(g_dns_lock);
    const bool published = slot.query == transaction && slot.phase == DnsPhase::Starting;
    bool joined = false; // others wait for this lookup by now
    if (published && bound)
    {
        slot.udp_binding = udp_binding;
        slot.phase = DnsPhase::Pending;
    }
    else if (published)
    {
        joined = slot.waiter_count > 1 || slot.waiters[0].receipts > 1;
        slot = {};
    }
    sync::SpinLockRelease(g_dns_lock, state_flags);
    if (!published || !bound)
    {
        UdpBindingUnbindExact(udp_binding);
        if (joined)
            DnsSignal();
        out_receipt->kind = DnsReceiptKind::Busy; // no free port binding
        return false;
    }

    const u32 query_len = DnsBuildQuery(qbuf, xid, mdns, wire_name, name_len);
    const bool sent =
        NetUdpSend(iface_index, dst_mac, resolver_ip, resolver_port, operation.ip, sport, qbuf, query_len);

    // The answer may already be in (a fast resolver), or the interface may have been retired meanwhile.
    UdpBindingReceipt failed_binding = kInvalidUdpBindingReceipt;
    state_flags = sync::SpinLockAcquire(g_dns_lock);
    const bool still_current = slot.query == transaction && NetInterfaceBindingEqual(slot.binding, binding);
    if (still_current && !sent)
    {
        failed_binding = slot.udp_binding;
        slot = {};
    }
    sync::SpinLockRelease(g_dns_lock, state_flags);
    if (still_current && !sent)
    {
        UdpBindingUnbindExact(failed_binding);
        DnsSignal();
    }
    if (!sent)
        return false;
    // No longer current: the owner's other lookups pushed it out meanwhile. The receipt then reads superseded, as it
    // does when that happens a moment later.
    *out_receipt = DnsQueryReceipt{.binding = binding, .transaction = transaction, .owner = owner};
    return true;
}

bool NetDnsQueryA(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, DnsQueryReceipt* out_receipt)
{
    // System name-resolution policy (net/name_resolver): every A lookup in the kernel asks it first, here or in
    // NetDnsResolveA, so this is where a name is kept off plaintext UDP/53. The hook may block (a DoH exchange), so
    // it runs before the interface is pinned.
    return NetDnsQueryRouted(iface_index, resolver_ip, name, owner, NetDnsRouteFor(name, owner), out_receipt);
}

bool NetDnsQueryA(u32 iface_index, Ipv4Address resolver_ip, const char* name, DnsQueryReceipt* out_receipt)
{
    return NetDnsQueryA(iface_index, resolver_ip, name, kDnsOwnerKernel, out_receipt);
}

DnsResult NetDnsResultRead(DnsQueryReceipt receipt)
{
    if (!DnsQueryReceiptIsValid(receipt))
        return DnsResult{};
    // This receipt's answer can never be published.
    constexpr DnsResult kSuperseded{.resolved = false, .ip = {}, .superseded = true};
    constexpr DnsResult kNoSuchName{.resolved = false, .ip = {}, .superseded = true, .no_such_name = true};
    constexpr DnsResult kFailed{.resolved = false, .ip = {}, .superseded = true, .server_failed = true};
    // Held across the read: the binding cannot retire between the check and the answer.
    const InterfaceOperationGuard interface_guard(receipt.binding.iface_index, receipt.binding.generation);
    if (!interface_guard)
        return kSuperseded;
    if (receipt.kind == DnsReceiptKind::Answered)
        return DnsResult{.resolved = true, .ip = receipt.answer, .superseded = false};
    if (receipt.kind == DnsReceiptKind::NoSuchName)
        return kNoSuchName;

    DnsWaiter waiter{};
    DnsPhase phase = DnsPhase::Free;
    Ipv4Address ip{};
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dns_lock);
    const DnsSlot* const slot = DnsFindTransactionLocked(receipt.transaction, &waiter);
    if (slot != nullptr && NetInterfaceBindingEqual(slot->binding, receipt.binding))
    {
        phase = slot->phase;
        ip = slot->result_ip;
    }
    sync::SpinLockRelease(g_dns_lock, flags);
    if (phase == DnsPhase::Free)
        return kSuperseded;
    // A receipt naming another principal is never answered.
    if (waiter.owner != receipt.owner || DnsPhaseActive(phase))
        return DnsResult{};
    if (phase == DnsPhase::Failed)
        return kFailed;
    return phase == DnsPhase::Answered ? DnsResult{.resolved = true, .ip = ip, .superseded = false} : kNoSuchName;
}

void NetDnsQueryCancel(DnsQueryReceipt* receipt)
{
    if (receipt == nullptr)
        return;
    const DnsQueryReceipt given = *receipt;
    *receipt = kInvalidDnsQueryReceipt;
    if (!DnsQueryReceiptIsValid(given) || given.kind != DnsReceiptKind::Query)
        return;
    UdpBindingReceipt port = kInvalidUdpBindingReceipt;
    bool freed = false;
    DnsWaiter waiter{};
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dns_lock);
    DnsSlot* const slot = DnsFindTransactionLocked(given.transaction, &waiter);
    // A decided query keeps its answer for the other receipts; its place is free for the next lookup anyway.
    if (slot != nullptr && DnsPhaseActive(slot->phase) && waiter.owner == given.owner)
    {
        for (u32 i = 0; i < slot->waiter_count; ++i)
            if (slot->waiters[i].owner == given.owner)
                --slot->waiters[i].receipts;
        if (waiter.receipts == 1)
            DnsLeaveLocked(*slot, given.owner);
        if (slot->waiter_count == 0)
        {
            port = slot->udp_binding;
            *slot = {};
            freed = true;
        }
    }
    sync::SpinLockRelease(g_dns_lock, flags);
    UdpBindingUnbindExact(port);
    if (freed)
        DnsSignal(); // for NetDnsPlaceWait: a place and a port are free
}

void NetDnsPlaceWait(u64 max_ticks)
{
    // Read after the refusal, not before it: a refused query may signal on its own (it pushed out an older lookup, or
    // others had joined it), and a sequence from before would then end the sleep at once. An event between the refusal
    // and here costs `max_ticks`.
    const u64 observed = __atomic_load_n(&g_dns_event_seq, __ATOMIC_ACQUIRE);
    (void)sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g_dns_wait, &g_dns_event_seq, observed,
                                                                     max_ticks);
}

DnsResult NetDnsResultWait(DnsQueryReceipt receipt, u64 max_ticks)
{
    const u64 deadline = NowTicks() + max_ticks;
    for (;;)
    {
        // Sequence first, then the result: an answer in between makes the park return at once.
        const u64 observed = __atomic_load_n(&g_dns_event_seq, __ATOMIC_ACQUIRE);
        const DnsResult result = NetDnsResultRead(receipt);
        const u64 now = NowTicks();
        if (result.resolved || result.superseded || now >= deadline)
            return result;
        const sched::WaitQueueBlockResult parked = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
            &g_dns_wait, &g_dns_event_seq, observed, deadline - now);
        if (parked == sched::WaitQueueBlockResult::TimedOut || parked == sched::WaitQueueBlockResult::Cancelled)
            return NetDnsResultRead(receipt);
        // The event may have been another lookup's: look again and wait for the rest of the time.
    }
}

void NetDnsCacheFlush()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dns_lock);
    ++g_dns_cache_epoch;
    g_dns_cache.Flush();
    sync::SpinLockRelease(g_dns_lock, flags);
}

bool NetDnsCacheRead(u32 index, DnsCacheView* out, u32* out_slots)
{
    if (out_slots != nullptr)
        *out_slots = kDnsCacheEntries;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dns_lock);
    const bool live = g_dns_cache.Read(index, NowTicks(), out);
    sync::SpinLockRelease(g_dns_lock, flags);
    return live;
}

// ---------------------------------------------------------------
// NTP client — one-shot query, capture Transmit Timestamp.
// ---------------------------------------------------------------

namespace
{

constinit bool g_ntp_pending = false;
constinit bool g_ntp_starting = false;
constinit bool g_ntp_synced = false;
constinit NtpResult g_ntp_result = {};
constinit u32 g_ntp_iface_index = kInvalidNetInterfaceIndex;
constinit u64 g_ntp_binding_generation = 0;
constinit Ipv4Address g_ntp_server_ip = {};
constinit u64 g_ntp_transaction = 0;
constinit u64 g_ntp_next_transaction = 0;
constinit u64 g_ntp_request_cookie = 0;
constinit UdpBindingReceipt g_ntp_udp_binding = kInvalidUdpBindingReceipt;
// Protects the one NTP transaction/result record. The fixed UDP-port drain,
// ARP resolution, packet parsing, TX, and generation checks run unlocked.
constinit sync::SpinLock g_ntp_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constexpr u16 kNtpEphemeralPort = 32123;

struct NtpStateSnapshot
{
    bool starting;
    bool pending;
    bool synced;
    u64 transaction;
    NetInterfaceBinding binding;
    Ipv4Address server_ip;
    u64 request_cookie;
    UdpBindingReceipt udp_binding;
    NtpResult result;
};

NtpStateSnapshot NtpStateReadLocked()
{
    return NtpStateSnapshot{.starting = g_ntp_starting,
                            .pending = g_ntp_pending,
                            .synced = g_ntp_synced,
                            .transaction = g_ntp_transaction,
                            .binding = NetInterfaceBinding{g_ntp_iface_index, g_ntp_binding_generation},
                            .server_ip = g_ntp_server_ip,
                            .request_cookie = g_ntp_request_cookie,
                            .udp_binding = g_ntp_udp_binding,
                            .result = g_ntp_result};
}

void NtpOnUdp(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len)
{
    sync::IrqFlags state_flags = sync::SpinLockAcquire(g_ntp_lock);
    const NtpStateSnapshot snapshot = NtpStateReadLocked();
    sync::SpinLockRelease(g_ntp_lock, state_flags);
    if (!snapshot.pending || iface_index != snapshot.binding.iface_index || !IpEq(src_ip, snapshot.server_ip) ||
        src_port != 123 || dst_port != kNtpEphemeralPort || payload == nullptr || len < 48)
        return;
    const InterfaceOperationGuard interface_guard(iface_index, snapshot.binding.generation);
    if (!interface_guard)
        return;
    const auto* b = static_cast<const u8*>(payload);
    // RFC 5905 §7.3: reject LI == 3 (alarm/unsynchronized), unsupported NTP
    // versions (require v3 or v4), non-server Mode (!= 4), and stratum 0
    // (Kiss-o'-Death) or >= 16 (unsynchronized).
    const u8 li = static_cast<u8>((b[0] >> 6) & 0x03u);
    const u8 vn = static_cast<u8>((b[0] >> 3) & 0x07u);
    const u8 mode = static_cast<u8>(b[0] & 0x07u);
    const u8 stratum = b[1];
    if (li == 3 || (vn != 3 && vn != 4) || mode != 4 || stratum == 0 || stratum >= 16)
        return;
    u64 originate = 0;
    for (u32 i = 0; i < 8; ++i)
        originate = (originate << 8) | u64(b[24 + i]);
    if (originate != snapshot.request_cookie)
        return;
    // Transmit Timestamp — bytes 40..47. Top 32 bits = NTP seconds
    // of the current NTP era, bottom 32 bits = fractional seconds.
    u64 ntp_secs = 0;
    for (u32 i = 0; i < 4; ++i)
        ntp_secs = (ntp_secs << 8) | u64(b[40 + i]);
    u32 ntp_frac = 0;
    for (u32 i = 0; i < 4; ++i)
        ntp_frac = (ntp_frac << 8) | u32(b[44 + i]);
    if (ntp_secs == 0)
        return; // RFC 5905: a zero transmit timestamp means unsynchronized

    // Era-pivoted on the release floor (time/realtime_floor.h): the result is
    // never before the floor, so a forged "years ago" reply cannot surface as
    // a rollback, and the 2036 era rollover converts correctly. Plausibility
    // against the RTC is the applier's job (apps/settings_datetime.cpp,
    // NtpStepAllowed).
    const NtpResult result{.synced = true,
                           .unix_secs = ::duetos::time::NtpSecondsToUnix(static_cast<u32>(ntp_secs)),
                           .fractional_secs = ntp_frac,
                           .stratum = stratum};
    state_flags = sync::SpinLockAcquire(g_ntp_lock);
    const NtpStateSnapshot current = NtpStateReadLocked();
    if (current.pending && current.transaction == snapshot.transaction &&
        NetInterfaceBindingEqual(current.binding, snapshot.binding) &&
        current.request_cookie == snapshot.request_cookie && IpEq(current.server_ip, snapshot.server_ip))
    {
        g_ntp_result = result;
        g_ntp_synced = true;
        g_ntp_pending = false;
    }
    sync::SpinLockRelease(g_ntp_lock, state_flags);
}

} // namespace

bool NetNtpQuery(u32 iface_index, Ipv4Address server_ip, NtpQueryReceipt* out_receipt)
{
    if (out_receipt == nullptr)
        return false;
    *out_receipt = kInvalidNtpQueryReceipt;
    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return false;
    const InterfaceOperation& operation = interface_guard.operation();

    MacAddress dst_mac = {};
    if (!ResolveL2Destination(operation, server_ip, dst_mac))
        return false;

    // 48-byte NTP v3 client packet. Byte 0 carries LI=0, VN=3, Mode=3
    // (client) -> 0x1B. The transmit timestamp carries a random request
    // cookie that a valid server must echo as its originate timestamp.
    u8 pkt[48] = {};
    pkt[0] = 0x1B;
    u64 request_cookie = ::duetos::core::RandomU64();
    if (request_cookie == 0)
        request_cookie = 1;
    for (u32 i = 0; i < 8; ++i)
        pkt[40 + i] = u8(request_cookie >> ((7 - i) * 8));

    sync::IrqFlags state_flags = sync::SpinLockAcquire(g_ntp_lock);
    if (g_ntp_starting)
    {
        sync::SpinLockRelease(g_ntp_lock, state_flags);
        return false;
    }
    const UdpBindingReceipt old_udp_binding = g_ntp_udp_binding;
    ++g_ntp_next_transaction;
    if (g_ntp_next_transaction == 0)
        ++g_ntp_next_transaction;
    const u64 transaction = g_ntp_next_transaction;
    g_ntp_starting = true;
    g_ntp_pending = false;
    g_ntp_synced = false;
    g_ntp_result = {};
    g_ntp_iface_index = iface_index;
    g_ntp_binding_generation = operation.generation;
    g_ntp_server_ip = server_ip;
    g_ntp_transaction = transaction;
    g_ntp_request_cookie = request_cookie;
    g_ntp_udp_binding = kInvalidUdpBindingReceipt;
    sync::SpinLockRelease(g_ntp_lock, state_flags);

    UdpBindingUnbindExact(old_udp_binding);
    UdpBindingReceipt udp_binding = kInvalidUdpBindingReceipt;
    if (!UdpBindingBind(kNtpEphemeralPort, NtpOnUdp, &udp_binding))
    {
        state_flags = sync::SpinLockAcquire(g_ntp_lock);
        if (g_ntp_transaction == transaction && g_ntp_starting)
        {
            g_ntp_starting = false;
            g_ntp_iface_index = kInvalidNetInterfaceIndex;
            g_ntp_binding_generation = 0;
            g_ntp_server_ip = {};
        }
        sync::SpinLockRelease(g_ntp_lock, state_flags);
        return false;
    }

    state_flags = sync::SpinLockAcquire(g_ntp_lock);
    const bool published = g_ntp_transaction == transaction && g_ntp_starting && g_ntp_iface_index == iface_index &&
                           g_ntp_binding_generation == operation.generation;
    if (published)
    {
        g_ntp_udp_binding = udp_binding;
        g_ntp_pending = true;
        g_ntp_starting = false;
    }
    sync::SpinLockRelease(g_ntp_lock, state_flags);
    if (!published)
    {
        UdpBindingUnbindExact(udp_binding);
        return false;
    }

    const bool sent = NetUdpSend(iface_index, dst_mac, server_ip, /*dst_port=*/123, operation.ip, kNtpEphemeralPort,
                                 pkt, sizeof(pkt));
    if (!sent)
    {
        UdpBindingReceipt failed_binding = kInvalidUdpBindingReceipt;
        state_flags = sync::SpinLockAcquire(g_ntp_lock);
        if (g_ntp_transaction == transaction && g_ntp_binding_generation == operation.generation)
        {
            failed_binding = g_ntp_udp_binding;
            g_ntp_pending = false;
            g_ntp_synced = false;
            g_ntp_udp_binding = kInvalidUdpBindingReceipt;
            g_ntp_iface_index = kInvalidNetInterfaceIndex;
            g_ntp_binding_generation = 0;
            g_ntp_server_ip = {};
        }
        sync::SpinLockRelease(g_ntp_lock, state_flags);
        UdpBindingUnbindExact(failed_binding);
    }
    if (!sent)
        return false;

    state_flags = sync::SpinLockAcquire(g_ntp_lock);
    const NtpStateSnapshot accepted = NtpStateReadLocked();
    const bool still_current =
        accepted.transaction == transaction &&
        NetInterfaceBindingEqual(accepted.binding, NetInterfaceBinding{iface_index, operation.generation}) &&
        (accepted.pending || accepted.synced);
    sync::SpinLockRelease(g_ntp_lock, state_flags);
    if (!still_current)
        return false;
    *out_receipt =
        NtpQueryReceipt{.binding = NetInterfaceBinding{iface_index, operation.generation}, .transaction = transaction};
    return true;
}

bool NetNtpQuery(u32 iface_index, Ipv4Address server_ip)
{
    NtpQueryReceipt receipt = kInvalidNtpQueryReceipt;
    return NetNtpQuery(iface_index, server_ip, &receipt);
}

NtpResult NetNtpResultRead(NtpQueryReceipt receipt)
{
    if (!NtpQueryReceiptIsValid(receipt))
        return NtpResult{};
    sync::IrqFlags flags = sync::SpinLockAcquire(g_ntp_lock);
    const NtpStateSnapshot snapshot = NtpStateReadLocked();
    sync::SpinLockRelease(g_ntp_lock, flags);
    if (!snapshot.synced || snapshot.transaction != receipt.transaction ||
        !NetInterfaceBindingEqual(snapshot.binding, receipt.binding))
        return NtpResult{};
    const InterfaceOperationGuard interface_guard(receipt.binding.iface_index, receipt.binding.generation);
    if (!interface_guard)
        return NtpResult{};

    flags = sync::SpinLockAcquire(g_ntp_lock);
    const NtpStateSnapshot current = NtpStateReadLocked();
    const NtpResult result = current.synced && current.transaction == receipt.transaction &&
                                     NetInterfaceBindingEqual(current.binding, receipt.binding)
                                 ? current.result
                                 : NtpResult{};
    sync::SpinLockRelease(g_ntp_lock, flags);
    return result;
}

NtpResult NetNtpResultRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_ntp_lock);
    const NtpStateSnapshot snapshot = NtpStateReadLocked();
    const NtpQueryReceipt receipt{.binding = snapshot.binding, .transaction = snapshot.transaction};
    sync::SpinLockRelease(g_ntp_lock, flags);
    return NetNtpResultRead(receipt);
}

namespace
{

bool BindInterfaceInternal(u32 iface_index, MacAddress mac, Ipv4Address ip, NetTxFn legacy_tx,
                           NetTxContextFn context_tx, void* driver_context, NetInterfaceBinding* out_binding)
{
    if (iface_index >= kMaxInterfaces || (legacy_tx == nullptr) == (context_tx == nullptr))
        return false;

    Ipv4Address effective_ip = ip;
    Ipv4ConfigSource ipv4_source = Ipv4AddressIsZero(ip) ? Ipv4ConfigSource::None : Ipv4ConfigSource::Driver;
    u8 prefix_length = 0;
    Ipv4Address gateway{};
    Ipv4Address dns{};
    if (iface_index == g_static_ipv4_config.iface_index && ipv4_source == Ipv4ConfigSource::None &&
        g_static_ipv4_enabled)
    {
        effective_ip = g_static_ipv4_config.address;
        ipv4_source = Ipv4ConfigSource::Static;
        prefix_length = g_static_ipv4_config.prefix_length;
        gateway = g_static_ipv4_config.gateway;
        dns = g_static_ipv4_config.dns;
    }

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_interface_lock);
    Interface& ifc = g_interfaces[iface_index];
    const u64 prior_generation = InterfaceGenerationRead(iface_index);
    if (ifc.bound || ifc.retiring || interface_lifetime::PinCount(ifc.operations) != 0 || prior_generation == ~u64(0))
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return false;
    }

    const u64 generation = prior_generation + 1;
    ifc.mac = mac;
    ifc.ip = effective_ip;
    ifc.ipv4_source = ipv4_source;
    ifc.prefix_length = prefix_length;
    ifc.gateway = gateway;
    ifc.dns = dns;
    ifc.legacy_tx = legacy_tx;
    ifc.context_tx = context_tx;
    ifc.driver_context = driver_context;
    ifc.counters = {};
    interface_lifetime::StoreRelease(&ifc.generation, generation);
    if (!interface_lifetime::Open(ifc.operations))
    {
        ifc.legacy_tx = nullptr;
        ifc.context_tx = nullptr;
        ifc.driver_context = nullptr;
        ifc.mac = {};
        ifc.ip = {};
        ifc.ipv4_source = Ipv4ConfigSource::None;
        ifc.prefix_length = 0;
        ifc.gateway = {};
        ifc.dns = {};
        sync::SpinLockRelease(g_interface_lock, flags);
        return false;
    }
    ifc.bound = true;

    // Interface bindings arrive AFTER NetStackInit's NicCount() scan
    // (drivers bind asynchronously at NIC bring-up / DHCP completion),
    // so the init-time count is stale — it never saw these slots. Keep
    // InterfaceCount() covering every bound index so read-only consumers
    // (the Network Status app, shell `ifconfig`) enumerate the live set
    // instead of the empty boot-time snapshot. Indices are sparse and
    // driver-assigned, so the count is the highest bound index + 1.
    if (iface_index + 1 > g_interface_count)
    {
        g_interface_count = iface_index + 1;
    }
    if (out_binding != nullptr)
        *out_binding = NetInterfaceBinding{iface_index, generation};
    sync::SpinLockRelease(g_interface_lock, flags);

    arch::SerialWrite("[net-stack] iface ");
    arch::SerialWriteHex(iface_index);
    arch::SerialWrite(" bound ip=");
    arch::SerialWriteHex(effective_ip.octets[0]);
    arch::SerialWrite(".");
    arch::SerialWriteHex(effective_ip.octets[1]);
    arch::SerialWrite(".");
    arch::SerialWriteHex(effective_ip.octets[2]);
    arch::SerialWrite(".");
    arch::SerialWriteHex(effective_ip.octets[3]);
    arch::SerialWrite("\n");
    return true;
}

} // namespace

bool NetStackBindInterface(u32 iface_index, MacAddress mac, Ipv4Address ip, NetTxFn tx)
{
    return BindInterfaceInternal(iface_index, mac, ip, tx, nullptr, nullptr, nullptr);
}

bool NetStackBindInterfaceOwned(u32 iface_index, MacAddress mac, Ipv4Address ip, NetTxContextFn tx,
                                void* driver_context, NetInterfaceBinding* out_binding)
{
    if (out_binding == nullptr)
        return false;
    *out_binding = kInvalidNetInterfaceBinding;
    return BindInterfaceInternal(iface_index, mac, ip, nullptr, tx, driver_context, out_binding);
}

bool NetStackAcquireInterface(u32 iface_index, NetInterfaceSnapshot* out_snapshot)
{
    if (out_snapshot == nullptr)
        return false;
    *out_snapshot = NetInterfaceSnapshot{.binding = kInvalidNetInterfaceBinding, .mac = {}, .ip = {}};

    InterfaceOperation operation{};
    if (!InterfaceOperationAcquire(iface_index, /*expected_generation=*/0, operation))
        return false;
    out_snapshot->binding = NetInterfaceBinding{operation.iface_index, operation.generation};
    out_snapshot->mac = operation.mac;
    out_snapshot->ip = operation.ip;
    return true;
}

void NetStackReleaseInterface(NetInterfaceBinding binding)
{
    KASSERT(NetInterfaceBindingIsValid(binding) && binding.iface_index < kMaxInterfaces, "net/stack",
            "invalid interface pin receipt");
    KASSERT(InterfaceGenerationRead(binding.iface_index) == binding.generation, "net/stack",
            "stale interface pin receipt");
    InterfaceOperation operation{};
    operation.iface_index = binding.iface_index;
    operation.generation = binding.generation;
    InterfaceOperationRelease(operation);
}

bool NetStackTransmit(NetInterfaceBinding binding, const void* frame, u64 len)
{
    if (!NetInterfaceBindingIsValid(binding))
        return false;
    return IfaceTxForGeneration(binding.iface_index, binding.generation, frame, len);
}

NetInterfaceUnbindResult NetStackUnbindInterface(NetInterfaceBinding binding, u64 drain_timeout_ticks)
{
    if (!NetInterfaceBindingIsValid(binding) || binding.iface_index >= kMaxInterfaces)
        return NetInterfaceUnbindResult::StaleBinding;

    Interface& ifc = g_interfaces[binding.iface_index];
    sync::IrqFlags flags = sync::SpinLockAcquire(g_interface_lock);
    if (InterfaceGenerationRead(binding.iface_index) != binding.generation)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return NetInterfaceUnbindResult::StaleBinding;
    }
    if (!ifc.bound && !ifc.retiring)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return NetInterfaceUnbindResult::Unbound;
    }
    if (ifc.bound)
    {
        // One atomic transition closes admission and preserves the already-
        // published pin count. There is no check-then-increment window in
        // which teardown could mistake an entrant for a drained interface.
        interface_lifetime::Close(ifc.operations);
        ifc.bound = false;
        ifc.retiring = true;
        InterfaceCountRecomputeLocked();
    }
    sync::SpinLockRelease(g_interface_lock, flags);

    for (u64 waited = 0; interface_lifetime::PinCount(ifc.operations) != 0; ++waited)
    {
        if (waited >= drain_timeout_ticks)
            return NetInterfaceUnbindResult::DrainTimedOut;
        sched::SchedSleepTicks(1);
    }

    // Persistent TCP work owns this same exact receipt. Retire every TCB
    // before the slot can re-open so timer/retransmit work cannot survive
    // into the replacement generation. Do this without g_interface_lock:
    // another interface may hold g_tcb_lock while its exact TX snapshots
    // metadata. The retiring state still rejects replacement publication.
    // SendSegment also uses exact TX, so any concurrently finishing segment
    // fails closed once admission is shut.
    (void)tcp::RetireInterface(binding);

    flags = sync::SpinLockAcquire(g_interface_lock);
    if (InterfaceGenerationRead(binding.iface_index) != binding.generation)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return NetInterfaceUnbindResult::StaleBinding;
    }
    if (!ifc.retiring)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return NetInterfaceUnbindResult::Unbound;
    }
    KASSERT(interface_lifetime::PinCount(ifc.operations) == 0, "net/stack", "unbind finalised with live pins");

    // Callback and context are cleared only after the exact generation's
    // final admitted operation released its pin. A timeout above deliberately
    // skips this block so the driver can quarantine and retry safely.
    ifc.legacy_tx = nullptr;
    ifc.context_tx = nullptr;
    ifc.driver_context = nullptr;
    ifc.mac = {};
    ifc.ip = {};
    ifc.ipv4_source = Ipv4ConfigSource::None;
    ifc.prefix_length = 0;
    ifc.gateway = {};
    ifc.dns = {};
    ifc.counters = {};

    sync::SpinLockRelease(g_interface_lock, flags);

    // Every protocol owns a separate, non-nested lock. The interface remains
    // retiring until all exact-generation records and UDP callback receipts
    // are gone, so no replacement can publish between these phases.
    flags = sync::SpinLockAcquire(g_icmp_lock);
    if (g_ping_iface_index == binding.iface_index && g_ping_binding_generation == binding.generation)
    {
        g_ping_pending = false;
        g_ping_replied = false;
        g_ping_iface_index = kInvalidNetInterfaceIndex;
        g_ping_binding_generation = 0;
    }
    sync::SpinLockRelease(g_icmp_lock, flags);

    ArpRetireBinding(binding);
    Ipv6InterfaceReset(binding.iface_index);

    flags = sync::SpinLockAcquire(g_dhcp_lock);
    if (g_dhcp[binding.iface_index].binding_generation == binding.generation)
    {
        g_dhcp[binding.iface_index] = {};
        g_dhcp[binding.iface_index].iface_index = binding.iface_index;
    }
    sync::SpinLockRelease(g_dhcp_lock, flags);

    UdpBindingReceipt dns_udp_bindings[kDnsSlots];
    u32 dns_udp_count = 0;
    flags = sync::SpinLockAcquire(g_dns_lock);
    for (DnsSlot& slot : g_dns_slots)
    {
        if (slot.phase == DnsPhase::Free || !NetInterfaceBindingEqual(slot.binding, binding))
            continue;
        dns_udp_bindings[dns_udp_count++] = slot.udp_binding;
        slot = {};
    }
    sync::SpinLockRelease(g_dns_lock, flags);
    for (u32 i = 0; i < dns_udp_count; ++i)
        UdpBindingUnbindExact(dns_udp_bindings[i]);
    NetDnsCacheFlush();
    DnsSignal();

    UdpBindingReceipt ntp_udp_binding = kInvalidUdpBindingReceipt;
    flags = sync::SpinLockAcquire(g_ntp_lock);
    if (g_ntp_iface_index == binding.iface_index && g_ntp_binding_generation == binding.generation)
    {
        ntp_udp_binding = g_ntp_udp_binding;
        g_ntp_starting = false;
        g_ntp_pending = false;
        g_ntp_synced = false;
        g_ntp_result = {};
        g_ntp_udp_binding = kInvalidUdpBindingReceipt;
        g_ntp_iface_index = kInvalidNetInterfaceIndex;
        g_ntp_binding_generation = 0;
        g_ntp_server_ip = {};
        g_ntp_request_cookie = 0;
    }
    sync::SpinLockRelease(g_ntp_lock, flags);
    UdpBindingUnbindExact(ntp_udp_binding);

    flags = sync::SpinLockAcquire(g_interface_lock);
    if (InterfaceGenerationRead(binding.iface_index) != binding.generation)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return NetInterfaceUnbindResult::StaleBinding;
    }
    if (!ifc.retiring)
    {
        sync::SpinLockRelease(g_interface_lock, flags);
        return NetInterfaceUnbindResult::Unbound;
    }
    ifc.retiring = false;
    InterfaceCountRecomputeLocked();
    sync::SpinLockRelease(g_interface_lock, flags);

    arch::SerialWrite("[net-stack] iface unbound generation=");
    arch::SerialWriteHex(binding.generation);
    arch::SerialWrite("\n");
    return NetInterfaceUnbindResult::Unbound;
}

IfaceCounters InterfaceCountersRead(u32 iface_index)
{
    const InterfaceOperationGuard interface_guard(iface_index);
    if (!interface_guard)
        return IfaceCounters{};

    const IfaceCounters& counters = g_interfaces[iface_index].counters;
    return IfaceCounters{
        .rx_packets = interface_lifetime::LoadAcquire(&counters.rx_packets),
        .rx_bytes = interface_lifetime::LoadAcquire(&counters.rx_bytes),
        .tx_packets = interface_lifetime::LoadAcquire(&counters.tx_packets),
        .tx_bytes = interface_lifetime::LoadAcquire(&counters.tx_bytes),
        .tx_dropped_firewall = interface_lifetime::LoadAcquire(&counters.tx_dropped_firewall),
        .tx_dropped_unbound = interface_lifetime::LoadAcquire(&counters.tx_dropped_unbound),
    };
}

namespace
{

// RFC 4291 2.5.3: ::1 must never arrive on an interface. A v4-mapped
// ::ffff:127/8 is the IPv6 spelling of the RFC 1122 IPv4 loopback martian.
static bool Ipv6AddressBytesAreLoopback(const u8* a)
{
    bool zero_head = true;
    for (u32 i = 0; i < 10; ++i)
        zero_head = zero_head && a[i] == 0;
    if (!zero_head)
        return false;
    bool v6_loopback = a[10] == 0 && a[11] == 0 && a[15] == 1;
    for (u32 i = 12; i < 15; ++i)
        v6_loopback = v6_loopback && a[i] == 0;
    const bool mapped_127 = a[10] == 0xFF && a[11] == 0xFF && a[12] == 127;
    return v6_loopback || mapped_127;
}

void InjectRxInternal(u32 iface_index, u64 expected_generation, const void* frame, u64 len)
{
    if (frame == nullptr || len < 14)
        return;
    // Upper-bound the frame at the bus boundary. Device RX paths
    // (e1000 / virtio-net / cdc-ecm / rndis) pass a length the
    // device DMA-wrote; a non-conforming or hostile NIC can report
    // past the driver's per-slot buffer. Clamping here — at the one
    // chokepoint every driver funnels through — stops the L3
    // parsers (ARP / IPv4 and everything they reach) from reading
    // off the end of whatever buffer the driver handed up, for the
    // whole class of callers at once.
    if (len > kEthFrameMaxBytes)
        return;
    // Drop frames from interfaces outside our table — every L3
    // handler indexes g_interfaces[iface_index] and the per-handler
    // checks vary (ICMP guards, UDP newly guards, ARP relies on
    // ArpInsert's internal cap). One gate at the bus boundary
    // makes the invariant uniform.
    if (iface_index >= kMaxInterfaces)
        return;
    const InterfaceOperationGuard interface_guard(iface_index, expected_generation);
    if (!interface_guard)
        return;
    interface_lifetime::FetchAdd(&g_interfaces[iface_index].counters.rx_packets, 1);
    interface_lifetime::FetchAdd(&g_interfaces[iface_index].counters.rx_bytes, len);
    // Parse a private copy. Drivers hand up their DMA buffer, which the device
    // can still write to, and every layer below reads the headers more than
    // once: the firewall and the checksum must judge the bytes that are
    // delivered. One copy of at most 1514 bytes here covers every driver (cost:
    // wiki/networking/Network-Stack.md).
    // The copy ends where the buffer ends, so a parser that reads past `len`
    // leaves the array: the sanitizer builds (host tests, fuzz_net) keep
    // reporting such a read, as they did when the frame was parsed in place.
    u8 copy_buffer[kEthFrameMaxBytes];
    u8* const copy = copy_buffer + (sizeof(copy_buffer) - len);
    memcpy(copy, frame, len);
    // Keeps the compiler from reading `frame` again in place of `copy`.
    __asm__ volatile("" : : : "memory");
    frame = copy;
    const u8* eth = copy;
    const u16 ether_type = (u16(eth[12]) << 8) | u16(eth[13]);
    switch (ether_type)
    {
    case kEtherTypeArp:
        (void)ArpHandleIncoming(iface_index, frame, len);
        break;
    case kEtherTypeIpv4:
        (void)Ipv4HandleIncoming(iface_index, frame, len);
        break;
    case kEtherTypeIpv6:
    {
        // Martian loopback (RFC 4291 2.5.3 / RFC 1122 3.2.1.3(g)): drop
        // before the IPv6 layer dispatches to any transport. Source at
        // eth+14+8, destination at eth+14+24.
        constexpr u64 kIpv6SrcOffset = 14 + 8;
        constexpr u64 kIpv6DstOffset = 14 + 24;
        if (len >= 14 + kIpv6HeaderBytes &&
            (Ipv6AddressBytesAreLoopback(eth + kIpv6SrcOffset) || Ipv6AddressBytesAreLoopback(eth + kIpv6DstOffset)))
        {
            KLOG_ONCE_WARN_V("net/ipv6", "dropped martian loopback packet arriving on a NIC (iface)", iface_index);
            KLOG_DEBUG_V("net/ipv6", "martian loopback packet: dst last byte", eth[kIpv6DstOffset + 15]);
            break;
        }
        (void)Ipv6HandleIncoming(iface_index, frame, len);
        break;
    }
    default:
        // Silently drop unknown ethertypes — no upper protocol
        // claims them. Per-ethertype counter goes to the generic
        // "rx_other_proto" bucket in IPv4 stats when it's v4-ish,
        // otherwise not tracked (v0 intentionally narrow).
        break;
    }
}

} // namespace

void NetStackInjectRx(u32 iface_index, const void* frame, u64 len)
{
    InjectRxInternal(iface_index, /*expected_generation=*/0, frame, len);
}

void NetStackInjectRx(NetInterfaceBinding binding, const void* frame, u64 len)
{
    if (!NetInterfaceBindingIsValid(binding))
        return;
    InjectRxInternal(binding.iface_index, binding.generation, frame, len);
}

} // namespace duetos::net

// -------------------------------------------------------------------
// extern "C" shim — exposes the firewall-gated TX path to the TCP
// v1 TUs (tcp_segment.cpp). The IfaceTx helper above lives in an
// anonymous namespace; cross-TU calls go through this trampoline so
// every TCP segment runs through the same firewall + counters logic
// the rest of the stack uses.
// -------------------------------------------------------------------

extern "C" bool DuetosNetIfaceTx(::duetos::u32 iface_index, const void* frame, ::duetos::u64 frame_len)
{
    return ::duetos::net::IfaceTx(iface_index, frame, frame_len);
}
