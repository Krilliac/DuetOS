/*
 * DuetOS — kernel socket pool implementation. See socket.h for the
 * public surface and design rationale.
 *
 * SOCK_STREAM sockets are backed by net/tcp.cpp's TCB table — each
 * stream socket holds a tcp::TcbId, and Send/Recv/Close fan out to
 * tcp::Send / tcp::RecvNonblocking / tcp::Close. The v0 single-slot
 * machine that this layer used to multiplex is gone; multiple
 * concurrent connections, multiple listeners, multiple accepted
 * children all just work.
 */

#include "net/socket.h"
#include "net/ip_fragment.h"
#include "net/ipv6.h"
#include "net/ndp_resolve.h"
#include "net/socket_timeout.h"
#include "net/tcp.h"

#include "core/panic.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/defer.h"

namespace duetos::net
{

namespace
{

Socket g_pool[kSocketPoolCap] = {};
// UDP allocation has to drop g_sock_lock while KMalloc builds the RX
// ring. Reserve the chosen slot before that drop so a preempting task
// (even on the BSP before AP bring-up) or a peer CPU cannot choose the
// same slot. Reservations are file-local, never exposed as live socket
// handles, and are committed or rolled back under g_sock_lock.
bool g_slot_reserved[kSocketPoolCap] = {};
// Process each live or reserved slot is charged to (0 = kernel). Written when a
// slot is claimed, meaningless while it is free. Guarded by g_sock_lock.
u64 g_slot_charge[kSocketPoolCap] = {};
SocketStats g_stats = {};
// Source of Socket::generation. Guarded by g_sock_lock; bumped once per
// publication so every incarnation of every slot gets a distinct, nonzero
// tag (u64: no realistic wrap).
u64 g_socket_generation_seq = 0;

// Guards `g_pool`, `g_slot_reserved`, and `g_stats`. Acquire disables
// interrupts, so the same lock serialises the NIC RX dispatch
// (SocketUdpDispatch, which runs from the netif IRQ tail) against
// task-context socket calls on every CPU. The v0 scheme was
// `arch::Cli` alone, which only excludes the local CPU: with per-CPU
// runqueues and work-stealing live, a
// SocketRelease on CPU 1 could free a socket's UDP RX ring while a
// SocketRecvDgram on CPU 0 was still copying out of it.
//
// Never held across a scheduling point (see spinlock.h's scope
// limits): a path that must wait drops the lock, blocks on the
// socket's wait queue with a bounded timeout, then re-acquires and
// re-tests its condition.
//
// Tagged with `kLockClassNetSocket` for lockdep — never held across TCP,
// pipe, or allocation calls. The only lock nested inside it is the
// scheduler's (`kLockClassSched`, via WaitQueueWake{One,All}), and nothing
// in kernel/sched reaches back into the socket pool.
constinit sync::SpinLock g_sock_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassNetSocket};

constexpr u32 kSocketPollWakeCbCap = 4;
constexpr u32 kSocketCloseHookCap = 4;
constinit SocketPollWakeFn g_poll_wake_cbs[kSocketPollWakeCbCap] = {};
constinit SocketCloseHookFn g_close_hooks[kSocketCloseHookCap] = {};
constinit u64 g_sock_poll_seq = 0;
constinit sched::WaitQueue g_sock_poll_wq = {};

void NotifySocketPollWake()
{
    // Saturate before ~0ULL so sequence-unchanged comparisons never wrap.
    u64 cur = __atomic_load_n(&g_sock_poll_seq, __ATOMIC_RELAXED);
    while (cur != ~u64(0))
    {
        if (__atomic_compare_exchange_n(&g_sock_poll_seq, &cur, cur + 1, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            break;
    }
    sched::WaitQueueWakeAll(&g_sock_poll_wq);
    for (u32 i = 0; i < kSocketPollWakeCbCap; ++i)
    {
        const SocketPollWakeFn fn = __atomic_load_n(&g_poll_wake_cbs[i], __ATOMIC_ACQUIRE);
        if (fn != nullptr)
            fn();
    }
}

void NotifySocketClose(u32 idx, u64 generation)
{
    for (u32 i = 0; i < kSocketCloseHookCap; ++i)
    {
        const SocketCloseHookFn fn = __atomic_load_n(&g_close_hooks[i], __ATOMIC_ACQUIRE);
        if (fn != nullptr)
            fn(idx, generation);
    }
}

bool UnixPathEqual(const char* a, u32 a_len, const char* b, u32 b_len)
{
    if (a_len != b_len)
        return false;
    for (u32 i = 0; i < a_len; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// Caller holds g_sock_lock.
u32 FindUnixBoundLocked(const char* path, u32 path_len, u16 type)
{
    if (path == nullptr || path_len == 0)
        return kSocketPoolCap;
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        const Socket& s = g_pool[i];
        if (!s.in_use || s.closing || s.family != kSocketDomainUnix || !s.bound)
            continue;
        if (type != 0 && s.type != type)
            continue;
        if (UnixPathEqual(s.unix_path, s.unix_path_len, path, path_len))
            return i;
    }
    return kSocketPoolCap;
}

bool IpZero(Ipv4Address a)
{
    return a.octets[0] == 0 && a.octets[1] == 0 && a.octets[2] == 0 && a.octets[3] == 0;
}

bool IpEqual(Ipv4Address left, Ipv4Address right)
{
    return left.octets[0] == right.octets[0] && left.octets[1] == right.octets[1] &&
           left.octets[2] == right.octets[2] && left.octets[3] == right.octets[3];
}

// Caller holds g_sock_lock.
bool UdpSocketsConflictLocked(const Socket& a, bool b_is_ipv6, bool b_v6only)
{
    if (a.is_ipv6 == b_is_ipv6)
        return true;
    // AF_INET and AF_INET6 with IPV6_V6ONLY set do not conflict on the same port.
    if (a.is_ipv6 && a.ipv6_v6only)
        return false;
    if (b_is_ipv6 && b_v6only)
        return false;
    return true;
}

// Caller holds g_sock_lock.
u32 FindUdpBoundPort(u16 port)
{
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        const Socket& s = g_pool[i];
        if (s.in_use && !s.closing && s.type == kSocketTypeDgram && s.bound && s.local_port == port)
            return i;
    }
    return kSocketPoolCap;
}

// Caller holds g_sock_lock. A connected UDP socket takes datagrams only from
// its peer (connect(2) on SOCK_DGRAM; RFC 768 leaves demux to the host, and
// every BSD-derived stack filters here). `src_ip6` is the sender in IPv6 form
// (IPv4 senders as ::ffff:a.b.c.d). An unconnected socket takes any sender.
bool UdpPeerAcceptsLocked(const Socket& s, const Ipv6Address& src_ip6, u16 src_port)
{
    if (!s.connected)
        return true;
    if (s.peer_port != src_port)
        return false;
    if (s.family == kSocketDomainInet6)
        return Ipv6AddressEqual(s.peer_ip6, src_ip6);
    return Ipv6AddressIsV4Mapped(src_ip6) && IpEqual(Ipv6AddressExtractV4Mapped(src_ip6), s.peer_ip);
}

// Caller holds g_sock_lock. Find the DGRAM socket that receives an IPv4
// datagram src:src_port -> dst:port. Prefers an AF_INET socket, then a
// dual-stack (non-V6ONLY) AF_INET6 socket bound to `::` or `::ffff:dst`.
//  - A socket bound to a specific address only takes datagrams addressed to
//    that address, so a 127/8-bound socket never sees wire traffic and a
//    socket bound to one interface address never sees another's (D-BS15).
//  - A connected socket only takes datagrams from its peer (D-BS16).
//  - An AF_INET socket bound to exactly `dst` wins over a 0.0.0.0 one, which
//    wins over a dual-stack AF_INET6 one. bind() refuses two AF_INET sockets
//    on one port today (UdpSocketsConflictLocked), so the exact-vs-wildcard
//    order is defence in depth: the pick never depends on pool order.
u32 FindUdpReceiverForIpv4Locked(u16 port, Ipv4Address dst, Ipv4Address src, u16 src_port)
{
    const Ipv6Address src_ip6 = Ipv6AddressFromV4Mapped(src);
    u32 wildcard_fallback = kSocketPoolCap;
    u32 dual_stack_fallback = kSocketPoolCap;
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        const Socket& s = g_pool[i];
        if (!s.in_use || s.closing || s.type != kSocketTypeDgram || !s.bound || s.local_port != port)
            continue;
        if (!UdpPeerAcceptsLocked(s, src_ip6, src_port))
            continue;
        if (s.family == kSocketDomainInet)
        {
            if (IpZero(s.local_ip))
            {
                if (wildcard_fallback == kSocketPoolCap)
                    wildcard_fallback = i;
                continue;
            }
            if (IpEqual(s.local_ip, dst))
                return i;
            continue;
        }
        if (s.family == kSocketDomainInet6 && !s.ipv6_v6only && dual_stack_fallback == kSocketPoolCap)
        {
            const bool v6_wild = Ipv6AddressIsZero(s.local_ip6);
            const bool v6_mapped_dst =
                Ipv6AddressIsV4Mapped(s.local_ip6) && IpEqual(Ipv6AddressExtractV4Mapped(s.local_ip6), dst);
            if (v6_wild || v6_mapped_dst)
                dual_stack_fallback = i;
        }
    }
    return (wildcard_fallback != kSocketPoolCap) ? wildcard_fallback : dual_stack_fallback;
}

// Caller holds g_sock_lock. Find the AF_INET6 DGRAM socket that receives an
// IPv6 datagram src_ip6:src_port -> dst_ip6:port (exact local address
// preferred over the `::` wildcard; a connected socket only takes its peer).
u32 FindUdpReceiverForIpv6Locked(u16 port, const Ipv6Address& dst_ip6, const Ipv6Address& src_ip6, u16 src_port)
{
    u32 wildcard_fallback = kSocketPoolCap;
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        const Socket& s = g_pool[i];
        if (!s.in_use || s.closing || s.family != kSocketDomainInet6 || s.type != kSocketTypeDgram || !s.bound ||
            s.local_port != port)
            continue;
        if (!UdpPeerAcceptsLocked(s, src_ip6, src_port))
            continue;
        if (Ipv6AddressEqual(s.local_ip6, dst_ip6))
            return i;
        if (Ipv6AddressIsZero(s.local_ip6) && wildcard_fallback == kSocketPoolCap)
            wildcard_fallback = i;
    }
    return wildcard_fallback;
}

// Caller holds g_sock_lock. Queue one inbound IP datagram on `target`'s RX
// ring and wake one reader. Returns false (and counts a drop) when the target
// is closing, read-shut, ring-less or full. Local senders reject a payload
// over kSocketDgramPayloadCap with -EMSGSIZE before calling; wire datagrams
// are bounded by one Ethernet frame (<= 1472 bytes), so the clamp below never
// truncates a datagram that reached here.
bool PushIpDgramLocked(Socket& target, Ipv4Address src_ip, const Ipv6Address& src_ip6, bool is_ipv6, u16 src_port,
                       const u8* payload, u64 len)
{
    if (target.closing || (target.shutdown_flags & 0x1) != 0 || target.udp_rx == nullptr ||
        target.udp_count >= kSocketUdpRxQueueCap)
    {
        ++g_stats.dgram_dropped;
        return false;
    }
    SocketDgram& d = target.udp_rx[target.udp_head];
    target.udp_head = (target.udp_head + 1) % kSocketUdpRxQueueCap;
    ++target.udp_count;
    ++target.poll_arrivals;
    d.src_ip = src_ip;
    d.src_ip6 = src_ip6;
    d.is_ipv6 = is_ipv6;
    d.src_port = src_port;
    d.src_unix_path_len = 0;
    const u32 to_copy = (len < kSocketDgramPayloadCap) ? static_cast<u32>(len) : kSocketDgramPayloadCap;
    d.len = to_copy;
    for (u32 i = 0; i < to_copy; ++i)
        d.payload[i] = payload[i];
    sched::WaitQueueWakeOne(&target.read_wq);
    return true;
}

// A wire listener has an accept()able child on its primary TCB or on a
// dual-stack listener's IPv6 half. Called without g_sock_lock (BacklogCount
// takes g_tcb_lock; the lock order is socket -> never TCP while held).
bool ListenerBacklogPending(tcp::TcbId tcb, tcp::TcbId tcb6)
{
    return (tcb != tcp::kInvalidTcbId && tcp::BacklogCount(tcb) > 0) ||
           (tcb6 != tcp::kInvalidTcbId && tcp::BacklogCount(tcb6) > 0);
}

// Caller holds g_sock_lock. A stream socket that already listens, is
// connected (wire or loopback pair) or holds a TCB must not start a new
// connect or listen: committing a second TCB (or loopback pipe pair) would
// overwrite the first without releasing it, pinning its port and table slot
// (or pipes) forever (EISCONN / EINVAL in POSIX terms). Checked before the TCP
// or pipe call and again before the commit, because the pool lock is dropped
// across that call.
bool StreamSocketBusyLocked(const Socket& s)
{
    return s.listening || s.connected || s.loopback_paired || s.tcb != tcp::kInvalidTcbId ||
           s.tcb6 != tcp::kInvalidTcbId;
}

// True when another listening stream socket on `port` would answer an IPv4
// loopback connect (the same match SocketConnect's 127/8 short-circuit uses)
// and has no IPv4 wire TCB. tcp::Listen keeps wire listeners exclusive per
// interface and port; a loopback-bound listener has no TCB, so without this a
// second listener could share its port and take (or lose) its loopback
// connections by pool order. Caller holds g_sock_lock.
bool Ipv4LoopbackListenerOnPortLocked(u32 self_idx, u16 port, bool only_without_wire_tcb)
{
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        const Socket& o = g_pool[i];
        if (i == self_idx || !o.in_use || o.closing || o.type != kSocketTypeStream || !o.listening ||
            o.local_port != port)
            continue;
        const bool v6_accepts_v4 = o.family == kSocketDomainInet6 && !o.ipv6_v6only &&
                                   (Ipv6AddressIsZero(o.local_ip6) || Ipv6AddressIsV4Mapped(o.local_ip6));
        if (o.family != kSocketDomainInet && !v6_accepts_v4)
            continue;
        if (only_without_wire_tcb && o.tcb != tcp::kInvalidTcbId)
            continue;
        return true;
    }
    return false;
}

// Interface for IPv6 wire traffic: the socket's own interface while it is
// still bound, else the first bound interface. Returns
// kInvalidNetInterfaceIndex when no interface is up.
// GAP: no IPv6 routing table (a multi-homed host always sends and listens
// on its first NIC) — revisit with IPv6 routes.
u32 SelectIpv6Interface(u32 preferred)
{
    if (preferred != kInvalidNetInterfaceIndex && InterfaceIsBound(preferred))
        return preferred;
    const u64 count = InterfaceCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (InterfaceIsBound(i))
            return i;
    }
    return kInvalidNetInterfaceIndex;
}

// Next-hop MAC for an IPv6 unicast destination on `iface_index`: the NDP cache entry for `dst`; else
// DecideIpv6NextHop (ndp_resolve.h): the default router's RA-learned MAC, an RFC 4861 solicitation of the router (its
// MAC unknown), an RFC 4861 solicitation of a link-local `dst`, or failure for a global `dst` with no router (RFC 4943:
// never assume on-link). Sleeps on the solicit paths: task context only, no spinlock held.
// GAP: no pending-frame queue (RFC 4861 7.2.2) - first contact blocks the sender up to 3 x RetransTimer even for
// MSG_DONTWAIT, and RA on-link prefixes (PIO L-bit) are not consulted - revisit with a queue flushed from NA ingest.
bool ResolveIpv6UnicastNextHop(u32 iface_index, const Ipv6Address& dst, MacAddress* out_mac)
{
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
    const auto valid_unicast = [](const MacAddress& m)
    {
        u8 any = 0;
        for (u8 b : m.octets)
            any = static_cast<u8>(any | b);
        return (m.octets[0] & 0x01u) == 0u && any != 0u;
    };
    ipv6::NdpEntry entry{};
    if (ipv6::GlobalNdpLookup(iface_index, dst, time::TickCount(), &entry) && valid_unicast(entry.mac))
    {
        *out_mac = entry.mac;
        return true;
    }
    const bool link_local = dst.octets[0] == 0xFEu && (dst.octets[1] & 0xC0u) == 0x80u;
    ipv6::SlaacInterfaceState slaac{};
    const bool have_slaac = ipv6::GlobalSlaacGetInterfaceState(iface_index, &slaac);
    const bool has_router = have_slaac && slaac.has_default_router;
    const bool has_router_mac = has_router && slaac.has_default_router_mac && valid_unicast(slaac.default_router_mac);
    switch (ipv6::DecideIpv6NextHop(link_local, has_router, has_router_mac))
    {
    case ipv6::NextHopPlan::UseRouterMac:
        *out_mac = slaac.default_router_mac;
        return true;
    case ipv6::NextHopPlan::Fail:
        return false;
#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
    case ipv6::NextHopPlan::SolicitRouter:
        return Ipv6ResolveNeighbor(iface_index, slaac.default_router_ip, out_mac);
    case ipv6::NextHopPlan::SolicitDst:
        return Ipv6ResolveNeighbor(iface_index, dst, out_mac);
#else
    case ipv6::NextHopPlan::SolicitRouter:
    case ipv6::NextHopPlan::SolicitDst:
        return false; // hosted hook builds have no scheduler to sleep on
#endif
    }
    return false;
#else
    // Hosted builds without the IPv6 wire hook have no NDP cache or SLAAC
    // state to consult.
    (void)iface_index;
    (void)dst;
    (void)out_mac;
    return false;
#endif
}

u16 g_ephemeral_cursor = 49152;
// Caller holds g_sock_lock.
u16 AllocEphemeralUdpPort()
{
    for (u32 attempts = 0; attempts < 65536; ++attempts)
    {
        const u16 candidate = g_ephemeral_cursor++;
        if (g_ephemeral_cursor < 49152)
            g_ephemeral_cursor = 49152;
        if (candidate == 0)
            continue;
        // A port a kernel service already owns (a tunnel listener, DHCP, NTP) is never handed out: a
        // socket on it would be indistinguishable from that service on the wire.
        if (FindUdpBoundPort(candidate) == kSocketPoolCap && !NetUdpPortBoundByKernel(candidate))
            return candidate;
    }
    return 0;
}

struct SocketTeardown
{
    u32 idx = kSocketPoolCap;
    u64 generation = 0;
    tcp::TcbId tcb = tcp::kInvalidTcbId;
    tcp::TcbId tcb6 = tcp::kInvalidTcbId;
    i32 loopback_pipe_recv_idx = -1;
    i32 loopback_pipe_send_idx = -1;
    i32 loopback_pending_accept_idx = -1;
    SocketDgram* udp_rx = nullptr;
    bool taken = false;
};

struct SocketOperationPin
{
    u32 idx;
    const Socket* socket;

    explicit SocketOperationPin(u32 value) : idx(value), socket(SocketPin(value)) {}
    ~SocketOperationPin()
    {
        if (socket != nullptr)
            SocketUnpin(idx);
    }
    explicit operator bool() const { return socket != nullptr; }
    Socket& mutable_socket() const { return *const_cast<Socket*>(socket); }
};

// Forward socket-level TCP options onto TCB(s). Call WITHOUT g_sock_lock: lock order is socket -> never TCP while
// held. tcp::SetKeepAlive is idempotent, so a re-sync does not re-arm an already-running keep-alive.
void ApplyStreamOptionsToTcbs(tcp::TcbId tcb, tcp::TcbId tcb6, bool nodelay, bool keepalive)
{
    const tcp::TcbId ids[2] = {tcb, tcb6};
    for (const tcp::TcbId id : ids)
    {
        if (id == tcp::kInvalidTcbId)
            continue;
        (void)tcp::SetNoDelay(id, nodelay);
        (void)tcp::SetKeepAlive(id, keepalive);
    }
}

// Push the socket's SO_KEEPALIVE / TCP_NODELAY onto its TCB(s). Re-reads after the TCP calls and repeats while a
// concurrent setter or connect/accept commit changed the snapshot, so the last writer always wins on the TCB.
// Stale TcbIds are rejected by the generation check inside tcp::Set*. Caller holds a pin and NOT g_sock_lock.
void SyncStreamOptions(SocketOperationPin& pin)
{
    for (u32 attempt = 0; attempt < 4; ++attempt)
    {
        tcp::TcbId tcb = tcp::kInvalidTcbId;
        tcp::TcbId tcb6 = tcp::kInvalidTcbId;
        bool nodelay = false;
        bool keepalive = false;
        u32 seq = 0;
        {
            sync::SpinLockGuard guard(g_sock_lock);
            const Socket& s = pin.mutable_socket();
            if (!s.in_use || s.closing || s.type != kSocketTypeStream)
                return;
            tcb = s.tcb;
            tcb6 = s.tcb6;
            nodelay = s.opt_tcp_nodelay;
            keepalive = s.opt_keepalive;
            seq = s.opt_seq;
        }
        ApplyStreamOptionsToTcbs(tcb, tcb6, nodelay, keepalive);
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || (s.opt_seq == seq && s.tcb == tcb && s.tcb6 == tcb6))
            return;
    }
}

struct SocketSnapshot
{
    bool bound = false;
    bool connected = false;
    bool listening = false;
    bool loopback_paired = false;
    u8 shutdown_flags = 0;
    u16 family = 0;
    u16 type = 0;
    u32 iface_index = kInvalidNetInterfaceIndex;
    u16 local_port = 0;
    Ipv4Address local_ip{};
    Ipv4Address peer_ip{};
    Ipv6Address local_ip6{};
    Ipv6Address peer_ip6{};
    bool is_ipv6 = false;
    bool ipv6_v6only = false;
    u16 peer_port = 0;
    tcp::TcbId tcb = tcp::kInvalidTcbId;
    tcp::TcbId tcb6 = tcp::kInvalidTcbId;
    i32 loopback_pending_accept_idx = -1;
    i32 unix_peer_idx = -1;
    u32 unix_path_len = 0;
    u64 recv_timeout_ticks = 0;
    u64 send_timeout_ticks = 0;
    u32 udp_count = 0;
};

// Deadline for one blocking socket wait, armed on its first would-block so a
// call that completes at once never reads the clock. 0 ticks = wait forever.
struct SocketDeadline
{
    u64 ticks = 0;
    u64 deadline = 0;
    bool armed = false;

    // Not expired: lowers *park to the ticks that are left, so a wait of that length ends with the deadline.
    bool Expired(u64* park = nullptr)
    {
        if (ticks == 0)
            return false;
        const u64 now = ::duetos::time::TickCount();
        if (!armed)
        {
            deadline = now + ticks;
            armed = true;
        }
        else if (now >= deadline)
        {
            return true;
        }
        if (park != nullptr && deadline - now < *park)
            *park = deadline - now;
        return false;
    }
};

// Caller holds g_sock_lock. The caller must hold a SocketOperationPin while
// using the copied pointer/indices after releasing the pool lock.
SocketSnapshot SnapshotSocketLocked(const Socket& s)
{
    SocketSnapshot out;
    out.bound = s.bound;
    out.connected = s.connected;
    out.listening = s.listening;
    out.loopback_paired = s.loopback_paired;
    out.shutdown_flags = s.shutdown_flags;
    out.family = s.family;
    out.type = s.type;
    out.iface_index = s.iface_index;
    out.local_port = s.local_port;
    out.local_ip = s.local_ip;
    out.peer_ip = s.peer_ip;
    out.local_ip6 = s.local_ip6;
    out.peer_ip6 = s.peer_ip6;
    out.is_ipv6 = s.is_ipv6;
    out.ipv6_v6only = s.ipv6_v6only;
    out.peer_port = s.peer_port;
    out.tcb = s.tcb;
    out.tcb6 = s.tcb6;
    out.loopback_pending_accept_idx = s.loopback_pending_accept_idx;
    out.unix_peer_idx = s.unix_peer_idx;
    out.unix_path_len = s.unix_path_len;
    out.recv_timeout_ticks = s.recv_timeout_ticks;
    out.send_timeout_ticks = s.send_timeout_ticks;
    out.udp_count = s.udp_count;
    return out;
}

enum class LoopbackPipeDir : u8
{
    Recv = 0,
    Send = 1,
};

// Pins one direction of a loopback/AF_UNIX stream socket's pipe slot across an
// unlocked duetos::ipc::Pipe* call so concurrent SocketShutdown cannot release
// (and recycle) that pipe slot while the caller is still operating on it.
// Must be nested inside a SocketOperationPin so the Socket itself stays pinned
// until after Release() completes. Never nests g_sock_lock above g_pipe_lock.
class LoopbackPipeOpGuard
{
  public:
    LoopbackPipeOpGuard() = default;
    ~LoopbackPipeOpGuard() { Release(); }

    LoopbackPipeOpGuard(const LoopbackPipeOpGuard&) = delete;
    LoopbackPipeOpGuard& operator=(const LoopbackPipeOpGuard&) = delete;

    // Caller holds g_sock_lock and an active SocketOperationPin on `s`.
    bool AcquireLocked(Socket& s, LoopbackPipeDir dir)
    {
        if (m_socket != nullptr || !s.in_use || s.closing || !s.loopback_paired)
            return false;
        if (dir == LoopbackPipeDir::Recv)
        {
            if ((s.shutdown_flags & 0x1) != 0 || s.loopback_pipe_recv_release_due || s.loopback_pipe_recv_idx < 0 ||
                s.loopback_pipe_recv_ops == ~0u)
                return false;
            ++s.loopback_pipe_recv_ops;
            m_socket = &s;
            m_dir = dir;
            m_pipe_idx = s.loopback_pipe_recv_idx;
            return true;
        }
        if ((s.shutdown_flags & 0x2) != 0 || s.loopback_pipe_send_release_due || s.loopback_pipe_send_idx < 0 ||
            s.loopback_pipe_send_ops == ~0u)
            return false;
        ++s.loopback_pipe_send_ops;
        m_socket = &s;
        m_dir = dir;
        m_pipe_idx = s.loopback_pipe_send_idx;
        return true;
    }

    void Release()
    {
        if (m_socket == nullptr)
            return;
        i32 drop_pipe = -1;
        const LoopbackPipeDir dir = m_dir;
        {
            sync::SpinLockGuard guard(g_sock_lock);
            Socket& s = *m_socket;
            if (dir == LoopbackPipeDir::Recv)
            {
                if (s.loopback_pipe_recv_ops > 0)
                    --s.loopback_pipe_recv_ops;
                if (s.loopback_pipe_recv_ops == 0 && s.loopback_pipe_recv_release_due)
                {
                    drop_pipe = s.loopback_pipe_recv_idx;
                    s.loopback_pipe_recv_idx = -1;
                    s.loopback_pipe_recv_release_due = false;
                }
            }
            else
            {
                if (s.loopback_pipe_send_ops > 0)
                    --s.loopback_pipe_send_ops;
                if (s.loopback_pipe_send_ops == 0 && s.loopback_pipe_send_release_due)
                {
                    drop_pipe = s.loopback_pipe_send_idx;
                    s.loopback_pipe_send_idx = -1;
                    s.loopback_pipe_send_release_due = false;
                }
            }
        }
        m_socket = nullptr;
        m_pipe_idx = -1;
        if (drop_pipe >= 0)
        {
            if (dir == LoopbackPipeDir::Recv)
                ::duetos::ipc::PipeReleaseRead(static_cast<u32>(drop_pipe));
            else
                ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(drop_pipe));
        }
    }

    explicit operator bool() const { return m_pipe_idx >= 0; }
    u32 pipe_idx() const { return static_cast<u32>(m_pipe_idx); }

  private:
    Socket* m_socket = nullptr;
    LoopbackPipeDir m_dir = LoopbackPipeDir::Recv;
    i32 m_pipe_idx = -1;
};

// TCP interface retirement invalidates TcbIds under the TCP lock, but the
// socket pool deliberately is not called from that teardown path: doing so
// would introduce a g_tcb_lock -> g_sock_lock edge against socket operations
// which snapshot under g_sock_lock and then enter TCP. Reconcile lazily at
// socket API boundaries instead. The TCP liveness probe is always outside the
// socket lock, and the exact observed TcbId is revalidated before mutation.
//
// A listener with an already-published loopback child remains accept-capable;
// leave it intact until that child is consumed so interface retirement cannot
// strand the accepted socket. The next API boundary then clears the stale
// wire listener.
//
// A dual-stack listener holds two TCBs (tcb = IPv4, tcb6 = IPv6), possibly on
// different interfaces. When either one retires the listener stops listening
// as a whole, and the reference on the surviving half is dropped here so its
// port and table slot are freed; a later listen() then starts clean instead
// of failing port-in-use against its own orphan.
bool ReconcileRetiredStreamTcb(SocketOperationPin& pin)
{
    tcp::TcbId observed = tcp::kInvalidTcbId;
    tcp::TcbId observed6 = tcp::kInvalidTcbId;
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    const Socket& snapshot = *pin.socket;
    if (snapshot.in_use && !snapshot.closing && snapshot.type == kSocketTypeStream && !snapshot.loopback_paired)
    {
        observed = snapshot.tcb;
        observed6 = snapshot.tcb6;
    }
    sync::SpinLockRelease(g_sock_lock, flags);

    const bool retired = observed != tcp::kInvalidTcbId && !tcp::Alive(observed);
    const bool retired6 = observed6 != tcp::kInvalidTcbId && !tcp::Alive(observed6);
    if (!retired && !retired6)
        return false;

    flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& current = pin.mutable_socket();
    bool reconciled = false;
    tcp::TcbId survivor = tcp::kInvalidTcbId;
    if (current.in_use && !current.closing && current.type == kSocketTypeStream && !current.loopback_paired &&
        current.tcb == observed && current.tcb6 == observed6)
    {
        if (current.listening && current.loopback_pending_accept_idx != -1)
        {
            // This listener can still satisfy the pending local accept. Keep
            // the stale ID long enough for that one operation; no TCP call is
            // made with it because SocketAcceptNonblocking checks loopback
            // first. A later boundary reconciles it after the queue drains.
            sync::SpinLockRelease(g_sock_lock, flags);
            return false;
        }
        if (!retired && observed != tcp::kInvalidTcbId)
            survivor = observed;
        else if (!retired6 && observed6 != tcp::kInvalidTcbId)
            survivor = observed6;
        const bool was_connected = current.connected;
        current.tcb = tcp::kInvalidTcbId;
        current.tcb6 = tcp::kInvalidTcbId;
        current.connected = false;
        current.listening = false;
        if (was_connected)
            current.shutdown_flags |= 0x3;
        sched::WaitQueueWakeAll(&current.read_wq);
        sched::WaitQueueWakeAll(&current.accept_wq);
        reconciled = true;
    }
    sync::SpinLockRelease(g_sock_lock, flags);
    // The socket's reference on the live half; TCP calls stay outside the
    // pool lock. A survivor that retired meanwhile makes this a no-op.
    if (survivor != tcp::kInvalidTcbId)
        tcp::Release(survivor);
    if (reconciled)
        NotifySocketPollWake();
    return reconciled;
}

// Caller holds g_sock_lock. A teardown is only taken once both the
// user-handle refs and transient operation pins are gone.
bool TakeSocketTeardownLocked(Socket& s, SocketTeardown& out)
{
    if (!s.in_use || s.refs != 0 || s.pins != 0)
        return false;
    KASSERT(s.loopback_pipe_recv_ops == 0 && s.loopback_pipe_send_ops == 0, "net/socket",
            "tearing down socket with active loopback pipe ops");
    sched::WaitQueueWakeAll(&s.read_wq);
    sched::WaitQueueWakeAll(&s.accept_wq);
    out.idx = static_cast<u32>(&s - &g_pool[0]);
    out.generation = s.generation;
    out.tcb = s.tcb;
    out.tcb6 = s.tcb6;
    out.loopback_pipe_recv_idx = s.loopback_pipe_recv_idx;
    out.loopback_pipe_send_idx = s.loopback_pipe_send_idx;
    out.loopback_pending_accept_idx = s.loopback_pending_accept_idx;
    out.udp_rx = s.udp_rx;
    out.taken = true;
    s.in_use = false;
    s.closing = false;
    s.native_handle = false;
    s.owner_pid = 0;
    s.refs = 0;
    s.pins = 0;
    s.bound = false;
    s.connected = false;
    s.listening = false;
    s.shutdown_flags = 0;
    s.local_port = 0;
    s.peer_port = 0;
    s.local_ip = {};
    s.peer_ip = {};
    s.local_ip6 = {};
    s.peer_ip6 = {};
    s.is_ipv6 = false;
    s.ipv6_v6only = false;
    s.udp_count = 0;
    s.udp_head = 0;
    s.udp_tail = 0;
    s.udp_rx = nullptr;
    s.tcb = tcp::kInvalidTcbId;
    s.tcb6 = tcp::kInvalidTcbId;
    s.loopback_paired = false;
    s.loopback_pipe_recv_release_due = false;
    s.loopback_pipe_send_release_due = false;
    s.loopback_pipe_recv_idx = -1;
    s.loopback_pipe_send_idx = -1;
    s.loopback_pipe_recv_ops = 0;
    s.loopback_pipe_send_ops = 0;
    s.loopback_pending_accept_idx = -1;
    s.unix_path_len = 0;
    s.unix_peer_idx = -1;
    s.unix_peer_generation = 0;
    for (u32 i = 0; i < kSocketUnixPathCap; ++i)
        s.unix_path[i] = 0;
    s.opt_reuseaddr = false;
    s.opt_tcp_nodelay = false;
    s.opt_keepalive = false;
    s.opt_seq = 0;
    s.last_error = 0;
    s.opt_sndbuf = 65536;
    s.opt_rcvbuf = 65536;
    ++g_stats.releases;
    return true;
}

void FinishSocketTeardown(const SocketTeardown& td)
{
    if (!td.taken)
        return;
    if (td.idx < kSocketPoolCap)
        NotifySocketClose(td.idx, td.generation);
    if (td.udp_rx != nullptr)
        mm::KFree(td.udp_rx);
    if (td.tcb != tcp::kInvalidTcbId)
        tcp::Release(td.tcb);
    if (td.tcb6 != tcp::kInvalidTcbId)
        tcp::Release(td.tcb6);
    if (td.loopback_pipe_recv_idx >= 0)
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(td.loopback_pipe_recv_idx));
    if (td.loopback_pipe_send_idx >= 0)
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(td.loopback_pipe_send_idx));
    if (td.loopback_pending_accept_idx >= 0)
        SocketRelease(static_cast<u32>(td.loopback_pending_accept_idx));
    NotifySocketPollWake();
}

// The last user reference went away while an operation still pins the slot. That operation may be parked on the TCB, not
// on the socket, so wake it there; it sees `closing` and unwinds, which lets the deferred teardown run. Takes
// g_sock_lock and g_tcb_lock one after the other, never nested.
void WakePinnedStreamWaiters(u32 idx)
{
    tcp::TcbId tcb = tcp::kInvalidTcbId;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        if (g_pool[idx].in_use && g_pool[idx].closing)
            tcb = g_pool[idx].tcb;
    }
    if (tcb != tcp::kInvalidTcbId)
        tcp::WakeStreamWaiters(tcb);
}

// Caller holds g_sock_lock. Reserved slots are allocation transactions
// in flight; they are not free even though their Socket is not live yet.
u32 FindFreeSocketSlotLocked()
{
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        if (!g_pool[i].in_use && !g_slot_reserved[i])
            return i;
    }
    return kSocketPoolCap;
}

// Caller holds g_sock_lock. Why `owner` may not take another slot, or 0 if it
// may. Counted by scan so there is no counter to get out of step with the
// teardown paths. Reservations in flight count.
i32 SocketOwnerRefusalLocked(u64 owner)
{
    if (owner == 0)
        return 0;
    u32 total = 0;
    u32 mine = 0;
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        if (!g_pool[i].in_use && !g_slot_reserved[i])
            continue;
        ++total;
        if (g_slot_charge[i] == owner)
            ++mine;
    }
    if (mine >= kSocketPerOwnerCap)
        return kSocketAllocOwnerLimit;
    return total >= kSocketPoolCap - kSocketKernelReserve ? kSocketAllocFailed : 0;
}

// Caller holds g_sock_lock and owns either the free stream slot or the
// matching UDP reservation. No allocation, scheduling point, or external
// subsystem call is allowed here: publication is one lock transaction.
void PublishSocketLocked(Socket& s, u16 domain, u16 type, SocketDgram* rx)
{
    KASSERT(!s.in_use, "net/socket", "publishing over a live socket slot");
    s.closing = false;
    s.refs = 1;
    s.pins = 0;
    s.family = domain;
    s.type = type;
    s.iface_index = kInvalidNetInterfaceIndex;
    ++g_socket_generation_seq;
    if (g_socket_generation_seq == 0)
        ++g_socket_generation_seq;
    s.generation = g_socket_generation_seq;
    s.native_handle = false; // set by SocketSetOwner from the native syscall layer
    s.owner_pid = 0;
    s.bound = false;
    s.connected = false;
    s.listening = false;
    s.shutdown_flags = 0;
    s.local_port = 0;
    s.peer_port = 0;
    s.local_ip = {};
    s.peer_ip = {};
    s.local_ip6 = {};
    s.peer_ip6 = {};
    s.is_ipv6 = (domain == kSocketDomainInet6);
    s.ipv6_v6only = false;
    s.udp_head = 0;
    s.udp_tail = 0;
    s.udp_count = 0;
    s.udp_rx = rx;
    s.tcb = tcp::kInvalidTcbId;
    s.tcb6 = tcp::kInvalidTcbId;
    s.loopback_paired = false;
    s.loopback_pipe_recv_release_due = false;
    s.loopback_pipe_send_release_due = false;
    s.loopback_pipe_recv_idx = -1;
    s.loopback_pipe_send_idx = -1;
    s.loopback_pipe_recv_ops = 0;
    s.loopback_pipe_send_ops = 0;
    s.loopback_pending_accept_idx = -1;
    s.unix_path_len = 0;
    s.unix_peer_idx = -1;
    s.unix_peer_generation = 0;
    for (u32 i = 0; i < kSocketUnixPathCap; ++i)
        s.unix_path[i] = 0;
    s.opt_reuseaddr = false;
    s.opt_tcp_nodelay = false;
    s.opt_keepalive = false;
    s.opt_seq = 0;
    s.last_error = 0;
    s.opt_sndbuf = 65536;
    s.opt_rcvbuf = 65536;
    s.recv_timeout_ticks = 0; // block forever until a caller opts in
    s.send_timeout_ticks = 0;
    s.read_wq.head = nullptr;
    s.read_wq.tail = nullptr;
    s.accept_wq.head = nullptr;
    s.accept_wq.tail = nullptr;
    // Publish last. The lock is the real synchronization boundary, but
    // keeping the liveness bit last also makes accidental lockless probes
    // fail closed instead of observing a partially initialized socket.
    s.in_use = true;
}

bool InterfaceForLocalAddress(Ipv4Address address, u32* out_iface_index)
{
    if (out_iface_index == nullptr || IpZero(address))
        return false;
    const u64 count = InterfaceCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (!InterfaceIsBound(i))
            continue;
        if (!IpEqual(InterfaceIpv4ConfigRead(i).address, address))
            continue;
        *out_iface_index = i;
        return true;
    }
    return false;
}

} // namespace

void SocketRegisterPollWakeCallback(SocketPollWakeFn fn)
{
    if (fn == nullptr)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    for (u32 i = 0; i < kSocketPollWakeCbCap; ++i)
    {
        if (g_poll_wake_cbs[i] == fn)
            return;
    }
    for (u32 i = 0; i < kSocketPollWakeCbCap; ++i)
    {
        if (g_poll_wake_cbs[i] == nullptr)
        {
            __atomic_store_n(&g_poll_wake_cbs[i], fn, __ATOMIC_RELEASE);
            return;
        }
    }
}

void SocketRegisterCloseHook(SocketCloseHookFn fn)
{
    if (fn == nullptr)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    for (u32 i = 0; i < kSocketCloseHookCap; ++i)
    {
        if (g_close_hooks[i] == fn)
            return;
    }
    for (u32 i = 0; i < kSocketCloseHookCap; ++i)
    {
        if (g_close_hooks[i] == nullptr)
        {
            __atomic_store_n(&g_close_hooks[i], fn, __ATOMIC_RELEASE);
            return;
        }
    }
}

u64 SocketPollSequence()
{
    return __atomic_load_n(&g_sock_poll_seq, __ATOMIC_ACQUIRE);
}

const u64* SocketPollSequencePtr()
{
    return &g_sock_poll_seq;
}

sched::WaitQueue* SocketPollWaitQueue()
{
    return &g_sock_poll_wq;
}

void SocketNotifyActivity()
{
    NotifySocketPollWake();
}

i32 SocketAllocForOwner(u16 domain, u16 type, u64 owner)
{
    if (domain != kSocketDomainInet && domain != kSocketDomainInet6 && domain != kSocketDomainUnix)
    {
        KLOG_ONCE_WARN_V("net/socket", "SocketAlloc: unsupported domain", domain);
        return -1;
    }
    if (type != kSocketTypeDgram && type != kSocketTypeStream)
    {
        KLOG_ONCE_WARN_V("net/socket", "SocketAlloc: unsupported type", type);
        return -1;
    }

    auto flags = sync::SpinLockAcquire(g_sock_lock);
    const u32 slot = FindFreeSocketSlotLocked();
    const i32 refusal = SocketOwnerRefusalLocked(owner);
    if (slot == kSocketPoolCap || refusal != 0)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return refusal != 0 ? refusal : kSocketAllocFailed;
    }
    g_slot_charge[slot] = owner;

    if (type == kSocketTypeStream)
    {
        // A stream socket has no out-of-lock construction. Publish it
        // before releasing the lock so no preemption/SMP collision can
        // observe the same slot as free.
        PublishSocketLocked(g_pool[slot], domain, type, nullptr);
        ++g_stats.allocs;
        sync::SpinLockRelease(g_sock_lock, flags);
        return static_cast<i32>(slot);
    }

    // UDP needs an RX ring, and KMalloc must never run under a spinlock.
    // Claim the slot first, then construct and commit it transactionally.
    g_slot_reserved[slot] = true;
    sync::SpinLockRelease(g_sock_lock, flags);

    SocketDgram* rx = static_cast<SocketDgram*>(mm::KMalloc(sizeof(SocketDgram) * kSocketUdpRxQueueCap));
    if (rx == nullptr)
    {
        flags = sync::SpinLockAcquire(g_sock_lock);
        KASSERT(g_slot_reserved[slot] && !g_pool[slot].in_use, "net/socket",
                "UDP socket reservation lost before OOM rollback");
        g_slot_reserved[slot] = false;
        sync::SpinLockRelease(g_sock_lock, flags);
        // UDP RX ring allocation failed — caller sees EMFILE-shaped
        // error but the kernel still records the actual OOM cause.
        KLOG_ERROR("net/socket", "SocketAlloc: UDP rx ring KMalloc failed");
        return -1;
    }
    for (u32 i = 0; i < kSocketUdpRxQueueCap; ++i)
        rx[i] = SocketDgram{};

    flags = sync::SpinLockAcquire(g_sock_lock);
    KASSERT(g_slot_reserved[slot] && !g_pool[slot].in_use, "net/socket", "UDP socket reservation lost before publish");
    PublishSocketLocked(g_pool[slot], domain, type, rx);
    g_slot_reserved[slot] = false;
    ++g_stats.allocs;
    sync::SpinLockRelease(g_sock_lock, flags);
    return static_cast<i32>(slot);
}

i32 SocketAlloc(u16 domain, u16 type)
{
    return SocketAllocForOwner(domain, type, 0);
}

void SocketRetain(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    if (g_pool[idx].in_use && !g_pool[idx].closing)
        ++g_pool[idx].refs;
}

SocketRef SocketRefOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return kInvalidSocketRef;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing)
        return kInvalidSocketRef;
    return SocketRef{idx, s.generation};
}

bool SocketRefIsLive(SocketRef ref)
{
    if (!SocketRefIsValid(ref))
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[ref.idx];
    return s.in_use && !s.closing && s.generation == ref.generation;
}

void SocketSetOwner(u32 idx, u64 pid)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    Socket& s = g_pool[idx];
    if (!s.in_use || s.closing)
        return;
    // The creation reference now belongs to `pid`'s native handle. A second
    // stamp would let two handles share one reference, so it is refused.
    KASSERT(!s.native_handle, "net/socket", "native handle stamped twice");
    s.native_handle = true;
    s.owner_pid = pid;
}

u64 SocketOwnerOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return 0;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    return (s.in_use && !s.closing && s.native_handle) ? s.owner_pid : 0;
}

bool SocketOwnedBy(u32 idx, u64 pid, u64* out_generation)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing)
        return false;
    if (out_generation != nullptr)
        *out_generation = s.generation;
    return (pid != 0) ? (s.native_handle && s.owner_pid == pid) : !s.native_handle;
}

bool SocketPinOwned(u32 idx, u64 pid)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || !s.native_handle || s.owner_pid != pid)
        return false;
    ++s.pins;
    return true;
}

bool SocketReleaseOwned(u32 idx, u64 pid)
{
    if (idx >= kSocketPoolCap)
        return false;
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || !s.native_handle || s.owner_pid != pid || s.refs == 0)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    s.native_handle = false;
    s.owner_pid = 0;
    --s.refs;
    bool became_closing = false;
    if (s.refs == 0)
    {
        s.closing = true;
        became_closing = true;
        sched::WaitQueueWakeAll(&s.read_wq);
        sched::WaitQueueWakeAll(&s.accept_wq);
    }
    const u64 generation = s.generation;
    SocketTeardown td;
    (void)TakeSocketTeardownLocked(s, td);
    sync::SpinLockRelease(g_sock_lock, flags);
    if (became_closing && !td.taken)
    {
        WakePinnedStreamWaiters(idx);
        NotifySocketClose(idx, generation);
        NotifySocketPollWake();
    }
    FinishSocketTeardown(td);
    return true;
}

tcp::TcbId SocketTcbOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return tcp::kInvalidTcbId;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || s.loopback_paired || s.type != kSocketTypeStream)
        return tcp::kInvalidTcbId;
    return s.tcb;
}

void SocketReleaseByOwner(u64 pid)
{
    if (pid == 0)
        return; // kernel-owned sockets are never swept by a process exit
    for (u32 i = 0; i < kSocketPoolCap; ++i)
    {
        auto flags = sync::SpinLockAcquire(g_sock_lock);
        Socket& s = g_pool[i];
        const bool match = s.in_use && s.native_handle && s.owner_pid == pid && s.refs != 0;
        bool became_closing = false;
        if (match)
        {
            // The exiting process's native handle is gone: drop exactly the
            // one reference it held. Any other holder (an inherited KFile in
            // a forked child, a kernel caller) keeps the socket alive; when
            // this was the last reference, teardown is deferred until
            // transient operation pins drain.
            s.native_handle = false;
            s.owner_pid = 0;
            --s.refs;
            if (s.refs == 0)
            {
                s.closing = true;
                became_closing = true;
                sched::WaitQueueWakeAll(&s.read_wq);
                sched::WaitQueueWakeAll(&s.accept_wq);
            }
        }
        const u64 generation = s.generation;
        SocketTeardown td;
        if (match)
            (void)TakeSocketTeardownLocked(s, td);
        // FinishSocketTeardown may call SocketRelease, which takes
        // g_sock_lock itself (not recursive) — drop it first.
        sync::SpinLockRelease(g_sock_lock, flags);
        if (match)
        {
            // Detach subsystem associations (IOCP/KEvent) immediately even if
            // a transient operation pin defers FinishSocketTeardown.
            if (became_closing && !td.taken)
            {
                WakePinnedStreamWaiters(i);
                NotifySocketClose(i, generation);
                NotifySocketPollWake();
            }
            FinishSocketTeardown(td);
        }
    }
}

void SocketRelease(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return;
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = g_pool[idx];
    if (!s.in_use || s.refs == 0)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return;
    }
    --s.refs;
    bool became_closing = false;
    if (s.refs == 0)
    {
        s.closing = true;
        became_closing = true;
        sched::WaitQueueWakeAll(&s.read_wq);
        sched::WaitQueueWakeAll(&s.accept_wq);
    }
    const u64 generation = s.generation;
    SocketTeardown td;
    (void)TakeSocketTeardownLocked(s, td);
    sync::SpinLockRelease(g_sock_lock, flags);
    if (became_closing && !td.taken)
    {
        WakePinnedStreamWaiters(idx);
        NotifySocketClose(idx, generation);
        NotifySocketPollWake();
    }
    FinishSocketTeardown(td);
}

bool SocketAlive(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing;
}

const Socket* SocketPin(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return nullptr;
    sync::SpinLockGuard guard(g_sock_lock);
    Socket& s = g_pool[idx];
    if (!s.in_use || s.closing)
        return nullptr;
    ++s.pins;
    return &s;
}

void SocketUnpin(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return;
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = g_pool[idx];
    if (!s.in_use || s.pins == 0)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return;
    }
    --s.pins;
    SocketTeardown td;
    (void)TakeSocketTeardownLocked(s, td);
    sync::SpinLockRelease(g_sock_lock, flags);
    FinishSocketTeardown(td);
}

bool SocketIsListening(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);
    sync::SpinLockGuard guard(g_sock_lock);
    return pin.socket->in_use && !pin.socket->closing && pin.socket->listening;
}

bool SocketIsConnected(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);
    sync::SpinLockGuard guard(g_sock_lock);
    return pin.socket->in_use && !pin.socket->closing && pin.socket->connected;
}

bool SocketReadShutdown(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing && (g_pool[idx].shutdown_flags & 0x1) != 0;
}

bool SocketDgramReady(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing && g_pool[idx].udp_count != 0;
}

u16 SocketTypeOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return 0;
    sync::SpinLockGuard guard(g_sock_lock);
    return (g_pool[idx].in_use && !g_pool[idx].closing) ? g_pool[idx].type : 0;
}

bool SocketBind(u32 idx, Ipv4Address local_ip, u16 local_port)
{
    if (idx >= kSocketPoolCap)
        return false;
    // Refuse unprivileged socket binds on well-known privileged ports (< 1024).
    // Kernel services (DHCP :68) use stack.cpp's NetUdpBindRx directly rather
    // than SocketBind, and DRSH/netd bind >= 1024.
    if (local_port != 0 && local_port < 1024)
        return false;
    u32 local_iface_index = kInvalidNetInterfaceIndex;
    if (!IpZero(local_ip))
        (void)InterfaceForLocalAddress(local_ip, &local_iface_index);
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    const u16 sock_type = SocketTypeOf(idx);
    if (sock_type == kSocketTypeDgram && local_port != 0 && NetUdpPortBoundByKernel(local_port))
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || s.bound)
        return false;
    if (s.type == kSocketTypeDgram)
    {
        u16 port = local_port;
        if (port == 0)
            port = AllocEphemeralUdpPort();
        if (port == 0)
            return false;
        for (u32 i = 0; i < kSocketPoolCap; ++i)
        {
            if (i == idx)
                continue;
            const Socket& other = g_pool[i];
            if (other.in_use && other.type == kSocketTypeDgram && other.bound && other.local_port == port &&
                UdpSocketsConflictLocked(other, s.is_ipv6, s.ipv6_v6only))
                return false;
        }
        s.local_port = port;
    }
    else
    {
        // TCP — port is recorded now; tcp::Listen / tcp::Connect
        // does the real port-claim later. Ephemeral port allocation
        // for active opens happens in tcp::Connect.
        s.local_port = local_port;
    }
    s.local_ip = local_ip;
    if (s.is_ipv6)
        s.local_ip6 = IpZero(local_ip) ? Ipv6Address{} : Ipv6AddressFromV4Mapped(local_ip);
    s.iface_index = local_iface_index;
    s.bound = true;
    ++g_stats.binds;
    return true;
}

bool SocketListen(u32 idx, u32 backlog)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || s.type != kSocketTypeStream || !s.bound)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    if (s.listening)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return true;
    }
    if (StreamSocketBusyLocked(s))
    {
        // Connected, or still holding a TCB: the listener TCBs would
        // overwrite s.tcb / s.tcb6 and leak the old reference. A connected
        // AF_UNIX socket must not take clients either.
        // Both listen() callers map false to EINVAL, which is what POSIX
        // and Linux return for listen() on a connected socket.
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    if (s.family == kSocketDomainUnix)
    {
        s.listening = true;
        sync::SpinLockRelease(g_sock_lock, flags);
        return true;
    }
    const bool is_v6 = s.is_ipv6;
    const bool v6_only = s.ipv6_v6only;
    const Ipv6Address ip6 = s.local_ip6;
    const bool v6_wild = is_v6 && Ipv6AddressIsZero(ip6);
    // Pure IPv6 listener: IPV6_V6ONLY, or bound to a native (non-mapped)
    // IPv6 address. A dual-stack `[::]` listener takes both families; a
    // `::ffff:a.b.c.d` listener is IPv4-only.
    const bool pure_v6 = is_v6 && (v6_only || (!v6_wild && !Ipv6AddressIsV4Mapped(ip6)));
    if ((pure_v6 && Ipv6AddressIsLoopback(ip6)) || (!pure_v6 && s.local_ip.octets[0] == 127))
    {
        // Loopback-bound listener (`::1`, 127/8, or ::ffff:127/8 on a
        // dual-stack socket): served only by the in-kernel loopback
        // short-circuits in SocketConnect / SocketConnectV6. Never register a
        // wire TCB for it -- loopback has no interface of its own, and a TCB
        // on the active NIC would let LAN peers reach a service that asked
        // for loopback-only exposure (RFC 1122 3.2.1.3(g), RFC 4291 2.5.3).
        // With no TCB there is no port claim either: refuse a port that any
        // other IPv4-reachable listener already serves (EADDRINUSE).
        if (!pure_v6 && Ipv4LoopbackListenerOnPortLocked(idx, s.local_port, /*only_without_wire_tcb=*/false))
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return false;
        }
        s.listening = true;
        sync::SpinLockRelease(g_sock_lock, flags);
        return true;
    }
    if (backlog == 0)
        backlog = 1;
    const u32 cap = (backlog > tcp::kListenBacklogMax) ? tcp::kListenBacklogMax : backlog;
    const u16 port = s.local_port;
    const Ipv4Address ip = s.local_ip;
    const u32 bound_iface = s.iface_index;
    sync::SpinLockRelease(g_sock_lock, flags);

    // IPv4 half (every listener except a pure IPv6 one).
    tcp::TcbId tcb4 = tcp::kInvalidTcbId;
    u32 iface_index = bound_iface;
    if (!pure_v6)
    {
        if (iface_index == kInvalidNetInterfaceIndex)
        {
            Ipv4InterfaceConfig config{};
            if (!InterfaceForLocalAddress(ip, &iface_index) &&
                !ActiveIpv4ConfigRead(&iface_index, &config, Ipv4ConfigRequirement::AddressOnly))
            {
                // A dual-stack wildcard listener can still serve IPv6
                // without an IPv4 interface; an IPv4 listener cannot.
                if (!is_v6)
                    return false;
                iface_index = 0;
            }
        }
        tcb4 = tcp::Listen(iface_index, ip, port, cap);
        // With an interface up, a failed Listen is a port conflict or a full
        // TCB table: refuse (callers report EINVAL) rather than hand back a listener
        // that silently never sees wire traffic. Only a dual-stack listener
        // with no IPv4 interface at all goes on without its IPv4 half.
        if (tcb4 == tcp::kInvalidTcbId && (!is_v6 || InterfaceIsBound(iface_index)))
            return false;
    }

    // Register the post-unlock accept-wake hook before creating wire listener
    // TCBs so dual-stack accept() and poll/select/epoll wake immediately when
    // either an IPv4 or IPv6 child completes its handshake.
    tcp::SetAcceptWakeCallback(&SocketNotifyActivity);

    // IPv6 half (pure IPv6 listeners and dual-stack `[::]`) on the native
    // IPv6 TCP path (D-BS13). With no interface up the listener still serves
    // `::1` through the loopback short-circuit; with one up, a failed
    // ListenV6 refuses the listen for the same reason as the IPv4 half.
    tcp::TcbId tcb6 = tcp::kInvalidTcbId;
    u32 iface6 = kInvalidNetInterfaceIndex;
    if (pure_v6 || v6_wild)
    {
        iface6 = SelectIpv6Interface(bound_iface);
        if (iface6 != kInvalidNetInterfaceIndex)
        {
            tcb6 = tcp::ListenV6(iface6, pure_v6 ? ip6 : Ipv6Address{}, port, cap);
            if (tcb6 == tcp::kInvalidTcbId)
            {
                KLOG_DEBUG_V("net/socket", "listen: IPv6 wire TCB refused (port)", port);
                if (tcb4 != tcp::kInvalidTcbId)
                    tcp::Release(tcb4);
                return false;
            }
        }
        else
        {
            KLOG_DEBUG_V("net/socket", "listen: no IPv6 interface, loopback only (port)", port);
        }
    }

    flags = sync::SpinLockAcquire(g_sock_lock);
    // The pool lock was dropped across tcp::Listen — a close or a
    // racing listen on another CPU may have landed meanwhile, and
    // overwriting s.tcb here would strand the other TCB. A connect that
    // committed meanwhile counts too (StreamSocketBusyLocked).
    // Checked here, at the commit, so it cannot race a loopback-bound listen
    // (which checks and commits under this same lock): a listener that would
    // answer IPv4 loopback connects must not share a port with a TCB-less one.
    if (!s.in_use || s.closing || StreamSocketBusyLocked(s) ||
        (!pure_v6 && Ipv4LoopbackListenerOnPortLocked(idx, port, /*only_without_wire_tcb=*/true)))
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        if (tcb4 != tcp::kInvalidTcbId)
            tcp::Release(tcb4);
        if (tcb6 != tcp::kInvalidTcbId)
            tcp::Release(tcb6);
        return false;
    }
    if (pure_v6)
    {
        s.tcb = tcb6;
        if (tcb6 != tcp::kInvalidTcbId)
            s.iface_index = iface6;
    }
    else
    {
        s.tcb = tcb4;
        s.tcb6 = tcb6;
        s.iface_index = iface_index;
    }
    s.listening = true;
    sync::SpinLockRelease(g_sock_lock, flags);
    return true;
}

bool SocketConnect(u32 idx, Ipv4Address peer_ip, u16 peer_port, u64 timeout_ticks)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    if (s.type == kSocketTypeDgram)
    {
        if (!s.bound)
        {
            const u16 ephem = AllocEphemeralUdpPort();
            if (ephem == 0)
            {
                sync::SpinLockRelease(g_sock_lock, flags);
                return false;
            }
            s.local_port = ephem;
            s.bound = true;
        }
        s.peer_ip = peer_ip;
        // A dual-stack AF_INET6 socket connected through the IPv4 entry point
        // filters inbound datagrams on peer_ip6 (UdpPeerAcceptsLocked).
        if (s.is_ipv6)
            s.peer_ip6 = Ipv6AddressFromV4Mapped(peer_ip);
        s.peer_port = peer_port;
        s.connected = true;
        ++g_stats.connects;
        sync::SpinLockRelease(g_sock_lock, flags);
        return true;
    }

    if (StreamSocketBusyLocked(s))
    {
        // Listening, connected or holding a TCB (EISCONN): a new TCB would
        // overwrite s.tcb and leak the old one.
        // GAP: the bool result cannot say EISCONN/EINVAL, so callers map the
        // refusal to ENETDOWN/ECONNREFUSED — revisit when SocketConnect
        // returns an errno.
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }

    // SOCK_STREAM loopback short-circuit (T3-01).
    const bool is_loopback_ip = (peer_ip.octets[0] == 127);
    if (is_loopback_ip)
    {
        i32 listener_idx = -1;
        for (u32 i = 0; i < kSocketPoolCap; ++i)
        {
            const bool v6_accepts_v4 = g_pool[i].family == kSocketDomainInet6 && !g_pool[i].ipv6_v6only &&
                                       (Ipv6AddressIsZero(g_pool[i].local_ip6) ||
                                        (Ipv6AddressIsV4Mapped(g_pool[i].local_ip6) &&
                                         (IpZero(Ipv6AddressExtractV4Mapped(g_pool[i].local_ip6)) ||
                                          IpEqual(Ipv6AddressExtractV4Mapped(g_pool[i].local_ip6), peer_ip))));
            if (g_pool[i].in_use && g_pool[i].type == kSocketTypeStream && g_pool[i].listening &&
                g_pool[i].local_port == peer_port && (g_pool[i].family == kSocketDomainInet || v6_accepts_v4))
            {
                listener_idx = static_cast<i32>(i);
                break;
            }
        }
        if (listener_idx < 0)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return false;
        }
        if (g_pool[listener_idx].loopback_pending_accept_idx != -1)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return false;
        }
        const u16 listener_family = g_pool[listener_idx].family;
        const u64 listener_charge = g_slot_charge[listener_idx];
        const u64 listener_gen = g_pool[listener_idx].generation;
        // SocketAlloc / PipeAlloc both allocate, so the lock has to go
        // before either; the pairing below re-validates both ends.
        sync::SpinLockRelease(g_sock_lock, flags);
        const i32 accepted_idx = SocketAllocForOwner(listener_family, kSocketTypeStream, listener_charge);
        if (accepted_idx < 0)
            return false;
        const i32 c2s_pipe = ::duetos::ipc::PipeAlloc();
        if (c2s_pipe < 0)
        {
            SocketRelease(static_cast<u32>(accepted_idx));
            return false;
        }
        const i32 s2c_pipe = ::duetos::ipc::PipeAlloc();
        if (s2c_pipe < 0)
        {
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(c2s_pipe));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(c2s_pipe));
            SocketRelease(static_cast<u32>(accepted_idx));
            return false;
        }
        flags = sync::SpinLockAcquire(g_sock_lock);
        if (!g_pool[idx].in_use || g_pool[idx].closing || StreamSocketBusyLocked(g_pool[idx]) ||
            !g_pool[listener_idx].in_use || g_pool[listener_idx].closing ||
            g_pool[listener_idx].generation != listener_gen || !g_pool[listener_idx].listening ||
            g_pool[listener_idx].loopback_pending_accept_idx != -1)
        {
            // Either end went away, the connector connected or listened
            // meanwhile, or another connector won the listener's single
            // pending slot while the lock was down.
            sync::SpinLockRelease(g_sock_lock, flags);
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(c2s_pipe));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(c2s_pipe));
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(s2c_pipe));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(s2c_pipe));
            SocketRelease(static_cast<u32>(accepted_idx));
            return false;
        }
        Socket& cs = g_pool[idx];
        Socket& as = g_pool[accepted_idx];
        cs.peer_ip = peer_ip;
        if (cs.is_ipv6)
            cs.peer_ip6 = Ipv6AddressFromV4Mapped(peer_ip);
        cs.peer_port = peer_port;
        cs.connected = true;
        cs.loopback_paired = true;
        cs.loopback_pipe_send_idx = c2s_pipe;
        cs.loopback_pipe_recv_idx = s2c_pipe;
        as.local_ip = peer_ip;
        as.local_port = peer_port;
        as.bound = true;
        Ipv4Address loopback_ip = {{127, 0, 0, 1}};
        as.peer_ip = loopback_ip;
        if (as.is_ipv6)
        {
            as.local_ip6 = Ipv6AddressFromV4Mapped(peer_ip);
            as.peer_ip6 = Ipv6AddressFromV4Mapped(loopback_ip);
        }
        as.peer_port = 0;
        as.connected = true;
        as.loopback_paired = true;
        as.loopback_pipe_send_idx = s2c_pipe;
        as.loopback_pipe_recv_idx = c2s_pipe;
        g_pool[listener_idx].loopback_pending_accept_idx = accepted_idx;
        ++g_pool[listener_idx].poll_arrivals;
        sched::WaitQueueWakeAll(&g_pool[listener_idx].accept_wq);
        ++g_stats.connects;
        sync::SpinLockRelease(g_sock_lock, flags);
        NotifySocketPollWake();
        return true;
    }

    // On-wire SOCK_STREAM via tcp::Connect. A port picked by bind() is the
    // connection's source port (D-BS14); tcp::Connect refuses it when the
    // 4-tuple already exists. Unbound (or port-0) sockets get an ephemeral.
    u32 iface_index = s.iface_index;
    const u16 bound_port = s.bound ? s.local_port : 0;
    sync::SpinLockRelease(g_sock_lock, flags);
    if (iface_index == kInvalidNetInterfaceIndex)
    {
        Ipv4InterfaceConfig config{};
        if (!Ipv4ConfigForTargetRead(peer_ip, &iface_index, &config))
            return false;
    }
    const tcp::TcbId tcb = tcp::Connect(iface_index, peer_ip, peer_port, bound_port);
    if (tcb == tcp::kInvalidTcbId)
        return false;
    const bool ok = tcp::WaitConnected(tcb, timeout_ticks);
    Ipv4Address le_ip{};
    u16 le_port = 0;
    const bool have_local_endpoint = ok && tcp::GetLocalEndpoint(tcb, &le_ip, &le_port);
    flags = sync::SpinLockAcquire(g_sock_lock);
    // The handshake wait is long; the socket can be closed under us, or a
    // concurrent connect / listen on it can commit first.
    if (!ok || !s.in_use || s.closing || StreamSocketBusyLocked(s))
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        tcp::Abort(tcb);
        tcp::Release(tcb);
        return false;
    }
    s.tcb = tcb;
    ++s.opt_seq;
    s.peer_ip = peer_ip;
    s.peer_port = peer_port;
    s.iface_index = iface_index;
    s.connected = true;
    if (have_local_endpoint)
    {
        s.local_ip = le_ip;
        s.local_port = le_port;
        s.bound = true;
    }
    ++g_stats.connects;
    sync::SpinLockRelease(g_sock_lock, flags);
    SyncStreamOptions(pin);
    NotifySocketPollWake();
    return true;
}

bool SocketConnect(u32 idx, Ipv4Address peer_ip, u16 peer_port)
{
    return SocketConnect(idx, peer_ip, peer_port, kSocketConnectTimeoutTicks);
}

i32 SocketAcceptLoopback(u32 listener_idx, Ipv4Address* out_peer_ip, u16* out_peer_port)
{
    if (listener_idx >= kSocketPoolCap)
        return -1;
    SocketOperationPin pin(listener_idx);
    if (!pin)
        return -1;
    (void)ReconcileRetiredStreamTcb(pin);
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& l = pin.mutable_socket();
    if (!l.in_use || l.type != kSocketTypeStream || !l.listening || l.loopback_pending_accept_idx == -1)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return -1;
    }
    const i32 accepted = l.loopback_pending_accept_idx;
    l.loopback_pending_accept_idx = -1;
    Ipv4Address peer_ip = {{127, 0, 0, 1}};
    u16 peer_port = 0;
    if (accepted >= 0 && static_cast<u32>(accepted) < kSocketPoolCap)
    {
        peer_ip = g_pool[accepted].peer_ip;
        peer_port = g_pool[accepted].peer_port;
    }
    sync::SpinLockRelease(g_sock_lock, flags);
    if (out_peer_ip != nullptr)
        *out_peer_ip = peer_ip;
    if (out_peer_port != nullptr)
        *out_peer_port = peer_port;
    return accepted;
}

i32 SocketAcceptNonblocking(u32 listener_idx, Ipv4Address* out_peer_ip, u16* out_peer_port)
{
    if (listener_idx >= kSocketPoolCap)
        return -1;
    SocketOperationPin pin(listener_idx);
    if (!pin)
        return -1;
    (void)ReconcileRetiredStreamTcb(pin);
    // Loopback first — cheaper.
    const i32 lb = SocketAcceptLoopback(listener_idx, out_peer_ip, out_peer_port);
    if (lb >= 0)
        return lb;
    // On-wire: ask the TCB table.
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& l = g_pool[listener_idx];
    if (!l.in_use || l.closing || l.type != kSocketTypeStream || !l.listening)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return -1;
    }
    if (l.tcb == tcp::kInvalidTcbId && l.tcb6 == tcp::kInvalidTcbId)
    {
        const bool local_only =
            (l.family == kSocketDomainUnix || l.family == kSocketDomainInet6 || l.local_ip.octets[0] == 127);
        sync::SpinLockRelease(g_sock_lock, flags);
        return local_only ? -11 : -1;
    }
    // Listening TCBs in order: the primary (IPv4, or a pure IPv6 listener's
    // IPv6 TCB), then a dual-stack listener's IPv6 half. The TCB family picks
    // the accept call: the IPv4 one would hand back an IPv6 child with a
    // garbage IPv4 peer.
    const tcp::TcbId listener_tcbs[2] = {l.tcb, l.tcb6};
    const u16 listener_family = l.family;
    // Accepted children inherit the listener's options (Linux / Winsock semantics).
    const bool listener_nodelay = l.opt_tcp_nodelay;
    const bool listener_keepalive = l.opt_keepalive;
    const u64 listener_charge = g_slot_charge[listener_idx];
    sync::SpinLockRelease(g_sock_lock, flags);
    Ipv4Address peer_ip{};
    Ipv6Address peer_ip6{};
    u16 peer_port = 0;
    tcp::TcbId child = tcp::kInvalidTcbId;
    bool child_v6 = false;
    for (const tcp::TcbId listener_tcb : listener_tcbs)
    {
        if (listener_tcb == tcp::kInvalidTcbId)
            continue;
        child_v6 = tcp::IsIpv6(listener_tcb);
        child = child_v6 ? tcp::AcceptNonblockingV6(listener_tcb, &peer_ip6, &peer_port)
                         : tcp::AcceptNonblocking(listener_tcb, &peer_ip, &peer_port);
        if (child != tcp::kInvalidTcbId)
            break;
    }
    if (child == tcp::kInvalidTcbId)
    {
        const bool retired = (listener_tcbs[0] != tcp::kInvalidTcbId && !tcp::Alive(listener_tcbs[0])) ||
                             (listener_tcbs[1] != tcp::kInvalidTcbId && !tcp::Alive(listener_tcbs[1]));
        if (retired)
        {
            (void)ReconcileRetiredStreamTcb(pin);
            return -1;
        }
        return -11; // EAGAIN
    }

    const i32 new_idx = SocketAllocForOwner(listener_family, kSocketTypeStream, listener_charge);
    if (new_idx < 0)
    {
        tcp::Abort(child);
        tcp::Release(child);
        return -1;
    }
    Ipv4Address le_ip{};
    Ipv6Address le_ip6{};
    u16 le_port = 0;
    const bool have_local_endpoint =
        child_v6 ? tcp::GetLocalEndpointV6(child, &le_ip6, &le_port) : tcp::GetLocalEndpoint(child, &le_ip, &le_port);
    flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& cs = g_pool[new_idx];
    cs.tcb = child;
    cs.opt_tcp_nodelay = listener_nodelay;
    cs.opt_keepalive = listener_keepalive;
    ++cs.opt_seq;
    cs.peer_ip = peer_ip;
    if (child_v6)
        cs.peer_ip6 = peer_ip6;
    else if (cs.is_ipv6)
        cs.peer_ip6 = Ipv6AddressFromV4Mapped(peer_ip);
    cs.peer_port = peer_port;
    cs.connected = true;
    if (have_local_endpoint)
    {
        cs.local_ip = le_ip;
        if (child_v6)
            cs.local_ip6 = le_ip6;
        else if (cs.is_ipv6)
            cs.local_ip6 = Ipv6AddressFromV4Mapped(le_ip);
        cs.local_port = le_port;
        cs.bound = true;
    }
    sync::SpinLockRelease(g_sock_lock, flags);
    {
        SocketOperationPin child_pin(static_cast<u32>(new_idx));
        if (child_pin)
            SyncStreamOptions(child_pin);
    }
    if (out_peer_ip != nullptr)
        *out_peer_ip = peer_ip;
    if (out_peer_port != nullptr)
        *out_peer_port = peer_port;
    return new_idx;
}

i32 SocketAccept(u32 listener_idx, Ipv4Address* out_peer_ip, u16* out_peer_port)
{
    if (listener_idx >= kSocketPoolCap)
        return -1;
    SocketOperationPin pin(listener_idx);
    if (!pin)
        return -1;
    while (true)
    {
        const u64 poll_seq = SocketPollSequence();
        const i32 accepted = SocketAcceptNonblocking(listener_idx, out_peer_ip, out_peer_port);
        if (accepted != -11)
            return accepted;

        // Nothing ready. Block on the TCB's accept wait queue (or on
        // SocketPollWaitQueue for a dual-stack listener with both halves live,
        // woken after g_tcb_lock release via tcp::SetAcceptWakeCallback) with
        // a short timeout as a backstop for loopback wakers.
        auto flags = sync::SpinLockAcquire(g_sock_lock);
        Socket& l = g_pool[listener_idx];
        if (!l.in_use || l.closing || l.type != kSocketTypeStream || !l.listening)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return -1;
        }
        const bool dual_wire = (l.tcb != tcp::kInvalidTcbId && l.tcb6 != tcp::kInvalidTcbId);
        const tcp::TcbId listener_tcb = (l.tcb != tcp::kInvalidTcbId) ? l.tcb : l.tcb6;
        const bool local_only =
            (l.family == kSocketDomainUnix || l.family == kSocketDomainInet6 || l.local_ip.octets[0] == 127);
        if (listener_tcb == tcp::kInvalidTcbId)
        {
            if (!local_only)
            {
                sync::SpinLockRelease(g_sock_lock, flags);
                return -1;
            }
            const bool park = (l.loopback_pending_accept_idx == -1);
            sync::SpinLockRelease(g_sock_lock, flags);
            if (park)
                sched::WaitQueueBlockTimeout(&l.accept_wq, /*ticks=*/5);
            continue;
        }
        sync::SpinLockRelease(g_sock_lock, flags);
        if (dual_wire)
        {
            flags = sync::SpinLockAcquire(g_sock_lock);
            const bool park = g_pool[listener_idx].in_use && g_pool[listener_idx].loopback_pending_accept_idx == -1 &&
                              SocketPollSequence() == poll_seq;
            sync::SpinLockRelease(g_sock_lock, flags);
            if (park)
                sched::WaitQueueBlockTimeout(SocketPollWaitQueue(), /*ticks=*/5);
            continue;
        }
        sched::WaitQueue* wq = tcp::AcceptWaitQueue(listener_tcb);
        if (wq != nullptr)
        {
            // Re-check under the pool lock so we don't lose a wake that
            // arrived between the AcceptNonblocking check and now. The
            // park itself runs after the lock is dropped — a spinlock
            // must not be held across a scheduling point — so the
            // timeout, not the lock, is what bounds the residual race.
            flags = sync::SpinLockAcquire(g_sock_lock);
            const bool park = g_pool[listener_idx].in_use && g_pool[listener_idx].loopback_pending_accept_idx == -1;
            sync::SpinLockRelease(g_sock_lock, flags);
            if (park)
            {
                // WaitQueueBlockTimeout acquires g_sched_lock (IRQ-save) and
                // restores this task's own saved RFLAGS on resume — no raw
                // Cli/Sti that would clobber an int 0x80 caller's IF state.
                sched::WaitQueueBlockTimeout(wq, /*ticks=*/5);
            }
        }
        else
        {
            sched::SchedSleepTicks(5);
        }
    }
}

i64 SocketSendDgram(u32 idx, Ipv4Address dst_ip, u16 dst_port, const u8* data, u32 len)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (len > 0 && data == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = *pin.socket;
        if (!s.in_use || s.closing || s.type != kSocketTypeDgram)
            return -88;
        state = SnapshotSocketLocked(s);
    }
    if ((state.shutdown_flags & 0x2) != 0)
        return -32;
    Ipv4Address dst = dst_ip;
    u16 port = dst_port;
    if (port == 0 && state.connected)
    {
        dst = state.peer_ip;
        port = state.peer_port;
    }
    if (port == 0)
        return -39;
    if (!state.bound)
    {
        // Claim + record under one lock hold: AllocEphemeralUdpPort
        // scans the pool for a free port, so splitting the two halves
        // lets a peer on another CPU bind the same port in between.
        sync::SpinLockGuard guard(g_sock_lock);
        const u16 ephem = AllocEphemeralUdpPort();
        if (ephem == 0)
            return -98;
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || s.type != kSocketTypeDgram)
            return -88;
        s.local_port = ephem;
        s.local_ip = {};
        s.bound = true;
        state = SnapshotSocketLocked(s);
    }
    // Loopback UDP short-circuit (127.x.x.x): deliver directly to a locally
    // bound AF_INET (or dual-stack AF_INET6) SOCK_DGRAM socket without
    // requiring an active physical NIC.
    if (dst.octets[0] == 127)
    {
        // A datagram is atomic: one that does not fit the receiver's slot
        // is refused whole, never queued truncated (D-BS19).
        if (len > kSocketDgramPayloadCap)
            return -90; // -EMSGSIZE
        bool delivered = false;
        {
            sync::SpinLockGuard guard(g_sock_lock);
            ++g_stats.dgram_tx;
            const Ipv4Address src_v4 = IpZero(state.local_ip) ? Ipv4Address{{127, 0, 0, 1}} : state.local_ip;
            const u32 target_idx = FindUdpReceiverForIpv4Locked(port, dst, src_v4, state.local_port);
            if (target_idx != kSocketPoolCap)
            {
                Socket& target = g_pool[target_idx];
                delivered = PushIpDgramLocked(target, src_v4, Ipv6AddressFromV4Mapped(src_v4), target.is_ipv6,
                                              state.local_port, data, len);
            }
        }
        if (delivered)
            NotifySocketPollWake();
        return static_cast<i64>(len);
    }
    // Datagrams past one Ethernet frame (1472 payload bytes) go out as IPv4 fragments (ip_fragment.h); only the
    // IPv4 16-bit length field caps them.
    if (len > kIpv4UdpMaxPayload)
        return -90; // -EMSGSIZE
    const bool fits_one_frame = len <= kEthFrameMaxBytes - 14u - 20u - 8u;
    if (state.iface_index == kInvalidNetInterfaceIndex)
    {
        Ipv4InterfaceConfig config{};
        u32 iface_index = kInvalidNetInterfaceIndex;
        if (!Ipv4ConfigForTargetRead(dst, &iface_index, &config))
            return -100;
        {
            sync::SpinLockGuard guard(g_sock_lock);
            Socket& s = pin.mutable_socket();
            if (!s.in_use || s.closing || s.type != kSocketTypeDgram)
                return -88;
            if (s.iface_index == kInvalidNetInterfaceIndex)
                s.iface_index = iface_index;
            state = SnapshotSocketLocked(s);
        }
    }
    NetInterfaceSnapshot interface{};
    if (!NetStackAcquireInterface(state.iface_index, &interface))
        return -100;
    DUETOS_DEFER(NetStackReleaseInterface(interface.binding));

    if (!IpZero(state.local_ip) && !IpEqual(state.local_ip, interface.ip))
        return -99;
    const Ipv4Address src = IpZero(state.local_ip) ? interface.ip : state.local_ip;
    MacAddress dst_mac{};
    const Ipv4InterfaceConfig route_config = InterfaceIpv4ConfigRead(interface.binding.iface_index);
    if (route_config.source == Ipv4ConfigSource::Static)
    {
        if (!NetResolveIpv4Destination(interface.binding, dst, &dst_mac))
            return -101;
    }
    else
    {
        ArpEntry arp{};
        if (ArpLookup(interface.binding.iface_index, dst, &arp))
            dst_mac = arp.mac;
        else
            for (u8& b : dst_mac.octets)
                b = 0xFF;
    }
    if (fits_one_frame)
    {
        if (!NetUdpSend(interface.binding.iface_index, dst_mac, dst, port, src, state.local_port, data, len))
            return -101;
    }
    else
    {
        UdpFragmentTx tx{};
        tx.src_mac = interface.mac;
        tx.dst_mac = dst_mac;
        tx.is_ipv6 = false;
        tx.src4 = src;
        tx.dst4 = dst;
        tx.src_port = state.local_port;
        tx.dst_port = port;
        tx.ttl = 64;
        tx.payload = data;
        tx.payload_len = len;
        if (!IpSendUdpFragments(interface.binding.iface_index, tx))
            return -101;
    }
    {
        sync::SpinLockGuard guard(g_sock_lock);
        ++g_stats.dgram_tx;
    }
    return static_cast<i64>(len);
}

i64 SocketRecvDgramEx(u32 idx, u8* out, u32 cap, u32* out_len, Ipv4Address* out_src_ip, u16* out_src_port,
                      char* out_unix_path, u32* out_unix_path_len, bool nonblocking, bool peek)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (cap > 0 && out == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || s.type != kSocketTypeDgram)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return -88;
    }
    SocketDeadline wait{s.recv_timeout_ticks};
    while (s.in_use && !s.closing && s.type == kSocketTypeDgram && s.udp_count == 0)
    {
        if ((s.shutdown_flags & 0x1) != 0)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return 0;
        }
        if (nonblocking)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return -11; // -EAGAIN
        }
        if (wait.Expired())
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return -110; // -ETIMEDOUT
        }
        sync::SpinLockRelease(g_sock_lock, flags);
        sched::WaitQueueBlockTimeout(&s.read_wq, /*ticks=*/5);
        flags = sync::SpinLockAcquire(g_sock_lock);
    }
    if (!s.in_use || s.closing || s.type != kSocketTypeDgram || s.udp_rx == nullptr)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return -9;
    }
    SocketDgram& d = s.udp_rx[s.udp_tail];
    const u32 to_copy = (d.len < cap) ? d.len : cap;
    for (u32 i = 0; i < to_copy; ++i)
        out[i] = d.payload[i];
    if (out_len != nullptr)
        *out_len = d.len;
    if (out_src_ip != nullptr)
        *out_src_ip = d.src_ip;
    if (out_src_port != nullptr)
        *out_src_port = d.src_port;
    if (out_unix_path != nullptr && out_unix_path_len != nullptr)
    {
        const u32 ulen = (d.src_unix_path_len < kSocketUnixPathCap) ? d.src_unix_path_len : kSocketUnixPathCap;
        for (u32 i = 0; i < ulen; ++i)
            out_unix_path[i] = d.src_unix_path[i];
        *out_unix_path_len = ulen;
    }
    if (peek)
    {
        // The arrival that woke this task woke no other reader.
        sched::WaitQueueWakeOne(&s.read_wq);
    }
    else
    {
        s.udp_tail = (s.udp_tail + 1) % kSocketUdpRxQueueCap;
        --s.udp_count;
        ++g_stats.dgram_rx;
    }
    sync::SpinLockRelease(g_sock_lock, flags);
    return static_cast<i64>(to_copy);
}

i64 SocketRecvDgram(u32 idx, u8* out, u32 cap, u32* out_len, Ipv4Address* out_src_ip, u16* out_src_port)
{
    return SocketRecvDgramEx(idx, out, cap, out_len, out_src_ip, out_src_port, nullptr, nullptr, false);
}

i64 SocketSendStream(u32 idx, const u8* data, u32 len)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (len > 0 && data == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    (void)ReconcileRetiredStreamTcb(pin);
    LoopbackPipeOpGuard send_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || s.type != kSocketTypeStream)
            return -88;
        state = SnapshotSocketLocked(s);
        if (s.loopback_paired && s.connected && (s.shutdown_flags & 0x2) == 0 && len > 0)
            (void)send_pipe.AcquireLocked(s, LoopbackPipeDir::Send);
    }
    if ((state.shutdown_flags & 0x2) != 0)
        return -32;
    if (!state.connected)
        return -107;
    if (len == 0)
        return 0;
    if (state.loopback_paired)
    {
        if (!send_pipe)
            return -32;
        // Kernel-buffer variant: `data` is the syscall handler's kernel
        // staging buffer, not a user pointer — the user-pointer PipeWrite
        // would CopyFromUser it and fail the user-range check (-EFAULT).
        i64 wrote = 0;
        if (state.send_timeout_ticks == 0)
            wrote = ::duetos::ipc::PipeWriteKernel(send_pipe.pipe_idx(), data, len);
        else
        {
            // The blocking pipe write has no timeout: poll the ring instead.
            // GAP: a full ring costs up to one tick (10 ms) per refill, not a wake from the reader - add a timed pipe wait that close/shutdown also wake when localhost throughput matters
            SocketDeadline wait{state.send_timeout_ticks};
            while ((wrote = ::duetos::ipc::PipeTryWriteKernel(send_pipe.pipe_idx(), data, len)) ==
                   ::duetos::ipc::kPipeErrWouldBlock)
            {
                if (wait.Expired())
                {
                    wrote = -110;
                    break;
                }
                sched::SchedSleepTicks(1);
                if (!SocketAlive(idx))
                {
                    wrote = -32;
                    break;
                }
            }
        }
        send_pipe.Release();
        if (wrote > 0)
        {
            {
                sync::SpinLockGuard guard(g_sock_lock);
                ++g_stats.stream_tx;
            }
            NotifySocketPollWake();
        }
        return wrote;
    }
    if (state.tcb == tcp::kInvalidTcbId)
        return -107;
    // Block until at least one byte fits.
    u32 sent_total = 0;
    SocketDeadline send_wait{state.send_timeout_ticks};
    while (sent_total < len)
    {
        tcp::StreamWait wait{};
        const bool can_wait = tcp::SendWaitSnapshot(state.tcb, &wait);
        const i32 n = tcp::Send(state.tcb, data + sent_total, len - sent_total);
        if (n < 0)
        {
            const bool retired = !tcp::Alive(state.tcb);
            if (retired)
                (void)ReconcileRetiredStreamTcb(pin);
            return (sent_total > 0) ? static_cast<i64>(sent_total) : (retired ? -107 : -32);
        }
        if (n == 0)
        {
            // Buffer full — park until an ACK opens room, the connection
            // dies, the socket is closed under us or the send timeout ends.
            if (!SocketAlive(idx))
                return -32;
            u64 park = tcp::kStreamParkMaxTicks;
            if (send_wait.Expired(&park))
                return -110; // -ETIMEDOUT: no room within the send timeout
            if (can_wait && tcp::StreamWaitPark(wait, park) == sched::WaitQueueBlockResult::Cancelled)
                return -4; // -EINTR: this task is being killed
            continue;
        }
        sent_total += static_cast<u32>(n);
        // After the first push, return; non-blocking semantics let
        // callers loop in user space without us pinning the kernel.
        break;
    }
    if (sent_total > 0)
    {
        {
            sync::SpinLockGuard guard(g_sock_lock);
            ++g_stats.stream_tx;
        }
        NotifySocketPollWake();
    }
    return static_cast<i64>(sent_total);
}

i64 SocketRecvStream(u32 idx, u8* out, u32 cap)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (cap > 0 && out == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    (void)ReconcileRetiredStreamTcb(pin);
    LoopbackPipeOpGuard recv_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || s.type != kSocketTypeStream)
            return -88;
        state = SnapshotSocketLocked(s);
        if (s.loopback_paired && s.connected && (s.shutdown_flags & 0x1) == 0)
            (void)recv_pipe.AcquireLocked(s, LoopbackPipeDir::Recv);
    }
    if ((state.shutdown_flags & 0x1) != 0)
        return 0;
    if (!state.connected)
        return -107;
    if (state.loopback_paired)
    {
        if (!recv_pipe)
            return 0;
        // Kernel-buffer variant: `out` is the syscall handler's kernel
        // staging buffer (the handler CopyToUser's it afterwards), so the
        // user-pointer PipeRead would CopyToUser it and fail (-EFAULT).
        i64 got = 0;
        if (state.recv_timeout_ticks == 0)
            got = ::duetos::ipc::PipeReadKernel(recv_pipe.pipe_idx(), out, cap);
        else
        {
            // The blocking pipe read has no timeout: poll the ring instead.
            // GAP: a dry ring costs up to one tick (10 ms) per refill, not a wake from the writer - add a timed pipe wait that close/shutdown also wake when localhost throughput matters
            SocketDeadline wait{state.recv_timeout_ticks};
            while ((got = ::duetos::ipc::PipeTryReadKernel(recv_pipe.pipe_idx(), out, cap)) ==
                   ::duetos::ipc::kPipeErrWouldBlock)
            {
                if (wait.Expired())
                {
                    got = -110;
                    break;
                }
                sched::SchedSleepTicks(1);
                if (!SocketAlive(idx) || SocketReadShutdown(idx))
                {
                    got = 0;
                    break;
                }
            }
        }
        recv_pipe.Release();
        if (got > 0)
        {
            {
                sync::SpinLockGuard guard(g_sock_lock);
                ++g_stats.stream_rx;
            }
            NotifySocketPollWake();
        }
        return got;
    }
    if (state.tcb == tcp::kInvalidTcbId)
        return -107;
    // 0 timeout = block forever (the default); see SocketSetRecvTimeout.
    SocketDeadline recv_wait{state.recv_timeout_ticks};
    while (true)
    {
        tcp::StreamWait wait{};
        const bool can_wait = tcp::RecvWaitSnapshot(state.tcb, &wait);
        const i32 n = tcp::RecvNonblocking(state.tcb, out, cap);
        if (n > 0)
        {
            {
                sync::SpinLockGuard guard(g_sock_lock);
                ++g_stats.stream_rx;
            }
            NotifySocketPollWake();
            return n;
        }
        if (n == 0)
            return 0; // orderly EOF
        if (n < -1)
        {
            // -2: would block — wait for data or peer FIN. Bound the wait
            // by the socket's recv timeout (if set) so an established-but-
            // silent peer can't hang the caller forever.
            if (!SocketAlive(idx) || SocketReadShutdown(idx))
                return 0;
            u64 park = tcp::kStreamParkMaxTicks;
            if (recv_wait.Expired(&park))
                return -110; // -ETIMEDOUT: peer silent past recv timeout
            if (can_wait && tcp::StreamWaitPark(wait, park) == sched::WaitQueueBlockResult::Cancelled)
                return -4; // -EINTR: this task is being killed
            continue;
        }
        (void)ReconcileRetiredStreamTcb(pin);
        return -107; // dead TCB
    }
}

void SocketSetRecvTimeout(u32 idx, u64 ticks)
{
    if (idx >= kSocketPoolCap)
        return;
    SocketOperationPin pin(idx);
    if (!pin)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    pin.mutable_socket().recv_timeout_ticks = ticks;
}

void SocketSetSendTimeout(u32 idx, u64 ticks)
{
    if (idx >= kSocketPoolCap)
        return;
    SocketOperationPin pin(idx);
    if (!pin)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    pin.mutable_socket().send_timeout_ticks = ticks;
}

u64 SocketGetRecvTimeout(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return 0;
    SocketOperationPin pin(idx);
    if (!pin)
        return 0;
    sync::SpinLockGuard guard(g_sock_lock);
    return pin.mutable_socket().recv_timeout_ticks;
}

u64 SocketGetSendTimeout(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return 0;
    SocketOperationPin pin(idx);
    if (!pin)
        return 0;
    sync::SpinLockGuard guard(g_sock_lock);
    return pin.mutable_socket().send_timeout_ticks;
}

i64 SocketTimeoutOption(u32 idx, bool set, u64 name, u32 ms)
{
    const bool send = (name == kSocketOptSndTimeo);
    if (!set)
    {
        const u64 ticks = send ? SocketGetSendTimeout(idx) : SocketGetRecvTimeout(idx);
        return static_cast<i64>(DuetSockTimeoutMs(ticks, ::duetos::time::kTickHz));
    }
    const u64 ticks = DuetSockTimeoutTicks(ms, ::duetos::time::kTickHz);
    if (send)
        SocketSetSendTimeout(idx, ticks);
    else
        SocketSetRecvTimeout(idx, ticks);
    return 0;
}

bool SocketShutdown(u32 idx, u32 how)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    tcp::TcbId half_close = tcp::kInvalidTcbId;
    tcp::TcbId half_close6 = tcp::kInvalidTcbId; // dual-stack listener's IPv6 half
    tcp::TcbId parked = tcp::kInvalidTcbId;
    i32 drop_recv_pipe = -1;
    i32 drop_send_pipe = -1;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = g_pool[idx];
        if (!s.in_use || s.closing)
            return false;
        parked = s.tcb;
        if (how == 0 || how == 2)
        {
            s.shutdown_flags |= 0x1;
            if (s.loopback_paired && s.loopback_pipe_recv_idx >= 0 && !s.loopback_pipe_recv_release_due)
            {
                if (s.loopback_pipe_recv_ops == 0)
                {
                    drop_recv_pipe = s.loopback_pipe_recv_idx;
                    s.loopback_pipe_recv_idx = -1;
                }
                else
                {
                    s.loopback_pipe_recv_release_due = true;
                }
            }
        }
        if (how == 1 || how == 2)
        {
            s.shutdown_flags |= 0x2;
            half_close = s.tcb;
            half_close6 = s.tcb6;
            if (s.loopback_paired && s.loopback_pipe_send_idx >= 0 && !s.loopback_pipe_send_release_due)
            {
                if (s.loopback_pipe_send_ops == 0)
                {
                    drop_send_pipe = s.loopback_pipe_send_idx;
                    s.loopback_pipe_send_idx = -1;
                }
                else
                {
                    s.loopback_pipe_send_release_due = true;
                }
            }
        }
        sched::WaitQueueWakeAll(&s.read_wq);
    }
    if (drop_recv_pipe >= 0)
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(drop_recv_pipe));
    if (drop_send_pipe >= 0)
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(drop_send_pipe));
    // Half-close the TCB — sends FIN. Deliberately outside g_sock_lock so
    // socket pool locks never nest above g_tcb_lock.
    if (half_close != tcp::kInvalidTcbId)
        tcp::Close(half_close);
    if (half_close6 != tcp::kInvalidTcbId)
        tcp::Close(half_close6);
    if (parked != tcp::kInvalidTcbId)
        tcp::WakeStreamWaiters(parked);
    NotifySocketPollWake();
    return true;
}

bool SocketUdpPortHeld(u16 port)
{
    sync::SpinLockGuard guard(g_sock_lock);
    return FindUdpBoundPort(port) != kSocketPoolCap;
}

void SocketGetLocal(u32 idx, Ipv4Address* out_ip, u16* out_port)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    if (!g_pool[idx].in_use || g_pool[idx].closing)
        return;
    if (out_ip != nullptr)
        *out_ip = g_pool[idx].local_ip;
    if (out_port != nullptr)
        *out_port = g_pool[idx].local_port;
}

void SocketGetPeer(u32 idx, Ipv4Address* out_ip, u16* out_port)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    if (!g_pool[idx].in_use || g_pool[idx].closing)
        return;
    if (out_ip != nullptr)
        *out_ip = g_pool[idx].peer_ip;
    if (out_port != nullptr)
        *out_port = g_pool[idx].peer_port;
}

bool SocketUdpDispatch(u32 iface_index, Ipv4Address src_ip, Ipv4Address dst_ip, u16 src_port, u16 dst_port,
                       const void* payload, u64 len)
{
    (void)iface_index;
    if (payload == nullptr && len > 0)
        return false;
    bool owned = false;
    bool delivered = false;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const u32 owner_idx = FindUdpReceiverForIpv4Locked(dst_port, dst_ip, src_ip, src_port);
        if (owner_idx != kSocketPoolCap)
        {
            owned = true;
            Socket& s = g_pool[owner_idx];
            delivered = PushIpDgramLocked(s, src_ip, Ipv6AddressFromV4Mapped(src_ip), s.is_ipv6, src_port,
                                          static_cast<const u8*>(payload), len);
        }
    }
    if (delivered)
        NotifySocketPollWake();
    return owned;
}

SocketStats SocketStatsRead()
{
    sync::SpinLockGuard guard(g_sock_lock);
    return g_stats;
}

u32 SocketPollEvents(u32 idx)
{
    constexpr u32 kFdRead = 0x01u;
    constexpr u32 kFdWrite = 0x02u;
    constexpr u32 kFdAccept = 0x08u;
    constexpr u32 kFdClose = 0x20u;

    if (idx >= kSocketPoolCap)
        return 0;
    SocketOperationPin pin(idx);
    if (!pin)
        return 0;
    (void)ReconcileRetiredStreamTcb(pin);
    LoopbackPipeOpGuard recv_pipe;
    LoopbackPipeOpGuard send_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing)
            return 0;
        state = SnapshotSocketLocked(s);
        if (s.type == kSocketTypeStream && !s.listening && s.loopback_paired)
        {
            (void)recv_pipe.AcquireLocked(s, LoopbackPipeDir::Recv);
            (void)send_pipe.AcquireLocked(s, LoopbackPipeDir::Send);
        }
    }

    u32 events = 0;

    if (state.type == kSocketTypeDgram)
    {
        if (state.udp_count > 0)
            events |= kFdRead;
        events |= kFdWrite;
        if ((state.shutdown_flags & 0x1) != 0)
            events |= kFdClose;
        return events;
    }

    if (state.listening)
    {
        if (state.loopback_pending_accept_idx != -1)
            events |= kFdAccept;
        // Wire-TCP backlog probe — g_sock_lock is already released above, so
        // acquiring g_tcb_lock inside tcp::BacklogCount preserves lock order.
        if (ListenerBacklogPending(state.tcb, state.tcb6))
            events |= kFdAccept;
        return events;
    }

    if (state.loopback_paired)
    {
        if (recv_pipe && ::duetos::ipc::PipeReadReady(recv_pipe.pipe_idx()))
            events |= kFdRead;
        recv_pipe.Release();
        if (send_pipe && ::duetos::ipc::PipeWriteReady(send_pipe.pipe_idx()))
            events |= kFdWrite;
        send_pipe.Release();
    }
    else if (state.connected && state.tcb != tcp::kInvalidTcbId)
    {
        // Wire-TCP RX / TX / peer-FIN probes — g_sock_lock is not held.
        // Report kFdWrite independently of kFdClose: after the peer's FIN
        // arrives (CloseWait) the local send half is still open, and
        // tcp::SendFreeBytes already returns 0 outside Established/CloseWait
        // or once tx_closed is set.
        if (tcp::RecvPendingBytes(state.tcb) > 0)
            events |= kFdRead;
        if (tcp::PeerClosed(state.tcb))
            events |= kFdClose;
        if ((state.shutdown_flags & 0x2) == 0 && tcp::SendFreeBytes(state.tcb) > 0)
            events |= kFdWrite;
    }

    if ((state.shutdown_flags & 0x1) != 0)
        events |= kFdClose;

    return events;
}

u16 SocketFamilyOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return 0;
    sync::SpinLockGuard guard(g_sock_lock);
    return (g_pool[idx].in_use && !g_pool[idx].closing) ? g_pool[idx].family : 0;
}

bool SocketHasPendingAccept(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);
    bool loopback_ready = false;
    tcp::TcbId listener_tcb = tcp::kInvalidTcbId;
    tcp::TcbId listener_tcb6 = tcp::kInvalidTcbId;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = *pin.socket;
        if (!s.in_use || s.closing || !s.listening)
            return false;
        loopback_ready = (s.loopback_pending_accept_idx != -1);
        listener_tcb = s.tcb;
        listener_tcb6 = s.tcb6;
    }
    if (loopback_ready)
        return true;
    return ListenerBacklogPending(listener_tcb, listener_tcb6);
}

bool SocketStreamReadReady(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);
    LoopbackPipeOpGuard recv_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing)
            return false;
        state = SnapshotSocketLocked(s);
        if (s.type == kSocketTypeStream && !s.listening && (s.shutdown_flags & 0x1) == 0 && s.loopback_paired)
            (void)recv_pipe.AcquireLocked(s, LoopbackPipeDir::Recv);
    }
    if (state.type == kSocketTypeDgram)
        return state.udp_count > 0 || (state.shutdown_flags & 0x1) != 0;
    if (state.listening)
    {
        if (state.loopback_pending_accept_idx != -1)
            return true;
        return ListenerBacklogPending(state.tcb, state.tcb6);
    }
    if ((state.shutdown_flags & 0x1) != 0)
        return true;
    if (state.loopback_paired)
    {
        if (!recv_pipe)
            return true;
        const bool ready = ::duetos::ipc::PipeReadReady(recv_pipe.pipe_idx());
        recv_pipe.Release();
        return ready;
    }
    if (state.connected && state.tcb != tcp::kInvalidTcbId)
        return tcp::RecvPendingBytes(state.tcb) > 0 || tcp::PeerClosed(state.tcb);
    return false;
}

bool SocketStreamWriteReady(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    LoopbackPipeOpGuard send_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing)
            return false;
        state = SnapshotSocketLocked(s);
        if ((s.shutdown_flags & 0x2) == 0 && s.loopback_paired)
            (void)send_pipe.AcquireLocked(s, LoopbackPipeDir::Send);
    }
    if ((state.shutdown_flags & 0x2) != 0)
        return true;
    if (state.loopback_paired)
    {
        if (!send_pipe)
            return true;
        const bool ready = ::duetos::ipc::PipeWriteReady(send_pipe.pipe_idx());
        send_pipe.Release();
        return ready;
    }
    if (state.connected && state.tcb != tcp::kInvalidTcbId)
        return tcp::SendFreeBytes(state.tcb) > 0 || tcp::PeerClosed(state.tcb);
    return true;
}

bool SocketPeerClosed(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return true;
    SocketOperationPin pin(idx);
    if (!pin)
        return true;
    (void)ReconcileRetiredStreamTcb(pin);
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = *pin.socket;
        if (!s.in_use || s.closing)
            return true;
        state = SnapshotSocketLocked(s);
    }
    if ((state.shutdown_flags & 0x3) == 0x3)
        return true;
    if (state.connected && !state.loopback_paired && state.tcb != tcp::kInvalidTcbId)
        return tcp::PeerClosed(state.tcb);
    return false;
}

bool SocketConnectionGone(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return true;
    SocketOperationPin pin(idx);
    if (!pin)
        return true;
    // A retired TCB leaves both directions shut.
    (void)ReconcileRetiredStreamTcb(pin);
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = *pin.socket;
        if (!s.in_use || s.closing)
            return true;
        state = SnapshotSocketLocked(s);
    }
    if ((state.shutdown_flags & 0x3) == 0x3)
        return true;
    // Closed is a reset or a timed-out connection; a peer's FIN alone leaves
    // the TCB in CloseWait.
    return state.connected && !state.loopback_paired && state.tcb != tcp::kInvalidTcbId &&
           tcp::GetState(state.tcb) == tcp::State::Closed;
}

bool SocketPollStateRead(u32 idx, SocketPollState* out)
{
    *out = {};
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    LoopbackPipeOpGuard recv_pipe;
    LoopbackPipeOpGuard send_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing)
            return false;
        state = SnapshotSocketLocked(s);
        out->in = u64(s.poll_arrivals) << 32;
        if (s.type == kSocketTypeStream && !s.listening && s.loopback_paired)
        {
            (void)recv_pipe.AcquireLocked(s, LoopbackPipeDir::Recv);
            (void)send_pipe.AcquireLocked(s, LoopbackPipeDir::Send);
        }
    }
    if (state.type != kSocketTypeStream)
        return true;
    if (state.listening)
    {
        out->in += tcp::PollTokensRead(state.tcb).in + tcp::PollTokensRead(state.tcb6).in;
        return true;
    }
    // Our own SHUT_RD, or a retired TCB that ReconcileRetiredStreamTcb has already taken off the socket.
    out->peer_finished = (state.shutdown_flags & 0x1) != 0;
    if (state.loopback_paired)
    {
        u64 unused = 0;
        if (recv_pipe)
        {
            ::duetos::ipc::PipePollTokens(recv_pipe.pipe_idx(), &out->in, &unused);
            out->peer_finished = ::duetos::ipc::PipeWritersGone(recv_pipe.pipe_idx());
        }
        if (send_pipe)
            ::duetos::ipc::PipePollTokens(send_pipe.pipe_idx(), &unused, &out->out);
    }
    else if (state.connected && state.tcb != tcp::kInvalidTcbId)
    {
        const tcp::PollTokens tokens = tcp::PollTokensRead(state.tcb);
        out->in = tokens.in;
        out->out = tokens.out;
        out->peer_finished |= tokens.peer_finished;
    }
    return true;
}

i32 SocketUnixPeerOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return -1;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || s.family != kSocketDomainUnix || s.unix_peer_idx < 0 ||
        static_cast<u32>(s.unix_peer_idx) >= kSocketPoolCap || s.unix_peer_generation == 0)
        return -1;
    const Socket& peer = g_pool[s.unix_peer_idx];
    if (!peer.in_use || peer.closing || peer.family != kSocketDomainUnix || peer.generation != s.unix_peer_generation)
        return -1;
    return s.unix_peer_idx;
}

i32 SocketFindUnixBound(const char* path, u32 path_len, u16 type)
{
    sync::SpinLockGuard guard(g_sock_lock);
    const u32 found = FindUnixBoundLocked(path, path_len, type);
    return (found < kSocketPoolCap) ? static_cast<i32>(found) : -1;
}

SocketRef SocketUnixPeerRef(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return kInvalidSocketRef;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || s.family != kSocketDomainUnix || s.unix_peer_idx < 0 ||
        static_cast<u32>(s.unix_peer_idx) >= kSocketPoolCap || s.unix_peer_generation == 0)
        return kInvalidSocketRef;
    const u32 peer_idx = static_cast<u32>(s.unix_peer_idx);
    const Socket& peer = g_pool[peer_idx];
    if (!peer.in_use || peer.closing || peer.family != kSocketDomainUnix || peer.generation != s.unix_peer_generation)
        return kInvalidSocketRef;
    return SocketRef{peer_idx, peer.generation};
}

SocketRef SocketFindUnixBoundRef(const char* path, u32 path_len, u16 type)
{
    sync::SpinLockGuard guard(g_sock_lock);
    const u32 found = FindUnixBoundLocked(path, path_len, type);
    if (found >= kSocketPoolCap)
        return kInvalidSocketRef;
    const Socket& s = g_pool[found];
    if (!s.in_use || s.closing)
        return kInvalidSocketRef;
    return SocketRef{found, s.generation};
}

u32 SocketPendingAcceptOf(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return ~u32{0};
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || s.loopback_pending_accept_idx < 0)
        return ~u32{0};
    return static_cast<u32>(s.loopback_pending_accept_idx);
}

bool SocketPairUnix(u16 type, i32* out_a, i32* out_b, u64 owner, i32* out_error)
{
    if (out_error != nullptr)
        *out_error = kSocketAllocFailed;
    if (out_a == nullptr || out_b == nullptr)
        return false;
    if (type != kSocketTypeStream && type != kSocketTypeDgram)
        return false;

    const i32 a = SocketAllocForOwner(kSocketDomainUnix, type, owner);
    if (a < 0)
    {
        if (out_error != nullptr)
            *out_error = a;
        return false;
    }
    const i32 b = SocketAllocForOwner(kSocketDomainUnix, type, owner);
    if (b < 0)
    {
        if (out_error != nullptr)
            *out_error = b;
        SocketRelease(static_cast<u32>(a));
        return false;
    }

    if (type == kSocketTypeStream)
    {
        const i32 a2b = ::duetos::ipc::PipeAlloc();
        if (a2b < 0)
        {
            SocketRelease(static_cast<u32>(a));
            SocketRelease(static_cast<u32>(b));
            return false;
        }
        const i32 b2a = ::duetos::ipc::PipeAlloc();
        if (b2a < 0)
        {
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(a2b));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(a2b));
            SocketRelease(static_cast<u32>(a));
            SocketRelease(static_cast<u32>(b));
            return false;
        }
        {
            sync::SpinLockGuard guard(g_sock_lock);
            Socket& sa = g_pool[a];
            Socket& sb = g_pool[b];
            sa.connected = true;
            sa.loopback_paired = true;
            sa.loopback_pipe_send_idx = a2b;
            sa.loopback_pipe_recv_idx = b2a;
            sa.unix_peer_idx = b;
            sa.unix_peer_generation = sb.generation;
            sb.connected = true;
            sb.loopback_paired = true;
            sb.loopback_pipe_send_idx = b2a;
            sb.loopback_pipe_recv_idx = a2b;
            sb.unix_peer_idx = a;
            sb.unix_peer_generation = sa.generation;
            ++g_stats.connects;
        }
    }
    else
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& sa = g_pool[a];
        Socket& sb = g_pool[b];
        sa.connected = true;
        sa.unix_peer_idx = b;
        sa.unix_peer_generation = sb.generation;
        sb.connected = true;
        sb.unix_peer_idx = a;
        sb.unix_peer_generation = sa.generation;
        ++g_stats.connects;
    }

    *out_a = a;
    *out_b = b;
    return true;
}

bool SocketBindUnix(u32 idx, const char* path, u32 path_len)
{
    if (idx >= kSocketPoolCap || path == nullptr || path_len == 0 || path_len > kSocketUnixPathCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || s.family != kSocketDomainUnix || s.bound)
        return false;
    if (FindUnixBoundLocked(path, path_len, 0) != kSocketPoolCap)
        return false;
    for (u32 i = 0; i < path_len; ++i)
        s.unix_path[i] = path[i];
    if (path_len < kSocketUnixPathCap)
        s.unix_path[path_len] = '\0';
    s.unix_path_len = path_len;
    s.bound = true;
    ++g_stats.binds;
    return true;
}

bool SocketConnectUnix(u32 idx, const char* path, u32 path_len)
{
    if (idx >= kSocketPoolCap || path == nullptr || path_len == 0 || path_len > kSocketUnixPathCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;

    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || s.family != kSocketDomainUnix)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    const u16 stype = s.type;
    const u32 target_idx = FindUnixBoundLocked(path, path_len, stype);
    if (target_idx == kSocketPoolCap)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    if (stype == kSocketTypeDgram)
    {
        s.unix_peer_idx = static_cast<i32>(target_idx);
        s.unix_peer_generation = g_pool[target_idx].generation;
        s.connected = true;
        ++g_stats.connects;
        sync::SpinLockRelease(g_sock_lock, flags);
        return true;
    }
    // A second pair would overwrite the pipe indices of the first and strand
    // its ends in the pipe pool (EISCONN / EINVAL, see StreamSocketBusyLocked).
    if (StreamSocketBusyLocked(s) || !g_pool[target_idx].listening ||
        g_pool[target_idx].loopback_pending_accept_idx != -1)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }
    const u64 target_gen = g_pool[target_idx].generation;
    const u64 listener_charge = g_slot_charge[target_idx];
    sync::SpinLockRelease(g_sock_lock, flags);

    const i32 accepted_idx = SocketAllocForOwner(kSocketDomainUnix, kSocketTypeStream, listener_charge);
    if (accepted_idx < 0)
        return false;
    const i32 c2s_pipe = ::duetos::ipc::PipeAlloc();
    if (c2s_pipe < 0)
    {
        SocketRelease(static_cast<u32>(accepted_idx));
        return false;
    }
    const i32 s2c_pipe = ::duetos::ipc::PipeAlloc();
    if (s2c_pipe < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(c2s_pipe));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(c2s_pipe));
        SocketRelease(static_cast<u32>(accepted_idx));
        return false;
    }

    flags = sync::SpinLockAcquire(g_sock_lock);
    if (!g_pool[idx].in_use || g_pool[idx].closing || StreamSocketBusyLocked(g_pool[idx]) ||
        !g_pool[target_idx].in_use || g_pool[target_idx].closing || g_pool[target_idx].family != kSocketDomainUnix ||
        g_pool[target_idx].generation != target_gen || !g_pool[target_idx].listening ||
        g_pool[target_idx].loopback_pending_accept_idx != -1)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(c2s_pipe));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(c2s_pipe));
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(s2c_pipe));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(s2c_pipe));
        SocketRelease(static_cast<u32>(accepted_idx));
        return false;
    }
    Socket& cs = g_pool[idx];
    Socket& as = g_pool[accepted_idx];
    Socket& ls = g_pool[target_idx];
    cs.connected = true;
    cs.loopback_paired = true;
    cs.loopback_pipe_send_idx = c2s_pipe;
    cs.loopback_pipe_recv_idx = s2c_pipe;
    cs.unix_peer_idx = accepted_idx;
    cs.unix_peer_generation = as.generation;
    as.connected = true;
    as.bound = true;
    as.loopback_paired = true;
    as.loopback_pipe_send_idx = s2c_pipe;
    as.loopback_pipe_recv_idx = c2s_pipe;
    as.unix_peer_idx = static_cast<i32>(idx);
    as.unix_peer_generation = cs.generation;
    as.unix_path_len = ls.unix_path_len;
    for (u32 i = 0; i < ls.unix_path_len && i < kSocketUnixPathCap; ++i)
        as.unix_path[i] = ls.unix_path[i];
    ls.loopback_pending_accept_idx = accepted_idx;
    ++ls.poll_arrivals;
    sched::WaitQueueWakeAll(&ls.accept_wq);
    ++g_stats.connects;
    sync::SpinLockRelease(g_sock_lock, flags);
    NotifySocketPollWake();
    return true;
}

i64 SocketSendUnixDgram(u32 idx, const char* dst_path, u32 dst_path_len, const u8* data, u32 len)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (len > 0 && data == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    // A datagram is atomic: one larger than the receiver's slot is refused
    // whole (-EMSGSIZE), never queued truncated with `len` reported (D-BS19).
    if (len > kSocketDgramPayloadCap)
        return -90;

    bool delivered = false;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = *pin.socket;
        if (!s.in_use || s.closing || s.family != kSocketDomainUnix || s.type != kSocketTypeDgram)
            return -88;
        if ((s.shutdown_flags & 0x2) != 0)
            return -32;

        u32 target_idx = kSocketPoolCap;
        bool use_connected_peer = false;
        if (dst_path != nullptr && dst_path_len > 0)
        {
            target_idx = FindUnixBoundLocked(dst_path, dst_path_len, kSocketTypeDgram);
            if (target_idx == kSocketPoolCap)
                return -2; // -ENOENT
        }
        else if (s.unix_peer_idx >= 0 && static_cast<u32>(s.unix_peer_idx) < kSocketPoolCap)
        {
            target_idx = static_cast<u32>(s.unix_peer_idx);
            use_connected_peer = true;
        }
        else
        {
            return -107; // -ENOTCONN
        }

        Socket& target = g_pool[target_idx];
        if (!target.in_use || target.closing || target.family != kSocketDomainUnix || target.type != kSocketTypeDgram ||
            target.udp_rx == nullptr)
            return -111; // -ECONNREFUSED
        if (use_connected_peer && (s.unix_peer_generation == 0 || target.generation != s.unix_peer_generation))
            return -111; // -ECONNREFUSED
        if ((target.shutdown_flags & 0x1) != 0)
            return -32;
        if (target.udp_count == kSocketUdpRxQueueCap)
        {
            ++g_stats.dgram_dropped;
            return -11; // -EAGAIN
        }

        SocketDgram& d = target.udp_rx[target.udp_head];
        target.udp_head = (target.udp_head + 1) % kSocketUdpRxQueueCap;
        ++target.udp_count;
        ++target.poll_arrivals;
        d.src_ip = {};
        d.src_ip6 = {};
        d.src_port = 0;
        d.is_ipv6 = false;
        d._pad_dgram[0] = 0;
        d._pad_dgram[1] = 0;
        d._pad_dgram[2] = 0;
        d.src_unix_path_len = static_cast<u16>(s.unix_path_len);
        for (u32 i = 0; i < s.unix_path_len && i < kSocketUnixPathCap; ++i)
            d.src_unix_path[i] = s.unix_path[i];
        const u32 to_copy = (len < kSocketDgramPayloadCap) ? len : kSocketDgramPayloadCap;
        d.len = to_copy;
        for (u32 i = 0; i < to_copy; ++i)
            d.payload[i] = data[i];
        ++g_stats.dgram_tx;
        sched::WaitQueueWakeOne(&target.read_wq);
        delivered = true;
    }
    if (delivered)
        NotifySocketPollWake();
    return static_cast<i64>(len);
}

void SocketGetUnixLocal(u32 idx, char* out, u32 cap, u32* out_len)
{
    if (out_len != nullptr)
        *out_len = 0;
    if (idx >= kSocketPoolCap || out == nullptr || cap == 0)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || s.family != kSocketDomainUnix)
        return;
    const u32 n = (s.unix_path_len < cap) ? s.unix_path_len : cap;
    for (u32 i = 0; i < n; ++i)
        out[i] = s.unix_path[i];
    if (out_len != nullptr)
        *out_len = n;
}

void SocketGetUnixPeer(u32 idx, char* out, u32 cap, u32* out_len)
{
    if (out_len != nullptr)
        *out_len = 0;
    if (idx >= kSocketPoolCap || out == nullptr || cap == 0)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing || s.family != kSocketDomainUnix || s.unix_peer_idx < 0 ||
        static_cast<u32>(s.unix_peer_idx) >= kSocketPoolCap || s.unix_peer_generation == 0)
        return;
    const Socket& peer = g_pool[s.unix_peer_idx];
    if (!peer.in_use || peer.closing || peer.family != kSocketDomainUnix || peer.generation != s.unix_peer_generation)
        return;
    const u32 n = (peer.unix_path_len < cap) ? peer.unix_path_len : cap;
    for (u32 i = 0; i < n; ++i)
        out[i] = peer.unix_path[i];
    if (out_len != nullptr)
        *out_len = n;
}

i64 SocketSendStreamNonblocking(u32 idx, const u8* data, u32 len)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (len > 0 && data == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    (void)ReconcileRetiredStreamTcb(pin);
    LoopbackPipeOpGuard send_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || s.type != kSocketTypeStream)
            return -88;
        state = SnapshotSocketLocked(s);
        if (s.loopback_paired && s.connected && (s.shutdown_flags & 0x2) == 0 && len > 0)
            (void)send_pipe.AcquireLocked(s, LoopbackPipeDir::Send);
    }
    if ((state.shutdown_flags & 0x2) != 0)
        return -32;
    if (!state.connected)
        return -107;
    if (len == 0)
        return 0;
    if (state.loopback_paired)
    {
        if (!send_pipe)
            return -32;
        // Decided under the pool lock: a PipeWriteReady probe followed by the
        // blocking PipeWriteKernel could park this non-blocking send when a
        // competing sender filled the ring in the gap.
        const i64 wrote = ::duetos::ipc::PipeTryWriteKernel(send_pipe.pipe_idx(), data, len);
        send_pipe.Release();
        if (wrote > 0)
        {
            {
                sync::SpinLockGuard guard(g_sock_lock);
                ++g_stats.stream_tx;
            }
            NotifySocketPollWake();
        }
        return wrote;
    }
    if (state.tcb == tcp::kInvalidTcbId)
        return -107;
    const i32 n = tcp::Send(state.tcb, data, len);
    if (n < 0)
    {
        const bool retired = !tcp::Alive(state.tcb);
        if (retired)
            (void)ReconcileRetiredStreamTcb(pin);
        return retired ? -107 : -32;
    }
    if (n == 0)
        return -11; // -EAGAIN
    {
        sync::SpinLockGuard guard(g_sock_lock);
        ++g_stats.stream_tx;
    }
    NotifySocketPollWake();
    return static_cast<i64>(n);
}

i64 SocketRecvStreamNonblocking(u32 idx, u8* out, u32 cap, i32 peek_at)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (cap > 0 && out == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    (void)ReconcileRetiredStreamTcb(pin);
    LoopbackPipeOpGuard recv_pipe;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || s.type != kSocketTypeStream)
            return -88;
        state = SnapshotSocketLocked(s);
        if (s.loopback_paired && s.connected && (s.shutdown_flags & 0x1) == 0)
            (void)recv_pipe.AcquireLocked(s, LoopbackPipeDir::Recv);
    }
    if ((state.shutdown_flags & 0x1) != 0)
        return 0;
    if (!state.connected)
        return -107;
    if (state.loopback_paired)
    {
        if (!recv_pipe)
            return 0;
        // kPipeErrWouldBlock is -EAGAIN; decided under the pool lock (see send).
        const i64 got =
            (peek_at < 0) ? ::duetos::ipc::PipeTryReadKernel(recv_pipe.pipe_idx(), out, cap)
                          : ::duetos::ipc::PipeTryPeekKernel(recv_pipe.pipe_idx(), static_cast<u64>(peek_at), out, cap);
        recv_pipe.Release();
        if (got > 0 && peek_at < 0)
        {
            {
                sync::SpinLockGuard guard(g_sock_lock);
                ++g_stats.stream_rx;
            }
            NotifySocketPollWake();
        }
        return got;
    }
    if (state.tcb == tcp::kInvalidTcbId)
        return -107;
    const i32 n = tcp::RecvNonblocking(state.tcb, out, cap, peek_at);
    if (n > 0 && peek_at >= 0)
        return n;
    if (n > 0)
    {
        {
            sync::SpinLockGuard guard(g_sock_lock);
            ++g_stats.stream_rx;
        }
        NotifySocketPollWake();
        return n;
    }
    if (n == 0)
        return 0;
    if (n < -1)
        return -11; // -EAGAIN
    (void)ReconcileRetiredStreamTcb(pin);
    return -107;
}

void SocketSetReuseAddr(u32 idx, bool enable)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    if (g_pool[idx].in_use && !g_pool[idx].closing)
        g_pool[idx].opt_reuseaddr = enable;
}

bool SocketGetReuseAddr(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing && g_pool[idx].opt_reuseaddr;
}

void SocketSetTcpNodelay(u32 idx, bool enable)
{
    if (idx >= kSocketPoolCap)
        return;
    SocketOperationPin pin(idx);
    if (!pin)
        return;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing)
            return;
        s.opt_tcp_nodelay = enable;
        ++s.opt_seq;
    }
    SyncStreamOptions(pin);
}

void SocketSetKeepAlive(u32 idx, bool enable)
{
    if (idx >= kSocketPoolCap)
        return;
    SocketOperationPin pin(idx);
    if (!pin)
        return;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing)
            return;
        s.opt_keepalive = enable;
        ++s.opt_seq;
    }
    SyncStreamOptions(pin);
}

bool SocketGetKeepAlive(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing && g_pool[idx].opt_keepalive;
}

bool SocketGetTcpNodelay(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing && g_pool[idx].opt_tcp_nodelay;
}

i32 SocketConsumeError(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return 0;
    sync::SpinLockGuard guard(g_sock_lock);
    if (!g_pool[idx].in_use || g_pool[idx].closing)
        return 0;
    const i32 err = g_pool[idx].last_error;
    g_pool[idx].last_error = 0;
    return err;
}

void SocketSetBufSizes(u32 idx, bool is_send, u32 bytes)
{
    if (idx >= kSocketPoolCap)
        return;
    if (bytes < 4096)
        bytes = 4096;
    if (bytes > 4u * 1024u * 1024u)
        bytes = 4u * 1024u * 1024u;
    sync::SpinLockGuard guard(g_sock_lock);
    if (!g_pool[idx].in_use || g_pool[idx].closing)
        return;
    if (is_send)
        g_pool[idx].opt_sndbuf = bytes;
    else
        g_pool[idx].opt_rcvbuf = bytes;
}

u32 SocketGetBufSizes(u32 idx, bool is_send)
{
    if (idx >= kSocketPoolCap)
        return 65536;
    sync::SpinLockGuard guard(g_sock_lock);
    if (!g_pool[idx].in_use || g_pool[idx].closing)
        return 65536;
    return is_send ? g_pool[idx].opt_sndbuf : g_pool[idx].opt_rcvbuf;
}

void SocketSetIpv6V6Only(u32 idx, bool enable)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    if (g_pool[idx].in_use && !g_pool[idx].closing && g_pool[idx].is_ipv6)
        g_pool[idx].ipv6_v6only = enable;
}

bool SocketGetIpv6V6Only(u32 idx)
{
    if (idx >= kSocketPoolCap)
        return false;
    sync::SpinLockGuard guard(g_sock_lock);
    return g_pool[idx].in_use && !g_pool[idx].closing && g_pool[idx].is_ipv6 && g_pool[idx].ipv6_v6only;
}

bool SocketBindV6(u32 idx, const Ipv6Address& local_ip6, u16 local_port)
{
    if (idx >= kSocketPoolCap)
        return false;
    if (local_port != 0 && local_port < 1024)
        return false;

    const bool is_v4_mapped = Ipv6AddressIsV4Mapped(local_ip6);
    const Ipv4Address mapped_v4 = is_v4_mapped ? Ipv6AddressExtractV4Mapped(local_ip6) : Ipv4Address{};
    u32 local_iface_index = kInvalidNetInterfaceIndex;
    if (is_v4_mapped && !IpZero(mapped_v4))
        (void)InterfaceForLocalAddress(mapped_v4, &local_iface_index);

    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    const u16 sock_type = SocketTypeOf(idx);
    if (sock_type == kSocketTypeDgram && local_port != 0 && NetUdpPortBoundByKernel(local_port))
        return false;

    sync::SpinLockGuard guard(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || !s.is_ipv6 || s.bound)
        return false;
    if (is_v4_mapped && s.ipv6_v6only)
        return false;

    if (s.type == kSocketTypeDgram)
    {
        u16 port = local_port;
        if (port == 0)
            port = AllocEphemeralUdpPort();
        if (port == 0)
            return false;
        for (u32 i = 0; i < kSocketPoolCap; ++i)
        {
            if (i == idx)
                continue;
            const Socket& other = g_pool[i];
            if (other.in_use && !other.closing && other.type == kSocketTypeDgram && other.bound &&
                other.local_port == port && UdpSocketsConflictLocked(other, true, s.ipv6_v6only))
                return false;
        }
        s.local_port = port;
    }
    else
    {
        s.local_port = local_port;
    }
    s.local_ip6 = local_ip6;
    s.local_ip = mapped_v4;
    s.iface_index = local_iface_index;
    s.bound = true;
    ++g_stats.binds;
    return true;
}

bool SocketConnectV6(u32 idx, const Ipv6Address& peer_ip6, u16 peer_port)
{
    if (idx >= kSocketPoolCap)
        return false;
    SocketOperationPin pin(idx);
    if (!pin)
        return false;
    (void)ReconcileRetiredStreamTcb(pin);

    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || !s.is_ipv6)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }

    const bool is_v4_mapped = Ipv6AddressIsV4Mapped(peer_ip6);
    if (is_v4_mapped && s.ipv6_v6only)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }

    if (s.type == kSocketTypeDgram)
    {
        if (!s.bound)
        {
            const u16 ephem = AllocEphemeralUdpPort();
            if (ephem == 0)
            {
                sync::SpinLockRelease(g_sock_lock, flags);
                return false;
            }
            s.local_port = ephem;
            s.bound = true;
        }
        s.peer_ip6 = peer_ip6;
        s.peer_ip = is_v4_mapped ? Ipv6AddressExtractV4Mapped(peer_ip6) : Ipv4Address{};
        s.peer_port = peer_port;
        s.connected = true;
        ++g_stats.connects;
        sync::SpinLockRelease(g_sock_lock, flags);
        return true;
    }

    if (StreamSocketBusyLocked(s))
    {
        // Listening, connected or holding a TCB (EISCONN): see SocketConnect.
        // GAP: the bool result cannot say EISCONN/EINVAL, so callers map the
        // refusal to ENETDOWN/ECONNREFUSED — revisit when SocketConnectV6
        // returns an errno.
        sync::SpinLockRelease(g_sock_lock, flags);
        return false;
    }

    if (is_v4_mapped)
    {
        const Ipv4Address v4_peer = Ipv6AddressExtractV4Mapped(peer_ip6);
        sync::SpinLockRelease(g_sock_lock, flags);
        if (!SocketConnect(idx, v4_peer, peer_port))
            return false;
        sync::SpinLockGuard guard(g_sock_lock);
        if (g_pool[idx].in_use && !g_pool[idx].closing)
            g_pool[idx].peer_ip6 = peer_ip6;
        return true;
    }

    // Native IPv6 SOCK_STREAM loopback short-circuit (`::1`).
    if (Ipv6AddressIsLoopback(peer_ip6))
    {
        i32 listener_idx = -1;
        for (u32 i = 0; i < kSocketPoolCap; ++i)
        {
            if (g_pool[i].in_use && !g_pool[i].closing && g_pool[i].is_ipv6 && g_pool[i].type == kSocketTypeStream &&
                g_pool[i].listening && g_pool[i].local_port == peer_port &&
                (Ipv6AddressIsZero(g_pool[i].local_ip6) || Ipv6AddressIsLoopback(g_pool[i].local_ip6)))
            {
                listener_idx = static_cast<i32>(i);
                break;
            }
        }
        if (listener_idx < 0 || g_pool[listener_idx].loopback_pending_accept_idx != -1)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return false;
        }
        const u64 listener_charge = g_slot_charge[listener_idx];
        const u64 listener_gen = g_pool[listener_idx].generation;
        sync::SpinLockRelease(g_sock_lock, flags);

        const i32 accepted_idx = SocketAllocForOwner(kSocketDomainInet6, kSocketTypeStream, listener_charge);
        if (accepted_idx < 0)
            return false;
        const i32 c2s_pipe = ::duetos::ipc::PipeAlloc();
        if (c2s_pipe < 0)
        {
            SocketRelease(static_cast<u32>(accepted_idx));
            return false;
        }
        const i32 s2c_pipe = ::duetos::ipc::PipeAlloc();
        if (s2c_pipe < 0)
        {
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(c2s_pipe));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(c2s_pipe));
            SocketRelease(static_cast<u32>(accepted_idx));
            return false;
        }

        flags = sync::SpinLockAcquire(g_sock_lock);
        if (!g_pool[idx].in_use || g_pool[idx].closing || StreamSocketBusyLocked(g_pool[idx]) ||
            !g_pool[listener_idx].in_use || g_pool[listener_idx].closing ||
            g_pool[listener_idx].generation != listener_gen || !g_pool[listener_idx].listening ||
            g_pool[listener_idx].loopback_pending_accept_idx != -1)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(c2s_pipe));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(c2s_pipe));
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(s2c_pipe));
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(s2c_pipe));
            SocketRelease(static_cast<u32>(accepted_idx));
            return false;
        }
        Socket& cs = g_pool[idx];
        Socket& as = g_pool[accepted_idx];
        cs.peer_ip6 = peer_ip6;
        cs.peer_port = peer_port;
        cs.connected = true;
        cs.loopback_paired = true;
        cs.loopback_pipe_send_idx = c2s_pipe;
        cs.loopback_pipe_recv_idx = s2c_pipe;

        as.local_ip6 = peer_ip6;
        as.local_port = peer_port;
        as.bound = true;
        as.peer_ip6 = Ipv6AddressLoopback();
        as.peer_port = cs.local_port;
        as.connected = true;
        as.loopback_paired = true;
        as.loopback_pipe_send_idx = s2c_pipe;
        as.loopback_pipe_recv_idx = c2s_pipe;

        g_pool[listener_idx].loopback_pending_accept_idx = accepted_idx;
        ++g_pool[listener_idx].poll_arrivals;
        sched::WaitQueueWakeAll(&g_pool[listener_idx].accept_wq);
        ++g_stats.connects;
        sync::SpinLockRelease(g_sock_lock, flags);
        NotifySocketPollWake();
        return true;
    }

    // Native IPv6 SOCK_STREAM on the wire via tcp::ConnectV6 (D-BS13). It
    // resolves the next hop (NDP, else the default router) and selects the
    // RFC 6724 source; a port picked by bind() is the source port (D-BS14).
    // GAP: a bind() to a specific IPv6 address does not pin the source
    // address (tcp::ConnectV6 always selects one) — revisit when ConnectV6
    // takes a local address.
    const u32 bound_iface = s.iface_index;
    const u16 bound_port = s.bound ? s.local_port : 0;
    sync::SpinLockRelease(g_sock_lock, flags);
    if (Ipv6AddressIsZero(peer_ip6) || peer_ip6.octets[0] == 0xFFu || peer_port == 0)
        return false;
    const u32 iface_index = SelectIpv6Interface(bound_iface);
    if (iface_index == kInvalidNetInterfaceIndex)
        return false;
    // Resolve the next hop first (NDP solicit on a cache miss); g_sock_lock is not held here.
    MacAddress peer_mac{};
    const bool have_peer_mac = ResolveIpv6UnicastNextHop(iface_index, peer_ip6, &peer_mac);
    const tcp::TcbId tcb =
        tcp::ConnectV6(iface_index, peer_ip6, peer_port, bound_port, have_peer_mac ? &peer_mac : nullptr);
    if (tcb == tcp::kInvalidTcbId)
        return false;
    // Wait up to 10 s for the handshake to complete (same bound as IPv4).
    const bool ok = tcp::WaitConnected(tcb, /*timeout_ticks=*/1000);
    Ipv6Address le_ip6{};
    u16 le_port = 0;
    const bool have_local_endpoint = ok && tcp::GetLocalEndpointV6(tcb, &le_ip6, &le_port);
    flags = sync::SpinLockAcquire(g_sock_lock);
    // The handshake wait is long; the socket can be closed under us, or a
    // concurrent connect / listen on it can commit first.
    if (!ok || !s.in_use || s.closing || StreamSocketBusyLocked(s))
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        tcp::Abort(tcb);
        tcp::Release(tcb);
        return false;
    }
    s.tcb = tcb;
    ++s.opt_seq;
    s.peer_ip = {};
    s.peer_ip6 = peer_ip6;
    s.peer_port = peer_port;
    s.iface_index = iface_index;
    s.connected = true;
    if (have_local_endpoint)
    {
        s.local_ip = {};
        s.local_ip6 = le_ip6;
        s.local_port = le_port;
        s.bound = true;
    }
    ++g_stats.connects;
    sync::SpinLockRelease(g_sock_lock, flags);
    SyncStreamOptions(pin);
    NotifySocketPollWake();
    return true;
}

i32 SocketAcceptNonblockingV6(u32 listener_idx, Ipv6Address* out_peer_ip6, u16* out_peer_port)
{
    Ipv4Address peer_ip4{};
    u16 peer_port = 0;
    const i32 accepted = SocketAcceptNonblocking(listener_idx, &peer_ip4, &peer_port);
    if (accepted < 0)
        return accepted;
    SocketGetPeerNameV6(static_cast<u32>(accepted), out_peer_ip6, out_peer_port);
    return accepted;
}

i32 SocketAcceptV6(u32 listener_idx, Ipv6Address* out_peer_ip6, u16* out_peer_port)
{
    Ipv4Address peer_ip4{};
    u16 peer_port = 0;
    const i32 accepted = SocketAccept(listener_idx, &peer_ip4, &peer_port);
    if (accepted < 0)
        return accepted;
    SocketGetPeerNameV6(static_cast<u32>(accepted), out_peer_ip6, out_peer_port);
    return accepted;
}

i64 SocketSendtoV6(u32 idx, const Ipv6Address& dst_ip6, u16 dst_port, const u8* data, u32 len)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (len > 0 && data == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    SocketSnapshot state;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const Socket& s = *pin.socket;
        if (!s.in_use || s.closing || !s.is_ipv6 || s.type != kSocketTypeDgram)
            return -88;
        state = SnapshotSocketLocked(s);
    }
    if ((state.shutdown_flags & 0x2) != 0)
        return -32;

    Ipv6Address dst = dst_ip6;
    u16 port = dst_port;
    if (port == 0 && state.connected)
    {
        dst = state.peer_ip6;
        port = state.peer_port;
    }
    if (port == 0)
        return -39;

    if (!state.bound)
    {
        sync::SpinLockGuard guard(g_sock_lock);
        const u16 ephem = AllocEphemeralUdpPort();
        if (ephem == 0)
            return -98;
        Socket& s = pin.mutable_socket();
        if (!s.in_use || s.closing || s.type != kSocketTypeDgram)
            return -88;
        s.local_port = ephem;
        s.local_ip6 = {};
        s.bound = true;
        state = SnapshotSocketLocked(s);
    }

    // Dual-stack IPv4-mapped `::ffff:a.b.c.d`.
    if (Ipv6AddressIsV4Mapped(dst))
    {
        if (state.ipv6_v6only)
            return -101; // -ENETUNREACH
        const Ipv4Address dst_v4 = Ipv6AddressExtractV4Mapped(dst);
        return SocketSendDgram(idx, dst_v4, port, data, len);
    }

    // IPv6 loopback short-circuit (`::1`).
    if (Ipv6AddressIsLoopback(dst))
    {
        if (len > kSocketDgramPayloadCap)
            return -90; // -EMSGSIZE (D-BS19): never queue a truncated datagram
        bool delivered = false;
        {
            sync::SpinLockGuard guard(g_sock_lock);
            ++g_stats.dgram_tx;
            const Ipv6Address src6 = Ipv6AddressIsZero(state.local_ip6) ? Ipv6AddressLoopback() : state.local_ip6;
            const u32 target_idx = FindUdpReceiverForIpv6Locked(port, dst, src6, state.local_port);
            if (target_idx != kSocketPoolCap)
                delivered = PushIpDgramLocked(g_pool[target_idx], Ipv4Address{}, src6, /*is_ipv6=*/true,
                                              state.local_port, data, len);
        }
        if (delivered)
            NotifySocketPollWake();
        return static_cast<i64>(len);
    }
    // Datagrams past one Ethernet frame (1452 payload bytes) go out with an RFC 8200 Fragment header
    // (ip_fragment.h); only the IPv6 16-bit payload length caps them.
    if (len > kIpv6UdpMaxPayload)
        return -90; // -EMSGSIZE
    const bool fits_one_frame = len <= kEthFrameMaxBytes - 14u - kIpv6HeaderBytes - 8u;

    // Real IPv6 wire UDP TX through a bound interface.
    const u32 iface_index = SelectIpv6Interface(state.iface_index);
    if (iface_index == kInvalidNetInterfaceIndex)
        return -100; // -ENETDOWN

    // RFC 6724 source selection (a live SLAAC global address for a global
    // destination, the link-local address for a link-local one) unless the
    // socket is bound to a specific address (D-BS17).
    const Ipv6Address src6 =
        Ipv6AddressIsZero(state.local_ip6) ? Ipv6SelectSourceAddress(iface_index, dst) : state.local_ip6;
    if (Ipv6AddressIsZero(src6))
        return -99; // -EADDRNOTAVAIL
    MacAddress dst_mac{};
    if (dst.octets[0] == 0xFFu)
    {
        // RFC 2464 §7: IPv6 multicast Ethernet mapping 33:33:xx:xx:xx:xx.
        dst_mac.octets[0] = 0x33u;
        dst_mac.octets[1] = 0x33u;
        dst_mac.octets[2] = dst.octets[12];
        dst_mac.octets[3] = dst.octets[13];
        dst_mac.octets[4] = dst.octets[14];
        dst_mac.octets[5] = dst.octets[15];
    }
    else if (!ResolveIpv6UnicastNextHop(iface_index, dst, &dst_mac))
    {
        // A unicast frame never goes to ff:ff:ff:ff:ff:ff (RFC 2464 §7 maps
        // only multicast); without a neighbour or router MAC the
        // destination is unreachable for now.
        KLOG_DEBUG_V("net/socket", "IPv6 UDP send: no neighbour/router MAC on iface", iface_index);
        return -113; // -EHOSTUNREACH
    }

    if (fits_one_frame)
    {
        if (!Ipv6SendUdp(iface_index, dst_mac, dst, port, src6, state.local_port, data, len))
            return -101;
    }
    else
    {
        NetInterfaceSnapshot interface{};
        if (!NetStackAcquireInterface(iface_index, &interface))
            return -100; // -ENETDOWN
        DUETOS_DEFER(NetStackReleaseInterface(interface.binding));
        UdpFragmentTx tx{};
        tx.src_mac = interface.mac;
        tx.dst_mac = dst_mac;
        tx.is_ipv6 = true;
        tx.src6 = src6;
        tx.dst6 = dst;
        tx.src_port = state.local_port;
        tx.dst_port = port;
        tx.ttl = 64;
        tx.payload = data;
        tx.payload_len = len;
        if (!IpSendUdpFragments(iface_index, tx))
            return -101;
    }
    {
        sync::SpinLockGuard guard(g_sock_lock);
        ++g_stats.dgram_tx;
    }
    return static_cast<i64>(len);
}

i64 SocketRecvDgramExV6(u32 idx, u8* out, u32 cap, u32* out_len, Ipv6Address* out_src_ip6, u16* out_src_port,
                        bool nonblocking, bool peek)
{
    if (idx >= kSocketPoolCap)
        return -9;
    if (cap > 0 && out == nullptr)
        return -14;
    SocketOperationPin pin(idx);
    if (!pin)
        return -9;
    auto flags = sync::SpinLockAcquire(g_sock_lock);
    Socket& s = pin.mutable_socket();
    if (!s.in_use || s.closing || s.type != kSocketTypeDgram)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return -88;
    }
    SocketDeadline wait{s.recv_timeout_ticks};
    while (s.in_use && !s.closing && s.type == kSocketTypeDgram && s.udp_count == 0)
    {
        if ((s.shutdown_flags & 0x1) != 0)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return 0;
        }
        if (nonblocking)
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return -11; // -EAGAIN
        }
        if (wait.Expired())
        {
            sync::SpinLockRelease(g_sock_lock, flags);
            return -110; // -ETIMEDOUT
        }
        sync::SpinLockRelease(g_sock_lock, flags);
        sched::WaitQueueBlockTimeout(&s.read_wq, /*ticks=*/5);
        flags = sync::SpinLockAcquire(g_sock_lock);
    }
    if (!s.in_use || s.closing || s.type != kSocketTypeDgram || s.udp_rx == nullptr)
    {
        sync::SpinLockRelease(g_sock_lock, flags);
        return -9;
    }
    SocketDgram& d = s.udp_rx[s.udp_tail];
    const u32 to_copy = (d.len < cap) ? d.len : cap;
    for (u32 i = 0; i < to_copy; ++i)
        out[i] = d.payload[i];
    if (out_len != nullptr)
        *out_len = d.len;
    if (out_src_ip6 != nullptr)
        *out_src_ip6 = d.is_ipv6 ? d.src_ip6 : Ipv6AddressFromV4Mapped(d.src_ip);
    if (out_src_port != nullptr)
        *out_src_port = d.src_port;
    if (peek)
    {
        // The arrival that woke this task woke no other reader.
        sched::WaitQueueWakeOne(&s.read_wq);
    }
    else
    {
        s.udp_tail = (s.udp_tail + 1) % kSocketUdpRxQueueCap;
        --s.udp_count;
        ++g_stats.dgram_rx;
    }
    sync::SpinLockRelease(g_sock_lock, flags);
    return static_cast<i64>(to_copy);
}

void SocketGetSockNameV6(u32 idx, Ipv6Address* out_ip6, u16* out_port)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing)
        return;
    if (out_ip6 != nullptr)
        *out_ip6 = s.is_ipv6 ? s.local_ip6 : (IpZero(s.local_ip) ? Ipv6Address{} : Ipv6AddressFromV4Mapped(s.local_ip));
    if (out_port != nullptr)
        *out_port = s.local_port;
}

void SocketGetPeerNameV6(u32 idx, Ipv6Address* out_ip6, u16* out_port)
{
    if (idx >= kSocketPoolCap)
        return;
    sync::SpinLockGuard guard(g_sock_lock);
    const Socket& s = g_pool[idx];
    if (!s.in_use || s.closing)
        return;
    if (out_ip6 != nullptr)
        *out_ip6 = s.is_ipv6 ? s.peer_ip6 : (IpZero(s.peer_ip) ? Ipv6Address{} : Ipv6AddressFromV4Mapped(s.peer_ip));
    if (out_port != nullptr)
        *out_port = s.peer_port;
}

bool SocketUdpDispatchV6(u32 iface_index, const Ipv6Address& src_ip6, const Ipv6Address& dst_ip6, u16 src_port,
                         u16 dst_port, const void* payload, u64 len)
{
    (void)iface_index;
    if (payload == nullptr && len > 0)
        return false;
    bool owned = false;
    bool delivered = false;
    {
        sync::SpinLockGuard guard(g_sock_lock);
        // Match only a socket bound specifically to dst_ip6 or wildcard `::`
        // and, when connected, only datagrams from its peer.
        const u32 owner_idx = FindUdpReceiverForIpv6Locked(dst_port, dst_ip6, src_ip6, src_port);
        if (owner_idx != kSocketPoolCap)
        {
            owned = true;
            const Ipv4Address src_v4 =
                Ipv6AddressIsV4Mapped(src_ip6) ? Ipv6AddressExtractV4Mapped(src_ip6) : Ipv4Address{};
            delivered = PushIpDgramLocked(g_pool[owner_idx], src_v4, src_ip6, /*is_ipv6=*/true, src_port,
                                          static_cast<const u8*>(payload), len);
        }
    }
    if (delivered)
        NotifySocketPollWake();
    return owned;
}

} // namespace duetos::net
