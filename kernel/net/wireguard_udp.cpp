#include "net/wireguard_udp.h"

#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/wg_udp_ring.h"
#include "net/wireguard.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::net::wg_udp
{

namespace
{

// Protects g_ring, g_tx_ring, g_active, g_transition, g_bound, g_l2_iface, g_wg_iface, g_port, g_stats, g_inner_fn,
// g_worker_started and the hold table. Never held across engine, ARP, UDP TX or handler calls.
constinit sync::SpinLock g_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

WgUdpRing g_ring;
WgUdpRing g_tx_ring; // egress packets claimed by the stack hook, drained by the worker
bool g_active = false;
bool g_worker_started = false;
u32 g_l2_iface = kInvalidNetInterfaceIndex;
u32 g_wg_iface = 0;
u32 g_wg_gen = 0; // wireguard::InterfaceGeneration at Start; a mismatch means the interface was destroyed
u16 g_port = 0;
bool g_transition = false; // a Start or a release is in flight; serialises them (guarded by g_lock)
bool g_bound = false;      // true only while this module owns the NetUdpBindRx entry for g_port
bool g_under_load = false;
u64 g_seen_dropped = 0;
u64 g_last_service = 0; // tick of the last timer service pass
Stats g_stats = {};
InnerRxFn g_inner_fn = nullptr;

// Fail-closed hold. While the transport serves an interface, the worker keeps a copy of that
// interface's IPv4 AllowedIPs. When the transport stops (operator `wg down` / `wg del`, or the
// interface vanished under it) the copy stays and the egress hook keeps owning those destinations
// and dropping the packets, so established flows never fall back to cleartext on the carrier.
// Cleared only by WgUdpClearHold or replaced by the next successful Start.
inline constexpr u32 kHoldCap = 64;
wireguard::WgAllowedIp4 g_hold[kHoldCap];
u32 g_hold_count = 0;
bool g_hold_all = false;    // more prefixes than kHoldCap: hold every non-exempt IPv4 destination
bool g_hold_active = false; // the transport is stopped and the hold table is being enforced
bool g_hook_installed = false;

constexpr u64 kServiceIntervalTicks = 100; // 1 s at 100 Hz
constexpr u32 kAnyIface = 0xFFFFFFFFu;     // ReleaseBinding: do not filter by interface
constexpr u32 kMaxBurst = 8;               // datagrams handled before the worker yields

void RxHandler(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (g_active && iface_index == g_l2_iface && dst_port == g_port &&
        WgUdpRingPush(g_ring, src_ip, src_port, payload, len))
        ++g_stats.rx_queued;
    else
        ++g_stats.rx_dropped;
    sync::SpinLockRelease(g_lock, f);
}

bool SinkSendUdp(void*, u32 wg_iface, Ipv4Address dst_ip, u16 dst_port, const u8* data, u64 len)
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const u32 l2 = g_l2_iface;
    const bool match = g_active && g_wg_iface == wg_iface;
    const u16 sport = g_port;
    sync::SpinLockRelease(g_lock, f);

    bool ok = false;
    NetInterfaceSnapshot snap{};
    if (match && NetStackAcquireInterface(l2, &snap))
    {
        MacAddress mac{};
        if (NetResolveIpv4Destination(snap.binding, dst_ip, &mac))
            ok = NetUdpSendOuter(l2, mac, dst_ip, dst_port, snap.ip, sport, data, len);
        NetStackReleaseInterface(snap.binding);
    }
    f = sync::SpinLockAcquire(g_lock);
    if (ok)
        ++g_stats.tx_sent;
    else
        ++g_stats.tx_failed;
    sync::SpinLockRelease(g_lock, f);
    return ok;
}

void SinkDeliverInner(void*, u32 wg_iface, u32 peer_idx, const u8* pkt, u64 len)
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const InnerRxFn fn = g_inner_fn;
    const u32 l2 = g_l2_iface;
    sync::SpinLockRelease(g_lock, f);
    bool delivered = false;
    if (fn != nullptr)
    {
        fn(wg_iface, peer_idx, pkt, len);
        delivered = true;
    }
    else
    {
        // Default: hand the decrypted packet to the IPv4 RX path of the carrier interface.
        // Clamp the MSS option on inbound SYNs too, so the local TCP never builds a segment that
        // would exceed one transport message on the way back out.
        u8 buf[wireguard::kWgMaxPayloadBytes];
        const crypto::ScopeWipe wipe_buf(buf, sizeof(buf)); // decrypted peer traffic
        if (len <= sizeof(buf))
        {
            for (u64 i = 0; i < len; ++i)
                buf[i] = pkt[i];
            (void)wireguard::ClampTcpSynMssIpv4(buf, len, wireguard::kWgTunnelMss);
            delivered = NetStackInjectIpv4(l2, buf, len);
        }
    }
    f = sync::SpinLockAcquire(g_lock);
    if (delivered)
        ++g_stats.inner_delivered;
    else
        ++g_stats.inner_dropped;
    sync::SpinLockRelease(g_lock, f);
}

bool PrefixMatch(const wireguard::WgAllowedIp4& rule, Ipv4Address addr)
{
    if (rule.prefix_len == 0)
        return true;
    const u32 a =
        (u32(addr.octets[0]) << 24) | (u32(addr.octets[1]) << 16) | (u32(addr.octets[2]) << 8) | u32(addr.octets[3]);
    const u32 p = (u32(rule.prefix.octets[0]) << 24) | (u32(rule.prefix.octets[1]) << 16) |
                  (u32(rule.prefix.octets[2]) << 8) | u32(rule.prefix.octets[3]);
    const u32 mask = (rule.prefix_len >= 32) ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> rule.prefix_len);
    return (a & mask) == (p & mask);
}

// True when `dst` is inside one of the copied prefixes (not the overflow flag). Caller holds g_lock.
bool HoldTableMatchesLocked(Ipv4Address dst)
{
    for (u32 i = 0; i < g_hold_count; ++i)
        if (PrefixMatch(g_hold[i], dst))
            return true;
    return false;
}

// Stack egress hooks. `owns` is the header-only decision: an active transport, a destination a
// peer owns (AllowedIPs, or the worker's last copy of them when the live lookup fails) and not
// link-local boot traffic; or, while the transport is stopped and a hold is in force, a
// destination the last served interface owned. There is deliberately no
// port-based exemption: the tunnel's own outer datagrams leave through NetUdpSendOuter, which
// skips the hooks, so no user socket can pass itself off as the transport.
bool EgressOwns(const u8* ip, u64 len)
{
    if (ip == nullptr || len < 20 || (ip[0] >> 4) != 4)
        return false;
    const Ipv4Address dst{{ip[16], ip[17], ip[18], ip[19]}};
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool active = g_active;
    const u32 wg_iface = g_wg_iface;
    const u32 wg_gen = g_wg_gen;
    // While active the table is the worker's last copy of the served interface's AllowedIPs.
    const bool in_table = HoldTableMatchesLocked(dst);
    const bool hold_all = g_hold_all;
    const bool hold_active = g_hold_active;
    sync::SpinLockRelease(g_lock, f);
    if (wireguard::IsTunnelExemptIpv4(ip, len))
        return false;
    if (!active)
        return hold_active && (hold_all || in_table);
    if (wireguard::LookupAllowedIp4(wg_iface, dst) >= 0)
        return true;
    // The live lookup failed but the transport still counts as active: the interface was destroyed
    // (`wg del`) or the route removed and the worker has not caught up yet. A destination in the
    // last copy stays owned, so the packet is claimed and dropped (SendInner finds no route, or the
    // release wipes the queue) instead of leaving in cleartext during that window. The worker's
    // next pass releases a destroyed interface into the hold; its next refresh drops a removed route.
    if (in_table)
        return true;
    // An overflowed copy (more than kHoldCap prefixes) cannot say which destinations were owned.
    // While the served interface is alive the live lookup above is authoritative, so the overflow
    // flag must not claim carrier traffic no peer owns (that would black-hole the link). Once the
    // interface is gone, fail closed: the worker's release turns into a hold of every non-exempt
    // destination anyway, so claiming them now only closes the window before it.
    return hold_all && wireguard::InterfaceGeneration(wg_iface) != wg_gen;
}

// Queue a packet `EgressOwns` accepted (the stack has already run the egress firewall on it).
// Never blocks; claimed even when dropped so tunnel-destined traffic never leaks outside the tunnel.
bool EgressClaim(const u8* ip, u64 len)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (!g_active)
        ++g_stats.egress_blocked; // stopped transport with a hold in force: drop, never cleartext
    else if (WgUdpRingPush(g_tx_ring, Ipv4Address{}, 0, ip, len))
        ++g_stats.egress_queued;
    else
        ++g_stats.egress_dropped;
    sync::SpinLockRelease(g_lock, f);
    return true;
}

constexpr Ipv4EgressHooks kEgressHooks = {EgressOwns, EgressClaim};

wireguard::WgDatagramSink MakeSink()
{
    wireguard::WgDatagramSink s{};
    s.send_udp = SinkSendUdp;
    s.deliver_inner = SinkDeliverInner;
    s.ctx = nullptr;
    return s;
}

// Single consumer; static to keep the 1.5 KiB slot off the task stack. Both hold packet bytes
// (ciphertext in g_work, plaintext inner packets in g_tx_work) and are wiped after each use.
WgUdpRxSlot g_work;
WgUdpRxSlot g_tx_work;

// Refresh the hold table from the live interface. Caller must not hold g_lock. A no-op when the
// interface is gone or is no longer the one being served: the last good copy stays.
void RefreshHold(u32 wg_iface, u32 wg_gen)
{
    wireguard::WgAllowedIp4 copy[kHoldCap];
    const u32 total = wireguard::CopyAllowedIp4(wg_iface, copy, kHoldCap);
    if (wireguard::InterfaceGeneration(wg_iface) != wg_gen)
        return;
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (g_active && g_wg_iface == wg_iface && g_wg_gen == wg_gen)
    {
        g_hold_all = total > kHoldCap;
        g_hold_count = (total > kHoldCap) ? kHoldCap : total;
        for (u32 i = 0; i < g_hold_count; ++i)
            g_hold[i] = copy[i];
    }
    sync::SpinLockRelease(g_lock, f);
}

// Take the Start/release serialisation token. A release waits for an in-flight Start or release
// (both are short: bind, hook install, unbind); Start never waits and reports busy instead.
void TransitionEnter()
{
    for (;;)
    {
        const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
        if (!g_transition)
        {
            g_transition = true;
            sync::SpinLockRelease(g_lock, f);
            return;
        }
        sync::SpinLockRelease(g_lock, f);
        sched::SchedSleepTicks(1);
    }
}

void TransitionLeave()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    g_transition = false;
    sync::SpinLockRelease(g_lock, f);
}

// Wipe everything that held packet bytes. Caller holds g_lock and the transport is inactive.
void WipePacketStateLocked()
{
    crypto::VolatileZero(&g_ring, sizeof(g_ring));
    crypto::VolatileZero(&g_tx_ring, sizeof(g_tx_ring));
    crypto::VolatileZero(&g_work, sizeof(g_work));
    crypto::VolatileZero(&g_tx_work, sizeof(g_tx_work));
}

// Detach this module's binding (idempotent). Caller must not hold g_lock. Serialised against Start
// so a concurrent Start can never have its hook removed or its binding leaked by a late release.
// only_gen != 0 and only_iface != kAnyIface restrict the release to that binding.
// Returns true when a binding was actually released.
bool ReleaseBinding(u32 only_gen, u32 only_iface)
{
    TransitionEnter();
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    // Selective release (a stale generation seen by the worker, or one named interface): leave a
    // newer binding alone.
    if ((only_gen != 0 && g_wg_gen != only_gen) || (only_iface != kAnyIface && g_wg_iface != only_iface))
    {
        sync::SpinLockRelease(g_lock, f);
        TransitionLeave();
        return false;
    }
    const bool bound = g_bound;
    const u16 port = g_port;
    const bool was_active = g_active;
    g_active = false;
    g_bound = false;
    if (was_active)
    {
        // Keep owning the served destinations and drop them (see the hold table comment).
        g_hold_active = g_hold_all || g_hold_count != 0;
        WipePacketStateLocked();
    }
    const bool drop_hook = g_hook_installed && !g_hold_active;
    if (drop_hook)
        g_hook_installed = false;
    sync::SpinLockRelease(g_lock, f);
    if (drop_hook)
        NetStackSetIpv4EgressHook(nullptr);
    if (bound)
        (void)NetUdpBindRx(port, nullptr);
    TransitionLeave();
    return bound;
}

// One pass of the worker: up to kMaxBurst received datagrams, up to kMaxBurst queued egress
// packets, then the 1 s timer service. Runs on the wg-worker task only.
void WorkerPass()
{
    u32 handled = 0;
    while (handled < kMaxBurst)
    {
        sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
        const bool active = g_active;
        const u32 wg_iface = g_wg_iface;
        const u32 wg_gen = g_wg_gen;
        const bool got = active && WgUdpRingPop(g_ring, &g_work);
        const u32 queued = g_ring.count;
        const u64 dropped = g_ring.dropped_full;
        const bool was_load = g_under_load;
        const bool now_load = WgUdpNextUnderLoad(was_load, queued + (got ? 1u : 0u), dropped != g_seen_dropped);
        g_seen_dropped = dropped;
        g_under_load = now_load;
        sync::SpinLockRelease(g_lock, f);

        if (active && wireguard::InterfaceGeneration(wg_iface) != wg_gen)
        {
            // Interface destroyed (or re-created) under us: stop serving it.
            (void)ReleaseBinding(wg_gen, kAnyIface);
            break;
        }
        if (active && now_load != was_load)
            (void)wireguard::SetUnderLoad(wg_iface, now_load);
        if (!got)
            break;
        ++handled;
        (void)wireguard::InputDatagram(wg_iface, g_work.data, g_work.len, g_work.src_ip, g_work.src_port,
                                       sched::SchedNowTicks(), MakeSink());
        crypto::VolatileZero(&g_work, sizeof(g_work));
        f = sync::SpinLockAcquire(g_lock);
        ++g_stats.rx_processed;
        sync::SpinLockRelease(g_lock, f);
    }

    for (u32 sent = 0; sent < kMaxBurst; ++sent)
    {
        sync::IrqFlags tf = sync::SpinLockAcquire(g_lock);
        const u32 wg_iface = g_wg_iface;
        const bool got = g_active && WgUdpRingPop(g_tx_ring, &g_tx_work);
        sync::SpinLockRelease(g_lock, tf);
        if (!got)
            break;
        (void)wireguard::ClampTcpSynMssIpv4(g_tx_work.data, g_tx_work.len, wireguard::kWgTunnelMss);
        const bool ok = wireguard::SendInner(wg_iface, g_tx_work.data, g_tx_work.len, sched::SchedNowTicks(),
                                             MakeSink()) == wireguard::WgStatus::Ok;
        crypto::VolatileZero(&g_tx_work, sizeof(g_tx_work)); // plaintext inner packet
        tf = sync::SpinLockAcquire(g_lock);
        if (!ok)
            ++g_stats.egress_failed;
        sync::SpinLockRelease(g_lock, tf);
    }

    const u64 now = sched::SchedNowTicks();
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool active = g_active;
    const u32 wg_iface = g_wg_iface;
    const u32 wg_gen = g_wg_gen;
    const bool service = active && now - g_last_service >= kServiceIntervalTicks;
    if (service)
        g_last_service = now;
    sync::SpinLockRelease(g_lock, f);
    if (service)
    {
        RefreshHold(wg_iface, wg_gen);
        wireguard::ServiceTimers(now, MakeSink());
    }
}

void WorkerEntry(void*)
{
    for (;;)
    {
        WorkerPass();
        sched::SchedSleepTicks(1);
    }
}

} // namespace

bool WgUdpStart(u32 l2_iface_index, u32 wg_iface_id)
{
    const u16 port = wireguard::InterfaceListenPort(wg_iface_id);
    const u32 gen = wireguard::InterfaceGeneration(wg_iface_id);
    if (port == 0 || gen == 0 || l2_iface_index == kInvalidNetInterfaceIndex)
        return false;
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (g_active || g_bound || g_transition)
    {
        sync::SpinLockRelease(g_lock, f);
        return false;
    }
    g_transition = true;
    const bool need_worker = !g_worker_started;
    sync::SpinLockRelease(g_lock, f);

    // The worker first: without it nothing would ever drain the rings or run the timers, so a
    // transport that cannot get its task must not bind the port or install the hook.
    if (need_worker)
    {
        if (sched::SchedCreate(WorkerEntry, nullptr, "wg-worker") == nullptr)
        {
            TransitionLeave();
            KLOG_WARN("net/wg", "udp transport: worker task could not be created");
            return false;
        }
        f = sync::SpinLockAcquire(g_lock);
        g_worker_started = true;
        sync::SpinLockRelease(g_lock, f);
    }

    // Bind next: a port owned by another kernel service or held by a datagram socket must stay
    // untouched (NetUdpBindRx refuses both), and nothing here may later unbind it.
    if (!NetUdpBindRx(port, RxHandler))
    {
        TransitionLeave();
        return false;
    }

    wireguard::WgAllowedIp4 copy[kHoldCap];
    const u32 total = wireguard::CopyAllowedIp4(wg_iface_id, copy, kHoldCap);

    f = sync::SpinLockAcquire(g_lock);
    WgUdpRingReset(g_ring);
    WgUdpRingReset(g_tx_ring);
    g_l2_iface = l2_iface_index;
    g_wg_iface = wg_iface_id;
    g_wg_gen = gen;
    g_port = port;
    g_under_load = false;
    g_seen_dropped = 0;
    g_last_service = sched::SchedNowTicks();
    // The new interface's routes replace any hold left by the previous one.
    g_hold_active = false;
    g_hold_all = total > kHoldCap;
    g_hold_count = (total > kHoldCap) ? kHoldCap : total;
    for (u32 i = 0; i < g_hold_count; ++i)
        g_hold[i] = copy[i];
    g_bound = true;
    g_active = true;
    g_hook_installed = true;
    sync::SpinLockRelease(g_lock, f);
    NetStackSetIpv4EgressHook(&kEgressHooks);
    TransitionLeave();
    KLOG_INFO("net/wg", "udp transport started");
    return true;
}

void WgUdpStop()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const u32 wg_iface = g_wg_iface;
    const u32 wg_gen = g_wg_gen;
    const bool active = g_active;
    sync::SpinLockRelease(g_lock, f);
    if (active)
        RefreshHold(wg_iface, wg_gen); // hold exactly what the interface owns right now
    if (ReleaseBinding(0, kAnyIface))
        (void)wireguard::SetUnderLoad(wg_iface, false);
}

bool WgUdpStopIface(u32 wg_iface_id)
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const u32 wg_gen = g_wg_gen;
    const bool serving = g_active && g_wg_iface == wg_iface_id;
    sync::SpinLockRelease(g_lock, f);
    if (serving)
        RefreshHold(wg_iface_id, wg_gen);
    if (!ReleaseBinding(0, wg_iface_id))
        return false;
    (void)wireguard::SetUnderLoad(wg_iface_id, false);
    return true;
}

bool WgUdpActive()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool a = g_active;
    sync::SpinLockRelease(g_lock, f);
    return a;
}

bool WgUdpHoldActive()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool h = !g_active && g_hold_active;
    sync::SpinLockRelease(g_lock, f);
    return h;
}

bool WgUdpClearHold()
{
    TransitionEnter();
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool was_held = !g_active && g_hold_active;
    bool drop_hook = false;
    if (!g_active)
    {
        g_hold_active = false;
        g_hold_all = false;
        g_hold_count = 0;
        drop_hook = g_hook_installed;
        g_hook_installed = false;
    }
    sync::SpinLockRelease(g_lock, f);
    if (drop_hook)
        NetStackSetIpv4EgressHook(nullptr);
    TransitionLeave();
    return was_held;
}

void WgUdpSetInnerHandler(InnerRxFn fn)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    g_inner_fn = fn;
    sync::SpinLockRelease(g_lock, f);
}

bool WgUdpSendInner(const u8* ip_packet, u64 len)
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool active = g_active;
    const u32 wg_iface = g_wg_iface;
    sync::SpinLockRelease(g_lock, f);
    if (!active)
        return false;
    return wireguard::SendInner(wg_iface, ip_packet, len, sched::SchedNowTicks(), MakeSink()) ==
           wireguard::WgStatus::Ok;
}

Stats WgUdpStatsRead()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const Stats s = g_stats;
    sync::SpinLockRelease(g_lock, f);
    return s;
}

#if defined(DUETOS_HOST_TEST)
void WgUdpHostTestWorkerPass()
{
    WorkerPass();
}
#endif

} // namespace duetos::net::wg_udp
