#include "net/wireguard_udp.h"

#include "log/klog.h"
#include "net/wg_udp_ring.h"
#include "net/wireguard.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::net::wg_udp
{

namespace
{

// Protects g_ring, g_active, g_l2_iface, g_wg_iface, g_port, g_stats, g_inner_fn
// and g_worker_started. Never held across engine, ARP, UDP TX or handler calls.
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
bool g_bound = false; // true only while this module owns the NetUdpBindRx entry for g_port
bool g_under_load = false;
u64 g_seen_dropped = 0;
Stats g_stats = {};
InnerRxFn g_inner_fn = nullptr;

constexpr u64 kServiceIntervalTicks = 100; // 1 s at 100 Hz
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
            ok = NetUdpSend(l2, mac, dst_ip, dst_port, snap.ip, sport, data, len);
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

// Stack egress hook: claim IPv4 packets whose destination a peer owns (AllowedIPs) and queue
// them for the worker. Never blocks. Our own encapsulation and DHCP-class traffic pass through.
bool EgressHook(const u8* ip, u64 len)
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool active = g_active;
    const u32 wg_iface = g_wg_iface;
    const u16 port = g_port;
    sync::SpinLockRelease(g_lock, f);
    if (!active || ip == nullptr || len < 20 || (ip[0] >> 4) != 4)
        return false;
    if (wireguard::IsUdpFromPort(ip, len, port) || wireguard::IsTunnelExemptIpv4(ip, len))
        return false;
    if (wireguard::LookupAllowedIp4(wg_iface, Ipv4Address{{ip[16], ip[17], ip[18], ip[19]}}) < 0)
        return false;
    f = sync::SpinLockAcquire(g_lock);
    if (g_active && WgUdpRingPush(g_tx_ring, Ipv4Address{}, 0, ip, len))
        ++g_stats.egress_queued;
    else
        ++g_stats.egress_dropped;
    sync::SpinLockRelease(g_lock, f);
    return true; // claimed even when dropped: never leak tunnel-destined traffic outside the tunnel
}

wireguard::WgDatagramSink MakeSink()
{
    wireguard::WgDatagramSink s{};
    s.send_udp = SinkSendUdp;
    s.deliver_inner = SinkDeliverInner;
    s.ctx = nullptr;
    return s;
}

// Single consumer; static to keep the 1.5 KiB slot off the task stack.
WgUdpRxSlot g_work;
WgUdpRxSlot g_tx_work;

// Detach this module's binding (idempotent). Caller must not hold g_lock.
void ReleaseBinding()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool bound = g_bound;
    const u16 port = g_port;
    g_active = false;
    g_bound = false;
    sync::SpinLockRelease(g_lock, f);
    if (bound)
    {
        NetStackSetIpv4EgressHook(nullptr);
        (void)NetUdpBindRx(port, nullptr);
    }
}

void WorkerEntry(void*)
{
    u64 last_service = sched::SchedNowTicks();
    for (;;)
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
                ReleaseBinding();
                break;
            }
            if (active && now_load != was_load)
                (void)wireguard::SetUnderLoad(wg_iface, now_load);
            if (!got)
                break;
            ++handled;
            (void)wireguard::InputDatagram(wg_iface, g_work.data, g_work.len, g_work.src_ip, g_work.src_port,
                                           sched::SchedNowTicks(), MakeSink());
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
            tf = sync::SpinLockAcquire(g_lock);
            if (!ok)
                ++g_stats.egress_failed;
            sync::SpinLockRelease(g_lock, tf);
        }

        const u64 now = sched::SchedNowTicks();
        sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
        const bool active = g_active;
        sync::SpinLockRelease(g_lock, f);
        if (active && now - last_service >= kServiceIntervalTicks)
        {
            last_service = now;
            wireguard::ServiceTimers(now, MakeSink());
        }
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
    if (g_active || g_bound)
    {
        sync::SpinLockRelease(g_lock, f);
        return false;
    }
    sync::SpinLockRelease(g_lock, f);

    // Bind first: a port owned by another kernel service must stay untouched, and
    // nothing here may later unbind it.
    if (!NetUdpBindRx(port, RxHandler))
        return false;

    f = sync::SpinLockAcquire(g_lock);
    WgUdpRingReset(g_ring);
    WgUdpRingReset(g_tx_ring);
    g_l2_iface = l2_iface_index;
    g_wg_iface = wg_iface_id;
    g_wg_gen = gen;
    g_port = port;
    g_under_load = false;
    g_seen_dropped = 0;
    g_bound = true;
    g_active = true;
    const bool spawn = !g_worker_started;
    g_worker_started = true;
    sync::SpinLockRelease(g_lock, f);
    NetStackSetIpv4EgressHook(EgressHook);
    if (spawn)
        sched::SchedCreate(WorkerEntry, nullptr, "wg-worker");
    KLOG_INFO("net/wg", "udp transport started");
    return true;
}

void WgUdpStop()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const u32 wg_iface = g_wg_iface;
    const bool was = g_active;
    sync::SpinLockRelease(g_lock, f);
    ReleaseBinding();
    if (was)
        (void)wireguard::SetUnderLoad(wg_iface, false);
}

bool WgUdpActive()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool a = g_active;
    sync::SpinLockRelease(g_lock, f);
    return a;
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

} // namespace duetos::net::wg_udp
