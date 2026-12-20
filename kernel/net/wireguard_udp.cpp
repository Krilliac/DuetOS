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
bool g_active = false;
bool g_worker_started = false;
u32 g_l2_iface = kInvalidNetInterfaceIndex;
u32 g_wg_iface = 0;
u16 g_port = 0;
Stats g_stats = {};
InnerRxFn g_inner_fn = nullptr;

constexpr u64 kServiceIntervalTicks = 100; // 1 s at 100 Hz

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
    sync::SpinLockRelease(g_lock, f);
    if (fn != nullptr)
        fn(wg_iface, peer_idx, pkt, len);
    f = sync::SpinLockAcquire(g_lock);
    if (fn != nullptr)
        ++g_stats.inner_delivered;
    else
        ++g_stats.inner_dropped;
    sync::SpinLockRelease(g_lock, f);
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

void WorkerEntry(void*)
{
    u64 last_service = sched::SchedNowTicks();
    for (;;)
    {
        sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
        const bool active = g_active;
        const u32 wg_iface = g_wg_iface;
        const bool got = active && WgUdpRingPop(g_ring, &g_work);
        sync::SpinLockRelease(g_lock, f);

        const u64 now = sched::SchedNowTicks();
        const wireguard::WgDatagramSink sink = MakeSink();
        if (got)
        {
            (void)wireguard::InputDatagram(wg_iface, g_work.data, g_work.len, g_work.src_ip, g_work.src_port, now,
                                           sink);
            f = sync::SpinLockAcquire(g_lock);
            ++g_stats.rx_processed;
            sync::SpinLockRelease(g_lock, f);
            continue;
        }
        if (active && now - last_service >= kServiceIntervalTicks)
        {
            last_service = now;
            wireguard::ServiceTimers(now, sink);
        }
        sched::SchedSleepTicks(1);
    }
}

} // namespace

bool WgUdpStart(u32 l2_iface_index, u32 wg_iface_id)
{
    const u16 port = wireguard::InterfaceListenPort(wg_iface_id);
    if (port == 0 || l2_iface_index == kInvalidNetInterfaceIndex)
        return false;
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (g_active)
    {
        sync::SpinLockRelease(g_lock, f);
        return false;
    }
    WgUdpRingReset(g_ring);
    g_l2_iface = l2_iface_index;
    g_wg_iface = wg_iface_id;
    g_port = port;
    g_active = true;
    sync::SpinLockRelease(g_lock, f);

    if (!NetUdpBindRx(port, RxHandler))
    {
        f = sync::SpinLockAcquire(g_lock);
        g_active = false;
        sync::SpinLockRelease(g_lock, f);
        return false;
    }
    f = sync::SpinLockAcquire(g_lock);
    const bool spawn = !g_worker_started;
    g_worker_started = true;
    sync::SpinLockRelease(g_lock, f);
    if (spawn)
        sched::SchedCreate(WorkerEntry, nullptr, "wg-worker");
    KLOG_INFO("net/wg", "udp transport started");
    return true;
}

void WgUdpStop()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool was = g_active;
    const u16 port = g_port;
    g_active = false;
    sync::SpinLockRelease(g_lock, f);
    if (was)
        (void)NetUdpBindRx(port, nullptr);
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
