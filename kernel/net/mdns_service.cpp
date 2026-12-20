#include "net/mdns_service.h"

#include "log/klog.h"
#include "net/ipv4_multicast.h"
#include "net/mdns.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::net::mdns
{

namespace
{

inline constexpr u32 kQuerySlots = 4;
inline constexpr u32 kQueryMax = 512; // larger queries (long known-answer lists) are dropped
inline constexpr u32 kReplyMax = 1024;
inline constexpr u64 kRateWindowTicks = 100; // 1 s at 100 Hz

struct QuerySlot
{
    Ipv4Address src_ip;
    u16 src_port;
    u16 len;
    u8 data[kQueryMax];
};

// Protects everything below. Never held across responder encoding, ARP or UDP TX.
constinit sync::SpinLock g_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
QuerySlot g_slots[kQuerySlots];
u32 g_head = 0;
u32 g_count = 0;
bool g_active = false;
bool g_transition = false; // a Start or Stop is in flight
bool g_worker_started = false;
u32 g_l2_iface = kInvalidNetInterfaceIndex;
char g_hostname[kMdnsServiceHostCap + 8] = {}; // "<label>.local"
u64 g_window_start = 0;
u32 g_window_replies = 0;
MdnsServiceStats g_stats = {};

// Single consumer (the responder task): static so the 0.5 KiB query, the 1 KiB reply and the
// responder table stay off the task stack.
QuerySlot g_work;
u8 g_reply[kReplyMax];
MdnsResponder g_responder;

void RxHandler(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (g_active && iface_index == g_l2_iface && dst_port == kMdnsPort && payload != nullptr &&
        len >= kMdnsHeaderBytes && len <= kQueryMax && g_count < kQuerySlots)
    {
        QuerySlot& s = g_slots[(g_head + g_count) % kQuerySlots];
        s.src_ip = src_ip;
        s.src_port = src_port;
        s.len = static_cast<u16>(len);
        const auto* in = static_cast<const u8*>(payload);
        for (u64 i = 0; i < len; ++i)
            s.data[i] = in[i];
        ++g_count;
        ++g_stats.queries_queued;
    }
    else
    {
        ++g_stats.queries_dropped;
    }
    sync::SpinLockRelease(g_lock, f);
}

// One DNS label: 1..63 of [A-Za-z0-9-], not starting or ending with '-'.
bool ValidLabel(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
    {
        const char c = s[n];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok || n >= kMdnsServiceHostCap - 1)
            return false;
        ++n;
    }
    return n != 0 && s[0] != '-' && s[n - 1] != '-';
}

bool SameSubnet(Ipv4Address a, Ipv4Address b, u8 prefix)
{
    if (prefix == 0 || prefix > 32)
        return false; // unknown prefix: treat nothing as on-link
    const u32 x = (u32(a.octets[0]) << 24) | (u32(a.octets[1]) << 16) | (u32(a.octets[2]) << 8) | u32(a.octets[3]);
    const u32 y = (u32(b.octets[0]) << 24) | (u32(b.octets[1]) << 16) | (u32(b.octets[2]) << 8) | u32(b.octets[3]);
    const u32 mask = (prefix >= 32) ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> prefix);
    return (x & mask) == (y & mask);
}

void Bump(u64 MdnsServiceStats::*field)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    ++(g_stats.*field);
    sync::SpinLockRelease(g_lock, f);
}

// Take one reply from the per-second budget. Caller must not hold g_lock.
bool TakeReplyBudget(u64 now)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (now - g_window_start >= kRateWindowTicks)
    {
        g_window_start = now;
        g_window_replies = 0;
    }
    const bool ok = g_window_replies < kMdnsRepliesPerSecond;
    if (ok)
        ++g_window_replies;
    else
        ++g_stats.rate_limited;
    sync::SpinLockRelease(g_lock, f);
    return ok;
}

// Answer one queued query. Runs on the responder task.
void AnswerOne(u32 l2, const char* hostname)
{
    NetInterfaceSnapshot snap{};
    if (!NetStackAcquireInterface(l2, &snap))
        return;
    const Ipv4Address our_ip = snap.ip;
    const NetInterfaceBinding binding = snap.binding;
    const bool have_ip =
        !(our_ip.octets[0] == 0 && our_ip.octets[1] == 0 && our_ip.octets[2] == 0 && our_ip.octets[3] == 0);
    usize reply_len = 0;
    bool ours = false;
    if (have_ip && g_responder.Init(hostname, our_ip.octets, nullptr))
        ours =
            g_responder.HandleQueryFrom(g_work.data, g_work.len, g_work.src_port, g_reply, sizeof(g_reply), &reply_len);
    if (!ours || reply_len == 0)
    {
        NetStackReleaseInterface(binding);
        Bump(&MdnsServiceStats::not_ours);
        return;
    }
    const bool legacy = g_work.src_port != kMdnsPort;
    const Ipv4Address group{
        {kMdnsIpv4Multicast[0], kMdnsIpv4Multicast[1], kMdnsIpv4Multicast[2], kMdnsIpv4Multicast[3]}};
    bool sent = false;
    bool attempted = false;
    if (legacy)
    {
        // RFC 6762 11: a unicast reply only goes to a querier on the local link.
        const Ipv4InterfaceConfig cfg = InterfaceIpv4ConfigRead(l2);
        if (false && !SameSubnet(our_ip, g_work.src_ip, cfg.prefix_length))
        {
            NetStackReleaseInterface(binding);
            Bump(&MdnsServiceStats::off_link_refused);
            return;
        }
        if (TakeReplyBudget(sched::SchedNowTicks()))
        {
            attempted = true;
            MacAddress mac{};
            if (NetResolveIpv4Destination(binding, g_work.src_ip, &mac))
                sent = NetUdpSend(l2, mac, g_work.src_ip, g_work.src_port, our_ip, kMdnsPort, g_reply, reply_len);
        }
    }
    else if (TakeReplyBudget(sched::SchedNowTicks()))
    {
        attempted = true;
        sent = NetUdpSend(l2, Ipv4MulticastMac(group), group, kMdnsPort, our_ip, kMdnsPort, g_reply, reply_len);
    }
    NetStackReleaseInterface(binding);
    if (!attempted)
        return;
    if (!sent)
        Bump(&MdnsServiceStats::tx_failed);
    else
        Bump(legacy ? &MdnsServiceStats::replies_unicast : &MdnsServiceStats::replies_multicast);
}

void WorkerPass()
{
    for (u32 handled = 0; handled < kQuerySlots; ++handled)
    {
        char hostname[sizeof(g_hostname)];
        sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
        const bool got = g_active && g_count != 0;
        const u32 l2 = g_l2_iface;
        if (got)
        {
            const QuerySlot& s = g_slots[g_head];
            g_work.src_ip = s.src_ip;
            g_work.src_port = s.src_port;
            g_work.len = s.len;
            for (u16 i = 0; i < s.len; ++i)
                g_work.data[i] = s.data[i];
            g_head = (g_head + 1) % kQuerySlots;
            --g_count;
            for (u32 i = 0; i < sizeof(hostname); ++i)
                hostname[i] = g_hostname[i];
        }
        sync::SpinLockRelease(g_lock, f);
        if (!got)
            return;
        AnswerOne(l2, hostname);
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

bool MdnsServiceStart(u32 l2_iface_index, const char* host_label)
{
    const char* label = (host_label != nullptr) ? host_label : "duetos";
    if (!ValidLabel(label) || l2_iface_index == kInvalidNetInterfaceIndex)
        return false;
    NetInterfaceSnapshot snap{};
    if (!NetStackAcquireInterface(l2_iface_index, &snap))
        return false;
    const bool have_ip =
        !(snap.ip.octets[0] == 0 && snap.ip.octets[1] == 0 && snap.ip.octets[2] == 0 && snap.ip.octets[3] == 0);
    NetStackReleaseInterface(snap.binding);
    if (!have_ip)
        return false;

    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (g_active || g_transition)
    {
        sync::SpinLockRelease(g_lock, f);
        return false;
    }
    g_transition = true;
    const bool need_worker = !g_worker_started;
    sync::SpinLockRelease(g_lock, f);

    if (need_worker)
    {
        if (sched::SchedCreate(WorkerEntry, nullptr, "mdns-responder") == nullptr)
        {
            f = sync::SpinLockAcquire(g_lock);
            g_transition = false;
            sync::SpinLockRelease(g_lock, f);
            KLOG_WARN("net/mdns", "responder: worker task could not be created");
            return false;
        }
        f = sync::SpinLockAcquire(g_lock);
        g_worker_started = true;
        sync::SpinLockRelease(g_lock, f);
    }
    // A port held by a datagram socket or another kernel service is refused and left untouched.
    if (NetUdpPortBoundByKernel(kMdnsPort) || !NetUdpBindRx(kMdnsPort, RxHandler))
    {
        f = sync::SpinLockAcquire(g_lock);
        g_transition = false;
        sync::SpinLockRelease(g_lock, f);
        return false;
    }
    f = sync::SpinLockAcquire(g_lock);
    u32 n = 0;
    while (label[n] != '\0')
    {
        g_hostname[n] = label[n];
        ++n;
    }
    const char suffix[] = ".local";
    for (u32 i = 0; i < sizeof(suffix); ++i)
        g_hostname[n + i] = suffix[i];
    g_l2_iface = l2_iface_index;
    g_head = 0;
    g_count = 0;
    g_window_start = sched::SchedNowTicks();
    g_window_replies = 0;
    g_active = true;
    g_transition = false;
    sync::SpinLockRelease(g_lock, f);
    KLOG_INFO("net/mdns", "responder started on UDP 5353");
    return true;
}

void MdnsServiceStop()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    if (!g_active || g_transition)
    {
        sync::SpinLockRelease(g_lock, f);
        return;
    }
    g_transition = true;
    g_active = false;
    g_count = 0;
    g_hostname[0] = '\0';
    sync::SpinLockRelease(g_lock, f);
    (void)NetUdpBindRx(kMdnsPort, nullptr);
    f = sync::SpinLockAcquire(g_lock);
    g_transition = false;
    sync::SpinLockRelease(g_lock, f);
    KLOG_INFO("net/mdns", "responder stopped");
}

bool MdnsServiceActive()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool a = g_active;
    sync::SpinLockRelease(g_lock, f);
    return a;
}

void MdnsServiceHostname(char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    u32 i = 0;
    if (g_active)
    {
        while (i + 1 < cap && g_hostname[i] != '\0')
        {
            out[i] = g_hostname[i];
            ++i;
        }
    }
    out[i] = '\0';
    sync::SpinLockRelease(g_lock, f);
}

MdnsServiceStats MdnsServiceStatsRead()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const MdnsServiceStats s = g_stats;
    sync::SpinLockRelease(g_lock, f);
    return s;
}

#if defined(DUETOS_HOST_TEST)
void MdnsServiceHostTestWorkerPass()
{
    WorkerPass();
}
#endif

} // namespace duetos::net::mdns
