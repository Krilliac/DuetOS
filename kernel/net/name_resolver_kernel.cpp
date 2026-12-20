#include "net/name_resolver.h"

#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "net/tls_socket.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

/*
 * Kernel binding of the system name-resolution policy: policy storage, counters, the TLS-backed
 * DoH transport and the stack route hook.
 *
 * Locking: g_lock guards the policy, the counters and the DoH in-flight owner. It is never held
 * across I/O: the hook copies the policy out, runs the exchange unlocked and merges its counters.
 */

namespace duetos::net::resolver
{

namespace
{

constinit sync::SpinLock g_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit ResolverPolicy g_policy = {};
constinit ResolverCounters g_counters = {};
constinit bool g_hook_installed = false;

// One DoH exchange at a time. The TLS handshake behind it can itself ask for a name (an OCSP or
// CRL host during certificate revocation checking): that nested lookup, on the same task, must not
// start a second DoH exchange (unbounded recursion) and must not fall to plaintext either.
constinit bool g_doh_busy = false;
constinit u64 g_doh_owner_task = 0;
constexpr u64 kDohWaitTicks = 500; // a concurrent caller waits this long (5 s at 100 Hz) for its turn

// Heap block of one DoH connection. `transport.ctx` points back at the block, so close needs no
// container arithmetic. Never built by value: TlsSocketState is far larger than a kernel stack.
struct DohConn
{
    http::HttpTransport transport;
    i32 sock;
    tls::TlsSocketState tls;
};

i64 DohRead(void* ctx, u8* buf, u32 len)
{
    auto* conn = static_cast<DohConn*>(ctx);
    return tls::TlsSocketRecv(&conn->tls, buf, len);
}

i64 DohWrite(void* ctx, const u8* buf, u32 len)
{
    auto* conn = static_cast<DohConn*>(ctx);
    return tls::TlsSocketSend(&conn->tls, buf, len);
}

http::HttpTransport* KDohOpen(void*, const ResolverPolicy& p)
{
    auto* conn = static_cast<DohConn*>(mm::KMalloc(sizeof(DohConn)));
    if (conn == nullptr)
        return nullptr;
    crypto::VolatileZero(conn, sizeof(DohConn));
    // Same packing TlsSocketConnect's other caller uses: first octet in the low byte.
    const u32 ip_be = static_cast<u32>(p.doh_server_ipv4[0]) | (static_cast<u32>(p.doh_server_ipv4[1]) << 8) |
                      (static_cast<u32>(p.doh_server_ipv4[2]) << 16) | (static_cast<u32>(p.doh_server_ipv4[3]) << 24);
    // Fails closed when no certificate verifier is installed, the chain does not verify for
    // `doh_host`, or the server is unreachable.
    conn->sock = tls::TlsSocketConnect(&conn->tls, p.doh_host, ip_be, p.doh_port);
    if (conn->sock < 0)
    {
        KLOG_WARN("net/resolver", "DoH: TLS connect failed");
        crypto::VolatileZero(conn, sizeof(DohConn));
        mm::KFree(conn);
        return nullptr;
    }
    conn->transport.read = DohRead;
    conn->transport.write = DohWrite;
    conn->transport.ctx = conn;
    return &conn->transport;
}

void KDohClose(void*, http::HttpTransport* transport)
{
    if (transport == nullptr || transport->ctx == nullptr)
        return;
    auto* conn = static_cast<DohConn*>(transport->ctx);
    tls::TlsSocketClose(&conn->tls);
    if (conn->sock >= 0)
        SocketRelease(static_cast<u32>(conn->sock));
    crypto::VolatileZero(conn, sizeof(DohConn));
    mm::KFree(conn);
}

constexpr DohBackend kKernelDoh = {KDohOpen, KDohClose, nullptr};

void MergeCounters(const ResolverCounters& d)
{
    const sync::SpinLockGuard guard(g_lock);
    g_counters.literal += d.literal;
    g_counters.mdns += d.mdns;
    g_counters.udp += d.udp;
    g_counters.doh_ok += d.doh_ok;
    g_counters.doh_negative += d.doh_negative;
    g_counters.doh_failed += d.doh_failed;
    g_counters.doh_fallback += d.doh_fallback;
    g_counters.refused += d.refused;
}

// Take the single DoH slot. False for a nested lookup on the owning task, or when another task
// still holds the slot after kDohWaitTicks.
bool DohEnter()
{
    const u64 self = sched::CurrentTaskId();
    for (u64 waited = 0;; ++waited)
    {
        {
            const sync::SpinLockGuard guard(g_lock);
            if (!g_doh_busy)
            {
                g_doh_busy = true;
                g_doh_owner_task = self;
                return true;
            }
            if (g_doh_owner_task == self)
                return false;
        }
        if (waited >= kDohWaitTicks)
            return false;
        sched::SchedSleepTicks(1);
    }
}

void DohLeave()
{
    const sync::SpinLockGuard guard(g_lock);
    g_doh_busy = false;
    g_doh_owner_task = 0;
}

DnsRoute RouteHook(const char* name, u64 /*owner*/)
{
    const ResolverPolicy policy = PolicySnapshot();
    ResolverCounters delta{};
    u8 literal[4] = {};
    DnsRoute route{};
    if (RouteForName(policy, name, literal) == ResolveRoute::Doh)
    {
        if (!DohEnter())
        {
            // Nested or starved: the name stays off plaintext unless the admin allowed fallback.
            ++delta.doh_failed;
            if (policy.doh_fallback_udp)
            {
                ++delta.doh_fallback;
                ++delta.udp;
                route.kind = DnsRouteKind::Udp;
            }
            else
            {
                ++delta.refused;
                route.kind = DnsRouteKind::Refused;
            }
        }
        else
        {
            route = Decide(policy, name, &kKernelDoh, &delta);
            DohLeave();
        }
    }
    else
    {
        route = Decide(policy, name, nullptr, &delta);
    }
    MergeCounters(delta);
    if (route.kind == DnsRouteKind::Refused)
        KLOG_WARN("net/resolver", "lookup refused by policy (DoH strict)"); // status only, never the name
    return route;
}

} // namespace

void ResolverInit()
{
    {
        const sync::SpinLockGuard guard(g_lock);
        if (g_hook_installed)
            return;
        g_hook_installed = true;
    }
    NetDnsSetRouteHook(&RouteHook);
    KLOG_INFO("net/resolver", "system resolver online (mDNS for .local; DoH off)");
}

ResolverPolicy PolicySnapshot()
{
    const sync::SpinLockGuard guard(g_lock);
    return g_policy;
}

void PolicySetMdns(bool enabled)
{
    const sync::SpinLockGuard guard(g_lock);
    g_policy.mdns_enabled = enabled;
}

bool PolicySetDoh(const u8 server[4], u16 port, const char* host, bool fallback_udp)
{
    if (server == nullptr || host == nullptr)
        return false;
    ResolverPolicy next = PolicySnapshot();
    for (u32 i = 0; i < 4; ++i)
        next.doh_server_ipv4[i] = server[i];
    next.doh_port = port;
    u32 n = 0;
    while (host[n] != '\0' && n < kResolverHostCap - 1)
    {
        next.doh_host[n] = host[n];
        ++n;
    }
    if (host[n] != '\0')
        return false; // too long: never truncate a certificate name
    next.doh_host[n] = '\0';
    next.doh_fallback_udp = fallback_udp;
    next.doh_enabled = true;
    if (!DohPolicyUsable(next))
        return false;
    const sync::SpinLockGuard guard(g_lock);
    const bool mdns = g_policy.mdns_enabled; // not ours to change; keep a concurrent update
    g_policy = next;
    g_policy.mdns_enabled = mdns;
    return true;
}

void PolicyClearDoh()
{
    const sync::SpinLockGuard guard(g_lock);
    g_policy.doh_enabled = false;
    g_policy.doh_fallback_udp = false;
    for (u32 i = 0; i < 4; ++i)
        g_policy.doh_server_ipv4[i] = 0;
    g_policy.doh_port = 443;
    for (u32 i = 0; i < kResolverHostCap; ++i)
        g_policy.doh_host[i] = '\0';
}

ResolverCounters CountersRead()
{
    const sync::SpinLockGuard guard(g_lock);
    return g_counters;
}

} // namespace duetos::net::resolver
