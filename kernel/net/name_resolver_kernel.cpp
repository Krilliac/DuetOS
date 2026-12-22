#include "net/name_resolver.h"

#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/doq.h"
#include "net/socket.h"
#include "net/tls_socket.h"
#include "net/x509_verify.h"
#include "security/auth.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/random.h"

/*
 * Kernel binding of the system name-resolution policy: policy storage, counters, the TLS-backed
 * DoH transport, the QUIC/TLS-1.3-backed DoQ transport (RFC 9250, zero listening sockets), and
 * the stack route hook.
 *
 * Locking: g_lock guards the policy, the counters and the encrypted-lookup in-flight owner. It is
 * never held across I/O: the hook copies the policy out, runs the exchange unlocked and merges its
 * counters.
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

// One encrypted exchange (DoH or DoQ) at a time. The TLS handshake behind it can itself ask for a
// name (e.g., an OCSP/CRL host during revocation checking): that nested lookup on the same task
// must not start a second encrypted exchange (unbounded recursion) and must not fall to plaintext.
constinit bool g_encrypted_busy = false;
constinit u64 g_encrypted_owner_task = 0;
constexpr u64 kEncryptedWaitTicks = 500; // a concurrent caller waits this long (5 s at 100 Hz) for its turn
constexpr u64 kDoqRecvWaitTicks = 100;   // 1 s per UDP poll wait (bounded across retries)

#if defined(DUETOS_HOST_TEST)
tls::Tls13CertVerifyFn g_host_doq_verify = nullptr;
void* g_host_doq_verify_ctx = nullptr;
#endif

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

struct DoqUdpCtx
{
    u32 sock;
    Ipv4Address peer_ip;
    u16 peer_port;
};

i64 KDoqUdpSend(void* ctx, const u8* data, u32 len)
{
    auto* u = static_cast<DoqUdpCtx*>(ctx);
    return SocketSendDgram(u->sock, u->peer_ip, u->peer_port, data, len);
}

i64 KDoqUdpRecv(void* ctx, u8* buf, u32 cap)
{
    auto* u = static_cast<DoqUdpCtx*>(ctx);
    for (u64 waited = 0; waited < kDoqRecvWaitTicks; ++waited)
    {
        u32 dlen = 0;
        Ipv4Address src_ip{};
        u16 src_port = 0;
        const i64 n =
            SocketRecvDgramEx(u->sock, buf, cap, &dlen, &src_ip, &src_port, nullptr, nullptr, /*nonblocking=*/true);
        if (n == -11) // -EAGAIN
        {
            sched::SchedSleepTicks(1);
            continue;
        }
        if (n < 0)
            return -1;
        if (n == 0)
            continue; // ignore empty UDP datagrams instead of misclassifying as timeout
        if (dlen > cap || static_cast<u32>(n) != dlen)
            return -1; // fail closed on truncated datagram
        // Connected UDP sockets already filter by peer; re-check source 4-tuple defensively.
        if (src_port != u->peer_port || src_ip.octets[0] != u->peer_ip.octets[0] ||
            src_ip.octets[1] != u->peer_ip.octets[1] || src_ip.octets[2] != u->peer_ip.octets[2] ||
            src_ip.octets[3] != u->peer_ip.octets[3])
            continue;
        return n;
    }
    return 0; // bounded timeout -> lets DoqResolve retry or fail closed
}

bool KDoqVerifyCert(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                    u32 chain_count, const char* hostname, void*)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_doq_verify != nullptr)
        return g_host_doq_verify(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname,
                                 g_host_doq_verify_ctx);
#endif
    const u64 now = duetos::time::RealtimeUnixFloored();
    return x509::Verify(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, now);
}

doq::DoqStatus KDoqResolve(void*, const ResolverPolicy& p, const char* name, doh::DohDnsResponse* out)
{
    if (!core::RandomIsSeeded())
    {
        KLOG_WARN("net/resolver", "DoQ: CSPRNG not seeded (failing closed)");
        return doq::DoqStatus::TransportError;
    }
    auto* session = static_cast<doq::DoqSession*>(mm::KMalloc(sizeof(doq::DoqSession)));
    if (session == nullptr)
        return doq::DoqStatus::TransportError;
    crypto::VolatileZero(session, sizeof(doq::DoqSession));

    // Ephemeral outbound UDP socket only (zero listening sockets).
    const i32 sock = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    if (sock < 0)
    {
        mm::KFree(session);
        return doq::DoqStatus::TransportError;
    }
    const Ipv4Address peer_ip{{p.doq_server_ipv4[0], p.doq_server_ipv4[1], p.doq_server_ipv4[2], p.doq_server_ipv4[3]}};
    if (!SocketConnect(static_cast<u32>(sock), peer_ip, p.doq_port))
    {
        SocketRelease(static_cast<u32>(sock));
        mm::KFree(session);
        return doq::DoqStatus::TransportError;
    }

    DoqUdpCtx udp_ctx{static_cast<u32>(sock), peer_ip, p.doq_port};
    const doq::DoqDatagramTransport transport{KDoqUdpSend, KDoqUdpRecv, &udp_ctx};

    doq::DoqConfig cfg{};
    cfg.sni_host = p.doq_host;
    cfg.cert_verify = KDoqVerifyCert;
    cfg.cert_verify_ctx = nullptr;
    crypto::ScopeWipe wipe_entropy{&cfg.entropy, sizeof(cfg.entropy)};
    core::RandomFillBytes(cfg.entropy.client_random, sizeof(cfg.entropy.client_random));
    core::RandomFillBytes(cfg.entropy.x25519_private, sizeof(cfg.entropy.x25519_private));
    core::RandomFillBytes(cfg.entropy.initial_dcid, sizeof(cfg.entropy.initial_dcid));
    core::RandomFillBytes(cfg.entropy.client_scid, sizeof(cfg.entropy.client_scid));

    const doq::DoqStatus st = doq::DoqResolve(session, cfg, name, doh::DohRecordType::A, &transport, out);
    if (st != doq::DoqStatus::Ok)
        KLOG_WARN("net/resolver", "DoQ: exchange failed");

    SocketRelease(static_cast<u32>(sock));
    doq::DoqSessionWipe(session);
    mm::KFree(session);
    return st;
}

constexpr DoqBackend kKernelDoq = {KDoqResolve, nullptr};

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
    g_counters.doq_ok += d.doq_ok;
    g_counters.doq_negative += d.doq_negative;
    g_counters.doq_failed += d.doq_failed;
    g_counters.doq_fallback += d.doq_fallback;
    g_counters.refused += d.refused;
}

enum class EncryptedEnterResult : u8
{
    Acquired = 0,
    Nested,
    TimedOut,
};

// Take the single encrypted-resolver slot. Distinguishes a nested lookup on the owning task
// (which must never fall back to plaintext UDP/53) from timeout starvation by another task.
EncryptedEnterResult EncryptedEnter()
{
    const u64 self = sched::CurrentTaskId();
    for (u64 waited = 0;; ++waited)
    {
        {
            const sync::SpinLockGuard guard(g_lock);
            if (!g_encrypted_busy)
            {
                g_encrypted_busy = true;
                g_encrypted_owner_task = self;
                return EncryptedEnterResult::Acquired;
            }
            if (g_encrypted_owner_task == self)
                return EncryptedEnterResult::Nested;
        }
        if (waited >= kEncryptedWaitTicks)
            return EncryptedEnterResult::TimedOut;
        sched::SchedSleepTicks(1);
    }
}

void EncryptedLeave()
{
    const sync::SpinLockGuard guard(g_lock);
    g_encrypted_busy = false;
    g_encrypted_owner_task = 0;
}

constinit u64 g_session_seen = 0; // auth session generation the DNS cache was filled under

// The names in the cache say what the last user looked up: a new login session starts with an empty one. Checked on
// every lookup and listing, because the single auth session-change hook belongs to security/grace.cpp.
void FlushOnSessionChange()
{
    const u64 generation = core::AuthCurrentSession().generation;
    if (__atomic_load_n(&g_session_seen, __ATOMIC_ACQUIRE) == generation)
        return;
    // Emptied before it counts as seen: a second caller meanwhile must not find the old names either.
    NetDnsCacheFlush();
    __atomic_store_n(&g_session_seen, generation, __ATOMIC_RELEASE);
}

DnsRoute RouteHook(const char* name, u64 /*owner*/)
{
    FlushOnSessionChange();
    const ResolverPolicy policy = PolicySnapshot();
    ResolverCounters delta{};
    u8 literal[4] = {};
    DnsRoute route{};
    const ResolveRoute planned = RouteForName(policy, name, literal);
    if (planned == ResolveRoute::Doq || planned == ResolveRoute::Doh)
    {
        const EncryptedEnterResult enter = EncryptedEnter();
        if (enter != EncryptedEnterResult::Acquired)
        {
            // Nested lookups on the owning task never leak to plaintext UDP/53 even when
            // fallback is enabled; only timeout starvation honors the admin fallback flag.
            const bool allow_fallback =
                (enter == EncryptedEnterResult::TimedOut) &&
                ((planned == ResolveRoute::Doq) ? policy.doq_fallback_udp : policy.doh_fallback_udp);
            if (planned == ResolveRoute::Doq)
                ++delta.doq_failed;
            else
                ++delta.doh_failed;
            if (allow_fallback)
            {
                if (planned == ResolveRoute::Doq)
                    ++delta.doq_fallback;
                else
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
            route = Decide(policy, name, &kKernelDoh, &kKernelDoq, &delta);
            EncryptedLeave();
        }
    }
    else
    {
        route = Decide(policy, name, nullptr, nullptr, &delta);
    }
    MergeCounters(delta);
    if (route.kind == DnsRouteKind::Refused)
    {
        // Status only, never the queried name.
        KLOG_WARN("net/resolver", planned == ResolveRoute::Doq ? "lookup refused by policy (DoQ strict)"
                                                               : "lookup refused by policy (DoH strict)");
    }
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
    KLOG_INFO("net/resolver", "system resolver online (mDNS for .local; DoH/DoQ off)");
}

ResolverPolicy PolicySnapshot()
{
    const sync::SpinLockGuard guard(g_lock);
    return g_policy;
}

// Every policy change also empties the DNS cache: what plain DNS answered must not outlive the switch to an encrypted
// resolver, and the other way round.
void PolicySetMdns(bool enabled)
{
    {
        const sync::SpinLockGuard guard(g_lock);
        g_policy.mdns_enabled = enabled;
    }
    NetDnsCacheFlush();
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
    {
        const sync::SpinLockGuard guard(g_lock);
        // Preserve concurrent updates to mDNS and DoQ fields; only update DoH fields.
        for (u32 i = 0; i < 4; ++i)
            g_policy.doh_server_ipv4[i] = next.doh_server_ipv4[i];
        g_policy.doh_port = next.doh_port;
        for (u32 i = 0; i < kResolverHostCap; ++i)
            g_policy.doh_host[i] = next.doh_host[i];
        g_policy.doh_fallback_udp = next.doh_fallback_udp;
        g_policy.doh_enabled = true;
    }
    NetDnsCacheFlush();
    return true;
}

void PolicyClearDoh()
{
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
    NetDnsCacheFlush();
}

bool PolicySetDoq(const u8 server[4], u16 port, const char* host, bool fallback_udp)
{
    if (server == nullptr || host == nullptr)
        return false;
    ResolverPolicy next = PolicySnapshot();
    for (u32 i = 0; i < 4; ++i)
        next.doq_server_ipv4[i] = server[i];
    next.doq_port = port;
    u32 n = 0;
    while (host[n] != '\0' && n < kResolverHostCap - 1)
    {
        next.doq_host[n] = host[n];
        ++n;
    }
    if (host[n] != '\0')
        return false; // too long: never truncate a certificate name
    next.doq_host[n] = '\0';
    next.doq_fallback_udp = fallback_udp;
    next.doq_enabled = true;
    if (!DoqPolicyUsable(next))
        return false;
    {
        const sync::SpinLockGuard guard(g_lock);
        // Preserve concurrent updates to mDNS and DoH fields; only update DoQ fields.
        for (u32 i = 0; i < 4; ++i)
            g_policy.doq_server_ipv4[i] = next.doq_server_ipv4[i];
        g_policy.doq_port = next.doq_port;
        for (u32 i = 0; i < kResolverHostCap; ++i)
            g_policy.doq_host[i] = next.doq_host[i];
        g_policy.doq_fallback_udp = next.doq_fallback_udp;
        g_policy.doq_enabled = true;
    }
    NetDnsCacheFlush();
    return true;
}

void PolicyClearDoq()
{
    {
        const sync::SpinLockGuard guard(g_lock);
        g_policy.doq_enabled = false;
        g_policy.doq_fallback_udp = false;
        for (u32 i = 0; i < 4; ++i)
            g_policy.doq_server_ipv4[i] = 0;
        g_policy.doq_port = kResolverDefaultDoqPort;
        for (u32 i = 0; i < kResolverHostCap; ++i)
            g_policy.doq_host[i] = '\0';
    }
    NetDnsCacheFlush();
}

ResolverCounters CountersRead()
{
    const sync::SpinLockGuard guard(g_lock);
    return g_counters;
}

bool CacheRead(u32 index, DnsCacheView* out, u32* out_slots)
{
    FlushOnSessionChange();
    return NetDnsCacheRead(index, out, out_slots);
}

#if defined(DUETOS_HOST_TEST)
void SetDoqHostTestVerifier(tls::Tls13CertVerifyFn fn, void* ctx)
{
    g_host_doq_verify = fn;
    g_host_doq_verify_ctx = ctx;
}
#endif

} // namespace duetos::net::resolver
