/*
 * DuetOS - kernel wiring for TLS revocation checking: the wall clock and a
 * plain-HTTP fetcher (DNS + TCP + net::http) for online OCSP / CRL, plus
 * TlsRevocationInstallDefault().
 *
 * Kept out of tls_revocation.cpp so the policy TU stays host-testable
 * without the network stack. Only "http://" URLs are fetched and redirects
 * are never followed, so a revocation fetch can never trigger a TLS
 * handshake (and with it another revocation check).
 *
 * Threading: runs on the handshake thread; blocks for at most ~4.5 s of DNS
 * polling plus the TCP connect and an overall kFetchDeadlineTicks read
 * deadline. All buffers are heap/stack-local to one call.
 */

#include "net/tls_revocation.h"

#include "log/klog.h"
#include "mm/kheap.h"
#include "net/dns_retry.h"
#include "net/http.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/stream_poll.h"
#include "net/tls_socket.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"

namespace duetos::net::tls
{

namespace
{

constexpr u64 kRecvIdleTicks = 500;       // 5 s without a byte
constexpr u64 kFetchDeadlineTicks = 1000; // 10 s for the whole response

// Freshness checks run against the RTC but never before the release floor
// (time/realtime_floor.h): a rolled-back clock must not make a stale OCSP /
// CRL answer look current.
u64 RevocationNowUnix()
{
    return time::RealtimeUnixFloored();
}

bool ParseDottedQuad(const char* s, Ipv4Address* out)
{
    u32 octet = 0;
    u32 digits = 0;
    u32 idx = 0;
    for (u32 i = 0;; ++i)
    {
        const char c = s[i];
        if (c >= '0' && c <= '9')
        {
            if (digits >= 3)
                return false;
            octet = octet * 10u + static_cast<u32>(c - '0');
            ++digits;
            if (octet > 255)
                return false;
            continue;
        }
        if ((c == '.' || c == '\0') && digits > 0 && idx < 4)
        {
            out->octets[idx++] = static_cast<u8>(octet);
            octet = 0;
            digits = 0;
            if (c == '\0')
                return idx == 4;
            continue;
        }
        return false;
    }
}

bool ResolveIpv4(const char* host, Ipv4Address* out)
{
    if (ParseDottedQuad(host, out))
        return true;
    DnsQueryReceipt receipt = kInvalidDnsQueryReceipt;
    const DnsQueryHold hold(receipt); // given back on every way out
    // Every attempt asks the resolver of that moment: the interface may have
    // come back on another network since the last one.
    const auto ask = [&]
    {
        u32 iface = kInvalidNetInterfaceIndex;
        Ipv4InterfaceConfig cfg{};
        return ActiveIpv4ConfigRead(&iface, &cfg, Ipv4ConfigRequirement::Dns) &&
               NetDnsQueryA(iface, cfg.dns, host, &receipt);
    };
    if (!ask())
        return false;
    // A lookup can be pushed out or fail for a moment without the name being
    // wrong; without a re-send the check would soft-fail.
    DnsRetryState retry{};
    for (;;)
    {
        if (TlsSocketInterrupted())
            return false;
        // Wakes as soon as the lookup is decided, at the latest after one tick.
        const DnsResult r = NetDnsResultWait(receipt, 1);
        if (r.resolved)
        {
            *out = r.ip;
            return true;
        }
        if (r.no_such_name)
            return false; // the resolver answered: asking again cannot help
        if (r.superseded)
            sched::SchedSleepTicks(1); // a decided lookup returns at once, but the retry policy counts ticks
        const DnsRetryStep step = DnsRetryTick(kDnsRetryRevocation, retry, r.superseded);
        if (step == DnsRetryStep::GiveUp)
            return false;
        if (step == DnsRetryStep::Resend && !ask())
            return false;
    }
}

struct SockCtx
{
    u32 idx;
    u64 deadline;
};

i64 SockRead(void* ctx, u8* buf, u32 len)
{
    SockCtx* sc = static_cast<SockCtx*>(ctx);
    // Overall deadline: a trickling responder cannot stall the handshake.
    return StreamRecvPolled([&] { return SocketRecvStream(sc->idx, buf, len); },
                            [&] { return time::TickCount() > sc->deadline || TlsSocketInterrupted(); }, kRecvIdleTicks);
}

i64 SockWrite(void* ctx, const u8* buf, u32 len)
{
    SockCtx* sc = static_cast<SockCtx*>(ctx);
    u32 sent = 0;
    while (sent < len)
    {
        const i64 n = SocketSendStream(sc->idx, buf + sent, len - sent);
        if (n <= 0)
            return -1;
        sent += static_cast<u32>(n);
    }
    return static_cast<i64>(len);
}

// RevocationFetchFn over the kernel stack. http:// only, no redirects.
bool KernelHttpFetch(const char* url, const u8* post_body, u32 post_len, const char* content_type, u8* resp,
                     u32 resp_cap, u32* resp_len, void*)
{
    if (url == nullptr || resp == nullptr || resp_len == nullptr || resp_cap == 0)
        return false;
    *resp_len = 0;

    http::HttpRequestSpec* spec = static_cast<http::HttpRequestSpec*>(mm::KMalloc(sizeof(http::HttpRequestSpec)));
    if (spec == nullptr)
        return false;
    *spec = http::HttpRequestSpec{};
    struct FreeSpec
    {
        http::HttpRequestSpec* p;
        ~FreeSpec() { mm::KFree(p); }
    } free_spec{spec};

    u32 url_len = 0;
    while (url[url_len] != '\0')
    {
        if (url_len + 1 >= http::kMaxUrlLen)
            return false;
        spec->url[url_len] = url[url_len];
        ++url_len;
    }
    spec->url[url_len] = '\0';

    bool https = false;
    u16 port = 80;
    if (!http::ParseUrl(spec->url, &https, spec->host, http::kMaxHostLen, &port, spec->path, http::kMaxPathLen) ||
        https)
        return false; // never TLS: that would recurse into revocation checking

    Ipv4Address ip{};
    if (!ResolveIpv4(spec->host, &ip))
    {
        KLOG_WARN_S("net/tls-rev", "revocation fetch: DNS failed", "host", spec->host);
        return false;
    }

    const i32 sock = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    if (sock < 0)
        return false;
    struct ReleaseSock
    {
        u32 idx;
        ~ReleaseSock() { SocketRelease(idx); }
    } release_sock{static_cast<u32>(sock)};
    // Small request/response flights: Nagle would park each tail behind the peer's delayed ACK (RFC 9293 3.7.4).
    SocketSetTcpNodelay(static_cast<u32>(sock), true);
    if (!SocketConnect(static_cast<u32>(sock), ip, port))
    {
        KLOG_WARN_S("net/tls-rev", "revocation fetch: connect failed", "host", spec->host);
        return false;
    }
    SocketSetRecvTimeout(static_cast<u32>(sock), kStreamRecvPollTicks);

    SockCtx sc{static_cast<u32>(sock), time::TickCount() + kFetchDeadlineTicks};
    http::HttpTransport transport{SockRead, SockWrite, &sc};

    spec->method = post_body != nullptr ? http::HttpMethod::Post : http::HttpMethod::Get;
    spec->body = post_body;
    spec->body_len = post_body != nullptr ? post_len : 0;
    spec->content_type = post_body != nullptr ? content_type : nullptr;
    spec->accept = "application/ocsp-response, application/pkix-crl, */*";
    spec->keep_alive = false;
    spec->max_redirects = 0;
    spec->on_connect = nullptr;
    spec->body_buf = resp;
    spec->body_cap = resp_cap;
    spec->body_sink = nullptr; // over-cap body -> BodyOverflow -> fail

    http::HttpResult* result = static_cast<http::HttpResult*>(mm::KMalloc(sizeof(http::HttpResult)));
    if (result == nullptr)
        return false;
    http::HttpResultReset(result);
    struct FreeResult
    {
        http::HttpResult* p;
        ~FreeResult() { mm::KFree(p); }
    } free_result{result};

    const bool ok = http::HttpRequest(*spec, &transport, result);
    if (!ok || result->error != http::HttpError::None || result->status_code != 200 || result->body_truncated ||
        !result->body_framing_complete || result->body_len == 0 || result->body_len > resp_cap)
    {
        KLOG_WARN_S("net/tls-rev", "revocation fetch: HTTP request failed", "host", spec->host);
        return false;
    }
    *resp_len = result->body_len;
    return true;
}

} // namespace

void TlsRevocationInstallDefault()
{
    // Idempotent: re-installing the same config + checker is harmless, and
    // both setters take their own locks, so no unsynchronised "installed"
    // flag is needed.
    TlsRevocationConfig cfg = TlsRevocationDefaultConfig();
    cfg.now_unix = RevocationNowUnix;
    cfg.fetch = KernelHttpFetch;
    cfg.fetch_ctx = nullptr;
    TlsRevocationConfigure(cfg);
    if (TlsSocketSetRevocationChecker(TlsRevocationGetChecker()))
    {
        KLOG_INFO("net/tls-rev", "revocation checking installed (OCSP staple + online OCSP/CRL, soft-fail)");
    }
}

} // namespace duetos::net::tls
