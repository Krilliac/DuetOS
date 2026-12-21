#include "net/name_resolver.h"

#include "net/doh.h"
#include "net/doq.h"
#include "net/mdns.h"

namespace duetos::net::resolver
{

namespace
{

u32 BoundedLen(const char* s, u32 cap)
{
    u32 n = 0;
    while (n < cap && s[n] != '\0')
        ++n;
    return n;
}

void Count(ResolverCounters* c, u64 ResolverCounters::*field)
{
    if (c != nullptr)
        ++(c->*field);
}

enum class EncryptedOutcome : u8
{
    Answered,
    Negative,
    Failed,
};

EncryptedOutcome ResolveViaDoh(const ResolverPolicy& policy, const char* name, const DohBackend* backend,
                               u8 out_ipv4[4])
{
    if (backend == nullptr || backend->open == nullptr || backend->close == nullptr || !DohPolicyUsable(policy))
        return EncryptedOutcome::Failed;
    http::HttpTransport* transport = backend->open(backend->ctx, policy);
    if (transport == nullptr)
        return EncryptedOutcome::Failed;
    doh::DohRequestConfig cfg{};
    cfg.host = policy.doh_host;
    cfg.path = policy.doh_path;
    cfg.method = doh::DohMethod::Post;
    doh::DohDnsResponse rsp{};
    const doh::DohStatus st = doh::DohResolve(cfg, name, doh::DohRecordType::A, transport, &rsp);
    backend->close(backend->ctx, transport);
    if (st != doh::DohStatus::Ok)
        return EncryptedOutcome::Failed;
    // The server answered: no address (NXDOMAIN, NODATA, SERVFAIL) is a final negative answer.
    if (rsp.rcode != 0 || rsp.ipv4_count == 0)
        return EncryptedOutcome::Negative;
    for (u32 i = 0; i < 4; ++i)
        out_ipv4[i] = rsp.ipv4_addrs[0][i];
    return EncryptedOutcome::Answered;
}

EncryptedOutcome ResolveViaDoq(const ResolverPolicy& policy, const char* name, const DoqBackend* backend,
                               u8 out_ipv4[4])
{
    if (backend == nullptr || backend->resolve == nullptr || !DoqPolicyUsable(policy))
        return EncryptedOutcome::Failed;
    doh::DohDnsResponse rsp{};
    const doq::DoqStatus st = backend->resolve(backend->ctx, policy, name, &rsp);
    if (st != doq::DoqStatus::Ok)
        return EncryptedOutcome::Failed;
    // The authenticated DoQ server answered: no address (NXDOMAIN, NODATA, SERVFAIL) is final.
    if (rsp.rcode != 0 || rsp.ipv4_count == 0)
        return EncryptedOutcome::Negative;
    for (u32 i = 0; i < 4; ++i)
        out_ipv4[i] = rsp.ipv4_addrs[0][i];
    return EncryptedOutcome::Answered;
}

} // namespace

bool ParseIpv4Literal(const char* s, u8 out[4])
{
    if (s == nullptr || out == nullptr)
        return false;
    u8 tmp[4] = {};
    u32 pos = 0;
    for (u32 octet = 0; octet < 4; ++octet)
    {
        u32 v = 0;
        u32 digits = 0;
        while (s[pos] >= '0' && s[pos] <= '9')
        {
            v = v * 10u + static_cast<u32>(s[pos] - '0');
            ++digits;
            ++pos;
            if (digits > 3 || v > 255)
                return false;
        }
        if (digits == 0)
            return false;
        tmp[octet] = static_cast<u8>(v);
        if (octet < 3)
        {
            if (s[pos] != '.')
                return false;
            ++pos;
        }
    }
    if (s[pos] != '\0')
        return false;
    for (u32 i = 0; i < 4; ++i)
        out[i] = tmp[i];
    return true;
}

bool DohPolicyUsable(const ResolverPolicy& policy)
{
    const bool zero_ip = policy.doh_server_ipv4[0] == 0 && policy.doh_server_ipv4[1] == 0 &&
                         policy.doh_server_ipv4[2] == 0 && policy.doh_server_ipv4[3] == 0;
    const u32 host_len = BoundedLen(policy.doh_host, kResolverHostCap);
    const u32 path_len = BoundedLen(policy.doh_path, kResolverPathCap);
    return !zero_ip && policy.doh_port != 0 && host_len != 0 && host_len < kResolverHostCap && path_len != 0 &&
           path_len < kResolverPathCap && policy.doh_path[0] == '/';
}

bool DoqPolicyUsable(const ResolverPolicy& policy)
{
    const bool zero_ip = policy.doq_server_ipv4[0] == 0 && policy.doq_server_ipv4[1] == 0 &&
                         policy.doq_server_ipv4[2] == 0 && policy.doq_server_ipv4[3] == 0;
    const bool bad_ip = zero_ip || policy.doq_server_ipv4[0] >= 224u;
    const u32 host_len = BoundedLen(policy.doq_host, kResolverHostCap);
    // RFC 9250 §4.1.1: DoQ MUST NOT use UDP port 53.
    if (bad_ip || policy.doq_port == 0 || policy.doq_port == 53u || host_len == 0 || host_len >= kResolverHostCap)
        return false;
    return doq::DoqIsValidSniHost(policy.doq_host);
}

ResolveRoute RouteForName(const ResolverPolicy& policy, const char* name, u8 out_literal[4])
{
    if (name == nullptr || name[0] == '\0')
        return ResolveRoute::Udp; // the legacy path rejects it exactly as before
    if (out_literal != nullptr && ParseIpv4Literal(name, out_literal))
        return ResolveRoute::Literal;
    if (policy.mdns_enabled && mdns::MdnsIsLocalDomain(name))
        return ResolveRoute::Mdns;
    if (policy.doq_enabled)
        return ResolveRoute::Doq;
    if (policy.doh_enabled)
        return ResolveRoute::Doh;
    return ResolveRoute::Udp;
}

DnsRoute Decide(const ResolverPolicy& policy, const char* name, const DohBackend* doh, const DoqBackend* doq,
                ResolverCounters* counters)
{
    u8 ip[4] = {};
    DnsRoute route{};
    switch (RouteForName(policy, name, ip))
    {
    case ResolveRoute::Literal:
        Count(counters, &ResolverCounters::literal);
        route.kind = DnsRouteKind::Answered;
        route.answer = Ipv4Address{{ip[0], ip[1], ip[2], ip[3]}};
        return route;
    case ResolveRoute::Mdns:
        Count(counters, &ResolverCounters::mdns);
        route.kind = DnsRouteKind::Mdns;
        return route;
    case ResolveRoute::Doq:
        switch (ResolveViaDoq(policy, name, doq, ip))
        {
        case EncryptedOutcome::Answered:
            Count(counters, &ResolverCounters::doq_ok);
            route.kind = DnsRouteKind::Answered;
            route.answer = Ipv4Address{{ip[0], ip[1], ip[2], ip[3]}};
            return route;
        case EncryptedOutcome::Negative:
            // The authenticated DoQ resolver answered "no address": asking plaintext UDP
            // would leak the name and could return a different answer.
            Count(counters, &ResolverCounters::doq_negative);
            Count(counters, &ResolverCounters::refused);
            route.kind = DnsRouteKind::Refused;
            return route;
        case EncryptedOutcome::Failed:
        default:
            Count(counters, &ResolverCounters::doq_failed);
            if (policy.doq_fallback_udp)
            {
                Count(counters, &ResolverCounters::doq_fallback);
                Count(counters, &ResolverCounters::udp);
                route.kind = DnsRouteKind::Udp;
                return route;
            }
            Count(counters, &ResolverCounters::refused);
            route.kind = DnsRouteKind::Refused;
            return route;
        }
    case ResolveRoute::Doh:
        switch (ResolveViaDoh(policy, name, doh, ip))
        {
        case EncryptedOutcome::Answered:
            Count(counters, &ResolverCounters::doh_ok);
            route.kind = DnsRouteKind::Answered;
            route.answer = Ipv4Address{{ip[0], ip[1], ip[2], ip[3]}};
            return route;
        case EncryptedOutcome::Negative:
            // The encrypted resolver answered "no address": asking the plaintext one as well
            // would leak the name and could return a different answer.
            Count(counters, &ResolverCounters::doh_negative);
            Count(counters, &ResolverCounters::refused);
            route.kind = DnsRouteKind::Refused;
            return route;
        case EncryptedOutcome::Failed:
        default:
            Count(counters, &ResolverCounters::doh_failed);
            if (policy.doh_fallback_udp)
            {
                Count(counters, &ResolverCounters::doh_fallback);
                Count(counters, &ResolverCounters::udp);
                route.kind = DnsRouteKind::Udp;
                return route;
            }
            Count(counters, &ResolverCounters::refused);
            route.kind = DnsRouteKind::Refused;
            return route;
        }
    case ResolveRoute::Udp:
    default:
        Count(counters, &ResolverCounters::udp);
        route.kind = DnsRouteKind::Udp;
        return route;
    }
}

DnsRoute Decide(const ResolverPolicy& policy, const char* name, const DohBackend* doh, ResolverCounters* counters)
{
    return Decide(policy, name, doh, nullptr, counters);
}

} // namespace duetos::net::resolver
