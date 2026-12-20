#include "net/name_resolver.h"

#include "net/doh.h"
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

void Count(ResolverCounters* c, u64 ResolverCounters::* field)
{
    if (c != nullptr)
        ++(c->*field);
}

enum class DohOutcome : u8
{
    Answered,
    Negative,
    Failed,
};

DohOutcome ResolveViaDoh(const ResolverPolicy& policy, const char* name, const DohBackend* backend, u8 out_ipv4[4])
{
    if (backend == nullptr || backend->open == nullptr || backend->close == nullptr || !DohPolicyUsable(policy))
        return DohOutcome::Failed;
    http::HttpTransport* transport = backend->open(backend->ctx, policy);
    if (transport == nullptr)
        return DohOutcome::Failed;
    doh::DohRequestConfig cfg{};
    cfg.host = policy.doh_host;
    cfg.path = policy.doh_path;
    cfg.method = doh::DohMethod::Post;
    doh::DohDnsResponse rsp{};
    const doh::DohStatus st = doh::DohResolve(cfg, name, doh::DohRecordType::A, transport, &rsp);
    backend->close(backend->ctx, transport);
    if (st != doh::DohStatus::Ok)
        return DohOutcome::Failed;
    // The server answered: no address (NXDOMAIN, NODATA, SERVFAIL) is a final negative answer.
    if (rsp.rcode != 0 || rsp.ipv4_count == 0)
        return DohOutcome::Negative;
    for (u32 i = 0; i < 4; ++i)
        out_ipv4[i] = rsp.ipv4_addrs[0][i];
    return DohOutcome::Answered;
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

ResolveRoute RouteForName(const ResolverPolicy& policy, const char* name, u8 out_literal[4])
{
    if (name == nullptr || name[0] == '\0')
        return ResolveRoute::Udp; // the legacy path rejects it exactly as before
    if (out_literal != nullptr && ParseIpv4Literal(name, out_literal))
        return ResolveRoute::Literal;
    if (policy.mdns_enabled && mdns::MdnsIsLocalDomain(name))
        return ResolveRoute::Mdns;
    if (policy.doh_enabled)
        return ResolveRoute::Doh;
    return ResolveRoute::Udp;
}

DnsRoute Decide(const ResolverPolicy& policy, const char* name, const DohBackend* doh, ResolverCounters* counters)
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
    case ResolveRoute::Doh:
        switch (ResolveViaDoh(policy, name, doh, ip))
        {
        case DohOutcome::Answered:
            Count(counters, &ResolverCounters::doh_ok);
            route.kind = DnsRouteKind::Answered;
            route.answer = Ipv4Address{{ip[0], ip[1], ip[2], ip[3]}};
            return route;
        case DohOutcome::Negative:
            // The encrypted resolver answered "no address": asking the plaintext one as well
            // would leak the name and could return a different answer.
            Count(counters, &ResolverCounters::doh_negative);
            Count(counters, &ResolverCounters::refused);
            route.kind = DnsRouteKind::Refused;
            return route;
        case DohOutcome::Failed:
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

} // namespace duetos::net::resolver
