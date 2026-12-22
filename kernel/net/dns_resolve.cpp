/*
 * DuetOS - blocking name lookup on behalf of a process. See dns_resolve.h.
 */

#include "net/dns_resolve.h"

#include "sched/sched.h"

namespace duetos::net
{

DnsResolveStatus NetDnsResolveA(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, u64 max_ticks,
                                Ipv4Address* out_ip)
{
    // Each query carries a receipt (transaction id + this caller's
    // PID) and only that receipt's answer is accepted, so a resolver
    // racing in another process can never hand us its IP. When a
    // later query supersedes ours, re-query (bounded) instead of
    // waiting out the timeout for an answer that will never land.
    constexpr u32 kResolveMaxAttempts = 4;
    DnsResult dns{};
    bool started = false;
    u64 ticks = 0;
    for (u32 attempt = 0; attempt < kResolveMaxAttempts && !dns.resolved && ticks < max_ticks; ++attempt)
    {
        DnsQueryReceipt receipt = kInvalidDnsQueryReceipt;
        if (!NetDnsQueryA(iface_index, resolver_ip, name, owner, &receipt))
        {
            // Another query is mid-publication; give it a tick.
            sched::SchedSleepTicks(1);
            ++ticks;
            continue;
        }
        started = true;
        while (ticks < max_ticks)
        {
            dns = NetDnsResultWait(receipt, 1);
            ++ticks;
            if (dns.resolved || dns.superseded)
                break;
        }
    }
    if (!started)
        return DnsResolveStatus::NotSent;
    if (!dns.resolved)
        return DnsResolveStatus::TimedOut;
    *out_ip = dns.ip;
    return DnsResolveStatus::Ok;
}

} // namespace duetos::net
