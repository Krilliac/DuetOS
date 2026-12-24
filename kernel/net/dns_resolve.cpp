/*
 * DuetOS - blocking name lookup on behalf of a process. See dns_resolve.h.
 */

#include "net/dns_resolve.h"

#include "sched/sched.h"
#include "time/tick.h"

namespace duetos::net
{

DnsResolveStatus NetDnsResolveA(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, u64 max_ticks,
                                Ipv4Address* out_ip)
{
    // Asked again when its own process pushed the lookup out, its interface was bound anew, or it could not be sent.
    // Waiting for a free place is not an attempt: that may take the whole budget.
    constexpr u32 kMaxAttempts = 4;
    constexpr u64 kFirstPauseTicks = 10;
    // While every place is taken: sleep until a lookup ends, and look again this often for a place that freed without
    // an event. Waking every tick cost each waiting thread a cache scan and an ARP lookup 100 times a second.
    constexpr u64 kBusyLookTicks = 10;
    // Every way out, a kill included, gives the place back.
    DnsQueryReceipt receipt = kInvalidDnsQueryReceipt;
    const DnsQueryHold hold(receipt);
    DnsResolveStatus status = DnsResolveStatus::TryAgain;
    // Once: it may be a whole encrypted exchange.
    const DnsRoute route = NetDnsRouteFor(name, owner);
    if (route.kind == DnsRouteKind::Refused)
        return DnsResolveStatus::NotSent;
    // The budget starts only now. A dead encrypted resolver must leave time for the plain query that the policy then
    // allows, and an address the policy found counts however long it took.
    const u64 start = time::TickCount();
    const auto left = [&]
    {
        const u64 used = time::TickCount() - start;
        return used < max_ticks ? max_ticks - used : 0;
    };
    for (u32 attempt = 0; attempt < kMaxAttempts && left() != 0 && !sched::SchedCurrentTaskKillPending();)
    {
        if (!NetDnsQueryRouted(iface_index, resolver_ip, name, owner, route, &receipt))
        {
            const bool busy = receipt.kind == DnsReceiptKind::Busy;
            status = busy ? DnsResolveStatus::TryAgain : DnsResolveStatus::NotSent;
            attempt += busy ? 0 : 1;
            const u64 room = left();
            if (!busy)
                sched::SchedSleepTicks(1);
            else if (room != 0)
                NetDnsPlaceWait(room < kBusyLookTicks ? room : kBusyLookTicks);
            continue;
        }
        ++attempt;
        // Only this receipt's answer is read, so a lookup of another process can never hand us its address.
        const DnsResult dns = NetDnsResultWait(receipt, left());
        if (dns.resolved)
        {
            *out_ip = dns.ip;
            return DnsResolveStatus::Ok;
        }
        if (dns.no_such_name)
            return DnsResolveStatus::NoSuchName;
        if (dns.server_failed)
            return DnsResolveStatus::TryAgain;
        if (!dns.superseded)
            return DnsResolveStatus::TimedOut; // or killed
        status = DnsResolveStatus::TryAgain;
        // Asking again at once would push out the next thread of this process, and that one the next. Let them finish:
        // 100 ms, then 400 ms, then 1.6 s. In single ticks, so that a kill is seen.
        const u64 pause = kFirstPauseTicks << (2 * (attempt - 1));
        for (u64 i = 0; attempt < kMaxAttempts && i < pause && left() != 0 && !sched::SchedCurrentTaskKillPending();
             ++i)
            sched::SchedSleepTicks(1);
    }
    return status;
}

} // namespace duetos::net
