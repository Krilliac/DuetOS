#pragma once

#include "net/stack.h"

/*
 * DuetOS - blocking name lookup on behalf of a process (kSockOpResolveA).
 *
 * Task context, no locks held. Owns the whole wait: the lookup's place in the DNS client (net/stack.cpp) is taken and
 * given back in here, so a caller cannot leave one behind. No allocation, no state of its own.
 */

namespace duetos::net
{

enum class DnsResolveStatus : u8
{
    Ok = 0,
    NoSuchName, ///< the resolver says that the name has no address
    TimedOut,   ///< asked, but no answer within the budget
    TryAgain,   ///< the table was full, or the resolver failed: nothing is known about the name
    NotSent,    ///< refused by the name-resolution policy, malformed name, or no way to the resolver
};

/// Look `name` up at `resolver_ip` for `owner` (a PID) and wait up to `max_ticks` for the answer. The name-resolution
/// policy decides first, and the time it takes (a DoH or DoQ exchange) comes on top. `*out_ip` is written only with Ok.
DnsResolveStatus NetDnsResolveA(u32 iface_index, Ipv4Address resolver_ip, const char* name, u64 owner, u64 max_ticks,
                                Ipv4Address* out_ip);

} // namespace duetos::net
