#pragma once

#include "net/http.h"
#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS - system name-resolution policy (the one front end for every kernel A lookup).
 *
 * net/stack.cpp's NetDnsQueryA asks this module, through NetDnsSetRouteHook, where a name goes:
 *
 *   1. an IPv4 literal is answered at once;
 *   2. `*.local` goes to a one-shot mDNS query (RFC 6762 5.1) and is never sent to the unicast
 *      resolver (RFC 6762 22), unless the admin turned mDNS routing off;
 *   3. with DoH enabled, the lookup is an RFC 8484 POST over TLS to a server named by an IPv4
 *      bootstrap address plus its TLS host name (no circular DNS). DoH is strict by default: a
 *      transport failure refuses the lookup instead of falling back to plaintext UDP/53, unless
 *      the admin set `fallback`. A valid negative DoH answer is final;
 *   4. otherwise the plain UDP query the caller asked for.
 *
 * This header and name_resolver.cpp are pure policy plus codec glue: all I/O goes through the
 * DohBackend seam, so the routing is host-tested without a network. The kernel binding
 * (name_resolver_kernel.cpp) owns the policy storage, the TLS-backed DoH transport and counters.
 *
 * Ownership: ResolverPolicy is a plain value, copied in and out; nothing here allocates.
 * Thread affinity: Decide runs in the caller's task context and may block inside the backend.
 */

namespace duetos::net::resolver
{

inline constexpr u32 kResolverHostCap = 128; ///< DoH TLS host name, including the NUL
inline constexpr u32 kResolverPathCap = 64;  ///< DoH request path, including the NUL

struct ResolverPolicy
{
    bool mdns_enabled = true;      ///< route *.local to mDNS instead of the unicast resolver
    bool doh_enabled = false;      ///< off by default
    bool doh_fallback_udp = false; ///< false = strict: a DoH failure refuses the lookup
    u8 doh_server_ipv4[4] = {};    ///< bootstrap address of the DoH server
    u16 doh_port = 443;
    char doh_host[kResolverHostCap] = {}; ///< TLS SNI / certificate name and HTTP Host
    char doh_path[kResolverPathCap] = "/dns-query";
};

/// Where a name goes before any I/O happens.
enum class ResolveRoute : u8
{
    Literal,
    Mdns,
    Doh,
    Udp,
};

/// Outcome counters. Plain values; the kernel binding keeps the live copy under its lock.
struct ResolverCounters
{
    u64 literal = 0;
    u64 mdns = 0;         ///< lookups routed to an mDNS one-shot
    u64 udp = 0;          ///< lookups left to the plain UDP resolver
    u64 doh_ok = 0;       ///< answered over DoH
    u64 doh_negative = 0; ///< valid DoH answer with no address (final)
    u64 doh_failed = 0;   ///< DoH transport or protocol failure
    u64 doh_fallback = 0; ///< doh_failed that fell back to UDP (fallback policy only)
    u64 refused = 0;      ///< lookups refused by policy
};

/// DoH transport factory. `open` returns a connected, certificate-verified HTTPS byte transport to
/// the policy's server, or nullptr; `close` releases exactly what `open` returned.
struct DohBackend
{
    http::HttpTransport* (*open)(void* ctx, const ResolverPolicy& policy);
    void (*close)(void* ctx, http::HttpTransport* transport);
    void* ctx;
};

/// Strict dotted-quad parser: four decimal octets 0..255, at most three digits each, nothing else.
/// `out` is written only on success.
bool ParseIpv4Literal(const char* s, u8 out[4]);

/// Pure routing decision. `out_literal` is written only for ResolveRoute::Literal.
ResolveRoute RouteForName(const ResolverPolicy& policy, const char* name, u8 out_literal[4]);

/// Full decision for one lookup, including the DoH exchange when the route is DoH. `doh` may be
/// null (DoH then counts as failed). `counters` may be null.
DnsRoute Decide(const ResolverPolicy& policy, const char* name, const DohBackend* doh, ResolverCounters* counters);

/// True when `policy` can be enabled for DoH: a nonzero server address, a nonzero port, and a
/// non-empty host name and path that fit their buffers.
bool DohPolicyUsable(const ResolverPolicy& policy);

// ---------------------------------------------------------------------------
// Kernel binding (name_resolver_kernel.cpp). Not linked by host tests of the pure part.
// ---------------------------------------------------------------------------

/// Install the route hook into the stack. Idempotent. Called once at boot after NetStackInit.
void ResolverInit();

/// Copy of the live policy.
ResolverPolicy PolicySnapshot();

/// Replace the mDNS routing flag.
void PolicySetMdns(bool enabled);

/// Enable DoH with `server`:`port`, TLS host `host` and the given failure mode. False (policy
/// unchanged) when the arguments do not make a usable DoH policy.
bool PolicySetDoh(const u8 server[4], u16 port, const char* host, bool fallback_udp);

/// Disable DoH; the server settings are cleared.
void PolicyClearDoh();

ResolverCounters CountersRead();

} // namespace duetos::net::resolver
