#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS - mDNS responder service (RFC 6762): publishes `<host>.local` -> this interface's IPv4
 * address on UDP 5353. Off by default: nothing is bound until MdnsServiceStart (the admin's
 * `resolver mdns respond on`), because answering announces the host name to the whole link.
 *
 * The UDP RX callback (driver RX task) only copies the query into a small ring; a dedicated
 * "mdns-responder" task builds and sends the reply, since sending can block on ARP.
 *
 *   - A query from source port 5353 is answered by multicast to 224.0.0.251:5353.
 *   - A query from any other source port is a legacy unicast query (RFC 6762 6.7): answered by
 *     unicast to the querier, and only when the querier is on this interface's subnet.
 *   - Replies are rate limited (kMdnsRepliesPerSecond) so a spoofed query flood cannot be turned
 *     into a multicast amplifier.
 *
 * GAP: no probing or announcing (RFC 6762 8) and replies use the stack's default IP TTL rather
 *      than 255 - revisit with name-conflict detection.
 *
 * Thread affinity: Start / Stop from ordinary task context; one transport at a time.
 */

namespace duetos::net::mdns
{

inline constexpr u32 kMdnsServiceHostCap = 64;  ///< host label, including the NUL
inline constexpr u32 kMdnsRepliesPerSecond = 8; ///< reply budget per 100 ticks

struct MdnsServiceStats
{
    u64 queries_queued;
    u64 queries_dropped;   ///< ring full, oversize, or not addressed to the served interface
    u64 replies_multicast; ///< replies sent to 224.0.0.251:5353
    u64 replies_unicast;   ///< legacy unicast replies
    u64 not_ours;          ///< well-formed queries for names this host does not own
    u64 off_link_refused;  ///< legacy unicast queries from outside the subnet
    u64 rate_limited;
    u64 tx_failed;
};

/// Bind UDP 5353 on `l2_iface_index` and answer for `<host_label>.local` (nullptr = "duetos").
/// False when the label is not a valid single DNS label, the interface has no address, the port is
/// taken, the worker cannot be created, or the service is already running.
bool MdnsServiceStart(u32 l2_iface_index, const char* host_label);

/// Unbind 5353. Idempotent.
void MdnsServiceStop();

bool MdnsServiceActive();

/// Copy the published name ("<label>.local") into `out`; empty when the service is off.
void MdnsServiceHostname(char* out, u32 cap);

MdnsServiceStats MdnsServiceStatsRead();

#if defined(DUETOS_HOST_TEST)
/// Host tests only: run one pass of the responder task's loop body on the calling thread.
void MdnsServiceHostTestWorkerPass();
#endif

} // namespace duetos::net::mdns
