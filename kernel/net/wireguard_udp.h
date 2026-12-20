#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS - WireGuard UDP transport binding (kernel only).
 *
 * Binds one WireGuard interface's listen port to the stack's UDP table, queues
 * received datagrams in a fixed ring and drains them on a dedicated "wg-worker"
 * task that feeds wg::InputDatagram and wg::ServiceTimers. Off by default: no
 * port is bound until WgUdpStart succeeds.
 *
 * Thread affinity: WgUdpStart / WgUdpStop / WgUdpSendInner from ordinary task
 * context; the RX callback runs on the driver RX task and only enqueues.
 * TX (including blocking ARP resolution) runs on the wg-worker task or the
 * caller of WgUdpSendInner, never on the RX task.
 */

namespace duetos::net::wg_udp
{

/// Inner-packet sink: decrypted, AllowedIPs-checked IP packet from peer.
/// Runs on the wg-worker task. Null (default) injects the packet into the IPv4 RX path of the
/// carrier interface (NetStackInjectIpv4).
using InnerRxFn = void (*)(u32 wg_iface_id, u32 peer_idx, const u8* ip_packet, u64 len);

struct Stats
{
    u64 rx_queued;
    u64 rx_dropped;
    u64 rx_processed;
    u64 tx_sent;
    u64 tx_failed;
    u64 inner_delivered;
    u64 inner_dropped;
    u64 egress_queued;  ///< stack packets claimed by the egress hook and queued
    u64 egress_dropped; ///< claimed but the egress ring was full or the transport stopped
    u64 egress_failed;  ///< dequeued but SendInner did not send (no session yet, too large, ...)
    u64 egress_blocked; ///< dropped by the hold while the transport was stopped (never sent in cleartext)
};

/// Bind `wg_iface_id`'s listen port on L2 interface `l2_iface_index` and start
/// the worker (once). False when the iface is not live, the port is unusable
/// (0) or taken, or another interface is already active.
bool WgUdpStart(u32 l2_iface_index, u32 wg_iface_id);

/// Unbind the port and stop servicing; the worker idles until the next Start. The served
/// interface's IPv4 AllowedIPs stay blocked (see WgUdpHoldActive) until WgUdpClearHold or the next
/// successful Start. Queued packets and the worker's scratch slots are wiped.
void WgUdpStop();

/// Stop only when `wg_iface_id` is the interface the transport currently serves. True when it was
/// stopped; false (nothing changed) for any other interface.
bool WgUdpStopIface(u32 wg_iface_id);

bool WgUdpActive();

/// True while the transport is stopped and still blocks the destinations the last served
/// interface owned (its IPv4 AllowedIPs). Stopping never lets those flows fall back to cleartext
/// on the carrier: the stack egress hook stays installed, owns them and drops them.
bool WgUdpHoldActive();

/// Operator decision to let the held destinations use the carrier again. Removes the egress hook
/// when no transport is active. True when a hold was in force. No effect on an active transport.
bool WgUdpClearHold();

void WgUdpSetInnerHandler(InnerRxFn fn);

/// Encapsulate one plaintext IP packet through the active interface.
/// Returns the engine status as a bool: true iff the packet was sent.
bool WgUdpSendInner(const u8* ip_packet, u64 len);

Stats WgUdpStatsRead();

#if defined(DUETOS_HOST_TEST)
/// Host tests only: run one pass of the wg-worker loop body on the calling thread.
void WgUdpHostTestWorkerPass();
#endif

} // namespace duetos::net::wg_udp
