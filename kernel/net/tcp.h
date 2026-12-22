#pragma once

#include "net/stack.h"
#include "sched/sched.h"
#include "util/types.h"

/*
 * DuetOS — TCP v1 multi-connection state machine.
 *
 * Replaces the v0 single-slot machine that used to live in
 * stack.cpp. The kernel now hosts a real TCB table that maps an
 * incoming 5-tuple (iface, src ip:port, dst ip:port) to a
 * connection control block, runs the full RFC-793 state machine
 * per TCB, and drives retransmit / sliding-window / out-of-order
 * reassembly out of a periodic timer task.
 *
 * The socket layer (kernel/net/socket.cpp) owns the user-facing
 * pool slot and stores a TcbId per connected stream socket. All
 * direct callers of the v0 API (browser, shell_network, net_smoke)
 * now route through sockets — this header is the only public TCP
 * surface in the kernel.
 *
 * Threading: every TCB touches g_tcb_table under a single
 * net-stack-wide IRQ-save spinlock (replacing the old CPU-local
 * per-bucket lock is wired but not enabled). The timer task uses
 * the same lock — IRQ-off windows are short (walk one bucket,
 * fire one segment).
 *
 * Reference: RFC 793 (base), RFC 5681 (congestion), RFC 6298
 * (RTO), RFC 7323 (timestamps + window scale).
 */

namespace duetos::net::tcp
{

// -------------------------------------------------------------------
// Configuration. Cap counts are intentionally generous — the v0
// crisis was "one connection at a time"; v1 ships room for 256
// simultaneous TCBs and a 32-deep backlog per listener.
// -------------------------------------------------------------------

inline constexpr u32 kTcbCap = 256;    ///< Max simultaneous TCBs.
inline constexpr u32 kTcbBuckets = 64; ///< Hash buckets for the lookup table (power of two).
inline constexpr u32 kListenBacklogMax = 32;
/// Separate runs of out-of-order data remembered per TCB. The bytes sit in the receive ring at their final place, so a
/// run costs 8 bytes however long it is, and adjacent segments merge into one.
inline constexpr u32 kReassRangesMax = 32;
inline constexpr u32 kRtxQueueMax = 16; ///< Retransmit queue depth per TCB.
/// Receive ring a connection starts with. It doubles up to kRcvBufMaxBytes while the reader keeps up with a sender that
/// is limited by our window. The growth of all connections together stays under kRcvGrowthBudgetBytes, because a remote
/// peer decides how much of it is used; past the budget a connection simply keeps the ring it has.
inline constexpr u32 kRcvBufBytes = 32768;
inline constexpr u32 kRcvBufMaxBytes = 512u * 1024u;
inline constexpr u32 kRcvBufUnscaledMaxBytes = 65536; ///< All a peer without window scaling can be told about.
inline constexpr u32 kRcvGrowthBudgetBytes = 8u * 1024u * 1024u;
inline constexpr u8 kRcvWindowShift = 4; ///< RFC 7323 shift we offer: 65535 << 4 covers kRcvBufMaxBytes.
static_assert((kRcvBufMaxBytes >> kRcvWindowShift) <= 0xFFFFu);
/// Bytes one RecvNonblocking call may copy to its caller; bounds the time g_tcb_lock is held with interrupts off. Buffer
/// growth is the exception: at most four times per connection it moves the bytes in use, up to half of kRcvBufMaxBytes.
inline constexpr u32 kRecvCopyMaxBytes = 64u * 1024u;
/// Round-trip guess (100 ms) for receive-buffer growth when neither the handshake nor an ACK gave a sample.
inline constexpr u32 kDefaultRcvRttTicks = 10;
inline constexpr u32 kSndBufBytes = 32768;
inline constexpr u32 kSegmentBytes = 1460; ///< One MSS-sized segment payload buffer.
inline constexpr u32 kDefaultMss = 1460;
inline constexpr u32 kDefaultMssV6 = 1400; ///< IPv6 MSS: fits 14B Eth + 40B IPv6 + <=60B TCP + 1400B in 1514B.
inline constexpr u32 kMaxRetries = 7;      ///< RFC-6298: drop the connection after 7 retransmits.

// Default RTO bounds (ms). RFC-6298 §2.4 says min 1 s for the
// initial RTO; we use 1 s to stay friendly to real networks. The
// production stack can lower this once we have a real RTT
// estimator on a loopback path that exercises microsecond timing.
inline constexpr u32 kInitialRtoMs = 1000;
inline constexpr u32 kMinRtoMs = 200;
inline constexpr u32 kMaxRtoMs = 60'000;
inline constexpr u32 kTimeWaitMs = 4000; ///< 2 * MSL, MSL = 2 s for v0.
/// An orphaned (released, refs == 0) FIN_WAIT_2 TCB is reset after this
/// long without the peer's FIN (same default as Linux tcp_fin_timeout).
inline constexpr u32 kFinWait2OrphanTimeoutMs = 60'000;
inline constexpr u32 kDelackMs = 200; ///< Delayed ACK timeout.

// MSL — Maximum Segment Lifetime. RFC-793 §3.3 suggests 2 minutes;
// we use 2 s in v0 because the lab + CI workloads churn TIME_WAIT
// faster than the spec assumes. Real internet workloads may need
// to lift this once IPv6 / long-haul paths land.
inline constexpr u32 kMslMs = 2000;

// -------------------------------------------------------------------
// State enum. The full RFC-793 + TIME_WAIT lifecycle. SACK (RFC 2018 /
// RFC 6675) is negotiated and used; TCP Fast Open is not implemented.
// -------------------------------------------------------------------

enum class State : u8
{
    Closed = 0,
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
};

const char* StateName(State s);

// -------------------------------------------------------------------
// TcbId — a stable handle into the table. Packs (index | generation)
// so a stale handle can't accidentally resurrect a freed slot. A remote
// peer decides how often a slot is reused, so the generation has 48 bits:
// it does not come round while the machine runs.
// 0 is reserved for "no TCB".
// -------------------------------------------------------------------

using TcbId = u64;
inline constexpr TcbId kInvalidTcbId = 0;

// -------------------------------------------------------------------
// Stats — boot diagnostics + shell reporting + DRSH server status.
// Counters monotonic, snapshot under g_tcb_lock.
// -------------------------------------------------------------------

struct Stats
{
    u64 segs_rx;
    u64 segs_tx;
    u64 rst_rx;
    u64 rst_tx;
    // RST acceptability outcomes (RFC 9293 §3.10.7.4 / RFC 5961 §3.2).
    // A non-zero `rst_unacceptable` or `rst_challenge_ack` on a healthy
    // network is a signal in itself: it means something sent us a reset
    // that did not sit at rcv_nxt, which is what a blind-reset attempt
    // looks like from the receiver's side.
    u64 rst_unacceptable;  // outside the receive window — ignored
    u64 rst_challenge_ack; // in-window but != rcv_nxt — challenged
    u64 retrans;
    u64 listens;
    u64 connects;
    u64 accepts;
    u64 closes;
    u64 oo_segs;          // out-of-order segments received
    u64 reass_drops;      // OOO segment dropped (queue full)
    u64 backlog_drops;    // SYN dropped — listener backlog full
    u64 timeouts;         // retransmit gave up
    u64 keepalive_probes; // keepalive probes sent
    u64 persist_probes;   // zero-window persist probes sent
    u64 paws_drops;       // segments dropped by PAWS (RFC 7323)
    // Segments dropped before they reach a connection. Some are normal: peers keep sending to our old address after it
    // changed, and one that rebooted can send an ACK that does not fit. Numbers that keep growing without that point at
    // a middlebox that rewrites ACK numbers, or at spoofing.
    u64 dst_not_ours;           // IPv4 destination is not the interface's address
    u64 ack_missing;            // synchronized state, no ACK flag
    u64 ack_unacceptable;       // ACK outside RFC 5961's range, or not for our SYN+ACK
    u64 ack_replies_suppressed; // unacceptable ACK left unanswered, reply cap reached
    u64 limited_transmits;      // RFC 3042 limited-transmit sends
    u64 tcbs_alive;
};

Stats StatsRead();

// -------------------------------------------------------------------
// Public API — the socket layer is the only consumer (plus a small
// shell `tcp` command for diagnostics).
// -------------------------------------------------------------------

/// One-time bring-up. Spawns the tcp-timer kernel task that walks the
/// TCB table for retransmits, TIME_WAIT expiry, and keepalive probes.
/// Called from NetStackInit.
void Init();

/// Boot self-test. Drives a loopback handshake + payload + FIN through
/// the in-memory segment path, asserts the state machine lands on
/// CLOSED on both sides. Emits an explicit "[net/tcp-selftest] PASS"
/// line for CI grep.
void SelfTest();

/// Allocate a listening TCB. `local_ip = 0.0.0.0` binds the wildcard;
/// a specific `local_ip` only accepts SYNs when it equals the interface
/// address (a listener bound to any other address, e.g. 127/8, never
/// matches wire traffic). `backlog` is clamped to [1, kListenBacklogMax].
/// Returns kInvalidTcbId on table-full / port-in-use.
TcbId Listen(u32 iface_index, Ipv4Address local_ip, u16 local_port, u32 backlog);

/// Non-blocking accept. Returns kInvalidTcbId when the backlog is
/// empty. On success, the returned TCB is in ESTABLISHED state, or
/// CLOSE_WAIT if the peer half-closed before accept() (its queued data
/// then EOF are still readable), and the caller owns one reference
/// (release with Release). Queued children in any other live state are
/// reset and dropped, never leaked.
TcbId AcceptNonblocking(TcbId listener, Ipv4Address* out_peer_ip, u16* out_peer_port);

/// Wait queue the listener wakes when a SYN+ACK completes into
/// ESTABLISHED and pushes the child onto the backlog.
sched::WaitQueue* AcceptWaitQueue(TcbId listener);

/// Callback invoked after `g_tcb_lock` is released whenever a listener
/// queues a newly-established child onto its accept backlog. Used by the
/// socket layer (`SocketNotifyActivity`) so dual-stack `accept()` and
/// poll/select/epoll wake immediately for both IPv4 and IPv6 children
/// without nesting locks under `g_tcb_lock`.
using AcceptWakeFn = void (*)();
void SetAcceptWakeCallback(AcceptWakeFn fn);

/// Active open. `local_port = 0` picks an ephemeral. Returns the
/// new TCB in SYN_SENT — caller blocks on WaitConnected.
TcbId Connect(u32 iface_index, Ipv4Address dst_ip, u16 dst_port, u16 local_port);

/// Wait up to `timeout_ticks` for the TCB to land in ESTABLISHED.
/// Returns true on connected, false on timeout / refused / reset.
bool WaitConnected(TcbId id, u64 timeout_ticks);

/// Non-blocking send. Pushes onto the snd buffer and kicks TX.
/// Returns bytes accepted (0..len). Returns -1 on dead TCB or
/// shutdown(WR). The socket layer wraps this in a blocking loop.
i32 Send(TcbId id, const u8* data, u32 len);

/// Non-blocking recv. Pops from the per-TCB delivered RX buffer.
/// Returns bytes copied; 0 means "peer FIN seen and buffer drained"
/// (orderly EOF); -1 on dead TCB; -2 on temporarily empty (to block,
/// loop with RecvWaitSnapshot before the call and StreamWaitPark after).
///
/// `peek_at` >= 0 (MSG_PEEK) copies from that many bytes past the read
/// position and consumes nothing: no window update, and -2 / 0 as above when
/// no byte lies past it.
inline constexpr i32 kRecvTake = -1;
i32 RecvNonblocking(TcbId id, u8* out, u32 cap, i32 peek_at = kRecvTake);

/// Initiate active close. Idempotent. The FIN is queued behind every
/// byte already accepted by Send (RFC 9293 3.10.4): it goes out once the
/// send buffer has fully drained, which may be on a later ACK or window
/// update, and the TCB stays ESTABLISHED / CLOSE_WAIT until then.
void Close(TcbId id);

/// Hard reset. Sends RST + drops the TCB.
void Abort(TcbId id);

/// Refcounting. Listen/Connect return with refs=1 (the caller's
/// reference). AcceptNonblocking returns the child with refs=1.
void Retain(TcbId id);
void Release(TcbId id);
bool Alive(TcbId id);

/// State accessor (diagnostics + readiness probes at the socket layer).
State GetState(TcbId id);

/// Number of live accept()able (ESTABLISHED or CLOSE_WAIT) children
/// currently queued in a listening TCB's accept backlog ring. Returns 0 on invalid/non-listener TCBs.
u32 BacklogCount(TcbId listener);

/// Number of in-order bytes currently buffered in the TCB's receive ring
/// ready to be consumed by RecvNonblocking without blocking. Returns 0 on
/// invalid or listening TCBs.
u32 RecvPendingBytes(TcbId id);

/// Free byte capacity in the TCB's send buffer when the connection can
/// accept outbound bytes (Established/CloseWait and !tx_closed). Returns 0
/// on invalid, listening, closed, or full TCBs.
u32 SendFreeBytes(TcbId id);

/// Has the peer's FIN been seen + ACK'd? True once we transition out
/// of ESTABLISHED via the peer-FIN path. Used by the socket layer to
/// report orderly EOF after the RX buffer is drained.
bool PeerClosed(TcbId id);

/// Change tokens for edge-triggered polling. `in` differs from an earlier
/// sample iff bytes, a FIN or (on a listener) a connection arrived or bytes
/// were read since; `out` iff bytes were queued by Send or moved out of the
/// send buffer. `peer_finished`: the peer's FIN arrived or the TCB is gone,
/// whether or not bytes are still queued.
struct PollTokens
{
    u64 in;
    u64 out;
    bool peer_finished;
};
PollTokens PollTokensRead(TcbId id);

/// Endpoint accessors. Either out pointer may be null.
bool GetLocalEndpoint(TcbId id, Ipv4Address* out_ip, u16* out_port);
bool GetPeerEndpoint(TcbId id, Ipv4Address* out_ip, u16* out_port);

/// Native IPv6 TCP API (RFC 8200 / RFC 793). Shares the TCB table with IPv4
/// without altering IPv4 lookup, hashing, or framing behavior.
TcbId ListenV6(u32 iface_index, const Ipv6Address& local_ip6, u16 local_port, u32 backlog);
TcbId AcceptNonblockingV6(TcbId listener, Ipv6Address* out_peer_ip6, u16* out_peer_port);
TcbId ConnectV6(u32 iface_index, const Ipv6Address& dst_ip6, u16 dst_port, u16 local_port,
                const MacAddress* peer_mac_opt = nullptr);
bool GetLocalEndpointV6(TcbId id, Ipv6Address* out_ip6, u16* out_port);
bool GetPeerEndpointV6(TcbId id, Ipv6Address* out_ip6, u16* out_port);
bool IsIpv6(TcbId id);

/// Blocking I/O at the socket layer. Usage, in a loop: take the snapshot, make the non-blocking attempt, re-check any
/// caller-side condition (socket closed, shut down), then StreamWaitPark. An event that arrives anywhere after the
/// snapshot makes the park return at once. The pointers name static TCB storage and stay valid after the connection is
/// gone; the sequence is never reset, so reuse of the slot also ends the wait.
struct StreamWait
{
    sched::WaitQueue* wq;
    const u64* sequence;
    u64 observed;
};

/// False when `id` is dead (the non-blocking attempt reports that too).
bool RecvWaitSnapshot(TcbId id, StreamWait* out);
bool SendWaitSnapshot(TcbId id, StreamWait* out);

/// Longest single park. Well under the hung-task threshold (30 s), so a reader of an idle connection is not reported as
/// a stuck task.
inline constexpr u64 kStreamParkMaxTicks = 1000;

/// Park for at most min(ticks, kStreamParkMaxTicks). Task context, no locks held. Callers loop on every result except
/// Cancelled, which means the task is being killed and must unwind.
sched::WaitQueueBlockResult StreamWaitPark(const StreamWait& wait, u64 ticks);

/// Make every task parked on this connection look again: something outside TCP changed (socket shutdown or close).
void WakeStreamWaiters(TcbId id);

/// Per-TCB options.
bool SetNoDelay(TcbId id, bool on);
bool SetKeepAlive(TcbId id, bool on);

// -------------------------------------------------------------------
// RX hook. Called from `Ipv4HandleIncoming` in stack.cpp on every
// inbound IPv4/TCP segment. The TCB-table dispatcher routes the
// segment to the matching TCB (or LISTEN parent), runs the state
// machine, and reschedules the timer task as needed.
//
// `ip_ecn` is the 2-bit IP-layer ECN codepoint (TOS bits 0..1:
// 0=Not-ECT, 1=ECT(1), 2=ECT(0), 3=CE per RFC 3168 / RFC 9768): the
// IPv4 recv path threads it through so AccECN and classic ECN
// connections observe every ECN marking. Callers without an ECN-capable
// network layer leave the default (0 = Not-ECT).
//
// `dst_ip` is the destination in the IPv4 header. A segment for any other
// address than the interface's own (another host, broadcast, multicast, or
// an interface without an address) is dropped without an answer.
// -------------------------------------------------------------------

void OnSegment(u32 iface_index, const MacAddress& peer_mac, Ipv4Address peer_ip, Ipv4Address dst_ip, const u8* tcp,
               u64 tcp_len, u8 ip_ecn = 0);

/// IPv6 TCP RX hook. Called from `Ipv6HandleIncoming` in `net/ipv6.cpp` after
/// RFC 8200 fixed/extension header parsing, pseudo-header checksum validation,
/// and IPv6 ingress firewall evaluation.
void OnSegmentV6(u32 iface_index, const MacAddress& peer_mac, const Ipv6Address& peer_ip6, const Ipv6Address& dst_ip6,
                 const u8* tcp, u64 tcp_len, u8 ip_ecn = 0);

// -------------------------------------------------------------------
// Timer tick. While a connection exists the tcp-timer kernel task calls
// this every kTimerTickMs ms to walk the TCB table for RTO / TIME_WAIT / delack / keepalive.
// Exposed for selftests; production wiring is internal.
// -------------------------------------------------------------------

inline constexpr u32 kTimerTickMs = 50;

void TimerTick();

/// Destroy every TCP object owned by one exact interface publication. The
/// stack calls this only after closing interface admission and draining all
/// admitted packet/TX operations, before allowing the slot to rebind. Stale
/// TcbIds are invalidated and all waiters are woken.
u32 RetireInterface(NetInterfaceBinding binding);

} // namespace duetos::net::tcp
