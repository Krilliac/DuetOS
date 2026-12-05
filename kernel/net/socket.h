#pragma once

#include "net/stack.h"
#include "net/tcp.h"
#include "sched/sched.h"
#include "util/types.h"

/*
 * DuetOS — kernel socket layer.
 *
 * The shared between-Linux-and-Win32 socket pool that backs the BSD
 * socket family (Linux: socket/bind/connect/sendto/recvfrom; Win32:
 * winsock equivalents). Handlers in subsystems/linux/syscall_socket.cpp
 * and subsystems/win32/winsock_syscall.cpp own the user-pointer
 * marshaling; this layer owns the kernel-resident state and the
 * RX dispatch through net/stack.cpp's L4 paths.
 *
 * Supported family/types:
 *   AF_INET + SOCK_DGRAM  — full bind / sendto / recvfrom + connect
 *                           (so plain send/recv works on a connected
 *                           UDP socket). Multi-socket multiplexed by
 *                           local port.
 *   AF_INET + SOCK_STREAM — backed by net/tcp.cpp's TCB table. Real
 *                           multi-connection support: many listeners,
 *                           many concurrent accepted sockets. v0 used
 *                           to share a single TCP slot; v1 dropped
 *                           that limit.
 *
 * Refcounting matches the pipe/eventfd pools: dup() bumps refs;
 * close() drops refs; pool entry is freed and any RX queue drained
 * when refs hit 0.
 *
 * Threading model: the pool and the stats counters are guarded by a
 * file-local `sync::SpinLock` in socket.cpp. Acquiring it disables
 * interrupts, so the same lock serialises the netif RX tail
 * (SocketUdpDispatch) against task-context socket calls on every CPU.
 * The v0 scheme was `arch::Cli` alone, which only excluded the local
 * CPU — with per-CPU runqueues and work-stealing live, that let
 * SocketRelease on one CPU free a socket's UDP RX ring while a
 * SocketRecvDgram on another was still copying out of it.
 *
 * The lock is never held across a scheduling point (see spinlock.h's
 * scope limits). A recv that has to wait drops the lock, parks on
 * `read_wq` with a bounded timeout, then re-acquires and re-tests its
 * condition — so a wake that lands in the drop→park window costs one
 * extra tick instead of stalling until the next datagram.
 *
 * Potentially blocking operations pin their pool entry before reading
 * fields or calling another subsystem. A pin protects the entry's
 * lifetime across sleeps; scalar state is snapshotted under this pool
 * lock before calls which may run without it.
 * SocketAlive and the endpoint value accessors are lock-protected;
 * they return snapshots rather than pointers into the pool.
 *
 * RX delivery: NetUdpDispatch in stack.cpp checks the socket pool
 * via SocketUdpDispatch BEFORE the legacy UdpBinding table — once
 * a port is owned by a socket, the legacy callback path doesn't
 * fire for it. TCP RX is fully owned by net/tcp.cpp; the socket
 * layer reads via tcp::RecvNonblocking and writes via tcp::Send.
 */

namespace duetos::net
{

inline constexpr u32 kSocketPoolCap = 256;
inline constexpr u32 kSocketUdpRxQueueCap = 8;      // per-socket RX queue depth
inline constexpr u32 kSocketDgramPayloadCap = 1500; // standard MTU

inline constexpr u16 kSocketDomainUnix = 1;
inline constexpr u16 kSocketDomainInet = 2;
inline constexpr u16 kSocketDomainInet6 = 10;
inline constexpr u32 kSocketTypeStream = 1;
inline constexpr u32 kSocketTypeDgram = 2;
inline constexpr u32 kSocketUnixPathCap = 108;

using SocketPollWakeFn = void (*)();
void SocketRegisterPollWakeCallback(SocketPollWakeFn fn);

using SocketCloseHookFn = void (*)(u32 sock_idx);
void SocketRegisterCloseHook(SocketCloseHookFn fn);

/// Monotonic sequence counter and global wait queue signaled on every socket
/// state transition (RX arrival, TX drain, accept enqueue, connect, shutdown,
/// close). Used by event-driven waiters (`WSAWaitForMultipleEvents` /
/// `kSockOpWaitEvents`) with `WaitQueueBlockIfSequenceUnchanged*` to avoid
/// 10 ms polling sleeps.
u64 SocketPollSequence();
const u64* SocketPollSequencePtr();
sched::WaitQueue* SocketPollWaitQueue();
void SocketNotifyActivity();

struct SocketDgram
{
    Ipv4Address src_ip;
    Ipv6Address src_ip6;
    u16 src_port;
    u16 src_unix_path_len;
    u32 len;
    bool is_ipv6;
    u8 _pad_dgram[3];
    char src_unix_path[kSocketUnixPathCap];
    u8 payload[kSocketDgramPayloadCap];
};

struct Socket
{
    bool in_use;
    bool closing; // owner/last-handle teardown has begun
    u8 _pad0[2];
    u32 refs;        // dup() bumps; close() drops
    u32 pins;        // transient operation pins; never exposed to userland
    u16 family;      // AF_INET, AF_INET6, or AF_UNIX
    u16 type;        // SOCK_DGRAM or SOCK_STREAM
    u32 iface_index; // selected interface slot (new sockets default to slot 0)
    // Owning userland PID, stamped by the SYS_SOCKET_OP handler on
    // create/accept so process teardown can reclaim leaked sockets via
    // SocketReleaseByOwner. 0 = kernel-owned (e.g. DRSH) — never swept
    // by a process exit.
    u64 owner_pid;

    // Endpoint state.
    bool bound;
    bool connected;
    bool listening;
    u8 shutdown_flags; // bit 0 = SHUT_RD, bit 1 = SHUT_WR
    u16 local_port;
    u16 peer_port;
    Ipv4Address local_ip;
    Ipv4Address peer_ip;
    Ipv6Address local_ip6;
    Ipv6Address peer_ip6;
    bool is_ipv6;
    bool ipv6_v6only;
    u8 _pad_v6[2];

    // AF_UNIX endpoint state (supports both filesystem paths and abstract
    // namespace paths starting with NUL via explicit unix_path_len).
    u32 unix_path_len;
    i32 unix_peer_idx;
    char unix_path[kSocketUnixPathCap];

    // Socket option state (SO_REUSEADDR, TCP_NODELAY, SO_ERROR, SO_SNDBUF, SO_RCVBUF).
    bool opt_reuseaddr;
    bool opt_tcp_nodelay;
    u8 _pad_opt[2];
    i32 last_error;
    u32 opt_sndbuf;
    u32 opt_rcvbuf;

    // UDP RX queue (ring of inbound datagrams).
    u32 udp_head;
    u32 udp_tail;
    u32 udp_count;
    u32 _pad2;
    SocketDgram* udp_rx; // KMalloc'd kSocketUdpRxQueueCap * sizeof(SocketDgram)

    // SOCK_STREAM — a handle into the TCB table (net/tcp.cpp). 0
    // when the socket is bound but not yet listening / connecting,
    // non-zero once Listen/Connect/Accept has populated a TCB.
    tcp::TcbId tcb;

    // Loopback short-circuit (T3-01). When a connect() targets
    // 127.x.x.x and a listener is bound to the requested port,
    // both ends are paired through two kernel pipe pool slots
    // (one ring per direction). Send/recv on a paired socket
    // bypass the on-wire TCP stack entirely.
    bool loopback_paired;
    i32 loopback_pipe_recv_idx;
    i32 loopback_pipe_send_idx;
    i32 loopback_pending_accept_idx;

    // Receive timeout (SO_RCVTIMEO-style), in scheduler ticks. 0 = block
    // forever (POSIX default). When non-zero, a blocking stream recv that
    // would otherwise wait indefinitely for a silent-but-established peer
    // gives up after this many ticks and returns -ETIMEDOUT, so a caller
    // (e.g. the browser fetch worker) can't hang the system on a stalled
    // connection. Set via SocketSetRecvTimeout; honoured by
    // SocketRecvStream's would-block wait.
    u64 recv_timeout_ticks;

    // Blocking primitives — readers wait on this when the queue /
    // TCP state isn't ready; writers / RX paths wake it.
    sched::WaitQueue read_wq;
    // Listener-only — accept() blocks here when no pending
    // connection is queued; SocketConnect's loopback path wakes
    // it after wiring the pair.
    sched::WaitQueue accept_wq;
};

/// Allocate a fresh socket (refs = 1). Returns pool index or -1 on
/// pool full / OOM.
i32 SocketAlloc(u16 domain, u16 type);

/// Increment refs (dup / fork-inherit). Idempotent on bad idx.
void SocketRetain(u32 idx);

/// Decrement refs; on last release, drain RX queue + free pool entry
/// + close any owned TCB.
void SocketRelease(u32 idx);

/// Stamp the owning userland PID on a socket (called by the
/// SYS_SOCKET_OP handler after create/accept). Idempotent on bad idx.
void SocketSetOwner(u32 idx, u64 pid);

/// Read the owning userland PID of a live socket (0 if dead or kernel-owned).
u64 SocketOwnerOf(u32 idx);

/// Atomically verify under `g_sock_lock` that `idx` is live (in_use && !closing)
/// and owned by `pid`: userland callers (`pid != 0`) match ONLY `owner_pid == pid`
/// (never kernel-owned `owner_pid == 0` sockets); kernel callers (`pid == 0`)
/// match `owner_pid == 0`.
bool SocketOwnedBy(u32 idx, u64 pid);

/// Snapshot the wire TCP TcbId of a live, non-loopback stream socket
/// (tcp::kInvalidTcbId otherwise). Lock-protected; never exposes the slot.
tcp::TcbId SocketTcbOf(u32 idx);

/// Force-release every socket owned by `pid`, regardless of refcount —
/// called from process teardown (proc/process.cpp ProcessRelease) so a
/// process that exits without closing its sockets doesn't leak the pool
/// slot or leave its listener port bound (which would make a
/// restart=Always respawn fail with EADDRINUSE). pid 0 is a no-op
/// (kernel-owned sockets are never swept).
void SocketReleaseByOwner(u64 pid);

/// True iff `idx` is a live pool entry.
bool SocketAlive(u32 idx);

/// Pin a live socket for a possibly-blocking kernel operation. The
/// returned pointer remains valid until the matching SocketUnpin,
/// even if all user handles close meanwhile. The pointer is not a
/// replacement for the pool lock when reading mutable socket fields.
/// Returns nullptr for a dead or closing socket.
const Socket* SocketPin(u32 idx);

/// Drop an operation pin. If owner teardown already removed all
/// handle references, this may complete the deferred socket teardown.
void SocketUnpin(u32 idx);

/// Lock-protected snapshots for short syscall checks; these avoid
/// exposing an unpinned Socket pointer to callers.
bool SocketIsListening(u32 idx);
bool SocketIsConnected(u32 idx);
bool SocketReadShutdown(u32 idx);
bool SocketDgramReady(u32 idx);
u16 SocketTypeOf(u32 idx);
u16 SocketFamilyOf(u32 idx);
bool SocketHasPendingAccept(u32 idx);
bool SocketStreamReadReady(u32 idx);
bool SocketStreamWriteReady(u32 idx);
bool SocketPeerClosed(u32 idx);
i32 SocketUnixPeerOf(u32 idx);
i32 SocketFindUnixBound(const char* path, u32 path_len, u16 type);

/// Create a connected AF_UNIX socketpair (SOCK_STREAM or SOCK_DGRAM).
bool SocketPairUnix(u16 type, i32* out_a, i32* out_b);

/// Bind / connect / send on AF_UNIX sockets.
bool SocketBindUnix(u32 idx, const char* path, u32 path_len);
bool SocketConnectUnix(u32 idx, const char* path, u32 path_len);
i64 SocketSendUnixDgram(u32 idx, const char* dst_path, u32 dst_path_len, const u8* data, u32 len);
void SocketGetUnixLocal(u32 idx, char* out, u32 cap, u32* out_len);
void SocketGetUnixPeer(u32 idx, char* out, u32 cap, u32* out_len);

/// Extended DGRAM recv (optional nonblocking and AF_UNIX source path).
i64 SocketRecvDgramEx(u32 idx, u8* out, u32 cap, u32* out_len, Ipv4Address* out_src_ip, u16* out_src_port,
                      char* out_unix_path, u32* out_unix_path_len, bool nonblocking);

/// Non-blocking stream send/recv (returns -11 / -EAGAIN when would block).
i64 SocketSendStreamNonblocking(u32 idx, const u8* data, u32 len);
i64 SocketRecvStreamNonblocking(u32 idx, u8* out, u32 cap);

/// Socket option getters/setters.
void SocketSetReuseAddr(u32 idx, bool enable);
bool SocketGetReuseAddr(u32 idx);
void SocketSetTcpNodelay(u32 idx, bool enable);
bool SocketGetTcpNodelay(u32 idx);
i32 SocketConsumeError(u32 idx);
void SocketSetBufSizes(u32 idx, bool is_send, u32 bytes);
u32 SocketGetBufSizes(u32 idx, bool is_send);
void SocketSetIpv6V6Only(u32 idx, bool enable);
bool SocketGetIpv6V6Only(u32 idx);

/// Bind an AF_INET6 socket to a 128-bit local address and port. Supports
/// dual-stack wildcard (`::`), IPv6 loopback (`::1`), link-local/unicast, and
/// IPv4-mapped (`::ffff:a.b.c.d` when `!ipv6_v6only`).
bool SocketBindV6(u32 idx, const Ipv6Address& local_ip6, u16 local_port);

/// Connect an AF_INET6 socket to a 128-bit peer address and port. Supports
/// UDP peer binding, `::1` stream loopback short-circuit, and dual-stack
/// IPv4-mapped `::ffff:a.b.c.d` (when `!ipv6_v6only`).
bool SocketConnectV6(u32 idx, const Ipv6Address& peer_ip6, u16 peer_port);

/// Accept on an AF_INET6 listening socket (blocking / nonblocking). Reports
/// the peer's 128-bit IPv6 address (or `::ffff:a.b.c.d` for an IPv4 peer on a
/// dual-stack listener).
i32 SocketAcceptV6(u32 listener_idx, Ipv6Address* out_peer_ip6, u16* out_peer_port);
i32 SocketAcceptNonblockingV6(u32 listener_idx, Ipv6Address* out_peer_ip6, u16* out_peer_port);

/// SOCK_DGRAM send on an AF_INET6 socket. Routes `::1` via IPv6 loopback
/// short-circuit, `::ffff:a.b.c.d` (when `!ipv6_v6only`) via dual-stack IPv4,
/// and native IPv6 destinations via `Ipv6SendUdp` on a bound interface.
i64 SocketSendtoV6(u32 idx, const Ipv6Address& dst_ip6, u16 dst_port, const u8* data, u32 len);

/// SOCK_DGRAM recv on an AF_INET6 socket. Populates `*out_src_ip6` (mapping
/// IPv4 senders to `::ffff:a.b.c.d` on dual-stack sockets) and `*out_src_port`.
i64 SocketRecvDgramExV6(u32 idx, u8* out, u32 cap, u32* out_len, Ipv6Address* out_src_ip6, u16* out_src_port,
                        bool nonblocking);

/// Get local / peer IPv6 endpoints for an AF_INET6 (or dual-stack) socket.
void SocketGetSockNameV6(u32 idx, Ipv6Address* out_ip6, u16* out_port);
void SocketGetPeerNameV6(u32 idx, Ipv6Address* out_ip6, u16* out_port);

/// L4 RX hook — IPv6 UDP datagram dispatch called from `net/ipv6.cpp`.
/// Matches only sockets bound to `dst_ip6` or wildcard `::` so `[::1]`-bound
/// services cannot receive external wire datagrams.
bool SocketUdpDispatchV6(u32 iface_index, const Ipv6Address& src_ip6, const Ipv6Address& dst_ip6, u16 src_port,
                         u16 dst_port, const void* payload, u64 len);

/// Bind the socket to a local port. UDP: claims the port in the
/// shared port table. TCP: records the port + ip; the TCB is built
/// in SocketListen / SocketConnect. `local_ip = 0.0.0.0` means
/// "any interface".
bool SocketBind(u32 idx, Ipv4Address local_ip, u16 local_port);

/// Set peer endpoint. UDP: just records peer. TCP: kicks off the
/// active-connect state machine in tcp::Connect.
bool SocketConnect(u32 idx, Ipv4Address peer_ip, u16 peer_port);

/// Mark socket as listening (TCP). Allocates a tcp::TcbId via
/// tcp::Listen with the requested backlog (clamped to
/// tcp::kListenBacklogMax).
bool SocketListen(u32 idx, u32 backlog);

/// Accept the next ready connection. Blocks on the listener's
/// accept wait queue until one of:
///   - a loopback pair is waiting (T3-01)
///   - the TCB table delivers an ESTABLISHED child via tcp::AcceptNonblocking
/// Returns the new socket pool index (refs=1), or -1 on bad listener.
i32 SocketAccept(u32 listener_idx, Ipv4Address* out_peer_ip, u16* out_peer_port);

/// Probe both the loopback and TCP accept queues without blocking. Returns
/// a new socket pool index (refs=1), -11 when no child is ready yet, or -1
/// when `listener_idx` is no longer a valid stream listener.
///
/// Kernel services which own a cancellation flag use this rather than the
/// blocking SocketAccept so a stop request can be observed promptly.
i32 SocketAcceptNonblocking(u32 listener_idx, Ipv4Address* out_peer_ip, u16* out_peer_port);

/// Non-blocking probe of the listener's loopback accept queue.
/// Returns the accepted socket's pool index when a paired
/// connector is pending (T3-01 loopback path), -1 otherwise.
i32 SocketAcceptLoopback(u32 listener_idx, Ipv4Address* out_peer_ip, u16* out_peer_port);

/// SOCK_DGRAM send. Builds + transmits an IPv4 UDP datagram via
/// stack.cpp::NetUdpSend; if dst_ip / dst_port are zero, falls
/// back to the connected peer. A per-send exact interface receipt keeps
/// source selection, ARP lookup, and TX on one driver generation. Wildcard
/// local addresses adopt the receipt's current IP; an explicit local address
/// which does not match it fails with -99. Missing interface admission fails
/// with -100 and a closed/failed TX path with -101.
/// Returns bytes sent or -errno.
i64 SocketSendDgram(u32 idx, Ipv4Address dst_ip, u16 dst_port, const u8* data, u32 len);

/// SOCK_DGRAM recv. Pops the head of the RX queue, copying up to
/// `cap` bytes to `out`. Reports the original payload size in
/// `*out_len`, source endpoint via `*out_src_ip` / `*out_src_port`
/// (any may be null). Blocks until a datagram arrives. Returns
/// bytes copied or -errno.
i64 SocketRecvDgram(u32 idx, u8* out, u32 cap, u32* out_len, Ipv4Address* out_src_ip, u16* out_src_port);

/// SOCK_STREAM send. Pushes onto the TCB's snd buffer; blocks until
/// at least one byte is accepted (or until shutdown / EPIPE).
/// Returns bytes queued or -errno.
i64 SocketSendStream(u32 idx, const u8* data, u32 len);

/// SOCK_STREAM recv. Reads from the TCB's RX buffer. Returns bytes
/// copied; 0 on orderly EOF (peer FIN + buffer drained); -errno on
/// error.
i64 SocketRecvStream(u32 idx, u8* out, u32 cap);

/// Set a receive timeout (SO_RCVTIMEO-style) on a socket, in scheduler
/// ticks. 0 (the default) blocks forever. A non-zero value bounds how
/// long a blocking stream recv waits for an established-but-silent peer
/// before returning -ETIMEDOUT, so a network client cannot hang
/// indefinitely on a stalled connection. No-op on an invalid index.
void SocketSetRecvTimeout(u32 idx, u64 ticks);

/// shutdown(2) half-close. how: 0 = SHUT_RD, 1 = SHUT_WR, 2 = SHUT_RDWR.
bool SocketShutdown(u32 idx, u32 how);

/// Get / set sockname endpoints.
void SocketGetLocal(u32 idx, Ipv4Address* out_ip, u16* out_port);
void SocketGetPeer(u32 idx, Ipv4Address* out_ip, u16* out_port);

/// L4 RX hook — UDP datagram dispatch. TCP is dispatched directly
/// from net/stack.cpp's IPv4 path into net/tcp.cpp::OnSegment.
bool SocketUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);

/// Async-IO readiness probe — returns a bitmask of Winsock
/// `FD_*` events currently active on `idx`. Drives the producer
/// side of `WSAEnumNetworkEvents` / `WSAWaitForMultipleEvents`.
///
/// Returned bits (mirror of Winsock FD_* constants):
///   bit 0  (0x01)  FD_READ    — recv would return data without blocking
///   bit 1  (0x02)  FD_WRITE   — send would not block
///   bit 3  (0x08)  FD_ACCEPT  — listener has a pending connection
///   bit 5  (0x20)  FD_CLOSE   — peer FIN or shutdown(RD) on this end
///
/// Returns 0 on dead idx.
u32 SocketPollEvents(u32 idx);

/// Stats accessor — boot/shell reporting.
struct SocketStats
{
    u64 allocs;
    u64 releases;
    u64 binds;
    u64 connects;
    u64 dgram_tx;
    u64 dgram_rx;
    u64 dgram_dropped;
    u64 stream_tx;
    u64 stream_rx;
};
SocketStats SocketStatsRead();

} // namespace duetos::net
