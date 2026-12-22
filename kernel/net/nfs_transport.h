#pragma once

#include "net/netfs_sleep_lock.h"
#include "net/nfs.h"
#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS — Live UDP/TCP Socket Transport Adapter for ONC-RPC v2 / NFSv3.
 *
 * Provides:
 *   - `NfsTransportConfig` & `NfsNetOps` abstraction so both live kernel
 *     `net/socket.h` sockets (`#if !defined(DUETOS_HOST_TEST)`) and
 *     synthetic / fuzzed backends execute the exact same framing,
 *     XID-correlation, and retransmit state machine.
 *   - ONC-RPC Portmapper v2 (RFC 1833, prog 100000, ver 2, PMAPPROC_GETPORT=3)
 *     XDR call encoder, strict reply decoder, and live `NfsPortmapGetPort`.
 *   - RFC 5531 §11 TCP Record Marking stream framer (`NfsTcpFramer`) handling
 *     split headers, multi-fragment records <= `kRpcMaxRecordBytes`, EAGAIN
 *     short reads, pipelined records, and malformed/zero/oversized fragments.
 *   - XID-correlated bounded retransmit driver (`NfsSocketSession` +
 *     `MakeNfsSocketTransport(NfsSocketSession*)`) using zero heap allocation
 *     and session-owned or static `.bss` scratch (all stack frames < 2048 B).
 *   - VFS/boot-ready helpers (`NfsConnectSession`, `NfsMountWithSession`) and
 *     boot-time self-test `NfsTransportSelfTest()`.
 */

namespace duetos::net::nfs
{

// ---------------------------------------------------------------------------
// Portmapper v2 (RFC 1833) & Transport Protocol Constants
// ---------------------------------------------------------------------------

inline constexpr u32 kPortmapProgram = 100000u;
inline constexpr u32 kPortmapVersion2 = 2u;
inline constexpr u32 kPortmapProcNull = 0u;
inline constexpr u32 kPortmapProcGetPort = 3u;
inline constexpr u32 kPortmapProtoTcp = 6u;
inline constexpr u32 kPortmapProtoUdp = 17u;
inline constexpr u16 kPortmapDefaultPort = 111u;
inline constexpr u16 kNfsDefaultPort = 2049u;

inline constexpr usize kPortmapGetPortCallBytes = 56u;

inline constexpr i64 kNfsNetWouldBlock = -11; // -EAGAIN
inline constexpr i64 kNfsNetTimeout = -110;   // -ETIMEDOUT

inline constexpr u64 kNfsDefaultTimeoutTicks = 200u; // 2.0 s at 100 Hz
inline constexpr u32 kNfsDefaultMaxRetransmits = 3u;
inline constexpr u32 kNfsMaxRetransmitsLimit = 16u;
/// How long opening a session may wait for the server (10 s).
inline constexpr u64 kNfsConnectTimeoutTicks = 1000u;
/// After a failed reconnect, calls fail without another attempt for 1 s, or for
/// kNfsReconnectHoldoffFactor times as long as that connect took if that is
/// longer. A refused connect fails at once; one to a silent server (powered off,
/// unreachable) waits for its whole timeout, and without the factor a caller
/// that walks a tree would spend most of its time inside connects.
inline constexpr u64 kNfsReconnectHoldoffTicks = 100u;
inline constexpr u64 kNfsReconnectHoldoffFactor = 4u;
inline constexpr u32 kNfsTransportMaxPollIters = 4096u;
inline constexpr u32 kNfsTransportBufBytes = kRpcMaxRecordBytes + kRpcRecordMarkBytes;
inline constexpr u32 kNfsStreamChunkBytes = 1024u;
inline constexpr u32 kNfsSessionPoolSlots = kNfsMaxMounts + 2u;

// ---------------------------------------------------------------------------
// Transport Configuration & Socket Backend Abstraction
// ---------------------------------------------------------------------------

struct NfsTransportConfig
{
    u64 timeout_ticks = kNfsDefaultTimeoutTicks;
    u32 max_retransmits = kNfsDefaultMaxRetransmits;
    bool use_tcp = true;
    u16 server_port = kNfsDefaultPort;      // 0 => query Portmapper v2 for NFSv3
    u16 mount_port = 0u;                    // 0 => query Portmapper v2 for MOUNT v3
    u16 portmap_port = kPortmapDefaultPort; // 111 (0 disables Portmapper fallback)
    char machine_name[kRpcMaxMachineNameBytes] = {};
    u32 uid = 0u;
    u32 gid = 0u;
};

struct NfsNetOps
{
    /// Open a socket (`use_tcp == true` -> SOCK_STREAM, `false` -> SOCK_DGRAM).
    /// Returns handle >= 0 on success or < 0 on error.
    i32 (*socket_open)(void* ctx, bool use_tcp) = nullptr;

    /// Connect socket handle to IPv4 peer (host-order port), waiting at most
    /// `timeout_ticks` for the peer's answer.
    bool (*connect)(void* ctx, i32 handle, Ipv4Address peer_ip, u16 peer_port, u64 timeout_ticks) = nullptr;

    /// Transmit bytes on connected socket.
    /// Returns bytes sent (> 0), `kNfsNetWouldBlock` (-11), or < 0 on error.
    i64 (*send)(void* ctx, i32 handle, const u8* buf, u32 len) = nullptr;

    /// Non-blocking receive on connected socket.
    /// Returns bytes read (> 0), 0 on orderly EOF, `kNfsNetWouldBlock` (-11),
    /// or < 0 on error.
    i64 (*recv)(void* ctx, i32 handle, u8* buf, u32 cap) = nullptr;

    /// Poll whether `handle` is readable (or closed/errored), optionally
    /// sleeping up to `wait_ticks`. Returns true when `recv` should run.
    /// With no socket (`handle < 0`) it only waits and returns false.
    bool (*poll_readable)(void* ctx, i32 handle, u64 wait_ticks) = nullptr;

    /// Close/release socket handle.
    void (*close)(void* ctx, i32 handle) = nullptr;

    /// Monotonic tick counter (100 Hz kernel ticks in kernel builds).
    u64 (*monotonic_ticks)(void* ctx) = nullptr;

    /// True when the calling task is being killed: a call then stops retrying.
    /// Optional.
    bool (*kill_pending)(void* ctx) = nullptr;

    void* ctx = nullptr;
};

#if !defined(DUETOS_HOST_TEST)
/// Live kernel socket backend over `net/socket.h` + `time/tick.h`.
NfsNetOps MakeKernelNfsNetOps();
#endif

// ---------------------------------------------------------------------------
// ONC-RPC Portmapper v2 (RFC 1833) Codec
// ---------------------------------------------------------------------------

/// Encode an ONC-RPC v2 CALL for Portmapper v2 `PMAPPROC_GETPORT` (prog=100000,
/// ver=2, proc=3) as a raw (unframed) RPC message.
/// `protocol` must be `kPortmapProtoTcp` (6) or `kPortmapProtoUdp` (17).
bool NfsPortmapEncodeGetPort(u32 xid, u32 program, u32 version, u32 protocol, u8* out, usize out_cap, usize* out_len);

/// Decode and strictly validate an ONC-RPC v2 REPLY from `PMAPPROC_GETPORT`.
/// Verifies `expected_xid`, `ACCEPTED` + `SUCCESS`, port in `1..65535`, and
/// zero trailing bytes.
bool NfsPortmapDecodeGetPortReply(const u8* buf, usize len, u32 expected_xid, u16* out_port,
                                  RpcReplyHeader* out_hdr = nullptr);

/// Execute a live Portmapper v2 `PMAPPROC_GETPORT` query over `ops`.
bool NfsPortmapGetPort(const NfsNetOps& ops, Ipv4Address server_ip, const NfsTransportConfig& cfg, u32 program,
                       u32 version, bool query_tcp_proto, u16* out_port);

// ---------------------------------------------------------------------------
// RFC 5531 §11 TCP Record Marking Stream Framer
// ---------------------------------------------------------------------------

enum class NfsTcpFramerStatus : u8
{
    NeedMore = 0u,
    RecordReady = 1u,
    Malformed = 2u,
};

struct NfsTcpFramer
{
    u8* record_buf = nullptr;
    usize record_cap = 0u;
    usize record_len = 0u;

    u8 hdr_buf[kRpcRecordMarkBytes] = {};
    u32 hdr_have = 0u;
    u32 frag_remaining = 0u;
    u32 frag_count = 0u;
    bool in_fragment = false;
    bool current_last = false;
    bool record_ready = false;
    bool failed = false;
};

void NfsTcpFramerInit(NfsTcpFramer* framer, u8* record_buf, usize record_cap);
void NfsTcpFramerReset(NfsTcpFramer* framer);
void NfsTcpFramerConsumeRecord(NfsTcpFramer* framer);

/// Feed raw TCP stream bytes into `framer`.
/// Writes exact number of bytes consumed into `*out_consumed` (stopping cleanly
/// at a completed record boundary so pipelined bytes are preserved).
NfsTcpFramerStatus NfsTcpFramerFeed(NfsTcpFramer* framer, const u8* data, usize len, usize* out_consumed);

// ---------------------------------------------------------------------------
// XID-Correlated Bounded Retransmit Socket Session & NfsTransport Adapter
// ---------------------------------------------------------------------------

/// Optional caller-owned wire scratch buffers (place in `.bss` / static storage,
/// never on a kernel stack). When omitted, `NfsSocketSession` leases a slot from
/// the module's bounded static `.bss` scratch pool (`kNfsSessionPoolSlots`).
struct NfsSocketSessionScratch
{
    u8 tx_buf[kNfsTransportBufBytes] = {};
    u8 rx_buf[kNfsTransportBufBytes] = {};
    u8 stream_buf[kNfsStreamChunkBytes] = {};
};

struct NfsSocketSession
{
    NfsTransportConfig config = {};
    NfsNetOps ops = {};
    Ipv4Address server_ip = {};
    u16 active_port = 0u;
    i32 sock_handle = -1;
    bool connected = false;
    /// Set by a successful `NfsSocketSessionOpen`, cleared by
    /// `NfsSocketSessionClose`: only while set may a lost TCP connection be
    /// opened again.
    bool owner_open = false;
    /// Set by NfsUnregisterMount from another task: the call in flight makes no
    /// further attempt. Cleared by `NfsSocketSessionOpen`.
    NetfsFlag retries_stopped = {};
    bool reconnect_failed = false; // no new attempt for the ticks after the tick below
    u64 reconnect_failed_tick = 0u;
    u64 reconnect_holdoff_ticks = 0u;
    /// All connects of one call, and the waits between them, happen within one
    /// timeout window. It opens at `outage_tick`, with the call's first connect.
    bool outage = false;
    u64 outage_tick = 0u;
    bool client_rm_mode = false;
    bool tx_pending = false;
    bool has_buffered_rx = false;

    u32 expected_xid = 0u;
    u64 last_tx_tick = 0u;
    usize pending_tx_len = 0u;
    usize buffered_rx_len = 0u;
    usize buffered_rx_pos = 0u;
    usize stream_pos = 0u;
    usize stream_len = 0u;

    NfsTcpFramer framer = {};
    NfsSocketSessionScratch* scratch = nullptr;
    i32 static_scratch_slot = -1;

    // Diagnostic / telemetry counters
    u32 tx_calls = 0u;
    u32 rx_replies = 0u;
    u32 retransmit_count = 0u;
    u32 xid_mismatch_count = 0u;
    u32 timeout_count = 0u;
    u32 malformed_frame_count = 0u;
};

void NfsSocketSessionInit(NfsSocketSession* session, const NfsNetOps& ops, const NfsTransportConfig& cfg,
                          NfsSocketSessionScratch* scratch = nullptr);
bool NfsSocketSessionOpen(NfsSocketSession* session, Ipv4Address server_ip, u16 port);
void NfsSocketSessionClose(NfsSocketSession* session);

/// Send one raw ONC-RPC call and receive the XID-matched raw reply using
/// RFC 5531 framing (TCP) or datagrams (UDP) with bounded retransmits.
bool NfsSocketSessionTransact(NfsSocketSession* session, const u8* req, usize req_len, u8* resp_out, usize resp_cap,
                              usize* out_resp_len);

/// Build an `NfsTransport` adapter backed by `session`.
/// Works seamlessly with both `use_record_marking = false` (recommended) and
/// `use_record_marking = true` `NfsClient` configurations.
NfsTransport MakeNfsSocketTransport(NfsSocketSession* session);

// ---------------------------------------------------------------------------
// VFS / Boot Wiring Helpers & Self-Test
// ---------------------------------------------------------------------------

/// Connect `nfs_session` (and optional separate `mount_session`), resolving
/// `server_port` / `mount_port` via Portmapper v2 when configured as 0, and
/// initialize `out_client` ready for MOUNT v3 / NFSv3 RPCs.
bool NfsConnectSession(NfsSocketSession* nfs_session, NfsClient* out_client, const NfsNetOps& ops,
                       Ipv4Address server_ip, const NfsTransportConfig& cfg, NfsSocketSession* mount_session = nullptr,
                       NfsSocketSessionScratch* nfs_scratch = nullptr,
                       NfsSocketSessionScratch* mount_scratch = nullptr);

/// Connect, perform MOUNT v3 `MNT` for `export_path`, and register the mounted
/// NFSv3 client in the bounded mount table (`NfsRegisterMount`).
/// Returns an opaque generation-tagged mount handle, or `kNfsInvalidHandle` (0) on failure.
/// Caller retains ownership of `nfs_session` for the lifetime of the mount.
u32 NfsMountWithSession(NfsSocketSession* nfs_session, const NfsNetOps& ops, Ipv4Address server_ip,
                        const char* server_label, const char* mount_name, const char* mount_point,
                        const char* export_path, const NfsTransportConfig& cfg, bool read_only = false,
                        NfsSocketSessionScratch* nfs_scratch = nullptr, NfsMountResult* out_mount_res = nullptr);

/// Boot-time self-test: verifies Portmapper v2 codec, TCP Record Marking
/// multi-fragment & split-header framing, XID mismatch rejection, bounded
/// retransmit recovery, and synthetic loopback NFSv3 mount + read.
/// Emits single-line `[nfs-transport-selftest] PASS (...)` or
/// `[nfs-transport-selftest] FAIL (...)` + probe `0x2101`.
void NfsTransportSelfTest();

} // namespace duetos::net::nfs
