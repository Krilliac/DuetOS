#pragma once

#include "net/nfs_transport.h"
#include "net/smb2.h"
#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS - SMB2 over direct TCP (MS-SMB2 2.1, port 445): the live transport
 * behind `Smb2Transport`, and the connect -> NEGOTIATE -> SESSION_SETUP ->
 * TREE_CONNECT -> register sequence the shell `mount -t smb2` runs.
 *
 * The SMB2 client already frames every PDU with the 4-byte direct-TCP header
 * (Smb2EncodeNetbiosHeader) and reads exact byte counts, so the transport is a
 * plain byte stream: `read` returns 1..len bytes, `write` 1..len bytes, and
 * anything <= 0 fails the call.
 *
 * Socket backend: the generic socket ops table the NFS transport defined
 * (`nfs::NfsNetOps`: non-blocking send/recv returning -EAGAIN, a sleeping
 * readable-poll, a monotonic tick counter). The kernel passes
 * `nfs::MakeKernelNfsNetOps()`; host tests pass a fake.
 *
 * Timeouts: a read or write that makes no progress for `timeout_ticks`
 * fails. A failure is sticky (`Smb2TcpSession::failed`): the byte stream is
 * then out of step with the PDU framing, so every later read and write fails
 * at once instead of parsing the middle of a reply. The mount is dead until
 * it is detached and mounted again.
 *
 * Ownership: an `Smb2TcpSession` is caller-owned. A registered SMB2 mount's
 * client points at it (`Smb2Transport::ctx`), so it must stay at a fixed
 * address from `Smb2TcpMount` until `Smb2UnregisterMount` has returned; only
 * then may `Smb2TcpClose` run. It is neither copyable in a useful sense nor
 * shared between mounts.
 *
 * Threading: task context only (the socket backend sleeps). One session is
 * driven by one SMB2 client; the mount registry's per-slot lock serializes
 * calls on a registered mount. Zero heap allocation; stack frames < 4 KiB.
 */

namespace duetos::net::smb2
{

inline constexpr u16 kSmb2DirectTcpPort = 445u;
inline constexpr u64 kSmb2TcpDefaultTimeoutTicks = 1000u; // 10 s at 100 Hz
/// Hard bound on poll/retry passes per read or write, so a backend whose
/// clock never advances cannot spin forever.
inline constexpr u32 kSmb2TcpMaxPollIters = 65536u;

using Smb2NetOps = nfs::NfsNetOps;

struct Smb2TcpSession
{
    Smb2NetOps ops = {};
    i32 sock = -1;
    bool connected = false;
    bool failed = false; // sticky: the stream is out of step (timeout, EOF, error)
    u64 timeout_ticks = kSmb2TcpDefaultTimeoutTicks;
    u64 bytes_sent = 0u;
    u64 bytes_received = 0u;
};

/// Open a TCP socket and connect it to `server:port`. On failure the socket
/// is released and the session is left closed. `timeout_ticks == 0` selects
/// the default. Refuses an already-connected session.
bool Smb2TcpConnect(Smb2TcpSession* session, const Smb2NetOps& ops, Ipv4Address server, u16 port,
                    u64 timeout_ticks = kSmb2TcpDefaultTimeoutTicks);

/// Release the socket (idempotent). Must not run while an SMB2 mount that
/// uses this session is still registered.
void Smb2TcpClose(Smb2TcpSession* session);

/// The `Smb2Transport` that reads and writes `session`'s socket.
Smb2Transport Smb2TcpTransport(Smb2TcpSession* session);

struct Smb2TcpMountParams
{
    const char* name = nullptr;         // registry name (unique)
    const char* mount_point = nullptr;  // e.g. "/smb/share"
    const char* server_label = nullptr; // UNC host part, e.g. "10.0.2.2"
    const char* share = nullptr;        // UNC share name, no slashes
    Ipv4Address server_ip = {};
    u16 port = kSmb2DirectTcpPort;
    u64 timeout_ticks = kSmb2TcpDefaultTimeoutTicks;
    bool read_only = true;
};

enum class Smb2TcpMountError : u8
{
    kNone = 0,
    kBadParams = 1,
    kConnect = 2,
    kNegotiate = 3,
    kAuth = 4, // SESSION_SETUP failed (bad credentials, or a signing refusal)
    kTreeConnect = 5,
    kRegistry = 6, // mount table full, or the name / mount point is taken
};

/// Connect `session`, negotiate, authenticate with `creds` (NTLMv2, signing
/// required), tree-connect `\\server_label\share` and register the mount.
/// Returns the SMB2 mount handle, or `kSmb2InvalidHandle` with the socket
/// closed and every key copy wiped. `out_error` / `out_client_error` (when
/// non-null) say which step failed and, for a signing refusal, why.
u32 Smb2TcpMount(Smb2TcpSession* session, const Smb2NetOps& ops, const Smb2TcpMountParams& params,
                 const Smb2Credentials& creds, Smb2TcpMountError* out_error = nullptr,
                 Smb2Error* out_client_error = nullptr);

} // namespace duetos::net::smb2
