#pragma once

#include "net/tls.h"
#include "net/tls13.h"
#include "util/types.h"

/*
 * DuetOS — TLS-over-transport driver (the glue that makes HTTPS
 * bytes actually flow).
 *
 * kernel/net/tls.h provides a COMPLETE but pure-functional TLS 1.2
 * client state machine, and kernel/net/tls13.h a TLS 1.3 (RFC 8446)
 * one: they tell the caller which bytes to send and consume the bytes
 * the server sent, but never touch a socket. This module is the
 * missing I/O loop: it offers TLS 1.3 and TLS 1.2 in ONE ClientHello,
 * looks at the server's ServerHello, and drives whichever protocol the
 * server picked (TLS 1.2 RSA key exchange stays the fallback, with the
 * RFC 8446 §4.1.3 downgrade sentinel checked) to Established over a
 * caller-supplied byte transport, then exposes a simple send / recv /
 * close surface for application data.
 *
 * The transport is abstracted (TlsTransport) so the SAME driver runs
 * over:
 *   - a real net::Socket (TlsSocketConnect — what the browser uses), or
 *   - an in-memory pipe (the boot self-test's loopback handshake).
 *
 * Trust model: this module does NOT reimplement crypto and does NOT
 * itself validate the server certificate chain. It parses the full
 * server Certificate message (leaf + intermediates) and hands it to a
 * decoupled verifier hook (CertVerifyFn) so the x509 chain-validation
 * module can be wired in without this file depending on it. Until a
 * verifier is installed the driver FAILS CLOSED (refuses the chain) —
 * see RunCertVerifier in tls_socket.cpp.
 *
 * Threading: TlsSocketState is caller-owned. No global mutable state
 * except the process-wide verifier hook (set once at init). Safe from
 * any context that can do AES + RSA + SHA-256 and block on the
 * transport's read/write.
 */

namespace duetos::net::tls
{

/// Byte transport the driver moves handshake + application records
/// over. `read` blocks until at least one byte is available and
/// returns the count read (>0), 0 on orderly EOF, or <0 on error.
/// `write` writes all `len` bytes and returns `len` on success or <0
/// on error. `ctx` is opaque driver-defined state (a socket index, a
/// pipe-pair pointer, ...).
struct TlsTransport
{
    i64 (*read)(void* ctx, u8* buf, u32 len);
    i64 (*write)(void* ctx, const u8* buf, u32 len);
    void* ctx;
};

/// Certificate-verify hook. Called once, right after the server's
/// Certificate message is parsed and the full chain DER is available.
/// Returns true to accept the chain, false to abort the handshake.
///
///   leaf_der / leaf_len   The server's leaf certificate, DER.
///   chain_ders / chain_lens / chain_count
///                         The intermediate certificates the server
///                         sent after the leaf, in wire order (each a
///                         DER pointer into the handshake buffer). May
///                         be empty (count 0, ptrs nullptr) when the
///                         server presented only a leaf.
///   hostname              NUL-terminated dialed hostname (SNI).
///   ctx                   The opaque pointer registered alongside.
///
/// Decoupled on purpose: this header has NO dependency on the x509
/// module — the pointer/length-array shape deliberately mirrors
/// net::x509::Verify's intermediate-chain parameters so the browser's
/// adapter forwards them 1:1 without this header pulling in
/// crypto/x509.h.
using CertVerifyFn = bool (*)(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                              u32 chain_count, const char* hostname, void* ctx);

/// Install the process-wide certificate verifier. Pass nullptr to
/// fall back to the permissive default (accept-any + one warning).
/// Set once during init; not synchronised against concurrent
/// handshakes.
void TlsSocketSetVerifier(CertVerifyFn fn, void* ctx);

/// Driver state: an established (or in-flight) TLS connection bound
/// to a transport. Caller-owned; one per logical HTTPS connection.
struct TlsSocketState
{
    Connection conn;
    TlsTransport transport;
    char hostname[256];
    /// Negotiated protocol: kVersionTls12 / kVersionTls13 once Established, 0
    /// before / after a failed handshake or TlsSocketClose.
    u16 version;
    /// Record-layer keys of an established TLS 1.3 connection (`t13.active`).
    /// For TLS 1.3 `conn.state` is also set to Established so legacy
    /// `ConnectionIsEstablished(&s.conn)` checks keep working, but the
    /// TLS 1.2 key fields of `conn` are wiped and unused.
    Tls13Session t13;
};

/// Run the full handshake over `transport` to completion. The ClientHello
/// offers TLS 1.3 (TLS_AES_128_GCM_SHA256 / x25519) AND TLS 1.2
/// (TLS_RSA_WITH_AES_128_GCM_SHA256); the driver then follows the server's
/// choice:
///   - TLS 1.3 (supported_versions == 0x0304): encrypted EncryptedExtensions
///     / Certificate / CertificateVerify / Finished, verified through the
///     installed CertVerifyFn, then application keys. `pms` is unused.
///   - TLS 1.2: the existing RSA key-exchange path, unchanged. A TLS 1.2 /
///     1.1 ServerHello carrying the RFC 8446 §4.1.3 downgrade sentinel
///     aborts the handshake.
///   - TLS 1.3: supports HelloRetryRequest (RFC 8446 §4.1.4 / §4.4.1, single
///     retry with cookie echo and synthetic message_hash transcript) and
///     session resumption via NewSessionTicket + PSK + PSK binder when
///     `hostname` matches a cached ticket; falls back cleanly to 1-RTT full
///     handshake if the server ignores the offered PSK.
///   - Anything else unrecognised fails closed.
/// Emits the ClientHello (with SNI = hostname), loops reading server
/// records and writing what the state machine emits until Established
/// (server Finished verified) or failure.
///
/// `client_random` (32 bytes) and `pms` (48 bytes, first two = 0x03
/// 0x03) are caller-supplied CSPRNG material — same contract as
/// ConnectionStart. The x25519 ephemeral key and the 32-byte
/// legacy_session_id are drawn from the kernel CSPRNG here. Returns true
/// on Established, false on any handshake / transport / verify failure
/// (state ends Failed).
bool TlsSocketHandshake(TlsSocketState* s, const TlsTransport& transport, const char* hostname,
                        const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes]);

/// As TlsSocketHandshake, but with caller-supplied (deterministic, for
/// tests) x25519 private key and 32-byte legacy_session_id. Production
/// callers use TlsSocketHandshake.
bool TlsSocketHandshakeWithKeys(TlsSocketState* s, const TlsTransport& transport, const char* hostname,
                                const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes],
                                const u8 x25519_private[kTls13X25519Bytes],
                                const u8 session_id[kTls13MaxSessionIdBytes]);

/// Encrypt + transmit one application-data payload. Only valid after
/// a successful handshake. Returns bytes of plaintext sent (== len)
/// or <0 on error.
i64 TlsSocketSend(TlsSocketState* s, const u8* pt, u32 len);

/// Read + decrypt one inbound application-data record into `buf`.
/// Returns plaintext bytes written (>0), 0 on orderly EOF (TCP EOF or a
/// TLS close_notify), or <0 on error. TLS 1.2: one record per call (the
/// record must fit in `cap`). TLS 1.3: stream semantics — handshake-type
/// records (NewSessionTicket, KeyUpdate) are consumed transparently, and a
/// record whose plaintext exceeds `cap` is delivered across successive calls
/// (nothing is lost; the tail is buffered inside `s`).
i64 TlsSocketRecv(TlsSocketState* s, u8* buf, u32 cap);

/// Tear the connection down: marks the state machine Failed so a stale
/// state can't be reused and wipes every traffic secret / key (TLS 1.2
/// master secret + write keys, TLS 1.3 traffic secrets + keys, and
/// resumption master secret); the underlying transport (socket) is owned
/// and closed by the caller.
void TlsSocketClose(TlsSocketState* s);

/// Clear and zeroise all cached TLS 1.3 session resumption tickets.
void TlsSocketClearSessionCache();

/// net::Socket-backed convenience: open a TCP socket to (ip, port),
/// then drive the TLS handshake with SNI = host. On success, fills
/// `s` (whose transport reads/writes the socket) and returns the
/// socket pool index; on failure returns -1 and releases any socket
/// it opened. The caller owns the returned socket index and must
/// SocketRelease it after TlsSocketClose.
i32 TlsSocketConnect(TlsSocketState* s, const char* host, u32 ip_be, u16 port);

/// Boot self-test: the fast TLS 1.3 self-test (Tls13SelfTest), then an
/// in-memory TLS 1.2 loopback handshake (client driver vs. a server half
/// built from the same tls.h primitives) plus an app-data round-trip both
/// directions. Emits "[net/tls-selftest] PASS (rfc8446 tls13)" and
/// "[tls-socket-selftest] PASS (...)" on success.
void TlsSocketSelfTest();

} // namespace duetos::net::tls
