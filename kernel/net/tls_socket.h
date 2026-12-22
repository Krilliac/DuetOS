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
/// uninstall it: with no verifier every handshake FAILS CLOSED (the
/// chain is refused; see RunCertVerifier). The fn/ctx pair is swapped
/// under the verifier lock, so a concurrent handshake sees either the
/// old pair or the new one, never a mix.
void TlsSocketSetVerifier(CertVerifyFn fn, void* ctx);

/// Install the process-wide "should this read be called off?" hook (nullptr
/// removes it). Reads on sockets opened by TlsSocketConnect, and the
/// revocation fetch inside a handshake, ask it every kStreamRecvPollTicks on
/// the task that is reading; true fails the read, which retires the
/// connection. It must be cheap, must not block, and must return false for
/// tasks it does not know: DoH shares these sockets.
using TlsInterruptFn = bool (*)();
void TlsSocketSetInterruptCheck(TlsInterruptFn fn);

/// Install the process-wide "how long may the peer stay silent?" hook (nullptr
/// removes it), asked once per read on the reading task under the same rules.
/// It answers in ticks; 0 keeps the default, kStreamRecvIdleTicks.
using TlsIdleLimitFn = u64 (*)();
void TlsSocketSetIdleLimit(TlsIdleLimitFn fn);

/// Ask the hook for the calling task. False with no hook installed.
bool TlsSocketInterrupted();

/// The silence limit for the calling task's next read, never 0.
u64 TlsSocketIdleTicks();

// ---------------------------------------------------------------------------
// Certificate revocation (RFC 6960 OCSP stapling + online fallback, RFC 5280
// CRL, RFC 7633 must-staple).
//
// Like the cert verifier, revocation is a decoupled hook so this TU keeps no
// dependency on x509 / HTTP / DNS: kernel/net/tls_revocation.{h,cpp}
// implements the policy and TlsRevocationInstallDefault() installs it. With
// NO checker installed the driver behaves exactly as before (no
// status_request offered, `revocation.state == NotChecked`).
// ---------------------------------------------------------------------------

/// Per-connection revocation verdict, readable by the browser after a
/// handshake (TlsSocketState::revocation).
enum class TlsRevocationState : u8
{
    NotChecked = 0,      // no checker installed, or PSK resumption (no certificate this handshake)
    Good,                // a verified OCSP response / CRL proves the leaf is not revoked
    Revoked,             // verified proof of revocation; handshake aborted (hard fail)
    Unknown,             // responder answered "unknown"; soft fail, connection allowed
    Unavailable,         // no usable revocation data (no staple / URL, fetch failed, bad response); soft fail
    MustStapleViolation, // RFC 7633 must-staple leaf without a valid "good" staple; handshake aborted
};

/// Where the verdict came from.
enum class TlsRevocationSource : u8
{
    None = 0,
    Staple,     // TLS 1.3 CertificateEntry status_request / TLS 1.2 CertificateStatus
    OnlineOcsp, // HTTP OCSP fetch from the leaf's AIA id-ad-ocsp URL
    Crl,        // HTTP CRL fetch from the leaf's CRLDistributionPoints
    Cache,      // a still-fresh earlier verified response for the same CertID
};

struct TlsRevocationInfo
{
    TlsRevocationState state;
    TlsRevocationSource source;
    bool must_staple;   // leaf carries the RFC 7633 status_request TLS Feature
    const char* reason; // static string (never freed); nullptr when Good / NotChecked
};

/// Revocation checker hook table. All callbacks run synchronously on the
/// handshake thread; `st` is a zeroed, caller-(driver-)owned heap block of
/// `state_bytes` bytes that lives for one full handshake. The table itself
/// must have static storage duration.
///   begin     handshake start (after the ClientHello is built).
///   on_chain  the cert verifier ACCEPTED this chain; snapshot what is
///             needed (the DER pointers die with the handshake buffers).
///   on_staple a stapled OCSP response arrived (after on_chain). Return
///             false to abort the handshake (revoked / must-staple invalid).
///   decide    once, before the client commits (TLS 1.3 Finished / TLS 1.2
///             ClientKeyExchange) on a full handshake. May block on an
///             online OCSP / CRL fetch. Fills `*out`; false aborts.
///   end       always called once after begin (success or failure).
struct TlsRevocationChecker
{
    u32 state_bytes;
    void (*begin)(void* st, const char* hostname);
    void (*on_chain)(void* st, const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                     u32 chain_count);
    bool (*on_staple)(void* st, const u8* ocsp_der, u32 ocsp_len);
    bool (*decide)(void* st, TlsRevocationInfo* out);
    void (*end)(void* st);
};

/// Install (or with nullptr, remove) the process-wide revocation checker.
/// Every hook pointer in a non-null table must be non-null; an incomplete
/// table is refused (the previous checker stays installed) and false is
/// returned.
bool TlsSocketSetRevocationChecker(const TlsRevocationChecker* checker);

/// Static display name for a TlsRevocationState ("good", "revoked", ...).
const char* TlsRevocationStateName(TlsRevocationState s);

/// Driver state: an established (or in-flight) TLS connection bound
/// to a transport. Caller-owned; one per logical HTTPS connection.
struct TlsSocketState
{
    Connection conn;
    TlsTransport transport;
    char hostname[256];
    /// Revocation verdict of the most recent handshake on this state.
    TlsRevocationInfo revocation;
    /// Negotiated protocol: kVersionTls12 / kVersionTls13 once Established, 0
    /// before / after a failed handshake or TlsSocketClose.
    u16 version;
    /// Record-layer keys of an established TLS 1.3 connection (`t13.active`).
    /// For TLS 1.3 `conn.state` is also set to Established so legacy
    /// `ConnectionIsEstablished(&s.conn)` checks keep working, but the
    /// TLS 1.2 key fields of `conn` are wiped and unused.
    Tls13Session t13;
    /// TLS 1.3 post-handshake message reassembly (RFC 8446 §5.1: a handshake
    /// message may span several handshake records). `post_hs` holds the
    /// buffered prefix (4-byte header + partial body) of one message that did
    /// not end inside its record; `post_hs_len` is its length. A fragmented
    /// NewSessionTicket larger than the buffer is never cacheable
    /// (kTls13MaxTicketBytes), so it is discarded: `post_hs_skip` counts the
    /// bytes of it still to drop. Both are zero whenever no message is open.
    /// Owned by the thread driving TlsSocketRecv; reset on handshake and close.
    static constexpr u32 kPostHsReasmMax = 1024;
    u8 post_hs[kPostHsReasmMax];
    u32 post_hs_len;
    u32 post_hs_skip;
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

/// As TlsSocketHandshakeWithKeys, additionally seeding the ephemeral secp256r1 scalar (32-byte big-endian, validated
/// in [1, n-1]; nullptr = none). The scalar is used only if the server selects secp256r1 (TLS 1.2 ServerKeyExchange
/// or a TLS 1.3 HelloRetryRequest); with none seeded such a selection fails the handshake closed. It is wiped once
/// the protocol version is committed and the key is spent, whichever path is taken.
bool TlsSocketHandshakeWithKeysP256(TlsSocketState* s, const TlsTransport& transport, const char* hostname,
                                    const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes],
                                    const u8 x25519_private[kTls13X25519Bytes],
                                    const u8 session_id[kTls13MaxSessionIdBytes],
                                    const u8* p256_private /* kP256ScalarBytes or nullptr */);

/// Encrypt + transmit one application-data payload. Only valid after
/// a successful handshake. Returns bytes of plaintext sent (== len)
/// or <0 on error.
i64 TlsSocketSend(TlsSocketState* s, const u8* pt, u32 len);

/// Read + decrypt one inbound application-data record into `buf`.
/// Returns plaintext bytes written (>0), 0 on orderly EOF (an authenticated
/// TLS close_notify only), or <0 on error. A transport EOF without
/// close_notify is a possible truncation attack (RFC 8446 §6.1) and returns
/// <0, never 0. Every <0 return on an established connection (transport
/// error, truncated / oversized record, bad MAC, fatal alert, truncation)
/// retires the connection: keys are wiped and later calls fail closed.
/// Both versions have stream semantics: a record whose plaintext exceeds
/// `cap` is delivered across successive calls (nothing is lost; the tail is
/// buffered inside `s`), and empty application records are skipped. TLS 1.3
/// additionally consumes handshake-type records (NewSessionTicket, KeyUpdate)
/// transparently.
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
