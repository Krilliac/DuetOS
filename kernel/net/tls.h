#pragma once

#include "crypto/aes_gcm.h"
#include "crypto/sha256.h"
#include "crypto/x509.h"
#include "net/ec.h"
#include "util/types.h"

/*
 * DuetOS — TLS 1.2 client (Tier 1 scaffold).
 *
 * TLS 1.3 (RFC 8446) lives next door in net/tls13.{h,cpp}; the driver in
 * net/tls_socket.cpp offers both in one ClientHello and falls back to this
 * TLS 1.2 state machine when the server answers with TLS 1.2. This module
 * also owns the shared record/handshake framing helpers and the Rust-backed
 * ingress parsers' C++ wrappers.
 *
 * TLS 1.2 client per RFC 5246 / RFC 5288 / RFC 5289 / RFC 8422, supporting:
 *   - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B, X25519)
 *   - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   (0xC02F, X25519)
 *   - TLS_RSA_WITH_AES_128_GCM_SHA256         (0x009C, fallback)
 *   - 96-bit explicit IV (TLS 1.2 GCM record-layer convention)
 *   - 128-bit AEAD tag
 *   - No client certificate
 *   - SNI + supported_groups + ec_point_formats + signature_algorithms
 *
 * Trust model: v0 accepts ANY server certificate without
 * validation. The roadmap (wiki/networking/TLS-Roadmap.md)
 * Tier 3 is what wires real chain validation against a bundled
 * root store. The scaffold here makes the calling code see a
 * TLS connection; turning it into a cryptographically trusted
 * channel is a follow-on.
 *
 * Threading: the Connection struct is caller-owned. No global
 * state. Safe from any context that can do AES + RSA + SHA-256.
 *
 * I/O surface: pure-functional state transitions. The caller
 * is responsible for moving bytes between this module and a
 * socket — Tls{Step}Bytes returns the next plaintext bytes to
 * send; the caller feeds incoming bytes back via TlsFeed. This
 * keeps the TLS layer unit-testable without a real socket.
 */

namespace duetos::net::tls
{

inline constexpr u16 kVersionTls12 = 0x0303;
inline constexpr u16 kCipherTlsRsaAes128GcmSha256 = 0x009C;        // RFC 5288
inline constexpr u16 kCipherTlsEcdheEcdsaAes128GcmSha256 = 0xC02B; // RFC 5289
inline constexpr u16 kCipherTlsEcdheRsaAes128GcmSha256 = 0xC02F;   // RFC 5289

inline constexpr u16 kSigSchemeRsaPkcs1Sha256 = 0x0401;
inline constexpr u16 kSigSchemeEcdsaSecp256r1Sha256 = 0x0403;
inline constexpr u16 kSigSchemeRsaPkcs1Sha384 = 0x0501;
inline constexpr u16 kSigSchemeEcdsaSecp384r1Sha384 = 0x0503;
inline constexpr u16 kSigSchemeRsaPssRsaeSha256 = 0x0804;

inline constexpr u32 kX25519KeyBytes = 32;

// secp256r1 (NIST P-256) named group, RFC 8422 section 5.1.1 / RFC 8446 section 4.2.7. Peer and own public keys
// travel as the 65-byte uncompressed point 0x04||X||Y; the private scalar is 32 bytes big-endian.
inline constexpr u16 kNamedGroupX25519 = 0x001D;
inline constexpr u16 kNamedGroupSecp256r1 = 0x0017;
inline constexpr u32 kP256PointBytes = 65;
inline constexpr u32 kP256ScalarBytes = 32;

// supported_groups the client offers, in preference order. Every ClientHello builder (TLS 1.2-only in tls.cpp, the
// TLS 1.3-capable ones in tls13.cpp) writes this one list so they cannot diverge.
// GAP: secp384r1 is not offered - no constant-time P-384 ECDH exists, so it is never advertised.
inline constexpr u16 kClientSupportedGroups[] = {kNamedGroupX25519, kNamedGroupSecp256r1};

inline constexpr bool IsEcdheCipher(u16 cipher)
{
    return cipher == kCipherTlsEcdheEcdsaAes128GcmSha256 || cipher == kCipherTlsEcdheRsaAes128GcmSha256;
}

inline constexpr u8 kContentChangeCipherSpec = 20;
inline constexpr u8 kContentAlert = 21;
inline constexpr u8 kContentHandshake = 22;
inline constexpr u8 kContentApplicationData = 23;

// RFC 5246 §6.2.3: a TLSCiphertext fragment MUST NOT exceed 2^14 + 2048
// bytes; a larger length field is a fatal record_overflow. kTls12RecordMax is
// the largest legal TLS 1.2 wire record (header + fragment).
inline constexpr u32 kTls12MaxCiphertext = 16384 + 2048;
inline constexpr u32 kTls12RecordMax = 5 + kTls12MaxCiphertext;

inline constexpr u8 kHandshakeClientHello = 1;
inline constexpr u8 kHandshakeServerHello = 2;
inline constexpr u8 kHandshakeCertificate = 11;
inline constexpr u8 kHandshakeServerKeyExchange = 12;
inline constexpr u8 kHandshakeServerHelloDone = 14;
inline constexpr u8 kHandshakeCertificateStatus = 22; // RFC 6066 sec. 8 (TLS 1.2 OCSP staple)
inline constexpr u8 kHandshakeClientKeyExchange = 16;
inline constexpr u8 kHandshakeFinished = 20;

inline constexpr u32 kClientRandomBytes = 32;
inline constexpr u32 kServerRandomBytes = 32;
inline constexpr u32 kPreMasterSecretBytes = 48;
inline constexpr u32 kMasterSecretBytes = 48;
inline constexpr u32 kVerifyDataBytes = 12;

inline constexpr u32 kAesGcmKeyBytes = 16;    // matches crypto::kAes128KeyBytes
inline constexpr u32 kAesGcmFixedIvBytes = 4; // RFC 5288 §3 — fixed_iv_length
inline constexpr u32 kAesGcmExplicitIvBytes = 8;

// Total derived material per RFC 5246 §6.3:
//   key_block = PRF(master_secret, "key expansion",
//                   ServerRandom || ClientRandom)
// For GCM: mac_key_length = 0, key_length = 16, iv_length = 4
//   -> key_block = 2*0 + 2*16 + 2*4 = 40 bytes
inline constexpr u32 kKeyBlockBytes = 2 * kAesGcmKeyBytes + 2 * kAesGcmFixedIvBytes;

/// Run TLS 1.2 PRF P_SHA256 (RFC 5246 §5):
///   PRF(secret, label, seed) = P_SHA256(secret, label || seed)
/// `out_len` is the number of output bytes the caller wants.
void TlsPrfSha256(const u8* secret, u32 secret_len, const char* label, const u8* seed, u32 seed_len, u8* out,
                  u32 out_len);

/// Compute key_block from master_secret + (server_random,
/// client_random). RFC 5246 §6.3. Caller passes a buffer of
/// `kKeyBlockBytes` bytes.
void TlsKeyBlock(const u8 master_secret[kMasterSecretBytes], const u8 server_random[kServerRandomBytes],
                 const u8 client_random[kClientRandomBytes], u8 key_block[kKeyBlockBytes]);

/// Compute the master secret from a 48-byte RSA pre-master secret and the
/// two nonces. RFC 5246 §8.1.
void TlsMasterSecret(const u8 pms[kPreMasterSecretBytes], const u8 client_random[kClientRandomBytes],
                     const u8 server_random[kServerRandomBytes], u8 master_secret[kMasterSecretBytes]);

/// Compute the master secret from an arbitrary-length pre-master secret
/// (48 bytes for RSA key exchange, 32 bytes for X25519 ECDHE per RFC 8422 §5.10).
void TlsMasterSecretEx(const u8* pms, u32 pms_len, const u8 client_random[kClientRandomBytes],
                       const u8 server_random[kServerRandomBytes], u8 master_secret[kMasterSecretBytes]);

/// Compute the Finished message's verify_data per RFC 5246 §7.4.9.
///   verify_data = PRF(master_secret, finished_label,
///                     SHA-256(handshake_messages))[0..12]
/// `is_client` selects "client finished" vs "server finished".
void TlsFinishedVerifyData(const u8 master_secret[kMasterSecretBytes], const u8 transcript_hash[32], bool is_client,
                           u8 verify_data[kVerifyDataBytes]);

/// Build a ClientHello body (just the body bytes — the
/// containing handshake header and record header are added by
/// the record-framing helpers). Writes ASCII-shaped TLS 1.2
/// ClientHello with our single cipher suite and an empty
/// extensions list.
///
/// `client_random` is the 32-byte random the caller has seeded
/// (caller pulls entropy from the kernel CSPRNG).
///
/// Returns the number of bytes written, or 0 if `cap` is too
/// small.
u32 TlsBuildClientHelloBody(const u8 client_random[kClientRandomBytes], u8* dst, u32 cap);

/// Same as `TlsBuildClientHelloBody`, but appends a Server Name
/// Indication (SNI) extension (RFC 6066 §3) carrying
/// `hostname` as the host_name entry. Required by most
/// modern HTTPS servers (CDNs typically refuse the handshake
/// without it). Pass nullptr / "" for `hostname` to fall back
/// to the no-extensions form.
u32 TlsBuildClientHelloBodyWithSni(const u8 client_random[kClientRandomBytes], const char* hostname, u8* dst, u32 cap);

/// Wrap a payload as a TLS record (RFC 5246 §6.2.1):
///   type | version | length | payload
/// `type` is one of the kContent* constants. Returns the total
/// record length in bytes, or 0 if `cap` is insufficient.
u32 TlsWrapRecord(u8 type, const u8* payload, u32 payload_len, u8* dst, u32 cap);

/// Wrap a handshake message inside a record. Pre-pends the
/// handshake-header (1-byte type + 3-byte length) and then
/// `TlsWrapRecord` with type kContentHandshake.
u32 TlsWrapHandshake(u8 hs_type, const u8* body, u32 body_len, u8* dst, u32 cap);

// ---- record / handshake message peek ---------------------------

/// Parsed TLS record header. Slice into the caller's input
/// buffer — `payload` points to the first byte AFTER the
/// 5-byte record header.
struct RecordView
{
    u8 type;
    u16 version;
    u16 length; // record payload length
    const u8* payload;
};

/// Parse one record header out of `buf[0..len)`. Returns true
/// on success and populates `out`. Does NOT validate the
/// payload length against `len`; callers do `len >= 5 +
/// out.length` before consuming.
bool TlsPeekRecord(const u8* buf, u32 len, RecordView* out);

/// Parsed handshake header. Slice into the caller's input
/// buffer — `body` points to the first byte AFTER the 4-byte
/// handshake header.
struct HandshakeView
{
    u8 type;
    u32 length; // 24-bit handshake-body length
    const u8* body;
};

/// Parse the 4-byte handshake header from `buf[0..len)`. The
/// caller must have already extracted the record-layer
/// payload (e.g. via TlsPeekRecord).
bool TlsPeekHandshake(const u8* buf, u32 len, HandshakeView* out);

// ---- server-side handshake-message parsers ---------------------

/// Parse a ServerHello body (RFC 5246 §7.4.1.3) — the bytes
/// AFTER the handshake header (HandshakeView::body). Extracts
/// the server_random and the selected cipher suite. Returns
/// true on a well-formed message + a cipher suite we
/// recognise (0xC02B ECDHE-ECDSA, 0xC02F ECDHE-RSA, or 0x009C RSA).
bool TlsParseServerHello(const u8* body, u32 len, u8 server_random[kServerRandomBytes], u16* out_cipher);

/// Parsed TLS 1.2 ServerKeyExchange body (RFC 4492 §5.4 / RFC 8422 §5.4)
/// for ephemeral X25519 or secp256r1 key exchange. `signature` aliases the caller's
/// `body` buffer; `params_len` is the byte length of `ServerECDHParams`
/// at `body[0..params_len]` (36 for X25519, 69 for secp256r1).
struct ServerKeyExchangeView
{
    u16 named_curve;
    u16 sig_scheme;
    u32 params_len;
    u16 sig_len;
    u8 point_len; // 32 (x25519) or 65 (secp256r1 uncompressed)
    u8 server_pubkey[kP256PointBytes];
    const u8* signature;
};

/// Parse a ServerKeyExchange message body via the bounds-checked Rust
/// ingress parser (`duetos_tls_parse_server_key_exchange`). Accepts only
/// `curve_type == 3`, `named_curve == 0x001D` (x25519, 32-byte key) or 0x0017 (secp256r1, 65-byte uncompressed point),
/// non-zero signature length, and exact fit to end of `body`.
bool TlsParseServerKeyExchange(const u8* body, u32 len, ServerKeyExchangeView* out);

/// Parse a Certificate message body (RFC 5246 §7.4.2). Returns
/// a slice over the LEAF certificate's DER bytes (the first
/// cert in the chain). The DER blob can be handed to
/// crypto::x509::Parse to extract the server's public key.
bool TlsParseCertificateLeaf(const u8* body, u32 len, const u8** out_leaf_der, u32* out_leaf_len);

/// Confirm a ServerHelloDone message body is well-formed.
/// Body must be exactly 0 bytes; the only check is `len == 0`.
bool TlsParseServerHelloDone(const u8* body, u32 len);

/// Parse a TLS 1.2 CertificateStatus body (RFC 6066 sec. 8): status_type must be
/// ocsp(1) and the u24-length OCSPResponse must exactly fill the body and be
/// non-empty. `*out_ocsp_der` aliases `body`. Returns false on any mismatch.
bool TlsParseCertificateStatus(const u8* body, u32 len, const u8** out_ocsp_der, u32* out_ocsp_len);

/// Build the ClientKeyExchange body for TLS 1.2 ECDHE over X25519
/// (RFC 8422 §5.7): 1-byte length (0x20) followed by the 32-byte client
/// ephemeral X25519 public key (33 bytes total). Returns 33 or 0.
u32 TlsBuildClientKeyExchangeEcdheBody(const u8 client_x25519_pub[kX25519KeyBytes], u8* dst, u32 cap);

/// Build the ClientKeyExchange body for TLS 1.2 ECDHE over secp256r1 (RFC 8422 §5.7): 1-byte length (0x41) followed
/// by the 65-byte uncompressed client point (66 bytes total). Returns 66, or 0 for a null argument, a short buffer,
/// or a point that does not start with the uncompressed marker 0x04.
u32 TlsBuildClientKeyExchangeEcdheP256Body(const u8 client_p256_pub[kP256PointBytes], u8* dst, u32 cap);

// ---- client outbound: ClientKeyExchange ------------------------

/// Build the ClientKeyExchange body for a TLS_RSA cipher suite
/// (RFC 5246 §7.4.7.1):
///   struct {
///       opaque encrypted_pre_master_secret<0..2^16-1>;
///   } ClientKeyExchange;
///
/// The encrypted PMS is `pms` PKCS#1 v1.5 type-2 padded to the
/// server's RSA modulus width, then ModExp(server_e, server_n).
/// `random_fill` generates the non-zero padding bytes (one byte
/// per call, must be non-zero). v0 callers pass
/// duetos::core::RandomU64-backed wrappers.
///
/// Returns the body length on success (2-byte len + modulus
/// bytes), 0 on any failure (bad cap, RSA reject, etc.).
using RandomByteFn = u8 (*)();
u32 TlsBuildClientKeyExchangeBody(const crypto::RsaPublicKey& server_rsa, const u8 pms[kPreMasterSecretBytes],
                                  RandomByteFn random_nonzero_byte, u8* dst, u32 cap);

/// PKCS#1 v1.5 type-2 encrypt of a message into a buffer at the
/// modulus width. Exposed separately so the padding logic is
/// unit-testable without going through ModExp. Pads the EM to
/// `k.n_bytes` and writes to `dst[0..k.n_bytes)`. Caller still
/// has to do the ModExp to produce the ciphertext.
bool Pkcs1V15Type2Pad(const crypto::RsaPublicKey& k, const u8* msg, u32 msg_len, RandomByteFn random_nonzero_byte,
                      u8* dst);

// ---- handshake transcript hash ---------------------------------

/// Running SHA-256 over the handshake transcript. RFC 5246 §7.4.9
/// requires the Finished verify_data to be computed against a
/// hash of "all handshake messages sent or received in
/// chronological order" with their 4-byte handshake headers but
/// no record-layer framing. This wrapper exists so the call
/// site can keep state inside a Connection struct without
/// reaching into Sha256Ctx directly.
struct Transcript
{
    crypto::Sha256Ctx ctx;
};

void TranscriptInit(Transcript* t);

/// Mix one handshake message into the transcript. `msg` must
/// include the 4-byte handshake header (type + 24-bit length)
/// followed by the body — i.e. exactly what
/// `TlsWrapHandshake` produces from offset 5 onwards.
void TranscriptUpdate(Transcript* t, const u8* msg, u32 len);

/// Snapshot the current transcript hash without disturbing
/// the running state. Lets callers compute Finished
/// verify_data and then continue feeding subsequent messages
/// (the server's Finished, for instance).
void TranscriptSnapshot(const Transcript* t, u8 out[32]);

// ---- Finished message -----------------------------------------

/// Build a complete wire-format Finished record. Composes:
///   1. Snapshot the transcript hash.
///   2. Derive verify_data (12 bytes) via TlsFinishedVerifyData.
///   3. Frame it as a Finished handshake message
///        [type=0x14, 24-bit length=0x0c, verify_data...]
///      (16 bytes total, header + body).
///   4. Encrypt that as a TLS 1.2 record under (write_key,
///      write_iv_salt, seq_num) using TlsEncryptRecord.
///
/// Caller is responsible for incrementing the sequence number
/// after this call AND for mixing the 16-byte unencrypted
/// Finished message into the transcript afterwards (so the
/// matching server Finished verifies against the same
/// transcript snapshot).
///
/// Returns the on-wire record length, or 0 on capacity / arg
/// failure.
u32 TlsBuildEncryptedFinished(const u8 master_secret[kMasterSecretBytes], const Transcript& transcript,
                              const u8 write_key[kAesGcmKeyBytes], const u8 write_iv_salt[kAesGcmFixedIvBytes],
                              u64 seq_num, bool is_client, u8* dst, u32 cap);

/// Verify a server Finished record under the server's keys.
/// `record_bytes` is the encrypted wire-format record. The
/// helper decrypts it, confirms the inner handshake is a
/// 16-byte Finished message, computes the expected
/// verify_data from `transcript` + master_secret with the
/// "server finished" label, and constant-time-compares.
/// Returns true on a valid match.
bool TlsVerifyEncryptedServerFinished(const u8 master_secret[kMasterSecretBytes], const Transcript& transcript,
                                      const u8 read_key[kAesGcmKeyBytes], const u8 read_iv_salt[kAesGcmFixedIvBytes],
                                      u64 seq_num, const u8* record_bytes, u32 record_len);

// ---- Connection state machine ----------------------------------

enum class State : u8
{
    Init = 0,
    SentClientHello,
    RecvServerHelloBundle, // got ServerHello + Cert + SrvHelloDone
    SentClientKeyAndFinish,
    Established,
    Failed,
};

/// Caller-owned TLS 1.2 client connection. Holds every piece of
/// state across the handshake plus the established-mode read /
/// write keys. The state machine is driven by three calls:
///
///   1. ConnectionStart(c, random, pms, ...) — emits ClientHello
///   2. ConnectionFeed(c, server_bytes, ...) — parses server
///      records and emits the next client bytes (one round-trip
///      at a time)
///   3. After Established: ConnectionEncryptApp /
///      ConnectionDecryptApp for application-data records.
struct Connection
{
    State state;
    u8 client_random[kClientRandomBytes];
    u8 server_random[kServerRandomBytes];
    u8 pre_master_secret[kPreMasterSecretBytes];
    u8 master_secret[kMasterSecretBytes];

    // Derived from key_block (RFC 5246 §6.3). For TLS_RSA_WITH_
    // AES_128_GCM_SHA256: client_key | server_key | client_iv |
    // server_iv (16, 16, 4, 4 bytes).
    u8 client_write_key[kAesGcmKeyBytes];
    u8 server_write_key[kAesGcmKeyBytes];
    u8 client_iv_salt[kAesGcmFixedIvBytes];
    u8 server_iv_salt[kAesGcmFixedIvBytes];

    // Record-layer sequence numbers, per direction. Both reset
    // to 0 immediately after their respective ChangeCipherSpec.
    u64 client_seq;
    u64 server_seq;

    // Running SHA-256 of every handshake message (with the
    // 4-byte handshake header but no record framing).
    Transcript transcript;

    // Pulled from the server's leaf certificate. RSA suites use `server_rsa`
    // (PMS encryption for 0x009C; SKE signature verify for 0xC02F); ECDHE-ECDSA
    // (0xC02B) uses `server_ec_curve` / `server_ec_point` for SKE verification.
    u16 negotiated_cipher;
    crypto::RsaPublicKey server_rsa;
    bool server_ec_present;
    ec::CurveId server_ec_curve;
    ec::Point server_ec_point;
    bool server_hello_seen;
    bool server_cert_seen;
    bool server_key_exchange_seen;
    u16 server_group; // named group of the server ephemeral key (kNamedGroupX25519 / kNamedGroupSecp256r1)
    u8 server_x25519_pub[kX25519KeyBytes];
    u8 server_p256_pub[kP256PointBytes];
    u8 client_x25519_priv[kX25519KeyBytes];
    bool client_x25519_priv_set;
    u8 client_p256_priv[kP256ScalarBytes];
    bool client_p256_priv_set;
    // Set by ConnectionStartWithClientHello (the TLS 1.3-capable path) so
    // DispatchServerHandshake enforces RFC 8446 §4.1.3 downgrade-sentinel
    // rejection even when a hostile peer splits ServerHello across records.
    bool check_tls13_downgrade;

    // Required certificate-body verifier invoked synchronously inside
    // DispatchServerHandshake on the exact reassembled Certificate body
    // whose leaf public key is about to populate `server_rsa` or
    // `server_ec_point` (before EmitClientKeyAndFinish or ServerKeyExchange
    // signature verification can use it). Leaving this nullptr fails closed
    // ("no certificate verifier installed").
    using CertBodyVerifyFn = bool (*)(const u8* cert_body, u32 cert_body_len, const char* hostname, void* ctx);
    CertBodyVerifyFn cert_verify_cb;
    void* cert_verify_ctx;

    // True once ServerHelloDone has been absorbed. This — NOT
    // server_cert_seen — is what ends the server's first flight.
    // TLS record boundaries are independent of handshake-message
    // boundaries (RFC 5246 §6.2.1): the server may send
    // ServerHello, Certificate, and ServerHelloDone as separate
    // records (or coalesce / fragment them arbitrarily). The
    // client must mix EVERY handshake message — including
    // ServerHelloDone — into the transcript before computing its
    // Finished verify_data, or the verify mismatches a real
    // server. See kHsReasmMax below.
    bool server_flight_done;

    // Handshake-message reassembly across record boundaries. A
    // single handshake message (a large Certificate chain, say)
    // can be split across multiple TLS records, and several
    // messages can be coalesced inside one record. We accumulate
    // the raw handshake-stream bytes here and drain complete
    // messages (4-byte header + body) as they become available.
    // Bounded so a hostile peer can't make us buffer unboundedly:
    // one TLS record's plaintext maxes at 2^14, and a v0 RSA cert
    // chain comfortably fits 16 KiB.
    static constexpr u32 kHsReasmMax = 16384;
    u8 hs_reasm[kHsReasmMax];
    u32 hs_reasm_len;

    // Count of the fed server_bytes already absorbed into
    // hs_reasm during the first flight. ConnectionFeed re-feeds
    // the full accumulated buffer each call (see
    // TlsSocketHandshake), so this cursor lets a re-feed skip the
    // records it already consumed instead of double-mixing them
    // into the transcript.
    u32 server_flight_consumed;

    // Hostname the caller asked us to connect to. Captured in
    // ConnectionStart; the cert parser uses this to enforce
    // hostname matching against the leaf cert's subject CN.
    // Empty -> no enforcement (for testing / opt-out paths).
    char expected_hostname[256];

    // RFC 6066 sec. 8 OCSP stapling (TLS 1.2). `status_request_offered` is set
    // by the caller AFTER ConnectionStartWithClientHello when its pre-built
    // ClientHello carries status_request; ConnectionStart never offers it.
    // A CertificateStatus message is accepted only when we offered AND the
    // ServerHello echoed an empty status_request extension, at most once,
    // strictly after Certificate and before ServerKeyExchange /
    // ServerHelloDone. `ocsp_staple_cb` is required whenever a stapled
    // CertificateStatus arrives (nullptr fails closed); it receives the DER
    // OCSPResponse synchronously and returning false aborts the handshake. The
    // DER pointer aliases hs_reasm and is valid only for the call.
    bool status_request_offered;
    bool server_status_request_acked;
    bool cert_status_seen;
    using OcspStapleFn = bool (*)(const u8* ocsp_der, u32 ocsp_len, void* ctx);
    OcspStapleFn ocsp_staple_cb;
    void* ocsp_staple_ctx;

    // Last error message, valid when state == Failed. Pointer
    // into a static literal — never freed.
    const char* err;
};

/// Initialise + emit ClientHello. Caller passes:
///   client_random: 32 bytes of CSPRNG output
///   pms          : 48 bytes — first two bytes MUST be 0x03 0x03
///                  (the client's offered TLS version, per
///                  RFC 5246 §7.4.7.1). Remaining 46 are
///                  caller-supplied entropy.
///   hostname     : optional SNI hostname; pass nullptr / ""
///                  to fall back to the no-SNI shape (most
///                  modern CDNs reject that — pass a name
///                  whenever possible).
///
/// Writes the ClientHello record bytes to `out` and returns the
/// length. Advances state to SentClientHello.
u32 ConnectionStart(Connection* c, const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes],
                    const char* hostname, u8* out, u32 cap);

/// Same as ConnectionStart, but the ClientHello is supplied by the
/// caller as a complete handshake message (`ch_msg` = type 0x01 | u24
/// length | body, exactly `ch_msg_len` bytes) instead of being built
/// here. The message is mixed into the transcript and wrapped as the
/// record returned in `out`. This is how the TLS 1.3-capable client
/// (net/tls13.h) offers 1.3 AND 1.2 in one ClientHello yet still falls
/// back to this state machine when the server answers with TLS 1.2: the
/// transcript then covers the exact bytes that went on the wire.
/// `client_random` MUST be the random embedded in `ch_msg`.
u32 ConnectionStartWithClientHello(Connection* c, const u8 client_random[kClientRandomBytes],
                                   const u8 pms[kPreMasterSecretBytes], const char* hostname, const u8* ch_msg,
                                   u32 ch_msg_len, u8* out, u32 cap);

/// Seed the client's ephemeral X25519 private key for TLS 1.2 ECDHE suites
/// (0xC02B / 0xC02F). Must be called after ConnectionStart /
/// ConnectionStartWithClientHello before feeding an ECDHE server flight;
/// wiped immediately after deriving the master secret and in
/// ConnectionWipeSecrets.
void ConnectionSetEcdheKey(Connection* c, const u8 x25519_private[kX25519KeyBytes]);

/// Seed the client's ephemeral secp256r1 private scalar (32-byte big-endian, caller-validated in [1, n-1] by
/// rejection sampling; this TU stays RNG-free). Consumed only when the server's ServerKeyExchange selects
/// secp256r1; wiped as soon as the server picks x25519 instead, after the premaster is derived, and in
/// ConnectionWipeSecrets. Returns false (and stores nothing) for an out-of-range scalar.
bool ConnectionSetP256Key(Connection* c, const u8 p256_private[kP256ScalarBytes]);

/// Scrub every secret held by `c` (pre-master, master, write keys / IV
/// salts) and the handshake reassembly buffer. Leaves `state` and `err`
/// untouched so a caller can still report why a connection ended.
void ConnectionWipeSecrets(Connection* c);

/// Feed bytes received from the server. The state machine peels
/// off complete TLS records, advances state, and emits whatever
/// client-side bytes are owed in response. Returns the number of
/// bytes written to `out`. On state == Failed, writes nothing
/// and sets `c->err`.
///
/// Re-feed contract: within one server flight the caller passes the
/// whole accumulated buffer each call, growing it as bytes arrive;
/// it may end anywhere, including mid-header or mid-payload. An
/// incomplete trailing record is not an error — it is left
/// unconsumed until a later call supplies the rest. Within the
/// first flight `c->server_flight_consumed` is the count of leading
/// bytes already absorbed, so a caller may drop them (and zero the
/// field) to keep its buffer one record long. A record whose length
/// field exceeds kTls12MaxCiphertext fails the connection
/// (record_overflow). Bytes after the server Finished record are not
/// consumed; a caller that reads whole records (TlsSocketHandshake)
/// never over-reads past it.
u32 ConnectionFeed(Connection* c, const u8* server_bytes, u32 len, u8* out, u32 cap, RandomByteFn random_nonzero_byte);

/// Encrypt an application-data payload into a wire-format TLS
/// record. Only valid in state == Established. Wraps the payload
/// with TlsEncryptRecord using client_write_key +
/// client_iv_salt + client_seq, then advances client_seq.
/// Returns the on-wire length, or 0 on capacity / state error.
u32 ConnectionEncryptApp(Connection* c, const u8* pt, u32 pt_len, u8* dst, u32 cap);

/// Decrypt one inbound protected record under server_write_key +
/// server_iv_salt + server_seq, then advance server_seq. Returns true
/// with the plaintext in `pt_out` / `*pt_len_out` for application
/// data (a zero-length record is legal and yields 0 bytes).
///
/// When `peer_closed_out` is non-null, an authenticated close_notify
/// alert (RFC 5246 §7.2.1) is an orderly end of stream: returns true
/// with `*pt_len_out = 0`, `*peer_closed_out = true`, and the
/// connection retired (state Failed, err "peer sent close_notify",
/// secrets wiped). Every other content type — any other alert, a
/// HelloRequest, or close_notify when `peer_closed_out` is null — and
/// any AEAD failure is fatal: returns false with the state Failed.
bool ConnectionDecryptApp(Connection* c, const u8* record_bytes, u32 record_len, u8* pt_out, u32 cap, u32* pt_len_out,
                          bool* peer_closed_out = nullptr);

/// True iff the handshake has completed.
inline bool ConnectionIsEstablished(const Connection* c)
{
    return c != nullptr && c->state == State::Established;
}

// ---- record-layer AES-GCM encrypt / decrypt ---------------------

/// Encrypt one TLS 1.2 record. Composes a wire-format record:
///
///   header  : type(1) | version(2) | length(2)
///             where length = 8 + plaintext_len + 16
///   payload : explicit_iv(8) || GCM-ciphertext(plaintext_len)
///                            || GCM-tag(16)
///
/// AAD (per RFC 5288 §3 / RFC 5246 §6.2.3.3) is:
///   seq_num(8 BE) || type(1) || version(2) || plaintext_len(2 BE)
///
/// GCM nonce is implicit_iv(4, the "salt" from key_block) ||
/// explicit_iv(8 — we use the record seq_num, BE). Returns the
/// total wire-format byte count, or 0 on capacity / argument
/// failure.
u32 TlsEncryptRecord(const u8 write_key[kAesGcmKeyBytes], const u8 write_iv_salt[kAesGcmFixedIvBytes], u64 seq_num,
                     u8 content_type, const u8* plaintext, u32 plaintext_len, u8* dst, u32 cap);

/// Decrypt one TLS 1.2 record. `record_bytes` is the full wire-
/// format record starting at the type byte; `record_len` is the
/// total record length (header + 8 explicit_iv + ct + 16 tag).
/// On success, writes the plaintext to `plaintext_out`,
/// populates `*out_plaintext_len` and `*out_content_type`, and
/// returns true. On any failure (bad header, bad length, GCM
/// tag mismatch), returns false without writing partial
/// plaintext.
bool TlsDecryptRecord(const u8 read_key[kAesGcmKeyBytes], const u8 read_iv_salt[kAesGcmFixedIvBytes], u64 seq_num,
                      const u8* record_bytes, u32 record_len, u8* plaintext_out, u32 cap, u32* out_plaintext_len,
                      u8* out_content_type);

void TlsSelfTest();

} // namespace duetos::net::tls
