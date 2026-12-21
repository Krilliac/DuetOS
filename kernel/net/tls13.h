#pragma once

#include "crypto/rsa.h"
#include "net/ec.h"
#include "net/tls.h"
#include "util/types.h"

/*
 * DuetOS — TLS 1.3 client protocol (RFC 8446).
 *
 * Scope (deliberately narrow, matching the rest of the in-kernel stack):
 *   - Cipher suite   TLS_AES_128_GCM_SHA256 (0x1301)
 *   - Key exchange   X25519 (named group 0x001D), ephemeral or PSK-(EC)DHE
 *                    resumption (`psk_dhe_ke`, RFC 8446 §4.2.9/§4.2.11)
 *   - Key schedule   HKDF-SHA-256, RFC 8446 §7.1, exact label encoding
 *   - Record layer   RFC 8446 §5.2 AEAD protection (TLSInnerPlaintext,
 *                    per-record nonce = iv XOR seq, 5-byte AAD)
 *   - Server auth    CertificateVerify (§4.4.3) with rsa_pss_rsae_sha256
 *                    (0x0804), ecdsa_secp256r1_sha256 (0x0403), or
 *                    ecdsa_secp384r1_sha384 (0x0503); chain trust is decided
 *                    by the caller-supplied verifier hook (full auth) or
 *                    resumption PSK binder/Finished (PSK resumption)
 *   - Finished       §4.4.4 HMAC-SHA-256 with a constant-time compare
 *   - Downgrade      §4.1.3 sentinel detection for TLS 1.2 / 1.1 fallbacks
 *   - Retry          HelloRetryRequest (§4.1.4 / §4.4.1): stateless cookie
 *                    echo, synthetic message_hash transcript replacement, and
 *                    recomputed ClientHello2 PSK binder (second HRR fails closed)
 *   - Resumption     NewSessionTicket (§4.6.1) + PSK key schedule + binder
 *                    (no 0-RTT early data)
 *
 * Wire parsing of every attacker-controlled message goes through the
 * bounds-checked Rust crate in kernel/net/tls_rust/ (duetos_tls13_*); this
 * module owns the cryptographic key schedule, the record layer, and the
 * client state machine.
 *
 * Threading: all state is caller-owned; no globals. Safe from any context
 * that can do AES-GCM + X25519 + RSA/ECDSA verify. The handshake context
 * (Tls13Client) is large (~23 KiB) — allocate it off-stack.
 */

namespace duetos::net::tls
{

inline constexpr u16 kVersionTls13 = 0x0304;
inline constexpr u16 kCipherTlsAes128GcmSha256 = 0x1301; // RFC 8446 Appendix B.4
inline constexpr u16 kGroupX25519 = 0x001D;
inline constexpr u16 kGroupSecp256r1 =
    0x0017; // RFC 8446 §4.2.7; offered in supported_groups, key_share only after an HRR
inline constexpr u16 kSigRsaPssRsaeSha256 = 0x0804;
inline constexpr u16 kSigEcdsaSecp256r1Sha256 = 0x0403;
inline constexpr u16 kSigEcdsaSecp384r1Sha384 = 0x0503;
inline constexpr u16 kSigEcdsaSecp521r1Sha512 = 0x0603;

inline constexpr u8 kHandshakeNewSessionTicket = 4;
inline constexpr u8 kHandshakeEndOfEarlyData = 5;
inline constexpr u8 kHandshakeEncryptedExtensions = 8;
inline constexpr u8 kHandshakeCertificateRequest = 13;
inline constexpr u8 kHandshakeCertificateVerify = 15;
inline constexpr u8 kHandshakeKeyUpdate = 24;

inline constexpr u16 kExtStatusRequest = 0x0005;
inline constexpr u16 kExtAlpn = 0x0010;
inline constexpr u16 kExtEarlyData = 0x002A;
inline constexpr u16 kExtPreSharedKey = 0x0029;
inline constexpr u16 kExtPskKeyExchangeModes = 0x002D;
inline constexpr u16 kExtQuicTransportParams = 0x0039;

inline constexpr u32 kTls13MaxAlpnBytes = 32;
inline constexpr u32 kTls13MaxQuicTpBytes = 256;

inline constexpr u32 kTls13HashBytes = 32;       // SHA-256
inline constexpr u32 kTls13KeyBytes = 16;        // AES-128
inline constexpr u32 kTls13IvBytes = 12;         // GCM nonce
inline constexpr u32 kTls13TagBytes = 16;        // GCM tag
inline constexpr u32 kTls13X25519Bytes = 32;     // X25519 scalar / u-coordinate
inline constexpr u32 kTls13MaxPlaintext = 16384; // RFC 8446 §5.1
inline constexpr u32 kTls13MaxCiphertext = kTls13MaxPlaintext + 256;
inline constexpr u32 kTls13RecordMax = 5 + kTls13MaxCiphertext; // largest legal wire record
inline constexpr u32 kTls13HsBufBytes = 20480; // handshake reassembly (largest server flight we buffer)
inline constexpr u32 kTls13MaxSessionIdBytes = 32;
inline constexpr u32 kTls13MaxIntermediates = 8;
inline constexpr u32 kTls13MaxCookieBytes = 1024;
inline constexpr u32 kTls13MaxTicketBytes = 512;
inline constexpr u32 kTls13MaxTicketLifetimeSec = 604800u; // RFC 8446 §4.6.1 (7 days)

// ---- HKDF-Expand-Label / Derive-Secret (RFC 8446 §7.1) -----------

/// HKDF-Expand-Label(Secret, Label, Context, Length) per RFC 8446 §7.1.
/// The wire `HkdfLabel` is `u16 length || u8 len("tls13 " + label) ||
/// "tls13 " || label || u8 context_len || context`. `label` is the bare
/// label WITHOUT the "tls13 " prefix, NUL-terminated. Returns false for an
/// over-long label/context or an output over 255*32 bytes.
bool Tls13HkdfExpandLabel(const u8 secret[kTls13HashBytes], const char* label, const u8* context, u32 context_len,
                          u8* out, u32 out_len);

/// Derive-Secret(Secret, Label, Messages) =
///   HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), Hash.length).
/// `transcript_hash` is the 32-byte SHA-256 of the messages (the hash of the
/// empty string for an empty transcript).
bool Tls13DeriveSecret(const u8 secret[kTls13HashBytes], const char* label, const u8 transcript_hash[kTls13HashBytes],
                       u8 out[kTls13HashBytes]);

// ---- key schedule (RFC 8446 §7.1) --------------------------------

/// Every secret in the (EC)DHE-only key schedule. Wipe with
/// Tls13KeyScheduleWipe when finished.
struct Tls13KeySchedule
{
    u8 early_secret[kTls13HashBytes];
    u8 handshake_secret[kTls13HashBytes];
    u8 master_secret[kTls13HashBytes];
    u8 client_handshake_traffic_secret[kTls13HashBytes];
    u8 server_handshake_traffic_secret[kTls13HashBytes];
    u8 client_application_traffic_secret[kTls13HashBytes];
    u8 server_application_traffic_secret[kTls13HashBytes];
};

/// One direction's record-protection state: AES-128-GCM key, static IV and
/// the 64-bit record sequence number (RFC 8446 §5.3).
struct Tls13TrafficKeys
{
    u8 key[kTls13KeyBytes];
    u8 iv[kTls13IvBytes];
    u64 seq;
};

/// Early Secret = HKDF-Extract(salt = 0, IKM = 0^32) (no PSK).
void Tls13DeriveEarlySecret(u8 early_secret[kTls13HashBytes]);

/// Early Secret = HKDF-Extract(salt = 0, IKM = psk) when `psk` is non-null,
/// or HKDF-Extract(0, 0^32) when `psk` is nullptr.
void Tls13DeriveEarlySecretEx(const u8* psk, u8 early_secret[kTls13HashBytes]);

/// From the ECDHE shared secret and Transcript-Hash(ClientHello..ServerHello)
/// derive handshake_secret, client/server_handshake_traffic_secret and the
/// master_secret. Returns false (and leaves `ks` wiped) when `shared_secret`
/// is all-zero — a low-order peer point, which RFC 8446 §7.4.2 requires the
/// client to reject.
bool Tls13DeriveHandshakeSecrets(Tls13KeySchedule* ks, const u8 shared_secret[kTls13X25519Bytes],
                                 const u8 hello_hash[kTls13HashBytes]);

/// Same as Tls13DeriveHandshakeSecrets, seeding `early_secret` with `psk`
/// (32 bytes, or nullptr for ephemeral-only).
bool Tls13DeriveHandshakeSecretsEx(Tls13KeySchedule* ks, const u8* psk, const u8 shared_secret[kTls13X25519Bytes],
                                   const u8 hello_hash[kTls13HashBytes]);

/// Derive resumption PSK = HKDF-Expand-Label(resumption_master_secret,
/// "resumption", nonce[0..nonce_len), 32) per RFC 8446 §4.6.1.
bool Tls13DeriveResumptionPsk(const u8 resumption_master_secret[kTls13HashBytes], const u8* nonce, u8 nonce_len,
                              u8 out_psk[kTls13HashBytes]);

/// Compute the 32-byte PSK binder for a resumption PSK over
/// Transcript-Hash(truncated ClientHello) per RFC 8446 §4.2.11.2.
bool Tls13ComputeResumptionBinder(const u8 psk[kTls13HashBytes], const u8 trunc_hash[kTls13HashBytes],
                                  u8 out_binder[kTls13HashBytes]);

/// RFC 8446 §7.1 Early-Data / PSK secrets derived from `psk` and
/// Transcript-Hash(ClientHello). Wipe with Tls13EarlySecretsWipe.
struct Tls13EarlySecrets
{
    u8 early_secret[kTls13HashBytes];
    u8 binder_key[kTls13HashBytes];
    u8 client_early_traffic_secret[kTls13HashBytes];
    u8 early_exporter_master_secret[kTls13HashBytes];
};

void Tls13EarlySecretsWipe(Tls13EarlySecrets* s);

/// Derive early_secret, binder_key ("ext binder" vs "res binder"),
/// client_early_traffic_secret ("c e traffic"), and
/// early_exporter_master_secret ("e exp master") per RFC 8446 §7.1.
bool Tls13DeriveEarlyDataSecrets(const u8 psk[kTls13HashBytes], bool is_external_psk,
                                 const u8 client_hello_hash[kTls13HashBytes], Tls13EarlySecrets* out);

/// Compute the 32-byte PSK binder for either an external ("ext binder") or
/// resumption ("res binder") PSK over Transcript-Hash(truncated ClientHello).
bool Tls13ComputePskBinder(const u8 psk[kTls13HashBytes], bool is_external_psk, const u8 trunc_hash[kTls13HashBytes],
                           u8 out_binder[kTls13HashBytes]);

/// Constant-time PSK binder verification (RFC 8446 §4.2.11.2).
bool Tls13VerifyPskBinder(const u8 psk[kTls13HashBytes], bool is_external_psk, const u8 trunc_hash[kTls13HashBytes],
                          const u8* binder, u32 binder_len);

/// From Transcript-Hash(ClientHello..server Finished) derive the client and
/// server application traffic secrets (requires master_secret).
bool Tls13DeriveApplicationSecrets(Tls13KeySchedule* ks, const u8 handshake_hash[kTls13HashBytes]);

/// traffic_key (16 B) and traffic_iv (12 B) from a traffic secret
/// (RFC 8446 §7.3); resets `seq` to 0.
bool Tls13DeriveTrafficKeys(const u8 secret[kTls13HashBytes], Tls13TrafficKeys* out);

/// finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
/// (RFC 8446 §4.4.4).
bool Tls13DeriveFinishedKey(const u8 base_secret[kTls13HashBytes], u8 finished_key[kTls13HashBytes]);

/// Next-generation traffic secret for a KeyUpdate (RFC 8446 §7.2):
///   secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", Hash.length)
bool Tls13NextTrafficSecret(u8 secret[kTls13HashBytes]);

void Tls13KeyScheduleWipe(Tls13KeySchedule* ks);
void Tls13TrafficKeysWipe(Tls13TrafficKeys* k);

// ---- Finished (RFC 8446 §4.4.4) ----------------------------------

/// verify_data = HMAC-SHA-256(finished_key(base_secret), transcript_hash).
bool Tls13FinishedVerifyData(const u8 base_secret[kTls13HashBytes], const u8 transcript_hash[kTls13HashBytes],
                             u8 verify_data[kTls13HashBytes]);

/// Constant-time Finished check: recompute and compare to `verify_data`.
/// `len` must be exactly 32.
bool Tls13VerifyFinished(const u8 base_secret[kTls13HashBytes], const u8 transcript_hash[kTls13HashBytes],
                         const u8* verify_data, u32 len);

// ---- record layer (RFC 8446 §5.2) --------------------------------

/// Encrypt one record: TLSInnerPlaintext = content || content_type, AEAD
/// over AAD = {0x17, 0x03, 0x03, len_hi, len_lo}, nonce = iv XOR be64(seq).
/// Writes header + ciphertext + tag to `dst` (`pt_len + 22` bytes) and
/// advances `k->seq`. Returns the wire length, or 0 on a bad argument,
/// oversize plaintext (> 2^14), insufficient `cap`, or `seq == UINT64_MAX`
/// (fail closed: the nonce space is exhausted).
u32 Tls13EncryptRecord(Tls13TrafficKeys* k, u8 content_type, const u8* pt, u32 pt_len, u8* dst, u32 cap);

/// Decrypt + authenticate one wire record (header included). `out` must hold
/// at least `rec_len - 5 - 16` bytes (the decrypted TLSInnerPlaintext incl.
/// padding is staged there). On success: `*out_content_type` is the inner
/// type, `*out_len` the payload length (padding stripped), `k->seq`
/// advances. On ANY failure (bad header, short/oversize record, bad tag,
/// all-zero plaintext, seq exhausted) returns false with `k->seq` untouched.
bool Tls13DecryptRecord(Tls13TrafficKeys* k, const u8* rec, u32 rec_len, u8* out, u32 cap, u32* out_len,
                        u8* out_content_type);

// ---- CertificateVerify (RFC 8446 §4.4.3) -------------------------

inline constexpr u32 kTls13CertVerifyContentBytes = 64 + 33 + 1 + kTls13HashBytes;

/// Build the signed content: 64 * 0x20 || context string || 0x00 || hash.
/// `server` selects "TLS 1.3, server CertificateVerify" vs the client label.
void Tls13CertVerifyContent(const u8 transcript_hash[kTls13HashBytes], bool server,
                            u8 out[kTls13CertVerifyContentBytes]);

enum class LeafKeyType : u8
{
    None = 0,
    Rsa,
    EcP256,
    EcP384,
    EcP521,
};

/// A server leaf public key, parsed from the certificate's SPKI.
struct Tls13LeafKey
{
    LeafKeyType type;
    crypto::RsaPublicKey rsa;
    ec::Point ec;
};

/// Parse the SubjectPublicKeyInfo of a DER leaf certificate: rsaEncryption
/// -> Rsa, id-ecPublicKey/prime256v1 -> EcP256, id-ecPublicKey/secp384r1 ->
/// EcP384, id-ecPublicKey/secp521r1 -> EcP521 (uncompressed 0x04 or
/// compressed 0x02/0x03 point, verified on-curve). Anything else returns false.
bool Tls13ParseLeafKey(const u8* leaf_der, u32 leaf_len, Tls13LeafKey* out);

/// Verify a CertificateVerify signature over `transcript_hash` (the hash of
/// the transcript up to, but excluding, the CertificateVerify message).
/// `sig_alg` 0x0804 requires RSA (RSASSA-PSS, SHA-256, salt 32);
/// 0x0403 requires EC P-256 (SHA-256); 0x0503 requires EC P-384 (SHA-384);
/// 0x0603 requires EC P-521 (SHA-512). `server` selects the RFC 8446 §4.4.3
/// server vs client context string.
bool Tls13VerifySignatureEx(const Tls13LeafKey& key, u16 sig_alg, const u8* sig, u32 sig_len,
                            const u8 transcript_hash[kTls13HashBytes], bool server);

/// Server-context CertificateVerify signature check (`server = true`).
bool Tls13VerifySignature(const Tls13LeafKey& key, u16 sig_alg, const u8* sig, u32 sig_len,
                          const u8 transcript_hash[kTls13HashBytes]);

/// Convenience: Tls13ParseLeafKey + Tls13VerifySignature.
bool Tls13VerifyCertificateVerify(const u8* leaf_der, u32 leaf_len, u16 sig_alg, const u8* sig, u32 sig_len,
                                  const u8 transcript_hash[kTls13HashBytes]);

// ---- downgrade protection (RFC 8446 §4.1.3) ----------------------

/// True when server_random[24..32) carries the "DOWNGRD\x01" (TLS 1.2) or
/// "DOWNGRD\x00" (TLS <= 1.1) sentinel. A client that offered TLS 1.3 MUST
/// abort when a TLS 1.2 or older ServerHello carries it.
bool Tls13HasDowngradeSentinel(const u8 server_random[kServerRandomBytes]);

// ---- ingress parsers (Rust-backed, bounds-checked) ---------------

/// Parsed ServerHello (mirror of the Rust `DuetosTls13ServerHello`).
struct Tls13ServerHello
{
    u8 random[kServerRandomBytes];
    u16 legacy_version;
    u16 selected_version; // 0x0304, or legacy_version for a TLS 1.2-style hello
    u16 cipher;
    u16 key_share_group;
    u8 key_share[kP256PointBytes]; // 32 bytes used for x25519, 65 for secp256r1
    bool has_key_share;
    bool is_hrr;
    u8 session_id_len;
    u8 session_id[kTls13MaxSessionIdBytes];
    const u8* cookie; // aliases caller's `body` iff has_cookie
    u16 cookie_len;
    bool has_cookie;
    u16 psk_identity; // valid iff has_psk
    bool has_psk;
};

/// Parsed NewSessionTicket (mirror of the Rust `DuetosTls13NewSessionTicket`).
struct Tls13NewSessionTicket
{
    u32 ticket_lifetime;
    u32 ticket_age_add;
    const u8* nonce; // aliases caller's `body` (nullptr iff nonce_len == 0)
    u8 nonce_len;
    const u8* ticket; // aliases caller's `body`
    u16 ticket_len;
    u32 max_early_data;
    bool has_early_data;
};

/// Materialised resumption ticket + derived PSK ready for cache / ClientHello.
struct Tls13ResumptionTicket
{
    u8 ticket[kTls13MaxTicketBytes];
    u16 ticket_len;
    u32 ticket_age_add;
    u32 ticket_lifetime_sec;
    u64 received_tick;
    u8 psk[kTls13HashBytes];
    bool valid;
};

void Tls13ResumptionTicketWipe(Tls13ResumptionTicket* t);

inline constexpr u32 kTls13EeServerName = 0x01u;
inline constexpr u32 kTls13EeSupportedGroups = 0x02u;
inline constexpr u32 kTls13EeRecordSizeLimit = 0x04u;
inline constexpr u32 kTls13EeEarlyData = 0x08u;

inline constexpr u32 kTls13MaxCertReqContextBytes = 255;
inline constexpr u32 kTls13MaxCertReqSigAlgs = 16;

struct Tls13CertificateRequest
{
    const u8* context; // aliases caller's `body` (nullptr iff context_len == 0)
    u8 context_len;
    u8 sig_alg_count;
    u16 sig_algs[kTls13MaxCertReqSigAlgs];
};

bool Tls13ParseServerHello(const u8* body, u32 len, Tls13ServerHello* out);
bool Tls13ParseNewSessionTicket(const u8* body, u32 len, Tls13NewSessionTicket* out);
bool Tls13ProcessNewSessionTicket(const u8 resumption_master_secret[kTls13HashBytes], const u8* body, u32 body_len,
                                  u64 now_tick, Tls13ResumptionTicket* out);
bool Tls13ParseEncryptedExtensions(const u8* body, u32 len,
                                   u32 allowed_mask = kTls13EeServerName | kTls13EeSupportedGroups);

/// Parsed QUIC EncryptedExtensions (RFC 9001 §8.1 / §8.2, RFC 7301).
/// `alpn` and `quic_tp` alias the caller's `body` buffer.
struct Tls13QuicEncryptedExtensions
{
    const u8* alpn;
    u8 alpn_len;
    bool has_alpn;
    const u8* quic_tp;
    u16 quic_tp_len;
    bool has_quic_tp;
    bool syntax_ok; // true iff every extension parsed cleanly with no duplicates/unsolicited types
};

/// Strict parser for QUIC EncryptedExtensions: rejects duplicate or unsolicited
/// extensions, enforces single-protocol ALPN (0x0010), and requires non-empty
/// quic_transport_parameters (0x0039).
bool Tls13ParseQuicEncryptedExtensions(const u8* body, u32 len, Tls13QuicEncryptedExtensions* out);

struct Tls13Certificate
{
    const u8* leaf;
    u32 leaf_len;
    const u8* inter[kTls13MaxIntermediates];
    u32 inter_len[kTls13MaxIntermediates];
    u32 inter_count;
};

bool Tls13ParseCertificate(const u8* body, u32 len, Tls13Certificate* out);
bool Tls13ParseCertificateWithOcsp(const u8* body, u32 len, bool allow_status_request, Tls13Certificate* out,
                                   const u8** out_ocsp_der, u32* out_ocsp_len);
bool Tls13ParseCertificateRequest(const u8* body, u32 len, Tls13CertificateRequest* out);
bool Tls13ParseCertVerify(const u8* body, u32 len, u16* out_alg, const u8** out_sig, u32* out_sig_len);

/// Strip TLSInnerPlaintext padding: finds the last non-zero byte (the
/// content type) and returns the payload length before it. False for an
/// empty or all-zero plaintext.
bool Tls13StripInnerPlaintext(const u8* pt, u32 len, u8* out_content_type, u32* out_payload_len);

// ---- ClientHello --------------------------------------------------

/// Build a complete ClientHello HANDSHAKE MESSAGE (4-byte header + body)
/// offering TLS_AES_128_GCM_SHA256 (0x1301) AND TLS 1.2 fallback suites
/// {TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B),
///  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F),
///  TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009C)} so a TLS 1.2-only server can
/// negotiate PFS ECDHE (or RSA fallback), with supported_versions {1.3, 1.2},
/// supported_groups {x25519, secp256r1}, ec_point_formats {uncompressed}, key_share
/// {x25519}, signature_algorithms {rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256,
/// ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512, rsa_pkcs1_sha256,
/// rsa_pkcs1_sha384} (the same list every builder here offers), and SNI when
/// `hostname` is non-empty. `session_id_len` is 0 or 32 (32 = middlebox-compat
/// mode). Returns the message length, or 0 on a bad argument / insufficient `cap`.
u32 Tls13BuildClientHello(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                          const u8 x25519_public[kTls13X25519Bytes], const char* hostname, u8* dst, u32 cap);

/// Extended ClientHello builder supporting HelloRetryRequest `cookie` (ext 44)
/// and optional resumption `ticket` (`psk_key_exchange_modes` ext 45 + trailing
/// `pre_shared_key` ext 41 with computed PSK binder). When `prefix_transcript`
/// is non-null (ClientHello2 after HRR), the binder is computed over
/// `Transcript-Hash(*prefix_transcript || Truncate(ClientHello2))`.
u32 Tls13BuildClientHelloEx(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                            const u8 x25519_public[kTls13X25519Bytes], const char* hostname, const u8* cookie,
                            u16 cookie_len, const Tls13ResumptionTicket* ticket, u32 ticket_age_ms,
                            const Transcript* prefix_transcript, u8* dst, u32 cap);

/// As Tls13BuildClientHelloEx, optionally offering RFC 6066 `status_request`
/// (0x0005, OCSP, empty responder list / extensions) so the server may staple
/// an OCSP response (TLS 1.3 CertificateEntry / TLS 1.2 CertificateStatus).
/// Tls13BuildClientHelloEx(...) == Tls13BuildClientHelloOpts(..., false, ...).
u32 Tls13BuildClientHelloOpts(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                              const u8 x25519_public[kTls13X25519Bytes], const char* hostname, const u8* cookie,
                              u16 cookie_len, const Tls13ResumptionTicket* ticket, u32 ticket_age_ms,
                              const Transcript* prefix_transcript, bool offer_status_request, u8* dst, u32 cap);

/// Build a TLS 1.3 ClientHello with optional `status_request` (0x0005),
/// `early_data` (0x002A), and trailing `pre_shared_key` (0x0029, external or
/// resumption PSK). When `out_early` / `out_early_keys` are non-null and a
/// valid PSK is provided, derives the RFC 8446 §7.1 early secrets and 0-RTT
/// write traffic keys over SHA-256(ClientHello).
u32 Tls13BuildClientHello0Rtt(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                              const u8 x25519_public[kTls13X25519Bytes], const char* hostname,
                              bool offer_status_request, bool offer_early_data, const Tls13ResumptionTicket* ticket,
                              bool is_external_psk, u32 ticket_age_ms, u8* dst, u32 cap,
                              Tls13EarlySecrets* out_early = nullptr, Tls13TrafficKeys* out_early_keys = nullptr);

/// Parsed ClientHello `pre_shared_key` / `early_data` / `status_request` view
/// (aliases caller's `ch_msg` buffer).
struct Tls13OfferedPsk
{
    const u8* identity;
    u16 identity_len;
    u32 obfuscated_ticket_age;
    const u8* binder;
    u8 binder_len;
    u32 truncated_ch_len;
    bool has_early_data;
    bool has_status_request;
};

/// Parse a ClientHello handshake message (header+body) and extract its first
/// offered PSK identity/binder and `early_data` / `status_request` presence.
/// Enforces RFC 8446 §4.2.11 (`pre_shared_key` MUST be the last extension).
bool Tls13ParseClientPreSharedKey(const u8* ch_msg, u32 ch_len, Tls13OfferedPsk* out);

/// Build an RFC 8446 §4.5 EndOfEarlyData handshake message (4 bytes: 05 00 00 00).
u32 Tls13BuildEndOfEarlyData(u8 dst[4]);

/// Build a TLS 1.3-only ClientHello handshake message (4-byte header + body) for
/// QUIC CRYPTO frames (RFC 9001 §4.1.1 / §8.1 / §8.2 / §8.4): zero-length
/// legacy_session_id, TLS_AES_128_GCM_SHA256 only, supported_versions {1.3},
/// SNI, x25519 key_share, ALPN (`alpn_proto`), optional HRR `cookie`, and
/// `quic_transport_parameters` (0x0039). Returns 0 on bad argument or small `cap`.
u32 Tls13BuildQuicClientHello(const u8 client_random[kClientRandomBytes], const u8 x25519_public[kTls13X25519Bytes],
                              const char* hostname, const char* alpn_proto, const u8* quic_tp, u16 quic_tp_len,
                              const u8* cookie, u16 cookie_len, u8* dst, u32 cap);

/// Build a TLS 1.3 client Certificate handshake message (type 11, header+body)
/// echoing `request_context[0..context_len)`. When `cert_der == nullptr` or
/// `cert_len == 0`, builds the RFC 8446 §4.4.2.4 empty certificate_list.
u32 Tls13BuildClientCertificate(const u8* request_context, u8 context_len, const u8* cert_der, u32 cert_len,
                                const u8* const* chain_ders, const u32* chain_lens, u32 chain_count, u8* dst, u32 cap);

/// Build a TLS 1.3 CertificateVerify handshake message (type 15, header+body).
u32 Tls13BuildClientCertVerify(u16 sig_alg, const u8* sig, u32 sig_len, u8* dst, u32 cap);

// ---- 0-RTT anti-replay single-use ticket filter (RFC 8446 §8) -----

inline constexpr u32 kTls13ReplaySlots = 64;

struct Tls13ReplaySlot
{
    u8 fingerprint[kTls13HashBytes];
    u64 expires_tick;
    bool used;
};

/// Fixed-size freestanding single-use ticket anti-replay filter. Fails closed
/// if a ticket+binder has already been seen within `window_ticks` OR if all
/// `kTls13ReplaySlots` active slots are full (never evicts an unexpired entry).
struct Tls13ReplayFilter
{
    Tls13ReplaySlot slots[kTls13ReplaySlots];
};

void Tls13ReplayFilterInit(Tls13ReplayFilter* f);
bool Tls13ReplayFilterCheckAndRecord(Tls13ReplayFilter* f, const u8* ticket, u32 ticket_len, const u8* binder,
                                     u32 binder_len, u64 now_tick, u64 window_ticks);
void Tls13ReplayFilterWipe(Tls13ReplayFilter* f);

// ---- client state machine ----------------------------------------

enum class Tls13State : u8
{
    Init = 0,
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    Established,
    Failed,
};

/// Chain-trust hook, same shape as `CertVerifyFn` (tls_socket.h). Called
/// once on the parsed server Certificate message, BEFORE the leaf key is
/// trusted for CertificateVerify. Return true to accept. The client fails
/// closed when no hook is installed.
using Tls13CertVerifyFn = bool (*)(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                                   u32 chain_count, const char* hostname, void* ctx);

/// Stapled OCSP verification callback. Invoked when the server's Certificate
/// message carries a `status_request` (0x0005) OCSP response. Return true iff
/// the stapled OCSP response proves `RevocationStatus::Good` with a valid
/// signature; false fails the handshake closed.
using Tls13OcspVerifyFn = bool (*)(const u8* ocsp_der, u32 ocsp_len, const u8* leaf_der, u32 leaf_len,
                                   const u8* const* chain_ders, const u32* chain_lens, u32 chain_count, void* ctx);

/// Caller-supplied signing hook for TLS 1.3 mTLS client CertificateVerify.
/// `content[0..content_len)` is the exact RFC 8446 §4.4.3 signed buffer
/// (`64*0x20 || "TLS 1.3, client CertificateVerify" || 0x00 || Transcript-Hash`).
using Tls13ClientSignFn = bool (*)(u16 sig_alg, const u8* content, u32 content_len, u8* sig_out, u32 sig_cap,
                                   u32* sig_len, void* ctx);

struct Tls13ClientAuthConfig
{
    const u8* cert_der;
    u32 cert_len;
    const u8* const* chain_ders;
    const u32* chain_lens;
    u32 chain_count;
    u16 sig_alg;
    Tls13ClientSignFn sign_fn;
    void* sign_ctx;
};

/// Established-connection record-layer state (survives the handshake
/// context). Wipe with Tls13SessionWipe on teardown.
struct Tls13Session
{
    bool active;
    Tls13TrafficKeys write;
    Tls13TrafficKeys read;
    u8 write_secret[kTls13HashBytes];             // current client_application_traffic_secret_N
    u8 read_secret[kTls13HashBytes];              // current server_application_traffic_secret_N
    u8 resumption_master_secret[kTls13HashBytes]; // RFC 8446 §7.1 (CH..client Finished)
};

void Tls13SessionWipe(Tls13Session* s);

/// Caller-owned TLS 1.3 client handshake context (~23 KiB).
struct Tls13Client
{
    Tls13State state;
    u8 client_random[kClientRandomBytes];
    u8 server_random[kServerRandomBytes];
    u8 session_id[kTls13MaxSessionIdBytes];
    u32 session_id_len;
    u8 x25519_private[kTls13X25519Bytes];
    u8 p256_private[kP256ScalarBytes]; // seeded by Tls13ClientSetP256Key; used only if an HRR selects secp256r1
    bool p256_set;
    u16 hrr_group; // group named by a HelloRetryRequest (0 = none / cookie-only)
    Transcript transcript;
    Tls13KeySchedule ks;
    Tls13TrafficKeys hs_read;  // server handshake traffic keys
    Tls13TrafficKeys hs_write; // client handshake traffic keys
    Tls13Session session;      // filled when state == Established
    Tls13LeafKey leaf;         // parsed from the server Certificate
    u32 ccs_seen;
    u32 allowed_ee_ext; // bitmask of EE extensions offered in our ClientHello
    bool hrr_seen;
    bool client_ccs_sent;
    u16 hrr_cookie_len;
    u8 hrr_cookie[kTls13MaxCookieBytes];
    bool psk_offered;
    bool psk_accepted;
    u32 psk_ticket_age_ms;
    Tls13ResumptionTicket psk_ticket;
    u32 hs_len;
    u8 hs_buf[kTls13HsBufBytes];
    char hostname[256];
    Tls13CertVerifyFn cert_verify;
    void* cert_verify_ctx;
    bool cert_verified; // cert_verify ran and accepted
    bool status_request_offered;
    bool ocsp_staple_required;
    bool ocsp_staple_verified;
    Tls13OcspVerifyFn ocsp_verify;
    void* ocsp_verify_ctx;
    bool cert_req_seen;
    u8 cert_req_context_len;
    u8 cert_req_context[kTls13MaxCertReqContextBytes];
    u8 cert_req_sig_alg_count;
    u16 cert_req_sig_algs[kTls13MaxCertReqSigAlgs];
    Tls13ClientAuthConfig client_auth;
    bool client_cert_sent;
    // RFC 9001 QUIC CRYPTO-frame mode (zero TLS record framing, no CCS).
    bool quic_mode;
    bool quic_alpn_verified;
    bool quic_peer_tp_received;
    u8 quic_expected_alpn_len;
    char quic_expected_alpn[kTls13MaxAlpnBytes + 1];
    u16 quic_local_tp_len;
    u8 quic_local_tp[kTls13MaxQuicTpBytes];
    u16 quic_peer_tp_len;
    u8 quic_peer_tp[kTls13MaxQuicTpBytes];
    const char* err;
};

/// Install an OCSP stapling verifier on `c` (typically after Tls13ClientInitRaw
/// / Tls13ClientStart). When `require_staple` is true, missing staples fail
/// closed; any received staple is always verified fail-closed.
void Tls13ClientSetOcspVerifier(Tls13Client* c, Tls13OcspVerifyFn fn, void* ctx, bool require_staple);

/// Configure optional client certificate authentication (mTLS) for responding
/// to a server CertificateRequest (type 13). Pass nullptr to clear.
void Tls13ClientSetClientAuth(Tls13Client* c, const Tls13ClientAuthConfig* cfg);

/// Seed the client's ephemeral secp256r1 scalar (32-byte big-endian in [1, n-1]; this TU stays RNG-free). The key is
/// consumed only if a HelloRetryRequest selects secp256r1 (0x0017): ClientHello2 then carries a single 65-byte share
/// and the ServerHello share must be a valid 65-byte point. Without it such an HRR fails closed. Wiped when the
/// ServerHello is consumed, on failure, and by Tls13ClientWipe. Returns false (storing nothing) for a bad scalar.
bool Tls13ClientSetP256Key(Tls13Client* c, const u8 p256_private[kP256ScalarBytes]);

/// Initialise `c` around an already-built ClientHello handshake message
/// `ch_msg[0..ch_len)` (mixed into the transcript). `session_id` /
/// `session_id_len` MUST be the legacy_session_id inside `ch_msg` (the
/// ServerHello must echo it). `x25519_private` is the key whose public half
/// is the key_share in `ch_msg`.
bool Tls13ClientInitRaw(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                        u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const u8* ch_msg, u32 ch_len,
                        const char* hostname, Tls13CertVerifyFn verify, void* verify_ctx);

/// Build a ClientHello (via Tls13BuildClientHello), initialise `c`, and
/// return the handshake message in `ch_msg` (caller wraps it in a record).
/// `session_id_len` is 0 or 32. Returns the message length or 0.
u32 Tls13ClientStart(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                     u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                     Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg, u32 cap);

/// Same as Tls13ClientStart, optionally offering a resumption `ticket` with
/// `ticket_age_ms`. Falls back cleanly to a full 1-RTT handshake if the server
/// ignores PSK (`verify` must still be supplied unless PSK acceptance is
/// guaranteed by the caller).
u32 Tls13ClientStartWithPsk(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                            u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                            const Tls13ResumptionTicket* ticket, u32 ticket_age_ms, Tls13CertVerifyFn verify,
                            void* verify_ctx, u8* ch_msg, u32 cap);

/// Same as Tls13ClientStartWithPsk, optionally offering `status_request` in
/// the ClientHello (and again in a post-HelloRetryRequest ClientHello2).
/// Callers that offer it MUST install a verifier with
/// Tls13ClientSetOcspVerifier: a stapled response with no verifier fails the
/// handshake closed.
u32 Tls13ClientStartWithOptions(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                                u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                                const Tls13ResumptionTicket* ticket, u32 ticket_age_ms, bool offer_status_request,
                                Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg, u32 cap);

enum class Tls13Result : u8
{
    NeedMore = 0, // record consumed; keep feeding server records
    Established,  // handshake complete; `*out_len` may hold the client's final flight
    Failed,       // fatal; `c->err` set, secrets wiped
};

/// Feed ONE complete wire record (5-byte header + payload) from the server.
/// Any bytes the client now owes the server (the final flight: optional
/// compat ChangeCipherSpec + encrypted Finished) are written to `out` with
/// the byte count in `*out_len` (0 when nothing is owed). On Established the
/// application keys are in `c->session`.
Tls13Result Tls13ClientFeedRecord(Tls13Client* c, const u8* rec, u32 rec_len, u8* out, u32 cap, u32* out_len);

/// QUIC encryption levels for TLS 1.3 CRYPTO frames (RFC 9001 §4.1.3).
enum class Tls13QuicLevel : u8
{
    Initial = 0,
    Handshake = 1,
    Application = 2,
};

/// Start a TLS 1.3 handshake in QUIC CRYPTO-frame mode (RFC 9001). Builds a
/// TLS 1.3-only ClientHello carrying `hostname` (SNI), `alpn_proto` (e.g. "doq"),
/// and `quic_tp[0..quic_tp_len)` into `ch_msg[0..cap)`. Fails closed (returns 0)
/// when `verify == nullptr` or any required parameter is missing/invalid.
u32 Tls13ClientStartQuic(Tls13Client* c, const u8 client_random[kClientRandomBytes],
                         const u8 x25519_private[kTls13X25519Bytes], const char* hostname, const char* alpn_proto,
                         const u8* quic_tp, u16 quic_tp_len, Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg,
                         u32 cap);

/// Feed decrypted QUIC `CRYPTO` stream bytes at `level`. Enforces RFC 9001 §4.1.3
/// level boundaries (ServerHello/HRR only at Initial with zero trailing bytes;
/// EncryptedExtensions/Certificate/CertificateVerify/Finished only at Handshake
/// with zero trailing bytes after Finished). On HRR or Established, writes raw
/// TLS handshake message bytes (no 5-byte record header, no CCS) into `out`.
Tls13Result Tls13ClientFeedQuicCrypto(Tls13Client* c, Tls13QuicLevel level, const u8* data, u32 len, u8* out, u32 cap,
                                      u32* out_len);

/// Copy the client and server TLS 1.3 handshake traffic secrets once ServerHello
/// has been processed in QUIC mode (for deriving RFC 9001 Handshake packet keys).
bool Tls13ClientGetQuicHandshakeSecrets(const Tls13Client* c, u8 client_hs[kTls13HashBytes],
                                        u8 server_hs[kTls13HashBytes]);

/// Wipe every secret held by the handshake context.
void Tls13ClientWipe(Tls13Client* c);

// ---- post-handshake -----------------------------------------------

/// Rotate the receive keys after the peer's KeyUpdate (RFC 8446 §4.6.3).
bool Tls13SessionRotateRead(Tls13Session* s);
/// Rotate the send keys (after sending our own KeyUpdate).
bool Tls13SessionRotateWrite(Tls13Session* s);

/// Fast deterministic boot self-test (key schedule KATs from RFC 8448,
/// AEAD round-trip + tamper/seq checks, downgrade sentinel, state checks).
/// Emits `[net/tls-selftest] PASS (rfc8446 tls13)` / `... FAIL (<label>)`.
void Tls13SelfTest();

} // namespace duetos::net::tls
