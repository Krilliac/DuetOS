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
inline constexpr u16 kSigRsaPssRsaeSha256 = 0x0804;
inline constexpr u16 kSigEcdsaSecp256r1Sha256 = 0x0403;
inline constexpr u16 kSigEcdsaSecp384r1Sha384 = 0x0503;

inline constexpr u8 kHandshakeNewSessionTicket = 4;
inline constexpr u8 kHandshakeEncryptedExtensions = 8;
inline constexpr u8 kHandshakeCertificateRequest = 13;
inline constexpr u8 kHandshakeCertificateVerify = 15;
inline constexpr u8 kHandshakeKeyUpdate = 24;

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
/// EcP384 (uncompressed 0x04 or compressed 0x02/0x03 point, verified on-curve).
/// Anything else (P-521, Ed25519, ...) returns false.
bool Tls13ParseLeafKey(const u8* leaf_der, u32 leaf_len, Tls13LeafKey* out);

/// Verify a CertificateVerify signature over `transcript_hash` (the hash of
/// the transcript up to, but excluding, the CertificateVerify message).
/// `sig_alg` 0x0804 requires an RSA key (RSASSA-PSS, SHA-256, salt 32);
/// 0x0403 requires an EC P-256 key (SHA-256, DER ECDSA-Sig-Value);
/// 0x0503 requires an EC P-384 key (SHA-384, DER ECDSA-Sig-Value). A
/// mismatched key type, unsupported scheme, malformed or bad signature all
/// return false.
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
    u8 key_share[kTls13X25519Bytes];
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

bool Tls13ParseServerHello(const u8* body, u32 len, Tls13ServerHello* out);
bool Tls13ParseNewSessionTicket(const u8* body, u32 len, Tls13NewSessionTicket* out);
bool Tls13ProcessNewSessionTicket(const u8 resumption_master_secret[kTls13HashBytes], const u8* body, u32 body_len,
                                  u64 now_tick, Tls13ResumptionTicket* out);
bool Tls13ParseEncryptedExtensions(const u8* body, u32 len,
                                   u32 allowed_mask = kTls13EeServerName | kTls13EeSupportedGroups);

struct Tls13Certificate
{
    const u8* leaf;
    u32 leaf_len;
    const u8* inter[kTls13MaxIntermediates];
    u32 inter_len[kTls13MaxIntermediates];
    u32 inter_count;
};

bool Tls13ParseCertificate(const u8* body, u32 len, Tls13Certificate* out);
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
/// supported_groups {x25519}, ec_point_formats {uncompressed}, key_share
/// {x25519}, signature_algorithms {rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256,
/// ecdsa_secp384r1_sha384, rsa_pkcs1_sha256, rsa_pkcs1_sha384}, and SNI when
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
    const char* err;
};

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
