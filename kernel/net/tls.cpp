#include "net/tls.h"

#include "arch/x86_64/serial.h"
#include "crypto/asn1.h"
#include "crypto/hmac.h"
#include "crypto/p256.h"
#include "crypto/rsa.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/wipe.h"
#include "crypto/x25519.h"
#include "duetos_tls.h"

namespace duetos::net::tls
{

namespace
{

static_assert(sizeof(DuetosTlsServerKeyExchangeView) == 88, "DuetosTlsServerKeyExchangeView ABI size mismatch");

// ServerECDHParams are 4 + point_len bytes: 36 (x25519) or 69 (secp256r1).
constexpr u32 kMaxSkeParamsBytes = 4u + kP256PointBytes;

inline void StoreU16Be(u8 dst[2], u16 v)
{
    dst[0] = static_cast<u8>((v >> 8) & 0xFF);
    dst[1] = static_cast<u8>(v & 0xFF);
}

inline void StoreU24Be(u8 dst[3], u32 v)
{
    dst[0] = static_cast<u8>((v >> 16) & 0xFF);
    dst[1] = static_cast<u8>((v >> 8) & 0xFF);
    dst[2] = static_cast<u8>(v & 0xFF);
}

} // namespace

void TlsPrfSha256(const u8* secret, u32 secret_len, const char* label, const u8* seed, u32 seed_len, u8* out,
                  u32 out_len)
{
    if (out == nullptr || out_len == 0)
        return;
    // Build the seed used by P_SHA256: label || seed.
    // Cap label at 64 bytes; that covers every TLS 1.2 label
    // ("master secret", "key expansion", "client finished",
    // "server finished") with room to spare.
    constexpr u32 kLabelMax = 64;
    constexpr u32 kSeedMax = 128;
    u32 label_len = 0;
    if (label != nullptr)
    {
        while (label[label_len] != '\0' && label_len < kLabelMax)
            ++label_len;
    }
    if (label_len + seed_len > kLabelMax + kSeedMax)
        return;
    u8 seed_concat[kLabelMax + kSeedMax];
    for (u32 i = 0; i < label_len; ++i)
        seed_concat[i] = static_cast<u8>(label[i]);
    for (u32 i = 0; i < seed_len; ++i)
        seed_concat[label_len + i] = seed[i];
    const u32 seed_concat_len = label_len + seed_len;

    // RFC 5246 §5: A(0) = label || seed; A(i) = HMAC(secret, A(i-1)).
    // Compute A(1) up front so the loop below can produce the
    // first output chunk on entry.
    u8 A[crypto::kSha256DigestBytes];
    crypto::HmacSha256(secret, secret_len, seed_concat, seed_concat_len, A);

    u32 written = 0;
    while (written < out_len)
    {
        // Compute HMAC(secret, A(i) || seed_concat) -> mac.
        constexpr u32 kMaxInputBytes = crypto::kSha256DigestBytes + 256;
        if (crypto::kSha256DigestBytes + seed_concat_len > kMaxInputBytes)
            return;
        u8 hmac_input[kMaxInputBytes];
        for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
            hmac_input[i] = A[i];
        for (u32 i = 0; i < seed_concat_len; ++i)
            hmac_input[crypto::kSha256DigestBytes + i] = seed_concat[i];
        u8 mac[crypto::kSha256DigestBytes];
        crypto::HmacSha256(secret, secret_len, hmac_input, crypto::kSha256DigestBytes + seed_concat_len, mac);
        const u32 remaining = out_len - written;
        const u32 take = (remaining < crypto::kSha256DigestBytes) ? remaining : crypto::kSha256DigestBytes;
        for (u32 i = 0; i < take; ++i)
            out[written + i] = mac[i];
        written += take;
        if (written < out_len)
        {
            // Advance A: A(i+1) = HMAC(secret, A(i)).
            u8 next_A[crypto::kSha256DigestBytes];
            crypto::HmacSha256(secret, secret_len, A, crypto::kSha256DigestBytes, next_A);
            for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
                A[i] = next_A[i];
        }
    }
}

void TlsMasterSecretEx(const u8* pms, u32 pms_len, const u8 client_random[kClientRandomBytes],
                       const u8 server_random[kServerRandomBytes], u8 master_secret[kMasterSecretBytes])
{
    if (pms == nullptr || pms_len == 0 || client_random == nullptr || server_random == nullptr ||
        master_secret == nullptr)
        return;
    // seed = client_random || server_random
    u8 seed[kClientRandomBytes + kServerRandomBytes];
    for (u32 i = 0; i < kClientRandomBytes; ++i)
        seed[i] = client_random[i];
    for (u32 i = 0; i < kServerRandomBytes; ++i)
        seed[kClientRandomBytes + i] = server_random[i];
    TlsPrfSha256(pms, pms_len, "master secret", seed, sizeof(seed), master_secret, kMasterSecretBytes);
}

void TlsMasterSecret(const u8 pms[kPreMasterSecretBytes], const u8 client_random[kClientRandomBytes],
                     const u8 server_random[kServerRandomBytes], u8 master_secret[kMasterSecretBytes])
{
    TlsMasterSecretEx(pms, kPreMasterSecretBytes, client_random, server_random, master_secret);
}

void TlsKeyBlock(const u8 master_secret[kMasterSecretBytes], const u8 server_random[kServerRandomBytes],
                 const u8 client_random[kClientRandomBytes], u8 key_block[kKeyBlockBytes])
{
    // seed = server_random || client_random  (order is REVERSED
    // relative to MasterSecret derivation; RFC 5246 §6.3).
    u8 seed[kServerRandomBytes + kClientRandomBytes];
    for (u32 i = 0; i < kServerRandomBytes; ++i)
        seed[i] = server_random[i];
    for (u32 i = 0; i < kClientRandomBytes; ++i)
        seed[kServerRandomBytes + i] = client_random[i];
    TlsPrfSha256(master_secret, kMasterSecretBytes, "key expansion", seed, sizeof(seed), key_block, kKeyBlockBytes);
}

void TlsFinishedVerifyData(const u8 master_secret[kMasterSecretBytes], const u8 transcript_hash[32], bool is_client,
                           u8 verify_data[kVerifyDataBytes])
{
    const char* label = is_client ? "client finished" : "server finished";
    TlsPrfSha256(master_secret, kMasterSecretBytes, label, transcript_hash, 32, verify_data, kVerifyDataBytes);
}

u32 TlsBuildClientHelloBody(const u8 client_random[kClientRandomBytes], u8* dst, u32 cap)
{
    return TlsBuildClientHelloBodyWithSni(client_random, nullptr, dst, cap);
}

u32 TlsBuildClientHelloBodyWithSni(const u8 client_random[kClientRandomBytes], const char* hostname, u8* dst, u32 cap)
{
    if (dst == nullptr || client_random == nullptr)
        return 0;
    u32 host_len = 0;
    if (hostname != nullptr)
    {
        while (hostname[host_len] != '\0' && host_len < 255)
            ++host_len;
    }

    // Extensions offered for TLS 1.2 ECDHE (RFC 4492 / RFC 5246 / RFC 8422):
    //   optional server_name (0x0000)
    //   supported_groups     (0x000A): kClientSupportedGroups = { x25519 (0x001D), secp256r1 (0x0017) }
    //   ec_point_formats     (0x000B): { uncompressed (0x00) }
    //   signature_algorithms (0x000D): { ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
    //                                    rsa_pss_rsae_sha256, rsa_pkcs1_sha256, rsa_pkcs1_sha384 }
    const u32 sni_ext_data_len = (host_len > 0) ? (2u + 1u + 2u + host_len) : 0u;
    const u32 sni_ext_wire_len = (host_len > 0) ? (4u + sni_ext_data_len) : 0u;
    constexpr u32 kGroupsExtWireLen =
        4u + 2u + 2u * (sizeof(kClientSupportedGroups) / sizeof(kClientSupportedGroups[0]));
    constexpr u32 kEcFormatsExtWireLen = 4u + 2u;
    constexpr u32 kSigAlgsExtWireLen = 4u + 2u + 10u;
    const u32 ext_block_len = sni_ext_wire_len + kGroupsExtWireLen + kEcFormatsExtWireLen + kSigAlgsExtWireLen;

    // 2 (version) + 32 (random) + 1 (sid=0) + 2 (cs_len) + 6 (3 suites) + 2 (comp) + 2 (ext_len) + ext_block_len
    const u32 total_len = 2u + kClientRandomBytes + 1u + 2u + 6u + 2u + 2u + ext_block_len;
    if (cap < total_len)
        return 0;

    u32 off = 0;
    // ClientVersion (TLS 1.2)
    StoreU16Be(dst + off, kVersionTls12);
    off += 2;
    // Random (32 bytes)
    for (u32 i = 0; i < kClientRandomBytes; ++i)
        dst[off + i] = client_random[i];
    off += kClientRandomBytes;
    // SessionID (length 0 — fresh session)
    dst[off++] = 0;
    // CipherSuites: ECDHE-ECDSA, ECDHE-RSA, RSA (all AES-128-GCM-SHA256)
    StoreU16Be(dst + off, 6);
    off += 2;
    StoreU16Be(dst + off, kCipherTlsEcdheEcdsaAes128GcmSha256);
    off += 2;
    StoreU16Be(dst + off, kCipherTlsEcdheRsaAes128GcmSha256);
    off += 2;
    StoreU16Be(dst + off, kCipherTlsRsaAes128GcmSha256);
    off += 2;
    // CompressionMethods (one method: null = 0, length prefix 1)
    dst[off++] = 1;
    dst[off++] = 0;

    // Extensions block
    StoreU16Be(dst + off, static_cast<u16>(ext_block_len));
    off += 2;
    if (host_len > 0)
    {
        // server_name (RFC 6066 §3)
        StoreU16Be(dst + off, 0x0000);
        off += 2;
        StoreU16Be(dst + off, static_cast<u16>(sni_ext_data_len));
        off += 2;
        StoreU16Be(dst + off, static_cast<u16>(1u + 2u + host_len));
        off += 2;
        dst[off++] = 0; // host_name
        StoreU16Be(dst + off, static_cast<u16>(host_len));
        off += 2;
        for (u32 i = 0; i < host_len; ++i)
            dst[off + i] = static_cast<u8>(hostname[i]);
        off += host_len;
    }
    // supported_groups (0x000A): kClientSupportedGroups = { x25519, secp256r1 }
    constexpr u32 kGroupCount = sizeof(kClientSupportedGroups) / sizeof(kClientSupportedGroups[0]);
    StoreU16Be(dst + off, 0x000A);
    off += 2;
    StoreU16Be(dst + off, static_cast<u16>(2u + 2u * kGroupCount));
    off += 2;
    StoreU16Be(dst + off, static_cast<u16>(2u * kGroupCount));
    off += 2;
    for (u32 g = 0; g < kGroupCount; ++g)
    {
        StoreU16Be(dst + off, kClientSupportedGroups[g]);
        off += 2;
    }
    // ec_point_formats (0x000B): { uncompressed = 0x00 }
    StoreU16Be(dst + off, 0x000B);
    off += 2;
    StoreU16Be(dst + off, 2);
    off += 2;
    dst[off++] = 1;
    dst[off++] = 0;
    // signature_algorithms (0x000D)
    StoreU16Be(dst + off, 0x000D);
    off += 2;
    StoreU16Be(dst + off, 12);
    off += 2;
    StoreU16Be(dst + off, 10);
    off += 2;
    StoreU16Be(dst + off, kSigSchemeEcdsaSecp256r1Sha256);
    off += 2;
    StoreU16Be(dst + off, kSigSchemeEcdsaSecp384r1Sha384);
    off += 2;
    StoreU16Be(dst + off, kSigSchemeRsaPssRsaeSha256);
    off += 2;
    StoreU16Be(dst + off, kSigSchemeRsaPkcs1Sha256);
    off += 2;
    StoreU16Be(dst + off, kSigSchemeRsaPkcs1Sha384);
    off += 2;
    return off;
}

u32 TlsWrapRecord(u8 type, const u8* payload, u32 payload_len, u8* dst, u32 cap)
{
    if (payload_len > 0xFFFF || cap < 5 + payload_len)
        return 0;
    dst[0] = type;
    StoreU16Be(dst + 1, kVersionTls12);
    StoreU16Be(dst + 3, static_cast<u16>(payload_len));
    if (payload != nullptr)
    {
        for (u32 i = 0; i < payload_len; ++i)
            dst[5 + i] = payload[i];
    }
    return 5 + payload_len;
}

u32 TlsWrapHandshake(u8 hs_type, const u8* body, u32 body_len, u8* dst, u32 cap)
{
    // Build (4-byte handshake header + body) then wrap as a
    // record. Stage the handshake bytes on the caller's
    // destination directly: at dst+5 (past the record header).
    if (dst == nullptr || cap < 5 + 4 + body_len)
        return 0;
    if (body_len > 0xFFFFFF)
        return 0;
    // Record header
    dst[0] = kContentHandshake;
    StoreU16Be(dst + 1, kVersionTls12);
    const u32 record_payload_len = 4 + body_len;
    StoreU16Be(dst + 3, static_cast<u16>(record_payload_len));
    // Handshake header at dst+5
    dst[5] = hs_type;
    StoreU24Be(dst + 6, body_len);
    if (body != nullptr)
    {
        for (u32 i = 0; i < body_len; ++i)
            dst[9 + i] = body[i];
    }
    return 5 + record_payload_len;
}

// ---------------------------------------------------------------------------
// Record / handshake header peek
// ---------------------------------------------------------------------------

namespace
{

inline u16 LoadU16Be(const u8* p)
{
    return static_cast<u16>((u16(p[0]) << 8) | u16(p[1]));
}

} // namespace

// All five TLS parser entry points below delegate byte parsing
// to the `duetos_tls` Rust crate (kernel/net/tls_rust/). Remote
// peers control packet lengths, header offsets, session-id
// lengths, certificate-list / per-cert length prefixes, and
// extension-list lengths — Rust-Subsystems P0 surface. The
// Rust crate keeps `unsafe` confined to the FFI wall and runs
// the rest of each parser on bounds-checked slices with
// checked-arithmetic length comparisons. The C++ wrappers
// remain the public API; they translate between the Rust FFI
// structs (DuetosTlsRecordView, DuetosTlsHandshakeView) and
// the existing `tls.h` shapes so the rest of the kernel
// doesn't pick up Rust-side field names.
bool TlsPeekRecord(const u8* buf, u32 len, RecordView* out)
{
    if (out == nullptr)
        return false;
    DuetosTlsRecordView rv{};
    if (!duetos_tls_peek_record(buf, len, &rv))
        return false;
    out->type = rv.content_type;
    out->version = rv.version;
    out->length = rv.length;
    out->payload = rv.payload;
    return true;
}

bool TlsPeekHandshake(const u8* buf, u32 len, HandshakeView* out)
{
    if (out == nullptr)
        return false;
    DuetosTlsHandshakeView hv{};
    if (!duetos_tls_peek_handshake(buf, len, &hv))
        return false;
    out->type = hv.kind;
    out->length = hv.length;
    out->body = hv.body;
    return true;
}

bool TlsParseServerHello(const u8* body, u32 len, u8 server_random[kServerRandomBytes], u16* out_cipher)
{
    return duetos_tls_parse_server_hello(body, len, server_random, out_cipher);
}

bool TlsParseServerKeyExchange(const u8* body, u32 len, ServerKeyExchangeView* out)
{
    if (out == nullptr)
        return false;
    DuetosTlsServerKeyExchangeView raw{};
    if (!duetos_tls_parse_server_key_exchange(body, len, &raw))
        return false;
    out->named_curve = raw.named_curve;
    out->sig_scheme = raw.sig_scheme;
    out->params_len = raw.params_len;
    out->sig_len = raw.sig_len;
    out->point_len = raw.point_len;
    for (u32 i = 0; i < kP256PointBytes; ++i)
        out->server_pubkey[i] = raw.server_pubkey[i];
    out->signature = raw.signature;
    return true;
}

bool TlsParseCertificateLeaf(const u8* body, u32 len, const u8** out_leaf_der, u32* out_leaf_len)
{
    return duetos_tls_parse_certificate_leaf(body, len, out_leaf_der, out_leaf_len);
}

bool TlsParseServerHelloDone(const u8* body, u32 len)
{
    return duetos_tls_parse_server_hello_done(body, len);
}

bool TlsParseCertificateStatus(const u8* body, u32 len, const u8** out_ocsp_der, u32* out_ocsp_len)
{
    if (out_ocsp_der == nullptr || out_ocsp_len == nullptr)
        return false;
    *out_ocsp_der = nullptr;
    *out_ocsp_len = 0;
    // struct { CertificateStatusType status_type = ocsp(1);
    //          opaque OCSPResponse<1..2^24-1>; } - exactly filling the body.
    if (body == nullptr || len < 1 + 3 + 1 || body[0] != 1)
        return false;
    const u32 ocsp_len = (static_cast<u32>(body[1]) << 16) | (static_cast<u32>(body[2]) << 8) | body[3];
    if (ocsp_len == 0 || ocsp_len != len - 4)
        return false;
    *out_ocsp_der = body + 4;
    *out_ocsp_len = ocsp_len;
    return true;
}

u32 TlsBuildClientKeyExchangeEcdheBody(const u8 client_x25519_pub[kX25519KeyBytes], u8* dst, u32 cap)
{
    if (client_x25519_pub == nullptr || dst == nullptr || cap < 1u + kX25519KeyBytes)
        return 0;
    dst[0] = static_cast<u8>(kX25519KeyBytes);
    for (u32 i = 0; i < kX25519KeyBytes; ++i)
        dst[1 + i] = client_x25519_pub[i];
    return 1u + kX25519KeyBytes;
}

u32 TlsBuildClientKeyExchangeEcdheP256Body(const u8 client_p256_pub[kP256PointBytes], u8* dst, u32 cap)
{
    if (client_p256_pub == nullptr || dst == nullptr || cap < 1u + kP256PointBytes || client_p256_pub[0] != 0x04)
        return 0;
    dst[0] = static_cast<u8>(kP256PointBytes);
    for (u32 i = 0; i < kP256PointBytes; ++i)
        dst[1 + i] = client_p256_pub[i];
    return 1u + kP256PointBytes;
}

// ---------------------------------------------------------------------------
// Client outbound: ClientKeyExchange
// ---------------------------------------------------------------------------

bool Pkcs1V15Type2Pad(const crypto::RsaPublicKey& k, const u8* msg, u32 msg_len, RandomByteFn random_nonzero_byte,
                      u8* dst)
{
    // EME-PKCS1-v1_5 encrypt (RFC 8017 §7.2.1):
    //   EM = 0x00 || 0x02 || PS || 0x00 || M
    //   PS is `k.n_bytes - msg_len - 3` bytes of non-zero
    //   random bytes (>= 8 per RFC 8017).
    if (dst == nullptr || msg == nullptr || random_nonzero_byte == nullptr)
        return false;
    if (k.n_bytes < msg_len + 11)
        return false;
    dst[0] = 0x00;
    dst[1] = 0x02;
    const u32 ps_len = k.n_bytes - msg_len - 3;
    for (u32 i = 0; i < ps_len; ++i)
    {
        u8 b = 0;
        // Pull non-zero bytes. random_nonzero_byte is expected
        // to do its own retry-until-nonzero, but defend
        // against a callback that doesn't.
        for (u32 tries = 0; tries < 16 && b == 0; ++tries)
            b = random_nonzero_byte();
        if (b == 0)
            return false;
        dst[2 + i] = b;
    }
    dst[2 + ps_len] = 0x00;
    for (u32 i = 0; i < msg_len; ++i)
        dst[3 + ps_len + i] = msg[i];
    return true;
}

// ---------------------------------------------------------------------------
// Connection state machine
// ---------------------------------------------------------------------------

namespace
{

inline void ZeroBytes(u8* p, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        p[i] = 0;
}

inline void CopyBytes(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

void ConnectionFail(Connection* c, const char* msg)
{
    c->state = State::Failed;
    c->err = msg;
    ConnectionWipeSecrets(c);
}

// Slice the key_block into the four per-direction outputs.
void SplitKeyBlock(Connection* c, const u8 kb[kKeyBlockBytes])
{
    u32 off = 0;
    CopyBytes(c->client_write_key, kb + off, kAesGcmKeyBytes);
    off += kAesGcmKeyBytes;
    CopyBytes(c->server_write_key, kb + off, kAesGcmKeyBytes);
    off += kAesGcmKeyBytes;
    CopyBytes(c->client_iv_salt, kb + off, kAesGcmFixedIvBytes);
    off += kAesGcmFixedIvBytes;
    CopyBytes(c->server_iv_salt, kb + off, kAesGcmFixedIvBytes);
}

// Shared first half of ConnectionStart / ConnectionStartWithClientHello:
// reset every field of the connection and capture the caller's randomness
// and hostname. Leaves the state at Init and the transcript empty.
void ConnectionReset(Connection* c, const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes],
                     const char* hostname)
{
    // Zero everything except the things we're about to set.
    c->state = State::Init;
    CopyBytes(c->client_random, client_random, kClientRandomBytes);
    ZeroBytes(c->server_random, kServerRandomBytes);
    CopyBytes(c->pre_master_secret, pms, kPreMasterSecretBytes);
    ZeroBytes(c->master_secret, kMasterSecretBytes);
    ZeroBytes(c->client_write_key, kAesGcmKeyBytes);
    ZeroBytes(c->server_write_key, kAesGcmKeyBytes);
    ZeroBytes(c->client_iv_salt, kAesGcmFixedIvBytes);
    ZeroBytes(c->server_iv_salt, kAesGcmFixedIvBytes);
    c->client_seq = 0;
    c->server_seq = 0;
    TranscriptInit(&c->transcript);
    c->negotiated_cipher = 0;
    crypto::BigIntZero(&c->server_rsa.n);
    crypto::BigIntZero(&c->server_rsa.e);
    c->server_rsa.n_bytes = 0;
    c->server_ec_present = false;
    c->server_ec_curve = ec::CurveId::P256;
    crypto::BigIntZero(&c->server_ec_point.x);
    crypto::BigIntZero(&c->server_ec_point.y);
    c->server_ec_point.infinity = true;
    c->server_hello_seen = false;
    c->server_cert_seen = false;
    c->server_key_exchange_seen = false;
    ZeroBytes(c->server_x25519_pub, kX25519KeyBytes);
    ZeroBytes(c->client_x25519_priv, kX25519KeyBytes);
    c->server_group = kNamedGroupX25519;
    ZeroBytes(c->server_p256_pub, kP256PointBytes);
    ZeroBytes(c->client_p256_priv, kP256ScalarBytes);
    c->client_p256_priv_set = false;
    c->client_x25519_priv_set = false;
    c->check_tls13_downgrade = false;
    c->cert_verify_cb = nullptr;
    c->cert_verify_ctx = nullptr;
    c->server_flight_done = false;
    c->hs_reasm_len = 0;
    c->server_flight_consumed = 0;
    c->status_request_offered = false;
    c->server_status_request_acked = false;
    c->cert_status_seen = false;
    c->ocsp_staple_cb = nullptr;
    c->ocsp_staple_ctx = nullptr;
    c->err = nullptr;
    // Capture the hostname for later cert-CN verification. Empty
    // hostname disables the check (some callers — internal tests,
    // CN-less self-signed deployments — legitimately want this).
    for (u32 i = 0; i < sizeof(c->expected_hostname); ++i)
        c->expected_hostname[i] = 0;
    if (hostname != nullptr)
    {
        u32 i = 0;
        while (hostname[i] != '\0' && i + 1 < sizeof(c->expected_hostname))
        {
            c->expected_hostname[i] = hostname[i];
            ++i;
        }
        c->expected_hostname[i] = '\0';
    }
}

} // namespace

u32 ConnectionStart(Connection* c, const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes],
                    const char* hostname, u8* out, u32 cap)
{
    if (c == nullptr || client_random == nullptr || pms == nullptr || out == nullptr)
        return 0;
    ConnectionReset(c, client_random, pms, hostname);

    // Build the ClientHello body, then the handshake-framed body
    // for transcript hashing, then the record-wrapped version
    // for the wire. With SNI + ECDHE extensions: 77-byte base +
    // 9-byte SNI overhead + up to 255-byte hostname = 341 bytes max.
    u8 ch_body[384];
    const u32 ch_body_len = TlsBuildClientHelloBodyWithSni(c->client_random, hostname, ch_body, sizeof(ch_body));
    if (ch_body_len == 0)
    {
        ConnectionFail(c, "ClientHello body build failed");
        return 0;
    }
    // Mix the 4-byte-handshake-header + body into the transcript.
    u8 hs_msg[4 + sizeof(ch_body)];
    hs_msg[0] = kHandshakeClientHello;
    hs_msg[1] = static_cast<u8>((ch_body_len >> 16) & 0xFF);
    hs_msg[2] = static_cast<u8>((ch_body_len >> 8) & 0xFF);
    hs_msg[3] = static_cast<u8>(ch_body_len & 0xFF);
    CopyBytes(hs_msg + 4, ch_body, ch_body_len);
    TranscriptUpdate(&c->transcript, hs_msg, 4 + ch_body_len);

    const u32 record_len = TlsWrapHandshake(kHandshakeClientHello, ch_body, ch_body_len, out, cap);
    if (record_len == 0)
    {
        ConnectionFail(c, "ClientHello record wrap failed");
        return 0;
    }
    c->state = State::SentClientHello;
    return record_len;
}

u32 ConnectionStartWithClientHello(Connection* c, const u8 client_random[kClientRandomBytes],
                                   const u8 pms[kPreMasterSecretBytes], const char* hostname, const u8* ch_msg,
                                   u32 ch_msg_len, u8* out, u32 cap)
{
    if (c == nullptr || client_random == nullptr || pms == nullptr || ch_msg == nullptr || out == nullptr)
        return 0;
    ConnectionReset(c, client_random, pms, hostname);
    // The pre-built message must be exactly one ClientHello handshake
    // message: type | u24 length | body, with nothing trailing.
    if (ch_msg_len < 4 || ch_msg[0] != kHandshakeClientHello ||
        4u + ((static_cast<u32>(ch_msg[1]) << 16) | (static_cast<u32>(ch_msg[2]) << 8) | ch_msg[3]) != ch_msg_len)
    {
        ConnectionFail(c, "pre-built ClientHello malformed");
        return 0;
    }
    TranscriptUpdate(&c->transcript, ch_msg, ch_msg_len);
    c->check_tls13_downgrade = true;
    const u32 record_len = TlsWrapRecord(kContentHandshake, ch_msg, ch_msg_len, out, cap);
    if (record_len == 0)
    {
        ConnectionFail(c, "ClientHello record wrap failed");
        return 0;
    }
    c->state = State::SentClientHello;
    return record_len;
}

void ConnectionSetEcdheKey(Connection* c, const u8 x25519_private[kX25519KeyBytes])
{
    if (c == nullptr || x25519_private == nullptr)
        return;
    CopyBytes(c->client_x25519_priv, x25519_private, kX25519KeyBytes);
    c->client_x25519_priv_set = true;
}

bool ConnectionSetP256Key(Connection* c, const u8 p256_private[kP256ScalarBytes])
{
    if (c == nullptr || p256_private == nullptr || !crypto::P256PrivateIsValid(p256_private))
        return false;
    CopyBytes(c->client_p256_priv, p256_private, kP256ScalarBytes);
    c->client_p256_priv_set = true;
    return true;
}

void ConnectionWipeSecrets(Connection* c)
{
    if (c == nullptr)
        return;
    crypto::VolatileZero(c->pre_master_secret, sizeof(c->pre_master_secret));
    crypto::VolatileZero(c->master_secret, sizeof(c->master_secret));
    crypto::VolatileZero(c->client_write_key, sizeof(c->client_write_key));
    crypto::VolatileZero(c->server_write_key, sizeof(c->server_write_key));
    crypto::VolatileZero(c->client_iv_salt, sizeof(c->client_iv_salt));
    crypto::VolatileZero(c->server_iv_salt, sizeof(c->server_iv_salt));
    crypto::VolatileZero(c->client_x25519_priv, sizeof(c->client_x25519_priv));
    c->client_x25519_priv_set = false;
    crypto::VolatileZero(c->server_x25519_pub, sizeof(c->server_x25519_pub));
    crypto::VolatileZero(c->client_p256_priv, sizeof(c->client_p256_priv));
    c->client_p256_priv_set = false;
    crypto::VolatileZero(c->server_p256_pub, sizeof(c->server_p256_pub));
    // The reassembly buffer holds raw server handshake bytes (public), but
    // clear it so a stale flight cannot be replayed into a reused state.
    crypto::VolatileZero(c->hs_reasm, sizeof(c->hs_reasm));
    c->hs_reasm_len = 0;
    c->server_flight_consumed = 0;
}

namespace
{

// Cursor over a buffer of consecutive TLS records.
struct RecordIter
{
    const u8* buf;
    u32 len;
    u32 cursor;
};

// Outcome of peeling one record off a RecordIter. A buffer filled from a
// stream transport routinely ends mid-record (TCP segment boundaries are
// independent of TLS record boundaries), so "not all here yet" must stay
// distinct from "this record can never be valid".
enum class RecordStep : u8
{
    Ok,         // *out is a complete record; the cursor moved past it
    Incomplete, // the header or payload has not fully arrived; cursor unchanged
    Overflow,   // length field exceeds 2^14 + 2048 (record_overflow); cursor unchanged
};

RecordStep RecordIterNext(RecordIter* it, RecordView* out)
{
    if (it->cursor >= it->len || it->len - it->cursor < 5)
        return RecordStep::Incomplete;
    if (!TlsPeekRecord(it->buf + it->cursor, it->len - it->cursor, out))
        return RecordStep::Incomplete;
    if (out->length > kTls12MaxCiphertext)
        return RecordStep::Overflow;
    if (5u + out->length > it->len - it->cursor)
        return RecordStep::Incomplete;
    it->cursor += 5u + out->length;
    return RecordStep::Ok;
}

// RFC 8446 §4.1.3 downgrade sentinels in server_random[24..32):
// "DOWNGRD\x01" (TLS 1.2) or "DOWNGRD\x00" (TLS <= 1.1). Checked locally
// here (without calling tls13.cpp) so fuzz_tls links without tls13.cpp.
bool HasTls13DowngradeSentinel(const u8 server_random[kServerRandomBytes])
{
    static constexpr u8 kPrefix[7] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44};
    u8 diff = 0;
    for (u32 i = 0; i < sizeof(kPrefix); ++i)
        diff = static_cast<u8>(diff | (server_random[24 + i] ^ kPrefix[i]));
    if (diff != 0)
        return false;
    return server_random[31] == 0x01 || server_random[31] == 0x00;
}

// Constant-time all-zero check (RFC 7748 §6.1 low-order X25519 rejection).
bool IsAllZeroBytes(const u8* p, u32 n)
{
    u8 acc = 0;
    for (u32 i = 0; i < n; ++i)
        acc = static_cast<u8>(acc | p[i]);
    return acc == 0;
}

// PKCS#1 v1.5 DigestInfo prefix for SHA-384 (RFC 8017 §9.2).
constexpr u8 kPkcs1Sha384DigestPrefix[] = {0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                           0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};

// EC SPKI OIDs (DER body bytes):
//   id-ecPublicKey      1.2.840.10045.2.1
//   prime256v1 (P-256)  1.2.840.10045.3.1.7
//   secp384r1  (P-384)  1.3.132.0.34
constexpr u8 kOidEcPublicKey[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
constexpr u8 kOidPrime256v1[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
constexpr u8 kOidSecp384r1[] = {0x2B, 0x81, 0x04, 0x00, 0x22};

bool Asn1NextChild(const u8* base, u32 total, u32* off, crypto::asn1::Element* e)
{
    if (*off >= total)
        return false;
    if (crypto::asn1::Read(base + *off, total - *off, e) != crypto::asn1::Status::Ok)
        return false;
    const u32 span = e->header_len + e->len;
    if (span > total - *off)
        return false;
    *off += span;
    return true;
}

// Extract an EC public key (NIST P-256 or P-384, uncompressed 0x04 or
// compressed 0x02/0x03 via ec::ParsePublicKey) from a DER leaf X.509 cert.
bool ParseLeafEcPublicKey(const u8* leaf_der, u32 leaf_len, ec::CurveId* out_curve, ec::Point* out_point)
{
    namespace asn1 = crypto::asn1;
    if (leaf_der == nullptr || leaf_len == 0 || out_curve == nullptr || out_point == nullptr)
        return false;

    asn1::Element cert{};
    if (asn1::Read(leaf_der, leaf_len, &cert) != asn1::Status::Ok || cert.tag != asn1::kTagSequence ||
        cert.header_len + cert.len != leaf_len)
        return false;
    asn1::Element tbs{};
    if (asn1::Read(cert.value, cert.len, &tbs) != asn1::Status::Ok || tbs.tag != asn1::kTagSequence)
        return false;

    u32 off = 0;
    asn1::Element e{};
    if (!Asn1NextChild(tbs.value, tbs.len, &off, &e))
        return false;
    if (e.tag == 0xA0 && !Asn1NextChild(tbs.value, tbs.len, &off, &e)) // optional [0] version
        return false;
    if (e.tag != asn1::kTagInteger) // serialNumber
        return false;
    for (u32 i = 0; i < 4; ++i) // signature, issuer, validity, subject
    {
        if (!Asn1NextChild(tbs.value, tbs.len, &off, &e) || e.tag != asn1::kTagSequence)
            return false;
    }
    asn1::Element spki{};
    if (!Asn1NextChild(tbs.value, tbs.len, &off, &spki) || spki.tag != asn1::kTagSequence)
        return false;

    u32 soff = 0;
    asn1::Element alg{};
    asn1::Element bits{};
    if (!Asn1NextChild(spki.value, spki.len, &soff, &alg) || alg.tag != asn1::kTagSequence)
        return false;
    if (!Asn1NextChild(spki.value, spki.len, &soff, &bits) || bits.tag != asn1::kTagBitString || soff != spki.len)
        return false;

    u32 aoff = 0;
    asn1::Element oid{};
    asn1::Element curve_oid{};
    if (!Asn1NextChild(alg.value, alg.len, &aoff, &oid) || oid.tag != asn1::kTagOid ||
        !asn1::OidEquals(oid, kOidEcPublicKey, sizeof(kOidEcPublicKey)))
        return false;
    if (!Asn1NextChild(alg.value, alg.len, &aoff, &curve_oid) || curve_oid.tag != asn1::kTagOid || aoff != alg.len)
        return false;

    ec::CurveId cid = ec::CurveId::P256;
    if (asn1::OidEquals(curve_oid, kOidPrime256v1, sizeof(kOidPrime256v1)))
        cid = ec::CurveId::P256;
    else if (asn1::OidEquals(curve_oid, kOidSecp384r1, sizeof(kOidSecp384r1)))
        cid = ec::CurveId::P384;
    else
        return false;

    if (bits.len < 2 || bits.value[0] != 0x00)
        return false;
    ec::Curve curve{};
    if (!ec::GetCurve(cid, &curve))
        return false;
    if (!ec::ParsePublicKey(curve, bits.value + 1, bits.len - 1, out_point))
        return false;
    *out_curve = cid;
    return true;
}

bool DecodeUnsignedDerInt(const crypto::asn1::Element& e, const u8** out, u32* out_len)
{
    if (e.tag != crypto::asn1::kTagInteger || e.value == nullptr || e.len == 0)
        return false;
    const u8* v = e.value;
    u32 n = e.len;
    if ((v[0] & 0x80) != 0)
        return false; // negative
    if (n > 1 && v[0] == 0x00)
    {
        if ((v[1] & 0x80) == 0)
            return false; // non-minimal
        ++v;
        --n;
    }
    *out = v;
    *out_len = n;
    return true;
}

// Verify RFC 5246 §7.4.3 / RFC 8422 §5.4 ServerKeyExchange signature over
// `client_random[32] || server_random[32] || ServerECDHParams[params_len]`.
// Strictly binds the signature algorithm to the negotiated cipher suite's key
// type (ECDSA only for 0xC02B, RSA only for 0xC02F).
bool VerifyServerKeyExchangeSignature(const Connection* c, const u8* ske_body, u32 ske_body_len,
                                      const ServerKeyExchangeView& ske)
{
    if (ske_body == nullptr || ske.signature == nullptr || ske.sig_len == 0)
        return false;
    if (ske.params_len == 0 || ske.params_len > kMaxSkeParamsBytes || ske.params_len > ske_body_len)
        return false;

    u8 signed_msg[kClientRandomBytes + kServerRandomBytes + kMaxSkeParamsBytes];
    u32 msg_len = 0;
    CopyBytes(signed_msg + msg_len, c->client_random, kClientRandomBytes);
    msg_len += kClientRandomBytes;
    CopyBytes(signed_msg + msg_len, c->server_random, kServerRandomBytes);
    msg_len += kServerRandomBytes;
    CopyBytes(signed_msg + msg_len, ske_body, ske.params_len);
    msg_len += ske.params_len;

    if (c->negotiated_cipher == kCipherTlsEcdheEcdsaAes128GcmSha256)
    {
        if (!c->server_ec_present)
            return false;
        namespace asn1 = crypto::asn1;
        asn1::Element seq{};
        if (asn1::Read(ske.signature, ske.sig_len, &seq) != asn1::Status::Ok || seq.tag != asn1::kTagSequence ||
            seq.header_len + seq.len != ske.sig_len)
            return false;
        u32 off = 0;
        asn1::Element re{};
        asn1::Element se{};
        if (!Asn1NextChild(seq.value, seq.len, &off, &re) || !Asn1NextChild(seq.value, seq.len, &off, &se) ||
            off != seq.len)
            return false;
        const u8* r = nullptr;
        const u8* s = nullptr;
        u32 r_len = 0;
        u32 s_len = 0;
        if (!DecodeUnsignedDerInt(re, &r, &r_len) || !DecodeUnsignedDerInt(se, &s, &s_len))
            return false;

        if (ske.sig_scheme == kSigSchemeEcdsaSecp256r1Sha256)
        {
            if (c->server_ec_curve != ec::CurveId::P256)
                return false;
            u8 digest[crypto::kSha256DigestBytes];
            crypto::Sha256Hash(signed_msg, msg_len, digest);
            ec::Curve curve{};
            if (!ec::GetCurve(ec::CurveId::P256, &curve))
                return false;
            return ec::EcdsaVerify(curve, c->server_ec_point, digest, sizeof(digest), r, r_len, s, s_len);
        }
        if (ske.sig_scheme == kSigSchemeEcdsaSecp384r1Sha384)
        {
            if (c->server_ec_curve != ec::CurveId::P384)
                return false;
            u8 digest[crypto::kSha384DigestBytes];
            crypto::Sha384Hash(signed_msg, msg_len, digest);
            ec::Curve curve{};
            if (!ec::GetCurve(ec::CurveId::P384, &curve))
                return false;
            return ec::EcdsaVerify(curve, c->server_ec_point, digest, sizeof(digest), r, r_len, s, s_len);
        }
        return false; // reject RSA or unsupported signature schemes under 0xC02B
    }

    if (c->negotiated_cipher == kCipherTlsEcdheRsaAes128GcmSha256)
    {
        if (c->server_rsa.n_bytes == 0 || ske.sig_len != c->server_rsa.n_bytes)
            return false;
        if (ske.sig_scheme == kSigSchemeRsaPkcs1Sha256)
        {
            u8 digest[crypto::kSha256DigestBytes];
            crypto::Sha256Hash(signed_msg, msg_len, digest);
            return crypto::RsaPkcs1V15Verify(c->server_rsa, ske.signature, ske.sig_len,
                                             crypto::kPkcs1Sha256DigestPrefix, crypto::kPkcs1Sha256DigestPrefixLen,
                                             digest, sizeof(digest));
        }
        if (ske.sig_scheme == kSigSchemeRsaPkcs1Sha384)
        {
            u8 digest[crypto::kSha384DigestBytes];
            crypto::Sha384Hash(signed_msg, msg_len, digest);
            return crypto::RsaPkcs1V15Verify(c->server_rsa, ske.signature, ske.sig_len, kPkcs1Sha384DigestPrefix,
                                             sizeof(kPkcs1Sha384DigestPrefix), digest, sizeof(digest));
        }
        if (ske.sig_scheme == kSigSchemeRsaPssRsaeSha256)
        {
            u8 digest[crypto::kSha256DigestBytes];
            crypto::Sha256Hash(signed_msg, msg_len, digest);
            return crypto::RsaPssSha256Verify(c->server_rsa, ske.signature, ske.sig_len, digest, sizeof(digest));
        }
        return false; // reject ECDSA or unsupported signature schemes under 0xC02F
    }

    return false;
}

// Result of scanning a TLS 1.2 ServerHello for the RFC 6066 status_request
// echo.
enum class StatusRequestEcho : u8
{
    Absent,
    Present,   // extension 0x0005 with empty extension_data
    Malformed, // extension block does not frame, duplicate 0x0005, or non-empty data
};

// Bounded walk of a TLS 1.2 ServerHello body (already accepted by
// TlsParseServerHello) looking for status_request. Every length is checked
// against the body; the body is attacker-controlled.
StatusRequestEcho ServerHelloStatusRequestEcho(const u8* body, u32 len)
{
    // version(2) + random(32) + session_id<0..32> + cipher(2) + compression(1)
    u32 off = 2 + kServerRandomBytes;
    if (body == nullptr || off >= len)
        return StatusRequestEcho::Malformed;
    const u32 sid_len = body[off];
    off += 1;
    if (sid_len > 32 || sid_len > len - off)
        return StatusRequestEcho::Malformed;
    off += sid_len;
    if (len - off < 3)
        return StatusRequestEcho::Malformed;
    off += 3;
    if (off == len)
        return StatusRequestEcho::Absent; // no extensions block
    if (len - off < 2)
        return StatusRequestEcho::Malformed;
    const u32 ext_total = (static_cast<u32>(body[off]) << 8) | body[off + 1];
    off += 2;
    if (ext_total != len - off)
        return StatusRequestEcho::Malformed;
    StatusRequestEcho result = StatusRequestEcho::Absent;
    while (off < len)
    {
        if (len - off < 4)
            return StatusRequestEcho::Malformed;
        const u32 type = (static_cast<u32>(body[off]) << 8) | body[off + 1];
        const u32 elen = (static_cast<u32>(body[off + 2]) << 8) | body[off + 3];
        off += 4;
        if (elen > len - off)
            return StatusRequestEcho::Malformed;
        if (type == 0x0005)
        {
            if (result == StatusRequestEcho::Present || elen != 0)
                return StatusRequestEcho::Malformed;
            result = StatusRequestEcho::Present;
        }
        off += elen;
    }
    return result;
}

// Dispatch a single, fully-reassembled server handshake message
// (ServerHello / Certificate / ServerKeyExchange / ServerHelloDone). The
// bytes have already been mixed into the transcript by the caller; this only
// performs the per-type semantic parse + state update. Returns
// false on a hard, unrecoverable error (and sets c->err).
bool DispatchServerHandshake(Connection* c, const HandshakeView& hv)
{
    switch (hv.type)
    {
    case kHandshakeServerHello:
    {
        if (c->server_hello_seen || c->server_cert_seen || c->server_key_exchange_seen || c->server_flight_done)
        {
            ConnectionFail(c, "duplicate or out-of-order ServerHello");
            return false;
        }
        u16 cipher = 0;
        if (!TlsParseServerHello(hv.body, hv.length, c->server_random, &cipher))
        {
            ConnectionFail(c, "ServerHello parse failed");
            return false;
        }
        if (c->check_tls13_downgrade && HasTls13DowngradeSentinel(c->server_random))
        {
            ConnectionFail(c, "TLS 1.3 downgrade sentinel in ServerHello");
            return false;
        }
        if (c->status_request_offered)
        {
            const StatusRequestEcho echo = ServerHelloStatusRequestEcho(hv.body, hv.length);
            if (echo == StatusRequestEcho::Malformed)
            {
                ConnectionFail(c, "ServerHello status_request extension malformed");
                return false;
            }
            c->server_status_request_acked = (echo == StatusRequestEcho::Present);
        }
        c->negotiated_cipher = cipher;
        c->server_hello_seen = true;
        return true;
    }
    case kHandshakeCertificate:
    {
        // RFC 5246 §7.4.2: Certificate must arrive once, strictly after
        // ServerHello and before ServerKeyExchange / ServerHelloDone. Rejecting
        // duplicates closes the split-view MITM where a second Certificate
        // overwrites the leaf key after an outer verifier validated the first.
        if (!c->server_hello_seen || c->server_cert_seen || c->server_key_exchange_seen || c->server_flight_done)
        {
            ConnectionFail(c, "duplicate or out-of-order Certificate");
            return false;
        }
        const u8* leaf_der = nullptr;
        u32 leaf_len = 0;
        if (!TlsParseCertificateLeaf(hv.body, hv.length, &leaf_der, &leaf_len))
        {
            ConnectionFail(c, "Certificate parse failed");
            return false;
        }

        if (c->negotiated_cipher == kCipherTlsEcdheEcdsaAes128GcmSha256)
        {
            ec::CurveId ec_curve = ec::CurveId::P256;
            ec::Point ec_point{};
            if (!ParseLeafEcPublicKey(leaf_der, leaf_len, &ec_curve, &ec_point))
            {
                ConnectionFail(c, "leaf cert has no supported EC SPKI for ECDHE-ECDSA");
                return false;
            }
            if (c->cert_verify_cb == nullptr)
            {
                ConnectionFail(c, "no certificate verifier installed");
                return false;
            }
            if (!c->cert_verify_cb(hv.body, hv.length, c->expected_hostname, c->cert_verify_ctx))
            {
                ConnectionFail(c, "certificate verifier rejected chain");
                return false;
            }
            c->server_ec_curve = ec_curve;
            c->server_ec_point = ec_point;
            c->server_ec_present = true;
            c->server_cert_seen = true;
            return true;
        }

        // RSA key exchange (0x009C) or ECDHE-RSA (0xC02F): require an RSA SPKI.
        crypto::x509::Certificate parsed{};
        if (crypto::x509::Parse(leaf_der, leaf_len, &parsed) != crypto::x509::Status::Ok)
        {
            ConnectionFail(c, "X.509 parse failed");
            return false;
        }
        if (!parsed.subject_rsa_present)
        {
            ConnectionFail(c, "leaf cert has no RSA SPKI");
            return false;
        }
        // Verify the exact reassembled Certificate body whose leaf RSA key is
        // about to be committed to c->server_rsa before ServerKeyExchange
        // verification or ClientKeyExchange PMS encryption can use it.
        if (c->cert_verify_cb == nullptr)
        {
            ConnectionFail(c, "no certificate verifier installed");
            return false;
        }
        if (!c->cert_verify_cb(hv.body, hv.length, c->expected_hostname, c->cert_verify_ctx))
        {
            ConnectionFail(c, "certificate verifier rejected chain");
            return false;
        }
        c->server_rsa = parsed.subject_rsa;
        c->server_cert_seen = true;
        return true;
    }
    case kHandshakeCertificateStatus:
    {
        // RFC 6066 sec. 8: only after we offered status_request and the server
        // echoed it; once; strictly between Certificate and
        // ServerKeyExchange / ServerHelloDone.
        if (!c->status_request_offered || !c->server_status_request_acked)
        {
            ConnectionFail(c, "unsolicited CertificateStatus");
            return false;
        }
        if (!c->server_cert_seen || c->cert_status_seen || c->server_key_exchange_seen || c->server_flight_done)
        {
            ConnectionFail(c, "duplicate or out-of-order CertificateStatus");
            return false;
        }
        const u8* ocsp_der = nullptr;
        u32 ocsp_len = 0;
        if (!TlsParseCertificateStatus(hv.body, hv.length, &ocsp_der, &ocsp_len))
        {
            ConnectionFail(c, "CertificateStatus parse failed");
            return false;
        }
        if (c->ocsp_staple_cb == nullptr)
        {
            ConnectionFail(c, "stapled OCSP received without verifier");
            return false;
        }
        if (!c->ocsp_staple_cb(ocsp_der, ocsp_len, c->ocsp_staple_ctx))
        {
            ConnectionFail(c, "stapled OCSP response rejected");
            return false;
        }
        c->cert_status_seen = true;
        return true;
    }
    case kHandshakeServerKeyExchange:
    {
        if (!IsEcdheCipher(c->negotiated_cipher))
        {
            ConnectionFail(c, "unexpected ServerKeyExchange for non-ECDHE cipher");
            return false;
        }
        if (!c->server_hello_seen || !c->server_cert_seen || c->server_key_exchange_seen || c->server_flight_done)
        {
            ConnectionFail(c, "duplicate or out-of-order ServerKeyExchange");
            return false;
        }
        ServerKeyExchangeView ske{};
        if (!TlsParseServerKeyExchange(hv.body, hv.length, &ske))
        {
            ConnectionFail(c, "ServerKeyExchange parse failed");
            return false;
        }
        if (!VerifyServerKeyExchangeSignature(c, hv.body, hv.length, ske))
        {
            ConnectionFail(c, "ServerKeyExchange signature invalid");
            return false;
        }
        if (ske.named_curve == kNamedGroupSecp256r1)
        {
            // The server picked a group we advertised and can compute. Validate the peer point up front so an
            // invalid-curve point fails the handshake here instead of reaching the scalar multiplication.
            if (!c->client_p256_priv_set)
            {
                ConnectionFail(c, "server selected secp256r1 but no P-256 ephemeral key was seeded");
                return false;
            }
            if (ske.point_len != kP256PointBytes || !crypto::P256PointIsValid(ske.server_pubkey))
            {
                ConnectionFail(c, "invalid secp256r1 ServerKeyExchange point");
                return false;
            }
            CopyBytes(c->server_p256_pub, ske.server_pubkey, kP256PointBytes);
            c->server_group = kNamedGroupSecp256r1;
            // The unused X25519 ephemeral is spent now rather than kept for the connection lifetime.
            crypto::VolatileZero(c->client_x25519_priv, sizeof(c->client_x25519_priv));
            c->client_x25519_priv_set = false;
        }
        else
        {
            CopyBytes(c->server_x25519_pub, ske.server_pubkey, kX25519KeyBytes);
            c->server_group = kNamedGroupX25519;
            // The unused P-256 ephemeral must not linger for the connection lifetime.
            crypto::VolatileZero(c->client_p256_priv, sizeof(c->client_p256_priv));
            c->client_p256_priv_set = false;
        }
        c->server_key_exchange_seen = true;
        return true;
    }
    case kHandshakeServerHelloDone:
    {
        if (!c->server_hello_seen || !c->server_cert_seen || c->server_flight_done)
        {
            ConnectionFail(c, "out-of-order ServerHelloDone");
            return false;
        }
        if (IsEcdheCipher(c->negotiated_cipher) && !c->server_key_exchange_seen)
        {
            ConnectionFail(c, "missing ServerKeyExchange before ServerHelloDone");
            return false;
        }
        if (!TlsParseServerHelloDone(hv.body, hv.length))
        {
            ConnectionFail(c, "malformed ServerHelloDone");
            return false;
        }
        // ServerHelloDone ends the server's first flight. We now
        // have everything needed to build the ClientKeyExchange,
        // AND — critically — the SHD message itself has just been
        // mixed into the transcript, so the client's Finished
        // verify_data will be computed over the complete flight.
        c->server_flight_done = true;
        return true;
    }
    default:
        // CertificateRequest or unknown handshake message: fail closed.
        ConnectionFail(c, "unexpected server handshake type");
        return false;
    }
}

// Drain every COMPLETE handshake message currently buffered in
// c->hs_reasm into the transcript + dispatcher. Handshake-message
// boundaries are independent of the TLS records that delivered the
// bytes (RFC 5246 §6.2.1), so we parse the contiguous handshake
// byte-stream here regardless of how it was framed: multiple
// messages coalesced in one record, one message split across
// records, or a flight dribbled across several ConnectionFeed()
// calls.
//
// A trailing PARTIAL message (incomplete 4-byte header, or a
// complete header whose body hasn't fully arrived) is left in the
// buffer for the next call; the consumed bytes are compacted out.
// Stops early — leaving any trailing bytes intact — once
// ServerHelloDone is seen, so a (spec-violating) server that packs
// extra data after SHD doesn't get it silently absorbed.
//
// Returns false only on a hard parse/semantic error.
bool DrainServerHandshakes(Connection* c)
{
    u32 off = 0;
    while (off < c->hs_reasm_len)
    {
        const u32 avail = c->hs_reasm_len - off;
        // Need the full 4-byte handshake header before we can know
        // the message length.
        if (avail < 4)
            break;
        HandshakeView hv{};
        if (!TlsPeekHandshake(c->hs_reasm + off, avail, &hv))
        {
            // TlsPeekHandshake fails when the body hasn't fully
            // arrived yet (length > available). That's a partial
            // message, not corruption — wait for more bytes.
            break;
        }
        const u32 msg_len = 4 + hv.length;
        // Mix the full handshake message (header + body) into the
        // transcript BEFORE dispatching so the later verify_data
        // computation sees the canonical bytes.
        TranscriptUpdate(&c->transcript, c->hs_reasm + off, msg_len);
        if (!DispatchServerHandshake(c, hv))
            return false;
        off += msg_len;
        if (c->server_flight_done)
            break;
    }

    // Compact: drop the consumed prefix, keep any trailing partial.
    if (off > 0)
    {
        const u32 remaining = c->hs_reasm_len - off;
        for (u32 i = 0; i < remaining; ++i)
            c->hs_reasm[i] = c->hs_reasm[off + i];
        c->hs_reasm_len = remaining;
    }
    return true;
}

// Compose the second client flight:
//   ClientKeyExchange (handshake record)
//   ChangeCipherSpec (1-byte record, type 20)
//   Finished (handshake record, ENCRYPTED under new keys)
//
// Returns total bytes written. On failure, sets c->err and
// transitions to Failed.
u32 EmitClientKeyAndFinish(Connection* c, RandomByteFn random_nonzero_byte, u8* out, u32 cap)
{
    u8 cke_body[crypto::kBigIntBits / 8 + 2];
    u32 cke_body_len = 0;

    if (IsEcdheCipher(c->negotiated_cipher))
    {
        if (!c->server_cert_seen || !c->server_key_exchange_seen)
        {
            ConnectionFail(c, "missing server cert or ServerKeyExchange before ECDHE CKE");
            return 0;
        }
        if (c->server_group == kNamedGroupSecp256r1)
        {
            // RFC 8422 §5.10: premaster = the 32-byte X coordinate of d_client * Q_server.
            if (!c->client_p256_priv_set)
            {
                ConnectionFail(c, "no client P-256 private key seeded for ECDHE");
                return 0;
            }
            u8 client_pub[kP256PointBytes];
            u8 shared_pms[32];
            const bool pub_ok = crypto::P256PublicKey(c->client_p256_priv, client_pub);
            const bool ecdh_ok = pub_ok && crypto::P256Ecdh(c->client_p256_priv, c->server_p256_pub, shared_pms);
            // Ephemeral private scalar is spent immediately after computing pub + shared.
            crypto::VolatileZero(c->client_p256_priv, sizeof(c->client_p256_priv));
            c->client_p256_priv_set = false;
            if (!ecdh_ok)
            {
                crypto::VolatileZero(shared_pms, sizeof(shared_pms));
                ConnectionFail(c, "P-256 ECDH failed");
                return 0;
            }
            cke_body_len = TlsBuildClientKeyExchangeEcdheP256Body(client_pub, cke_body, sizeof(cke_body));
            if (cke_body_len == 0)
            {
                crypto::VolatileZero(shared_pms, sizeof(shared_pms));
                ConnectionFail(c, "ECDHE ClientKeyExchange build failed");
                return 0;
            }
            TlsMasterSecretEx(shared_pms, sizeof(shared_pms), c->client_random, c->server_random, c->master_secret);
            crypto::VolatileZero(shared_pms, sizeof(shared_pms));
        }
        else
        {
            if (!c->client_x25519_priv_set)
            {
                ConnectionFail(c, "no client X25519 private key seeded for ECDHE");
                return 0;
            }
            u8 client_pub[kX25519KeyBytes];
            u8 shared_pms[kX25519KeyBytes];
            crypto::X25519Base(client_pub, c->client_x25519_priv);
            crypto::X25519(shared_pms, c->client_x25519_priv, c->server_x25519_pub);
            // Ephemeral private scalar is spent immediately after computing pub + shared.
            crypto::VolatileZero(c->client_x25519_priv, sizeof(c->client_x25519_priv));
            c->client_x25519_priv_set = false;
            // RFC 7748 §6.1: reject all-zero shared secret (low-order peer public key).
            if (IsAllZeroBytes(shared_pms, sizeof(shared_pms)))
            {
                crypto::VolatileZero(shared_pms, sizeof(shared_pms));
                ConnectionFail(c, "all-zero X25519 shared secret");
                return 0;
            }
            cke_body_len = TlsBuildClientKeyExchangeEcdheBody(client_pub, cke_body, sizeof(cke_body));
            if (cke_body_len == 0)
            {
                crypto::VolatileZero(shared_pms, sizeof(shared_pms));
                ConnectionFail(c, "ECDHE ClientKeyExchange build failed");
                return 0;
            }
            // Derive master_secret from the 32-byte X25519 shared secret (RFC 8422 §5.10).
            TlsMasterSecretEx(shared_pms, sizeof(shared_pms), c->client_random, c->server_random, c->master_secret);
            crypto::VolatileZero(shared_pms, sizeof(shared_pms));
        }
    }
    else
    {
        if (!c->server_cert_seen || c->server_rsa.n_bytes == 0)
        {
            ConnectionFail(c, "no server cert before client key exchange");
            return 0;
        }
        cke_body_len = TlsBuildClientKeyExchangeBody(c->server_rsa, c->pre_master_secret, random_nonzero_byte, cke_body,
                                                     sizeof(cke_body));
        if (cke_body_len == 0)
        {
            ConnectionFail(c, "ClientKeyExchange build failed");
            return 0;
        }
        // Derive master_secret from the 48-byte RSA PMS.
        TlsMasterSecret(c->pre_master_secret, c->client_random, c->server_random, c->master_secret);
    }

    // Mix the CKE handshake message into the transcript.
    u8 cke_hs_hdr[4];
    cke_hs_hdr[0] = kHandshakeClientKeyExchange;
    cke_hs_hdr[1] = static_cast<u8>((cke_body_len >> 16) & 0xFF);
    cke_hs_hdr[2] = static_cast<u8>((cke_body_len >> 8) & 0xFF);
    cke_hs_hdr[3] = static_cast<u8>(cke_body_len & 0xFF);
    TranscriptUpdate(&c->transcript, cke_hs_hdr, 4);
    TranscriptUpdate(&c->transcript, cke_body, cke_body_len);

    u8 key_block[kKeyBlockBytes];
    TlsKeyBlock(c->master_secret, c->server_random, c->client_random, key_block);
    SplitKeyBlock(c, key_block);
    crypto::VolatileZero(key_block, sizeof(key_block));
    // Sequence numbers reset to 0 each time CCS flips the
    // cipher (only happens once per direction in TLS 1.2).
    c->client_seq = 0;
    c->server_seq = 0;

    u32 off = 0;

    // Wrap CKE as a Handshake record.
    const u32 cke_rec_len = TlsWrapHandshake(kHandshakeClientKeyExchange, cke_body, cke_body_len, out + off, cap - off);
    if (cke_rec_len == 0)
    {
        ConnectionFail(c, "CKE record wrap failed");
        return 0;
    }
    off += cke_rec_len;

    // ChangeCipherSpec: single 0x01 byte, content type 20.
    static constexpr u8 ccs_payload[1] = {0x01};
    const u32 ccs_rec_len = TlsWrapRecord(kContentChangeCipherSpec, ccs_payload, 1, out + off, cap - off);
    if (ccs_rec_len == 0)
    {
        ConnectionFail(c, "CCS record wrap failed");
        return 0;
    }
    off += ccs_rec_len;

    // Finished: encrypted under the freshly-derived client
    // keys at seq 0.
    const u32 fin_rec_len =
        TlsBuildEncryptedFinished(c->master_secret, c->transcript, c->client_write_key, c->client_iv_salt,
                                  c->client_seq, /*is_client=*/true, out + off, cap - off);
    if (fin_rec_len == 0)
    {
        ConnectionFail(c, "Finished build failed");
        return 0;
    }
    // After sending an encrypted record, advance the client
    // sequence. The client Finished message bytes (4 + 12 = 16)
    // also need to be mixed into the transcript so the server
    // Finished verify_data is computed over the right snapshot.
    u8 client_fin_msg[4 + kVerifyDataBytes];
    client_fin_msg[0] = kHandshakeFinished;
    client_fin_msg[1] = 0;
    client_fin_msg[2] = 0;
    client_fin_msg[3] = kVerifyDataBytes;
    // Re-derive verify_data so we can mix it in. (Slightly
    // wasteful — TlsBuildEncryptedFinished computed it
    // internally — but keeps the API simple.)
    {
        u8 hash[32];
        TranscriptSnapshot(&c->transcript, hash);
        u8 vd[kVerifyDataBytes];
        TlsFinishedVerifyData(c->master_secret, hash, /*is_client=*/true, vd);
        CopyBytes(client_fin_msg + 4, vd, kVerifyDataBytes);
    }
    TranscriptUpdate(&c->transcript, client_fin_msg, sizeof(client_fin_msg));
    c->client_seq++;
    off += fin_rec_len;
    return off;
}

} // namespace

u32 ConnectionFeed(Connection* c, const u8* server_bytes, u32 len, u8* out, u32 cap, RandomByteFn random_nonzero_byte)
{
    if (c == nullptr || server_bytes == nullptr || out == nullptr)
        return 0;
    if (c->state == State::Failed)
        return 0;

    RecordIter it{server_bytes, len, 0};
    if (c->state == State::SentClientHello)
    {
        // First server flight: ServerHello, Certificate,
        // ServerHelloDone. These arrive in one or more handshake
        // records, and the messages may be coalesced into / split
        // across record boundaries (RFC 5246 §6.2.1).
        //
        // The caller (TlsSocketHandshake) re-feeds the FULL
        // accumulated buffer each call, growing it until a flight
        // completes. server_flight_consumed marks how many bytes of
        // that buffer we've already peeled into hs_reasm, so a
        // re-feed skips records it already absorbed rather than
        // double-mixing them into the transcript.
        it.cursor = (c->server_flight_consumed <= len) ? c->server_flight_consumed : len;
        while (!c->server_flight_done)
        {
            RecordView rv{};
            const RecordStep step = RecordIterNext(&it, &rv);
            if (step == RecordStep::Incomplete)
                break; // partial trailing record (or nothing left): wait for more bytes
            if (step == RecordStep::Overflow)
            {
                ConnectionFail(c, "server record exceeds 2^14+2048 (record_overflow)");
                return 0;
            }
            if (rv.type != kContentHandshake)
            {
                ConnectionFail(c, "expected handshake record from server");
                return 0;
            }
            // Append this record's handshake payload to the
            // reassembly buffer (bounded — a hostile peer must not
            // be able to make us buffer unboundedly).
            if (rv.length > Connection::kHsReasmMax - c->hs_reasm_len)
            {
                ConnectionFail(c, "server handshake flight exceeds reassembly buffer");
                return 0;
            }
            for (u32 i = 0; i < rv.length; ++i)
                c->hs_reasm[c->hs_reasm_len + i] = rv.payload[i];
            c->hs_reasm_len += rv.length;
            c->server_flight_consumed = it.cursor;

            // Drain whatever complete handshake messages we now
            // have. Sets server_flight_done when SHD is reached.
            if (!DrainServerHandshakes(c))
                return 0;
        }
        if (c->server_flight_done)
            c->state = State::RecvServerHelloBundle;
    }

    if (c->state == State::RecvServerHelloBundle)
    {
        // Build the second client flight: CKE + CCS + Finished.
        const u32 wrote = EmitClientKeyAndFinish(c, random_nonzero_byte, out, cap);
        if (wrote == 0)
            return 0;
        c->state = State::SentClientKeyAndFinish;
        return wrote;
    }

    if (c->state == State::SentClientKeyAndFinish)
    {
        // Expect server CCS + encrypted Finished.
        // CCS is one record; Finished is the next (encrypted).
        // The caller re-feeds the whole second-flight buffer, so both
        // records are re-peeled from offset 0 each call; either may still be
        // partial.
        RecordView ccs_rv{};
        RecordStep step = RecordIterNext(&it, &ccs_rv);
        if (step == RecordStep::Incomplete)
            return 0; // wait for more
        if (step == RecordStep::Overflow)
        {
            ConnectionFail(c, "record_overflow awaiting CCS");
            return 0;
        }
        if (ccs_rv.type != kContentChangeCipherSpec || ccs_rv.length != 1 || ccs_rv.payload[0] != 0x01)
        {
            ConnectionFail(c, "bad server ChangeCipherSpec");
            return 0;
        }
        // Encrypted Finished
        RecordView fin_rv{};
        step = RecordIterNext(&it, &fin_rv);
        if (step == RecordStep::Incomplete)
            return 0; // wait for more
        if (step == RecordStep::Overflow)
        {
            ConnectionFail(c, "record_overflow awaiting Finished");
            return 0;
        }
        // TlsVerifyEncryptedServerFinished wants the FULL
        // record bytes (including 5-byte header), so use the
        // pre-iter cursor.
        const u8* fin_record = server_bytes + (it.cursor - (5 + fin_rv.length));
        const u32 fin_record_len = 5 + fin_rv.length;
        if (!TlsVerifyEncryptedServerFinished(c->master_secret, c->transcript, c->server_write_key, c->server_iv_salt,
                                              c->server_seq, fin_record, fin_record_len))
        {
            ConnectionFail(c, "server Finished verify failed");
            return 0;
        }
        c->server_seq++;
        c->state = State::Established;
        return 0; // no client bytes owed; handshake complete
    }

    return 0;
}

u32 ConnectionEncryptApp(Connection* c, const u8* pt, u32 pt_len, u8* dst, u32 cap)
{
    if (c == nullptr || c->state != State::Established)
        return 0;
    const u32 wire = TlsEncryptRecord(c->client_write_key, c->client_iv_salt, c->client_seq, kContentApplicationData,
                                      pt, pt_len, dst, cap);
    if (wire == 0)
        return 0;
    c->client_seq++;
    return wire;
}

bool ConnectionDecryptApp(Connection* c, const u8* record_bytes, u32 record_len, u8* pt_out, u32 cap, u32* pt_len_out,
                          bool* peer_closed_out)
{
    if (peer_closed_out != nullptr)
        *peer_closed_out = false;
    if (c == nullptr || c->state != State::Established)
        return false;
    u8 content_type = 0;
    if (!TlsDecryptRecord(c->server_write_key, c->server_iv_salt, c->server_seq, record_bytes, record_len, pt_out, cap,
                          pt_len_out, &content_type))
    {
        // RFC 5246 §6.2.3.3: record-layer AEAD failure (bad_record_mac) is
        // fatal; transition to Failed so a live session cannot be probed
        // repeatedly against the same sequence number and key.
        ConnectionFail(c, "record decrypt failed (bad_record_mac)");
        return false;
    }
    c->server_seq++;
    if (content_type == kContentApplicationData)
        return true;
    // RFC 5246 §7.2.1: an authenticated close_notify (level ignored, two-byte
    // body) ends the stream in order. The record decrypted under the live
    // keys, so it cannot be a truncation attack. Retire the connection the
    // way the TLS 1.3 path does: no further reads or writes, secrets wiped.
    if (content_type == kContentAlert && peer_closed_out != nullptr && *pt_len_out == 2 && pt_out[1] == 0)
    {
        crypto::VolatileZero(pt_out, 2);
        *pt_len_out = 0;
        *peer_closed_out = true;
        ConnectionFail(c, "peer sent close_notify");
        return true;
    }
    // GAP: TLS 1.2 warning-level alerts other than close_notify (e.g. no_renegotiation) and a HelloRequest are
    // fatal here rather than ignored — revisit if a real server sends one on an established connection.
    ConnectionFail(c, "unexpected record content type on established connection");
    return false;
}

// ---------------------------------------------------------------------------
// Transcript hash + Finished message
// ---------------------------------------------------------------------------

void TranscriptInit(Transcript* t)
{
    if (t == nullptr)
        return;
    crypto::Sha256Init(t->ctx);
}

void TranscriptUpdate(Transcript* t, const u8* msg, u32 len)
{
    if (t == nullptr || msg == nullptr || len == 0)
        return;
    crypto::Sha256Update(t->ctx, msg, len);
}

void TranscriptSnapshot(const Transcript* t, u8 out[32])
{
    if (t == nullptr || out == nullptr)
        return;
    // SHA-256 final is destructive — clone the running ctx
    // first so the snapshot doesn't disturb future updates.
    crypto::Sha256Ctx clone = t->ctx;
    crypto::Sha256Final(clone, out);
}

u32 TlsBuildEncryptedFinished(const u8 master_secret[kMasterSecretBytes], const Transcript& transcript,
                              const u8 write_key[kAesGcmKeyBytes], const u8 write_iv_salt[kAesGcmFixedIvBytes],
                              u64 seq_num, bool is_client, u8* dst, u32 cap)
{
    if (master_secret == nullptr || write_key == nullptr || write_iv_salt == nullptr || dst == nullptr)
        return 0;
    u8 hash[32];
    TranscriptSnapshot(&transcript, hash);
    u8 vd[kVerifyDataBytes];
    TlsFinishedVerifyData(master_secret, hash, is_client, vd);
    // Compose the inner handshake message: 4-byte handshake
    // header (type=0x14 Finished, 24-bit length=0x0c) followed
    // by the 12-byte verify_data. Total 16 bytes.
    u8 inner[4 + kVerifyDataBytes];
    inner[0] = kHandshakeFinished;
    inner[1] = 0;
    inner[2] = 0;
    inner[3] = static_cast<u8>(kVerifyDataBytes);
    for (u32 i = 0; i < kVerifyDataBytes; ++i)
        inner[4 + i] = vd[i];
    return TlsEncryptRecord(write_key, write_iv_salt, seq_num, kContentHandshake, inner, sizeof(inner), dst, cap);
}

bool TlsVerifyEncryptedServerFinished(const u8 master_secret[kMasterSecretBytes], const Transcript& transcript,
                                      const u8 read_key[kAesGcmKeyBytes], const u8 read_iv_salt[kAesGcmFixedIvBytes],
                                      u64 seq_num, const u8* record_bytes, u32 record_len)
{
    if (record_bytes == nullptr || master_secret == nullptr)
        return false;
    u8 inner[64];
    u32 inner_len = 0;
    u8 content_type = 0;
    if (!TlsDecryptRecord(read_key, read_iv_salt, seq_num, record_bytes, record_len, inner, sizeof(inner), &inner_len,
                          &content_type))
        return false;
    if (content_type != kContentHandshake)
        return false;
    if (inner_len != 4 + kVerifyDataBytes)
        return false;
    if (inner[0] != kHandshakeFinished || inner[1] != 0 || inner[2] != 0 || inner[3] != kVerifyDataBytes)
        return false;
    u8 hash[32];
    TranscriptSnapshot(&transcript, hash);
    u8 expected_vd[kVerifyDataBytes];
    TlsFinishedVerifyData(master_secret, hash, /*is_client=*/false, expected_vd);
    u8 diff = 0;
    for (u32 i = 0; i < kVerifyDataBytes; ++i)
        diff |= inner[4 + i] ^ expected_vd[i];
    return diff == 0;
}

// ---------------------------------------------------------------------------
// Record-layer AES-GCM encrypt / decrypt
// ---------------------------------------------------------------------------

namespace
{

// Compose the 13-byte TLS 1.2 GCM AAD:
//   seq_num(8 BE) || type(1) || version(2 BE) || length(2 BE)
void BuildGcmAad(u64 seq_num, u8 content_type, u16 plaintext_len, u8 aad[13])
{
    for (u32 i = 0; i < 8; ++i)
        aad[i] = static_cast<u8>((seq_num >> ((7 - i) * 8)) & 0xFF);
    aad[8] = content_type;
    StoreU16Be(aad + 9, kVersionTls12);
    StoreU16Be(aad + 11, plaintext_len);
}

// Build the 12-byte GCM nonce from the per-direction salt + the
// 8-byte explicit-IV (RFC 5288 §3). v0 uses the record seq_num
// as the explicit-IV — same convention OpenSSL / BoringSSL use
// by default. Unique per record because the seq_num is unique.
void BuildGcmNonce(const u8 salt[kAesGcmFixedIvBytes], u64 seq_num, u8 nonce[crypto::kGcmIvBytes])
{
    for (u32 i = 0; i < kAesGcmFixedIvBytes; ++i)
        nonce[i] = salt[i];
    for (u32 i = 0; i < kAesGcmExplicitIvBytes; ++i)
        nonce[kAesGcmFixedIvBytes + i] = static_cast<u8>((seq_num >> ((7 - i) * 8)) & 0xFF);
}

} // namespace

u32 TlsEncryptRecord(const u8 write_key[kAesGcmKeyBytes], const u8 write_iv_salt[kAesGcmFixedIvBytes], u64 seq_num,
                     u8 content_type, const u8* plaintext, u32 plaintext_len, u8* dst, u32 cap)
{
    if (dst == nullptr || write_key == nullptr || write_iv_salt == nullptr)
        return 0;
    if (plaintext_len > 0 && plaintext == nullptr)
        return 0;
    if (plaintext_len > 0xFFFFu - kAesGcmExplicitIvBytes - crypto::kGcmTagBytes)
        return 0;
    const u32 wire_len = 5u + kAesGcmExplicitIvBytes + plaintext_len + crypto::kGcmTagBytes;
    if (cap < wire_len)
        return 0;

    // Record header: type | version | length (length = 8 + pt + 16).
    dst[0] = content_type;
    StoreU16Be(dst + 1, kVersionTls12);
    StoreU16Be(dst + 3, static_cast<u16>(kAesGcmExplicitIvBytes + plaintext_len + crypto::kGcmTagBytes));

    // Explicit IV bytes go on the wire right after the header.
    // We mirror the GCM nonce's explicit-IV half — the seq_num
    // in big-endian byte order.
    u8* explicit_iv = dst + 5;
    for (u32 i = 0; i < kAesGcmExplicitIvBytes; ++i)
        explicit_iv[i] = static_cast<u8>((seq_num >> ((7 - i) * 8)) & 0xFF);

    u8 aad[13];
    BuildGcmAad(seq_num, content_type, static_cast<u16>(plaintext_len), aad);
    u8 nonce[crypto::kGcmIvBytes];
    BuildGcmNonce(write_iv_salt, seq_num, nonce);

    u8* ct = dst + 5 + kAesGcmExplicitIvBytes;
    u8* tag = ct + plaintext_len;
    if (!crypto::AesGcm128Encrypt(write_key, nonce, aad, sizeof(aad), plaintext, plaintext_len, ct, tag))
        return 0;
    return wire_len;
}

bool TlsDecryptRecord(const u8 read_key[kAesGcmKeyBytes], const u8 read_iv_salt[kAesGcmFixedIvBytes], u64 seq_num,
                      const u8* record_bytes, u32 record_len, u8* plaintext_out, u32 cap, u32* out_plaintext_len,
                      u8* out_content_type)
{
    if (record_bytes == nullptr || read_key == nullptr || read_iv_salt == nullptr || out_plaintext_len == nullptr ||
        out_content_type == nullptr)
        return false;
    if (record_len < 5u + kAesGcmExplicitIvBytes + crypto::kGcmTagBytes)
        return false;
    const u8 type = record_bytes[0];
    const u16 version = LoadU16Be(record_bytes + 1);
    const u16 frag_len = LoadU16Be(record_bytes + 3);
    if (version != kVersionTls12)
        return false;
    if (record_len != 5u + frag_len)
        return false;
    if (frag_len < kAesGcmExplicitIvBytes + crypto::kGcmTagBytes)
        return false;
    const u32 plaintext_len = frag_len - kAesGcmExplicitIvBytes - crypto::kGcmTagBytes;
    if (cap < plaintext_len)
        return false;

    const u8* explicit_iv_in = record_bytes + 5;
    const u8* ct = record_bytes + 5 + kAesGcmExplicitIvBytes;
    const u8* tag = ct + plaintext_len;

    // Build the GCM nonce from the salt + the on-wire explicit
    // IV. We trust the server's explicit IV (RFC 5288 only
    // requires uniqueness, and the AEAD tag verify catches any
    // replay-shaped misuse).
    u8 nonce[crypto::kGcmIvBytes];
    for (u32 i = 0; i < kAesGcmFixedIvBytes; ++i)
        nonce[i] = read_iv_salt[i];
    for (u32 i = 0; i < kAesGcmExplicitIvBytes; ++i)
        nonce[kAesGcmFixedIvBytes + i] = explicit_iv_in[i];

    u8 aad[13];
    BuildGcmAad(seq_num, type, static_cast<u16>(plaintext_len), aad);
    if (!crypto::AesGcm128Decrypt(read_key, nonce, aad, sizeof(aad), ct, plaintext_len, tag, plaintext_out))
        return false;
    *out_plaintext_len = plaintext_len;
    *out_content_type = type;
    return true;
}

u32 TlsBuildClientKeyExchangeBody(const crypto::RsaPublicKey& server_rsa, const u8 pms[kPreMasterSecretBytes],
                                  RandomByteFn random_nonzero_byte, u8* dst, u32 cap)
{
    // ClientKeyExchange body for TLS_RSA:
    //   2-byte length | encrypted_PMS (server modulus width)
    if (dst == nullptr || pms == nullptr || random_nonzero_byte == nullptr)
        return 0;
    if (server_rsa.n_bytes == 0 || cap < 2u + server_rsa.n_bytes)
        return 0;
    // Build the padded EM at the modulus width.
    constexpr u32 kMaxModBytes = crypto::kBigIntBits / 8;
    if (server_rsa.n_bytes > kMaxModBytes)
        return 0;
    u8 em[kMaxModBytes];
    if (!Pkcs1V15Type2Pad(server_rsa, pms, kPreMasterSecretBytes, random_nonzero_byte, em))
        return 0;
    // c = EM^e mod n (same primitive RSAVP1 verify uses).
    crypto::BigInt m{};
    if (!crypto::BigIntFromBytesBE(&m, em, server_rsa.n_bytes))
        return 0;
    crypto::BigInt c{};
    crypto::BigIntModExp(&c, m, server_rsa.e, server_rsa.n);
    // Write 2-byte length prefix + ciphertext at modulus width.
    StoreU16Be(dst, static_cast<u16>(server_rsa.n_bytes));
    crypto::BigIntToBytesBE(c, dst + 2, server_rsa.n_bytes);
    return 2u + server_rsa.n_bytes;
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

namespace
{

bool BytesEq(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

// ---------------------------------------------------------------------------
// Fragmented-flight handshake self-test (record/handshake reassembly)
// ---------------------------------------------------------------------------
//
// Proves the client mixes EVERY server handshake message —
// including ServerHelloDone — into its transcript regardless of how
// the server packs those messages into / splits them across TLS
// records. Without the reassembly fix, a flight whose
// ServerHelloDone lands in a later record produces a client
// Finished computed over a transcript missing SHD, and the server
// Finished verify mismatches.
//
// We synthesise a minimal TLS_RSA server: it sends ServerHello +
// Certificate (a real self-signed RSA-512 leaf so x509::Parse +
// SPKI-extraction succeed) + ServerHelloDone, then — acting as the
// server — reproduces the master_secret-derived keys the client
// just computed (legitimate: both peers derive identical keys from
// the same handshake) and replies with CCS + an encrypted server
// Finished. We can reuse the keys the client derived (exposed on
// the Connection) because the RSA PMS round-trip is orthogonal to
// the transcript bug under test, and there is no RSA-decrypt
// primitive in-kernel to recover the PMS the honest way.

// Self-signed RSA-512 leaf, CN=duetos-tls-frag-test. Generated on
// the host with:
//   openssl req -x509 -newkey rsa:512 -nodes -days 3650
//     -subj /CN=duetos-tls-frag-test -outform DER
// (DER, 409 bytes). n_bytes = 64 >= 48+11, so it can carry the PMS.
constexpr u8 kFragTestLeafDer[] = {
    0x30, 0x82, 0x01, 0x95, 0x30, 0x82, 0x01, 0x3f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x47, 0xb8, 0xa8, 0x02,
    0xd0, 0x62, 0x55, 0x6c, 0x75, 0x0f, 0x30, 0x3b, 0x41, 0xe6, 0x0a, 0x23, 0x06, 0x17, 0xbd, 0x2b, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2d, 0x74, 0x6c, 0x73, 0x2d, 0x66, 0x72,
    0x61, 0x67, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31, 0x31, 0x34,
    0x33, 0x39, 0x32, 0x35, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x32, 0x39, 0x31, 0x34, 0x33, 0x39, 0x32, 0x35,
    0x5a, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2d, 0x74, 0x6c, 0x73, 0x2d, 0x66, 0x72, 0x61, 0x67, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x30, 0x5c, 0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x4b, 0x00, 0x30, 0x48, 0x02,
    0x41, 0x00, 0xb4, 0xd2, 0xb1, 0x8f, 0x1a, 0x5c, 0xc7, 0xa2, 0x6a, 0x0c, 0x52, 0x9f, 0xbf, 0x00, 0x4e, 0x40, 0xa6,
    0x2e, 0x12, 0x95, 0x3f, 0x59, 0xd0, 0x5c, 0x43, 0xe4, 0x1f, 0x80, 0x57, 0x06, 0xbb, 0x72, 0xd4, 0x62, 0x22, 0x06,
    0x38, 0xfc, 0xfd, 0x3d, 0x97, 0x0a, 0xb9, 0xa4, 0x2c, 0x66, 0x20, 0xc9, 0x3e, 0x02, 0x6d, 0x53, 0x3a, 0x08, 0xe3,
    0x52, 0xac, 0x80, 0xf0, 0x51, 0xdc, 0x6e, 0x18, 0xbb, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x53, 0x30, 0x51, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x8a, 0x42, 0x07, 0xff, 0xcf, 0xa4, 0x3d, 0x29, 0xe6,
    0x79, 0xe6, 0x52, 0x41, 0x31, 0x1e, 0xdc, 0xf4, 0x8f, 0x77, 0x39, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
    0x18, 0x30, 0x16, 0x80, 0x14, 0x8a, 0x42, 0x07, 0xff, 0xcf, 0xa4, 0x3d, 0x29, 0xe6, 0x79, 0xe6, 0x52, 0x41, 0x31,
    0x1e, 0xdc, 0xf4, 0x8f, 0x77, 0x39, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30,
    0x03, 0x01, 0x01, 0xff, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    0x03, 0x41, 0x00, 0x68, 0x0c, 0x8e, 0x9c, 0x85, 0x48, 0x92, 0xa4, 0x92, 0xd6, 0x90, 0x00, 0x03, 0xf9, 0xeb, 0x52,
    0x4b, 0x9e, 0xb3, 0x4a, 0x81, 0xfe, 0x54, 0x69, 0xb7, 0xf4, 0x20, 0x3d, 0x41, 0x5b, 0x1d, 0xa2, 0x64, 0xde, 0x87,
    0x0f, 0xb5, 0xe7, 0xac, 0x5b, 0xca, 0x1e, 0x99, 0x54, 0x30, 0x77, 0xb8, 0x10, 0xb0, 0x06, 0x7d, 0x3d, 0x90, 0x70,
    0x58, 0x9c, 0x48, 0x74, 0x9c, 0x10, 0x83, 0x1a, 0x9a, 0xc7};

// Deterministic non-zero byte source for the self-test's RSA
// padding / PMS — keeps the run reproducible.
u8 FragTestNonzeroByte()
{
    static u8 counter = 0;
    ++counter;
    if (counter == 0)
        counter = 1;
    return counter;
}

// Append a handshake message (4-byte header + body) to `dst`.
// Returns the new length.
u32 AppendHsMsg(u8* dst, u32 off, u8 hs_type, const u8* body, u32 body_len)
{
    dst[off + 0] = hs_type;
    dst[off + 1] = static_cast<u8>((body_len >> 16) & 0xFF);
    dst[off + 2] = static_cast<u8>((body_len >> 8) & 0xFF);
    dst[off + 3] = static_cast<u8>(body_len & 0xFF);
    for (u32 i = 0; i < body_len; ++i)
        dst[off + 4 + i] = body[i];
    return off + 4 + body_len;
}

// Build the server's first-flight handshake byte-stream (the
// concatenated SH || Cert || SHD handshake messages, no record
// framing). Returns total length. Also reports the byte offsets of
// each message so the caller can choose record boundaries.
struct FlightLayout
{
    u8 stream[1024];
    u32 stream_len;
    u32 cert_off; // start of the Certificate message
    u32 shd_off;  // start of the ServerHelloDone message
};

void BuildServerFlight(FlightLayout* fl)
{
    // ServerHello body: version || server_random(32, 0x5A) ||
    // session_id(0) || cipher(0x009C) || compression(0).
    u8 sh_body[38];
    u32 si = 0;
    sh_body[si++] = 0x03;
    sh_body[si++] = 0x03;
    for (u32 i = 0; i < 32; ++i)
        sh_body[si++] = 0x5A;
    sh_body[si++] = 0x00; // session_id len
    sh_body[si++] = 0x00; // cipher hi
    sh_body[si++] = 0x9C; // cipher lo
    sh_body[si++] = 0x00; // compression

    // Certificate body: cert_list_len(3) || cert_len(3) || der.
    const u32 der_len = sizeof(kFragTestLeafDer);
    u8 cert_body[3 + 3 + sizeof(kFragTestLeafDer)];
    StoreU24Be(cert_body + 0, der_len + 3);
    StoreU24Be(cert_body + 3, der_len);
    for (u32 i = 0; i < der_len; ++i)
        cert_body[6 + i] = kFragTestLeafDer[i];

    u32 off = 0;
    off = AppendHsMsg(fl->stream, off, kHandshakeServerHello, sh_body, si);
    fl->cert_off = off;
    off = AppendHsMsg(fl->stream, off, kHandshakeCertificate, cert_body, sizeof(cert_body));
    fl->shd_off = off;
    off = AppendHsMsg(fl->stream, off, kHandshakeServerHelloDone, nullptr, 0);
    fl->stream_len = off;
}

// Given a client that has just emitted CKE || CCS || (encrypted)
// client-Finished, act as the server: verify the client Finished,
// then build CCS || server-Finished using the keys the client
// derived, feed it back, and confirm the client reaches
// Established. Returns true on full success.
bool ServerCompleteHandshake(Connection* c, const u8* client_hello_rec, u32 client_hello_rec_len,
                             const u8* flight_stream, u32 flight_len, const u8* client_out, u32 client_out_len)
{
    // Parse the three records the client emitted: CKE (handshake),
    // CCS, encrypted Finished.
    RecordIter cit{client_out, client_out_len, 0};
    RecordView cke_rv{};
    RecordView ccs_rv{};
    RecordView fin_rv{};
    if (RecordIterNext(&cit, &cke_rv) != RecordStep::Ok || cke_rv.type != kContentHandshake)
        return false;
    if (RecordIterNext(&cit, &ccs_rv) != RecordStep::Ok || ccs_rv.type != kContentChangeCipherSpec)
        return false;
    if (RecordIterNext(&cit, &fin_rv) != RecordStep::Ok || fin_rv.type != kContentHandshake)
        return false;

    // Rebuild the server's transcript exactly as the client's:
    //   ClientHello || ServerHello || Certificate || ServerHelloDone
    //   || ClientKeyExchange
    // The ClientHello handshake message is the ClientHello record's
    // payload (offset 5, length from the record header).
    RecordView ch_rv{};
    if (!TlsPeekRecord(client_hello_rec, client_hello_rec_len, &ch_rv) || ch_rv.type != kContentHandshake)
        return false;
    Transcript ts{};
    TranscriptInit(&ts);
    TranscriptUpdate(&ts, ch_rv.payload, ch_rv.length);
    TranscriptUpdate(&ts, flight_stream, flight_len);
    // The CKE handshake message is the CKE record's payload (4-byte
    // header + body), already in handshake-message shape.
    TranscriptUpdate(&ts, cke_rv.payload, cke_rv.length);

    // Decrypt the client Finished under the client's write keys
    // (server's read keys) and verify its verify_data matches the
    // "client finished" PRF over the server transcript. This is the
    // decisive check: if SHD were missing from the client's
    // transcript, this verify would fail.
    const u8* fin_record = client_out + (cit.cursor - (5 + fin_rv.length));
    const u32 fin_record_len = 5 + fin_rv.length;
    u8 cfin_inner[64];
    u32 cfin_inner_len = 0;
    u8 cfin_ct = 0;
    if (!TlsDecryptRecord(c->client_write_key, c->client_iv_salt, /*seq=*/0, fin_record, fin_record_len, cfin_inner,
                          sizeof(cfin_inner), &cfin_inner_len, &cfin_ct))
        return false;
    if (cfin_ct != kContentHandshake || cfin_inner_len != 4 + kVerifyDataBytes || cfin_inner[0] != kHandshakeFinished)
        return false;
    u8 ts_hash[32];
    TranscriptSnapshot(&ts, ts_hash);
    u8 want_cvd[kVerifyDataBytes];
    TlsFinishedVerifyData(c->master_secret, ts_hash, /*is_client=*/true, want_cvd);
    if (!BytesEq(cfin_inner + 4, want_cvd, kVerifyDataBytes))
        return false;

    // Mix the client Finished message into the server transcript,
    // then build the server's CCS + encrypted Finished.
    TranscriptUpdate(&ts, cfin_inner, cfin_inner_len);

    u8 server_reply[256];
    u32 ro = 0;
    static constexpr u8 ccs_payload[1] = {0x01};
    const u32 ccs_len =
        TlsWrapRecord(kContentChangeCipherSpec, ccs_payload, 1, server_reply + ro, sizeof(server_reply));
    if (ccs_len == 0)
        return false;
    ro += ccs_len;
    const u32 sfin_len =
        TlsBuildEncryptedFinished(c->master_secret, ts, c->server_write_key, c->server_iv_salt, /*seq=*/0,
                                  /*is_client=*/false, server_reply + ro, sizeof(server_reply) - ro);
    if (sfin_len == 0)
        return false;
    ro += sfin_len;

    // Feed the server's reply to the client. It must verify the
    // server Finished and reach Established.
    u8 unused_out[64];
    ConnectionFeed(c, server_reply, ro, unused_out, sizeof(unused_out), FragTestNonzeroByte);
    return c->state == State::Established;
}

// Drive one complete handshake where the server flight is delivered
// in a specific record framing. `feed_split_at` (>0) inserts a
// ConnectionFeed() boundary: the records up to that record-index
// are fed first, then the rest in a second Feed call (proving the
// flight can be dribbled across multiple Feed() calls). The records
// themselves are described by an array of [start,end) offsets into
// the handshake byte-stream — one record per entry — so the caller
// controls exactly where record boundaries fall (including mid
// handshake message).
struct RecBound
{
    u32 begin;
    u32 end;
};

bool SelfTestAcceptSyntheticCert(const u8*, u32, const char*, void*)
{
    return true;
}

bool RunFramedHandshake(const RecBound* recs, u32 rec_count, u32 feed_after_rec)
{
    FlightLayout fl{};
    BuildServerFlight(&fl);

    // Connection carries a 16 KiB reassembly buffer — keep it off
    // the (shared) boot self-test stack. This self-test is
    // single-threaded and non-reentrant, so a function-local static
    // is safe and zeroed fresh by ConnectionStart each call.
    static Connection c{};
    const u8 client_random[kClientRandomBytes] = {0};
    u8 pms[kPreMasterSecretBytes] = {0};
    pms[0] = 0x03;
    pms[1] = 0x03;
    u8 ch_out[512];
    // Empty hostname -> skip the CN check (the leaf CN is fixed).
    const u32 ch_len = ConnectionStart(&c, client_random, pms, "", ch_out, sizeof(ch_out));
    if (ch_len == 0)
        return false;
    c.cert_verify_cb = SelfTestAcceptSyntheticCert;
    c.cert_verify_ctx = nullptr;

    // Materialise each described record into a contiguous wire
    // buffer.
    static u8 wire[2048];
    u32 wire_len = 0;
    u32 split_byte = 0xFFFFFFFFu; // byte offset of the Feed boundary
    for (u32 r = 0; r < rec_count; ++r)
    {
        const u32 slice_len = recs[r].end - recs[r].begin;
        const u32 w = TlsWrapRecord(kContentHandshake, fl.stream + recs[r].begin, slice_len, wire + wire_len,
                                    sizeof(wire) - wire_len);
        if (w == 0)
            return false;
        wire_len += w;
        if (feed_after_rec != 0 && r + 1 == feed_after_rec)
            split_byte = wire_len;
    }

    u8 cli_out[1024];
    u32 cli_out_len = 0;
    if (split_byte != 0xFFFFFFFFu && split_byte < wire_len)
    {
        // First Feed: only the leading records. The flight is
        // incomplete (no SHD yet, or SHD partial) -> no client
        // output; state stays SentClientHello.
        const u32 w1 = ConnectionFeed(&c, wire, split_byte, cli_out, sizeof(cli_out), FragTestNonzeroByte);
        if (c.state == State::Failed || w1 != 0 || c.state != State::SentClientHello)
            return false;
        // Second Feed: the full accumulated buffer (the caller
        // re-feeds from offset 0, matching TlsSocketHandshake).
        cli_out_len = ConnectionFeed(&c, wire, wire_len, cli_out, sizeof(cli_out), FragTestNonzeroByte);
    }
    else
    {
        cli_out_len = ConnectionFeed(&c, wire, wire_len, cli_out, sizeof(cli_out), FragTestNonzeroByte);
    }
    if (c.state != State::SentClientKeyAndFinish || cli_out_len == 0)
        return false;

    return ServerCompleteHandshake(&c, ch_out, ch_len, fl.stream, fl.stream_len, cli_out, cli_out_len);
}

// Returns true iff every framing variant drives a complete,
// Finished-verifying handshake.
bool TlsFragmentationCases()
{
    FlightLayout fl{};
    BuildServerFlight(&fl);
    const u32 end = fl.stream_len;

    // Case A (baseline): all three messages coalesced in ONE record.
    {
        const RecBound recs[] = {{0, end}};
        if (!RunFramedHandshake(recs, 1, 0))
            return false;
    }
    // Fail-closed negative: without cert_verify_cb installed, the same valid
    // synthetic Certificate flight MUST abort the handshake (gm:s31:00).
    {
        static Connection c_null{};
        const u8 client_random[kClientRandomBytes] = {0};
        u8 pms[kPreMasterSecretBytes] = {0};
        pms[0] = 0x03;
        pms[1] = 0x03;
        u8 ch_out[512];
        if (ConnectionStart(&c_null, client_random, pms, "selftest.local", ch_out, sizeof(ch_out)) == 0)
            return false;
        static u8 wire[2048];
        const u32 wire_len = TlsWrapRecord(kContentHandshake, fl.stream, end, wire, sizeof(wire));
        if (wire_len == 0)
            return false;
        u8 cli_out[1024];
        const u32 out_len = ConnectionFeed(&c_null, wire, wire_len, cli_out, sizeof(cli_out), FragTestNonzeroByte);
        if (out_len != 0 || c_null.state != State::Failed)
            return false;
    }
    // Case B: SH, Cert, SHD as THREE separate records, one Feed call.
    {
        const RecBound recs[] = {{0, fl.cert_off}, {fl.cert_off, fl.shd_off}, {fl.shd_off, end}};
        if (!RunFramedHandshake(recs, 3, 0))
            return false;
    }
    // Case C: same three records, but split across TWO Feed calls
    // with the boundary AFTER record 2 (SH+Cert fed first, SHD
    // arrives in the second Feed).
    {
        const RecBound recs[] = {{0, fl.cert_off}, {fl.cert_off, fl.shd_off}, {fl.shd_off, end}};
        if (!RunFramedHandshake(recs, 3, 2))
            return false;
    }
    // Case D: a single handshake message SPLIT across two records —
    // the Certificate message is cut in the middle, so the client
    // must buffer the partial until the rest arrives. Also split the
    // Feed call mid-Certificate to exercise cross-Feed reassembly of
    // one message.
    {
        const u32 cert_mid = fl.cert_off + ((fl.shd_off - fl.cert_off) / 2);
        const RecBound recs[] = {{0, fl.cert_off}, {fl.cert_off, cert_mid}, {cert_mid, fl.shd_off}, {fl.shd_off, end}};
        // Feed boundary after record 2 (mid-Certificate).
        if (!RunFramedHandshake(recs, 4, 2))
            return false;
    }
    return true;
}

} // namespace

void TlsSelfTest()
{
    using arch::SerialWrite;

    // Test 1: PRF round-trips a known reference value. Use the
    // PRF to derive 48 bytes from a 48-byte "PMS" of zeros and
    // 32+32 bytes of zero randoms — confirms output length and
    // gives a stable byte for the next step to depend on.
    u8 pms[kPreMasterSecretBytes] = {0};
    u8 cr[kClientRandomBytes] = {0};
    u8 sr[kServerRandomBytes] = {0};
    u8 ms[kMasterSecretBytes];
    TlsMasterSecret(pms, cr, sr, ms);
    // First 4 bytes of PRF(<all-zero>, "master secret", <all-zero seed>):
    // Computed offline via Python:
    //   import hmac, hashlib
    //   def P(secret, seed):
    //       out, A = b'', seed
    //       while len(out) < 48:
    //           A = hmac.new(secret, A, hashlib.sha256).digest()
    //           out += hmac.new(secret, A+seed, hashlib.sha256).digest()
    //       return out[:48]
    //   P(b'\x00'*48, b'master secret' + b'\x00'*64).hex()
    // First 4 bytes: 49 cf ae e5.
    const u8 want_ms0[4] = {0x49, 0xCF, 0xAE, 0xE5};
    if (!BytesEq(ms, want_ms0, 4))
    {
        SerialWrite("[tls] FAIL master-secret-prf\n");
        return;
    }

    // Test 2: key_block fills exactly kKeyBlockBytes (40).
    u8 kb[kKeyBlockBytes];
    TlsKeyBlock(ms, sr, cr, kb);
    // Spot check: bytes 0..3 of derived key_block are stable
    // for the all-zero inputs. Computed offline:
    //   P(ms, b'key expansion' + sr + cr).hex() first 4 bytes.
    const u8 want_kb0[4] = {0x3A, 0x23, 0x6A, 0xFD};
    if (!BytesEq(kb, want_kb0, 4))
    {
        SerialWrite("[tls] FAIL key-block-prf\n");
        return;
    }

    // Test 3: Finished verify_data is 12 bytes from the same
    // PRF, with a different label. Confirms label routing is
    // correct.
    u8 fake_transcript[32] = {0};
    u8 vd_client[kVerifyDataBytes];
    u8 vd_server[kVerifyDataBytes];
    TlsFinishedVerifyData(ms, fake_transcript, /*is_client=*/true, vd_client);
    TlsFinishedVerifyData(ms, fake_transcript, /*is_client=*/false, vd_server);
    // The two MUST differ (different labels). If they match,
    // the label argument got swallowed somewhere.
    bool same = true;
    for (u32 i = 0; i < kVerifyDataBytes; ++i)
    {
        if (vd_client[i] != vd_server[i])
        {
            same = false;
            break;
        }
    }
    if (same)
    {
        SerialWrite("[tls] FAIL finished-labels-collide\n");
        return;
    }

    // Test 4: ClientHello body has the right shape.
    //   2 (version) + 32 (random) + 1 (session-id len = 0) +
    //   2 (cipher-suites len = 6) + 6 (0xC02B, 0xC02F, 0x009C) +
    //   2 (compression = {1, 0}) + 2 (ext_len = 32) +
    //   10 (supported_groups: x25519 + secp256r1) + 6 (ec_point_formats) + 16 (sig_algs) = 79 bytes.
    u8 ch_body[128];
    const u32 ch_len = TlsBuildClientHelloBody(cr, ch_body, sizeof(ch_body));
    if (ch_len != 79)
    {
        SerialWrite("[tls] FAIL clienthello-len\n");
        return;
    }
    // Version field is TLS 1.2 (0x03 0x03).
    if (ch_body[0] != 0x03 || ch_body[1] != 0x03)
    {
        SerialWrite("[tls] FAIL clienthello-version\n");
        return;
    }
    // Cipher-suite list: 2-byte length (6) followed by 0xC02B, 0xC02F, 0x009C.
    if (ch_body[35] != 0x00 || ch_body[36] != 0x06 || ch_body[37] != 0xC0 || ch_body[38] != 0x2B ||
        ch_body[39] != 0xC0 || ch_body[40] != 0x2F || ch_body[41] != 0x00 || ch_body[42] != 0x9C)
    {
        SerialWrite("[tls] FAIL clienthello-cipher\n");
        return;
    }

    // Test 5: TlsWrapHandshake produces a well-formed record
    // around a synthetic 5-byte body.
    const u8 fake_body[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
    u8 rec[64];
    const u32 rec_len = TlsWrapHandshake(kHandshakeClientHello, fake_body, sizeof(fake_body), rec, sizeof(rec));
    if (rec_len != 5 + 4 + 5)
    {
        SerialWrite("[tls] FAIL wrap-handshake-len\n");
        return;
    }
    if (rec[0] != kContentHandshake || rec[1] != 0x03 || rec[2] != 0x03)
    {
        SerialWrite("[tls] FAIL wrap-handshake-header\n");
        return;
    }
    // Record payload length = 4 (hs header) + 5 (body) = 9.
    if (rec[3] != 0 || rec[4] != 9)
    {
        SerialWrite("[tls] FAIL wrap-handshake-paylen\n");
        return;
    }
    // Handshake type byte at rec[5], 24-bit length at rec[6..8].
    if (rec[5] != kHandshakeClientHello || rec[6] != 0 || rec[7] != 0 || rec[8] != 5)
    {
        SerialWrite("[tls] FAIL wrap-handshake-hsheader\n");
        return;
    }
    if (rec[9] != 0x11 || rec[13] != 0x55)
    {
        SerialWrite("[tls] FAIL wrap-handshake-body\n");
        return;
    }

    // Test 6: Round-trip a synthetic ServerHello body and
    // confirm the parser extracts server_random + cipher.
    u8 sh_body[64];
    u32 si = 0;
    // version 0x0303
    sh_body[si++] = 0x03;
    sh_body[si++] = 0x03;
    // server_random: 0xAB filled
    for (u32 i = 0; i < 32; ++i)
        sh_body[si++] = 0xAB;
    // session_id (empty)
    sh_body[si++] = 0;
    // cipher_suite = TLS_RSA_WITH_AES_128_GCM_SHA256 = 0x009C
    sh_body[si++] = 0x00;
    sh_body[si++] = 0x9C;
    // compression_method = null (0)
    sh_body[si++] = 0;
    u8 parsed_sr[32];
    u16 parsed_cipher = 0;
    if (!TlsParseServerHello(sh_body, si, parsed_sr, &parsed_cipher))
    {
        SerialWrite("[tls] FAIL parse-serverhello\n");
        return;
    }
    if (parsed_cipher != kCipherTlsRsaAes128GcmSha256)
    {
        SerialWrite("[tls] FAIL parse-serverhello-cipher\n");
        return;
    }
    for (u32 i = 0; i < 32; ++i)
    {
        if (parsed_sr[i] != 0xAB)
        {
            SerialWrite("[tls] FAIL parse-serverhello-random\n");
            return;
        }
    }
    // Also confirm ECDHE suites 0xC02B and 0xC02F parse cleanly.
    sh_body[35] = 0xC0;
    sh_body[36] = 0x2B;
    if (!TlsParseServerHello(sh_body, si, parsed_sr, &parsed_cipher) ||
        parsed_cipher != kCipherTlsEcdheEcdsaAes128GcmSha256)
    {
        SerialWrite("[tls] FAIL parse-serverhello-ecdhe-ecdsa\n");
        return;
    }
    sh_body[35] = 0xC0;
    sh_body[36] = 0x2F;
    if (!TlsParseServerHello(sh_body, si, parsed_sr, &parsed_cipher) ||
        parsed_cipher != kCipherTlsEcdheRsaAes128GcmSha256)
    {
        SerialWrite("[tls] FAIL parse-serverhello-ecdhe-rsa\n");
        return;
    }
    // Tampered: replace cipher with one we don't support.
    sh_body[35] = 0x00;
    sh_body[36] = 0xFF; // unsupported
    if (TlsParseServerHello(sh_body, si, parsed_sr, &parsed_cipher))
    {
        SerialWrite("[tls] FAIL parse-serverhello-bad-cipher-accepted\n");
        return;
    }

    // Test 6b: ServerKeyExchange parser (X25519 valid + negative cases).
    {
        u8 ske_raw[36 + 4 + 4] = {};
        ske_raw[0] = 0x03; // named_curve
        ske_raw[1] = 0x00;
        ske_raw[2] = 0x1D; // x25519
        ske_raw[3] = 0x20; // 32 bytes
        for (u32 i = 0; i < 32; ++i)
            ske_raw[4 + i] = static_cast<u8>(0x20 + i);
        ske_raw[36] = 0x04;
        ske_raw[37] = 0x03; // ecdsa_secp256r1_sha256
        ske_raw[38] = 0x00;
        ske_raw[39] = 0x04;
        ske_raw[40] = 0xDE;
        ske_raw[41] = 0xAD;
        ske_raw[42] = 0xBE;
        ske_raw[43] = 0xEF;
        ServerKeyExchangeView ske{};
        if (!TlsParseServerKeyExchange(ske_raw, sizeof(ske_raw), &ske) || ske.named_curve != 0x001D ||
            ske.sig_scheme != kSigSchemeEcdsaSecp256r1Sha256 || ske.params_len != 36 || ske.sig_len != 4 ||
            ske.server_pubkey[0] != 0x20 || ske.signature[0] != 0xDE)
        {
            SerialWrite("[tls] FAIL parse-ske-valid\n");
            return;
        }
        // Wrong curve -> reject.
        ske_raw[2] = 0x17;
        if (TlsParseServerKeyExchange(ske_raw, sizeof(ske_raw), &ske))
        {
            SerialWrite("[tls] FAIL parse-ske-bad-curve-accepted\n");
            return;
        }
        // Truncated -> reject.
        ske_raw[2] = 0x1D;
        if (TlsParseServerKeyExchange(ske_raw, sizeof(ske_raw) - 1, &ske))
        {
            SerialWrite("[tls] FAIL parse-ske-trunc-accepted\n");
            return;
        }
    }

    // Test 7: Certificate message with one 5-byte fake "cert".
    //   3 bytes list len = 0x000008
    //     3 bytes cert len = 0x000005
    //     5 bytes cert body 0xCA 0xFE 0xBA 0xBE 0x42
    u8 cert_body[16];
    cert_body[0] = 0x00;
    cert_body[1] = 0x00;
    cert_body[2] = 0x08;
    cert_body[3] = 0x00;
    cert_body[4] = 0x00;
    cert_body[5] = 0x05;
    cert_body[6] = 0xCA;
    cert_body[7] = 0xFE;
    cert_body[8] = 0xBA;
    cert_body[9] = 0xBE;
    cert_body[10] = 0x42;
    const u8* leaf = nullptr;
    u32 leaf_len = 0;
    if (!TlsParseCertificateLeaf(cert_body, 11, &leaf, &leaf_len))
    {
        SerialWrite("[tls] FAIL parse-cert\n");
        return;
    }
    if (leaf_len != 5 || leaf[0] != 0xCA || leaf[4] != 0x42)
    {
        SerialWrite("[tls] FAIL parse-cert-leaf-bytes\n");
        return;
    }

    // Test 8: ServerHelloDone is zero-length.
    if (!TlsParseServerHelloDone(nullptr, 0))
    {
        SerialWrite("[tls] FAIL parse-shd-empty\n");
        return;
    }
    if (TlsParseServerHelloDone(cert_body, 1))
    {
        SerialWrite("[tls] FAIL parse-shd-nonempty-accepted\n");
        return;
    }

    // Test 9: Record/handshake peek round-trip.
    // Re-use the record we built in test 5 (rec / rec_len).
    RecordView rv{};
    if (!TlsPeekRecord(rec, rec_len, &rv))
    {
        SerialWrite("[tls] FAIL peek-record\n");
        return;
    }
    if (rv.type != kContentHandshake || rv.version != kVersionTls12 || rv.length != 9)
    {
        SerialWrite("[tls] FAIL peek-record-fields\n");
        return;
    }
    HandshakeView hv{};
    if (!TlsPeekHandshake(rv.payload, rv.length, &hv))
    {
        SerialWrite("[tls] FAIL peek-handshake\n");
        return;
    }
    if (hv.type != kHandshakeClientHello || hv.length != 5 || hv.body[0] != 0x11 || hv.body[4] != 0x55)
    {
        SerialWrite("[tls] FAIL peek-handshake-fields\n");
        return;
    }

    // Test 10: PKCS#1 v1.5 type-2 padding (ClientKeyExchange).
    // Confirm the EM shape (0x00 0x02 PS 0x00 M) and that PS
    // contains no zero bytes. ModExp itself is exercised by
    // RsaSelfTest's toy key — here we only need to test the
    // padding + ClientKeyExchange wire shape.
    struct Det
    {
        static u8 NonZero()
        {
            static u8 counter = 0;
            ++counter;
            if (counter == 0)
                counter = 1;
            return counter;
        }
    };
    crypto::RsaPublicKey toy{};
    crypto::BigIntZero(&toy.n);
    crypto::BigIntZero(&toy.e);
    toy.n_bytes = 64;
    u8 em64[64];
    const u8 msg = 0x42;
    if (!Pkcs1V15Type2Pad(toy, &msg, 1, &Det::NonZero, em64))
    {
        SerialWrite("[tls] FAIL pkcs1-type2-pad\n");
        return;
    }
    if (em64[0] != 0x00 || em64[1] != 0x02 || em64[62] != 0x00 || em64[63] != 0x42)
    {
        SerialWrite("[tls] FAIL pkcs1-type2-shape\n");
        return;
    }
    for (u32 i = 2; i < 62; ++i)
    {
        if (em64[i] == 0)
        {
            SerialWrite("[tls] FAIL pkcs1-type2-ps-zero\n");
            return;
        }
    }
    // Modulus too small to fit PMS + padding -> reject.
    crypto::RsaPublicKey tiny{};
    crypto::BigIntZero(&tiny.n);
    tiny.n.limbs[0] = 3233;
    tiny.n.used = 1;
    crypto::BigIntZero(&tiny.e);
    tiny.e.limbs[0] = 17;
    tiny.e.used = 1;
    tiny.n_bytes = 2;
    u8 pms_zero[kPreMasterSecretBytes] = {0};
    u8 cke_buf[256];
    if (TlsBuildClientKeyExchangeBody(tiny, pms_zero, &Det::NonZero, cke_buf, sizeof(cke_buf)) != 0)
    {
        SerialWrite("[tls] FAIL cke-tiny-mod-accepted\n");
        return;
    }
    // 65-byte modulus is large enough — confirm body shape.
    crypto::RsaPublicKey big{};
    crypto::BigIntZero(&big.n);
    big.n.limbs[16] = 1; // 513-bit value, n_bytes = 65
    big.n.used = 17;
    crypto::BigIntZero(&big.e);
    big.e.limbs[0] = 3;
    big.e.used = 1;
    big.n_bytes = 65;
    const u32 cke_len = TlsBuildClientKeyExchangeBody(big, pms_zero, &Det::NonZero, cke_buf, sizeof(cke_buf));
    if (cke_len != 2 + 65 || cke_buf[0] != 0x00 || cke_buf[1] != 0x41)
    {
        SerialWrite("[tls] FAIL cke-len-prefix\n");
        return;
    }

    // Test 11: AES-GCM record encrypt/decrypt round-trip.
    // Build a 9-byte plaintext, encrypt under a known key+salt
    // at seq=42, decrypt with the same params, recover bytes.
    const u8 record_key[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                               0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};
    const u8 record_salt[4] = {0xCA, 0xFE, 0xBA, 0xBE};
    const u8 record_pt[9] = {'H', 'e', 'l', 'l', 'o', ' ', 'T', 'L', 'S'};
    u8 record_wire[64];
    const u32 record_wire_len = TlsEncryptRecord(record_key, record_salt, /*seq_num=*/42, kContentApplicationData,
                                                 record_pt, sizeof(record_pt), record_wire, sizeof(record_wire));
    if (record_wire_len != 5u + 8u + sizeof(record_pt) + 16u)
    {
        SerialWrite("[tls] FAIL record-enc-len\n");
        return;
    }
    if (record_wire[0] != kContentApplicationData || record_wire[1] != 0x03 || record_wire[2] != 0x03)
    {
        SerialWrite("[tls] FAIL record-enc-header\n");
        return;
    }
    u8 record_back[32];
    u32 record_back_len = 0;
    u8 record_back_type = 0;
    if (!TlsDecryptRecord(record_key, record_salt, /*seq_num=*/42, record_wire, record_wire_len, record_back,
                          sizeof(record_back), &record_back_len, &record_back_type))
    {
        SerialWrite("[tls] FAIL record-dec\n");
        return;
    }
    if (record_back_len != sizeof(record_pt) || record_back_type != kContentApplicationData)
    {
        SerialWrite("[tls] FAIL record-dec-shape\n");
        return;
    }
    for (u32 i = 0; i < sizeof(record_pt); ++i)
    {
        if (record_back[i] != record_pt[i])
        {
            SerialWrite("[tls] FAIL record-dec-bytes\n");
            return;
        }
    }
    // Flip a ciphertext byte and confirm decrypt fails (the
    // AEAD tag catches it).
    record_wire[14] ^= 0x80;
    if (TlsDecryptRecord(record_key, record_salt, 42, record_wire, record_wire_len, record_back, sizeof(record_back),
                         &record_back_len, &record_back_type))
    {
        SerialWrite("[tls] FAIL record-dec-tamper-accepted\n");
        return;
    }
    record_wire[14] ^= 0x80; // restore
    // Wrong seq_num at decrypt -> AAD mismatch -> tag fail.
    if (TlsDecryptRecord(record_key, record_salt, /*seq_num=*/43, record_wire, record_wire_len, record_back,
                         sizeof(record_back), &record_back_len, &record_back_type))
    {
        SerialWrite("[tls] FAIL record-dec-wrong-seq-accepted\n");
        return;
    }

    // Test 12: Finished round-trip + transcript verify.
    // Build two parallel transcripts (client + server), feed
    // both the same handshake bytes, then verify the client's
    // encrypted Finished re-snaps the same verify_data and
    // that a server Finished computed with the matching
    // master_secret + transcript verifies via
    // TlsVerifyEncryptedServerFinished.
    Transcript tr_client{};
    Transcript tr_server{};
    TranscriptInit(&tr_client);
    TranscriptInit(&tr_server);
    // Feed three synthetic handshake messages into both
    // transcripts. Any 4-byte-headered byte sequence will do
    // for the test — we just need both sides to agree.
    const u8 msg_a[] = {0x01, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC};
    const u8 msg_b[] = {0x02, 0x00, 0x00, 0x02, 0xDE, 0xAD};
    const u8 msg_c[] = {0x0E, 0x00, 0x00, 0x00}; // ServerHelloDone
    TranscriptUpdate(&tr_client, msg_a, sizeof(msg_a));
    TranscriptUpdate(&tr_server, msg_a, sizeof(msg_a));
    TranscriptUpdate(&tr_client, msg_b, sizeof(msg_b));
    TranscriptUpdate(&tr_server, msg_b, sizeof(msg_b));
    TranscriptUpdate(&tr_client, msg_c, sizeof(msg_c));
    TranscriptUpdate(&tr_server, msg_c, sizeof(msg_c));

    // Use a synthetic master_secret + a single key for both
    // directions (simplifies the test; real handshake derives
    // distinct client/server keys from key_block).
    u8 test_ms[kMasterSecretBytes];
    for (u32 i = 0; i < kMasterSecretBytes; ++i)
        test_ms[i] = static_cast<u8>(0xA0 + (i & 0x1F));
    const u8 test_key[kAesGcmKeyBytes] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                          0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const u8 test_salt[kAesGcmFixedIvBytes] = {0x20, 0x21, 0x22, 0x23};

    // Client builds its Finished. Then the SERVER side
    // (different transcript at this exact point — client's
    // Finished hasn't been mixed in yet) would expect to see
    // exactly this verify_data when it decrypts.
    u8 client_fin_wire[64];
    const u32 client_fin_len = TlsBuildEncryptedFinished(test_ms, tr_client, test_key, test_salt, /*seq_num=*/0,
                                                         /*is_client=*/true, client_fin_wire, sizeof(client_fin_wire));
    if (client_fin_len == 0)
    {
        SerialWrite("[tls] FAIL fin-build\n");
        return;
    }

    // Decrypt the client Finished to confirm verify_data
    // matches what's expected with the "client finished" label.
    u8 fin_pt[32];
    u32 fin_pt_len = 0;
    u8 fin_pt_type = 0;
    if (!TlsDecryptRecord(test_key, test_salt, /*seq_num=*/0, client_fin_wire, client_fin_len, fin_pt, sizeof(fin_pt),
                          &fin_pt_len, &fin_pt_type))
    {
        SerialWrite("[tls] FAIL fin-decrypt\n");
        return;
    }
    if (fin_pt_type != kContentHandshake || fin_pt_len != 4 + kVerifyDataBytes || fin_pt[0] != kHandshakeFinished)
    {
        SerialWrite("[tls] FAIL fin-shape\n");
        return;
    }
    u8 fin_hash[32];
    TranscriptSnapshot(&tr_server, fin_hash);
    u8 want_client_vd[kVerifyDataBytes];
    TlsFinishedVerifyData(test_ms, fin_hash, /*is_client=*/true, want_client_vd);
    for (u32 i = 0; i < kVerifyDataBytes; ++i)
    {
        if (fin_pt[4 + i] != want_client_vd[i])
        {
            SerialWrite("[tls] FAIL fin-vd\n");
            return;
        }
    }

    // Now mix the client Finished message bytes into the
    // server's transcript (the server's view of what the
    // client just sent), then have a "server" build its
    // Finished and verify it from the client side.
    u8 client_fin_msg[4 + kVerifyDataBytes];
    client_fin_msg[0] = kHandshakeFinished;
    client_fin_msg[1] = 0;
    client_fin_msg[2] = 0;
    client_fin_msg[3] = kVerifyDataBytes;
    for (u32 i = 0; i < kVerifyDataBytes; ++i)
        client_fin_msg[4 + i] = want_client_vd[i];
    TranscriptUpdate(&tr_server, client_fin_msg, sizeof(client_fin_msg));
    TranscriptUpdate(&tr_client, client_fin_msg, sizeof(client_fin_msg));

    u8 server_fin_wire[64];
    const u32 server_fin_len = TlsBuildEncryptedFinished(test_ms, tr_server, test_key, test_salt, /*seq_num=*/0,
                                                         /*is_client=*/false, server_fin_wire, sizeof(server_fin_wire));
    if (server_fin_len == 0)
    {
        SerialWrite("[tls] FAIL srvfin-build\n");
        return;
    }
    if (!TlsVerifyEncryptedServerFinished(test_ms, tr_client, test_key, test_salt, /*seq_num=*/0, server_fin_wire,
                                          server_fin_len))
    {
        SerialWrite("[tls] FAIL srvfin-verify\n");
        return;
    }
    // Negative: tamper with the encrypted Finished -> verify
    // fails (GCM tag catches it before we even reach the
    // verify_data compare).
    server_fin_wire[5 + kAesGcmExplicitIvBytes] ^= 0x80;
    if (TlsVerifyEncryptedServerFinished(test_ms, tr_client, test_key, test_salt, 0, server_fin_wire, server_fin_len))
    {
        SerialWrite("[tls] FAIL srvfin-tamper-accepted\n");
        return;
    }

    // Test 13: Fragmented server flight. Drive the full client
    // handshake with SH/Cert/SHD framed coalesced, as three
    // separate records, split across two Feed calls, and with one
    // handshake message split across record boundaries — asserting
    // the client reaches Established and its Finished verifies in
    // EVERY framing. This is the regression guard for the
    // record/handshake-reassembly fix.
    if (!TlsFragmentationCases())
    {
        SerialWrite("[tls-fragmentation-selftest] FAIL\n");
        return;
    }
    SerialWrite("[tls-fragmentation-selftest] PASS\n");

    SerialWrite("[tls] PASS (prf + cke + record-aead + transcript + finished + srv-fin verify)\n");
}
} // namespace duetos::net::tls
