#include "net/tls13.h"

#include "arch/x86_64/serial.h"
#include "crypto/aes_gcm.h"
#include "crypto/asn1.h"
#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/sha512.h"
#include "crypto/wipe.h"
#include "crypto/p256.h"
#include "crypto/x25519.h"
#include "crypto/x509.h"
#include "debug/probes.h"
#include "duetos_tls.h"
#include "mm/kheap.h"

namespace duetos::net::tls
{

namespace
{

constexpr u64 kSeqExhausted = ~static_cast<u64>(0);

inline u32 LoadU24(const u8* p)
{
    return (static_cast<u32>(p[0]) << 16) | (static_cast<u32>(p[1]) << 8) | static_cast<u32>(p[2]);
}

inline u16 LoadU16(const u8* p)
{
    return static_cast<u16>((static_cast<u32>(p[0]) << 8) | static_cast<u32>(p[1]));
}

inline void CopyBytes13(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

inline void Wipe(void* p, u64 n)
{
    crypto::VolatileZero(p, n);
}

// Constant-time equality: no early exit, volatile barrier prevents optimizer
// short-circuiting.
bool CtEqual(const u8* a, const u8* b, u32 n)
{
    return crypto::ConstTimeEqual(a, b, n);
}

bool IsAllZero(const u8* p, u32 n)
{
    return crypto::ConstTimeIsZero(p, n);
}

// SHA-256("") — the Transcript-Hash of an empty message list.
void EmptyHash(u8 out[kTls13HashBytes])
{
    const u8 dummy = 0;
    crypto::Sha256Hash(&dummy, 0, out);
}

// Bounded byte writer for message construction. Every put checks capacity
// and latches `ok = false` instead of writing out of bounds.
struct Writer
{
    u8* p;
    u32 cap;
    u32 off;
    bool ok;

    void U8(u8 v)
    {
        if (!ok || off + 1 > cap)
        {
            ok = false;
            return;
        }
        p[off++] = v;
    }
    void U16(u16 v)
    {
        U8(static_cast<u8>((v >> 8) & 0xFF));
        U8(static_cast<u8>(v & 0xFF));
    }
    void U32(u32 v)
    {
        U16(static_cast<u16>((v >> 16) & 0xFFFFu));
        U16(static_cast<u16>(v & 0xFFFFu));
    }
    void Bytes(const u8* src, u32 n)
    {
        if (!ok || n > cap - off)
        {
            ok = false;
            return;
        }
        for (u32 i = 0; i < n; ++i)
            p[off + i] = src[i];
        off += n;
    }
    // Patch a previously written big-endian u16 at `at`.
    void Patch16(u32 at, u32 v)
    {
        if (!ok || at + 2 > off)
        {
            ok = false;
            return;
        }
        p[at] = static_cast<u8>((v >> 8) & 0xFF);
        p[at + 1] = static_cast<u8>(v & 0xFF);
    }
};

// The one signature_algorithms list every ClientHello builder offers: each
// scheme some verifier here accepts — TLS 1.3 CertificateVerify
// (Tls13VerifySignatureEx: RSA-PSS, ECDSA P-256/P-384/P-521), TLS 1.2
// ServerKeyExchange (RSA PKCS#1 v1.5 SHA-256/384), and the RSA PKCS#1
// signatures CA chains carry (RFC 8446 §4.2.3 lets rsa_pkcs1_* appear here for
// certificates). Separate per-builder lists drifted once: the production hello
// lost P-521 while the 0-RTT hello lost rsa_pkcs1.
constexpr u16 kClientSigAlgs[] = {kSigRsaPssRsaeSha256,     kSigEcdsaSecp256r1Sha256, kSigEcdsaSecp384r1Sha384,
                                  kSigEcdsaSecp521r1Sha512, kSigSchemeRsaPkcs1Sha256, kSigSchemeRsaPkcs1Sha384};

// signature_algorithms extension (0x000D) carrying kClientSigAlgs.
void WriteClientSigAlgs(Writer* w)
{
    constexpr u16 kListBytes = static_cast<u16>(2 * (sizeof(kClientSigAlgs) / sizeof(kClientSigAlgs[0])));
    w->U16(0x000D);
    w->U16(static_cast<u16>(2 + kListBytes));
    w->U16(kListBytes);
    for (const u16 scheme : kClientSigAlgs)
        w->U16(scheme);
}

// supported_groups (0x000A) carrying kClientSupportedGroups. Shared by every TLS 1.3-capable ClientHello builder
// here (and mirrored by the TLS 1.2-only builder in tls.cpp through the same constant).
void WriteClientSupportedGroups(Writer* w)
{
    constexpr u16 kListBytes =
        static_cast<u16>(2 * (sizeof(kClientSupportedGroups) / sizeof(kClientSupportedGroups[0])));
    w->U16(0x000A);
    w->U16(static_cast<u16>(2 + kListBytes));
    w->U16(kListBytes);
    for (const u16 group : kClientSupportedGroups)
        w->U16(group);
}

} // namespace

// ---------------------------------------------------------------------------
// HKDF-Expand-Label / Derive-Secret
// ---------------------------------------------------------------------------

bool Tls13HkdfExpandLabel(const u8 secret[kTls13HashBytes], const char* label, const u8* context, u32 context_len,
                          u8* out, u32 out_len)
{
    if (secret == nullptr || label == nullptr || out == nullptr || out_len == 0 || out_len > 0xFFFFu)
        return false;
    if (context_len > 0 && context == nullptr)
        return false;
    constexpr u32 kPrefixLen = 6; // "tls13 "
    constexpr u32 kMaxLabel = 32;
    constexpr u32 kMaxContext = 255; // RFC 8446 §7.1 opaque context<0..255> (e.g., ticket_nonce<0..255>)
    u32 label_len = 0;
    while (label[label_len] != '\0')
    {
        if (++label_len > kMaxLabel)
            return false;
    }
    if (context_len > kMaxContext)
        return false;

    // struct { uint16 length; opaque label<7..255>; opaque context<0..255>; } HkdfLabel
    u8 info[2 + 1 + kPrefixLen + kMaxLabel + 1 + kMaxContext];
    crypto::ScopeWipe wipe_info{info, sizeof(info)};
    u32 o = 0;
    info[o++] = static_cast<u8>((out_len >> 8) & 0xFF);
    info[o++] = static_cast<u8>(out_len & 0xFF);
    info[o++] = static_cast<u8>(kPrefixLen + label_len);
    static constexpr char kPrefix[kPrefixLen + 1] = "tls13 ";
    for (u32 i = 0; i < kPrefixLen; ++i)
        info[o++] = static_cast<u8>(kPrefix[i]);
    for (u32 i = 0; i < label_len; ++i)
        info[o++] = static_cast<u8>(label[i]);
    info[o++] = static_cast<u8>(context_len);
    for (u32 i = 0; i < context_len; ++i)
        info[o++] = context[i];
    if (o <= 256u)
        return crypto::HkdfSha256Expand(secret, info, o, out, out_len);

    // RFC 5869 §2.3 fallback when HkdfLabel exceeds crypto::HkdfSha256Expand's
    // 256-byte `info` safety cap (e.g., long RFC 8446 §4.6.1 ticket_nonce).
    if (out_len > 255u * kTls13HashBytes)
        return false;
    u8 t[kTls13HashBytes]{};
    u32 t_len = 0;
    u32 written = 0;
    u8 counter = 0;
    u8 hmac_input[kTls13HashBytes + sizeof(info) + 1]{};
    crypto::ScopeWipe wipe_t{t, sizeof(t)};
    crypto::ScopeWipe wipe_in{hmac_input, sizeof(hmac_input)};
    while (written < out_len)
    {
        ++counter;
        u32 in_off = 0;
        for (u32 i = 0; i < t_len; ++i)
            hmac_input[in_off++] = t[i];
        for (u32 i = 0; i < o; ++i)
            hmac_input[in_off++] = info[i];
        hmac_input[in_off++] = counter;
        crypto::HmacSha256(secret, kTls13HashBytes, hmac_input, in_off, t);
        t_len = kTls13HashBytes;
        const u32 take = (out_len - written < kTls13HashBytes) ? (out_len - written) : kTls13HashBytes;
        for (u32 i = 0; i < take; ++i)
            out[written + i] = t[i];
        written += take;
    }
    return true;
}

bool Tls13DeriveSecret(const u8 secret[kTls13HashBytes], const char* label, const u8 transcript_hash[kTls13HashBytes],
                       u8 out[kTls13HashBytes])
{
    if (transcript_hash == nullptr)
        return false;
    return Tls13HkdfExpandLabel(secret, label, transcript_hash, kTls13HashBytes, out, kTls13HashBytes);
}

// ---------------------------------------------------------------------------
// Key schedule
// ---------------------------------------------------------------------------

void Tls13DeriveEarlySecret(u8 early_secret[kTls13HashBytes])
{
    Tls13DeriveEarlySecretEx(nullptr, early_secret);
}

void Tls13DeriveEarlySecretEx(const u8* psk, u8 early_secret[kTls13HashBytes])
{
    // HKDF-Extract(salt = 0 (HashLen zero octets), IKM = psk or 0^HashLen).
    const u8 zeros[kTls13HashBytes] = {0};
    crypto::HkdfSha256Extract(nullptr, 0, psk != nullptr ? psk : zeros, kTls13HashBytes, early_secret);
}

void Tls13ResumptionTicketWipe(Tls13ResumptionTicket* t)
{
    if (t != nullptr)
        Wipe(t, sizeof(*t));
}

void Tls13KeyScheduleWipe(Tls13KeySchedule* ks)
{
    if (ks != nullptr)
        Wipe(ks, sizeof(*ks));
}

void Tls13TrafficKeysWipe(Tls13TrafficKeys* k)
{
    if (k != nullptr)
        Wipe(k, sizeof(*k));
}

void Tls13SessionWipe(Tls13Session* s)
{
    if (s != nullptr)
        Wipe(s, sizeof(*s));
}

bool Tls13DeriveHandshakeSecrets(Tls13KeySchedule* ks, const u8 shared_secret[kTls13X25519Bytes],
                                 const u8 hello_hash[kTls13HashBytes])
{
    return Tls13DeriveHandshakeSecretsEx(ks, nullptr, shared_secret, hello_hash);
}

bool Tls13DeriveHandshakeSecretsEx(Tls13KeySchedule* ks, const u8* psk, const u8 shared_secret[kTls13X25519Bytes],
                                   const u8 hello_hash[kTls13HashBytes])
{
    if (ks == nullptr || shared_secret == nullptr || hello_hash == nullptr)
        return false;
    Tls13KeyScheduleWipe(ks);
    // RFC 8446 §7.4.2: a client MUST check the X25519 output for the
    // all-zero value (low-order / identity peer point) and abort.
    if (IsAllZero(shared_secret, kTls13X25519Bytes))
        return false;

    u8 empty[kTls13HashBytes];
    u8 derived[kTls13HashBytes];
    EmptyHash(empty);
    bool ok = true;

    Tls13DeriveEarlySecretEx(psk, ks->early_secret);
    // handshake_secret = HKDF-Extract(salt = Derive-Secret(early, "derived", ""), IKM = ECDHE)
    ok = ok && Tls13DeriveSecret(ks->early_secret, "derived", empty, derived);
    if (ok)
        crypto::HkdfSha256Extract(derived, kTls13HashBytes, shared_secret, kTls13X25519Bytes, ks->handshake_secret);
    ok = ok && Tls13DeriveSecret(ks->handshake_secret, "c hs traffic", hello_hash, ks->client_handshake_traffic_secret);
    ok = ok && Tls13DeriveSecret(ks->handshake_secret, "s hs traffic", hello_hash, ks->server_handshake_traffic_secret);
    // master_secret = HKDF-Extract(salt = Derive-Secret(handshake, "derived", ""), IKM = 0^HashLen)
    ok = ok && Tls13DeriveSecret(ks->handshake_secret, "derived", empty, derived);
    if (ok)
    {
        const u8 zeros[kTls13HashBytes] = {0};
        crypto::HkdfSha256Extract(derived, kTls13HashBytes, zeros, kTls13HashBytes, ks->master_secret);
    }
    Wipe(derived, sizeof(derived));
    if (!ok)
        Tls13KeyScheduleWipe(ks);
    return ok;
}

bool Tls13DeriveResumptionPsk(const u8 resumption_master_secret[kTls13HashBytes], const u8* nonce, u8 nonce_len,
                              u8 out_psk[kTls13HashBytes])
{
    if (resumption_master_secret == nullptr || out_psk == nullptr)
        return false;
    if (nonce_len > 0 && nonce == nullptr)
        return false;
    return Tls13HkdfExpandLabel(resumption_master_secret, "resumption", nonce, nonce_len, out_psk, kTls13HashBytes);
}

bool Tls13ComputeResumptionBinder(const u8 psk[kTls13HashBytes], const u8 trunc_hash[kTls13HashBytes],
                                  u8 out_binder[kTls13HashBytes])
{
    return Tls13ComputePskBinder(psk, /*is_external_psk=*/false, trunc_hash, out_binder);
}

void Tls13EarlySecretsWipe(Tls13EarlySecrets* s)
{
    if (s != nullptr)
        Wipe(s, sizeof(*s));
}

bool Tls13DeriveEarlyDataSecrets(const u8 psk[kTls13HashBytes], bool is_external_psk,
                                 const u8 client_hello_hash[kTls13HashBytes], Tls13EarlySecrets* out)
{
    if (psk == nullptr || client_hello_hash == nullptr || out == nullptr)
        return false;
    Tls13EarlySecretsWipe(out);
    u8 empty[kTls13HashBytes];
    EmptyHash(empty);
    Tls13DeriveEarlySecretEx(psk, out->early_secret);
    const char* binder_label = is_external_psk ? "ext binder" : "res binder";
    const bool ok =
        Tls13DeriveSecret(out->early_secret, binder_label, empty, out->binder_key) &&
        Tls13DeriveSecret(out->early_secret, "c e traffic", client_hello_hash, out->client_early_traffic_secret) &&
        Tls13DeriveSecret(out->early_secret, "e exp master", client_hello_hash, out->early_exporter_master_secret);
    if (!ok)
        Tls13EarlySecretsWipe(out);
    return ok;
}

bool Tls13ComputePskBinder(const u8 psk[kTls13HashBytes], bool is_external_psk, const u8 trunc_hash[kTls13HashBytes],
                           u8 out_binder[kTls13HashBytes])
{
    if (psk == nullptr || trunc_hash == nullptr || out_binder == nullptr)
        return false;
    u8 early[kTls13HashBytes];
    u8 empty[kTls13HashBytes];
    u8 binder_key[kTls13HashBytes];
    crypto::ScopeWipe wipe_early{early, sizeof(early)};
    crypto::ScopeWipe wipe_bk{binder_key, sizeof(binder_key)};
    Tls13DeriveEarlySecretEx(psk, early);
    EmptyHash(empty);
    const char* binder_label = is_external_psk ? "ext binder" : "res binder";
    return Tls13DeriveSecret(early, binder_label, empty, binder_key) &&
           Tls13FinishedVerifyData(binder_key, trunc_hash, out_binder);
}

bool Tls13VerifyPskBinder(const u8 psk[kTls13HashBytes], bool is_external_psk, const u8 trunc_hash[kTls13HashBytes],
                          const u8* binder, u32 binder_len)
{
    if (binder == nullptr || binder_len != kTls13HashBytes)
        return false;
    u8 expected[kTls13HashBytes];
    crypto::ScopeWipe wipe_exp{expected, sizeof(expected)};
    if (!Tls13ComputePskBinder(psk, is_external_psk, trunc_hash, expected))
        return false;
    return CtEqual(expected, binder, kTls13HashBytes);
}

bool Tls13DeriveApplicationSecrets(Tls13KeySchedule* ks, const u8 handshake_hash[kTls13HashBytes])
{
    if (ks == nullptr || handshake_hash == nullptr)
        return false;
    const bool ok =
        Tls13DeriveSecret(ks->master_secret, "c ap traffic", handshake_hash, ks->client_application_traffic_secret) &&
        Tls13DeriveSecret(ks->master_secret, "s ap traffic", handshake_hash, ks->server_application_traffic_secret);
    if (!ok)
    {
        Wipe(ks->client_application_traffic_secret, kTls13HashBytes);
        Wipe(ks->server_application_traffic_secret, kTls13HashBytes);
    }
    return ok;
}

bool Tls13DeriveTrafficKeys(const u8 secret[kTls13HashBytes], Tls13TrafficKeys* out)
{
    if (secret == nullptr || out == nullptr)
        return false;
    const bool ok = Tls13HkdfExpandLabel(secret, "key", nullptr, 0, out->key, kTls13KeyBytes) &&
                    Tls13HkdfExpandLabel(secret, "iv", nullptr, 0, out->iv, kTls13IvBytes);
    out->seq = 0;
    if (!ok)
        Tls13TrafficKeysWipe(out);
    return ok;
}

bool Tls13DeriveFinishedKey(const u8 base_secret[kTls13HashBytes], u8 finished_key[kTls13HashBytes])
{
    return Tls13HkdfExpandLabel(base_secret, "finished", nullptr, 0, finished_key, kTls13HashBytes);
}

bool Tls13NextTrafficSecret(u8 secret[kTls13HashBytes])
{
    u8 next[kTls13HashBytes];
    const bool ok = Tls13HkdfExpandLabel(secret, "traffic upd", nullptr, 0, next, kTls13HashBytes);
    if (ok)
        CopyBytes13(secret, next, kTls13HashBytes);
    Wipe(next, sizeof(next));
    return ok;
}

// ---------------------------------------------------------------------------
// Finished
// ---------------------------------------------------------------------------

bool Tls13FinishedVerifyData(const u8 base_secret[kTls13HashBytes], const u8 transcript_hash[kTls13HashBytes],
                             u8 verify_data[kTls13HashBytes])
{
    if (base_secret == nullptr || transcript_hash == nullptr || verify_data == nullptr)
        return false;
    u8 finished_key[kTls13HashBytes];
    if (!Tls13DeriveFinishedKey(base_secret, finished_key))
        return false;
    crypto::HmacSha256(finished_key, kTls13HashBytes, transcript_hash, kTls13HashBytes, verify_data);
    Wipe(finished_key, sizeof(finished_key));
    return true;
}

bool Tls13VerifyFinished(const u8 base_secret[kTls13HashBytes], const u8 transcript_hash[kTls13HashBytes],
                         const u8* verify_data, u32 len)
{
    if (verify_data == nullptr || len != kTls13HashBytes)
        return false;
    u8 expected[kTls13HashBytes];
    if (!Tls13FinishedVerifyData(base_secret, transcript_hash, expected))
        return false;
    const bool eq = CtEqual(expected, verify_data, kTls13HashBytes);
    Wipe(expected, sizeof(expected));
    return eq;
}

// ---------------------------------------------------------------------------
// Record layer
// ---------------------------------------------------------------------------

namespace
{

// RFC 8446 §5.3: nonce = iv XOR (0^4 || be64(seq)).
void BuildNonce13(const Tls13TrafficKeys& k, u8 nonce[kTls13IvBytes])
{
    for (u32 i = 0; i < kTls13IvBytes; ++i)
        nonce[i] = k.iv[i];
    for (u32 i = 0; i < 8; ++i)
        nonce[4 + i] = static_cast<u8>(nonce[4 + i] ^ static_cast<u8>((k.seq >> (56 - 8 * i)) & 0xFF));
}

} // namespace

u32 Tls13EncryptRecord(Tls13TrafficKeys* k, u8 content_type, const u8* pt, u32 pt_len, u8* dst, u32 cap)
{
    if (k == nullptr || dst == nullptr || (pt_len > 0 && pt == nullptr))
        return 0;
    if (pt_len > kTls13MaxPlaintext)
        return 0;
    if (k->seq == kSeqExhausted) // never reuse / wrap a nonce
        return 0;
    const u32 inner_len = pt_len + 1;
    const u32 ct_len = inner_len + kTls13TagBytes;
    const u32 total = 5 + ct_len;
    if (cap < total)
        return 0;

    dst[0] = kContentApplicationData;
    dst[1] = 0x03;
    dst[2] = 0x03;
    dst[3] = static_cast<u8>((ct_len >> 8) & 0xFF);
    dst[4] = static_cast<u8>(ct_len & 0xFF);
    if (pt_len > 0 && pt != dst + 5)
        CopyBytes13(dst + 5, pt, pt_len);
    dst[5 + pt_len] = content_type;

    u8 nonce[kTls13IvBytes];
    BuildNonce13(*k, nonce);
    // AAD = the 5-byte record header (opaque_type || legacy_version || length).
    const bool ok = crypto::AesGcm128Encrypt(k->key, nonce, dst, 5, dst + 5, inner_len, dst + 5, dst + 5 + inner_len);
    Wipe(nonce, sizeof(nonce));
    if (!ok)
        return 0;
    k->seq++;
    return total;
}

bool Tls13DecryptRecord(Tls13TrafficKeys* k, const u8* rec, u32 rec_len, u8* out, u32 cap, u32* out_len,
                        u8* out_content_type)
{
    if (k == nullptr || rec == nullptr || out == nullptr || out_len == nullptr || out_content_type == nullptr)
        return false;
    if (k->seq == kSeqExhausted)
        return false;
    if (rec_len < 5 + kTls13TagBytes + 1)
        return false;
    if (rec[0] != kContentApplicationData || rec[1] != 0x03 || rec[2] != 0x03)
        return false;
    const u32 body_len = LoadU16(rec + 3);
    if (body_len != rec_len - 5 || body_len < kTls13TagBytes + 1 || body_len > kTls13MaxCiphertext)
        return false;
    const u32 ct_len = body_len - kTls13TagBytes;
    if (cap < ct_len)
        return false;

    u8 nonce[kTls13IvBytes];
    BuildNonce13(*k, nonce);
    const bool ok = crypto::AesGcm128Decrypt(k->key, nonce, rec, 5, rec + 5, ct_len, rec + 5 + ct_len, out);
    Wipe(nonce, sizeof(nonce));
    if (!ok)
        return false;

    u8 ctype = 0;
    u32 payload_len = 0;
    if (!Tls13StripInnerPlaintext(out, ct_len, &ctype, &payload_len) || payload_len > kTls13MaxPlaintext)
    {
        Wipe(out, ct_len);
        return false;
    }
    k->seq++;
    *out_len = payload_len;
    *out_content_type = ctype;
    return true;
}

// ---------------------------------------------------------------------------
// CertificateVerify
// ---------------------------------------------------------------------------

void Tls13CertVerifyContent(const u8 transcript_hash[kTls13HashBytes], bool server,
                            u8 out[kTls13CertVerifyContentBytes])
{
    static constexpr char kServerLabel[] = "TLS 1.3, server CertificateVerify";
    static constexpr char kClientLabel[] = "TLS 1.3, client CertificateVerify";
    static_assert(sizeof(kServerLabel) - 1 == 33 && sizeof(kClientLabel) - 1 == 33, "label length");
    const char* label = server ? kServerLabel : kClientLabel;
    u32 o = 0;
    for (u32 i = 0; i < 64; ++i)
        out[o++] = 0x20;
    for (u32 i = 0; i < 33; ++i)
        out[o++] = static_cast<u8>(label[i]);
    out[o++] = 0x00;
    for (u32 i = 0; i < kTls13HashBytes; ++i)
        out[o++] = transcript_hash[i];
}

namespace
{

namespace asn1 = crypto::asn1;

constexpr u8 kOidEcPublicKey[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
constexpr u8 kOidPrime256v1[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
constexpr u8 kOidSecp384r1[] = {0x2B, 0x81, 0x04, 0x00, 0x22};
constexpr u8 kOidSecp521r1[] = {0x2B, 0x81, 0x04, 0x00, 0x23};

// Read the next TLV child of the constructed region [base, base+total) at
// `*off`, advancing `*off` past it.
bool NextChild(const u8* base, u32 total, u32* off, asn1::Element* e)
{
    if (*off >= total)
        return false;
    if (asn1::Read(base + *off, total - *off, e) != asn1::Status::Ok)
        return false;
    const u32 span = e->header_len + e->len;
    if (span > total - *off)
        return false;
    *off += span;
    return true;
}

// Decode a DER INTEGER as an unsigned big-endian magnitude: reject
// negatives, non-minimal padding and empty values; strip the one legal
// leading 0x00.
bool UnsignedIntegerBytes(const asn1::Element& e, const u8** out, u32* out_len)
{
    if (e.tag != asn1::kTagInteger || e.value == nullptr || e.len == 0)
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

} // namespace

bool Tls13ParseLeafKey(const u8* leaf_der, u32 leaf_len, Tls13LeafKey* out)
{
    if (leaf_der == nullptr || out == nullptr || leaf_len == 0)
        return false;
    out->type = LeafKeyType::None;

    asn1::Element cert{};
    if (asn1::Read(leaf_der, leaf_len, &cert) != asn1::Status::Ok || cert.tag != asn1::kTagSequence ||
        cert.header_len + cert.len != leaf_len)
        return false;
    asn1::Element tbs{};
    if (asn1::Read(cert.value, cert.len, &tbs) != asn1::Status::Ok || tbs.tag != asn1::kTagSequence)
        return false;

    // TBSCertificate: [0] version OPTIONAL, serial, signature, issuer,
    // validity, subject, subjectPublicKeyInfo, ...
    u32 off = 0;
    asn1::Element e{};
    if (!NextChild(tbs.value, tbs.len, &off, &e))
        return false;
    if (e.tag == 0xA0 && !NextChild(tbs.value, tbs.len, &off, &e)) // skip version
        return false;
    // `e` is now the serialNumber.
    if (e.tag != asn1::kTagInteger)
        return false;
    for (u32 i = 0; i < 4; ++i) // signature, issuer, validity, subject
    {
        if (!NextChild(tbs.value, tbs.len, &off, &e) || e.tag != asn1::kTagSequence)
            return false;
    }
    asn1::Element spki{};
    if (!NextChild(tbs.value, tbs.len, &off, &spki) || spki.tag != asn1::kTagSequence)
        return false;

    u32 soff = 0;
    asn1::Element alg{};
    asn1::Element bits{};
    if (!NextChild(spki.value, spki.len, &soff, &alg) || alg.tag != asn1::kTagSequence)
        return false;
    if (!NextChild(spki.value, spki.len, &soff, &bits) || bits.tag != asn1::kTagBitString || soff != spki.len)
        return false;

    u32 aoff = 0;
    asn1::Element oid{};
    if (!NextChild(alg.value, alg.len, &aoff, &oid) || oid.tag != asn1::kTagOid)
        return false;

    if (asn1::OidEquals(oid, crypto::x509::kOidRsaEncryption, sizeof(crypto::x509::kOidRsaEncryption)))
    {
        crypto::x509::Certificate parsed{};
        if (crypto::x509::Parse(leaf_der, leaf_len, &parsed) != crypto::x509::Status::Ok || !parsed.subject_rsa_present)
            return false;
        out->rsa = parsed.subject_rsa;
        out->type = LeafKeyType::Rsa;
        return true;
    }
    if (asn1::OidEquals(oid, kOidEcPublicKey, sizeof(kOidEcPublicKey)))
    {
        // ECParameters ::= namedCurve OID (prime256v1 or secp384r1).
        asn1::Element curve_oid{};
        if (!NextChild(alg.value, alg.len, &aoff, &curve_oid) || curve_oid.tag != asn1::kTagOid || aoff != alg.len)
            return false;
        ec::CurveId cid = ec::CurveId::P256;
        LeafKeyType ktype = LeafKeyType::None;
        if (asn1::OidEquals(curve_oid, kOidPrime256v1, sizeof(kOidPrime256v1)))
        {
            cid = ec::CurveId::P256;
            ktype = LeafKeyType::EcP256;
        }
        else if (asn1::OidEquals(curve_oid, kOidSecp384r1, sizeof(kOidSecp384r1)))
        {
            cid = ec::CurveId::P384;
            ktype = LeafKeyType::EcP384;
        }
        else if (asn1::OidEquals(curve_oid, kOidSecp521r1, sizeof(kOidSecp521r1)))
        {
            cid = ec::CurveId::P521;
            ktype = LeafKeyType::EcP521;
        }
        else
        {
            return false;
        }
        // BIT STRING: 0 unused bits, then SEC1 point (uncompressed 0x04 or
        // compressed 0x02/0x03 — validated by ec::ParsePublicKey).
        if (bits.len < 2 || bits.value[0] != 0x00)
            return false;
        ec::Curve curve{};
        if (!ec::GetCurve(cid, &curve))
            return false;
        if (!ec::ParsePublicKey(curve, bits.value + 1, bits.len - 1, &out->ec))
            return false;
        out->type = ktype;
        return true;
    }
    return false;
}

bool Tls13VerifySignatureEx(const Tls13LeafKey& key, u16 sig_alg, const u8* sig, u32 sig_len,
                            const u8 transcript_hash[kTls13HashBytes], bool server)
{
    if (sig == nullptr || sig_len == 0 || transcript_hash == nullptr)
        return false;
    u8 content[kTls13CertVerifyContentBytes];
    Tls13CertVerifyContent(transcript_hash, server, content);

    if (sig_alg == kSigRsaPssRsaeSha256)
    {
        if (key.type != LeafKeyType::Rsa || key.rsa.n_bytes == 0 || sig_len != key.rsa.n_bytes)
            return false;
        u8 digest[kTls13HashBytes];
        crypto::Sha256Hash(content, sizeof(content), digest);
        return crypto::RsaPssSha256Verify(key.rsa, sig, sig_len, digest, sizeof(digest));
    }
    if (sig_alg == kSigEcdsaSecp256r1Sha256 || sig_alg == kSigEcdsaSecp384r1Sha384 ||
        sig_alg == kSigEcdsaSecp521r1Sha512)
    {
        ec::CurveId cid = ec::CurveId::P256;
        LeafKeyType expected_key = LeafKeyType::EcP256;
        if (sig_alg == kSigEcdsaSecp384r1Sha384)
        {
            cid = ec::CurveId::P384;
            expected_key = LeafKeyType::EcP384;
        }
        else if (sig_alg == kSigEcdsaSecp521r1Sha512)
        {
            cid = ec::CurveId::P521;
            expected_key = LeafKeyType::EcP521;
        }
        if (key.type != expected_key)
            return false;
        // ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
        asn1::Element seq{};
        if (asn1::Read(sig, sig_len, &seq) != asn1::Status::Ok || seq.tag != asn1::kTagSequence ||
            seq.header_len + seq.len != sig_len)
            return false;
        u32 off = 0;
        asn1::Element re{};
        asn1::Element se{};
        if (!NextChild(seq.value, seq.len, &off, &re) || !NextChild(seq.value, seq.len, &off, &se) || off != seq.len)
            return false;
        const u8* r = nullptr;
        const u8* s = nullptr;
        u32 r_len = 0;
        u32 s_len = 0;
        if (!UnsignedIntegerBytes(re, &r, &r_len) || !UnsignedIntegerBytes(se, &s, &s_len))
            return false;
        ec::Curve curve{};
        if (!ec::GetCurve(cid, &curve))
            return false;
        if (cid == ec::CurveId::P521)
        {
            u8 digest64[crypto::kSha512DigestBytes];
            crypto::Sha512Hash(content, sizeof(content), digest64);
            return ec::EcdsaVerify(curve, key.ec, digest64, sizeof(digest64), r, r_len, s, s_len);
        }
        if (cid == ec::CurveId::P384)
        {
            u8 digest48[crypto::kSha384DigestBytes];
            crypto::Sha384Hash(content, sizeof(content), digest48);
            return ec::EcdsaVerify(curve, key.ec, digest48, sizeof(digest48), r, r_len, s, s_len);
        }
        u8 digest32[kTls13HashBytes];
        crypto::Sha256Hash(content, sizeof(content), digest32);
        return ec::EcdsaVerify(curve, key.ec, digest32, sizeof(digest32), r, r_len, s, s_len);
    }
    return false; // unsupported / forbidden scheme (incl. rsa_pkcs1, which TLS 1.3 forbids here)
}

bool Tls13VerifySignature(const Tls13LeafKey& key, u16 sig_alg, const u8* sig, u32 sig_len,
                          const u8 transcript_hash[kTls13HashBytes])
{
    return Tls13VerifySignatureEx(key, sig_alg, sig, sig_len, transcript_hash, /*server=*/true);
}

bool Tls13VerifyCertificateVerify(const u8* leaf_der, u32 leaf_len, u16 sig_alg, const u8* sig, u32 sig_len,
                                  const u8 transcript_hash[kTls13HashBytes])
{
    // Heap-free: the key lives on the caller's stack for this one call.
    Tls13LeafKey key{};
    if (!Tls13ParseLeafKey(leaf_der, leaf_len, &key))
        return false;
    return Tls13VerifySignature(key, sig_alg, sig, sig_len, transcript_hash);
}

// ---------------------------------------------------------------------------
// Downgrade protection
// ---------------------------------------------------------------------------

bool Tls13HasDowngradeSentinel(const u8 server_random[kServerRandomBytes])
{
    if (server_random == nullptr)
        return false;
    static constexpr u8 kPrefix[7] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44}; // "DOWNGRD"
    const u8* tail = server_random + 24;
    if (!CtEqual(tail, kPrefix, sizeof(kPrefix)))
        return false;
    return tail[7] == 0x01 || tail[7] == 0x00;
}

// ---------------------------------------------------------------------------
// Rust-backed ingress parsers
// ---------------------------------------------------------------------------

static_assert(sizeof(DuetosTls13ServerHello) == 168, "DuetosTls13ServerHello ABI size mismatch");
static_assert(sizeof(DuetosTls13NewSessionTicket) == 32, "DuetosTls13NewSessionTicket ABI size mismatch");

bool Tls13ParseServerHello(const u8* body, u32 len, Tls13ServerHello* out)
{
    if (out == nullptr)
        return false;
    DuetosTls13ServerHello raw{};
    if (!duetos_tls13_parse_server_hello(body, len, &raw))
        return false;
    CopyBytes13(out->random, raw.random, kServerRandomBytes);
    out->legacy_version = raw.legacy_version;
    out->selected_version = raw.selected_version;
    out->cipher = raw.cipher;
    out->key_share_group = raw.key_share_group;
    CopyBytes13(out->key_share, raw.key_share, kP256PointBytes);
    out->has_key_share = raw.has_key_share != 0;
    out->is_hrr = raw.is_hrr != 0;
    out->session_id_len = raw.session_id_len;
    CopyBytes13(out->session_id, raw.session_id, kTls13MaxSessionIdBytes);
    out->cookie = raw.cookie;
    out->cookie_len = raw.cookie_len;
    out->has_cookie = raw.has_cookie != 0;
    out->psk_identity = raw.psk_identity;
    out->has_psk = raw.has_psk != 0;
    return true;
}

bool Tls13ParseNewSessionTicket(const u8* body, u32 len, Tls13NewSessionTicket* out)
{
    if (out == nullptr)
        return false;
    DuetosTls13NewSessionTicket raw{};
    if (!duetos_tls13_parse_new_session_ticket(body, len, &raw))
        return false;
    out->ticket_lifetime = raw.ticket_lifetime;
    out->ticket_age_add = raw.ticket_age_add;
    out->nonce = raw.nonce;
    out->nonce_len = raw.nonce_len;
    out->ticket = raw.ticket;
    out->ticket_len = raw.ticket_len;
    out->max_early_data = raw.max_early_data;
    out->has_early_data = raw.has_early_data != 0;
    return true;
}

bool Tls13ProcessNewSessionTicket(const u8 resumption_master_secret[kTls13HashBytes], const u8* body, u32 body_len,
                                  u64 now_tick, Tls13ResumptionTicket* out)
{
    if (resumption_master_secret == nullptr || body == nullptr || out == nullptr)
        return false;
    Tls13ResumptionTicketWipe(out);
    Tls13NewSessionTicket parsed{};
    if (!Tls13ParseNewSessionTicket(body, body_len, &parsed))
        return false;
    // RFC 8446 §4.6.1: lifetime 0 means discard immediately; oversized tickets
    // exceed our fixed cache slot cap. Both are well-formed wire messages.
    if (parsed.ticket_lifetime == 0 || parsed.ticket_len == 0 || parsed.ticket_len > kTls13MaxTicketBytes)
        return true;

    u8 psk[kTls13HashBytes];
    if (!Tls13DeriveResumptionPsk(resumption_master_secret, parsed.nonce, parsed.nonce_len, psk))
    {
        Wipe(psk, sizeof(psk));
        return false;
    }
    CopyBytes13(out->ticket, parsed.ticket, parsed.ticket_len);
    out->ticket_len = parsed.ticket_len;
    out->ticket_age_add = parsed.ticket_age_add;
    out->ticket_lifetime_sec =
        parsed.ticket_lifetime > kTls13MaxTicketLifetimeSec ? kTls13MaxTicketLifetimeSec : parsed.ticket_lifetime;
    out->received_tick = now_tick;
    CopyBytes13(out->psk, psk, kTls13HashBytes);
    out->valid = true;
    Wipe(psk, sizeof(psk));
    return true;
}

bool Tls13ParseEncryptedExtensions(const u8* body, u32 len, u32 allowed_mask)
{
    return duetos_tls13_parse_encrypted_extensions(body, len, allowed_mask);
}

bool Tls13ParseQuicEncryptedExtensions(const u8* body, u32 len, Tls13QuicEncryptedExtensions* out)
{
    if (body == nullptr || out == nullptr || len < 2u)
        return false;
    *out = Tls13QuicEncryptedExtensions{};
    const u32 ext_len = LoadU16(body);
    if (2u + ext_len != len)
        return false;

    constexpr u32 kMaxExts = 64u;
    u16 seen[kMaxExts] = {};
    u32 seen_count = 0u;
    u32 off = 2u;
    while (off < len)
    {
        if (len - off < 4u)
            return false;
        const u16 ty = LoadU16(body + off);
        const u32 elen = LoadU16(body + off + 2u);
        off += 4u;
        if (elen > len - off)
            return false;
        for (u32 i = 0; i < seen_count; ++i)
        {
            if (seen[i] == ty)
                return false; // RFC 8446 §4.2: duplicate extension forbidden
        }
        if (seen_count >= kMaxExts)
            return false;
        seen[seen_count++] = ty;

        const u8* edata = body + off;
        off += elen;

        if (ty == 0x0000u) // server_name (empty ack in EE)
        {
            if (elen != 0u)
                return false;
        }
        else if (ty == 0x000Au) // supported_groups
        {
            if (elen < 4u || (elen & 1u) != 0u || LoadU16(edata) != elen - 2u)
                return false;
        }
        else if (ty == kExtAlpn) // RFC 7301 §3.1: single selected protocol
        {
            if (elen < 4u)
                return false;
            const u32 list_len = LoadU16(edata);
            if (list_len != elen - 2u || list_len < 2u)
                return false;
            const u8 proto_len = edata[2];
            if (proto_len == 0u || static_cast<u32>(proto_len) + 1u != list_len)
                return false;
            out->alpn = edata + 3u;
            out->alpn_len = proto_len;
            out->has_alpn = true;
        }
        else if (ty == kExtQuicTransportParams) // RFC 9001 §8.2
        {
            if (elen == 0u || elen > 0xFFFFu)
                return false;
            out->quic_tp = edata;
            out->quic_tp_len = static_cast<u16>(elen);
            out->has_quic_tp = true;
        }
        else
        {
            return false; // unsolicited or unsupported extension in QUIC EE
        }
    }
    out->syntax_ok = true;
    return out->has_alpn && out->has_quic_tp;
}

bool Tls13ParseCertificate(const u8* body, u32 len, Tls13Certificate* out)
{
    if (out == nullptr)
        return false;
    DuetosTls13Certificate raw{};
    if (!duetos_tls13_parse_certificate(body, len, &raw))
        return false;
    out->leaf = raw.leaf;
    out->leaf_len = raw.leaf_len;
    out->inter_count = raw.inter_count > kTls13MaxIntermediates ? kTls13MaxIntermediates : raw.inter_count;
    for (u32 i = 0; i < out->inter_count; ++i)
    {
        out->inter[i] = raw.inter[i];
        out->inter_len[i] = raw.inter_len[i];
    }
    return true;
}

bool Tls13ParseCertificateWithOcsp(const u8* body, u32 len, bool allow_status_request, Tls13Certificate* out,
                                   const u8** out_ocsp_der, u32* out_ocsp_len)
{
    if (out == nullptr || out_ocsp_der == nullptr || out_ocsp_len == nullptr)
        return false;
    DuetosTls13Certificate raw{};
    const u8* ocsp_ptr = nullptr;
    u32 ocsp_len = 0;
    if (!duetos_tls13_parse_certificate_with_ocsp(body, len, allow_status_request, &raw, &ocsp_ptr, &ocsp_len))
        return false;
    out->leaf = raw.leaf;
    out->leaf_len = raw.leaf_len;
    out->inter_count = raw.inter_count > kTls13MaxIntermediates ? kTls13MaxIntermediates : raw.inter_count;
    for (u32 i = 0; i < out->inter_count; ++i)
    {
        out->inter[i] = raw.inter[i];
        out->inter_len[i] = raw.inter_len[i];
    }
    *out_ocsp_der = ocsp_ptr;
    *out_ocsp_len = ocsp_len;
    return true;
}

bool Tls13ParseCertificateRequest(const u8* body, u32 len, Tls13CertificateRequest* out)
{
    if (out == nullptr)
        return false;
    DuetosTls13CertRequest raw{};
    if (!duetos_tls13_parse_certificate_request(body, len, &raw))
        return false;
    out->context = raw.context;
    out->context_len = raw.context_len;
    out->sig_alg_count =
        raw.sig_alg_count > kTls13MaxCertReqSigAlgs ? static_cast<u8>(kTls13MaxCertReqSigAlgs) : raw.sig_alg_count;
    for (u32 i = 0; i < kTls13MaxCertReqSigAlgs; ++i)
        out->sig_algs[i] = i < out->sig_alg_count ? raw.sig_algs[i] : 0;
    return true;
}

bool Tls13ParseCertVerify(const u8* body, u32 len, u16* out_alg, const u8** out_sig, u32* out_sig_len)
{
    return duetos_tls13_parse_cert_verify(body, len, out_alg, out_sig, out_sig_len);
}

bool Tls13StripInnerPlaintext(const u8* pt, u32 len, u8* out_content_type, u32* out_payload_len)
{
    return duetos_tls13_strip_inner_plaintext(pt, len, out_content_type, out_payload_len);
}

// ---------------------------------------------------------------------------
// ClientHello
// ---------------------------------------------------------------------------

u32 Tls13BuildClientHelloEx(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                            const u8 x25519_public[kTls13X25519Bytes], const char* hostname, const u8* cookie,
                            u16 cookie_len, const Tls13ResumptionTicket* ticket, u32 ticket_age_ms,
                            const Transcript* prefix_transcript, u8* dst, u32 cap)
{
    return Tls13BuildClientHelloOpts(client_random, session_id, session_id_len, x25519_public, hostname, cookie,
                                     cookie_len, ticket, ticket_age_ms, prefix_transcript, false, dst, cap);
}

namespace
{

// Shared body of the TLS 1.3-capable ClientHello builders. `share_group` / `share` / `share_len` describe the single
// key_share entry: x25519 (32 bytes) in the first flight, or secp256r1 (65-byte uncompressed point) in ClientHello2
// after a HelloRetryRequest that selected 0x0017.
u32 BuildClientHelloImpl(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                         u16 share_group, const u8* share, u32 share_len, const char* hostname, const u8* cookie,
                         u16 cookie_len, const Tls13ResumptionTicket* ticket, u32 ticket_age_ms,
                         const Transcript* prefix_transcript, bool offer_status_request, u8* dst, u32 cap)
{
    if (client_random == nullptr || share == nullptr || dst == nullptr)
        return 0;
    if (!((share_group == kGroupX25519 && share_len == kTls13X25519Bytes) ||
          (share_group == kGroupSecp256r1 && share_len == kP256PointBytes)))
        return 0;
    if (session_id_len != 0 && (session_id == nullptr || session_id_len > kTls13MaxSessionIdBytes))
        return 0;
    if (cookie_len > 0 && (cookie == nullptr || cookie_len > kTls13MaxCookieBytes))
        return 0;
    const bool offer_psk = (ticket != nullptr && ticket->valid);
    if (offer_psk && (ticket->ticket_len == 0 || ticket->ticket_len > kTls13MaxTicketBytes))
        return 0;
    u32 host_len = 0;
    if (hostname != nullptr)
    {
        while (hostname[host_len] != '\0')
        {
            if (++host_len > 255)
                return 0;
        }
    }

    Writer w{dst, cap, 0, true};
    w.U8(kHandshakeClientHello);
    const u32 len_at = w.off; // 24-bit handshake length, patched below
    w.U8(0);
    w.U8(0);
    w.U8(0);
    const u32 body_start = w.off;

    w.U16(kVersionTls12); // legacy_version
    w.Bytes(client_random, kClientRandomBytes);
    w.U8(static_cast<u8>(session_id_len)); // legacy_session_id
    if (session_id_len > 0)
        w.Bytes(session_id, session_id_len);
    w.U16(8); // cipher_suites: TLS 1.3 + TLS 1.2 ECDHE-ECDSA / ECDHE-RSA / RSA
    w.U16(kCipherTlsAes128GcmSha256);
    w.U16(kCipherTlsEcdheEcdsaAes128GcmSha256);
    w.U16(kCipherTlsEcdheRsaAes128GcmSha256);
    w.U16(kCipherTlsRsaAes128GcmSha256);
    w.U8(1); // legacy_compression_methods = { null }
    w.U8(0);

    const u32 ext_len_at = w.off;
    w.U16(0);
    const u32 ext_start = w.off;

    if (host_len > 0) // server_name (RFC 6066 §3)
    {
        w.U16(0x0000);
        w.U16(static_cast<u16>(2 + 1 + 2 + host_len));
        w.U16(static_cast<u16>(1 + 2 + host_len));
        w.U8(0); // name_type = host_name
        w.U16(static_cast<u16>(host_len));
        w.Bytes(reinterpret_cast<const u8*>(hostname), host_len);
    }
    WriteClientSupportedGroups(&w);
    w.U16(0x000B); // ec_point_formats = { uncompressed } (RFC 4492 / TLS 1.2 ECDHE)
    w.U16(2);
    w.U8(1);
    w.U8(0);
    WriteClientSigAlgs(&w);
    w.U16(0x002B); // supported_versions = { 1.3, 1.2 }
    w.U16(5);
    w.U8(4);
    w.U16(kVersionTls13);
    w.U16(kVersionTls12);
    w.U16(0x0033); // key_share: exactly one share (x25519 first flight; secp256r1 after an HRR selecting it)
    w.U16(static_cast<u16>(2 + 2 + 2 + share_len));
    w.U16(static_cast<u16>(2 + 2 + share_len));
    w.U16(share_group);
    w.U16(static_cast<u16>(share_len));
    w.Bytes(share, share_len);

    if (cookie_len > 0) // cookie (RFC 8446 §4.2.2)
    {
        w.U16(0x002C);
        w.U16(static_cast<u16>(2u + cookie_len));
        w.U16(cookie_len);
        w.Bytes(cookie, cookie_len);
    }

    if (offer_status_request)
    {
        // RFC 6066 sec. 8 status_request (0x0005): ocsp(1), empty responder_id_list,
        // empty request_extensions. Shared by the TLS 1.3 (CertificateEntry
        // staple, RFC 8446 sec. 4.4.2.1) and TLS 1.2 (CertificateStatus) paths.
        // Placed before pre_shared_key, which MUST stay last.
        w.U16(0x0005);
        w.U16(5);
        w.U8(1);
        w.U16(0);
        w.U16(0);
    }

    constexpr u32 kBindersWireBytes = 2u + 1u + kTls13HashBytes;
    if (offer_psk)
    {
        // psk_key_exchange_modes (RFC 8446 §4.2.9): { psk_dhe_ke(1) }
        w.U16(0x002D);
        w.U16(2);
        w.U8(1);
        w.U8(1);

        // pre_shared_key (RFC 8446 §4.2.11): MUST be the last extension.
        const u16 identities_len = static_cast<u16>(2u + ticket->ticket_len + 4u);
        const u16 binders_len = static_cast<u16>(1u + kTls13HashBytes);
        const u16 ext_data_len = static_cast<u16>(2u + identities_len + 2u + binders_len);
        const u32 obfuscated_age = static_cast<u32>(ticket_age_ms + ticket->ticket_age_add);

        w.U16(0x0029);
        w.U16(ext_data_len);
        w.U16(identities_len);
        w.U16(ticket->ticket_len);
        w.Bytes(ticket->ticket, ticket->ticket_len);
        w.U32(obfuscated_age);
        w.U16(binders_len);
        w.U8(static_cast<u8>(kTls13HashBytes));
        for (u32 i = 0; i < kTls13HashBytes; ++i)
            w.U8(0);
    }

    if (!w.ok || (w.off - ext_start) > 0xFFFFu || (w.off - body_start) > 0xFFFFFFu)
    {
        Wipe(dst, w.off);
        return 0;
    }
    w.Patch16(ext_len_at, w.off - ext_start);
    const u32 body_len = w.off - body_start;
    dst[len_at] = static_cast<u8>((body_len >> 16) & 0xFF);
    dst[len_at + 1] = static_cast<u8>((body_len >> 8) & 0xFF);
    dst[len_at + 2] = static_cast<u8>(body_len & 0xFF);
    if (!w.ok)
    {
        Wipe(dst, w.off);
        return 0;
    }

    if (offer_psk)
    {
        if (w.off <= kBindersWireBytes)
        {
            Wipe(dst, w.off);
            return 0;
        }
        Transcript tr{};
        if (prefix_transcript != nullptr)
            tr = *prefix_transcript;
        else
            TranscriptInit(&tr);
        TranscriptUpdate(&tr, dst, w.off - kBindersWireBytes);
        u8 trunc_hash[kTls13HashBytes];
        TranscriptSnapshot(&tr, trunc_hash);
        u8 binder[kTls13HashBytes];
        const bool bok = Tls13ComputeResumptionBinder(ticket->psk, trunc_hash, binder);
        Wipe(&tr, sizeof(tr));
        Wipe(trunc_hash, sizeof(trunc_hash));
        if (!bok)
        {
            Wipe(binder, sizeof(binder));
            Wipe(dst, w.off);
            return 0;
        }
        CopyBytes13(dst + w.off - kTls13HashBytes, binder, kTls13HashBytes);
        Wipe(binder, sizeof(binder));
    }
    return w.off;
}

} // namespace

u32 Tls13BuildClientHelloOpts(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                              const u8 x25519_public[kTls13X25519Bytes], const char* hostname, const u8* cookie,
                              u16 cookie_len, const Tls13ResumptionTicket* ticket, u32 ticket_age_ms,
                              const Transcript* prefix_transcript, bool offer_status_request, u8* dst, u32 cap)
{
    return BuildClientHelloImpl(client_random, session_id, session_id_len, kGroupX25519, x25519_public,
                                kTls13X25519Bytes, hostname, cookie, cookie_len, ticket, ticket_age_ms,
                                prefix_transcript, offer_status_request, dst, cap);
}

u32 Tls13BuildClientHello(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                          const u8 x25519_public[kTls13X25519Bytes], const char* hostname, u8* dst, u32 cap)
{
    return Tls13BuildClientHelloEx(client_random, session_id, session_id_len, x25519_public, hostname, nullptr, 0,
                                   nullptr, 0, nullptr, dst, cap);
}

u32 Tls13BuildClientHello0Rtt(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                              const u8 x25519_public[kTls13X25519Bytes], const char* hostname,
                              bool offer_status_request, bool offer_early_data, const Tls13ResumptionTicket* ticket,
                              bool is_external_psk, u32 ticket_age_ms, u8* dst, u32 cap, Tls13EarlySecrets* out_early,
                              Tls13TrafficKeys* out_early_keys)
{
    if (client_random == nullptr || x25519_public == nullptr || dst == nullptr)
        return 0;
    if (session_id_len != 0 && (session_id == nullptr || session_id_len > kTls13MaxSessionIdBytes))
        return 0;
    const bool offer_psk = (ticket != nullptr && ticket->valid);
    if (offer_early_data && !offer_psk)
        return 0; // RFC 8446 §4.2.10: early_data requires pre_shared_key
    if (offer_psk && (ticket->ticket_len == 0 || ticket->ticket_len > kTls13MaxTicketBytes))
        return 0;
    u32 host_len = 0;
    if (hostname != nullptr)
    {
        while (hostname[host_len] != '\0')
        {
            if (++host_len > 255)
                return 0;
        }
    }

    Writer w{dst, cap, 0, true};
    w.U8(kHandshakeClientHello);
    const u32 len_at = w.off;
    w.U8(0);
    w.U8(0);
    w.U8(0);
    const u32 body_start = w.off;

    w.U16(kVersionTls12);
    w.Bytes(client_random, kClientRandomBytes);
    w.U8(static_cast<u8>(session_id_len));
    if (session_id_len > 0)
        w.Bytes(session_id, session_id_len);
    w.U16(2); // TLS_AES_128_GCM_SHA256
    w.U16(kCipherTlsAes128GcmSha256);
    w.U8(1);
    w.U8(0);

    const u32 ext_len_at = w.off;
    w.U16(0);
    const u32 ext_start = w.off;

    if (host_len > 0)
    {
        w.U16(0x0000);
        w.U16(static_cast<u16>(2 + 1 + 2 + host_len));
        w.U16(static_cast<u16>(1 + 2 + host_len));
        w.U8(0);
        w.U16(static_cast<u16>(host_len));
        w.Bytes(reinterpret_cast<const u8*>(hostname), host_len);
    }
    if (offer_status_request)
    {
        // RFC 6066 sec. 8 status_request (0x0005): ocsp(1), empty responder_id_list, empty request_extensions.
        w.U16(kExtStatusRequest);
        w.U16(5);
        w.U8(1);
        w.U16(0);
        w.U16(0);
    }
    WriteClientSupportedGroups(&w);
    WriteClientSigAlgs(&w);
    w.U16(0x002B); // supported_versions = { 1.3 }
    w.U16(3);
    w.U8(2);
    w.U16(kVersionTls13);
    w.U16(0x0033); // key_share: x25519
    w.U16(2 + 2 + 2 + kTls13X25519Bytes);
    w.U16(2 + 2 + kTls13X25519Bytes);
    w.U16(kGroupX25519);
    w.U16(kTls13X25519Bytes);
    w.Bytes(x25519_public, kTls13X25519Bytes);
    if (offer_early_data)
    {
        // RFC 8446 §4.2.10 early_data (0x002A): empty body in ClientHello.
        w.U16(kExtEarlyData);
        w.U16(0);
    }

    constexpr u32 kBindersWireBytes = 2u + 1u + kTls13HashBytes;
    if (offer_psk)
    {
        w.U16(kExtPskKeyExchangeModes);
        w.U16(2);
        w.U8(1);
        w.U8(1); // psk_dhe_ke

        const u16 identities_len = static_cast<u16>(2u + ticket->ticket_len + 4u);
        const u16 binders_len = static_cast<u16>(1u + kTls13HashBytes);
        const u16 ext_data_len = static_cast<u16>(2u + identities_len + 2u + binders_len);
        const u32 obfuscated_age = is_external_psk ? 0u : static_cast<u32>(ticket_age_ms + ticket->ticket_age_add);

        w.U16(kExtPreSharedKey);
        w.U16(ext_data_len);
        w.U16(identities_len);
        w.U16(ticket->ticket_len);
        w.Bytes(ticket->ticket, ticket->ticket_len);
        w.U32(obfuscated_age);
        w.U16(binders_len);
        w.U8(static_cast<u8>(kTls13HashBytes));
        for (u32 i = 0; i < kTls13HashBytes; ++i)
            w.U8(0);
    }

    if (!w.ok || (w.off - ext_start) > 0xFFFFu || (w.off - body_start) > 0xFFFFFFu)
    {
        Wipe(dst, w.off);
        return 0;
    }
    w.Patch16(ext_len_at, w.off - ext_start);
    const u32 body_len = w.off - body_start;
    dst[len_at] = static_cast<u8>((body_len >> 16) & 0xFF);
    dst[len_at + 1] = static_cast<u8>((body_len >> 8) & 0xFF);
    dst[len_at + 2] = static_cast<u8>(body_len & 0xFF);
    if (!w.ok)
    {
        Wipe(dst, w.off);
        return 0;
    }

    if (offer_psk)
    {
        if (w.off <= kBindersWireBytes)
        {
            Wipe(dst, w.off);
            return 0;
        }
        u8 trunc_hash[kTls13HashBytes];
        crypto::Sha256Hash(dst, w.off - kBindersWireBytes, trunc_hash);
        u8 binder[kTls13HashBytes];
        crypto::ScopeWipe wipe_trunc{trunc_hash, sizeof(trunc_hash)};
        crypto::ScopeWipe wipe_binder{binder, sizeof(binder)};
        if (!Tls13ComputePskBinder(ticket->psk, is_external_psk, trunc_hash, binder))
        {
            Wipe(dst, w.off);
            return 0;
        }
        CopyBytes13(dst + w.off - kTls13HashBytes, binder, kTls13HashBytes);

        if (out_early != nullptr || out_early_keys != nullptr)
        {
            u8 ch_hash[kTls13HashBytes];
            crypto::Sha256Hash(dst, w.off, ch_hash);
            Tls13EarlySecrets es{};
            crypto::ScopeWipe wipe_es{&es, sizeof(es)};
            if (!Tls13DeriveEarlyDataSecrets(ticket->psk, is_external_psk, ch_hash, &es))
            {
                Wipe(dst, w.off);
                return 0;
            }
            if (out_early_keys != nullptr && !Tls13DeriveTrafficKeys(es.client_early_traffic_secret, out_early_keys))
            {
                Wipe(dst, w.off);
                return 0;
            }
            if (out_early != nullptr)
                *out_early = es;
        }
    }
    return w.off;
}

bool Tls13ParseClientPreSharedKey(const u8* ch_msg, u32 ch_len, Tls13OfferedPsk* out)
{
    if (ch_msg == nullptr || out == nullptr || ch_len < 4 + 2 + 32 + 1)
        return false;
    if (ch_msg[0] != kHandshakeClientHello)
        return false;
    const u32 body_len = LoadU24(ch_msg + 1);
    if (4u + body_len != ch_len)
        return false;

    u32 off = 4 + 2 + 32; // skip hdr, legacy_version, random
    const u32 sid_len = ch_msg[off++];
    if (sid_len > ch_len - off)
        return false;
    off += sid_len;
    if (ch_len - off < 2)
        return false;
    const u32 cs_len = LoadU16(ch_msg + off);
    off += 2;
    if (cs_len < 2 || (cs_len & 1u) != 0 || cs_len > ch_len - off)
        return false;
    off += cs_len;
    if (ch_len - off < 1)
        return false;
    const u32 comp_len = ch_msg[off++];
    if (comp_len == 0 || comp_len > ch_len - off)
        return false;
    off += comp_len;
    if (ch_len - off < 2)
        return false;
    const u32 ext_len = LoadU16(ch_msg + off);
    off += 2;
    if (ext_len != ch_len - off)
        return false;

    Tls13OfferedPsk res{};
    bool saw_psk = false;
    while (off < ch_len)
    {
        if (ch_len - off < 4)
            return false;
        const u16 ty = LoadU16(ch_msg + off);
        const u32 elen = LoadU16(ch_msg + off + 2);
        off += 4;
        if (elen > ch_len - off)
            return false;
        const u32 ext_body = off;
        const u32 ext_end = off + elen;
        off = ext_end;

        if (ty == kExtStatusRequest)
        {
            res.has_status_request = true;
        }
        else if (ty == kExtEarlyData)
        {
            if (elen != 0)
                return false;
            res.has_early_data = true;
        }
        else if (ty == kExtPreSharedKey)
        {
            // RFC 8446 §4.2.11: pre_shared_key MUST be the last extension in ClientHello.
            if (ext_end != ch_len)
                return false;
            u32 p = ext_body;
            if (ext_end - p < 2)
                return false;
            const u32 ids_len = LoadU16(ch_msg + p);
            p += 2;
            if (ids_len < 7 || ids_len > ext_end - p)
                return false;
            const u32 ids_end = p + ids_len;
            u32 num_ids = 0;
            while (p < ids_end)
            {
                if (ids_end - p < 2)
                    return false;
                const u16 id_len = LoadU16(ch_msg + p);
                p += 2;
                if (id_len == 0 || static_cast<u32>(id_len) + 4u > ids_end - p)
                    return false;
                const u8* id_ptr = ch_msg + p;
                p += id_len;
                const u32 age = (static_cast<u32>(ch_msg[p]) << 24) | (static_cast<u32>(ch_msg[p + 1]) << 16) |
                                (static_cast<u32>(ch_msg[p + 2]) << 8) | static_cast<u32>(ch_msg[p + 3]);
                p += 4;
                if (num_ids == 0)
                {
                    res.identity = id_ptr;
                    res.identity_len = id_len;
                    res.obfuscated_ticket_age = age;
                }
                ++num_ids;
            }
            if (num_ids == 0)
                return false;

            res.truncated_ch_len = p;
            if (ext_end - p < 2)
                return false;
            const u32 binders_len = LoadU16(ch_msg + p);
            p += 2;
            if (binders_len < 33 || binders_len != ext_end - p)
                return false;
            u32 num_binders = 0;
            while (p < ext_end)
            {
                const u8 b_len = ch_msg[p++];
                if (b_len < kTls13HashBytes || b_len > ext_end - p)
                    return false;
                if (num_binders == 0)
                {
                    res.binder = ch_msg + p;
                    res.binder_len = b_len;
                }
                p += b_len;
                ++num_binders;
            }
            if (num_binders != num_ids)
                return false;
            saw_psk = true;
        }
    }
    if (!saw_psk)
        return false;
    *out = res;
    return true;
}

u32 Tls13BuildQuicClientHello(const u8 client_random[kClientRandomBytes], const u8 x25519_public[kTls13X25519Bytes],
                              const char* hostname, const char* alpn_proto, const u8* quic_tp, u16 quic_tp_len,
                              const u8* cookie, u16 cookie_len, u8* dst, u32 cap)
{
    if (client_random == nullptr || x25519_public == nullptr || hostname == nullptr || alpn_proto == nullptr ||
        quic_tp == nullptr || quic_tp_len == 0u || quic_tp_len > kTls13MaxQuicTpBytes || dst == nullptr)
        return 0;
    if (cookie_len > 0u && (cookie == nullptr || cookie_len > kTls13MaxCookieBytes))
        return 0;

    u32 host_len = 0;
    while (hostname[host_len] != '\0')
    {
        if (++host_len > 255u)
            return 0;
    }
    if (host_len == 0u)
        return 0;

    u32 alpn_len = 0;
    while (alpn_proto[alpn_len] != '\0')
    {
        if (++alpn_len > kTls13MaxAlpnBytes)
            return 0;
    }
    if (alpn_len == 0u)
        return 0;

    Writer w{dst, cap, 0, true};
    w.U8(kHandshakeClientHello);
    const u32 len_at = w.off;
    w.U8(0);
    w.U8(0);
    w.U8(0);
    const u32 body_start = w.off;

    w.U16(kVersionTls12); // legacy_version = 0x0303
    w.Bytes(client_random, kClientRandomBytes);
    w.U8(0); // RFC 9001 §8.4: empty legacy_session_id
    w.U16(2);
    w.U16(kCipherTlsAes128GcmSha256); // TLS 1.3 only
    w.U8(1);
    w.U8(0); // legacy_compression_methods = { null }

    const u32 ext_len_at = w.off;
    w.U16(0);
    const u32 ext_start = w.off;

    // server_name (RFC 6066 §3)
    w.U16(0x0000);
    w.U16(static_cast<u16>(2u + 1u + 2u + host_len));
    w.U16(static_cast<u16>(1u + 2u + host_len));
    w.U8(0);
    w.U16(static_cast<u16>(host_len));
    w.Bytes(reinterpret_cast<const u8*>(hostname), host_len);

    // supported_groups (x25519 only — avoids needless HRR for unseeded groups)
    w.U16(0x000A);
    w.U16(4);
    w.U16(2);
    w.U16(kGroupX25519);

    WriteClientSigAlgs(&w);

    // ALPN (RFC 7301 / RFC 9001 §8.1 / RFC 9250 §4.1)
    w.U16(kExtAlpn);
    w.U16(static_cast<u16>(2u + 1u + alpn_len));
    w.U16(static_cast<u16>(1u + alpn_len));
    w.U8(static_cast<u8>(alpn_len));
    w.Bytes(reinterpret_cast<const u8*>(alpn_proto), alpn_len);

    // supported_versions = { TLS 1.3 } only (RFC 9001 §4.2)
    w.U16(0x002B);
    w.U16(3);
    w.U8(2);
    w.U16(kVersionTls13);

    // key_share = { x25519 }
    w.U16(0x0033);
    w.U16(static_cast<u16>(2u + 2u + 2u + kTls13X25519Bytes));
    w.U16(static_cast<u16>(2u + 2u + kTls13X25519Bytes));
    w.U16(kGroupX25519);
    w.U16(kTls13X25519Bytes);
    w.Bytes(x25519_public, kTls13X25519Bytes);

    if (cookie_len > 0u) // cookie (HRR echo, RFC 8446 §4.2.2)
    {
        w.U16(0x002C);
        w.U16(static_cast<u16>(2u + cookie_len));
        w.U16(cookie_len);
        w.Bytes(cookie, cookie_len);
    }

    // quic_transport_parameters (0x0039, RFC 9001 §8.2)
    w.U16(kExtQuicTransportParams);
    w.U16(quic_tp_len);
    w.Bytes(quic_tp, quic_tp_len);

    if (!w.ok || (w.off - ext_start) > 0xFFFFu || (w.off - body_start) > 0xFFFFFFu)
    {
        Wipe(dst, w.off);
        return 0;
    }
    w.Patch16(ext_len_at, w.off - ext_start);
    const u32 body_len = w.off - body_start;
    dst[len_at] = static_cast<u8>((body_len >> 16) & 0xFF);
    dst[len_at + 1] = static_cast<u8>((body_len >> 8) & 0xFF);
    dst[len_at + 2] = static_cast<u8>(body_len & 0xFF);
    if (!w.ok)
    {
        Wipe(dst, w.off);
        return 0;
    }
    return w.off;
}

u32 Tls13BuildEndOfEarlyData(u8 dst[4])
{
    if (dst == nullptr)
        return 0;
    dst[0] = kHandshakeEndOfEarlyData;
    dst[1] = 0;
    dst[2] = 0;
    dst[3] = 0;
    return 4;
}

u32 Tls13BuildClientCertificate(const u8* request_context, u8 context_len, const u8* cert_der, u32 cert_len,
                                const u8* const* chain_ders, const u32* chain_lens, u32 chain_count, u8* dst, u32 cap)
{
    if (dst == nullptr)
        return 0;
    if (context_len > 0 && request_context == nullptr)
        return 0;
    const bool has_leaf = (cert_der != nullptr && cert_len > 0);
    if (!has_leaf && chain_count > 0)
        return 0;
    if (chain_count > kTls13MaxIntermediates)
        return 0;
    if (chain_count > 0 && (chain_ders == nullptr || chain_lens == nullptr))
        return 0;

    u32 list_len = 0;
    if (has_leaf)
    {
        if (cert_len > 0xFFFFFFu)
            return 0;
        list_len = 3u + cert_len + 2u; // cert_data<1..2^24-1> + empty extensions(2)
        for (u32 i = 0; i < chain_count; ++i)
        {
            if (chain_ders[i] == nullptr || chain_lens[i] == 0 || chain_lens[i] > 0xFFFFFFu)
                return 0;
            if (list_len > 0xFFFFFFu - (3u + chain_lens[i] + 2u))
                return 0;
            list_len += 3u + chain_lens[i] + 2u;
        }
    }

    const u32 body_len = 1u + static_cast<u32>(context_len) + 3u + list_len;
    const u32 total = 4u + body_len;
    if (body_len > 0xFFFFFFu || total > cap)
        return 0;

    Writer w{dst, cap, 0, true};
    w.U8(kHandshakeCertificate);
    w.U8(static_cast<u8>((body_len >> 16) & 0xFF));
    w.U8(static_cast<u8>((body_len >> 8) & 0xFF));
    w.U8(static_cast<u8>(body_len & 0xFF));
    w.U8(context_len);
    if (context_len > 0)
        w.Bytes(request_context, context_len);
    w.U8(static_cast<u8>((list_len >> 16) & 0xFF));
    w.U8(static_cast<u8>((list_len >> 8) & 0xFF));
    w.U8(static_cast<u8>(list_len & 0xFF));
    if (has_leaf)
    {
        w.U8(static_cast<u8>((cert_len >> 16) & 0xFF));
        w.U8(static_cast<u8>((cert_len >> 8) & 0xFF));
        w.U8(static_cast<u8>(cert_len & 0xFF));
        w.Bytes(cert_der, cert_len);
        w.U16(0); // extensions = {}
        for (u32 i = 0; i < chain_count; ++i)
        {
            const u32 cl = chain_lens[i];
            w.U8(static_cast<u8>((cl >> 16) & 0xFF));
            w.U8(static_cast<u8>((cl >> 8) & 0xFF));
            w.U8(static_cast<u8>(cl & 0xFF));
            w.Bytes(chain_ders[i], cl);
            w.U16(0);
        }
    }
    return w.ok ? w.off : 0;
}

u32 Tls13BuildClientCertVerify(u16 sig_alg, const u8* sig, u32 sig_len, u8* dst, u32 cap)
{
    if (sig == nullptr || sig_len == 0 || sig_len > 0xFFFFu || dst == nullptr)
        return 0;
    const u32 body_len = 4u + sig_len;
    const u32 total = 4u + body_len;
    if (total > cap)
        return 0;
    Writer w{dst, cap, 0, true};
    w.U8(kHandshakeCertificateVerify);
    w.U8(static_cast<u8>((body_len >> 16) & 0xFF));
    w.U8(static_cast<u8>((body_len >> 8) & 0xFF));
    w.U8(static_cast<u8>(body_len & 0xFF));
    w.U16(sig_alg);
    w.U16(static_cast<u16>(sig_len));
    w.Bytes(sig, sig_len);
    return w.ok ? w.off : 0;
}

// ---------------------------------------------------------------------------
// 0-RTT anti-replay single-use ticket filter
// ---------------------------------------------------------------------------

void Tls13ReplayFilterInit(Tls13ReplayFilter* f)
{
    if (f != nullptr)
        Wipe(f, sizeof(*f));
}

void Tls13ReplayFilterWipe(Tls13ReplayFilter* f)
{
    if (f != nullptr)
        Wipe(f, sizeof(*f));
}

bool Tls13ReplayFilterCheckAndRecord(Tls13ReplayFilter* f, const u8* ticket, u32 ticket_len, const u8* binder,
                                     u32 binder_len, u64 now_tick, u64 window_ticks)
{
    if (f == nullptr || ticket == nullptr || ticket_len == 0 || binder == nullptr || binder_len == 0 ||
        window_ticks == 0)
        return false;

    crypto::Sha256Ctx h{};
    crypto::Sha256Init(h);
    static constexpr u8 kDomain[] = {'d', 'u', 'e', 't', 'o', 's', '-', '0', 'r', 't', 't'};
    crypto::Sha256Update(h, kDomain, sizeof(kDomain));
    const u8 tl[4] = {static_cast<u8>((ticket_len >> 24) & 0xFF), static_cast<u8>((ticket_len >> 16) & 0xFF),
                      static_cast<u8>((ticket_len >> 8) & 0xFF), static_cast<u8>(ticket_len & 0xFF)};
    crypto::Sha256Update(h, tl, 4);
    crypto::Sha256Update(h, ticket, ticket_len);
    const u8 bl[4] = {static_cast<u8>((binder_len >> 24) & 0xFF), static_cast<u8>((binder_len >> 16) & 0xFF),
                      static_cast<u8>((binder_len >> 8) & 0xFF), static_cast<u8>(binder_len & 0xFF)};
    crypto::Sha256Update(h, bl, 4);
    crypto::Sha256Update(h, binder, binder_len);
    u8 fp[kTls13HashBytes];
    crypto::ScopeWipe wipe_fp{fp, sizeof(fp)};
    crypto::Sha256Final(h, fp);

    // Reclaim expired slots and scan ALL active slots in constant-time for a replay.
    bool seen = false;
    u32 free_idx = kTls13ReplaySlots;
    for (u32 i = 0; i < kTls13ReplaySlots; ++i)
    {
        if (f->slots[i].used && now_tick >= f->slots[i].expires_tick)
        {
            Wipe(&f->slots[i], sizeof(f->slots[i]));
        }
        if (f->slots[i].used)
        {
            if (CtEqual(f->slots[i].fingerprint, fp, kTls13HashBytes))
                seen = true;
        }
        else if (free_idx == kTls13ReplaySlots)
        {
            free_idx = i;
        }
    }
    if (seen || free_idx == kTls13ReplaySlots)
        return false; // Replay detected or active filter full -> fail closed.

    CopyBytes13(f->slots[free_idx].fingerprint, fp, kTls13HashBytes);
    const u64 max_u64 = ~static_cast<u64>(0);
    f->slots[free_idx].expires_tick = (window_ticks > max_u64 - now_tick) ? max_u64 : (now_tick + window_ticks);
    f->slots[free_idx].used = true;
    return true;
}

// ---------------------------------------------------------------------------
// Client state machine
// ---------------------------------------------------------------------------

namespace
{

Tls13Result Fail(Tls13Client* c, const char* why)
{
    c->err = why;
    c->state = Tls13State::Failed;
    Tls13KeyScheduleWipe(&c->ks);
    Tls13TrafficKeysWipe(&c->hs_read);
    Tls13TrafficKeysWipe(&c->hs_write);
    Tls13SessionWipe(&c->session);
    Wipe(c->x25519_private, sizeof(c->x25519_private));
    Wipe(c->p256_private, sizeof(c->p256_private));
    c->p256_set = false;
    Tls13ResumptionTicketWipe(&c->psk_ticket);
    Wipe(c->hrr_cookie, sizeof(c->hrr_cookie));
    c->hrr_cookie_len = 0;
    Wipe(c->cert_req_context, sizeof(c->cert_req_context));
    c->cert_req_context_len = 0;
    c->cert_req_sig_alg_count = 0;
    c->quic_alpn_verified = false;
    c->quic_peer_tp_received = false;
    Wipe(c->quic_expected_alpn, sizeof(c->quic_expected_alpn));
    c->quic_expected_alpn_len = 0;
    Wipe(c->quic_local_tp, sizeof(c->quic_local_tp));
    c->quic_local_tp_len = 0;
    Wipe(c->quic_peer_tp, sizeof(c->quic_peer_tp));
    c->quic_peer_tp_len = 0;
    return Tls13Result::Failed;
}

u32 ComputeAllowedEeMask(const u8* ch_msg, u32 ch_len);
bool ClientHelloOfferedStatusRequest(const u8* ch_msg, u32 ch_len);

// Plaintext ServerHello or HelloRetryRequest handshake message (4-byte header + body).
// Shared by the TLS 1.3 record path and the QUIC CRYPTO-frame path.
Tls13Result HandleServerHelloMsg(Tls13Client* c, const u8* msg, u32 msg_len, u8* out, u32 cap, u32* out_len)
{
    HandshakeView hv{};
    if (msg_len < 4 || !TlsPeekHandshake(msg, msg_len, &hv))
        return Fail(c, "malformed ServerHello record");
    if (hv.type != kHandshakeServerHello)
        return Fail(c, "expected ServerHello");
    if (4u + hv.length != msg_len)
        return Fail(c, "ServerHello record carries trailing data");

    Tls13ServerHello sh{};
    if (!Tls13ParseServerHello(hv.body, hv.length, &sh))
        return Fail(c, "ServerHello parse failed");
    if (sh.selected_version != kVersionTls13 || sh.cipher != kCipherTlsAes128GcmSha256)
        return Fail(c, "server did not select TLS 1.3 / AES-128-GCM-SHA256");
    if (sh.session_id_len != c->session_id_len ||
        (c->session_id_len > 0 && !CtEqual(sh.session_id, c->session_id, c->session_id_len)))
        return Fail(c, "legacy_session_id_echo mismatch");

    if (sh.is_hrr)
    {
        if (c->hrr_seen)
            return Fail(c, "duplicate HelloRetryRequest");
        if (sh.has_psk)
            return Fail(c, "HelloRetryRequest carried pre_shared_key");
        // RFC 8446 §4.2.8: the HRR may select any group from our supported_groups. We can compute x25519 and (when a
        // scalar was seeded) secp256r1; a group we never listed is an illegal_parameter.
        if (sh.key_share_group != 0 && sh.key_share_group != kGroupX25519 && sh.key_share_group != kGroupSecp256r1)
            return Fail(c, "HelloRetryRequest requested unsupported group");
        if (sh.key_share_group == kGroupSecp256r1 && (c->quic_mode || !c->p256_set))
            return Fail(c, "HelloRetryRequest selected secp256r1 but no P-256 key was seeded");
        if (c->quic_mode && sh.key_share_group == kGroupX25519)
            return Fail(c, "QUIC HelloRetryRequest selected already-offered x25519");
        if (c->quic_mode && !sh.has_cookie)
            return Fail(c, "QUIC HelloRetryRequest without cookie would not modify ClientHello");
        if (!sh.has_cookie && sh.key_share_group == 0)
            return Fail(c, "empty HelloRetryRequest");
        c->hrr_group = sh.key_share_group;
        if (sh.has_cookie)
        {
            if (sh.cookie == nullptr || sh.cookie_len == 0 || sh.cookie_len > kTls13MaxCookieBytes)
                return Fail(c, "HelloRetryRequest cookie invalid or too large");
            CopyBytes13(c->hrr_cookie, sh.cookie, sh.cookie_len);
            c->hrr_cookie_len = sh.cookie_len;
        }
        else
        {
            c->hrr_cookie_len = 0;
        }
        c->hrr_seen = true;

        // RFC 8446 §4.4.1: replace ClientHello1 in transcript with synthetic
        // message_hash = 0xFE 0x00 0x00 0x20 || SHA-256(ClientHello1), then HRR.
        u8 ch1_hash[kTls13HashBytes];
        TranscriptSnapshot(&c->transcript, ch1_hash);
        u8 msg_hash[4 + kTls13HashBytes];
        msg_hash[0] = 0xFE;
        msg_hash[1] = 0x00;
        msg_hash[2] = 0x00;
        msg_hash[3] = static_cast<u8>(kTls13HashBytes);
        CopyBytes13(msg_hash + 4, ch1_hash, kTls13HashBytes);
        TranscriptInit(&c->transcript);
        TranscriptUpdate(&c->transcript, msg_hash, sizeof(msg_hash));
        TranscriptUpdate(&c->transcript, msg, msg_len);

        if (c->quic_mode)
        {
            u8 pub[kTls13X25519Bytes];
            crypto::X25519Base(pub, c->x25519_private);
            const u32 ch2_len = Tls13BuildQuicClientHello(
                c->client_random, pub, c->hostname, c->quic_expected_alpn, c->quic_local_tp, c->quic_local_tp_len,
                c->hrr_cookie_len > 0 ? c->hrr_cookie : nullptr, c->hrr_cookie_len, out, cap);
            Wipe(pub, sizeof(pub));
            if (ch2_len == 0)
                return Fail(c, "QUIC ClientHello2 build failed");
            TranscriptUpdate(&c->transcript, out, ch2_len);
            *out_len = ch2_len;
            c->state = Tls13State::WaitServerHello;
            return Tls13Result::NeedMore;
        }

        u32 off = 0;
        if (c->session_id_len > 0 && !c->client_ccs_sent)
        {
            if (cap < 6)
                return Fail(c, "output buffer too small");
            static constexpr u8 kCcs[6] = {kContentChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
            CopyBytes13(out, kCcs, 6);
            off = 6;
        }
        if (cap - off < 5)
        {
            Wipe(out, off);
            return Fail(c, "output buffer too small");
        }
        // The single key_share is x25519 unless the HRR selected secp256r1 (RFC 8446 §4.2.8: the new share MUST be
        // for the selected group).
        u8 pub[kP256PointBytes];
        u32 pub_len = kTls13X25519Bytes;
        u16 pub_group = kGroupX25519;
        if (c->hrr_group == kGroupSecp256r1)
        {
            pub_group = kGroupSecp256r1;
            pub_len = kP256PointBytes;
            if (!crypto::P256PublicKey(c->p256_private, pub))
            {
                Wipe(pub, sizeof(pub));
                Wipe(out, off);
                return Fail(c, "P-256 public key derivation failed");
            }
        }
        else
        {
            crypto::X25519Base(pub, c->x25519_private);
        }
        const Tls13ResumptionTicket* psk_ptr = c->psk_offered ? &c->psk_ticket : nullptr;
        // RFC 8446 sec. 4.1.2: ClientHello2 repeats ClientHello1's extensions, so
        // a status_request offered in CH1 is offered again here.
        const u32 ch2_len = BuildClientHelloImpl(c->client_random, c->session_id, c->session_id_len, pub_group, pub,
                                                 pub_len, c->hostname, c->hrr_cookie_len > 0 ? c->hrr_cookie : nullptr,
                                                 c->hrr_cookie_len, psk_ptr, c->psk_ticket_age_ms, &c->transcript,
                                                 c->status_request_offered, out + off + 5, cap - off - 5);
        Wipe(pub, sizeof(pub));
        if (ch2_len == 0 || ch2_len > kTls13MaxPlaintext)
        {
            Wipe(out, off);
            return Fail(c, "ClientHello2 build failed");
        }
        out[off + 0] = kContentHandshake;
        out[off + 1] = 0x03;
        out[off + 2] = 0x03;
        out[off + 3] = static_cast<u8>((ch2_len >> 8) & 0xFF);
        out[off + 4] = static_cast<u8>(ch2_len & 0xFF);
        if (off > 0)
            c->client_ccs_sent = true;
        TranscriptUpdate(&c->transcript, out + off + 5, ch2_len);
        c->allowed_ee_ext = ComputeAllowedEeMask(out + off + 5, ch2_len);
        *out_len = off + 5 + ch2_len;
        c->state = Tls13State::WaitServerHello;
        return Tls13Result::NeedMore;
    }

    // The selected group must be the one our (only) key_share was generated for: x25519 normally, secp256r1 only
    // after an HRR that selected it. An unsolicited secp256r1 share (never sent) is rejected.
    // GAP: the first-flight ClientHello carries only an x25519 key_share, so a server that prefers secp256r1 costs
    // one extra round trip (HRR) - a second first-flight share is not offered.
    const u16 expected_group = (c->hrr_seen && c->hrr_group == kGroupSecp256r1) ? kGroupSecp256r1 : kGroupX25519;
    if (!sh.has_key_share || sh.key_share_group != expected_group)
        return Fail(c, "server did not select the offered key share group");

    const u8* psk = nullptr;
    if (sh.has_psk)
    {
        if (c->quic_mode || !c->psk_offered || !c->psk_ticket.valid || sh.psk_identity != 0)
            return Fail(c, "unexpected or invalid PSK identity");
        c->psk_accepted = true;
        psk = c->psk_ticket.psk;
    }
    else
    {
        c->psk_accepted = false;
    }

    CopyBytes13(c->server_random, sh.random, kServerRandomBytes);

    u8 shared[kTls13X25519Bytes];
    if (sh.key_share_group == kGroupSecp256r1)
    {
        // The share is a 65-byte point already shape-checked by the parser; P256Ecdh re-validates it on the curve.
        if (!crypto::P256Ecdh(c->p256_private, sh.key_share, shared))
        {
            Wipe(shared, sizeof(shared));
            return Fail(c, "invalid secp256r1 key_share");
        }
    }
    else
    {
        crypto::X25519(shared, c->x25519_private, sh.key_share);
    }

    TranscriptUpdate(&c->transcript, msg, msg_len);
    u8 hello_hash[kTls13HashBytes];
    TranscriptSnapshot(&c->transcript, hello_hash);
    const bool ok = Tls13DeriveHandshakeSecretsEx(&c->ks, psk, shared, hello_hash);
    Wipe(shared, sizeof(shared));
    Tls13ResumptionTicketWipe(&c->psk_ticket);
    Wipe(c->hrr_cookie, sizeof(c->hrr_cookie));
    c->hrr_cookie_len = 0;
    if (!ok)
        return Fail(c, "key schedule failed (all-zero X25519 shared secret)");
    if (!c->quic_mode)
    {
        if (!Tls13DeriveTrafficKeys(c->ks.server_handshake_traffic_secret, &c->hs_read) ||
            !Tls13DeriveTrafficKeys(c->ks.client_handshake_traffic_secret, &c->hs_write))
            return Fail(c, "handshake traffic key derivation failed");
    }
    Wipe(c->x25519_private, sizeof(c->x25519_private));
    Wipe(c->p256_private, sizeof(c->p256_private));
    c->p256_set = false;
    c->state = Tls13State::WaitEncryptedExtensions;
    return Tls13Result::NeedMore;
}

Tls13Result HandleServerHello(Tls13Client* c, const RecordView& rv, u8* out, u32 cap, u32* out_len)
{
    return HandleServerHelloMsg(c, rv.payload, rv.length, out, cap, out_len);
}

// Server Finished verified: derive the application keys, answer with the
// optional client Certificate (+ CertificateVerify) and client Finished, and
// switch to application traffic.
Tls13Result HandleServerFinished(Tls13Client* c, const u8* msg, u32 msg_len, const u8 hash_before[kTls13HashBytes],
                                 u8* out, u32 cap, u32* out_len)
{
    if (!Tls13VerifyFinished(c->ks.server_handshake_traffic_secret, hash_before, msg + 4, msg_len - 4))
        return Fail(c, "server Finished verify failed");
    TranscriptUpdate(&c->transcript, msg, msg_len);
    u8 hash_sf[kTls13HashBytes];
    TranscriptSnapshot(&c->transcript, hash_sf);
    // RFC 8446 §7.1: application traffic secrets ALWAYS derive from CH..server Finished.
    if (!Tls13DeriveApplicationSecrets(&c->ks, hash_sf))
        return Fail(c, "application secret derivation failed");

    u32 off = 0;
    if (!c->quic_mode && c->session_id_len > 0 &&
        !c->client_ccs_sent) // middlebox-compat dummy ChangeCipherSpec (RFC 8446 App. D.4)
    {
        if (cap < 6)
            return Fail(c, "output buffer too small");
        static constexpr u8 kCcs[6] = {kContentChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
        CopyBytes13(out, kCcs, 6);
        off = 6;
    }

    constexpr u32 kRecordOverhead = 5u + 1u + kTls13TagBytes;
    if (c->cert_req_seen)
    {
        bool send_cert = false;
        if (c->client_auth.cert_der != nullptr && c->client_auth.cert_len > 0 && c->client_auth.sign_fn != nullptr)
        {
            for (u32 i = 0; i < c->cert_req_sig_alg_count; ++i)
            {
                if (c->cert_req_sig_algs[i] == c->client_auth.sig_alg)
                {
                    send_cert = true;
                    break;
                }
            }
        }
        if (c->quic_mode)
        {
            const u32 cert_msg_len = Tls13BuildClientCertificate(
                c->cert_req_context, c->cert_req_context_len, send_cert ? c->client_auth.cert_der : nullptr,
                send_cert ? c->client_auth.cert_len : 0, send_cert ? c->client_auth.chain_ders : nullptr,
                send_cert ? c->client_auth.chain_lens : nullptr, send_cert ? c->client_auth.chain_count : 0, out + off,
                cap - off);
            if (cert_msg_len == 0)
            {
                Wipe(out, off);
                return Fail(c, "QUIC client Certificate build failed");
            }
            TranscriptUpdate(&c->transcript, out + off, cert_msg_len);
            off += cert_msg_len;
            if (send_cert)
            {
                u8 hash_cc[kTls13HashBytes];
                u8 cv_content[kTls13CertVerifyContentBytes];
                u8 sig[512];
                u32 sig_len = 0;
                crypto::ScopeWipe wipe_cc{hash_cc, sizeof(hash_cc)};
                crypto::ScopeWipe wipe_cvc{cv_content, sizeof(cv_content)};
                crypto::ScopeWipe wipe_sig{sig, sizeof(sig)};
                TranscriptSnapshot(&c->transcript, hash_cc);
                Tls13CertVerifyContent(hash_cc, /*server=*/false, cv_content);
                if (!c->client_auth.sign_fn(c->client_auth.sig_alg, cv_content, sizeof(cv_content), sig, sizeof(sig),
                                            &sig_len, c->client_auth.sign_ctx) ||
                    sig_len == 0 || sig_len > sizeof(sig))
                {
                    Wipe(out, off);
                    return Fail(c, "QUIC client CertificateVerify sign failed");
                }
                const u32 cv_msg_len =
                    Tls13BuildClientCertVerify(c->client_auth.sig_alg, sig, sig_len, out + off, cap - off);
                if (cv_msg_len == 0)
                {
                    Wipe(out, off);
                    return Fail(c, "QUIC client CertificateVerify build failed");
                }
                TranscriptUpdate(&c->transcript, out + off, cv_msg_len);
                off += cv_msg_len;
                c->client_cert_sent = true;
            }
        }
        else
        {
            if (cap - off <= kRecordOverhead)
            {
                Wipe(out, off);
                return Fail(c, "output buffer too small for client Certificate");
            }
            const u32 max_pt = cap - off - kRecordOverhead;
            const u32 cert_msg_len = Tls13BuildClientCertificate(
                c->cert_req_context, c->cert_req_context_len, send_cert ? c->client_auth.cert_der : nullptr,
                send_cert ? c->client_auth.cert_len : 0, send_cert ? c->client_auth.chain_ders : nullptr,
                send_cert ? c->client_auth.chain_lens : nullptr, send_cert ? c->client_auth.chain_count : 0,
                out + off + 5, max_pt);
            if (cert_msg_len == 0 || cert_msg_len > kTls13MaxPlaintext)
            {
                Wipe(out, off);
                return Fail(c, "client Certificate build failed");
            }
            TranscriptUpdate(&c->transcript, out + off + 5, cert_msg_len);
            const u32 cert_rec =
                Tls13EncryptRecord(&c->hs_write, kContentHandshake, out + off + 5, cert_msg_len, out + off, cap - off);
            if (cert_rec == 0)
            {
                Wipe(out, off);
                return Fail(c, "client Certificate encrypt failed");
            }
            off += cert_rec;

            if (send_cert)
            {
                u8 hash_cc[kTls13HashBytes];
                u8 cv_content[kTls13CertVerifyContentBytes];
                u8 sig[512];
                u32 sig_len = 0;
                crypto::ScopeWipe wipe_cc{hash_cc, sizeof(hash_cc)};
                crypto::ScopeWipe wipe_cvc{cv_content, sizeof(cv_content)};
                crypto::ScopeWipe wipe_sig{sig, sizeof(sig)};
                TranscriptSnapshot(&c->transcript, hash_cc);
                Tls13CertVerifyContent(hash_cc, /*server=*/false, cv_content);
                if (!c->client_auth.sign_fn(c->client_auth.sig_alg, cv_content, sizeof(cv_content), sig, sizeof(sig),
                                            &sig_len, c->client_auth.sign_ctx) ||
                    sig_len == 0 || sig_len > sizeof(sig))
                {
                    Wipe(out, off);
                    return Fail(c, "client CertificateVerify sign failed");
                }
                if (cap - off <= kRecordOverhead)
                {
                    Wipe(out, off);
                    return Fail(c, "output buffer too small for client CertificateVerify");
                }
                const u32 cv_msg_len = Tls13BuildClientCertVerify(c->client_auth.sig_alg, sig, sig_len, out + off + 5,
                                                                  cap - off - kRecordOverhead);
                if (cv_msg_len == 0 || cv_msg_len > kTls13MaxPlaintext)
                {
                    Wipe(out, off);
                    return Fail(c, "client CertificateVerify build failed");
                }
                TranscriptUpdate(&c->transcript, out + off + 5, cv_msg_len);
                const u32 cv_rec = Tls13EncryptRecord(&c->hs_write, kContentHandshake, out + off + 5, cv_msg_len,
                                                      out + off, cap - off);
                if (cv_rec == 0)
                {
                    Wipe(out, off);
                    return Fail(c, "client CertificateVerify encrypt failed");
                }
                off += cv_rec;
                c->client_cert_sent = true;
            }
        }
    }

    // Client Finished: verify_data over CH..server Finished [..client Cert [..client CertVerify]].
    u8 hash_before_cfin[kTls13HashBytes];
    TranscriptSnapshot(&c->transcript, hash_before_cfin);
    u8 fin[4 + kTls13HashBytes];
    fin[0] = kHandshakeFinished;
    fin[1] = 0;
    fin[2] = 0;
    fin[3] = kTls13HashBytes;
    if (!Tls13FinishedVerifyData(c->ks.client_handshake_traffic_secret, hash_before_cfin, fin + 4))
    {
        Wipe(fin, sizeof(fin));
        Wipe(out, off);
        return Fail(c, "client Finished derivation failed");
    }

    // RFC 8446 §7.1: resumption_master_secret uses Transcript-Hash(CH..client Finished).
    TranscriptUpdate(&c->transcript, fin, sizeof(fin));
    u8 hash_cf[kTls13HashBytes];
    TranscriptSnapshot(&c->transcript, hash_cf);
    u8 res_master[kTls13HashBytes];
    const bool res_ok = Tls13DeriveSecret(c->ks.master_secret, "res master", hash_cf, res_master);
    Wipe(hash_cf, sizeof(hash_cf));
    if (!res_ok)
    {
        Wipe(fin, sizeof(fin));
        Wipe(res_master, sizeof(res_master));
        Wipe(out, off);
        return Fail(c, "resumption master secret derivation failed");
    }

    if (c->quic_mode)
    {
        if (cap - off < sizeof(fin))
        {
            Wipe(fin, sizeof(fin));
            Wipe(res_master, sizeof(res_master));
            Wipe(out, off);
            return Fail(c, "output buffer too small for QUIC client Finished");
        }
        CopyBytes13(out + off, fin, sizeof(fin));
        Wipe(fin, sizeof(fin));
        off += sizeof(fin);
    }
    else
    {
        const u32 rec = Tls13EncryptRecord(&c->hs_write, kContentHandshake, fin, sizeof(fin), out + off, cap - off);
        Wipe(fin, sizeof(fin));
        if (rec == 0)
        {
            Wipe(res_master, sizeof(res_master));
            Wipe(out, off);
            return Fail(c, "client Finished encrypt failed");
        }
        if (c->session_id_len > 0 && !c->client_ccs_sent)
            c->client_ccs_sent = true;
        off += rec;
    }

    Tls13Session& s = c->session;
    Tls13SessionWipe(&s);
    CopyBytes13(s.write_secret, c->ks.client_application_traffic_secret, kTls13HashBytes);
    CopyBytes13(s.read_secret, c->ks.server_application_traffic_secret, kTls13HashBytes);
    CopyBytes13(s.resumption_master_secret, res_master, kTls13HashBytes);
    Wipe(res_master, sizeof(res_master));
    if (!c->quic_mode)
    {
        if (!Tls13DeriveTrafficKeys(s.write_secret, &s.write) || !Tls13DeriveTrafficKeys(s.read_secret, &s.read))
            return Fail(c, "application traffic key derivation failed");
    }
    s.active = true;

    Tls13KeyScheduleWipe(&c->ks);
    Tls13TrafficKeysWipe(&c->hs_read);
    Tls13TrafficKeysWipe(&c->hs_write);
    c->state = Tls13State::Established;
    *out_len = off;
    return Tls13Result::Established;
}

// Dispatch one complete handshake message `msg[0..msg_len)` (header
// included) according to the current state.
Tls13Result HandleHandshakeMessage(Tls13Client* c, const u8* msg, u32 msg_len, u8* out, u32 cap, u32* out_len)
{
    const u8 type = msg[0];
    const u8* body = msg + 4;
    const u32 body_len = msg_len - 4;
    switch (c->state)
    {
    case Tls13State::WaitEncryptedExtensions:
        if (type != kHandshakeEncryptedExtensions)
            return Fail(c, "expected EncryptedExtensions");
        if (c->quic_mode)
        {
            Tls13QuicEncryptedExtensions qee{};
            if (!Tls13ParseQuicEncryptedExtensions(body, body_len, &qee))
            {
                if (qee.syntax_ok && !qee.has_alpn)
                    return Fail(c, "QUIC ALPN missing");
                return Fail(c, "QUIC EncryptedExtensions parse failed");
            }
            if (!qee.has_alpn || qee.alpn_len != c->quic_expected_alpn_len ||
                !CtEqual(qee.alpn, reinterpret_cast<const u8*>(c->quic_expected_alpn), qee.alpn_len))
                return Fail(c, "QUIC ALPN missing or mismatch");
            if (!qee.has_quic_tp || qee.quic_tp_len == 0u || qee.quic_tp_len > kTls13MaxQuicTpBytes)
                return Fail(c, "QUIC transport_parameters missing or oversized");
            CopyBytes13(c->quic_peer_tp, qee.quic_tp, qee.quic_tp_len);
            c->quic_peer_tp_len = qee.quic_tp_len;
            c->quic_peer_tp_received = true;
            c->quic_alpn_verified = true;
        }
        else
        {
            if (!Tls13ParseEncryptedExtensions(body, body_len, c->allowed_ee_ext))
                return Fail(c, "EncryptedExtensions parse failed");
        }
        TranscriptUpdate(&c->transcript, msg, msg_len);
        c->state = c->psk_accepted ? Tls13State::WaitFinished : Tls13State::WaitCertificate;
        return Tls13Result::NeedMore;

    case Tls13State::WaitCertificate:
    {
        if (type == kHandshakeCertificateRequest)
        {
            if (c->cert_req_seen)
                return Fail(c, "duplicate CertificateRequest");
            Tls13CertificateRequest cr{};
            if (!Tls13ParseCertificateRequest(body, body_len, &cr))
                return Fail(c, "CertificateRequest parse failed");
            c->cert_req_seen = true;
            c->cert_req_context_len = cr.context_len;
            if (cr.context_len > 0)
                CopyBytes13(c->cert_req_context, cr.context, cr.context_len);
            c->cert_req_sig_alg_count = cr.sig_alg_count;
            for (u32 i = 0; i < cr.sig_alg_count; ++i)
                c->cert_req_sig_algs[i] = cr.sig_algs[i];
            TranscriptUpdate(&c->transcript, msg, msg_len);
            return Tls13Result::NeedMore;
        }
        if (type != kHandshakeCertificate)
            return Fail(c, "expected Certificate");
        Tls13Certificate cert{};
        const u8* ocsp_der = nullptr;
        u32 ocsp_len = 0;
        if (!Tls13ParseCertificateWithOcsp(body, body_len, c->status_request_offered, &cert, &ocsp_der, &ocsp_len))
            return Fail(c, "Certificate parse failed");
        if (c->cert_verify == nullptr)
            return Fail(c, "no certificate verifier installed");
        const u8* const* inter = cert.inter_count > 0 ? cert.inter : nullptr;
        const u32* inter_len = cert.inter_count > 0 ? cert.inter_len : nullptr;
        if (!c->cert_verify(cert.leaf, cert.leaf_len, inter, inter_len, cert.inter_count, c->hostname,
                            c->cert_verify_ctx))
            return Fail(c, "certificate verifier rejected chain");
        c->cert_verified = true;
        if (ocsp_len > 0)
        {
            if (c->ocsp_verify == nullptr)
                return Fail(c, "stapled OCSP received without verifier");
            if (!c->ocsp_verify(ocsp_der, ocsp_len, cert.leaf, cert.leaf_len, inter, inter_len, cert.inter_count,
                                c->ocsp_verify_ctx))
                return Fail(c, "stapled OCSP verification failed");
            c->ocsp_staple_verified = true;
        }
        else if (c->ocsp_staple_required)
        {
            return Fail(c, "required OCSP staple missing");
        }
        if (!Tls13ParseLeafKey(cert.leaf, cert.leaf_len, &c->leaf))
            return Fail(c, "unsupported leaf public key");
        TranscriptUpdate(&c->transcript, msg, msg_len);
        c->state = Tls13State::WaitCertificateVerify;
        return Tls13Result::NeedMore;
    }

    case Tls13State::WaitCertificateVerify:
    {
        if (type != kHandshakeCertificateVerify)
            return Fail(c, "expected CertificateVerify");
        u16 alg = 0;
        const u8* sig = nullptr;
        u32 sig_len = 0;
        if (!Tls13ParseCertVerify(body, body_len, &alg, &sig, &sig_len))
            return Fail(c, "CertificateVerify parse failed");
        u8 hash_before[kTls13HashBytes];
        TranscriptSnapshot(&c->transcript, hash_before);
        if (!c->cert_verified || !Tls13VerifySignature(c->leaf, alg, sig, sig_len, hash_before))
            return Fail(c, "CertificateVerify signature invalid");
        TranscriptUpdate(&c->transcript, msg, msg_len);
        c->state = Tls13State::WaitFinished;
        return Tls13Result::NeedMore;
    }

    case Tls13State::WaitFinished:
    {
        if (type != kHandshakeFinished)
            return Fail(c, "expected Finished");
        if (body_len != kTls13HashBytes)
            return Fail(c, "malformed Finished");
        u8 hash_before[kTls13HashBytes];
        TranscriptSnapshot(&c->transcript, hash_before);
        return HandleServerFinished(c, msg, msg_len, hash_before, out, cap, out_len);
    }

    default:
        return Fail(c, "handshake message in wrong state");
    }
}

// Drain every complete handshake message buffered in hs_buf.
Tls13Result DrainHandshake(Tls13Client* c, u8* out, u32 cap, u32* out_len)
{
    Tls13Result result = Tls13Result::NeedMore;
    while (c->hs_len >= 4)
    {
        const u32 msg_len = 4 + LoadU24(c->hs_buf + 1);
        if (msg_len > kTls13HsBufBytes)
            return Fail(c, "handshake message exceeds reassembly buffer");
        if (c->hs_len < msg_len)
            break; // partial — wait for the next record
        result = HandleHandshakeMessage(c, c->hs_buf, msg_len, out, cap, out_len);
        if (result == Tls13Result::Failed)
            return result;
        const u32 remaining = c->hs_len - msg_len;
        for (u32 i = 0; i < remaining; ++i)
            c->hs_buf[i] = c->hs_buf[msg_len + i];
        c->hs_len = remaining;
        if (result == Tls13Result::Established)
        {
            // Nothing may follow the server Finished under the handshake keys.
            if (c->hs_len != 0)
            {
                Wipe(out, *out_len);
                *out_len = 0;
                return Fail(c, "data after server Finished");
            }
            return result;
        }
    }
    return result;
}

// Extract the bitmask of EncryptedExtensions-legal extension types that our
// ClientHello (`ch_msg`, handshake header + body) actually offered, so
// WaitEncryptedExtensions can enforce RFC 8446 §4.2 ("unsolicited extension
// MUST abort") both for Tls13ClientStart and for RFC 8448 raw-CH replays.
u32 ComputeAllowedEeMask(const u8* ch_msg, u32 ch_len)
{
    // 4 (hs hdr) + 2 (version) + 32 (random) + 1 (sid_len)
    if (ch_msg == nullptr || ch_len < 4 + 2 + 32 + 1 || ch_msg[0] != kHandshakeClientHello)
        return 0;
    u32 off = 4 + 2 + 32;
    const u32 sid_len = ch_msg[off++];
    if (sid_len > ch_len - off)
        return 0;
    off += sid_len;
    if (ch_len - off < 2)
        return 0;
    const u32 cs_len = LoadU16(ch_msg + off);
    off += 2;
    if (cs_len > ch_len - off)
        return 0;
    off += cs_len;
    if (ch_len - off < 1)
        return 0;
    const u32 comp_len = ch_msg[off++];
    if (comp_len > ch_len - off)
        return 0;
    off += comp_len;
    if (ch_len - off < 2)
        return 0;
    const u32 ext_len = LoadU16(ch_msg + off);
    off += 2;
    if (ext_len > ch_len - off)
        return 0;
    const u32 ext_end = off + ext_len;
    u32 mask = 0;
    while (ext_end - off >= 4)
    {
        const u16 ty = LoadU16(ch_msg + off);
        const u32 elen = LoadU16(ch_msg + off + 2);
        off += 4;
        if (elen > ext_end - off)
            break;
        off += elen;
        if (ty == 0x0000)
            mask |= kTls13EeServerName;
        else if (ty == 0x000A)
            mask |= kTls13EeSupportedGroups;
        else if (ty == 0x001C)
            mask |= kTls13EeRecordSizeLimit;
        else if (ty == kExtEarlyData)
            mask |= kTls13EeEarlyData;
    }
    return mask;
}

bool ClientHelloOfferedStatusRequest(const u8* ch_msg, u32 ch_len)
{
    if (ch_msg == nullptr || ch_len < 4 + 2 + 32 + 1 || ch_msg[0] != kHandshakeClientHello)
        return false;
    u32 off = 4 + 2 + 32;
    const u32 sid_len = ch_msg[off++];
    if (sid_len > ch_len - off)
        return false;
    off += sid_len;
    if (ch_len - off < 2)
        return false;
    const u32 cs_len = LoadU16(ch_msg + off);
    off += 2;
    if (cs_len > ch_len - off)
        return false;
    off += cs_len;
    if (ch_len - off < 1)
        return false;
    const u32 comp_len = ch_msg[off++];
    if (comp_len > ch_len - off)
        return false;
    off += comp_len;
    if (ch_len - off < 2)
        return false;
    const u32 ext_len = LoadU16(ch_msg + off);
    off += 2;
    if (ext_len > ch_len - off)
        return false;
    const u32 ext_end = off + ext_len;
    while (ext_end - off >= 4)
    {
        const u16 ty = LoadU16(ch_msg + off);
        const u32 elen = LoadU16(ch_msg + off + 2);
        off += 4;
        if (elen > ext_end - off)
            break;
        off += elen;
        if (ty == kExtStatusRequest)
            return true;
    }
    return false;
}

} // namespace

bool Tls13ClientInitRaw(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                        u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const u8* ch_msg, u32 ch_len,
                        const char* hostname, Tls13CertVerifyFn verify, void* verify_ctx)
{
    if (c == nullptr || client_random == nullptr || x25519_private == nullptr || ch_msg == nullptr || ch_len < 4)
        return false;
    if (session_id_len > kTls13MaxSessionIdBytes || (session_id_len > 0 && session_id == nullptr))
        return false;
    c->state = Tls13State::Init;
    CopyBytes13(c->client_random, client_random, kClientRandomBytes);
    Wipe(c->server_random, sizeof(c->server_random));
    Wipe(c->session_id, sizeof(c->session_id));
    if (session_id_len > 0)
        CopyBytes13(c->session_id, session_id, session_id_len);
    c->session_id_len = session_id_len;
    CopyBytes13(c->x25519_private, x25519_private, kTls13X25519Bytes);
    Wipe(c->p256_private, sizeof(c->p256_private));
    c->p256_set = false;
    c->hrr_group = 0;
    TranscriptInit(&c->transcript);
    TranscriptUpdate(&c->transcript, ch_msg, ch_len);
    Tls13KeyScheduleWipe(&c->ks);
    Tls13TrafficKeysWipe(&c->hs_read);
    Tls13TrafficKeysWipe(&c->hs_write);
    Tls13SessionWipe(&c->session);
    c->leaf.type = LeafKeyType::None;
    c->ccs_seen = 0;
    c->allowed_ee_ext = ComputeAllowedEeMask(ch_msg, ch_len);
    c->hrr_seen = false;
    c->client_ccs_sent = false;
    c->hrr_cookie_len = 0;
    Wipe(c->hrr_cookie, sizeof(c->hrr_cookie));
    c->psk_offered = false;
    c->psk_accepted = false;
    c->psk_ticket_age_ms = 0;
    Tls13ResumptionTicketWipe(&c->psk_ticket);
    c->hs_len = 0;
    for (u32 i = 0; i < sizeof(c->hostname); ++i)
        c->hostname[i] = '\0';
    if (hostname != nullptr)
    {
        u32 i = 0;
        while (hostname[i] != '\0' && i + 1 < sizeof(c->hostname))
        {
            c->hostname[i] = hostname[i];
            ++i;
        }
    }
    c->cert_verify = verify;
    c->cert_verify_ctx = verify_ctx;
    c->cert_verified = false;
    c->status_request_offered = ClientHelloOfferedStatusRequest(ch_msg, ch_len);
    c->ocsp_staple_required = false;
    c->ocsp_staple_verified = false;
    c->ocsp_verify = nullptr;
    c->ocsp_verify_ctx = nullptr;
    c->cert_req_seen = false;
    c->cert_req_context_len = 0;
    Wipe(c->cert_req_context, sizeof(c->cert_req_context));
    c->cert_req_sig_alg_count = 0;
    for (u32 i = 0; i < kTls13MaxCertReqSigAlgs; ++i)
        c->cert_req_sig_algs[i] = 0;
    c->client_auth = Tls13ClientAuthConfig{};
    c->client_cert_sent = false;
    c->quic_mode = false;
    c->quic_alpn_verified = false;
    c->quic_peer_tp_received = false;
    c->quic_expected_alpn_len = 0;
    Wipe(c->quic_expected_alpn, sizeof(c->quic_expected_alpn));
    c->quic_local_tp_len = 0;
    Wipe(c->quic_local_tp, sizeof(c->quic_local_tp));
    c->quic_peer_tp_len = 0;
    Wipe(c->quic_peer_tp, sizeof(c->quic_peer_tp));
    c->err = nullptr;
    c->state = Tls13State::WaitServerHello;
    return true;
}

void Tls13ClientSetOcspVerifier(Tls13Client* c, Tls13OcspVerifyFn fn, void* ctx, bool require_staple)
{
    if (c == nullptr)
        return;
    c->ocsp_verify = fn;
    c->ocsp_verify_ctx = ctx;
    c->ocsp_staple_required = require_staple;
}

void Tls13ClientSetClientAuth(Tls13Client* c, const Tls13ClientAuthConfig* cfg)
{
    if (c == nullptr)
        return;
    if (cfg == nullptr)
        c->client_auth = Tls13ClientAuthConfig{};
    else
        c->client_auth = *cfg;
}

u32 Tls13ClientStartWithPsk(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                            u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                            const Tls13ResumptionTicket* ticket, u32 ticket_age_ms, Tls13CertVerifyFn verify,
                            void* verify_ctx, u8* ch_msg, u32 cap)
{
    return Tls13ClientStartWithOptions(c, client_random, session_id, session_id_len, x25519_private, hostname, ticket,
                                       ticket_age_ms, false, verify, verify_ctx, ch_msg, cap);
}

u32 Tls13ClientStartWithOptions(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                                u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                                const Tls13ResumptionTicket* ticket, u32 ticket_age_ms, bool offer_status_request,
                                Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg, u32 cap)
{
    if (c == nullptr || x25519_private == nullptr || ch_msg == nullptr)
        return 0;
    u8 pub[kTls13X25519Bytes];
    crypto::X25519Base(pub, x25519_private);
    const u32 n = Tls13BuildClientHelloOpts(client_random, session_id, session_id_len, pub, hostname, nullptr, 0,
                                            ticket, ticket_age_ms, nullptr, offer_status_request, ch_msg, cap);
    Wipe(pub, sizeof(pub));
    if (n == 0)
        return 0;
    if (!Tls13ClientInitRaw(c, client_random, session_id, session_id_len, x25519_private, ch_msg, n, hostname, verify,
                            verify_ctx))
        return 0;
    if (ticket != nullptr && ticket->valid)
    {
        c->psk_offered = true;
        c->psk_ticket = *ticket;
        c->psk_ticket_age_ms = ticket_age_ms;
    }
    return n;
}

u32 Tls13ClientStart(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                     u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                     Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg, u32 cap)
{
    return Tls13ClientStartWithPsk(c, client_random, session_id, session_id_len, x25519_private, hostname, nullptr, 0,
                                   verify, verify_ctx, ch_msg, cap);
}

Tls13Result Tls13ClientFeedRecord(Tls13Client* c, const u8* rec, u32 rec_len, u8* out, u32 cap, u32* out_len)
{
    if (c == nullptr)
        return Tls13Result::Failed;
    if (rec == nullptr || out == nullptr || out_len == nullptr)
        return Fail(c, "bad argument");
    *out_len = 0;
    if (c->quic_mode)
        return Fail(c, "record API called on QUIC TLS client");
    if (c->state == Tls13State::Failed || c->state == Tls13State::Established || c->state == Tls13State::Init)
        return Tls13Result::Failed;

    RecordView rv{};
    if (!TlsPeekRecord(rec, rec_len, &rv) || 5u + rv.length != rec_len)
        return Fail(c, "malformed server record");
    // RFC 8446 §5.1: TLSPlaintext.length <= 2^14; TLSCiphertext.length <= 2^14 + 256.
    const u32 max_rec_len = (rv.type == kContentApplicationData) ? kTls13MaxCiphertext : kTls13MaxPlaintext;
    if (rv.length > max_rec_len)
        return Fail(c, "server record exceeds RFC 8446 length limit");

    switch (rv.type)
    {
    case kContentChangeCipherSpec:
        // RFC 8446 App. D.4: a compat-mode server may send dummy CCS records
        // after ServerHello or HelloRetryRequest; ignore a bounded number,
        // reject anything else.
        if ((c->state == Tls13State::WaitServerHello && !c->hrr_seen) || rv.length != 1 || rv.payload[0] != 0x01 ||
            ++c->ccs_seen > 2)
            return Fail(c, "unexpected ChangeCipherSpec");
        return Tls13Result::NeedMore;

    case kContentAlert:
        return Fail(c, "server alert during handshake");

    case kContentHandshake:
        if (c->state != Tls13State::WaitServerHello)
            return Fail(c, "plaintext handshake record after ServerHello");
        return HandleServerHello(c, rv, out, cap, out_len);

    case kContentApplicationData:
    {
        if (c->state == Tls13State::WaitServerHello)
            return Fail(c, "encrypted record before ServerHello");
        // Decrypt straight into the tail of the reassembly buffer.
        const u32 ct_len = rv.length >= kTls13TagBytes ? rv.length - kTls13TagBytes : 0;
        if (ct_len > kTls13HsBufBytes - c->hs_len)
            return Fail(c, "handshake flight exceeds reassembly buffer");
        u32 plen = 0;
        u8 ctype = 0;
        if (!Tls13DecryptRecord(&c->hs_read, rec, rec_len, c->hs_buf + c->hs_len, kTls13HsBufBytes - c->hs_len, &plen,
                                &ctype))
            return Fail(c, "handshake record decrypt failed (bad_record_mac)");
        if (ctype == kContentAlert)
            return Fail(c, "server alert during handshake");
        if (ctype != kContentHandshake || plen == 0)
            return Fail(c, "unexpected inner content type during handshake");
        c->hs_len += plen;
        return DrainHandshake(c, out, cap, out_len);
    }

    default:
        return Fail(c, "unexpected record type");
    }
}

u32 Tls13ClientStartQuic(Tls13Client* c, const u8 client_random[kClientRandomBytes],
                         const u8 x25519_private[kTls13X25519Bytes], const char* hostname, const char* alpn_proto,
                         const u8* quic_tp, u16 quic_tp_len, Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg,
                         u32 cap)
{
    if (c == nullptr || client_random == nullptr || x25519_private == nullptr || hostname == nullptr ||
        alpn_proto == nullptr || quic_tp == nullptr || quic_tp_len == 0u || quic_tp_len > kTls13MaxQuicTpBytes ||
        verify == nullptr || ch_msg == nullptr)
        return 0;

    u32 host_len = 0;
    while (hostname[host_len] != '\0')
    {
        if (++host_len >= sizeof(c->hostname))
            return 0; // never silently truncate a certificate hostname
    }
    if (host_len == 0u)
        return 0;

    u32 alpn_len = 0;
    while (alpn_proto[alpn_len] != '\0')
    {
        if (++alpn_len > kTls13MaxAlpnBytes)
            return 0;
    }
    if (alpn_len == 0u)
        return 0;

    u8 pub[kTls13X25519Bytes];
    crypto::X25519Base(pub, x25519_private);
    const u32 n = Tls13BuildQuicClientHello(client_random, pub, hostname, alpn_proto, quic_tp, quic_tp_len, nullptr, 0,
                                            ch_msg, cap);
    Wipe(pub, sizeof(pub));
    if (n == 0)
        return 0;
    if (!Tls13ClientInitRaw(c, client_random, nullptr, 0, x25519_private, ch_msg, n, hostname, verify, verify_ctx))
        return 0;

    c->quic_mode = true;
    c->quic_alpn_verified = false;
    c->quic_peer_tp_received = false;
    c->quic_expected_alpn_len = static_cast<u8>(alpn_len);
    for (u32 i = 0; i < alpn_len; ++i)
        c->quic_expected_alpn[i] = alpn_proto[i];
    c->quic_expected_alpn[alpn_len] = '\0';
    CopyBytes13(c->quic_local_tp, quic_tp, quic_tp_len);
    c->quic_local_tp_len = quic_tp_len;
    return n;
}

Tls13Result Tls13ClientFeedQuicCrypto(Tls13Client* c, Tls13QuicLevel level, const u8* data, u32 len, u8* out, u32 cap,
                                      u32* out_len)
{
    if (c == nullptr)
        return Tls13Result::Failed;
    if (data == nullptr || len == 0u || out == nullptr || out_len == nullptr)
        return Fail(c, "bad QUIC CRYPTO argument");
    *out_len = 0;
    if (!c->quic_mode)
        return Fail(c, "QUIC CRYPTO API called on record TLS client");
    if (c->state == Tls13State::Failed || c->state == Tls13State::Init)
        return Tls13Result::Failed;

    if (level == Tls13QuicLevel::Application)
    {
        if (c->state != Tls13State::Established)
            return Fail(c, "Application CRYPTO received before handshake established");
        if (len > kTls13HsBufBytes - c->hs_len)
            return Fail(c, "Application CRYPTO exceeds reassembly buffer");
        CopyBytes13(c->hs_buf + c->hs_len, data, len);
        c->hs_len += len;
        u32 pos = 0;
        while (c->hs_len - pos >= 4u)
        {
            const u8 msg_type = c->hs_buf[pos];
            // RFC 9001 §4.4 / §6: KeyUpdate and post-handshake CertificateRequest are forbidden in QUIC.
            if (msg_type == kHandshakeKeyUpdate)
                return Fail(c, "QUIC forbids TLS KeyUpdate post-handshake message");
            if (msg_type == kHandshakeCertificateRequest)
                return Fail(c, "QUIC forbids post-handshake CertificateRequest");
            if (msg_type != kHandshakeNewSessionTicket)
                return Fail(c, "unexpected post-handshake TLS message in QUIC Application CRYPTO");
            const u32 body_len = LoadU24(c->hs_buf + pos + 1u);
            if (body_len > kTls13HsBufBytes - 4u)
                return Fail(c, "post-handshake TLS message exceeds reassembly buffer");
            const u32 msg_len = 4u + body_len;
            if (c->hs_len - pos < msg_len)
                break;
            // RFC 8446 §4.6.1 & RFC 9001 §4.6.1: validate NewSessionTicket wire structure and
            // require early_data.max_early_data_size == 0xffffffff whenever early_data is present.
            Tls13NewSessionTicket nst{};
            if (!Tls13ParseNewSessionTicket(c->hs_buf + pos + 4u, body_len, &nst))
                return Fail(c, "malformed QUIC post-handshake NewSessionTicket");
            if (nst.has_early_data && nst.max_early_data != 0xFFFFFFFFu)
                return Fail(c, "QUIC NewSessionTicket early_data max_early_data_size != 0xffffffff");
            pos += msg_len;
        }
        if (pos > 0u)
        {
            const u32 rem = c->hs_len - pos;
            for (u32 i = 0; i < rem; ++i)
                c->hs_buf[i] = c->hs_buf[pos + i];
            c->hs_len = rem;
        }
        return Tls13Result::Established;
    }

    if (c->state == Tls13State::Established)
        return Fail(c, "unexpected Initial/Handshake CRYPTO after handshake established");

    if (level == Tls13QuicLevel::Initial)
    {
        if (c->state != Tls13State::WaitServerHello)
            return Fail(c, "Initial CRYPTO received after ServerHello");
        if (len > kTls13HsBufBytes - c->hs_len)
            return Fail(c, "Initial CRYPTO exceeds reassembly buffer");
        CopyBytes13(c->hs_buf + c->hs_len, data, len);
        c->hs_len += len;
        if (c->hs_len < 4u)
            return Tls13Result::NeedMore;
        const u32 msg_len = 4u + LoadU24(c->hs_buf + 1u);
        if (msg_len > kTls13HsBufBytes)
            return Fail(c, "Initial handshake message exceeds reassembly buffer");
        if (c->hs_len < msg_len)
            return Tls13Result::NeedMore;
        // RFC 9001 §4.1.3: nothing may follow ServerHello at Initial encryption level.
        if (c->hs_len != msg_len)
            return Fail(c, "trailing CRYPTO bytes after ServerHello at Initial level");
        const Tls13Result res = HandleServerHelloMsg(c, c->hs_buf, msg_len, out, cap, out_len);
        c->hs_len = 0u;
        return res;
    }

    // level == Tls13QuicLevel::Handshake
    if (c->state == Tls13State::WaitServerHello)
        return Fail(c, "Handshake CRYPTO received before ServerHello");
    if (len > kTls13HsBufBytes - c->hs_len)
        return Fail(c, "Handshake CRYPTO exceeds reassembly buffer");
    CopyBytes13(c->hs_buf + c->hs_len, data, len);
    c->hs_len += len;
    return DrainHandshake(c, out, cap, out_len);
}

bool Tls13ClientGetQuicHandshakeSecrets(const Tls13Client* c, u8 client_hs[kTls13HashBytes],
                                        u8 server_hs[kTls13HashBytes])
{
    if (c == nullptr || client_hs == nullptr || server_hs == nullptr || !c->quic_mode)
        return false;
    if (c->state != Tls13State::WaitEncryptedExtensions && c->state != Tls13State::WaitCertificate &&
        c->state != Tls13State::WaitCertificateVerify && c->state != Tls13State::WaitFinished)
        return false;
    CopyBytes13(client_hs, c->ks.client_handshake_traffic_secret, kTls13HashBytes);
    CopyBytes13(server_hs, c->ks.server_handshake_traffic_secret, kTls13HashBytes);
    return true;
}

bool Tls13ClientSetP256Key(Tls13Client* c, const u8 p256_private[kP256ScalarBytes])
{
    if (c == nullptr || p256_private == nullptr || !crypto::P256PrivateIsValid(p256_private))
        return false;
    CopyBytes13(c->p256_private, p256_private, kP256ScalarBytes);
    c->p256_set = true;
    return true;
}

void Tls13ClientWipe(Tls13Client* c)
{
    if (c == nullptr)
        return;
    Tls13KeyScheduleWipe(&c->ks);
    Tls13TrafficKeysWipe(&c->hs_read);
    Tls13TrafficKeysWipe(&c->hs_write);
    Tls13SessionWipe(&c->session);
    Wipe(c->x25519_private, sizeof(c->x25519_private));
    Wipe(c->p256_private, sizeof(c->p256_private));
    c->p256_set = false;
    Tls13ResumptionTicketWipe(&c->psk_ticket);
    Wipe(c->hrr_cookie, sizeof(c->hrr_cookie));
    c->hrr_cookie_len = 0;
    Wipe(c->hs_buf, sizeof(c->hs_buf));
    c->hs_len = 0;
    Wipe(&c->leaf, sizeof(c->leaf));
    Wipe(c->cert_req_context, sizeof(c->cert_req_context));
    c->cert_req_context_len = 0;
    c->cert_req_sig_alg_count = 0;
    c->client_auth = Tls13ClientAuthConfig{};
    c->quic_mode = false;
    c->quic_alpn_verified = false;
    c->quic_peer_tp_received = false;
    c->quic_expected_alpn_len = 0;
    Wipe(c->quic_expected_alpn, sizeof(c->quic_expected_alpn));
    c->quic_local_tp_len = 0;
    Wipe(c->quic_local_tp, sizeof(c->quic_local_tp));
    c->quic_peer_tp_len = 0;
    Wipe(c->quic_peer_tp, sizeof(c->quic_peer_tp));
}

bool Tls13SessionRotateRead(Tls13Session* s)
{
    if (s == nullptr || !s->active)
        return false;
    return Tls13NextTrafficSecret(s->read_secret) && Tls13DeriveTrafficKeys(s->read_secret, &s->read);
}

bool Tls13SessionRotateWrite(Tls13Session* s)
{
    if (s == nullptr || !s->active)
        return false;
    return Tls13NextTrafficSecret(s->write_secret) && Tls13DeriveTrafficKeys(s->write_secret, &s->write);
}

// ---------------------------------------------------------------------------
// Boot self-test (fast + deterministic: no X25519, no RSA/ECDSA, no sockets)
// ---------------------------------------------------------------------------

namespace
{

// RFC 8448 §3 "Simple 1-RTT Handshake" known answers.
// clang-format off
constexpr u8 kKatSharedSecret[32] = {
    0x8b, 0xd4, 0x05, 0x4f, 0xb5, 0x5b, 0x9d, 0x63, 0xfd, 0xfb, 0xac, 0xf9,
    0xf0, 0x4b, 0x9f, 0x0d, 0x35, 0xe6, 0xd6, 0x3f, 0x53, 0x75, 0x63, 0xef,
    0xd4, 0x62, 0x72, 0x90, 0x0f, 0x89, 0x49, 0x2d};
constexpr u8 kKatHelloHash[32] = {
    0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7,
    0x42, 0x8c, 0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f,
    0x02, 0xed, 0x06, 0x3c, 0xf0, 0xe1, 0xca, 0xd8};
constexpr u8 kKatEarlySecret[32] = {
    0x33, 0xad, 0x0a, 0x1c, 0x60, 0x7e, 0xc0, 0x3b, 0x09, 0xe6, 0xcd, 0x98,
    0x93, 0x68, 0x0c, 0xe2, 0x10, 0xad, 0xf3, 0x00, 0xaa, 0x1f, 0x26, 0x60,
    0xe1, 0xb2, 0x2e, 0x10, 0xf1, 0x70, 0xf9, 0x2a};
constexpr u8 kKatHandshakeSecret[32] = {
    0x1d, 0xc8, 0x26, 0xe9, 0x36, 0x06, 0xaa, 0x6f, 0xdc, 0x0a, 0xad, 0xc1,
    0x2f, 0x74, 0x1b, 0x01, 0x04, 0x6a, 0xa6, 0xb9, 0x9f, 0x69, 0x1e, 0xd2,
    0x21, 0xa9, 0xf0, 0xca, 0x04, 0x3f, 0xbe, 0xac};
constexpr u8 kKatClientHsTraffic[32] = {
    0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3, 0xab,
    0xf4, 0x5e, 0x2d, 0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5, 0x2e, 0x96,
    0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21};
constexpr u8 kKatServerHsTraffic[32] = {
    0xb6, 0x7b, 0x7d, 0x69, 0x0c, 0xc1, 0x6c, 0x4e, 0x75, 0xe5, 0x42, 0x13,
    0xcb, 0x2d, 0x37, 0xb4, 0xe9, 0xc9, 0x12, 0xbc, 0xde, 0xd9, 0x10, 0x5d,
    0x42, 0xbe, 0xfd, 0x59, 0xd3, 0x91, 0xad, 0x38};
constexpr u8 kKatServerHsKey[16] = {
    0x3f, 0xce, 0x51, 0x60, 0x09, 0xc2, 0x17, 0x27, 0xd0, 0xf2, 0xe4, 0xe8,
    0x6e, 0xe4, 0x03, 0xbc};
constexpr u8 kKatServerHsIv[12] = {
    0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x30};
constexpr u8 kKatMasterSecret[32] = {
    0x18, 0xdf, 0x06, 0x84, 0x3d, 0x13, 0xa0, 0x8b, 0xf2, 0xa4, 0x49, 0x84,
    0x4c, 0x5f, 0x8a, 0x47, 0x80, 0x01, 0xbc, 0x4d, 0x4c, 0x62, 0x79, 0x84,
    0xd5, 0xa4, 0x1d, 0xa8, 0xd0, 0x40, 0x29, 0x19};
constexpr u8 kKatFinishedHash[32] = {
    0x96, 0x08, 0x10, 0x2a, 0x0f, 0x1c, 0xcc, 0x6d, 0xb6, 0x25, 0x0b, 0x7b,
    0x7e, 0x41, 0x7b, 0x1a, 0x00, 0x0e, 0xaa, 0xda, 0x3d, 0xaa, 0xe4, 0x77,
    0x7a, 0x76, 0x86, 0xc9, 0xff, 0x83, 0xdf, 0x13};
constexpr u8 kKatClientApTraffic[32] = {
    0x9e, 0x40, 0x64, 0x6c, 0xe7, 0x9a, 0x7f, 0x9d, 0xc0, 0x5a, 0xf8, 0x88,
    0x9b, 0xce, 0x65, 0x52, 0x87, 0x5a, 0xfa, 0x0b, 0x06, 0xdf, 0x00, 0x87,
    0xf7, 0x92, 0xeb, 0xb7, 0xc1, 0x75, 0x04, 0xa5};
constexpr u8 kKatServerApTraffic[32] = {
    0xa1, 0x1a, 0xf9, 0xf0, 0x55, 0x31, 0xf8, 0x56, 0xad, 0x47, 0x11, 0x6b,
    0x45, 0xa9, 0x50, 0x32, 0x82, 0x04, 0xb4, 0xf4, 0x4b, 0xfb, 0x6b, 0x3a,
    0x4b, 0x4f, 0x1f, 0x3f, 0xcb, 0x63, 0x16, 0x43};
constexpr u8 kKatServerApKey[16] = {
    0x9f, 0x02, 0x28, 0x3b, 0x6c, 0x9c, 0x07, 0xef, 0xc2, 0x6b, 0xb9, 0xf2,
    0xac, 0x92, 0xe3, 0x56};
constexpr u8 kKatServerApIv[12] = {
    0xcf, 0x78, 0x2b, 0x88, 0xdd, 0x83, 0x54, 0x9a, 0xad, 0xf1, 0xe9, 0x84};
constexpr u8 kKatClientApKey[16] = {
    0x17, 0x42, 0x2d, 0xda, 0x59, 0x6e, 0xd5, 0xd9, 0xac, 0xd8, 0x90, 0xe3,
    0xc6, 0x3f, 0x50, 0x51};
constexpr u8 kKatClientApIv[12] = {
    0x5b, 0x78, 0x92, 0x3d, 0xee, 0x08, 0x57, 0x90, 0x33, 0xe5, 0x23, 0xd9};
constexpr u8 kKatServerFinishedKey[32] = {
    0x00, 0x8d, 0x3b, 0x66, 0xf8, 0x16, 0xea, 0x55, 0x9f, 0x96, 0xb5, 0x37,
    0xe8, 0x85, 0xc3, 0x1f, 0xc0, 0x68, 0xbf, 0x49, 0x2c, 0x65, 0x2f, 0x01,
    0xf2, 0x88, 0xa1, 0xd8, 0xcd, 0xc1, 0x9f, 0xc8};
constexpr u8 kKatAppPayload[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
    0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31};
constexpr u8 kKatClientAppRecord[] = {
    0x17, 0x03, 0x03, 0x00, 0x43, 0xa2, 0x3f, 0x70, 0x54, 0xb6, 0x2c, 0x94,
    0xd0, 0xaf, 0xfa, 0xfe, 0x82, 0x28, 0xba, 0x55, 0xcb, 0xef, 0xac, 0xea,
    0x42, 0xf9, 0x14, 0xaa, 0x66, 0xbc, 0xab, 0x3f, 0x2b, 0x98, 0x19, 0xa8,
    0xa5, 0xb4, 0x6b, 0x39, 0x5b, 0xd5, 0x4a, 0x9a, 0x20, 0x44, 0x1e, 0x2b,
    0x62, 0x97, 0x4e, 0x1f, 0x5a, 0x62, 0x92, 0xa2, 0x97, 0x70, 0x14, 0xbd,
    0x1e, 0x3d, 0xea, 0xe6, 0x3a, 0xee, 0xbb, 0x21, 0x69, 0x49, 0x15, 0xe4};
constexpr u8 kKatServerAppRecord[] = {
    0x17, 0x03, 0x03, 0x00, 0x43, 0x2e, 0x93, 0x7e, 0x11, 0xef, 0x4a, 0xc7,
    0x40, 0xe5, 0x38, 0xad, 0x36, 0x00, 0x5f, 0xc4, 0xa4, 0x69, 0x32, 0xfc,
    0x32, 0x25, 0xd0, 0x5f, 0x82, 0xaa, 0x1b, 0x36, 0xe3, 0x0e, 0xfa, 0xf9,
    0x7d, 0x90, 0xe6, 0xdf, 0xfc, 0x60, 0x2d, 0xcb, 0x50, 0x1a, 0x59, 0xa8,
    0xfc, 0xc4, 0x9c, 0x4b, 0xf2, 0xe5, 0xf0, 0xa2, 0x1c, 0x00, 0x47, 0xc2,
    0xab, 0xf3, 0x32, 0x54, 0x0d, 0xd0, 0x32, 0xe1, 0x67, 0xc2, 0x95, 0x5d};
// clang-format on

void Tls13SelfTestFail(const char* label)
{
    arch::SerialWrite("[net/tls-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x7130u);
}

} // namespace

void Tls13SelfTest()
{
    // 1. Key schedule against RFC 8448 §3.
    {
        u8 early[kTls13HashBytes];
        Tls13DeriveEarlySecret(early);
        if (!CtEqual(early, kKatEarlySecret, sizeof(early)))
        {
            Tls13SelfTestFail("early-secret");
            return;
        }
        Tls13KeySchedule ks{};
        if (!Tls13DeriveHandshakeSecrets(&ks, kKatSharedSecret, kKatHelloHash))
        {
            Tls13SelfTestFail("handshake-secrets");
            return;
        }
        if (!CtEqual(ks.handshake_secret, kKatHandshakeSecret, kTls13HashBytes))
        {
            Tls13SelfTestFail("handshake-secret");
            return;
        }
        if (!CtEqual(ks.client_handshake_traffic_secret, kKatClientHsTraffic, kTls13HashBytes) ||
            !CtEqual(ks.server_handshake_traffic_secret, kKatServerHsTraffic, kTls13HashBytes))
        {
            Tls13SelfTestFail("handshake-traffic-secrets");
            return;
        }
        if (!CtEqual(ks.master_secret, kKatMasterSecret, kTls13HashBytes))
        {
            Tls13SelfTestFail("master-secret");
            return;
        }
        Tls13TrafficKeys shk{};
        if (!Tls13DeriveTrafficKeys(ks.server_handshake_traffic_secret, &shk) ||
            !CtEqual(shk.key, kKatServerHsKey, kTls13KeyBytes) || !CtEqual(shk.iv, kKatServerHsIv, kTls13IvBytes))
        {
            Tls13SelfTestFail("handshake-traffic-key-iv");
            return;
        }
        u8 fkey[kTls13HashBytes];
        if (!Tls13DeriveFinishedKey(ks.server_handshake_traffic_secret, fkey) ||
            !CtEqual(fkey, kKatServerFinishedKey, kTls13HashBytes))
        {
            Tls13SelfTestFail("finished-key");
            return;
        }
        if (!Tls13DeriveApplicationSecrets(&ks, kKatFinishedHash) ||
            !CtEqual(ks.client_application_traffic_secret, kKatClientApTraffic, kTls13HashBytes) ||
            !CtEqual(ks.server_application_traffic_secret, kKatServerApTraffic, kTls13HashBytes))
        {
            Tls13SelfTestFail("application-traffic-secrets");
            return;
        }
        Tls13KeyScheduleWipe(&ks);
        Tls13TrafficKeysWipe(&shk);
        Wipe(fkey, sizeof(fkey));

        // RFC 8446 §7.4.2: all-zero shared secret must be rejected.
        const u8 zero_shared[kTls13X25519Bytes] = {0};
        Tls13KeySchedule zks{};
        if (Tls13DeriveHandshakeSecrets(&zks, zero_shared, kKatHelloHash))
        {
            Tls13SelfTestFail("zero-shared-secret-accepted");
            return;
        }
    }

    // 2. Record layer: RFC 8448 application-data records (both directions).
    {
        Tls13TrafficKeys cw{};
        for (u32 i = 0; i < kTls13KeyBytes; ++i)
            cw.key[i] = kKatClientApKey[i];
        for (u32 i = 0; i < kTls13IvBytes; ++i)
            cw.iv[i] = kKatClientApIv[i];
        u8 rec[128];
        const u32 n =
            Tls13EncryptRecord(&cw, kContentApplicationData, kKatAppPayload, sizeof(kKatAppPayload), rec, sizeof(rec));
        if (n != sizeof(kKatClientAppRecord) || !CtEqual(rec, kKatClientAppRecord, n) || cw.seq != 1)
        {
            Tls13SelfTestFail("aead-encrypt-kat");
            return;
        }

        // The RFC's server application_data record is the server's SECOND
        // record under these keys (NewSessionTicket was seq 0), so seq = 1.
        // The RFC's server application_data record is the server's SECOND
        // record under these keys (NewSessionTicket was seq 0), so seq = 1.
        Tls13TrafficKeys sr{};
        for (u32 i = 0; i < kTls13KeyBytes; ++i)
            sr.key[i] = kKatServerApKey[i];
        for (u32 i = 0; i < kTls13IvBytes; ++i)
            sr.iv[i] = kKatServerApIv[i];
        sr.seq = 1;
        u8 pt[128];
        u32 pt_len = 0;
        u8 ctype = 0;
        // Tampered tag: reject, and the sequence number must not advance.
        u8 bad[sizeof(kKatServerAppRecord)];
        for (u32 i = 0; i < sizeof(bad); ++i)
            bad[i] = kKatServerAppRecord[i];
        bad[sizeof(bad) - 1] = static_cast<u8>(bad[sizeof(bad) - 1] ^ 0x01);
        if (Tls13DecryptRecord(&sr, bad, sizeof(bad), pt, sizeof(pt), &pt_len, &ctype) || sr.seq != 1)
        {
            Tls13SelfTestFail("aead-tamper-accepted");
            return;
        }
        // Wrong sequence number: reject.
        sr.seq = 0;
        if (Tls13DecryptRecord(&sr, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt), &pt_len, &ctype))
        {
            Tls13SelfTestFail("aead-wrong-seq-accepted");
            return;
        }
        sr.seq = 1;
        if (!Tls13DecryptRecord(&sr, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt), &pt_len,
                                &ctype) ||
            ctype != kContentApplicationData || pt_len != sizeof(kKatAppPayload) ||
            !CtEqual(pt, kKatAppPayload, pt_len) || sr.seq != 2)
        {
            Tls13SelfTestFail("aead-decrypt-kat");
            return;
        }
        // Sequence exhaustion fails closed in both directions.
        cw.seq = kSeqExhausted;
        sr.seq = kSeqExhausted;
        if (Tls13EncryptRecord(&cw, kContentApplicationData, kKatAppPayload, 4, rec, sizeof(rec)) != 0 ||
            Tls13DecryptRecord(&sr, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt), &pt_len, &ctype))
        {
            Tls13SelfTestFail("seq-exhaustion");
            return;
        }
        Tls13TrafficKeysWipe(&cw);
        Tls13TrafficKeysWipe(&sr);
    }

    // 3. Downgrade sentinels (RFC 8446 §4.1.3).
    {
        u8 r[kServerRandomBytes] = {0};
        if (Tls13HasDowngradeSentinel(r))
        {
            Tls13SelfTestFail("downgrade-false-positive");
            return;
        }
        const u8 tail12[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01};
        const u8 tail11[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00};
        for (u32 i = 0; i < 8; ++i)
            r[24 + i] = tail12[i];
        const bool d12 = Tls13HasDowngradeSentinel(r);
        for (u32 i = 0; i < 8; ++i)
            r[24 + i] = tail11[i];
        const bool d11 = Tls13HasDowngradeSentinel(r);
        r[31] = 0x02;
        if (!d12 || !d11 || Tls13HasDowngradeSentinel(r))
        {
            Tls13SelfTestFail("downgrade-sentinel");
            return;
        }
    }

    // 4. Handshake state machine: hostile first records fail closed.
    {
        auto* c = static_cast<Tls13Client*>(mm::KMalloc(sizeof(Tls13Client)));
        if (c == nullptr)
        {
            Tls13SelfTestFail("alloc");
            return;
        }
        const u8 rnd[kClientRandomBytes] = {1};
        const u8 priv[kTls13X25519Bytes] = {2};
        const u8 fake_ch[8] = {kHandshakeClientHello, 0, 0, 4, 3, 3, 0, 0};
        u8 out[64];
        u32 out_len = 0;
        bool ok = true;

        // Alert before ServerHello.
        ok = ok && Tls13ClientInitRaw(c, rnd, nullptr, 0, priv, fake_ch, sizeof(fake_ch), "", nullptr, nullptr);
        ok = ok && c->state == Tls13State::WaitServerHello;
        const u8 alert[7] = {kContentAlert, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28};
        ok = ok && Tls13ClientFeedRecord(c, alert, sizeof(alert), out, sizeof(out), &out_len) == Tls13Result::Failed &&
             c->state == Tls13State::Failed;

        // Encrypted record before ServerHello.
        ok = ok && Tls13ClientInitRaw(c, rnd, nullptr, 0, priv, fake_ch, sizeof(fake_ch), "", nullptr, nullptr);
        u8 appdata[5 + 17] = {kContentApplicationData, 0x03, 0x03, 0x00, 0x11};
        ok =
            ok && Tls13ClientFeedRecord(c, appdata, sizeof(appdata), out, sizeof(out), &out_len) == Tls13Result::Failed;

        // HelloRetryRequest: small output buffer fails closed, unsupported group
        // fails closed, and empty/no-op HRR fails closed.
        static constexpr u8 kHrr[] = {kHandshakeServerHello,
                                      0x00,
                                      0x00,
                                      0x34,
                                      0x03,
                                      0x03,
                                      0xCF,
                                      0x21,
                                      0xAD,
                                      0x74,
                                      0xE5,
                                      0x9A,
                                      0x61,
                                      0x11,
                                      0xBE,
                                      0x1D,
                                      0x8C,
                                      0x02,
                                      0x1E,
                                      0x65,
                                      0xB8,
                                      0x91,
                                      0xC2,
                                      0xA2,
                                      0x11,
                                      0x16,
                                      0x7A,
                                      0xBB,
                                      0x8C,
                                      0x5E,
                                      0x07,
                                      0x9E,
                                      0x09,
                                      0xE2,
                                      0xC8,
                                      0xA8,
                                      0x33,
                                      0x9C,
                                      0x00,
                                      0x13,
                                      0x01,
                                      0x00,
                                      0x00,
                                      0x0C,
                                      0x00,
                                      0x2B,
                                      0x00,
                                      0x02,
                                      0x03,
                                      0x04,
                                      0x00,
                                      0x33,
                                      0x00,
                                      0x02,
                                      0x00,
                                      0x1D};
        u8 hrr_rec[5 + sizeof(kHrr)] = {kContentHandshake, 0x03, 0x03, 0x00, static_cast<u8>(sizeof(kHrr))};
        for (u32 i = 0; i < sizeof(kHrr); ++i)
            hrr_rec[5 + i] = kHrr[i];
        ok = ok && Tls13ClientInitRaw(c, rnd, nullptr, 0, priv, fake_ch, sizeof(fake_ch), "", nullptr, nullptr);
        ok = ok &&
             Tls13ClientFeedRecord(c, hrr_rec, sizeof(hrr_rec), out, sizeof(out), &out_len) == Tls13Result::Failed &&
             c->state == Tls13State::Failed;

        // Unsupported group (0x0017) in HRR fails closed even with large out buffer.
        u8 big_out[512];
        u8 hrr_bad_grp[sizeof(hrr_rec)];
        CopyBytes13(hrr_bad_grp, hrr_rec, sizeof(hrr_rec));
        hrr_bad_grp[sizeof(hrr_bad_grp) - 1] = 0x17;
        ok = ok && Tls13ClientInitRaw(c, rnd, nullptr, 0, priv, fake_ch, sizeof(fake_ch), "", nullptr, nullptr);
        ok = ok &&
             Tls13ClientFeedRecord(c, hrr_bad_grp, sizeof(hrr_bad_grp), big_out, sizeof(big_out), &out_len) ==
                 Tls13Result::Failed &&
             c->state == Tls13State::Failed;

        // Second HRR is forbidden (RFC 8446 §4.1.4).
        ok = ok && Tls13ClientInitRaw(c, rnd, nullptr, 0, priv, fake_ch, sizeof(fake_ch), "", nullptr, nullptr);
        ok = ok &&
             Tls13ClientFeedRecord(c, hrr_rec, sizeof(hrr_rec), big_out, sizeof(big_out), &out_len) ==
                 Tls13Result::NeedMore &&
             out_len > 0 && c->hrr_seen && c->state == Tls13State::WaitServerHello;
        ok = ok &&
             Tls13ClientFeedRecord(c, hrr_rec, sizeof(hrr_rec), big_out, sizeof(big_out), &out_len) ==
                 Tls13Result::Failed &&
             c->state == Tls13State::Failed;

        Tls13ClientWipe(c);
        mm::KFree(c);
        if (!ok)
        {
            Tls13SelfTestFail("state-machine");
            return;
        }
    }

    // 5. HelloRetryRequest (cookie + message_hash) + PSK Resumption loopback.
    {
        auto* c = static_cast<Tls13Client*>(mm::KMalloc(sizeof(Tls13Client)));
        if (c == nullptr)
        {
            Tls13SelfTestFail("alloc-resumption");
            return;
        }
        bool ok = true;

        // 5a. Parse NewSessionTicket + derive resumption PSK.
        u8 res_master[kTls13HashBytes];
        for (u32 i = 0; i < kTls13HashBytes; ++i)
            res_master[i] = static_cast<u8>(0x40u + i);
        static constexpr u8 kNstBody[] = {
            0x00, 0x00, 0x1C, 0x20,                         // lifetime = 7200
            0x01, 0x02, 0x03, 0x04,                         // age_add
            0x02, 0xAA, 0xBB,                               // nonce_len = 2, nonce = {0xAA, 0xBB}
            0x00, 0x06, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, // ticket_len = 6
            0x00, 0x00                                      // extensions_len = 0
        };
        Tls13ResumptionTicket ticket{};
        ok = ok && Tls13ProcessNewSessionTicket(res_master, kNstBody, sizeof(kNstBody), 10, &ticket);
        ok = ok && ticket.valid && ticket.ticket_len == 6 && ticket.ticket_age_add == 0x01020304u &&
             ticket.ticket_lifetime_sec == 7200u && ticket.received_tick == 10u;
        u8 expected_psk[kTls13HashBytes];
        static constexpr u8 kNonce[2] = {0xAA, 0xBB};
        ok = ok && Tls13DeriveResumptionPsk(res_master, kNonce, 2, expected_psk) &&
             CtEqual(ticket.psk, expected_psk, kTls13HashBytes);

        // Zero-lifetime NST parses cleanly and produces valid=false.
        u8 zero_nst[sizeof(kNstBody)];
        CopyBytes13(zero_nst, kNstBody, sizeof(kNstBody));
        zero_nst[2] = 0;
        zero_nst[3] = 0;
        Tls13ResumptionTicket zt{};
        ok = ok && Tls13ProcessNewSessionTicket(res_master, zero_nst, sizeof(zero_nst), 10, &zt) && !zt.valid;

        // 5b. Full HRR + cookie + message_hash + PSK binder recomputation + PSK resumption.
        u8 cli_rand[kClientRandomBytes];
        u8 sid[kTls13MaxSessionIdBytes];
        u8 cli_priv[kTls13X25519Bytes];
        u8 srv_priv[kTls13X25519Bytes];
        u8 srv_pub[kTls13X25519Bytes];
        u8 srv_rand[kServerRandomBytes];
        for (u32 i = 0; i < 32; ++i)
        {
            cli_rand[i] = static_cast<u8>(0x10u + i);
            sid[i] = static_cast<u8>(0x80u + i);
            cli_priv[i] = static_cast<u8>(0x21u + i);
            srv_priv[i] = static_cast<u8>(0x51u + i);
            srv_rand[i] = static_cast<u8>(0xB0u + i);
        }
        crypto::X25519Base(srv_pub, srv_priv);

        u8 ch1[1024];
        const u32 ch1_len = Tls13ClientStartWithPsk(c, cli_rand, sid, 32, cli_priv, "res.test", &ticket, 500, nullptr,
                                                    nullptr, ch1, sizeof(ch1));
        ok = ok && ch1_len > 100u && c->psk_offered;

        // Verify ClientHello1 binder on server side.
        if (ok)
        {
            constexpr u32 kBindersWire = 2u + 1u + kTls13HashBytes;
            Transcript tr_chk{};
            TranscriptInit(&tr_chk);
            TranscriptUpdate(&tr_chk, ch1, ch1_len - kBindersWire);
            u8 th_chk[kTls13HashBytes];
            TranscriptSnapshot(&tr_chk, th_chk);
            u8 exp_binder[kTls13HashBytes];
            ok = ok && Tls13ComputeResumptionBinder(ticket.psk, th_chk, exp_binder) &&
                 CtEqual(ch1 + ch1_len - kTls13HashBytes, exp_binder, kTls13HashBytes);
        }

        // Server sends HRR with cookie {0xCA, 0xFE, 0xBA, 0xBE}.
        static constexpr u8 kHrrMagic[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                             0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                             0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
        u8 hrr_msg[256];
        u32 hm = 0;
        hrr_msg[hm++] = kHandshakeServerHello;
        hrr_msg[hm++] = 0;
        hrr_msg[hm++] = 0;
        hrr_msg[hm++] = 0;
        hrr_msg[hm++] = 0x03;
        hrr_msg[hm++] = 0x03;
        CopyBytes13(hrr_msg + hm, kHrrMagic, 32);
        hm += 32;
        hrr_msg[hm++] = 32;
        CopyBytes13(hrr_msg + hm, sid, 32);
        hm += 32;
        hrr_msg[hm++] = 0x13;
        hrr_msg[hm++] = 0x01;
        hrr_msg[hm++] = 0x00;
        // Extensions: supported_versions (6) + cookie (10) = 16
        hrr_msg[hm++] = 0x00;
        hrr_msg[hm++] = 16;
        hrr_msg[hm++] = 0x00;
        hrr_msg[hm++] = 0x2B;
        hrr_msg[hm++] = 0x00;
        hrr_msg[hm++] = 0x02;
        hrr_msg[hm++] = 0x03;
        hrr_msg[hm++] = 0x04;
        hrr_msg[hm++] = 0x00;
        hrr_msg[hm++] = 0x2C;
        hrr_msg[hm++] = 0x00;
        hrr_msg[hm++] = 0x06;
        hrr_msg[hm++] = 0x00;
        hrr_msg[hm++] = 0x04;
        hrr_msg[hm++] = 0xCA;
        hrr_msg[hm++] = 0xFE;
        hrr_msg[hm++] = 0xBA;
        hrr_msg[hm++] = 0xBE;
        hrr_msg[3] = static_cast<u8>(hm - 4);

        u8 hrr_wire[256];
        const u32 hrr_wire_len = TlsWrapRecord(kContentHandshake, hrr_msg, hm, hrr_wire, sizeof(hrr_wire));
        u8 ch2_flight[1024];
        u32 ch2_flight_len = 0;
        ok = ok && hrr_wire_len > 0 &&
             Tls13ClientFeedRecord(c, hrr_wire, hrr_wire_len, ch2_flight, sizeof(ch2_flight), &ch2_flight_len) ==
                 Tls13Result::NeedMore &&
             c->hrr_seen && c->client_ccs_sent && ch2_flight_len > 6 + 5 + 4;

        // Verify CH2 flight starts with 6-byte CCS + Handshake record, and verify CH2 binder under message_hash || HRR.
        Transcript srv_tr{};
        TranscriptInit(&srv_tr);
        if (ok)
        {
            u8 ch1_h[kTls13HashBytes];
            crypto::Sha256Hash(ch1, ch1_len, ch1_h);
            u8 mh[4 + kTls13HashBytes] = {0xFE, 0x00, 0x00, static_cast<u8>(kTls13HashBytes)};
            CopyBytes13(mh + 4, ch1_h, kTls13HashBytes);
            TranscriptUpdate(&srv_tr, mh, sizeof(mh));
            TranscriptUpdate(&srv_tr, hrr_msg, hm);

            ok = ok && ch2_flight[0] == kContentChangeCipherSpec && ch2_flight[6] == kContentHandshake;
            const u32 ch2_msg_len = (static_cast<u32>(ch2_flight[9]) << 8) | ch2_flight[10];
            ok = ok && (6u + 5u + ch2_msg_len == ch2_flight_len);
            const u8* ch2_msg = ch2_flight + 11;

            constexpr u32 kBindersWire = 2u + 1u + kTls13HashBytes;
            Transcript tr_b2 = srv_tr;
            TranscriptUpdate(&tr_b2, ch2_msg, ch2_msg_len - kBindersWire);
            u8 th_b2[kTls13HashBytes];
            TranscriptSnapshot(&tr_b2, th_b2);
            u8 exp_b2[kTls13HashBytes];
            ok = ok && Tls13ComputeResumptionBinder(ticket.psk, th_b2, exp_b2) &&
                 CtEqual(ch2_msg + ch2_msg_len - kTls13HashBytes, exp_b2, kTls13HashBytes);
            TranscriptUpdate(&srv_tr, ch2_msg, ch2_msg_len);
        }

        // Server accepts PSK in ServerHello2 (selected_identity = 0) + EncryptedExtensions + Finished.
        u8 sh2_msg[256];
        u32 s2 = 0;
        sh2_msg[s2++] = kHandshakeServerHello;
        sh2_msg[s2++] = 0;
        sh2_msg[s2++] = 0;
        sh2_msg[s2++] = 0;
        sh2_msg[s2++] = 0x03;
        sh2_msg[s2++] = 0x03;
        CopyBytes13(sh2_msg + s2, srv_rand, 32);
        s2 += 32;
        sh2_msg[s2++] = 32;
        CopyBytes13(sh2_msg + s2, sid, 32);
        s2 += 32;
        sh2_msg[s2++] = 0x13;
        sh2_msg[s2++] = 0x01;
        sh2_msg[s2++] = 0x00;
        // Extensions: sv(6) + ks(40) + psk(6) = 52
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 52;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x2B;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x02;
        sh2_msg[s2++] = 0x03;
        sh2_msg[s2++] = 0x04;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x33;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 36;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x1D;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 32;
        CopyBytes13(sh2_msg + s2, srv_pub, 32);
        s2 += 32;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x29;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x02;
        sh2_msg[s2++] = 0x00;
        sh2_msg[s2++] = 0x00;
        sh2_msg[3] = static_cast<u8>(s2 - 4);
        TranscriptUpdate(&srv_tr, sh2_msg, s2);

        u8 sh2_wire[256];
        const u32 sh2_wire_len = TlsWrapRecord(kContentHandshake, sh2_msg, s2, sh2_wire, sizeof(sh2_wire));
        // Also feed a compat dummy CCS from server after HRR (before SH2) to exercise App D.4!
        static constexpr u8 kSrvCcs[6] = {kContentChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
        u8 dummy_out[64];
        u32 dummy_out_len = 0;
        ok = ok && Tls13ClientFeedRecord(c, kSrvCcs, sizeof(kSrvCcs), dummy_out, sizeof(dummy_out), &dummy_out_len) ==
                       Tls13Result::NeedMore;
        ok = ok && sh2_wire_len > 0 &&
             Tls13ClientFeedRecord(c, sh2_wire, sh2_wire_len, dummy_out, sizeof(dummy_out), &dummy_out_len) ==
                 Tls13Result::NeedMore &&
             c->psk_accepted && c->state == Tls13State::WaitEncryptedExtensions;

        if (ok)
        {
            u8 cli_pub[kTls13X25519Bytes];
            crypto::X25519Base(cli_pub, cli_priv);
            u8 shared[kTls13X25519Bytes];
            crypto::X25519(shared, srv_priv, cli_pub);
            u8 hello_h[kTls13HashBytes];
            TranscriptSnapshot(&srv_tr, hello_h);
            Tls13KeySchedule srv_ks{};
            Tls13TrafficKeys srv_hs_w{};
            ok = ok && Tls13DeriveHandshakeSecretsEx(&srv_ks, ticket.psk, shared, hello_h) &&
                 Tls13DeriveTrafficKeys(srv_ks.server_handshake_traffic_secret, &srv_hs_w);

            // Coalesced EncryptedExtensions + Finished (NO Certificate, NO CertificateVerify).
            static constexpr u8 kEeMsg[6] = {kHandshakeEncryptedExtensions, 0, 0, 2, 0, 0};
            TranscriptUpdate(&srv_tr, kEeMsg, sizeof(kEeMsg));
            u8 hash_ee[kTls13HashBytes];
            TranscriptSnapshot(&srv_tr, hash_ee);
            u8 sfin[4 + kTls13HashBytes] = {kHandshakeFinished, 0, 0, static_cast<u8>(kTls13HashBytes)};
            ok = ok && Tls13FinishedVerifyData(srv_ks.server_handshake_traffic_secret, hash_ee, sfin + 4);
            TranscriptUpdate(&srv_tr, sfin, sizeof(sfin));
            u8 srv_flight_plain[sizeof(kEeMsg) + sizeof(sfin)];
            CopyBytes13(srv_flight_plain, kEeMsg, sizeof(kEeMsg));
            CopyBytes13(srv_flight_plain + sizeof(kEeMsg), sfin, sizeof(sfin));
            u8 srv_flight_rec[128];
            const u32 srv_flight_len =
                Tls13EncryptRecord(&srv_hs_w, kContentHandshake, srv_flight_plain, sizeof(srv_flight_plain),
                                   srv_flight_rec, sizeof(srv_flight_rec));
            u8 cli_fin_rec[128];
            u32 cli_fin_len = 0;
            ok = ok && srv_flight_len > 0 &&
                 Tls13ClientFeedRecord(c, srv_flight_rec, srv_flight_len, cli_fin_rec, sizeof(cli_fin_rec),
                                       &cli_fin_len) == Tls13Result::Established &&
                 c->state == Tls13State::Established && c->session.active;
            // Client must NOT emit a second CCS before client Finished when one preceded CH2.
            ok = ok && cli_fin_len > 0 && cli_fin_rec[0] == kContentApplicationData;

            Tls13KeyScheduleWipe(&srv_ks);
            Tls13TrafficKeysWipe(&srv_hs_w);
            Wipe(shared, sizeof(shared));
        }

        Tls13ResumptionTicketWipe(&ticket);
        Wipe(res_master, sizeof(res_master));
        Wipe(expected_psk, sizeof(expected_psk));
        Tls13ClientWipe(c);
        mm::KFree(c);
        if (!ok)
        {
            Tls13SelfTestFail("hrr-psk-resumption");
            return;
        }
    }

    arch::SerialWrite("[net/tls-selftest] PASS (rfc8446 tls13)\n");
}

} // namespace duetos::net::tls
