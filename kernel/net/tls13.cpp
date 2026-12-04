#include "net/tls13.h"

#include "arch/x86_64/serial.h"
#include "crypto/aes_gcm.h"
#include "crypto/asn1.h"
#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/wipe.h"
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

// Constant-time equality: no early exit, so the compare time does not
// depend on where the first mismatching byte is.
bool CtEqual(const u8* a, const u8* b, u32 n)
{
    u8 diff = 0;
    for (u32 i = 0; i < n; ++i)
        diff = static_cast<u8>(diff | (a[i] ^ b[i]));
    return diff == 0;
}

bool IsAllZero(const u8* p, u32 n)
{
    u8 acc = 0;
    for (u32 i = 0; i < n; ++i)
        acc = static_cast<u8>(acc | p[i]);
    return acc == 0;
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
    constexpr u32 kMaxContext = 64;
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
    return crypto::HkdfSha256Expand(secret, info, o, out, out_len);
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
    // HKDF-Extract(salt = 0 (HashLen zero octets), IKM = 0^HashLen).
    const u8 zeros[kTls13HashBytes] = {0};
    crypto::HkdfSha256Extract(nullptr, 0, zeros, kTls13HashBytes, early_secret);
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

    Tls13DeriveEarlySecret(ks->early_secret);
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

bool Tls13VerifySignature(const Tls13LeafKey& key, u16 sig_alg, const u8* sig, u32 sig_len,
                          const u8 transcript_hash[kTls13HashBytes])
{
    if (sig == nullptr || sig_len == 0 || transcript_hash == nullptr)
        return false;
    u8 content[kTls13CertVerifyContentBytes];
    Tls13CertVerifyContent(transcript_hash, /*server=*/true, content);

    if (sig_alg == kSigRsaPssRsaeSha256)
    {
        if (key.type != LeafKeyType::Rsa || key.rsa.n_bytes == 0 || sig_len != key.rsa.n_bytes)
            return false;
        u8 digest[kTls13HashBytes];
        crypto::Sha256Hash(content, sizeof(content), digest);
        return crypto::RsaPssSha256Verify(key.rsa, sig, sig_len, digest, sizeof(digest));
    }
    if (sig_alg == kSigEcdsaSecp256r1Sha256 || sig_alg == kSigEcdsaSecp384r1Sha384)
    {
        const bool is_p384 = (sig_alg == kSigEcdsaSecp384r1Sha384);
        if (key.type != (is_p384 ? LeafKeyType::EcP384 : LeafKeyType::EcP256))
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
        if (!ec::GetCurve(is_p384 ? ec::CurveId::P384 : ec::CurveId::P256, &curve))
            return false;
        if (is_p384)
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
    CopyBytes13(out->key_share, raw.key_share, kTls13X25519Bytes);
    out->has_key_share = raw.has_key_share != 0;
    out->is_hrr = raw.is_hrr != 0;
    out->session_id_len = raw.session_id_len;
    CopyBytes13(out->session_id, raw.session_id, kTls13MaxSessionIdBytes);
    return true;
}

bool Tls13ParseEncryptedExtensions(const u8* body, u32 len, u32 allowed_mask)
{
    return duetos_tls13_parse_encrypted_extensions(body, len, allowed_mask);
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

u32 Tls13BuildClientHello(const u8 client_random[kClientRandomBytes], const u8* session_id, u32 session_id_len,
                          const u8 x25519_public[kTls13X25519Bytes], const char* hostname, u8* dst, u32 cap)
{
    if (client_random == nullptr || x25519_public == nullptr || dst == nullptr)
        return 0;
    if (session_id_len != 0 && (session_id == nullptr || session_id_len > kTls13MaxSessionIdBytes))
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
    w.U16(0x000A); // supported_groups = { x25519 }
    w.U16(4);
    w.U16(2);
    w.U16(kGroupX25519);
    w.U16(0x000B); // ec_point_formats = { uncompressed } (RFC 4492 / TLS 1.2 ECDHE)
    w.U16(2);
    w.U8(1);
    w.U8(0);
    w.U16(0x000D); // signature_algorithms
    w.U16(12);
    w.U16(10);
    w.U16(kSigRsaPssRsaeSha256);
    w.U16(kSigEcdsaSecp256r1Sha256);
    w.U16(kSigSchemeEcdsaSecp384r1Sha384);
    w.U16(kSigSchemeRsaPkcs1Sha256);
    w.U16(kSigSchemeRsaPkcs1Sha384);
    w.U16(0x002B); // supported_versions = { 1.3, 1.2 }
    w.U16(5);
    w.U8(4);
    w.U16(kVersionTls13);
    w.U16(kVersionTls12);
    w.U16(0x0033); // key_share: one x25519 share
    w.U16(2 + 2 + 2 + kTls13X25519Bytes);
    w.U16(2 + 2 + kTls13X25519Bytes);
    w.U16(kGroupX25519);
    w.U16(kTls13X25519Bytes);
    w.Bytes(x25519_public, kTls13X25519Bytes);

    if (!w.ok)
        return 0;
    w.Patch16(ext_len_at, w.off - ext_start);
    const u32 body_len = w.off - body_start;
    dst[len_at] = static_cast<u8>((body_len >> 16) & 0xFF);
    dst[len_at + 1] = static_cast<u8>((body_len >> 8) & 0xFF);
    dst[len_at + 2] = static_cast<u8>(body_len & 0xFF);
    return w.ok ? w.off : 0;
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
    return Tls13Result::Failed;
}

// Plaintext ServerHello record.
Tls13Result HandleServerHello(Tls13Client* c, const RecordView& rv)
{
    HandshakeView hv{};
    if (rv.length < 4 || !TlsPeekHandshake(rv.payload, rv.length, &hv))
        return Fail(c, "malformed ServerHello record");
    if (hv.type != kHandshakeServerHello)
        return Fail(c, "expected ServerHello");
    if (4u + hv.length != rv.length)
        return Fail(c, "ServerHello record carries trailing data");

    Tls13ServerHello sh{};
    if (!Tls13ParseServerHello(hv.body, hv.length, &sh))
        return Fail(c, "ServerHello parse failed");
    if (sh.is_hrr)
        return Fail(c, "HelloRetryRequest unsupported");
    if (sh.selected_version != kVersionTls13 || sh.cipher != kCipherTlsAes128GcmSha256 || !sh.has_key_share ||
        sh.key_share_group != kGroupX25519)
        return Fail(c, "server did not select TLS 1.3 / x25519");
    if (sh.session_id_len != c->session_id_len ||
        (c->session_id_len > 0 && !CtEqual(sh.session_id, c->session_id, c->session_id_len)))
        return Fail(c, "legacy_session_id_echo mismatch");
    CopyBytes13(c->server_random, sh.random, kServerRandomBytes);

    u8 shared[kTls13X25519Bytes];
    crypto::X25519(shared, c->x25519_private, sh.key_share);

    TranscriptUpdate(&c->transcript, rv.payload, rv.length);
    u8 hello_hash[kTls13HashBytes];
    TranscriptSnapshot(&c->transcript, hello_hash);
    const bool ok = Tls13DeriveHandshakeSecrets(&c->ks, shared, hello_hash);
    Wipe(shared, sizeof(shared));
    if (!ok)
        return Fail(c, "key schedule failed (all-zero X25519 shared secret)");
    if (!Tls13DeriveTrafficKeys(c->ks.server_handshake_traffic_secret, &c->hs_read) ||
        !Tls13DeriveTrafficKeys(c->ks.client_handshake_traffic_secret, &c->hs_write))
        return Fail(c, "handshake traffic key derivation failed");
    Wipe(c->x25519_private, sizeof(c->x25519_private));
    c->state = Tls13State::WaitEncryptedExtensions;
    return Tls13Result::NeedMore;
}

// Server Finished verified: derive the application keys, answer with the
// client Finished, and switch to application traffic.
Tls13Result HandleServerFinished(Tls13Client* c, const u8* msg, u32 msg_len, const u8 hash_before[kTls13HashBytes],
                                 u8* out, u32 cap, u32* out_len)
{
    if (!Tls13VerifyFinished(c->ks.server_handshake_traffic_secret, hash_before, msg + 4, msg_len - 4))
        return Fail(c, "server Finished verify failed");
    TranscriptUpdate(&c->transcript, msg, msg_len);
    u8 hash_sf[kTls13HashBytes];
    TranscriptSnapshot(&c->transcript, hash_sf);
    if (!Tls13DeriveApplicationSecrets(&c->ks, hash_sf))
        return Fail(c, "application secret derivation failed");

    // Client Finished (no client certificate): verify_data over CH..server Finished.
    u8 fin[4 + kTls13HashBytes];
    fin[0] = kHandshakeFinished;
    fin[1] = 0;
    fin[2] = 0;
    fin[3] = kTls13HashBytes;
    if (!Tls13FinishedVerifyData(c->ks.client_handshake_traffic_secret, hash_sf, fin + 4))
        return Fail(c, "client Finished derivation failed");

    u32 off = 0;
    if (c->session_id_len > 0) // middlebox-compat dummy ChangeCipherSpec (RFC 8446 App. D.4)
    {
        if (cap < 6)
            return Fail(c, "output buffer too small");
        static constexpr u8 kCcs[6] = {kContentChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
        CopyBytes13(out, kCcs, 6);
        off = 6;
    }
    const u32 rec = Tls13EncryptRecord(&c->hs_write, kContentHandshake, fin, sizeof(fin), out + off, cap - off);
    if (rec == 0)
        return Fail(c, "client Finished encrypt failed");
    off += rec;

    Tls13Session& s = c->session;
    Tls13SessionWipe(&s);
    CopyBytes13(s.write_secret, c->ks.client_application_traffic_secret, kTls13HashBytes);
    CopyBytes13(s.read_secret, c->ks.server_application_traffic_secret, kTls13HashBytes);
    if (!Tls13DeriveTrafficKeys(s.write_secret, &s.write) || !Tls13DeriveTrafficKeys(s.read_secret, &s.read))
        return Fail(c, "application traffic key derivation failed");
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
        if (!Tls13ParseEncryptedExtensions(body, body_len, c->allowed_ee_ext))
            return Fail(c, "EncryptedExtensions parse failed");
        TranscriptUpdate(&c->transcript, msg, msg_len);
        c->state = Tls13State::WaitCertificate;
        return Tls13Result::NeedMore;

    case Tls13State::WaitCertificate:
    {
        if (type == kHandshakeCertificateRequest)
            return Fail(c, "client authentication unsupported");
        if (type != kHandshakeCertificate)
            return Fail(c, "expected Certificate");
        Tls13Certificate cert{};
        if (!Tls13ParseCertificate(body, body_len, &cert))
            return Fail(c, "Certificate parse failed");
        if (c->cert_verify == nullptr)
            return Fail(c, "no certificate verifier installed");
        const u8* const* inter = cert.inter_count > 0 ? cert.inter : nullptr;
        const u32* inter_len = cert.inter_count > 0 ? cert.inter_len : nullptr;
        if (!c->cert_verify(cert.leaf, cert.leaf_len, inter, inter_len, cert.inter_count, c->hostname,
                            c->cert_verify_ctx))
            return Fail(c, "certificate verifier rejected chain");
        c->cert_verified = true;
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
    }
    return mask;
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
    TranscriptInit(&c->transcript);
    TranscriptUpdate(&c->transcript, ch_msg, ch_len);
    Tls13KeyScheduleWipe(&c->ks);
    Tls13TrafficKeysWipe(&c->hs_read);
    Tls13TrafficKeysWipe(&c->hs_write);
    Tls13SessionWipe(&c->session);
    c->leaf.type = LeafKeyType::None;
    c->ccs_seen = 0;
    c->allowed_ee_ext = ComputeAllowedEeMask(ch_msg, ch_len);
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
    c->err = nullptr;
    c->state = Tls13State::WaitServerHello;
    return true;
}

u32 Tls13ClientStart(Tls13Client* c, const u8 client_random[kClientRandomBytes], const u8* session_id,
                     u32 session_id_len, const u8 x25519_private[kTls13X25519Bytes], const char* hostname,
                     Tls13CertVerifyFn verify, void* verify_ctx, u8* ch_msg, u32 cap)
{
    if (c == nullptr || x25519_private == nullptr || ch_msg == nullptr)
        return 0;
    u8 pub[kTls13X25519Bytes];
    crypto::X25519Base(pub, x25519_private);
    const u32 n = Tls13BuildClientHello(client_random, session_id, session_id_len, pub, hostname, ch_msg, cap);
    if (n == 0)
        return 0;
    if (!Tls13ClientInitRaw(c, client_random, session_id, session_id_len, x25519_private, ch_msg, n, hostname, verify,
                            verify_ctx))
        return 0;
    return n;
}

Tls13Result Tls13ClientFeedRecord(Tls13Client* c, const u8* rec, u32 rec_len, u8* out, u32 cap, u32* out_len)
{
    if (c == nullptr)
        return Tls13Result::Failed;
    if (rec == nullptr || out == nullptr || out_len == nullptr)
        return Fail(c, "bad argument");
    *out_len = 0;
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
        // after ServerHello; ignore a bounded number, reject anything else.
        if (c->state == Tls13State::WaitServerHello || rv.length != 1 || rv.payload[0] != 0x01 || ++c->ccs_seen > 2)
            return Fail(c, "unexpected ChangeCipherSpec");
        return Tls13Result::NeedMore;

    case kContentAlert:
        return Fail(c, "server alert during handshake");

    case kContentHandshake:
        if (c->state != Tls13State::WaitServerHello)
            return Fail(c, "plaintext handshake record after ServerHello");
        return HandleServerHello(c, rv);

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

void Tls13ClientWipe(Tls13Client* c)
{
    if (c == nullptr)
        return;
    Tls13KeyScheduleWipe(&c->ks);
    Tls13TrafficKeysWipe(&c->hs_read);
    Tls13TrafficKeysWipe(&c->hs_write);
    Tls13SessionWipe(&c->session);
    Wipe(c->x25519_private, sizeof(c->x25519_private));
    Wipe(c->hs_buf, sizeof(c->hs_buf));
    c->hs_len = 0;
    Wipe(&c->leaf, sizeof(c->leaf));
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

        // HelloRetryRequest (magic random) is rejected cleanly.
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

        Tls13ClientWipe(c);
        mm::KFree(c);
        if (!ok)
        {
            Tls13SelfTestFail("state-machine");
            return;
        }
    }

    arch::SerialWrite("[net/tls-selftest] PASS (rfc8446 tls13)\n");
}

} // namespace duetos::net::tls
