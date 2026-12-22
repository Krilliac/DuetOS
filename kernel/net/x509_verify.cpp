#include "net/x509_verify.h"

#include "arch/x86_64/serial.h"
#include "crypto/asn1.h"
#include "crypto/ed25519.h"
#include "crypto/rsa.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/sha512.h"
#include "crypto/x509.h"
#include "debug/probes.h"
#include "net/ec.h"
#include "net/x509_ext_vectors.h"
#include "net/x509_root_store_generated.h"
#include "net/x509_wave3_vectors.h"
#include "util/compiler.h"
#include "util/datetime.h"

/*
 * Verification flow (see header for the security contract):
 *
 *   ParseOne()      structural parse via crypto::x509::Parse, plus a
 *                   second TBS walk to pull the SAN dNSName list and
 *                   the SubjectPublicKeyInfo BIT STRING bytes (needed
 *                   so the embedded trust store can identify an anchor
 *                   by exact key bytes).
 *   VerifySig()     SHA-256(tbs) -> crypto::RsaPkcs1V15Verify against a
 *                   candidate issuer key. sha256WithRSAEncryption only.
 *   ParseTime()     UTCTime / GeneralizedTime value -> Unix seconds.
 *   HostMatches()   DNS host: SAN dNSName (leftmost "*." wildcard) else CN.
 *                   IP-literal host: iPAddress SAN only, octet-exact.
 *   Verify()        builds leaf -> [intermediate] -> trusted-root and
 *                   AND-folds every check; fails closed on anything.
 */

namespace duetos::net::x509
{

namespace
{

using duetos::crypto::asn1::Element;

// ---------------------------------------------------------------------------
// Parsed cert view: the structural fields from crypto::x509 plus the
// extras this layer needs (SAN list, raw SPKI key bytes).
// ---------------------------------------------------------------------------

// SAN id-ce-subjectAltName = 2.5.29.17 -> DER body 0x55 0x1D 0x11.
constexpr u8 kOidSubjectAltName[] = {0x55, 0x1D, 0x11};
// id-ce-basicConstraints = 2.5.29.19 -> DER body 0x55 0x1D 0x13.
constexpr u8 kOidBasicConstraints[] = {0x55, 0x1D, 0x13};
// id-ce-keyUsage = 2.5.29.15 -> DER body 0x55 0x1D 0x0F.
constexpr u8 kOidKeyUsage[] = {0x55, 0x1D, 0x0F};
// id-ce-extKeyUsage = 2.5.29.37 -> DER body 0x55 0x1D 0x25.
constexpr u8 kOidExtKeyUsage[] = {0x55, 0x1D, 0x25};
// id-ce-nameConstraints = 2.5.29.30 -> DER body 0x55 0x1D 0x1E.
constexpr u8 kOidNameConstraints[] = {0x55, 0x1D, 0x1E};

// ExtendedKeyUsage KeyPurposeId OIDs:
//   id-kp-serverAuth      1.3.6.1.5.5.7.3.1
//   id-kp-clientAuth      1.3.6.1.5.5.7.3.2
//   id-kp-OCSPSigning     1.3.6.1.5.5.7.3.9
//   anyExtendedKeyUsage   2.5.29.37.0
constexpr u8 kOidKpServerAuth[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
constexpr u8 kOidKpClientAuth[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
constexpr u8 kOidKpOcspSigning[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09};
constexpr u8 kOidAnyExtendedKeyUsage[] = {0x55, 0x1D, 0x25, 0x00};

// OCSP / Hash OIDs:
//   id-pkix-ocsp-basic    1.3.6.1.5.5.7.48.1.1
//   id-sha1               1.3.14.3.2.26
constexpr u8 kOidOcspBasic[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01};
constexpr u8 kOidSha1[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};
//   id-pkix-ocsp-nonce    1.3.6.1.5.5.7.48.1.2 (RFC 8954)
constexpr u8 kOidOcspNonce[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02};

// Revocation-pointer and TLS-feature extensions (non-critical in practice):
//   id-pe-authorityInfoAccess  1.3.6.1.5.5.7.1.1  (RFC 5280 sec. 4.2.2.1)
//   id-ad-ocsp                 1.3.6.1.5.5.7.48.1
//   id-ce-cRLDistributionPoints 2.5.29.31         (RFC 5280 sec. 4.2.1.13)
//   id-pe-tlsfeature           1.3.6.1.5.5.7.1.24 (RFC 7633)
constexpr u8 kOidAuthorityInfoAccess[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01};
constexpr u8 kOidAdOcsp[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01};
constexpr u8 kOidCrlDistributionPoints[] = {0x55, 0x1D, 0x1F};
constexpr u8 kOidDeltaCrlIndicator[] = {0x55, 0x1D, 0x1B};        // 2.5.29.27
constexpr u8 kOidIssuingDistributionPoint[] = {0x55, 0x1D, 0x1C}; // 2.5.29.28
constexpr u8 kOidTlsFeature[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18};
// TLS Feature value for status_request (RFC 6066 extension type 5).
constexpr u8 kTlsFeatureStatusRequest = 5;

constexpr u8 kEkuServerAuth = 1u << 0;
constexpr u8 kEkuClientAuth = 1u << 1;
constexpr u8 kEkuOcspSigning = 1u << 2;
constexpr u8 kEkuAny = 1u << 3;

// ASN.1 BOOLEAN (universal 1, primitive) and ENUMERATED (universal 10, primitive).
constexpr u8 kDerTagBoolean = 0x01;
constexpr u8 kDerTagEnumerated = 0x0A;

// ECDSA OIDs (DER body bytes). The structural parser (crypto::x509)
// only models RSA SPKI, so this layer re-walks the cert to recognise
// the EC shapes itself.
//   id-ecPublicKey            1.2.840.10045.2.1
//   prime256v1 (P-256)        1.2.840.10045.3.1.7
//   secp384r1  (P-384)        1.3.132.0.34
//   secp521r1  (P-521)        1.3.132.0.35
//   ecdsa-with-SHA256         1.2.840.10045.4.3.2
//   ecdsa-with-SHA384         1.2.840.10045.4.3.3
//   ecdsa-with-SHA512         1.2.840.10045.4.3.4
constexpr u8 kOidEcPublicKey[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
constexpr u8 kOidCurveP256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
constexpr u8 kOidCurveP384[] = {0x2B, 0x81, 0x04, 0x00, 0x22};
constexpr u8 kOidCurveP521[] = {0x2B, 0x81, 0x04, 0x00, 0x23};
constexpr u8 kOidEcdsaSha256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
constexpr u8 kOidEcdsaSha384[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03};
constexpr u8 kOidEcdsaSha512[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04};

// Additional RSA signature OIDs and PSS hash OIDs:
//   sha256WithRSAEncryption   1.2.840.113549.1.1.11
//   sha384WithRSAEncryption   1.2.840.113549.1.1.12
//   sha512WithRSAEncryption   1.2.840.113549.1.1.13
//   id-RSASSA-PSS             1.2.840.113549.1.1.10
//   id-mgf1                   1.2.840.113549.1.1.8
//   id-sha256                 2.16.840.1.101.3.4.2.1
//   id-sha384                 2.16.840.1.101.3.4.2.2
//   id-sha512                 2.16.840.1.101.3.4.2.3
constexpr u8 kOidSha256WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
constexpr u8 kOidSha384WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C};
constexpr u8 kOidSha512WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D};
constexpr u8 kOidRsaSsaPss[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A};
constexpr u8 kOidMgf1[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08};
constexpr u8 kOidSha256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
constexpr u8 kOidSha384[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02};
constexpr u8 kOidSha512[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
// RFC 8410 id-Ed25519 = 1.3.101.112 (parameters MUST be absent).
constexpr u8 kOidEd25519[] = {0x2B, 0x65, 0x70};

// The signature algorithm of a cert, as this layer sees it.
enum class CertSigAlgo : u8
{
    Other = 0, // not a shape we verify -> fail closed
    Sha256WithRsa,
    Sha384WithRsa,
    RsaWithSha512,
    RsaPssWithSha256,
    RsaPssWithSha384,
    RsaPssWithSha512,
    EcdsaWithSha256,
    EcdsaWithSha384,
    EcdsaWithSha512,
    Ed25519,
};

struct ParsedCert
{
    duetos::crypto::x509::Certificate base{};

    // Classified outer signature algorithm (RSA via base, ECDSA via the
    // re-walk in ParseSigAlgo).
    CertSigAlgo sig_algo = CertSigAlgo::Other;

    // EC subject public key, populated when the SPKI algorithm is
    // id-ecPublicKey with a namedCurve we support. `ec_present` gates it.
    bool ec_present = false;
    duetos::net::ec::CurveId ec_curve = duetos::net::ec::CurveId::P256;
    duetos::net::ec::Point ec_point{};

    // Issuer / subject DN TLV slices (the full Name SEQUENCE, header
    // included) into the DER. Used to gate the expensive signature
    // verify on RFC 5280 name-chaining: a candidate issuer can only
    // have signed this cert if issuer(cert) == subject(issuer) byte for
    // byte. This both enforces correct chain building AND keeps the boot
    // self-test affordable under TCG, where a needless ECDSA P-384
    // verify against a non-matching root costs tens of seconds.
    const u8* issuer_dn = nullptr;
    u32 issuer_dn_len = 0;
    const u8* subject_dn = nullptr;
    u32 subject_dn_len = 0;

    // subjectAltName dNSName, iPAddress, and directoryName entries: first
    // kMaxSan slices cached for quick inspection, plus the validated
    // GeneralNames sequence slice so arbitrary-length lists are walked cleanly.
    static constexpr u32 kMaxSan = 16;
    const u8* san_dns[kMaxSan]{};
    u32 san_dns_len[kMaxSan]{};
    u32 san_count = 0;
    const u8* san_ip[kMaxSan]{};
    u32 san_ip_len[kMaxSan]{};
    u32 san_ip_count = 0;
    const u8* san_dir[kMaxSan]{};
    u32 san_dir_len[kMaxSan]{};
    u32 san_dir_count = 0;
    const u8* san_seq_value = nullptr;
    u32 san_seq_len = 0;

    // basicConstraints (RFC 5280 §4.2.1.9), tracked as THREE independent
    // facts, because collapsing them is a bypass:
    //   bc_seen   the extnID was observed. Set BEFORE the value is
    //             parsed, so a malformed first occurrence still counts as
    //             an occurrence and a following duplicate is caught.
    //   bc_valid  the value decoded as exact, well-formed DER.
    //   bc_is_ca / bc_path_len*  the decoded value — meaningful ONLY when
    //             bc_valid. `bc_path_len_present` gates `bc_path_len`
    //             (pathLenConstraint is OPTIONAL).
    // "seen but not valid" must never read as "absent" (which would let a
    // later copy win) nor as "cA TRUE" (which would promote an issuer).
    bool bc_seen = false;
    bool bc_valid = false;
    bool bc_is_ca = false;
    bool bc_path_len_present = false;
    u32 bc_path_len = 0;

    // keyUsage (RFC 5280 §4.2.1.3), same three-state split. An ABSENT
    // keyUsage places no restriction (§4.2.1.3: the constraint applies
    // only when the extension is present); a keyUsage that is present but
    // did not decode is NOT an absent one and never permits signing.
    bool ku_seen = false;
    bool ku_valid = false;
    bool ku_key_cert_sign = false;
    bool ku_crl_sign = false;

    // extendedKeyUsage (RFC 5280 §4.2.1.12), three-state split + purpose mask.
    bool eku_seen = false;
    bool eku_valid = false;
    bool eku_critical = false;
    u8 eku_mask = 0;

    // nameConstraints (RFC 5280 §4.2.1.10), three-state split + validated
    // permittedSubtrees ([0]) and excludedSubtrees ([1]) body slices.
    bool nc_seen = false;
    bool nc_valid = false;
    const u8* nc_permitted_val = nullptr;
    u32 nc_permitted_len = 0;
    const u8* nc_excluded_val = nullptr;
    u32 nc_excluded_len = 0;

    // Revocation pointers (RFC 5280 sec. 4.2.2.1 AIA id-ad-ocsp, sec. 4.2.1.13
    // CRLDistributionPoints fullName) - slices of the FIRST "http://" URI of
    // each kind, into the DER. Informational only: a malformed AIA / CRLDP
    // simply yields no URL (revocation then soft-fails as "unavailable"),
    // never a rejected certificate.
    const u8* ocsp_url = nullptr;
    u32 ocsp_url_len = 0;
    const u8* crl_url = nullptr;
    u32 crl_url_len = 0;
    // The whole CRLDistributionPoints value, to match a partitioned CRL's own name against.
    const u8* crldp = nullptr;
    u32 crldp_len = 0;

    // RFC 7633 TLS Feature extension. `must_staple` is set when the
    // Features list carries status_request(5). The value is enforced by the
    // TLS revocation policy, so a malformed TLS Feature extension rejects
    // the certificate (it would otherwise silently drop the must-staple
    // obligation).
    bool tlsfeature_seen = false;
    bool must_staple = false;

    // subjectAltName: `san_seen` exists so a duplicate SAN is caught by
    // the same rule as the other two.
    bool san_seen = false;

    // Set when the extension block itself is unusable: a malformed
    // Extension, a duplicate extnID, an extnValue that is not exact DER,
    // or a CRITICAL extension this verifier does not implement (RFC 5280
    // §6.1.4(k)). ParseOne() refuses such a certificate outright, so a
    // cert with `ext_error` neither verifies nor acts as an issuer.
    bool ext_error = false;

    // notBefore / notAfter resolved to Unix seconds. kBadTime marks a
    // value that did not parse — any cert with a bad time fails closed.
    static constexpr u64 kBadTime = ~u64(0);
    u64 not_before = kBadTime;
    u64 not_after = kBadTime;

    bool ok = false;
};

// Convert a single decimal digit byte; returns 0xFF if non-digit.
u8 DecDigit(u8 c)
{
    return (c >= '0' && c <= '9') ? static_cast<u8>(c - '0') : static_cast<u8>(0xFF);
}

// Parse `n` decimal digits starting at p[0]; on any non-digit returns
// false. Writes the accumulated value to *out.
bool ParseDecN(const u8* p, u32 n, u32* out)
{
    u32 v = 0;
    for (u32 i = 0; i < n; ++i)
    {
        const u8 d = DecDigit(p[i]);
        if (d == 0xFF)
            return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

// Parse an X.509 Time value into Unix seconds.
//
//   UTCTime          "YYMMDDHHMMSSZ"  (13 bytes, RFC 5280 mandates Z +
//                    seconds). YY < 50 => 20YY, else 19YY.
//   GeneralizedTime  "YYYYMMDDHHMMSSZ" (15 bytes).
//
// Anything not matching exactly (no Z, fractional seconds, offset form)
// fails closed: certs in the wild that we cannot represent are treated
// as untrustworthy rather than guessed at.
bool ParseTime(const u8* v, u32 len, u8 tag, u64* out)
{
    if (v == nullptr)
        return false;

    i32 year = 0;
    u32 idx = 0;
    if (tag == duetos::crypto::asn1::kTagUtcTime)
    {
        if (len != 13 || v[12] != 'Z')
            return false;
        u32 yy = 0;
        if (!ParseDecN(v, 2, &yy))
            return false;
        year = (yy < 50) ? static_cast<i32>(2000 + yy) : static_cast<i32>(1900 + yy);
        idx = 2;
    }
    else if (tag == duetos::crypto::asn1::kTagGeneralizedTime)
    {
        if (len != 15 || v[14] != 'Z')
            return false;
        u32 yyyy = 0;
        if (!ParseDecN(v, 4, &yyyy))
            return false;
        year = static_cast<i32>(yyyy);
        idx = 4;
    }
    else
    {
        return false;
    }

    u32 mo = 0, da = 0, hh = 0, mi = 0, ss = 0;
    if (!ParseDecN(v + idx, 2, &mo) || !ParseDecN(v + idx + 2, 2, &da) || !ParseDecN(v + idx + 4, 2, &hh) ||
        !ParseDecN(v + idx + 6, 2, &mi) || !ParseDecN(v + idx + 8, 2, &ss))
        return false;
    if (mo < 1 || mo > 12 || da < 1 || da > 31 || hh > 23 || mi > 59 || ss > 60)
        return false;

    duetos::util::DateTime dt{};
    dt.year = year;
    dt.month = static_cast<u8>(mo);
    dt.day = static_cast<u8>(da);
    dt.hour = static_cast<u8>(hh);
    dt.minute = static_cast<u8>(mi);
    dt.second = static_cast<u8>(ss);
    const u64 secs = duetos::util::UnixSecsFromDateTime(dt);
    if (secs == duetos::util::kJulianDayInvalid)
        return false;
    *out = secs;
    return true;
}

// Strict DER TLV read, used for EVERY element in the extension subtree.
//
// `asn1::Read` is deliberately permissive — it accepts any length
// encoding that fits, which is right for a general reader but wrong
// here. DER (X.690 §10.1) admits exactly ONE encoding of a given length:
// short form below 128, long form above with no leading zero octets. A
// permissive reader therefore lets the same extension be spelled several
// ways — `04 05 ...` and `04 81 05 ...` are the same OCTET STRING to it
// — which is the "two parsers disagree" primitive all over again, one
// level down. A verifier that accepts N encodings of one certificate has
// N chances to disagree with whoever else parses it.
//
// So: short form is mandatory below 128, long form must be minimal, and
// the high-tag-number form (tag 31+, multi-byte) is refused outright —
// nothing in a certificate extension needs it.
bool ReadStrict(const u8* buf, u32 cap, Element* out)
{
    using namespace duetos::crypto::asn1;
    if (Read(buf, cap, out) != Status::Ok)
        return false;
    // High-tag-number form: the low 5 tag bits all set. Out of scope.
    if ((out->tag & 0x1F) == 0x1F)
        return false;
    if (out->header_len > 2)
    {
        // Long form. It may only be used for lengths >= 128, and must
        // use the fewest possible octets.
        if (out->len < 128)
            return false;
        u32 need = 1;
        if (out->len > 0xFFFFFFu)
            need = 4;
        else if (out->len > 0xFFFFu)
            need = 3;
        else if (out->len > 0xFFu)
            need = 2;
        if (out->header_len - 2 != need)
            return false;
    }
    return true;
}

// BIT STRING CONTENT octets: [unused-bit-count][data...].
//
// Shared by keyUsage and by the TBS issuerUniqueID / subjectUniqueID,
// which are IMPLICIT-tagged BIT STRINGs — the tag is [1]/[2] but the
// content rules are the BIT STRING's, and skipping them would mean
// accepting a field whose encoding we never actually checked.
bool ValidBitStringContent(const u8* v, u32 len)
{
    if (len < 1)
        return false; // not even an unused-bit count
    const u8 unused = v[0];
    if (unused > 7)
        return false;
    if (len == 1)
        return unused == 0; // no data octets -> nothing may be unused
    // DER: the unused trailing bits of the final octet must be zero.
    return (v[len - 1] & static_cast<u8>((1u << unused) - 1u)) == 0;
}

// A NAMED BIT STRING's content, which is stricter than a plain one.
//
// X.690 §11.2.2: where a BIT STRING names its bits — KeyUsage does —
// the trailing 0 bits are NOT encoded. That leaves exactly one spelling
// per bit set, and without it keyUsage has several: `03 02 02 04` and
// `03 02 00 04` both mean keyCertSign, and `03 03 00 04 00` means it a
// third way. Since keyUsage is what decides whether a certificate may
// sign other certificates, several spellings of one value is several
// chances for this verifier and another to read the same certificate
// differently.
//
// So: the final octet must be non-zero (a wholly-zero trailing octet
// should have been dropped), and the unused-bit count must be exactly
// the number of trailing zero bits in that octet. The empty bit list
// canonicalises to a lone 0x00 content octet, which
// ValidBitStringContent already pins.
bool ValidNamedBitStringContent(const u8* v, u32 len)
{
    if (!ValidBitStringContent(v, len))
        return false;
    if (len == 1)
        return true; // no data octets: the canonical empty bit list
    const u8 last = v[len - 1];
    if (last == 0)
        return false; // trailing all-zero octet must not be encoded
    u8 trailing_zeros = 0;
    while (((last >> trailing_zeros) & 1u) == 0)
        ++trailing_zeros; // terminates: `last` is non-zero
    return v[0] == trailing_zeros;
}

// The base-128 body of an OBJECT IDENTIFIER in canonical form. Split out
// from IsCanonicalOid so it can also validate a registeredID GeneralName,
// which carries OID content under an IMPLICIT [8] tag rather than 0x06.
bool IsCanonicalOidBody(const u8* v, u32 len)
{
    if (len == 0)
        return false;
    // The final octet must terminate a subidentifier.
    if ((v[len - 1] & 0x80) != 0)
        return false;
    bool at_start = true;
    for (u32 i = 0; i < len; ++i)
    {
        // A subidentifier starting with 0x80 has a leading zero — the
        // one non-minimal shape base-128 allows.
        if (at_start && v[i] == 0x80)
            return false;
        at_start = (v[i] & 0x80) == 0;
    }
    return true;
}

// An OBJECT IDENTIFIER in canonical DER form.
//
// This matters because extension identity is decided by comparing OID
// BYTES. Base-128 subidentifiers can carry leading zero continuation
// octets (0x80 ...), so 2.5.29.19 can be spelled `55 1D 13` or
// `55 1D 80 13`. Both name basicConstraints; only the first is DER. If
// the non-canonical spelling were accepted, a certificate could carry
// "two different" basicConstraints extensions that are really one — and
// a bytewise duplicate check would not catch it. Requiring canonical
// form is what makes bytewise comparison equal to OID comparison.
bool IsCanonicalOid(const Element& oid)
{
    if (oid.tag != duetos::crypto::asn1::kTagOid)
        return false;
    return IsCanonicalOidBody(oid.value, oid.len);
}

// Read exactly ONE TLV of tag `expect_tag` that fills [buf, buf + len)
// precisely — nothing truncated, nothing left over.
//
// This is the rule every extnValue in this file obeys: extnValue is an
// OCTET STRING whose content is exactly one encoded extension value. A
// reader that merely parses the FIRST element and ignores the rest lets
// an attacker append a second encoding that a different parser (or a
// later version of this one) might prefer, and — worse — lets a
// truncated tail leave already-decoded fields standing. Both are
// laundering primitives, so both are rejected here.
bool ReadExact(const u8* buf, u32 len, u8 expect_tag, Element* out)
{
    Element e{};
    if (!ReadStrict(buf, len, &e) || e.tag != expect_tag)
        return false;
    // `Read` guarantees header_len + len <= the cap it was given, so this
    // compares equal-or-short without risk of wrapping.
    if (e.header_len + e.len != len)
        return false;
    *out = e;
    return true;
}

// A DER BOOLEAN that carries a DEFAULT FALSE.
//
// Two rules, both X.690: §11.1 says TRUE is 0xFF exactly (BER's "any
// nonzero" is refused — an encoding we would have to guess at is one we
// reject), and §11.5 says a value equal to the DEFAULT must be OMITTED.
// So an explicitly-encoded FALSE is not valid DER and is refused too:
// every field this helper reads (`cA`, `critical`) is DEFAULT FALSE, and
// a certificate that spells "absent" out longhand is a certificate with
// two encodings of the same meaning — the ambiguity this whole path
// exists to refuse. `*out` is therefore always true on success; the
// return value is what callers branch on.
bool DerBooleanDefaultFalse(const Element& e, bool* out)
{
    if (e.tag != kDerTagBoolean || e.len != 1)
        return false;
    if (e.value[0] != 0xFF)
        return false; // 0x00 = explicit DEFAULT (must be omitted); else BER
    *out = true;
    return true;
}

// Validate a non-empty DER X.501 Name (RDNSequence ::= SEQUENCE OF SET OF
// AttributeTypeAndValue). Rejects empty Names (0 RDNs), empty RDN SETs,
// non-canonical attribute OIDs, or malformed/trailing DER fields.
bool ValidateDerName(const u8* buf, u32 len, Element* out_seq)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(buf, len, kTagSequence, &seq))
        return false;
    // An empty RDNSequence names nothing; reject it (matches the empty
    // dNSName / rfc822Name / URI rule).
    if (seq.len == 0)
        return false;
    u32 off = 0;
    u32 rdn_count = 0;
    while (off < seq.len)
    {
        Element rdn{};
        if (!ReadStrict(seq.value + off, seq.len - off, &rdn) || rdn.tag != kTagSet || rdn.len == 0)
            return false;
        u32 roff = 0;
        u32 atv_count = 0;
        while (roff < rdn.len)
        {
            Element atv{};
            if (!ReadStrict(rdn.value + roff, rdn.len - roff, &atv) || atv.tag != kTagSequence || atv.len == 0)
                return false;
            Element oid{};
            if (!ReadStrict(atv.value, atv.len, &oid) || !IsCanonicalOid(oid))
                return false;
            const u32 voff = oid.header_len + oid.len;
            if (voff >= atv.len)
                return false;
            Element val{};
            if (!ReadStrict(atv.value + voff, atv.len - voff, &val))
                return false;
            if (voff + val.header_len + val.len != atv.len)
                return false;
            ++atv_count;
            roff += atv.header_len + atv.len;
        }
        if (roff != rdn.len || atv_count == 0)
            return false;
        ++rdn_count;
        off += rdn.header_len + rdn.len;
    }
    if (off != seq.len || rdn_count == 0)
        return false;
    if (out_seq != nullptr)
        *out_seq = seq;
    return true;
}

// subjectAltName ::= GeneralNames ::= SEQUENCE OF GeneralName (SIZE
// (1..MAX)). Validates every GeneralName strictly in DER, caches up to
// kMaxSan dNSName / iPAddress / directoryName slices for quick checks, and
// records the validated GeneralNames body slice so HostMatches and
// NameConstraints inspect arbitrary-length lists.
bool DecodeSubjectAltName(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element gn_seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &gn_seq))
        return false;
    u32 go = 0;
    u32 entries = 0;
    while (go < gn_seq.len)
    {
        Element gn{};
        if (!ReadStrict(gn_seq.value + go, gn_seq.len - go, &gn))
            return false;
        // GeneralName ::= CHOICE { otherName [0], rfc822Name [1],
        //   dNSName [2], x400Address [3], directoryName [4],
        //   ediPartyName [5], uniformResourceIdentifier [6],
        //   iPAddress [7], registeredID [8] }
        switch (gn.tag)
        {
        case 0x81: // [1] rfc822Name  (IMPLICIT IA5String, primitive)
        case 0x82: // [2] dNSName     (IMPLICIT IA5String, primitive)
        case 0x86: // [6] URI         (IMPLICIT IA5String, primitive)
            // IA5String is 7-bit: a high bit set means some other
            // encoding smuggled in under an IA5 tag. Empty names match
            // nothing and are malformed.
            if (gn.len == 0)
                return false;
            for (u32 i = 0; i < gn.len; ++i)
                if (gn.value[i] > 0x7F)
                    return false;
            break;
        case 0xA4: // [4] directoryName (EXPLICIT Name ::= RDNSequence)
        {
            Element dir_seq{};
            if (!ValidateDerName(gn.value, gn.len, &dir_seq))
                return false;
            break;
        }
        case 0x87: // [7] iPAddress   (IMPLICIT OCTET STRING, primitive)
            if (gn.len != 4 && gn.len != 16)
                return false;
            break;
        case 0x88: // [8] registeredID (IMPLICIT OID, primitive)
            if (!IsCanonicalOidBody(gn.value, gn.len))
                return false;
            break;
        default:
            // Unimplemented structured alternatives — otherName [0],
            // x400Address [3], ediPartyName [5] — fail closed rather than
            // being skipped unvalidated.
            return false;
        }

        ++entries;
        if (gn.tag == 0x82 && pc->san_count < ParsedCert::kMaxSan) // [2] dNSName
        {
            pc->san_dns[pc->san_count] = gn.value;
            pc->san_dns_len[pc->san_count] = gn.len;
            ++pc->san_count;
        }
        else if (gn.tag == 0x87 && pc->san_ip_count < ParsedCert::kMaxSan) // [7] iPAddress
        {
            pc->san_ip[pc->san_ip_count] = gn.value;
            pc->san_ip_len[pc->san_ip_count] = gn.len;
            ++pc->san_ip_count;
        }
        else if (gn.tag == 0xA4 && pc->san_dir_count < ParsedCert::kMaxSan) // [4] directoryName
        {
            pc->san_dir[pc->san_dir_count] = gn.value;
            pc->san_dir_len[pc->san_dir_count] = gn.len;
            ++pc->san_dir_count;
        }
        go += gn.header_len + gn.len;
    }
    // Every GeneralName must land exactly on the end of the sequence, and
    // GeneralNames is SIZE (1..MAX) — an empty one is malformed.
    if (go != gn_seq.len || entries == 0)
        return false;
    pc->san_seq_value = gn_seq.value;
    pc->san_seq_len = gn_seq.len;
    return true;
}

// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
//                                 pathLenConstraint INTEGER (0..MAX) OPTIONAL }
//
// Strict: exactly those two OPTIONAL fields, in that order, and the
// SEQUENCE must be exactly consumed. An empty SEQUENCE is the DER
// encoding of "cA = FALSE" (DEFAULT values are omitted), so `bc_is_ca`
// stays false — that is the ordinary end-entity shape, not an error.
//
// Anything else — a trailing field, a non-DER BOOLEAN, a negative or
// non-minimal or over-wide pathLenConstraint — returns false and the
// caller marks the whole certificate unusable. Writing partial state and
// carrying on is what let a truncated tail leave `bc_is_ca = true`
// standing; the decode now publishes to `pc` only after the value has
// fully validated.
//
// Note: an EXPLICIT `cA FALSE` is refused (X.690 §11.5 requires a DEFAULT
// value to be omitted). "cA is FALSE" has exactly one DER spelling — an
// empty SEQUENCE — and admitting a second one would mean a certificate
// could say "not a CA" in two ways, which is the ambiguity this decoder
// exists to remove. See DerBooleanDefaultFalse.
bool DecodeBasicConstraints(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &seq))
        return false;

    bool is_ca = false;
    bool path_len_present = false;
    u32 path_len = 0;
    u32 off = 0;

    if (off < seq.len)
    {
        Element f{};
        if (!ReadStrict(seq.value + off, seq.len - off, &f))
            return false;
        if (f.tag == kDerTagBoolean)
        {
            // cA is DEFAULT FALSE: present means TRUE, and an explicit
            // FALSE is refused rather than read as "not a CA".
            if (!DerBooleanDefaultFalse(f, &is_ca))
                return false;
            off += f.header_len + f.len;
        }
    }
    if (off < seq.len)
    {
        Element f{};
        if (!ReadStrict(seq.value + off, seq.len - off, &f))
            return false;
        if (f.tag != kTagInteger)
            return false; // an unexpected field, not a basicConstraints
        // pathLenConstraint is INTEGER (0..MAX): non-negative, DER-minimal,
        // and it has to fit the u32 the depth comparison uses.
        if (f.len < 1 || f.len > 4 || (f.value[0] & 0x80) != 0)
            return false;
        if (f.len > 1 && f.value[0] == 0x00 && (f.value[1] & 0x80) == 0)
            return false; // redundant leading zero -> not DER-minimal
        for (u32 i = 0; i < f.len; ++i)
            path_len = (path_len << 8) | f.value[i];
        path_len_present = true;
        off += f.header_len + f.len;
    }
    if (off != seq.len)
        return false; // trailing / unexpected field inside BasicConstraints

    pc->bc_is_ca = is_ca;
    pc->bc_path_len_present = path_len_present;
    pc->bc_path_len = path_len;
    return true;
}

// KeyUsage ::= BIT STRING. Bit 5 (counting from the MSB of the first
// data byte, RFC 5280 §4.2.1.3) is keyCertSign. The BIT STRING content
// is [unused-bit-count][data...]; a BIT STRING whose named bits stop
// before bit 5 simply does not assert keyCertSign — that is a valid
// decode of "no keyCertSign", not a parse error.
//
// Strict on the encoding itself: the value must be exactly one BIT
// STRING filling extnValue, the unused-bit count must be 0..7, must be 0
// when there are no data bytes, and the unused tail bits must be zero as
// DER requires.
bool DecodeKeyUsage(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element bits{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagBitString, &bits))
        return false;
    // KeyUsage is a NAMED BIT STRING, so trailing zero bits must not be
    // encoded — see ValidNamedBitStringContent.
    if (!ValidNamedBitStringContent(bits.value, bits.len))
        return false;
    const u8 unused = bits.value[0];

    bool key_cert_sign = false;
    bool crl_sign = false;
    if (bits.len >= 2)
    {
        // Bit 5 is keyCertSign, bit 6 is cRLSign (RFC 5280 §4.2.1.3).
        const u32 significant_bits = (bits.len - 1) * 8u - unused;
        if (significant_bits > 5)
            key_cert_sign = (bits.value[1] & 0x04) != 0; // 0x80 >> 5
        if (significant_bits > 6)
            crl_sign = (bits.value[1] & 0x02) != 0; // 0x80 >> 6
    }
    pc->ku_key_cert_sign = key_cert_sign;
    pc->ku_crl_sign = crl_sign;
    return true;
}

// ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId (OID).
bool DecodeExtendedKeyUsage(const Element& extn_value, bool critical, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &seq) || seq.len == 0)
        return false;
    u32 off = 0;
    u32 count = 0;
    u8 mask = 0;
    while (off < seq.len)
    {
        Element oid{};
        if (!ReadStrict(seq.value + off, seq.len - off, &oid) || !IsCanonicalOid(oid))
            return false;
        if (OidEquals(oid, kOidKpServerAuth, sizeof(kOidKpServerAuth)))
            mask = static_cast<u8>(mask | kEkuServerAuth);
        else if (OidEquals(oid, kOidKpClientAuth, sizeof(kOidKpClientAuth)))
            mask = static_cast<u8>(mask | kEkuClientAuth);
        else if (OidEquals(oid, kOidKpOcspSigning, sizeof(kOidKpOcspSigning)))
            mask = static_cast<u8>(mask | kEkuOcspSigning);
        else if (OidEquals(oid, kOidAnyExtendedKeyUsage, sizeof(kOidAnyExtendedKeyUsage)))
            mask = static_cast<u8>(mask | kEkuAny);
        ++count;
        off += oid.header_len + oid.len;
    }
    if (off != seq.len || count == 0)
        return false;
    pc->eku_critical = critical;
    pc->eku_mask = mask;
    return true;
}

// True when a GeneralName URI slice is a plain "http://" URL made of
// printable, non-space ASCII with a non-empty authority and a bounded
// length. Only these are surfaced as revocation pointers: an https://
// OCSP / CRL URL would need TLS to fetch, and a TLS handshake that needs a
// revocation check to complete a revocation check is unbounded recursion.
bool IsPlainHttpUri(const u8* v, u32 len)
{
    constexpr u32 kMaxUri = 255;
    constexpr char kPrefix[] = "http://";
    if (v == nullptr || len <= 7 || len > kMaxUri)
        return false;
    for (u32 i = 0; i < 7; ++i)
    {
        u8 c = v[i];
        if (c >= 'A' && c <= 'Z')
            c = static_cast<u8>(c + ('a' - 'A'));
        if (c != static_cast<u8>(kPrefix[i]))
            return false;
    }
    if (v[7] == '/' || v[7] == '?' || v[7] == '#')
        return false; // empty authority
    for (u32 i = 0; i < len; ++i)
    {
        if (v[i] <= 0x20 || v[i] >= 0x7F)
            return false;
    }
    return true;
}

// AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription
// AccessDescription ::= SEQUENCE { accessMethod OID, accessLocation GeneralName }
// Records the first id-ad-ocsp uniformResourceIdentifier [6] "http://" URL.
// Malformed input records nothing (revocation soft-fails as unavailable);
// it does NOT reject the certificate, matching the pre-existing treatment
// of this non-critical extension.
void DecodeAuthorityInfoAccess(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &seq) || seq.len == 0)
        return;
    u32 off = 0;
    while (off < seq.len)
    {
        Element ad{};
        if (!ReadStrict(seq.value + off, seq.len - off, &ad) || ad.tag != kTagSequence)
            return;
        off += ad.header_len + ad.len;
        Element method{};
        if (!ReadStrict(ad.value, ad.len, &method) || !IsCanonicalOid(method))
            return;
        const u32 loff = method.header_len + method.len;
        Element loc{};
        if (loff >= ad.len || !ReadStrict(ad.value + loff, ad.len - loff, &loc) ||
            loff + loc.header_len + loc.len != ad.len)
            return;
        if (pc->ocsp_url == nullptr && OidEquals(method, kOidAdOcsp, sizeof(kOidAdOcsp)) && loc.tag == 0x86 &&
            IsPlainHttpUri(loc.value, loc.len))
        {
            pc->ocsp_url = loc.value;
            pc->ocsp_url_len = loc.len;
        }
    }
}

// CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
// DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPT,
//                                  reasons [1] ReasonFlags OPT, cRLIssuer [2] GeneralNames OPT }
// DistributionPointName ::= CHOICE { fullName [0] GeneralNames, nameRelativeToCRLIssuer [1] RDN }
// Records the first fullName "http://" URI of a distribution point that
// carries NEITHER reasons NOR cRLIssuer: a reason-partitioned or indirect
// CRL would only prove non-revocation for a subset of reasons / a different
// issuer, which VerifyCrlForCert does not model. Malformed input records
// nothing (see DecodeAuthorityInfoAccess).
void DecodeCrlDistributionPoints(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &seq) || seq.len == 0)
        return;
    u32 off = 0;
    while (off < seq.len)
    {
        Element dp{};
        if (!ReadStrict(seq.value + off, seq.len - off, &dp) || dp.tag != kTagSequence)
            return;
        off += dp.header_len + dp.len;
        if (dp.len == 0)
            continue;
        Element dpn{};
        if (!ReadStrict(dp.value, dp.len, &dpn))
            return;
        // Only a lone distributionPoint field qualifies (no reasons / cRLIssuer).
        if (dpn.tag != 0xA0 || dpn.header_len + dpn.len != dp.len)
            continue;
        Element full{};
        if (!ReadExact(dpn.value, dpn.len, 0xA0, &full))
            continue; // nameRelativeToCRLIssuer [1] or malformed
        u32 goff = 0;
        while (goff < full.len)
        {
            Element gn{};
            if (!ReadStrict(full.value + goff, full.len - goff, &gn))
                return;
            goff += gn.header_len + gn.len;
            if (pc->crl_url == nullptr && gn.tag == 0x86 && IsPlainHttpUri(gn.value, gn.len))
            {
                pc->crl_url = gn.value;
                pc->crl_url_len = gn.len;
            }
        }
    }
}

// Features ::= SEQUENCE OF INTEGER (RFC 7633 sec. 4). Every INTEGER must be a
// minimal, non-negative DER INTEGER; status_request(5) sets must_staple.
// Returns false on any malformed shape - the caller rejects the cert, since
// dropping a must-staple obligation on a parse error would fail OPEN.
bool DecodeTlsFeature(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &seq))
        return false;
    u32 off = 0;
    while (off < seq.len)
    {
        Element in{};
        if (!ReadStrict(seq.value + off, seq.len - off, &in) || in.tag != kTagInteger || in.len == 0 || in.len > 4)
            return false;
        if ((in.value[0] & 0x80u) != 0)
            return false; // negative
        if (in.len > 1 && in.value[0] == 0x00 && (in.value[1] & 0x80u) == 0)
            return false; // non-minimal
        if (in.len == 1 && in.value[0] == kTlsFeatureStatusRequest)
            pc->must_staple = true;
        off += in.header_len + in.len;
    }
    return off == seq.len;
}

// Validate a GeneralSubtrees body (SEQUENCE SIZE (1..MAX) OF GeneralSubtree)
// inside NameConstraints ([0] permittedSubtrees / [1] excludedSubtrees).
bool ValidateGeneralSubtrees(const u8* buf, u32 len)
{
    using namespace duetos::crypto::asn1;
    if (len == 0)
        return false;
    u32 off = 0;
    u32 count = 0;
    while (off < len)
    {
        Element st{};
        if (!ReadStrict(buf + off, len - off, &st) || st.tag != kTagSequence || st.len == 0)
            return false;
        Element base{};
        if (!ReadStrict(st.value, st.len, &base))
            return false;
        // RFC 5280 §4.2.1.10: minimum DEFAULT 0 MUST be omitted in DER and
        // maximum MUST NOT be used.
        if (base.header_len + base.len != st.len)
            return false;
        switch (base.tag)
        {
        case 0x81: // rfc822Name
        case 0x82: // dNSName (may start with '.')
        case 0x86: // URI
            if (base.len == 0)
                return false;
            for (u32 i = 0; i < base.len; ++i)
                if (base.value[i] > 0x7F)
                    return false;
            break;
        case 0xA4: // directoryName
            if (!ValidateDerName(base.value, base.len, nullptr))
                return false;
            break;
        case 0x87: // iPAddress: 8 bytes (IPv4+mask) or 32 bytes (IPv6+mask)
            if (base.len != 8 && base.len != 32)
                return false;
            break;
        case 0x88: // registeredID
            if (!IsCanonicalOidBody(base.value, base.len))
                return false;
            break;
        default:
            return false;
        }
        ++count;
        off += st.header_len + st.len;
    }
    return off == len && count > 0;
}

// NameConstraints ::= SEQUENCE {
//     permittedSubtrees [0] IMPLICIT GeneralSubtrees OPTIONAL,
//     excludedSubtrees  [1] IMPLICIT GeneralSubtrees OPTIONAL
// }
// RFC 5280 §4.2.1.10 forbids an empty NameConstraints SEQUENCE (at least one
// of permittedSubtrees or excludedSubtrees MUST be present).
bool DecodeNameConstraints(const Element& extn_value, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ReadExact(extn_value.value, extn_value.len, kTagSequence, &seq) || seq.len == 0)
        return false;
    u32 off = 0;
    const u8* perm_val = nullptr;
    u32 perm_len = 0;
    const u8* excl_val = nullptr;
    u32 excl_len = 0;

    if (off < seq.len)
    {
        Element f{};
        if (!ReadStrict(seq.value + off, seq.len - off, &f))
            return false;
        if (f.tag == 0xA0) // [0] IMPLICIT GeneralSubtrees (constructed)
        {
            if (!ValidateGeneralSubtrees(f.value, f.len))
                return false;
            perm_val = f.value;
            perm_len = f.len;
            off += f.header_len + f.len;
        }
    }
    if (off < seq.len)
    {
        Element f{};
        if (!ReadStrict(seq.value + off, seq.len - off, &f))
            return false;
        if (f.tag != 0xA1) // [1] IMPLICIT GeneralSubtrees (constructed)
            return false;
        if (!ValidateGeneralSubtrees(f.value, f.len))
            return false;
        excl_val = f.value;
        excl_len = f.len;
        off += f.header_len + f.len;
    }
    if (off != seq.len || (perm_val == nullptr && excl_val == nullptr))
        return false;

    pc->nc_permitted_val = perm_val;
    pc->nc_permitted_len = perm_len;
    pc->nc_excluded_val = excl_val;
    pc->nc_excluded_len = excl_len;
    return true;
}

// Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER,
//                          critical BOOLEAN DEFAULT FALSE,
//                          extnValue OCTET STRING }
//
// Strict: exactly those fields, in that order, filling the SEQUENCE. The
// previous reader scanned forward for the first OCTET STRING and ignored
// everything else, which meant a malformed extension was silently
// SKIPPED rather than rejected — and a skipped extension is one that
// never gets marked as seen, so a following duplicate looked like a
// first occurrence. A shape we do not recognise is malformed DER here,
// not an extension to step over.
bool ParseExtension(const Element& ext, Element* oid, bool* critical, Element* extn_value)
{
    using namespace duetos::crypto::asn1;
    if (ext.tag != kTagSequence)
        return false;
    // extnID must be a CANONICAL OID — extension identity is decided by
    // comparing these bytes, so a non-minimal arc encoding would let one
    // extension wear two different byte strings. See IsCanonicalOid.
    if (!ReadStrict(ext.value, ext.len, oid) || !IsCanonicalOid(*oid))
        return false;
    u32 off = oid->header_len + oid->len;

    *critical = false;
    if (off >= ext.len)
        return false; // extnValue is mandatory
    Element f{};
    if (!ReadStrict(ext.value + off, ext.len - off, &f))
        return false;
    if (f.tag == kDerTagBoolean)
    {
        // Same rule as cA: `critical` is DEFAULT FALSE, so an explicit
        // FALSE must have been omitted and is refused here.
        if (!DerBooleanDefaultFalse(f, critical))
            return false;
        off += f.header_len + f.len;
        if (off >= ext.len)
            return false;
        if (!ReadStrict(ext.value + off, ext.len - off, &f))
            return false;
    }
    if (f.tag != kTagOctetString)
        return false;
    if (off + f.header_len + f.len != ext.len)
        return false; // trailing field after extnValue
    *extn_value = f;
    return true;
}

// Decode an `Extensions ::= SEQUENCE OF Extension` element. Returns
// false — and sets `pc->ext_error` — when the block is unusable:
//
//   - a malformed Extension (see ParseExtension),
//   - a DUPLICATE extnID (RFC 5280 §4.2: at most one instance of each).
//     The OID is marked seen BEFORE its value is parsed, so this holds
//     even when the first copy is the malformed one,
//   - a CRITICAL extension whose semantics this layer does not implement
//     (i.e. anything other than the three matched below).
//
// Duplicate detection is GENERIC: every extnID is checked, not just the
// three decoded below. "Nothing reads it, so a repeat is harmless" is
// the wrong test — it assumes this layer is the only consumer of the
// certificate, and it makes the rule depend on which extensions we
// happen to implement today. RFC 5280 §4.2 says at most one instance of
// each, full stop; a certificate that breaks that is ambiguous to
// SOMEONE, and ambiguity is the thing being refused here.
//
// Split out from ParseExtensionsFromTbs so the self-test can drive it
// with hand-built extension blobs (see x509_ext_vectors.h) — the
// dangerous inputs here are shapes, and shapes need no signing key.
bool DecodeExtensionSeq(const Element& ext_seq, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    if (ext_seq.tag != kTagSequence)
    {
        pc->ext_error = true;
        return false;
    }
    // Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension. An empty one is
    // not "a certificate with no extensions" — that is spelled by
    // omitting the [3] block entirely — it is a second encoding of the
    // same thing, so it is refused.
    if (ext_seq.len == 0)
    {
        pc->ext_error = true;
        return false;
    }

    // Every extnID seen so far, as slices into the DER. Because each was
    // validated canonical, bytewise equality IS OID equality. The cap is
    // a bound, not a policy: real certificates carry well under a dozen
    // extensions, and a certificate with more than this many is refused
    // rather than parsed with an incomplete duplicate check.
    constexpr u32 kMaxExtensions = 32;
    const u8* seen_oid[kMaxExtensions] = {};
    u32 seen_oid_len[kMaxExtensions] = {};
    u32 seen_count = 0;

    u32 xo = 0;
    while (xo < ext_seq.len)
    {
        Element ext{};
        if (!ReadStrict(ext_seq.value + xo, ext_seq.len - xo, &ext))
        {
            pc->ext_error = true;
            return false;
        }
        Element oid{};
        Element extn_value{};
        bool critical = false;
        if (!ParseExtension(ext, &oid, &critical, &extn_value))
        {
            pc->ext_error = true;
            return false;
        }

        // Generic duplicate check, BEFORE any value is looked at and for
        // EVERY extnID — recognised or not. Doing it here rather than in
        // the per-extension arms is what makes "seen" independent of
        // "decodable": a malformed first copy is still an occurrence.
        for (u32 s = 0; s < seen_count; ++s)
        {
            if (seen_oid_len[s] != oid.len)
                continue;
            u32 k = 0;
            while (k < oid.len && seen_oid[s][k] == oid.value[k])
                ++k;
            if (k == oid.len)
            {
                pc->ext_error = true; // duplicate extnID
                return false;
            }
        }
        if (seen_count >= kMaxExtensions)
        {
            pc->ext_error = true; // more extensions than we can dedupe
            return false;
        }
        seen_oid[seen_count] = oid.value;
        seen_oid_len[seen_count] = oid.len;
        ++seen_count;

        if (OidEquals(oid, kOidBasicConstraints, sizeof(kOidBasicConstraints)))
        {
            pc->bc_seen = true; // BEFORE the value is parsed
            if (!DecodeBasicConstraints(extn_value, pc))
            {
                pc->ext_error = true;
                return false;
            }
            pc->bc_valid = true;
        }
        else if (OidEquals(oid, kOidKeyUsage, sizeof(kOidKeyUsage)))
        {
            pc->ku_seen = true; // BEFORE the value is parsed
            if (!DecodeKeyUsage(extn_value, pc))
            {
                pc->ext_error = true;
                return false;
            }
            pc->ku_valid = true;
        }
        else if (OidEquals(oid, kOidSubjectAltName, sizeof(kOidSubjectAltName)))
        {
            pc->san_seen = true;
            if (!DecodeSubjectAltName(extn_value, pc))
            {
                pc->ext_error = true;
                return false;
            }
        }
        else if (OidEquals(oid, kOidExtKeyUsage, sizeof(kOidExtKeyUsage)))
        {
            pc->eku_seen = true;
            if (!DecodeExtendedKeyUsage(extn_value, critical, pc))
            {
                pc->ext_error = true;
                return false;
            }
            pc->eku_valid = true;
        }
        else if (OidEquals(oid, kOidNameConstraints, sizeof(kOidNameConstraints)))
        {
            pc->nc_seen = true;
            if (!DecodeNameConstraints(extn_value, pc))
            {
                pc->ext_error = true;
                return false;
            }
            pc->nc_valid = true;
        }
        else if (OidEquals(oid, kOidTlsFeature, sizeof(kOidTlsFeature)))
        {
            pc->tlsfeature_seen = true;
            if (!DecodeTlsFeature(extn_value, pc))
            {
                pc->ext_error = true;
                return false;
            }
        }
        else if (!critical && OidEquals(oid, kOidAuthorityInfoAccess, sizeof(kOidAuthorityInfoAccess)))
        {
            DecodeAuthorityInfoAccess(extn_value, pc);
        }
        else if (!critical && OidEquals(oid, kOidCrlDistributionPoints, sizeof(kOidCrlDistributionPoints)))
        {
            pc->crldp = extn_value.value;
            pc->crldp_len = extn_value.len;
            DecodeCrlDistributionPoints(extn_value, pc);
        }
        else if (critical)
        {
            // RFC 5280 §6.1.4(k): a certificate carrying a CRITICAL
            // extension the verifier does not recognise MUST be rejected.
            // Silently ignoring one is how a nameConstraints,
            // policyConstraints or inhibitAnyPolicy restriction gets
            // laundered away — the issuing CA marked it critical
            // precisely because honouring it is not optional.
            //
            // Every certificate embedded in this file (8 real roots, 2
            // synthetic roots, 1 intermediate, 3 leaves) carries critical
            // basicConstraints and/or keyUsage and nothing else critical.
            // Re-check that with tools/test/x509-embedded-extensions.py
            // before adding a trust anchor, or the new anchor will fail
            // closed at boot.
            pc->ext_error = true;
            return false;
        }
        // An unknown NON-critical extension is ignored, as RFC 5280
        // §4.2 directs — subjectKeyIdentifier / authorityKeyIdentifier /
        // certificatePolicies all land here on real-world certificates.

        xo += ext.header_len + ext.len;
    }
    // asn1::Read already refuses a child that overruns its cap, so `xo`
    // can only land exactly on the end. Kept as a cheap invariant guard:
    // if that guarantee ever weakens, this fails closed rather than
    // accepting a partially-walked extension block.
    if (xo != ext_seq.len)
    {
        pc->ext_error = true;
        return false;
    }
    return true;
}

// Walk TBSCertificate to find the v3 extensions block ([3] EXPLICIT,
// tag 0xA3) and decode the three extensions this layer needs:
// subjectAltName (hostname match), basicConstraints and keyUsage (the
// RFC 5280 §6.1.4 issuer constraints enforced by IsUsableIssuer).
//
// This re-walks the TBS rather than depending on crypto::x509 surfacing
// extensions (it does not). Every step is bounds-checked against the
// enclosing element so malformed/oversized lengths fail closed.
//
// Returns false when the certificate must be rejected outright. A TBS we
// cannot walk is one whose extension block we cannot rule out, so "I got
// lost" is a rejection, not a shrug: an absent [3] block is legitimately
// "no extensions" (v1/v2, or a v3 cert with none) and returns true with
// nothing seen, which leaves the cert unusable as an ISSUER but still
// valid as a leaf.
bool ParseExtensionsFromTbs(const Element& tbs, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    if (tbs.tag != kTagSequence)
    {
        pc->ext_error = true;
        return false;
    }

    // Step over the fixed TBS prefix to reach extensions:
    //   [0] version (opt) | serial | sigAlg | issuer | validity |
    //   subject | SPKI | [3] extensions (opt)
    u32 off = 0;
    Element e{};
    if (!ReadStrict(tbs.value, tbs.len, &e))
    {
        pc->ext_error = true;
        return false;
    }

    // Version ::= INTEGER { v1(0), v2(1), v3(2) }, [0] EXPLICIT, DEFAULT
    // v1 — so an ABSENT [0] means v1. RFC 5280 §4.1.2.9: extensions MUST
    // appear only in a v3 certificate. Enforced below, once we know
    // whether a [3] block is present; a v1/v2 certificate carrying
    // extensions is refused rather than having them honoured, because a
    // parser that respects the version would not see them at all.
    u8 version = 1;    // v1 unless [0] says otherwise
    if (e.tag == 0xA0) // [0] EXPLICIT version
    {
        Element ver{};
        // Exactly one INTEGER inside, DER-minimal, in range.
        if (!ReadExact(e.value, e.len, kTagInteger, &ver) || ver.len != 1 || ver.value[0] > 2)
        {
            pc->ext_error = true;
            return false;
        }
        // v1 spelled explicitly is the DEFAULT written longhand.
        if (ver.value[0] == 0)
        {
            pc->ext_error = true;
            return false;
        }
        version = static_cast<u8>(ver.value[0] + 1);
        off += e.header_len + e.len;
    }

    // Skip serial, sigAlg, issuer, validity, subject, SPKI (6 elements).
    for (u32 i = 0; i < 6; ++i)
    {
        if (off >= tbs.len || !ReadStrict(tbs.value + off, tbs.len - off, &e))
        {
            pc->ext_error = true;
            return false;
        }
        off += e.header_len + e.len;
    }

    // Validate the whole TBS tail, not just the part we want.
    //
    //   issuerUniqueID  [1] IMPLICIT UniqueIdentifier OPTIONAL  -- v2/v3
    //   subjectUniqueID [2] IMPLICIT UniqueIdentifier OPTIONAL  -- v2/v3
    //   extensions      [3] EXPLICIT Extensions      OPTIONAL   -- v3
    //
    // IMPLICIT tagging makes [1] and [2] PRIMITIVE (0x81, 0x82); EXPLICIT
    // makes [3] CONSTRUCTED (0xA3). Those are the only three fields that
    // may appear here, in that order, each at most once.
    //
    // Skipping anything that is not exactly 0xA3 was a hole, not a
    // shortcut. A primitive `0x83` is a malformed extensions block — but
    // the old walk stepped over it, so the certificate parsed as one with
    // NO extensions. That is not a harmless downgrade: no extensions
    // means no subjectAltName, and no subjectAltName re-enables the CN
    // fallback, so the field an attacker controls decides which name the
    // certificate is checked against. Anything unrecognised here is a
    // certificate we do not understand.
    u8 last_rank = 0; // 0 = nothing seen yet; ranks are 1/2/3
    while (off < tbs.len)
    {
        if (!ReadStrict(tbs.value + off, tbs.len - off, &e))
        {
            pc->ext_error = true;
            return false;
        }
        const u32 step = e.header_len + e.len;

        u8 rank = 0;
        switch (e.tag)
        {
        case 0x81: // [1] issuerUniqueID  (IMPLICIT BIT STRING, primitive)
            rank = 1;
            break;
        case 0x82: // [2] subjectUniqueID (IMPLICIT BIT STRING, primitive)
            rank = 2;
            break;
        case 0xA3: // [3] extensions      (EXPLICIT, constructed)
            rank = 3;
            break;
        default:
            // Includes a primitive 0x83, a constructed 0xA1/0xA2, and any
            // non-context-specific field.
            pc->ext_error = true;
            return false;
        }
        // Strictly increasing rank: enforces both the declared order and
        // uniqueness in one comparison.
        if (rank <= last_rank)
        {
            pc->ext_error = true;
            return false;
        }
        last_rank = rank;

        if (rank <= 2)
        {
            // RFC 5280 §4.1.2.8: the unique IDs require v2 or v3.
            if (version < 2)
            {
                pc->ext_error = true;
                return false;
            }
            // UniqueIdentifier ::= BIT STRING, IMPLICIT-tagged — the tag
            // is [1]/[2] but the CONTENT rules are still the BIT
            // STRING's. Accepting the field on tag alone would mean
            // waving through a structure whose encoding we never
            // checked, in the middle of a walk whose whole purpose is
            // that every byte of the tail is accounted for.
            if (!ValidBitStringContent(e.value, e.len))
            {
                pc->ext_error = true;
                return false;
            }
        }

        if (rank == 3)
        {
            // §4.1.2.9: extensions require v3.
            if (version != 3)
            {
                pc->ext_error = true;
                return false;
            }
            // [3] is the last field, so it must close out the TBS. A
            // second [3] is already impossible via the rank rule.
            if (off + step != tbs.len)
            {
                pc->ext_error = true;
                return false;
            }
            // The [3] wrapper holds exactly one SEQUENCE OF Extension,
            // exactly filling it.
            Element ext_seq{};
            if (!ReadExact(e.value, e.len, kTagSequence, &ext_seq))
            {
                pc->ext_error = true;
                return false;
            }
            if (!DecodeExtensionSeq(ext_seq, pc))
                return false;
        }
        off += step;
    }
    return true; // no [3] block: no extensions, nothing seen
}

enum class PssHashKind : u8
{
    Unsupported = 0,
    Sha256,
    Sha384,
    Sha512,
};

PssHashKind ClassifyPssHashAlgId(const Element& seq)
{
    using namespace duetos::crypto::asn1;
    if (seq.tag != kTagSequence || seq.len == 0)
        return PssHashKind::Unsupported;
    Element oid{};
    if (Read(seq.value, seq.len, &oid) != Status::Ok || oid.tag != kTagOid)
        return PssHashKind::Unsupported;
    PssHashKind kind = PssHashKind::Unsupported;
    if (OidEquals(oid, kOidSha256, sizeof(kOidSha256)))
        kind = PssHashKind::Sha256;
    else if (OidEquals(oid, kOidSha384, sizeof(kOidSha384)))
        kind = PssHashKind::Sha384;
    else if (OidEquals(oid, kOidSha512, sizeof(kOidSha512)))
        kind = PssHashKind::Sha512;
    else
        return PssHashKind::Unsupported;
    const u32 rest_off = oid.header_len + oid.len;
    if (rest_off == seq.len)
        return kind;
    Element param{};
    if (Read(seq.value + rest_off, seq.len - rest_off, &param) != Status::Ok)
        return PssHashKind::Unsupported;
    if (param.tag == 0x05 && param.len == 0 && (rest_off + param.header_len + param.len) == seq.len)
        return kind;
    return PssHashKind::Unsupported;
}

bool IsOptionalDerNullEnd(const Element& container, u32 off)
{
    using namespace duetos::crypto::asn1;
    if (off == container.len)
        return true;
    Element param{};
    if (Read(container.value + off, container.len - off, &param) != Status::Ok)
        return false;
    return param.tag == 0x05 && param.len == 0 && (off + param.header_len + param.len) == container.len;
}

// Strict RFC 4055 §3.1 parameter parser for id-RSASSA-PSS.
// Accepts SHA-256 (saltLen=32), SHA-384 (saltLen=48), or SHA-512
// (saltLen=64), requiring MGF1 with the exact same hash, saltLength == hLen,
// and trailerField == 1 (omitted DEFAULT or explicit 1). Omitted hash/mgf/
// salt parameters default to SHA-1 / 20 bytes in RFC 4055 and fail closed.
CertSigAlgo ClassifyRsaPssParams(const Element& algo, u32 params_off)
{
    using namespace duetos::crypto::asn1;
    if (params_off >= algo.len)
        return CertSigAlgo::Other;
    Element pseq{};
    if (Read(algo.value + params_off, algo.len - params_off, &pseq) != Status::Ok || pseq.tag != kTagSequence)
        return CertSigAlgo::Other;
    if (params_off + pseq.header_len + pseq.len != algo.len)
        return CertSigAlgo::Other;

    u32 off = 0;
    PssHashKind hash_kind = PssHashKind::Unsupported;
    bool seen_hash = false;
    bool seen_mgf = false;
    bool seen_salt = false;
    while (off < pseq.len)
    {
        Element field{};
        if (Read(pseq.value + off, pseq.len - off, &field) != Status::Ok)
            return CertSigAlgo::Other;
        if (field.tag == 0xA0 && !seen_hash && !seen_mgf && !seen_salt)
        {
            Element hseq{};
            if (!ReadExact(field.value, field.len, kTagSequence, &hseq))
                return CertSigAlgo::Other;
            hash_kind = ClassifyPssHashAlgId(hseq);
            if (hash_kind == PssHashKind::Unsupported)
                return CertSigAlgo::Other;
            seen_hash = true;
        }
        else if (field.tag == 0xA1 && seen_hash && !seen_mgf && !seen_salt)
        {
            Element mgf_seq{};
            if (!ReadExact(field.value, field.len, kTagSequence, &mgf_seq))
                return CertSigAlgo::Other;
            Element mgf_oid{};
            if (Read(mgf_seq.value, mgf_seq.len, &mgf_oid) != Status::Ok || mgf_oid.tag != kTagOid ||
                !OidEquals(mgf_oid, kOidMgf1, sizeof(kOidMgf1)))
                return CertSigAlgo::Other;
            const u32 mhash_off = mgf_oid.header_len + mgf_oid.len;
            if (mhash_off >= mgf_seq.len)
                return CertSigAlgo::Other;
            Element mgf_hash{};
            if (Read(mgf_seq.value + mhash_off, mgf_seq.len - mhash_off, &mgf_hash) != Status::Ok ||
                (mhash_off + mgf_hash.header_len + mgf_hash.len) != mgf_seq.len)
                return CertSigAlgo::Other;
            if (ClassifyPssHashAlgId(mgf_hash) != hash_kind)
                return CertSigAlgo::Other;
            seen_mgf = true;
        }
        else if (field.tag == 0xA2 && seen_hash && seen_mgf && !seen_salt)
        {
            u8 expected_salt = 0;
            if (hash_kind == PssHashKind::Sha256)
                expected_salt = 32u;
            else if (hash_kind == PssHashKind::Sha384)
                expected_salt = 48u;
            else if (hash_kind == PssHashKind::Sha512)
                expected_salt = 64u;
            Element salt_int{};
            if (!ReadExact(field.value, field.len, kTagInteger, &salt_int) || salt_int.len != 1 ||
                salt_int.value[0] != expected_salt)
                return CertSigAlgo::Other;
            seen_salt = true;
        }
        else if (field.tag == 0xA3 && seen_salt)
        {
            Element tr_int{};
            if (!ReadExact(field.value, field.len, kTagInteger, &tr_int) || tr_int.len != 1 || tr_int.value[0] != 1u)
                return CertSigAlgo::Other;
            if (off + field.header_len + field.len != pseq.len)
                return CertSigAlgo::Other;
        }
        else
        {
            return CertSigAlgo::Other;
        }
        off += field.header_len + field.len;
    }
    if (!seen_hash || !seen_mgf || !seen_salt || off != pseq.len)
        return CertSigAlgo::Other;

    if (hash_kind == PssHashKind::Sha256)
        return CertSigAlgo::RsaPssWithSha256;
    if (hash_kind == PssHashKind::Sha384)
        return CertSigAlgo::RsaPssWithSha384;
    if (hash_kind == PssHashKind::Sha512)
        return CertSigAlgo::RsaPssWithSha512;
    return CertSigAlgo::Other;
}

// Classify any DER AlgorithmIdentifier SEQUENCE into CertSigAlgo. Shared by
// X.509 certificates, RFC 5280 CRLs, and RFC 6960 OCSP BasicResponses.
CertSigAlgo ClassifyAlgorithmIdentifier(const Element& algo)
{
    using namespace duetos::crypto::asn1;
    if (algo.tag != kTagSequence || algo.len == 0)
        return CertSigAlgo::Other;
    Element oid{};
    if (Read(algo.value, algo.len, &oid) != Status::Ok || oid.tag != kTagOid)
        return CertSigAlgo::Other;
    const u32 param_off = oid.header_len + oid.len;
    if (OidEquals(oid, kOidSha256WithRsa, sizeof(kOidSha256WithRsa)) && IsOptionalDerNullEnd(algo, param_off))
        return CertSigAlgo::Sha256WithRsa;
    if (OidEquals(oid, kOidSha384WithRsa, sizeof(kOidSha384WithRsa)) && IsOptionalDerNullEnd(algo, param_off))
        return CertSigAlgo::Sha384WithRsa;
    if (OidEquals(oid, kOidSha512WithRsa, sizeof(kOidSha512WithRsa)) && IsOptionalDerNullEnd(algo, param_off))
        return CertSigAlgo::RsaWithSha512;
    if (OidEquals(oid, kOidRsaSsaPss, sizeof(kOidRsaSsaPss)))
        return ClassifyRsaPssParams(algo, param_off);
    // RFC 5758 §3.2: parameters MUST be omitted for ecdsa-with-SHA256/384/512.
    if (OidEquals(oid, kOidEcdsaSha256, sizeof(kOidEcdsaSha256)) && param_off == algo.len)
        return CertSigAlgo::EcdsaWithSha256;
    if (OidEquals(oid, kOidEcdsaSha384, sizeof(kOidEcdsaSha384)) && param_off == algo.len)
        return CertSigAlgo::EcdsaWithSha384;
    if (OidEquals(oid, kOidEcdsaSha512, sizeof(kOidEcdsaSha512)) && param_off == algo.len)
        return CertSigAlgo::EcdsaWithSha512;
    // RFC 8410 §3: parameters MUST be absent for id-Ed25519 (reject explicit NULL).
    if (OidEquals(oid, kOidEd25519, sizeof(kOidEd25519)) && param_off == algo.len)
        return CertSigAlgo::Ed25519;
    return CertSigAlgo::Other;
}

// Classify the outer signatureAlgorithm OID and enforce strict RFC 5280
// §4.1.1.2 / §4.1.2.3 byte-for-byte equality with inner TBS.signature.
CertSigAlgo ClassifySigAlgo(const ParsedCert& pc, const u8* der, u32 der_len)
{
    using namespace duetos::crypto::asn1;
    if (pc.base.tbs_sig_algo == nullptr || pc.base.outer_sig_algo == nullptr || pc.base.tbs_sig_algo_len == 0 ||
        pc.base.tbs_sig_algo_len != pc.base.outer_sig_algo_len)
        return CertSigAlgo::Other;
    for (u32 i = 0; i < pc.base.outer_sig_algo_len; ++i)
    {
        if (pc.base.tbs_sig_algo[i] != pc.base.outer_sig_algo[i])
            return CertSigAlgo::Other;
    }

    // Re-walk: outer SEQUENCE -> { tbs, signatureAlgorithm, signature }.
    Element outer{};
    if (Read(der, der_len, &outer) != Status::Ok || outer.tag != kTagSequence)
        return CertSigAlgo::Other;
    Element tbs{};
    if (Read(outer.value, outer.len, &tbs) != Status::Ok)
        return CertSigAlgo::Other;
    const u32 algo_off = tbs.header_len + tbs.len;
    if (algo_off >= outer.len)
        return CertSigAlgo::Other;
    Element algo{};
    if (Read(outer.value + algo_off, outer.len - algo_off, &algo) != Status::Ok || algo.tag != kTagSequence)
        return CertSigAlgo::Other;
    return ClassifyAlgorithmIdentifier(algo);
}

// Re-walk the TBS to its SubjectPublicKeyInfo and, if the algorithm is
// id-ecPublicKey with a namedCurve we support, parse the uncompressed EC
// point into pc->ec_point. Sets pc->ec_present on success. Leaves
// ec_present false (NOT an error) for RSA / unsupported-curve SPKIs —
// those go through the RSA path or fail closed downstream.
void ParseEcSpki(const Element& tbs, ParsedCert* pc)
{
    using namespace duetos::crypto::asn1;
    if (tbs.tag != kTagSequence)
        return;

    // Walk to the SPKI: skip [0] version (opt), serial, sigAlg, issuer,
    // validity, subject — SPKI is the 7th element (6th after version).
    u32 off = 0;
    Element e{};
    if (Read(tbs.value, tbs.len, &e) != Status::Ok)
        return;
    if (e.tag == 0xA0)
        off += e.header_len + e.len;
    for (u32 i = 0; i < 6; ++i) // serial, sigAlg, issuer, validity, subject, (then SPKI)
    {
        if (off >= tbs.len || Read(tbs.value + off, tbs.len - off, &e) != Status::Ok)
            return;
        if (i == 5)
            break; // e now holds the SPKI element
        off += e.header_len + e.len;
    }
    const Element& spki = e;
    if (spki.tag != kTagSequence)
        return;

    // SPKI ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }.
    Element algo{};
    if (Read(spki.value, spki.len, &algo) != Status::Ok || algo.tag != kTagSequence)
        return;
    Element algo_oid{};
    if (Read(algo.value, algo.len, &algo_oid) != Status::Ok || algo_oid.tag != kTagOid)
        return;
    if (!OidEquals(algo_oid, kOidEcPublicKey, sizeof(kOidEcPublicKey)))
        return; // not EC — RSA handled elsewhere.

    // The namedCurve OID is the second field of the EC AlgorithmIdentifier.
    const u32 curve_off = algo_oid.header_len + algo_oid.len;
    if (curve_off >= algo.len)
        return;
    Element curve_oid{};
    if (Read(algo.value + curve_off, algo.len - curve_off, &curve_oid) != Status::Ok || curve_oid.tag != kTagOid)
        return;
    duetos::net::ec::CurveId curve_id;
    if (OidEquals(curve_oid, kOidCurveP256, sizeof(kOidCurveP256)))
        curve_id = duetos::net::ec::CurveId::P256;
    else if (OidEquals(curve_oid, kOidCurveP384, sizeof(kOidCurveP384)))
        curve_id = duetos::net::ec::CurveId::P384;
    else if (OidEquals(curve_oid, kOidCurveP521, sizeof(kOidCurveP521)))
        curve_id = duetos::net::ec::CurveId::P521;
    else
        return; // Other curves unsupported — fail closed.

    // subjectPublicKey BIT STRING follows the algorithm.
    const u32 bs_off = algo.header_len + algo.len;
    if (bs_off >= spki.len)
        return;
    Element bitstr{};
    if (Read(spki.value + bs_off, spki.len - bs_off, &bitstr) != Status::Ok || bitstr.tag != kTagBitString ||
        bitstr.len < 2)
        return;
    if (bitstr.value[0] != 0x00) // no unused bits in an EC point BIT STRING
        return;

    // The remaining bytes are the SEC1 point (0x04 || X || Y).
    duetos::net::ec::Curve curve{};
    if (!duetos::net::ec::GetCurve(curve_id, &curve))
        return;
    duetos::net::ec::Point pt{};
    if (!duetos::net::ec::ParsePublicKey(curve, bitstr.value + 1, bitstr.len - 1, &pt))
        return; // bad length, not 0x04, off-curve -> fail closed.

    pc->ec_present = true;
    pc->ec_curve = curve_id;
    pc->ec_point = pt;
}

// Full parse: structural fields + validity Unix conversion + SAN.
bool ParseOne(const u8* der, u32 der_len, ParsedCert* pc)
{
    *pc = ParsedCert{};
    if (der == nullptr || der_len == 0 || der_len > kMaxCertDer)
        return false;

    if (duetos::crypto::x509::Parse(der, der_len, &pc->base) != duetos::crypto::x509::Status::Ok)
        return false;

    // Resolve validity to Unix seconds. The parser surfaces the raw
    // value bytes but not the tag, so re-read the validity Time TLVs
    // from the TBS to learn UTCTime vs GeneralizedTime. crypto::x509
    // stores the value slices; recover the tag from the byte before.
    // Cheaper and safer: re-walk validity here using the asn1 reader.
    using namespace duetos::crypto::asn1;
    Element outer{};
    if (Read(der, der_len, &outer) != Status::Ok || outer.tag != kTagSequence)
        return false;
    Element tbs{};
    if (Read(outer.value, outer.len, &tbs) != Status::Ok || tbs.tag != kTagSequence)
        return false;

    // Walk to the validity SEQUENCE (4th element after optional version).
    u32 off = 0;
    Element e{};
    if (Read(tbs.value, tbs.len, &e) != Status::Ok)
        return false;
    if (e.tag == 0xA0)
        off += e.header_len + e.len;
    for (u32 i = 0; i < 3; ++i) // serial, sigAlg, issuer
    {
        if (off >= tbs.len || Read(tbs.value + off, tbs.len - off, &e) != Status::Ok)
            return false;
        if (i == 2) // issuer Name: capture the full TLV slice
        {
            pc->issuer_dn = tbs.value + off;
            pc->issuer_dn_len = e.header_len + e.len;
        }
        off += e.header_len + e.len;
    }
    Element validity{};
    if (off >= tbs.len || Read(tbs.value + off, tbs.len - off, &validity) != Status::Ok || validity.tag != kTagSequence)
        return false;
    Element nb{};
    if (Read(validity.value, validity.len, &nb) != Status::Ok)
        return false;
    const u32 nb_step = nb.header_len + nb.len;
    Element na{};
    if (nb_step >= validity.len || Read(validity.value + nb_step, validity.len - nb_step, &na) != Status::Ok)
        return false;
    if (!ParseTime(nb.value, nb.len, nb.tag, &pc->not_before))
        return false;
    if (!ParseTime(na.value, na.len, na.tag, &pc->not_after))
        return false;
    if (pc->not_before > pc->not_after)
        return false;

    // subject Name: the element immediately after the validity SEQUENCE.
    const u32 subj_off = off + (validity.header_len + validity.len);
    Element subj{};
    if (subj_off < tbs.len && Read(tbs.value + subj_off, tbs.len - subj_off, &subj) == Status::Ok)
    {
        pc->subject_dn = tbs.value + subj_off;
        pc->subject_dn_len = subj.header_len + subj.len;
    }

    // An unusable extension block (malformed, duplicated, or carrying an
    // unrecognised critical extension) rejects the whole certificate.
    // Doing it HERE rather than only in IsUsableIssuer is what guarantees
    // such a cert can never be promoted to an issuer: it never reaches
    // `ok = true`, so Verify() drops it and TrustAnchorVerifies() skips
    // it, whatever else its bytes claim.
    if (!ParseExtensionsFromTbs(tbs, pc))
        return false;
    // EC public key (if this is an ECDSA cert) and outer signature-algo
    // classification (RSA or one of the two ECDSA shapes).
    ParseEcSpki(tbs, pc);
    pc->sig_algo = ClassifySigAlgo(*pc, der, der_len);
    pc->ok = true;
    return true;
}

// Verify RSA signatures over raw TBS bytes (PKCS#1 v1.5 SHA-256/384/512 and
// RSASSA-PSS SHA-256/384/512). Legacy sha1WithRSA fails closed.
bool VerifyRawSigRsa(const u8* tbs, u32 tbs_len, CertSigAlgo sig_algo, const u8* sig, u32 sig_len,
                     const duetos::crypto::RsaPublicKey& issuer_key)
{
    if (tbs == nullptr || tbs_len == 0 || sig == nullptr || sig_len == 0)
        return false;

    if (sig_algo == CertSigAlgo::Sha256WithRsa)
    {
        u8 digest[duetos::crypto::kSha256DigestBytes];
        duetos::crypto::Sha256Hash(tbs, tbs_len, digest);
        return duetos::crypto::RsaPkcs1V15Verify(issuer_key, sig, sig_len, duetos::crypto::kPkcs1Sha256DigestPrefix,
                                                 duetos::crypto::kPkcs1Sha256DigestPrefixLen, digest, sizeof(digest));
    }
    if (sig_algo == CertSigAlgo::Sha384WithRsa)
    {
        u8 digest[duetos::crypto::kSha384DigestBytes];
        duetos::crypto::Sha384Hash(tbs, tbs_len, digest);
        return duetos::crypto::RsaPkcs1V15Verify(issuer_key, sig, sig_len, duetos::crypto::kPkcs1Sha384DigestPrefix,
                                                 duetos::crypto::kPkcs1Sha384DigestPrefixLen, digest, sizeof(digest));
    }
    if (sig_algo == CertSigAlgo::RsaWithSha512)
    {
        u8 digest[duetos::crypto::kSha512DigestBytes];
        duetos::crypto::Sha512Hash(tbs, tbs_len, digest);
        return duetos::crypto::RsaVerifyPkcs1v15Sha512(issuer_key, sig, sig_len, digest, sizeof(digest));
    }
    if (sig_algo == CertSigAlgo::RsaPssWithSha256)
    {
        u8 digest[duetos::crypto::kSha256DigestBytes];
        duetos::crypto::Sha256Hash(tbs, tbs_len, digest);
        return duetos::crypto::RsaPssSha256Verify(issuer_key, sig, sig_len, digest, sizeof(digest));
    }
    if (sig_algo == CertSigAlgo::RsaPssWithSha384)
    {
        u8 digest[duetos::crypto::kSha384DigestBytes];
        duetos::crypto::Sha384Hash(tbs, tbs_len, digest);
        return duetos::crypto::RsaPssSha384Verify(issuer_key, sig, sig_len, digest, sizeof(digest));
    }
    if (sig_algo == CertSigAlgo::RsaPssWithSha512)
    {
        u8 digest[duetos::crypto::kSha512DigestBytes];
        duetos::crypto::Sha512Hash(tbs, tbs_len, digest);
        return duetos::crypto::RsaPssSha512Verify(issuer_key, sig, sig_len, digest, sizeof(digest));
    }
    return false;
}

// Pull the leading-zero-stripped INTEGER value out of one ASN.1 INTEGER
// element, into [*out, *out + *out_len). Returns false on a malformed or
// non-positive INTEGER. The slice borrows into the DER.
bool EcdsaIntField(const Element& integer, const u8** out, u32* out_len)
{
    if (integer.tag != duetos::crypto::asn1::kTagInteger || integer.len == 0)
        return false;
    const u8* v = integer.value;
    u32 n = integer.len;
    if (v[0] & 0x80)
        return false;
    if (n > 1 && v[0] == 0x00)
    {
        if ((v[1] & 0x80) == 0)
            return false; // DER: a pad byte only where the sign bit needs it (X.690 8.3.2)
        ++v;
        --n;
    }
    *out = v;
    *out_len = n;
    return true;
}

bool VerifyRawSigEc(const u8* tbs, u32 tbs_len, CertSigAlgo sig_algo, const u8* sig, u32 sig_len,
                    duetos::net::ec::CurveId issuer_curve, const duetos::net::ec::Point& issuer_point)
{
    if (tbs == nullptr || tbs_len == 0 || sig == nullptr || sig_len == 0)
        return false;

    u8 digest[duetos::crypto::kSha512DigestBytes];
    u32 digest_len = 0;
    if (sig_algo == CertSigAlgo::EcdsaWithSha256)
    {
        duetos::crypto::Sha256Hash(tbs, tbs_len, digest);
        digest_len = duetos::crypto::kSha256DigestBytes;
    }
    else if (sig_algo == CertSigAlgo::EcdsaWithSha384)
    {
        duetos::crypto::Sha384Hash(tbs, tbs_len, digest);
        digest_len = duetos::crypto::kSha384DigestBytes;
    }
    else if (sig_algo == CertSigAlgo::EcdsaWithSha512)
    {
        duetos::crypto::Sha512Hash(tbs, tbs_len, digest);
        digest_len = duetos::crypto::kSha512DigestBytes;
    }
    else
    {
        return false;
    }

    // Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 3279 2.2.3), one DER encoding per signature: the
    // SEQUENCE fills the BIT STRING, and r and s fill the SEQUENCE.
    using namespace duetos::crypto::asn1;
    Element sig_seq{};
    if (!ReadStrict(sig, sig_len, &sig_seq) || sig_seq.tag != kTagSequence ||
        sig_seq.header_len + sig_seq.len != sig_len)
        return false;
    Element r_int{};
    if (!ReadStrict(sig_seq.value, sig_seq.len, &r_int))
        return false;
    const u32 r_step = r_int.header_len + r_int.len;
    if (r_step >= sig_seq.len)
        return false;
    Element s_int{};
    if (!ReadStrict(sig_seq.value + r_step, sig_seq.len - r_step, &s_int) ||
        r_step + s_int.header_len + s_int.len != sig_seq.len)
        return false;

    const u8 *r_bytes = nullptr, *s_bytes = nullptr;
    u32 r_len = 0, s_len = 0;
    if (!EcdsaIntField(r_int, &r_bytes, &r_len) || !EcdsaIntField(s_int, &s_bytes, &s_len))
        return false;

    duetos::net::ec::Curve curve{};
    if (!duetos::net::ec::GetCurve(issuer_curve, &curve))
        return false;

    return duetos::net::ec::EcdsaVerify(curve, issuer_point, digest, digest_len, r_bytes, r_len, s_bytes, s_len);
}

bool VerifyRawSigEd25519(const u8* tbs, u32 tbs_len, CertSigAlgo sig_algo, const u8* sig, u32 sig_len,
                         const u8 issuer_pubkey[duetos::crypto::kEd25519PublicKeyBytes])
{
    if (tbs == nullptr || tbs_len == 0 || sig == nullptr)
        return false;
    if (sig_algo != CertSigAlgo::Ed25519)
        return false;
    if (sig_len != duetos::crypto::kEd25519SignatureBytes)
        return false;
    return duetos::crypto::Ed25519Verify(issuer_pubkey, tbs, tbs_len, sig);
}

bool VerifyRawSignature(const u8* tbs, u32 tbs_len, CertSigAlgo sig_algo, const u8* sig, u32 sig_len,
                        const ParsedCert& signer)
{
    switch (sig_algo)
    {
    case CertSigAlgo::Sha256WithRsa:
    case CertSigAlgo::Sha384WithRsa:
    case CertSigAlgo::RsaWithSha512:
    case CertSigAlgo::RsaPssWithSha256:
    case CertSigAlgo::RsaPssWithSha384:
    case CertSigAlgo::RsaPssWithSha512:
        return signer.base.subject_rsa_present &&
               VerifyRawSigRsa(tbs, tbs_len, sig_algo, sig, sig_len, signer.base.subject_rsa);
    case CertSigAlgo::EcdsaWithSha256:
    case CertSigAlgo::EcdsaWithSha384:
    case CertSigAlgo::EcdsaWithSha512:
        return signer.ec_present &&
               VerifyRawSigEc(tbs, tbs_len, sig_algo, sig, sig_len, signer.ec_curve, signer.ec_point);
    case CertSigAlgo::Ed25519:
        return signer.base.subject_ed25519_present &&
               VerifyRawSigEd25519(tbs, tbs_len, sig_algo, sig, sig_len, signer.base.subject_ed25519);
    case CertSigAlgo::Other:
    default:
        return false;
    }
}

u32 BigIntBitLengthLocal(const crypto::BigInt& x)
{
    if (x.used == 0u)
        return 0u;
    u32 top = x.limbs[x.used - 1u];
    u32 bits = (x.used - 1u) * 32u;
    while (top != 0u)
    {
        ++bits;
        top >>= 1u;
    }
    return bits;
}

// CA/Browser Forum Baseline Requirements 6.1.5: an RSA modulus of at least 2048 bits, leading zeros not counted.
constexpr u32 kMinRsaModulusBits = 2048;

bool RsaKeyTooShort(const ParsedCert& c)
{
    return c.base.subject_rsa_present && BigIntBitLengthLocal(c.base.subject_rsa.n) < kMinRsaModulusBits;
}

bool HasUsableKey(const ParsedCert& c)
{
    return (c.base.subject_rsa_present && !RsaKeyTooShort(c)) || c.ec_present || c.base.subject_ed25519_present;
}

bool DnEquals(const u8* a, u32 alen, const u8* b, u32 blen)
{
    if (a == nullptr || b == nullptr || alen == 0 || alen != blen)
        return false;
    for (u32 i = 0; i < alen; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

constinit u32 g_last_verify_sig_checks = 0u;

struct VerifyBudget
{
    u32 sig_checks = 0u;
    u32 rsa_work = 0u;
    bool exhausted = false;
};

struct VerifyBudgetRecorder
{
    const VerifyBudget* budget;
    explicit VerifyBudgetRecorder(const VerifyBudget* b) : budget(b)
    {
        __atomic_store_n(&g_last_verify_sig_checks, 0u, __ATOMIC_RELAXED);
    }
    ~VerifyBudgetRecorder() { __atomic_store_n(&g_last_verify_sig_checks, budget->sig_checks, __ATOMIC_RELAXED); }
    VerifyBudgetRecorder(const VerifyBudgetRecorder&) = delete;
    VerifyBudgetRecorder& operator=(const VerifyBudgetRecorder&) = delete;
};

bool ChargeSignatureBudget(CertSigAlgo sig_algo, const ParsedCert& issuer, VerifyBudget* budget)
{
    if (budget == nullptr)
        return true;
    if (budget->exhausted || budget->sig_checks >= kMaxHandshakeSigVerifies)
    {
        budget->exhausted = true;
        return false;
    }
    u32 rsa_cost = 0u;
    const bool is_rsa_sig = (sig_algo == CertSigAlgo::Sha256WithRsa || sig_algo == CertSigAlgo::Sha384WithRsa ||
                             sig_algo == CertSigAlgo::RsaWithSha512 || sig_algo == CertSigAlgo::RsaPssWithSha256 ||
                             sig_algo == CertSigAlgo::RsaPssWithSha384 || sig_algo == CertSigAlgo::RsaPssWithSha512);
    if (is_rsa_sig && issuer.base.subject_rsa_present)
    {
        const u32 ebits = BigIntBitLengthLocal(issuer.base.subject_rsa.e);
        const u32 nlimbs = issuer.base.subject_rsa.n.used;
        const u64 prod = static_cast<u64>(ebits) * static_cast<u64>(nlimbs);
        rsa_cost = (prod > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : static_cast<u32>(prod);
        if (rsa_cost > kMaxHandshakeRsaWork - budget->rsa_work)
        {
            budget->exhausted = true;
            return false;
        }
    }
    ++budget->sig_checks;
    budget->rsa_work += rsa_cost;
    return true;
}

bool VerifyRawSignatureBudgeted(const u8* tbs, u32 tbs_len, CertSigAlgo sig_algo, const u8* sig, u32 sig_len,
                                const ParsedCert& issuer, VerifyBudget* budget)
{
    if (!ChargeSignatureBudget(sig_algo, issuer, budget))
        return false;
    return VerifyRawSignature(tbs, tbs_len, sig_algo, sig, sig_len, issuer);
}

#if defined(DUETOS_HOST_TEST)
// Host-test-only memo of ONE successful (cert, issuer) signature check, used by
// the tls_revocation mutation sweeps where the leaf and issuer are fixed
// fixtures. Disabled by default; compiled out of the kernel build. The key is
// the full byte content (tbs, signature, issuer key bits, algo, curve), never
// a pointer, so a different cert or key can never hit. Only successes are
// stored, the budget charge still happens on a hit, and the first call after
// enabling always runs the real verify.
struct HostLeafMemo
{
    static constexpr u32 kTbsCap = 4096;
    static constexpr u32 kSigCap = 1024;
    static constexpr u32 kKeyCap = 1024;
    bool enabled = false;
    bool valid = false;
    int lock = 0;
    CertSigAlgo algo = CertSigAlgo::Other;
    bool ec_present = false;
    duetos::net::ec::CurveId curve = duetos::net::ec::CurveId::P256;
    u32 tbs_len = 0, sig_len = 0, key_len = 0;
    u8 tbs[kTbsCap];
    u8 sig[kSigCap];
    u8 key[kKeyCap];
};
HostLeafMemo g_host_leaf_memo;

bool HostMemoSame(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

bool HostMemoMatches(const ParsedCert& cert, const ParsedCert& issuer)
{
    const HostLeafMemo& m = g_host_leaf_memo;
    return m.valid && m.algo == cert.sig_algo && m.ec_present == issuer.ec_present && m.curve == issuer.ec_curve &&
           m.tbs_len == cert.base.tbs_len && m.sig_len == cert.base.signature_len &&
           m.key_len == issuer.base.spki_key_bits_len && HostMemoSame(m.tbs, cert.base.tbs, m.tbs_len) &&
           HostMemoSame(m.sig, cert.base.signature, m.sig_len) &&
           HostMemoSame(m.key, issuer.base.spki_key_bits, m.key_len);
}

void HostMemoStore(const ParsedCert& cert, const ParsedCert& issuer)
{
    HostLeafMemo& m = g_host_leaf_memo;
    if (cert.base.tbs_len > HostLeafMemo::kTbsCap || cert.base.signature_len > HostLeafMemo::kSigCap ||
        issuer.base.spki_key_bits_len > HostLeafMemo::kKeyCap || cert.base.tbs == nullptr ||
        cert.base.signature == nullptr || issuer.base.spki_key_bits == nullptr)
        return;
    m.algo = cert.sig_algo;
    m.ec_present = issuer.ec_present;
    m.curve = issuer.ec_curve;
    m.tbs_len = cert.base.tbs_len;
    m.sig_len = cert.base.signature_len;
    m.key_len = issuer.base.spki_key_bits_len;
    for (u32 i = 0; i < m.tbs_len; ++i)
        m.tbs[i] = cert.base.tbs[i];
    for (u32 i = 0; i < m.sig_len; ++i)
        m.sig[i] = cert.base.signature[i];
    for (u32 i = 0; i < m.key_len; ++i)
        m.key[i] = issuer.base.spki_key_bits[i];
    m.valid = true;
}

void HostMemoLock()
{
    while (__atomic_exchange_n(&g_host_leaf_memo.lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
    }
}
void HostMemoUnlock()
{
    __atomic_store_n(&g_host_leaf_memo.lock, 0, __ATOMIC_RELEASE);
}
#endif

bool IssuerSignsBudgeted(const ParsedCert& cert, const ParsedCert& issuer, VerifyBudget* budget)
{
    if (!DnEquals(cert.issuer_dn, cert.issuer_dn_len, issuer.subject_dn, issuer.subject_dn_len))
        return false;
#if defined(DUETOS_HOST_TEST)
    if (__atomic_load_n(&g_host_leaf_memo.enabled, __ATOMIC_ACQUIRE))
    {
        if (!ChargeSignatureBudget(cert.sig_algo, issuer, budget))
            return false;
        HostMemoLock();
        const bool hit = HostMemoMatches(cert, issuer);
        HostMemoUnlock();
        if (hit)
            return true;
        const bool ok = VerifyRawSignature(cert.base.tbs, cert.base.tbs_len, cert.sig_algo, cert.base.signature,
                                           cert.base.signature_len, issuer);
        if (ok)
        {
            HostMemoLock();
            HostMemoStore(cert, issuer);
            HostMemoUnlock();
        }
        return ok;
    }
#endif
    return VerifyRawSignatureBudgeted(cert.base.tbs, cert.base.tbs_len, cert.sig_algo, cert.base.signature,
                                      cert.base.signature_len, issuer, budget);
}

bool IssuerSigns(const ParsedCert& cert, const ParsedCert& issuer)
{
    return IssuerSignsBudgeted(cert, issuer, nullptr);
}

// Case-insensitive ASCII compare of a DNS label slice to a hostname
// span [hp, hp+hlen). Lengths must match.
bool DnsEqual(const u8* a, u32 alen, const char* hp, u32 hlen)
{
    if (alen != hlen)
        return false;
    for (u32 i = 0; i < alen; ++i)
    {
        u8 x = a[i];
        u8 y = static_cast<u8>(hp[i]);
        if (x >= 'A' && x <= 'Z')
            x = static_cast<u8>(x + 32);
        if (y >= 'A' && y <= 'Z')
            y = static_cast<u8>(y + 32);
        if (x != y)
            return false;
    }
    return true;
}

// Match one SAN dNSName pattern against the hostname. Supports a single
// leftmost "*." wildcard that matches exactly one label (RFC 6125):
// "*.example.com" matches "foo.example.com" but NOT "example.com" nor
// "a.b.example.com". A bare "*" or wildcard not in the leftmost label
// is rejected.
bool DnsNameMatches(const u8* pat, u32 patlen, const char* host, u32 hostlen)
{
    if (patlen == 0 || hostlen == 0)
        return false;

    // Wildcard form: must be exactly "*." prefix.
    if (pat[0] == '*')
    {
        if (patlen < 2 || pat[1] != '.')
            return false; // "*" alone or "*foo" — reject.
        // The wildcard covers the host's leftmost label. Find the first
        // dot in the host; the remainder (incl. the dot) must equal the
        // pattern remainder (incl. its dot).
        u32 hd = 0;
        while (hd < hostlen && host[hd] != '.')
            ++hd;
        if (hd == hostlen)
            return false; // host has no dot -> no label to consume.
        if (hd == 0)
            return false;                       // empty leftmost label.
        const char* host_rest = host + hd;      // points at '.'
        const u32 host_rest_len = hostlen - hd; // includes the dot
        const u8* pat_rest = pat + 1;           // points at '.'
        const u32 pat_rest_len = patlen - 1;    // includes the dot
        // Reject if the wildcard's tail itself contains another label
        // wildcard or the host remainder still has a wildcard-y char —
        // both spans are literal here, so just compare.
        return DnsEqual(pat_rest, pat_rest_len, host_rest, host_rest_len);
    }

    return DnsEqual(pat, patlen, host, hostlen);
}

// How a dialed host must be matched against a leaf certificate.
enum class HostLiteral : u8
{
    DnsName,   // a DNS name: dNSName SANs, else the CN
    IpAddress, // an IPv4 / IPv6 literal: iPAddress SANs only
    Malformed, // looks like an IP literal but does not parse: matches nothing
};

bool IsDecimalDigit(char c)
{
    return c >= '0' && c <= '9';
}

u32 HexDigitValue(char c)
{
    if (c >= '0' && c <= '9')
        return static_cast<u32>(c - '0');
    if (c >= 'a' && c <= 'f')
        return static_cast<u32>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return static_cast<u32>(c - 'A' + 10);
    return 0xFFu;
}

// Strict dotted-quad: exactly four decimal octets, each 0..255 with no
// leading zero ("010" is octal to some resolvers and decimal to others,
// so it is refused rather than guessed).
bool ParseIpv4Literal(const char* s, u32 len, u8 out[4])
{
    u32 part = 0;
    u32 i = 0;
    while (part < 4)
    {
        const u32 start = i;
        u32 value = 0;
        while (i < len && IsDecimalDigit(s[i]) && i - start < 3)
        {
            value = value * 10 + static_cast<u32>(s[i] - '0');
            ++i;
        }
        const u32 digits = i - start;
        if (digits == 0 || value > 255 || (digits > 1 && s[start] == '0'))
            return false;
        out[part++] = static_cast<u8>(value);
        if (part == 4)
            break;
        if (i >= len || s[i] != '.')
            return false;
        ++i;
    }
    return i == len;
}

// RFC 4291 §2.2 text form: up to eight 1-4 digit hex groups, at most one
// "::" standing for one or more zero groups, and an optional dotted-quad
// tail standing for the last two groups. Zone identifiers ("%eth0") are
// not part of a certificate identity and fail to parse.
bool ParseIpv6Literal(const char* s, u32 len, u8 out[16])
{
    u16 groups[8]{};
    u32 count = 0;
    i32 gap = -1; // group index where "::" sits
    u32 i = 0;
    if (len >= 1 && s[0] == ':')
    {
        if (len < 2 || s[1] != ':')
            return false;
        gap = 0;
        i = 2;
    }
    while (i < len)
    {
        if (count >= 8)
            return false;
        const u32 start = i;
        u32 value = 0;
        while (i < len && HexDigitValue(s[i]) != 0xFFu && i - start < 5)
        {
            value = (value << 4) | HexDigitValue(s[i]);
            ++i;
        }
        if (i < len && s[i] == '.')
        {
            // Embedded IPv4 tail: occupies the last two groups.
            u8 v4[4];
            if (count > 6 || !ParseIpv4Literal(s + start, len - start, v4))
                return false;
            groups[count++] = static_cast<u16>((u32(v4[0]) << 8) | v4[1]);
            groups[count++] = static_cast<u16>((u32(v4[2]) << 8) | v4[3]);
            i = len;
            break;
        }
        const u32 digits = i - start;
        if (digits == 0 || digits > 4)
            return false;
        groups[count++] = static_cast<u16>(value);
        if (i == len)
            break;
        if (s[i] != ':')
            return false;
        ++i;
        if (i < len && s[i] == ':')
        {
            if (gap >= 0)
                return false; // a second "::"
            gap = static_cast<i32>(count);
            ++i;
        }
        else if (i == len)
        {
            return false; // trailing single ':'
        }
    }
    u16 full[8]{};
    if (gap >= 0)
    {
        if (count > 7)
            return false; // "::" must stand for at least one group
        const u32 head = static_cast<u32>(gap);
        const u32 tail = count - head;
        for (u32 k = 0; k < head; ++k)
            full[k] = groups[k];
        for (u32 k = 0; k < tail; ++k)
            full[8 - tail + k] = groups[head + k];
    }
    else
    {
        if (count != 8)
            return false;
        for (u32 k = 0; k < 8; ++k)
            full[k] = groups[k];
    }
    for (u32 k = 0; k < 8; ++k)
    {
        out[2 * k] = static_cast<u8>(full[k] >> 8);
        out[2 * k + 1] = static_cast<u8>(full[k] & 0xFFu);
    }
    return true;
}

// Classify the dialed host. Anything with a ':' (or wrapped in "[...]")
// is an IPv6 literal attempt; anything made only of digits and dots is an
// IPv4 literal attempt (WHATWG's "ends in a number" rule: such a string is
// never a DNS name). An attempt that fails to parse is Malformed, not a
// DNS name, so "010.0.0.1" or "1.2.3.4.5" cannot reach the dNSName/CN
// paths and match a certificate that merely spells the same text.
HostLiteral ClassifyHost(const char* host, u32 hlen, u8 ip_out[16], u32* ip_len)
{
    *ip_len = 0;
    const char* s = host;
    u32 len = hlen;
    bool bracketed = false;
    if (len >= 2 && s[0] == '[' && s[len - 1] == ']')
    {
        bracketed = true;
        ++s;
        len -= 2;
    }
    bool has_colon = false;
    bool only_digits_dots = len > 0;
    for (u32 i = 0; i < len; ++i)
    {
        if (s[i] == ':')
            has_colon = true;
        if (!IsDecimalDigit(s[i]) && s[i] != '.')
            only_digits_dots = false;
    }
    if (bracketed || has_colon)
    {
        if (!ParseIpv6Literal(s, len, ip_out))
            return HostLiteral::Malformed;
        *ip_len = 16;
        return HostLiteral::IpAddress;
    }
    if (only_digits_dots)
    {
        if (!ParseIpv4Literal(s, len, ip_out))
            return HostLiteral::Malformed;
        *ip_len = 4;
        return HostLiteral::IpAddress;
    }
    return HostLiteral::DnsName;
}

bool IpSanEquals(const u8* san, u32 san_len, const u8* ip, u32 ip_len)
{
    if (san == nullptr || san_len != ip_len)
        return false;
    for (u32 i = 0; i < ip_len; ++i)
        if (san[i] != ip[i])
            return false;
    return true;
}

// RFC 6125 §6.2.1 + RFC 2818 §3.1: an IP-literal host matches ONLY an
// iPAddress SAN, octet-exact (4 bytes for IPv4, 16 for IPv6). It never
// matches a dNSName that spells the address and never falls back to the
// CN, even when the certificate has no SAN at all.
bool IpHostMatches(const ParsedCert& leaf, const u8* ip, u32 ip_len)
{
    if (!leaf.san_seen)
        return false;
    for (u32 i = 0; i < leaf.san_ip_count; ++i)
        if (IpSanEquals(leaf.san_ip[i], leaf.san_ip_len[i], ip, ip_len))
            return true;
    // Same overflow walk as the dNSName path: entries past kMaxSan were
    // validated by ParseSan but not recorded.
    if (leaf.san_ip_count >= ParsedCert::kMaxSan && leaf.san_seq_value != nullptr)
    {
        u32 go = 0;
        while (go < leaf.san_seq_len)
        {
            Element gn{};
            if (!ReadStrict(leaf.san_seq_value + go, leaf.san_seq_len - go, &gn))
                return false;
            if (gn.tag == 0x87 && IpSanEquals(gn.value, gn.len, ip, ip_len))
                return true;
            go += gn.header_len + gn.len;
        }
    }
    return false;
}

bool HostMatches(const ParsedCert& leaf, const char* hostname)
{
    if (hostname == nullptr || hostname[0] == '\0')
        return false;
    u32 hlen = 0;
    while (hostname[hlen] != '\0')
        ++hlen;

    u8 ip[16]{};
    u32 ip_len = 0;
    const HostLiteral kind = ClassifyHost(hostname, hlen, ip, &ip_len);
    if (kind == HostLiteral::Malformed)
        return false;
    if (kind == HostLiteral::IpAddress)
        return IpHostMatches(leaf, ip, ip_len);

    // RFC 6125 §6.4.4 / RFC 2818: when a subjectAltName extension is
    // PRESENT, the CN is not consulted at all.
    //
    // The gate is `san_seen`, not `san_count`. Keying it on the number of
    // dNSName entries reopens the fallback for a SAN that carries only
    // non-dNSName names (an rfc822Name or iPAddress, say): the extension
    // is present, we find no dNSName, and the old code would then match
    // the hostname against the CN — the exact substitution SAN exists to
    // stop. A SAN with no usable dNSName means "this certificate names no
    // DNS host", which is a refusal, not a reason to look elsewhere.
    if (leaf.san_seen)
    {
        for (u32 i = 0; i < leaf.san_count; ++i)
            if (DnsNameMatches(leaf.san_dns[i], leaf.san_dns_len[i], hostname, hlen))
                return true;
        // Walk the full validated SAN sequence when a certificate carries more
        // than kMaxSan dNSName entries so valid hosts at index >= kMaxSan match.
        if (leaf.san_count >= ParsedCert::kMaxSan && leaf.san_seq_value != nullptr)
        {
            u32 go = 0;
            while (go < leaf.san_seq_len)
            {
                Element gn{};
                if (!ReadStrict(leaf.san_seq_value + go, leaf.san_seq_len - go, &gn))
                    return false;
                if (gn.tag == 0x82 && DnsNameMatches(gn.value, gn.len, hostname, hlen))
                    return true;
                go += gn.header_len + gn.len;
            }
        }
        return false;
    }

    // CN fallback (with wildcard support).
    if (leaf.base.subject_cn != nullptr && leaf.base.subject_cn_len > 0)
        return DnsNameMatches(leaf.base.subject_cn, leaf.base.subject_cn_len, hostname, hlen);
    return false;
}

// RFC 5280 §6.1.4(n) + §6.1.3(a)(4): a certificate may be used to issue
// ANOTHER certificate only when it is a CA certificate. Without this
// check any end-entity certificate — one that any public CA will hand
// to anyone who proves control of a single domain — can be presented as
// an intermediate and used to mint a chain for an arbitrary hostname.
// That is the classic "Basic Constraints" bypass (CVE-2002-0862 class),
// and it is a total defeat of the HTTPS trust decision.
//
// `certs_below` is the number of non-self-issued certificates that
// follow this one in the path (0 for the issuer of the leaf), which is
// what pathLenConstraint bounds.
//
// Fail-closed shape:
//   - any extension-block error -> not an issuer. ParseOne already
//     rejects these certs; the check is repeated here so the predicate is
//     correct on its own and stays correct if a future caller reaches it
//     by another route.
//   - basicConstraints ABSENT  -> not an issuer. RFC 5280 §4.2.1.9
//     requires cA certificates to carry it; a cert without it (v1, or a
//     plain end-entity) never signs another cert here.
//   - basicConstraints SEEN but not VALID -> not an issuer. A value we
//     could not decode is not a value that says cA TRUE.
//   - cA = FALSE               -> not an issuer.
//   - keyUsage present without keyCertSign -> not an issuer (§4.2.1.3).
//     keyUsage ABSENT places no restriction, per the same section; a
//     keyUsage present but undecodable permits nothing.
//   - pathLenConstraint < certs_below -> not an issuer.
bool IsUsableIssuer(const ParsedCert& c, u32 certs_below)
{
    if (c.ext_error)
        return false;
    if (!c.bc_seen || !c.bc_valid || !c.bc_is_ca)
        return false;
    if (c.ku_seen && (!c.ku_valid || !c.ku_key_cert_sign))
        return false;
    if (c.bc_path_len_present && certs_below > c.bc_path_len)
        return false;
    return true;
}

bool WithinValidity(const ParsedCert& c, u64 now_unix)
{
    if (c.not_before == ParsedCert::kBadTime || c.not_after == ParsedCert::kBadTime)
        return false;
    return now_unix >= c.not_before && now_unix <= c.not_after;
}

// Enforce ExtendedKeyUsage (RFC 5280 §4.2.1.12). When an EKU extension is
// present on a leaf or CA certificate, the requested purpose OID (or
// anyExtendedKeyUsage) MUST be permitted — fail closed otherwise.
bool EkuPermits(const ParsedCert& c, KeyPurpose purpose)
{
    if (!c.eku_seen)
        return true;
    if (!c.eku_valid)
        return false;
    if (purpose == KeyPurpose::Any)
        return true;
    if ((c.eku_mask & kEkuAny) != 0)
        return true;
    switch (purpose)
    {
    case KeyPurpose::ServerAuth:
        return (c.eku_mask & kEkuServerAuth) != 0;
    case KeyPurpose::ClientAuth:
        return (c.eku_mask & kEkuClientAuth) != 0;
    case KeyPurpose::OcspSigning:
        return (c.eku_mask & kEkuOcspSigning) != 0;
    case KeyPurpose::Any:
        return true;
    }
    return false;
}

// Case-insensitive ASCII equality between two byte slices.
bool AsciiEq(const u8* a, u32 alen, const u8* b, u32 blen)
{
    if (alen != blen)
        return false;
    for (u32 i = 0; i < alen; ++i)
    {
        u8 x = a[i];
        u8 y = b[i];
        if (x >= 'A' && x <= 'Z')
            x = static_cast<u8>(x + 32);
        if (y >= 'A' && y <= 'Z')
            y = static_cast<u8>(y + 32);
        if (x != y)
            return false;
    }
    return true;
}

// RFC 5280 §4.2.1.10 dNSName constraint match.
//   - Constraint "example.com" matches "example.com" and "*.example.com" /
//     "a.example.com" (at a label boundary), NOT "notexample.com".
//   - Constraint ".example.com" (leading dot) matches subdomains only
//     ("a.example.com", "*.example.com"), NOT "example.com".
//   - For excludedSubtrees, a wildcard leaf "*.example.com" also collides with
//     an excluded subdomain like "bad.example.com" (fail closed).
bool DnsMatchesConstraint(const u8* name, u32 name_len, const u8* constraint, u32 constraint_len, bool for_excluded)
{
    if (name == nullptr || constraint == nullptr || name_len == 0 || constraint_len == 0)
        return false;

    const bool is_wild = (name_len >= 2 && name[0] == '*' && name[1] == '.');
    if (is_wild)
    {
        const u8* bare = name + 2;
        const u32 bare_len = name_len - 2;
        if (bare_len == 0)
            return false;
        // "*.example.com" falls under constraint ".example.com" or "example.com"
        // or ".com" or "com".
        if (constraint[0] == '.')
        {
            if (name_len - 1 >= constraint_len &&
                AsciiEq(name + (name_len - constraint_len), constraint_len, constraint, constraint_len))
                return true;
        }
        else
        {
            if (AsciiEq(bare, bare_len, constraint, constraint_len))
                return true;
            if (bare_len > constraint_len && bare[bare_len - constraint_len - 1] == '.' &&
                AsciiEq(bare + (bare_len - constraint_len), constraint_len, constraint, constraint_len))
                return true;
        }
        // Fail-closed excluded overlap: if constraint is "sub.example.com",
        // "*.example.com" could match it!
        if (for_excluded)
        {
            const u8* c = (constraint[0] == '.') ? (constraint + 1) : constraint;
            const u32 clen = (constraint[0] == '.') ? (constraint_len - 1) : constraint_len;
            if (clen > bare_len && c[clen - bare_len - 1] == '.' &&
                AsciiEq(c + (clen - bare_len), bare_len, bare, bare_len))
                return true;
        }
        return false;
    }

    if (constraint[0] == '.')
    {
        return name_len > constraint_len &&
               AsciiEq(name + (name_len - constraint_len), constraint_len, constraint, constraint_len);
    }
    if (AsciiEq(name, name_len, constraint, constraint_len))
        return true;
    return name_len > constraint_len && name[name_len - constraint_len - 1] == '.' &&
           AsciiEq(name + (name_len - constraint_len), constraint_len, constraint, constraint_len);
}

// RFC 5280 §4.2.1.10 iPAddress CIDR mask match.
bool IpMatchesConstraint(const u8* ip, u32 ip_len, const u8* constraint, u32 constraint_len)
{
    if (ip == nullptr || constraint == nullptr)
        return false;
    if ((ip_len != 4 && ip_len != 16) || constraint_len != ip_len * 2u)
        return false;
    for (u32 i = 0; i < ip_len; ++i)
    {
        const u8 mask = constraint[ip_len + i];
        if ((ip[i] & mask) != (constraint[i] & mask))
            return false;
    }
    return true;
}

bool IsStringTag(u8 tag)
{
    using namespace duetos::crypto::asn1;
    // RFC 5280 DirectoryString / IA5String / VisibleString / TeletexString (T61String).
    constexpr u8 kTagTeletexString = 0x14;
    constexpr u8 kTagVisibleString = 0x1A;
    return tag == kTagPrintableString || tag == kTagUtf8String || tag == kTagIa5String || tag == kTagTeletexString ||
           tag == kTagVisibleString;
}

// Verify every ATV inside a validated DER Name uses a supported string tag so
// unsupported encodings (e.g. BMPString/UniversalString) can never bypass
// directoryName excludedSubtrees via tag substitution.
bool ValidateConstrainedDerName(const u8* buf, u32 len)
{
    using namespace duetos::crypto::asn1;
    Element seq{};
    if (!ValidateDerName(buf, len, &seq))
        return false;
    u32 off = 0;
    while (off < seq.len)
    {
        Element rdn{};
        if (!ReadStrict(seq.value + off, seq.len - off, &rdn) || rdn.tag != kTagSet || rdn.len == 0)
            return false;
        u32 aoff = 0;
        while (aoff < rdn.len)
        {
            Element atv{};
            if (!ReadStrict(rdn.value + aoff, rdn.len - aoff, &atv) || atv.tag != kTagSequence)
                return false;
            Element oid{};
            if (!ReadStrict(atv.value, atv.len, &oid) || oid.tag != kTagOid)
                return false;
            const u32 voff = oid.header_len + oid.len;
            Element val{};
            if (voff >= atv.len || !ReadStrict(atv.value + voff, atv.len - voff, &val) ||
                voff + val.header_len + val.len != atv.len)
                return false;
            if (!IsStringTag(val.tag))
                return false;
            aoff += atv.header_len + atv.len;
        }
        off += rdn.header_len + rdn.len;
    }
    return true;
}

// True if `ca` defines any permitted or excluded NameConstraints subtree for `tag`.
bool CaConstrainsNameTag(const ParsedCert& ca, u8 tag)
{
    using namespace duetos::crypto::asn1;
    auto has_tag = [tag](const u8* buf, u32 len) -> bool
    {
        if (buf == nullptr || len == 0)
            return false;
        u32 off = 0;
        while (off < len)
        {
            Element st{}, base{};
            if (!ReadStrict(buf + off, len - off, &st) || !ReadStrict(st.value, st.len, &base))
                return true; // malformed -> fail closed as constrained
            if (base.tag == tag)
                return true;
            off += st.header_len + st.len;
        }
        return false;
    };
    return has_tag(ca.nc_excluded_val, ca.nc_excluded_len) || has_tag(ca.nc_permitted_val, ca.nc_permitted_len);
}

// True if a validated DER Name contains legacy PKCS#9 emailAddress (1.2.840.113549.1.9.1).
bool DerNameHasEmailAddress(const u8* buf, u32 len)
{
    using namespace duetos::crypto::asn1;
    static constexpr u8 kOidEmailAddress[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01};
    Element seq{};
    if (!ValidateDerName(buf, len, &seq))
        return true; // malformed -> fail closed
    u32 off = 0;
    while (off < seq.len)
    {
        Element rdn{};
        if (!ReadStrict(seq.value + off, seq.len - off, &rdn) || rdn.tag != kTagSet)
            return true;
        u32 aoff = 0;
        while (aoff < rdn.len)
        {
            Element atv{}, oid{};
            if (!ReadStrict(rdn.value + aoff, rdn.len - aoff, &atv) || atv.tag != kTagSequence ||
                !ReadStrict(atv.value, atv.len, &oid) || oid.tag != kTagOid)
                return true;
            if (OidEquals(oid, kOidEmailAddress, sizeof(kOidEmailAddress)))
                return true;
            aoff += atv.header_len + atv.len;
        }
        off += rdn.header_len + rdn.len;
    }
    return false;
}

// Compare two DER AttributeTypeAndValue SEQUENCEs.
bool AtvMatches(const Element& a, const Element& b)
{
    using namespace duetos::crypto::asn1;
    Element oid_a{}, oid_b{};
    if (!ReadStrict(a.value, a.len, &oid_a) || !ReadStrict(b.value, b.len, &oid_b))
        return false;
    if (oid_a.tag != kTagOid || oid_b.tag != kTagOid || oid_a.len != oid_b.len)
        return false;
    for (u32 i = 0; i < oid_a.len; ++i)
    {
        if (oid_a.value[i] != oid_b.value[i])
            return false;
    }
    const u32 va_off = oid_a.header_len + oid_a.len;
    const u32 vb_off = oid_b.header_len + oid_b.len;
    if (va_off >= a.len || vb_off >= b.len)
        return false;
    Element va{}, vb{};
    if (!ReadStrict(a.value + va_off, a.len - va_off, &va) || !ReadStrict(b.value + vb_off, b.len - vb_off, &vb))
        return false;
    if (va_off + va.header_len + va.len != a.len || vb_off + vb.header_len + vb.len != b.len)
        return false;
    if (IsStringTag(va.tag) && IsStringTag(vb.tag))
        return AsciiEq(va.value, va.len, vb.value, vb.len);
    if (va.tag != vb.tag || va.len != vb.len)
        return false;
    for (u32 i = 0; i < va.len; ++i)
    {
        if (va.value[i] != vb.value[i])
            return false;
    }
    return true;
}

// Compare two RDN SET elements (same number of ATVs, each ATV matched).
bool RdnSetMatches(const Element& a, const Element& b)
{
    using namespace duetos::crypto::asn1;
    u32 oa = 0;
    u32 ob = 0;
    while (oa < a.len && ob < b.len)
    {
        Element ea{}, eb{};
        if (!ReadStrict(a.value + oa, a.len - oa, &ea) || !ReadStrict(b.value + ob, b.len - ob, &eb))
            return false;
        if (ea.tag != kTagSequence || eb.tag != kTagSequence)
            return false;
        if (!AtvMatches(ea, eb))
            return false;
        oa += ea.header_len + ea.len;
        ob += eb.header_len + eb.len;
    }
    return oa == a.len && ob == b.len;
}

// RFC 5280 §4.2.1.10 directoryName subtree match: `constraint_tlv` is a DER
// Name SEQUENCE (header+body); matches `target_tlv` iff every RDN in
// `constraint` matches the corresponding prefix RDN of `target`.
bool DirectoryNameMatchesPrefix(const u8* constraint_tlv, u32 constraint_len, const u8* target_tlv, u32 target_len)
{
    using namespace duetos::crypto::asn1;
    if (constraint_tlv == nullptr || target_tlv == nullptr || constraint_len == 0 || target_len == 0)
        return false;
    Element cseq{}, tseq{};
    if (!ReadExact(constraint_tlv, constraint_len, kTagSequence, &cseq) ||
        !ReadExact(target_tlv, target_len, kTagSequence, &tseq))
        return false;
    if (cseq.len == 0 || tseq.len == 0)
        return false;
    u32 oc = 0;
    u32 ot = 0;
    while (oc < cseq.len)
    {
        if (ot >= tseq.len)
            return false; // target has fewer RDNs than constraint prefix
        Element crdn{}, trdn{};
        if (!ReadStrict(cseq.value + oc, cseq.len - oc, &crdn) || crdn.tag != kTagSet)
            return false;
        if (!ReadStrict(tseq.value + ot, tseq.len - ot, &trdn) || trdn.tag != kTagSet)
            return false;
        if (!RdnSetMatches(crdn, trdn))
            return false;
        oc += crdn.header_len + crdn.len;
        ot += trdn.header_len + trdn.len;
    }
    return true;
}

// Check a single leaf name (tag 0x82 dNSName, 0x87 iPAddress, 0xA4
// directoryName, or unsupported constrained tags 0x81/0x86/0x88) against a
// CA's NameConstraints.
bool NameSatisfiesCaConstraints(const ParsedCert& ca, u8 name_tag, const u8* val, u32 len)
{
    using namespace duetos::crypto::asn1;
    // Fail closed if the CA constrains an unsupported GeneralName form (e.g.
    // rfc822Name 0x81, URI 0x86, registeredID 0x88) that appears in the leaf.
    if (name_tag != 0x82 && name_tag != 0x87 && name_tag != 0xA4)
    {
        return !CaConstrainsNameTag(ca, name_tag);
    }

    // For directoryName constraints, reject non-strict DNs or unsupported ATV
    // string tags so tag substitution / malformed DNs cannot evade excludedSubtrees.
    if (name_tag == 0xA4 && CaConstrainsNameTag(ca, 0xA4))
    {
        if (!ValidateConstrainedDerName(val, len))
            return false;
    }

    // 1. Check excludedSubtrees: ANY match rejects (fail closed).
    if (ca.nc_excluded_val != nullptr && ca.nc_excluded_len > 0)
    {
        u32 off = 0;
        while (off < ca.nc_excluded_len)
        {
            Element st{}, base{};
            if (!ReadStrict(ca.nc_excluded_val + off, ca.nc_excluded_len - off, &st) ||
                !ReadStrict(st.value, st.len, &base))
                return false;
            if (base.tag == name_tag)
            {
                if (name_tag == 0x82 && DnsMatchesConstraint(val, len, base.value, base.len, true))
                    return false;
                if (name_tag == 0x87 && IpMatchesConstraint(val, len, base.value, base.len))
                    return false;
                if (name_tag == 0xA4)
                {
                    if (!ValidateConstrainedDerName(base.value, base.len))
                        return false;
                    if (DirectoryNameMatchesPrefix(base.value, base.len, val, len))
                        return false;
                }
            }
            off += st.header_len + st.len;
        }
    }

    // 2. Check permittedSubtrees: if the CA specifies >= 1 permitted subtree of
    // this name type, the name MUST match at least one of them.
    if (ca.nc_permitted_val != nullptr && ca.nc_permitted_len > 0)
    {
        bool has_type_constraint = false;
        bool matched = false;
        u32 off = 0;
        while (off < ca.nc_permitted_len)
        {
            Element st{}, base{};
            if (!ReadStrict(ca.nc_permitted_val + off, ca.nc_permitted_len - off, &st) ||
                !ReadStrict(st.value, st.len, &base))
                return false;
            if (base.tag == name_tag)
            {
                has_type_constraint = true;
                if (name_tag == 0x82 && DnsMatchesConstraint(val, len, base.value, base.len, false))
                    matched = true;
                else if (name_tag == 0x87 && IpMatchesConstraint(val, len, base.value, base.len))
                    matched = true;
                else if (name_tag == 0xA4)
                {
                    if (!ValidateConstrainedDerName(base.value, base.len))
                        return false;
                    if (DirectoryNameMatchesPrefix(base.value, base.len, val, len))
                        matched = true;
                }
            }
            off += st.header_len + st.len;
        }
        if (has_type_constraint && !matched)
            return false;
    }
    return true;
}

// Enforce a CA certificate's NameConstraints against the leaf certificate
// (RFC 5280 §6.1.3(b)-(c)): checks every SAN entry (including failing closed
// on constrained rfc822Name/URI/registeredID), the leaf's subject DN (against
// directoryName and legacy emailAddress constraints), and subject CN (when
// SAN is absent, against dNSName constraints).
bool CheckCaNameConstraints(const ParsedCert& ca, const ParsedCert& leaf)
{
    using namespace duetos::crypto::asn1;
    if (!ca.nc_seen)
        return true;
    if (!ca.nc_valid)
        return false;

    // Check leaf subject DN (if non-empty SEQUENCE): require strict DER Name
    // whenever the CA carries NameConstraints so malformed subject DNs cannot
    // silently bypass excludedSubtrees.
    if (leaf.subject_dn != nullptr && leaf.subject_dn_len > 2)
    {
        if (!ValidateDerName(leaf.subject_dn, leaf.subject_dn_len, nullptr))
            return false;
        if (!NameSatisfiesCaConstraints(ca, 0xA4, leaf.subject_dn, leaf.subject_dn_len))
            return false;
        if (CaConstrainsNameTag(ca, 0x81) && DerNameHasEmailAddress(leaf.subject_dn, leaf.subject_dn_len))
            return false;
    }

    // Check all SAN entries (walking full validated SAN sequence so >16 entries
    // cannot bypass constraints, and failing closed on constrained 0x81/0x86/0x88).
    if (leaf.san_seen && leaf.san_seq_value != nullptr)
    {
        u32 go = 0;
        while (go < leaf.san_seq_len)
        {
            Element gn{};
            if (!ReadStrict(leaf.san_seq_value + go, leaf.san_seq_len - go, &gn))
                return false;
            if (!NameSatisfiesCaConstraints(ca, gn.tag, gn.value, gn.len))
                return false;
            go += gn.header_len + gn.len;
        }
    }
    else if (!leaf.san_seen && leaf.base.subject_cn != nullptr && leaf.base.subject_cn_len > 0)
    {
        if (!NameSatisfiesCaConstraints(ca, 0x82, leaf.base.subject_cn, leaf.base.subject_cn_len))
            return false;
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Embedded trust store (defined below this function).
// ---------------------------------------------------------------------------
namespace
{
bool TrustAnchorVerifies(const ParsedCert& cert, const ParsedCert& leaf, u64 now_unix, u32 certs_below,
                         KeyPurpose purpose, VerifyBudget* budget);

bool AnchorVerifiesWithOverride(const ParsedCert& cert, const ParsedCert& leaf, u64 now_unix, u32 certs_below,
                                const ParsedCert* explicit_anchor, KeyPurpose purpose, VerifyBudget* budget)
{
    if (budget != nullptr && budget->exhausted)
        return false;
    if (explicit_anchor == nullptr)
        return TrustAnchorVerifies(cert, leaf, now_unix, certs_below, purpose, budget);
    if (!HasUsableKey(*explicit_anchor))
        return false;
    if (!IsUsableIssuer(*explicit_anchor, certs_below))
        return false;
    if (!WithinValidity(*explicit_anchor, now_unix))
        return false;
    if (!EkuPermits(*explicit_anchor, purpose))
        return false;
    if (!CheckCaNameConstraints(*explicit_anchor, leaf))
        return false;
    return IssuerSignsBudgeted(cert, *explicit_anchor, budget);
}

bool VerifyChainFromAnchor(const ParsedCert& cur, const ParsedCert& leaf, const u8* const* chain_ders,
                           const u32* chain_lens, u32 chain_count, u64 now_unix, u32 certs_below, u32 visited_mask,
                           const ParsedCert* explicit_anchor, KeyPurpose purpose, VerifyBudget* budget)
{
    if (budget != nullptr && budget->exhausted)
        return false;
    if (certs_below > 0 &&
        AnchorVerifiesWithOverride(cur, leaf, now_unix, certs_below, explicit_anchor, purpose, budget))
        return true;

    if (budget != nullptr && budget->exhausted)
        return false;
    if (certs_below + 1 >= kMaxChainDepth)
        return false;

    for (u32 i = 0; i < chain_count; ++i)
    {
        if (budget != nullptr && budget->exhausted)
            return false;
        if ((visited_mask & (1u << i)) != 0)
            continue;
        ParsedCert inter{};
        if (!ParseOne(chain_ders[i], chain_lens[i], &inter))
            continue;
        if (!HasUsableKey(inter))
            continue;
        if (!IsUsableIssuer(inter, certs_below))
            continue;
        if (!WithinValidity(inter, now_unix))
            continue;
        if (!EkuPermits(inter, purpose))
            continue;
        if (!CheckCaNameConstraints(inter, leaf))
            continue;
        if (!IssuerSignsBudgeted(cur, inter, budget))
            continue;
        if (VerifyChainFromAnchor(inter, leaf, chain_ders, chain_lens, chain_count, now_unix, certs_below + 1,
                                  visited_mask | (1u << i), explicit_anchor, purpose, budget))
            return true;
    }
    return false;
}

bool VerifyWithOptionalAnchor(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                              u32 chain_count, const char* hostname, u64 now_unix, const ParsedCert* explicit_anchor,
                              KeyPurpose purpose = KeyPurpose::ServerAuth)
{
    VerifyBudget budget{};
    auto finish = [&](bool ok) -> bool
    {
        __atomic_store_n(&g_last_verify_sig_checks, budget.sig_checks, __ATOMIC_RELAXED);
        return ok;
    };

    ParsedCert leaf{};
    if (!ParseOne(leaf_der, leaf_len, &leaf))
        return finish(false);

    // Hostname check: mandatory for ServerAuth (and when provided for other
    // purposes); optional for ClientAuth/OcspSigning when hostname == nullptr.
    if (hostname != nullptr && hostname[0] != '\0')
    {
        if (!HostMatches(leaf, hostname))
            return finish(false);
    }
    else if (purpose == KeyPurpose::ServerAuth)
    {
        return finish(false);
    }

    if (!WithinValidity(leaf, now_unix))
        return finish(false);
    if (!EkuPermits(leaf, purpose))
        return finish(false);
    if (RsaKeyTooShort(leaf))
        return finish(false);

    // Path A (depth 1): leaf signed directly by a trusted root.
    if (AnchorVerifiesWithOverride(leaf, leaf, now_unix, 0, explicit_anchor, purpose, &budget))
        return finish(true);

    // Path B (depth 2..kMaxChainDepth): leaf -> intermediate(s) -> root.
    if (budget.exhausted || chain_ders == nullptr || chain_lens == nullptr || chain_count == 0)
        return finish(false);
    if (chain_count > kMaxChainCerts)
        chain_count = kMaxChainCerts;

    return finish(VerifyChainFromAnchor(leaf, leaf, chain_ders, chain_lens, chain_count, now_unix, 0, 0,
                                        explicit_anchor, purpose, &budget));
}
#if defined(DUETOS_HOST_TEST)
u64 g_host_test_distrust_after_override = 0;
#endif
} // namespace

bool CertificateRsaKeyTooShort(const u8* der, u32 der_len)
{
    ParsedCert cert{};
    return der != nullptr && ParseOne(der, der_len, &cert) && RsaKeyTooShort(cert);
}

u32 LastVerifySigChecks()
{
    return __atomic_load_n(&g_last_verify_sig_checks, __ATOMIC_RELAXED);
}

#if defined(DUETOS_HOST_TEST)
void SetHostTestDistrustAfterOverride(u64 cutoff_unix)
{
    __atomic_store_n(&g_host_test_distrust_after_override, cutoff_unix, __ATOMIC_RELAXED);
}

void SetHostTestLeafSignatureMemo(bool enable)
{
    HostMemoLock();
    g_host_leaf_memo.valid = false;
    HostMemoUnlock();
    __atomic_store_n(&g_host_leaf_memo.enabled, enable, __ATOMIC_RELEASE);
}

bool HostTestVerifyEcdsaSignature(const u8* point, u32 point_len, const u8* tbs, u32 tbs_len, const u8* sig,
                                  u32 sig_len)
{
    const bool p256 = point_len == 65;
    const duetos::net::ec::CurveId id = p256 ? duetos::net::ec::CurveId::P256 : duetos::net::ec::CurveId::P384;
    duetos::net::ec::Curve curve{};
    duetos::net::ec::Point q{};
    return duetos::net::ec::GetCurve(id, &curve) && duetos::net::ec::ParsePublicKey(curve, point, point_len, &q) &&
           VerifyRawSigEc(tbs, tbs_len, p256 ? CertSigAlgo::EcdsaWithSha256 : CertSigAlgo::EcdsaWithSha384, sig,
                          sig_len, id, q);
}
#endif

bool Verify(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens, u32 chain_count,
            const char* hostname, u64 now_unix)
{
    return VerifyWithOptionalAnchor(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, now_unix,
                                    nullptr, KeyPurpose::ServerAuth);
}

bool VerifyWithPurpose(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                       u32 chain_count, const char* hostname, u64 now_unix, KeyPurpose purpose)
{
    return VerifyWithOptionalAnchor(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, now_unix,
                                    nullptr, purpose);
}

bool VerifyWithAnchor(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                      u32 chain_count, const char* hostname, u64 now_unix, const u8* anchor_der, u32 anchor_len)
{
    return VerifyWithAnchorAndPurpose(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, now_unix,
                                      anchor_der, anchor_len, KeyPurpose::ServerAuth);
}

bool VerifyWithAnchorAndPurpose(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                                u32 chain_count, const char* hostname, u64 now_unix, const u8* anchor_der,
                                u32 anchor_len, KeyPurpose purpose)
{
    if (anchor_der == nullptr || anchor_len == 0)
    {
        __atomic_store_n(&g_last_verify_sig_checks, 0u, __ATOMIC_RELAXED);
        return false;
    }
    ParsedCert anchor{};
    if (!ParseOne(anchor_der, anchor_len, &anchor))
    {
        __atomic_store_n(&g_last_verify_sig_checks, 0u, __ATOMIC_RELAXED);
        return false;
    }
    return VerifyWithOptionalAnchor(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, now_unix,
                                    &anchor, purpose);
}

// ===========================================================================
// Embedded trust store + DER fixtures + boot self-test.
//
// Fixture provenance (reproducible with host OpenSSL 3.x):
//
//   # Self-signed root CA (RSA-2048, SHA-256, ~20yr validity).
//   openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key
//       -out root.pem -days 7300 -sha256 -subj "/CN=DuetOS Test Root CA"
//       -addext "basicConstraints=critical,CA:TRUE"
//       -addext "keyUsage=critical,keyCertSign,cRLSign"
//   # Leaf for test.duetos.local with SAN, signed by the root via
//   # `openssl ca` (copy_extensions=copy, ext v3_leaf carrying
//   #  subjectAltName=DNS:test.duetos.local,DNS:*.wild.duetos.local).
//   # Intermediate CA signed by the root; leaf2 (deep.duetos.local)
//   # signed by the intermediate. Then DER-encode + hexdump each:
//   #   openssl x509 -in X.pem -outform DER | od -An -v -tu1
//   `openssl verify -CAfile root.pem leaf.pem` => OK
//   `openssl verify -CAfile root.pem -untrusted inter.pem leaf2.pem` => OK
//
// kFixtureRootDer is BOTH a self-test fixture AND the sole embedded
// trust anchor. A production build replaces / augments this array with
// the real root program; the verifier logic is anchor-agnostic.
// ===========================================================================

namespace
{

// --- BEGIN generated DER fixtures (host OpenSSL; see provenance above) ---
constexpr u8 kFixtureRootDer[] = {
    0x30, 0x82, 0x03, 0x2d, 0x30, 0x82, 0x02, 0x15, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x18, 0x7c, 0x8c, 0xfe,
    0xf4, 0x80, 0x83, 0x8d, 0xf6, 0x02, 0x15, 0x8a, 0x72, 0x0c, 0xba, 0x8e, 0x25, 0xaf, 0x7d, 0x54, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x1e, 0x31, 0x1c, 0x30, 0x1a, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x13, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30,
    0x32, 0x34, 0x31, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x35, 0x32, 0x37, 0x31, 0x32, 0x30, 0x32, 0x34, 0x31, 0x5a,
    0x30, 0x1e, 0x31, 0x1c, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x13, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53,
    0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30,
    0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xa8, 0x69, 0xe1, 0xe1, 0x37, 0xb2, 0xa4, 0xb6, 0x0c, 0x34, 0xb3,
    0xab, 0xe9, 0xd7, 0x7d, 0x90, 0x08, 0x6d, 0x52, 0xe3, 0xc5, 0x09, 0x9a, 0xd2, 0x92, 0xdd, 0x40, 0x64, 0xab, 0xc0,
    0xf2, 0x3b, 0x79, 0x26, 0x19, 0xe1, 0x5d, 0x53, 0xc4, 0x3a, 0x91, 0xf8, 0x35, 0x35, 0x09, 0x6a, 0x7f, 0xf9, 0xd4,
    0x69, 0x62, 0xb8, 0xc1, 0x21, 0xa4, 0xfd, 0x8b, 0x16, 0xfb, 0x1e, 0x83, 0xdb, 0x8f, 0xc9, 0x51, 0xc7, 0x66, 0x36,
    0xcb, 0xf1, 0x2f, 0x03, 0xc8, 0x75, 0x40, 0x8b, 0x97, 0x59, 0x44, 0x8b, 0xb5, 0x3b, 0xc3, 0x1f, 0x0e, 0x55, 0xf2,
    0xa4, 0xf0, 0x97, 0x09, 0xe1, 0xb3, 0xcf, 0xe5, 0x5e, 0x6b, 0x9d, 0x26, 0xe9, 0x08, 0x77, 0x64, 0x0b, 0xff, 0xc0,
    0x00, 0xfc, 0x09, 0x2d, 0x88, 0xee, 0xaa, 0xc7, 0x4e, 0x4b, 0xa5, 0xee, 0xc8, 0x94, 0x2a, 0xa9, 0x48, 0xb0, 0x0e,
    0x92, 0xe5, 0x6c, 0x42, 0x91, 0x2d, 0x82, 0xf9, 0xdc, 0xa8, 0x09, 0xf0, 0x04, 0xba, 0xee, 0x21, 0x2e, 0xcf, 0x83,
    0x87, 0x3e, 0x6f, 0x91, 0x99, 0x18, 0x0b, 0xd3, 0x42, 0x75, 0x1b, 0xb6, 0xf0, 0x87, 0xc4, 0x3b, 0xb7, 0x9a, 0xa2,
    0xc5, 0x53, 0xb3, 0xfc, 0xd7, 0xe1, 0x7e, 0x61, 0xe7, 0xce, 0xe8, 0x83, 0xdb, 0x63, 0x49, 0x68, 0xdd, 0x06, 0xfd,
    0x00, 0xcb, 0x25, 0xb3, 0xa4, 0x28, 0xa4, 0xca, 0x50, 0x5b, 0xf4, 0xa6, 0x4c, 0x73, 0x7b, 0x01, 0x9e, 0xae, 0xde,
    0x67, 0x05, 0x20, 0x4f, 0x25, 0x42, 0xcb, 0x47, 0xf2, 0x4c, 0x3d, 0x47, 0xa7, 0xfa, 0x2f, 0x75, 0x0b, 0xed, 0x07,
    0xff, 0x00, 0xb9, 0xfb, 0xae, 0xc5, 0xa8, 0xe9, 0x9b, 0x65, 0x64, 0xd4, 0x0d, 0xba, 0x2a, 0xe7, 0x10, 0x97, 0x71,
    0x62, 0xb9, 0x52, 0x2d, 0x8e, 0x85, 0x7a, 0xfe, 0xfd, 0x80, 0x4c, 0x8c, 0xa5, 0x35, 0x34, 0xbe, 0xe5, 0x02, 0x03,
    0x01, 0x00, 0x01, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x58,
    0x9b, 0x1b, 0xcc, 0x22, 0x85, 0xdc, 0xf8, 0xbf, 0x4c, 0xce, 0x89, 0xf0, 0x62, 0xa0, 0x6e, 0x9e, 0x2c, 0x2e, 0xb1,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x58, 0x9b, 0x1b, 0xcc, 0x22, 0x85,
    0xdc, 0xf8, 0xbf, 0x4c, 0xce, 0x89, 0xf0, 0x62, 0xa0, 0x6e, 0x9e, 0x2c, 0x2e, 0xb1, 0x30, 0x0f, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
    0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x7a, 0xf1, 0x49, 0x03, 0x3a, 0x02, 0x6a, 0xf7, 0xe4,
    0x3a, 0xd7, 0x87, 0xf6, 0x10, 0x2b, 0x8a, 0xa2, 0xf1, 0xd0, 0x56, 0x55, 0x12, 0x17, 0x45, 0xe7, 0x09, 0x2d, 0x41,
    0x5b, 0x40, 0x6a, 0x67, 0x15, 0x04, 0x84, 0x86, 0x3b, 0x0f, 0xa5, 0x8c, 0x8f, 0x15, 0xf7, 0x71, 0xd9, 0x86, 0x49,
    0x09, 0xac, 0x33, 0x8d, 0x51, 0xb1, 0x05, 0x7d, 0xfa, 0xc1, 0x6f, 0xff, 0x0b, 0x2b, 0xc6, 0x4e, 0xed, 0xa9, 0xd6,
    0x25, 0x95, 0x90, 0x11, 0xa5, 0xc9, 0x0e, 0x94, 0xae, 0x54, 0x7e, 0x8a, 0x9e, 0xbe, 0xe1, 0x5b, 0x3a, 0x2e, 0x01,
    0xb5, 0x53, 0x25, 0xe0, 0x6e, 0x71, 0xb9, 0x26, 0xae, 0x70, 0x1f, 0xdd, 0xb2, 0x33, 0x41, 0x45, 0xc5, 0x85, 0xaf,
    0x48, 0x1f, 0x6e, 0x5f, 0x17, 0x18, 0x8f, 0x7b, 0xde, 0xaa, 0xb7, 0x26, 0xb8, 0x4b, 0x29, 0x00, 0xdf, 0x72, 0xa4,
    0xf1, 0x62, 0xe4, 0x54, 0x92, 0xf7, 0x30, 0x34, 0xaa, 0xda, 0x07, 0x45, 0x79, 0xd0, 0x26, 0xe2, 0x50, 0xd8, 0x8d,
    0x9f, 0x61, 0x9b, 0x5a, 0x10, 0x2b, 0x0b, 0xc9, 0x51, 0x5e, 0x20, 0x12, 0x6e, 0x24, 0x79, 0x25, 0x24, 0x77, 0x2e,
    0xb8, 0x2e, 0x99, 0x23, 0xe0, 0x60, 0x95, 0x9c, 0xee, 0x49, 0xeb, 0x84, 0x75, 0xd8, 0xbf, 0x85, 0xc4, 0x79, 0xb0,
    0xda, 0x11, 0x6d, 0x0c, 0xe2, 0xd8, 0x42, 0xcd, 0x63, 0x13, 0x99, 0xaf, 0x26, 0x2e, 0x6c, 0xd8, 0xd4, 0x98, 0xb6,
    0x25, 0x76, 0x9f, 0xdb, 0xe5, 0x6c, 0xa6, 0xf0, 0x45, 0x5a, 0x39, 0xe5, 0x76, 0x5e, 0x6a, 0x0c, 0x68, 0x98, 0xa4,
    0x1b, 0x2d, 0x0a, 0xc7, 0xcc, 0x46, 0x3a, 0xc0, 0x63, 0xa5, 0xfa, 0x9a, 0x0a, 0x80, 0x00, 0x04, 0x9c, 0x51, 0xdd,
    0x45, 0xb0, 0xd2, 0xc7, 0x9d, 0xcd, 0x6d, 0x59, 0x8e, 0x92, 0xe4, 0x9e, 0xb8, 0x43, 0x8c, 0xe3, 0xcb, 0x52, 0xa7,
};
constexpr u8 kFixtureLeafDer[] = {
    0x30, 0x82, 0x03, 0x4a, 0x30, 0x82, 0x02, 0x32, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x1e, 0x31, 0x1c, 0x30, 0x1a, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x13, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30,
    0x32, 0x34, 0x37, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x35, 0x32, 0x37, 0x31, 0x32, 0x30, 0x32, 0x34, 0x37, 0x5a,
    0x30, 0x1c, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x64,
    0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01,
    0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xbf, 0xc1, 0xee, 0x9e, 0x12, 0x2c, 0x9e, 0xaf, 0xde, 0x7e, 0x0b, 0xc8, 0x0f,
    0xb8, 0x78, 0x9e, 0xb3, 0x1b, 0x4b, 0x48, 0x35, 0x2d, 0x8b, 0x77, 0x8e, 0x5f, 0x88, 0xc1, 0x76, 0x20, 0xeb, 0xa8,
    0x2f, 0xf5, 0x6c, 0x73, 0xe2, 0xef, 0x53, 0xe6, 0x1c, 0xe4, 0xc8, 0x4f, 0x8b, 0xf9, 0x28, 0x7a, 0xbe, 0xce, 0xfc,
    0x7f, 0x7e, 0xf3, 0xa9, 0x83, 0xc6, 0x29, 0x51, 0x14, 0xc6, 0x8a, 0x0a, 0x38, 0x6f, 0x3d, 0x92, 0xa1, 0x78, 0x2a,
    0x35, 0xc1, 0x67, 0xd6, 0xd3, 0xf7, 0xa8, 0xfe, 0x1c, 0x74, 0xd3, 0xa2, 0x39, 0xd2, 0x00, 0xcc, 0xd8, 0xd0, 0xe5,
    0x27, 0x81, 0x0f, 0xf8, 0xb2, 0xb4, 0x84, 0x48, 0xb1, 0xb4, 0xf8, 0xd8, 0x6e, 0x4e, 0x7c, 0x67, 0x31, 0x30, 0xb4,
    0xc3, 0x84, 0x59, 0xa3, 0x88, 0x06, 0xbd, 0x22, 0x15, 0xd7, 0x31, 0x4a, 0x6e, 0xca, 0x0e, 0x07, 0x56, 0x9e, 0x69,
    0x44, 0x30, 0x20, 0x8e, 0x37, 0x9c, 0x63, 0x83, 0x1d, 0xbd, 0x06, 0xc9, 0xc1, 0x68, 0xc7, 0x94, 0x2f, 0x9b, 0x30,
    0x38, 0x7a, 0x16, 0x16, 0x8b, 0x12, 0x52, 0x72, 0x5c, 0xd9, 0xe2, 0x14, 0x1c, 0x42, 0xcf, 0x90, 0x3e, 0xbd, 0x44,
    0x34, 0x22, 0x7a, 0xb5, 0x46, 0x17, 0x6b, 0xd4, 0x6b, 0x5e, 0xba, 0x87, 0x88, 0xda, 0x21, 0xda, 0xa1, 0xec, 0x2f,
    0x36, 0xd3, 0x40, 0x3f, 0x77, 0x6c, 0x82, 0x40, 0xa3, 0x2c, 0xfb, 0xbf, 0x45, 0xcf, 0x7c, 0x19, 0x57, 0x8a, 0xda,
    0xdd, 0x09, 0xd3, 0xa7, 0xde, 0x0d, 0xc7, 0x5a, 0x19, 0xed, 0xa5, 0x85, 0x04, 0xd9, 0x6a, 0x31, 0x0c, 0x51, 0xa6,
    0xe5, 0xaf, 0x2b, 0x95, 0x51, 0x48, 0xa6, 0xda, 0x46, 0xcc, 0x43, 0x15, 0x89, 0xfb, 0x10, 0x21, 0xa8, 0x55, 0xd4,
    0x9c, 0x27, 0x1c, 0xf1, 0xad, 0x79, 0x9f, 0x66, 0x9c, 0xbf, 0xc2, 0xad, 0x05, 0xde, 0x9d, 0x02, 0x03, 0x01, 0x00,
    0x01, 0xa3, 0x81, 0x94, 0x30, 0x81, 0x91, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02,
    0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x05, 0xa0, 0x30,
    0x31, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x2a, 0x30, 0x28, 0x82, 0x11, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x64, 0x75,
    0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x82, 0x13, 0x2a, 0x2e, 0x77, 0x69, 0x6c, 0x64, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
    0x04, 0x16, 0x04, 0x14, 0x9b, 0x9d, 0x24, 0x88, 0x0a, 0x40, 0xfc, 0x7d, 0xaa, 0x0d, 0xf8, 0xb3, 0x4a, 0xfd, 0xbc,
    0xe3, 0x57, 0x6e, 0x61, 0xa7, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x58,
    0x9b, 0x1b, 0xcc, 0x22, 0x85, 0xdc, 0xf8, 0xbf, 0x4c, 0xce, 0x89, 0xf0, 0x62, 0xa0, 0x6e, 0x9e, 0x2c, 0x2e, 0xb1,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01,
    0x00, 0xa5, 0xe0, 0x33, 0x49, 0xf8, 0x94, 0x58, 0xa3, 0xcc, 0x23, 0x3f, 0xf2, 0xe3, 0xf6, 0x35, 0xb6, 0x04, 0xd6,
    0xb4, 0x8c, 0xc2, 0x02, 0xbf, 0x3e, 0x0e, 0x09, 0xfb, 0x11, 0xf7, 0xf5, 0x46, 0x95, 0x0c, 0x82, 0x04, 0x32, 0x5f,
    0x14, 0xc8, 0xe8, 0xbf, 0xdb, 0xb3, 0xd9, 0xc6, 0xb5, 0x28, 0xb0, 0x81, 0xe5, 0x1d, 0x1e, 0x70, 0xec, 0x8e, 0xbf,
    0xa1, 0x5a, 0xf1, 0x05, 0x17, 0xa2, 0x1c, 0x31, 0xbb, 0x05, 0x5d, 0xb6, 0x7b, 0x75, 0xa1, 0x28, 0x45, 0xad, 0xd7,
    0x3a, 0x0d, 0xe9, 0x0a, 0xab, 0xa5, 0x3e, 0x38, 0xe5, 0x1f, 0x0e, 0xa8, 0x51, 0x28, 0xfc, 0xe0, 0xe2, 0xe0, 0xb3,
    0x40, 0x30, 0x40, 0x42, 0xce, 0xed, 0x09, 0x69, 0xea, 0xa5, 0x93, 0x20, 0x3b, 0x6a, 0xf4, 0x08, 0x9b, 0x13, 0x8d,
    0x9d, 0x91, 0xde, 0xb8, 0x15, 0x83, 0xd9, 0x09, 0xb4, 0xdb, 0x1d, 0x8a, 0x06, 0xe7, 0x39, 0xe4, 0x58, 0x4a, 0x95,
    0x43, 0x4a, 0x7f, 0x24, 0xc4, 0x52, 0xbb, 0x21, 0x91, 0x5c, 0x2b, 0x1b, 0xfb, 0x08, 0x4d, 0xcd, 0x03, 0x62, 0x90,
    0xa8, 0xad, 0x0c, 0xaa, 0x9d, 0xf5, 0xed, 0x2a, 0xf2, 0x1f, 0x2e, 0xdd, 0x3d, 0x0a, 0xf1, 0x82, 0x1f, 0x47, 0x7e,
    0xf6, 0x38, 0x0d, 0x55, 0x54, 0xa7, 0x56, 0xc6, 0xa2, 0x78, 0xea, 0x4c, 0x9b, 0xb7, 0x73, 0xfe, 0x87, 0x1d, 0xb8,
    0x38, 0x9a, 0x0f, 0x43, 0x8d, 0x80, 0xf0, 0xe6, 0x1e, 0x3c, 0xa0, 0x2c, 0x20, 0x61, 0x7a, 0xf6, 0xf0, 0xf7, 0xe8,
    0x3d, 0x85, 0xb8, 0x01, 0x0d, 0xb6, 0xbf, 0x9d, 0x58, 0x5d, 0x1a, 0x30, 0xd5, 0x28, 0x05, 0x1a, 0x4f, 0xcf, 0x8e,
    0x91, 0x97, 0xe9, 0x1c, 0x83, 0xbd, 0xf5, 0x50, 0xe7, 0x45, 0xb8, 0x23, 0x07, 0xf3, 0x36, 0xad, 0xf3, 0xe1, 0x9f,
    0x4e, 0xa2, 0x12, 0x31, 0x94, 0x91, 0x0f, 0x05, 0xf0, 0x30,
};
constexpr u8 kFixtureInterDer[] = {
    0x30, 0x82, 0x03, 0x25, 0x30, 0x82, 0x02, 0x0d, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x1e, 0x31, 0x1c, 0x30, 0x1a, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x13, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30,
    0x33, 0x30, 0x31, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x35, 0x32, 0x37, 0x31, 0x32, 0x30, 0x33, 0x30, 0x31, 0x5a,
    0x30, 0x26, 0x31, 0x24, 0x30, 0x22, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1b, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53,
    0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6d, 0x65, 0x64, 0x69, 0x61, 0x74, 0x65, 0x20,
    0x43, 0x41, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xd4, 0xd8, 0xd1,
    0x57, 0xdf, 0xbe, 0x9b, 0x85, 0xfd, 0xd8, 0xe6, 0x69, 0x64, 0x73, 0x15, 0x3b, 0x63, 0xad, 0xe6, 0xfa, 0x83, 0xaa,
    0xd1, 0x67, 0xbc, 0xa9, 0x9c, 0x4b, 0x65, 0xf9, 0x5d, 0x2e, 0x8a, 0x32, 0xaf, 0x9f, 0x03, 0xba, 0xc2, 0x0e, 0x6b,
    0x2e, 0xd8, 0x9b, 0xf2, 0x14, 0x69, 0xac, 0x26, 0xa3, 0x77, 0xfb, 0x47, 0x1d, 0x4e, 0x03, 0x3c, 0x2f, 0x77, 0x15,
    0x82, 0x21, 0x39, 0x2d, 0xcf, 0xf3, 0x6d, 0x96, 0xb0, 0x89, 0x39, 0x29, 0xca, 0x2e, 0x9a, 0xdd, 0x8a, 0xa6, 0x5b,
    0xc1, 0x0a, 0x4d, 0x2c, 0x5a, 0x5b, 0xa0, 0xa4, 0xf2, 0x01, 0xd3, 0xaf, 0x29, 0x6a, 0x5d, 0xc3, 0x5f, 0x18, 0xa2,
    0x88, 0x3c, 0xca, 0x52, 0x1d, 0x57, 0xe8, 0xf7, 0xd3, 0xdb, 0xe5, 0x14, 0xeb, 0x84, 0x0c, 0xab, 0xe3, 0xc8, 0x4e,
    0xb1, 0xed, 0x5d, 0x80, 0x9c, 0x3f, 0x98, 0x93, 0x7b, 0x4a, 0xc7, 0xc8, 0xa7, 0x9d, 0x73, 0xdc, 0xda, 0x3d, 0x48,
    0xd6, 0x3b, 0x52, 0x85, 0x79, 0xaa, 0xd5, 0x17, 0xed, 0xdc, 0xf4, 0xcd, 0xec, 0x80, 0x6c, 0x2d, 0x19, 0xca, 0x1f,
    0xc2, 0xa1, 0xdc, 0xf8, 0x85, 0x73, 0x91, 0x2a, 0xe8, 0x7c, 0xbe, 0x3b, 0xd4, 0xd9, 0x6e, 0x03, 0x91, 0x75, 0x2a,
    0xe3, 0xb9, 0xed, 0x94, 0xb6, 0xec, 0x50, 0x2f, 0x78, 0xb9, 0x27, 0xf7, 0x88, 0xd3, 0x74, 0x57, 0x38, 0x9b, 0x5d,
    0xf5, 0x3e, 0x9d, 0x52, 0x7b, 0xbd, 0xe9, 0x6d, 0x02, 0x17, 0xcb, 0x58, 0xbc, 0x53, 0x2b, 0x05, 0xee, 0x64, 0xf5,
    0x0a, 0x82, 0x92, 0xc9, 0x4d, 0x63, 0x78, 0x04, 0x5d, 0xae, 0xa3, 0x3b, 0x7d, 0xed, 0x2a, 0xc7, 0x5c, 0x29, 0xa4,
    0x98, 0x9f, 0x98, 0x30, 0x9c, 0xe2, 0x43, 0x7b, 0x79, 0x47, 0xe2, 0x93, 0x99, 0xbb, 0xe8, 0x76, 0xd3, 0xba, 0x0a,
    0x4c, 0xb9, 0x49, 0x6a, 0x0b, 0x91, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x66, 0x30, 0x64, 0x30, 0x12, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x06,
    0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
    0x0e, 0x04, 0x16, 0x04, 0x14, 0x2f, 0x82, 0x97, 0x77, 0x91, 0x6c, 0x6d, 0x63, 0xd3, 0x43, 0xf7, 0x02, 0x97, 0x40,
    0x88, 0x29, 0x34, 0xd8, 0x45, 0x2d, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14,
    0x58, 0x9b, 0x1b, 0xcc, 0x22, 0x85, 0xdc, 0xf8, 0xbf, 0x4c, 0xce, 0x89, 0xf0, 0x62, 0xa0, 0x6e, 0x9e, 0x2c, 0x2e,
    0xb1, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01,
    0x01, 0x00, 0x18, 0x71, 0x36, 0xad, 0xd5, 0x12, 0x46, 0x69, 0x68, 0x01, 0xbf, 0xab, 0xb8, 0xfd, 0x31, 0xa8, 0xb4,
    0xdd, 0x64, 0x6a, 0x63, 0x5a, 0xa9, 0xc1, 0x8f, 0xdb, 0x1c, 0x47, 0x75, 0xc7, 0x2b, 0xf1, 0x8e, 0x21, 0x0e, 0xbf,
    0x7e, 0x8d, 0x22, 0x1e, 0x49, 0xf3, 0x4e, 0x40, 0x14, 0xa5, 0x89, 0x68, 0xfe, 0xe2, 0x0c, 0xee, 0x19, 0x68, 0xe9,
    0xaa, 0xb4, 0x9b, 0x71, 0x72, 0x16, 0x11, 0xe3, 0xb0, 0xaf, 0xb0, 0xb8, 0xff, 0x3b, 0xdf, 0x70, 0x71, 0x1f, 0xe0,
    0x7a, 0x67, 0x3b, 0xb0, 0x88, 0x4a, 0x29, 0x73, 0xf1, 0x60, 0x4d, 0xaf, 0x69, 0xc2, 0xec, 0x9c, 0x7e, 0xea, 0x6f,
    0x7f, 0x98, 0x9b, 0xac, 0xa8, 0xcd, 0x0a, 0xdc, 0xc8, 0xf8, 0xa6, 0xdb, 0x29, 0xa1, 0x47, 0x6b, 0x81, 0x90, 0xfd,
    0x61, 0x22, 0x8a, 0x2e, 0xc9, 0x5d, 0x31, 0xcc, 0xb0, 0x3f, 0x45, 0x96, 0x10, 0xa8, 0xfe, 0x0a, 0x39, 0x82, 0xfb,
    0xcc, 0xd1, 0x50, 0x7d, 0xdd, 0xe2, 0x96, 0x7d, 0xf8, 0x50, 0xdd, 0x0a, 0xb7, 0xc6, 0x46, 0x35, 0xb2, 0x2c, 0x71,
    0xa9, 0x6c, 0x96, 0x4f, 0x17, 0x15, 0x9f, 0x98, 0x72, 0x7b, 0x57, 0x7a, 0x78, 0x02, 0x5a, 0x7a, 0xe8, 0x54, 0x05,
    0x87, 0x0c, 0x61, 0xb2, 0x57, 0x85, 0xa8, 0xb4, 0x12, 0x1c, 0x72, 0x07, 0xc0, 0x8c, 0x5f, 0xf8, 0xb6, 0x5d, 0x41,
    0xb3, 0xaa, 0xa1, 0x2e, 0x57, 0x72, 0x56, 0xa4, 0xd0, 0xda, 0xf0, 0x0e, 0xdb, 0xb6, 0x9d, 0x85, 0x7c, 0xcd, 0x07,
    0x06, 0x39, 0xd9, 0x60, 0xa7, 0xee, 0xf5, 0xe1, 0xe1, 0x2d, 0xa3, 0x5d, 0xc5, 0xc1, 0x27, 0xd2, 0xf6, 0xdc, 0x09,
    0x20, 0x3b, 0xab, 0x25, 0x99, 0x5e, 0x37, 0xe5, 0x71, 0xd1, 0xaa, 0xcd, 0xf6, 0x65, 0x63, 0xbf, 0xb2, 0x37, 0xa1,
    0x21, 0xae, 0xb5, 0xef, 0x9a, 0x0e, 0xba, 0x8c, 0xb2, 0xbf, 0x8e,
};
constexpr u8 kFixtureLeaf2Der[] = {
    0x30, 0x82, 0x03, 0x3b, 0x30, 0x82, 0x02, 0x23, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x10, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x26, 0x31, 0x24, 0x30, 0x22, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x1b, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x49,
    0x6e, 0x74, 0x65, 0x72, 0x6d, 0x65, 0x64, 0x69, 0x61, 0x74, 0x65, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32,
    0x36, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30, 0x33, 0x30, 0x31, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x35, 0x32,
    0x37, 0x31, 0x32, 0x30, 0x33, 0x30, 0x31, 0x5a, 0x30, 0x1c, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x11, 0x64, 0x65, 0x65, 0x70, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0x9c, 0x19, 0x03, 0xeb, 0x4c,
    0xa2, 0x69, 0x96, 0x35, 0x77, 0xd8, 0x96, 0x3e, 0x12, 0x13, 0xf3, 0xef, 0x13, 0xdb, 0x01, 0x5d, 0xee, 0x9a, 0x98,
    0x5d, 0xd5, 0x19, 0x0a, 0x8b, 0x0a, 0x75, 0xcf, 0x9b, 0xdb, 0xdf, 0xa1, 0x62, 0xfc, 0xed, 0x14, 0x65, 0x57, 0x52,
    0x92, 0xc0, 0xa2, 0xf7, 0x7b, 0xd6, 0x60, 0x38, 0x8a, 0x98, 0xa0, 0xce, 0x13, 0xd3, 0x48, 0x10, 0x11, 0x63, 0xb4,
    0x19, 0x8f, 0xf0, 0x14, 0x3f, 0xb3, 0x3b, 0xad, 0xa6, 0x80, 0x24, 0x8d, 0x7b, 0xdd, 0x9e, 0x5b, 0x57, 0xd2, 0x3e,
    0x68, 0xfe, 0xe9, 0x27, 0xcf, 0xd2, 0xf1, 0xe3, 0x38, 0x88, 0x79, 0x44, 0x43, 0xab, 0xb5, 0xb9, 0x8a, 0xc0, 0xd7,
    0xe3, 0x26, 0x53, 0x85, 0xed, 0x93, 0x9d, 0xa7, 0x0c, 0xee, 0x47, 0xb0, 0x52, 0xeb, 0x6c, 0x3c, 0x84, 0x25, 0x8f,
    0xdc, 0x1d, 0xa0, 0x18, 0xf0, 0x7e, 0xd7, 0x3f, 0x04, 0x29, 0xcb, 0xc4, 0xf7, 0x47, 0x8d, 0xfa, 0xd1, 0x3a, 0x60,
    0x0a, 0xf2, 0xd5, 0x4d, 0xca, 0xb6, 0x9f, 0xae, 0x34, 0xf6, 0xa1, 0x1c, 0x70, 0x84, 0x85, 0x3b, 0x27, 0xcc, 0x90,
    0xd9, 0x68, 0x4f, 0x66, 0xac, 0x6b, 0xd6, 0xd4, 0x2b, 0x8b, 0x16, 0xc0, 0xc9, 0x21, 0x27, 0x7b, 0x21, 0xab, 0x99,
    0x96, 0x76, 0x9e, 0xb3, 0x4d, 0xc3, 0xa0, 0x3a, 0xf5, 0xf6, 0x28, 0xd8, 0xbe, 0x29, 0x7f, 0xe2, 0x05, 0xff, 0xa3,
    0xf8, 0x67, 0xd7, 0x6f, 0xcc, 0x8b, 0x84, 0x50, 0xd4, 0x2c, 0xa1, 0xed, 0x1d, 0x48, 0xab, 0x6a, 0x39, 0x52, 0x81,
    0xb1, 0x12, 0xe7, 0xd0, 0x35, 0xa5, 0xf9, 0x59, 0xdc, 0x82, 0xe5, 0xc5, 0x28, 0x43, 0x08, 0x6b, 0xed, 0x14, 0x61,
    0xfb, 0x99, 0x99, 0xb2, 0xff, 0xf9, 0x6c, 0x4a, 0x44, 0x84, 0x96, 0x03, 0xf4, 0x90, 0x14, 0x2b, 0x1a, 0xdd, 0xdb,
    0xbc, 0x50, 0x45, 0xa5, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x7e, 0x30, 0x7c, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
    0x04, 0x03, 0x02, 0x05, 0xa0, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x15, 0x30, 0x13, 0x82, 0x11, 0x64,
    0x65, 0x65, 0x70, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x22, 0x0e, 0x6f, 0x56, 0x14, 0x74, 0x42, 0x7e, 0xa8, 0x06, 0xc6,
    0xdb, 0x06, 0xff, 0x2b, 0xd5, 0xe9, 0x2e, 0x45, 0x01, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30,
    0x16, 0x80, 0x14, 0x2f, 0x82, 0x97, 0x77, 0x91, 0x6c, 0x6d, 0x63, 0xd3, 0x43, 0xf7, 0x02, 0x97, 0x40, 0x88, 0x29,
    0x34, 0xd8, 0x45, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x01, 0x00, 0x7a, 0x74, 0x7d, 0x32, 0x5a, 0xc3, 0x50, 0xce, 0x18, 0x90, 0xe1, 0x6e, 0xab, 0x92,
    0x5a, 0x38, 0xf8, 0xf2, 0x2f, 0x66, 0xd0, 0x5d, 0x66, 0x32, 0x5e, 0xae, 0xe7, 0x89, 0xcd, 0x42, 0xfb, 0x50, 0x5f,
    0x1b, 0x3f, 0x98, 0x38, 0x38, 0x6a, 0xe4, 0xb8, 0x62, 0x94, 0x75, 0x9d, 0xee, 0xae, 0x1b, 0xf0, 0xb6, 0x7a, 0x52,
    0xf3, 0x79, 0xb0, 0xa5, 0x3a, 0x6b, 0x51, 0x51, 0x3c, 0x53, 0xb6, 0xd4, 0xd4, 0x4b, 0x1e, 0x01, 0x9c, 0x1e, 0x04,
    0xdf, 0xdc, 0xad, 0x41, 0xb8, 0xbb, 0x9d, 0xbe, 0x2a, 0x83, 0x64, 0x08, 0x27, 0xc8, 0xf4, 0x4c, 0x03, 0x4f, 0xc8,
    0x1d, 0x4d, 0x1c, 0x54, 0x8b, 0xa9, 0xcf, 0x2a, 0x52, 0x8d, 0x16, 0x16, 0x89, 0xf8, 0x49, 0x84, 0xcb, 0xfd, 0x6a,
    0xba, 0x1f, 0xaa, 0x0e, 0x86, 0xbc, 0x5d, 0xf8, 0xb0, 0xfc, 0x22, 0x59, 0xf1, 0x89, 0x3b, 0x1a, 0xaf, 0x0a, 0xf4,
    0xfe, 0x60, 0x78, 0x48, 0x1b, 0x0f, 0x75, 0x00, 0xc6, 0xc1, 0xc8, 0xe6, 0xd8, 0x82, 0x43, 0xd1, 0xa0, 0x84, 0x37,
    0xb2, 0x2b, 0xc9, 0x7b, 0x10, 0xdd, 0x56, 0x1e, 0xbb, 0x99, 0x0c, 0x63, 0xd4, 0xd8, 0x6e, 0xa2, 0x26, 0x8f, 0x58,
    0x88, 0xdc, 0xdb, 0x35, 0xc7, 0xdb, 0xfb, 0x3f, 0x71, 0xcb, 0x54, 0xcf, 0xc8, 0x35, 0x45, 0x0c, 0xb5, 0x84, 0xdf,
    0xa1, 0x19, 0xad, 0x67, 0x3a, 0xb1, 0xef, 0x89, 0x8d, 0xad, 0x85, 0x34, 0x6b, 0x03, 0x06, 0x20, 0x70, 0xe8, 0x29,
    0x68, 0xfb, 0x5f, 0x9b, 0xb8, 0xd3, 0x58, 0x16, 0xc9, 0x97, 0x50, 0xbb, 0x22, 0xcf, 0xcb, 0xbf, 0x85, 0xdf, 0x4a,
    0x56, 0x30, 0x2c, 0x0a, 0x43, 0x17, 0xf6, 0x14, 0x3d, 0x80, 0x4f, 0x8f, 0x1c, 0xc8, 0x62, 0xe2, 0x01, 0x32, 0x23,
    0x83, 0x8d, 0xcf, 0x0b, 0x08, 0x8c, 0x89, 0x30, 0x79, 0xb1, 0x7a, 0xda, 0xec, 0xf4,
};
// --- END generated DER fixtures ---

// ===========================================================================
// Production trust anchors: the Mozilla NSS / CCADB root program.
//
// kernel/net/x509_root_store_generated.h is GENERATED by
// tools/build/gen-root-store.py from NSS lib/ckfw/builtins/certdata.txt and
// carries every root whose CKA_TRUST_SERVER_AUTH is
// CKT_NSS_TRUSTED_DELEGATOR: the DER bytes, the DER SHA-256 (re-hashed and
// compared by the boot self-test), the per-purpose trust bits and the
// CKA_NSS_SERVER_DISTRUST_AFTER date. Regenerate it with the command in the
// generator's docstring; never hand-edit it.
//
// Distrust-after: a root with a non-zero server_distrust_after anchors only
// chains whose END-ENTITY notBefore is <= that date (Mozilla semantics).
//
// GAP - what the generated store does NOT cover (fail closed until each lands):
//   - Roots whose self-signature uses an algorithm we cannot verify (legacy
//     sha1WithRSA self-signatures) are still usable as ANCHORS (their key
//     is what matters), but are never picked as a boot self-verify
//     representative.
//   - Ed448 / brainpool anchors: none are in the NSS program today; a future
//     one fails ParseOne and the boot self-test flags it.
//   - The NSS trust bits are applied to TLS server auth only; anchors are
//     not filtered by purpose for ClientAuth / OcspSigning chains.
//   - Live-leaf validity is NOT self-tested: real leaves expire, so a
//     hardcoded live leaf would rot. Only the roots' parse + one RSA and one
//     ECDSA self-signature are asserted at boot.
// ===========================================================================

// ===========================================================================
// ECDSA test fixtures (real ECDSA roots now come from the generated store).
//
// The ECDSA test fixtures (kEcFixtureRootDer + kEcFixtureLeafDer) are a
// P-256 self-signed root and a leaf it signed for ec.test.duetos.local
// (with SAN ec.test.duetos.local + *.ecwild.duetos.local). Provenance
// (host OpenSSL 3.x):
//   openssl ecparam -name prime256v1 -genkey -noout -out root.key
//   openssl req -x509 -new -key root.key -sha256 -days 7300
//       -subj "/CN=DuetOS ECDSA Test Root CA"
//       -addext "basicConstraints=critical,CA:TRUE"
//       -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
//   openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
//   openssl req -new -key leaf.key -subj "/CN=ec.test.duetos.local" -out leaf.csr
//   # leaf.ext: subjectAltName=DNS:ec.test.duetos.local,DNS:*.ecwild.duetos.local
//   openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key
//       -CAcreateserial -sha256 -days 7000 -extfile leaf.ext -out leaf.pem
//   openssl verify -CAfile root.pem leaf.pem  => OK
//
// GAP - ECDSA coverage NOT yet provided (fail closed): brainpool, Ed448,
// compressed SubjectPublicKeyInfo points (ParseEcSpki accepts only the
// uncompressed 0x04 form, although net/ec can decompress), ecdsa-with-SHA1,
// and Ed448 roots. P-521 keys are accepted by ParseEcSpki
// but no P-521 fixture is embedded here, so that curve is not self-tested
// by these fixtures. Revocation: see the root-store GAP note above.
// ===========================================================================

constexpr u8 kEcFixtureRootDer[] = {
    0x30, 0x82, 0x01, 0xad, 0x30, 0x82, 0x01, 0x53, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x29, 0xa9, 0xe5, 0x84,
    0x0d, 0x32, 0x09, 0x33, 0x92, 0x85, 0xec, 0x2e, 0x7d, 0xec, 0x7c, 0xb5, 0x50, 0xa2, 0x70, 0x3e, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x19, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x45, 0x43, 0x44, 0x53, 0x41, 0x20, 0x54, 0x65, 0x73,
    0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31,
    0x31, 0x38, 0x34, 0x30, 0x35, 0x34, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x35, 0x32, 0x37, 0x31, 0x38, 0x34, 0x30,
    0x35, 0x34, 0x5a, 0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x44, 0x75, 0x65,
    0x74, 0x4f, 0x53, 0x20, 0x45, 0x43, 0x44, 0x53, 0x41, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74,
    0x20, 0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xef, 0xcb, 0xb9, 0x3b, 0xba, 0xc8, 0x9b, 0x89,
    0xde, 0xad, 0x8b, 0xb7, 0x11, 0xaa, 0xd6, 0xd1, 0x57, 0xa7, 0x03, 0xb1, 0xc8, 0x17, 0x52, 0xd3, 0xfa, 0x83, 0x28,
    0xbd, 0xc6, 0xa9, 0x0c, 0xe0, 0x0b, 0xf9, 0xfc, 0x5b, 0xa5, 0x7c, 0xe8, 0x5c, 0x90, 0x44, 0xd4, 0x9b, 0xff, 0xb7,
    0x89, 0x3c, 0x5c, 0x0e, 0x6d, 0xcc, 0xda, 0xb3, 0xb1, 0x9f, 0x82, 0x5d, 0x09, 0x4a, 0x3b, 0x5f, 0xe9, 0x62, 0xa3,
    0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x45, 0x71, 0x11, 0xfc, 0xba,
    0x7a, 0x9a, 0x90, 0x7f, 0x75, 0xa6, 0xe6, 0x43, 0xee, 0x40, 0x41, 0x47, 0x63, 0xa8, 0xf8, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x45, 0x71, 0x11, 0xfc, 0xba, 0x7a, 0x9a, 0x90, 0x7f, 0x75,
    0xa6, 0xe6, 0x43, 0xee, 0x40, 0x41, 0x47, 0x63, 0xa8, 0xf8, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
    0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
    0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48,
    0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xab, 0xd4, 0xf5, 0x3e, 0x82, 0x6a, 0x33, 0xec, 0x8c, 0x66, 0x98, 0x71, 0xe5,
    0x89, 0xbc, 0xd5, 0x25, 0x64, 0xb6, 0x75, 0x9a, 0x9e, 0x50, 0x8b, 0x4f, 0xe6, 0xf9, 0x79, 0xf1, 0x28, 0x3c, 0x31,
    0x02, 0x20, 0x17, 0x51, 0x1b, 0x49, 0x92, 0xbf, 0x7e, 0xb3, 0xfc, 0x78, 0x90, 0x19, 0xe4, 0x15, 0xce, 0xf3, 0xf3,
    0xd8, 0xf9, 0x0a, 0xd5, 0x40, 0x1c, 0x99, 0x94, 0x8c, 0xa3, 0xb0, 0x96, 0x8c, 0xf4, 0x6e,
};
constexpr u8 kEcFixtureLeafDer[] = {
    0x30, 0x82, 0x01, 0xdc, 0x30, 0x82, 0x01, 0x82, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x12, 0x00, 0x89, 0x42,
    0x76, 0x16, 0x77, 0xba, 0x24, 0x8c, 0x75, 0x59, 0x5b, 0x95, 0x4c, 0xe7, 0x19, 0x57, 0x74, 0x4c, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x19, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x45, 0x43, 0x44, 0x53, 0x41, 0x20, 0x54, 0x65, 0x73,
    0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31,
    0x31, 0x38, 0x34, 0x30, 0x35, 0x34, 0x5a, 0x17, 0x0d, 0x34, 0x35, 0x30, 0x37, 0x33, 0x31, 0x31, 0x38, 0x34, 0x30,
    0x35, 0x34, 0x5a, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, 0x65, 0x63, 0x2e,
    0x74, 0x65, 0x73, 0x74, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x59,
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x5a, 0x06, 0x6a, 0x7e, 0x59, 0xf6, 0x10, 0x92, 0xa8, 0x6f, 0x25, 0xca, 0x76,
    0x37, 0x26, 0x7a, 0x2c, 0xc5, 0x49, 0xbd, 0x0b, 0x47, 0x7b, 0x54, 0x15, 0xf7, 0x87, 0xff, 0xb0, 0x03, 0xfe, 0xab,
    0xd9, 0xa2, 0xb6, 0xb0, 0x74, 0xd2, 0x58, 0x94, 0xe0, 0xcc, 0x6b, 0x36, 0xb3, 0x25, 0x48, 0x65, 0x26, 0x86, 0x81,
    0xbe, 0x28, 0xb0, 0x75, 0xad, 0xd8, 0xb7, 0x79, 0x06, 0x67, 0x3e, 0xff, 0xc8, 0xa3, 0x81, 0x96, 0x30, 0x81, 0x93,
    0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
    0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x36, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x2f, 0x30, 0x2d,
    0x82, 0x14, 0x65, 0x63, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f,
    0x63, 0x61, 0x6c, 0x82, 0x15, 0x2a, 0x2e, 0x65, 0x63, 0x77, 0x69, 0x6c, 0x64, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x53,
    0x44, 0x67, 0x04, 0x32, 0x03, 0x50, 0x31, 0x92, 0x2e, 0x65, 0x57, 0x50, 0xdd, 0x9d, 0x51, 0x73, 0x54, 0x50, 0x23,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x45, 0x71, 0x11, 0xfc, 0xba, 0x7a,
    0x9a, 0x90, 0x7f, 0x75, 0xa6, 0xe6, 0x43, 0xee, 0x40, 0x41, 0x47, 0x63, 0xa8, 0xf8, 0x30, 0x0a, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x78, 0xac, 0x8e, 0x82, 0x92,
    0x92, 0x11, 0x6c, 0x96, 0xad, 0xdf, 0xd9, 0x53, 0xb7, 0x51, 0xd4, 0x76, 0x46, 0x5c, 0x49, 0x86, 0xa8, 0x7e, 0xb7,
    0x19, 0x9d, 0xa3, 0x2e, 0x0e, 0xd0, 0xdc, 0x4c, 0x02, 0x21, 0x00, 0xa8, 0x1f, 0x06, 0x13, 0x5b, 0xef, 0xda, 0xdb,
    0x48, 0xb9, 0x92, 0xa1, 0xf6, 0x47, 0xbb, 0xb9, 0x82, 0xdb, 0x6d, 0xa4, 0x0a, 0xed, 0x73, 0xfd, 0xd0, 0xb7, 0x3f,
    0xa3, 0x3b, 0x30, 0x99, 0x14,
};

// The embedded trust store. Each anchor is a root certificate DER; we
// parse it once on each consult and verify candidate signatures against
// its public key. `name` is for load-time diagnostics only and plays no
// part in the trust decision (which is purely "does this root's key
// verify the candidate's signature").
struct TrustAnchor
{
    const u8* der;
    u32 der_len;
    const char* name;
    u64 server_distrust_after; // Unix seconds; 0 = none (NSS CKA_NSS_SERVER_DISTRUST_AFTER)
    const u8* sha256;          // DER SHA-256 pin
};

// Production trust store contains ONLY the generated CCADB / NSS server-auth
// roots. Synthetic self-test fixture roots (kFixtureRootDer / kEcFixtureRootDer)
// are never admitted here and are exercised only via explicit anchor helpers.
constexpr u32 kRealRootCount = rootstore::kGeneratedRootCount;
constexpr u32 kTrustStoreCount = kRealRootCount;
static_assert(kRealRootCount > 0, "generated root store is empty");

// Index into the production trust store.
// `i` must be < kTrustStoreCount (callers loop on that bound).
TrustAnchor TrustStoreAt(u32 i)
{
    const rootstore::GeneratedRoot& g = rootstore::kGeneratedRoots[i];
    u64 cutoff = g.server_distrust_after;
#if defined(DUETOS_HOST_TEST)
    const u64 override_cutoff = __atomic_load_n(&g_host_test_distrust_after_override, __ATOMIC_RELAXED);
    if (override_cutoff != 0 && cutoff != 0)
        cutoff = override_cutoff;
#endif
    return TrustAnchor{g.der, g.der_len, g.name, cutoff, g.sha256};
}

// Cheap pre-filter: the subject Name TLV of an anchor DER, located by a
// bounds-checked structural walk (no key parsing, no crypto). With ~150
// anchors a full ParseOne per anchor per chain link would dominate the
// verify cost; RFC 5280 name chaining means only an anchor whose subject
// equals the child's issuer can ever sign it. Returns false on any
// malformed shape - the caller then falls through to ParseOne, which
// rejects the anchor properly.
bool AnchorSubjectDn(const u8* der, u32 der_len, const u8** out, u32* out_len)
{
    using namespace duetos::crypto::asn1;
    Element outer{};
    if (Read(der, der_len, &outer) != Status::Ok || outer.tag != kTagSequence)
        return false;
    Element tbs{};
    if (Read(outer.value, outer.len, &tbs) != Status::Ok || tbs.tag != kTagSequence)
        return false;
    u32 off = 0;
    Element e{};
    if (Read(tbs.value, tbs.len, &e) != Status::Ok)
        return false;
    if (e.tag == 0xA0)
        off += e.header_len + e.len;
    // serial, signature, issuer, validity -> subject is the fifth field.
    for (u32 i = 0; i < 4; ++i)
    {
        if (off >= tbs.len || Read(tbs.value + off, tbs.len - off, &e) != Status::Ok)
            return false;
        off += e.header_len + e.len;
    }
    if (off >= tbs.len || Read(tbs.value + off, tbs.len - off, &e) != Status::Ok || e.tag != kTagSequence)
        return false;
    *out = tbs.value + off;
    *out_len = e.header_len + e.len;
    return true;
}

// True when `anchor` may be a name-chaining issuer of a cert whose issuer
// DN is (dn, dn_len). Unknown/malformed anchor shape answers true so the
// full ParseOne path makes (and fails closed on) the real decision.
bool AnchorSubjectMayMatch(const TrustAnchor& anchor, const u8* dn, u32 dn_len)
{
    const u8* subj = nullptr;
    u32 subj_len = 0;
    if (!AnchorSubjectDn(anchor.der, anchor.der_len, &subj, &subj_len))
        return true;
    return DnEquals(subj, subj_len, dn, dn_len);
}

bool TrustAnchorVerifies(const ParsedCert& cert, const ParsedCert& leaf, u64 now_unix, u32 certs_below,
                         KeyPurpose purpose, VerifyBudget* budget)
{
    for (u32 i = 0; i < kTrustStoreCount; ++i)
    {
        if (budget != nullptr && budget->exhausted)
            return false;
        const TrustAnchor anchor = TrustStoreAt(i);
        if (!AnchorSubjectMayMatch(anchor, cert.issuer_dn, cert.issuer_dn_len))
            continue;
        // Mozilla distrust-after: the root no longer anchors end-entity
        // certificates issued (notBefore) after the cut-off date.
        if (anchor.server_distrust_after != 0 && leaf.not_before > anchor.server_distrust_after)
            continue;
        ParsedCert root{};
        if (!ParseOne(anchor.der, anchor.der_len, &root))
            continue;
        if (!HasUsableKey(root))
            continue;
        if (!IsUsableIssuer(root, certs_below))
            continue;
        if (!WithinValidity(root, now_unix))
            continue;
        if (!EkuPermits(root, purpose))
            continue;
        if (!CheckCaNameConstraints(root, leaf))
            continue;
        if (IssuerSignsBudgeted(cert, root, budget))
            return true;
    }
    return false;
}

// ===========================================================================
// RFC 5280 CRL and RFC 6960 OCSP BasicResponse revocation verification.
// ===========================================================================

// Freestanding FIPS 180-4 SHA-1 used ONLY for RFC 6960 OCSP CertID
// issuerNameHash / issuerKeyHash and ResponderID byKey lookup (kept local so
// existing X.509 host-test link targets do not need sha1.cpp added).
void OcspSha1Hash(const u8* data, u32 len, u8 out[20])
{
    u32 h0 = 0x67452301u;
    u32 h1 = 0xEFCDAB89u;
    u32 h2 = 0x98BADCFEu;
    u32 h3 = 0x10325476u;
    u32 h4 = 0xC3D2E1F0u;

    // SHA-1 rotates and adds modulo 2^32. A mark on this function would not reach into the lambdas.
    auto rotl = [](u32 x, u32 n) DUETOS_NO_SANITIZE_WRAP -> u32 { return (x << n) | (x >> (32u - n)); };
    auto process_block = [&](const u8 block[64]) DUETOS_NO_SANITIZE_WRAP
    {
        u32 w[80];
        for (u32 i = 0; i < 16; ++i)
        {
            w[i] = (static_cast<u32>(block[i * 4]) << 24) | (static_cast<u32>(block[i * 4 + 1]) << 16) |
                   (static_cast<u32>(block[i * 4 + 2]) << 8) | static_cast<u32>(block[i * 4 + 3]);
        }
        for (u32 i = 16; i < 80; ++i)
            w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        u32 a = h0, b = h1, c = h2, d = h3, e = h4;
        for (u32 i = 0; i < 80; ++i)
        {
            u32 f = 0, k = 0;
            if (i < 20)
            {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            }
            else if (i < 40)
            {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            }
            else if (i < 60)
            {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            }
            else
            {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const u32 tmp = rotl(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl(b, 30);
            b = a;
            a = tmp;
        }
        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
    };

    u32 off = 0;
    while (len - off >= 64u)
    {
        process_block(data + off);
        off += 64u;
    }
    u8 tail[64] = {};
    const u32 rem = len - off;
    for (u32 i = 0; i < rem; ++i)
        tail[i] = data[off + i];
    tail[rem] = 0x80u;
    if (rem >= 56u)
    {
        process_block(tail);
        for (u32 i = 0; i < 64u; ++i)
            tail[i] = 0;
    }
    const u64 bit_len = static_cast<u64>(len) * 8ull;
    for (u32 i = 0; i < 8; ++i)
        tail[56 + i] = static_cast<u8>((bit_len >> (56u - 8u * i)) & 0xFFu);
    process_block(tail);

    const u32 h[5] = {h0, h1, h2, h3, h4};
    for (u32 i = 0; i < 5; ++i)
    {
        out[i * 4 + 0] = static_cast<u8>((h[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<u8>((h[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<u8>((h[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<u8>(h[i] & 0xFFu);
    }
}

// Compare two ASN.1 INTEGER serial number value slices (ignoring a leading
// positive-sign 0x00 byte if present).
bool SerialEquals(const u8* a, u32 alen, const u8* b, u32 blen)
{
    if (a == nullptr || b == nullptr || alen == 0 || blen == 0)
        return false;
    while (alen > 1 && a[0] == 0x00)
    {
        ++a;
        --alen;
    }
    while (blen > 1 && b[0] == 0x00)
    {
        ++b;
        --blen;
    }
    if (alen != blen)
        return false;
    for (u32 i = 0; i < alen; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

bool BytesEq(const u8* a, const u8* b, u32 len)
{
    for (u32 i = 0; i < len; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// Strict RFC 5280 / RFC 6960 Extensions validator for CRL & OCSP extension blocks:
// requires SEQUENCE SIZE (1..MAX) OF Extension, canonical OIDs, no duplicate
// extension OIDs, exact DER BOOLEAN encoding, and REJECTS ANY critical extension
// (e.g. deltaCRLIndicator, certificateIssuer, or critical OCSP extensions) so
// unrecognized critical semantics never fail open. The one exception is
// `known_critical`, an extension the caller promises to evaluate itself.
bool ValidateExtensions(const u8* seq_val, u32 seq_len, const u8* known_critical = nullptr, u32 known_critical_len = 0)
{
    using namespace duetos::crypto::asn1;
    if (seq_val == nullptr || seq_len == 0)
        return false;
    constexpr u32 kMaxExts = 32;
    const u8* seen_oid[kMaxExts]{};
    u32 seen_len[kMaxExts]{};
    u32 seen_count = 0;

    u32 off = 0;
    while (off < seq_len)
    {
        Element ext{};
        if (!ReadStrict(seq_val + off, seq_len - off, &ext) || ext.tag != kTagSequence || ext.len == 0)
            return false;
        Element oid{};
        if (!ReadStrict(ext.value, ext.len, &oid) || !IsCanonicalOid(oid))
            return false;
        for (u32 i = 0; i < seen_count; ++i)
        {
            if (seen_len[i] == oid.len && BytesEq(seen_oid[i], oid.value, oid.len))
                return false; // duplicate extension OID
        }
        if (seen_count >= kMaxExts)
            return false; // fail closed on excessive extension count
        seen_oid[seen_count] = oid.value;
        seen_len[seen_count] = oid.len;
        ++seen_count;

        u32 eoff = oid.header_len + oid.len;
        if (eoff >= ext.len)
            return false;
        Element f{};
        if (!ReadStrict(ext.value + eoff, ext.len - eoff, &f))
            return false;
        if (f.tag == kDerTagBoolean)
        {
            // DER forbids encoding default FALSE (0x00).
            if (known_critical == nullptr || !OidEquals(oid, known_critical, known_critical_len) || f.len != 1 ||
                f.value[0] != 0xFF)
                return false;
            eoff += f.header_len + f.len;
            if (eoff >= ext.len || !ReadStrict(ext.value + eoff, ext.len - eoff, &f))
                return false;
        }
        if (f.tag != kTagOctetString || eoff + f.header_len + f.len != ext.len)
            return false;
        off += ext.header_len + ext.len;
    }
    return off == seq_len && seen_count > 0;
}

// Locate the extnValue OCTET STRING content of `oid` inside an already
// ValidateExtensions-checked Extensions SEQUENCE body. Returns
// false when absent.
bool FindExtnValue(const u8* seq_val, u32 seq_len, const u8* oid_body, u32 oid_len, const u8** out, u32* out_len)
{
    using namespace duetos::crypto::asn1;
    u32 off = 0;
    while (off < seq_len)
    {
        Element ext{};
        if (!ReadStrict(seq_val + off, seq_len - off, &ext) || ext.tag != kTagSequence)
            return false;
        Element oid{};
        if (!ReadStrict(ext.value, ext.len, &oid))
            return false;
        u32 eoff = oid.header_len + oid.len;
        Element val{};
        if (eoff >= ext.len || !ReadStrict(ext.value + eoff, ext.len - eoff, &val))
            return false;
        if (val.tag == kDerTagBoolean)
        {
            eoff += val.header_len + val.len;
            if (eoff >= ext.len || !ReadStrict(ext.value + eoff, ext.len - eoff, &val))
                return false;
        }
        if (val.tag != kTagOctetString)
            return false;
        if (OidEquals(oid, oid_body, oid_len))
        {
            *out = val.value;
            *out_len = val.len;
            return true;
        }
        off += ext.header_len + ext.len;
    }
    return false;
}

// GeneralNames bodies share a URI, compared byte for byte.
bool ShareUri(const Element& a, const Element& b)
{
    using namespace duetos::crypto::asn1;
    for (u32 aoff = 0; aoff < a.len;)
    {
        Element an{};
        if (!ReadStrict(a.value + aoff, a.len - aoff, &an))
            return false;
        aoff += an.header_len + an.len;
        for (u32 boff = 0; an.tag == 0x86 && boff < b.len;)
        {
            Element bn{};
            if (!ReadStrict(b.value + boff, b.len - boff, &bn))
                return false;
            boff += bn.header_len + bn.len;
            if (bn.tag == 0x86 && bn.len == an.len && BytesEq(an.value, bn.value, an.len))
                return true;
        }
    }
    return false;
}

// One of the certificate's distribution points has a name in `full_name`. As
// in DecodeCrlDistributionPoints, a point limited to some reasons or served
// by another CRL issuer does not count.
bool CertNamesPoint(const ParsedCert& cert, const Element& full_name)
{
    using namespace duetos::crypto::asn1;
    Element points{};
    if (cert.crldp == nullptr || !ReadExact(cert.crldp, cert.crldp_len, kTagSequence, &points))
        return false;
    for (u32 off = 0; off < points.len;)
    {
        Element point{};
        if (!ReadStrict(points.value + off, points.len - off, &point) || point.tag != kTagSequence)
            return false;
        off += point.header_len + point.len;
        Element dpn{};
        Element names{};
        if (ReadExact(point.value, point.len, 0xA0, &dpn) && ReadExact(dpn.value, dpn.len, 0xA0, &names) &&
            ShareUri(names, full_name))
            return true;
    }
    return false;
}

// RFC 5280 sec. 6.3.3 (b)(2): may this CRL's silence about `cert` be read as
// "not revoked"? `exts` is the ValidateExtensions-checked crlExtensions body.
// A CRL for one shard names its distribution point, and the certificate must
// name the same one: plain HTTP lets an attacker swap in another genuine shard.
//   IssuingDistributionPoint ::= SEQUENCE { distributionPoint [0] OPT, onlyContainsUserCerts [1],
//     onlyContainsCACerts [2], onlySomeReasons [3] OPT, indirectCRL [4], onlyContainsAttributeCerts [5] }
bool CrlCoversCert(const Element& exts, const ParsedCert& cert)
{
    using namespace duetos::crypto::asn1;
    const u8* val = nullptr;
    u32 val_len = 0;
    // A delta CRL lists only changes since its base (it must be critical, but do not rely on that).
    if (FindExtnValue(exts.value, exts.len, kOidDeltaCrlIndicator, sizeof(kOidDeltaCrlIndicator), &val, &val_len))
        return false;
    if (!FindExtnValue(exts.value, exts.len, kOidIssuingDistributionPoint, sizeof(kOidIssuingDistributionPoint), &val,
                       &val_len))
        return true;
    Element idp{};
    if (!ReadExact(val, val_len, kTagSequence, &idp) || idp.len == 0)
        return false;
    const bool is_ca = cert.bc_seen && cert.bc_is_ca;
    u32 next_field = 0;
    for (u32 off = 0; off < idp.len;)
    {
        Element f{};
        if (!ReadStrict(idp.value + off, idp.len - off, &f))
            return false;
        off += f.header_len + f.len;
        const u32 field = f.tag & 0x1Fu;
        if (field < next_field)
            return false; // repeated or out of order
        next_field = field + 1;
        Element full_name{};
        if (f.tag == 0xA0)
        {
            // nameRelativeToCRLIssuer [1] is not supported and so never matches.
            if (!ReadExact(f.value, f.len, 0xA0, &full_name) || !CertNamesPoint(cert, full_name))
                return false;
        }
        else if (f.tag == 0x81 || f.tag == 0x82)
        {
            const bool wants_ca = f.tag == 0x82;
            if (f.len != 1 || f.value[0] != 0xFF || wants_ca != is_ca)
                return false;
        }
        else
        {
            return false; // some reasons only, indirect, attribute certificates, or unknown
        }
    }
    return true;
}

} // namespace

RevocationStatus VerifyCrlForCert(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                  const u8* crl_der, u32 crl_len, u64 now_unix)
{
    return VerifyCrlForCertEx(cert_der, cert_len, issuer_der, issuer_len, crl_der, crl_len, now_unix, 0, nullptr);
}

RevocationStatus VerifyCrlForCertEx(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                    const u8* crl_der, u32 crl_len, u64 now_unix, u32 clock_skew_sec,
                                    u64* out_next_update, const char** out_reason)
{
    using namespace duetos::crypto::asn1;
    VerifyBudget budget{};
    VerifyBudgetRecorder record_budget(&budget);
    if (out_next_update != nullptr)
        *out_next_update = 0;
    // What the next checks reject for; dropped again once the CRL is accepted.
    const char* unused_reason = nullptr;
    const char*& reason = out_reason != nullptr ? *out_reason : unused_reason;
    reason = "CRL issuer certificate not usable";
    if (cert_der == nullptr || issuer_der == nullptr || crl_der == nullptr || crl_len == 0 || crl_len > 256u * 1024u)
        return RevocationStatus::Invalid;

    ParsedCert cert{};
    ParsedCert issuer{};
    if (!ParseOne(cert_der, cert_len, &cert) || !ParseOne(issuer_der, issuer_len, &issuer))
        return RevocationStatus::Invalid;
    if (cert.base.serial == nullptr || cert.base.serial_len == 0)
        return RevocationStatus::Invalid;
    if (!DnEquals(cert.issuer_dn, cert.issuer_dn_len, issuer.subject_dn, issuer.subject_dn_len))
        return RevocationStatus::Invalid;
    if (!HasUsableKey(issuer) || !WithinValidity(issuer, now_unix))
        return RevocationStatus::Invalid;
    if (!issuer.bc_seen || !issuer.bc_valid || !issuer.bc_is_ca)
        return RevocationStatus::Invalid;
    if (issuer.ku_seen && (!issuer.ku_valid || !issuer.ku_crl_sign))
        return RevocationStatus::Invalid;
    if (!IssuerSignsBudgeted(cert, issuer, &budget))
        return RevocationStatus::Invalid;

    reason = "CRL malformed";
    // CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
    Element outer{};
    if (!ReadExact(crl_der, crl_len, kTagSequence, &outer))
        return RevocationStatus::Invalid;

    u32 off = 0;
    Element tbs{};
    if (!ReadStrict(outer.value, outer.len, &tbs) || tbs.tag != kTagSequence)
        return RevocationStatus::Invalid;
    const u8* tbs_raw = outer.value;
    const u32 tbs_raw_len = tbs.header_len + tbs.len;
    off += tbs_raw_len;

    Element outer_alg{};
    if (off >= outer.len || !ReadStrict(outer.value + off, outer.len - off, &outer_alg) ||
        outer_alg.tag != kTagSequence)
        return RevocationStatus::Invalid;
    const u8* outer_alg_raw = outer.value + off;
    const u32 outer_alg_raw_len = outer_alg.header_len + outer_alg.len;
    off += outer_alg_raw_len;

    Element sig_bs{};
    if (off >= outer.len || !ReadStrict(outer.value + off, outer.len - off, &sig_bs) || sig_bs.tag != kTagBitString ||
        sig_bs.len < 2 || sig_bs.value[0] != 0x00)
        return RevocationStatus::Invalid;
    off += sig_bs.header_len + sig_bs.len;
    if (off != outer.len)
        return RevocationStatus::Invalid;

    // Walk TBSCertList ::= SEQUENCE { version OPT, signature, issuer, thisUpdate,
    //                                 nextUpdate OPT, revokedCertificates OPT, crlExtensions [0] OPT }
    u32 toff = 0;
    Element e{};
    if (!ReadStrict(tbs.value, tbs.len, &e))
        return RevocationStatus::Invalid;
    if (e.tag == kTagInteger)
    {
        // RFC 5280 §5.1.2.1: if version is present, it MUST be v2 (1).
        if (e.len != 1 || e.value[0] != 1u)
            return RevocationStatus::Invalid;
        toff += e.header_len + e.len;
        if (toff >= tbs.len || !ReadStrict(tbs.value + toff, tbs.len - toff, &e))
            return RevocationStatus::Invalid;
    }

    // Inner signature AlgorithmIdentifier must match outer byte-for-byte.
    if (e.tag != kTagSequence)
        return RevocationStatus::Invalid;
    const u8* inner_alg_raw = tbs.value + toff;
    const u32 inner_alg_raw_len = e.header_len + e.len;
    if (inner_alg_raw_len != outer_alg_raw_len || !BytesEq(inner_alg_raw, outer_alg_raw, outer_alg_raw_len))
        return RevocationStatus::Invalid;
    toff += inner_alg_raw_len;

    const CertSigAlgo sig_algo = ClassifyAlgorithmIdentifier(outer_alg);
    if (sig_algo == CertSigAlgo::Other)
    {
        reason = "CRL signature algorithm not supported";
        return RevocationStatus::Invalid;
    }

    // Issuer Name must match issuer certificate's subject DN.
    Element crl_issuer{};
    if (toff >= tbs.len || !ReadStrict(tbs.value + toff, tbs.len - toff, &crl_issuer) || crl_issuer.tag != kTagSequence)
        return RevocationStatus::Invalid;
    if (!DnEquals(tbs.value + toff, crl_issuer.header_len + crl_issuer.len, issuer.subject_dn, issuer.subject_dn_len))
    {
        reason = "CRL from another issuer";
        return RevocationStatus::Invalid;
    }
    toff += crl_issuer.header_len + crl_issuer.len;

    // thisUpdate (mandatory Time).
    Element this_upd{};
    if (toff >= tbs.len || !ReadStrict(tbs.value + toff, tbs.len - toff, &this_upd))
        return RevocationStatus::Invalid;
    u64 this_update_unix = 0;
    if (!ParseTime(this_upd.value, this_upd.len, this_upd.tag, &this_update_unix))
        return RevocationStatus::Invalid;
    toff += this_upd.header_len + this_upd.len;

    // nextUpdate (optional Time).
    bool has_next_update = false;
    u64 next_update_unix = 0;
    if (toff < tbs.len)
    {
        Element next_el{};
        if (!ReadStrict(tbs.value + toff, tbs.len - toff, &next_el))
            return RevocationStatus::Invalid;
        if (next_el.tag == kTagUtcTime || next_el.tag == kTagGeneralizedTime)
        {
            if (!ParseTime(next_el.value, next_el.len, next_el.tag, &next_update_unix))
                return RevocationStatus::Invalid;
            has_next_update = true;
            toff += next_el.header_len + next_el.len;
        }
    }

    // Freshness window check (thisUpdate may be up to `clock_skew_sec` in
    // the future, nextUpdate up to `clock_skew_sec` in the past).
    reason = "CRL stale or not yet valid";
    const u64 skew = clock_skew_sec;
    if (this_update_unix > now_unix + skew)
        return RevocationStatus::Invalid;
    if (has_next_update && (next_update_unix < this_update_unix || now_unix > next_update_unix + skew))
        return RevocationStatus::Invalid;

    // Verify CA signature over raw TBSCertList before trusting entries.
    reason = "CRL signature invalid";
    if (!VerifyRawSignatureBudgeted(tbs_raw, tbs_raw_len, sig_algo, sig_bs.value + 1, sig_bs.len - 1, issuer, &budget))
        return RevocationStatus::Invalid;

    reason = "CRL entry malformed or with a critical extension";
    // Optional revokedCertificates (SEQUENCE OF SEQUENCE { userCertificate, revocationDate, ... }).
    bool found_revoked = false;
    if (toff < tbs.len)
    {
        Element next_el{};
        if (!ReadStrict(tbs.value + toff, tbs.len - toff, &next_el))
            return RevocationStatus::Invalid;
        if (next_el.tag == kTagSequence)
        {
            u32 roff = 0;
            while (roff < next_el.len)
            {
                Element entry{};
                if (!ReadStrict(next_el.value + roff, next_el.len - roff, &entry) || entry.tag != kTagSequence)
                    return RevocationStatus::Invalid;
                Element ser{};
                if (!ReadStrict(entry.value, entry.len, &ser) || ser.tag != kTagInteger || ser.len == 0)
                    return RevocationStatus::Invalid;
                u32 eoff = ser.header_len + ser.len;
                Element rdate{};
                if (eoff >= entry.len || !ReadStrict(entry.value + eoff, entry.len - eoff, &rdate))
                    return RevocationStatus::Invalid;
                u64 rev_unix = 0;
                if (!ParseTime(rdate.value, rdate.len, rdate.tag, &rev_unix))
                    return RevocationStatus::Invalid;
                eoff += rdate.header_len + rdate.len;
                if (eoff < entry.len)
                {
                    // Optional crlEntryExtensions SEQUENCE (reject any critical entry extension).
                    Element eext{};
                    if (!ReadStrict(entry.value + eoff, entry.len - eoff, &eext) || eext.tag != kTagSequence ||
                        !ValidateExtensions(eext.value, eext.len))
                        return RevocationStatus::Invalid;
                    eoff += eext.header_len + eext.len;
                }
                if (eoff != entry.len)
                    return RevocationStatus::Invalid;

                if (SerialEquals(ser.value, ser.len, cert.base.serial, cert.base.serial_len))
                    found_revoked = true;
                roff += entry.header_len + entry.len;
            }
            if (roff != next_el.len)
                return RevocationStatus::Invalid;
            toff += next_el.header_len + next_el.len;
        }
    }

    // Optional crlExtensions [0] EXPLICIT Extensions. issuingDistributionPoint may be critical because
    // CrlCoversCert evaluates it; any other critical extension is refused.
    reason = "CRL extension malformed, or critical and not supported";
    bool covers = true;
    if (toff < tbs.len)
    {
        Element cext{};
        Element cext_seq{};
        if (!ReadStrict(tbs.value + toff, tbs.len - toff, &cext) || cext.tag != 0xA0 ||
            !ReadExact(cext.value, cext.len, kTagSequence, &cext_seq) ||
            !ValidateExtensions(cext_seq.value, cext_seq.len, kOidIssuingDistributionPoint,
                                sizeof(kOidIssuingDistributionPoint)))
            return RevocationStatus::Invalid;
        covers = CrlCoversCert(cext_seq, cert);
        toff += cext.header_len + cext.len;
    }
    if (toff != tbs.len)
        return RevocationStatus::Invalid;

    // The certificate's own issuer listed it, so it is revoked whatever part of its certificates this CRL is
    // about. Only the absence of an entry depends on the scope.
    if (!found_revoked && !covers)
    {
        reason = "CRL does not cover this certificate";
        return RevocationStatus::Invalid;
    }
    reason = nullptr;

    if (out_next_update != nullptr && has_next_update)
        *out_next_update = next_update_unix;
    return found_revoked ? RevocationStatus::Revoked : RevocationStatus::Good;
}

namespace
{

// RFC 8954 nonce comparison: the extnValue content is either the nonce
// wrapped in an OCTET STRING (RFC 8954 / OpenSSL) or, from older
// responders, the raw nonce bytes. Either form must equal what we sent.
bool NonceMatches(const u8* v, u32 v_len, const u8* nonce, u32 nonce_len)
{
    using namespace duetos::crypto::asn1;
    if (v_len == nonce_len && BytesEq(v, nonce, nonce_len))
        return true;
    Element inner{};
    if (ReadExact(v, v_len, kTagOctetString, &inner) && inner.len == nonce_len &&
        BytesEq(inner.value, nonce, nonce_len))
        return true;
    return false;
}

} // namespace

RevocationStatus VerifyOcspResponse(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                    const u8* ocsp_der, u32 ocsp_len, u64 now_unix)
{
    const OcspVerifyOptions legacy{0, 0, nullptr, 0, false};
    return VerifyOcspResponseEx(cert_der, cert_len, issuer_der, issuer_len, ocsp_der, ocsp_len, now_unix, legacy,
                                nullptr);
}

RevocationStatus VerifyOcspResponseEx(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                      const u8* ocsp_der, u32 ocsp_len, u64 now_unix, const OcspVerifyOptions& opts,
                                      OcspVerifyResult* out)
{
    using namespace duetos::crypto::asn1;
    VerifyBudget budget{};
    VerifyBudgetRecorder record_budget(&budget);
    if (out != nullptr)
        *out = OcspVerifyResult{RevocationStatus::Invalid, 0, 0, 0, false, 0, false, nullptr};
    auto fail = [out](const char* why) -> RevocationStatus
    {
        if (out != nullptr)
        {
            out->status = RevocationStatus::Invalid;
            out->reason = why;
        }
        return RevocationStatus::Invalid;
    };
    if (cert_der == nullptr || issuer_der == nullptr || ocsp_der == nullptr || ocsp_len == 0 || ocsp_len > 64u * 1024u)
        return fail("bad arguments / oversized response");
    if (opts.nonce_len > 0 && (opts.nonce == nullptr || opts.nonce_len > 64u))
        return fail("bad nonce option");
    const u64 skew = opts.clock_skew_sec;

    ParsedCert cert{};
    ParsedCert issuer{};
    if (!ParseOne(cert_der, cert_len, &cert) || !ParseOne(issuer_der, issuer_len, &issuer))
        return fail("certificate or issuer does not parse");
    if (cert.base.serial == nullptr || cert.base.serial_len == 0 || issuer.base.spki_key_bits == nullptr ||
        issuer.base.spki_key_bits_len == 0)
        return fail("certificate or issuer missing serial / key");
    if (!DnEquals(cert.issuer_dn, cert.issuer_dn_len, issuer.subject_dn, issuer.subject_dn_len))
        return fail("issuer name mismatch");
    if (!HasUsableKey(issuer) || !IsUsableIssuer(issuer, 0) || !WithinValidity(issuer, now_unix))
        return fail("issuer unusable");
    if (!IssuerSignsBudgeted(cert, issuer, &budget))
        return fail("issuer did not sign certificate");

    // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }
    Element resp_outer{};
    if (!ReadExact(ocsp_der, ocsp_len, kTagSequence, &resp_outer))
        return fail("OCSPResponse framing");
    Element status_el{};
    if (!ReadStrict(resp_outer.value, resp_outer.len, &status_el) || status_el.tag != kDerTagEnumerated ||
        status_el.len != 1 || status_el.value[0] != 0x00) // 0 = successful
        return fail("responseStatus not successful");
    u32 roff = status_el.header_len + status_el.len;
    if (roff >= resp_outer.len)
        return fail("responseBytes missing");
    Element rb_wrap{};
    if (!ReadStrict(resp_outer.value + roff, resp_outer.len - roff, &rb_wrap) || rb_wrap.tag != 0xA0 ||
        roff + rb_wrap.header_len + rb_wrap.len != resp_outer.len)
        return fail("responseBytes framing");

    // ResponseBytes ::= SEQUENCE { responseType OID, response OCTET STRING }
    Element rb_seq{};
    if (!ReadExact(rb_wrap.value, rb_wrap.len, kTagSequence, &rb_seq))
        return fail("ResponseBytes framing");
    Element rtype{};
    if (!ReadStrict(rb_seq.value, rb_seq.len, &rtype) || !IsCanonicalOid(rtype) ||
        !OidEquals(rtype, kOidOcspBasic, sizeof(kOidOcspBasic)))
        return fail("responseType not id-pkix-ocsp-basic");
    const u32 rval_off = rtype.header_len + rtype.len;
    Element rval{};
    if (rval_off >= rb_seq.len || !ReadStrict(rb_seq.value + rval_off, rb_seq.len - rval_off, &rval) ||
        rval.tag != kTagOctetString || rval_off + rval.header_len + rval.len != rb_seq.len)
        return fail("ResponseBytes.response framing");

    // BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm, signature, certs [0] OPTIONAL }
    Element basic{};
    if (!ReadExact(rval.value, rval.len, kTagSequence, &basic))
        return fail("BasicOCSPResponse framing");
    u32 boff = 0;
    Element tbs_rd{};
    if (!ReadStrict(basic.value, basic.len, &tbs_rd) || tbs_rd.tag != kTagSequence)
        return fail("ResponseData framing");
    const u8* tbs_raw = basic.value;
    const u32 tbs_raw_len = tbs_rd.header_len + tbs_rd.len;
    boff += tbs_raw_len;

    Element sig_alg_el{};
    if (boff >= basic.len || !ReadStrict(basic.value + boff, basic.len - boff, &sig_alg_el) ||
        sig_alg_el.tag != kTagSequence)
        return fail("signatureAlgorithm framing");
    const CertSigAlgo sig_algo = ClassifyAlgorithmIdentifier(sig_alg_el);
    if (sig_algo == CertSigAlgo::Other)
        return fail("unsupported responder signature algorithm");
    boff += sig_alg_el.header_len + sig_alg_el.len;

    Element sig_bs{};
    if (boff >= basic.len || !ReadStrict(basic.value + boff, basic.len - boff, &sig_bs) ||
        sig_bs.tag != kTagBitString || sig_bs.len < 2 || sig_bs.value[0] != 0x00)
        return fail("signature framing");
    boff += sig_bs.header_len + sig_bs.len;

    // Optional certs [0] EXPLICIT SEQUENCE OF Certificate.
    Element certs_seq{};
    bool has_certs = false;
    if (boff < basic.len)
    {
        Element cwrap{};
        if (!ReadStrict(basic.value + boff, basic.len - boff, &cwrap) || cwrap.tag != 0xA0)
            return fail("certs framing");
        if (!ReadExact(cwrap.value, cwrap.len, kTagSequence, &certs_seq))
            return fail("certs framing");
        has_certs = true;
        boff += cwrap.header_len + cwrap.len;
    }
    if (boff != basic.len)
        return fail("trailing data in BasicOCSPResponse");

    // ResponseData ::= SEQUENCE { [0] version OPT, responderID, producedAt, responses, [1] exts OPT }
    u32 rdoff = 0;
    Element rde{};
    if (!ReadStrict(tbs_rd.value, tbs_rd.len, &rde))
        return fail("ResponseData body");
    if (rde.tag == 0xA0) // [0] EXPLICIT Version DEFAULT v1(0)
    {
        Element ver{};
        if (!ReadExact(rde.value, rde.len, kTagInteger, &ver) || ver.len != 1 || ver.value[0] != 0u)
            return fail("unsupported ResponseData version");
        rdoff += rde.header_len + rde.len;
        if (rdoff >= tbs_rd.len || !ReadStrict(tbs_rd.value + rdoff, tbs_rd.len - rdoff, &rde))
            return fail("ResponseData body");
    }

    // responderID: [1] byName (Name) or [2] byKey (KeyHash OCTET STRING 20B SHA-1).
    const Element responder_id = rde;
    if (responder_id.tag != 0xA1 && responder_id.tag != 0xA2)
        return fail("responderID framing");
    rdoff += responder_id.header_len + responder_id.len;

    // producedAt GeneralizedTime.
    Element produced_at{};
    if (rdoff >= tbs_rd.len || !ReadStrict(tbs_rd.value + rdoff, tbs_rd.len - rdoff, &produced_at) ||
        produced_at.tag != kTagGeneralizedTime)
        return fail("producedAt framing");
    u64 produced_unix = 0;
    if (!ParseTime(produced_at.value, produced_at.len, produced_at.tag, &produced_unix))
        return fail("producedAt time");
    rdoff += produced_at.header_len + produced_at.len;

    // responses SEQUENCE OF SingleResponse.
    Element responses{};
    if (rdoff >= tbs_rd.len || !ReadStrict(tbs_rd.value + rdoff, tbs_rd.len - rdoff, &responses) ||
        responses.tag != kTagSequence || responses.len == 0)
        return fail("responses framing");
    rdoff += responses.header_len + responses.len;

    // Optional responseExtensions [1] EXPLICIT Extensions (reject any critical extension).
    const u8* nonce_val = nullptr;
    u32 nonce_val_len = 0;
    bool nonce_present = false;
    if (rdoff < tbs_rd.len)
    {
        Element rext{};
        Element rext_seq{};
        if (!ReadStrict(tbs_rd.value + rdoff, tbs_rd.len - rdoff, &rext) || rext.tag != 0xA1 ||
            !ReadExact(rext.value, rext.len, kTagSequence, &rext_seq) ||
            !ValidateExtensions(rext_seq.value, rext_seq.len))
            return fail("responseExtensions malformed or critical");
        nonce_present = FindExtnValue(rext_seq.value, rext_seq.len, kOidOcspNonce, sizeof(kOidOcspNonce), &nonce_val,
                                      &nonce_val_len);
        rdoff += rext.header_len + rext.len;
    }
    if (rdoff != tbs_rd.len)
        return fail("trailing data in ResponseData");

    // Helper: check if `cand` matches ResponderID.
    auto matches_responder_id = [&](const ParsedCert& cand) -> bool
    {
        if (responder_id.tag == 0xA1)
        {
            return DnEquals(responder_id.value, responder_id.len, cand.subject_dn, cand.subject_dn_len);
        }
        Element kh{};
        if (!ReadExact(responder_id.value, responder_id.len, kTagOctetString, &kh) || kh.len != 20u)
            return false;
        if (cand.base.spki_key_bits == nullptr || cand.base.spki_key_bits_len == 0)
            return false;
        u8 sha1_key[20];
        OcspSha1Hash(cand.base.spki_key_bits, cand.base.spki_key_bits_len, sha1_key);
        return BytesEq(kh.value, sha1_key, 20u);
    };

    // Verify responder signature (RFC 6960 sec. 4.2.2.2): either the CA itself
    // (`issuer`) or an AUTHORIZED delegated responder from
    // BasicOCSPResponse.certs - a certificate issued DIRECTLY by `issuer`,
    // valid at `now_unix`, whose extendedKeyUsage explicitly carries
    // id-kp-OCSPSigning (anyExtendedKeyUsage does NOT authorise it), and
    // which matches the ResponderID.
    bool sig_verified = false;
    if (matches_responder_id(issuer) &&
        VerifyRawSignatureBudgeted(tbs_raw, tbs_raw_len, sig_algo, sig_bs.value + 1, sig_bs.len - 1, issuer, &budget))
    {
        sig_verified = true;
    }
    else if (has_certs)
    {
        u32 coff = 0;
        u32 cert_count = 0;
        while (coff < certs_seq.len && !sig_verified && !budget.exhausted)
        {
            if (++cert_count > kMaxChainCerts)
                return fail("too many responder certificates");
            Element ce{};
            if (!ReadStrict(certs_seq.value + coff, certs_seq.len - coff, &ce) || ce.tag != kTagSequence)
                return fail("responder certificate framing");
            ParsedCert resp_cert{};
            if (ParseOne(certs_seq.value + coff, ce.header_len + ce.len, &resp_cert) && HasUsableKey(resp_cert) &&
                WithinValidity(resp_cert, now_unix) && resp_cert.eku_seen && resp_cert.eku_valid &&
                (resp_cert.eku_mask & kEkuOcspSigning) != 0 && matches_responder_id(resp_cert) &&
                IssuerSignsBudgeted(resp_cert, issuer, &budget) &&
                VerifyRawSignatureBudgeted(tbs_raw, tbs_raw_len, sig_algo, sig_bs.value + 1, sig_bs.len - 1, resp_cert,
                                           &budget))
            {
                sig_verified = true;
            }
            coff += ce.header_len + ce.len;
        }
    }
    if (!sig_verified)
        return fail("responder signature not verified by issuer or authorized delegate");

    // Signed data is now trusted. producedAt may not be in the future.
    if (produced_unix > now_unix + skew)
        return fail("producedAt in the future");

    // Nonce policy (RFC 8954): checked only after the signature, so a
    // mismatch is the responder's statement, not an attacker's edit.
    if (opts.nonce_len > 0)
    {
        if (nonce_present)
        {
            if (!NonceMatches(nonce_val, nonce_val_len, opts.nonce, opts.nonce_len))
                return fail("nonce mismatch");
        }
        else if (opts.require_nonce)
        {
            return fail("nonce required but absent");
        }
    }

    // Precompute expected issuerNameHash & issuerKeyHash for SHA-1 and SHA-256.
    u8 issuer_name_sha1[20], issuer_key_sha1[20];
    u8 issuer_name_sha256[32], issuer_key_sha256[32];
    OcspSha1Hash(issuer.subject_dn, issuer.subject_dn_len, issuer_name_sha1);
    OcspSha1Hash(issuer.base.spki_key_bits, issuer.base.spki_key_bits_len, issuer_key_sha1);
    duetos::crypto::Sha256Hash(issuer.subject_dn, issuer.subject_dn_len, issuer_name_sha256);
    duetos::crypto::Sha256Hash(issuer.base.spki_key_bits, issuer.base.spki_key_bits_len, issuer_key_sha256);

    // Walk EVERY SingleResponse (full structural validation), remembering
    // the one whose CertID matches. Two matching entries that disagree are
    // refused rather than first-wins.
    bool matched = false;
    RevocationStatus match_status = RevocationStatus::Invalid;
    u64 match_this = 0;
    u64 match_next = 0;
    bool match_has_next = false;
    u64 match_rev_time = 0;
    u32 soff = 0;
    while (soff < responses.len)
    {
        Element sr{};
        if (!ReadStrict(responses.value + soff, responses.len - soff, &sr) || sr.tag != kTagSequence)
            return fail("SingleResponse framing");
        u32 o = 0;
        Element cid{};
        if (!ReadStrict(sr.value, sr.len, &cid) || cid.tag != kTagSequence)
            return fail("CertID framing");
        o += cid.header_len + cid.len;

        // Parse CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
        u32 co = 0;
        Element halg{}, inhash{}, ikhash{}, cser{};
        if (!ReadStrict(cid.value, cid.len, &halg) || halg.tag != kTagSequence)
            return fail("CertID hashAlgorithm");
        co += halg.header_len + halg.len;
        if (co >= cid.len || !ReadStrict(cid.value + co, cid.len - co, &inhash) || inhash.tag != kTagOctetString)
            return fail("CertID issuerNameHash");
        co += inhash.header_len + inhash.len;
        if (co >= cid.len || !ReadStrict(cid.value + co, cid.len - co, &ikhash) || ikhash.tag != kTagOctetString)
            return fail("CertID issuerKeyHash");
        co += ikhash.header_len + ikhash.len;
        if (co >= cid.len || !ReadStrict(cid.value + co, cid.len - co, &cser) || cser.tag != kTagInteger ||
            cser.len == 0)
            return fail("CertID serialNumber");
        co += cser.header_len + cser.len;
        if (co != cid.len)
            return fail("CertID trailing data");

        // Determine CertID hash algorithm (SHA-1 or SHA-256).
        Element hoid{};
        if (!ReadStrict(halg.value, halg.len, &hoid) || !IsCanonicalOid(hoid) ||
            !IsOptionalDerNullEnd(halg, hoid.header_len + hoid.len))
            return fail("CertID hash OID");

        bool cid_match = false;
        if (OidEquals(hoid, kOidSha1, sizeof(kOidSha1)))
        {
            if (inhash.len == 20u && ikhash.len == 20u && BytesEq(inhash.value, issuer_name_sha1, 20u) &&
                BytesEq(ikhash.value, issuer_key_sha1, 20u) &&
                SerialEquals(cser.value, cser.len, cert.base.serial, cert.base.serial_len))
                cid_match = true;
        }
        else if (OidEquals(hoid, kOidSha256, sizeof(kOidSha256)))
        {
            if (inhash.len == 32u && ikhash.len == 32u && BytesEq(inhash.value, issuer_name_sha256, 32u) &&
                BytesEq(ikhash.value, issuer_key_sha256, 32u) &&
                SerialEquals(cser.value, cser.len, cert.base.serial, cert.base.serial_len))
                cid_match = true;
        }

        // certStatus: [0] IMPLICIT NULL (0x80), [1] IMPLICIT RevokedInfo (0xA1), [2] IMPLICIT NULL (0x82).
        Element cstatus{};
        if (o >= sr.len || !ReadStrict(sr.value + o, sr.len - o, &cstatus))
            return fail("certStatus framing");
        RevocationStatus st = RevocationStatus::Invalid;
        u64 rev_unix = 0;
        if (cstatus.tag == 0x80 && cstatus.len == 0)
        {
            st = RevocationStatus::Good;
        }
        else if (cstatus.tag == 0xA1 && cstatus.len > 0)
        {
            // RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime, revocationReason [0] EXPLICIT CRLReason OPT }
            Element rtime{};
            if (!ReadStrict(cstatus.value, cstatus.len, &rtime) || rtime.tag != kTagGeneralizedTime ||
                !ParseTime(rtime.value, rtime.len, rtime.tag, &rev_unix))
                return fail("RevokedInfo framing");
            st = RevocationStatus::Revoked;
        }
        else if (cstatus.tag == 0x82 && cstatus.len == 0)
        {
            st = RevocationStatus::Unknown;
        }
        else
        {
            return fail("certStatus choice");
        }
        o += cstatus.header_len + cstatus.len;

        // thisUpdate GeneralizedTime.
        Element this_upd{};
        if (o >= sr.len || !ReadStrict(sr.value + o, sr.len - o, &this_upd) || this_upd.tag != kTagGeneralizedTime)
            return fail("thisUpdate framing");
        u64 this_unix = 0;
        if (!ParseTime(this_upd.value, this_upd.len, this_upd.tag, &this_unix))
            return fail("thisUpdate time");
        o += this_upd.header_len + this_upd.len;

        // Optional nextUpdate [0] EXPLICIT GeneralizedTime.
        bool has_next = false;
        u64 next_unix = 0;
        if (o < sr.len)
        {
            Element f{};
            if (!ReadStrict(sr.value + o, sr.len - o, &f))
                return fail("SingleResponse tail");
            if (f.tag == 0xA0)
            {
                Element nu{};
                if (!ReadExact(f.value, f.len, kTagGeneralizedTime, &nu) ||
                    !ParseTime(nu.value, nu.len, nu.tag, &next_unix))
                    return fail("nextUpdate framing");
                has_next = true;
                o += f.header_len + f.len;
            }
        }
        // Optional singleExtensions [1] EXPLICIT Extensions (reject any critical extension).
        if (o < sr.len)
        {
            Element sext{};
            Element sext_seq{};
            if (!ReadStrict(sr.value + o, sr.len - o, &sext) || sext.tag != 0xA1 ||
                !ReadExact(sext.value, sext.len, kTagSequence, &sext_seq) ||
                !ValidateExtensions(sext_seq.value, sext_seq.len))
                return fail("singleExtensions malformed or critical");
            o += sext.header_len + sext.len;
        }
        if (o != sr.len)
            return fail("SingleResponse trailing data");

        if (cid_match)
        {
            if (matched && st != match_status)
                return fail("conflicting SingleResponses for one CertID");
            if (!matched)
            {
                matched = true;
                match_status = st;
                match_this = this_unix;
                match_next = next_unix;
                match_has_next = has_next;
                match_rev_time = rev_unix;
            }
        }

        soff += sr.header_len + sr.len;
    }
    if (!matched)
        return fail("no SingleResponse for this certificate");

    // Freshness: thisUpdate not in the future, nextUpdate not in the past
    // (both with skew), and a response without nextUpdate bounded by the
    // caller's maximum age.
    if (match_this > now_unix + skew)
        return fail("thisUpdate in the future");
    if (match_has_next && (match_next < match_this || now_unix > match_next + skew))
        return fail("response expired (past nextUpdate)");
    if (!match_has_next && opts.max_age_without_next_update_sec != 0 &&
        now_unix > match_this + static_cast<u64>(opts.max_age_without_next_update_sec) + skew)
        return fail("response stale (no nextUpdate)");

    if (out != nullptr)
    {
        out->status = match_status;
        out->produced_at = produced_unix;
        out->this_update = match_this;
        out->next_update = match_has_next ? match_next : 0;
        out->has_next_update = match_has_next;
        out->revocation_time = match_rev_time;
        out->nonce_present = nonce_present;
        out->reason = nullptr;
    }
    return match_status;
}

bool FindLeafIssuer(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                    u32 chain_count, u64 now_unix, const u8** out_der, u32* out_len, const u8* explicit_anchor_der,
                    u32 explicit_anchor_len, KeyPurpose purpose)
{
    VerifyBudget budget{};
    VerifyBudgetRecorder record_budget(&budget);

    if (out_der == nullptr || out_len == nullptr)
        return false;
    *out_der = nullptr;
    *out_len = 0;
    if (leaf_der == nullptr || leaf_len == 0)
        return false;
    ParsedCert leaf{};
    if (!ParseOne(leaf_der, leaf_len, &leaf))
        return false;

    // The leaf's ACTUAL cryptographic issuer: apply the chain walk's EKU and
    // name-constraint filters before touching crypto, and charge every
    // signature verify against the per-call budget so forged same-DN issuers
    // cannot trigger unbudgeted RSA/ECDSA work.
    auto is_leaf_issuer = [&](const ParsedCert& cand) -> bool
    {
        return !budget.exhausted && HasUsableKey(cand) && IsUsableIssuer(cand, 0) && WithinValidity(cand, now_unix) &&
               EkuPermits(cand, purpose) && CheckCaNameConstraints(cand, leaf) &&
               DnEquals(leaf.issuer_dn, leaf.issuer_dn_len, cand.subject_dn, cand.subject_dn_len) &&
               IssuerSignsBudgeted(leaf, cand, &budget);
    };

    // Match Verify*'s search order: check the explicit anchor or embedded trust
    // store BEFORE untrusted chain_ders so forged same-DN chain certs cannot
    // exhaust FindLeafIssuer's budget and silently turn off revocation for a
    // leaf issued directly by a trusted root.
    if (explicit_anchor_der != nullptr && explicit_anchor_len > 0)
    {
        ParsedCert cand{};
        if (ParseOne(explicit_anchor_der, explicit_anchor_len, &cand) && is_leaf_issuer(cand))
        {
            *out_der = explicit_anchor_der;
            *out_len = explicit_anchor_len;
            return true;
        }
    }
    else
    {
        for (u32 i = 0; i < kTrustStoreCount && !budget.exhausted; ++i)
        {
            const TrustAnchor anchor = TrustStoreAt(i);
            if (!AnchorSubjectMayMatch(anchor, leaf.issuer_dn, leaf.issuer_dn_len))
                continue;
            // Match TrustAnchorVerifies: skip roots past Mozilla's
            // server_distrust_after cutoff for this leaf's notBefore.
            if (anchor.server_distrust_after != 0 && leaf.not_before > anchor.server_distrust_after)
                continue;
            ParsedCert cand{};
            if (ParseOne(anchor.der, anchor.der_len, &cand) && is_leaf_issuer(cand))
            {
                *out_der = anchor.der;
                *out_len = anchor.der_len;
                return true;
            }
        }
    }

    if (chain_ders != nullptr && chain_lens != nullptr)
    {
        const u32 count = chain_count > kMaxChainCerts ? kMaxChainCerts : chain_count;
        for (u32 i = 0; i < count && !budget.exhausted; ++i)
        {
            ParsedCert cand{};
            if (chain_ders[i] != nullptr && ParseOne(chain_ders[i], chain_lens[i], &cand) && is_leaf_issuer(cand))
            {
                *out_der = chain_ders[i];
                *out_len = chain_lens[i];
                return true;
            }
        }
    }

    return false;
}

RevocationStatus VerifyStapledOcspChainEx(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders,
                                          const u32* chain_lens, u32 chain_count, const u8* ocsp_der, u32 ocsp_len,
                                          u64 now_unix, const OcspVerifyOptions& opts, OcspVerifyResult* out,
                                          const u8* explicit_anchor_der, u32 explicit_anchor_len)
{
    if (out != nullptr)
        *out = OcspVerifyResult{RevocationStatus::Invalid, 0, 0, 0, false, 0, false, "no issuer for leaf"};
    if (leaf_der == nullptr || leaf_len == 0 || ocsp_der == nullptr || ocsp_len == 0)
        return RevocationStatus::Invalid;
    const u8* issuer = nullptr;
    u32 issuer_len = 0;
    if (!FindLeafIssuer(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, now_unix, &issuer, &issuer_len,
                        explicit_anchor_der, explicit_anchor_len))
        return RevocationStatus::Invalid;
    return VerifyOcspResponseEx(leaf_der, leaf_len, issuer, issuer_len, ocsp_der, ocsp_len, now_unix, opts, out);
}

bool VerifyStapledOcspChain(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                            u32 chain_count, const u8* ocsp_der, u32 ocsp_len, u64 now_unix,
                            const u8* explicit_anchor_der, u32 explicit_anchor_len)
{
    const OcspVerifyOptions legacy{0, 0, nullptr, 0, false};
    return VerifyStapledOcspChainEx(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, ocsp_der, ocsp_len,
                                    now_unix, legacy, nullptr, explicit_anchor_der,
                                    explicit_anchor_len) == RevocationStatus::Good;
}

namespace
{

// Copy a validated URI slice into a NUL-terminated buffer of
// kMaxRevocationUrl + 1 bytes.
void CopyUrl(const u8* v, u32 len, char* dst)
{
    const u32 n = len > kMaxRevocationUrl ? kMaxRevocationUrl : len;
    for (u32 i = 0; i < n; ++i)
        dst[i] = static_cast<char>(v[i]);
    dst[n] = '\0';
}

// Minimal DER writer for BuildOcspRequest. Every write is bounds-checked;
// `ok` latches false on the first overflow and the caller returns 0.
struct DerOut
{
    u8* buf;
    u32 cap;
    u32 off;
    bool ok;

    void Byte(u8 b)
    {
        if (!ok || off >= cap)
        {
            ok = false;
            return;
        }
        buf[off++] = b;
    }
    void Bytes(const u8* p, u32 n)
    {
        if (!ok || n > cap - off)
        {
            ok = false;
            return;
        }
        for (u32 i = 0; i < n; ++i)
            buf[off + i] = p[i];
        off += n;
    }
    // Tag + definite-length header for `len` content bytes.
    void Header(u8 tag, u32 len)
    {
        Byte(tag);
        if (len < 0x80)
        {
            Byte(static_cast<u8>(len));
        }
        else if (len <= 0xFF)
        {
            Byte(0x81);
            Byte(static_cast<u8>(len));
        }
        else if (len <= 0xFFFF)
        {
            Byte(0x82);
            Byte(static_cast<u8>(len >> 8));
            Byte(static_cast<u8>(len & 0xFF));
        }
        else
        {
            ok = false; // never needed for an OCSPRequest
        }
    }
};

// Size of a full TLV whose content is `len` bytes (definite length, < 64 KiB).
u32 TlvSize(u32 len)
{
    if (len < 0x80)
        return 2 + len;
    if (len <= 0xFF)
        return 3 + len;
    return 4 + len;
}

} // namespace

bool GetCertRevocationInfo(const u8* cert_der, u32 cert_len, CertRevocationInfo* out)
{
    if (out == nullptr)
        return false;
    *out = CertRevocationInfo{};
    ParsedCert pc{};
    if (cert_der == nullptr || !ParseOne(cert_der, cert_len, &pc))
        return false;
    out->must_staple = pc.must_staple;
    if (pc.ocsp_url != nullptr && pc.ocsp_url_len > 0)
    {
        out->has_ocsp_url = true;
        CopyUrl(pc.ocsp_url, pc.ocsp_url_len, out->ocsp_url);
    }
    if (pc.crl_url != nullptr && pc.crl_url_len > 0)
    {
        out->has_crl_url = true;
        CopyUrl(pc.crl_url, pc.crl_url_len, out->crl_url);
    }
    return true;
}

bool OcspCertIdKey(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len, u8 out[kOcspCertIdKeyBytes])
{
    if (out == nullptr)
        return false;
    ParsedCert cert{};
    ParsedCert issuer{};
    if (cert_der == nullptr || issuer_der == nullptr || !ParseOne(cert_der, cert_len, &cert) ||
        !ParseOne(issuer_der, issuer_len, &issuer))
        return false;
    if (cert.base.serial == nullptr || cert.base.serial_len == 0 || issuer.subject_dn == nullptr ||
        issuer.base.spki_key_bits == nullptr || issuer.base.spki_key_bits_len == 0)
        return false;
    u8 name_hash[32];
    u8 key_hash[32];
    duetos::crypto::Sha256Hash(issuer.subject_dn, issuer.subject_dn_len, name_hash);
    duetos::crypto::Sha256Hash(issuer.base.spki_key_bits, issuer.base.spki_key_bits_len, key_hash);
    const u8* serial = cert.base.serial;
    u32 serial_len = cert.base.serial_len;
    while (serial_len > 1 && serial[0] == 0x00)
    {
        ++serial;
        --serial_len;
    }
    duetos::crypto::Sha256Ctx ctx{};
    duetos::crypto::Sha256Init(ctx);
    duetos::crypto::Sha256Update(ctx, name_hash, 32);
    duetos::crypto::Sha256Update(ctx, key_hash, 32);
    duetos::crypto::Sha256Update(ctx, serial, serial_len);
    duetos::crypto::Sha256Final(ctx, out);
    return true;
}

u32 BuildOcspRequest(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len, const u8* nonce,
                     u32 nonce_len, u8* out, u32 cap)
{
    if (out == nullptr || (nonce_len > 0 && nonce == nullptr) || nonce_len > 32)
        return 0;
    ParsedCert cert{};
    ParsedCert issuer{};
    if (cert_der == nullptr || issuer_der == nullptr || !ParseOne(cert_der, cert_len, &cert) ||
        !ParseOne(issuer_der, issuer_len, &issuer))
        return 0;
    if (cert.base.serial == nullptr || cert.base.serial_len == 0 || cert.base.serial_len > 64 ||
        issuer.subject_dn == nullptr || issuer.base.spki_key_bits == nullptr || issuer.base.spki_key_bits_len == 0)
        return 0;

    u8 name_hash[20];
    u8 key_hash[20];
    OcspSha1Hash(issuer.subject_dn, issuer.subject_dn_len, name_hash);
    OcspSha1Hash(issuer.base.spki_key_bits, issuer.base.spki_key_bits_len, key_hash);

    // AlgorithmIdentifier { id-sha1, NULL } - the encoding OpenSSL and the
    // RFC 5019 profile use.
    constexpr u8 kSha1AlgId[] = {0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00};

    const u32 certid_len =
        static_cast<u32>(sizeof(kSha1AlgId)) + TlvSize(20) + TlvSize(20) + TlvSize(cert.base.serial_len);
    const u32 request_len = TlvSize(certid_len);  // Request ::= SEQUENCE { reqCert }
    const u32 reqlist_len = TlvSize(request_len); // SEQUENCE OF Request (exactly one)
    u32 ext_len = 0;                              // Extension SEQUENCE content
    u32 exts_len = 0;                             // Extensions SEQUENCE content
    u32 a2_len = 0;                               // [2] EXPLICIT content
    if (nonce_len > 0)
    {
        ext_len = TlvSize(static_cast<u32>(sizeof(kOidOcspNonce))) + TlvSize(TlvSize(nonce_len));
        exts_len = TlvSize(ext_len);
        a2_len = TlvSize(exts_len);
    }
    const u32 tbs_len = TlvSize(reqlist_len) + (nonce_len > 0 ? TlvSize(a2_len) : 0);
    const u32 req_len = TlvSize(tbs_len); // OCSPRequest content = TBSRequest TLV

    DerOut w{out, cap, 0, true};
    w.Header(0x30, req_len);     // OCSPRequest
    w.Header(0x30, tbs_len);     // TBSRequest
    w.Header(0x30, reqlist_len); // requestList
    w.Header(0x30, request_len); // Request
    w.Header(0x30, certid_len);  // CertID
    w.Bytes(kSha1AlgId, static_cast<u32>(sizeof(kSha1AlgId)));
    w.Header(0x04, 20);
    w.Bytes(name_hash, 20);
    w.Header(0x04, 20);
    w.Bytes(key_hash, 20);
    w.Header(0x02, cert.base.serial_len);
    w.Bytes(cert.base.serial, cert.base.serial_len);
    if (nonce_len > 0)
    {
        w.Header(0xA2, a2_len);   // requestExtensions [2] EXPLICIT
        w.Header(0x30, exts_len); // Extensions
        w.Header(0x30, ext_len);  // Extension
        w.Header(0x06, static_cast<u32>(sizeof(kOidOcspNonce)));
        w.Bytes(kOidOcspNonce, static_cast<u32>(sizeof(kOidOcspNonce)));
        w.Header(0x04, TlvSize(nonce_len)); // extnValue
        w.Header(0x04, nonce_len);          // Nonce ::= OCTET STRING (RFC 8954)
        w.Bytes(nonce, nonce_len);
    }
    if (!w.ok || w.off != TlvSize(req_len))
        return 0;
    return w.off;
}

namespace
{

// Validate the embedded real roots at load time. For each generated
// anchor: re-hash the DER and compare it with the generator's SHA-256 pin
// (catches a corrupted or hand-edited table), parse it (subject, SPKI,
// validity window), confirm it carries a usable key (RSA or EC) and is a
// usable issuer. A root that fails any of these is logged and NOT counted
// - the self-test then fails, because ok < total means we are shipping a
// dud anchor.
//
// One representative per signature family additionally verifies its OWN
// self-signature (a self-signed root is the degenerate one-hop chain "root
// signed by root", so this exercises ParseOne + IssuerSigns end to end on
// production bytes). A full self-verify of every anchor is too costly at
// boot under TCG (one ECDSA P-384 verify costs tens of seconds), so only
// the first RSA-2048 sha256WithRSA root and the first P-256/P-384 ECDSA
// root are verified; roots whose self-signature uses an algorithm we do not
// verify (legacy sha1WithRSA) are anchors by KEY and are never chosen.
// `*out_reps_ok` is true only when both representatives were found and
// verified. Returns the number of roots that passed; `*out_total` receives
// the number attempted.
u32 ValidateAndSelfVerifyRealRoots(u32* out_total, bool* out_reps_ok)
{
    u32 ok = 0;
    u32 total = 0;
    bool rsa_verified = false;
    bool ec_verified = false;
    for (u32 i = 0; i < kTrustStoreCount; ++i)
    {
        const TrustAnchor anchor = TrustStoreAt(i);
        ++total;

        u8 digest[32];
        duetos::crypto::Sha256Hash(anchor.der, anchor.der_len, digest);
        if (anchor.sha256 == nullptr || !BytesEq(digest, anchor.sha256, 32))
        {
            arch::SerialWrite("[x509-verify] SKIP root with SHA-256 pin mismatch: ");
            arch::SerialWrite(anchor.name);
            arch::SerialWrite("\n");
            continue;
        }

        ParsedCert root{};
        if (!ParseOne(anchor.der, anchor.der_len, &root) || !HasUsableKey(root))
        {
            arch::SerialWrite("[x509-verify] SKIP unparseable/no-key root: ");
            arch::SerialWrite(anchor.name);
            arch::SerialWrite("\n");
            continue;
        }

        // A root that is not a CA (or forbids keyCertSign) can never
        // anchor a chain — TrustAnchorVerifies rejects it. Say so at
        // boot rather than letting it look present-but-inert.
        if (!IsUsableIssuer(root, 1))
        {
            arch::SerialWrite("[x509-verify] SKIP non-CA / no-keyCertSign root: ");
            arch::SerialWrite(anchor.name);
            arch::SerialWrite("\n");
            continue;
        }

        const bool rsa_rep = !rsa_verified && !root.ec_present && root.base.subject_rsa_present &&
                             root.base.subject_rsa.n_bytes <= 256 && root.sig_algo == CertSigAlgo::Sha256WithRsa;
        const bool ec_rep =
            !ec_verified && root.ec_present &&
            (root.sig_algo == CertSigAlgo::EcdsaWithSha256 || root.sig_algo == CertSigAlgo::EcdsaWithSha384) &&
            root.ec_curve != duetos::net::ec::CurveId::P521;
        if (rsa_rep || ec_rep)
        {
            if (!IssuerSigns(root, root))
            {
                arch::SerialWrite("[x509-verify] SKIP root with bad self-signature: ");
                arch::SerialWrite(anchor.name);
                arch::SerialWrite("\n");
                continue;
            }
            if (rsa_rep)
                rsa_verified = true;
            else
                ec_verified = true;
        }
        ++ok;
    }
    if (out_total != nullptr)
        *out_total = total;
    if (out_reps_ok != nullptr)
        *out_reps_ok = rsa_verified && ec_verified;
    return ok;
}

} // namespace

} // namespace duetos::net::x509

// ---------------------------------------------------------------------------
// Boot self-test.
// ---------------------------------------------------------------------------

namespace duetos::net::x509
{

namespace
{

// Fixed timestamps for the self-test (the fixtures are valid roughly
// 2026..2046; see provenance comment). now_unix here is supplied by the
// test, not the system clock, so the test is deterministic.
// Wave 7 SHA-512 + RSA-PSS-SHA384/512 + ecdsa-with-SHA512 self-test fixtures
// (OpenSSL 3.0.13, valid ~2026..2046):
//   openssl req -x509 -newkey rsa:2048 -nodes -days 7300 -sha512
//     -subj '/CN=DuetOS Wave7 RSA Root CA' -addext 'basicConstraints=critical,CA:TRUE'
//     -addext 'keyUsage=critical,keyCertSign,cRLSign'
//   Signed leaves: -sha512 (sha512WithRSAEncryption),
//     -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -sigopt rsa_mgf1_md:sha384,
//     -sha512 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:64 -sigopt rsa_mgf1_md:sha512,
//     plus bad-salt negatives (saltlen:32), load-bearing inner/outer OID mismatch,
//     and a P-256 ECDSA CA + leaf signed with -sha512 (ecdsa-with-SHA512).
constexpr u8 kWave7RsaRootDer[] = {
    0x30, 0x82, 0x03, 0x37, 0x30, 0x82, 0x02, 0x1f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xbd, 0xe3, 0x1f,
    0x91, 0x46, 0x39, 0xec, 0x19, 0xcb, 0xe0, 0xd7, 0x95, 0xc8, 0x58, 0x4f, 0xa1, 0x62, 0xa8, 0x09, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20,
    0x52, 0x53, 0x41, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32,
    0x30, 0x35, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34,
    0x35, 0x31, 0x30, 0x32, 0x5a, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x44,
    0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x52, 0x53, 0x41, 0x20, 0x52, 0x6f, 0x6f,
    0x74, 0x20, 0x43, 0x41, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
    0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xd1,
    0xa2, 0x01, 0x68, 0x22, 0x6f, 0x16, 0x68, 0x70, 0xa8, 0xd9, 0x26, 0x66, 0x1d, 0x09, 0x27, 0xce, 0xcb, 0x72, 0xe7,
    0xc9, 0x31, 0x8e, 0x4a, 0x5f, 0x39, 0x86, 0x05, 0x51, 0x6c, 0xed, 0x15, 0x8d, 0x08, 0xbc, 0x48, 0xf2, 0xea, 0xaa,
    0x8a, 0xb7, 0xd7, 0x61, 0xd3, 0xc9, 0x35, 0xb5, 0x2c, 0x88, 0xd8, 0x25, 0x5c, 0xdc, 0xf8, 0xaf, 0x90, 0xfa, 0xdc,
    0xb0, 0x19, 0x75, 0x7b, 0xaf, 0x3d, 0x75, 0xbc, 0x44, 0xba, 0x53, 0xe9, 0x0b, 0xcd, 0x48, 0x03, 0xb0, 0xaf, 0x57,
    0x03, 0x7e, 0xc6, 0xb0, 0x86, 0x11, 0x86, 0x60, 0xac, 0x76, 0xe1, 0xa2, 0x73, 0xec, 0x60, 0xdc, 0x57, 0x9c, 0x19,
    0x66, 0xb8, 0xe0, 0xa8, 0xe0, 0x44, 0xf4, 0xb4, 0x66, 0xe1, 0xcc, 0x2b, 0xb9, 0x0a, 0xc2, 0x63, 0xce, 0x7f, 0x96,
    0xf8, 0x7a, 0x5a, 0x7f, 0x7a, 0xb6, 0x18, 0x22, 0xda, 0xab, 0x0f, 0x17, 0x02, 0xca, 0x69, 0x8d, 0xbe, 0x1f, 0x93,
    0xc9, 0xf6, 0xd2, 0x1c, 0x87, 0x53, 0x39, 0x47, 0x42, 0x6f, 0x0e, 0xd7, 0xb1, 0x4a, 0xcf, 0xde, 0x89, 0xbf, 0xd8,
    0xad, 0x18, 0xb9, 0x55, 0x59, 0x56, 0x4c, 0x67, 0x51, 0x97, 0x9e, 0x2f, 0x33, 0xbb, 0x87, 0x04, 0xff, 0xa3, 0x70,
    0xf3, 0x8f, 0x0e, 0x12, 0x26, 0x15, 0xd9, 0xda, 0x2e, 0x53, 0xac, 0xf0, 0x51, 0x21, 0xf3, 0x9b, 0x43, 0x12, 0x2c,
    0x21, 0xcd, 0x1d, 0xad, 0x73, 0x8f, 0x31, 0x5e, 0xf3, 0x43, 0x0f, 0x42, 0xf0, 0xd8, 0x5a, 0x38, 0x1a, 0x39, 0x36,
    0xa1, 0x28, 0xc7, 0xd5, 0xb1, 0x14, 0xf2, 0xcf, 0x05, 0x94, 0x30, 0x99, 0xe8, 0x60, 0x45, 0x2c, 0xc3, 0x3b, 0xf0,
    0x2b, 0xf5, 0x54, 0xaf, 0xe7, 0xb6, 0x2a, 0xb4, 0x6f, 0x3f, 0x1b, 0xc3, 0x67, 0x29, 0xaf, 0x97, 0xf7, 0xd6, 0x07,
    0x50, 0x3b, 0x10, 0xdc, 0x8c, 0x66, 0xbd, 0xdf, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x6c, 0x15, 0x00, 0xee, 0x8d, 0x19, 0xd4, 0x1d, 0x01, 0xf3,
    0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18,
    0x30, 0x16, 0x80, 0x14, 0x6c, 0x15, 0x00, 0xee, 0x8d, 0x19, 0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00,
    0x53, 0x31, 0xce, 0xad, 0x36, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03,
    0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01,
    0x00, 0x37, 0xa8, 0x20, 0x5d, 0x46, 0xa1, 0x68, 0x52, 0x51, 0x93, 0x29, 0x09, 0x3d, 0x0c, 0xff, 0xe1, 0x23, 0x6b,
    0x42, 0x15, 0x12, 0xee, 0x61, 0xec, 0x5d, 0x85, 0xb3, 0xce, 0xad, 0xd5, 0x9c, 0x4a, 0x79, 0x86, 0x8b, 0x91, 0x14,
    0x4b, 0x38, 0xb1, 0x07, 0xe7, 0x24, 0x20, 0x2c, 0x5e, 0x98, 0x3b, 0x5c, 0x54, 0x7a, 0xaf, 0x72, 0x0c, 0x6f, 0x4a,
    0x2b, 0x92, 0x84, 0x73, 0x6e, 0x42, 0xf0, 0x78, 0x5f, 0xf1, 0x30, 0x34, 0x46, 0xca, 0xd7, 0x8d, 0x4d, 0xd3, 0xcc,
    0xe0, 0xdf, 0x59, 0xb5, 0x55, 0x59, 0xb4, 0x01, 0xe5, 0x17, 0x15, 0x86, 0x4d, 0xd9, 0x80, 0x7a, 0x84, 0xeb, 0xa1,
    0xeb, 0xa9, 0xd8, 0x64, 0x8a, 0x7a, 0xa1, 0xe2, 0x8e, 0x5c, 0xcf, 0x8c, 0x29, 0x25, 0x04, 0x89, 0xe8, 0x44, 0xb3,
    0x8d, 0x78, 0xac, 0xf6, 0x91, 0xcf, 0xa1, 0x82, 0x8b, 0x65, 0x0b, 0x97, 0xe5, 0xb6, 0x86, 0xea, 0x8a, 0xa4, 0xa3,
    0x00, 0x34, 0x75, 0xde, 0x50, 0xe7, 0x1d, 0x61, 0x12, 0x77, 0x79, 0xf2, 0x8b, 0x77, 0x6c, 0xa8, 0x07, 0x99, 0x93,
    0x69, 0x21, 0x81, 0xc2, 0x13, 0x4f, 0x15, 0x95, 0x3c, 0x9f, 0xa4, 0x3d, 0x53, 0x79, 0xc1, 0x49, 0x12, 0x3f, 0x44,
    0x0b, 0x24, 0xf5, 0x80, 0x06, 0x97, 0x16, 0x42, 0x4c, 0xfb, 0x53, 0x70, 0x39, 0x1e, 0x70, 0xf6, 0xb8, 0x83, 0x9c,
    0x0e, 0x25, 0xb6, 0x7d, 0xb0, 0x1d, 0xcf, 0x85, 0x55, 0x47, 0xde, 0x97, 0x6f, 0xba, 0xda, 0xcf, 0xb2, 0x7f, 0xe2,
    0x72, 0x61, 0xe8, 0x2a, 0xa7, 0xd1, 0x53, 0x5d, 0x5f, 0x79, 0x4a, 0x01, 0xd1, 0x96, 0x27, 0x65, 0x55, 0xc8, 0x25,
    0xc0, 0x32, 0x96, 0xdf, 0x47, 0x92, 0x32, 0x19, 0xa6, 0xf0, 0x80, 0x88, 0x8d, 0x70, 0xc7, 0x00, 0xb8, 0x51, 0x79,
    0x23, 0xfb, 0xc1, 0x05, 0xa9, 0xe5, 0x84, 0xae, 0x2b, 0x9b,
}; // 827 bytes
constexpr u8 kWave7RsaSha512LeafDer[] = {
    0x30, 0x82, 0x03, 0x5d, 0x30, 0x82, 0x02, 0x45, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xd5, 0x41, 0x51,
    0x47, 0x31, 0xca, 0x8a, 0xbc, 0xfd, 0xb9, 0x6e, 0x65, 0x67, 0xb2, 0xe3, 0xb4, 0xfa, 0x45, 0x41, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20,
    0x52, 0x53, 0x41, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32,
    0x30, 0x35, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34,
    0x35, 0x31, 0x30, 0x32, 0x5a, 0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x73,
    0x68, 0x61, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e,
    0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00,
    0xb8, 0xf5, 0x30, 0xe7, 0xe2, 0xa4, 0x6b, 0xfe, 0xbc, 0xb6, 0xc6, 0x7e, 0x0d, 0x0d, 0x79, 0x8f, 0xb4, 0xab, 0x2a,
    0xf7, 0xac, 0x2a, 0xe5, 0x0b, 0x2a, 0x31, 0xde, 0xca, 0xe3, 0x16, 0x68, 0x04, 0xb3, 0x4f, 0xe3, 0xed, 0x23, 0x6a,
    0x5c, 0x98, 0x28, 0x63, 0x0f, 0x0d, 0x5d, 0x3d, 0x47, 0x87, 0x33, 0xe7, 0x2e, 0xd4, 0x18, 0x29, 0x0b, 0x19, 0x19,
    0xe8, 0x5a, 0xe5, 0xb9, 0x43, 0x91, 0x4c, 0x83, 0x83, 0x23, 0x6d, 0xda, 0x48, 0x33, 0x2c, 0xac, 0xc2, 0xc3, 0x3e,
    0x39, 0x94, 0xd8, 0x38, 0xac, 0x6b, 0x32, 0x93, 0xc6, 0x4f, 0x12, 0x75, 0x12, 0x2f, 0x75, 0x20, 0x3a, 0x0f, 0x1d,
    0xdd, 0x4d, 0xaf, 0x21, 0x66, 0x6a, 0x8c, 0x56, 0xf9, 0x6b, 0x87, 0xec, 0x4c, 0x95, 0xc7, 0x63, 0x0a, 0x48, 0xd9,
    0xe6, 0xb3, 0xf2, 0x62, 0x00, 0x18, 0x58, 0xda, 0x6b, 0x95, 0x8f, 0x79, 0xff, 0x3f, 0x2f, 0xcf, 0x00, 0x68, 0xbb,
    0x50, 0xf6, 0xa4, 0x65, 0x5b, 0x99, 0xb7, 0xb6, 0x93, 0x5e, 0x99, 0xd3, 0x0e, 0x0c, 0x72, 0x15, 0x9a, 0xdf, 0x09,
    0x0f, 0x66, 0x79, 0xc5, 0xf7, 0x63, 0x99, 0x43, 0xef, 0xe5, 0x74, 0x87, 0x89, 0xad, 0x5d, 0xd3, 0xe6, 0x16, 0x0f,
    0xfc, 0x04, 0x17, 0x6c, 0x9c, 0x9f, 0x91, 0x8f, 0xaf, 0x25, 0x0c, 0x26, 0x92, 0x9a, 0x52, 0x2d, 0xf9, 0x42, 0xe3,
    0x2d, 0x4e, 0x64, 0xb0, 0xa8, 0xf8, 0x19, 0x1b, 0x62, 0x68, 0x84, 0x4b, 0xa7, 0xce, 0x82, 0xc0, 0x59, 0x08, 0x91,
    0x62, 0xfd, 0xfa, 0x18, 0x80, 0xa5, 0x55, 0xad, 0xb4, 0xac, 0x2d, 0xea, 0xc1, 0x19, 0xcb, 0x01, 0x4d, 0xea, 0xe3,
    0xcd, 0xb0, 0x77, 0x27, 0x09, 0x79, 0x91, 0x6c, 0x44, 0x97, 0x48, 0xc3, 0x2d, 0x74, 0x89, 0xec, 0x29, 0x61, 0x67,
    0x79, 0x9d, 0x46, 0x43, 0xfa, 0x70, 0x93, 0x86, 0x3f, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x87, 0x30, 0x81,
    0x84, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03,
    0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x24, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x1d, 0x30, 0x1b, 0x82, 0x19, 0x73, 0x68, 0x61, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
    0x04, 0x16, 0x04, 0x14, 0xb6, 0xae, 0x13, 0x13, 0xb1, 0x34, 0xc6, 0x29, 0x6c, 0x2b, 0x64, 0x76, 0x39, 0xe2, 0xfa,
    0x98, 0x3d, 0x34, 0xb4, 0x0c, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6c,
    0x15, 0x00, 0xee, 0x8d, 0x19, 0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01,
    0x00, 0x2d, 0x0e, 0x45, 0xdc, 0x9b, 0x6d, 0x35, 0x0a, 0xf6, 0xdd, 0x18, 0x54, 0x7e, 0x80, 0xfe, 0xbe, 0xa7, 0x92,
    0x8a, 0x8b, 0xc9, 0x33, 0xaf, 0x8f, 0x5f, 0x77, 0xcd, 0xf4, 0x1f, 0xca, 0x53, 0x6d, 0xa6, 0x3b, 0x48, 0xe7, 0xd9,
    0xf3, 0x91, 0x2f, 0x76, 0xd8, 0x86, 0x84, 0xf8, 0x9e, 0x68, 0xcc, 0xe6, 0x46, 0x4c, 0xde, 0xc7, 0x51, 0x43, 0x6d,
    0x17, 0xae, 0x4c, 0xc4, 0x4e, 0xce, 0x14, 0xdd, 0x70, 0x65, 0x72, 0x75, 0xe6, 0x67, 0x0f, 0xc0, 0xe5, 0x9a, 0xea,
    0x3c, 0xf6, 0x00, 0xa7, 0x44, 0xdd, 0x7f, 0xfb, 0x27, 0xe9, 0x86, 0x5c, 0x79, 0x7c, 0xcf, 0x7b, 0xec, 0xa4, 0x16,
    0x03, 0x95, 0x11, 0x5e, 0x57, 0xd9, 0x1a, 0x34, 0x81, 0x66, 0x96, 0xd0, 0x56, 0x36, 0x65, 0x4b, 0x26, 0x1d, 0xae,
    0xa9, 0xe9, 0xee, 0x6c, 0x95, 0x06, 0x84, 0x78, 0xbb, 0xc4, 0xb6, 0x08, 0x17, 0x8e, 0x20, 0xee, 0x7a, 0x90, 0xaf,
    0xb2, 0xa0, 0x3c, 0xb3, 0x7e, 0x21, 0xfe, 0x70, 0x7a, 0xd1, 0xb6, 0x99, 0xce, 0xc7, 0xfe, 0xd6, 0x1a, 0x93, 0xb9,
    0xf8, 0x60, 0xdf, 0xe7, 0xee, 0xb3, 0xf8, 0xee, 0x85, 0x5e, 0x15, 0x7c, 0xf1, 0x90, 0x52, 0xcd, 0xc2, 0x40, 0xd5,
    0x87, 0x05, 0xc6, 0xdd, 0x77, 0x43, 0xb7, 0xb7, 0x2a, 0x78, 0xfd, 0xfb, 0x5b, 0x77, 0xb6, 0xda, 0x06, 0x82, 0x50,
    0x9a, 0x56, 0x14, 0x3b, 0x4f, 0xe3, 0x0a, 0x8e, 0x37, 0x70, 0x76, 0x51, 0x23, 0x7e, 0xd9, 0x90, 0x8e, 0xbf, 0x24,
    0x29, 0x53, 0x82, 0x8e, 0xf9, 0x8d, 0xb3, 0x1c, 0x9d, 0x5f, 0x2c, 0x7c, 0x7b, 0x11, 0xa0, 0x29, 0x37, 0xa1, 0x59,
    0xeb, 0xd0, 0x6e, 0x0c, 0xa3, 0x57, 0x24, 0x3a, 0x4a, 0xdb, 0xb1, 0x4b, 0xf4, 0xfc, 0xbf, 0xbd, 0x1d, 0xe2, 0xcc,
    0xde, 0xd3, 0x56, 0x76, 0xad, 0x75, 0xaa, 0x57, 0xc5, 0xc9,
}; // 865 bytes
constexpr u8 kWave7RsaSha512MismatchOidDer[] = {
    0x30, 0x82, 0x03, 0x5d, 0x30, 0x82, 0x02, 0x45, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xd5, 0x41, 0x51,
    0x47, 0x31, 0xca, 0x8a, 0xbc, 0xfd, 0xb9, 0x6e, 0x65, 0x67, 0xb2, 0xe3, 0xb4, 0xfa, 0x45, 0x41, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20,
    0x52, 0x53, 0x41, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32,
    0x30, 0x35, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34,
    0x35, 0x31, 0x30, 0x32, 0x5a, 0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x73,
    0x68, 0x61, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e,
    0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00,
    0xb8, 0xf5, 0x30, 0xe7, 0xe2, 0xa4, 0x6b, 0xfe, 0xbc, 0xb6, 0xc6, 0x7e, 0x0d, 0x0d, 0x79, 0x8f, 0xb4, 0xab, 0x2a,
    0xf7, 0xac, 0x2a, 0xe5, 0x0b, 0x2a, 0x31, 0xde, 0xca, 0xe3, 0x16, 0x68, 0x04, 0xb3, 0x4f, 0xe3, 0xed, 0x23, 0x6a,
    0x5c, 0x98, 0x28, 0x63, 0x0f, 0x0d, 0x5d, 0x3d, 0x47, 0x87, 0x33, 0xe7, 0x2e, 0xd4, 0x18, 0x29, 0x0b, 0x19, 0x19,
    0xe8, 0x5a, 0xe5, 0xb9, 0x43, 0x91, 0x4c, 0x83, 0x83, 0x23, 0x6d, 0xda, 0x48, 0x33, 0x2c, 0xac, 0xc2, 0xc3, 0x3e,
    0x39, 0x94, 0xd8, 0x38, 0xac, 0x6b, 0x32, 0x93, 0xc6, 0x4f, 0x12, 0x75, 0x12, 0x2f, 0x75, 0x20, 0x3a, 0x0f, 0x1d,
    0xdd, 0x4d, 0xaf, 0x21, 0x66, 0x6a, 0x8c, 0x56, 0xf9, 0x6b, 0x87, 0xec, 0x4c, 0x95, 0xc7, 0x63, 0x0a, 0x48, 0xd9,
    0xe6, 0xb3, 0xf2, 0x62, 0x00, 0x18, 0x58, 0xda, 0x6b, 0x95, 0x8f, 0x79, 0xff, 0x3f, 0x2f, 0xcf, 0x00, 0x68, 0xbb,
    0x50, 0xf6, 0xa4, 0x65, 0x5b, 0x99, 0xb7, 0xb6, 0x93, 0x5e, 0x99, 0xd3, 0x0e, 0x0c, 0x72, 0x15, 0x9a, 0xdf, 0x09,
    0x0f, 0x66, 0x79, 0xc5, 0xf7, 0x63, 0x99, 0x43, 0xef, 0xe5, 0x74, 0x87, 0x89, 0xad, 0x5d, 0xd3, 0xe6, 0x16, 0x0f,
    0xfc, 0x04, 0x17, 0x6c, 0x9c, 0x9f, 0x91, 0x8f, 0xaf, 0x25, 0x0c, 0x26, 0x92, 0x9a, 0x52, 0x2d, 0xf9, 0x42, 0xe3,
    0x2d, 0x4e, 0x64, 0xb0, 0xa8, 0xf8, 0x19, 0x1b, 0x62, 0x68, 0x84, 0x4b, 0xa7, 0xce, 0x82, 0xc0, 0x59, 0x08, 0x91,
    0x62, 0xfd, 0xfa, 0x18, 0x80, 0xa5, 0x55, 0xad, 0xb4, 0xac, 0x2d, 0xea, 0xc1, 0x19, 0xcb, 0x01, 0x4d, 0xea, 0xe3,
    0xcd, 0xb0, 0x77, 0x27, 0x09, 0x79, 0x91, 0x6c, 0x44, 0x97, 0x48, 0xc3, 0x2d, 0x74, 0x89, 0xec, 0x29, 0x61, 0x67,
    0x79, 0x9d, 0x46, 0x43, 0xfa, 0x70, 0x93, 0x86, 0x3f, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x87, 0x30, 0x81,
    0x84, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03,
    0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x24, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x1d, 0x30, 0x1b, 0x82, 0x19, 0x73, 0x68, 0x61, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
    0x04, 0x16, 0x04, 0x14, 0xb6, 0xae, 0x13, 0x13, 0xb1, 0x34, 0xc6, 0x29, 0x6c, 0x2b, 0x64, 0x76, 0x39, 0xe2, 0xfa,
    0x98, 0x3d, 0x34, 0xb4, 0x0c, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6c,
    0x15, 0x00, 0xee, 0x8d, 0x19, 0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01,
    0x00, 0x63, 0x97, 0xde, 0x35, 0x87, 0xf3, 0xb6, 0x18, 0x52, 0xeb, 0x48, 0xfd, 0x59, 0xd2, 0xd9, 0x7e, 0xe6, 0x2d,
    0x74, 0x24, 0x6c, 0x1d, 0x63, 0x56, 0x91, 0x8a, 0x2b, 0xf2, 0xd5, 0x64, 0x76, 0xd3, 0x71, 0x83, 0xaa, 0x5e, 0x09,
    0x66, 0xfb, 0xac, 0x72, 0x47, 0x48, 0xff, 0xc1, 0x91, 0xbb, 0x87, 0x97, 0x16, 0xc9, 0xe6, 0x7c, 0x35, 0x3f, 0x8e,
    0x12, 0x31, 0xc8, 0x34, 0x95, 0x41, 0xb2, 0x0f, 0x53, 0xa8, 0x19, 0xb1, 0x9a, 0x45, 0xfe, 0x80, 0x79, 0xf1, 0x7f,
    0xa0, 0xbb, 0xfa, 0xf6, 0x10, 0x0a, 0x05, 0x47, 0x4c, 0x15, 0xfa, 0x10, 0xd5, 0x19, 0x4c, 0xe9, 0xe7, 0x7f, 0xf6,
    0x8c, 0x76, 0x1b, 0x40, 0x85, 0xb9, 0x77, 0x60, 0x33, 0x96, 0x05, 0xf5, 0xb3, 0xee, 0x45, 0xcd, 0x04, 0x11, 0xf5,
    0x1f, 0x90, 0xa5, 0x69, 0x86, 0xaa, 0x56, 0x28, 0xa6, 0x0d, 0x33, 0x13, 0xa4, 0x8c, 0x47, 0x81, 0xb4, 0x09, 0xb4,
    0xef, 0x54, 0x7d, 0x60, 0x1d, 0x4b, 0xed, 0x85, 0xd9, 0xb9, 0xba, 0x0a, 0x1b, 0xdd, 0xf2, 0x07, 0xdf, 0x73, 0x28,
    0x64, 0x94, 0x81, 0x1e, 0x27, 0xce, 0x1e, 0x81, 0xf6, 0x5b, 0x2c, 0xfe, 0xa5, 0x8f, 0x96, 0x3f, 0xa7, 0xed, 0xbc,
    0xdd, 0xf1, 0xd6, 0x37, 0x80, 0xc4, 0xc3, 0x23, 0xcd, 0x7d, 0xef, 0xaf, 0xf2, 0x90, 0xd1, 0x84, 0x54, 0x48, 0x54,
    0xcc, 0xcf, 0xae, 0xfe, 0x95, 0x0f, 0x01, 0x1e, 0x8d, 0x6c, 0xd9, 0x4d, 0x76, 0xbc, 0x3b, 0xe0, 0x33, 0x10, 0x40,
    0xe3, 0xda, 0x02, 0x52, 0xe9, 0x69, 0x23, 0x4d, 0x70, 0x9e, 0xfa, 0x25, 0xbe, 0x59, 0x42, 0xe9, 0xbc, 0x6b, 0xdc,
    0x55, 0x94, 0xd5, 0x1c, 0x02, 0xfc, 0x2e, 0x44, 0x88, 0x64, 0x5b, 0x07, 0x23, 0x3e, 0x25, 0x92, 0xd4, 0x0e, 0x7f,
    0x68, 0x14, 0x99, 0xa4, 0x81, 0x64, 0x46, 0x09, 0x84, 0x4e,
}; // 865 bytes
constexpr u8 kWave7RsaPssSha384LeafDer[] = {
    0x30, 0x82, 0x03, 0xc5, 0x30, 0x82, 0x02, 0x79, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xd5, 0x41, 0x51,
    0x47, 0x31, 0xca, 0x8a, 0xbc, 0xfd, 0xb9, 0x6e, 0x65, 0x67, 0xb2, 0xe3, 0xb4, 0xfa, 0x45, 0x42, 0x30, 0x41, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60,
    0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x30, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x52, 0x53, 0x41, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x34, 0x35,
    0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a,
    0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x70, 0x73, 0x73, 0x33, 0x38, 0x34,
    0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xb8, 0xf5, 0x30, 0xe7, 0xe2,
    0xa4, 0x6b, 0xfe, 0xbc, 0xb6, 0xc6, 0x7e, 0x0d, 0x0d, 0x79, 0x8f, 0xb4, 0xab, 0x2a, 0xf7, 0xac, 0x2a, 0xe5, 0x0b,
    0x2a, 0x31, 0xde, 0xca, 0xe3, 0x16, 0x68, 0x04, 0xb3, 0x4f, 0xe3, 0xed, 0x23, 0x6a, 0x5c, 0x98, 0x28, 0x63, 0x0f,
    0x0d, 0x5d, 0x3d, 0x47, 0x87, 0x33, 0xe7, 0x2e, 0xd4, 0x18, 0x29, 0x0b, 0x19, 0x19, 0xe8, 0x5a, 0xe5, 0xb9, 0x43,
    0x91, 0x4c, 0x83, 0x83, 0x23, 0x6d, 0xda, 0x48, 0x33, 0x2c, 0xac, 0xc2, 0xc3, 0x3e, 0x39, 0x94, 0xd8, 0x38, 0xac,
    0x6b, 0x32, 0x93, 0xc6, 0x4f, 0x12, 0x75, 0x12, 0x2f, 0x75, 0x20, 0x3a, 0x0f, 0x1d, 0xdd, 0x4d, 0xaf, 0x21, 0x66,
    0x6a, 0x8c, 0x56, 0xf9, 0x6b, 0x87, 0xec, 0x4c, 0x95, 0xc7, 0x63, 0x0a, 0x48, 0xd9, 0xe6, 0xb3, 0xf2, 0x62, 0x00,
    0x18, 0x58, 0xda, 0x6b, 0x95, 0x8f, 0x79, 0xff, 0x3f, 0x2f, 0xcf, 0x00, 0x68, 0xbb, 0x50, 0xf6, 0xa4, 0x65, 0x5b,
    0x99, 0xb7, 0xb6, 0x93, 0x5e, 0x99, 0xd3, 0x0e, 0x0c, 0x72, 0x15, 0x9a, 0xdf, 0x09, 0x0f, 0x66, 0x79, 0xc5, 0xf7,
    0x63, 0x99, 0x43, 0xef, 0xe5, 0x74, 0x87, 0x89, 0xad, 0x5d, 0xd3, 0xe6, 0x16, 0x0f, 0xfc, 0x04, 0x17, 0x6c, 0x9c,
    0x9f, 0x91, 0x8f, 0xaf, 0x25, 0x0c, 0x26, 0x92, 0x9a, 0x52, 0x2d, 0xf9, 0x42, 0xe3, 0x2d, 0x4e, 0x64, 0xb0, 0xa8,
    0xf8, 0x19, 0x1b, 0x62, 0x68, 0x84, 0x4b, 0xa7, 0xce, 0x82, 0xc0, 0x59, 0x08, 0x91, 0x62, 0xfd, 0xfa, 0x18, 0x80,
    0xa5, 0x55, 0xad, 0xb4, 0xac, 0x2d, 0xea, 0xc1, 0x19, 0xcb, 0x01, 0x4d, 0xea, 0xe3, 0xcd, 0xb0, 0x77, 0x27, 0x09,
    0x79, 0x91, 0x6c, 0x44, 0x97, 0x48, 0xc3, 0x2d, 0x74, 0x89, 0xec, 0x29, 0x61, 0x67, 0x79, 0x9d, 0x46, 0x43, 0xfa,
    0x70, 0x93, 0x86, 0x3f, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x87, 0x30, 0x81, 0x84, 0x30, 0x0c, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
    0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x24, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x1d, 0x30, 0x1b, 0x82,
    0x19, 0x70, 0x73, 0x73, 0x33, 0x38, 0x34, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb6,
    0xae, 0x13, 0x13, 0xb1, 0x34, 0xc6, 0x29, 0x6c, 0x2b, 0x64, 0x76, 0x39, 0xe2, 0xfa, 0x98, 0x3d, 0x34, 0xb4, 0x0c,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6c, 0x15, 0x00, 0xee, 0x8d, 0x19,
    0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36, 0x30, 0x41, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
    0xa2, 0x03, 0x02, 0x01, 0x30, 0x03, 0x82, 0x01, 0x01, 0x00, 0x52, 0xf9, 0x6b, 0xee, 0x32, 0x8c, 0x6a, 0x22, 0x47,
    0x08, 0x29, 0xad, 0x65, 0x20, 0xac, 0xf6, 0xab, 0xd8, 0x41, 0x5a, 0x9f, 0x5c, 0x15, 0x5b, 0x30, 0x09, 0xa1, 0x61,
    0x26, 0x45, 0xd9, 0x3b, 0x9e, 0x75, 0xc5, 0x5d, 0xc7, 0xa3, 0x6e, 0x5b, 0xfa, 0x81, 0x42, 0x13, 0x81, 0xf3, 0x59,
    0x6a, 0x5d, 0xec, 0x75, 0x65, 0x29, 0xe2, 0x7b, 0xe9, 0xe4, 0x70, 0xb9, 0x41, 0x5f, 0x0a, 0xec, 0x9b, 0xa7, 0x79,
    0x68, 0x55, 0x95, 0xb4, 0x14, 0x04, 0xf7, 0x9a, 0x21, 0xf1, 0xda, 0x51, 0x17, 0xc6, 0x1e, 0xdd, 0x8f, 0xd3, 0x36,
    0x35, 0x34, 0x7c, 0x3f, 0x75, 0x00, 0x0c, 0xb2, 0x0d, 0xf1, 0xc0, 0x35, 0x0d, 0x63, 0x83, 0x72, 0xd9, 0x06, 0x9c,
    0xdf, 0x5e, 0x7e, 0x38, 0xcc, 0x94, 0x55, 0x49, 0xb4, 0x27, 0x11, 0x90, 0xdf, 0xe3, 0x61, 0x7c, 0x7b, 0x0c, 0xbf,
    0xe1, 0x2d, 0xcb, 0xfb, 0xbd, 0xc2, 0x47, 0x61, 0x9c, 0x2d, 0x3f, 0x61, 0x2c, 0x1d, 0xbc, 0x9d, 0xa4, 0xdb, 0x0a,
    0x2e, 0x1e, 0xc9, 0x3e, 0xd4, 0x13, 0xb3, 0x1a, 0xe3, 0x6f, 0x64, 0x5a, 0xde, 0x22, 0xec, 0x3d, 0x59, 0x88, 0x0d,
    0x97, 0xf1, 0x50, 0x69, 0xcb, 0xf4, 0xa5, 0xb4, 0x0c, 0x51, 0x18, 0x18, 0x2d, 0xa6, 0x81, 0xb5, 0xfc, 0x72, 0x4e,
    0x34, 0xc2, 0xb5, 0x42, 0x79, 0xae, 0xe3, 0x70, 0x0e, 0x2d, 0x53, 0x83, 0xdd, 0x20, 0xa8, 0xf9, 0xba, 0xe1, 0x65,
    0x23, 0x8c, 0x71, 0x9a, 0x5d, 0x65, 0x7e, 0xb7, 0x1f, 0x50, 0x97, 0x24, 0xde, 0x33, 0x77, 0x92, 0xb2, 0xfb, 0xaa,
    0x8e, 0x75, 0x71, 0x04, 0x0f, 0x44, 0xd9, 0x9f, 0x9a, 0x2a, 0x3e, 0x4b, 0x43, 0x92, 0x99, 0x9d, 0xa1, 0x0d, 0xdc,
    0x9d, 0x6d, 0x48, 0xbb, 0xd7, 0x04, 0xf6, 0x08, 0xe4, 0x71, 0x40, 0xe4, 0x93, 0x75, 0x7d, 0x83, 0x21, 0x97, 0x5d,
}; // 969 bytes
constexpr u8 kWave7RsaPssSha512LeafDer[] = {
    0x30, 0x82, 0x03, 0xc5, 0x30, 0x82, 0x02, 0x79, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xd5, 0x41, 0x51,
    0x47, 0x31, 0xca, 0x8a, 0xbc, 0xfd, 0xb9, 0x6e, 0x65, 0x67, 0xb2, 0xe3, 0xb4, 0xfa, 0x45, 0x43, 0x30, 0x41, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60,
    0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x40, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x52, 0x53, 0x41, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x34, 0x35,
    0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a,
    0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x70, 0x73, 0x73, 0x35, 0x31, 0x32,
    0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xb8, 0xf5, 0x30, 0xe7, 0xe2,
    0xa4, 0x6b, 0xfe, 0xbc, 0xb6, 0xc6, 0x7e, 0x0d, 0x0d, 0x79, 0x8f, 0xb4, 0xab, 0x2a, 0xf7, 0xac, 0x2a, 0xe5, 0x0b,
    0x2a, 0x31, 0xde, 0xca, 0xe3, 0x16, 0x68, 0x04, 0xb3, 0x4f, 0xe3, 0xed, 0x23, 0x6a, 0x5c, 0x98, 0x28, 0x63, 0x0f,
    0x0d, 0x5d, 0x3d, 0x47, 0x87, 0x33, 0xe7, 0x2e, 0xd4, 0x18, 0x29, 0x0b, 0x19, 0x19, 0xe8, 0x5a, 0xe5, 0xb9, 0x43,
    0x91, 0x4c, 0x83, 0x83, 0x23, 0x6d, 0xda, 0x48, 0x33, 0x2c, 0xac, 0xc2, 0xc3, 0x3e, 0x39, 0x94, 0xd8, 0x38, 0xac,
    0x6b, 0x32, 0x93, 0xc6, 0x4f, 0x12, 0x75, 0x12, 0x2f, 0x75, 0x20, 0x3a, 0x0f, 0x1d, 0xdd, 0x4d, 0xaf, 0x21, 0x66,
    0x6a, 0x8c, 0x56, 0xf9, 0x6b, 0x87, 0xec, 0x4c, 0x95, 0xc7, 0x63, 0x0a, 0x48, 0xd9, 0xe6, 0xb3, 0xf2, 0x62, 0x00,
    0x18, 0x58, 0xda, 0x6b, 0x95, 0x8f, 0x79, 0xff, 0x3f, 0x2f, 0xcf, 0x00, 0x68, 0xbb, 0x50, 0xf6, 0xa4, 0x65, 0x5b,
    0x99, 0xb7, 0xb6, 0x93, 0x5e, 0x99, 0xd3, 0x0e, 0x0c, 0x72, 0x15, 0x9a, 0xdf, 0x09, 0x0f, 0x66, 0x79, 0xc5, 0xf7,
    0x63, 0x99, 0x43, 0xef, 0xe5, 0x74, 0x87, 0x89, 0xad, 0x5d, 0xd3, 0xe6, 0x16, 0x0f, 0xfc, 0x04, 0x17, 0x6c, 0x9c,
    0x9f, 0x91, 0x8f, 0xaf, 0x25, 0x0c, 0x26, 0x92, 0x9a, 0x52, 0x2d, 0xf9, 0x42, 0xe3, 0x2d, 0x4e, 0x64, 0xb0, 0xa8,
    0xf8, 0x19, 0x1b, 0x62, 0x68, 0x84, 0x4b, 0xa7, 0xce, 0x82, 0xc0, 0x59, 0x08, 0x91, 0x62, 0xfd, 0xfa, 0x18, 0x80,
    0xa5, 0x55, 0xad, 0xb4, 0xac, 0x2d, 0xea, 0xc1, 0x19, 0xcb, 0x01, 0x4d, 0xea, 0xe3, 0xcd, 0xb0, 0x77, 0x27, 0x09,
    0x79, 0x91, 0x6c, 0x44, 0x97, 0x48, 0xc3, 0x2d, 0x74, 0x89, 0xec, 0x29, 0x61, 0x67, 0x79, 0x9d, 0x46, 0x43, 0xfa,
    0x70, 0x93, 0x86, 0x3f, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x87, 0x30, 0x81, 0x84, 0x30, 0x0c, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
    0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x24, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x1d, 0x30, 0x1b, 0x82,
    0x19, 0x70, 0x73, 0x73, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb6,
    0xae, 0x13, 0x13, 0xb1, 0x34, 0xc6, 0x29, 0x6c, 0x2b, 0x64, 0x76, 0x39, 0xe2, 0xfa, 0x98, 0x3d, 0x34, 0xb4, 0x0c,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6c, 0x15, 0x00, 0xee, 0x8d, 0x19,
    0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36, 0x30, 0x41, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
    0xa2, 0x03, 0x02, 0x01, 0x40, 0x03, 0x82, 0x01, 0x01, 0x00, 0xb9, 0x18, 0x45, 0x79, 0xca, 0x50, 0x5d, 0xd2, 0x06,
    0x2f, 0x88, 0x35, 0xae, 0xf5, 0x71, 0x3f, 0x0f, 0x81, 0x57, 0x85, 0x31, 0xc3, 0x16, 0x5b, 0x06, 0x2f, 0xf2, 0x6e,
    0xac, 0x21, 0x72, 0x64, 0x04, 0xdb, 0x59, 0xa7, 0x4a, 0xb7, 0xa0, 0x5b, 0x74, 0x1b, 0x2a, 0x45, 0xea, 0xdb, 0x5a,
    0xba, 0x6a, 0x1b, 0x90, 0xe5, 0x9d, 0xbd, 0x55, 0xe0, 0x2b, 0x27, 0xff, 0xeb, 0x9e, 0x07, 0x8a, 0x3c, 0x47, 0x5e,
    0xdd, 0xdf, 0x37, 0x7e, 0x60, 0xa2, 0x93, 0x6b, 0x71, 0xc9, 0xe1, 0xa9, 0x8f, 0x31, 0x26, 0x05, 0xbc, 0x01, 0xb9,
    0x80, 0x39, 0x4b, 0x5d, 0x44, 0x8e, 0x6f, 0x8c, 0x13, 0xf6, 0x64, 0x21, 0x3c, 0x41, 0x94, 0x4c, 0xde, 0xe3, 0x45,
    0x4f, 0x22, 0x22, 0x6c, 0xfb, 0x21, 0x67, 0x10, 0x12, 0x21, 0x1e, 0x74, 0xd9, 0x3f, 0x3c, 0x26, 0xf3, 0xc5, 0x6b,
    0x93, 0xb5, 0x01, 0x60, 0x32, 0x73, 0x6d, 0xb8, 0xfc, 0xa2, 0x1a, 0xf9, 0x08, 0x06, 0x02, 0x79, 0xe0, 0xf2, 0x38,
    0x77, 0x9b, 0x0f, 0xb5, 0xde, 0xab, 0x16, 0x1c, 0xb0, 0x96, 0x76, 0x43, 0x3c, 0x7e, 0x23, 0xb5, 0x4d, 0x49, 0xe8,
    0xc0, 0xfb, 0xc3, 0x87, 0xdd, 0xc1, 0xe1, 0x9c, 0x67, 0xab, 0x16, 0xca, 0x5a, 0xd2, 0x5b, 0xf4, 0x2f, 0x9f, 0xad,
    0xc8, 0x5e, 0x72, 0x4c, 0x16, 0xa1, 0x81, 0x4f, 0x03, 0x62, 0x16, 0xeb, 0x62, 0x81, 0x78, 0x55, 0x09, 0x7c, 0x37,
    0x72, 0x6f, 0x26, 0xd9, 0xf8, 0x0c, 0xe3, 0x63, 0x94, 0xd1, 0x2c, 0x2e, 0x02, 0xb1, 0xc3, 0xd3, 0xa6, 0xa1, 0xad,
    0x71, 0x6f, 0x9e, 0xc8, 0x00, 0x7a, 0xdc, 0xa9, 0x12, 0xe6, 0x95, 0xf1, 0x25, 0xe3, 0x62, 0xf7, 0x27, 0x0d, 0x06,
    0xf8, 0x6d, 0x4d, 0xb7, 0x75, 0x7f, 0x92, 0x15, 0x18, 0x8f, 0xc8, 0x3f, 0xe1, 0xa1, 0x41, 0x41, 0xde, 0x87, 0xac,
}; // 969 bytes
constexpr u8 kWave7RsaPssSha384BadSaltLeafDer[] = {
    0x30, 0x82, 0x03, 0xc5, 0x30, 0x82, 0x02, 0x79, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xd5, 0x41, 0x51,
    0x47, 0x31, 0xca, 0x8a, 0xbc, 0xfd, 0xb9, 0x6e, 0x65, 0x67, 0xb2, 0xe3, 0xb4, 0xfa, 0x45, 0x44, 0x30, 0x41, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60,
    0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x52, 0x53, 0x41, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x34, 0x35,
    0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a,
    0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x70, 0x73, 0x73, 0x33, 0x38, 0x34,
    0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xb8, 0xf5, 0x30, 0xe7, 0xe2,
    0xa4, 0x6b, 0xfe, 0xbc, 0xb6, 0xc6, 0x7e, 0x0d, 0x0d, 0x79, 0x8f, 0xb4, 0xab, 0x2a, 0xf7, 0xac, 0x2a, 0xe5, 0x0b,
    0x2a, 0x31, 0xde, 0xca, 0xe3, 0x16, 0x68, 0x04, 0xb3, 0x4f, 0xe3, 0xed, 0x23, 0x6a, 0x5c, 0x98, 0x28, 0x63, 0x0f,
    0x0d, 0x5d, 0x3d, 0x47, 0x87, 0x33, 0xe7, 0x2e, 0xd4, 0x18, 0x29, 0x0b, 0x19, 0x19, 0xe8, 0x5a, 0xe5, 0xb9, 0x43,
    0x91, 0x4c, 0x83, 0x83, 0x23, 0x6d, 0xda, 0x48, 0x33, 0x2c, 0xac, 0xc2, 0xc3, 0x3e, 0x39, 0x94, 0xd8, 0x38, 0xac,
    0x6b, 0x32, 0x93, 0xc6, 0x4f, 0x12, 0x75, 0x12, 0x2f, 0x75, 0x20, 0x3a, 0x0f, 0x1d, 0xdd, 0x4d, 0xaf, 0x21, 0x66,
    0x6a, 0x8c, 0x56, 0xf9, 0x6b, 0x87, 0xec, 0x4c, 0x95, 0xc7, 0x63, 0x0a, 0x48, 0xd9, 0xe6, 0xb3, 0xf2, 0x62, 0x00,
    0x18, 0x58, 0xda, 0x6b, 0x95, 0x8f, 0x79, 0xff, 0x3f, 0x2f, 0xcf, 0x00, 0x68, 0xbb, 0x50, 0xf6, 0xa4, 0x65, 0x5b,
    0x99, 0xb7, 0xb6, 0x93, 0x5e, 0x99, 0xd3, 0x0e, 0x0c, 0x72, 0x15, 0x9a, 0xdf, 0x09, 0x0f, 0x66, 0x79, 0xc5, 0xf7,
    0x63, 0x99, 0x43, 0xef, 0xe5, 0x74, 0x87, 0x89, 0xad, 0x5d, 0xd3, 0xe6, 0x16, 0x0f, 0xfc, 0x04, 0x17, 0x6c, 0x9c,
    0x9f, 0x91, 0x8f, 0xaf, 0x25, 0x0c, 0x26, 0x92, 0x9a, 0x52, 0x2d, 0xf9, 0x42, 0xe3, 0x2d, 0x4e, 0x64, 0xb0, 0xa8,
    0xf8, 0x19, 0x1b, 0x62, 0x68, 0x84, 0x4b, 0xa7, 0xce, 0x82, 0xc0, 0x59, 0x08, 0x91, 0x62, 0xfd, 0xfa, 0x18, 0x80,
    0xa5, 0x55, 0xad, 0xb4, 0xac, 0x2d, 0xea, 0xc1, 0x19, 0xcb, 0x01, 0x4d, 0xea, 0xe3, 0xcd, 0xb0, 0x77, 0x27, 0x09,
    0x79, 0x91, 0x6c, 0x44, 0x97, 0x48, 0xc3, 0x2d, 0x74, 0x89, 0xec, 0x29, 0x61, 0x67, 0x79, 0x9d, 0x46, 0x43, 0xfa,
    0x70, 0x93, 0x86, 0x3f, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x87, 0x30, 0x81, 0x84, 0x30, 0x0c, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
    0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x24, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x1d, 0x30, 0x1b, 0x82,
    0x19, 0x70, 0x73, 0x73, 0x33, 0x38, 0x34, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb6,
    0xae, 0x13, 0x13, 0xb1, 0x34, 0xc6, 0x29, 0x6c, 0x2b, 0x64, 0x76, 0x39, 0xe2, 0xfa, 0x98, 0x3d, 0x34, 0xb4, 0x0c,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6c, 0x15, 0x00, 0xee, 0x8d, 0x19,
    0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36, 0x30, 0x41, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
    0xa2, 0x03, 0x02, 0x01, 0x20, 0x03, 0x82, 0x01, 0x01, 0x00, 0x7c, 0xd1, 0xae, 0xaa, 0xaa, 0x93, 0x43, 0x1c, 0xb2,
    0x14, 0x94, 0xf2, 0xd2, 0xda, 0x5e, 0x1b, 0xee, 0x3e, 0xc9, 0x08, 0x13, 0xc1, 0x06, 0xf1, 0x51, 0x39, 0x0f, 0xc2,
    0x93, 0xa4, 0x63, 0x07, 0xf0, 0xb1, 0xe1, 0xf0, 0xc1, 0x9a, 0x79, 0x43, 0xc0, 0x3b, 0xf1, 0x05, 0x01, 0x74, 0x6e,
    0xfe, 0x89, 0x1f, 0x85, 0xdf, 0xbe, 0xe9, 0xbd, 0x83, 0x39, 0xb5, 0x14, 0x6e, 0x74, 0xee, 0x1c, 0xfa, 0xed, 0xc2,
    0x27, 0x90, 0xe6, 0x1d, 0x65, 0x57, 0xae, 0xdb, 0x8f, 0xdb, 0xbb, 0xc5, 0x42, 0xae, 0xbb, 0x3b, 0x17, 0x31, 0x4d,
    0x7a, 0xb9, 0x1e, 0x4f, 0xcd, 0x9c, 0x5f, 0xbf, 0xdb, 0xd0, 0xb8, 0x7f, 0x66, 0x03, 0xb4, 0x0c, 0x34, 0x45, 0x2c,
    0x42, 0x92, 0xc1, 0x78, 0xd0, 0x2d, 0x34, 0x92, 0x21, 0xff, 0x59, 0x8d, 0x4a, 0x31, 0xe2, 0x52, 0x73, 0x02, 0x51,
    0xd7, 0x96, 0x84, 0x68, 0xb9, 0xd7, 0x32, 0xdc, 0x2c, 0xb0, 0xab, 0x8d, 0xc9, 0x71, 0xd3, 0x84, 0x68, 0xd8, 0x4b,
    0x16, 0xbd, 0x41, 0xac, 0x76, 0xf2, 0x32, 0x39, 0xda, 0xe0, 0xe3, 0x5a, 0x1e, 0x82, 0x6f, 0xaa, 0x4a, 0x5b, 0x24,
    0xa3, 0xb2, 0x97, 0x2d, 0x4c, 0x94, 0xfa, 0x86, 0x69, 0xad, 0x79, 0xfc, 0xae, 0xf1, 0xe1, 0x06, 0xf8, 0x7d, 0x7f,
    0x5d, 0x6d, 0x38, 0x31, 0xc6, 0x2b, 0x8e, 0x4b, 0xc6, 0x30, 0x94, 0xf8, 0xf0, 0x29, 0x7d, 0x98, 0x7c, 0x96, 0x29,
    0xd0, 0x95, 0x3f, 0x02, 0xaa, 0x07, 0xd0, 0xfc, 0xbd, 0x34, 0xca, 0xd6, 0x19, 0xe2, 0xe3, 0xf6, 0x5c, 0x79, 0x85,
    0xe9, 0xbf, 0xe9, 0x77, 0xf2, 0x3c, 0x63, 0xd2, 0x9b, 0xaf, 0xac, 0x72, 0x59, 0xb4, 0xa1, 0x5c, 0x51, 0x62, 0xb2,
    0xd5, 0xa5, 0x7b, 0x3b, 0x7f, 0x53, 0x4a, 0x21, 0x26, 0xf0, 0xff, 0xaf, 0x3c, 0x9e, 0x86, 0x48, 0x7e, 0x81, 0xe5,
}; // 969 bytes
constexpr u8 kWave7RsaPssSha512BadSaltLeafDer[] = {
    0x30, 0x82, 0x03, 0xc5, 0x30, 0x82, 0x02, 0x79, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x2e, 0xd5, 0x41, 0x51,
    0x47, 0x31, 0xca, 0x8a, 0xbc, 0xfd, 0xb9, 0x6e, 0x65, 0x67, 0xb2, 0xe3, 0xb4, 0xfa, 0x45, 0x45, 0x30, 0x41, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60,
    0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x18, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x52, 0x53, 0x41, 0x20, 0x52,
    0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x34, 0x35,
    0x31, 0x30, 0x32, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x34, 0x35, 0x31, 0x30, 0x32, 0x5a,
    0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x70, 0x73, 0x73, 0x35, 0x31, 0x32,
    0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xb8, 0xf5, 0x30, 0xe7, 0xe2,
    0xa4, 0x6b, 0xfe, 0xbc, 0xb6, 0xc6, 0x7e, 0x0d, 0x0d, 0x79, 0x8f, 0xb4, 0xab, 0x2a, 0xf7, 0xac, 0x2a, 0xe5, 0x0b,
    0x2a, 0x31, 0xde, 0xca, 0xe3, 0x16, 0x68, 0x04, 0xb3, 0x4f, 0xe3, 0xed, 0x23, 0x6a, 0x5c, 0x98, 0x28, 0x63, 0x0f,
    0x0d, 0x5d, 0x3d, 0x47, 0x87, 0x33, 0xe7, 0x2e, 0xd4, 0x18, 0x29, 0x0b, 0x19, 0x19, 0xe8, 0x5a, 0xe5, 0xb9, 0x43,
    0x91, 0x4c, 0x83, 0x83, 0x23, 0x6d, 0xda, 0x48, 0x33, 0x2c, 0xac, 0xc2, 0xc3, 0x3e, 0x39, 0x94, 0xd8, 0x38, 0xac,
    0x6b, 0x32, 0x93, 0xc6, 0x4f, 0x12, 0x75, 0x12, 0x2f, 0x75, 0x20, 0x3a, 0x0f, 0x1d, 0xdd, 0x4d, 0xaf, 0x21, 0x66,
    0x6a, 0x8c, 0x56, 0xf9, 0x6b, 0x87, 0xec, 0x4c, 0x95, 0xc7, 0x63, 0x0a, 0x48, 0xd9, 0xe6, 0xb3, 0xf2, 0x62, 0x00,
    0x18, 0x58, 0xda, 0x6b, 0x95, 0x8f, 0x79, 0xff, 0x3f, 0x2f, 0xcf, 0x00, 0x68, 0xbb, 0x50, 0xf6, 0xa4, 0x65, 0x5b,
    0x99, 0xb7, 0xb6, 0x93, 0x5e, 0x99, 0xd3, 0x0e, 0x0c, 0x72, 0x15, 0x9a, 0xdf, 0x09, 0x0f, 0x66, 0x79, 0xc5, 0xf7,
    0x63, 0x99, 0x43, 0xef, 0xe5, 0x74, 0x87, 0x89, 0xad, 0x5d, 0xd3, 0xe6, 0x16, 0x0f, 0xfc, 0x04, 0x17, 0x6c, 0x9c,
    0x9f, 0x91, 0x8f, 0xaf, 0x25, 0x0c, 0x26, 0x92, 0x9a, 0x52, 0x2d, 0xf9, 0x42, 0xe3, 0x2d, 0x4e, 0x64, 0xb0, 0xa8,
    0xf8, 0x19, 0x1b, 0x62, 0x68, 0x84, 0x4b, 0xa7, 0xce, 0x82, 0xc0, 0x59, 0x08, 0x91, 0x62, 0xfd, 0xfa, 0x18, 0x80,
    0xa5, 0x55, 0xad, 0xb4, 0xac, 0x2d, 0xea, 0xc1, 0x19, 0xcb, 0x01, 0x4d, 0xea, 0xe3, 0xcd, 0xb0, 0x77, 0x27, 0x09,
    0x79, 0x91, 0x6c, 0x44, 0x97, 0x48, 0xc3, 0x2d, 0x74, 0x89, 0xec, 0x29, 0x61, 0x67, 0x79, 0x9d, 0x46, 0x43, 0xfa,
    0x70, 0x93, 0x86, 0x3f, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x87, 0x30, 0x81, 0x84, 0x30, 0x0c, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
    0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x24, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x1d, 0x30, 0x1b, 0x82,
    0x19, 0x70, 0x73, 0x73, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb6,
    0xae, 0x13, 0x13, 0xb1, 0x34, 0xc6, 0x29, 0x6c, 0x2b, 0x64, 0x76, 0x39, 0xe2, 0xfa, 0x98, 0x3d, 0x34, 0xb4, 0x0c,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6c, 0x15, 0x00, 0xee, 0x8d, 0x19,
    0xd4, 0x1d, 0x01, 0xf3, 0x0b, 0xca, 0xac, 0x54, 0x00, 0x53, 0x31, 0xce, 0xad, 0x36, 0x30, 0x41, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
    0xa2, 0x03, 0x02, 0x01, 0x20, 0x03, 0x82, 0x01, 0x01, 0x00, 0xa5, 0x59, 0xac, 0x9d, 0x90, 0xfc, 0xb4, 0xdf, 0x08,
    0x00, 0xf2, 0xc6, 0xc1, 0xc3, 0x26, 0x1c, 0x28, 0x0e, 0x08, 0x18, 0xaf, 0x70, 0x26, 0xca, 0x20, 0x11, 0xe6, 0x58,
    0x40, 0x5f, 0x20, 0xc8, 0xf1, 0xed, 0xbc, 0x68, 0x2a, 0x25, 0xa7, 0x14, 0xa6, 0x64, 0xae, 0xa3, 0xad, 0x78, 0xde,
    0x34, 0x89, 0xb7, 0xa0, 0x94, 0x9f, 0x22, 0xff, 0x89, 0x8c, 0xd1, 0xed, 0x8f, 0x7e, 0xaf, 0xfe, 0xcb, 0x6d, 0x37,
    0xb2, 0xdb, 0x2c, 0x00, 0xd2, 0xf4, 0xaf, 0x06, 0x9a, 0xe2, 0xfd, 0x50, 0x27, 0xaa, 0x88, 0x85, 0x1d, 0xf5, 0x9b,
    0xe5, 0xde, 0x42, 0x22, 0x81, 0xde, 0x4e, 0x20, 0x63, 0xd5, 0x36, 0xb0, 0x45, 0x1d, 0x0a, 0xc2, 0x47, 0x3f, 0xdd,
    0xa3, 0x64, 0xd8, 0x1d, 0x3c, 0x6f, 0x49, 0x75, 0x3d, 0xde, 0xdd, 0xbe, 0x41, 0x31, 0x8b, 0xef, 0x8a, 0x41, 0xc0,
    0x94, 0xcd, 0x5e, 0xb6, 0x25, 0x69, 0xe4, 0x68, 0xee, 0xcc, 0x67, 0x0c, 0x3d, 0xe8, 0x30, 0xaa, 0x55, 0xc6, 0xf3,
    0x0c, 0x02, 0xed, 0x5e, 0xa9, 0x33, 0xb4, 0x21, 0x44, 0x49, 0x6a, 0xa1, 0xdf, 0x07, 0xfa, 0x01, 0x54, 0xe8, 0xc5,
    0x89, 0x85, 0x97, 0x98, 0xb8, 0xc5, 0x1a, 0xb3, 0xca, 0x80, 0xe8, 0xa8, 0x8b, 0x3a, 0x4e, 0x98, 0xc8, 0xe4, 0x68,
    0x11, 0x2c, 0x14, 0x08, 0x3c, 0x73, 0x33, 0xbf, 0x85, 0x27, 0x29, 0x56, 0x15, 0x26, 0x4a, 0xce, 0xab, 0x03, 0xcb,
    0x11, 0x7b, 0x48, 0xfa, 0xb5, 0xba, 0x53, 0x1a, 0x3f, 0x81, 0x39, 0xfc, 0xd2, 0x26, 0xa0, 0xb6, 0x65, 0xf9, 0xfa,
    0x14, 0xec, 0x60, 0x55, 0xfd, 0xcf, 0x20, 0xc2, 0x53, 0x28, 0x7b, 0x03, 0x9f, 0x99, 0xd6, 0xc6, 0xf3, 0xa7, 0xc7,
    0xe4, 0x1c, 0x31, 0x28, 0xe9, 0x59, 0x95, 0x8d, 0x6b, 0xd8, 0x15, 0x87, 0xc3, 0x70, 0x9d, 0xfe, 0xcd, 0xad, 0x42,
}; // 969 bytes
constexpr u8 kWave7EcP256RootDer[] = {
    0x30, 0x82, 0x01, 0xb2, 0x30, 0x82, 0x01, 0x59, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x3f, 0x15, 0xa0, 0xbd,
    0x4f, 0xa7, 0x2e, 0x5e, 0x01, 0x95, 0x4f, 0x78, 0xc8, 0x0a, 0xb3, 0xee, 0x96, 0x39, 0xc2, 0x8a, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x45, 0x43, 0x20,
    0x50, 0x32, 0x35, 0x36, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x35, 0x30, 0x34, 0x35, 0x31, 0x30, 0x33, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30,
    0x34, 0x35, 0x31, 0x30, 0x33, 0x5a, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c,
    0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x45, 0x43, 0x20, 0x50, 0x32, 0x35,
    0x36, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x0a, 0x57,
    0x41, 0x35, 0xd4, 0xf4, 0xea, 0xe5, 0x5c, 0x5e, 0x26, 0xee, 0x73, 0x1c, 0xa3, 0x0a, 0xa4, 0xa2, 0x9e, 0x7c, 0xe7,
    0x3c, 0xac, 0x0b, 0x31, 0xcf, 0x79, 0xe5, 0xab, 0x93, 0xc5, 0xbe, 0x53, 0x06, 0xaf, 0xc6, 0x1f, 0xf1, 0xfb, 0x67,
    0x44, 0x66, 0xb3, 0xad, 0x67, 0x2f, 0x03, 0xaf, 0x07, 0xbd, 0xb6, 0x9c, 0xcd, 0x85, 0x8f, 0xe9, 0x2f, 0x93, 0x10,
    0x8d, 0x54, 0x34, 0x75, 0x3e, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
    0x14, 0x17, 0xc6, 0xb3, 0xc7, 0xf2, 0xa7, 0xf5, 0xc5, 0x3c, 0x5f, 0xc6, 0x2a, 0x76, 0x55, 0xc0, 0x28, 0x43, 0x5a,
    0x18, 0x6e, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x17, 0xc6, 0xb3, 0xc7,
    0xf2, 0xa7, 0xf5, 0xc5, 0x3c, 0x5f, 0xc6, 0x2a, 0x76, 0x55, 0xc0, 0x28, 0x43, 0x5a, 0x18, 0x6e, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55,
    0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x04, 0x03, 0x04, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x7c, 0xa3, 0x23, 0x38, 0xc5, 0x32, 0xef, 0xd8,
    0x31, 0x2c, 0x6b, 0xac, 0x27, 0x3c, 0xaa, 0x8f, 0x37, 0x90, 0x7c, 0xce, 0x30, 0x47, 0xda, 0x4b, 0x8f, 0xc0, 0xda,
    0xb5, 0xaa, 0x2c, 0x4d, 0xf2, 0x02, 0x20, 0x4f, 0x6f, 0x6d, 0x5e, 0xf6, 0xce, 0x34, 0x29, 0x9a, 0xee, 0xef, 0x88,
    0xab, 0xf5, 0x77, 0xc5, 0x1c, 0x94, 0xa2, 0xf9, 0xdc, 0xc6, 0xb9, 0x8e, 0x7c, 0x95, 0x78, 0x3c, 0x6a, 0xda, 0x68,
    0x9d,
}; // 438 bytes
constexpr u8 kWave7EcP256Sha512LeafDer[] = {
    0x30, 0x82, 0x01, 0xe1, 0x30, 0x82, 0x01, 0x87, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x04, 0x08, 0x42, 0x7b,
    0xc0, 0x9f, 0x95, 0x5b, 0x47, 0xb9, 0x94, 0x40, 0xc5, 0x7d, 0x22, 0xe0, 0xda, 0x40, 0x0e, 0x4c, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x37, 0x20, 0x45, 0x43, 0x20,
    0x50, 0x32, 0x35, 0x36, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x35, 0x30, 0x34, 0x35, 0x31, 0x30, 0x33, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30,
    0x34, 0x35, 0x31, 0x30, 0x33, 0x5a, 0x30, 0x2a, 0x31, 0x28, 0x30, 0x26, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1f,
    0x65, 0x63, 0x32, 0x35, 0x36, 0x2d, 0x73, 0x68, 0x61, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    0x04, 0x92, 0x90, 0xaf, 0x95, 0xd9, 0xf2, 0x8a, 0x67, 0x15, 0x9c, 0x01, 0x7c, 0x8b, 0x90, 0x04, 0x8c, 0xf8, 0x62,
    0x69, 0xee, 0xbd, 0x72, 0x24, 0x7d, 0xe3, 0xa8, 0x18, 0x90, 0x26, 0x48, 0x55, 0x4c, 0x8b, 0xe0, 0x7f, 0xcb, 0x7b,
    0x14, 0x11, 0xdb, 0xde, 0x31, 0x85, 0x71, 0x09, 0xfc, 0xca, 0x6c, 0x01, 0xa9, 0x20, 0xd8, 0xb1, 0x56, 0x72, 0x23,
    0x22, 0xe6, 0x01, 0xf0, 0x41, 0x8f, 0x55, 0x59, 0xa3, 0x81, 0x8d, 0x30, 0x81, 0x8a, 0x30, 0x0c, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff,
    0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x2a, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x23, 0x30, 0x21, 0x82, 0x1f,
    0x65, 0x63, 0x32, 0x35, 0x36, 0x2d, 0x73, 0x68, 0x61, 0x35, 0x31, 0x32, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x37, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
    0x04, 0x16, 0x04, 0x14, 0x89, 0x80, 0x6e, 0x1a, 0x82, 0xed, 0x54, 0x0e, 0xba, 0xa5, 0x40, 0x1c, 0x1d, 0xe6, 0x19,
    0x81, 0x13, 0x5f, 0xef, 0xc4, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x17,
    0xc6, 0xb3, 0xc7, 0xf2, 0xa7, 0xf5, 0xc5, 0x3c, 0x5f, 0xc6, 0x2a, 0x76, 0x55, 0xc0, 0x28, 0x43, 0x5a, 0x18, 0x6e,
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21,
    0x00, 0x9b, 0x70, 0xc4, 0x5e, 0x76, 0x41, 0x04, 0x60, 0xc5, 0xd3, 0x0b, 0xaa, 0xcd, 0x6a, 0x2f, 0xdb, 0x6f, 0x77,
    0x67, 0x82, 0x33, 0x20, 0x0c, 0x69, 0xec, 0xc9, 0xb8, 0x54, 0x0a, 0x62, 0xf1, 0x64, 0x02, 0x20, 0x20, 0x81, 0x81,
    0x83, 0x2f, 0x05, 0xb1, 0x6c, 0x07, 0x14, 0x03, 0xcc, 0x51, 0xc7, 0xf1, 0x67, 0x30, 0x3e, 0x20, 0xd0, 0x95, 0xca,
    0x74, 0xb8, 0x53, 0x36, 0xbd, 0xde, 0x9d, 0xb3, 0x13, 0x06,
}; // 485 bytes

// Wave 9 OpenSSL 3.0.13 Ed25519 X.509 fixtures (id-Ed25519 = 1.3.101.112,
// RFC 8410 absent parameters): Ed25519 root CA, Ed25519 leaf, cross-family
// ECDSA P-256 leaf signed by Ed25519 CA, cross-family Ed25519 leaf signed by
// ECDSA P-256 CA, plus load-bearing explicit-NULL-param and mismatched
// inner/outer OID negatives validly re-signed by the Ed25519 root key.
constexpr u8 kWave9Ed25519RootDer[] = {
    0x30, 0x82, 0x01, 0x73, 0x30, 0x82, 0x01, 0x25, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0x28, 0xe1, 0xa8,
    0xfa, 0xaf, 0x4f, 0xdf, 0x39, 0xd8, 0xda, 0x24, 0x32, 0x79, 0x4d, 0x2c, 0x7c, 0xc5, 0x27, 0xa3, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75,
    0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20,
    0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x36,
    0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35,
    0x5a, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f,
    0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x52, 0x6f, 0x6f,
    0x74, 0x20, 0x43, 0x41, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xf1, 0x82, 0x65,
    0xd1, 0x6c, 0xd2, 0x5c, 0x4b, 0xda, 0x75, 0xa9, 0x67, 0xd0, 0x4f, 0xed, 0xc5, 0xfd, 0x82, 0xe8, 0xb6, 0x8c, 0xe0,
    0x67, 0x80, 0x19, 0xfd, 0xfa, 0x7c, 0x02, 0xf2, 0x7f, 0x8d, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03, 0x55,
    0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01, 0xa6, 0x0e, 0xfe,
    0x04, 0x8b, 0x58, 0xf7, 0x2f, 0x64, 0xf9, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
    0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01, 0xa6, 0x0e, 0xfe, 0x04, 0x8b, 0x58, 0xf7, 0x2f,
    0x64, 0xf9, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x9f, 0x29, 0xeb, 0x69, 0x8f, 0xcf, 0x4d, 0xbe, 0x51, 0x76, 0xfe, 0x38,
    0x70, 0xd9, 0xc8, 0xf8, 0xc9, 0x49, 0xf1, 0x79, 0x3f, 0x16, 0xc3, 0x1c, 0xbe, 0xca, 0xb1, 0x8f, 0xf6, 0x26, 0x78,
    0xf9, 0x33, 0xbd, 0x9e, 0xcf, 0xde, 0x0c, 0x82, 0x44, 0x1f, 0xcc, 0x2e, 0x6f, 0xba, 0x3e, 0x75, 0xd3, 0xae, 0x9b,
    0xdd, 0x8e, 0xc5, 0x18, 0xe4, 0x98, 0x59, 0xf9, 0xe1, 0x0c, 0xba, 0x59, 0xfd, 0x0b,
}; // 375 bytes
constexpr u8 kWave9Ed25519LeafDer[] = {
    0x30, 0x82, 0x01, 0xb4, 0x30, 0x82, 0x01, 0x66, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0xc2, 0x71, 0x7c,
    0xed, 0x20, 0x91, 0x05, 0xa4, 0x92, 0x6b, 0x9b, 0x21, 0xcb, 0x94, 0xc8, 0x9a, 0x3d, 0xe9, 0xc0, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75,
    0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20,
    0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x36,
    0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35,
    0x5a, 0x30, 0x25, 0x31, 0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1a, 0x65, 0x64, 0x32, 0x35, 0x35,
    0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63,
    0x61, 0x6c, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x65, 0x7d, 0x68, 0x3c, 0xdf,
    0x3a, 0x0f, 0x95, 0x04, 0x8f, 0xcc, 0x5d, 0xe1, 0x14, 0x7f, 0xe3, 0x8d, 0x0e, 0x93, 0xd0, 0x97, 0xba, 0xf0, 0x33,
    0xf3, 0x0f, 0xc3, 0xe3, 0x29, 0x94, 0x61, 0x8c, 0xa3, 0x81, 0xa5, 0x30, 0x81, 0xa2, 0x30, 0x0c, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff,
    0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x42, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x3b, 0x30, 0x39, 0x82, 0x1a,
    0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x82, 0x1b, 0x2a, 0x2e, 0x65, 0x64, 0x77, 0x69, 0x6c, 0x64, 0x2e, 0x77,
    0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xde, 0x64, 0xdd, 0x81, 0xb3, 0xb2, 0xb3, 0xf8, 0x86, 0xcd,
    0xb6, 0xe5, 0x72, 0x18, 0xe5, 0x12, 0x98, 0x94, 0x91, 0xdd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18,
    0x30, 0x16, 0x80, 0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01, 0xa6, 0x0e, 0xfe, 0x04, 0x8b,
    0x58, 0xf7, 0x2f, 0x64, 0xf9, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x23, 0x49, 0x59, 0x4e,
    0xfb, 0xe0, 0x6d, 0x7a, 0xbb, 0xa1, 0x5d, 0x00, 0xb2, 0x64, 0xd4, 0x4f, 0xe4, 0x4d, 0x34, 0xbc, 0x0a, 0x9a, 0xa2,
    0x17, 0x7c, 0x84, 0xe9, 0x1d, 0xa5, 0x40, 0xa7, 0x28, 0x99, 0x16, 0x6c, 0xee, 0x4c, 0xf9, 0x2c, 0x7c, 0x88, 0xf4,
    0xc3, 0xf8, 0x2f, 0xd6, 0xf2, 0xf3, 0xe4, 0xf1, 0xd2, 0xd2, 0x3f, 0x8d, 0xe5, 0x58, 0xd1, 0x3f, 0xfe, 0xdd, 0x27,
    0x8d, 0xf9, 0x04,
}; // 440 bytes
constexpr u8 kWave9EcLeafByEd25519Der[] = {
    0x30, 0x82, 0x01, 0xc8, 0x30, 0x82, 0x01, 0x7a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0xc2, 0x71, 0x7c,
    0xed, 0x20, 0x91, 0x05, 0xa4, 0x92, 0x6b, 0x9b, 0x21, 0xcb, 0x94, 0xc8, 0x9a, 0x3d, 0xe9, 0xc2, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75,
    0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20,
    0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x36,
    0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35,
    0x5a, 0x30, 0x26, 0x31, 0x24, 0x30, 0x22, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1b, 0x65, 0x63, 0x2d, 0x62, 0x79,
    0x2d, 0x65, 0x64, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f,
    0x63, 0x61, 0x6c, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x4e, 0x28, 0x5c, 0xab, 0xaa, 0x62, 0x44, 0xfd,
    0xdb, 0x5a, 0xd3, 0x80, 0x6c, 0x74, 0x81, 0x09, 0x08, 0xe3, 0x14, 0xda, 0xf6, 0x70, 0xa0, 0x6a, 0x54, 0x67, 0xb9,
    0xa5, 0xfe, 0x31, 0x89, 0xb5, 0x32, 0xe3, 0x25, 0x8f, 0xe9, 0x14, 0xb9, 0x8c, 0xea, 0x01, 0xd2, 0x53, 0xae, 0x2b,
    0xca, 0x0f, 0x37, 0x90, 0xea, 0xba, 0xf4, 0x9e, 0x4e, 0x89, 0xde, 0xac, 0xdf, 0x82, 0x48, 0xd0, 0x32, 0xf8, 0xa3,
    0x81, 0x89, 0x30, 0x81, 0x86, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x26, 0x06,
    0x03, 0x55, 0x1d, 0x11, 0x04, 0x1f, 0x30, 0x1d, 0x82, 0x1b, 0x65, 0x63, 0x2d, 0x62, 0x79, 0x2d, 0x65, 0x64, 0x2e,
    0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xf6, 0x4c, 0x7b, 0x8b, 0x4d, 0x28, 0x5b, 0xe7, 0x46,
    0x8b, 0x24, 0x85, 0xdb, 0xcf, 0x98, 0xa9, 0xe1, 0x4c, 0x77, 0x31, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
    0x18, 0x30, 0x16, 0x80, 0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01, 0xa6, 0x0e, 0xfe, 0x04,
    0x8b, 0x58, 0xf7, 0x2f, 0x64, 0xf9, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x35, 0xc8, 0x27,
    0xe5, 0x14, 0x18, 0x06, 0xda, 0x95, 0x76, 0xf7, 0x7c, 0xe7, 0x20, 0x2e, 0x02, 0x62, 0x74, 0x93, 0x9d, 0x4e, 0xd6,
    0xdc, 0x6f, 0x72, 0xc6, 0x22, 0xfe, 0x94, 0xb2, 0xb1, 0x83, 0x26, 0x1b, 0x18, 0x28, 0x44, 0x5b, 0x1e, 0xbf, 0x9d,
    0x4a, 0x27, 0x83, 0x5d, 0xec, 0xa0, 0x07, 0xaa, 0xe9, 0xb6, 0x76, 0xa5, 0x47, 0x3b, 0xc8, 0x48, 0x9d, 0x34, 0x23,
    0xc7, 0x2d, 0x3a, 0x08,
}; // 460 bytes
constexpr u8 kWave9EcRootDer[] = {
    0x30, 0x82, 0x01, 0xb2, 0x30, 0x82, 0x01, 0x59, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5a, 0x43, 0xa6, 0xcc,
    0xe2, 0x1d, 0x2b, 0xce, 0x76, 0xe3, 0xd9, 0x8e, 0xff, 0x44, 0xf1, 0xed, 0x17, 0x5f, 0xa9, 0x99, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x43, 0x20,
    0x50, 0x32, 0x35, 0x36, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x35, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30,
    0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c,
    0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x43, 0x20, 0x50, 0x32, 0x35,
    0x36, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6c, 0xef,
    0x89, 0x1b, 0x5e, 0x43, 0x05, 0x7e, 0x1f, 0x5a, 0x96, 0xb9, 0xd9, 0xdd, 0xe9, 0xd1, 0x78, 0x2f, 0xea, 0x9f, 0xc3,
    0x5c, 0x58, 0xe6, 0x45, 0xca, 0xa5, 0xbc, 0xb3, 0x5a, 0xf6, 0xc2, 0x7d, 0x3b, 0xaf, 0xc3, 0xd1, 0xd5, 0xbe, 0x89,
    0x4b, 0xb9, 0xb0, 0xe7, 0xf0, 0xf9, 0x93, 0xf8, 0x9f, 0xcd, 0xc8, 0x3e, 0xb4, 0x6a, 0x82, 0xda, 0x90, 0xd5, 0xce,
    0x28, 0xf2, 0x5f, 0xe1, 0x48, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
    0x14, 0xc6, 0x9f, 0x21, 0xb7, 0xd4, 0x0a, 0xbe, 0xbf, 0x7c, 0x1c, 0x1b, 0xea, 0xc5, 0x70, 0xd0, 0x4f, 0x13, 0x60,
    0xa8, 0xa9, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xc6, 0x9f, 0x21, 0xb7,
    0xd4, 0x0a, 0xbe, 0xbf, 0x7c, 0x1c, 0x1b, 0xea, 0xc5, 0x70, 0xd0, 0x4f, 0x13, 0x60, 0xa8, 0xa9, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55,
    0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x10, 0x24, 0xca, 0x77, 0x29, 0xb1, 0x80, 0x4f,
    0x67, 0x98, 0x4b, 0x27, 0xbd, 0x76, 0x0f, 0xa0, 0xa8, 0xd6, 0x58, 0x8c, 0x6e, 0x34, 0x41, 0xf1, 0xb9, 0x1a, 0x52,
    0xa1, 0x5c, 0x96, 0x9b, 0x7d, 0x02, 0x20, 0x74, 0x20, 0x9a, 0x6c, 0xeb, 0xe6, 0xad, 0xf8, 0x99, 0xd1, 0xbc, 0xfe,
    0x91, 0x60, 0x51, 0xf3, 0x74, 0xac, 0x1d, 0xcc, 0x8c, 0x0d, 0x7b, 0x1d, 0x09, 0xd9, 0x56, 0xf6, 0x7f, 0x78, 0x2b,
    0x44,
}; // 438 bytes
constexpr u8 kWave9Ed25519LeafByEcDer[] = {
    0x30, 0x82, 0x01, 0xab, 0x30, 0x82, 0x01, 0x50, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x56, 0x6f, 0x67, 0x5a,
    0x84, 0x34, 0xdb, 0x67, 0x89, 0xf7, 0xdb, 0x4f, 0xe3, 0x48, 0xcc, 0xbe, 0x98, 0xfc, 0xcb, 0x08, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x43, 0x20,
    0x50, 0x32, 0x35, 0x36, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x35, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30,
    0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x30, 0x26, 0x31, 0x24, 0x30, 0x22, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1b,
    0x65, 0x64, 0x2d, 0x62, 0x79, 0x2d, 0x65, 0x63, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74,
    0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21,
    0x00, 0x65, 0x7d, 0x68, 0x3c, 0xdf, 0x3a, 0x0f, 0x95, 0x04, 0x8f, 0xcc, 0x5d, 0xe1, 0x14, 0x7f, 0xe3, 0x8d, 0x0e,
    0x93, 0xd0, 0x97, 0xba, 0xf0, 0x33, 0xf3, 0x0f, 0xc3, 0xe3, 0x29, 0x94, 0x61, 0x8c, 0xa3, 0x81, 0x89, 0x30, 0x81,
    0x86, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03,
    0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x26, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x1f, 0x30, 0x1d, 0x82, 0x1b, 0x65, 0x64, 0x2d, 0x62, 0x79, 0x2d, 0x65, 0x63, 0x2e, 0x77, 0x61, 0x76, 0x65,
    0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55,
    0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xde, 0x64, 0xdd, 0x81, 0xb3, 0xb2, 0xb3, 0xf8, 0x86, 0xcd, 0xb6, 0xe5, 0x72,
    0x18, 0xe5, 0x12, 0x98, 0x94, 0x91, 0xdd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
    0x14, 0xc6, 0x9f, 0x21, 0xb7, 0xd4, 0x0a, 0xbe, 0xbf, 0x7c, 0x1c, 0x1b, 0xea, 0xc5, 0x70, 0xd0, 0x4f, 0x13, 0x60,
    0xa8, 0xa9, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46,
    0x02, 0x21, 0x00, 0x80, 0x26, 0xc7, 0xa0, 0x40, 0x8f, 0x2a, 0xa6, 0x19, 0xb5, 0x88, 0xec, 0x79, 0x2d, 0x57, 0xc3,
    0x79, 0x21, 0x46, 0xe7, 0x1c, 0xa6, 0xcd, 0xbd, 0xbb, 0x12, 0x1a, 0x25, 0xda, 0x95, 0x38, 0xe7, 0x02, 0x21, 0x00,
    0xe8, 0x1e, 0xb3, 0xe4, 0x39, 0x70, 0xdf, 0xc2, 0xdd, 0xed, 0x01, 0x5a, 0x30, 0xd0, 0x99, 0x0d, 0x4a, 0x53, 0x75,
    0xb1, 0x5b, 0xdc, 0xf7, 0xae, 0xa2, 0x94, 0x6d, 0x00, 0xae, 0xc1, 0x5e, 0x3b,
}; // 431 bytes
constexpr u8 kWave9Ed25519NullSigAlgDer[] = {
    0x30, 0x82, 0x01, 0xb8, 0x30, 0x82, 0x01, 0x68, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0xc2, 0x71, 0x7c,
    0xed, 0x20, 0x91, 0x05, 0xa4, 0x92, 0x6b, 0x9b, 0x21, 0xcb, 0x94, 0xc8, 0x9a, 0x3d, 0xe9, 0xc0, 0x30, 0x07, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c,
    0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31,
    0x39, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35,
    0x30, 0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x36, 0x35, 0x30,
    0x33, 0x35, 0x5a, 0x30, 0x25, 0x31, 0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1a, 0x65, 0x64, 0x32,
    0x35, 0x35, 0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c,
    0x6f, 0x63, 0x61, 0x6c, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x65, 0x7d, 0x68,
    0x3c, 0xdf, 0x3a, 0x0f, 0x95, 0x04, 0x8f, 0xcc, 0x5d, 0xe1, 0x14, 0x7f, 0xe3, 0x8d, 0x0e, 0x93, 0xd0, 0x97, 0xba,
    0xf0, 0x33, 0xf3, 0x0f, 0xc3, 0xe3, 0x29, 0x94, 0x61, 0x8c, 0xa3, 0x81, 0xa5, 0x30, 0x81, 0xa2, 0x30, 0x0c, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
    0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x42, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x3b, 0x30, 0x39,
    0x82, 0x1a, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65,
    0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x82, 0x1b, 0x2a, 0x2e, 0x65, 0x64, 0x77, 0x69, 0x6c, 0x64,
    0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xde, 0x64, 0xdd, 0x81, 0xb3, 0xb2, 0xb3, 0xf8,
    0x86, 0xcd, 0xb6, 0xe5, 0x72, 0x18, 0xe5, 0x12, 0x98, 0x94, 0x91, 0xdd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23,
    0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01, 0xa6, 0x0e, 0xfe,
    0x04, 0x8b, 0x58, 0xf7, 0x2f, 0x64, 0xf9, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x03, 0x41, 0x00,
    0x07, 0x19, 0x90, 0x15, 0x1e, 0xe2, 0xb1, 0x4c, 0x56, 0xeb, 0x08, 0x1a, 0x0e, 0x5a, 0x86, 0x42, 0xe7, 0x17, 0xaa,
    0x4b, 0x54, 0xee, 0x8a, 0x86, 0x49, 0xf7, 0x4d, 0x4a, 0x01, 0xd6, 0xe8, 0x2d, 0xa8, 0xb2, 0xe7, 0xd8, 0xaa, 0x66,
    0xf2, 0x0c, 0x8a, 0x81, 0xa3, 0xd4, 0x38, 0x80, 0x63, 0xa1, 0x11, 0x2c, 0xb5, 0x8f, 0x0d, 0xa7, 0x6c, 0x9c, 0x8f,
    0x0b, 0x4e, 0xdf, 0xd6, 0x7e, 0xc7, 0x02,
}; // 444 bytes
constexpr u8 kWave9Ed25519NullSpkiParamDer[] = {
    0x30, 0x82, 0x01, 0xb6, 0x30, 0x82, 0x01, 0x68, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0xc2, 0x71, 0x7c,
    0xed, 0x20, 0x91, 0x05, 0xa4, 0x92, 0x6b, 0x9b, 0x21, 0xcb, 0x94, 0xc8, 0x9a, 0x3d, 0xe9, 0xc0, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75,
    0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20,
    0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x35, 0x30, 0x36,
    0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35,
    0x5a, 0x30, 0x25, 0x31, 0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1a, 0x65, 0x64, 0x32, 0x35, 0x35,
    0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63,
    0x61, 0x6c, 0x30, 0x2c, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x03, 0x21, 0x00, 0x65, 0x7d, 0x68,
    0x3c, 0xdf, 0x3a, 0x0f, 0x95, 0x04, 0x8f, 0xcc, 0x5d, 0xe1, 0x14, 0x7f, 0xe3, 0x8d, 0x0e, 0x93, 0xd0, 0x97, 0xba,
    0xf0, 0x33, 0xf3, 0x0f, 0xc3, 0xe3, 0x29, 0x94, 0x61, 0x8c, 0xa3, 0x81, 0xa5, 0x30, 0x81, 0xa2, 0x30, 0x0c, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
    0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x42, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x3b, 0x30, 0x39,
    0x82, 0x1a, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65,
    0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x82, 0x1b, 0x2a, 0x2e, 0x65, 0x64, 0x77, 0x69, 0x6c, 0x64,
    0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
    0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xde, 0x64, 0xdd, 0x81, 0xb3, 0xb2, 0xb3, 0xf8,
    0x86, 0xcd, 0xb6, 0xe5, 0x72, 0x18, 0xe5, 0x12, 0x98, 0x94, 0x91, 0xdd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23,
    0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01, 0xa6, 0x0e, 0xfe,
    0x04, 0x8b, 0x58, 0xf7, 0x2f, 0x64, 0xf9, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x59, 0x57,
    0x74, 0x62, 0x1b, 0xf4, 0x9e, 0x05, 0x3f, 0xbb, 0x6b, 0xc0, 0x93, 0xed, 0x77, 0x8d, 0x1e, 0x2c, 0x0e, 0x15, 0xdf,
    0x55, 0x55, 0x1d, 0xbe, 0xcf, 0x64, 0x27, 0x49, 0x12, 0x95, 0x0e, 0x18, 0x5e, 0xac, 0xba, 0x49, 0x27, 0xa6, 0x4b,
    0x3e, 0xb2, 0x1c, 0x75, 0xeb, 0x93, 0x7e, 0x64, 0x97, 0x2a, 0xfa, 0x8c, 0x55, 0x8e, 0xe6, 0xfb, 0xa9, 0xc8, 0x39,
    0x14, 0x3f, 0x3f, 0xdb, 0x0c,
}; // 442 bytes
constexpr u8 kWave9Ed25519MismatchOidDer[] = {
    0x30, 0x82, 0x01, 0xb9, 0x30, 0x82, 0x01, 0x6b, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0xc2, 0x71, 0x7c,
    0xed, 0x20, 0x91, 0x05, 0xa4, 0x92, 0x6b, 0x9b, 0x21, 0xcb, 0x94, 0xc8, 0x9a, 0x3d, 0xe9, 0xc0, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x57, 0x61, 0x76, 0x65, 0x39, 0x20, 0x45, 0x64, 0x32,
    0x35, 0x35, 0x31, 0x39, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x35, 0x30, 0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31, 0x33, 0x30, 0x30,
    0x36, 0x35, 0x30, 0x33, 0x35, 0x5a, 0x30, 0x25, 0x31, 0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1a,
    0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    0x65, 0x7d, 0x68, 0x3c, 0xdf, 0x3a, 0x0f, 0x95, 0x04, 0x8f, 0xcc, 0x5d, 0xe1, 0x14, 0x7f, 0xe3, 0x8d, 0x0e, 0x93,
    0xd0, 0x97, 0xba, 0xf0, 0x33, 0xf3, 0x0f, 0xc3, 0xe3, 0x29, 0x94, 0x61, 0x8c, 0xa3, 0x81, 0xa5, 0x30, 0x81, 0xa2,
    0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55,
    0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x42, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04,
    0x3b, 0x30, 0x39, 0x82, 0x1a, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x82, 0x1b, 0x2a, 0x2e, 0x65, 0x64, 0x77,
    0x69, 0x6c, 0x64, 0x2e, 0x77, 0x61, 0x76, 0x65, 0x39, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x6c, 0x6f,
    0x63, 0x61, 0x6c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xde, 0x64, 0xdd, 0x81, 0xb3,
    0xb2, 0xb3, 0xf8, 0x86, 0xcd, 0xb6, 0xe5, 0x72, 0x18, 0xe5, 0x12, 0x98, 0x94, 0x91, 0xdd, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x9a, 0x2b, 0x33, 0x47, 0x20, 0xba, 0x76, 0x9c, 0xec, 0x01,
    0xa6, 0x0e, 0xfe, 0x04, 0x8b, 0x58, 0xf7, 0x2f, 0x64, 0xf9, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41,
    0x00, 0x51, 0x41, 0x2d, 0x2b, 0x1a, 0xe6, 0xff, 0x94, 0x92, 0x82, 0xda, 0xe8, 0x03, 0x52, 0xdd, 0x7c, 0x86, 0x79,
    0x26, 0x7b, 0x02, 0x65, 0xec, 0xcf, 0x71, 0x9f, 0x8b, 0x35, 0x76, 0xef, 0xd2, 0x91, 0xb6, 0xc2, 0x06, 0x58, 0xcc,
    0x07, 0xf5, 0xca, 0xde, 0xd4, 0xef, 0x95, 0x3c, 0xc5, 0x55, 0xab, 0x2e, 0xcc, 0xd3, 0x61, 0x2f, 0x2b, 0xbb, 0x14,
    0x4b, 0xe2, 0x23, 0x58, 0xf8, 0x03, 0x90, 0x08,
}; // 445 bytes

constexpr u64 kNowInWindow = 1906502400ull;    // 2030-06-01 00:00:00 UTC
constexpr u64 kNowAfterExpiry = 2524608000ull; // 2050-01-01 — past notAfter

void SelfTestFail(const char* label, u32 code)
{
    arch::SerialWrite("[x509-verify-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, code);
}

// Extension-policy checks: drive DecodeExtensionSeq() over the hand-built
// `Extensions ::= SEQUENCE OF Extension` vectors in x509_ext_vectors.h and
// assert both the accept/reject verdict AND the resulting IsUsableIssuer
// answer at depth 0 and 1.
//
// Why extension blobs and not whole certificates: the inputs that break an
// issuer gate are SHAPES, not values — a duplicate basicConstraints whose
// first copy is malformed, an extnValue with trailing bytes, a truncated
// inner SEQUENCE, an unrecognised critical extension. None of those need a
// signing key, so a hand-built blob tests them exactly and deterministically
// where a signed fixture per case would cost a keypair and expire.
//
// The rejection cases carry the property that actually matters: a rejected
// blob must ALSO be an unusable issuer. That is what stops a malformed
// duplicate or an unknown critical extension from promoting a CA.
//
// Returns 0 on success, else a code whose low byte is the failing row index.
u32 ExtensionPolicyChecks()
{
    using namespace duetos::crypto::asn1;

    constexpr u32 kVectorCount = sizeof(kExtPolicyVectors) / sizeof(kExtPolicyVectors[0]);
    // The row index is packed into the low BYTE of the failure code.
    static_assert(kVectorCount <= 256, "widen the ExtensionPolicyChecks failure codes");

    // Fail-closed default: a cert with NO extensions at all is not an issuer.
    ParsedCert none{};
    if (IsUsableIssuer(none, 0))
        return 0xF5'6000u;

    for (u32 i = 0; i < kVectorCount; ++i)
    {
        const ExtPolicyVector& v = kExtPolicyVectors[i];

        // The vector itself must read back as one exactly-filling SEQUENCE;
        // if it does not, the vector is wrong, not the code under test.
        Element seq{};
        if (!ReadExact(v.der, v.len, kTagSequence, &seq))
            return 0xF5'7000u | i;

        ParsedCert pc{};
        const bool accepted = DecodeExtensionSeq(seq, &pc);
        if (accepted != v.accept)
            return 0xF5'8000u | i;
        // A rejected block must always be flagged, and a flagged cert must
        // never be an issuer — the two halves of the fail-closed contract.
        if (!accepted && !pc.ext_error)
            return 0xF5'9000u | i;
        if (IsUsableIssuer(pc, 0) != v.issuer_at_0)
            return 0xF5'A000u | i;
        if (IsUsableIssuer(pc, 1) != v.issuer_at_1)
            return 0xF5'B000u | i;
    }
    return 0;
}

// The property the SAN/CN split actually has to hold: a PRESENT
// subjectAltName suppresses the CN fallback, even when it names no DNS
// host at all. Driven through HostMatches() rather than the flag,
// because "san_seen is true" is not the requirement — "the CN is not
// consulted" is, and only the former was ever observable before.
//
// Returns 0 on success, else a failure code.
u32 SanSuppressionChecks()
{
    using namespace duetos::crypto::asn1;
    static constexpr char kCn[] = "cn.duetos.local";

    // A leaf whose CN says cn.duetos.local and whose SAN names one
    // DIFFERENT dNSName: the SAN wins, so the CN must not match.
    {
        Element seq{};
        ParsedCert pc{};
        if (!ReadExact(kExtSanWithDns, static_cast<u32>(sizeof(kExtSanWithDns)), kTagSequence, &seq) ||
            !DecodeExtensionSeq(seq, &pc))
            return 0xF5'2000u;
        pc.base.subject_cn = reinterpret_cast<const u8*>(kCn);
        pc.base.subject_cn_len = static_cast<u32>(sizeof(kCn) - 1);
        if (!pc.san_seen || pc.san_count != 1)
            return 0xF5'2001u;
        if (!HostMatches(pc, "a.duetos.local")) // the SAN entry
            return 0xF5'2002u;
        if (HostMatches(pc, kCn)) // the CN — must NOT be consulted
            return 0xF5'2003u;
    }

    // The regression this exists for: a SAN that is present but carries
    // only an rfc822Name. san_count is 0, so a count-based gate falls
    // through to the CN and matches. A presence-based gate refuses.
    {
        Element seq{};
        ParsedCert pc{};
        if (!ReadExact(kExtSanPresentNoDns, static_cast<u32>(sizeof(kExtSanPresentNoDns)), kTagSequence, &seq) ||
            !DecodeExtensionSeq(seq, &pc))
            return 0xF5'2004u;
        pc.base.subject_cn = reinterpret_cast<const u8*>(kCn);
        pc.base.subject_cn_len = static_cast<u32>(sizeof(kCn) - 1);
        if (!pc.san_seen || pc.san_count != 0)
            return 0xF5'2005u;
        if (HostMatches(pc, kCn))
            return 0xF5'2006u;
    }

    // Control: with NO subjectAltName the CN fallback still works, so the
    // rule above is a suppression and not a blanket disable.
    {
        ParsedCert pc{};
        pc.base.subject_cn = reinterpret_cast<const u8*>(kCn);
        pc.base.subject_cn_len = static_cast<u32>(sizeof(kCn) - 1);
        if (pc.san_seen || !HostMatches(pc, kCn))
            return 0xF5'2007u;
    }
    return 0;
}

// TBS-level policy: ParseExtensionsFromTbs() must accept exactly one [3]
// extensions block, and only as the final field of the TBSCertificate.
// Driven by whole synthetic TBS bodies (kTbsPolicyVectors) because the
// property under test — "how many [3] blocks, and where" — does not exist
// at the SEQUENCE-OF-Extension level that ExtensionPolicyChecks covers.
u32 TbsPolicyChecks()
{
    using namespace duetos::crypto::asn1;

    constexpr u32 kVectorCount = sizeof(kTbsPolicyVectors) / sizeof(kTbsPolicyVectors[0]);
    static_assert(kVectorCount <= 256, "widen the TbsPolicyChecks failure codes");

    for (u32 i = 0; i < kVectorCount; ++i)
    {
        const TbsPolicyVector& v = kTbsPolicyVectors[i];

        Element tbs{};
        if (!ReadExact(v.der, v.len, kTagSequence, &tbs))
            return 0xF5'C000u | i;

        ParsedCert pc{};
        const bool accepted = ParseExtensionsFromTbs(tbs, &pc);
        if (accepted != v.accept)
            return 0xF5'D000u | i;
        if (!accepted && !pc.ext_error)
            return 0xF5'E000u | i;
        if (IsUsableIssuer(pc, 0) != v.issuer_at_0)
            return 0xF5'F000u | i;
    }
    return 0;
}

} // namespace

void X509VerifySelfTest()
{
    // Exercise the crypto primitives this layer now depends on before
    // leaning on them: SHA-384 KAT and the EC/ECDSA KATs. Both emit their
    // own PASS line and fire kBootSelftestFail on mismatch.
    duetos::crypto::Sha384SelfTest();
    duetos::crypto::Sha512SelfTest();
    duetos::crypto::Ed25519SelfTest();
    duetos::net::ec::EcSelfTest();

    const u8* const inter_chain[] = {kFixtureInterDer};
    const u32 inter_lens[] = {static_cast<u32>(sizeof(kFixtureInterDer))};

    const u32 root_len = static_cast<u32>(sizeof(kFixtureRootDer));
    const u32 leaf_len = static_cast<u32>(sizeof(kFixtureLeafDer));
    const u32 leaf2_len = static_cast<u32>(sizeof(kFixtureLeaf2Der));
    const u32 ec_root_len = static_cast<u32>(sizeof(kEcFixtureRootDer));
    const u32 ec_leaf_len = static_cast<u32>(sizeof(kEcFixtureLeafDer));

    ParsedCert fixture_root{};
    ParsedCert ec_fixture_root{};
    if (!ParseOne(kFixtureRootDer, root_len, &fixture_root) ||
        !ParseOne(kEcFixtureRootDer, ec_root_len, &ec_fixture_root))
    {
        SelfTestFail("fixture-root-parse", 0xF5'00u);
        return;
    }

    // --- NEGATIVE 0 (gm:s33:00): synthetic test roots MUST NEVER be trusted
    // by the production trust store. Verify() and FindLeafIssuer() without an
    // explicit anchor must reject every synthetic fixture chain.
    if (Verify(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "test.duetos.local", kNowInWindow) ||
        Verify(kFixtureLeaf2Der, leaf2_len, inter_chain, inter_lens, 1, "deep.duetos.local", kNowInWindow) ||
        Verify(kEcFixtureLeafDer, ec_leaf_len, nullptr, nullptr, 0, "ec.test.duetos.local", kNowInWindow))
    {
        SelfTestFail("neg-fixture-not-in-prod-store", 0xF5'04u);
        return;
    }
    {
        const u8* issuer_der = nullptr;
        u32 issuer_len = 0;
        if (FindLeafIssuer(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, kNowInWindow, &issuer_der, &issuer_len) ||
            FindLeafIssuer(kEcFixtureLeafDer, ec_leaf_len, nullptr, nullptr, 0, kNowInWindow, &issuer_der, &issuer_len))
        {
            SelfTestFail("neg-fixture-issuer-not-in-prod-store", 0xF5'05u);
            return;
        }
    }

    // --- POSITIVE 1: valid leaf -> explicit fixture root, correct hostname, in window.
    if (!VerifyWithOptionalAnchor(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "test.duetos.local", kNowInWindow,
                                  &fixture_root))
    {
        SelfTestFail("pos-leaf-root", 0xF5'01u);
        return;
    }

    // --- POSITIVE 2: SAN wildcard "*.wild.duetos.local" matches a sub-label.
    if (!VerifyWithOptionalAnchor(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "host.wild.duetos.local",
                                  kNowInWindow, &fixture_root))
    {
        SelfTestFail("pos-wildcard", 0xF5'02u);
        return;
    }

    // --- POSITIVE 3: depth-2 leaf -> intermediate -> explicit fixture root.
    if (!VerifyWithOptionalAnchor(kFixtureLeaf2Der, leaf2_len, inter_chain, inter_lens, 1, "deep.duetos.local",
                                  kNowInWindow, &fixture_root))
    {
        SelfTestFail("pos-chain-depth2", 0xF5'03u);
        return;
    }

    // --- NEGATIVE 1: tampered signature byte must fail.
    {
        u8 tampered[sizeof(kFixtureLeafDer)];
        for (u32 i = 0; i < leaf_len; ++i)
            tampered[i] = kFixtureLeafDer[i];
        // Flip a byte deep in the signature (last byte of the cert is
        // inside the signature BIT STRING value).
        tampered[leaf_len - 1] ^= 0xFF;
        if (VerifyWithOptionalAnchor(tampered, leaf_len, nullptr, nullptr, 0, "test.duetos.local", kNowInWindow,
                                     &fixture_root))
        {
            SelfTestFail("neg-tampered-sig", 0xF5'10u);
            return;
        }
    }

    // --- NEGATIVE 2: wrong hostname must fail (cert is for test.duetos.local).
    if (VerifyWithOptionalAnchor(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "evil.example.com", kNowInWindow,
                                 &fixture_root))
    {
        SelfTestFail("neg-wrong-host", 0xF5'11u);
        return;
    }

    // --- NEGATIVE 2b: wildcard must NOT match the bare parent domain.
    if (VerifyWithOptionalAnchor(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "wild.duetos.local", kNowInWindow,
                                 &fixture_root))
    {
        SelfTestFail("neg-wildcard-parent", 0xF5'12u);
        return;
    }

    // --- NEGATIVE 2c: wildcard must NOT span two labels.
    if (VerifyWithOptionalAnchor(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "a.b.wild.duetos.local", kNowInWindow,
                                 &fixture_root))
    {
        SelfTestFail("neg-wildcard-twolabel", 0xF5'13u);
        return;
    }

    // --- NEGATIVE 3: time outside the validity window must fail.
    if (VerifyWithOptionalAnchor(kFixtureLeafDer, leaf_len, nullptr, nullptr, 0, "test.duetos.local", kNowAfterExpiry,
                                 &fixture_root))
    {
        SelfTestFail("neg-expired", 0xF5'14u);
        return;
    }

    // --- NEGATIVE 4: untrusted issuer — verify the depth-2 leaf with NO
    // intermediate supplied — the leaf is signed by the intermediate (not the
    // root anchor), so it must fail closed.
    if (VerifyWithOptionalAnchor(kFixtureLeaf2Der, leaf2_len, nullptr, nullptr, 0, "deep.duetos.local", kNowInWindow,
                                 &fixture_root))
    {
        SelfTestFail("neg-untrusted-issuer", 0xF5'15u);
        return;
    }

    // --- NEGATIVE 5 (basicConstraints, RFC 5280 §6.1.4(n)): a certificate
    // that is not a CA must never be usable as an issuer. This is the
    // attack primitive behind the classic Basic Constraints bypass: an
    // attacker buys an ordinary leaf certificate, then signs a chain for
    // someone else's hostname with its key and presents the leaf as the
    // "intermediate". kFixtureLeafDer is exactly that shape — a real
    // basicConstraints CA:FALSE end-entity cert, directly signed by a
    // trusted root, so it clears every OTHER check in Verify(). The one
    // thing that stops it is IsUsableIssuer.
    {
        ParsedCert leaf_pc{};
        ParsedCert inter_pc{};
        ParsedCert root_pc{};
        ParsedCert ec_leaf_pc{};
        if (!ParseOne(kFixtureLeafDer, leaf_len, &leaf_pc) ||
            !ParseOne(kFixtureInterDer, static_cast<u32>(sizeof(kFixtureInterDer)), &inter_pc) ||
            !ParseOne(kFixtureRootDer, static_cast<u32>(sizeof(kFixtureRootDer)), &root_pc) ||
            !ParseOne(kEcFixtureLeafDer, static_cast<u32>(sizeof(kEcFixtureLeafDer)), &ec_leaf_pc))
        {
            SelfTestFail("bc-fixture-parse", 0xF5'16u);
            return;
        }
        // The two end-entity fixtures are CA:FALSE (the EC one carries a
        // NON-critical basicConstraints, so the decode must not depend on
        // the critical flag) -> never issuers.
        if (IsUsableIssuer(leaf_pc, 0) || IsUsableIssuer(ec_leaf_pc, 0))
        {
            SelfTestFail("neg-nonca-issuer", 0xF5'17u);
            return;
        }
        // The CA fixtures are CA:TRUE + keyUsage keyCertSign -> issuers.
        // This is the "normal valid CA chain" half of the gate: the same
        // strict parser that rejects the malformed shapes below must still
        // accept an ordinary, correctly-encoded CA.
        if (!IsUsableIssuer(inter_pc, 0) || !IsUsableIssuer(root_pc, 0))
        {
            SelfTestFail("pos-ca-issuer", 0xF5'18u);
            return;
        }
        // Each fixture's extension block must have parsed cleanly, with
        // basicConstraints and keyUsage both SEEN and VALID — a silent
        // "seen but undecodable" would otherwise satisfy the checks above
        // by accident on the negative fixtures.
        if (leaf_pc.ext_error || inter_pc.ext_error || root_pc.ext_error || ec_leaf_pc.ext_error ||
            !(inter_pc.bc_seen && inter_pc.bc_valid && inter_pc.ku_seen && inter_pc.ku_valid) ||
            !(leaf_pc.bc_seen && leaf_pc.bc_valid))
        {
            SelfTestFail("fixture-ext-state", 0xF5'1Au);
            return;
        }
        // kFixtureInterDer is pathlen:0 — it may issue the leaf (0 certs
        // below it) but must not anchor a deeper path.
        if (!inter_pc.bc_path_len_present || IsUsableIssuer(inter_pc, 1))
        {
            SelfTestFail("neg-pathlen", 0xF5'19u);
            return;
        }
    }

    // --- NEGATIVE 5b: the extension-block policy itself — duplicate
    // extensions (including when the FIRST copy is the malformed one),
    // extnValue trailing bytes, a truncated inner SEQUENCE, a BER BOOLEAN,
    // a non-minimal pathLenConstraint, and an unrecognised CRITICAL
    // extension all reject the certificate; an unknown NON-critical
    // extension does not. See ExtensionPolicyChecks.
    if (const u32 code = ExtensionPolicyChecks(); code != 0)
    {
        SelfTestFail("extension-policy", code);
        return;
    }

    // --- NEGATIVE 5c: the TBS-level [3] rule — exactly one extensions
    // block, and it must be the last field. A second block, or a field
    // after it, rejects the certificate. See TbsPolicyChecks.
    if (const u32 code = TbsPolicyChecks(); code != 0)
    {
        SelfTestFail("tbs-ext-policy", code);
        return;
    }

    // --- NEGATIVE 5d: a PRESENT subjectAltName suppresses the CN
    // fallback even when it names no DNS host. See SanSuppressionChecks.
    if (const u32 code = SanSuppressionChecks(); code != 0)
    {
        SelfTestFail("san-cn-suppression", code);
        return;
    }

    // --- ECDSA POSITIVE: P-256 leaf -> explicit P-256 ECDSA test root, in window.
    if (!VerifyWithOptionalAnchor(kEcFixtureLeafDer, ec_leaf_len, nullptr, nullptr, 0, "ec.test.duetos.local",
                                  kNowInWindow, &ec_fixture_root))
    {
        SelfTestFail("ecdsa-pos-leaf-root", 0xF5'30u);
        return;
    }

    // --- ECDSA POSITIVE: SAN wildcard "*.ecwild.duetos.local" matches.
    if (!VerifyWithOptionalAnchor(kEcFixtureLeafDer, ec_leaf_len, nullptr, nullptr, 0, "node.ecwild.duetos.local",
                                  kNowInWindow, &ec_fixture_root))
    {
        SelfTestFail("ecdsa-pos-wildcard", 0xF5'31u);
        return;
    }

    // --- ECDSA NEGATIVE: tampered signature byte must fail.
    {
        u8 tampered[sizeof(kEcFixtureLeafDer)];
        for (u32 i = 0; i < ec_leaf_len; ++i)
            tampered[i] = kEcFixtureLeafDer[i];
        tampered[ec_leaf_len - 1] ^= 0xFF; // last byte is inside the ECDSA sig
        if (VerifyWithOptionalAnchor(tampered, ec_leaf_len, nullptr, nullptr, 0, "ec.test.duetos.local", kNowInWindow,
                                     &ec_fixture_root))
        {
            SelfTestFail("ecdsa-neg-tampered-sig", 0xF5'32u);
            return;
        }
    }

    // --- ECDSA NEGATIVE: wrong hostname must fail.
    if (VerifyWithOptionalAnchor(kEcFixtureLeafDer, ec_leaf_len, nullptr, nullptr, 0, "evil.example.com", kNowInWindow,
                                 &ec_fixture_root))
    {
        SelfTestFail("ecdsa-neg-wrong-host", 0xF5'33u);
        return;
    }

    // --- ECDSA NEGATIVE: out-of-window time must fail.
    if (VerifyWithOptionalAnchor(kEcFixtureLeafDer, ec_leaf_len, nullptr, nullptr, 0, "ec.test.duetos.local",
                                 kNowAfterExpiry, &ec_fixture_root))
    {
        SelfTestFail("ecdsa-neg-expired", 0xF5'34u);
        return;
    }

    // --- ECDSA NEGATIVE: untrusted issuer. Perturb a TBS byte so the ECDSA
    // verify against the explicit EC root fails.
    {
        u8 corrupt[sizeof(kEcFixtureLeafDer)];
        for (u32 i = 0; i < ec_leaf_len; ++i)
            corrupt[i] = kEcFixtureLeafDer[i];
        corrupt[40] ^= 0x01; // perturb a TBS byte -> hash changes -> anchor does not sign it
        if (VerifyWithOptionalAnchor(corrupt, ec_leaf_len, nullptr, nullptr, 0, "ec.test.duetos.local", kNowInWindow,
                                     &ec_fixture_root))
        {
            SelfTestFail("ecdsa-neg-untrusted-issuer", 0xF5'35u);
            return;
        }
    }

    // --- WAVE 3: depth-3 multi-intermediate chain + sha384WithRSA +
    // RSASSA-PSS-SHA256 + SAN > kMaxSan (20th dNSName) + pathLenConstraint:0
    // enforcement across intermediate hops.
    {
        ParsedCert w3_root{};
        if (!ParseOne(kWave3RootDer, static_cast<u32>(sizeof(kWave3RootDer)), &w3_root))
        {
            SelfTestFail("wave3-root-parse", 0xF5'40u);
            return;
        }
        // Out-of-order intermediates: Inter2 (PSS) + Inter1 (SHA384WithRSA).
        const u8* w3_chain[2] = {kWave3Inter2Der, kWave3Inter1Der};
        const u32 w3_lens[2] = {static_cast<u32>(sizeof(kWave3Inter2Der)), static_cast<u32>(sizeof(kWave3Inter1Der))};
        const u32 w3_leaf_len = static_cast<u32>(sizeof(kWave3LeafDer));

        // Positive: 20th SAN entry (past kMaxSan = 16) + depth 3 + sha384 + PSS.
        if (!VerifyWithOptionalAnchor(kWave3LeafDer, w3_leaf_len, w3_chain, w3_lens, 2, "d20.wave3.duetos.local",
                                      kNowInWindow, &w3_root))
        {
            SelfTestFail("wave3-depth3-san20-pss-sha384-pos", 0xF5'41u);
            return;
        }
        // Negative: SAN present must suppress CN ("ignored.local") and reject miss.
        if (VerifyWithOptionalAnchor(kWave3LeafDer, w3_leaf_len, w3_chain, w3_lens, 2, "ignored.local", kNowInWindow,
                                     &w3_root) ||
            VerifyWithOptionalAnchor(kWave3LeafDer, w3_leaf_len, w3_chain, w3_lens, 2, "d21.w3.local", kNowInWindow,
                                     &w3_root))
        {
            SelfTestFail("wave3-san-neg", 0xF5'42u);
            return;
        }
        // Negative: depth-3 chain through Inter1Pl0 (pathlen:0) MUST fail.
        const u8* pl0_chain[2] = {kWave3Inter2bDer, kWave3Inter1Pl0Der};
        const u32 pl0_lens[2] = {static_cast<u32>(sizeof(kWave3Inter2bDer)),
                                 static_cast<u32>(sizeof(kWave3Inter1Pl0Der))};
        if (VerifyWithOptionalAnchor(kWave3LeafbDer, static_cast<u32>(sizeof(kWave3LeafbDer)), pl0_chain, pl0_lens, 2,
                                     "d20.wave3.duetos.local", kNowInWindow, &w3_root))
        {
            SelfTestFail("wave3-pathlen0-neg", 0xF5'43u);
            return;
        }
        // Negative: missing intermediate breaks depth-3 chain.
        if (VerifyWithOptionalAnchor(kWave3LeafDer, w3_leaf_len, &w3_chain[0], &w3_lens[0], 1, "d20.wave3.duetos.local",
                                     kNowInWindow, &w3_root))
        {
            SelfTestFail("wave3-missing-inter1-neg", 0xF5'44u);
            return;
        }
        // Negative: tampered TBS on RSASSA-PSS intermediate fails verification.
        u8 bad_inter2[sizeof(kWave3Inter2Der)];
        for (u32 i = 0; i < sizeof(kWave3Inter2Der); ++i)
            bad_inter2[i] = kWave3Inter2Der[i];
        bad_inter2[32] ^= 0x01u;
        const u8* bad_chain[2] = {bad_inter2, kWave3Inter1Der};
        if (VerifyWithOptionalAnchor(kWave3LeafDer, w3_leaf_len, bad_chain, w3_lens, 2, "d20.wave3.duetos.local",
                                     kNowInWindow, &w3_root))
        {
            SelfTestFail("wave3-pss-tamper-neg", 0xF5'45u);
            return;
        }
    }

    // --- WAVE 7: sha512WithRSAEncryption + RSASSA-PSS-SHA384/SHA512 +
    // ecdsa-with-SHA512 + load-bearing inner/outer signatureAlgorithm match.
    {
        ParsedCert w7_rsa_root{};
        if (!ParseOne(kWave7RsaRootDer, static_cast<u32>(sizeof(kWave7RsaRootDer)), &w7_rsa_root))
        {
            SelfTestFail("wave7-rsa-root-parse", 0xF5'50u);
            return;
        }
        // Positive: sha512WithRSAEncryption.
        if (!VerifyWithOptionalAnchor(kWave7RsaSha512LeafDer, static_cast<u32>(sizeof(kWave7RsaSha512LeafDer)), nullptr,
                                      nullptr, 0, "sha512.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
        {
            SelfTestFail("wave7-rsa-sha512-pos", 0xF5'51u);
            return;
        }
        // Negative: tampered TBS on sha512WithRSAEncryption.
        {
            u8 tampered[sizeof(kWave7RsaSha512LeafDer)];
            for (u32 i = 0; i < sizeof(kWave7RsaSha512LeafDer); ++i)
                tampered[i] = kWave7RsaSha512LeafDer[i];
            tampered[24] ^= 0x01u;
            if (VerifyWithOptionalAnchor(tampered, static_cast<u32>(sizeof(tampered)), nullptr, nullptr, 0,
                                         "sha512.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
            {
                SelfTestFail("wave7-rsa-sha512-tamper-neg", 0xF5'52u);
                return;
            }
        }
        // Negative: mismatched inner/outer signatureAlgorithm OID (valid sig over mismatched TBS).
        if (VerifyWithOptionalAnchor(kWave7RsaSha512MismatchOidDer,
                                     static_cast<u32>(sizeof(kWave7RsaSha512MismatchOidDer)), nullptr, nullptr, 0,
                                     "sha512.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
        {
            SelfTestFail("wave7-rsa-sha512-oid-mismatch-neg", 0xF5'53u);
            return;
        }
        // Positive + wrong-salt + tampered negatives: RSASSA-PSS-SHA384 (saltLen=48).
        if (!VerifyWithOptionalAnchor(kWave7RsaPssSha384LeafDer, static_cast<u32>(sizeof(kWave7RsaPssSha384LeafDer)),
                                      nullptr, nullptr, 0, "pss384.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
        {
            SelfTestFail("wave7-pss-sha384-pos", 0xF5'54u);
            return;
        }
        if (VerifyWithOptionalAnchor(kWave7RsaPssSha384BadSaltLeafDer,
                                     static_cast<u32>(sizeof(kWave7RsaPssSha384BadSaltLeafDer)), nullptr, nullptr, 0,
                                     "pss384.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
        {
            SelfTestFail("wave7-pss-sha384-badsalt-neg", 0xF5'55u);
            return;
        }
        // Positive + wrong-salt + tampered negatives: RSASSA-PSS-SHA512 (saltLen=64).
        if (!VerifyWithOptionalAnchor(kWave7RsaPssSha512LeafDer, static_cast<u32>(sizeof(kWave7RsaPssSha512LeafDer)),
                                      nullptr, nullptr, 0, "pss512.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
        {
            SelfTestFail("wave7-pss-sha512-pos", 0xF5'56u);
            return;
        }
        if (VerifyWithOptionalAnchor(kWave7RsaPssSha512BadSaltLeafDer,
                                     static_cast<u32>(sizeof(kWave7RsaPssSha512BadSaltLeafDer)), nullptr, nullptr, 0,
                                     "pss512.wave7.duetos.local", kNowInWindow, &w7_rsa_root))
        {
            SelfTestFail("wave7-pss-sha512-badsalt-neg", 0xF5'57u);
            return;
        }
        // Positive + tampered negative: ecdsa-with-SHA512 (P-256).
        ParsedCert w7_ec_root{};
        if (!ParseOne(kWave7EcP256RootDer, static_cast<u32>(sizeof(kWave7EcP256RootDer)), &w7_ec_root))
        {
            SelfTestFail("wave7-ec-root-parse", 0xF5'58u);
            return;
        }
        if (!VerifyWithOptionalAnchor(kWave7EcP256Sha512LeafDer, static_cast<u32>(sizeof(kWave7EcP256Sha512LeafDer)),
                                      nullptr, nullptr, 0, "ec256-sha512.wave7.duetos.local", kNowInWindow,
                                      &w7_ec_root))
        {
            SelfTestFail("wave7-ecdsa-sha512-pos", 0xF5'59u);
            return;
        }
        {
            u8 tampered[sizeof(kWave7EcP256Sha512LeafDer)];
            for (u32 i = 0; i < sizeof(kWave7EcP256Sha512LeafDer); ++i)
                tampered[i] = kWave7EcP256Sha512LeafDer[i];
            tampered[sizeof(tampered) - 1] ^= 0xFFu;
            if (VerifyWithOptionalAnchor(tampered, static_cast<u32>(sizeof(tampered)), nullptr, nullptr, 0,
                                         "ec256-sha512.wave7.duetos.local", kNowInWindow, &w7_ec_root))
            {
                SelfTestFail("wave7-ecdsa-sha512-tamper-neg", 0xF5'5Au);
                return;
            }
        }
    }

    // --- WAVE 9: RFC 8410 id-Ed25519 (1.3.101.112) X.509 verification,
    // cross-family chaining (Ed25519 CA -> ECDSA leaf, ECDSA CA -> Ed25519 leaf),
    // and load-bearing RFC 8410 absent-parameter & RFC 5280 inner/outer OID checks.
    {
        ParsedCert w9_ed_root{};
        if (!ParseOne(kWave9Ed25519RootDer, static_cast<u32>(sizeof(kWave9Ed25519RootDer)), &w9_ed_root) ||
            !w9_ed_root.base.subject_ed25519_present || !IssuerSigns(w9_ed_root, w9_ed_root))
        {
            SelfTestFail("wave9-ed25519-root-parse", 0xF5'60u);
            return;
        }
        // Positive 1: Ed25519 leaf -> Ed25519 root (+ SAN wildcard).
        if (!VerifyWithOptionalAnchor(kWave9Ed25519LeafDer, static_cast<u32>(sizeof(kWave9Ed25519LeafDer)), nullptr,
                                      nullptr, 0, "ed25519.wave9.duetos.local", kNowInWindow, &w9_ed_root) ||
            !VerifyWithOptionalAnchor(kWave9Ed25519LeafDer, static_cast<u32>(sizeof(kWave9Ed25519LeafDer)), nullptr,
                                      nullptr, 0, "api.edwild.wave9.duetos.local", kNowInWindow, &w9_ed_root))
        {
            SelfTestFail("wave9-ed25519-leaf-pos", 0xF5'61u);
            return;
        }
        // Positive 2: Cross-family ECDSA P-256 leaf signed by Ed25519 root CA.
        if (!VerifyWithOptionalAnchor(kWave9EcLeafByEd25519Der, static_cast<u32>(sizeof(kWave9EcLeafByEd25519Der)),
                                      nullptr, nullptr, 0, "ec-by-ed.wave9.duetos.local", kNowInWindow, &w9_ed_root))
        {
            SelfTestFail("wave9-ed25519-ca-ec-leaf-pos", 0xF5'62u);
            return;
        }
        // Positive 3: Cross-family Ed25519 leaf signed by ECDSA P-256 root CA.
        ParsedCert w9_ec_root{};
        if (!ParseOne(kWave9EcRootDer, static_cast<u32>(sizeof(kWave9EcRootDer)), &w9_ec_root) ||
            !VerifyWithOptionalAnchor(kWave9Ed25519LeafByEcDer, static_cast<u32>(sizeof(kWave9Ed25519LeafByEcDer)),
                                      nullptr, nullptr, 0, "ed-by-ec.wave9.duetos.local", kNowInWindow, &w9_ec_root))
        {
            SelfTestFail("wave9-ec-ca-ed25519-leaf-pos", 0xF5'63u);
            return;
        }
        // Negative 1: tampered TBS on Ed25519 leaf.
        {
            u8 tampered[sizeof(kWave9Ed25519LeafDer)];
            for (u32 i = 0; i < sizeof(kWave9Ed25519LeafDer); ++i)
                tampered[i] = kWave9Ed25519LeafDer[i];
            tampered[24] ^= 0x01u;
            if (VerifyWithOptionalAnchor(tampered, static_cast<u32>(sizeof(tampered)), nullptr, nullptr, 0,
                                         "ed25519.wave9.duetos.local", kNowInWindow, &w9_ed_root))
            {
                SelfTestFail("wave9-ed25519-tamper-tbs-neg", 0xF5'64u);
                return;
            }
        }
        // Negative 2: tampered signature byte on Ed25519 leaf.
        {
            u8 tampered[sizeof(kWave9Ed25519LeafDer)];
            for (u32 i = 0; i < sizeof(kWave9Ed25519LeafDer); ++i)
                tampered[i] = kWave9Ed25519LeafDer[i];
            tampered[sizeof(tampered) - 1] ^= 0xFFu;
            if (VerifyWithOptionalAnchor(tampered, static_cast<u32>(sizeof(tampered)), nullptr, nullptr, 0,
                                         "ed25519.wave9.duetos.local", kNowInWindow, &w9_ed_root))
            {
                SelfTestFail("wave9-ed25519-tamper-sig-neg", 0xF5'65u);
                return;
            }
        }
        // Negative 3: RFC 8410 §3 explicit ASN.1 NULL parameter in signatureAlgorithm
        // (validly signed over the mutated TBS by the real Ed25519 root key).
        if (VerifyWithOptionalAnchor(kWave9Ed25519NullSigAlgDer, static_cast<u32>(sizeof(kWave9Ed25519NullSigAlgDer)),
                                     nullptr, nullptr, 0, "ed25519.wave9.duetos.local", kNowInWindow, &w9_ed_root))
        {
            SelfTestFail("wave9-ed25519-null-sigalg-neg", 0xF5'66u);
            return;
        }
        // Negative 4: RFC 8410 §4 explicit ASN.1 NULL parameter in SPKI AlgorithmIdentifier.
        if (VerifyWithOptionalAnchor(kWave9Ed25519NullSpkiParamDer,
                                     static_cast<u32>(sizeof(kWave9Ed25519NullSpkiParamDer)), nullptr, nullptr, 0,
                                     "ed25519.wave9.duetos.local", kNowInWindow, &w9_ed_root))
        {
            SelfTestFail("wave9-ed25519-null-spki-neg", 0xF5'67u);
            return;
        }
        // Negative 5: RFC 5280 §4.1.1.2 mismatched inner/outer signatureAlgorithm OID
        // (validly Ed25519-signed over the mismatched TBS by the real Ed25519 root key).
        if (VerifyWithOptionalAnchor(kWave9Ed25519MismatchOidDer, static_cast<u32>(sizeof(kWave9Ed25519MismatchOidDer)),
                                     nullptr, nullptr, 0, "ed25519.wave9.duetos.local", kNowInWindow, &w9_ed_root))
        {
            SelfTestFail("wave9-ed25519-oid-mismatch-neg", 0xF5'68u);
            return;
        }
    }

    // --- REAL ROOTS: every embedded production root must PARSE, and one
    // representative of each signature family (one RSA+SHA-256 root, one
    // ECDSA+SHA-384 root) must additionally pass its own self-signature
    // verify. This asserts the chain-verify code works on real-world DER,
    // not just the synthetic fixtures, while keeping the boot affordable
    // under TCG (a full self-verify of every anchor — esp. the P-384
    // ECDSA roots — costs tens of seconds each). A root that fails to
    // parse, or a chosen representative whose self-signature does not
    // verify, is SKIPPED at load (logged), so ok < total means we are
    // shipping a dud anchor — fail the self-test.
    u32 real_total = 0;
    bool reps_ok = false;
    const u32 real_ok = ValidateAndSelfVerifyRealRoots(&real_total, &reps_ok);
    if (real_total != kRealRootCount || real_ok != kRealRootCount || !reps_ok)
    {
        SelfTestFail("real-root-self-verify", 0xF5'20u | (real_ok & 0xFFu));
        return;
    }

    // Format the count into the PASS line (decimal, up to 4 digits).
    char nbuf[8] = {};
    {
        char tmp[8];
        u32 n = real_ok;
        u32 len = 0;
        do
        {
            tmp[len++] = static_cast<char>('0' + (n % 10));
            n /= 10;
        } while (n != 0 && len < 7);
        for (u32 k = 0; k < len; ++k)
            nbuf[k] = tmp[len - 1 - k];
    }

    arch::SerialWrite("[x509-verify-selftest] PASS (sig=sha256WithRSA + sha384WithRSA + "
                      "rsa-pss-sha256 + sha512WithRSA + rsa-pss-sha384/sha512 + "
                      "ecdsa-with-SHA256/SHA384/SHA512 [P-256/P-384] + id-Ed25519, chain<=4, "
                      "SAN>16+CN+wildcard, validity-window, basicConstraints+keyUsage "
                      "issuer gate, exact-DER + duplicate-extension + "
                      "unknown-critical rejection, canonical-OID + "
                      "minimal-length + TBS-tail-schema + v3-only, SAN-suppresses-CN; "
                      "RSA 7 pos / 20 neg, "
                      "ECDSA 3 pos / 5 neg, "
                      "Ed25519 4 pos / 5 neg + ");
    arch::SerialWrite(nbuf);
    arch::SerialWrite(" real roots [CCADB/NSS serverAuth, SHA-256 pinned] parsed; 1 RSA + 1 ECDSA self-verified)\n");
}

} // namespace duetos::net::x509
