#pragma once

#include "crypto/rsa.h"
#include "util/types.h"

/*
 * DuetOS — minimal X.509 v3 certificate parser.
 *
 * Surfaces only the fields the TLS Tier 1 stack needs to
 * authenticate a server certificate:
 *
 *   - The raw TBSCertificate bytes (to hash + RSA-verify
 *     against the issuer's public key).
 *   - The signature algorithm OID (so the verifier picks the
 *     right hash + PKCS1 variant).
 *   - The signature BIT STRING (RSA signature bytes).
 *   - The subject's RSA public key, ready to be handed to
 *     RsaPkcs1V15Verify on the leaf cert's own data.
 *
 * Not surfaced (yet):
 *   - Issuer / subject DN parsing (we don't do CN matching
 *     in v0; SNI happens at the TLS layer).
 *   - Validity dates beyond raw UTCTime / GeneralizedTime
 *     slices.
 *   - X.509 v3 extensions (BasicConstraints, KeyUsage,
 *     SAN). v0 punts on path-length / usage enforcement.
 *
 * Built on crypto/asn1.{h,cpp} for the DER walk and
 * crypto/rsa.{h,cpp} for the public-key marshalling.
 */

namespace duetos::crypto::x509
{

enum class Status : u8
{
    Ok = 0,
    BadCertStructure,      // outer SEQUENCE doesn't parse
    BadTbsStructure,       // TBSCertificate's children don't match
    BadSpkiStructure,      // SubjectPublicKeyInfo malformed
    UnsupportedAlgorithm,  // SPKI algorithm OID is not rsaEncryption
    BadRsaPublicKey,       // RSAPublicKey INTEGERS don't parse
    BadSignatureAlgorithm, // outer signatureAlgorithm malformed
    BadSignatureBitString, // signature BIT STRING malformed
};

const char* StatusName(Status s);

/// Algorithm OIDs we recognise. Stored as the OID body bytes
/// (the value following the universal OID tag + length).
inline constexpr u8 kOidRsaEncryption[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
inline constexpr u8 kOidSha256WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
inline constexpr u8 kOidSha384WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C};
inline constexpr u8 kOidSha512WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D};
inline constexpr u8 kOidRsaSsaPss[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A};
inline constexpr u8 kOidEcdsaSha256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
inline constexpr u8 kOidEcdsaSha384[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03};
inline constexpr u8 kOidEcdsaSha512[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04};
inline constexpr u8 kOidSha1WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05};
inline constexpr u8 kOidEd25519[] = {0x2B, 0x65, 0x70};               // 1.3.101.112 (RFC 8410)
inline constexpr u8 kOidSecp521r1[] = {0x2B, 0x81, 0x04, 0x00, 0x23}; // 1.3.132.0.35 (NIST P-521)
inline constexpr u8 kOidExtKeyUsage[] = {0x55, 0x1D, 0x25};           // 2.5.29.37
inline constexpr u8 kOidNameConstraints[] = {0x55, 0x1D, 0x1E};       // 2.5.29.30
inline constexpr u8 kOidKpServerAuth[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
inline constexpr u8 kOidKpClientAuth[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
inline constexpr u8 kOidKpOcspSigning[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09};
inline constexpr u8 kOidAnyExtendedKeyUsage[] = {0x55, 0x1D, 0x25, 0x00};
inline constexpr u8 kOidOcspBasic[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01};
inline constexpr u8 kOidSha1[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};

enum class SignatureAlgo : u8
{
    Unknown = 0,
    Sha256WithRsa,
    Sha384WithRsa,
    Sha512WithRsa,
    RsaSsaPss,
    EcdsaWithSha256,
    EcdsaWithSha384,
    EcdsaWithSha512,
    Sha1WithRsa,
    Ed25519,
};

/// Parsed view over an X.509 v3 certificate. All byte slices
/// borrow into the caller's input buffer; the certificate
/// bytes must outlive every Certificate produced from them.
struct Certificate
{
    // The bytes that get hashed for the outer signature:
    // exactly the TBSCertificate TLV (header + value), with
    // ASN.1 framing intact.
    const u8* tbs;
    u32 tbs_len;

    // The signatureAlgorithm OID classification.
    SignatureAlgo sig_algo;

    // Raw DER AlgorithmIdentifier TLV slices for inner TBSCertificate.signature
    // and outer Certificate.signatureAlgorithm. Parse() enforces RFC 5280
    // §4.1.1.2 / §4.1.2.3 byte-for-byte equality between the two.
    const u8* tbs_sig_algo;
    u32 tbs_sig_algo_len;
    const u8* outer_sig_algo;
    u32 outer_sig_algo_len;

    // RSA signature bytes (the BIT STRING value, minus the
    // leading "unused-bits" byte that ASN.1 BIT STRING
    // requires).
    const u8* signature;
    u32 signature_len;

    // Subject's RSA public key, populated when the SPKI
    // algorithm OID is rsaEncryption.
    RsaPublicKey subject_rsa;
    bool subject_rsa_present;

    // Subject's Ed25519 public key (RFC 8410 §4), populated when the
    // SPKI algorithm OID is id-Ed25519 (1.3.101.112) with absent
    // parameters and an exact 32-byte BIT STRING (unused_bits == 0).
    u8 subject_ed25519[32];
    bool subject_ed25519_present;

    // Slices into TBSCertificate for callers that want them
    // (validity check, subject DN match). Empty (nullptr,0)
    // if not present.
    const u8* validity_not_before; // UTCTime / GeneralizedTime value bytes
    u32 validity_not_before_len;
    const u8* validity_not_after;
    u32 validity_not_after_len;

    // Subject Common Name (CN) — slice into the TBS bytes.
    // The most common identity carried in a leaf cert; TLS
    // hostname matching uses this when there's no SAN
    // (Subject Alternative Name) extension. Empty when the
    // subject DN has no CN attribute.
    const u8* subject_cn;
    u32 subject_cn_len;

    // Raw TBSCertificate.serialNumber value bytes (INTEGER content, without
    // TLV header) and raw SubjectPublicKeyInfo.subjectPublicKey BIT STRING
    // payload (excluding the leading unused-bits octet, used for RFC 6960
    // OCSP issuerKeyHash).
    const u8* serial;
    u32 serial_len;
    const u8* spki_key_bits;
    u32 spki_key_bits_len;
};

/// Parse an X.509 v3 cert from a DER buffer.
Status Parse(const u8* der, u32 der_len, Certificate* out);

/// Compare a subject CN slice (from `Certificate.subject_cn`)
/// against a hostname string. Case-insensitive ASCII match.
/// Returns true on exact equality. v0: no wildcard support
/// (a leaf cert's "*.example.com" CN against host
/// "foo.example.com" returns false). Wildcard support is the
/// obvious follow-on once a real-world server requires it.
bool CnMatchesHostname(const u8* cn, u32 cn_len, const char* hostname);

/// Boot self-test. Builds a minimal hand-crafted certificate
/// in a stack buffer (just enough to exercise the parser:
/// TBS with a fake serial / signature OID / dummy issuer /
/// validity / subject / RSA SPKI; outer signature OID + BIT
/// STRING) and walks it back.
void X509SelfTest();

} // namespace duetos::crypto::x509
