#pragma once

#include "util/types.h"

/*
 * DuetOS — X.509 certificate-chain verification for the TLS / HTTPS path.
 *
 * Sits ABOVE the structural parser in `crypto/x509.{h,cpp}` and the
 * primitive RSA verify in `crypto/rsa.{h,cpp}`. Where `crypto::x509`
 * answers "what does this DER say?", this layer answers the
 * security-critical question the TLS client actually needs:
 *
 *   "Is the certificate this server presented trustworthy for the
 *    hostname I dialed, right now?"
 *
 * That is the conjunction of six independent checks, ALL of which
 * must hold for Verify() to return true:
 *
 *   1. Signature(s): every certificate in the path is signed by the
 *      public key of the next cert up — RSA-PKCS#1 v1.5 (SHA-256,
 *      SHA-384, or SHA-512), RSASSA-PSS (SHA-256 / SHA-384 / SHA-512
 *      with matching MGF1 and saltLen == hLen), ECDSA + SHA-256 /
 *      SHA-384 / SHA-512 over NIST P-256 / P-384, OR Ed25519 (RFC 8410
 *      id-Ed25519 with absent AlgorithmIdentifier parameters) —
 *      terminating at a key we trust a priori, with strict inner TBS ==
 *      outer signatureAlgorithm byte-for-byte equality.
 *   2. Chain-to-anchor: the path terminates at a certificate whose
 *      public key is in our embedded trust store (a small set of
 *      self-signed roots). Depth is bounded at 4 (leaf + up to 3
 *      intermediates + root), cycle-free and honoring pathLenConstraint.
 *   3. Hostname: the leaf's subjectAltName dNSName list (with a
 *      leftmost "*." wildcard) matches the dialed hostname, falling
 *      back to the subject CN only when the SAN extension is ABSENT
 *      (RFC 6125 §6.4.4). A SAN that is present but names no DNS host
 *      — say it carries only an rfc822Name — still suppresses the CN:
 *      it means "this certificate names no DNS host", which is a
 *      refusal, not a reason to look elsewhere. ASCII
 *      case-insensitive.
 *   4. Validity window: `now_unix` lies within [notBefore, notAfter]
 *      for every certificate in the path.
 *   5. Issuer constraints (RFC 5280 §6.1.4(n), §6.1.3(a)(4)): every
 *      certificate used to SIGN another certificate — the supplied
 *      intermediate and the trust anchor — carries basicConstraints
 *      cA = TRUE, does not carry a keyUsage that omits keyCertSign,
 *      and satisfies its own pathLenConstraint. basicConstraints
 *      ABSENT means "not a CA": without this an ordinary end-entity
 *      certificate (which any public CA will issue to anyone who
 *      controls one domain) could be presented as an intermediate and
 *      used to mint a trusted chain for ANY hostname — the classic
 *      Basic Constraints bypass.
 *   6. Extension-block sanity (RFC 5280 §4.1.2.9, §4.2, §6.1.4(k)).
 *      The governing idea: a certificate must have exactly ONE valid
 *      encoding, so that no two parsers can read it differently. A
 *      certificate that breaks any of the following is rejected
 *      OUTRIGHT — it never reaches the checks above:
 *        - Canonical DER throughout the extension subtree: minimal
 *          length encodings (short form below 128), canonical OID
 *          arcs, no high-tag-number form, and every extnValue holding
 *          exactly one encoded value with nothing trailing and
 *          nothing truncated.
 *        - A DEFAULT value must be OMITTED, never written out: an
 *          explicit `cA FALSE`, `critical FALSE`, or version v1 is
 *          refused (X.690 §11.5).
 *        - No extnID appears twice — ANY extnID, not just the ones
 *          decoded here.
 *        - Exactly one [3] extensions block, only as the final field
 *          of the TBSCertificate, only in a v3 certificate, and never
 *          empty (Extensions is SIZE (1..MAX)).
 *        - No CRITICAL extension outside {basicConstraints, keyUsage,
 *          subjectAltName}.
 *      Each of these is otherwise a way to make one certificate read
 *      as two different things: a duplicate basicConstraints whose
 *      first copy is malformed, a truncated inner SEQUENCE that
 *      leaves a half-decoded cA = TRUE standing, a second [3] block
 *      that a last-wins parser would prefer, or a critical constraint
 *      we would otherwise ignore.
 *      Extension state is tracked as three separate facts — SEEN,
 *      syntactically VALID, and the decoded VALUE — precisely so
 *      "seen but unparseable" can never be mistaken for "absent"
 *      (which would let a later duplicate win) or for "cA = TRUE".
 *
 * SECURITY POSTURE: a verifier that returns true when it should
 * return false is strictly worse than no verifier at all, because it
 * launders an attacker's certificate as trusted. Every parse step
 * over attacker-controlled DER is bounds-checked, every ambiguous or
 * unsupported shape fails CLOSED (returns false / "not trusted"), and
 * no path returns true without all four checks passing.
 *
 * Supported signature primitives: RSA-PKCS#1 v1.5 + SHA-256/384/512,
 * RSASSA-PSS + SHA-256/384/512 (MGF1 matching hash, saltLen == hLen),
 * ECDSA over NIST P-256, P-384, and P-521 with SHA-256/384/512, and Ed25519
 * (RFC 8032 / RFC 8410 id-Ed25519). The EC math lives in net/ec.{h,cpp};
 * Ed25519 in crypto/ed25519.{h,cpp}; SHA-384/512 in crypto/sha384.{h,cpp}
 * and crypto/sha512.{h,cpp}.
 *
 * Supported X.509 v3 extensions (enforced whether critical or non-critical):
 *   - basicConstraints (2.5.29.19), keyUsage (2.5.29.15),
 *   - subjectAltName (2.5.29.17): dNSName [2], rfc822Name [1], URI [6],
 *     iPAddress [7], registeredID [8], and directoryName [4],
 *   - extendedKeyUsage (2.5.29.37): serverAuth / clientAuth / OCSPSigning /
 *     anyExtendedKeyUsage enforced fail-closed across leaf and CA chain,
 *   - nameConstraints (2.5.29.30): permittedSubtrees & excludedSubtrees
 *     enforced across CA -> leaf chains for dNSName, iPAddress (CIDR), and
 *     directoryName (RDN prefix).
 *   - Revocation validation: RFC 5280 DER CRL (`VerifyCrlForCert[Ex]`) and
 *     RFC 6960 DER OCSP BasicResponse (`VerifyOcspResponse[Ex]` /
 *     `VerifyStapledOcspChain[Ex]`), plus the policy inputs the TLS layer
 *     needs: AIA id-ad-ocsp + CRLDistributionPoints URLs and the RFC 7633
 *     TLS Feature (must-staple) via `GetCertRevocationInfo`, OCSP request
 *     encoding (`BuildOcspRequest`) and a CertID cache key
 *     (`OcspCertIdKey`). The TLS Feature extension is recognised even when
 *     marked critical. Fetching / caching / the soft-fail policy live in
 *     kernel/net/tls_revocation.{h,cpp}.
 *   - Trust store: the Mozilla NSS / CCADB server-auth root set
 *     (CKA_TRUST_SERVER_AUTH = CKT_NSS_TRUSTED_DELEGATOR), generated from
 *     certdata.txt by tools/build/gen-root-store.py into
 *     x509_root_store_generated.h with per-root SHA-256 pins and NSS
 *     server distrust-after dates (applied to the leaf's notBefore).
 *     Synthetic self-test roots are never admitted to this store; they
 *     are passed only as explicit anchors inside X509VerifySelfTest().
 *
 * GAP (deliberately unimplemented — fail closed on each):
 *   - Other signature schemes: Ed448, brainpool, legacy sha1WithRSA /
 *     ecdsa-with-SHA1, RSA-PSS with mismatched hash/MGF1 or non-hLen
 *     saltLength. A cert signed any other way fails verification.
 *   - policyConstraints / inhibitAnyPolicy / policyMappings: rejected fail-
 *     closed whenever marked critical (RFC 5280 §6.1.4(k)).
 *   - Structured subjectAltName GeneralNames otherName [0], x400Address [3],
 *     and ediPartyName [5] fail closed rather than being skipped unvalidated.
 *   - At most 32 extensions per certificate (the bound on the
 *     duplicate-detection table); a 33rd is refused rather than parsed
 *     with an incomplete duplicate check.
 *   - No network I/O in this module (callers supply DER CRLs / OCSP
 *     responses). CRLs sharded by distribution point are supported;
 *     CRLs partitioned by reason, indirect CRLs, nameRelativeToCRLIssuer
 *     and delta CRLs are not, and never prove a certificate good.
 *   - NSS trust beyond server-auth delegators (email / code-signing bits are
 *     recorded but not consulted) and NSS name-constraint overlays.
 *     RSA-4096 moduli are supported: ModExp reduces the 8192-bit
 *     squared-modulus product in a file-local double-width accumulator
 *     (crypto/bigint.cpp).
 *   - Cross-signed / multi-path chains beyond depth 4 (leaf + up to 3
 *     intermediates + root).
 */

namespace duetos::net::x509
{

/// Maximum certificate DER we will look at. A real-world RSA-4096
/// leaf with a fat SAN list is well under this; anything larger is
/// rejected as malformed rather than chewing unbounded CPU.
inline constexpr u32 kMaxCertDer = 16 * 1024;

/// Maximum chain certs the caller may supply (intermediates). The
/// builder searches up to depth 4 (leaf + up to 3 intermediates + root)
/// across the supplied intermediates regardless of presentation order.
inline constexpr u32 kMaxChainCerts = 8;

/// Maximum total chain depth from leaf to trust anchor (leaf + up to 3
/// intermediate CAs + root anchor).
inline constexpr u32 kMaxChainDepth = 4;

/// Per-handshake asymmetric signature-verification work budget. Comfortably
/// covers a legitimate 4-deep chain (including RSA-4096 with fallback root
/// tries) while stopping forged 8-cert DFS bombs and dense multi-byte RSA
/// exponent CPU-exhaustion chains fail-closed. Applied per call across
/// Verify*, FindLeafIssuer, VerifyCrlForCertEx, and VerifyOcspResponseEx.
inline constexpr u32 kMaxHandshakeSigVerifies = 12;
/// Cumulative RSA modular-exponentiation work cap (exponent_bits * mod_limbs)
/// per verify call: e=65537 on RSA-4096 costs 17*128 = 2176 units (a 4-deep
/// RSA-4096 chain has 3 signatures = 6528 units; 4 verifies = 8704); a dense
/// 256-bit RSA-4096 exponent costs 32768.
inline constexpr u32 kMaxHandshakeRsaWork = 65536;

/// Diagnostic: number of asymmetric signature checks executed by the most
/// recent Verify* / FindLeafIssuer / VerifyCrlForCertEx /
/// VerifyOcspResponseEx call.
u32 LastVerifySigChecks();

/// True when `der` is a certificate whose RSA modulus is shorter than 2048
/// bits. Every Verify* call refuses such a leaf, intermediate, responder or
/// anchor; this lets a caller say why.
bool CertificateRsaKeyTooShort(const u8* der, u32 der_len);

#if defined(DUETOS_HOST_TEST)
/// Host-test hook: when non-zero, overrides the `server_distrust_after` cutoff
/// on embedded trust-store anchors that carry a distrust-after date so host
/// tests can deterministically exercise the `leaf.not_before > cutoff` skip
/// in both `TrustAnchorVerifies` and `FindLeafIssuer`. Pass 0 to restore real
/// store cutoffs.
void SetHostTestDistrustAfterOverride(u64 cutoff_unix);

/// Host-test hook: while enabled, a successful issuer-signs-certificate check
/// is remembered (by full byte content) so the repeated identical leaf check
/// in the revocation mutation sweeps is not re-run; the signature budget is
/// still charged. Enabling or disabling clears the memo, so the first check
/// after enabling is always a real verify. Compiled out of the kernel build.
void SetHostTestLeafSignatureMemo(bool enable);

/// Host-test hook: the ECDSA signature check that certificates, CRLs and OCSP
/// answers go through. `point` is an uncompressed P-256 or P-384 point (its
/// length picks the curve and SHA-256 or SHA-384); `sig` is the DER content of
/// the signature BIT STRING.
bool HostTestVerifyEcdsaSignature(const u8* point, u32 point_len, const u8* tbs, u32 tbs_len, const u8* sig,
                                  u32 sig_len);
#endif

/// Verify a presented certificate against the embedded trust store.
///
///   leaf_der / leaf_len   The server's leaf certificate, DER.
///   chain_ders / chain_lens / chain_count
///                         Intermediate certificates the server sent
///                         (DER each). May be empty when the leaf is
///                         issued directly by a trusted root. Order
///                         is not assumed — the builder searches.
///   hostname              NUL-terminated dialed hostname (the SNI /
///                         URL host). Must be non-empty.
///   now_unix              Current wall-clock time, Unix epoch
///                         seconds, used for the validity window.
///
/// Returns true IFF the leaf chains (depth <= 2) to a trusted root
/// with every signature valid, the hostname matches the leaf's
/// SAN/CN, and every cert in the path is within its validity window
/// at `now_unix`. Returns false on ANY parse error, unsupported
/// algorithm, missing link, hostname mismatch, or time-window
/// violation. Never throws; safe on fully attacker-controlled input.
bool Verify(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens, u32 chain_count,
            const char* hostname, u64 now_unix);

/// Requested ExtendedKeyUsage purpose for certificate chain validation
/// (RFC 5280 §4.2.1.12).
enum class KeyPurpose : u8
{
    Any = 0,         // do not restrict EKU purpose (still validates DER syntax)
    ServerAuth = 1,  // id-kp-serverAuth (1.3.6.1.5.5.7.3.1) or anyExtendedKeyUsage
    ClientAuth = 2,  // id-kp-clientAuth (1.3.6.1.5.5.7.3.2) or anyExtendedKeyUsage
    OcspSigning = 3, // id-kp-OCSPSigning (1.3.6.1.5.5.7.3.9) or anyExtendedKeyUsage
};

/// Result of an RFC 5280 CRL or RFC 6960 OCSP revocation check.
enum class RevocationStatus : u8
{
    Good = 0,    // verified signed response / CRL proves cert is not revoked
    Revoked = 1, // verified signed response / CRL proves cert is revoked
    Unknown = 2, // verified signed OCSP response reports status unknown
    Invalid = 3, // parse error, bad signature, wrong issuer, or stale window
};

/// Verify a presented certificate chain against the embedded trust store with
/// an explicit ExtendedKeyUsage purpose. For KeyPurpose::ClientAuth, `hostname`
/// may be nullptr to skip DNS hostname matching while still enforcing chain
/// signatures, validity, basicConstraints, keyUsage, EKU, and NameConstraints.
bool VerifyWithPurpose(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                       u32 chain_count, const char* hostname, u64 now_unix, KeyPurpose purpose);

/// Verify a presented certificate chain against a single caller-supplied
/// trust anchor DER instead of the embedded root store. Fails closed if
/// `anchor_der` is null, empty, unparseable, expired, or fails RFC 5280
/// CA issuer constraints. Defaults to KeyPurpose::ServerAuth.
bool VerifyWithAnchor(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                      u32 chain_count, const char* hostname, u64 now_unix, const u8* anchor_der, u32 anchor_len);

/// Same as VerifyWithAnchor, with an explicit ExtendedKeyUsage purpose.
bool VerifyWithAnchorAndPurpose(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                                u32 chain_count, const char* hostname, u64 now_unix, const u8* anchor_der,
                                u32 anchor_len, KeyPurpose purpose);

/// Verify an RFC 5280 DER X.509 CertificateList (CRL) issued by `issuer_der`
/// at `now_unix` and check whether `cert_der` appears in revokedCertificates.
/// Verifies issuer DN match, CRL signature (RSA / RSA-PSS / ECDSA P-256/384/521
/// / Ed25519), inner/outer signatureAlgorithm equality, and freshness window.
RevocationStatus VerifyCrlForCert(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                  const u8* crl_der, u32 crl_len, u64 now_unix);

/// Verify an RFC 6960 DER OCSPResponse (id-pkix-ocsp-basic) for `cert_der`
/// issued by `issuer_der` at `now_unix`. Checks CertID (SHA-1 or SHA-256
/// issuerNameHash + issuerKeyHash + serialNumber), verifies the responder
/// signature against `issuer_der` directly OR an authorized delegated responder
/// certificate embedded in BasicOCSPResponse.certs (signed by `issuer_der`,
/// valid at `now_unix`, carrying id-kp-OCSPSigning), and checks freshness.
RevocationStatus VerifyOcspResponse(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                    const u8* ocsp_der, u32 ocsp_len, u64 now_unix);

/// Verify a TLS 1.3 stapled OCSP response against the leaf certificate's issuer
/// (resolved from `chain_ders`, `explicit_anchor_der`, or the embedded trust
/// store). Returns true ONLY when the issuer is found and VerifyOcspResponse
/// returns RevocationStatus::Good; fails closed on Revoked, Unknown, or Invalid.
bool VerifyStapledOcspChain(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                            u32 chain_count, const u8* ocsp_der, u32 ocsp_len, u64 now_unix,
                            const u8* explicit_anchor_der = nullptr, u32 explicit_anchor_len = 0);

// ---------------------------------------------------------------------------
// Revocation policy surface (RFC 6960 OCSP / RFC 5280 CRL / RFC 7633).
//
// Everything below is a pure function of its byte inputs and `now_unix`: no
// global state, no allocation, no I/O. Thread-safe and re-entrant. All DER
// is treated as hostile and every parse step fails closed.
// ---------------------------------------------------------------------------

/// Longest revocation URL surfaced from a certificate (NUL excluded).
inline constexpr u32 kMaxRevocationUrl = 255;

/// Revocation-relevant facts read from one certificate.
struct CertRevocationInfo
{
    bool must_staple;                     // RFC 7633 TLS Feature carries status_request(5)
    bool has_ocsp_url;                    // AIA id-ad-ocsp "http://" URI present
    char ocsp_url[kMaxRevocationUrl + 1]; // NUL-terminated when has_ocsp_url
    bool has_crl_url;                     // CRLDP fullName "http://" URI present (no reasons/cRLIssuer)
    char crl_url[kMaxRevocationUrl + 1];  // NUL-terminated when has_crl_url
};

/// Parse `cert_der` (same strict rules as Verify) and report its revocation
/// pointers. Only plain "http://" URLs are surfaced (an https:// OCSP URL
/// would need TLS to fetch: recursion). Returns false - with `*out` zeroed -
/// when the certificate does not parse.
bool GetCertRevocationInfo(const u8* cert_der, u32 cert_len, CertRevocationInfo* out);

/// Locate the certificate that issued `leaf_der`: checks `explicit_anchor_der`
/// (if given) or the embedded trust store first (matching `Verify*` so forged
/// chain certs cannot exhaust the budget for an anchor-issued leaf, and
/// honouring `server_distrust_after` against `leaf.not_before` just like
/// `TrustAnchorVerifies`), then the supplied chain in order. Selects the first
/// candidate whose subject equals the leaf's issuer, is a usable CA valid at
/// `now_unix` meeting the chain walk's EKU (`purpose`) and CA name-constraint
/// filters, and whose key verifies the leaf's signature within the per-call
/// verification budget. Returns false when no such issuer exists. `*out_der`
/// aliases the chain / anchor / trust-store bytes (caller keeps those alive).
bool FindLeafIssuer(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                    u32 chain_count, u64 now_unix, const u8** out_der, u32* out_len,
                    const u8* explicit_anchor_der = nullptr, u32 explicit_anchor_len = 0,
                    KeyPurpose purpose = KeyPurpose::ServerAuth);

/// Tunables for VerifyOcspResponseEx.
struct OcspVerifyOptions
{
    /// Tolerated clock disagreement, applied to producedAt / thisUpdate (may
    /// be up to this far in the future) and nextUpdate (may be up to this
    /// far in the past). 0 = exact.
    u32 clock_skew_sec;
    /// When the SingleResponse has NO nextUpdate, the response is only fresh
    /// while now <= thisUpdate + this many seconds. 0 = no bound (legacy
    /// VerifyOcspResponse behaviour).
    u32 max_age_without_next_update_sec;
    /// Request nonce we sent (RFC 8954), or nullptr / 0 when none was sent.
    /// When set and the response carries id-pkix-ocsp-nonce, the values must
    /// match (raw or OCTET-STRING-wrapped); a mismatch is Invalid.
    const u8* nonce;
    u32 nonce_len;
    /// When true and a nonce was sent, a response WITHOUT a nonce is Invalid.
    /// Large CAs serve pre-signed responses without nonces, so the TLS policy
    /// leaves this false and relies on the freshness window instead.
    bool require_nonce;
};

/// Detail of one VerifyOcspResponseEx call. Times are Unix seconds.
struct OcspVerifyResult
{
    RevocationStatus status;
    u64 produced_at;
    u64 this_update;
    u64 next_update; // 0 when absent
    bool has_next_update;
    u64 revocation_time; // only for Revoked
    bool nonce_present;  // response carried id-pkix-ocsp-nonce
    const char* reason;  // static string describing an Invalid verdict (nullptr otherwise)
};

/// As VerifyOcspResponse, with explicit freshness / nonce policy and a
/// detailed result. `out` may be nullptr. VerifyOcspResponse(...) is exactly
/// VerifyOcspResponseEx(..., {0, 0, nullptr, 0, false}, nullptr).
RevocationStatus VerifyOcspResponseEx(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                      const u8* ocsp_der, u32 ocsp_len, u64 now_unix, const OcspVerifyOptions& opts,
                                      OcspVerifyResult* out);

/// As VerifyCrlForCert, with a clock skew on thisUpdate / nextUpdate and the
/// CRL's nextUpdate (0 when absent) reported through `out_next_update`
/// (may be nullptr). Only Good / Revoked / Invalid are returned. `out_reason`
/// (may be nullptr) receives a static string saying why the answer is Invalid,
/// else nullptr.
///
/// A CRL that covers only part of the issuer's certificates (critical or not,
/// issuingDistributionPoint) proves Good only when it names a distribution
/// point of the certificate and its scope fits (RFC 5280 sec. 6.3.3); otherwise,
/// and for a delta CRL, the answer is Invalid. A listed certificate is Revoked
/// whatever the scope.
RevocationStatus VerifyCrlForCertEx(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len,
                                    const u8* crl_der, u32 crl_len, u64 now_unix, u32 clock_skew_sec,
                                    u64* out_next_update, const char** out_reason = nullptr);

/// Bytes in an OCSP cache key.
inline constexpr u32 kOcspCertIdKeyBytes = 32;

/// Cache key for (cert, issuer): SHA-256 over SHA-256(issuer Name) ||
/// SHA-256(issuer subjectPublicKey) || serialNumber (leading 0x00 stripped)
/// - i.e. a digest of the RFC 6960 CertID fields, independent of which hash
/// a responder chose. Does NOT verify that `issuer` signed `cert`.
bool OcspCertIdKey(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len, u8 out[kOcspCertIdKeyBytes]);

/// Build a DER RFC 6960 OCSPRequest for `cert` under `issuer`: one Request
/// with a SHA-1 CertID (the RFC 5019 profile every responder supports),
/// unsigned, and - when nonce_len is 1..32 - a requestExtensions nonce
/// (RFC 8954 encoding: OCTET STRING wrapped in the extnValue). Returns the
/// encoded length, or 0 on a parse failure / bad nonce / `cap` too small.
u32 BuildOcspRequest(const u8* cert_der, u32 cert_len, const u8* issuer_der, u32 issuer_len, const u8* nonce,
                     u32 nonce_len, u8* out, u32 cap);

/// Status-returning variant of VerifyStapledOcspChain: resolves the issuer the
/// same way (FindLeafIssuer) and returns VerifyOcspResponseEx's verdict, or
/// Invalid when no issuer is found. `out` may be nullptr.
RevocationStatus VerifyStapledOcspChainEx(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders,
                                          const u32* chain_lens, u32 chain_count, const u8* ocsp_der, u32 ocsp_len,
                                          u64 now_unix, const OcspVerifyOptions& opts, OcspVerifyResult* out,
                                          const u8* explicit_anchor_der = nullptr, u32 explicit_anchor_len = 0);

/// Function-pointer shape a TLS socket layer can install as its
/// certificate-verification callback. `Verify` already matches this
/// shape; the typedef pins the contract so a thin adapter in the
/// socket layer can take `CertVerifyFn` without depending on this
/// header's full surface.
using CertVerifyFn = bool (*)(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                              u32 chain_count, const char* hostname, u64 now_unix);

/// Boot self-test. First runs the SHA-384 and EC/ECDSA primitive KATs
/// (crypto::Sha384SelfTest, ec::EcSelfTest), then embeds real
/// OpenSSL-generated DER fixtures — an RSA self-signed root + leaf +
/// intermediate + depth-2 leaf, AND a P-256 ECDSA self-signed root + leaf
/// for "ec.test.duetos.local" — and asserts:
///   - the valid RSA leaf->root and leaf->intermediate->root paths TRUE,
///   - the valid ECDSA leaf->root path (+ SAN wildcard) TRUE,
///   - a tampered signature byte (RSA and ECDSA) verifies FALSE,
///   - a wrong hostname verifies FALSE,
///   - an out-of-window `now_unix` verifies FALSE,
///   - a leaf with no trusted issuer verifies FALSE,
///   - the extension-policy vectors in net/x509_ext_vectors.h reach the
///     verdict they declare: a duplicate extension (including when the
///     FIRST copy is the malformed one), an extnValue with trailing
///     bytes, a truncated inner SEQUENCE, a BER-encoded BOOLEAN, a
///     non-minimal pathLenConstraint and an unrecognised CRITICAL
///     extension each reject the certificate AND leave it unusable as
///     an issuer, while an unknown NON-critical extension is ignored
///     and an ordinary cA:TRUE + keyCertSign block stays usable,
///   - every embedded REAL root (6 RSA incl the RSA-4096 ISRG Root X1,
///     plus 2 P-384 ECDSA) parses, and one representative of each
///     signature family additionally self-verifies (RSA+SHA-256 on the
///     first RSA root, ECDSA+SHA-384 on the first ECDSA root), proving
///     the chain-verify code works on real-world DER, not just the
///     synthetic fixtures. The RSA-4096 root is parse-only at boot (its
///     expensive 4096-bit self-verify is gated instead by the bigint
///     RSA-4096 known-answer vector, crypto/bigint.cpp).
/// Real leaves are deliberately NOT embedded: they expire, so a
/// hardcoded live leaf is not a durable self-test — only the roots'
/// long-lived self-signatures are asserted.
/// Emits `[x509-verify-selftest] PASS (...)`; on any failure fires
/// KBP_PROBE_V(kBootSelftestFail, ...) and emits a FAIL line.
void X509VerifySelfTest();

} // namespace duetos::net::x509
