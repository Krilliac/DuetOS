# TLS Client

> **Audience:** Net stack hackers, crypto reviewers
>
> **Execution context:** Kernel — runs in the calling process's context
> on top of a TCP socket; never on the IRQ RX path
>
> **Maturity:** active — TLS 1.3 (RFC 8446, `TLS_AES_128_GCM_SHA256` + X25519)
> and TLS 1.2 ECDHE-ECDSA (`0xC02B`) / ECDHE-RSA (`0xC02F`) over X25519 + RSA
> (`0x009C`) fallback land end-to-end, with uncompressed & compressed P-256 /
> P-384 / P-521 EC point support; the browser and DoH negotiate TLS 1.3 via
> `TlsSocketConnect`, while `wget https://` uses the TLS 1.2 path only

## Overview

`kernel/net/tls13.{h,cpp}` + `kernel/net/tls.{h,cpp}` + `kernel/net/tls_socket.{h,cpp}`
implement the in-kernel TLS 1.3 (RFC 8446) client with transparent TLS 1.2
ECDHE/RSA fallback. A single `ClientHello` offers `TLS_AES_128_GCM_SHA256` (`0x1301`) +
`supported_versions {1.3, 1.2}` + X25519 `key_share` + SNI + TLS 1.2
`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`),
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`), and
`TLS_RSA_WITH_AES_128_GCM_SHA256` (`0x009C`) fallback; `TlsSocketHandshake`
selects TLS 1.3 when the server negotiates `0x0304` (or falls back to TLS 1.2
ECDHE-ECDSA / ECDHE-RSA / RSA with X25519 `ServerKeyExchange` parsed in
`tls_rust`), verifies `CertificateVerify` / `ServerKeyExchange`, enforces RFC
8446 §4.1.3 downgrade sentinels, validates the certificate chain against the
embedded root store, and exposes encrypted stream I/O to HTTP callers.

This page was originally a roadmap for work that has since landed; it now
documents the shipped client and its known limits.

## When to Use / When to Read

- You are adding an HTTPS-capable caller and need the handshake / socket
  entry points.
- You are extending cert verification (new signature algorithm, new root,
  deeper chains) and need the current GAP list.
- You hit a TLS handshake failure and need to know which limits fail
  closed.

## Layered Composition

```
[ HTTP client (kernel/net/http.cpp) ]
        |
[ TLS socket (kernel/net/tls_socket.{h,cpp}) ]   TlsSocketConnect / Handshake / Send / Recv
        |
[ TLS 1.2 state machine (kernel/net/tls.cpp) ]   Connection / ConnectionStart
        |
[ X.509 chain verifier (kernel/net/x509_verify.cpp) ]
[ EC verify (kernel/net/ec.cpp), RSA / BigInt / ASN.1 (kernel/crypto/) ]
        |
[ TCP socket (SYS_SOCKET_OP) ]
```

## Key APIs and Types

- `net::tls::Connection` + `net::tls::ConnectionStart` (`tls.h`) —
  the TLS 1.2 handshake state machine. `State` walks ClientHello →
  server flight → ClientKeyExchange + ChangeCipherSpec + Finished →
  server CCS + Finished → Established. SNI is emitted from the hostname
  passed to `ConnectionStart`.
- `net::tls::TlsSocketConnect` / `TlsSocketHandshake` / `TlsSocketSend` /
  `TlsSocketRecv`
  (`tls_socket.{h,cpp}`) — the socket-backed wrapper most callers use.
  `TlsSocketSetVerifier` installs the chain verifier (see Known Limits).
- `net::x509::Verify` (`x509_verify.h`) — the public chain-verify entry:
  RFC 5280 chain building with issuer/subject DN equality
  short-circuiting before a signature verify. `TrustAnchorVerifies` and
  `IssuerSigns` are its internal helpers.
- `IsUsableIssuer(cert, certs_below)` — the RFC 5280 §6.1.4(n) /
  §6.1.3(a)(4) issuer gate. Every certificate used to SIGN another
  (the supplied intermediate; the trust anchor) must carry
  basicConstraints **cA = TRUE**, must not carry a keyUsage that omits
  **keyCertSign**, and must satisfy its own pathLenConstraint.
  basicConstraints **absent** means "not a CA" — fail closed. Without
  this gate an ordinary end-entity certificate (issued to anyone who
  controls one domain) can be presented as an intermediate and used to
  mint a trusted chain for any hostname: the Basic Constraints bypass.
- `DecodeExtensionSeq()` / `ParseExtensionsFromTbs()` — the
  extension-block policy the gate rests on. Its governing idea: a
  certificate must have exactly **one** valid encoding, so no two parsers
  can read it differently.
  - Extension state is three separate facts (**seen**, syntactically
    **valid**, decoded **value**), and the extnID is marked seen *before*
    its value is parsed, so a malformed first copy still blocks a
    well-formed duplicate. Duplicate detection is generic — every
    extnID, bounded at 32.
  - Canonical DER throughout the subtree: minimal lengths, canonical OID
    arcs, no high-tag-number form, every `extnValue` holding exactly one
    inner element with nothing trailing or truncated. A DEFAULT value
    must be omitted, never written out (`cA FALSE`, `critical FALSE`,
    version v1 are all refused).
  - The TBS tail must be exactly `issuerUniqueID [1]?,
    subjectUniqueID [2]?, extensions [3]?` — in order, each at most once,
    `[1]`/`[2]` needing v2/v3 and `[3]` needing v3, non-empty, and
    closing out the TBS. A primitive `0x83` is refused rather than
    skipped: skipping it made the certificate parse as having no
    extensions, which re-enabled the CN fallback. `[1]`/`[2]` are
    IMPLICIT BIT STRINGs, so their **content** is validated too
    (unused-bit count ≤ 7, zero when there are no data octets, and the
    unused trailing bits actually zero) — the tag alone is not the field.
  - Each subjectAltName `GeneralName` is validated against its own
    content rules, not merely recognised by tag: `rfc822Name` / `dNSName`
    / `uniformResourceIdentifier` must be non-empty 7-bit IA5,
    `iPAddress` exactly 4 or 16 octets, `registeredID` a non-empty
    canonical OID.
  - `keyUsage` is a **NAMED** BIT STRING, so X.690 §11.2.2 additionally
    forbids encoding its trailing zero bits: keyCertSign is spelled
    `03 02 02 04` and only that way, never `03 02 00 04` or
    `03 03 00 04 00`. Several spellings of the value that decides whether
    a certificate may sign other certificates would be several chances
    for two parsers to disagree. `issuerUniqueID` / `subjectUniqueID` are
    plain BIT STRINGs and keep the looser rule.
  - An unrecognised **critical** extension (RFC 5280 §6.1.4(k)) rejects
    the certificate.
  A certificate that breaks any of these fails in `ParseOne()`, so it can
  never be promoted to an issuer by any caller. Vectors:
  `net/x509_ext_vectors.h`, generated by
  `tools/test/gen-x509-ext-vectors.py` and verified byte-for-byte by
  `tools/test/check-x509-ext-vectors.sh`. Audit the embedded anchors (or
  a live chain) with `tools/test/x509-embedded-extensions.py`.

  These rules only ever narrow what connects, so measure any new one
  against real chains before landing it:

  ```sh
  openssl s_client -showcerts -connect github.com:443 </dev/null > chain.pem
  python3 tools/test/x509-embedded-extensions.py --der chain.pem
  ```

  Last run 2026-07-26: **10/10** certificates accepted across the
  example.com, github.com and www.google.com chains. Treat this as
  compatibility *evidence*, not as a specification. A rejection here is a
  signal to investigate which of two things happened:

  - the certificate really is invalid or non-canonical — then the
    rejection is correct and stays, however common the shape is in the
    wild; or
  - the rule is stricter than the standard requires, or refuses a
    structure we could validate — then fix the rule.

  The standards and the fail-closed posture are what decide; this sample
  only tells you where to look.
- Hostname matching takes the CN **only when subjectAltName is absent**
  (RFC 6125 §6.4.4). A SAN that is present but names no DNS host still
  suppresses the CN.
- An **IP-literal host** (`10.0.0.1`, `2001:db8::1`, `[2001:db8::1]`) matches
  only an `iPAddress` SAN, octet-exact: 4 bytes for IPv4, 16 for IPv6, so
  `::ffff:10.0.0.1` does not match a 4-byte SAN. It never matches a
  `dNSName` that spells the address and never falls back to the CN, even
  when the certificate has no SAN (RFC 6125 §6.2.1, RFC 2818 §3.1). A host
  made only of digits and dots, or containing `:`, is an IP-literal attempt;
  one that does not parse strictly (`010.0.0.1`, `1.2.3.4.5`, a `%zone`,
  a second `::`) matches nothing rather than being retried as a DNS name.
- The RSA `SubjectPublicKeyInfo` INTEGERs (modulus and exponent) must be
  strict DER: non-negative, minimal, and no longer than their buffer
  (512 bytes for the modulus, 32 for the exponent). Nothing is truncated;
  an over-long exponent used to be clamped to its leading 16 bytes, which
  made this parser accept a different key from the one the CA signed.
- Embedded root store: Mozilla NSS server-auth roots (113 at this
  commit), generated into `x509_root_store_generated.h` by
  `tools/build/gen-root-store.py`. A root's server-distrust-after date is
  honoured. The GAP comment in `x509_verify.cpp` lists what the store does
  not cover.
- `net::ec` (`ec.cpp`) — ECDSA verify over NIST P-256 / P-384 / P-521,
  verify-only / fail-closed.

## Crypto primitives reused

| Need | Have |
| --- | --- |
| SHA-256 / SHA-384 / SHA-512 / HMAC | `kernel/crypto/sha256.h`, `sha384.{h,cpp}`, `sha512.{h,cpp}`, `hmac.h` |
| AES-128-GCM AEAD | `kernel/crypto/aes_gcm.{h,cpp}` — constant-time: bitsliced AES S-box, GHASH by masked 64-bit multiplication (`kernel/crypto/ghash.h`; host test `ghash_ct` holds it to the published vectors, the former bit-by-bit code, and 5x its speed). AES itself, one block at a time, is now nearly all of the cost; AAD and data each capped at 2^31 bytes |
| TLS PRF (P_SHA256) | `net::tls::TlsPrfSha256` |
| RSA PKCS#1 v1.5 & RSASSA-PSS verify | `kernel/crypto/rsa.{h,cpp}` (SHA-256 / SHA-384 / SHA-512) |
| BigInt (4096-bit) | `kernel/crypto/bigint.{h,cpp}` |
| ASN.1 / X.509 DER | `kernel/crypto/asn1.{h,cpp}`, `x509.{h,cpp}` |
| ECDSA P-256 / P-384 / P-521 | `kernel/net/ec.{h,cpp}` |
| Ed25519 (RFC 8032) | `kernel/crypto/ed25519.{h,cpp}` |
| TCP socket | `SYS_SOCKET_OP` |

## Rust vs C++ split

The untrusted byte-walkers — TLS 1.2 record/handshake/ServerHello/Certificate/ServerHelloDone
parsers AND TLS 1.3 ServerHello/HRR, EncryptedExtensions, Certificate,
CertificateVerify, and inner-plaintext padding-strip parsers (`duetos_tls13_*`) —
are implemented in the `duetos_tls` Rust crate (`kernel/net/tls_rust/src/lib.rs`,
`no_std`, FFI-walled, 101 hosted tests, fuzzed by `tests/fuzz/fuzz_tls.cpp`
selectors 0–9). They are **live**, not dead: `tls.cpp` and `tls13.cpp` delegate
directly to `duetos_tls_*` / `duetos_tls13_*`. The C++ side owns the public API,
the TLS 1.3/1.2 state machines, HKDF/X25519/AEAD/signature crypto, and the cert
chain; the Rust crate owns bounds-checked parsing of peer-controlled lengths. See
[Rust Subsystems](../tooling/Rust-Subsystems.md).

## Capability / Privilege Surface

TLS is reached through the TCP socket path, gated by `kCapNet` (see
[Network Stack](Network-Stack.md#capability-surface)). It adds no
capability of its own.

## Boot self-tests

Each layer pins a known-answer vector at boot (grep the serial transcript):

- `[bigint] PASS` (incl. RSA-4096), `[asn1] PASS`, `[rsa] PASS`,
  `[x509] PASS`, `[aes-gcm] PASS`, `[sha512-selftest] PASS (fips180-4 kats + streaming)`,
  `[ed25519-selftest] PASS (rfc8032 kats + malleability-reject)`.
- `[ec-selftest] PASS (P-256+P-384+P-521 ECDSA verify + SEC1 compressed 0x02/0x03 decompression)`.
- `[x509-verify-selftest] PASS (… basicConstraints+keyUsage issuer gate;
  …)` — parses every embedded anchor and self-signature-verifies one
  representative per signature family (1 RSA + 1 ECDSA); a full
  per-anchor public-key verify is too costly under TCG (a single P-384
  verify is tens of seconds). It also asserts the issuer gate: the real
  CA:FALSE leaf fixtures are refused as issuers, the CA fixtures are
  accepted, and the pathlen:0 intermediate refuses a deeper path. Then
  38 extension-block vectors and 19 whole-TBS vectors pin the block
  policy — duplicates (including when the first copy is the malformed
  one), trailing bytes, a truncated inner SEQUENCE, a BER BOOLEAN, an
  explicit DEFAULT FALSE, a non-minimal length or OID arc, a second or
  primitive `[3]`, a bad TBS tail field, v1/v2-with-extensions, an empty
  Extensions SEQUENCE, and an unrecognised critical extension all reject
  *and* leave the certificate unusable as an issuer, while an unknown
  non-critical extension is ignored and an ordinary CA block stays
  usable. `SanSuppressionChecks()` pins the SAN-suppresses-CN rule
  through `HostMatches()` itself.
  Hosted mirrors: `tests/host/test_x509_verify.cpp`,
  `tests/host/test_sha512_x509.cpp`,
  `tests/host/test_ed25519_x509.cpp`, and
  `tests/host/test_crypto_hardening_w3s_d8.cpp` (IP-literal host matching,
  strict RSA INTEGERs, GCM AAD cap, wrap-safe block loops, constant-time
  S-box) (gate every PR).
- `AesSelfTest` checks the constant-time S-box circuit against the FIPS 197
  table for all 256 inputs (and the inverse round trip) before the FIPS 197
  Appendix B / C.1 / C.3 known-answer vectors; a mismatch panics.
- `[tls] PASS (prf + cke + record-aead + transcript + finished +
  srv-fin verify)`.
- `[net/tls-selftest] PASS (rfc8446 tls13)` (RFC 8448 key-schedule KATs,
  AEAD tamper/seq/exhaustion, downgrade sentinel, and hostile-record state
  checks; hosted mirror `tests/host/test_tls13.cpp` adds RFC 8448 byte-exact
  server-flight replay, synthetic RSA-PSS + ECDSA-P256 loopback, and TLS 1.2
  fallback).

## Known Limits / GAPs

Sourced from live `// GAP:` markers — re-derive with
`git grep -nE "// GAP" kernel/net/x509_verify.cpp kernel/net/tls.cpp kernel/net/tls13.cpp kernel/net/tls_socket.cpp kernel/net/ec.cpp`.

- **Cert signature algorithms fail closed beyond the expanded baseline.**
  Supports `sha256WithRSAEncryption`, `sha384WithRSAEncryption`,
  `sha512WithRSAEncryption`, `id-RSASSA-PSS` (matching hash/MGF1/saltLen
  triples for SHA-256/32, SHA-384/48, and SHA-512/64), ECDSA P-256 /
  P-384 (`ecdsa-with-SHA256`, `ecdsa-with-SHA384`, `ecdsa-with-SHA512`),
  and `id-Ed25519` (`1.3.101.112`, RFC 8410 absent parameters enforced),
  with strict RFC 5280 inner TBS == outer `signatureAlgorithm` equality
  and RSA public-key sanity enforcement (odd modulus, odd `e >= 3`,
  `e < n`, RFC 8017 padding floors). An RSA key under 2048 bits is refused
  in every certificate of the path, and an ECDSA signature must be exact DER.
  - `x509_verify.cpp` (`ParseEcSpki`) — curves other than NIST P-256 /
    P-384 / P-521 are not supported.
  - `x509_verify.cpp` (`VerifySig` / `IssuerSigns`) — legacy SHA-1
    (`sha1WithRSA`, `ecdsa-with-SHA1`) intentionally refused; `Ed448`
    fails closed.
- **Chain depth capped at `kMaxChainDepth = 4`** (`leaf` + up to 3
  intermediate CAs + root anchor), cycle-free and honoring
  `pathLenConstraint` at every hop.
- **Eight extensions are decoded** — basicConstraints, keyUsage,
  subjectAltName, extendedKeyUsage, nameConstraints and TLS Feature, plus
  (non-critical only) authorityInfoAccess and cRLDistributionPoints. Because an
  unrecognised *critical* extension rejects the certificate (RFC 5280
  §6.1.4(k)), the practical limit is that a chain marking policy constraints or
  inhibitAnyPolicy **critical** fails closed rather than connecting. That is
  the safe direction, but it is a real interop limit: widen the set by
  *implementing* an extension, never by ignoring it. Unknown **non**-critical
  extensions (SKI, AKI, certificatePolicies, SCTs) are ignored as §4.2 directs.
  Dump a failing chain's extensions with
  `tools/test/x509-embedded-extensions.py --der chain.pem`.
- **Full subjectAltName `dNSName` traversal** — the first 16 entries
  are cached on `ParsedCert` and `HostMatches` walks the full validated
  `GeneralNames` DER slice when more than 16 `dNSName` entries appear.
- **Structured subjectAltName GeneralNames:** `directoryName [4]` is parsed and
  validated (Wave 12) for SAN + `NameConstraints` prefix matching, alongside
  critical `ExtendedKeyUsage` enforcement (`serverAuth`/`clientAuth`/`OCSPSigning`).
  Unimplemented structured forms (`otherName [0]`, `x400Address [3]`,
  `ediPartyName [5]`) still fail closed rather than waving unvalidated entries through.
- **No AES-NI path.** AES runs a bitsliced constant-time S-box in
  software (`kernel/crypto/aes.cpp`); the kernel builds with `-mno-sse`,
  so AES-NI has to be assembly inside a kernel vector section
  (`KernelSimdSection`, see [Scheduler](../kernel/Scheduler.md#kernel-vector-sections)).
  Nobody has written that yet.
- **RSA public exponent capped at 32 bytes + per-call signature-work budgets**
  (`kernel/crypto/x509.cpp`, `kernel/net/x509_verify.cpp`) — exponents past the
  CA/B Baseline Requirements ceiling ($2^{256}-1$, 32 bytes) or $\ge n$ fail closed.
  Each `Verify*`, `FindLeafIssuer`, `VerifyCrlForCertEx`, and
  `VerifyOcspResponseEx` call enforces its own signature-work budget
  (`kMaxHandshakeSigVerifies = 12`, `kMaxHandshakeRsaWork = 65536` cumulative
  `exp_bits * mod_limbs`) — up to **five** per-call budgets across a full
  handshake (`Verify*`, `FindLeafIssuer`, stapled OCSP, online OCSP GET, and
  online OCSP POST fallback). The ~2.7 s figure is the sum of separate
  single-call measurements on an accepted P-384 path (`Verify`,
  `FindLeafIssuer`, and stapled OCSP), not an end-to-end measured handshake and
  not an upper bound when online OCSP GET/POST fallback also runs.
  `FindLeafIssuer` checks the explicit anchor or embedded trust store
  (honouring `server_distrust_after`, matching `TrustAnchorVerifies`) before
  untrusted chain certs so forged chain certs cannot exhaust its budget for an
  anchor-issued leaf, and applies the chain walk's EKU (`purpose`) and
  `NameConstraints` filters before running asymmetric crypto.
- **At most 32 extensions per certificate** — the duplicate-detection
  table is bounded, and a 33rd extension is refused rather than parsed
  with an incomplete duplicate check.
- **Compressed EC points & NIST P-521 supported** (`ec.cpp`) — SEC1 `0x02`/`0x03`
  compressed and `0x04` uncompressed forms are accepted for NIST P-256, P-384,
  and P-521 (`secp521r1`, Mersenne $p = 2^{521}-1$ arithmetic) with strict
  quadratic-residue and parity verification.
- **No cert verifier installed by default for non-browser callers**
  (`tls_socket.cpp`, the chain-verify step) — a caller that never calls
  `TlsSocketSetVerifier` fails closed (refuses the server chain). The browser
  installs `net::x509::Verify` on its first HTTPS use; loopback self-tests
  install an explicit test verifier. `wget` does not use `tls_socket`: it
  runs the TLS 1.2 path with its own certificate callback, so a server that
  accepts only TLS 1.3 fails there.
- **TLS 1.3 (incl. HRR, PSK/0-RTT key schedule, mTLS & stapled OCSP) + CRL/OCSP + TLS 1.2 ECDHE/RSA suites.**
  HelloRetryRequest, PSK session resumption, RFC 8446 §7.1 0-RTT early-data
  secret derivation + anti-replay filter, client certificate authentication
  (`CertificateRequest` → client `Certificate` + `CertificateVerify`),
  freestanding CRL & OCSP BasicResponse revocation + TLS 1.3 OCSP stapling,
  and constant-time crypto hygiene (`wipe.h` barriers + branchless `aes_gcm`)
  are implemented and verified in `tls_rust` (101/101 tests), `fuzz_tls`, and
  `tests/host/test_tls13.cpp` + `test_tls12_ecdhe.cpp` + `test_crypto_tls_wave12.cpp`.
  Client certificates and 0-RTT exist in `tls13.cpp` and are covered by
  host tests only; `TlsSocketHandshake` never uses them. PSK resumption,
  HelloRetryRequest and OCSP stapling are live.
- **CRL scope (RFC 5280 §6.3.3).** Large CAs split their CRL into shards,
  each with a critical issuingDistributionPoint. `VerifyCrlForCertEx` takes
  such a CRL as proof of "not revoked" only when it names a distribution
  point (a URI, byte for byte) of the certificate and its user/CA flag fits.
  The same test applies when the extension is not critical. Delta, indirect
  and reason-limited CRLs, relative names and unknown critical extensions
  never prove a certificate good. A certificate its own issuer lists is
  revoked whatever the scope. Policy is unchanged: revoked stops the
  handshake, a check that could not be completed lets the connection go on
  as "unavailable" and is not cached. The reason is logged at debug level
  (`net/tls-rev`, "CRL checked"). GAP: CRLs over 256 KiB are not read.
  Pinned by `TestPartitionedCrl` in `tests/host/test_tls_revocation.cpp`.
- **Record streaming is independent of TCP segmentation.** TLS 1.2
  `ConnectionFeed` reports a record split across reads as *incomplete*
  rather than malformed (only a length over 2^14 + 2048 is fatal,
  `record_overflow`). `TlsSocketHandshake` reads the TLS 1.2 flights
  one whole record at a time, so it never reads past the server Finished,
  and it compacts absorbed first-flight records; the flight is bounded
  only by `Connection::kHsReasmMax` (16 KiB of handshake bytes). `Recv12`
  takes records up to 2^14 + 2048 bytes into a heap buffer and parks the
  plaintext in `conn.hs_reasm` exactly like `Recv13`, so a 16 KiB record
  drains through any caller buffer size. It skips empty application-data
  records, and an authenticated `close_notify` is the only 0 (EOF) in both
  versions. A transport EOF without `close_notify`, even at a record
  boundary, is a possible truncation attack (RFC 8446 §6.1, RFC 5246
  §7.2.1): `TlsSocketRecv` returns <0, so an HTTP body read to EOF
  fails instead of accepting a truncated body. That return, and a
  transport error or a truncated / oversized record, retires the
  connection (state Failed, keys wiped), so a retry cannot decrypt from
  mid-record. TLS 1.3 post-handshake messages (NewSessionTicket, KeyUpdate)
  are reassembled across handshake records in `TlsSocketState::post_hs`
  (1 KiB). A fragmented ticket larger than that cannot fit a cache slot,
  so it is skipped, and any other record type arriving mid-message is
  fatal (RFC 8446 §5.1). Pinned by `TestTls12SplitFlight`,
  `TestTls12RecvStream`, `TestTls13FragmentedTicket`,
  `TestTls13FragmentedKeyUpdate` and the truncation cases in
  `TestPostHandshakeEdges` in `tests/host/test_tls13.cpp`.
- **One `signature_algorithms` list.** All three ClientHello builders that
  offer TLS 1.3 (`Tls13BuildClientHello*`, including the 0-RTT hello) share
  `kClientSigAlgs` in `tls13.cpp`: RSA-PSS-SHA256, ECDSA
  P-256/P-384/P-521, and RSA PKCS#1 SHA-256/384.
- **TLS 1.2 warning alerts other than `close_notify` are fatal**
  (`tls.cpp` `ConnectionDecryptApp` GAP), and so is a HelloRequest on an
  established connection.
- **`supported_groups` = { x25519, secp256r1 }** (`kClientSupportedGroups` in
  `tls.h`, written by every ClientHello builder: the TLS 1.2-only one in
  `tls.cpp` and the TLS 1.3-capable ones in `tls13.cpp`). secp256r1 is
  computed by the constant-time `kernel/crypto/p256.{h,cpp}` (RFC 5903 KATs
  in `test_p256_ecdh`). It is used in two places only: a TLS 1.2 ECDHE
  ServerKeyExchange with `named_curve` 0x0017 and a 65-byte uncompressed
  point (the Rust walker, `duetos_tls_parse_server_key_exchange`, checks
  the length and the 0x04 prefix; `tls.cpp` validates the point on the
  curve before any scalar multiplication), and a TLS 1.3 HelloRetryRequest
  that selects 0x0017 (ClientHello2 then carries exactly one 65-byte share;
  the ServerHello share must be 65 bytes and the secret is the X
  coordinate). The first-flight TLS 1.3 key_share stays a single x25519 share.
  The ephemeral scalar is rejection-sampled in `tls_socket.cpp` (`tls.cpp`
  / `tls13.cpp` stay RNG-free) and is wiped when x25519 is chosen, when the
  premaster is derived, when TLS 1.3 is committed (TLS 1.2 copy) and when the
  ServerHello is consumed (TLS 1.3 copy). GAP: no secp384r1 (no
  constant-time P-384 ECDH, so it is never advertised) and no secp256r1
  first-flight key_share (an HRR costs one extra round trip against servers
  that prefer it). The groups list is kept to what the client can finish: a group
  offered without the matching key-exchange path would let a server pick one the
  handshake cannot complete.

## Troubleshooting

- **Handshake fails at ServerHello** — the server offered a cipher suite
  the client doesn't implement (anything outside the RSA + ECDHE-ECDSA
  AES-128-GCM baseline). Check the server's offered suites.
- **Chain verification fails on a site other browsers accept** — most
  often a certificate outside the supported set in Known Limits (SHA-1, Ed448, a curve
  other than P-256 / P-384 / P-521), a chain deeper than `kMaxChainDepth`,
  or an unimplemented critical extension. These fail closed by design.
- **Handshake refused with "no cert verifier installed"** — a
  `tls_socket` caller must call `TlsSocketSetVerifier` first. Only the
  browser installs one today, on its first HTTPS use.

## Related Pages

- [Network Stack](Network-Stack.md) — TCP / IP / DNS / HTTP that TLS sits
  between.
- [Live Internet](Live-Internet.md) — the end-to-end fetch over HTTP /
  HTTPS.
- [Rust Subsystems](../tooling/Rust-Subsystems.md) — the `duetos_tls`
  parser crate.
- `kernel/crypto/*.h` — primitives TLS reuses.
