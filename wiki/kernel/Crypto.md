# Kernel Crypto Primitives

> **Audience:** Kernel hackers, security reviewers
>
> **Execution context:** Kernel — pure C++, stateless, no allocator calls
> on the hot path
>
> **Maturity:** v0 — KATs run at boot in self-test builds only (see
> below); constant-time review pending for AES/Poly1305

## Overview

DuetOS keeps its kernel-side crypto in two places:

- [`kernel/crypto/`](../../kernel/crypto/) — block ciphers, hashes,
  HMAC, PBKDF2, PRF. The bedrock primitives.
- [`kernel/security/`](../../kernel/security/) — anything that *uses*
  crypto: Argon2id KDF, BLAKE2b, ChaCha20-Poly1305 AEAD, password
  hashing, persistence envelope encryption.

The split is by abstraction, not by access: a security TU can call
into `kernel/crypto/` directly, and the storage layer can call
`security/chacha20_poly1305` directly. The two trees stay clean of each
other (no `kernel/crypto/` file `#include`s a `kernel/security/` header).

Everything in this tree is **freestanding** — no kernel heap, no IPC,
no log allocations on the hot path. The only side effect a primitive
has is writing its output buffer (Argon2id is the exception: it
allocates its working matrix). That keeps them callable from
contexts that can't afford to sleep or fail (e.g. the boot self-test,
the panic-time persistence flush).

## Primitive Inventory

### Block Ciphers, Hashes, HMAC

| Primitive | Header | Sizes | Use site |
|-----------|--------|-------|----------|
| AES-128 / AES-256 | [`crypto/aes.h`](../../kernel/crypto/aes.h) | 16-byte block, 10/14 rounds | AES-Key-Wrap unwrap, 802.11 CCMP/GCMP, future TLS |
| AES Key Wrap (RFC 3394) | [`crypto/aes_keywrap.h`](../../kernel/crypto/aes_keywrap.h) | 8-byte semi-blocks | 802.11i EAPOL-Key M3 GTK/IGTK delivery |
| SHA-1 | [`crypto/sha1.h`](../../kernel/crypto/sha1.h) | 20-byte digest, 64-byte block | HMAC-SHA1, PBKDF2 (WPA2 only — legacy) |
| SHA-256 | [`crypto/sha256.h`](../../kernel/crypto/sha256.h) | 32-byte digest, 64-byte block | HMAC-SHA256, modern AKMs |
| HMAC-SHA1 / HMAC-SHA256 | [`crypto/hmac.h`](../../kernel/crypto/hmac.h) | per underlying hash | PBKDF2, EAPOL MIC, WPA3-SAE PMK |
| PBKDF2 | [`crypto/pbkdf2.h`](../../kernel/crypto/pbkdf2.h) | 4096 iters (WPA2 locked); configurable for password hash V1 | WPA2 PMK derivation, password hash V1 |
| 802.11 PRF / KDF-Hash | [`crypto/prf.h`](../../kernel/crypto/prf.h) | SHA-1 PRF-384 → 48 B PTK; SHA-256 KDF variant | 4-way handshake PTK derivation, EAPOL MIC key, WPA3-suite AKMs |
| SHA-384 | [`crypto/sha384.h`](../../kernel/crypto/sha384.h) | 48-byte digest, 128-byte block | X.509 `sha384WithRSAEncryption`, ECDSA-P384, RSA-PSS over SHA-384 |
| SHA-512 | [`crypto/sha512.h`](../../kernel/crypto/sha512.h) | 64-byte digest, 128-byte block | X.509 `sha512WithRSAEncryption`, `ecdsa-with-SHA512`, RSA-PSS over SHA-512 |
| HKDF (RFC 5869) | [`crypto/hkdf.h`](../../kernel/crypto/hkdf.h) | extract + expand over HMAC-SHA256 | TLS 1.3 key-schedule derivation / key separation |

### AEAD: AES-GCM and AES-CCM

| Primitive | Header | Sizes | Use site |
|-----------|--------|-------|----------|
| AES-GCM | [`crypto/aes_gcm.h`](../../kernel/crypto/aes_gcm.h) | 128/256-bit key, 12-byte nonce, 16-byte tag | 802.11 GCMP, TLS AEAD |
| AES-CCM (SP 800-38C / RFC 3610) | [`crypto/aes_ccm.h`](../../kernel/crypto/aes_ccm.h) | 128-bit key, 7–13-byte nonce, 4–16-byte even tag | 802.11 CCMP-128 (`net/wireless/ccmp.h`, 13-byte nonce, 8-byte MIC) |

### Public-Key: RSA, big-integer, ASN.1, X.509

| Primitive | Header | Sizes | Use site |
|-----------|--------|-------|----------|
| Big-integer | [`crypto/bigint.h`](../../kernel/crypto/bigint.h) | up to RSA-4096 modulus (test vector `bigint_rsa4096_vector.h`) | RSA modexp backing store |
| RSA (PKCS#1 / PSS) | [`crypto/rsa.h`](../../kernel/crypto/rsa.h) | 2048 / 4096-bit | PKCS#1 v1.5 (SHA-256/384/512) and RSASSA-PSS (SHA-256/384/512) signature verification for X.509 & TLS |
| ASN.1 DER | [`crypto/asn1.h`](../../kernel/crypto/asn1.h) | TLV parse | X.509 certificate decode |
| X.509 | [`crypto/x509.h`](../../kernel/crypto/x509.h) | DER certificate parse + RSA/ECDSA/Ed25519 SPKI decode | Certificate-chain verification (TLS / image signing) |
| Ed25519 (RFC 8032) | [`crypto/ed25519.h`](../../kernel/crypto/ed25519.h) | 32-byte pubkey, 64-byte signature over SHA-512 | X.509 `id-Ed25519` (`1.3.101.112`) signature verification |

### Modern: BLAKE2b, ChaCha20-Poly1305, Argon2id

| Primitive | Header | Sizes | Use site |
|-----------|--------|-------|----------|
| BLAKE2b | [`security/blake2b.h`](../../kernel/security/blake2b.h) | 1–64 byte output, 128-byte block | Argon2id `H` / `H'`, future content-addressed storage |
| ChaCha20-Poly1305 AEAD | [`security/chacha20_poly1305.h`](../../kernel/security/chacha20_poly1305.h) | 32-byte key, 12-byte nonce, 16-byte tag | Persistence envelope for the sealed account + role tables |
| Argon2id (RFC 9106) | [`security/argon2id.h`](../../kernel/security/argon2id.h) | memory 8–65536 KiB, time 1–64, parallelism 1–16, output 4–64 B | Password hash V2, persistence KEK derivation |

## Selection Guide

| Need | Use |
|------|-----|
| Stretch a low-entropy password into a KEK | Argon2id |
| Hash a password for a verifier file | Password hash V2 (Argon2id under the hood) |
| MAC an arbitrary-length message | HMAC-SHA256 |
| Derive a session key from a shared secret | KDF-SHA256 (`prf.h`) |
| Encrypt + authenticate a small blob (≤ MiB-class) | ChaCha20-Poly1305 |
| Encrypt a fixed-size data block (no MAC) | AES-CTR-mode (compose AES + counter) — currently inline, no helper |
| Hash any binary blob | SHA-256, or BLAKE2b if you need variable output length |
| Verify an 802.11 group key | AES Key Wrap unwrap |

The two **don't-do-it** rules:

- Do not use SHA-1 outside the WPA2 legacy compatibility paths. The
  presence of SHA-1 in this tree is for spec compliance, not because
  any new code should reach for it.
- Do not write a new PRNG. Random comes from
  [`kernel/util/random.h`](../../kernel/util/random.h), seeded by
  RDSEED / RDRAND, a TPM, virtio-rng or timing jitter, whichever the
  machine has. A key or a nonce uses `RandomFillKeyBytes`, which refuses
  while none of them has delivered (see [Util](Util.md)).

## Published Vectors in the Host Tests

`tests/host/wycheproof_vectors.h` is a committed subset of Project
Wycheproof (ECDSA P-256 and P-384 as certificate signatures, X25519,
AES-128-GCM, AES key wrap), with the upstream commit and each tcId.
`tools/test/gen-wycheproof-header.py` makes it; nothing is downloaded at
build time.

## Known-Answer Tests at Boot

KATs run only in builds with `DUETOS_BOOT_SELFTESTS` (on in debug, off
in release). The RSA, X.509 and SHA-384 KATs also need `selftests=full`
on the kernel command line. X25519 has no KAT. The `*SelfTest()` vectors
come from the spec's test appendix:

| Primitive | Vector source |
|-----------|--------------|
| AES | FIPS 197 Appendix C |
| AES Key Wrap | RFC 3394 §4 |
| SHA-1 / SHA-256 | FIPS 180-4 |
| HMAC-SHA-1 / -SHA-256 | RFC 2202 / RFC 4231 |
| PBKDF2-HMAC-SHA256 | RFC 7914 §11; 253/300-byte salt vectors in `tests/host/test_crypto_kat_ct_lg.cpp` |
| PRF (HMAC-SHA1) / KDF-SHA256 | fixed 384-bit multi-block vectors (independent Python reference), checked in `PrfSelfTest` |
| SHA-384 | FIPS 180-4 |
| SHA-512 | FIPS 180-4 (`[sha512-selftest] PASS`, `tests/host/test_sha512_x509.cpp`) |
| Ed25519 | RFC 8032 §7.1 + malleability/small-order reject (`[ed25519-selftest] PASS`, `tests/host/test_ed25519_x509.cpp`) |
| HKDF | RFC 5869 §A.1 + a 300-byte-info vector (no info length cap) |
| AES-GCM | NIST SP 800-38D test vectors |
| AES-CCM | RFC 3610 §8 Packet Vector #1 (`[aes-ccm] PASS`, `tests/host/test_aes_ccm.cpp`) + 802.11-2020 Annex J CCMP (`[wifi-ccmp] PASS`, `tests/host/test_wifi_ccmp.cpp`) |
| RSA / X.509 | self-signed test cert + `bigint_rsa4096_vector.h` modexp vector |
| BLAKE2b | RFC 7693 §A.1 |
| ChaCha20-Poly1305 | RFC 8439 §2.6.2 / §2.8.2 |
| Argon2id | RFC 9106 §6 |

Most KAT failures fire
`kBootSelftestFail` with the primitive's tag and panic — there is no
recovery path for "AES-256 isn't AES-256." The AES-GCM, AES-CCM, RSA and
HKDF self-tests are the exception: they report the failure through the
probe (with a per-step code such as 0x6Cxx, 0x5Axx or 0x4Bxx) and return
without panicking, so the boot verdict counts them instead of relying on
a scraped FAIL line. Host tests force failures through
`AesGcmSelfTestWith`, `HkdfSelfTestWith` and `RsaSelfTestWith` and assert
the probe fires once with the step code.

A failed RSA KAT, where it runs, is fail closed: it latches, and every RSA verify entry point
(`RsaPkcs1V15Verify`, `RsaVerifyPkcs1v15Sha512`, `RsaPss*Verify`) returns false
until reboot, so update bundles, the package index and FWSG firmware cannot be
vouched for by a broken primitive (`tests/host/test_fw_blob_provenance_w3s8.cpp`
forces the failure and sees a good signed package refused). GAP: a failed HKDF
KAT is not latched yet, because `HkdfSha256Extract` callers ignore its result
(Roadmap "Crypto KDF result checks").

HKDF-Expand info and PBKDF2 salt have no length limit: both stream their parts
through `crypto/hmac_parts.h` (header-only HMAC over a gather list) rather than
copying into a bounded scratch array. `Pbkdf2HmacSha1/256` and
`HkdfSha256Extract` return `bool` (false = invalid arguments, output untouched).

PBKDF2 hashes the inner and outer HMAC key pads once per call and copies those
two hash states for every iteration: two compressions each instead of four, so
a WPA2 PMK takes 16,386 instead of 32,768
(`tests/host/test_pbkdf2_midstates.cpp` counts them).

## Threading and Locking

- All primitives are **stateless** at the call surface. The state lives
  on the caller's stack (`AesCtx`, `Sha256State`, etc.). Multiple CPUs
  can be encrypting in parallel without coordination as long as each
  has its own context.
- No allocator calls on the hot path, except Argon2id, which allocates
  its matrix from physical frames (not from IRQ context). The caller
  provides the output buffer.
- No `KLOG` calls on the hot path. A refusal (e.g. Argon2id memory spec
  out of range) returns `false` and lets the caller decide whether to
  log.

## Side-Channel Posture

The primitives are written with constant-time intent — no
table-lookup-by-key for AES in `kernel/crypto/`, BLAKE2b uses no
key-dependent branching — but DuetOS does not yet ship side-channel
sanitisers or a power-side test bench. Treat constant-time as a **design
intent**, not a verified property.

Exception: the AES in `kernel/net/wireless/eapol.cpp` and in userland
`bcrypt.c` is table-based on secret keys; see the
[Roadmap](../reference/Roadmap.md) bullet "Table-based AES on secret
keys".

GHASH ([`crypto/ghash.h`](../../kernel/crypto/ghash.h)) keeps the intermediates of
a block multiplication in the `Ghash` object, so destroying the object wipes them
with the key state. Copies in registers, compiler spills (many under `-O0` with
UBSan) and helper frames are not wiped. `tests/host/test_ghash_wipe.cpp` checks
the named storage only.

## Integer Sanitizer

The `x86_64-debug-san` preset builds these sources with `-fsanitize=integer`, and
CI accepts no report. A function that wraps or shifts bits out by design carries
`DUETOS_NO_SANITIZE_WRAP` or `_UWRAP` (`util/compiler.h`). Neither mark covers
implicit conversions: a byte counter that wraps is written with an explicit cast,
`ctr = static_cast<u8>(ctr + 1u)`, not `++ctr`.

`tests/host/test_ubsan_integer_kat.cpp` builds the same way (clang) and fails on
any report. It runs the self-tests of `kernel/crypto`, of the KDF, hash and AEAD
files in `kernel/security`, of `net/ec`, `net/x509_verify`, TLS 1.2 and 1.3,
CCMP, GCMP, DRSH SPAKE2+ and the TPM disk unlock, then long messages, the
Bluetooth P-256 code and OCSP. It does not run every self-test of the protocol
code around these primitives (for example `net/tls_socket`, `net/wireguard`,
`net/smb2`, `net/wireless/{eapol,fourway,wnetif}` and `security/auth`), so a
missing mark in those shows only in the sanitizer boot. A report also needs an
input that reaches the line. A new crypto file goes into the test's source list.

## Capability Gates

The primitives themselves carry no capability gate — they are pure
arithmetic. Operations *built on* the primitives carry gates at the
syscall layer; see
[Auth and Login](../security/Auth-and-Login.md) for the password-hash
verification path and [Capabilities](../security/Capabilities.md) for
the cap table.

## Known Limits / GAPs

- **Ed448 is not implemented.** RSA (PKCS#1 v1.5 + RSASSA-PSS
  over SHA-256/384/512), Ed25519 (`crypto/ed25519.h`, RFC 8032), X25519
  (`crypto/x25519.h`), and NIST P-256/P-384/P-521 ECDSA verify
  (`net/ec.h`, uncompressed + compressed SEC1 points) are live; Ed448
  fails closed.
- **PBKDF2 is locked to 4096 iters in the WPA2 path.** That is the
  spec; if you want stronger stretch for password storage, use
  Argon2id (V2 password hash) instead.
- **Constant-time review is intent-only.** No formal audit yet.

## Troubleshooting

- **Boot panics with `kBootSelftestFail` and a primitive tag.** A KAT
  vector mismatched — the build is miscompiled or a primitive was edited
  without updating its vector. There is no recovery path; fix the
  primitive or the vector. Check the failing tag against the
  Known-Answer-Tests table to find which `*SelfTest()` tripped.
- **A KDF call returns `false`.** A spec parameter is out
  of range (Argon2id memory/time/parallelism, HKDF output length). The
  primitives don't log — inspect the caller's parameters.

## Related Pages

- [Auth and Login](../security/Auth-and-Login.md) — password hashing,
  account table, login flow
- [Persistence (secrets at rest)](../security/Persistence.md) —
  ChaCha20-Poly1305 envelope, Argon2id KEK
- [Network Stack](../networking/Network-Stack.md) — 802.11 PRF, EAPOL
  key wrap consumers
- [Capabilities](../security/Capabilities.md) — gates on crypto-using
  syscalls
- [Roadmap](../reference/Roadmap.md) — TLS, public-key, constant-time
  audit
