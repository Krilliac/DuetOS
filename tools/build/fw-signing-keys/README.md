# DuetOS firmware-signing dev keys

This directory holds the **development** RSA-2048 keypair used by
`tools/build/fw-sign.py` to sign DuetOS firmware packages
(DUETFWPK envelopes) so the kernel's trust-root verify path
(`FwPackageVerifySignature`) can be exercised in tree without
external infrastructure.

## ⚠️ DO NOT USE THIS KEYPAIR IN PRODUCTION

`dev-fw-signing-private.pem` is committed in plaintext to the
public repository. The matching public key is baked into the
kernel as `kFwTrustRootModulusBE` in
`kernel/loader/firmware_package_trust.h`. Anyone with read access
to this repository can sign packages the in-tree kernel will
accept. **This is intentional for dev builds; it is fatal for
production.**

A production deployment MUST supply its own key whose private half
is held offline (HSM, signing CI, etc.). The mechanism is:

1. Generate a fresh RSA-2048 keypair offline.
2. Write a header with the PUBLIC key only, defining
   `duetos::core::kFwProductionTrustRoot` (pubkey id != 1; contract
   in `kernel/loader/firmware_package_trust.h`).
3. Configure with `-DDUETOS_FW_TRUST_ROOT_HEADER=/abs/path/prod_root.h`
   (root `CMakeLists.txt`). The header is included into every TU that
   includes `firmware_package_trust.h`.
4. Sign with `--key <prod private key> --pubkey-id <its id>`
   (`fw-sign.py` for firmware, `priv-origin-sign.py` for the
   privileged-origin policy).

What trusts what:

- **Firmware packages:** the dev root in Debug builds only, plus the
  production root when one is supplied. Outside Debug the dev root is
  never trusted, and `DUETOS_FW_REQUIRE_SIGNATURE` (root CMake option,
  default ON unless Debug) refuses unsigned packages, so a release build
  without a production root refuses every firmware package.
- **Privileged-origin policies (DP-22):** exactly one root per build.
  Debug kernels: the dev key. Release kernels: the production root, or
  none at all without `DUETOS_FW_TRUST_ROOT_HEADER`, so a release
  kernel never accepts a dev-signed policy
  (`kernel/web/priv_origin_policy_trust.h`).

Production roots must have a modulus of exactly 2048, 3072 or 4096 bits
(top bit set, odd) and an odd exponent >= 65537 (the build refuses
anything else).

## Regenerating the dev keypair

If you need to re-roll the dev key (key compromise, format change),
the procedure is:

```bash
cd tools/build/fw-signing-keys
python3 - <<'PY'
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open("dev-fw-signing-private.pem","wb").write(
    k.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
open("dev-fw-signing-public.pem","wb").write(
    k.public_key().public_bytes(serialization.Encoding.PEM,
                                serialization.PublicFormat.SubjectPublicKeyInfo))
PY
```

Then re-derive the kernel constants by reading the new
`dev-fw-signing-public.pem` and emitting the `kFwTrustRootModulusBE`
/ `kFwTrustRootExponentBE` arrays. Finally:

```bash
python3 tools/build/fw-sign.py --emit-test-fixture \
  > kernel/loader/firmware_package_test_vectors.h
```

…and rebuild. The in-tree self-test verifies against the new
pubkey on the next boot.

## Threat model

Without the signature gate, an attacker with file-write access
to the firmware staging directory can swap a benign firmware
package for one with a NOP-sled-laden payload and a recomputed
SHA-256 digest. The kernel's existing integrity check (payload
digest matches header field) accepts this — the digest is a
self-consistency check, not authentication.

The trust-root signature converts that self-consistency check
into an authenticity check: only the holder of the matching
private key can produce a signature the kernel verifies. The
attacker can still corrupt the file (causing parse failure),
but they cannot substitute a different functioning payload.

What this does **not** defend against:
- Pre-tampered firmware that arrived on the storage device or
  inside a peripheral's on-board flash (covered by Secure Boot
  + IOMMU, separate slices).
- Compromise of the offline signing key.
- Bug in the verify path itself — the path is in-kernel C++
  on top of `crypto::RsaPkcs1V15Verify` which still does its
  own constant-time-ish padding decode. Treat all of this as
  attack surface and audit accordingly.
