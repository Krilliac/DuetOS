#pragma once

#include "crypto/sha256.h"
#include "util/types.h"

/*
 * DuetOS — HKDF-SHA-256 (RFC 5869).
 *
 * The Krawczyk extract-then-expand KDF used by TLS 1.3
 * (RFC 8446 §7.1) and a wide variety of modern protocols
 * (Signal, Noise, WireGuard, Tor onionskin v3). Composes
 * cleanly on top of the existing HMAC-SHA-256 in
 * `crypto/hmac.h`.
 *
 *   HKDF-Extract(salt, IKM)            -> PRK     (HMAC)
 *   HKDF-Expand(PRK, info, length)     -> OKM
 *
 * Lands now as TLS Tier 2 prep: TLS 1.3's whole key schedule
 * is HKDF, and even TLS 1.2 ECDHE suites use it for the PRF
 * variant when both peers negotiate it. Doesn't change the
 * existing TLS 1.2 RSA path, which uses TLS PRF directly.
 *
 * No allocation, no global state. Caller-owned input/output.
 * Output cap 255*HashLen per RFC 5869 §2.3 — for SHA-256 that
 * is 8160 bytes; we cap a touch lower (255 * 32 = 8160).
 */

namespace duetos::crypto
{

inline constexpr u32 kHkdfSha256MaxOkm = 255 * kSha256DigestBytes;

/// HKDF-Extract(salt, IKM) -> PRK
/// PRK is exactly 32 bytes (one SHA-256 digest worth).
/// `salt` may be nullptr / 0; per RFC 5869 §2.2 a missing
/// salt is treated as 32 zero bytes.
/// Returns false (leaving `prk` untouched) on a null argument paired with a
/// non-zero length; true once `prk` holds the 32-byte PRK.
// GAP: [[nodiscard]] + fail-closed callers (tls13.cpp, quic.cpp, wpa3_sae.cpp) are a Roadmap item
// ("Crypto KDF result checks"); today callers ignore this bool and rely on their own pre-checks.
bool HkdfSha256Extract(const u8* salt, u32 salt_len, const u8* ikm, u32 ikm_len, u8 prk[kSha256DigestBytes]);

/// HKDF-Expand(PRK, info, len) -> OKM
/// Writes `len` bytes to `out`. `len` MUST be <= kHkdfSha256MaxOkm
/// (255 * 32). `info` may be nullptr / 0 and has no length limit.
/// Returns true on success, false if `len` exceeds the cap.
bool HkdfSha256Expand(const u8 prk[kSha256DigestBytes], const u8* info, u32 info_len, u8* out, u32 len);

/// Convenience: extract + expand in one shot.
bool HkdfSha256(const u8* salt, u32 salt_len, const u8* ikm, u32 ikm_len, const u8* info, u32 info_len, u8* out,
                u32 len);

/// Expected values for the boot KAT (RFC 5869 A.1 PRK/OKM plus the 300-byte
/// info vector). Exposed so a host test can run the same checker against a
/// deliberately wrong expectation and prove a failing KAT fires the
/// boot-verdict probe (0x4B01 extract, 0x4B03 expand, 0x4B06 long info).
struct HkdfSelfTestExpect
{
    u8 prk[32];
    u8 okm[42];
    u8 long_okm[42];
};
extern const HkdfSelfTestExpect kHkdfSelfTestExpect;

/// Run the boot KAT against `want`. Failure prints `[hkdf] FAIL <step>` and
/// fires `ProbeId::kBootSelftestFail`; a pass prints `[hkdf] PASS`.
void HkdfSelfTestWith(const HkdfSelfTestExpect& want);

void HkdfSelfTest();

} // namespace duetos::crypto
