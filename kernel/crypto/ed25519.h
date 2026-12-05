#pragma once

#include "util/types.h"

/*
 * DuetOS — RFC 8032 Ed25519 signature verification primitive.
 *
 * Pure freestanding implementation over GF(2^255 - 19) and the twisted
 * Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2 (mod p), backed by SHA-512
 * (`crypto/sha512.h`). Zero heap allocation, zero global mutable state,
 * stack-only scratch scrubbed via ScopeWipe.
 *
 * Enforces strict RFC 8032 §5.1.7 / non-malleability checks:
 *   - Canonical scalar S < L (rejects S >= L, e.g. S + L malleability).
 *   - Canonical field encodings y < p for both public key A and R, and
 *     rejects x == 0 with sign bit 1 (RFC 8032 §5.1.3).
 *   - Rejects identity and all small-order (torsion) public keys ([8]A == O).
 *   - Strict un-cofactored verification equation [S]B == R + [k]A.
 */

namespace duetos::crypto
{

inline constexpr u32 kEd25519PublicKeyBytes = 32;
inline constexpr u32 kEd25519SignatureBytes = 64;

/// Verify an RFC 8032 PureEd25519 signature `sig` (64 bytes: R || S) over
/// `msg` (`msg_len` bytes) under 32-byte compressed public key `pubkey`.
/// Fails closed (returns false) on null pointers, non-canonical encodings,
/// small-order public keys, or signature mismatch.
bool Ed25519Verify(const u8 pubkey[kEd25519PublicKeyBytes], const u8* msg, u32 msg_len,
                   const u8 sig[kEd25519SignatureBytes]);

/// Boot self-test: verifies RFC 8032 §7.1 TEST 1, 2, 3 plus tampered
/// signature/message, wrong public key, non-canonical S >= L (S + L),
/// non-canonical y >= p, x == 0 sign-bit-1, and identity/small-order
/// public key rejections.
void Ed25519SelfTest();

} // namespace duetos::crypto
