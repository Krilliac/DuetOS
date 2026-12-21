#pragma once

#include "util/types.h"

// NIST P-256 (secp256r1) ECDH, the key-agreement primitive for the TLS `secp256r1` named group (RFC 8422 / RFC 8446).
// Constant-time with respect to the private scalar: fixed-iteration double-and-add-always over the Renes-Costello-
// Batina complete projective formulas (a = -3, no exceptional cases), 8x32-bit Montgomery limbs with u64 products (no
// __int128), masked selects. Peer points are fully validated (uncompressed, coordinates < p, on the curve). This is
// deliberately separate from net/ec.cpp, whose variable-time BigInt arithmetic is acceptable only for verification
// over public data.
// GAP: the constant-time property is by construction (no secret-dependent branch or index), not measured - there is
// no timing-distribution test of P256Ecdh yet.
//
// Wire formats: private scalar = 32-byte big-endian in [1, n-1]; public point = 0x04 || X(32) || Y(32), big-endian;
// shared secret = the 32-byte big-endian X coordinate (RFC 8422 5.10, RFC 8446 7.4.2).

namespace duetos::crypto
{

/// True iff `priv` (32-byte big-endian) is in [1, n-1].
bool P256PrivateIsValid(const u8 priv[32]);

/// True iff `pub` is an uncompressed point 0x04||X||Y with X, Y < p that satisfies y^2 = x^3 - 3x + b.
bool P256PointIsValid(const u8 pub[65]);

/// pub = priv * G. Returns false (pub untouched) when `priv` is not in [1, n-1].
bool P256PublicKey(const u8 priv[32], u8 pub[65]);

/// shared_x = x(priv * peer). Returns false (shared_x untouched) when `priv` is out of range or `peer` is not a valid
/// curve point. Secret temporaries are wiped on every exit.
bool P256Ecdh(const u8 priv[32], const u8 peer[65], u8 shared_x[32]);

/// Constant-time reduction of a 40-byte big-endian integer modulo the group order n.
void P256ScalarReduce40(const u8 in[40], u8 out[32]);

/// out = scalar * point (uncompressed). Returns false when `scalar` is not in [1, n-1], `point` is invalid, or the
/// result is the point at infinity. Secret temporaries are wiped on every exit.
bool P256PointMul(const u8 scalar[32], const u8 point[65], u8 out[65]);

/// out = a + b (uncompressed). Returns false if either point is invalid or the sum is the point at infinity.
bool P256PointAdd(const u8 a[65], const u8 b[65], u8 out[65]);

/// out = a - b (uncompressed). Returns false if either point is invalid or the difference is the point at infinity.
bool P256PointSub(const u8 a[65], const u8 b[65], u8 out[65]);

} // namespace duetos::crypto
