#pragma once

#include "util/types.h"

/*
 * DuetOS -- Bluetooth Security Manager cryptographic toolbox
 * (Core 5.4 Vol 3 Part H section 2.2) and LE Secure Connections P-256 ECDH.
 *
 * Byte order: every value in this header is in the SPECIFICATION order,
 * i.e. most-significant octet first, exactly as the spec's sample data
 * (Vol 3 Part H Appendix D) prints it. SMP PDUs carry the same values
 * least-significant octet first; smp.cpp reverses at the wire boundary.
 *
 * Primitives:
 *   - AES-128 is the kernel's crypto::AesEncryptBlock (reused).
 *   - AES-CMAC (RFC 4493) is implemented here on top of it. The kernel's
 *     only other CMAC lives inside the Wi-Fi EAPOL TU (EapolAes128Cmac);
 *     the Bluetooth stack does not link the 802.11 key-handshake module.
 *   - P-256 ECDH reuses net::ec for the curve constants and the strict
 *     SEC1 on-curve public-key validation (public data only). The field
 *     arithmetic and scalar multiplication are local and constant-time;
 *     net::ec only exports variable-time ECDSA verification, and TLS
 *     ECDHE uses X25519, so neither shares this code.
 *
 * Functions: e, f4, f5, f6, g2, ah (Secure Connections + RPA resolution),
 * c1, s1 (LE legacy pairing, used only when policy allows legacy).
 *
 * Timing: CMAC/AES are data-independent (subject to crypto::Aes itself).
 * The P-256 private-key paths (range check, scalar multiply, inversion)
 * have no branch or memory index that depends on the private key: fixed
 * 8x32-bit limbs, Montgomery multiplication with masked final subtraction,
 * a 256-step Montgomery ladder with masked swaps over the complete
 * Renes-Costello-Batina addition law. Only public data (peer key
 * validation, loop counters, the public inversion exponent, an identity
 * result) is branched on. This removes secret-dependent control flow and
 * indexing; it assumes the u32 x u32 -> u64 multiply is fixed-latency
 * (true on x86-64) and makes no wider microarchitectural claim.
 *
 * Threading: pure, reentrant. P256* functions use a few KB of stack,
 * dominated by the net::ec Curve/Point BigInts (~0.5 KB each); the
 * ladder's own scratch is under 1 KB and is wiped before returning.
 * One scalar multiply is ~7k field multiplications, so call from task
 * context, never from IRQ context.
 */

namespace duetos::net::bluetooth
{

inline constexpr u32 kSmpKeyBytes = 16u;
inline constexpr u32 kP256CoordBytes = 32u;

/// RFC 4493 AES-CMAC with a 128-bit key. `msg` may be null iff len == 0.
void SmpAesCmac(const u8 key[16], const u8* msg, u32 len, u8 out[16]);

/// Security function e (AES-128 encrypt of one block, spec byte order).
void SmpE(const u8 key[16], const u8 plaintext[16], u8 out[16]);

/// f4(U, V, X, Z) = AES-CMAC_X(U || V || Z), U/V are 256-bit X coords.
void SmpF4(const u8 u[32], const u8 v[32], const u8 x[16], u8 z, u8 out[16]);

/// f5(W, N1, N2, A1, A2) -> MacKey, LTK. A1/A2 are 56-bit {type, addr}.
void SmpF5(const u8 w[32], const u8 n1[16], const u8 n2[16], const u8 a1[7], const u8 a2[7], u8 mackey[16], u8 ltk[16]);

/// f6(W, N1, N2, R, IOcap, A1, A2) = AES-CMAC_W(N1||N2||R||IOcap||A1||A2).
void SmpF6(const u8 w[16], const u8 n1[16], const u8 n2[16], const u8 r[16], const u8 iocap[3], const u8 a1[7],
           const u8 a2[7], u8 out[16]);

/// g2(U, V, X, Y) numeric-comparison value: (CMAC_X(U||V||Y) mod 2^32)
/// mod 10^6, a six-digit decimal the user compares on both devices.
u32 SmpG2(const u8 u[32], const u8 v[32], const u8 x[16], const u8 y[16]);

/// ah(k, r) random-address hash: e(k, 0^104 || r) mod 2^24.
void SmpAh(const u8 irk[16], const u8 r[3], u8 out[3]);

/// True iff the resolvable private address `rpa` (6 bytes, MSB first)
/// was generated from `irk`.
bool SmpResolveRpa(const u8 irk[16], const u8 rpa[6]);

/// Legacy confirm value c1 (k = TK). `preq`/`pres` are the 7-byte pairing
/// request/response PDUs in spec order (MSB first = last wire byte).
void SmpC1(const u8 k[16], const u8 r[16], const u8 preq[7], const u8 pres[7], u8 iat, u8 rat, const u8 ia[6],
           const u8 ra[6], u8 out[16]);

/// Legacy short-term key s1(k, r1, r2) = e(k, r1[LS 64] || r2[LS 64]).
void SmpS1(const u8 k[16], const u8 r1[16], const u8 r2[16], u8 out[16]);

/// Constant-time 16-byte compare.
bool SmpEqual16(const u8 a[16], const u8 b[16]);

/// Reverse `n` bytes from `src` into `dst` (wire LE <-> spec BE). `dst`
/// and `src` must not overlap.
void SmpReverse(u8* dst, const u8* src, u32 n);

// ---- P-256 (secp256r1) ECDH ------------------------------------------------

struct P256PublicKey
{
    u8 x[kP256CoordBytes]; // big-endian
    u8 y[kP256CoordBytes]; // big-endian
};

/// True iff `priv` (big-endian) is in [1, n-1].
bool P256PrivateKeyValid(const u8 priv[32]);

/// Q = d * G. Returns false if `priv` is out of range.
bool P256DerivePublicKey(const u8 priv[32], P256PublicKey* out);

/// True iff `pub` is a valid affine point on P-256 (not the identity).
bool P256PublicKeyValid(const P256PublicKey& pub);

/// DHKey = x(d * Q_peer). Validates the peer key first (invalid-curve
/// attack defence, CVE-2018-5383) and fails if the result is the identity.
bool P256Ecdh(const u8 priv[32], const P256PublicKey& peer, u8 dhkey[32]);

} // namespace duetos::net::bluetooth
