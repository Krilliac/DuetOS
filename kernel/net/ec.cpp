#include "net/ec.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/bigint.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "util/compiler.h"

/*
 * ECDSA verification over NIST P-256 / P-384. See ec.h for scope and
 * the security posture (verify-only, public data, fail-closed).
 *
 * Implementation notes:
 *   - Field arithmetic is BigInt mod p. The bigint is 4096 bits wide, so
 *     a 384-bit product (768 bits) never overflows BigIntMul.
 *   - Modular inverse uses Fermat: a^(p-2) mod p (p prime). Slower than
 *     extended-Euclid but we only do a handful per verify, all on public
 *     data, so it is fine.
 *   - Points live in Jacobian projective coords (X, Y, Z) with the affine
 *     mapping x = X/Z^2, y = Y/Z^3. Add/double avoid per-step inversion;
 *     a single inversion converts back to affine at the end of the scalar
 *     multiply. This is the standard SEC1 add/double.
 *   - ECDSA-Verify follows FIPS 186-4 §4.1.4 / SEC1 §4.1.4 exactly:
 *     range-check r,s; e = leftmost bits of hash; w = s^-1 mod n;
 *     u1 = e*w mod n; u2 = r*w mod n; R = u1*G + u2*Q; accept iff
 *     R.x mod n == r.
 */

namespace duetos::net::ec
{

using duetos::crypto::BigInt;

namespace
{

// --- Curve constants (FIPS 186-4 D.1.2; cross-checked vs OpenSSL). ----------

constexpr u8 kEcP256P[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr u8 kEcP256A[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc};
constexpr u8 kEcP256B[32] = {0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd,
                             0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
                             0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b};
constexpr u8 kEcP256N[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                             0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
constexpr u8 kEcP256Gx[32] = {0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6,
                              0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb,
                              0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96};
constexpr u8 kEcP256Gy[32] = {0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb,
                              0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31,
                              0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};

constexpr u8 kEcP384P[48] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff};
constexpr u8 kEcP384A[48] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xfc};
constexpr u8 kEcP384B[48] = {0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b,
                             0xe3, 0xf8, 0x2d, 0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12,
                             0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d,
                             0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef};
constexpr u8 kEcP384N[48] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
                             0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};
constexpr u8 kEcP384Gx[48] = {0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e,
                              0xf3, 0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98,
                              0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d,
                              0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7};
constexpr u8 kEcP384Gy[48] = {0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf,
                              0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c,
                              0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce,
                              0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f};

// NIST P-521 (secp521r1) domain parameters (FIPS 186-4 D.1.2.5 / SEC2).
// Field prime p = 2^521 - 1 (Mersenne prime, 66 bytes big-endian).
constexpr u8 kEcP521P[66] = {0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr u8 kEcP521A[66] = {0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc};
constexpr u8 kEcP521B[66] = {0x00, 0x51, 0x95, 0x3e, 0xb9, 0x61, 0x8e, 0x1c, 0x9a, 0x1f, 0x92, 0x9a, 0x21, 0xa0,
                             0xb6, 0x85, 0x40, 0xee, 0xa2, 0xda, 0x72, 0x5b, 0x99, 0xb3, 0x15, 0xf3, 0xb8, 0xb4,
                             0x89, 0x91, 0x8e, 0xf1, 0x09, 0xe1, 0x56, 0x19, 0x39, 0x51, 0xec, 0x7e, 0x93, 0x7b,
                             0x16, 0x52, 0xc0, 0xbd, 0x3b, 0xb1, 0xbf, 0x07, 0x35, 0x73, 0xdf, 0x88, 0x3d, 0x2c,
                             0x34, 0xf1, 0xef, 0x45, 0x1f, 0xd4, 0x6b, 0x50, 0x3f, 0x00};
constexpr u8 kEcP521N[66] = {0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b,
                             0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c,
                             0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09};
constexpr u8 kEcP521Gx[66] = {0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66,
                              0x23, 0x95, 0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28,
                              0xaf, 0x60, 0x6b, 0x4d, 0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28,
                              0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff, 0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a,
                              0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5, 0xbd, 0x66};
constexpr u8 kEcP521Gy[66] = {0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4,
                              0x2c, 0x7d, 0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf,
                              0xbd, 0x17, 0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40,
                              0xc5, 0x50, 0xb9, 0x01, 0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72,
                              0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76, 0x9f, 0xd1, 0x66, 0x50};

// ---------------------------------------------------------------------------
// Dedicated NIST P-521 Mersenne-prime field arithmetic (p = 2^521 - 1).
//
// Representation: 18 unsigned u64 limbs in radix 2^29:
//   - limbs 0..16 hold 29 bits each (mask = 2^29 - 1)
//   - limb 17 holds 28 bits (mask = 2^28 - 1)
//   - total = 17 * 29 + 28 = 521 bits.
//
// Because 2^521 == 1 (mod p), 2^(29*18) = 2^522 == 2 (mod p). Every wrapped
// product term a[i]*b[j] with i + j >= 18 simply accumulates with weight 2
// into limb (i + j - 18). The maximum unreduced limb sum is at most
// 35 * (2^29)^2 < 2^63.2 < 2^64, so multiplication needs no 128-bit types and
// stays portable across freestanding Clang and native MSVC.
// ---------------------------------------------------------------------------

constexpr u64 kMask29 = (1ull << 29) - 1ull;
constexpr u64 kMask28 = (1ull << 28) - 1ull;

struct Fe521
{
    u64 v[18];
};

struct Jac521
{
    Fe521 x;
    Fe521 y;
    Fe521 z;
};

void Fe521Carry(Fe521& f)
{
    for (u32 i = 0; i < 17; ++i)
    {
        const u64 c = f.v[i] >> 29;
        f.v[i] &= kMask29;
        f.v[i + 1] += c;
    }
    // Bit 28 of limb 17 is bit 17*29 + 28 = 521 -> 2^521 == 1 (mod p).
    const u64 top_c = f.v[17] >> 28;
    f.v[17] &= kMask28;
    f.v[0] += top_c;
    const u64 c0 = f.v[0] >> 29;
    f.v[0] &= kMask29;
    f.v[1] += c0;
}

// is_p - 1 wraps to the keep mask on purpose.
DUETOS_NO_SANITIZE_UWRAP void Fe521Canonicalize(Fe521& f)
{
    Fe521Carry(f);
    Fe521Carry(f);
    // f is now in [0, 2^521 - 1] = [0, p]. Map p -> 0 without branching.
    u64 c = (f.v[0] + 1ull) >> 29;
    for (u32 i = 1; i < 17; ++i)
        c = (f.v[i] + c) >> 29;
    const u64 is_p = (f.v[17] + c) >> 28; // 1 iff f == p, else 0
    const u64 keep = duetos::crypto::ConstTimeBarrierU64(is_p - 1ull);
    for (u32 i = 0; i < 18; ++i)
        f.v[i] &= keep;
}

bool Fe521IsZero(const Fe521& a)
{
    Fe521 t = a;
    Fe521Canonicalize(t);
    u64 acc = 0;
    for (u32 i = 0; i < 18; ++i)
        acc |= t.v[i];
    return duetos::crypto::ConstTimeBarrierU64(acc) == 0;
}

void Fe521Add(Fe521& out, const Fe521& a, const Fe521& b)
{
    Fe521 r{};
    for (u32 i = 0; i < 18; ++i)
        r.v[i] = a.v[i] + b.v[i];
    Fe521Carry(r);
    out = r;
}

void Fe521Sub(Fe521& out, const Fe521& a, const Fe521& b)
{
    Fe521 r{};
    // Add 4*p (== 0 mod p) limbwise so subtraction never underflows.
    for (u32 i = 0; i < 17; ++i)
        r.v[i] = (a.v[i] + 4ull * kMask29) - b.v[i];
    r.v[17] = (a.v[17] + 4ull * kMask28) - b.v[17];
    Fe521Carry(r);
    out = r;
}

void Fe521Mul(Fe521& out, const Fe521& a, const Fe521& b)
{
    u64 t[18] = {};
    for (u32 i = 0; i < 18; ++i)
    {
        const u64 ai = a.v[i];
        const u64 ai2 = ai * 2ull;
        for (u32 j = 0; j < 18; ++j)
        {
            const u32 idx = i + j;
            if (idx < 18)
                t[idx] += ai * b.v[j];
            else
                t[idx - 18] += ai2 * b.v[j];
        }
    }
    Fe521 r{};
    for (u32 i = 0; i < 17; ++i)
    {
        const u64 c = t[i] >> 29;
        r.v[i] = t[i] & kMask29;
        t[i + 1] += c;
    }
    const u64 top_c = t[17] >> 28;
    r.v[17] = t[17] & kMask28;
    r.v[0] += top_c;
    const u64 c0 = r.v[0] >> 29;
    r.v[0] &= kMask29;
    r.v[1] += c0;
    const u64 c1 = r.v[1] >> 29;
    r.v[1] &= kMask29;
    r.v[2] += c1;
    out = r;
}

inline void Fe521Sqr(Fe521& out, const Fe521& a)
{
    Fe521Mul(out, a, a);
}

// Compute a^(2^521 - 3) mod (2^521 - 1) using a fixed addition chain.
// 2^521 - 3 = (2^519 - 1) * 4 + 1; 519 = 512 + 4 + 2 + 1.
void Fe521Inv(Fe521& out, const Fe521& a)
{
    auto sqr_n = [](Fe521& x, u32 n)
    {
        for (u32 i = 0; i < n; ++i)
            Fe521Sqr(x, x);
    };

    Fe521 e1 = a;
    Fe521 t = e1;
    sqr_n(t, 1);
    Fe521 e2{};
    Fe521Mul(e2, t, e1); // a^(2^2 - 1)

    t = e2;
    sqr_n(t, 2);
    Fe521 e4{};
    Fe521Mul(e4, t, e2); // a^(2^4 - 1)

    t = e4;
    sqr_n(t, 4);
    Fe521 e8{};
    Fe521Mul(e8, t, e4);

    t = e8;
    sqr_n(t, 8);
    Fe521 e16{};
    Fe521Mul(e16, t, e8);

    t = e16;
    sqr_n(t, 16);
    Fe521 e32{};
    Fe521Mul(e32, t, e16);

    t = e32;
    sqr_n(t, 32);
    Fe521 e64{};
    Fe521Mul(e64, t, e32);

    t = e64;
    sqr_n(t, 64);
    Fe521 e128{};
    Fe521Mul(e128, t, e64);

    t = e128;
    sqr_n(t, 128);
    Fe521 e256{};
    Fe521Mul(e256, t, e128);

    t = e256;
    sqr_n(t, 256);
    Fe521 e512{};
    Fe521Mul(e512, t, e256);

    t = e512;
    sqr_n(t, 4);
    Fe521Mul(t, t, e4); // 516
    sqr_n(t, 2);
    Fe521Mul(t, t, e2); // 518
    sqr_n(t, 1);
    Fe521Mul(t, t, e1); // 519: a^(2^519 - 1)

    sqr_n(t, 2);
    Fe521Mul(out, t, e1); // a^(2^521 - 3)
    Fe521Canonicalize(out);
}

// Modular square root mod p = 2^521 - 1: (p + 1) / 4 = 2^519.
void Fe521Sqrt(Fe521& out, const Fe521& a)
{
    Fe521 r = a;
    for (u32 i = 0; i < 519; ++i)
        Fe521Sqr(r, r);
    Fe521Canonicalize(r);
    out = r;
}

void Fe521FromBigInt(Fe521& out, const BigInt& bi)
{
    out = Fe521{};
    for (u32 bit = 0; bit < 521; ++bit)
    {
        const u32 w = bit / 32u;
        const u32 wb = bit % 32u;
        const u64 b = (w < bi.used) ? static_cast<u64>((bi.limbs[w] >> wb) & 1u) : 0ull;
        out.v[bit / 29u] |= (b << (bit % 29u));
    }
    Fe521Canonicalize(out);
}

void Fe521ToBigInt(BigInt* out, const Fe521& in)
{
    Fe521 c = in;
    Fe521Canonicalize(c);
    duetos::crypto::BigIntZero(out);
    for (u32 bit = 0; bit < 521; ++bit)
    {
        const u32 b = static_cast<u32>((c.v[bit / 29u] >> (bit % 29u)) & 1ull);
        out->limbs[bit / 32u] |= (b << (bit % 32u));
    }
    out->used = 17;
    while (out->used > 0 && out->limbs[out->used - 1] == 0)
        --out->used;
}

void Jac521SetInfinity(Jac521& q)
{
    q = Jac521{};
    q.x.v[0] = 1;
    q.y.v[0] = 1;
}

void Jac521FromAffine(Jac521& q, const Point& p)
{
    Fe521FromBigInt(q.x, p.x);
    Fe521FromBigInt(q.y, p.y);
    q.z = Fe521{};
    q.z.v[0] = 1;
}

// Point doubling on P-521 (a = -3 mod p): M = 3*(X - Z^2)*(X + Z^2).
void Jac521Double(Jac521& out, const Jac521& in)
{
    if (Fe521IsZero(in.z) || Fe521IsZero(in.y))
    {
        Jac521SetInfinity(out);
        return;
    }

    Fe521 yy{}, yyyy{}, zz{}, s{}, m{}, t1{}, t2{};
    Fe521Sqr(yy, in.y);
    Fe521Sqr(yyyy, yy);
    Fe521Sqr(zz, in.z);

    // S = 4 * X * YY
    Fe521Mul(s, in.x, yy);
    Fe521Add(s, s, s);
    Fe521Add(s, s, s);

    // M = 3 * (X - ZZ) * (X + ZZ)
    Fe521Sub(t1, in.x, zz);
    Fe521Add(t2, in.x, zz);
    Fe521Mul(m, t1, t2);
    Fe521Add(t1, m, m);
    Fe521Add(m, t1, m);

    // X3 = M^2 - 2*S
    Fe521Sqr(t1, m);
    Fe521Add(t2, s, s);
    Fe521Sub(out.x, t1, t2);

    // Y3 = M*(S - X3) - 8*YYYY
    Fe521Sub(t1, s, out.x);
    Fe521Mul(t1, m, t1);
    Fe521Add(t2, yyyy, yyyy);
    Fe521Add(t2, t2, t2);
    Fe521Add(t2, t2, t2);
    Fe521Sub(out.y, t1, t2);

    // Z3 = 2 * Y * Z
    Fe521Mul(t1, in.y, in.z);
    Fe521Add(out.z, t1, t1);
}

void Jac521Add(Jac521& out, const Jac521& p1, const Jac521& p2)
{
    if (Fe521IsZero(p1.z))
    {
        out = p2;
        return;
    }
    if (Fe521IsZero(p2.z))
    {
        out = p1;
        return;
    }

    Fe521 z1z1{}, z2z2{}, u1{}, u2{}, s1{}, s2{}, tmp{};
    Fe521Sqr(z1z1, p1.z);
    Fe521Sqr(z2z2, p2.z);
    Fe521Mul(u1, p1.x, z2z2);
    Fe521Mul(u2, p2.x, z1z1);
    Fe521Mul(tmp, p2.z, z2z2);
    Fe521Mul(s1, p1.y, tmp);
    Fe521Mul(tmp, p1.z, z1z1);
    Fe521Mul(s2, p2.y, tmp);

    Fe521 h{}, r{};
    Fe521Sub(h, u2, u1);
    Fe521Sub(r, s2, s1);

    if (Fe521IsZero(h))
    {
        if (Fe521IsZero(r))
        {
            Jac521Double(out, p1);
            return;
        }
        Jac521SetInfinity(out);
        return;
    }

    Fe521 hh{}, hhh{}, u1hh{}, t1{}, t2{};
    Fe521Sqr(hh, h);
    Fe521Mul(hhh, hh, h);
    Fe521Mul(u1hh, u1, hh);

    Fe521Sqr(t1, r);
    Fe521Sub(t1, t1, hhh);
    Fe521Add(t2, u1hh, u1hh);
    Fe521Sub(out.x, t1, t2);

    Fe521Sub(t1, u1hh, out.x);
    Fe521Mul(t1, r, t1);
    Fe521Mul(t2, s1, hhh);
    Fe521Sub(out.y, t1, t2);

    Fe521Mul(t1, p1.z, p2.z);
    Fe521Mul(out.z, t1, h);
}

bool Jac521ToAffine(Point* out, const Jac521& q)
{
    if (Fe521IsZero(q.z))
    {
        out->infinity = true;
        return false;
    }
    Fe521 zinv{}, zinv2{}, zinv3{}, ax{}, ay{};
    Fe521Inv(zinv, q.z);
    Fe521Sqr(zinv2, zinv);
    Fe521Mul(zinv3, zinv2, zinv);
    Fe521Mul(ax, q.x, zinv2);
    Fe521Mul(ay, q.y, zinv3);
    Fe521ToBigInt(&out->x, ax);
    Fe521ToBigInt(&out->y, ay);
    out->infinity = false;
    return true;
}

// Simultaneous linear combination u1*G + u2*Q on P-521 via Shamir's trick.
bool LinCombP521(Point* out, const BigInt& u1, const Point& g, const BigInt& u2, const Point& q)
{
    [[maybe_unused]] constexpr u32 kP521MaxLimbs = 17;
    KASSERT(u1.used <= kP521MaxLimbs && u2.used <= kP521MaxLimbs, "net/ec",
            "LinCombP521: scalar wider than P-521 (unreduced?)");

    Jac521 jg{}, jq{}, jgq{};
    Jac521FromAffine(jg, g);
    Jac521FromAffine(jq, q);
    Jac521Add(jgq, jg, jq);

    Jac521 acc{};
    Jac521SetInfinity(acc);
    for (i32 bit = 520; bit >= 0; --bit)
    {
        Jac521 dbl{};
        Jac521Double(dbl, acc);
        acc = dbl;

        const u32 w = static_cast<u32>(bit) / 32u;
        const u32 wb = static_cast<u32>(bit) % 32u;
        const u32 b1 = (w < u1.used) ? ((u1.limbs[w] >> wb) & 1u) : 0u;
        const u32 b2 = (w < u2.used) ? ((u2.limbs[w] >> wb) & 1u) : 0u;
        if (b1 != 0 && b2 != 0)
        {
            Jac521 sum{};
            Jac521Add(sum, acc, jgq);
            acc = sum;
        }
        else if (b1 != 0)
        {
            Jac521 sum{};
            Jac521Add(sum, acc, jg);
            acc = sum;
        }
        else if (b2 != 0)
        {
            Jac521 sum{};
            Jac521Add(sum, acc, jq);
            acc = sum;
        }
    }
    return Jac521ToAffine(out, acc);
}

// --- Field arithmetic mod p (all operands assumed already < p, except as
//     noted; results reduced into [0, p)). -----------------------------------

// out = (a + b) mod p.  a,b < p so a+b < 2p; one conditional subtract.
void FpAdd(BigInt* out, const BigInt& a, const BigInt& b, const BigInt& p)
{
    BigInt t{};
    duetos::crypto::BigIntAdd(&t, a, b);
    if (duetos::crypto::BigIntCompare(t, p) >= 0)
    {
        BigInt r{};
        duetos::crypto::BigIntSub(&r, t, p);
        duetos::crypto::BigIntCopy(out, r);
    }
    else
    {
        duetos::crypto::BigIntCopy(out, t);
    }
}

// out = (a - b) mod p.  Adds p first when a < b to keep the unsigned
// bigint non-negative (its Sub asserts on underflow).
void FpSub(BigInt* out, const BigInt& a, const BigInt& b, const BigInt& p)
{
    BigInt r{};
    if (duetos::crypto::BigIntCompare(a, b) >= 0)
    {
        duetos::crypto::BigIntSub(&r, a, b);
    }
    else
    {
        BigInt t{};
        duetos::crypto::BigIntAdd(&t, a, p);
        duetos::crypto::BigIntSub(&r, t, b);
    }
    duetos::crypto::BigIntCopy(out, r);
}

// out = (a * b) mod p.  The full product fits in the 4096-bit bigint.
void FpMul(BigInt* out, const BigInt& a, const BigInt& b, const BigInt& p)
{
    BigInt prod{};
    duetos::crypto::BigIntMul(&prod, a, b);
    duetos::crypto::BigIntMod(out, prod, p);
}

// out = a^-1 mod p via Fermat's little theorem: a^(p-2) mod p (p prime).
void FpInv(BigInt* out, const BigInt& a, const BigInt& p)
{
    BigInt two{};
    duetos::crypto::BigIntZero(&two);
    two.limbs[0] = 2;
    two.used = 1;
    BigInt pm2{};
    duetos::crypto::BigIntSub(&pm2, p, two);
    duetos::crypto::BigIntModExp(out, a, pm2, p);
}

// --- Jacobian point ops (x = X/Z^2, y = Y/Z^3). Z==0 marks infinity. --------

struct Jacobian
{
    BigInt x;
    BigInt y;
    BigInt z; // z == 0  <=>  point at infinity
};

bool JacIsInfinity(const Jacobian& q)
{
    return duetos::crypto::BigIntIsZero(q.z);
}

void JacSetInfinity(Jacobian* q)
{
    duetos::crypto::BigIntZero(&q->x);
    q->x.limbs[0] = 1;
    q->x.used = 1;
    duetos::crypto::BigIntZero(&q->y);
    q->y.limbs[0] = 1;
    q->y.used = 1;
    duetos::crypto::BigIntZero(&q->z);
}

void JacFromAffine(Jacobian* out, const Point& p)
{
    duetos::crypto::BigIntCopy(&out->x, p.x);
    duetos::crypto::BigIntCopy(&out->y, p.y);
    duetos::crypto::BigIntZero(&out->z);
    out->z.limbs[0] = 1;
    out->z.used = 1;
}

// Point doubling: out = 2*in (SEC1 / standard a-general formulas).
void JacDouble(Jacobian* out, const Jacobian& in, const BigInt& a, const BigInt& p)
{
    if (JacIsInfinity(in) || duetos::crypto::BigIntIsZero(in.y))
    {
        JacSetInfinity(out);
        return;
    }

    BigInt xx{}, yy{}, yyyy{}, zz{}, s{}, m{}, t{}, tmp{}, tmp2{};

    FpMul(&yy, in.y, in.y, p); // YY = Y^2
    FpMul(&yyyy, yy, yy, p);   // YYYY = YY^2
    FpMul(&zz, in.z, in.z, p); // ZZ = Z^2
    FpMul(&xx, in.x, in.x, p); // XX = X^2

    // S = 4 * X * YY
    FpMul(&s, in.x, yy, p);
    FpAdd(&s, s, s, p);
    FpAdd(&s, s, s, p);

    // M = 3*XX + a*ZZ^2
    BigInt zz2{};
    FpMul(&zz2, zz, zz, p); // ZZ^2 = Z^4
    FpMul(&tmp, a, zz2, p); // a*Z^4
    FpAdd(&m, xx, xx, p);
    FpAdd(&m, m, xx, p);  // 3*XX
    FpAdd(&m, m, tmp, p); // + a*Z^4

    // X3 = M^2 - 2*S
    FpMul(&t, m, m, p);
    FpAdd(&tmp, s, s, p); // 2S
    FpSub(&out->x, t, tmp, p);

    // Y3 = M*(S - X3) - 8*YYYY
    FpSub(&tmp, s, out->x, p);
    FpMul(&tmp2, m, tmp, p);
    BigInt eight_yyyy{};
    FpAdd(&eight_yyyy, yyyy, yyyy, p);             // 2
    FpAdd(&eight_yyyy, eight_yyyy, eight_yyyy, p); // 4
    FpAdd(&eight_yyyy, eight_yyyy, eight_yyyy, p); // 8
    FpSub(&out->y, tmp2, eight_yyyy, p);

    // Z3 = 2 * Y * Z
    FpMul(&tmp, in.y, in.z, p);
    FpAdd(&out->z, tmp, tmp, p);
}

// Point addition: out = p1 + p2 (general Jacobian, "add-2007-bl" shape).
// Handles the infinity and doubling special cases.
void JacAdd(Jacobian* out, const Jacobian& p1, const Jacobian& p2, const BigInt& a, const BigInt& p)
{
    if (JacIsInfinity(p1))
    {
        duetos::crypto::BigIntCopy(&out->x, p2.x);
        duetos::crypto::BigIntCopy(&out->y, p2.y);
        duetos::crypto::BigIntCopy(&out->z, p2.z);
        return;
    }
    if (JacIsInfinity(p2))
    {
        duetos::crypto::BigIntCopy(&out->x, p1.x);
        duetos::crypto::BigIntCopy(&out->y, p1.y);
        duetos::crypto::BigIntCopy(&out->z, p1.z);
        return;
    }

    BigInt z1z1{}, z2z2{}, u1{}, u2{}, s1{}, s2{}, tmp{};
    FpMul(&z1z1, p1.z, p1.z, p); // Z1Z1 = Z1^2
    FpMul(&z2z2, p2.z, p2.z, p); // Z2Z2 = Z2^2
    FpMul(&u1, p1.x, z2z2, p);   // U1 = X1*Z2Z2
    FpMul(&u2, p2.x, z1z1, p);   // U2 = X2*Z1Z1
    FpMul(&tmp, p2.z, z2z2, p);  // Z2^3
    FpMul(&s1, p1.y, tmp, p);    // S1 = Y1*Z2^3
    FpMul(&tmp, p1.z, z1z1, p);  // Z1^3
    FpMul(&s2, p2.y, tmp, p);    // S2 = Y2*Z1^3

    BigInt h{}, r{};
    FpSub(&h, u2, u1, p); // H = U2 - U1
    FpSub(&r, s2, s1, p); // r = S2 - S1

    if (duetos::crypto::BigIntIsZero(h))
    {
        if (duetos::crypto::BigIntIsZero(r))
        {
            JacDouble(out, p1, a, p); // same point -> double
            return;
        }
        JacSetInfinity(out); // p1 == -p2 -> infinity
        return;
    }

    BigInt hh{}, hhh{}, u1hh{}, t1{}, t2{};
    FpMul(&hh, h, h, p);     // HH = H^2
    FpMul(&hhh, hh, h, p);   // HHH = H^3
    FpMul(&u1hh, u1, hh, p); // U1*HH

    // X3 = r^2 - HHH - 2*U1*HH
    FpMul(&t1, r, r, p);
    FpSub(&t1, t1, hhh, p);
    FpAdd(&t2, u1hh, u1hh, p);
    FpSub(&out->x, t1, t2, p);

    // Y3 = r*(U1*HH - X3) - S1*HHH
    FpSub(&t1, u1hh, out->x, p);
    FpMul(&t1, r, t1, p);
    FpMul(&t2, s1, hhh, p);
    FpSub(&out->y, t1, t2, p);

    // Z3 = Z1*Z2*H
    FpMul(&t1, p1.z, p2.z, p);
    FpMul(&out->z, t1, h, p);
}

// Convert a Jacobian point back to affine: x = X/Z^2, y = Y/Z^3. Returns
// false for the point at infinity (no affine representation).
bool JacToAffine(Point* out, const Jacobian& q, const BigInt& p)
{
    if (JacIsInfinity(q))
    {
        out->infinity = true;
        return false;
    }
    BigInt zinv{}, zinv2{}, zinv3{};
    FpInv(&zinv, q.z, p);
    FpMul(&zinv2, zinv, zinv, p);
    FpMul(&zinv3, zinv2, zinv, p);
    FpMul(&out->x, q.x, zinv2, p);
    FpMul(&out->y, q.y, zinv3, p);
    out->infinity = false;
    return true;
}

// Scalar multiply: out = k * P (affine -> affine), double-and-add over the
// bits of k, MSB first. Variable-time (public data only). Returns false if
// the result is the point at infinity.
bool ScalarMul(Point* out, const BigInt& k, const Point& base, const BigInt& a, const BigInt& p)
{
    Jacobian acc{};
    JacSetInfinity(&acc);
    Jacobian basej{};
    JacFromAffine(&basej, base);

    // Walk bits from the most significant set bit down. Bounding the start
    // at k.used*32 (instead of the full 4096-bit width) is the difference
    // between ~256/384 doublings and ~4096 — the latter trips the boot
    // soft-lockup watchdog under TCG. k.used == 0 means k == 0 -> infinity.
    if (k.used == 0)
        return JacToAffine(out, acc, p);

    // Defensive backstop: a correctly reduced scalar (k < n) walks at most
    // n's bit length of doublings (256 for P-256, 384 for P-384). The
    // bound below (k.used * 32) is the populated width and is what the
    // loop actually iterates; the KASSERT pins it to a sane ceiling so a
    // future caller that forgets to reduce k mod n trips here instead of
    // pinning the CPU. kMaxScalarBits covers any supported curve with
    // generous slack and never fires on the reduced ECDSA-verify inputs.
    [[maybe_unused]] constexpr u32 kMaxScalarLimbs = 17; // covers up to 521-bit (17 x 32-bit) scalars
    KASSERT(k.used <= kMaxScalarLimbs, "net/ec", "ScalarMul: scalar wider than any supported curve (unreduced?)");

    for (i32 limb = static_cast<i32>(k.used) - 1; limb >= 0; --limb)
    {
        for (i32 bit = 31; bit >= 0; --bit)
        {
            Jacobian dbl{};
            JacDouble(&dbl, acc, a, p);
            acc = dbl;
            if ((k.limbs[limb] >> bit) & 1u)
            {
                Jacobian sum{};
                JacAdd(&sum, acc, basej, a, p);
                acc = sum;
            }
        }
    }
    return JacToAffine(out, acc, p);
}

// Linear combination out = u1*G + u2*Q (the ECDSA verify core). Computed
// as two scalar multiplies plus one add — Shamir's trick would be faster
// but this path is not hot.
bool LinComb(Point* out, const BigInt& u1, const Point& g, const BigInt& u2, const Point& q, const BigInt& a,
             const BigInt& p)
{
    Point p1{}, p2{};
    const bool ok1 = ScalarMul(&p1, u1, g, a, p);
    const bool ok2 = ScalarMul(&p2, u2, q, a, p);

    Jacobian j1{}, j2{};
    if (ok1)
        JacFromAffine(&j1, p1);
    else
        JacSetInfinity(&j1);
    if (ok2)
        JacFromAffine(&j2, p2);
    else
        JacSetInfinity(&j2);

    Jacobian sum{};
    JacAdd(&sum, j1, j2, a, p);
    return JacToAffine(out, sum, p);
}

// Load a curve's domain parameters into the resolved Curve struct.
bool LoadCurve(Curve* out, CurveId id, const u8* p_be, const u8* a_be, const u8* b_be, const u8* n_be, const u8* gx_be,
               const u8* gy_be, u32 nbytes, u32 nbits)
{
    if (out == nullptr)
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&out->p, p_be, nbytes))
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&out->a, a_be, nbytes))
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&out->b, b_be, nbytes))
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&out->n, n_be, nbytes))
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&out->g.x, gx_be, nbytes))
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&out->g.y, gy_be, nbytes))
        return false;
    out->g.infinity = false;
    out->field_bytes = nbytes;
    out->field_bits = nbits;
    out->id = id;
    return true;
}

} // namespace

bool GetCurve(CurveId id, Curve* out)
{
    switch (id)
    {
    case CurveId::P256:
        return LoadCurve(out, CurveId::P256, kEcP256P, kEcP256A, kEcP256B, kEcP256N, kEcP256Gx, kEcP256Gy, 32, 256);
    case CurveId::P384:
        return LoadCurve(out, CurveId::P384, kEcP384P, kEcP384A, kEcP384B, kEcP384N, kEcP384Gx, kEcP384Gy, 48, 384);
    case CurveId::P521:
        return LoadCurve(out, CurveId::P521, kEcP521P, kEcP521A, kEcP521B, kEcP521N, kEcP521Gx, kEcP521Gy, 66, 521);
    }
    return false;
}

bool ParsePublicKey(const Curve& curve, const u8* point, u32 len, Point* out)
{
    if (point == nullptr || out == nullptr || len == 0 || curve.field_bytes == 0)
        return false;

    const u8 form = point[0];
    if (form == 0x04)
    {
        // SEC1 uncompressed: 0x04 || X(field_bytes) || Y(field_bytes).
        if (len != 1u + 2u * curve.field_bytes)
            return false;

        const u8* xb = point + 1;
        const u8* yb = point + 1 + curve.field_bytes;
        BigInt x{};
        BigInt y{};
        if (!duetos::crypto::BigIntFromBytesBE(&x, xb, curve.field_bytes))
            return false;
        if (!duetos::crypto::BigIntFromBytesBE(&y, yb, curve.field_bytes))
            return false;

        // Coordinates must be in [0, p).
        if (duetos::crypto::BigIntCompare(x, curve.p) >= 0)
            return false;
        if (duetos::crypto::BigIntCompare(y, curve.p) >= 0)
            return false;

        // On-curve check: y^2 == x^3 + a*x + b (mod p).
        if (curve.id == CurveId::P521)
        {
            Fe521 fx{}, fy{}, fb{}, lhs{}, x2{}, x3{}, three_x{}, rhs{}, diff{};
            Fe521FromBigInt(fx, x);
            Fe521FromBigInt(fy, y);
            Fe521FromBigInt(fb, curve.b);
            Fe521Sqr(lhs, fy);
            Fe521Sqr(x2, fx);
            Fe521Mul(x3, x2, fx);
            Fe521Add(three_x, fx, fx);
            Fe521Add(three_x, three_x, fx);
            Fe521Sub(rhs, x3, three_x);
            Fe521Add(rhs, rhs, fb);
            Fe521Sub(diff, lhs, rhs);
            if (!Fe521IsZero(diff))
                return false;
        }
        else
        {
            BigInt lhs{}, x2{}, x3{}, ax{}, rhs{};
            FpMul(&lhs, y, y, curve.p);
            FpMul(&x2, x, x, curve.p);
            FpMul(&x3, x2, x, curve.p);
            FpMul(&ax, curve.a, x, curve.p);
            FpAdd(&rhs, x3, ax, curve.p);
            FpAdd(&rhs, rhs, curve.b, curve.p);
            if (duetos::crypto::BigIntCompare(lhs, rhs) != 0)
                return false;
        }

        duetos::crypto::BigIntCopy(&out->x, x);
        duetos::crypto::BigIntCopy(&out->y, y);
        out->infinity = false;
        return true;
    }

    if (form == 0x02 || form == 0x03)
    {
        // SEC1 compressed: 0x02 (even Y) or 0x03 (odd Y) || X(field_bytes).
        if (len != 1u + curve.field_bytes)
            return false;

        // Both NIST P-256 and P-384 satisfy p == 3 (mod 4), so the modular
        // square root of a quadratic residue rhs is rhs^((p + 1) / 4) mod p.
        if (curve.p.used == 0 || (curve.p.limbs[0] & 3u) != 3u)
            return false;

        BigInt x{};
        if (!duetos::crypto::BigIntFromBytesBE(&x, point + 1, curve.field_bytes))
            return false;
        if (duetos::crypto::BigIntCompare(x, curve.p) >= 0)
            return false;

        BigInt y{};
        if (curve.id == CurveId::P521)
        {
            // Fast Mersenne-prime square root: (p + 1) / 4 = 2^519.
            Fe521 fx{}, fb{}, x2{}, x3{}, three_x{}, rhs{}, fy{}, fy2{}, diff{};
            Fe521FromBigInt(fx, x);
            Fe521FromBigInt(fb, curve.b);
            Fe521Sqr(x2, fx);
            Fe521Mul(x3, x2, fx);
            Fe521Add(three_x, fx, fx);
            Fe521Add(three_x, three_x, fx);
            Fe521Sub(rhs, x3, three_x);
            Fe521Add(rhs, rhs, fb);
            Fe521Sqrt(fy, rhs);
            Fe521Sqr(fy2, fy);
            Fe521Sub(diff, fy2, rhs);
            if (!Fe521IsZero(diff))
                return false;
            Fe521ToBigInt(&y, fy);
        }
        else
        {
            // Compute rhs = x^3 + a*x + b (mod p).
            BigInt x2{}, x3{}, ax{}, rhs{};
            FpMul(&x2, x, x, curve.p);
            FpMul(&x3, x2, x, curve.p);
            FpMul(&ax, curve.a, x, curve.p);
            FpAdd(&rhs, x3, ax, curve.p);
            FpAdd(&rhs, rhs, curve.b, curve.p);

            // Compute exp = (p + 1) / 4.
            BigInt one{};
            duetos::crypto::BigIntZero(&one);
            one.limbs[0] = 1;
            one.used = 1;
            BigInt p_plus_1{};
            duetos::crypto::BigIntAdd(&p_plus_1, curve.p, one);
            BigInt exp{};
            duetos::crypto::BigIntZero(&exp);
            for (u32 i = 0; i < p_plus_1.used; ++i)
            {
                u32 limb = p_plus_1.limbs[i] >> 2;
                if (i + 1 < p_plus_1.used)
                    limb |= (p_plus_1.limbs[i + 1] & 3u) << 30;
                exp.limbs[i] = limb;
            }
            exp.used = p_plus_1.used;
            while (exp.used > 0 && exp.limbs[exp.used - 1] == 0)
                --exp.used;

            // Candidate square root: y = rhs^((p + 1) / 4) mod p.
            duetos::crypto::BigIntModExp(&y, rhs, exp, curve.p);

            // Verify y^2 == rhs (mod p) — fails closed for quadratic non-residues.
            BigInt y2{};
            FpMul(&y2, y, y, curve.p);
            if (duetos::crypto::BigIntCompare(y2, rhs) != 0)
                return false;
        }

        // Neither P-256 nor P-384 has a point with y == 0 (prime group order);
        // fail closed rather than allowing p - 0 == p out-of-range underflow.
        if (duetos::crypto::BigIntIsZero(y))
            return false;

        // Adjust parity to match prefix byte (0x02 = even, 0x03 = odd).
        const bool want_odd = (form == 0x03);
        const bool is_odd = (y.limbs[0] & 1u) != 0;
        if (is_odd != want_odd)
        {
            BigInt neg_y{};
            duetos::crypto::BigIntSub(&neg_y, curve.p, y);
            duetos::crypto::BigIntCopy(&y, neg_y);
        }
        if (((y.limbs[0] & 1u) != 0) != want_odd)
            return false;

        duetos::crypto::BigIntCopy(&out->x, x);
        duetos::crypto::BigIntCopy(&out->y, y);
        out->infinity = false;
        return true;
    }

    // All other SEC1 form prefixes (0x00, 0x01, 0x05, 0x06, 0x07, ...) fail closed.
    return false;
}

bool EcdsaVerify(const Curve& curve, const Point& pubkey, const u8* hash, u32 hlen, const u8* r_be, u32 r_len,
                 const u8* s_be, u32 s_len)
{
    if (hash == nullptr || hlen == 0 || r_be == nullptr || s_be == nullptr || pubkey.infinity)
        return false;

    // Load r, s and range-check: must be in [1, n-1].
    BigInt r{}, s{};
    if (!duetos::crypto::BigIntFromBytesBE(&r, r_be, r_len))
        return false;
    if (!duetos::crypto::BigIntFromBytesBE(&s, s_be, s_len))
        return false;
    if (duetos::crypto::BigIntIsZero(r) || duetos::crypto::BigIntCompare(r, curve.n) >= 0)
        return false;
    if (duetos::crypto::BigIntIsZero(s) || duetos::crypto::BigIntCompare(s, curve.n) >= 0)
        return false;

    // e = leftmost min(hlen*8, bitlen(n)) bits of hash as an integer, then
    // reduced mod n (FIPS 186-4 §6.4 / SEC1 §4.1.4 step 3).
    // For P-256 + SHA-256 (256==256), P-384 + SHA-384 (384==384), and
    // P-521 + SHA-512 (512 < 521), no right-shift is needed; if a caller
    // passes >521 bits for P-521, right-shift the excess trailing bits.
    const u32 curve_bits = curve.field_bits != 0 ? curve.field_bits : (curve.field_bytes * 8u);
    const u32 take = (hlen < curve.field_bytes) ? hlen : curve.field_bytes;
    BigInt e{};
    if (!duetos::crypto::BigIntFromBytesBE(&e, hash, take))
        return false;
    if (take * 8u > curve_bits)
    {
        const u32 shift = take * 8u - curve_bits;
        for (u32 i = 0; i < e.used; ++i)
        {
            u32 limb = e.limbs[i] >> shift;
            if (i + 1 < e.used)
                limb |= (e.limbs[i + 1] << (32u - shift));
            e.limbs[i] = limb;
        }
        while (e.used > 0 && e.limbs[e.used - 1] == 0)
            --e.used;
    }
    BigInt ered{};
    duetos::crypto::BigIntMod(&ered, e, curve.n);

    // w = s^-1 mod n  (n is prime for all three curves -> Fermat inverse).
    BigInt w{};
    FpInv(&w, s, curve.n);

    // u1 = e*w mod n,  u2 = r*w mod n.
    BigInt u1{}, u2{};
    FpMul(&u1, ered, w, curve.n);
    FpMul(&u2, r, w, curve.n);

    // R = u1*G + u2*Q.
    Point rpt{};
    const bool ok_pt = (curve.id == CurveId::P521) ? LinCombP521(&rpt, u1, curve.g, u2, pubkey)
                                                   : LinComb(&rpt, u1, curve.g, u2, pubkey, curve.a, curve.p);
    if (!ok_pt)
        return false; // R == infinity -> invalid

    // Accept iff (R.x mod n) == r.
    BigInt rx_mod{};
    duetos::crypto::BigIntMod(&rx_mod, rpt.x, curve.n);
    return duetos::crypto::BigIntCompare(rx_mod, r) == 0;
}

// ---------------------------------------------------------------------------
// Boot self-test.
//
// KAT provenance (host OpenSSL 3.x, message = "DuetOS ECDSA KAT message"):
//   openssl ecparam -name prime256v1 -genkey -noout -out k.key
//   openssl dgst -sha256 -sign k.key -out k.sig msg          # P-256
//   openssl ec -in k.key -pubout -conv_form uncompressed ... # 0x04||X||Y
//   (P-384: -name secp384r1, -sha384). r,s are the two INTEGERs of the
//   ECDSA-Sig-Value SEQUENCE; Hash is the raw message digest.
// ---------------------------------------------------------------------------

namespace
{

// P-256 / SHA-256 KAT.
constexpr u8 kEcK256Pub[] = {0x04, 0x98, 0x10, 0x79, 0xe5, 0xae, 0x83, 0x18, 0xfa, 0x0f, 0xf6, 0xea, 0x4d,
                             0xb3, 0xd5, 0xea, 0x7a, 0xc1, 0xf4, 0x81, 0xa8, 0x39, 0x34, 0x0a, 0x91, 0x54,
                             0x7d, 0xe1, 0x85, 0x69, 0x6b, 0x5c, 0x58, 0xb0, 0x1e, 0x07, 0xad, 0xb4, 0x2a,
                             0x45, 0x54, 0x13, 0xfd, 0x66, 0xb7, 0x2b, 0xd7, 0xc6, 0x00, 0x89, 0xe1, 0xad,
                             0xa5, 0xa2, 0x04, 0x3a, 0x61, 0xde, 0xf5, 0x91, 0xf9, 0xef, 0x0e, 0x13, 0xb7};
constexpr u8 kEcK256Hash[] = {0xe8, 0xed, 0x26, 0x26, 0xda, 0xcb, 0x42, 0x89, 0xfc, 0xbb, 0x43,
                              0x3c, 0x6a, 0xf9, 0xc0, 0xa5, 0x24, 0x2c, 0x01, 0x19, 0x2a, 0x9e,
                              0x2f, 0xdd, 0x42, 0x7b, 0x1a, 0x3c, 0xef, 0xdc, 0x60, 0x8c};
constexpr u8 kEcK256R[] = {0x6d, 0xa2, 0x79, 0xad, 0x0f, 0x49, 0x0c, 0x1c, 0xdc, 0x97, 0x27,
                           0x86, 0xda, 0x34, 0x6b, 0xa1, 0x3b, 0x05, 0x50, 0x5d, 0x19, 0x98,
                           0x99, 0x6b, 0xcd, 0x81, 0xc8, 0x5e, 0x0b, 0x17, 0xd0, 0x16};
constexpr u8 kEcK256S[] = {0xb9, 0xc9, 0xe2, 0xd8, 0xfc, 0xd1, 0xa4, 0xd8, 0x67, 0x6b, 0x5f,
                           0xce, 0x00, 0x16, 0xc4, 0x8b, 0xc4, 0xa4, 0xd5, 0xb3, 0xae, 0x7f,
                           0x32, 0x33, 0x2c, 0x53, 0xfc, 0xa7, 0x17, 0xc3, 0xe7, 0xc3};

// P-384 / SHA-384 KAT.
constexpr u8 kEcK384Pub[] = {0x04, 0xda, 0x36, 0xe2, 0xa5, 0xbf, 0x31, 0xfb, 0x71, 0x4c, 0xdb, 0x59, 0x9d, 0x5a,
                             0xc4, 0xec, 0xd3, 0x9d, 0x19, 0xa6, 0x27, 0x2d, 0x50, 0x70, 0x2a, 0x6d, 0xfa, 0x52,
                             0xe3, 0xf8, 0x85, 0xac, 0x8d, 0xcc, 0xf0, 0x16, 0xdd, 0x87, 0xdf, 0x6c, 0xc8, 0x51,
                             0x7e, 0x4c, 0x47, 0xb6, 0xdd, 0xe1, 0xf3, 0x60, 0xf7, 0x17, 0x8e, 0x02, 0x15, 0xc5,
                             0x5e, 0x64, 0x7a, 0x55, 0x54, 0x8e, 0xd0, 0xe4, 0xd6, 0x11, 0x0f, 0xe8, 0x9f, 0x97,
                             0x8c, 0x0a, 0xc4, 0x1e, 0x69, 0xa0, 0x08, 0x81, 0x1f, 0x07, 0xbc, 0x77, 0x27, 0x80,
                             0x2c, 0xd8, 0x98, 0x6f, 0xa8, 0x3a, 0xf6, 0x58, 0x62, 0x6e, 0x7a, 0x39, 0x6d};
constexpr u8 kEcK384Hash[] = {0xc9, 0x31, 0xb3, 0x87, 0x96, 0xb7, 0xeb, 0x35, 0x21, 0x1f, 0x65, 0x15,
                              0x81, 0x5c, 0x74, 0x3a, 0xc5, 0x5e, 0x1d, 0x15, 0xea, 0xca, 0x72, 0xa6,
                              0x3a, 0xc8, 0x2a, 0x41, 0x9e, 0x3d, 0x2d, 0xf0, 0x14, 0xf2, 0xcb, 0xbb,
                              0x64, 0x7f, 0xba, 0xa9, 0x4d, 0xc0, 0x19, 0x3e, 0x4c, 0x8a, 0x48, 0x08};
constexpr u8 kEcK384R[] = {0xac, 0xd8, 0xb0, 0xf6, 0xbf, 0xda, 0x0a, 0xcf, 0x31, 0xbd, 0x67, 0x13,
                           0x07, 0xbf, 0xa4, 0x92, 0x1d, 0x7b, 0x17, 0x36, 0xbe, 0xf9, 0x77, 0xa7,
                           0x4d, 0x07, 0x0d, 0xce, 0x0e, 0x75, 0x58, 0xcb, 0xfd, 0xef, 0x36, 0x9b,
                           0x45, 0x42, 0xec, 0x2a, 0x44, 0xd7, 0xbd, 0xff, 0xc8, 0xe9, 0x67, 0x76};
constexpr u8 kEcK384S[] = {0x2b, 0xad, 0xcb, 0x19, 0xc4, 0x0c, 0x96, 0xfc, 0x11, 0xb5, 0x20, 0x51,
                           0xae, 0xdf, 0x85, 0x01, 0xa1, 0x29, 0x31, 0x0c, 0x3d, 0x88, 0x7f, 0x79,
                           0x4f, 0xf8, 0x9c, 0x9f, 0x9b, 0x9c, 0xb4, 0xd5, 0x91, 0x37, 0x79, 0xf7,
                           0x25, 0x08, 0xf0, 0x98, 0x04, 0xa6, 0x22, 0x3a, 0x27, 0xbc, 0x45, 0x2b};

// P-521 / SHA-512 KAT (OpenSSL 3.x, message = "DuetOS P-521 ECDSA KAT message").
constexpr u8 kEcK521Pub[133] = {
    0x04, 0x01, 0x7d, 0x08, 0x7c, 0x93, 0x4d, 0xb7, 0x66, 0x1a, 0xe4, 0x4d, 0x31, 0x7e, 0xe3, 0x43, 0x21, 0xc5, 0x6d,
    0xb5, 0x62, 0x16, 0x83, 0xe9, 0xd7, 0x89, 0x49, 0xf7, 0x2c, 0x47, 0x71, 0x23, 0x9b, 0x9f, 0xe0, 0xbe, 0x4a, 0xe5,
    0xc5, 0x5f, 0x75, 0x0b, 0x82, 0x51, 0x3c, 0x11, 0xab, 0xe8, 0x45, 0x1a, 0x3e, 0x3b, 0xb1, 0x4a, 0x07, 0x88, 0x68,
    0xb8, 0x0f, 0x0e, 0xf4, 0x09, 0x58, 0x2b, 0xa3, 0xc6, 0x04, 0x01, 0x26, 0x0c, 0xa2, 0xd0, 0xe1, 0x9b, 0x88, 0xe3,
    0xb7, 0x13, 0x5d, 0xed, 0x5d, 0x6a, 0xc1, 0xe8, 0x8e, 0xb9, 0x98, 0xd0, 0x0f, 0xc1, 0xa4, 0xc4, 0xc8, 0xf6, 0x23,
    0x00, 0x87, 0x65, 0xa0, 0x9c, 0x6d, 0x77, 0xdc, 0x19, 0xdb, 0x79, 0xe8, 0x3a, 0x57, 0xf6, 0x6d, 0x2c, 0x28, 0x87,
    0xc7, 0x70, 0x84, 0xea, 0x12, 0x6f, 0x90, 0x73, 0xb0, 0x22, 0x21, 0x00, 0x4f, 0x87, 0x59, 0x97, 0x6e, 0xa2, 0x4f};
constexpr u8 kEcK521Hash[64] = {0xb7, 0x9d, 0x79, 0xb4, 0x1f, 0x8f, 0xcc, 0x23, 0x53, 0x8c, 0x43, 0x4c, 0xd0,
                                0x53, 0x23, 0x65, 0x2e, 0x50, 0xbe, 0x4d, 0x6d, 0xef, 0x8e, 0x40, 0xd4, 0x0b,
                                0x49, 0x76, 0xfa, 0x05, 0x88, 0x6f, 0xad, 0x42, 0xc0, 0x1b, 0x5c, 0x98, 0xbd,
                                0x4c, 0x9d, 0x45, 0x24, 0xae, 0xdc, 0x85, 0x8d, 0x32, 0x3a, 0xf6, 0xb1, 0xc6,
                                0xa0, 0x61, 0x5d, 0xbd, 0xb4, 0xb6, 0x5a, 0x22, 0x39, 0x27, 0x0c, 0x15};
constexpr u8 kEcK521R[65] = {0xf5, 0x8c, 0x71, 0x3b, 0x6a, 0x06, 0x6d, 0xb4, 0x99, 0x7c, 0xe1, 0x53, 0xb1,
                             0xbd, 0xda, 0x15, 0x48, 0xee, 0x29, 0x4a, 0x5f, 0x08, 0xbb, 0xfc, 0x74, 0x1a,
                             0x95, 0x62, 0x3b, 0x7e, 0x60, 0x10, 0x7d, 0x15, 0x43, 0x13, 0x09, 0x23, 0x3e,
                             0xbf, 0xe1, 0x02, 0xbb, 0xc4, 0x9e, 0xcf, 0x22, 0x3d, 0x53, 0xdd, 0x58, 0xf1,
                             0x45, 0x60, 0x5e, 0x3b, 0xcb, 0xc0, 0xca, 0x1e, 0x00, 0xfb, 0x7b, 0xcc, 0x49};
constexpr u8 kEcK521S[66] = {0x01, 0x3f, 0x0f, 0xfe, 0xc1, 0xdf, 0x76, 0xb5, 0x1f, 0xd6, 0xbc, 0xfa, 0x09, 0xa1,
                             0xd5, 0x63, 0xbb, 0xc5, 0x5e, 0x49, 0xa4, 0xcf, 0x88, 0xb6, 0x34, 0xba, 0xcb, 0x0c,
                             0xfe, 0x5a, 0x67, 0xa9, 0xe4, 0x65, 0x85, 0x0b, 0x43, 0xea, 0xd8, 0xcf, 0x5f, 0x15,
                             0xae, 0x97, 0xdb, 0x3a, 0x47, 0xfe, 0xcb, 0x71, 0x00, 0x90, 0xe3, 0xb7, 0x97, 0xd5,
                             0x0d, 0x31, 0xe2, 0xcc, 0xd8, 0xbc, 0xa4, 0x76, 0x43, 0x4b};

void EcSelfTestFail(const char* label, u32 code)
{
    arch::SerialWrite("[ec-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, code);
}

} // namespace

void EcSelfTest()
{
    // --- P-256 positive: the KAT signature must verify.
    Curve c256{};
    if (!GetCurve(CurveId::P256, &c256))
    {
        EcSelfTestFail("p256-getcurve", 0xEC'01u);
        return;
    }
    Point q256{};
    if (!ParsePublicKey(c256, kEcK256Pub, sizeof(kEcK256Pub), &q256))
    {
        EcSelfTestFail("p256-parsekey", 0xEC'02u);
        return;
    }
    if (!EcdsaVerify(c256, q256, kEcK256Hash, sizeof(kEcK256Hash), kEcK256R, sizeof(kEcK256R), kEcK256S,
                     sizeof(kEcK256S)))
    {
        EcSelfTestFail("p256-verify", 0xEC'03u);
        return;
    }

    // --- P-256 negative: a tampered r must fail.
    {
        u8 bad_r[sizeof(kEcK256R)];
        for (u32 i = 0; i < sizeof(kEcK256R); ++i)
            bad_r[i] = kEcK256R[i];
        bad_r[sizeof(bad_r) - 1] ^= 0x01;
        if (EcdsaVerify(c256, q256, kEcK256Hash, sizeof(kEcK256Hash), bad_r, sizeof(bad_r), kEcK256S, sizeof(kEcK256S)))
        {
            EcSelfTestFail("p256-neg-tampered-r", 0xEC'04u);
            return;
        }
    }

    // --- P-256 negative: s == n (out of [1, n-1]) must fail. Use n's bytes.
    {
        if (EcdsaVerify(c256, q256, kEcK256Hash, sizeof(kEcK256Hash), kEcK256R, sizeof(kEcK256R), kEcP256N,
                        sizeof(kEcP256N)))
        {
            EcSelfTestFail("p256-neg-s-range", 0xEC'05u);
            return;
        }
    }

    // --- P-256 negative: an off-curve point must be rejected by ParsePublicKey.
    {
        u8 off[sizeof(kEcK256Pub)];
        for (u32 i = 0; i < sizeof(kEcK256Pub); ++i)
            off[i] = kEcK256Pub[i];
        off[sizeof(off) - 1] ^= 0x01; // perturb Y -> no longer on curve
        Point junk{};
        if (ParsePublicKey(c256, off, sizeof(off), &junk))
        {
            EcSelfTestFail("p256-neg-offcurve", 0xEC'06u);
            return;
        }
    }

    // --- P-256 compressed positive: 0x03 matches KAT (Y ends in 0xb7, odd),
    //     0x02 recovers -Q (even Y = p - q256.y).
    {
        u8 comp256[1 + 32];
        comp256[0] = 0x03;
        for (u32 i = 0; i < 32; ++i)
            comp256[1 + i] = kEcK256Pub[1 + i];
        Point q256_c{};
        if (!ParsePublicKey(c256, comp256, sizeof(comp256), &q256_c) ||
            duetos::crypto::BigIntCompare(q256_c.x, q256.x) != 0 ||
            duetos::crypto::BigIntCompare(q256_c.y, q256.y) != 0)
        {
            EcSelfTestFail("p256-compressed-03", 0xEC'07u);
            return;
        }
        if (!EcdsaVerify(c256, q256_c, kEcK256Hash, sizeof(kEcK256Hash), kEcK256R, sizeof(kEcK256R), kEcK256S,
                         sizeof(kEcK256S)))
        {
            EcSelfTestFail("p256-compressed-verify", 0xEC'08u);
            return;
        }
        comp256[0] = 0x02;
        Point q256_even{};
        BigInt want_even_y{};
        duetos::crypto::BigIntSub(&want_even_y, c256.p, q256.y);
        if (!ParsePublicKey(c256, comp256, sizeof(comp256), &q256_even) ||
            duetos::crypto::BigIntCompare(q256_even.x, q256.x) != 0 ||
            duetos::crypto::BigIntCompare(q256_even.y, want_even_y) != 0 || (q256_even.y.limbs[0] & 1u) != 0)
        {
            EcSelfTestFail("p256-compressed-02", 0xEC'09u);
            return;
        }
    }

    // --- P-256 compressed negatives: non-residue x, x >= p, wrong len, bad prefix.
    {
        Point junk{};
        // x = 1 is a quadratic non-residue on P-256.
        u8 nonres[1 + 32] = {0};
        nonres[0] = 0x02;
        nonres[32] = 0x01;
        if (ParsePublicKey(c256, nonres, sizeof(nonres), &junk))
        {
            EcSelfTestFail("p256-neg-nonresidue", 0xEC'0Au);
            return;
        }
        // x == p (out of range).
        u8 x_ge_p[1 + 32];
        x_ge_p[0] = 0x02;
        for (u32 i = 0; i < 32; ++i)
            x_ge_p[1 + i] = kEcP256P[i];
        if (ParsePublicKey(c256, x_ge_p, sizeof(x_ge_p), &junk))
        {
            EcSelfTestFail("p256-neg-x-ge-p", 0xEC'0Bu);
            return;
        }
        // Wrong length (compressed prefix with uncompressed length or truncated).
        u8 bad_len[1 + 64] = {0};
        bad_len[0] = 0x03;
        for (u32 i = 0; i < 32; ++i)
            bad_len[1 + i] = kEcK256Pub[1 + i];
        if (ParsePublicKey(c256, bad_len, sizeof(bad_len), &junk) || ParsePublicKey(c256, bad_len, 32, &junk))
        {
            EcSelfTestFail("p256-neg-bad-len", 0xEC'0Cu);
            return;
        }
        // Bad prefix bytes (0x00, 0x01, 0x05, 0x06, 0x07).
        const u8 bad_prefixes[] = {0x00, 0x01, 0x05, 0x06, 0x07};
        for (u8 pfx : bad_prefixes)
        {
            bad_len[0] = pfx;
            if (ParsePublicKey(c256, bad_len, 33, &junk) || ParsePublicKey(c256, bad_len, 65, &junk))
            {
                EcSelfTestFail("p256-neg-bad-prefix", 0xEC'0Du);
                return;
            }
        }
    }

    // --- P-384 positive: the KAT signature must verify.
    Curve c384{};
    if (!GetCurve(CurveId::P384, &c384))
    {
        EcSelfTestFail("p384-getcurve", 0xEC'10u);
        return;
    }
    Point q384{};
    if (!ParsePublicKey(c384, kEcK384Pub, sizeof(kEcK384Pub), &q384))
    {
        EcSelfTestFail("p384-parsekey", 0xEC'11u);
        return;
    }
    if (!EcdsaVerify(c384, q384, kEcK384Hash, sizeof(kEcK384Hash), kEcK384R, sizeof(kEcK384R), kEcK384S,
                     sizeof(kEcK384S)))
    {
        EcSelfTestFail("p384-verify", 0xEC'12u);
        return;
    }

    // --- P-384 compressed positive: 0x03 matches KAT (Y ends in 0x6d, odd),
    //     0x02 recovers -Q (even Y = p - q384.y).
    {
        u8 comp384[1 + 48];
        comp384[0] = 0x03;
        for (u32 i = 0; i < 48; ++i)
            comp384[1 + i] = kEcK384Pub[1 + i];
        Point q384_c{};
        if (!ParsePublicKey(c384, comp384, sizeof(comp384), &q384_c) ||
            duetos::crypto::BigIntCompare(q384_c.x, q384.x) != 0 ||
            duetos::crypto::BigIntCompare(q384_c.y, q384.y) != 0)
        {
            EcSelfTestFail("p384-compressed-03", 0xEC'14u);
            return;
        }
        if (!EcdsaVerify(c384, q384_c, kEcK384Hash, sizeof(kEcK384Hash), kEcK384R, sizeof(kEcK384R), kEcK384S,
                         sizeof(kEcK384S)))
        {
            EcSelfTestFail("p384-compressed-verify", 0xEC'15u);
            return;
        }
        comp384[0] = 0x02;
        Point q384_even{};
        BigInt want_even_y{};
        duetos::crypto::BigIntSub(&want_even_y, c384.p, q384.y);
        if (!ParsePublicKey(c384, comp384, sizeof(comp384), &q384_even) ||
            duetos::crypto::BigIntCompare(q384_even.x, q384.x) != 0 ||
            duetos::crypto::BigIntCompare(q384_even.y, want_even_y) != 0 || (q384_even.y.limbs[0] & 1u) != 0)
        {
            EcSelfTestFail("p384-compressed-02", 0xEC'16u);
            return;
        }
        // Negative: x = 1 is also a quadratic non-residue on P-384.
        u8 nonres384[1 + 48] = {0};
        nonres384[0] = 0x03;
        nonres384[48] = 0x01;
        Point junk{};
        if (ParsePublicKey(c384, nonres384, sizeof(nonres384), &junk))
        {
            EcSelfTestFail("p384-neg-nonresidue", 0xEC'17u);
            return;
        }
    }

    // --- P-384 negative: a tampered hash byte must fail.
    {
        u8 bad_h[sizeof(kEcK384Hash)];
        for (u32 i = 0; i < sizeof(kEcK384Hash); ++i)
            bad_h[i] = kEcK384Hash[i];
        bad_h[0] ^= 0x80;
        if (EcdsaVerify(c384, q384, bad_h, sizeof(bad_h), kEcK384R, sizeof(kEcK384R), kEcK384S, sizeof(kEcK384S)))
        {
            EcSelfTestFail("p384-neg-tampered-hash", 0xEC'13u);
            return;
        }
    }

    // --- P-521 (secp521r1) positive + compressed + negative KATs.
    {
        Curve c521{};
        if (!GetCurve(CurveId::P521, &c521))
        {
            EcSelfTestFail("p521-getcurve", 0xEC'20u);
            return;
        }
        Point q521{};
        if (!ParsePublicKey(c521, kEcK521Pub, sizeof(kEcK521Pub), &q521))
        {
            EcSelfTestFail("p521-parsekey", 0xEC'21u);
            return;
        }
        if (!EcdsaVerify(c521, q521, kEcK521Hash, sizeof(kEcK521Hash), kEcK521R, sizeof(kEcK521R), kEcK521S,
                         sizeof(kEcK521S)))
        {
            EcSelfTestFail("p521-verify", 0xEC'22u);
            return;
        }
        // Compressed point round-trip (Y ends in 0x4f -> odd -> 0x03).
        u8 comp521[1 + 66];
        comp521[0] = 0x03;
        for (u32 i = 0; i < 66; ++i)
            comp521[1 + i] = kEcK521Pub[1 + i];
        Point q521_c{};
        if (!ParsePublicKey(c521, comp521, sizeof(comp521), &q521_c) ||
            duetos::crypto::BigIntCompare(q521_c.x, q521.x) != 0 ||
            duetos::crypto::BigIntCompare(q521_c.y, q521.y) != 0)
        {
            EcSelfTestFail("p521-compressed-03", 0xEC'23u);
            return;
        }
        // Negative: tampered signature byte must fail.
        u8 bad_s[sizeof(kEcK521S)];
        for (u32 i = 0; i < sizeof(kEcK521S); ++i)
            bad_s[i] = kEcK521S[i];
        bad_s[sizeof(bad_s) - 1] ^= 0x01;
        if (EcdsaVerify(c521, q521, kEcK521Hash, sizeof(kEcK521Hash), kEcK521R, sizeof(kEcK521R), bad_s, sizeof(bad_s)))
        {
            EcSelfTestFail("p521-neg-tampered-s", 0xEC'24u);
            return;
        }
        // Negative: off-curve point must fail ParsePublicKey.
        u8 off521[sizeof(kEcK521Pub)];
        for (u32 i = 0; i < sizeof(kEcK521Pub); ++i)
            off521[i] = kEcK521Pub[i];
        off521[sizeof(off521) - 1] ^= 0x01;
        Point junk{};
        if (ParsePublicKey(c521, off521, sizeof(off521), &junk))
        {
            EcSelfTestFail("p521-neg-offcurve", 0xEC'25u);
            return;
        }
        // Negative: coordinate >= p (top byte 0x02 > 0x01) must fail.
        u8 oob521[sizeof(kEcK521Pub)];
        for (u32 i = 0; i < sizeof(kEcK521Pub); ++i)
            oob521[i] = kEcK521Pub[i];
        oob521[1] = 0x02;
        if (ParsePublicKey(c521, oob521, sizeof(oob521), &junk))
        {
            EcSelfTestFail("p521-neg-oob-coord", 0xEC'26u);
            return;
        }
    }

    arch::SerialWrite(
        "[ec-selftest] PASS (P-256+P-384+P-521 ECDSA verify + SEC1 compressed 0x02/0x03 decompression)\n");
}

} // namespace duetos::net::ec
