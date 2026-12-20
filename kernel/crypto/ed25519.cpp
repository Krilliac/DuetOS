#include "crypto/ed25519.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/sha512.h"
#include "crypto/wipe.h"
#include "util/compiler.h"

/*
 * RFC 8032 Ed25519 signature verification.
 *
 * Field arithmetic over GF(2^255 - 19) uses 5 unsigned 51-bit limbs (u64[5])
 * with a portable 64x64 -> 128-bit multiply helper (no __uint128_t, so both
 * freestanding x86_64 Clang-18 and native MSVC /W4 /WX compile identically).
 *
 * Group operations use extended twisted Edwards coordinates (X, Y, Z, T)
 * with X/Z = x, Y/Z = y, T/Z = x*y, and the complete unified addition /
 * dedicated doubling formulas from RFC 8032 §5.1.4.
 */

namespace duetos::crypto
{

namespace
{

constexpr u64 kMask51 = (1ull << 51) - 1ull;

// 2 * p in 5x51-bit limbs, used to keep subtraction unsigned without underflow.
// Since every normalized limb is <= 2^51, adding 2*p_i >= 2^52 - 38 guarantees
// (a[i] + 2*p_i) >= b[i].
constexpr u64 kTwoP0 = 2ull * ((1ull << 51) - 19ull);
constexpr u64 kTwoP14 = 2ull * ((1ull << 51) - 1ull);

struct U128
{
    u64 lo;
    u64 hi;
};

struct Fe
{
    u64 v[5];
};

// Extended projective point (X : Y : Z : T) representing (X/Z, Y/Z), T = X*Y/Z.
struct ExtPoint
{
    Fe X;
    Fe Y;
    Fe Z;
    Fe T;
};

// Ed25519 constants in GF(2^255 - 19), 5x51-bit limbs:
//   d      = -121665 / 121666 mod p
//   2*d    = 2 * d mod p
//   sqrtm1 = 2^((p - 1) / 4) mod p = sqrt(-1) mod p
//   Base point B = (Bx, By, 1, Bx*By)
constexpr Fe kD = {
    {0x34dca135978a3ull, 0x1a8283b156ebdull, 0x5e7a26001c029ull, 0x739c663a03cbbull, 0x52036cee2b6ffull}};
constexpr Fe k2D = {
    {0x69b9426b2f159ull, 0x35050762add7aull, 0x3cf44c0038052ull, 0x6738cc7407977ull, 0x2406d9dc56dffull}};
constexpr Fe kSqrtM1 = {
    {0x61b274a0ea0b0ull, 0x0d5a5fc8f189dull, 0x7ef5e9cbd0c60ull, 0x78595a6804c9eull, 0x2b8324804fc1dull}};
constexpr Fe kBaseX = {
    {0x62d608f25d51aull, 0x412a4b4f6592aull, 0x75b7171a4b31dull, 0x1ff60527118feull, 0x216936d3cd6e5ull}};
constexpr Fe kBaseY = {
    {0x6666666666658ull, 0x4ccccccccccccull, 0x1999999999999ull, 0x3333333333333ull, 0x6666666666666ull}};
constexpr Fe kBaseT = {
    {0x68ab3a5b7dda3ull, 0x00eea2a5eadbbull, 0x2af8df483c27eull, 0x332b375274732ull, 0x67875f0fd78b7ull}};
constexpr Fe kZero = {{0ull, 0ull, 0ull, 0ull, 0ull}};
constexpr Fe kOne = {{1ull, 0ull, 0ull, 0ull, 0ull}};

// Prime subgroup order L = 2^252 + 27742317777372353535851937790883648493,
// stored as 4 little-endian u64 words.
constexpr u64 kOrderL[4] = {
    0x5812631a5cf5d3edull,
    0x14def9dea2f79cd6ull,
    0x0000000000000000ull,
    0x1000000000000000ull,
};

inline u64 LoadLe64(const u8* p)
{
    return static_cast<u64>(p[0]) | (static_cast<u64>(p[1]) << 8) | (static_cast<u64>(p[2]) << 16) |
           (static_cast<u64>(p[3]) << 24) | (static_cast<u64>(p[4]) << 32) | (static_cast<u64>(p[5]) << 40) |
           (static_cast<u64>(p[6]) << 48) | (static_cast<u64>(p[7]) << 56);
}

inline void StoreLe64(u8* p, u64 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
    p[4] = static_cast<u8>((v >> 32) & 0xFFu);
    p[5] = static_cast<u8>((v >> 40) & 0xFFu);
    p[6] = static_cast<u8>((v >> 48) & 0xFFu);
    p[7] = static_cast<u8>((v >> 56) & 0xFFu);
}

DUETOS_NO_SANITIZE_WRAP inline U128 Mul64(u64 a, u64 b)
{
    const u64 a0 = a & 0xFFFFFFFFull;
    const u64 a1 = a >> 32;
    const u64 b0 = b & 0xFFFFFFFFull;
    const u64 b1 = b >> 32;

    const u64 p00 = a0 * b0;
    const u64 p01 = a0 * b1;
    const u64 p10 = a1 * b0;
    const u64 p11 = a1 * b1;

    const u64 mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    const u64 lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    const u64 hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return {lo, hi};
}

DUETOS_NO_SANITIZE_WRAP inline U128 Add128(U128 a, U128 b)
{
    const u64 lo = a.lo + b.lo;
    const u64 carry = (lo < a.lo) ? 1ull : 0ull;
    return {lo, a.hi + b.hi + carry};
}

// Carry-propagate a 5-limb field element so every limb is <= 2^51.
inline void FeCarry(Fe& f)
{
    u64 c = f.v[0] >> 51;
    f.v[0] &= kMask51;
    f.v[1] += c;
    c = f.v[1] >> 51;
    f.v[1] &= kMask51;
    f.v[2] += c;
    c = f.v[2] >> 51;
    f.v[2] &= kMask51;
    f.v[3] += c;
    c = f.v[3] >> 51;
    f.v[3] &= kMask51;
    f.v[4] += c;
    c = f.v[4] >> 51;
    f.v[4] &= kMask51;
    f.v[0] += c * 19ull;
    c = f.v[0] >> 51;
    f.v[0] &= kMask51;
    f.v[1] += c;
}

inline void FeAdd(Fe& out, const Fe& a, const Fe& b)
{
    Fe r{};
    for (u32 i = 0; i < 5; ++i)
        r.v[i] = a.v[i] + b.v[i];
    FeCarry(r);
    out = r;
}

inline void FeSub(Fe& out, const Fe& a, const Fe& b)
{
    Fe r{};
    r.v[0] = (a.v[0] + kTwoP0) - b.v[0];
    r.v[1] = (a.v[1] + kTwoP14) - b.v[1];
    r.v[2] = (a.v[2] + kTwoP14) - b.v[2];
    r.v[3] = (a.v[3] + kTwoP14) - b.v[3];
    r.v[4] = (a.v[4] + kTwoP14) - b.v[4];
    FeCarry(r);
    out = r;
}

inline void FeNeg(Fe& out, const Fe& a)
{
    FeSub(out, kZero, a);
}

void FeMul(Fe& out, const Fe& a, const Fe& b)
{
    const u64 a0 = a.v[0];
    const u64 a1 = a.v[1];
    const u64 a2 = a.v[2];
    const u64 a3 = a.v[3];
    const u64 a4 = a.v[4];

    const u64 b0 = b.v[0];
    const u64 b1 = b.v[1];
    const u64 b2 = b.v[2];
    const u64 b3 = b.v[3];
    const u64 b4 = b.v[4];

    const u64 b1_19 = b1 * 19ull;
    const u64 b2_19 = b2 * 19ull;
    const u64 b3_19 = b3 * 19ull;
    const u64 b4_19 = b4 * 19ull;

    U128 t0 = Mul64(a0, b0);
    t0 = Add128(t0, Mul64(a1, b4_19));
    t0 = Add128(t0, Mul64(a2, b3_19));
    t0 = Add128(t0, Mul64(a3, b2_19));
    t0 = Add128(t0, Mul64(a4, b1_19));

    U128 t1 = Mul64(a0, b1);
    t1 = Add128(t1, Mul64(a1, b0));
    t1 = Add128(t1, Mul64(a2, b4_19));
    t1 = Add128(t1, Mul64(a3, b3_19));
    t1 = Add128(t1, Mul64(a4, b2_19));

    U128 t2 = Mul64(a0, b2);
    t2 = Add128(t2, Mul64(a1, b1));
    t2 = Add128(t2, Mul64(a2, b0));
    t2 = Add128(t2, Mul64(a3, b4_19));
    t2 = Add128(t2, Mul64(a4, b3_19));

    U128 t3 = Mul64(a0, b3);
    t3 = Add128(t3, Mul64(a1, b2));
    t3 = Add128(t3, Mul64(a2, b1));
    t3 = Add128(t3, Mul64(a3, b0));
    t3 = Add128(t3, Mul64(a4, b4_19));

    U128 t4 = Mul64(a0, b4);
    t4 = Add128(t4, Mul64(a1, b3));
    t4 = Add128(t4, Mul64(a2, b2));
    t4 = Add128(t4, Mul64(a3, b1));
    t4 = Add128(t4, Mul64(a4, b0));

    Fe r{};
    u64 c = (t0.lo >> 51) | (t0.hi << 13);
    r.v[0] = t0.lo & kMask51;
    t1 = Add128(t1, {c, 0ull});

    c = (t1.lo >> 51) | (t1.hi << 13);
    r.v[1] = t1.lo & kMask51;
    t2 = Add128(t2, {c, 0ull});

    c = (t2.lo >> 51) | (t2.hi << 13);
    r.v[2] = t2.lo & kMask51;
    t3 = Add128(t3, {c, 0ull});

    c = (t3.lo >> 51) | (t3.hi << 13);
    r.v[3] = t3.lo & kMask51;
    t4 = Add128(t4, {c, 0ull});

    c = (t4.lo >> 51) | (t4.hi << 13);
    r.v[4] = t4.lo & kMask51;
    r.v[0] += c * 19ull;

    c = r.v[0] >> 51;
    r.v[0] &= kMask51;
    r.v[1] += c;

    c = r.v[1] >> 51;
    r.v[1] &= kMask51;
    r.v[2] += c;

    out = r;
}

inline void FeSqr(Fe& out, const Fe& a)
{
    FeMul(out, a, a);
}

// Canonical reduction mod p = 2^255 - 19 into 32 little-endian bytes.
DUETOS_NO_SANITIZE_UWRAP void FeToBytes(u8 out[32], const Fe& f)
{
    Fe r = f;
    FeCarry(r);
    FeCarry(r);

    // Branchless conditional subtraction of p: q == 1 iff r + 19 >= 2^255.
    u64 q = (r.v[0] + 19ull) >> 51;
    q = (r.v[1] + q) >> 51;
    q = (r.v[2] + q) >> 51;
    q = (r.v[3] + q) >> 51;
    q = (r.v[4] + q) >> 51;

    r.v[0] += 19ull * q;
    u64 c = r.v[0] >> 51;
    r.v[0] &= kMask51;
    r.v[1] += c;
    c = r.v[1] >> 51;
    r.v[1] &= kMask51;
    r.v[2] += c;
    c = r.v[2] >> 51;
    r.v[2] &= kMask51;
    r.v[3] += c;
    c = r.v[3] >> 51;
    r.v[3] &= kMask51;
    r.v[4] += c;
    r.v[4] &= kMask51;

    const u64 w0 = r.v[0] | (r.v[1] << 51);
    const u64 w1 = (r.v[1] >> 13) | (r.v[2] << 38);
    const u64 w2 = (r.v[2] >> 26) | (r.v[3] << 25);
    const u64 w3 = (r.v[3] >> 39) | (r.v[4] << 12);

    StoreLe64(out + 0, w0);
    StoreLe64(out + 8, w1);
    StoreLe64(out + 16, w2);
    StoreLe64(out + 24, w3);
}

// Decode a 255-bit little-endian y coordinate from a 32-byte compressed point
// (ignoring bit 255, the x sign bit). Rejects non-canonical values y >= p.
DUETOS_NO_SANITIZE_UWRAP bool FeFromPointBytesCanonical(Fe& out, const u8 in[32])
{
    const u64 w0 = LoadLe64(in + 0);
    const u64 w1 = LoadLe64(in + 8);
    const u64 w2 = LoadLe64(in + 16);
    const u64 w3 = LoadLe64(in + 24) & 0x7FFFFFFFFFFFFFFFull;

    Fe r{};
    r.v[0] = w0 & kMask51;
    r.v[1] = ((w0 >> 51) | (w1 << 13)) & kMask51;
    r.v[2] = ((w1 >> 38) | (w2 << 26)) & kMask51;
    r.v[3] = ((w2 >> 25) | (w3 << 39)) & kMask51;
    r.v[4] = (w3 >> 12) & kMask51;

    // p = 2^255 - 19 has limbs {kMask51 - 18, kMask51, kMask51, kMask51, kMask51}.
    if (r.v[4] == kMask51 && r.v[3] == kMask51 && r.v[2] == kMask51 && r.v[1] == kMask51 && r.v[0] >= (kMask51 - 18ull))
        return false;

    out = r;
    return true;
}

bool FeEquals(const Fe& a, const Fe& b)
{
    Fe diff{};
    ScopeWipe wipe_diff{&diff, sizeof(diff)};
    FeSub(diff, a, b);
    u8 bytes[32];
    ScopeWipe wipe_bytes{bytes, sizeof(bytes)};
    FeToBytes(bytes, diff);
    return ConstTimeIsZero(bytes, sizeof(bytes));
}

bool FeIsZero(const Fe& a)
{
    u8 bytes[32];
    ScopeWipe wipe_bytes{bytes, sizeof(bytes)};
    FeToBytes(bytes, a);
    return ConstTimeIsZero(bytes, sizeof(bytes));
}

// Compute out = z^((p - 5) / 8) = z^(2^252 - 3) mod p.
void FePow22523(Fe& out, const Fe& z)
{
    Fe t0{};
    Fe t1{};
    Fe t2{};

    FeSqr(t0, z);
    FeSqr(t1, t0);
    FeSqr(t1, t1);
    FeMul(t1, z, t1);
    FeMul(t0, t0, t1);
    FeSqr(t0, t0);
    FeMul(t0, t1, t0);
    FeSqr(t1, t0);
    for (u32 i = 1; i < 5; ++i)
        FeSqr(t1, t1);
    FeMul(t0, t1, t0);
    FeSqr(t1, t0);
    for (u32 i = 1; i < 10; ++i)
        FeSqr(t1, t1);
    FeMul(t1, t1, t0);
    FeSqr(t2, t1);
    for (u32 i = 1; i < 20; ++i)
        FeSqr(t2, t2);
    FeMul(t1, t2, t1);
    FeSqr(t1, t1);
    for (u32 i = 1; i < 10; ++i)
        FeSqr(t1, t1);
    FeMul(t0, t1, t0);
    FeSqr(t1, t0);
    for (u32 i = 1; i < 50; ++i)
        FeSqr(t1, t1);
    FeMul(t1, t1, t0);
    FeSqr(t2, t1);
    for (u32 i = 1; i < 100; ++i)
        FeSqr(t2, t2);
    FeMul(t1, t2, t1);
    FeSqr(t1, t1);
    for (u32 i = 1; i < 50; ++i)
        FeSqr(t1, t1);
    FeMul(t0, t1, t0);
    FeSqr(t0, t0);
    FeSqr(t0, t0);
    FeMul(out, t0, z);
}

// ---------------------------------------------------------------------------
// Extended twisted Edwards point operations (RFC 8032 §5.1.4).
// ---------------------------------------------------------------------------

ExtPoint PointIdentity()
{
    return {kZero, kOne, kOne, kZero};
}

ExtPoint PointBase()
{
    return {kBaseX, kBaseY, kOne, kBaseT};
}

ExtPoint PointNeg(const ExtPoint& p)
{
    ExtPoint r = p;
    FeNeg(r.X, p.X);
    FeNeg(r.T, p.T);
    return r;
}

// Complete unified point addition for a = -1 twisted Edwards curve.
void PointAdd(ExtPoint& out, const ExtPoint& p, const ExtPoint& q)
{
    Fe y1mx1{}, y2mx2{}, A{};
    FeSub(y1mx1, p.Y, p.X);
    FeSub(y2mx2, q.Y, q.X);
    FeMul(A, y1mx1, y2mx2);

    Fe y1px1{}, y2px2{}, B{};
    FeAdd(y1px1, p.Y, p.X);
    FeAdd(y2px2, q.Y, q.X);
    FeMul(B, y1px1, y2px2);

    Fe t1_2d{}, C{};
    FeMul(t1_2d, p.T, k2D);
    FeMul(C, t1_2d, q.T);

    Fe z1z2{}, D{};
    FeMul(z1z2, p.Z, q.Z);
    FeAdd(D, z1z2, z1z2);

    Fe E{}, F{}, G{}, H{};
    FeSub(E, B, A);
    FeSub(F, D, C);
    FeAdd(G, D, C);
    FeAdd(H, B, A);

    ExtPoint r{};
    FeMul(r.X, E, F);
    FeMul(r.Y, G, H);
    FeMul(r.T, E, H);
    FeMul(r.Z, F, G);
    out = r;
}

// Dedicated extended point doubling for a = -1 twisted Edwards curve.
void PointDouble(ExtPoint& out, const ExtPoint& p)
{
    Fe A{}, B{}, z2{}, C{}, H{}, xpy{}, xpy2{}, E{}, G{}, F{};
    FeSqr(A, p.X);
    FeSqr(B, p.Y);
    FeSqr(z2, p.Z);
    FeAdd(C, z2, z2);
    FeAdd(H, A, B);
    FeAdd(xpy, p.X, p.Y);
    FeSqr(xpy2, xpy);
    FeSub(E, H, xpy2);
    FeSub(G, A, B);
    FeAdd(F, C, G);

    ExtPoint r{};
    FeMul(r.X, E, F);
    FeMul(r.Y, G, H);
    FeMul(r.T, E, H);
    FeMul(r.Z, F, G);
    out = r;
}

bool PointIsIdentity(const ExtPoint& p)
{
    return FeIsZero(p.X) && FeEquals(p.Y, p.Z);
}

bool PointEquals(const ExtPoint& p, const ExtPoint& q)
{
    Fe lhs{}, rhs{};
    FeMul(lhs, p.X, q.Z);
    FeMul(rhs, q.X, p.Z);
    if (!FeEquals(lhs, rhs))
        return false;
    FeMul(lhs, p.Y, q.Z);
    FeMul(rhs, q.Y, p.Z);
    return FeEquals(lhs, rhs);
}

// Decode a 32-byte RFC 8032 §5.1.3 compressed point. Rejects non-canonical
// y >= p, points off the curve, and x == 0 with sign bit 1.
bool PointDecode(ExtPoint& out, const u8 enc[32])
{
    Fe y{};
    if (!FeFromPointBytesCanonical(y, enc))
        return false;

    const u8 x_sign = static_cast<u8>((enc[31] >> 7) & 1u);

    Fe y2{}, u{}, v{};
    FeSqr(y2, y);
    FeSub(u, y2, kOne); // u = y^2 - 1
    FeMul(v, kD, y2);
    FeAdd(v, v, kOne); // v = d*y^2 + 1

    // Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8) mod p.
    Fe v2{}, v3{}, v4{}, v7{}, uv3{}, uv7{}, pow_uv7{}, x{};
    FeSqr(v2, v);
    FeMul(v3, v2, v);
    FeSqr(v4, v2);
    FeMul(v7, v4, v3);
    FeMul(uv3, u, v3);
    FeMul(uv7, u, v7);
    FePow22523(pow_uv7, uv7);
    FeMul(x, uv3, pow_uv7);

    // Verify v * x^2 == u (or -u, in which case multiply x by sqrt(-1)).
    Fe x2{}, vx2{}, neg_u{};
    FeSqr(x2, x);
    FeMul(vx2, v, x2);
    if (!FeEquals(vx2, u))
    {
        FeNeg(neg_u, u);
        if (!FeEquals(vx2, neg_u))
            return false;
        FeMul(x, x, kSqrtM1);
    }

    u8 x_bytes[32];
    ScopeWipe wipe_x{x_bytes, sizeof(x_bytes)};
    FeToBytes(x_bytes, x);
    const bool x_is_zero = ConstTimeIsZero(x_bytes, sizeof(x_bytes));

    // RFC 8032 §5.1.3 step 4: if x == 0 and x_0 == 1, decoding MUST fail.
    if (x_is_zero)
    {
        if (x_sign != 0)
            return false;
    }
    else if ((x_bytes[0] & 1u) != x_sign)
    {
        FeNeg(x, x);
    }

    out.X = x;
    out.Y = y;
    out.Z = kOne;
    FeMul(out.T, x, y);
    return true;
}

// ---------------------------------------------------------------------------
// Scalar operations modulo L = 2^252 + 27742317777372353535851937790883648493.
// ---------------------------------------------------------------------------

// Return true iff 256-bit little-endian scalar `s` satisfies 0 <= s < L.
bool ScalarIsCanonical(const u8 s[32])
{
    u64 w[4];
    for (u32 i = 0; i < 4; ++i)
        w[i] = LoadLe64(s + i * 8);

    for (u32 i = 4; i > 0; --i)
    {
        const u32 idx = i - 1;
        if (w[idx] < kOrderL[idx])
            return true;
        if (w[idx] > kOrderL[idx])
            return false;
    }
    return false; // w == L is NOT canonical
}

// Compare 4-limb little-endian unsigned integers: returns true iff a >= b.
inline bool U256Ge(const u64 a[4], const u64 b[4])
{
    for (u32 i = 4; i > 0; --i)
    {
        const u32 idx = i - 1;
        if (a[idx] > b[idx])
            return true;
        if (a[idx] < b[idx])
            return false;
    }
    return true;
}

// Subtract b from a (requiring a >= b) in-place.
DUETOS_NO_SANITIZE_WRAP inline void U256Sub(u64 a[4], const u64 b[4])
{
    u64 borrow = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        const u64 ai = a[i];
        const u64 bi = b[i];
        const u64 d1 = ai - bi;
        const u64 b1 = (ai < bi) ? 1ull : 0ull;
        const u64 d2 = d1 - borrow;
        const u64 b2 = (d1 < borrow) ? 1ull : 0ull;
        a[i] = d2;
        borrow = b1 + b2;
    }
}

// Reduce 512-bit little-endian hash `h[64]` modulo L into `out[32]`.
// Since rem < L < 2^253, (rem << 1) | bit < 2^254 fits without overflow in 4 u64s.
DUETOS_NO_SANITIZE_UWRAP void ScalarReduceModL(u8 out[32], const u8 h[64])
{
    u64 rem[4] = {0, 0, 0, 0};
    ScopeWipe wipe_rem{rem, sizeof(rem)};

    for (u32 bit = 512; bit > 0; --bit)
    {
        const u32 idx = bit - 1;
        const u64 b = static_cast<u64>((h[idx >> 3] >> (idx & 7u)) & 1u);
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] = (rem[0] << 1) | b;
        if (U256Ge(rem, kOrderL))
            U256Sub(rem, kOrderL);
    }

    for (u32 i = 0; i < 4; ++i)
        StoreLe64(out + i * 8, rem[i]);
}

// Simultaneous double scalar multiplication [s1]*p1 + [s2]*p2 using Shamir's
// trick. Both scalars are canonical (< L < 2^253).
void DoubleScalarMul(ExtPoint& out, const u8 s1[32], const ExtPoint& p1, const u8 s2[32], const ExtPoint& p2)
{
    ExtPoint p12{};
    PointAdd(p12, p1, p2);

    ExtPoint acc = PointIdentity();
    for (u32 bit = 256; bit > 0; --bit)
    {
        const u32 idx = bit - 1;
        PointDouble(acc, acc);
        const u32 b1 = (s1[idx >> 3] >> (idx & 7u)) & 1u;
        const u32 b2 = (s2[idx >> 3] >> (idx & 7u)) & 1u;
        if (b1 != 0 && b2 != 0)
            PointAdd(acc, acc, p12);
        else if (b1 != 0)
            PointAdd(acc, acc, p1);
        else if (b2 != 0)
            PointAdd(acc, acc, p2);
    }
    out = acc;
}

} // namespace

bool Ed25519Verify(const u8 pubkey[kEd25519PublicKeyBytes], const u8* msg, u32 msg_len,
                   const u8 sig[kEd25519SignatureBytes])
{
    if (pubkey == nullptr || sig == nullptr)
        return false;
    if (msg == nullptr && msg_len > 0)
        return false;

    const u8* r_bytes = sig;
    const u8* s_bytes = sig + 32;

    // 1. Strict non-malleability: S MUST be in [0, L - 1].
    if (!ScalarIsCanonical(s_bytes))
        return false;

    // 2. Decode public key A with canonical y < p and x == 0 sign check.
    ExtPoint A{};
    ScopeWipe wipe_a{&A, sizeof(A)};
    if (!PointDecode(A, pubkey))
        return false;

    // 3. Reject identity and all 8 small-order torsion public keys: [8]A != O.
    ExtPoint a8{};
    ScopeWipe wipe_a8{&a8, sizeof(a8)};
    PointDouble(a8, A);
    PointDouble(a8, a8);
    PointDouble(a8, a8);
    if (PointIsIdentity(a8))
        return false;

    // 4. Decode R with canonical y < p and x == 0 sign check.
    ExtPoint R{};
    ScopeWipe wipe_r{&R, sizeof(R)};
    if (!PointDecode(R, r_bytes))
        return false;

    // 5. Compute h = SHA-512(R || A || M) and reduce k = h mod L.
    u8 h_digest[kSha512DigestBytes];
    ScopeWipe wipe_h{h_digest, sizeof(h_digest)};
    {
        Sha512Ctx ctx{};
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha512Init(ctx);
        Sha512Update(ctx, r_bytes, 32);
        Sha512Update(ctx, pubkey, 32);
        if (msg_len > 0)
            Sha512Update(ctx, msg, msg_len);
        Sha512Final(ctx, h_digest);
    }

    u8 k_scalar[32];
    ScopeWipe wipe_k{k_scalar, sizeof(k_scalar)};
    ScalarReduceModL(k_scalar, h_digest);

    // 6. Strict un-cofactored verification equation (RFC 8032 §5.1.7):
    //    [S]B == R + [k]A  <==>  [S]B + [k](-A) == R.
    ExtPoint neg_a = PointNeg(A);
    ScopeWipe wipe_nega{&neg_a, sizeof(neg_a)};
    ExtPoint lhs{};
    ScopeWipe wipe_lhs{&lhs, sizeof(lhs)};
    DoubleScalarMul(lhs, s_bytes, PointBase(), k_scalar, neg_a);

    return PointEquals(lhs, R);
}

void Ed25519SelfTest()
{
    // RFC 8032 §7.1 TEST 1: empty message "".
    [[maybe_unused]] static constexpr u8 kTest1Pub[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    };
    static constexpr u8 kTest1Sig[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
    };
    KASSERT(Ed25519Verify(kTest1Pub, nullptr, 0, kTest1Sig), "crypto/ed25519", "RFC 8032 TEST 1 failed");

    // RFC 8032 §7.1 TEST 2: 1-byte message 0x72.
    [[maybe_unused]] static constexpr u8 kTest2Pub[32] = {
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
        0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
    };
    [[maybe_unused]] static constexpr u8 kTest2Msg[1] = {0x72};
    [[maybe_unused]] static constexpr u8 kTest2Sig[64] = {
        0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
        0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
        0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
        0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee, 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
    };
    KASSERT(Ed25519Verify(kTest2Pub, kTest2Msg, sizeof(kTest2Msg), kTest2Sig), "crypto/ed25519",
            "RFC 8032 TEST 2 failed");

    // RFC 8032 §7.1 TEST 3: 2-byte message 0xaf82.
    [[maybe_unused]] static constexpr u8 kTest3Pub[32] = {
        0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58,
        0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25,
    };
    [[maybe_unused]] static constexpr u8 kTest3Msg[2] = {0xaf, 0x82};
    static constexpr u8 kTest3Sig[64] = {
        0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02, 0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3,
        0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44, 0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac,
        0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90, 0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59,
        0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d, 0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a,
    };
    KASSERT(Ed25519Verify(kTest3Pub, kTest3Msg, sizeof(kTest3Msg), kTest3Sig), "crypto/ed25519",
            "RFC 8032 TEST 3 failed");

    // Negative 1: tampered signature byte.
    {
        u8 bad_sig[64];
        for (u32 i = 0; i < 64; ++i)
            bad_sig[i] = kTest3Sig[i];
        bad_sig[63] ^= 0x01u;
        KASSERT(!Ed25519Verify(kTest3Pub, kTest3Msg, sizeof(kTest3Msg), bad_sig), "crypto/ed25519",
                "tampered sig accepted");
    }

    // Negative 2: tampered message.
    {
        [[maybe_unused]] const u8 bad_msg[2] = {0xaf, 0x83};
        KASSERT(!Ed25519Verify(kTest3Pub, bad_msg, sizeof(bad_msg), kTest3Sig), "crypto/ed25519",
                "tampered msg accepted");
    }

    // Negative 3: wrong public key.
    KASSERT(!Ed25519Verify(kTest1Pub, kTest2Msg, sizeof(kTest2Msg), kTest2Sig), "crypto/ed25519",
            "wrong pubkey accepted");

    // Negative 4 (malleability): S' = S + L (mathematically equivalent mod L,
    // MUST be rejected because S' >= L).
    {
        static constexpr u8 kOrderLBytes[32] = {
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        };
        u8 malleable_sig[64];
        for (u32 i = 0; i < 64; ++i)
            malleable_sig[i] = kTest1Sig[i];
        u32 carry = 0;
        for (u32 i = 0; i < 32; ++i)
        {
            const u32 sum = static_cast<u32>(malleable_sig[32 + i]) + static_cast<u32>(kOrderLBytes[i]) + carry;
            malleable_sig[32 + i] = static_cast<u8>(sum & 0xFFu);
            carry = sum >> 8;
        }
        KASSERT(carry == 0, "crypto/ed25519", "S+L overflow");
        KASSERT(!Ed25519Verify(kTest1Pub, nullptr, 0, malleable_sig), "crypto/ed25519", "non-canonical S+L accepted");
    }

    // Negative 5: non-canonical y >= p (y = p + 1 = 0xee ff..ff 7f reduces to 1
    // mod p, i.e., identity; paired with R = same and S = 0, a non-canonical
    // decoder would satisfy [0]B == R + [k]A).
    {
        u8 noncanon_pub[32];
        noncanon_pub[0] = 0xee;
        for (u32 i = 1; i < 31; ++i)
            noncanon_pub[i] = 0xff;
        noncanon_pub[31] = 0x7f;
        [[maybe_unused]] u8 noncanon_sig[64] = {};
        for (u32 i = 0; i < 32; ++i)
            noncanon_sig[i] = noncanon_pub[i];
        KASSERT(!Ed25519Verify(noncanon_pub, kTest2Msg, sizeof(kTest2Msg), noncanon_sig), "crypto/ed25519",
                "non-canonical y>=p accepted");
    }

    // Negative 6: identity public key (order 1) with load-bearing forgery
    // R = identity, S = 0 ([0]B == O == O + [k]O), and all-zero pubkey (order 4).
    {
        [[maybe_unused]] u8 id_pub[32] = {};
        id_pub[0] = 0x01;
        [[maybe_unused]] u8 id_sig[64] = {};
        id_sig[0] = 0x01;
        KASSERT(!Ed25519Verify(id_pub, kTest2Msg, sizeof(kTest2Msg), id_sig), "crypto/ed25519",
                "identity pubkey accepted");

        [[maybe_unused]] const u8 zero_pub[32] = {};
        [[maybe_unused]] const u8 zero_sig[64] = {};
        KASSERT(!Ed25519Verify(zero_pub, kTest2Msg, sizeof(kTest2Msg), zero_sig), "crypto/ed25519",
                "all-zero small-order pubkey accepted");
    }

    arch::SerialWrite("[ed25519-selftest] PASS (rfc8032 kats + malleability-reject)\n");
}

} // namespace duetos::crypto
