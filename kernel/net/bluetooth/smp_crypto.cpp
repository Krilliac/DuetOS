#include "net/bluetooth/smp_crypto.h"

#include "crypto/aes.h"
#include "crypto/bigint.h"
#include "crypto/wipe.h"
#include "net/ec.h"
#include "util/compiler.h"

namespace duetos::net::bluetooth
{

namespace
{

using duetos::net::ec::Curve;
using duetos::net::ec::Point;

// f5 SALT (Vol 3 Part H section 2.2.7) and keyID "btle".
constexpr u8 kF5Salt[16] = {0x6C, 0x88, 0x83, 0x91, 0xAA, 0xF5, 0xA5, 0x38,
                            0x60, 0x37, 0x0B, 0xDB, 0x5A, 0x60, 0x83, 0xBE};
constexpr u8 kF5KeyId[4] = {0x62, 0x74, 0x6C, 0x65};

void Xor16(u8 out[16], const u8 a[16], const u8 b[16])
{
    for (u32 i = 0u; i < 16u; ++i)
        out[i] = static_cast<u8>(a[i] ^ b[i]);
}

// RFC 4493 section 2.3 subkey doubling in GF(2^128).
void CmacDouble(u8 out[16], const u8 in[16])
{
    const u8 msb = static_cast<u8>(in[0] >> 7);
    for (u32 i = 0u; i < 15u; ++i)
        out[i] = static_cast<u8>(static_cast<u8>(in[i] << 1) | static_cast<u8>(in[i + 1u] >> 7));
    out[15] = static_cast<u8>(static_cast<u8>(in[15] << 1) ^ static_cast<u8>(0x87u * msb));
}

void CopyN(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
        dst[i] = src[i];
}

// ---- Constant-time P-256 arithmetic ----------------------------------------
//
// Everything that touches the private scalar, or a value derived from it,
// runs a fixed instruction and memory-access sequence:
//   - field elements are fixed-width 8 x 32-bit limbs (no normalised length);
//   - multiplication is Montgomery CIOS with the final "subtract p if >= p"
//     applied through a mask, never a branch;
//   - modular add/sub select the corrected value through a mask;
//   - the scalar multiply is a Montgomery ladder over the Renes-Costello-
//     Batina complete projective addition law for a = -3 (IACR ePrint
//     2015/1060, Algorithm 4). The law has no exceptional cases (identity,
//     P == Q, P == -Q), so there are no point-level branches either; the
//     ladder's swap is a masked conditional swap.
// Branches remain only on public data: loop counters, the public Fermat
// exponent p - 2 in the final inversion, and whether the final result is
// the identity (a protocol failure, never a property of a valid key).
// Masks pass through a volatile value barrier so the optimiser cannot prove
// they are 0/1-valued and re-materialise a branch from them.

struct Fe
{
    u32 v[8]; // little-endian 32-bit limbs; Montgomery form unless noted
};

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
constexpr Fe kFeP = {
    {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu}};
// R^2 mod p with R = 2^256 (to-Montgomery multiplier).
constexpr Fe kFeR2 = {
    {0x00000003u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFBu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFDu, 0x00000004u}};
// R mod p: the Montgomery representation of 1.
constexpr Fe kFeOneMont = {
    {0x00000001u, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0x00000000u}};
// p - 2 as big-endian 32-bit words: the public Fermat-inversion exponent.
constexpr u32 kPMinus2Be[8] = {0xFFFFFFFFu, 0x00000001u, 0x00000000u, 0x00000000u,
                               0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFDu};

u32 CtBarrier(u32 x)
{
    volatile u32 v = x;
    return v;
}

// 0 -> 0x00000000, 1 -> 0xFFFFFFFF.
DUETOS_NO_SANITIZE_WRAP u32 CtMaskFromBit(u32 bit)
{
    return 0u - CtBarrier(bit & 1u);
}

// r = (hi:t) mod p for a 257-bit hi:t < 2p (hi is 0 or 1).
DUETOS_NO_SANITIZE_WRAP void FeReduceOnce(Fe* r, const u32 t[8], u32 hi)
{
    u32 d[8];
    u64 borrow = 0u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u64 s = static_cast<u64>(t[i]) - static_cast<u64>(kFeP.v[i]) - borrow;
        d[i] = static_cast<u32>(s);
        borrow = (s >> 32) & 1u;
    }
    // Keep t only when hi:t < p, i.e. no carry-out and t - p borrowed.
    const u32 keep = CtMaskFromBit(static_cast<u32>(borrow) & (hi ^ 1u));
    for (u32 i = 0u; i < 8u; ++i)
        r->v[i] = (t[i] & keep) | (d[i] & ~keep);
}

// r = a + b mod p. Inputs < p. r may alias a or b.
void FeAdd(Fe* r, const Fe& a, const Fe& b)
{
    u32 s[8];
    u64 c = 0u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u64 x = static_cast<u64>(a.v[i]) + static_cast<u64>(b.v[i]) + c;
        s[i] = static_cast<u32>(x);
        c = x >> 32;
    }
    FeReduceOnce(r, s, static_cast<u32>(c));
}

// r = a - b mod p. Inputs < p. r may alias a or b.
DUETOS_NO_SANITIZE_WRAP void FeSub(Fe* r, const Fe& a, const Fe& b)
{
    u32 d[8];
    u64 borrow = 0u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u64 s = static_cast<u64>(a.v[i]) - static_cast<u64>(b.v[i]) - borrow;
        d[i] = static_cast<u32>(s);
        borrow = (s >> 32) & 1u;
    }
    const u32 m = CtMaskFromBit(static_cast<u32>(borrow));
    u64 c = 0u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u64 x = static_cast<u64>(d[i]) + static_cast<u64>(kFeP.v[i] & m) + c;
        r->v[i] = static_cast<u32>(x);
        c = x >> 32;
    }
}

// Montgomery product r = a * b * R^-1 mod p (CIOS). -p^-1 mod 2^32 == 1
// because p == -1 (mod 2^32), so the per-word quotient is just t[0].
// Inputs < p; output < p. r may alias a or b.
void FeMul(Fe* r, const Fe& a, const Fe& b)
{
    u32 t[10] = {};
    for (u32 i = 0u; i < 8u; ++i)
    {
        u64 c = 0u;
        for (u32 j = 0u; j < 8u; ++j)
        {
            const u64 s = static_cast<u64>(t[j]) + static_cast<u64>(a.v[j]) * static_cast<u64>(b.v[i]) + c;
            t[j] = static_cast<u32>(s);
            c = s >> 32;
        }
        u64 s = static_cast<u64>(t[8]) + c;
        t[8] = static_cast<u32>(s);
        t[9] = static_cast<u32>(s >> 32);

        const u32 m = t[0];
        s = static_cast<u64>(t[0]) + static_cast<u64>(m) * static_cast<u64>(kFeP.v[0]);
        c = s >> 32;
        for (u32 j = 1u; j < 8u; ++j)
        {
            s = static_cast<u64>(t[j]) + static_cast<u64>(m) * static_cast<u64>(kFeP.v[j]) + c;
            t[j - 1u] = static_cast<u32>(s);
            c = s >> 32;
        }
        s = static_cast<u64>(t[8]) + c;
        t[7] = static_cast<u32>(s);
        t[8] = t[9] + static_cast<u32>(s >> 32);
    }
    FeReduceOnce(r, t, t[8]);
    duetos::crypto::VolatileZero(t, sizeof(t));
}

void FeFromBytesBE(Fe* r, const u8 be[32])
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u8* w = be + 28u - 4u * i;
        r->v[i] = (static_cast<u32>(w[0]) << 24) | (static_cast<u32>(w[1]) << 16) | (static_cast<u32>(w[2]) << 8) |
                  static_cast<u32>(w[3]);
    }
}

void FeToBytesBE(const Fe& a, u8 be[32])
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        u8* w = be + 28u - 4u * i;
        w[0] = static_cast<u8>(a.v[i] >> 24);
        w[1] = static_cast<u8>(a.v[i] >> 16);
        w[2] = static_cast<u8>(a.v[i] >> 8);
        w[3] = static_cast<u8>(a.v[i]);
    }
}

// Canonical big-endian bytes (< p) -> Montgomery form.
void FeLoadMont(Fe* r, const u8 be[32])
{
    Fe t{};
    FeFromBytesBE(&t, be);
    FeMul(r, t, kFeR2);
}

// Montgomery form -> canonical big-endian bytes.
void FeStoreMont(const Fe& a, u8 be[32])
{
    constexpr Fe kOne = {{1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}};
    Fe t{};
    FeMul(&t, a, kOne);
    FeToBytesBE(t, be);
    duetos::crypto::VolatileZero(&t, sizeof(t));
}

// 1 iff a == 0, computed without a data-dependent branch.
DUETOS_NO_SANITIZE_WRAP u32 FeIsZero(const Fe& a)
{
    u32 acc = 0u;
    for (u32 i = 0u; i < 8u; ++i)
        acc |= a.v[i];
    return ((acc | (0u - acc)) >> 31) ^ 1u;
}

// r = a^(p-2) = a^-1 (Fermat). The exponent is the public constant p - 2,
// so branching on its bits leaks nothing about `a`.
void FeInv(Fe* r, const Fe& a)
{
    Fe acc = kFeOneMont;
    for (u32 w = 0u; w < 8u; ++w)
    {
        for (u32 n = 32u; n > 0u; --n)
        {
            const u32 bit = n - 1u;
            FeMul(&acc, acc, acc);
            if (((kPMinus2Be[w] >> bit) & 1u) != 0u)
                FeMul(&acc, acc, a);
        }
    }
    *r = acc;
    duetos::crypto::VolatileZero(&acc, sizeof(acc));
}

// Homogeneous projective point (X:Y:Z), affine (X/Z, Y/Z); identity (0:1:0).
struct ProjPoint
{
    Fe x;
    Fe y;
    Fe z;
};

void FeCondSwap(Fe* a, Fe* b, u32 mask)
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u32 t = (a->v[i] ^ b->v[i]) & mask;
        a->v[i] ^= t;
        b->v[i] ^= t;
    }
}

void PointCondSwap(ProjPoint* a, ProjPoint* b, u32 mask)
{
    FeCondSwap(&a->x, &b->x, mask);
    FeCondSwap(&a->y, &b->y, mask);
    FeCondSwap(&a->z, &b->z, mask);
}

// Complete addition, Renes-Costello-Batina 2015/1060 Algorithm 4 (a = -3):
// 12M + 2 mul-by-b + 29 add/sub, valid for every pair of inputs including
// the identity and P == Q. `out` may alias either input.
void PointAdd(ProjPoint* out, const ProjPoint& p1, const ProjPoint& p2, const Fe& b)
{
    Fe t0{}, t1{}, t2{}, t3{}, t4{}, x3{}, y3{}, z3{};
    FeMul(&t0, p1.x, p2.x);
    FeMul(&t1, p1.y, p2.y);
    FeMul(&t2, p1.z, p2.z);
    FeAdd(&t3, p1.x, p1.y);
    FeAdd(&t4, p2.x, p2.y);
    FeMul(&t3, t3, t4);
    FeAdd(&t4, t0, t1);
    FeSub(&t3, t3, t4);
    FeAdd(&t4, p1.y, p1.z);
    FeAdd(&x3, p2.y, p2.z);
    FeMul(&t4, t4, x3);
    FeAdd(&x3, t1, t2);
    FeSub(&t4, t4, x3);
    FeAdd(&x3, p1.x, p1.z);
    FeAdd(&y3, p2.x, p2.z);
    FeMul(&x3, x3, y3);
    FeAdd(&y3, t0, t2);
    FeSub(&y3, x3, y3);
    FeMul(&z3, b, t2);
    FeSub(&x3, y3, z3);
    FeAdd(&z3, x3, x3);
    FeAdd(&x3, x3, z3);
    FeSub(&z3, t1, x3);
    FeAdd(&x3, t1, x3);
    FeMul(&y3, b, y3);
    FeAdd(&t1, t2, t2);
    FeAdd(&t2, t1, t2);
    FeSub(&y3, y3, t2);
    FeSub(&y3, y3, t0);
    FeAdd(&t1, y3, y3);
    FeAdd(&y3, t1, y3);
    FeAdd(&t1, t0, t0);
    FeAdd(&t0, t1, t0);
    FeSub(&t0, t0, t2);
    FeMul(&t1, t4, y3);
    FeMul(&t2, t0, y3);
    FeMul(&y3, x3, z3);
    FeAdd(&y3, y3, t2);
    FeMul(&x3, t3, x3);
    FeSub(&x3, x3, t1);
    FeMul(&z3, t4, z3);
    FeMul(&t1, t3, t0);
    FeAdd(&z3, z3, t1);
    out->x = x3;
    out->y = y3;
    out->z = z3;
    duetos::crypto::VolatileZero(&t0, sizeof(t0));
    duetos::crypto::VolatileZero(&t1, sizeof(t1));
    duetos::crypto::VolatileZero(&t2, sizeof(t2));
    duetos::crypto::VolatileZero(&t3, sizeof(t3));
    duetos::crypto::VolatileZero(&t4, sizeof(t4));
    duetos::crypto::VolatileZero(&x3, sizeof(x3));
    duetos::crypto::VolatileZero(&y3, sizeof(y3));
    duetos::crypto::VolatileZero(&z3, sizeof(z3));
}

struct LadderScratch
{
    ProjPoint r0;
    ProjPoint r1;
    Fe b;
    Fe zinv;
    Fe t;
};

// (out_x, out_y) = k * P for the big-endian scalar k and an affine base P
// given as canonical big-endian coordinates already known to be on the
// curve. Montgomery ladder: fixed 256 iterations, one masked swap and two
// complete additions per bit. Returns false iff the result is the identity
// (then the outputs are zero, as 0^(p-2) == 0); the conversion runs either
// way so the whole function is branch-free on k. `out_y` may be null (a
// public choice). The caller wipes `s`.
bool ScalarMulCt(const u8 k_be[32], const u8 px_be[32], const u8 py_be[32], const u8 b_be[32], u8 out_x[32], u8* out_y,
                 LadderScratch& s)
{
    FeLoadMont(&s.b, b_be);
    s.r0.x = Fe{};
    s.r0.y = kFeOneMont;
    s.r0.z = Fe{};
    FeLoadMont(&s.r1.x, px_be);
    FeLoadMont(&s.r1.y, py_be);
    s.r1.z = kFeOneMont;

    u32 prev = 0u;
    for (u32 i = 0u; i < 256u; ++i)
    {
        const u32 bit_index = 255u - i;
        const u32 bit = (static_cast<u32>(k_be[31u - bit_index / 8u]) >> (bit_index % 8u)) & 1u;
        PointCondSwap(&s.r0, &s.r1, CtMaskFromBit(bit ^ prev));
        PointAdd(&s.r1, s.r0, s.r1, s.b);
        PointAdd(&s.r0, s.r0, s.r0, s.b);
        prev = bit;
    }
    PointCondSwap(&s.r0, &s.r1, CtMaskFromBit(prev));

    const u32 is_identity = FeIsZero(s.r0.z);
    FeInv(&s.zinv, s.r0.z);
    FeMul(&s.t, s.r0.x, s.zinv);
    FeStoreMont(s.t, out_x);
    if (out_y != nullptr)
    {
        FeMul(&s.t, s.r0.y, s.zinv);
        FeStoreMont(s.t, out_y);
    }
    return CtBarrier(is_identity) == 0u;
}

bool LoadPeerPoint(const Curve& curve, const P256PublicKey& pub, Point* out)
{
    u8 sec1[1u + 2u * kP256CoordBytes];
    sec1[0] = 0x04u;
    CopyN(sec1 + 1u, pub.x, kP256CoordBytes);
    CopyN(sec1 + 1u + kP256CoordBytes, pub.y, kP256CoordBytes);
    return duetos::net::ec::ParsePublicKey(curve, sec1, static_cast<u32>(sizeof(sec1)), out);
}

// 1 <= d < n, evaluated without branching on the secret bytes of d.
DUETOS_NO_SANITIZE_WRAP bool ScalarInRange(const Curve& curve, const u8 priv[32])
{
    u8 n_be[kP256CoordBytes];
    duetos::crypto::BigIntToBytesBE(curve.n, n_be, kP256CoordBytes);
    u32 borrow = 0u;
    u32 acc = 0u;
    for (u32 i = kP256CoordBytes; i-- > 0u;)
    {
        const u32 d = static_cast<u32>(priv[i]) - static_cast<u32>(n_be[i]) - borrow;
        borrow = (d >> 31) & 1u; // d is in [-256, 255]; the sign bit is the borrow
        acc |= priv[i];
    }
    const u32 nonzero = (acc + 0xFFu) >> 8; // acc <= 0xFF
    const u32 ok = CtBarrier(borrow & nonzero);
    return ok != 0u;
}

// Domain constants as canonical big-endian bytes (public data).
struct P256Bytes
{
    u8 gx[kP256CoordBytes];
    u8 gy[kP256CoordBytes];
    u8 b[kP256CoordBytes];
};

void CurveBytes(const Curve& curve, P256Bytes* out)
{
    duetos::crypto::BigIntToBytesBE(curve.g.x, out->gx, kP256CoordBytes);
    duetos::crypto::BigIntToBytesBE(curve.g.y, out->gy, kP256CoordBytes);
    duetos::crypto::BigIntToBytesBE(curve.b, out->b, kP256CoordBytes);
}

} // namespace

void SmpAesCmac(const u8 key[16], const u8* msg, u32 len, u8 out[16])
{
    duetos::crypto::AesCtx ctx{};
    duetos::crypto::AesKeyExpand128(ctx, key);

    u8 l[16] = {};
    u8 k1[16];
    u8 k2[16];
    duetos::crypto::AesEncryptBlock(ctx, l, l);
    CmacDouble(k1, l);
    CmacDouble(k2, k1);

    const u32 nblocks = (len == 0u) ? 1u : ((len - 1u) / 16u + 1u);
    const bool complete = (len != 0u) && (len % 16u == 0u);
    u8 x[16] = {};
    u8 blk[16];
    for (u32 b = 0u; b + 1u < nblocks; ++b)
    {
        Xor16(blk, x, msg + b * 16u);
        duetos::crypto::AesEncryptBlock(ctx, blk, x);
    }
    u8 last[16] = {};
    const u32 tail_off = (nblocks - 1u) * 16u;
    const u32 tail_len = len - tail_off;
    for (u32 i = 0u; i < tail_len; ++i)
        last[i] = msg[tail_off + i];
    if (complete)
    {
        Xor16(last, last, k1);
    }
    else
    {
        last[tail_len] = 0x80u;
        Xor16(last, last, k2);
    }
    Xor16(blk, x, last);
    duetos::crypto::AesEncryptBlock(ctx, blk, out);

    duetos::crypto::VolatileZero(&ctx, sizeof(ctx));
    duetos::crypto::VolatileZero(k1, sizeof(k1));
    duetos::crypto::VolatileZero(k2, sizeof(k2));
    duetos::crypto::VolatileZero(l, sizeof(l));
}

void SmpE(const u8 key[16], const u8 plaintext[16], u8 out[16])
{
    duetos::crypto::AesCtx ctx{};
    duetos::crypto::AesKeyExpand128(ctx, key);
    duetos::crypto::AesEncryptBlock(ctx, plaintext, out);
    duetos::crypto::VolatileZero(&ctx, sizeof(ctx));
}

void SmpF4(const u8 u[32], const u8 v[32], const u8 x[16], u8 z, u8 out[16])
{
    u8 m[65];
    CopyN(m, u, 32u);
    CopyN(m + 32u, v, 32u);
    m[64] = z;
    SmpAesCmac(x, m, sizeof(m), out);
}

void SmpF5(const u8 w[32], const u8 n1[16], const u8 n2[16], const u8 a1[7], const u8 a2[7], u8 mackey[16], u8 ltk[16])
{
    u8 t[16];
    SmpAesCmac(kF5Salt, w, 32u, t);
    // Counter(1) || keyID(4) || N1(16) || N2(16) || A1(7) || A2(7) || Length(2)
    u8 m[53];
    m[0] = 0u;
    CopyN(m + 1u, kF5KeyId, 4u);
    CopyN(m + 5u, n1, 16u);
    CopyN(m + 21u, n2, 16u);
    CopyN(m + 37u, a1, 7u);
    CopyN(m + 44u, a2, 7u);
    m[51] = 0x01u; // Length = 256 bits, MSB first
    m[52] = 0x00u;
    SmpAesCmac(t, m, sizeof(m), mackey);
    m[0] = 1u;
    SmpAesCmac(t, m, sizeof(m), ltk);
    duetos::crypto::VolatileZero(t, sizeof(t));
}

void SmpF6(const u8 w[16], const u8 n1[16], const u8 n2[16], const u8 r[16], const u8 iocap[3], const u8 a1[7],
           const u8 a2[7], u8 out[16])
{
    u8 m[65];
    CopyN(m, n1, 16u);
    CopyN(m + 16u, n2, 16u);
    CopyN(m + 32u, r, 16u);
    CopyN(m + 48u, iocap, 3u);
    CopyN(m + 51u, a1, 7u);
    CopyN(m + 58u, a2, 7u);
    SmpAesCmac(w, m, sizeof(m), out);
}

u32 SmpG2(const u8 u[32], const u8 v[32], const u8 x[16], const u8 y[16])
{
    u8 m[80];
    CopyN(m, u, 32u);
    CopyN(m + 32u, v, 32u);
    CopyN(m + 64u, y, 16u);
    u8 mac[16];
    SmpAesCmac(x, m, sizeof(m), mac);
    const u32 low = (static_cast<u32>(mac[12]) << 24) | (static_cast<u32>(mac[13]) << 16) |
                    (static_cast<u32>(mac[14]) << 8) | static_cast<u32>(mac[15]);
    return low % 1000000u;
}

void SmpAh(const u8 irk[16], const u8 r[3], u8 out[3])
{
    u8 p[16] = {};
    p[13] = r[0];
    p[14] = r[1];
    p[15] = r[2];
    u8 e[16];
    SmpE(irk, p, e);
    out[0] = e[13];
    out[1] = e[14];
    out[2] = e[15];
}

bool SmpResolveRpa(const u8 irk[16], const u8 rpa[6])
{
    if (irk == nullptr || rpa == nullptr)
        return false;
    // RPA = prand(24, MSB first, top two bits 0b01) || hash(24).
    if ((rpa[0] & 0xC0u) != 0x40u)
        return false;
    u8 hash[3];
    SmpAh(irk, rpa, hash);
    const u8 diff = static_cast<u8>((hash[0] ^ rpa[3]) | (hash[1] ^ rpa[4]) | (hash[2] ^ rpa[5]));
    return diff == 0u;
}

void SmpC1(const u8 k[16], const u8 r[16], const u8 preq[7], const u8 pres[7], u8 iat, u8 rat, const u8 ia[6],
           const u8 ra[6], u8 out[16])
{
    // p1 = pres || preq || rat' || iat' ; p2 = padding(32) || ia || ra.
    u8 p1[16];
    CopyN(p1, pres, 7u);
    CopyN(p1 + 7u, preq, 7u);
    p1[14] = static_cast<u8>(rat & 0x01u);
    p1[15] = static_cast<u8>(iat & 0x01u);
    u8 p2[16] = {};
    CopyN(p2 + 4u, ia, 6u);
    CopyN(p2 + 10u, ra, 6u);
    u8 t[16];
    Xor16(t, r, p1);
    u8 e1[16];
    SmpE(k, t, e1);
    Xor16(t, e1, p2);
    SmpE(k, t, out);
}

void SmpS1(const u8 k[16], const u8 r1[16], const u8 r2[16], u8 out[16])
{
    u8 rp[16];
    CopyN(rp, r1 + 8u, 8u);
    CopyN(rp + 8u, r2 + 8u, 8u);
    SmpE(k, rp, out);
}

bool SmpEqual16(const u8 a[16], const u8 b[16])
{
    return duetos::crypto::ConstTimeEqual(a, b, 16u);
}

void SmpReverse(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
        dst[i] = src[n - 1u - i];
}

bool P256PrivateKeyValid(const u8 priv[32])
{
    if (priv == nullptr)
        return false;
    Curve curve{};
    if (!duetos::net::ec::GetCurve(duetos::net::ec::CurveId::P256, &curve))
        return false;
    return ScalarInRange(curve, priv);
}

bool P256DerivePublicKey(const u8 priv[32], P256PublicKey* out)
{
    if (priv == nullptr || out == nullptr)
        return false;
    Curve curve{};
    if (!duetos::net::ec::GetCurve(duetos::net::ec::CurveId::P256, &curve) || !ScalarInRange(curve, priv))
        return false;
    P256Bytes dom{};
    CurveBytes(curve, &dom);
    LadderScratch s{};
    const bool ok = ScalarMulCt(priv, dom.gx, dom.gy, dom.b, out->x, out->y, s);
    duetos::crypto::VolatileZero(&s, sizeof(s));
    if (!ok)
        duetos::crypto::VolatileZero(out, sizeof(*out));
    return ok;
}

bool P256PublicKeyValid(const P256PublicKey& pub)
{
    Curve curve{};
    if (!duetos::net::ec::GetCurve(duetos::net::ec::CurveId::P256, &curve))
        return false;
    Point p{};
    return LoadPeerPoint(curve, pub, &p);
}

bool P256Ecdh(const u8 priv[32], const P256PublicKey& peer, u8 dhkey[32])
{
    if (priv == nullptr || dhkey == nullptr)
        return false;
    Curve curve{};
    if (!duetos::net::ec::GetCurve(duetos::net::ec::CurveId::P256, &curve) || !ScalarInRange(curve, priv))
        return false;
    // Invalid-curve defence (CVE-2018-5383 class): the peer point must be a
    // canonical (< p) affine point that satisfies the curve equation before
    // the secret scalar ever touches it. Public data, so the variable-time
    // ec::ParsePublicKey check is fine here.
    Point peer_pt{};
    if (!LoadPeerPoint(curve, peer, &peer_pt))
        return false;
    P256Bytes dom{};
    CurveBytes(curve, &dom);
    LadderScratch s{};
    const bool ok = ScalarMulCt(priv, peer.x, peer.y, dom.b, dhkey, nullptr, s);
    duetos::crypto::VolatileZero(&s, sizeof(s));
    if (!ok)
        duetos::crypto::VolatileZero(dhkey, kP256CoordBytes);
    return ok;
}

} // namespace duetos::net::bluetooth
