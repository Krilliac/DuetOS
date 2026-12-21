#include "crypto/p256.h"

#include "crypto/wipe.h"
#include "util/compiler.h"

namespace duetos::crypto
{

namespace
{
// GAP: constant-time by construction only; no timing-distribution test of the scalar multiplication exists yet.

// Field element: 8 little-endian 32-bit limbs, kept fully reduced (< p). Inside the group arithmetic they hold the
// Montgomery form a*R mod p with R = 2^256.
struct Fe
{
    u32 w[8];
};

struct Pt
{
    Fe x;
    Fe y;
    Fe z;
};

constexpr Fe kP = {
    {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu}};
constexpr Fe kN = {
    {0xFC632551u, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu}};
constexpr Fe kB = {
    {0x27D2604Bu, 0x3BCE3C3Eu, 0xCC53B0F6u, 0x651D06B0u, 0x769886BCu, 0xB3EBBD55u, 0xAA3A93E7u, 0x5AC635D8u}};
constexpr Fe kGx = {
    {0xD898C296u, 0xF4A13945u, 0x2DEB33A0u, 0x77037D81u, 0x63A440F2u, 0xF8BCE6E5u, 0xE12C4247u, 0x6B17D1F2u}};
constexpr Fe kGy = {
    {0x37BF51F5u, 0xCBB64068u, 0x6B315ECEu, 0x2BCE3357u, 0x7C0F9E16u, 0x8EE7EB4Au, 0xFE1A7F9Bu, 0x4FE342E2u}};
// R mod p (Montgomery form of 1) and R^2 mod p (plain -> Montgomery conversion factor).
constexpr Fe kOneMont = {
    {0x00000001u, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0x00000000u}};
constexpr Fe kR2 = {
    {0x00000003u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFBu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFDu, 0x00000004u}};
// p - 2: the (public) Fermat inversion exponent.
constexpr Fe kPMinus2 = {
    {0xFFFFFFFDu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu}};
constexpr Fe kPlainOne = {{1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}};

// -p^-1 mod 2^32. p = 2^32 * (...) - 1 in its low limb, so p^-1 = -1 and the Montgomery constant is 1.
constexpr u32 kMontN0 = 1u;

DUETOS_NO_SANITIZE_WRAP u32 MaskFromBit(u32 bit)
{
    return static_cast<u32>(ConstTimeBarrierU64(0u - (bit & 1u)));
}

// r = mask ? a : b  (mask is all-ones or all-zeros).
void FeSelect(Fe& r, u32 mask, const Fe& a, const Fe& b)
{
    const u32 m = static_cast<u32>(ConstTimeBarrierU64(mask));
    for (u32 i = 0; i < 8; ++i)
        r.w[i] = (a.w[i] & m) | (b.w[i] & ~m);
}

// d = a - m. Returns the borrow (0 or 1).
DUETOS_NO_SANITIZE_UWRAP u32 SubLimbs(Fe& d, const Fe& a, const Fe& m)
{
    u64 borrow = 0;
    for (u32 i = 0; i < 8; ++i)
    {
        const u64 x = static_cast<u64>(a.w[i]) - static_cast<u64>(m.w[i]) - borrow;
        d.w[i] = static_cast<u32>(x);
        borrow = (x >> 63) & 1u;
    }
    return static_cast<u32>(borrow);
}

void FeAdd(Fe& r, const Fe& a, const Fe& b)
{
    Fe s;
    u64 c = 0;
    for (u32 i = 0; i < 8; ++i)
    {
        c += static_cast<u64>(a.w[i]) + static_cast<u64>(b.w[i]);
        s.w[i] = static_cast<u32>(c);
        c >>= 32;
    }
    Fe d;
    const u32 borrow = SubLimbs(d, s, kP);
    // Use s - p when the sum overflowed 2^256 or s >= p.
    const u32 use_d = static_cast<u32>(c) | (1u ^ borrow);
    FeSelect(r, MaskFromBit(use_d), d, s);
}

void FeSub(Fe& r, const Fe& a, const Fe& b)
{
    Fe d;
    const u32 borrow = SubLimbs(d, a, b);
    Fe t;
    u64 c = 0;
    for (u32 i = 0; i < 8; ++i)
    {
        c += static_cast<u64>(d.w[i]) + static_cast<u64>(kP.w[i]);
        t.w[i] = static_cast<u32>(c);
        c >>= 32;
    }
    FeSelect(r, MaskFromBit(borrow), t, d);
}

// Montgomery product r = a*b*R^-1 mod p (CIOS). r may alias a or b.
void FeMul(Fe& r, const Fe& a, const Fe& b)
{
    u32 t[10] = {};
    for (u32 i = 0; i < 8; ++i)
    {
        u64 c = 0;
        for (u32 j = 0; j < 8; ++j)
        {
            const u64 s = static_cast<u64>(t[j]) + static_cast<u64>(a.w[j]) * static_cast<u64>(b.w[i]) + c;
            t[j] = static_cast<u32>(s);
            c = s >> 32;
        }
        u64 s = static_cast<u64>(t[8]) + c;
        t[8] = static_cast<u32>(s);
        t[9] = static_cast<u32>(s >> 32);

        const u32 m = t[0] * kMontN0;
        c = (static_cast<u64>(t[0]) + static_cast<u64>(m) * static_cast<u64>(kP.w[0])) >> 32;
        for (u32 j = 1; j < 8; ++j)
        {
            s = static_cast<u64>(t[j]) + static_cast<u64>(m) * static_cast<u64>(kP.w[j]) + c;
            t[j - 1] = static_cast<u32>(s);
            c = s >> 32;
        }
        s = static_cast<u64>(t[8]) + c;
        t[7] = static_cast<u32>(s);
        t[8] = t[9] + static_cast<u32>(s >> 32);
    }
    Fe v;
    for (u32 i = 0; i < 8; ++i)
        v.w[i] = t[i];
    Fe d;
    const u32 borrow = SubLimbs(d, v, kP);
    const u32 use_d = t[8] | (1u ^ borrow);
    FeSelect(r, MaskFromBit(use_d), d, v);
    VolatileZero(&v, sizeof(v));
    VolatileZero(&d, sizeof(d));
    VolatileZero(t, sizeof(t));
}

void FeSqr(Fe& r, const Fe& a)
{
    FeMul(r, a, a);
}

void FeToMont(Fe& r, const Fe& plain)
{
    FeMul(r, plain, kR2);
}

void FeFromMont(Fe& r, const Fe& mont)
{
    FeMul(r, mont, kPlainOne);
}

// a^(p-2) in the Montgomery domain. The exponent is the public constant p-2, so its bit pattern may steer branches;
// the base is never inspected.
void FeInv(Fe& r, const Fe& a)
{
    Fe acc = kOneMont;
    for (u32 step = 0; step < 256; ++step)
    {
        const u32 bit = 255u - step;
        FeSqr(acc, acc);
        if (((kPMinus2.w[bit / 32] >> (bit % 32)) & 1u) != 0)
            FeMul(acc, acc, a);
    }
    r = acc;
    VolatileZero(&acc, sizeof(acc));
}

void FeFromBytes(Fe& r, const u8 be[32])
{
    for (u32 i = 0; i < 8; ++i)
    {
        const u32 o = 28u - 4u * i;
        r.w[i] = (static_cast<u32>(be[o]) << 24) | (static_cast<u32>(be[o + 1]) << 16) |
                 (static_cast<u32>(be[o + 2]) << 8) | static_cast<u32>(be[o + 3]);
    }
}

void FeToBytes(u8 be[32], const Fe& a)
{
    for (u32 i = 0; i < 8; ++i)
    {
        const u32 o = 28u - 4u * i;
        be[o] = static_cast<u8>(a.w[i] >> 24);
        be[o + 1] = static_cast<u8>(a.w[i] >> 16);
        be[o + 2] = static_cast<u8>(a.w[i] >> 8);
        be[o + 3] = static_cast<u8>(a.w[i]);
    }
}

// a < m (plain integers). Inputs are public here (peer coordinates) or a private scalar whose range check result is
// the only thing revealed.
bool FeLess(const Fe& a, const Fe& m)
{
    Fe d;
    return SubLimbs(d, a, m) != 0;
}

bool FeIsZero(const Fe& a)
{
    u32 acc = 0;
    for (u32 i = 0; i < 8; ++i)
        acc |= a.w[i];
    return acc == 0;
}

// Renes-Costello-Batina, "Complete addition formulas for prime order elliptic curves" (2016), Algorithm 4 (a = -3).
// `b` is the curve constant in Montgomery form. Valid for every input pair, including P == Q and the identity.
void PtAdd(Pt& r, const Pt& p, const Pt& q, const Fe& b)
{
    Fe t0, t1, t2, t3, t4, x3, y3, z3;
    FeMul(t0, p.x, q.x);
    FeMul(t1, p.y, q.y);
    FeMul(t2, p.z, q.z);
    FeAdd(t3, p.x, p.y);
    FeAdd(t4, q.x, q.y);
    FeMul(t3, t3, t4);
    FeAdd(t4, t0, t1);
    FeSub(t3, t3, t4);
    FeAdd(t4, p.y, p.z);
    FeAdd(x3, q.y, q.z);
    FeMul(t4, t4, x3);
    FeAdd(x3, t1, t2);
    FeSub(t4, t4, x3);
    FeAdd(x3, p.x, p.z);
    FeAdd(y3, q.x, q.z);
    FeMul(x3, x3, y3);
    FeAdd(y3, t0, t2);
    FeSub(y3, x3, y3);
    FeMul(z3, b, t2);
    FeSub(x3, y3, z3);
    FeAdd(z3, x3, x3);
    FeAdd(x3, x3, z3);
    FeSub(z3, t1, x3);
    FeAdd(x3, t1, x3);
    FeMul(y3, b, y3);
    FeAdd(t1, t2, t2);
    FeAdd(t2, t1, t2);
    FeSub(y3, y3, t2);
    FeSub(y3, y3, t0);
    FeAdd(t1, y3, y3);
    FeAdd(y3, t1, y3);
    FeAdd(t1, t0, t0);
    FeAdd(t0, t1, t0);
    FeSub(t0, t0, t2);
    FeMul(t1, t4, y3);
    FeMul(t2, t0, y3);
    FeMul(y3, x3, z3);
    FeAdd(y3, y3, t2);
    FeMul(x3, t3, x3);
    FeSub(x3, x3, t1);
    FeMul(z3, t4, z3);
    FeMul(t1, t3, t0);
    FeAdd(z3, z3, t1);
    r.x = x3;
    r.y = y3;
    r.z = z3;
    VolatileZero(&t0, sizeof(t0));
    VolatileZero(&t1, sizeof(t1));
    VolatileZero(&t2, sizeof(t2));
    VolatileZero(&t3, sizeof(t3));
    VolatileZero(&t4, sizeof(t4));
    VolatileZero(&x3, sizeof(x3));
    VolatileZero(&y3, sizeof(y3));
    VolatileZero(&z3, sizeof(z3));
}

// RCB Algorithm 6 (doubling, a = -3).
void PtDbl(Pt& r, const Pt& p, const Fe& b)
{
    Fe t0, t1, t2, t3, x3, y3, z3;
    FeSqr(t0, p.x);
    FeSqr(t1, p.y);
    FeSqr(t2, p.z);
    FeMul(t3, p.x, p.y);
    FeAdd(t3, t3, t3);
    FeMul(z3, p.x, p.z);
    FeAdd(z3, z3, z3);
    FeMul(y3, b, t2);
    FeSub(y3, y3, z3);
    FeAdd(x3, y3, y3);
    FeAdd(y3, x3, y3);
    FeSub(x3, t1, y3);
    FeAdd(y3, t1, y3);
    FeMul(y3, x3, y3);
    FeMul(x3, x3, t3);
    FeAdd(t3, t2, t2);
    FeAdd(t2, t2, t3);
    FeMul(z3, b, z3);
    FeSub(z3, z3, t2);
    FeSub(z3, z3, t0);
    FeAdd(t3, z3, z3);
    FeAdd(z3, z3, t3);
    FeAdd(t3, t0, t0);
    FeAdd(t0, t3, t0);
    FeSub(t0, t0, t2);
    FeMul(t0, t0, z3);
    FeAdd(y3, y3, t0);
    FeMul(t0, p.y, p.z);
    FeAdd(t0, t0, t0);
    FeMul(z3, t0, z3);
    FeSub(x3, x3, z3);
    FeMul(z3, t0, t1);
    FeAdd(z3, z3, z3);
    FeAdd(z3, z3, z3);
    r.x = x3;
    r.y = y3;
    r.z = z3;
    VolatileZero(&t0, sizeof(t0));
    VolatileZero(&t1, sizeof(t1));
    VolatileZero(&t2, sizeof(t2));
    VolatileZero(&t3, sizeof(t3));
    VolatileZero(&x3, sizeof(x3));
    VolatileZero(&y3, sizeof(y3));
    VolatileZero(&z3, sizeof(z3));
}

// k * P for a 32-byte big-endian scalar: 256 iterations of double then add-always, the add result selected by the
// scalar bit through a mask (no secret-dependent branch or index).
void PtMul(Pt& r, const u8 k[32], const Pt& p, const Fe& b)
{
    Pt acc;
    acc.x = Fe{};
    acc.y = kOneMont;
    acc.z = Fe{};
    for (u32 step = 0; step < 256; ++step)
    {
        const u32 i = 255u - step;
        PtDbl(acc, acc, b);
        Pt sum;
        PtAdd(sum, acc, p, b);
        const u32 bit = (static_cast<u32>(k[31u - i / 8u]) >> (i % 8u)) & 1u;
        const u32 mask = MaskFromBit(bit);
        FeSelect(acc.x, mask, sum.x, acc.x);
        FeSelect(acc.y, mask, sum.y, acc.y);
        FeSelect(acc.z, mask, sum.z, acc.z);
        VolatileZero(&sum, sizeof(sum));
    }
    r = acc;
    VolatileZero(&acc, sizeof(acc));
}

// Projective -> affine plain coordinates. Returns false for the point at infinity.
bool PtToAffine(const Pt& p, Fe* out_x, Fe* out_y)
{
    if (FeIsZero(p.z))
        return false;
    Fe zi, xm, ym;
    FeInv(zi, p.z);
    FeMul(xm, p.x, zi);
    FeMul(ym, p.y, zi);
    FeFromMont(*out_x, xm);
    if (out_y != nullptr)
        FeFromMont(*out_y, ym);
    VolatileZero(&zi, sizeof(zi));
    VolatileZero(&xm, sizeof(xm));
    VolatileZero(&ym, sizeof(ym));
    return true;
}

// Validates 0x04||X||Y and loads it as a Montgomery-domain point with Z = 1.
bool LoadPeer(const u8 pub[65], Pt* out)
{
    if (pub[0] != 0x04)
        return false;
    Fe x, y;
    FeFromBytes(x, pub + 1);
    FeFromBytes(y, pub + 33);
    if (!FeLess(x, kP) || !FeLess(y, kP))
        return false;
    Fe xm, ym, bm;
    FeToMont(xm, x);
    FeToMont(ym, y);
    FeToMont(bm, kB);
    // y^2 == x^3 - 3x + b
    Fe lhs, rhs, t, three_x;
    FeSqr(lhs, ym);
    FeSqr(t, xm);
    FeMul(rhs, t, xm);
    FeAdd(three_x, xm, xm);
    FeAdd(three_x, three_x, xm);
    FeSub(rhs, rhs, three_x);
    FeAdd(rhs, rhs, bm);
    u8 a[32];
    u8 c[32];
    FeToBytes(a, lhs);
    FeToBytes(c, rhs);
    if (!ConstTimeEqual(a, c, 32))
        return false;
    out->x = xm;
    out->y = ym;
    out->z = kOneMont;
    return true;
}

} // namespace

bool P256PrivateIsValid(const u8 priv[32])
{
    Fe d;
    FeFromBytes(d, priv);
    return !FeIsZero(d) && FeLess(d, kN);
}

bool P256PointIsValid(const u8 pub[65])
{
    Pt q;
    return LoadPeer(pub, &q);
}

bool P256PublicKey(const u8 priv[32], u8 pub[65])
{
    if (!P256PrivateIsValid(priv))
        return false;
    u8 k[32];
    ScopeWipe wipe_k(k, sizeof(k));
    for (u32 i = 0; i < 32; ++i)
        k[i] = priv[i];
    Fe bm;
    FeToMont(bm, kB);
    Pt g;
    FeToMont(g.x, kGx);
    FeToMont(g.y, kGy);
    g.z = kOneMont;
    Pt r;
    ScopeWipe wipe_r(&r, sizeof(r));
    PtMul(r, k, g, bm);
    Fe x, y;
    if (!PtToAffine(r, &x, &y))
        return false;
    pub[0] = 0x04;
    FeToBytes(pub + 1, x);
    FeToBytes(pub + 33, y);
    return true;
}

bool P256Ecdh(const u8 priv[32], const u8 peer[65], u8 shared_x[32])
{
    if (!P256PrivateIsValid(priv))
        return false;
    Pt q;
    if (!LoadPeer(peer, &q))
        return false;
    u8 k[32];
    ScopeWipe wipe_k(k, sizeof(k));
    for (u32 i = 0; i < 32; ++i)
        k[i] = priv[i];
    Fe bm;
    FeToMont(bm, kB);
    Pt r;
    ScopeWipe wipe_r(&r, sizeof(r));
    PtMul(r, k, q, bm);
    Fe x;
    ScopeWipe wipe_x(&x, sizeof(x));
    if (!PtToAffine(r, &x, nullptr))
        return false;
    FeToBytes(shared_x, x);
    return true;
}

void P256ScalarReduce40(const u8 in[40], u8 out[32])
{
    Fe r{};
    ScopeWipe wipe_r(&r, sizeof(r));
    for (u32 step = 0; step < 320; ++step)
    {
        const u32 bit = 319u - step;
        const u32 in_bit = (static_cast<u32>(in[39u - bit / 8u]) >> (bit % 8u)) & 1u;
        u32 carry = in_bit;
        for (u32 i = 0; i < 8; ++i)
        {
            const u32 next_carry = r.w[i] >> 31;
            r.w[i] = ((r.w[i] & 0x7FFFFFFFu) << 1) | carry;
            carry = next_carry;
        }
        Fe d;
        const u32 borrow = SubLimbs(d, r, kN);
        const u32 use_d = carry | (1u ^ borrow);
        FeSelect(r, MaskFromBit(use_d), d, r);
        VolatileZero(&d, sizeof(d));
    }
    FeToBytes(out, r);
}

bool P256PointMul(const u8 scalar[32], const u8 point[65], u8 out[65])
{
    if (!P256PrivateIsValid(scalar))
        return false;
    Pt q;
    ScopeWipe wipe_q(&q, sizeof(q));
    if (!LoadPeer(point, &q))
        return false;
    u8 k[32];
    ScopeWipe wipe_k(k, sizeof(k));
    for (u32 i = 0; i < 32; ++i)
        k[i] = scalar[i];
    Fe bm;
    FeToMont(bm, kB);
    Pt r;
    ScopeWipe wipe_r(&r, sizeof(r));
    PtMul(r, k, q, bm);
    Fe x, y;
    ScopeWipe wipe_x(&x, sizeof(x));
    ScopeWipe wipe_y(&y, sizeof(y));
    if (!PtToAffine(r, &x, &y))
        return false;
    out[0] = 0x04;
    FeToBytes(out + 1, x);
    FeToBytes(out + 33, y);
    return true;
}

bool P256PointAdd(const u8 a[65], const u8 b[65], u8 out[65])
{
    Pt pa, pb;
    ScopeWipe wipe_pa(&pa, sizeof(pa));
    ScopeWipe wipe_pb(&pb, sizeof(pb));
    if (!LoadPeer(a, &pa) || !LoadPeer(b, &pb))
        return false;
    Fe bm;
    FeToMont(bm, kB);
    Pt r;
    ScopeWipe wipe_r(&r, sizeof(r));
    PtAdd(r, pa, pb, bm);
    Fe x, y;
    ScopeWipe wipe_x(&x, sizeof(x));
    ScopeWipe wipe_y(&y, sizeof(y));
    if (!PtToAffine(r, &x, &y))
        return false;
    out[0] = 0x04;
    FeToBytes(out + 1, x);
    FeToBytes(out + 33, y);
    return true;
}

bool P256PointSub(const u8 a[65], const u8 b[65], u8 out[65])
{
    Pt pa, pb;
    ScopeWipe wipe_pa(&pa, sizeof(pa));
    ScopeWipe wipe_pb(&pb, sizeof(pb));
    if (!LoadPeer(a, &pa) || !LoadPeer(b, &pb))
        return false;
    Fe zero{};
    FeSub(pb.y, zero, pb.y);
    Fe bm;
    FeToMont(bm, kB);
    Pt r;
    ScopeWipe wipe_r(&r, sizeof(r));
    PtAdd(r, pa, pb, bm);
    Fe x, y;
    ScopeWipe wipe_x(&x, sizeof(x));
    ScopeWipe wipe_y(&y, sizeof(y));
    if (!PtToAffine(r, &x, &y))
        return false;
    out[0] = 0x04;
    FeToBytes(out + 1, x);
    FeToBytes(out + 33, y);
    return true;
}

} // namespace duetos::crypto
