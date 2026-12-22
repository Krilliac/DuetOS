#include "net/wireless/wpa3_sae.h"

#include "crypto/bigint.h"
#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/prf.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/ec.h"
#include "net/wireless/wifi_diag.h"
#include "util/random.h"

namespace duetos::net::wireless
{

namespace
{

using duetos::crypto::BigInt;
using duetos::net::ec::Curve;
using duetos::net::ec::CurveId;
using duetos::net::ec::Point;

u16 ReadLe16(const u8* buf, u32 off)
{
    return static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1u]) << 8u));
}

void WriteLe16(u8* buf, u32 off, u16 v)
{
    buf[off] = static_cast<u8>(v & 0xFFu);
    buf[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void CopyBytes(u8* dst, const u8* src, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        dst[i] = src[i];
}

void ZeroBytes(u8* dst, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        dst[i] = 0;
}

bool MacLess(const u8 a[6], const u8 b[6])
{
    for (u32 i = 0; i < 6u; ++i)
    {
        if (a[i] < b[i])
            return true;
        if (a[i] > b[i])
            return false;
    }
    return false;
}

// Compose MAX(mac_a, mac_b) || MIN(mac_a, mac_b) per IEEE 802.11-2020 §12.4.
void BuildOrderedMacPair(const u8 mac_a[6], const u8 mac_b[6], u8 out[12])
{
    if (MacLess(mac_a, mac_b))
    {
        CopyBytes(out, mac_b, 6u);
        CopyBytes(out + 6u, mac_a, 6u);
    }
    else
    {
        CopyBytes(out, mac_a, 6u);
        CopyBytes(out + 6u, mac_b, 6u);
    }
}

void BigIntSetSmall(BigInt* out, u32 v)
{
    duetos::crypto::BigIntZero(out);
    if (v != 0u)
    {
        out->limbs[0] = v;
        out->used = 1u;
    }
}

// Right-shift a BigInt by 2 bits (used to compute (p + 1) / 4 for P-256).
void BigIntShiftRight2(BigInt* out, const BigInt& in)
{
    duetos::crypto::BigIntZero(out);
    if (in.used == 0u)
        return;
    for (u32 i = 0; i < in.used; ++i)
    {
        u32 w = in.limbs[i] >> 2u;
        if (i + 1u < in.used)
            w |= (in.limbs[i + 1u] & 3u) << 30u;
        out->limbs[i] = w;
    }
    u32 u = in.used;
    while (u > 0u && out->limbs[u - 1u] == 0u)
        --u;
    out->used = u;
}

// --- Prime-field arithmetic mod p on top of duetos::crypto::BigInt ----------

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

void FpMul(BigInt* out, const BigInt& a, const BigInt& b, const BigInt& p)
{
    BigInt prod{};
    duetos::crypto::BigIntMul(&prod, a, b);
    duetos::crypto::BigIntMod(out, prod, p);
}

void FpInv(BigInt* out, const BigInt& a, const BigInt& p)
{
    BigInt two{};
    BigIntSetSmall(&two, 2u);
    BigInt pm2{};
    duetos::crypto::BigIntSub(&pm2, p, two);
    duetos::crypto::BigIntModExp(out, a, pm2, p);
}

// Compute sqrt_exp = (p + 1) / 4 for P-256 (p == 3 mod 4).
void ComputeP256SqrtExp(BigInt* out, const BigInt& p)
{
    BigInt one{};
    BigIntSetSmall(&one, 1u);
    BigInt pp1{};
    duetos::crypto::BigIntAdd(&pp1, p, one);
    BigIntShiftRight2(out, pp1);
}

// Evaluate g(x) = x^3 + a*x + b (mod p).
void EvalCurveRhs(BigInt* out, const BigInt& x, const Curve& curve)
{
    BigInt x2{}, x3{}, ax{}, tmp{};
    FpMul(&x2, x, x, curve.p);
    FpMul(&x3, x2, x, curve.p);
    FpMul(&ax, curve.a, x, curve.p);
    FpAdd(&tmp, x3, ax, curve.p);
    FpAdd(out, tmp, curve.b, curve.p);
}

// --- Jacobian P-256 point operations over duetos::net::ec::Curve ------------

struct Jacobian
{
    BigInt x;
    BigInt y;
    BigInt z;
};

void JacSetInfinity(Jacobian* q)
{
    BigIntSetSmall(&q->x, 1u);
    BigIntSetSmall(&q->y, 1u);
    duetos::crypto::BigIntZero(&q->z);
}

void JacFromAffine(Jacobian* out, const Point& p)
{
    if (p.infinity)
    {
        JacSetInfinity(out);
        return;
    }
    duetos::crypto::BigIntCopy(&out->x, p.x);
    duetos::crypto::BigIntCopy(&out->y, p.y);
    BigIntSetSmall(&out->z, 1u);
}

void JacDouble(Jacobian* out, const Jacobian& in, const BigInt& a, const BigInt& p)
{
    if (duetos::crypto::BigIntIsZero(in.z) || duetos::crypto::BigIntIsZero(in.y))
    {
        JacSetInfinity(out);
        return;
    }

    BigInt xx{}, yy{}, yyyy{}, zz{}, s{}, m{}, t{}, tmp{}, tmp2{};
    FpMul(&yy, in.y, in.y, p);
    FpMul(&yyyy, yy, yy, p);
    FpMul(&zz, in.z, in.z, p);
    FpMul(&xx, in.x, in.x, p);

    FpMul(&s, in.x, yy, p);
    FpAdd(&s, s, s, p);
    FpAdd(&s, s, s, p);

    FpMul(&t, zz, zz, p);
    FpMul(&tmp, a, t, p);
    FpAdd(&m, xx, xx, p);
    FpAdd(&m, m, xx, p);
    FpAdd(&m, m, tmp, p);

    FpMul(&t, m, m, p);
    FpAdd(&tmp, s, s, p);
    FpSub(&out->x, t, tmp, p);

    FpSub(&tmp, s, out->x, p);
    FpMul(&tmp2, m, tmp, p);
    FpAdd(&t, yyyy, yyyy, p);
    FpAdd(&t, t, t, p);
    FpAdd(&t, t, t, p);
    FpSub(&out->y, tmp2, t, p);

    FpMul(&tmp, in.y, in.z, p);
    FpAdd(&out->z, tmp, tmp, p);
}

void JacAdd(Jacobian* out, const Jacobian& p1, const Jacobian& p2, const BigInt& a, const BigInt& p)
{
    if (duetos::crypto::BigIntIsZero(p1.z))
    {
        duetos::crypto::BigIntCopy(&out->x, p2.x);
        duetos::crypto::BigIntCopy(&out->y, p2.y);
        duetos::crypto::BigIntCopy(&out->z, p2.z);
        return;
    }
    if (duetos::crypto::BigIntIsZero(p2.z))
    {
        duetos::crypto::BigIntCopy(&out->x, p1.x);
        duetos::crypto::BigIntCopy(&out->y, p1.y);
        duetos::crypto::BigIntCopy(&out->z, p1.z);
        return;
    }

    BigInt z1z1{}, z2z2{}, u1{}, u2{}, s1{}, s2{}, tmp{};
    FpMul(&z1z1, p1.z, p1.z, p);
    FpMul(&z2z2, p2.z, p2.z, p);
    FpMul(&u1, p1.x, z2z2, p);
    FpMul(&u2, p2.x, z1z1, p);
    FpMul(&tmp, p2.z, z2z2, p);
    FpMul(&s1, p1.y, tmp, p);
    FpMul(&tmp, p1.z, z1z1, p);
    FpMul(&s2, p2.y, tmp, p);

    BigInt h{}, r{};
    FpSub(&h, u2, u1, p);
    FpSub(&r, s2, s1, p);

    if (duetos::crypto::BigIntIsZero(h))
    {
        if (duetos::crypto::BigIntIsZero(r))
        {
            JacDouble(out, p1, a, p);
            return;
        }
        JacSetInfinity(out);
        return;
    }

    BigInt hh{}, hhh{}, u1hh{}, t1{}, t2{};
    FpMul(&hh, h, h, p);
    FpMul(&hhh, hh, h, p);
    FpMul(&u1hh, u1, hh, p);

    FpMul(&t1, r, r, p);
    FpSub(&t1, t1, hhh, p);
    FpAdd(&t2, u1hh, u1hh, p);
    FpSub(&out->x, t1, t2, p);

    FpSub(&t1, u1hh, out->x, p);
    FpMul(&t1, r, t1, p);
    FpMul(&t2, s1, hhh, p);
    FpSub(&out->y, t1, t2, p);

    FpMul(&t1, p1.z, p2.z, p);
    FpMul(&out->z, t1, h, p);
}

bool JacToAffine(Point* out, const Jacobian& q, const BigInt& p)
{
    if (duetos::crypto::BigIntIsZero(q.z))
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

bool PointAddAffine(Point* out, const Point& p1, const Point& p2, const Curve& curve)
{
    Jacobian j1{}, j2{}, jsum{};
    JacFromAffine(&j1, p1);
    JacFromAffine(&j2, p2);
    JacAdd(&jsum, j1, j2, curve.a, curve.p);
    return JacToAffine(out, jsum, curve.p);
}

void PointNegateAffine(Point* out, const Point& in, const Curve& curve)
{
    if (in.infinity)
    {
        out->infinity = true;
        return;
    }
    duetos::crypto::BigIntCopy(&out->x, in.x);
    if (duetos::crypto::BigIntIsZero(in.y))
        duetos::crypto::BigIntZero(&out->y);
    else
        FpSub(&out->y, curve.p, in.y, curve.p);
    out->infinity = false;
}

// Constant-iteration-count 256-bit scalar multiply over P-256.
bool ScalarMulP256(Point* out, const BigInt& k, const Point& base, const Curve& curve)
{
    if (base.infinity || duetos::crypto::BigIntIsZero(k))
    {
        out->infinity = true;
        return false;
    }

    Jacobian acc{};
    JacSetInfinity(&acc);
    Jacobian basej{};
    JacFromAffine(&basej, base);

    for (i32 bit = 255; bit >= 0; --bit)
    {
        Jacobian dbl{};
        JacDouble(&dbl, acc, curve.a, curve.p);
        acc = dbl;

        const u32 w = static_cast<u32>(bit) / 32u;
        const u32 wb = static_cast<u32>(bit) % 32u;
        const u32 b = (w < k.used) ? ((k.limbs[w] >> wb) & 1u) : 0u;
        if (b != 0u)
        {
            Jacobian sum{};
            JacAdd(&sum, acc, basej, curve.a, curve.p);
            acc = sum;
        }
    }
    return JacToAffine(out, acc, curve.p);
}

void PointToSaePoint(const Point& p, SaePoint* out)
{
    if (p.infinity)
    {
        *out = {};
        return;
    }
    duetos::crypto::BigIntToBytesBE(p.x, out->x, kSaeFieldBytes);
    duetos::crypto::BigIntToBytesBE(p.y, out->y, kSaeFieldBytes);
    out->valid = true;
}

// Reuse duetos::net::ec::ParsePublicKey for strict on-curve P-256 validation.
bool SaePointToAffine(const Curve& curve, const SaePoint& pt, Point* out)
{
    if (!pt.valid)
        return false;
    u8 sec1[1u + kSaeElementBytes];
    sec1[0] = 0x04u;
    CopyBytes(sec1 + 1u, pt.x, kSaeFieldBytes);
    CopyBytes(sec1 + 1u + kSaeFieldBytes, pt.y, kSaeFieldBytes);
    return duetos::net::ec::ParsePublicKey(curve, sec1, static_cast<u32>(sizeof(sec1)), out);
}

// RFC 9380 §6.6.2 Simplified SWU map for NIST P-256 (Z = -10 mod p).
// Reuses scratch BigInts to keep kernel stack usage compact.
bool MapToCurveSswuP256(const Curve& curve, const BigInt& u, Point* out)
{
    BigInt tv1{}, tv2{}, x1{}, x2{}, gx1{}, gx2{}, tmp1{}, tmp2{};

    // Z = -10 mod p
    BigIntSetSmall(&tmp1, 10u);
    FpSub(&tmp2, curve.p, tmp1, curve.p); // tmp2 = Z

    // tv1 = Z * u^2, tv2 = tv1^2 + tv1
    FpMul(&tmp1, u, u, curve.p);
    FpMul(&tv1, tmp2, tmp1, curve.p);
    FpMul(&tmp1, tv1, tv1, curve.p);
    FpAdd(&tv2, tmp1, tv1, curve.p);

    if (duetos::crypto::BigIntIsZero(tv2))
    {
        // x1 = B / (Z * A) mod p  (tmp2 currently holds Z)
        FpMul(&tmp1, tmp2, curve.a, curve.p);
        FpInv(&tmp2, tmp1, curve.p);
        FpMul(&x1, curve.b, tmp2, curve.p);
    }
    else
    {
        // x1 = (-B / A) * (1 + 1 / tv2) mod p
        FpSub(&tmp1, curve.p, curve.b, curve.p); // -B
        FpInv(&tmp2, curve.a, curve.p);          // 1/A
        FpMul(&gx1, tmp1, tmp2, curve.p);        // gx1 holds -B/A temporarily

        FpInv(&tmp1, tv2, curve.p); // 1/tv2
        BigIntSetSmall(&tmp2, 1u);
        FpAdd(&tv2, tmp2, tmp1, curve.p); // 1 + 1/tv2
        FpMul(&x1, gx1, tv2, curve.p);
    }

    EvalCurveRhs(&gx1, x1, curve);
    FpMul(&x2, tv1, x1, curve.p);
    EvalCurveRhs(&gx2, x2, curve);

    // Reuse tv1 as sqrt_exp = (p + 1) / 4, tv2 as y1, tmp1 as y1^2, tmp2 as y2.
    ComputeP256SqrtExp(&tv1, curve.p);
    duetos::crypto::BigIntModExp(&tv2, gx1, tv1, curve.p);
    FpMul(&tmp1, tv2, tv2, curve.p);

    if (duetos::crypto::BigIntCompare(tmp1, gx1) == 0)
    {
        duetos::crypto::BigIntCopy(&out->x, x1);
        duetos::crypto::BigIntCopy(&out->y, tv2);
    }
    else
    {
        duetos::crypto::BigIntModExp(&tmp2, gx2, tv1, curve.p);
        FpMul(&tmp1, tmp2, tmp2, curve.p);
        if (duetos::crypto::BigIntCompare(tmp1, gx2) != 0)
        {
            out->infinity = true;
            return false;
        }
        duetos::crypto::BigIntCopy(&out->x, x2);
        duetos::crypto::BigIntCopy(&out->y, tmp2);
    }

    // RFC 9380 §4.1 sgn0(v) = v mod 2 for prime fields.
    const u32 sgn_u = (u.used > 0u) ? (u.limbs[0] & 1u) : 0u;
    const u32 sgn_y = (out->y.used > 0u) ? (out->y.limbs[0] & 1u) : 0u;
    if (sgn_u != sgn_y && !duetos::crypto::BigIntIsZero(out->y))
        FpSub(&out->y, curve.p, out->y, curve.p);

    out->infinity = false;
    return true;
}

bool ValidateScalarInRange(const Curve& curve, const BigInt& s, u32 min_val)
{
    BigInt min_bi{};
    BigIntSetSmall(&min_bi, min_val);
    return duetos::crypto::BigIntCompare(s, min_bi) >= 0 && duetos::crypto::BigIntCompare(s, curve.n) < 0;
}

// Compute Confirm MAC: HMAC-SHA256(KCK, send_confirm_le16 || s1 || e1.x || e1.y || s2 || e2.x || e2.y).
void ComputeConfirmMac(const u8 kck[kSaeKckBytes], u16 send_confirm, const u8 s1[kSaeScalarBytes], const SaePoint& e1,
                       const u8 s2[kSaeScalarBytes], const SaePoint& e2, u8 out_mac[kSaeConfirmBytes])
{
    u8 msg[2u + kSaeScalarBytes + kSaeElementBytes + kSaeScalarBytes + kSaeElementBytes];
    duetos::crypto::ScopeWipe wipe_msg{msg, sizeof(msg)};
    u32 off = 0;
    WriteLe16(msg, off, send_confirm);
    off += 2u;
    CopyBytes(msg + off, s1, kSaeScalarBytes);
    off += kSaeScalarBytes;
    CopyBytes(msg + off, e1.x, kSaeFieldBytes);
    off += kSaeFieldBytes;
    CopyBytes(msg + off, e1.y, kSaeFieldBytes);
    off += kSaeFieldBytes;
    CopyBytes(msg + off, s2, kSaeScalarBytes);
    off += kSaeScalarBytes;
    CopyBytes(msg + off, e2.x, kSaeFieldBytes);
    off += kSaeFieldBytes;
    CopyBytes(msg + off, e2.y, kSaeFieldBytes);
    off += kSaeFieldBytes;

    duetos::crypto::HmacSha256(kck, kSaeKckBytes, msg, off, out_mac);
}

// Derive K = (own_rand * (peer_scalar * PWE + peer_element)).x -> KCK, PMK, PMKID.
::duetos::core::Result<void> DeriveSessionKeys(SaeContext& ctx)
{
    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    Point pwe_pt{};
    Point peer_elem_pt{};
    if (!SaePointToAffine(curve, ctx.pwe, &pwe_pt) || !SaePointToAffine(curve, ctx.peer_element, &peer_elem_pt))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    BigInt own_rand{}, own_scalar{}, peer_scalar{};
    duetos::crypto::ScopeWipe wipe_rand{&own_rand, sizeof(own_rand)};
    if (!duetos::crypto::BigIntFromBytesBE(&own_rand, ctx.own_rand, kSaeScalarBytes) ||
        !duetos::crypto::BigIntFromBytesBE(&own_scalar, ctx.own_scalar, kSaeScalarBytes) ||
        !duetos::crypto::BigIntFromBytesBE(&peer_scalar, ctx.peer_scalar, kSaeScalarBytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (!ValidateScalarInRange(curve, own_rand, 1u) || !ValidateScalarInRange(curve, peer_scalar, 2u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    // peer_scaled = peer_scalar * PWE; inner = peer_scaled + peer_element;
    // K_point = own_rand * inner.
    Point peer_scaled{};
    Point inner{};
    Point k_point{};
    if (!ScalarMulP256(&peer_scaled, peer_scalar, pwe_pt, curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (!PointAddAffine(&inner, peer_scaled, peer_elem_pt, curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (!ScalarMulP256(&k_point, own_rand, inner, curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    u8 k_be[kSaeFieldBytes];
    u8 keyseed[duetos::crypto::kSha256DigestBytes];
    u8 scalar_sum_be[kSaeScalarBytes];
    u8 kck_pmk[kSaeKckBytes + kSaePmkBytes];
    u8 pmkid_hash[duetos::crypto::kSha256DigestBytes];
    duetos::crypto::ScopeWipe wipe_k{k_be, sizeof(k_be)};
    duetos::crypto::ScopeWipe wipe_ks{keyseed, sizeof(keyseed)};
    duetos::crypto::ScopeWipe wipe_kp{kck_pmk, sizeof(kck_pmk)};

    duetos::crypto::BigIntToBytesBE(k_point.x, k_be, kSaeFieldBytes);
    duetos::crypto::HkdfSha256Extract(nullptr, 0u, k_be, kSaeFieldBytes, keyseed);

    // context = (own_scalar + peer_scalar) mod r (symmetric between both peers).
    BigInt scalar_sum{};
    FpAdd(&scalar_sum, own_scalar, peer_scalar, curve.n);
    duetos::crypto::BigIntToBytesBE(scalar_sum, scalar_sum_be, kSaeScalarBytes);

    static constexpr char kLabel[] = "SAE KCK and PMK";
    constexpr u32 kLabelLen = 15u;
    u8 info[kLabelLen + kSaeScalarBytes];
    for (u32 i = 0; i < kLabelLen; ++i)
        info[i] = static_cast<u8>(kLabel[i]);
    CopyBytes(info + kLabelLen, scalar_sum_be, kSaeScalarBytes);

    if (!duetos::crypto::HkdfSha256Expand(keyseed, info, static_cast<u32>(sizeof(info)), kck_pmk,
                                          static_cast<u32>(sizeof(kck_pmk))))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    CopyBytes(ctx.kck, kck_pmk, kSaeKckBytes);
    CopyBytes(ctx.pmk, kck_pmk + kSaeKckBytes, kSaePmkBytes);

    // PMKID = first 16 bytes of SHA-256((scalar_a + scalar_b) mod r).
    duetos::crypto::Sha256Hash(scalar_sum_be, kSaeScalarBytes, pmkid_hash);
    CopyBytes(ctx.pmkid, pmkid_hash, kSaePmkidBytes);

    ctx.keys_derived = true;
    return ::duetos::core::Result<void>{};
}

bool GenerateRandomScalarInRange(const Curve& curve, BigInt* out, u8 out_be[kSaeScalarBytes])
{
    u8 rnd[40];
    duetos::crypto::ScopeWipe wipe_rnd{rnd, sizeof(rnd)};
    if (!duetos::core::RandomFillKeyBytes(rnd, sizeof(rnd)))
        return false;

    BigInt wide{}, r_minus_1{}, one{}, rem{};
    BigIntSetSmall(&one, 1u);
    duetos::crypto::BigIntSub(&r_minus_1, curve.n, one);
    if (!duetos::crypto::BigIntFromBytesBE(&wide, rnd, static_cast<u32>(sizeof(rnd))))
        return false;
    duetos::crypto::BigIntMod(&rem, wide, r_minus_1);
    duetos::crypto::BigIntAdd(out, rem, one);
    duetos::crypto::BigIntToBytesBE(*out, out_be, kSaeScalarBytes);
    return ValidateScalarInRange(curve, *out, 1u);
}

} // namespace

const char* SaeStateName(SaeState s)
{
    switch (s)
    {
    case SaeState::Nothing:
        return "nothing";
    case SaeState::Committed:
        return "committed";
    case SaeState::Confirmed:
        return "confirmed";
    case SaeState::Accepted:
        return "accepted";
    default:
        return "?";
    }
}

::duetos::core::Result<void> SaeValidateScalar(const u8 scalar_be[kSaeScalarBytes])
{
    if (scalar_be == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    BigInt s{};
    if (!duetos::crypto::BigIntFromBytesBE(&s, scalar_be, kSaeScalarBytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (!ValidateScalarInRange(curve, s, 2u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeValidatePoint(const SaePoint& pt)
{
    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    Point affine{};
    if (!SaePointToAffine(curve, pt, &affine))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeDerivePweHuntingPecking(const u8 mac_a[6], const u8 mac_b[6], const u8* password,
                                                        u32 password_len, const u8* password_id, u32 password_id_len,
                                                        u32 iterations, SaePoint* out_pwe)
{
    if (out_pwe == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out_pwe = {};

    if (mac_a == nullptr || mac_b == nullptr || password == nullptr || password_len == 0u ||
        password_len > kSaePasswordMaxBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (password_id_len > 0u && (password_id == nullptr || password_id_len > kSaePasswordIdMaxBytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 steps = (iterations == 0u) ? kSaeHuntingPeckingDefaultIters : iterations;
    if (steps > kSaeHuntingPeckingMaxIters)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    u8 addrs[12];
    BuildOrderedMacPair(mac_a, mac_b, addrs);

    u8 p_be[kSaeFieldBytes];
    duetos::crypto::BigIntToBytesBE(curve.p, p_be, kSaeFieldBytes);

    BigInt sqrt_exp{};
    ComputeP256SqrtExp(&sqrt_exp, curve.p);

    u8 msg[kSaePasswordMaxBytes + kSaePasswordIdMaxBytes + 1u];
    u8 pwd_seed[duetos::crypto::kSha256DigestBytes];
    u8 pwd_value[kSaeFieldBytes];
    duetos::crypto::ScopeWipe wipe_msg{msg, sizeof(msg)};
    duetos::crypto::ScopeWipe wipe_seed{pwd_seed, sizeof(pwd_seed)};
    duetos::crypto::ScopeWipe wipe_val{pwd_value, sizeof(pwd_value)};

    CopyBytes(msg, password, password_len);
    if (password_id_len > 0u)
        CopyBytes(msg + password_len, password_id, password_id_len);
    const u32 counter_off = password_len + password_id_len;

    bool found = false;
    u8 best_x[kSaeFieldBytes] = {};
    u8 best_y[kSaeFieldBytes] = {};

    // Execute all `steps` iterations unconditionally (constant-step ceiling) to
    // prevent timing side-channels from leaking which counter yielded a square.
    for (u32 counter = 1u; counter <= steps; ++counter)
    {
        msg[counter_off] = static_cast<u8>(counter & 0xFFu);
        duetos::crypto::HmacSha256(addrs, static_cast<u32>(sizeof(addrs)), msg, counter_off + 1u, pwd_seed);
        duetos::crypto::KdfSha256(pwd_seed, static_cast<u32>(sizeof(pwd_seed)), "SAE Hunting and Pecking", p_be,
                                  kSaeFieldBytes, kSaeFieldBytes * 8u, pwd_value);

        BigInt cand_x{};
        (void)duetos::crypto::BigIntFromBytesBE(&cand_x, pwd_value, kSaeFieldBytes);
        const bool x_ok = (duetos::crypto::BigIntCompare(cand_x, curve.p) < 0);
        if (!x_ok)
            BigIntSetSmall(&cand_x, 0u);

        BigInt y_sq{}, y{}, y_check{};
        EvalCurveRhs(&y_sq, cand_x, curve);
        duetos::crypto::BigIntModExp(&y, y_sq, sqrt_exp, curve.p);
        FpMul(&y_check, y, y, curve.p);

        const bool is_qr = (duetos::crypto::BigIntCompare(y_check, y_sq) == 0);
        const u32 save_lsb = static_cast<u32>(pwd_seed[duetos::crypto::kSha256DigestBytes - 1u] & 1u);
        const u32 y_lsb = (y.used > 0u) ? (y.limbs[0] & 1u) : 0u;
        if (y_lsb != save_lsb && !duetos::crypto::BigIntIsZero(y))
            FpSub(&y, curve.p, y, curve.p);

        u8 cand_x_be[kSaeFieldBytes];
        u8 cand_y_be[kSaeFieldBytes];
        duetos::crypto::BigIntToBytesBE(cand_x, cand_x_be, kSaeFieldBytes);
        duetos::crypto::BigIntToBytesBE(y, cand_y_be, kSaeFieldBytes);

        const u8 take_mask = (x_ok && is_qr && !found) ? 0xFFu : 0x00u;
        duetos::crypto::ConstTimeCopy(take_mask, best_x, cand_x_be, kSaeFieldBytes);
        duetos::crypto::ConstTimeCopy(take_mask, best_y, cand_y_be, kSaeFieldBytes);
        if (take_mask != 0u)
            found = true;
    }

    if (!found)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    CopyBytes(out_pwe->x, best_x, kSaeFieldBytes);
    CopyBytes(out_pwe->y, best_y, kSaeFieldBytes);
    out_pwe->valid = true;
    return SaeValidatePoint(*out_pwe);
}

::duetos::core::Result<void> SaeDerivePtH2e(const u8* ssid, u32 ssid_len, const u8* password, u32 password_len,
                                            const u8* password_id, u32 password_id_len, SaePoint* out_pt)
{
    if (out_pt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out_pt = {};

    if (ssid == nullptr || ssid_len == 0u || ssid_len > kSaeSsidMaxBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (password == nullptr || password_len == 0u || password_len > kSaePasswordMaxBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (password_id_len > 0u && (password_id == nullptr || password_id_len > kSaePasswordIdMaxBytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    u8 ikm[kSaePasswordMaxBytes + kSaePasswordIdMaxBytes];
    u8 pwd_seed[duetos::crypto::kSha256DigestBytes];
    u8 u1_bytes[48];
    u8 u2_bytes[48];
    duetos::crypto::ScopeWipe wipe_ikm{ikm, sizeof(ikm)};
    duetos::crypto::ScopeWipe wipe_seed{pwd_seed, sizeof(pwd_seed)};
    duetos::crypto::ScopeWipe wipe_u1{u1_bytes, sizeof(u1_bytes)};
    duetos::crypto::ScopeWipe wipe_u2{u2_bytes, sizeof(u2_bytes)};

    CopyBytes(ikm, password, password_len);
    if (password_id_len > 0u)
        CopyBytes(ikm + password_len, password_id, password_id_len);
    const u32 ikm_len = password_len + password_id_len;

    // IEEE 802.11-2020 §12.4.4.2.3:
    //   pwd-seed = HKDF-Extract(SSID, password [|| identifier])
    //   u1 = HKDF-Expand(pwd-seed, "SAE Hash to Element u1 P1", L=48) mod p
    //   u2 = HKDF-Expand(pwd-seed, "SAE Hash to Element u2 P2", L=48) mod p
    duetos::crypto::HkdfSha256Extract(ssid, ssid_len, ikm, ikm_len, pwd_seed);

    static constexpr char kInfoU1[] = "SAE Hash to Element u1 P1";
    static constexpr char kInfoU2[] = "SAE Hash to Element u2 P2";
    if (!duetos::crypto::HkdfSha256Expand(pwd_seed, reinterpret_cast<const u8*>(kInfoU1), 25u, u1_bytes, 48u) ||
        !duetos::crypto::HkdfSha256Expand(pwd_seed, reinterpret_cast<const u8*>(kInfoU2), 25u, u2_bytes, 48u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    BigInt raw{}, u_fe{};
    Point p1{}, p2{}, pt{};
    if (!duetos::crypto::BigIntFromBytesBE(&raw, u1_bytes, 48u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    duetos::crypto::BigIntMod(&u_fe, raw, curve.p);
    if (!MapToCurveSswuP256(curve, u_fe, &p1))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (!duetos::crypto::BigIntFromBytesBE(&raw, u2_bytes, 48u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    duetos::crypto::BigIntMod(&u_fe, raw, curve.p);
    if (!MapToCurveSswuP256(curve, u_fe, &p2))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (!PointAddAffine(&pt, p1, p2, curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    PointToSaePoint(pt, out_pt);
    return SaeValidatePoint(*out_pt);
}

::duetos::core::Result<void> SaeDerivePweH2e(const u8 mac_a[6], const u8 mac_b[6], const u8* ssid, u32 ssid_len,
                                             const u8* password, u32 password_len, const u8* password_id,
                                             u32 password_id_len, SaePoint* out_pwe)
{
    if (out_pwe == nullptr || mac_a == nullptr || mac_b == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out_pwe = {};

    SaePoint pt{};
    auto pt_res = SaeDerivePtH2e(ssid, ssid_len, password, password_len, password_id, password_id_len, &pt);
    if (!pt_res.has_value())
        return pt_res;

    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    Point pt_affine{};
    if (!SaePointToAffine(curve, pt, &pt_affine))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    // IEEE 802.11-2020 §12.4.5.4:
    //   prk = HKDF-Extract(0^32, MAX(MAC_A, MAC_B) || MIN(MAC_A, MAC_B))
    //   val = (HKDF-Expand(prk, "SAE-H2E PWE", 40) mod (r - 1)) + 1
    //   PWE = val * PT
    u8 addrs[12];
    BuildOrderedMacPair(mac_a, mac_b, addrs);

    u8 prk[duetos::crypto::kSha256DigestBytes];
    u8 val_bytes[40];
    duetos::crypto::ScopeWipe wipe_prk{prk, sizeof(prk)};
    duetos::crypto::ScopeWipe wipe_val{val_bytes, sizeof(val_bytes)};

    duetos::crypto::HkdfSha256Extract(nullptr, 0u, addrs, static_cast<u32>(sizeof(addrs)), prk);
    static constexpr char kH2ePweInfo[] = "SAE-H2E PWE";
    if (!duetos::crypto::HkdfSha256Expand(prk, reinterpret_cast<const u8*>(kH2ePweInfo), 11u, val_bytes, 40u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    BigInt wide{}, one{}, r_minus_1{}, rem{}, val{};
    BigIntSetSmall(&one, 1u);
    duetos::crypto::BigIntSub(&r_minus_1, curve.n, one);
    if (!duetos::crypto::BigIntFromBytesBE(&wide, val_bytes, 40u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    duetos::crypto::BigIntMod(&rem, wide, r_minus_1);
    duetos::crypto::BigIntAdd(&val, rem, one);

    Point pwe_affine{};
    if (!ScalarMulP256(&pwe_affine, val, pt_affine, curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    PointToSaePoint(pwe_affine, out_pwe);
    return SaeValidatePoint(*out_pwe);
}

::duetos::core::Result<void> SaeInit(SaeContext& ctx, const SaeConfig& cfg)
{
    SaeWipe(ctx);
    ctx.state = SaeState::Nothing;
    ctx.method = cfg.method;
    CopyBytes(ctx.own_mac, cfg.own_mac, 6u);
    CopyBytes(ctx.peer_mac, cfg.peer_mac, 6u);

    ::duetos::core::Result<void> pwe_res = ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cfg.method == SaePweMethod::HuntingAndPecking)
    {
        pwe_res = SaeDerivePweHuntingPecking(cfg.own_mac, cfg.peer_mac, cfg.password, cfg.password_len, cfg.password_id,
                                             cfg.password_id_len, cfg.hp_iterations, &ctx.pwe);
    }
    else if (cfg.method == SaePweMethod::HashToElement)
    {
        pwe_res = SaeDerivePweH2e(cfg.own_mac, cfg.peer_mac, cfg.ssid, cfg.ssid_len, cfg.password, cfg.password_len,
                                  cfg.password_id, cfg.password_id_len, &ctx.pwe);
    }
    else
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    if (!pwe_res.has_value())
    {
        SaeWipe(ctx);
        return pwe_res;
    }

    diag::RecordOk(diag::Layer::KeyMgmt, "sae-init", static_cast<u64>(cfg.method), kSaeGroupP256, 0);
    return ::duetos::core::Result<void>{};
}

void SaeWipe(SaeContext& ctx)
{
    duetos::crypto::VolatileZero(&ctx, sizeof(ctx));
}

::duetos::core::Result<void> SaeEncodeAntiCloggingRejection(u16 group_id, const u8* token, u32 token_len,
                                                            bool h2e_container, u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr || token == nullptr || token_len == 0u ||
        token_len > kSaeAntiCloggingMaxBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 needed = kSaeAuthHdrBytes + 2u + (h2e_container ? (3u + token_len) : token_len);
    if (cap < needed)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    WriteLe16(out_buf, 0u, kSaeAuthAlgorithm);
    WriteLe16(out_buf, 2u, kSaeAuthSeqCommit);
    WriteLe16(out_buf, 4u, kSaeStatusAntiCloggingTokenRequired);
    WriteLe16(out_buf, 6u, group_id);

    u32 off = 8u;
    if (h2e_container)
    {
        out_buf[off++] = kSaeIeElementIdExtension;
        out_buf[off++] = static_cast<u8>(1u + token_len);
        out_buf[off++] = kSaeAntiCloggingIeExtId;
    }
    CopyBytes(out_buf + off, token, token_len);
    off += token_len;
    *out_len = off;
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeEncodeCommit(const SaeCommitFrame& f, u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (f.group_id != kSaeGroupP256)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    if (f.anti_clogging_token_len > kSaeAntiCloggingMaxBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (f.is_anti_clogging_request || f.status_code == kSaeStatusAntiCloggingTokenRequired)
    {
        return SaeEncodeAntiCloggingRejection(f.group_id, f.anti_clogging_token, f.anti_clogging_token_len, false,
                                              out_buf, cap, out_len);
    }

    if (f.status_code != kSaeStatusSuccess && f.status_code != kSaeStatusH2e)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto sv = SaeValidateScalar(f.scalar);
    if (!sv.has_value())
        return sv;
    auto pv = SaeValidatePoint(f.element);
    if (!pv.has_value())
        return pv;

    const bool h2e_token_ie = (f.status_code == kSaeStatusH2e && f.anti_clogging_token_len > 0u);
    const u32 token_wire_bytes = h2e_token_ie ? (3u + f.anti_clogging_token_len) : f.anti_clogging_token_len;
    const u32 needed = kSaeCommitMinBytes + token_wire_bytes;
    if (cap < needed)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    WriteLe16(out_buf, 0u, kSaeAuthAlgorithm);
    WriteLe16(out_buf, 2u, kSaeAuthSeqCommit);
    WriteLe16(out_buf, 4u, f.status_code);
    WriteLe16(out_buf, 6u, f.group_id);

    u32 off = 8u;
    if (!h2e_token_ie && f.anti_clogging_token_len > 0u)
    {
        CopyBytes(out_buf + off, f.anti_clogging_token, f.anti_clogging_token_len);
        off += f.anti_clogging_token_len;
    }

    CopyBytes(out_buf + off, f.scalar, kSaeScalarBytes);
    off += kSaeScalarBytes;
    CopyBytes(out_buf + off, f.element.x, kSaeFieldBytes);
    off += kSaeFieldBytes;
    CopyBytes(out_buf + off, f.element.y, kSaeFieldBytes);
    off += kSaeFieldBytes;

    if (h2e_token_ie)
    {
        out_buf[off++] = kSaeIeElementIdExtension;
        out_buf[off++] = static_cast<u8>(1u + f.anti_clogging_token_len);
        out_buf[off++] = kSaeAntiCloggingIeExtId;
        CopyBytes(out_buf + off, f.anti_clogging_token, f.anti_clogging_token_len);
        off += f.anti_clogging_token_len;
    }

    *out_len = off;
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeDecodeCommit(const u8* buf, u32 len, SaeCommitFrame* out)
{
    if (buf == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = {};
    if (len < kSaeAuthHdrBytes + 2u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u16 alg = ReadLe16(buf, 0u);
    const u16 seq = ReadLe16(buf, 2u);
    const u16 status = ReadLe16(buf, 4u);
    const u16 group = ReadLe16(buf, 6u);
    if (alg != kSaeAuthAlgorithm || seq != kSaeAuthSeqCommit)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (group != kSaeGroupP256)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    out->status_code = status;
    out->group_id = group;

    if (status == kSaeStatusAntiCloggingTokenRequired)
    {
        const u32 rem = len - 8u;
        if (rem == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};
        const u8* tok_ptr = buf + 8u;
        u32 tok_len = rem;
        if (rem >= 3u && buf[8] == kSaeIeElementIdExtension && buf[10] == kSaeAntiCloggingIeExtId)
        {
            // H2E Anti-Clogging Token Container element: honour its length byte
            // (Element ID Extension + token). A length that runs past the frame
            // or leaves no token is corrupt; bytes after the element are other
            // elements and are not part of the token.
            const u32 ie_len = static_cast<u32>(buf[9]);
            if (ie_len < 2u || ie_len + 2u > rem)
            {
                *out = {};
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            tok_ptr = buf + 11u;
            tok_len = ie_len - 1u;
        }
        if (tok_len == 0u || tok_len > kSaeAntiCloggingMaxBytes)
        {
            *out = {};
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        CopyBytes(out->anti_clogging_token, tok_ptr, tok_len);
        out->anti_clogging_token_len = tok_len;
        out->is_anti_clogging_request = true;
        return ::duetos::core::Result<void>{};
    }

    if (status != kSaeStatusSuccess && status != kSaeStatusH2e)
    {
        *out = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (len < kSaeCommitMinBytes)
    {
        *out = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};
    }

    u32 scalar_off = 8u;
    const u32 extra = len - kSaeCommitMinBytes;
    if (extra > 0u)
    {
        // H2E places an Anti-Clogging Token Container IE after element; H&P places
        // raw token bytes between group_id and scalar.
        if (status == kSaeStatusH2e && extra >= 3u && buf[kSaeCommitMinBytes] == kSaeIeElementIdExtension &&
            buf[kSaeCommitMinBytes + 2u] == kSaeAntiCloggingIeExtId &&
            static_cast<u32>(buf[kSaeCommitMinBytes + 1u]) + 2u == extra)
        {
            const u32 tok_len = extra - 3u;
            if (tok_len == 0u || tok_len > kSaeAntiCloggingMaxBytes)
            {
                *out = {};
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            CopyBytes(out->anti_clogging_token, buf + kSaeCommitMinBytes + 3u, tok_len);
            out->anti_clogging_token_len = tok_len;
        }
        else
        {
            if (extra > kSaeAntiCloggingMaxBytes)
            {
                *out = {};
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            CopyBytes(out->anti_clogging_token, buf + 8u, extra);
            out->anti_clogging_token_len = extra;
            scalar_off = 8u + extra;
        }
    }

    CopyBytes(out->scalar, buf + scalar_off, kSaeScalarBytes);
    CopyBytes(out->element.x, buf + scalar_off + kSaeScalarBytes, kSaeFieldBytes);
    CopyBytes(out->element.y, buf + scalar_off + kSaeScalarBytes + kSaeFieldBytes, kSaeFieldBytes);
    out->element.valid = true;

    auto sv = SaeValidateScalar(out->scalar);
    if (!sv.has_value())
    {
        *out = {};
        return sv;
    }
    auto pv = SaeValidatePoint(out->element);
    if (!pv.has_value())
    {
        *out = {};
        return pv;
    }
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeEncodeConfirm(const SaeConfirmFrame& f, u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (f.status_code != kSaeStatusSuccess)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kSaeConfirmFrameBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    WriteLe16(out_buf, 0u, kSaeAuthAlgorithm);
    WriteLe16(out_buf, 2u, kSaeAuthSeqConfirm);
    WriteLe16(out_buf, 4u, f.status_code);
    WriteLe16(out_buf, 6u, f.send_confirm);
    CopyBytes(out_buf + 8u, f.confirm, kSaeConfirmBytes);
    *out_len = kSaeConfirmFrameBytes;
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeDecodeConfirm(const u8* buf, u32 len, SaeConfirmFrame* out)
{
    if (buf == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = {};
    if (len < kSaeConfirmFrameBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};
    if (len != kSaeConfirmFrameBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u16 alg = ReadLe16(buf, 0u);
    const u16 seq = ReadLe16(buf, 2u);
    const u16 status = ReadLe16(buf, 4u);
    if (alg != kSaeAuthAlgorithm || seq != kSaeAuthSeqConfirm || status != kSaeStatusSuccess)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    out->status_code = status;
    out->send_confirm = ReadLe16(buf, 6u);
    CopyBytes(out->confirm, buf + 8u, kSaeConfirmBytes);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeBuildCommit(SaeContext& ctx, const u8* rand_be32, const u8* mask_be32, u8* out_buf,
                                            u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!ctx.pwe.valid)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (ctx.state != SaeState::Nothing && ctx.state != SaeState::Committed)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    Curve curve{};
    if (!duetos::net::ec::GetCurve(CurveId::P256, &curve))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    // Only generate fresh (rand, mask, scalar, element) on the initial Commit;
    // retries (e.g., after Status=76 Anti-Clogging Token) reuse our Commit values.
    if (!ctx.own_commit_ready)
    {
        Point pwe_pt{};
        if (!SaePointToAffine(curve, ctx.pwe, &pwe_pt))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

        BigInt rand_bi{}, mask_bi{}, scalar_bi{};
        duetos::crypto::ScopeWipe wipe_r{&rand_bi, sizeof(rand_bi)};
        duetos::crypto::ScopeWipe wipe_m{&mask_bi, sizeof(mask_bi)};

        if (rand_be32 != nullptr && mask_be32 != nullptr)
        {
            if (!duetos::crypto::BigIntFromBytesBE(&rand_bi, rand_be32, kSaeScalarBytes) ||
                !duetos::crypto::BigIntFromBytesBE(&mask_bi, mask_be32, kSaeScalarBytes))
                return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
            if (!ValidateScalarInRange(curve, rand_bi, 1u) || !ValidateScalarInRange(curve, mask_bi, 1u))
                return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
            FpAdd(&scalar_bi, rand_bi, mask_bi, curve.n);
            if (!ValidateScalarInRange(curve, scalar_bi, 2u))
                return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
            CopyBytes(ctx.own_rand, rand_be32, kSaeScalarBytes);
            CopyBytes(ctx.own_mask, mask_be32, kSaeScalarBytes);
        }
        else if (rand_be32 == nullptr && mask_be32 == nullptr)
        {
            bool ok = false;
            for (u32 attempt = 0; attempt < 16u; ++attempt)
            {
                if (!GenerateRandomScalarInRange(curve, &rand_bi, ctx.own_rand) ||
                    !GenerateRandomScalarInRange(curve, &mask_bi, ctx.own_mask))
                    continue;
                FpAdd(&scalar_bi, rand_bi, mask_bi, curve.n);
                if (ValidateScalarInRange(curve, scalar_bi, 2u))
                {
                    ok = true;
                    break;
                }
            }
            if (!ok)
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        else
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        }

        // element = -(mask * PWE) per RFC 7664 §2.2 / IEEE 802.11-2020 §12.4.7.2.
        Point mask_pwe{}, elem_pt{};
        if (!ScalarMulP256(&mask_pwe, mask_bi, pwe_pt, curve))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        PointNegateAffine(&elem_pt, mask_pwe, curve);

        duetos::crypto::BigIntToBytesBE(scalar_bi, ctx.own_scalar, kSaeScalarBytes);
        PointToSaePoint(elem_pt, &ctx.own_element);
        ctx.own_commit_ready = true;
    }

    SaeCommitFrame cf{};
    cf.status_code = (ctx.method == SaePweMethod::HashToElement) ? kSaeStatusH2e : kSaeStatusSuccess;
    cf.group_id = kSaeGroupP256;
    CopyBytes(cf.scalar, ctx.own_scalar, kSaeScalarBytes);
    cf.element = ctx.own_element;
    if (ctx.anti_clogging_token_len > 0u)
    {
        CopyBytes(cf.anti_clogging_token, ctx.anti_clogging_token, ctx.anti_clogging_token_len);
        cf.anti_clogging_token_len = ctx.anti_clogging_token_len;
    }

    auto er = SaeEncodeCommit(cf, out_buf, cap, out_len);
    if (!er.has_value())
        return er;

    if (ctx.state == SaeState::Nothing)
        ctx.state = SaeState::Committed;

    // If the peer's Commit was already received while we were in Nothing, check
    // reflection and derive session keys now.
    if (ctx.peer_commit_seen && !ctx.keys_derived)
    {
        const bool same_scalar = duetos::crypto::ConstTimeEqual(ctx.peer_scalar, ctx.own_scalar, kSaeScalarBytes);
        const bool same_elem = duetos::crypto::ConstTimeEqual(ctx.peer_element.x, ctx.own_element.x, kSaeFieldBytes) &&
                               duetos::crypto::ConstTimeEqual(ctx.peer_element.y, ctx.own_element.y, kSaeFieldBytes);
        if (same_scalar || same_elem)
        {
            ++ctx.reflection_rejects;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        auto kr = DeriveSessionKeys(ctx);
        if (!kr.has_value())
            return kr;
        ctx.state = SaeState::Confirmed;
    }

    diag::RecordOk(diag::Layer::KeyMgmt, "sae-commit-tx", static_cast<u64>(ctx.method), ctx.anti_clogging_token_len,
                   *out_len);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeRebuildCommit(const SaeContext& ctx, u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!ctx.own_commit_ready || (ctx.state != SaeState::Committed && ctx.state != SaeState::Confirmed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    SaeCommitFrame cf{};
    cf.status_code = (ctx.method == SaePweMethod::HashToElement) ? kSaeStatusH2e : kSaeStatusSuccess;
    cf.group_id = kSaeGroupP256;
    CopyBytes(cf.scalar, ctx.own_scalar, kSaeScalarBytes);
    cf.element = ctx.own_element;
    if (ctx.anti_clogging_token_len > 0u)
    {
        CopyBytes(cf.anti_clogging_token, ctx.anti_clogging_token, ctx.anti_clogging_token_len);
        cf.anti_clogging_token_len = ctx.anti_clogging_token_len;
    }
    auto er = SaeEncodeCommit(cf, out_buf, cap, out_len);
    if (!er.has_value())
        return er;
    diag::RecordOk(diag::Layer::KeyMgmt, "sae-commit-retx", static_cast<u64>(ctx.method), ctx.anti_clogging_token_len,
                   *out_len);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeProcessCommit(SaeContext& ctx, const u8* frame, u32 len, SaeCommitAction* out_action)
{
    if (out_action != nullptr)
        *out_action = SaeCommitAction::None;
    if (frame == nullptr || !ctx.pwe.valid)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (ctx.state != SaeState::Nothing && ctx.state != SaeState::Committed)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    SaeCommitFrame cf{};
    auto dr = SaeDecodeCommit(frame, len, &cf);
    if (!dr.has_value())
    {
        ++ctx.invalid_commits;
        diag::RecordErr(diag::Layer::KeyMgmt, "sae-commit-bad", static_cast<u32>(dr.error()), len, 0, 0);
        return dr;
    }

    if (cf.is_anti_clogging_request)
    {
        if (ctx.state != SaeState::Committed)
        {
            ++ctx.invalid_commits;
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        if (ctx.anti_clogging_retries >= kSaeAntiCloggingMaxRetries)
        {
            diag::RecordErr(diag::Layer::KeyMgmt, "sae-clog-retry-cap",
                            static_cast<u32>(::duetos::core::ErrorCode::Overflow), ctx.anti_clogging_retries, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        CopyBytes(ctx.anti_clogging_token, cf.anti_clogging_token, cf.anti_clogging_token_len);
        ctx.anti_clogging_token_len = cf.anti_clogging_token_len;
        ++ctx.anti_clogging_retries;
        if (out_action != nullptr)
            *out_action = SaeCommitAction::RetryWithToken;
        diag::RecordOk(diag::Layer::KeyMgmt, "sae-clog-token", cf.anti_clogging_token_len, ctx.anti_clogging_retries,
                       0);
        return ::duetos::core::Result<void>{};
    }

    // Enforce method parity (prevent silent H2E -> H&P downgrade).
    const u16 expected_status = (ctx.method == SaePweMethod::HashToElement) ? kSaeStatusH2e : kSaeStatusSuccess;
    if (cf.status_code != expected_status)
    {
        ++ctx.invalid_commits;
        diag::RecordErr(diag::Layer::KeyMgmt, "sae-method-mismatch",
                        static_cast<u32>(::duetos::core::ErrorCode::Corrupt), cf.status_code, expected_status, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    // Reflection attack defense (IEEE 802.11-2020 §12.4.8.6.3): reject any peer
    // commit echoing our own scalar or our own element.
    if (ctx.own_commit_ready)
    {
        const bool same_scalar = duetos::crypto::ConstTimeEqual(cf.scalar, ctx.own_scalar, kSaeScalarBytes);
        const bool same_elem = duetos::crypto::ConstTimeEqual(cf.element.x, ctx.own_element.x, kSaeFieldBytes) &&
                               duetos::crypto::ConstTimeEqual(cf.element.y, ctx.own_element.y, kSaeFieldBytes);
        if (same_scalar || same_elem)
        {
            ++ctx.reflection_rejects;
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/wpa3_sae",
                        "SAE reflection attack detected — commit discarded");
            diag::RecordErr(diag::Layer::KeyMgmt, "sae-reflection",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), ctx.reflection_rejects, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
    }

    CopyBytes(ctx.peer_scalar, cf.scalar, kSaeScalarBytes);
    ctx.peer_element = cf.element;
    ctx.peer_commit_seen = true;

    if (ctx.own_commit_ready)
    {
        auto kr = DeriveSessionKeys(ctx);
        if (!kr.has_value())
        {
            ZeroBytes(ctx.peer_scalar, kSaeScalarBytes);
            ctx.peer_element = {};
            ctx.peer_commit_seen = false;
            return kr;
        }
        ctx.state = SaeState::Confirmed;
        if (out_action != nullptr)
            *out_action = SaeCommitAction::SendConfirm;
        diag::RecordOk(diag::Layer::KeyMgmt, "sae-keys-derived", static_cast<u64>(ctx.method), 0, 0);
    }

    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeBuildConfirm(SaeContext& ctx, u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!ctx.keys_derived || (ctx.state != SaeState::Confirmed && ctx.state != SaeState::Accepted))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    u16 sc = 0;
    if (ctx.state == SaeState::Accepted)
    {
        sc = 0xFFFFu;
    }
    else
    {
        if (ctx.send_confirm == 0xFFFEu)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        ++ctx.send_confirm;
        sc = ctx.send_confirm;
    }

    SaeConfirmFrame cf{};
    cf.status_code = kSaeStatusSuccess;
    cf.send_confirm = sc;
    ComputeConfirmMac(ctx.kck, sc, ctx.own_scalar, ctx.own_element, ctx.peer_scalar, ctx.peer_element, cf.confirm);

    auto er = SaeEncodeConfirm(cf, out_buf, cap, out_len);
    if (!er.has_value())
        return er;
    diag::RecordOk(diag::Layer::KeyMgmt, "sae-confirm-tx", sc, *out_len, 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeProcessConfirm(SaeContext& ctx, const u8* frame, u32 len)
{
    if (frame == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!ctx.keys_derived || (ctx.state != SaeState::Confirmed && ctx.state != SaeState::Accepted))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    SaeConfirmFrame cf{};
    auto dr = SaeDecodeConfirm(frame, len, &cf);
    if (!dr.has_value())
    {
        ++ctx.confirm_failures;
        return dr;
    }

    if (ctx.peer_confirm_seen && cf.send_confirm <= ctx.peer_rc && cf.send_confirm != 0xFFFFu)
    {
        ++ctx.confirm_failures;
        diag::RecordErr(diag::Layer::KeyMgmt, "sae-confirm-replay",
                        static_cast<u32>(::duetos::core::ErrorCode::Corrupt), cf.send_confirm, ctx.peer_rc, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    u8 expected[kSaeConfirmBytes];
    duetos::crypto::ScopeWipe wipe_exp{expected, sizeof(expected)};
    ComputeConfirmMac(ctx.kck, cf.send_confirm, ctx.peer_scalar, ctx.peer_element, ctx.own_scalar, ctx.own_element,
                      expected);

    if (!duetos::crypto::ConstTimeEqual(expected, cf.confirm, kSaeConfirmBytes))
    {
        ++ctx.confirm_failures;
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/wpa3_sae",
                    "SAE Confirm MAC mismatch — authentication rejected");
        diag::RecordErr(diag::Layer::KeyMgmt, "sae-confirm-mac-fail",
                        static_cast<u32>(::duetos::core::ErrorCode::Corrupt), cf.send_confirm, ctx.confirm_failures, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    ctx.peer_rc = cf.send_confirm;
    ctx.peer_confirm_seen = true;
    ctx.state = SaeState::Accepted;
    diag::RecordOk(diag::Layer::KeyMgmt, "sae-accepted", cf.send_confirm, static_cast<u64>(ctx.method), 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> SaeExportEapolHandoff(const SaeContext& ctx, EapolPmkHandoff* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = {};
    if (ctx.state != SaeState::Accepted || !ctx.keys_derived)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return EapolPreparePmkHandoff(EapolAkmSuite::Sae, ctx.pmk, ctx.pmkid, kSaePmkidBytes, out);
}

} // namespace duetos::net::wireless
