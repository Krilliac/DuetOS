// tests/host/test_livepatch_elf_wave21.cpp
//
// Wave 21 Track 4 host regression tests covering:
//   - kernel/core/livepatch_elf.{h,cpp}
//       1. `.kpatch` ("DKPT" v1) wire codec, fail-closed RFC 8032 Ed25519
//          signature + SHA-256 verification before trusting any offsets or ELF
//          headers, signature/payload/malleability tamper rejection.
//       2. Strict bounds-checked ELF64 `ET_REL` (`EM_X86_64`) parser, W^X
//          section flag enforcement, symbol alignment validation, relocation
//          bounds/overflow checks (`R_X86_64_PC32`, `R_X86_64_PLT32`,
//          `R_X86_64_64`), and W^X-safe patch code arena staging.
//       3. KCFI pre-flight target-hash check & automatic signed replacement
//          registration, quiescence active-frame collision rollback, mid-batch
//          write failure rollback, multi-patch atomic commit + revert restoring
//          original prologues, and `LivepatchElfSelfTest()` PASS in
//          `g_crypto_serial`.
//
// Host CMake target sources required:
//   kernel/core/livepatch_elf.cpp
//   kernel/core/livepatch.cpp
//   kernel/security/kcfi.cpp
//   kernel/crypto/ed25519.cpp
//   kernel/crypto/sha256.cpp
//   kernel/crypto/sha512.cpp

#include "host_test_helper.h"

#include "core/livepatch.h"
#include "core/livepatch_elf.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "crypto_host_shims.h"
#include "security/kcfi.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::core::livepatch;
using namespace duetos::security::kcfi;

// ---------------------------------------------------------------------------
// Test-only RFC 8032 PureEd25519 signing helper (NEVER shipped in kernel)
// ---------------------------------------------------------------------------

namespace test_ed25519
{

constexpr u64 kMask51 = (1ULL << 51u) - 1ULL;
constexpr u64 kTwoP0 = 2ULL * ((1ULL << 51u) - 19ULL);
constexpr u64 kTwoP14 = 2ULL * ((1ULL << 51u) - 1ULL);

struct U128
{
    u64 lo;
    u64 hi;
};

struct Fe
{
    u64 v[5];
};

struct ExtPoint
{
    Fe X;
    Fe Y;
    Fe Z;
    Fe T;
};

constexpr Fe k2D = {
    {0x69B9426B2F159ULL, 0x35050762ADD7AULL, 0x3CF44C0038052ULL, 0x6738CC7407977ULL, 0x2406D9DC56DFFULL}};
constexpr Fe kBaseX = {
    {0x62D608F25D51AULL, 0x412A4B4F6592AULL, 0x75B7171A4B31DULL, 0x1FF60527118FEULL, 0x216936D3CD6E5ULL}};
constexpr Fe kBaseY = {
    {0x6666666666658ULL, 0x4CCCCCCCCCCCCULL, 0x1999999999999ULL, 0x3333333333333ULL, 0x6666666666666ULL}};
constexpr Fe kBaseT = {
    {0x68AB3A5B7DDA3ULL, 0x00EEA2A5EADBBULL, 0x2AF8DF483C27EULL, 0x332B375274732ULL, 0x67875F0FD78B7ULL}};
constexpr Fe kZero = {{0ULL, 0ULL, 0ULL, 0ULL, 0ULL}};
constexpr Fe kOne = {{1ULL, 0ULL, 0ULL, 0ULL, 0ULL}};

constexpr u64 kOrderL[4] = {
    0x5812631A5CF5D3EDULL,
    0x14DEF9DEA2F79CD6ULL,
    0x0000000000000000ULL,
    0x1000000000000000ULL,
};

u64 LoadLe64(const u8* p)
{
    return static_cast<u64>(p[0]) | (static_cast<u64>(p[1]) << 8u) | (static_cast<u64>(p[2]) << 16u) |
           (static_cast<u64>(p[3]) << 24u) | (static_cast<u64>(p[4]) << 32u) | (static_cast<u64>(p[5]) << 40u) |
           (static_cast<u64>(p[6]) << 48u) | (static_cast<u64>(p[7]) << 56u);
}

void StoreLe64(u8* p, u64 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[4] = static_cast<u8>((v >> 32u) & 0xFFu);
    p[5] = static_cast<u8>((v >> 40u) & 0xFFu);
    p[6] = static_cast<u8>((v >> 48u) & 0xFFu);
    p[7] = static_cast<u8>((v >> 56u) & 0xFFu);
}

U128 Mul64(u64 a, u64 b)
{
    const u64 a0 = a & 0xFFFFFFFFULL;
    const u64 a1 = a >> 32u;
    const u64 b0 = b & 0xFFFFFFFFULL;
    const u64 b1 = b >> 32u;

    const u64 p00 = a0 * b0;
    const u64 p01 = a0 * b1;
    const u64 p10 = a1 * b0;
    const u64 p11 = a1 * b1;

    const u64 mid = (p00 >> 32u) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    const u64 lo = (p00 & 0xFFFFFFFFULL) | (mid << 32u);
    const u64 hi = p11 + (p01 >> 32u) + (p10 >> 32u) + (mid >> 32u);
    return {lo, hi};
}

U128 Add128(U128 a, U128 b)
{
    const u64 lo = a.lo + b.lo;
    const u64 carry = (lo < a.lo) ? 1ULL : 0ULL;
    return {lo, a.hi + b.hi + carry};
}

void FeCarry(Fe& f)
{
    u64 c = f.v[0] >> 51u;
    f.v[0] &= kMask51;
    f.v[1] += c;
    c = f.v[1] >> 51u;
    f.v[1] &= kMask51;
    f.v[2] += c;
    c = f.v[2] >> 51u;
    f.v[2] &= kMask51;
    f.v[3] += c;
    c = f.v[3] >> 51u;
    f.v[3] &= kMask51;
    f.v[4] += c;
    c = f.v[4] >> 51u;
    f.v[4] &= kMask51;
    f.v[0] += c * 19ULL;
    c = f.v[0] >> 51u;
    f.v[0] &= kMask51;
    f.v[1] += c;
}

void FeAdd(Fe& out, const Fe& a, const Fe& b)
{
    Fe r{};
    for (u32 i = 0u; i < 5u; ++i)
    {
        r.v[i] = a.v[i] + b.v[i];
    }
    FeCarry(r);
    out = r;
}

void FeSub(Fe& out, const Fe& a, const Fe& b)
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

void FeMul(Fe& out, const Fe& a, const Fe& b)
{
    const u64 b1_19 = b.v[1] * 19ULL;
    const u64 b2_19 = b.v[2] * 19ULL;
    const u64 b3_19 = b.v[3] * 19ULL;
    const u64 b4_19 = b.v[4] * 19ULL;

    U128 t0 = Mul64(a.v[0], b.v[0]);
    t0 = Add128(t0, Mul64(a.v[1], b4_19));
    t0 = Add128(t0, Mul64(a.v[2], b3_19));
    t0 = Add128(t0, Mul64(a.v[3], b2_19));
    t0 = Add128(t0, Mul64(a.v[4], b1_19));

    U128 t1 = Mul64(a.v[0], b.v[1]);
    t1 = Add128(t1, Mul64(a.v[1], b.v[0]));
    t1 = Add128(t1, Mul64(a.v[2], b4_19));
    t1 = Add128(t1, Mul64(a.v[3], b3_19));
    t1 = Add128(t1, Mul64(a.v[4], b2_19));

    U128 t2 = Mul64(a.v[0], b.v[2]);
    t2 = Add128(t2, Mul64(a.v[1], b.v[1]));
    t2 = Add128(t2, Mul64(a.v[2], b.v[0]));
    t2 = Add128(t2, Mul64(a.v[3], b4_19));
    t2 = Add128(t2, Mul64(a.v[4], b3_19));

    U128 t3 = Mul64(a.v[0], b.v[3]);
    t3 = Add128(t3, Mul64(a.v[1], b.v[2]));
    t3 = Add128(t3, Mul64(a.v[2], b.v[1]));
    t3 = Add128(t3, Mul64(a.v[3], b.v[0]));
    t3 = Add128(t3, Mul64(a.v[4], b4_19));

    U128 t4 = Mul64(a.v[0], b.v[4]);
    t4 = Add128(t4, Mul64(a.v[1], b.v[3]));
    t4 = Add128(t4, Mul64(a.v[2], b.v[2]));
    t4 = Add128(t4, Mul64(a.v[3], b.v[1]));
    t4 = Add128(t4, Mul64(a.v[4], b.v[0]));

    Fe r{};
    u64 c = (t0.lo >> 51u) | (t0.hi << 13u);
    r.v[0] = t0.lo & kMask51;
    t1 = Add128(t1, {c, 0ULL});

    c = (t1.lo >> 51u) | (t1.hi << 13u);
    r.v[1] = t1.lo & kMask51;
    t2 = Add128(t2, {c, 0ULL});

    c = (t2.lo >> 51u) | (t2.hi << 13u);
    r.v[2] = t2.lo & kMask51;
    t3 = Add128(t3, {c, 0ULL});

    c = (t3.lo >> 51u) | (t3.hi << 13u);
    r.v[3] = t3.lo & kMask51;
    t4 = Add128(t4, {c, 0ULL});

    c = (t4.lo >> 51u) | (t4.hi << 13u);
    r.v[4] = t4.lo & kMask51;
    r.v[0] += c * 19ULL;

    c = r.v[0] >> 51u;
    r.v[0] &= kMask51;
    r.v[1] += c;

    c = r.v[1] >> 51u;
    r.v[1] &= kMask51;
    r.v[2] += c;

    out = r;
}

void FeSqr(Fe& out, const Fe& a)
{
    FeMul(out, a, a);
}

void FeSqrN(Fe& out, const Fe& a, u32 n)
{
    Fe r = a;
    for (u32 i = 0u; i < n; ++i)
    {
        FeSqr(r, r);
    }
    out = r;
}

// Compute z^(p - 2) = z^(2^255 - 21) mod p.
void FeInv(Fe& out, const Fe& z)
{
    Fe t0{};
    Fe t1{};
    Fe t2{};
    Fe t3{};

    FeSqr(t0, z);       // z^2
    FeSqrN(t1, t0, 2u); // z^8
    FeMul(t1, z, t1);   // z^9
    FeMul(t0, t0, t1);  // z^11
    FeSqr(t2, t0);      // z^22
    FeMul(t1, t1, t2);  // z^(2^5 - 1)
    FeSqrN(t2, t1, 5u);
    FeMul(t1, t2, t1); // z^(2^10 - 1)
    FeSqrN(t2, t1, 10u);
    FeMul(t2, t2, t1); // z^(2^20 - 1)
    FeSqrN(t3, t2, 20u);
    FeMul(t2, t3, t2); // z^(2^40 - 1)
    FeSqrN(t2, t2, 10u);
    FeMul(t1, t2, t1); // z^(2^50 - 1)
    FeSqrN(t2, t1, 50u);
    FeMul(t2, t2, t1); // z^(2^100 - 1)
    FeSqrN(t3, t2, 100u);
    FeMul(t2, t3, t2); // z^(2^200 - 1)
    FeSqrN(t2, t2, 50u);
    FeMul(t1, t2, t1);  // z^(2^250 - 1)
    FeSqrN(t1, t1, 5u); // z^(2^255 - 32)
    FeMul(out, t1, t0); // z^(2^255 - 21)
}

void FeToBytes(u8 out[32], const Fe& f)
{
    Fe r = f;
    FeCarry(r);
    FeCarry(r);

    u64 q = (r.v[0] + 19ULL) >> 51u;
    q = (r.v[1] + q) >> 51u;
    q = (r.v[2] + q) >> 51u;
    q = (r.v[3] + q) >> 51u;
    q = (r.v[4] + q) >> 51u;

    r.v[0] += 19ULL * q;
    u64 c = r.v[0] >> 51u;
    r.v[0] &= kMask51;
    r.v[1] += c;
    c = r.v[1] >> 51u;
    r.v[1] &= kMask51;
    r.v[2] += c;
    c = r.v[2] >> 51u;
    r.v[2] &= kMask51;
    r.v[3] += c;
    c = r.v[3] >> 51u;
    r.v[3] &= kMask51;
    r.v[4] += c;
    r.v[4] &= kMask51;

    const u64 w0 = r.v[0] | (r.v[1] << 51u);
    const u64 w1 = (r.v[1] >> 13u) | (r.v[2] << 38u);
    const u64 w2 = (r.v[2] >> 26u) | (r.v[3] << 25u);
    const u64 w3 = (r.v[3] >> 39u) | (r.v[4] << 12u);

    StoreLe64(out + 0u, w0);
    StoreLe64(out + 8u, w1);
    StoreLe64(out + 16u, w2);
    StoreLe64(out + 24u, w3);
}

void PointAdd(ExtPoint& out, const ExtPoint& p, const ExtPoint& q)
{
    Fe y1mx1{};
    Fe y2mx2{};
    Fe A{};
    FeSub(y1mx1, p.Y, p.X);
    FeSub(y2mx2, q.Y, q.X);
    FeMul(A, y1mx1, y2mx2);

    Fe y1px1{};
    Fe y2px2{};
    Fe B{};
    FeAdd(y1px1, p.Y, p.X);
    FeAdd(y2px2, q.Y, q.X);
    FeMul(B, y1px1, y2px2);

    Fe t1_2d{};
    Fe C{};
    FeMul(t1_2d, p.T, k2D);
    FeMul(C, t1_2d, q.T);

    Fe z1z2{};
    Fe D{};
    FeMul(z1z2, p.Z, q.Z);
    FeAdd(D, z1z2, z1z2);

    Fe E{};
    Fe F{};
    Fe G{};
    Fe H{};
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

void PointDouble(ExtPoint& out, const ExtPoint& p)
{
    Fe A{};
    Fe B{};
    Fe z2{};
    Fe C{};
    Fe H{};
    Fe xpy{};
    Fe xpy2{};
    Fe E{};
    Fe G{};
    Fe F{};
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

void ScalarMulBase(ExtPoint& out, const u8 s[32])
{
    const ExtPoint base = {kBaseX, kBaseY, kOne, kBaseT};
    ExtPoint acc = {kZero, kOne, kOne, kZero};
    for (u32 bit = 256u; bit > 0u; --bit)
    {
        const u32 idx = bit - 1u;
        PointDouble(acc, acc);
        const u32 b = (static_cast<u32>(s[idx >> 3u]) >> (idx & 7u)) & 1u;
        if (b != 0u)
        {
            PointAdd(acc, acc, base);
        }
    }
    out = acc;
}

void PointEncode(u8 out[32], const ExtPoint& p)
{
    Fe zi{};
    FeInv(zi, p.Z);
    Fe x{};
    Fe y{};
    FeMul(x, p.X, zi);
    FeMul(y, p.Y, zi);
    u8 x_bytes[32] = {};
    FeToBytes(x_bytes, x);
    FeToBytes(out, y);
    out[31] = static_cast<u8>((out[31] & 0x7Fu) | static_cast<u8>((x_bytes[0] & 1u) << 7u));
}

bool U256Ge(const u64 a[4], const u64 b[4])
{
    for (u32 i = 4u; i > 0u; --i)
    {
        const u32 idx = i - 1u;
        if (a[idx] > b[idx])
        {
            return true;
        }
        if (a[idx] < b[idx])
        {
            return false;
        }
    }
    return true;
}

void U256Sub(u64 a[4], const u64 b[4])
{
    u64 borrow = 0ULL;
    for (u32 i = 0u; i < 4u; ++i)
    {
        const u64 ai = a[i];
        const u64 bi = b[i];
        const u64 d1 = ai - bi;
        const u64 b1 = (ai < bi) ? 1ULL : 0ULL;
        const u64 d2 = d1 - borrow;
        const u64 b2 = (d1 < borrow) ? 1ULL : 0ULL;
        a[i] = d2;
        borrow = b1 + b2;
    }
}

void ScalarReduceModL(u8 out[32], const u8 h[64])
{
    u64 rem[4] = {0ULL, 0ULL, 0ULL, 0ULL};
    for (u32 bit = 512u; bit > 0u; --bit)
    {
        const u32 idx = bit - 1u;
        const u64 b = static_cast<u64>((h[idx >> 3u] >> (idx & 7u)) & 1u);
        rem[3] = (rem[3] << 1u) | (rem[2] >> 63u);
        rem[2] = (rem[2] << 1u) | (rem[1] >> 63u);
        rem[1] = (rem[1] << 1u) | (rem[0] >> 63u);
        rem[0] = (rem[0] << 1u) | b;
        if (U256Ge(rem, kOrderL))
        {
            U256Sub(rem, kOrderL);
        }
    }
    for (u32 i = 0u; i < 4u; ++i)
    {
        StoreLe64(out + (i * 8u), rem[i]);
    }
}

void ScalarMulAddModL(u8 out[32], const u8 r[32], const u8 k[32], const u8 a[32])
{
    u64 rw[4] = {};
    u64 kw[4] = {};
    u64 aw[4] = {};
    for (u32 i = 0u; i < 4u; ++i)
    {
        rw[i] = LoadLe64(r + (i * 8u));
        kw[i] = LoadLe64(k + (i * 8u));
        aw[i] = LoadLe64(a + (i * 8u));
    }

    u64 prod[8] = {};
    for (u32 i = 0u; i < 4u; ++i)
    {
        u64 carry = 0ULL;
        for (u32 j = 0u; j < 4u; ++j)
        {
            U128 p = Mul64(kw[i], aw[j]);
            p = Add128(p, {prod[i + j], 0ULL});
            p = Add128(p, {carry, 0ULL});
            prod[i + j] = p.lo;
            carry = p.hi;
        }
        prod[i + 4u] += carry;
    }

    u64 carry = 0ULL;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const u64 add = (i < 4u) ? rw[i] : 0ULL;
        const U128 sum = Add128(Add128({prod[i], 0ULL}, {add, 0ULL}), {carry, 0ULL});
        prod[i] = sum.lo;
        carry = sum.hi;
    }

    u8 wide[64] = {};
    for (u32 i = 0u; i < 8u; ++i)
    {
        StoreLe64(wide + (i * 8u), prod[i]);
    }
    ScalarReduceModL(out, wide);
}

void PublicKey(const u8 seed[32], u8 pub_out[32])
{
    u8 h[64] = {};
    duetos::crypto::Sha512Hash(seed, 32u, h);
    h[0] = static_cast<u8>(h[0] & 248u);
    h[31] = static_cast<u8>((h[31] & 127u) | 64u);
    ExtPoint A{};
    ScalarMulBase(A, h);
    PointEncode(pub_out, A);
}

void Sign(const u8 seed[32], const u8* msg, u32 msg_len, u8 sig_out[64])
{
    u8 h[64] = {};
    duetos::crypto::Sha512Hash(seed, 32u, h);
    u8 a[32] = {};
    std::memcpy(a, h, 32u);
    a[0] = static_cast<u8>(a[0] & 248u);
    a[31] = static_cast<u8>((a[31] & 127u) | 64u);
    const u8* prefix = h + 32u;

    ExtPoint A_pt{};
    ScalarMulBase(A_pt, a);
    u8 pub[32] = {};
    PointEncode(pub, A_pt);

    u8 r_hash[64] = {};
    {
        duetos::crypto::Sha512Ctx ctx{};
        duetos::crypto::Sha512Init(ctx);
        duetos::crypto::Sha512Update(ctx, prefix, 32u);
        if (msg_len > 0u)
        {
            duetos::crypto::Sha512Update(ctx, msg, msg_len);
        }
        duetos::crypto::Sha512Final(ctx, r_hash);
    }
    u8 r_scalar[32] = {};
    ScalarReduceModL(r_scalar, r_hash);

    ExtPoint R_pt{};
    ScalarMulBase(R_pt, r_scalar);
    u8 R_enc[32] = {};
    PointEncode(R_enc, R_pt);

    u8 k_hash[64] = {};
    {
        duetos::crypto::Sha512Ctx ctx{};
        duetos::crypto::Sha512Init(ctx);
        duetos::crypto::Sha512Update(ctx, R_enc, 32u);
        duetos::crypto::Sha512Update(ctx, pub, 32u);
        if (msg_len > 0u)
        {
            duetos::crypto::Sha512Update(ctx, msg, msg_len);
        }
        duetos::crypto::Sha512Final(ctx, k_hash);
    }
    u8 k_scalar[32] = {};
    ScalarReduceModL(k_scalar, k_hash);

    u8 s_scalar[32] = {};
    ScalarMulAddModL(s_scalar, r_scalar, k_scalar, a);

    std::memcpy(sig_out, R_enc, 32u);
    std::memcpy(sig_out + 32u, s_scalar, 32u);
}

} // namespace test_ed25519

// RFC 8032 TEST 1 & TEST 2 seeds/keys.
constexpr u8 kSeed1[32] = {
    0x9Du, 0x61u, 0xB1u, 0x9Du, 0xEFu, 0xFDu, 0x5Au, 0x60u, 0xBAu, 0x84u, 0x4Au, 0xF4u, 0x92u, 0xECu, 0x2Cu, 0xC4u,
    0x44u, 0x49u, 0xC5u, 0x69u, 0x7Bu, 0x32u, 0x69u, 0x19u, 0x70u, 0x3Bu, 0xACu, 0x03u, 0x1Cu, 0xAEu, 0x7Fu, 0x60u,
};

constexpr u8 kSeed2[32] = {
    0x4Cu, 0xCDu, 0x08u, 0x9Bu, 0x28u, 0xFFu, 0x96u, 0xDAu, 0x9Du, 0xB6u, 0xC3u, 0x46u, 0xECu, 0x11u, 0x4Eu, 0x0Fu,
    0x5Bu, 0x8Au, 0x31u, 0x9Fu, 0x35u, 0xABu, 0xA6u, 0x24u, 0xDAu, 0x8Cu, 0xF6u, 0xEDu, 0x4Fu, 0xB8u, 0xA6u, 0xFBu,
};

constexpr u8 kOrderLBytes[32] = {
    0xEDu, 0xD3u, 0xF5u, 0x5Cu, 0x1Au, 0x63u, 0x12u, 0x58u, 0xD6u, 0x9Cu, 0xF7u, 0xA2u, 0xDEu, 0xF9u, 0xDEu, 0x14u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u,
};

// ---------------------------------------------------------------------------
// ELF64 ET_REL + `.kpatch` bundle builders for host tests
// ---------------------------------------------------------------------------

void AppendLe16(std::vector<u8>& buf, u16 v)
{
    buf.push_back(static_cast<u8>(v & 0xFFu));
    buf.push_back(static_cast<u8>((v >> 8u) & 0xFFu));
}

void AppendLe32(std::vector<u8>& buf, u32 v)
{
    buf.push_back(static_cast<u8>(v & 0xFFu));
    buf.push_back(static_cast<u8>((v >> 8u) & 0xFFu));
    buf.push_back(static_cast<u8>((v >> 16u) & 0xFFu));
    buf.push_back(static_cast<u8>((v >> 24u) & 0xFFu));
}

void AppendLe64(std::vector<u8>& buf, u64 v)
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        buf.push_back(static_cast<u8>((v >> (i * 8u)) & 0xFFu));
    }
}

u32 ReadLe32Host(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64Host(const u8* p)
{
    return test_ed25519::LoadLe64(p);
}

void AlignPad(std::vector<u8>& buf, std::size_t align)
{
    while ((buf.size() % align) != 0u)
    {
        buf.push_back(0u);
    }
}

struct ElfSymSpec
{
    std::string name;
    u8 bind;
    u8 type;
    u16 shndx;
    u64 value;
    u64 size;
};

struct ElfRelaSpec
{
    u64 offset;
    u32 sym_idx;
    u32 rel_type;
    i64 addend;
};

struct ElfBuildSpec
{
    u16 e_type = kElfEtRel;
    u16 e_machine = kElfEmX86_64;
    std::string text_section_name = ".text.patch";
    u64 text_flags = kElfShfAlloc | kElfShfExecInstr;
    u64 text_align = 16ULL;
    std::vector<u8> text_bytes;
    std::vector<ElfSymSpec> syms;
    std::vector<ElfRelaSpec> relas;
    bool include_symtab = true;
    bool include_rela = true;
    bool terminate_shstrtab = true;
};

std::vector<u8> BuildElf64Object(const ElfBuildSpec& spec)
{
    std::vector<u8> shstrtab;
    shstrtab.push_back(0u);
    auto add_str = [](std::vector<u8>& tab, const std::string& s) -> u32
    {
        const u32 off = static_cast<u32>(tab.size());
        for (char c : s)
        {
            tab.push_back(static_cast<u8>(c));
        }
        tab.push_back(0u);
        return off;
    };

    const u32 shname_shstrtab = add_str(shstrtab, ".shstrtab");
    const u32 shname_text = add_str(shstrtab, spec.text_section_name);
    const u32 shname_strtab = add_str(shstrtab, ".strtab");
    const u32 shname_symtab = add_str(shstrtab, ".symtab");
    const u32 shname_rela = add_str(shstrtab, ".rela.text.patch");
    if (!spec.terminate_shstrtab && !shstrtab.empty())
    {
        shstrtab.back() = static_cast<u8>('X');
    }

    std::vector<u8> strtab;
    strtab.push_back(0u);
    std::vector<u8> symtab;
    // STN_UNDEF
    for (u32 i = 0u; i < kElf64SymSize; ++i)
    {
        symtab.push_back(0u);
    }
    for (const ElfSymSpec& sym : spec.syms)
    {
        const u32 name_off = sym.name.empty() ? 0u : add_str(strtab, sym.name);
        AppendLe32(symtab, name_off);
        symtab.push_back(Elf64SymInfo(sym.bind, sym.type));
        symtab.push_back(0u);
        AppendLe16(symtab, sym.shndx);
        AppendLe64(symtab, sym.value);
        AppendLe64(symtab, sym.size);
    }

    std::vector<u8> rela_bytes;
    for (const ElfRelaSpec& r : spec.relas)
    {
        AppendLe64(rela_bytes, r.offset);
        AppendLe64(rela_bytes, Elf64RelInfo(r.sym_idx, r.rel_type));
        AppendLe64(rela_bytes, static_cast<u64>(r.addend));
    }

    // Reserve 64 bytes for Ehdr.
    std::vector<u8> elf(kElf64EhdrSize, 0u);

    const u64 off_shstrtab = static_cast<u64>(elf.size());
    elf.insert(elf.end(), shstrtab.begin(), shstrtab.end());

    AlignPad(elf, 16u);
    const u64 off_text = static_cast<u64>(elf.size());
    elf.insert(elf.end(), spec.text_bytes.begin(), spec.text_bytes.end());

    u64 off_strtab = 0ULL;
    u64 off_symtab = 0ULL;
    u64 off_rela = 0ULL;
    if (spec.include_symtab)
    {
        off_strtab = static_cast<u64>(elf.size());
        elf.insert(elf.end(), strtab.begin(), strtab.end());

        AlignPad(elf, 8u);
        off_symtab = static_cast<u64>(elf.size());
        elf.insert(elf.end(), symtab.begin(), symtab.end());
    }
    if (spec.include_rela)
    {
        AlignPad(elf, 8u);
        off_rela = static_cast<u64>(elf.size());
        elf.insert(elf.end(), rela_bytes.begin(), rela_bytes.end());
    }

    AlignPad(elf, 8u);
    const u64 off_shdrs = static_cast<u64>(elf.size());

    auto append_shdr = [&](u32 name, u32 type, u64 flags, u64 addr, u64 offset, u64 size, u32 link, u32 info,
                           u64 addralign, u64 entsize)
    {
        AppendLe32(elf, name);
        AppendLe32(elf, type);
        AppendLe64(elf, flags);
        AppendLe64(elf, addr);
        AppendLe64(elf, offset);
        AppendLe64(elf, size);
        AppendLe32(elf, link);
        AppendLe32(elf, info);
        AppendLe64(elf, addralign);
        AppendLe64(elf, entsize);
    };

    u16 shnum = 0u;
    // 0: SHT_NULL
    append_shdr(0u, kElfShtNull, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
    ++shnum;
    // 1: .shstrtab
    append_shdr(shname_shstrtab, kElfShtStrtab, 0ULL, 0ULL, off_shstrtab, static_cast<u64>(shstrtab.size()), 0u, 0u,
                1ULL, 0ULL);
    ++shnum;
    // 2: .text.patch
    append_shdr(shname_text, kElfShtProgbits, spec.text_flags, 0ULL, off_text, static_cast<u64>(spec.text_bytes.size()),
                0u, 0u, spec.text_align, 0ULL);
    ++shnum;

    u32 symtab_idx = 0u;
    if (spec.include_symtab)
    {
        const u32 strtab_idx = shnum;
        append_shdr(shname_strtab, kElfShtStrtab, 0ULL, 0ULL, off_strtab, static_cast<u64>(strtab.size()), 0u, 0u, 1ULL,
                    0ULL);
        ++shnum;

        symtab_idx = shnum;
        append_shdr(shname_symtab, kElfShtSymtab, 0ULL, 0ULL, off_symtab, static_cast<u64>(symtab.size()), strtab_idx,
                    1u, 8ULL, kElf64SymSize);
        ++shnum;
    }
    if (spec.include_rela)
    {
        append_shdr(shname_rela, kElfShtRela, 0ULL, 0ULL, off_rela, static_cast<u64>(rela_bytes.size()), symtab_idx, 2u,
                    8ULL, kElf64RelaSize);
        ++shnum;
    }

    // Write Ehdr at [0..64).
    std::vector<u8> ehdr;
    ehdr.push_back(kElfMagic0);
    ehdr.push_back(kElfMagic1);
    ehdr.push_back(kElfMagic2);
    ehdr.push_back(kElfMagic3);
    ehdr.push_back(kElfClass64);
    ehdr.push_back(kElfData2Lsb);
    ehdr.push_back(kElfEvCurrent);
    for (u32 i = 0u; i < 9u; ++i)
    {
        ehdr.push_back(0u);
    }
    AppendLe16(ehdr, spec.e_type);
    AppendLe16(ehdr, spec.e_machine);
    AppendLe32(ehdr, kElfEvCurrent);
    AppendLe64(ehdr, 0ULL);
    AppendLe64(ehdr, 0ULL);
    AppendLe64(ehdr, off_shdrs);
    AppendLe32(ehdr, 0u);
    AppendLe16(ehdr, static_cast<u16>(kElf64EhdrSize));
    AppendLe16(ehdr, 0u);
    AppendLe16(ehdr, 0u);
    AppendLe16(ehdr, static_cast<u16>(kElf64ShdrSize));
    AppendLe16(ehdr, shnum);
    AppendLe16(ehdr, 1u); // .shstrtab is index 1
    std::memcpy(elf.data(), ehdr.data(), kElf64EhdrSize);

    return elf;
}

KpatchPatchDesc MakePatchDesc(u32 id, u32 ver, const char* sym, u64 target_va, u64 sym_off, u32 target_len,
                              u32 kcfi_hash, u32 repl_size, const u8 prologue[kLivePatchJmpSize])
{
    KpatchPatchDesc d{};
    d.patch_id = id;
    d.version = ver;
    if (sym != nullptr)
    {
        const std::size_t n = std::strlen(sym);
        const std::size_t copy = (n < kLivePatchSymbolCap - 1u) ? n : (kLivePatchSymbolCap - 1u);
        std::memcpy(d.target_symbol, sym, copy);
    }
    d.target_addr = target_va;
    d.sym_offset_in_elf = sym_off;
    d.target_len = target_len;
    d.kcfi_type_hash = kcfi_hash;
    d.replacement_size = repl_size;
    std::memcpy(d.expected_prologue, prologue, kLivePatchJmpSize);
    return d;
}

std::vector<u8> BuildSignedBundle(const u8 seed[32], u32 flags, const std::vector<KpatchPatchDesc>& descs,
                                  const std::vector<u8>& elf_bytes)
{
    std::vector<u8> manifest;
    manifest.resize(descs.size() * kKpatchDescWireSize);
    for (std::size_t i = 0u; i < descs.size(); ++i)
    {
        (void)SerializeKpatchPatchDesc(descs[i], manifest.data() + (i * kKpatchDescWireSize));
    }

    KpatchBundleHeader hdr{};
    std::memcpy(hdr.magic, kKpatchMagic, 4u);
    hdr.version = kKpatchVersion;
    hdr.flags = flags;
    hdr.patch_count = static_cast<u32>(descs.size());
    hdr.manifest_offset = static_cast<u64>(kKpatchHeaderWireSize);
    hdr.manifest_size = static_cast<u64>(manifest.size());
    hdr.elf_offset = hdr.manifest_offset + hdr.manifest_size;
    hdr.elf_size = static_cast<u64>(elf_bytes.size());

    (void)ComputeKpatchPayloadSha256(manifest.data(), hdr.manifest_size, elf_bytes.data(), hdr.elf_size,
                                     hdr.payload_sha256);

    u8 sign_msg[kKpatchSignMessageSize] = {};
    (void)BuildKpatchSignMessage(hdr, sign_msg);
    test_ed25519::Sign(seed, sign_msg, kKpatchSignMessageSize, hdr.ed25519_sig);

    std::vector<u8> bundle(kKpatchHeaderWireSize, 0u);
    (void)SerializeKpatchHeader(hdr, bundle.data());
    bundle.insert(bundle.end(), manifest.begin(), manifest.end());
    bundle.insert(bundle.end(), elf_bytes.begin(), elf_bytes.end());
    return bundle;
}

// ---------------------------------------------------------------------------
// Mock target memory, symbol resolver, and W^X protection tracker
// ---------------------------------------------------------------------------

struct MockTargets
{
    static constexpr u32 kMax = 4u;
    u64 vas[kMax] = {};
    u8 bufs[kMax][16] = {};
    u32 count = 0u;
    u32 fail_write_call = 0xFFFFFFFFu;
    u32 write_calls = 0u;
};

bool MockReadBytes(void* ctx, u64 target_va, u8* out_buf, u32 len)
{
    auto* m = static_cast<MockTargets*>(ctx);
    if (m == nullptr || len != kLivePatchJmpSize)
    {
        return false;
    }
    for (u32 i = 0u; i < m->count; ++i)
    {
        if (m->vas[i] == target_va)
        {
            std::memcpy(out_buf, m->bufs[i], len);
            return true;
        }
    }
    return false;
}

bool MockWriteBytes(void* ctx, u64 target_va, const u8* in_buf, u32 len)
{
    auto* m = static_cast<MockTargets*>(ctx);
    if (m == nullptr || len != kLivePatchJmpSize)
    {
        return false;
    }
    const u32 call_idx = m->write_calls++;
    if (m->fail_write_call != 0xFFFFFFFFu && call_idx == m->fail_write_call)
    {
        return false;
    }
    for (u32 i = 0u; i < m->count; ++i)
    {
        if (m->vas[i] == target_va)
        {
            std::memcpy(m->bufs[i], in_buf, len);
            return true;
        }
    }
    return false;
}

struct WxRecorder
{
    std::vector<KpatchArenaProt> history;
};

bool RecordWxProt(void* ctx, u64, u64, KpatchArenaProt prot)
{
    auto* rec = static_cast<WxRecorder*>(ctx);
    if (rec == nullptr)
    {
        return false;
    }
    rec->history.push_back(prot);
    return true;
}

struct SymEntry
{
    const char* name;
    u64 va;
};

struct SymTableCtx
{
    const SymEntry* entries;
    u32 count;
};

// The synthetic target/arena VAs used here are not kernel `.text`, so the
// production KCFI trampoline validator (default when no hook is set) refuses
// them. Bundles that must commit inject this accepting verifier; the
// validator itself and the refusal path are covered by
// test_livepatch_trampoline_wiring_wave26.
KcfiTrampolineVerdict AcceptTrampolineForTest(void*, u64, u64, u32) noexcept
{
    return KcfiTrampolineVerdict::Valid;
}

bool ResolveFromTable(void* ctx, const char* name, u64* out_va)
{
    const auto* tbl = static_cast<const SymTableCtx*>(ctx);
    if (tbl == nullptr || name == nullptr || out_va == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < tbl->count; ++i)
    {
        if (std::strcmp(tbl->entries[i].name, name) == 0)
        {
            *out_va = tbl->entries[i].va;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 1. Verify test-only Ed25519 signer against RFC 8032 §7.1 TEST 1, 2
// ---------------------------------------------------------------------------

void TestEd25519SignHelperVectors()
{
    static constexpr u8 kExpPub1[32] = {
        0xD7u, 0x5Au, 0x98u, 0x01u, 0x82u, 0xB1u, 0x0Au, 0xB7u, 0xD5u, 0x4Bu, 0xFEu, 0xD3u, 0xC9u, 0x64u, 0x07u, 0x3Au,
        0x0Eu, 0xE1u, 0x72u, 0xF3u, 0xDAu, 0xA6u, 0x23u, 0x25u, 0xAFu, 0x02u, 0x1Au, 0x68u, 0xF7u, 0x07u, 0x51u, 0x1Au,
    };
    static constexpr u8 kExpSig1[64] = {
        0xE5u, 0x56u, 0x43u, 0x00u, 0xC3u, 0x60u, 0xACu, 0x72u, 0x90u, 0x86u, 0xE2u, 0xCCu, 0x80u, 0x6Eu, 0x82u, 0x8Au,
        0x84u, 0x87u, 0x7Fu, 0x1Eu, 0xB8u, 0xE5u, 0xD9u, 0x74u, 0xD8u, 0x73u, 0xE0u, 0x65u, 0x22u, 0x49u, 0x01u, 0x55u,
        0x5Fu, 0xB8u, 0x82u, 0x15u, 0x90u, 0xA3u, 0x3Bu, 0xACu, 0xC6u, 0x1Eu, 0x39u, 0x70u, 0x1Cu, 0xF9u, 0xB4u, 0x6Bu,
        0xD2u, 0x5Bu, 0xF5u, 0xF0u, 0x59u, 0x5Bu, 0xBEu, 0x24u, 0x65u, 0x51u, 0x41u, 0x43u, 0x8Eu, 0x7Au, 0x10u, 0x0Bu,
    };

    u8 pub1[32] = {};
    u8 sig1[64] = {};
    test_ed25519::PublicKey(kSeed1, pub1);
    test_ed25519::Sign(kSeed1, nullptr, 0u, sig1);
    EXPECT_EQ(std::memcmp(pub1, kExpPub1, 32u), 0);
    EXPECT_EQ(std::memcmp(sig1, kExpSig1, 64u), 0);
    EXPECT_TRUE(duetos::crypto::Ed25519Verify(pub1, nullptr, 0u, sig1));

    u8 pub2[32] = {};
    u8 sig2[64] = {};
    const u8 msg2[1] = {0x72u};
    test_ed25519::PublicKey(kSeed2, pub2);
    test_ed25519::Sign(kSeed2, msg2, 1u, sig2);
    EXPECT_TRUE(duetos::crypto::Ed25519Verify(pub2, msg2, 1u, sig2));
}

// ---------------------------------------------------------------------------
// 2. Cryptographic signature + SHA-256 tamper & malleability rejections
// ---------------------------------------------------------------------------

void TestBundleAuthAndTamperRejection()
{
    u8 pub1[32] = {};
    u8 pub2[32] = {};
    test_ed25519::PublicKey(kSeed1, pub1);
    test_ed25519::PublicKey(kSeed2, pub2);

    ElfBuildSpec elf_spec{};
    elf_spec.text_bytes = {0xC3u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u,
                           0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u};
    elf_spec.syms.push_back({"fn_repl", kElfStbGlobal, kElfSttFunc, 2u, 0ULL, 16ULL});
    const std::vector<u8> elf = BuildElf64Object(elf_spec);

    const u8 nop5[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    const KpatchPatchDesc desc = MakePatchDesc(1u, 1u, "sys::AuthTarget", 0xFFFFFFFF80401000ULL, 0ULL, 32u,
                                               KcfiTypeHashString("void()"), 16u, nop5);
    const std::vector<u8> valid = BuildSignedBundle(kSeed1, kKpatchFlagRequireKcfi, {desc}, elf);

    KpatchVerifiedBundle verified{};
    EXPECT_EQ(VerifyKpatchBundle(valid.data(), static_cast<u64>(valid.size()), pub1, &verified), KpatchStatus::Ok);
    EXPECT_EQ(verified.header.patch_count, 1u);
    EXPECT_EQ(verified.elf_size, static_cast<u64>(elf.size()));

    // Wrong public key rejected.
    EXPECT_EQ(VerifyKpatchBundle(valid.data(), static_cast<u64>(valid.size()), pub2), KpatchStatus::BadSignature);

    // Truncated header rejected.
    EXPECT_EQ(VerifyKpatchBundle(valid.data(), kKpatchHeaderWireSize - 1u, pub1), KpatchStatus::BundleTooSmall);

    // Bad magic / version / flags / patch_count rejected.
    {
        std::vector<u8> bad = valid;
        bad[0] = static_cast<u8>('X');
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::BadMagic);
    }
    {
        std::vector<u8> bad = valid;
        bad[4] = 2u;
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::UnsupportedVersion);
    }
    {
        std::vector<u8> bad = valid;
        bad[8] = 0x80u;
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::InvalidFlags);
    }
    {
        std::vector<u8> bad = valid;
        bad[12] = 0u;
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::InvalidPatchCount);
    }

    // Tampered Ed25519 signature byte rejected.
    {
        std::vector<u8> bad = valid;
        bad[80] ^= 0x01u;
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::BadSignature);
    }

    // Malleable signature S' = S + L rejected by strict RFC 8032 check.
    {
        std::vector<u8> bad = valid;
        u32 carry = 0u;
        for (u32 i = 0u; i < 32u; ++i)
        {
            const u32 sum = static_cast<u32>(bad[80u + 32u + i]) + static_cast<u32>(kOrderLBytes[i]) + carry;
            bad[80u + 32u + i] = static_cast<u8>(sum & 0xFFu);
            carry = sum >> 8u;
        }
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::BadSignature);
    }

    // Tampering with elf_offset to huge OOB value WITHOUT re-signing MUST fail
    // at BadSignature (before trusting ANY offsets!).
    {
        std::vector<u8> bad = valid;
        for (u32 i = 0u; i < 8u; ++i)
        {
            bad[16u + i] = 0xFFu;
        }
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::BadSignature);
    }

    // Tampering with manifest or ELF bytes while leaving header+sig intact MUST
    // fail SHA-256 check before parsing manifest/ELF.
    {
        std::vector<u8> bad = valid;
        bad[kKpatchHeaderWireSize + 10u] ^= 0x40u;
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::BadPayloadHash);
    }
    {
        std::vector<u8> bad = valid;
        bad[kKpatchHeaderWireSize + kKpatchDescWireSize + 4u] ^= 0x01u;
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1), KpatchStatus::BadPayloadHash);
    }

    // Signed bundle with overlapping manifest and ELF sections rejected.
    {
        std::vector<u8> bad = valid;
        KpatchBundleHeader hdr{};
        EXPECT_TRUE(ParseKpatchHeader(bad.data(), static_cast<u64>(bad.size()), &hdr));
        hdr.elf_offset = hdr.manifest_offset + 16ULL;
        hdr.elf_size = static_cast<u64>(bad.size()) - hdr.elf_offset;
        u8 sign_msg[kKpatchSignMessageSize] = {};
        EXPECT_TRUE(BuildKpatchSignMessage(hdr, sign_msg));
        test_ed25519::Sign(kSeed1, sign_msg, kKpatchSignMessageSize, hdr.ed25519_sig);
        EXPECT_TRUE(SerializeKpatchHeader(hdr, bad.data()));
        EXPECT_EQ(VerifyKpatchBundle(bad.data(), static_cast<u64>(bad.size()), pub1),
                  KpatchStatus::OverlappingSections);
    }
}

// ---------------------------------------------------------------------------
// 3. Strict ELF64 ET_REL bounds, W^X, alignment, and relocation rejections
// ---------------------------------------------------------------------------

void TestElfValidationAndRelocBoundsRejection()
{
    u8 pub1[32] = {};
    test_ed25519::PublicKey(kSeed1, pub1);

    const u8 nop5[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    const u32 h0 = KcfiTypeHashString("void(u64)");
    constexpr u64 kTargetVa = 0xFFFFFFFF80420000ULL;
    constexpr u64 kArenaVa = 0xFFFFFFFF80430000ULL;

    auto make_base_spec = []() -> ElfBuildSpec
    {
        ElfBuildSpec spec{};
        spec.text_bytes.assign(32u, 0x90u);
        spec.text_bytes[0] = 0xC3u;
        spec.syms.push_back({"repl_fn", kElfStbGlobal, kElfSttFunc, 2u, 0ULL, 32ULL});
        spec.syms.push_back({"ext_helper", kElfStbGlobal, kElfSttNoType, kElfShnUndef, 0ULL, 0ULL});
        return spec;
    };

    KpatchElfView view{};

    // Truncated ELF (< 64 bytes).
    {
        const u8 tiny[32] = {0x7Fu, 'E', 'L', 'F'};
        EXPECT_EQ(ValidateKpatchElf(tiny, sizeof(tiny), &view), KpatchStatus::ElfTooSmall);
    }

    // Wrong ELF type (ET_EXEC = 2 instead of ET_REL = 1).
    {
        ElfBuildSpec s = make_base_spec();
        s.e_type = 2u;
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view), KpatchStatus::ElfNotRelocatable);
    }

    // Wrong machine (EM_AARCH64 = 183 instead of EM_X86_64 = 62).
    {
        ElfBuildSpec s = make_base_spec();
        s.e_machine = 183u;
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view), KpatchStatus::ElfBadMachine);
    }

    // Truncated section header table (OOB e_shoff + e_shnum*64).
    {
        const ElfBuildSpec s = make_base_spec();
        std::vector<u8> elf = BuildElf64Object(s);
        elf.resize(elf.size() - 32u);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view), KpatchStatus::ElfBadSectionTable);
    }

    // Unterminated `.shstrtab` rejected.
    {
        ElfBuildSpec s = make_base_spec();
        s.terminate_shstrtab = false;
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view), KpatchStatus::ElfBadSectionTable);
    }

    // Missing `.text.patch` rejected.
    {
        ElfBuildSpec s = make_base_spec();
        s.text_section_name = ".text.other";
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view),
                  KpatchStatus::ElfMissingTextPatch);
    }

    // W^X violation: writable + executable `.text.patch` rejected.
    {
        ElfBuildSpec s = make_base_spec();
        s.text_flags = kElfShfAlloc | kElfShfExecInstr | kElfShfWrite;
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view),
                  KpatchStatus::ElfWritableExecutable);
    }

    // Misaligned STT_FUNC symbol inside 16-byte aligned `.text.patch` rejected.
    {
        ElfBuildSpec s = make_base_spec();
        s.syms[0].value = 3ULL;
        s.syms[0].size = 16ULL;
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view), KpatchStatus::ElfUnalignedSymbol);
    }

    // Relocation offset OOB: 4-byte PC32 at offset 30 in 32-byte `.text.patch`.
    {
        ElfBuildSpec s = make_base_spec();
        s.relas.push_back({30ULL, 2u, kElfRelX86_64_PC32, -4});
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view),
                  KpatchStatus::ElfRelocOutOfBounds);
    }

    // Relocation offset OOB: 8-byte R_X86_64_64 at offset 28 in 32-byte `.text.patch`.
    {
        ElfBuildSpec s = make_base_spec();
        s.relas.push_back({28ULL, 1u, kElfRelX86_64_64, 0});
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view),
                  KpatchStatus::ElfRelocOutOfBounds);
    }

    // Relocation referencing out-of-range symbol index rejected.
    {
        ElfBuildSpec s = make_base_spec();
        s.relas.push_back({1ULL, 99u, kElfRelX86_64_PLT32, -4});
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view),
                  KpatchStatus::ElfRelocOutOfBounds);
    }

    // Unsupported relocation type rejected.
    {
        ElfBuildSpec s = make_base_spec();
        s.relas.push_back({1ULL, 2u, 99u, 0});
        const std::vector<u8> elf = BuildElf64Object(s);
        EXPECT_EQ(ValidateKpatchElf(elf.data(), static_cast<u64>(elf.size()), &view),
                  KpatchStatus::ElfUnsupportedReloc);
    }

    // Signed bundle with PC32 relocation overflow (> +2 GiB away) rejected cleanly.
    {
        ElfBuildSpec s = make_base_spec();
        s.relas.push_back({1ULL, 2u, kElfRelX86_64_PC32, -4});
        const std::vector<u8> elf = BuildElf64Object(s);
        const KpatchPatchDesc desc = MakePatchDesc(10u, 1u, "sys::OverflowTarget", kTargetVa, 0ULL, 32u, h0, 32u, nop5);
        const std::vector<u8> bundle = BuildSignedBundle(kSeed1, kKpatchFlagRequireKcfi, {desc}, elf);

        auto reg = std::make_unique<KcfiRegistry>();
        auto ledger = std::make_unique<LivePatchLedger>();
        reg->Reset(KcfiMode::Enforce);
        EXPECT_TRUE(reg->RegisterTarget(kTargetVa, h0, 1u, true));

        u8 arena_buf[128] = {};
        u8 target_buf[16] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0xC3u};
        u8* backings[1] = {target_buf};

        const SymEntry far_syms[1] = {{"ext_helper", 0xFFFF880000100000ULL}};
        SymTableCtx sym_ctx{far_syms, 1u};

        KpatchCodeArena arena{};
        arena.backing = arena_buf;
        arena.base_va = kArenaVa;
        arena.byte_capacity = static_cast<u32>(sizeof(arena_buf));

        KpatchApplyOptions opts{};
        opts.trusted_pubkey = pub1;
        opts.target_backings = backings;
        opts.target_backing_count = 1u;
        opts.kcfi_reg = reg.get();
        opts.symbol_resolver = {ResolveFromTable, &sym_ctx};
        opts.trampoline_verifier = {AcceptTrampolineForTest, nullptr};

        KpatchTransaction tx{};
        EXPECT_EQ(StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), opts, arena, *ledger, &tx),
                  KpatchStatus::ElfRelocOverflow);
        EXPECT_FALSE(tx.committed);
        EXPECT_EQ(arena.prot, KpatchArenaProt::Unmapped);
        EXPECT_EQ(std::memcmp(target_buf, nop5, kLivePatchJmpSize), 0);

        // Missing resolver -> ElfUnresolvedSymbol.
        opts.symbol_resolver = KpatchSymbolResolver{};
        EXPECT_EQ(StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), opts, arena, *ledger, &tx),
                  KpatchStatus::ElfUnresolvedSymbol);
    }
}

// ---------------------------------------------------------------------------
// 4. KCFI pre-flight mismatch & quiescence / write-failure rollback tests
// ---------------------------------------------------------------------------

void TestKcfiAndQuiescenceRollback()
{
    u8 pub1[32] = {};
    test_ed25519::PublicKey(kSeed1, pub1);

    constexpr u64 kT0 = 0xFFFFFFFF80501000ULL;
    constexpr u64 kT1 = 0xFFFFFFFF80502000ULL;
    constexpr u64 kArenaVa = 0xFFFFFFFF80520000ULL;

    const u32 h0 = KcfiTypeHashString("i32(u64)");
    const u32 h1 = KcfiTypeHashString("void(void*,u32)");
    const u8 nop5[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};

    ElfBuildSpec spec{};
    spec.text_bytes.assign(64u, 0x90u);
    spec.text_bytes[0] = 0xC3u;
    spec.text_bytes[32] = 0xC3u;
    spec.syms.push_back({"repl_0", kElfStbGlobal, kElfSttFunc, 2u, 0ULL, 32ULL});
    spec.syms.push_back({"repl_1", kElfStbGlobal, kElfSttFunc, 2u, 32ULL, 32ULL});
    const std::vector<u8> elf = BuildElf64Object(spec);

    const std::vector<KpatchPatchDesc> descs = {
        MakePatchDesc(201u, 1u, "sys::Target0", kT0, 0ULL, 32u, h0, 32u, nop5),
        MakePatchDesc(202u, 1u, "sys::Target1", kT1, 32ULL, 32u, h1, 32u, nop5),
    };
    const std::vector<u8> bundle =
        BuildSignedBundle(kSeed1, kKpatchFlagRequireKcfi | kKpatchFlagStrictAlign, descs, elf);

    auto reg = std::make_unique<KcfiRegistry>();
    auto ledger = std::make_unique<LivePatchLedger>();
    MockTargets mem{};
    mem.count = 2u;
    mem.vas[0] = kT0;
    mem.vas[1] = kT1;
    std::memcpy(mem.bufs[0], nop5, kLivePatchJmpSize);
    std::memcpy(mem.bufs[1], nop5, kLivePatchJmpSize);
    const LivePatchMemoryOps ops{MockReadBytes, MockWriteBytes, &mem};

    u8 arena_buf[256] = {};
    WxRecorder wx{};
    KpatchCodeArena arena{};
    arena.backing = arena_buf;
    arena.base_va = kArenaVa;
    arena.byte_capacity = static_cast<u32>(sizeof(arena_buf));
    arena.set_prot = RecordWxProt;
    arena.prot_ctx = &wx;

    KpatchApplyOptions opts{};
    opts.trusted_pubkey = pub1;
    opts.mem_ops = &ops;
    opts.kcfi_reg = reg.get();
    opts.trampoline_verifier = {AcceptTrampolineForTest, nullptr};

    // Case A: RequireKcfi flag with null kcfi_reg -> KcfiRequired.
    {
        KpatchApplyOptions no_kcfi = opts;
        no_kcfi.kcfi_reg = nullptr;
        KpatchTransaction tx{};
        EXPECT_EQ(
            StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), no_kcfi, arena, *ledger, &tx),
            KpatchStatus::KcfiRequired);
    }

    // Case A2: Undersized target_backing_count (< patch_count) and null-pointer/nonzero-count
    // rejected fail-closed with InvalidArgs before touching arena, KCFI, or target bytes.
    reg->Reset(KcfiMode::Enforce);
    EXPECT_TRUE(reg->SetExecutableWindow(0xFFFFFFFF80500000ULL, 0x00100000ULL));
    EXPECT_TRUE(reg->RegisterTarget(kT0, h0, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kT1, h1, 1u, true));
    {
        u8 single_buf[16] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0xC3u};
        u8* one_backing[1] = {single_buf};
        KpatchApplyOptions short_opts{};
        short_opts.trusted_pubkey = pub1;
        short_opts.mem_ops = nullptr;
        short_opts.target_backings = one_backing;
        short_opts.target_backing_count = 1u; // bundle has 2 patches
        short_opts.kcfi_reg = reg.get();
        short_opts.trampoline_verifier = {AcceptTrampolineForTest, nullptr};

        wx.history.clear();
        KpatchTransaction tx{};
        EXPECT_EQ(
            StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), short_opts, arena, *ledger, &tx),
            KpatchStatus::InvalidArgs);
        EXPECT_FALSE(tx.committed);
        EXPECT_TRUE(wx.history.empty());
        EXPECT_EQ(reg->LookupTarget(kArenaVa), nullptr);
        EXPECT_EQ(std::memcmp(single_buf, nop5, kLivePatchJmpSize), 0);

        // Zero count with non-null array also rejected.
        short_opts.target_backing_count = 0u;
        EXPECT_EQ(
            StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), short_opts, arena, *ledger, &tx),
            KpatchStatus::InvalidArgs);

        // Non-zero count with null pointer rejected.
        short_opts.target_backings = nullptr;
        short_opts.target_backing_count = 2u;
        EXPECT_EQ(
            StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), short_opts, arena, *ledger, &tx),
            KpatchStatus::InvalidArgs);
    }

    // Case B: Patch #1 target registered with wrong KCFI hash -> KcfiMismatch,
    // zero mutations to target bytes, arena never touched, no repl registered.
    reg->Reset(KcfiMode::Enforce);
    EXPECT_TRUE(reg->SetExecutableWindow(0xFFFFFFFF80500000ULL, 0x00100000ULL));
    EXPECT_TRUE(reg->RegisterTarget(kT0, h0, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kT1, h0, 1u, true)); // wrong hash (expects h1)
    {
        wx.history.clear();
        KpatchTransaction tx{};
        EXPECT_EQ(StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), opts, arena, *ledger, &tx),
                  KpatchStatus::KcfiMismatch);
        EXPECT_TRUE(wx.history.empty());
        EXPECT_EQ(reg->LookupTarget(kArenaVa), nullptr);
        EXPECT_EQ(reg->LookupTarget(kArenaVa + 32ULL), nullptr);
        EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
        EXPECT_EQ(std::memcmp(mem.bufs[1], nop5, kLivePatchJmpSize), 0);
    }

    // Case C: Active-frame quiescence collision on patch #1 rolls back both
    // newly registered KCFI entries and scrubs/unmaps arena.
    reg->Reset(KcfiMode::Enforce);
    EXPECT_TRUE(reg->SetExecutableWindow(0xFFFFFFFF80500000ULL, 0x00100000ULL));
    EXPECT_TRUE(reg->RegisterTarget(kT0, h0, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kT1, h1, 1u, true));
    {
        const u64 busy_rips[2] = {0xFFFFFFFF80100000ULL, kT1 + 12ULL};
        KpatchApplyOptions busy_opts = opts;
        busy_opts.active_rips = busy_rips;
        busy_opts.active_rip_count = 2u;

        KpatchTransaction tx{};
        EXPECT_EQ(
            StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), busy_opts, arena, *ledger, &tx),
            KpatchStatus::LedgerCommitFailed);
        EXPECT_EQ(tx.ledger_status, LivePatchStatus::ActiveFrameCollision);
        EXPECT_FALSE(tx.committed);
        EXPECT_EQ(ledger->State(), LivePatchState::FailedRolledBack);
        EXPECT_EQ(reg->LookupTarget(kArenaVa), nullptr);
        EXPECT_EQ(reg->LookupTarget(kArenaVa + 32ULL), nullptr);
        EXPECT_EQ(arena.prot, KpatchArenaProt::Unmapped);
        EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
        EXPECT_EQ(std::memcmp(mem.bufs[1], nop5, kLivePatchJmpSize), 0);
    }

    // Case D: Mid-batch write failure on patch #1 rolls back patch #0 prologue,
    // KCFI replacement registrations, and arena.
    {
        mem.write_calls = 0u;
        mem.fail_write_call = 1u;
        KpatchTransaction tx{};
        EXPECT_EQ(StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), opts, arena, *ledger, &tx),
                  KpatchStatus::LedgerCommitFailed);
        EXPECT_EQ(tx.ledger_status, LivePatchStatus::WriteFailed);
        EXPECT_EQ(ledger->State(), LivePatchState::FailedRolledBack);
        EXPECT_EQ(reg->LookupTarget(kArenaVa), nullptr);
        EXPECT_EQ(reg->LookupTarget(kArenaVa + 32ULL), nullptr);
        EXPECT_EQ(arena.prot, KpatchArenaProt::Unmapped);
        EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
        EXPECT_EQ(std::memcmp(mem.bufs[1], nop5, kLivePatchJmpSize), 0);
    }
}

// ---------------------------------------------------------------------------
// 5. Multi-patch signed ELF apply (all 3 reloc types + W^X + KCFI) + revert
// ---------------------------------------------------------------------------

void TestMultiPatchApplyRelocateAndRevert()
{
    u8 pub1[32] = {};
    test_ed25519::PublicKey(kSeed1, pub1);

    constexpr u64 kT0 = 0xFFFFFFFF80601000ULL;
    constexpr u64 kT1 = 0xFFFFFFFF80602000ULL;
    constexpr u64 kT2 = 0xFFFFFFFF80603000ULL;
    constexpr u64 kArenaVa = 0xFFFFFFFF80620000ULL;
    constexpr u64 kExtHelper = 0xFFFFFFFF80608000ULL;
    constexpr u64 kExtTable = 0xFFFFFFFF8060C000ULL;
    constexpr u64 kAbsConst = 0xFFFFFFFF80640000ULL;

    const u32 h0 = KcfiTypeHashString("i32(u64)");
    const u32 h1 = KcfiTypeHashString("u64(u64,u32)");
    const u32 h2 = KcfiTypeHashString("void(void*)");

    const u8 orig0[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    const u8 orig1[kLivePatchJmpSize] = {0x90u, 0x90u, 0x90u, 0x90u, 0x90u};
    const u8 orig2[kLivePatchJmpSize] = {0x66u, 0x0Fu, 0x1Fu, 0x44u, 0x00u};

    // 3 replacement functions at offsets 0x00, 0x20, 0x40 in 96-byte `.text.patch`.
    ElfBuildSpec spec{};
    spec.text_bytes.assign(96u, 0x90u);
    // Fn0 [0x00..0x1F]: call ext_helper (PLT32 at off 1, A=-4) + ret
    spec.text_bytes[0] = 0xE8u;
    spec.text_bytes[1] = 0x00u;
    spec.text_bytes[2] = 0x00u;
    spec.text_bytes[3] = 0x00u;
    spec.text_bytes[4] = 0x00u;
    spec.text_bytes[5] = 0xC3u;
    // Fn1 [0x20..0x3F]: mov rax, [rip+disp32] (PC32 at off 0x23, A=-4) + movabs rdx, imm64 (R_64 at off 0x29, A=+8) +
    // ret
    spec.text_bytes[0x20] = 0x48u;
    spec.text_bytes[0x21] = 0x8Bu;
    spec.text_bytes[0x22] = 0x05u;
    spec.text_bytes[0x23] = 0x00u;
    spec.text_bytes[0x24] = 0x00u;
    spec.text_bytes[0x25] = 0x00u;
    spec.text_bytes[0x26] = 0x00u;
    spec.text_bytes[0x27] = 0x48u;
    spec.text_bytes[0x28] = 0xBAu;
    for (u32 b = 0u; b < 8u; ++b)
    {
        spec.text_bytes[0x29u + b] = 0x00u;
    }
    spec.text_bytes[0x31] = 0xC3u;
    // Fn2 [0x40..0x5F]: jmp fn0 (PC32 internal at off 0x41, A=-4)
    spec.text_bytes[0x40] = 0xE9u;
    spec.text_bytes[0x41] = 0x00u;
    spec.text_bytes[0x42] = 0x00u;
    spec.text_bytes[0x43] = 0x00u;
    spec.text_bytes[0x44] = 0x00u;

    // Symbols (1-indexed because STN_UNDEF is 0):
    // 1: fn0 (internal .text.patch + 0x00)
    // 2: fn1 (internal .text.patch + 0x20)
    // 3: fn2 (internal .text.patch + 0x40)
    // 4: ext_helper (SHN_UNDEF)
    // 5: ext_table  (SHN_UNDEF)
    // 6: abs_sym    (SHN_ABS = kAbsConst)
    spec.syms.push_back({"fn0", kElfStbGlobal, kElfSttFunc, 2u, 0x00ULL, 32ULL});
    spec.syms.push_back({"fn1", kElfStbGlobal, kElfSttFunc, 2u, 0x20ULL, 32ULL});
    spec.syms.push_back({"fn2", kElfStbGlobal, kElfSttFunc, 2u, 0x40ULL, 32ULL});
    spec.syms.push_back({"ext_helper", kElfStbGlobal, kElfSttNoType, kElfShnUndef, 0ULL, 0ULL});
    spec.syms.push_back({"ext_table", kElfStbGlobal, kElfSttNoType, kElfShnUndef, 0ULL, 0ULL});
    spec.syms.push_back({"abs_sym", kElfStbGlobal, kElfSttNoType, kElfShnAbs, kAbsConst, 0ULL});

    spec.relas.push_back({0x01ULL, 4u, kElfRelX86_64_PLT32, -4});
    spec.relas.push_back({0x23ULL, 5u, kElfRelX86_64_PC32, -4});
    spec.relas.push_back({0x29ULL, 6u, kElfRelX86_64_64, 8});
    spec.relas.push_back({0x41ULL, 1u, kElfRelX86_64_PC32, -4});

    const std::vector<u8> elf = BuildElf64Object(spec);
    const std::vector<KpatchPatchDesc> descs = {
        MakePatchDesc(301u, 2u, "sys::MultiFn0", kT0, 0x00ULL, 32u, h0, 32u, orig0),
        MakePatchDesc(302u, 2u, "sys::MultiFn1", kT1, 0x20ULL, 32u, h1, 32u, orig1),
        MakePatchDesc(303u, 2u, "sys::MultiFn2", kT2, 0x40ULL, 32u, h2, 32u, orig2),
    };
    const std::vector<u8> bundle =
        BuildSignedBundle(kSeed1, kKpatchFlagRequireKcfi | kKpatchFlagStrictAlign, descs, elf);

    auto reg = std::make_unique<KcfiRegistry>();
    auto ledger = std::make_unique<LivePatchLedger>();
    reg->Reset(KcfiMode::Enforce);
    EXPECT_TRUE(reg->SetExecutableWindow(0xFFFFFFFF80600000ULL, 0x00100000ULL));
    EXPECT_TRUE(reg->RegisterTarget(kT0, h0, 10u, true));
    EXPECT_TRUE(reg->RegisterTarget(kT1, h1, 10u, true));
    EXPECT_TRUE(reg->RegisterTarget(kT2, h2, 10u, true));

    MockTargets mem{};
    mem.count = 3u;
    mem.vas[0] = kT0;
    mem.vas[1] = kT1;
    mem.vas[2] = kT2;
    std::memcpy(mem.bufs[0], orig0, kLivePatchJmpSize);
    std::memcpy(mem.bufs[1], orig1, kLivePatchJmpSize);
    std::memcpy(mem.bufs[2], orig2, kLivePatchJmpSize);
    const LivePatchMemoryOps ops{MockReadBytes, MockWriteBytes, &mem};

    const SymEntry syms[2] = {{"ext_helper", kExtHelper}, {"ext_table", kExtTable}};
    SymTableCtx sym_ctx{syms, 2u};

    u8 arena_buf[256] = {};
    WxRecorder wx{};
    KpatchCodeArena arena{};
    arena.backing = arena_buf;
    arena.base_va = kArenaVa;
    arena.byte_capacity = static_cast<u32>(sizeof(arena_buf));
    arena.set_prot = RecordWxProt;
    arena.prot_ctx = &wx;

    const u64 quiet_rips[2] = {0xFFFFFFFF80100000ULL, kT2 + 32ULL};
    KpatchApplyOptions opts{};
    opts.trusted_pubkey = pub1;
    opts.mem_ops = &ops;
    opts.active_rips = quiet_rips;
    opts.active_rip_count = 2u;
    opts.kcfi_module_id = 0x7777u;
    opts.kcfi_reg = reg.get();
    opts.symbol_resolver = {ResolveFromTable, &sym_ctx};
    opts.trampoline_verifier = {AcceptTrampolineForTest, nullptr};

    KpatchTransaction tx{};
    EXPECT_EQ(StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), opts, arena, *ledger, &tx),
              KpatchStatus::Ok);
    EXPECT_TRUE(tx.committed);
    EXPECT_FALSE(tx.reverted);
    EXPECT_EQ(tx.patch_count, 3u);
    EXPECT_EQ(tx.applied_reloc_count, 4u);
    EXPECT_EQ(tx.staged_code_bytes, 96u);
    EXPECT_EQ(tx.registered_kcfi_count, 3u);
    EXPECT_EQ(ledger->State(), LivePatchState::Applied);
    EXPECT_EQ(arena.prot, KpatchArenaProt::ReadExecute);

    // W^X transition sequence: ReadWrite -> ReadExecute.
    EXPECT_EQ(wx.history.size(), static_cast<std::size_t>(2u));
    if (wx.history.size() == 2u)
    {
        EXPECT_EQ(wx.history[0], KpatchArenaProt::ReadWrite);
        EXPECT_EQ(wx.history[1], KpatchArenaProt::ReadExecute);
    }

    // Verify all 4 resolved relocations in arena.backing:
    //   0x01 PLT32: (kExtHelper - 4) - (kArenaVa + 1) = -0x18005
    //   0x23 PC32 : (kExtTable  - 4) - (kArenaVa + 0x23) = -0x14027
    //   0x29 R_64 : kAbsConst + 8
    //   0x41 PC32 : (kArenaVa + 0 - 4) - (kArenaVa + 0x41) = -0x45
    const u32 exp_plt32 = static_cast<u32>((kExtHelper - 4ULL) - (kArenaVa + 1ULL));
    const u32 exp_pc32_ext = static_cast<u32>((kExtTable - 4ULL) - (kArenaVa + 0x23ULL));
    const u32 exp_pc32_int = static_cast<u32>((kArenaVa - 4ULL) - (kArenaVa + 0x41ULL));
    EXPECT_EQ(ReadLe32Host(arena_buf + 0x01u), exp_plt32);
    EXPECT_EQ(ReadLe32Host(arena_buf + 0x23u), exp_pc32_ext);
    EXPECT_EQ(ReadLe64Host(arena_buf + 0x29u), kAbsConst + 8ULL);
    EXPECT_EQ(ReadLe32Host(arena_buf + 0x41u), exp_pc32_int);

    // Verify KCFI registered all 3 replacement targets with exact hashes.
    EXPECT_EQ(reg->CheckCall(kArenaVa + 0x00ULL, h0, kT0), KcfiVerdict::Allowed);
    EXPECT_EQ(reg->CheckCall(kArenaVa + 0x20ULL, h1, kT1), KcfiVerdict::Allowed);
    EXPECT_EQ(reg->CheckCall(kArenaVa + 0x40ULL, h2, kT2), KcfiVerdict::Allowed);
    EXPECT_EQ(reg->CheckCall(kArenaVa + 0x20ULL, h0, kT1), KcfiVerdict::TypeHashMismatch);

    // Verify all 3 target prologues now jump to their replacement VAs.
    u64 dst = 0ULL;
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT0, mem.bufs[0], &dst));
    EXPECT_EQ(dst, kArenaVa + 0x00ULL);
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT1, mem.bufs[1], &dst));
    EXPECT_EQ(dst, kArenaVa + 0x20ULL);
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT2, mem.bufs[2], &dst));
    EXPECT_EQ(dst, kArenaVa + 0x40ULL);

    // Revert quiescence guards: refuse revert BEFORE mutating target bytes, KCFI,
    // or scrubbing/unmapping the arena if any active RIP is executing inside the
    // replacement arena or a patched target region (or if active_rips is null with count > 0).
    EXPECT_EQ(RevertKpatchBundle(tx, arena, *ledger, reg.get(), nullptr, 1u), KpatchStatus::InvalidArgs);

    const u64 arena_busy_rips[2] = {0xFFFFFFFF80100000ULL, kArenaVa + 0x24ULL};
    EXPECT_EQ(RevertKpatchBundle(tx, arena, *ledger, reg.get(), arena_busy_rips, 2u),
              KpatchStatus::ActiveFrameCollision);
    EXPECT_TRUE(tx.committed);
    EXPECT_FALSE(tx.reverted);
    EXPECT_EQ(ledger->State(), LivePatchState::Applied);
    EXPECT_EQ(arena.prot, KpatchArenaProt::ReadExecute);
    EXPECT_EQ(arena.used_bytes, 96u);
    EXPECT_EQ(ReadLe32Host(arena_buf + 0x01u), exp_plt32);
    EXPECT_NE(reg->LookupTarget(kArenaVa + 0x00ULL), nullptr);
    EXPECT_NE(reg->LookupTarget(kArenaVa + 0x20ULL), nullptr);
    EXPECT_NE(reg->LookupTarget(kArenaVa + 0x40ULL), nullptr);
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT0, mem.bufs[0], &dst));
    EXPECT_EQ(dst, kArenaVa + 0x00ULL);

    const u64 target_busy_rips[1] = {kT1 + 4ULL};
    EXPECT_EQ(RevertKpatchBundle(tx, arena, *ledger, reg.get(), target_busy_rips, 1u),
              KpatchStatus::ActiveFrameCollision);
    EXPECT_TRUE(tx.committed);
    EXPECT_EQ(arena.prot, KpatchArenaProt::ReadExecute);

    // Atomic revert with quiet RIPs (including exact exclusive arena end kArenaVa + 96)
    // restores all 3 original prologues, unregisters replacements, keeps original targets
    // intact, and wipes/unmaps the arena.
    const u64 revert_quiet_rips[2] = {0xFFFFFFFF80100000ULL, kArenaVa + 96ULL};
    EXPECT_EQ(RevertKpatchBundle(tx, arena, *ledger, reg.get(), revert_quiet_rips, 2u), KpatchStatus::Ok);
    EXPECT_FALSE(tx.committed);
    EXPECT_TRUE(tx.reverted);
    EXPECT_EQ(ledger->State(), LivePatchState::Reverted);
    EXPECT_EQ(arena.prot, KpatchArenaProt::Unmapped);
    EXPECT_EQ(arena.used_bytes, 0u);
    EXPECT_EQ(std::memcmp(mem.bufs[0], orig0, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[1], orig1, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[2], orig2, kLivePatchJmpSize), 0);

    EXPECT_EQ(reg->LookupTarget(kArenaVa + 0x00ULL), nullptr);
    EXPECT_EQ(reg->LookupTarget(kArenaVa + 0x20ULL), nullptr);
    EXPECT_EQ(reg->LookupTarget(kArenaVa + 0x40ULL), nullptr);
    EXPECT_NE(reg->LookupTarget(kT0), nullptr);
    EXPECT_NE(reg->LookupTarget(kT1), nullptr);
    EXPECT_NE(reg->LookupTarget(kT2), nullptr);

    for (u32 b = 0u; b < 96u; ++b)
    {
        EXPECT_EQ(arena_buf[b], static_cast<u8>(0u));
    }

    // Second revert rejected cleanly.
    EXPECT_EQ(RevertKpatchBundle(tx, arena, *ledger, reg.get()), KpatchStatus::NotApplied);
}

// ---------------------------------------------------------------------------
// 5b. Trampoline verification wiring: the production default verifier
//    (KcfiRegistry::VerifyLivepatchTrampoline on the apply registry) runs
//    before any target byte is written; refusal rolls everything back.
// ---------------------------------------------------------------------------

// Stand-in for the kernel's readable image `.text` mapping (the KCFI seam
// only needs it present; the validator never reads `.text`).
bool ReadFakeKernelText(u64, u8*, u32, void*) noexcept
{
    return false;
}

// Replacement object shaped like a real patch: `fn0` at offset 16 with the
// 4-byte KCFI prologue word (`prologue_hash`) right in front of it.
std::vector<u8> BuildTrampolineElf(u32 prologue_hash)
{
    ElfBuildSpec spec{};
    spec.text_bytes.assign(48u, 0x90u);
    for (u32 i = 0u; i < 12u; ++i)
    {
        spec.text_bytes[i] = 0xCCu;
    }
    KcfiEncodePrologueHash(prologue_hash, spec.text_bytes.data() + 12u);
    spec.text_bytes[16] = 0xC3u;
    spec.syms.push_back({"fn0", kElfStbGlobal, kElfSttFunc, 2u, 16ULL, 32ULL});
    spec.include_rela = false;
    return BuildElf64Object(spec);
}

void TestTrampolineVerificationWiring()
{
    u8 pub1[32] = {};
    test_ed25519::PublicKey(kSeed1, pub1);

    constexpr u64 kTextStart = 0xFFFFFFFF80700000ULL;
    constexpr u64 kTextEnd = 0xFFFFFFFF80800000ULL;
    constexpr u64 kT0 = 0xFFFFFFFF80701000ULL;      // patch site in .text
    constexpr u64 kTOut = kTextEnd + 0x1000ULL;     // patch site past .text
    constexpr u64 kArenaVa = 0xFFFFFFFF80900000ULL; // staged code, outside .text
    constexpr u64 kReplVa = kArenaVa + 16ULL;
    const u32 h0 = KcfiTypeHashString("i32(u64)");
    const u32 h_other = KcfiTypeHashString("void(void*)");
    const u8 orig0[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};

    auto make_bundle = [&](u64 site, u32 prologue_hash)
    {
        const std::vector<KpatchPatchDesc> descs = {
            MakePatchDesc(401u, 1u, "sys::TrampFn", site, 16ULL, 32u, h0, 32u, orig0)};
        return BuildSignedBundle(kSeed1, kKpatchFlagRequireKcfi, descs, BuildTrampolineElf(prologue_hash));
    };
    const std::vector<u8> good = make_bundle(kT0, h0);
    const std::vector<u8> bad_prologue = make_bundle(kT0, h_other);
    const std::vector<u8> site_out = make_bundle(kTOut, h0);

    struct Run
    {
        KpatchStatus status;
        bool committed;
        bool target_untouched;
        bool replacement_registered;
        bool arena_unpinned;
        KpatchArenaProt prot;
        u64 jmp_dest;
        KcfiTrampolineRejectionStats stats;
    };
    auto apply = [&](const std::vector<u8>& bundle, u64 site, bool pin_bounds) -> Run
    {
        auto reg = std::make_unique<KcfiRegistry>();
        auto ledger = std::make_unique<LivePatchLedger>();
        reg->Reset(KcfiMode::Enforce);
        EXPECT_TRUE(reg->SetExecutableWindow(kTextStart, (kArenaVa + 0x1000ULL) - kTextStart));
        EXPECT_TRUE(reg->RegisterTarget(site, h0, 10u, true));
        if (pin_bounds)
        {
            EXPECT_TRUE(reg->SetKernelTextBounds(kTextStart, kTextEnd));
        }

        MockTargets mem{};
        mem.count = 1u;
        mem.vas[0] = site;
        std::memcpy(mem.bufs[0], orig0, kLivePatchJmpSize);
        const LivePatchMemoryOps ops{MockReadBytes, MockWriteBytes, &mem};

        u8 arena_buf[64] = {};
        WxRecorder wx{};
        KpatchCodeArena arena{};
        arena.backing = arena_buf;
        arena.base_va = kArenaVa;
        arena.byte_capacity = static_cast<u32>(sizeof(arena_buf));
        arena.set_prot = RecordWxProt;
        arena.prot_ctx = &wx;

        const u64 quiet_rips[1] = {0xFFFFFFFF80100000ULL};
        KpatchApplyOptions opts{};
        opts.trusted_pubkey = pub1;
        opts.mem_ops = &ops;
        opts.active_rips = quiet_rips;
        opts.active_rip_count = 1u;
        opts.kcfi_module_id = 0x7777u;
        opts.kcfi_reg = reg.get();
        // No trampoline_verifier: the production default must run.

        KpatchTransaction tx{};
        Run r{};
        r.status =
            StageAndCommitKpatchBundle(bundle.data(), static_cast<u64>(bundle.size()), opts, arena, *ledger, &tx);
        r.committed = tx.committed;
        r.target_untouched = std::memcmp(mem.bufs[0], orig0, kLivePatchJmpSize) == 0;
        r.replacement_registered = reg->LookupTarget(kReplVa) != nullptr;
        r.arena_unpinned = reg->LivepatchArena().backing == nullptr && reg->LivepatchArena().size == 0ULL;
        r.prot = arena.prot;
        r.jmp_dest = 0ULL;
        (void)LivePatchDecodeJmpRel32(site, mem.bufs[0], &r.jmp_dest);
        r.stats = reg->TrampolineStats();
        return r;
    };
    auto expect_refused = [](const Run& r)
    {
        EXPECT_EQ(r.status, KpatchStatus::TrampolineRejected);
        EXPECT_FALSE(r.committed);
        EXPECT_TRUE(r.target_untouched);
        EXPECT_FALSE(r.replacement_registered);
        EXPECT_TRUE(r.arena_unpinned);
        EXPECT_EQ(r.prot, KpatchArenaProt::Unmapped);
        EXPECT_EQ(r.stats.accepted, 0ULL);
    };

    KcfiHostTestSetImageText(kTextStart, kTextEnd, ReadFakeKernelText, nullptr);

    // --- Kernel built without KCFI (the real build today) -------------------
    KcfiHostTestOverridePrologueHash(true, false);

    // (a) Bounds never pinned: refused, nothing written, full rollback.
    Run r = apply(good, kT0, false);
    expect_refused(r);
    EXPECT_EQ(r.stats.outside_text_rejections, 1ULL);

    // (b) Real-shaped patch: site in .text, replacement in the staged arena
    //     (outside .text). Accepted end to end with only the prologue-hash
    //     comparison skipped, and recorded as such.
    r = apply(good, kT0, true);
    EXPECT_EQ(r.status, KpatchStatus::Ok);
    EXPECT_TRUE(r.committed);
    EXPECT_FALSE(r.target_untouched);
    EXPECT_TRUE(r.replacement_registered);
    EXPECT_TRUE(r.arena_unpinned);
    EXPECT_EQ(r.prot, KpatchArenaProt::ReadExecute);
    EXPECT_EQ(r.jmp_dest, kReplVa);
    EXPECT_EQ(r.stats.accepted, 1ULL);
    EXPECT_EQ(r.stats.accepted_without_prologue_hash, 1ULL);
    EXPECT_EQ(r.stats.rejected, 0ULL);

    // The skipped comparison is the only relaxation: a mismatched prologue
    // word still passes without KCFI ...
    r = apply(bad_prologue, kT0, true);
    EXPECT_EQ(r.status, KpatchStatus::Ok);
    EXPECT_EQ(r.stats.accepted_without_prologue_hash, 1ULL);

    // (c) ... but a patch site outside .text is refused.
    r = apply(site_out, kTOut, true);
    expect_refused(r);
    EXPECT_EQ(r.stats.outside_text_rejections, 1ULL);

    // --- Kernel built with KCFI: the full prologue-hash check applies ------
    KcfiHostTestOverridePrologueHash(true, true);

    // (d) Matching prologue word in front of the staged replacement: accepted.
    r = apply(good, kT0, true);
    EXPECT_EQ(r.status, KpatchStatus::Ok);
    EXPECT_TRUE(r.committed);
    EXPECT_EQ(r.jmp_dest, kReplVa);
    EXPECT_EQ(r.stats.accepted, 1ULL);
    EXPECT_EQ(r.stats.accepted_without_prologue_hash, 0ULL);
    EXPECT_TRUE(r.arena_unpinned);

    // (e) Wrong prologue hash: refused with full rollback.
    r = apply(bad_prologue, kT0, true);
    expect_refused(r);
    EXPECT_EQ(r.stats.prologue_hash_rejections, 1ULL);

    KcfiHostTestOverridePrologueHash(false, false);

    EXPECT_STREQ(KpatchStatusName(KpatchStatus::TrampolineRejected), "TrampolineRejected");

    // Boot wiring: the global bounds come from the image `.text` span.
    EXPECT_TRUE(KcfiBootSetKernelTextBounds());
    const KcfiKernelTextBounds b = KcfiGetKernelTextBounds();
    EXPECT_EQ(b.text_start, kTextStart);
    EXPECT_EQ(b.text_end, kTextEnd);

    KcfiHostTestSetImageText(0ULL, 0ULL, nullptr, nullptr);
    EXPECT_FALSE(KcfiBootSetKernelTextBounds());
}

// ---------------------------------------------------------------------------
// 6. Boot / host self-test serial verification
// ---------------------------------------------------------------------------

void TestSelfTestSerialOutput()
{
    g_crypto_serial.clear();
    LivepatchElfSelfTest();
    EXPECT_NE(g_crypto_serial.find("[livepatch-elf-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestEd25519SignHelperVectors();
    TestBundleAuthAndTamperRejection();
    TestElfValidationAndRelocBoundsRejection();
    TestKcfiAndQuiescenceRollback();
    TestMultiPatchApplyRelocateAndRevert();
    TestTrampolineVerificationWiring();
    TestSelfTestSerialOutput();
    return duetos_host_test::finish_main("livepatch_elf_wave21");
}
