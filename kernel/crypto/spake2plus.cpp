#include "crypto/spake2plus.h"

#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/p256.h"
#include "crypto/pbkdf2.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"

namespace duetos::crypto
{

// RFC 9383 §4 P-256 generators M and N in uncompressed form (0x04||X||Y).
// Compressed forms:
//   M = 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f
//   N = 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49
const u8 kSpake2pM[kSpake2pPointBytes] = {
    0x04, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d, 0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99,
    0x3b, 0x64, 0xe1, 0x6e, 0xf3, 0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f, 0x5f,
    0xf3, 0x55, 0x16, 0x3e, 0x43, 0xce, 0x22, 0x4e, 0x0b, 0x0e, 0x65, 0xff, 0x02, 0xac, 0x8e, 0x5c, 0x7b,
    0xe0, 0x94, 0x19, 0xc7, 0x85, 0xe0, 0xca, 0x54, 0x7d, 0x55, 0xa1, 0x2e, 0x2d, 0x20,
};

const u8 kSpake2pN[kSpake2pPointBytes] = {
    0x04, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d, 0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07,
    0x19, 0xc6, 0x29, 0xd7, 0x01, 0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49, 0x07,
    0xd6, 0x0a, 0xa6, 0xbf, 0xad, 0xe4, 0x50, 0x08, 0xa6, 0x36, 0x33, 0x7f, 0x51, 0x68, 0xc6, 0x4d, 0x9b,
    0xd3, 0x60, 0x34, 0x80, 0x8c, 0xd5, 0x64, 0x49, 0x0b, 0x1e, 0x65, 0x6e, 0xdb, 0xe7,
};

namespace
{

void FeedLenPrefixed(Sha256Ctx& ctx, const u8* data, u32 len)
{
    u8 le64[8];
    const u64 v = static_cast<u64>(len);
    for (u32 i = 0; i < 8; ++i)
        le64[i] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
    Sha256Update(ctx, le64, sizeof(le64));
    if (len > 0)
        Sha256Update(ctx, data, len);
}

[[nodiscard]] bool ComputeKeySchedule(const u8* ctx, u32 ctx_len, const u8* id_p, u32 id_p_len, const u8* id_v,
                                      u32 id_v_len, const u8 share_p[kSpake2pPointBytes],
                                      const u8 share_v[kSpake2pPointBytes], const u8 Z[kSpake2pPointBytes],
                                      const u8 V[kSpake2pPointBytes], const u8 w0[kSpake2pScalarBytes],
                                      Spake2pSessionKeys& out)
{
    static constexpr u8 kInfoConfirm[] = "ConfirmationKeys";
    static constexpr u8 kInfoShared[] = "SharedKey";

    if ((ctx == nullptr && ctx_len > 0) || (id_p == nullptr && id_p_len > 0) || (id_v == nullptr && id_v_len > 0))
        return false;

    Sha256Ctx sha{};
    u8 k_main[kSha256DigestBytes];
    u8 prk[kSha256DigestBytes];
    u8 confirm_keys[kSpake2pConfirmBytes * 2];
    ScopeWipe wipe_sha(&sha, sizeof(sha));
    ScopeWipe wipe_kmain(k_main, sizeof(k_main));
    ScopeWipe wipe_prk(prk, sizeof(prk));
    ScopeWipe wipe_ck(confirm_keys, sizeof(confirm_keys));

    Sha256Init(sha);
    FeedLenPrefixed(sha, ctx, ctx_len);
    FeedLenPrefixed(sha, id_p, id_p_len);
    FeedLenPrefixed(sha, id_v, id_v_len);
    FeedLenPrefixed(sha, kSpake2pM, kSpake2pPointBytes);
    FeedLenPrefixed(sha, kSpake2pN, kSpake2pPointBytes);
    FeedLenPrefixed(sha, share_p, kSpake2pPointBytes);
    FeedLenPrefixed(sha, share_v, kSpake2pPointBytes);
    FeedLenPrefixed(sha, Z, kSpake2pPointBytes);
    FeedLenPrefixed(sha, V, kSpake2pPointBytes);
    FeedLenPrefixed(sha, w0, kSpake2pScalarBytes);
    Sha256Final(sha, k_main);

    if (!HkdfSha256Extract(nullptr, 0, k_main, static_cast<u32>(sizeof(k_main)), prk))
        return false;
    if (!HkdfSha256Expand(prk, kInfoConfirm, static_cast<u32>(sizeof(kInfoConfirm) - 1), confirm_keys,
                          static_cast<u32>(sizeof(confirm_keys))))
        return false;
    if (!HkdfSha256Expand(prk, kInfoShared, static_cast<u32>(sizeof(kInfoShared) - 1), out.k_shared, kSpake2pKeyBytes))
    {
        VolatileZero(&out, sizeof(out));
        return false;
    }

    HmacSha256(confirm_keys, kSpake2pConfirmBytes, share_v, kSpake2pPointBytes, out.confirm_p);
    HmacSha256(confirm_keys + kSpake2pConfirmBytes, kSpake2pConfirmBytes, share_p, kSpake2pPointBytes, out.confirm_v);
    return true;
}

} // namespace

void Spake2pWipeVerifier(Spake2pVerifier& v)
{
    VolatileZero(&v, sizeof(v));
}

void Spake2pWipeSessionKeys(Spake2pSessionKeys& k)
{
    VolatileZero(&k, sizeof(k));
}

bool Spake2pDeriveW0W1(const u8* password, u32 password_len, const u8 salt[kSpake2pSaltBytes], u32 iterations,
                       u8 out_w0[kSpake2pScalarBytes], u8 out_w1[kSpake2pScalarBytes])
{
    if ((password == nullptr && password_len > 0) || salt == nullptr || iterations == 0 || out_w0 == nullptr ||
        out_w1 == nullptr)
        return false;

    u8 w0w1[80];
    ScopeWipe wipe_buf(w0w1, sizeof(w0w1));
    if (!Pbkdf2HmacSha256(password, password_len, salt, kSpake2pSaltBytes, iterations, w0w1, sizeof(w0w1)))
        return false;

    P256ScalarReduce40(w0w1, out_w0);
    P256ScalarReduce40(w0w1 + 40, out_w1);
    if (!P256PrivateIsValid(out_w0) || !P256PrivateIsValid(out_w1))
    {
        VolatileZero(out_w0, kSpake2pScalarBytes);
        VolatileZero(out_w1, kSpake2pScalarBytes);
        return false;
    }
    return true;
}

bool Spake2pDeriveVerifier(const u8* password, u32 password_len, const u8 salt[kSpake2pSaltBytes], u32 iterations,
                           Spake2pVerifier& out)
{
    Spake2pWipeVerifier(out);
    u8 w1[kSpake2pScalarBytes];
    ScopeWipe wipe_w1(w1, sizeof(w1));
    if (!Spake2pDeriveW0W1(password, password_len, salt, iterations, out.w0, w1))
    {
        Spake2pWipeVerifier(out);
        return false;
    }
    if (!P256PublicKey(w1, out.L))
    {
        Spake2pWipeVerifier(out);
        return false;
    }
    for (u32 i = 0; i < kSpake2pSaltBytes; ++i)
        out.salt[i] = salt[i];
    out.iterations = iterations;
    out.valid = true;
    return true;
}

bool Spake2pComputeShareP(const u8 x[kSpake2pScalarBytes], const u8 w0[kSpake2pScalarBytes],
                          u8 out_share_p[kSpake2pPointBytes])
{
    if (out_share_p == nullptr)
        return false;
    u8 xg[kSpake2pPointBytes];
    u8 w0m[kSpake2pPointBytes];
    ScopeWipe wipe_xg(xg, sizeof(xg));
    ScopeWipe wipe_w0m(w0m, sizeof(w0m));
    if (!P256PublicKey(x, xg) || !P256PointMul(w0, kSpake2pM, w0m) || !P256PointAdd(xg, w0m, out_share_p))
        return false;
    return true;
}

bool Spake2pComputeShareV(const u8 y[kSpake2pScalarBytes], const u8 w0[kSpake2pScalarBytes],
                          u8 out_share_v[kSpake2pPointBytes])
{
    if (out_share_v == nullptr)
        return false;
    u8 yg[kSpake2pPointBytes];
    u8 w0n[kSpake2pPointBytes];
    ScopeWipe wipe_yg(yg, sizeof(yg));
    ScopeWipe wipe_w0n(w0n, sizeof(w0n));
    if (!P256PublicKey(y, yg) || !P256PointMul(w0, kSpake2pN, w0n) || !P256PointAdd(yg, w0n, out_share_v))
        return false;
    return true;
}

bool Spake2pVerifierFinish(const Spake2pVerifier& verifier, const u8 y[kSpake2pScalarBytes],
                           const u8 share_v[kSpake2pPointBytes], const u8 share_p[kSpake2pPointBytes], const u8* ctx,
                           u32 ctx_len, const u8* id_p, u32 id_p_len, const u8* id_v, u32 id_v_len,
                           Spake2pSessionKeys& out)
{
    Spake2pWipeSessionKeys(out);
    if (!verifier.valid || !P256PrivateIsValid(y) || !P256PrivateIsValid(verifier.w0) ||
        !P256PointIsValid(verifier.L) || !P256PointIsValid(share_p) || !P256PointIsValid(share_v))
        return false;

    u8 w0m[kSpake2pPointBytes];
    u8 diff[kSpake2pPointBytes];
    u8 Z[kSpake2pPointBytes];
    u8 V[kSpake2pPointBytes];
    ScopeWipe wipe_w0m(w0m, sizeof(w0m));
    ScopeWipe wipe_diff(diff, sizeof(diff));
    ScopeWipe wipe_Z(Z, sizeof(Z));
    ScopeWipe wipe_V(V, sizeof(V));

    if (!P256PointMul(verifier.w0, kSpake2pM, w0m) || !P256PointSub(share_p, w0m, diff) || !P256PointMul(y, diff, Z) ||
        !P256PointMul(y, verifier.L, V))
        return false;

    return ComputeKeySchedule(ctx, ctx_len, id_p, id_p_len, id_v, id_v_len, share_p, share_v, Z, V, verifier.w0, out);
}

bool Spake2pProverFinish(const u8 x[kSpake2pScalarBytes], const u8 w0[kSpake2pScalarBytes],
                         const u8 w1[kSpake2pScalarBytes], const u8 share_p[kSpake2pPointBytes],
                         const u8 share_v[kSpake2pPointBytes], const u8* ctx, u32 ctx_len, const u8* id_p, u32 id_p_len,
                         const u8* id_v, u32 id_v_len, Spake2pSessionKeys& out)
{
    Spake2pWipeSessionKeys(out);
    if (!P256PrivateIsValid(x) || !P256PrivateIsValid(w0) || !P256PrivateIsValid(w1) || !P256PointIsValid(share_p) ||
        !P256PointIsValid(share_v))
        return false;

    u8 w0n[kSpake2pPointBytes];
    u8 diff[kSpake2pPointBytes];
    u8 Z[kSpake2pPointBytes];
    u8 V[kSpake2pPointBytes];
    ScopeWipe wipe_w0n(w0n, sizeof(w0n));
    ScopeWipe wipe_diff(diff, sizeof(diff));
    ScopeWipe wipe_Z(Z, sizeof(Z));
    ScopeWipe wipe_V(V, sizeof(V));

    if (!P256PointMul(w0, kSpake2pN, w0n) || !P256PointSub(share_v, w0n, diff) || !P256PointMul(x, diff, Z) ||
        !P256PointMul(w1, diff, V))
        return false;

    return ComputeKeySchedule(ctx, ctx_len, id_p, id_p_len, id_v, id_v_len, share_p, share_v, Z, V, w0, out);
}

} // namespace duetos::crypto
