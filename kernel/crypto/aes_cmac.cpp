#include "crypto/aes_cmac.h"

#include "crypto/aes.h"
#include "crypto/wipe.h"

/*
 * RFC 4493 AES-CMAC.
 *
 *   L  = AES-128(K, 0^128)
 *   K1 = dbl(L), K2 = dbl(K1)          (dbl: shift left 1, XOR 0x87 on carry)
 *   M  = M_1 || ... || M_n             (n = ceil(len/16), n = 1 for len = 0)
 *   M_n' = M_n XOR K1                  if M_n is a complete block
 *        = (M_n || 10^i) XOR K2        otherwise
 *   X_0 = 0; X_i = AES(K, X_{i-1} XOR M_i) for i < n; T = AES(K, X_{n-1} XOR M_n')
 */

namespace duetos::crypto
{

namespace
{

void Xor16(u8 out[16], const u8 a[16], const u8 b[16])
{
    for (u32 i = 0u; i < 16u; ++i)
    {
        out[i] = static_cast<u8>(a[i] ^ b[i]);
    }
}

// RFC 4493 sec. 2.3 subkey doubling in GF(2^128), branch-free on the carry bit.
void CmacDouble(u8 out[16], const u8 in[16])
{
    const u8 msb = static_cast<u8>(in[0] >> 7);
    for (u32 i = 0u; i < 15u; ++i)
    {
        out[i] = static_cast<u8>(static_cast<u8>(in[i] << 1) | static_cast<u8>(in[i + 1u] >> 7));
    }
    out[15] = static_cast<u8>(static_cast<u8>(in[15] << 1) ^ static_cast<u8>(0x87u * msb));
}

} // namespace

void AesCmac128Init(AesCmac128Key& out, const u8 key[16])
{
    AesKeyExpand128(out.aes, key);
    u8 l[16] = {};
    ScopeWipe wipe_l{l, sizeof(l)};
    AesEncryptBlock(out.aes, l, l);
    CmacDouble(out.k1, l);
    CmacDouble(out.k2, out.k1);
}

void AesCmac128Wipe(AesCmac128Key& key)
{
    VolatileZero(&key, sizeof(key));
}

void AesCmac128(const u8 key[16], const u8* msg, usize len, u8 out[kAesCmacBytes])
{
    AesCmac128Key k{};
    ScopeWipe wipe_k{&k, sizeof(k)};
    AesCmac128Init(k, key);
    AesCmac128Compute(k, msg, len, out);
}

void AesCmac128Compute(const AesCmac128Key& key, const u8* msg, usize len, u8 out[kAesCmacBytes])
{
    const AesCtx& ctx = key.aes;

    const usize nblocks = (len == 0u) ? 1u : ((len - 1u) / 16u + 1u);
    const bool complete = (len != 0u) && ((len % 16u) == 0u);

    u8 x[16] = {};
    u8 blk[16] = {};
    for (usize b = 0u; b + 1u < nblocks; ++b)
    {
        Xor16(blk, x, msg + b * 16u);
        AesEncryptBlock(ctx, blk, x);
    }

    u8 last[16] = {};
    const usize tail_off = (nblocks - 1u) * 16u;
    const usize tail_len = len - tail_off;
    for (usize i = 0u; i < tail_len; ++i)
    {
        last[i] = msg[tail_off + i];
    }
    if (complete)
    {
        Xor16(last, last, key.k1);
    }
    else
    {
        last[tail_len] = 0x80u;
        Xor16(last, last, key.k2);
    }
    Xor16(blk, x, last);
    AesEncryptBlock(ctx, blk, out);

    VolatileZero(x, sizeof(x));
    VolatileZero(blk, sizeof(blk));
    VolatileZero(last, sizeof(last));
}

bool AesCmacSelfTest()
{
    // RFC 4493 sec. 4 test vectors (key and messages shared with NIST SP 800-38B D.1).
    static constexpr u8 kKey[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static constexpr u8 kMsg[64] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                                    0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7,
                                    0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4,
                                    0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45,
                                    0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
    static constexpr usize kLens[4] = {0u, 16u, 40u, 64u};
    static constexpr u8 kTags[4][16] = {
        {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46},
        {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c},
        {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27},
        {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe},
    };
    for (u32 v = 0u; v < 4u; ++v)
    {
        u8 tag[16] = {};
        AesCmac128(kKey, (kLens[v] == 0u) ? nullptr : kMsg, kLens[v], tag);
        if (!ConstTimeEqual(tag, kTags[v], 16u))
        {
            return false;
        }
    }
    return true;
}

} // namespace duetos::crypto
