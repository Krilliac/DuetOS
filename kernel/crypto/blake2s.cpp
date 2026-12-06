#include "crypto/blake2s.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "util/compiler.h"

namespace duetos::crypto
{

namespace
{

// RFC 7693 §2.6 BLAKE2s initialization vector (same as SHA-256 IV).
inline constexpr u32 kBlake2sIv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au, 0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

// RFC 7693 §2.7 message word permutation schedule (10 rounds).
inline constexpr u8 kBlake2sSigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
};

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

DUETOS_NO_SANITIZE_WRAP inline u32 RotR32(u32 v, u32 n)
{
    return (v >> n) | (v << (32u - n));
}

DUETOS_NO_SANITIZE_WRAP inline void MixG(u32& a, u32& b, u32& c, u32& d, u32 x, u32 y)
{
    a = a + b + x;
    d = RotR32(d ^ a, 16u);
    c = c + d;
    b = RotR32(b ^ c, 12u);
    a = a + b + y;
    d = RotR32(d ^ a, 8u);
    c = c + d;
    b = RotR32(b ^ c, 7u);
}

DUETOS_NO_SANITIZE_WRAP void IncrementCounter(Blake2sCtx& ctx, u32 inc)
{
    ctx.t[0] += inc;
    if (ctx.t[0] < inc)
        ++ctx.t[1];
}

DUETOS_NO_SANITIZE_WRAP void Blake2sCompress(Blake2sCtx& ctx, const u8 block[kBlake2sBlockBytes], bool last_block)
{
    u32 m[16];
    u32 v[16];
    ScopeWipe wipe_m{m, sizeof(m)};
    ScopeWipe wipe_v{v, sizeof(v)};

    for (u32 i = 0; i < 16; ++i)
        m[i] = LoadLe32(block + i * 4u);

    for (u32 i = 0; i < 8; ++i)
    {
        v[i] = ctx.h[i];
        v[i + 8] = kBlake2sIv[i];
    }

    v[12] ^= ctx.t[0];
    v[13] ^= ctx.t[1];
    if (last_block)
        v[14] = ~v[14];

    for (u32 r = 0; r < 10; ++r)
    {
        const u8* s = kBlake2sSigma[r];
        MixG(v[0], v[4], v[8], v[12], m[s[0]], m[s[1]]);
        MixG(v[1], v[5], v[9], v[13], m[s[2]], m[s[3]]);
        MixG(v[2], v[6], v[10], v[14], m[s[4]], m[s[5]]);
        MixG(v[3], v[7], v[11], v[15], m[s[6]], m[s[7]]);
        MixG(v[0], v[5], v[10], v[15], m[s[8]], m[s[9]]);
        MixG(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
        MixG(v[2], v[7], v[8], v[13], m[s[12]], m[s[13]]);
        MixG(v[3], v[4], v[9], v[14], m[s[14]], m[s[15]]);
    }

    for (u32 i = 0; i < 8; ++i)
        ctx.h[i] ^= v[i] ^ v[i + 8];
}

void HmacTwoParts(const u8 key[kBlake2sHashBytes], const u8* p1, u64 p1_len, u8 tail_byte, u8 out[kBlake2sHashBytes])
{
    u8 ipad[kBlake2sBlockBytes];
    u8 opad[kBlake2sBlockBytes];
    u8 inner[kBlake2sHashBytes];
    ScopeWipe wipe_ipad{ipad, sizeof(ipad)};
    ScopeWipe wipe_opad{opad, sizeof(opad)};
    ScopeWipe wipe_inner{inner, sizeof(inner)};

    for (u32 i = 0; i < kBlake2sHashBytes; ++i)
    {
        ipad[i] = static_cast<u8>(key[i] ^ 0x36u);
        opad[i] = static_cast<u8>(key[i] ^ 0x5Cu);
    }
    for (u32 i = kBlake2sHashBytes; i < kBlake2sBlockBytes; ++i)
    {
        ipad[i] = 0x36u;
        opad[i] = 0x5Cu;
    }

    Blake2sCtx ctx{};
    (void)Blake2sInit(ctx, kBlake2sHashBytes);
    Blake2sUpdate(ctx, ipad, sizeof(ipad));
    if (p1 != nullptr && p1_len > 0)
        Blake2sUpdate(ctx, p1, p1_len);
    Blake2sUpdate(ctx, &tail_byte, 1u);
    Blake2sFinal(ctx, inner);

    (void)Blake2sInit(ctx, kBlake2sHashBytes);
    Blake2sUpdate(ctx, opad, sizeof(opad));
    Blake2sUpdate(ctx, inner, sizeof(inner));
    Blake2sFinal(ctx, out);
}

} // namespace

bool Blake2sInit(Blake2sCtx& ctx, u32 outlen, const u8* key, u32 keylen)
{
    if (outlen == 0 || outlen > kBlake2sHashBytes)
        return false;
    if (keylen > kBlake2sMaxKeyBytes)
        return false;
    if (keylen > 0 && key == nullptr)
        return false;

    for (u32 i = 0; i < 8; ++i)
        ctx.h[i] = kBlake2sIv[i];
    // Parameter block word 0: fanout=1, depth=1, keylen, outlen.
    ctx.h[0] ^= 0x01010000u ^ (keylen << 8) ^ outlen;

    ctx.t[0] = 0;
    ctx.t[1] = 0;
    ctx.buflen = 0;
    ctx.outlen = outlen;
    for (u32 i = 0; i < kBlake2sBlockBytes; ++i)
        ctx.buf[i] = 0;

    if (keylen > 0)
    {
        for (u32 i = 0; i < keylen; ++i)
            ctx.buf[i] = key[i];
        ctx.buflen = kBlake2sBlockBytes;
    }
    return true;
}

void Blake2sUpdate(Blake2sCtx& ctx, const u8* data, u64 len)
{
    if (len == 0 || data == nullptr)
        return;

    u64 offset = 0;
    while (offset < len)
    {
        // Only compress when the buffer is full AND more input bytes remain,
        // so the final block is always finalized with last_block == true.
        if (ctx.buflen == kBlake2sBlockBytes)
        {
            IncrementCounter(ctx, kBlake2sBlockBytes);
            Blake2sCompress(ctx, ctx.buf, false);
            ctx.buflen = 0;
        }

        const u32 room = kBlake2sBlockBytes - ctx.buflen;
        const u64 rem = len - offset;
        const u32 take = (rem < static_cast<u64>(room)) ? static_cast<u32>(rem) : room;
        for (u32 i = 0; i < take; ++i)
            ctx.buf[ctx.buflen + i] = data[offset + i];
        ctx.buflen += take;
        offset += take;
    }
}

void Blake2sFinal(Blake2sCtx& ctx, u8* out)
{
    if (out == nullptr || ctx.outlen == 0 || ctx.outlen > kBlake2sHashBytes)
    {
        VolatileZero(&ctx, sizeof(ctx));
        return;
    }

    IncrementCounter(ctx, ctx.buflen);
    for (u32 i = ctx.buflen; i < kBlake2sBlockBytes; ++i)
        ctx.buf[i] = 0;
    Blake2sCompress(ctx, ctx.buf, true);

    u8 raw[kBlake2sHashBytes];
    ScopeWipe wipe_raw{raw, sizeof(raw)};
    for (u32 i = 0; i < 8; ++i)
        StoreLe32(raw + i * 4u, ctx.h[i]);
    for (u32 i = 0; i < ctx.outlen; ++i)
        out[i] = raw[i];

    VolatileZero(&ctx, sizeof(ctx));
}

bool Blake2sHash(const u8* data, u64 len, u8* out, u32 outlen)
{
    if (out == nullptr)
        return false;
    if (len > 0 && data == nullptr)
        return false;
    Blake2sCtx ctx{};
    if (!Blake2sInit(ctx, outlen))
        return false;
    if (len > 0)
        Blake2sUpdate(ctx, data, len);
    Blake2sFinal(ctx, out);
    return true;
}

bool Blake2sMac(const u8* key, u32 keylen, const u8* data, u64 len, u8* out, u32 outlen)
{
    if (key == nullptr || keylen == 0 || out == nullptr)
        return false;
    if (len > 0 && data == nullptr)
        return false;
    Blake2sCtx ctx{};
    if (!Blake2sInit(ctx, outlen, key, keylen))
        return false;
    if (len > 0)
        Blake2sUpdate(ctx, data, len);
    Blake2sFinal(ctx, out);
    return true;
}

void Blake2sHmac(const u8* key, u64 keylen, const u8* data, u64 len, u8 out[kBlake2sHashBytes])
{
    if (out == nullptr)
        return;

    u8 key_block[kBlake2sBlockBytes];
    u8 ipad[kBlake2sBlockBytes];
    u8 opad[kBlake2sBlockBytes];
    u8 inner[kBlake2sHashBytes];
    ScopeWipe wipe_kb{key_block, sizeof(key_block)};
    ScopeWipe wipe_ipad{ipad, sizeof(ipad)};
    ScopeWipe wipe_opad{opad, sizeof(opad)};
    ScopeWipe wipe_inner{inner, sizeof(inner)};

    for (u32 i = 0; i < kBlake2sBlockBytes; ++i)
        key_block[i] = 0;

    if (key != nullptr && keylen > 0)
    {
        if (keylen > kBlake2sBlockBytes)
        {
            (void)Blake2sHash(key, keylen, key_block, kBlake2sHashBytes);
        }
        else
        {
            for (u64 i = 0; i < keylen; ++i)
                key_block[i] = key[i];
        }
    }

    for (u32 i = 0; i < kBlake2sBlockBytes; ++i)
    {
        ipad[i] = static_cast<u8>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<u8>(key_block[i] ^ 0x5Cu);
    }

    Blake2sCtx ctx{};
    (void)Blake2sInit(ctx, kBlake2sHashBytes);
    Blake2sUpdate(ctx, ipad, sizeof(ipad));
    if (data != nullptr && len > 0)
        Blake2sUpdate(ctx, data, len);
    Blake2sFinal(ctx, inner);

    (void)Blake2sInit(ctx, kBlake2sHashBytes);
    Blake2sUpdate(ctx, opad, sizeof(opad));
    Blake2sUpdate(ctx, inner, sizeof(inner));
    Blake2sFinal(ctx, out);
}

void Blake2sKdf1(const u8 key[kBlake2sHashBytes], const u8* input, u64 input_len, u8 t1[kBlake2sHashBytes])
{
    u8 tau0[kBlake2sHashBytes];
    ScopeWipe wipe_tau0{tau0, sizeof(tau0)};
    Blake2sHmac(key, kBlake2sHashBytes, input, input_len, tau0);
    HmacTwoParts(tau0, nullptr, 0, 0x01u, t1);
}

void Blake2sKdf2(const u8 key[kBlake2sHashBytes], const u8* input, u64 input_len, u8 t1[kBlake2sHashBytes],
                 u8 t2[kBlake2sHashBytes])
{
    u8 tau0[kBlake2sHashBytes];
    u8 out1[kBlake2sHashBytes];
    ScopeWipe wipe_tau0{tau0, sizeof(tau0)};
    ScopeWipe wipe_out1{out1, sizeof(out1)};
    Blake2sHmac(key, kBlake2sHashBytes, input, input_len, tau0);
    HmacTwoParts(tau0, nullptr, 0, 0x01u, out1);
    HmacTwoParts(tau0, out1, sizeof(out1), 0x02u, t2);
    for (u32 i = 0; i < kBlake2sHashBytes; ++i)
        t1[i] = out1[i];
}

void Blake2sKdf3(const u8 key[kBlake2sHashBytes], const u8* input, u64 input_len, u8 t1[kBlake2sHashBytes],
                 u8 t2[kBlake2sHashBytes], u8 t3[kBlake2sHashBytes])
{
    u8 tau0[kBlake2sHashBytes];
    u8 out1[kBlake2sHashBytes];
    u8 out2[kBlake2sHashBytes];
    ScopeWipe wipe_tau0{tau0, sizeof(tau0)};
    ScopeWipe wipe_out1{out1, sizeof(out1)};
    ScopeWipe wipe_out2{out2, sizeof(out2)};
    Blake2sHmac(key, kBlake2sHashBytes, input, input_len, tau0);
    HmacTwoParts(tau0, nullptr, 0, 0x01u, out1);
    HmacTwoParts(tau0, out1, sizeof(out1), 0x02u, out2);
    HmacTwoParts(tau0, out2, sizeof(out2), 0x03u, t3);
    for (u32 i = 0; i < kBlake2sHashBytes; ++i)
    {
        t1[i] = out1[i];
        t2[i] = out2[i];
    }
}

void Blake2sSelfTest()
{
    using arch::SerialWrite;

    // RFC 7693 Appendix B: BLAKE2s-256("abc").
    static constexpr u8 kWantAbc[32] = {
        0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B, 0xA3, 0x4E, 0xEB, 0x45, 0x2F,
        0x37, 0x45, 0x8B, 0x20, 0x9E, 0xD6, 0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C, 0x86, 0x67, 0x59, 0x82,
    };
    static constexpr u8 kWantEmpty[32] = {
        0x69, 0x21, 0x7A, 0x30, 0x79, 0x90, 0x80, 0x94, 0xE1, 0x11, 0x21, 0xD0, 0x42, 0x35, 0x4A, 0x7C,
        0x1F, 0x55, 0xB6, 0x48, 0x2C, 0xA1, 0xA5, 0x1E, 0x1B, 0x25, 0x0D, 0xFD, 0x1E, 0xD0, 0xEE, 0xF9,
    };

    u8 out[32];
    const u8 abc[3] = {'a', 'b', 'c'};
    if (!Blake2sHash(abc, sizeof(abc), out, 32) || !ConstTimeEqual(out, kWantAbc, 32))
    {
        SerialWrite("[blake2s-selftest] FAIL rfc7693-abc\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB201u);
        return;
    }
    if (!Blake2sHash(nullptr, 0, out, 32) || !ConstTimeEqual(out, kWantEmpty, 32))
    {
        SerialWrite("[blake2s-selftest] FAIL rfc7693-empty\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB202u);
        return;
    }

    // WireGuard KDF consistency check: Kdf1 == Kdf2.t1 == Kdf3.t1, Kdf2.t2 == Kdf3.t2.
    u8 k1[32], k2a[32], k2b[32], k3a[32], k3b[32], k3c[32];
    Blake2sKdf1(kWantAbc, abc, sizeof(abc), k1);
    Blake2sKdf2(kWantAbc, abc, sizeof(abc), k2a, k2b);
    Blake2sKdf3(kWantAbc, abc, sizeof(abc), k3a, k3b, k3c);
    if (!ConstTimeEqual(k1, k2a, 32) || !ConstTimeEqual(k1, k3a, 32) || !ConstTimeEqual(k2b, k3b, 32) ||
        ConstTimeEqual(k3b, k3c, 32))
    {
        SerialWrite("[blake2s-selftest] FAIL kdf123\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB203u);
        return;
    }

    SerialWrite("[blake2s-selftest] PASS (RFC 7693 empty + abc + KDF1/2/3)\n");
}

} // namespace duetos::crypto
