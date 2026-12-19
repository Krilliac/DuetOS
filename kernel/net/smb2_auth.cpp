#include "net/smb2_auth.h"

#include "crypto/wipe.h"
#include "util/compiler.h"

namespace duetos::net::smb2
{

namespace
{

using duetos::crypto::ScopeWipe;

constexpr u8 kNtlmSignature[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0x00};

// OID 1.3.6.1.5.5.2 (SPNEGO)
constexpr u8 kOidSpnego[8] = {0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02};
// OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP)
constexpr u8 kOidNtlmssp[12] = {0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A};

inline u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline u64 LoadLe64(const u8* p)
{
    return static_cast<u64>(LoadLe32(p)) | (static_cast<u64>(LoadLe32(p + 4u)) << 32u);
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    StoreLe32(p, static_cast<u32>(v & 0xFFFFFFFFu));
    StoreLe32(p + 4u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFu));
}

inline void CopyBytes(u8* dst, const u8* src, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

inline void ZeroBytes(u8* dst, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        dst[i] = 0u;
    }
}

inline bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

inline usize LocalStrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

DUETOS_NO_SANITIZE_WRAP inline u32 Rotl32(u32 x, u32 n)
{
    return (x << n) | (x >> (32u - n));
}

// ---------------------------------------------------------------------------
// RFC 1320 MD4 Block Transform
// ---------------------------------------------------------------------------

DUETOS_NO_SANITIZE_WRAP void Md4ProcessBlock(Md4Ctx& ctx, const u8 block[kMd4BlockBytes])
{
    u32 x[16];
    ScopeWipe wipe_x{x, sizeof(x)};
    for (u32 i = 0; i < 16u; ++i)
    {
        x[i] = LoadLe32(block + static_cast<usize>(i) * 4u);
    }

    u32 a = ctx.state[0];
    u32 b = ctx.state[1];
    u32 c = ctx.state[2];
    u32 d = ctx.state[3];

    auto f = [](u32 u, u32 v, u32 w) -> u32 { return (u & v) | ((~u) & w); };
    auto g = [](u32 u, u32 v, u32 w) -> u32 { return (u & v) | (u & w) | (v & w); };
    auto h = [](u32 u, u32 v, u32 w) -> u32 { return u ^ v ^ w; };

    // Round 1
    static constexpr u32 kR1Idx[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static constexpr u32 kR1Rot[4] = {3, 7, 11, 19};
    for (u32 i = 0; i < 16u; ++i)
    {
        const u32 rot = kR1Rot[i & 3u];
        const u32 k = kR1Idx[i];
        switch (i & 3u)
        {
        case 0u:
            a = Rotl32(a + f(b, c, d) + x[k], rot);
            break;
        case 1u:
            d = Rotl32(d + f(a, b, c) + x[k], rot);
            break;
        case 2u:
            c = Rotl32(c + f(d, a, b) + x[k], rot);
            break;
        default:
            b = Rotl32(b + f(c, d, a) + x[k], rot);
            break;
        }
    }

    // Round 2
    static constexpr u32 kR2Idx[16] = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
    static constexpr u32 kR2Rot[4] = {3, 5, 9, 13};
    for (u32 i = 0; i < 16u; ++i)
    {
        const u32 rot = kR2Rot[i & 3u];
        const u32 k = kR2Idx[i];
        switch (i & 3u)
        {
        case 0u:
            a = Rotl32(a + g(b, c, d) + x[k] + 0x5A827999u, rot);
            break;
        case 1u:
            d = Rotl32(d + g(a, b, c) + x[k] + 0x5A827999u, rot);
            break;
        case 2u:
            c = Rotl32(c + g(d, a, b) + x[k] + 0x5A827999u, rot);
            break;
        default:
            b = Rotl32(b + g(c, d, a) + x[k] + 0x5A827999u, rot);
            break;
        }
    }

    // Round 3
    static constexpr u32 kR3Idx[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
    static constexpr u32 kR3Rot[4] = {3, 9, 11, 15};
    for (u32 i = 0; i < 16u; ++i)
    {
        const u32 rot = kR3Rot[i & 3u];
        const u32 k = kR3Idx[i];
        switch (i & 3u)
        {
        case 0u:
            a = Rotl32(a + h(b, c, d) + x[k] + 0x6ED9EBA1u, rot);
            break;
        case 1u:
            d = Rotl32(d + h(a, b, c) + x[k] + 0x6ED9EBA1u, rot);
            break;
        case 2u:
            c = Rotl32(c + h(d, a, b) + x[k] + 0x6ED9EBA1u, rot);
            break;
        default:
            b = Rotl32(b + h(c, d, a) + x[k] + 0x6ED9EBA1u, rot);
            break;
        }
    }

    ctx.state[0] += a;
    ctx.state[1] += b;
    ctx.state[2] += c;
    ctx.state[3] += d;
}

// ---------------------------------------------------------------------------
// RFC 1321 MD5 Block Transform
// ---------------------------------------------------------------------------

constexpr u32 kMd5T[64] = {
    0xD76AA478u, 0xE8C7B756u, 0x242070DBu, 0xC1BDCEEEu, 0xF57C0FAFu, 0x4787C62Au, 0xA8304613u, 0xFD469501u,
    0x698098D8u, 0x8B44F7AFu, 0xFFFF5BB1u, 0x895CD7BEu, 0x6B901122u, 0xFD987193u, 0xA679438Eu, 0x49B40821u,
    0xF61E2562u, 0xC040B340u, 0x265E5A51u, 0xE9B6C7AAu, 0xD62F105Du, 0x02441453u, 0xD8A1E681u, 0xE7D3FBC8u,
    0x21E1CDE6u, 0xC33707D6u, 0xF4D50D87u, 0x455A14EDu, 0xA9E3E905u, 0xFCEFA3F8u, 0x676F02D9u, 0x8D2A4C8Au,
    0xFFFA3942u, 0x8771F681u, 0x6D9D6122u, 0xFDE5380Cu, 0xA4BEEA44u, 0x4BDECFA9u, 0xF6BB4B60u, 0xBEBFBC70u,
    0x289B7EC6u, 0xEAA127FAu, 0xD4EF3085u, 0x04881D05u, 0xD9D4D039u, 0xE6DB99E5u, 0x1FA27CF8u, 0xC4AC5665u,
    0xF4292244u, 0x432AFF97u, 0xAB9423A7u, 0xFC93A039u, 0x655B59C3u, 0x8F0CCC92u, 0xFFEFF47Du, 0x85845DD1u,
    0x6FA87E4Fu, 0xFE2CE6E0u, 0xA3014314u, 0x4E0811A1u, 0xF7537E82u, 0xBD3AF235u, 0x2AD7D2BBu, 0xEB86D391u,
};

constexpr u32 kMd5S[64] = {
    7,  12, 17, 22, 7,  12, 17, 22, 7,  12, 17, 22, 7,  12, 17, 22, 5,  9,  14, 20, 5,  9,
    14, 20, 5,  9,  14, 20, 5,  9,  14, 20, 4,  11, 16, 23, 4,  11, 16, 23, 4,  11, 16, 23,
    4,  11, 16, 23, 6,  10, 15, 21, 6,  10, 15, 21, 6,  10, 15, 21, 6,  10, 15, 21,
};

DUETOS_NO_SANITIZE_WRAP void Md5ProcessBlock(Md5Ctx& ctx, const u8 block[kMd5BlockBytes])
{
    u32 x[16];
    ScopeWipe wipe_x{x, sizeof(x)};
    for (u32 i = 0; i < 16u; ++i)
    {
        x[i] = LoadLe32(block + static_cast<usize>(i) * 4u);
    }

    u32 a = ctx.state[0];
    u32 b = ctx.state[1];
    u32 c = ctx.state[2];
    u32 d = ctx.state[3];

    for (u32 i = 0; i < 64u; ++i)
    {
        u32 func = 0u;
        u32 g = 0u;
        if (i < 16u)
        {
            func = (b & c) | ((~b) & d);
            g = i;
        }
        else if (i < 32u)
        {
            func = (d & b) | ((~d) & c);
            g = (5u * i + 1u) & 15u;
        }
        else if (i < 48u)
        {
            func = b ^ c ^ d;
            g = (3u * i + 5u) & 15u;
        }
        else
        {
            func = c ^ (b | (~d));
            g = (7u * i) & 15u;
        }
        const u32 tmp = d;
        d = c;
        c = b;
        b = b + Rotl32(a + func + kMd5T[i] + x[g], kMd5S[i]);
        a = tmp;
    }

    ctx.state[0] += a;
    ctx.state[1] += b;
    ctx.state[2] += c;
    ctx.state[3] += d;
}

// RC4 for optional NTLMSSP_NEGOTIATE_KEY_EXCH (MS-NLMP §3.1.5.1.2).
// Scoped strictly to NTLMv2 EncryptedRandomSessionKey derivation; state wiped via ScopeWipe.
void Rc4Crypt(const u8* key, usize key_len, const u8* in, u8* out, usize len)
{
    u8 s[256];
    ScopeWipe wipe_s{s, sizeof(s)};
    for (u32 i = 0; i < 256u; ++i)
    {
        s[i] = static_cast<u8>(i);
    }
    u8 j = 0u;
    for (u32 i = 0; i < 256u; ++i)
    {
        j = static_cast<u8>(j + s[i] + key[i % key_len]);
        const u8 tmp = s[i];
        s[i] = s[j];
        s[j] = tmp;
    }
    u8 x = 0u;
    u8 y = 0u;
    for (usize n = 0; n < len; ++n)
    {
        x = static_cast<u8>(x + 1u);
        y = static_cast<u8>(y + s[x]);
        const u8 tmp = s[x];
        s[x] = s[y];
        s[y] = tmp;
        const u8 k = s[static_cast<u8>(s[x] + s[y])];
        out[n] = static_cast<u8>(in[n] ^ k);
    }
}

bool ValidateSlice(usize total_len, u64 offset, u64 length)
{
    return offset <= total_len && length <= (total_len - offset);
}

// ASN.1 DER length helpers for SPNEGO.
usize DerLenSize(usize len)
{
    if (len < 128u)
    {
        return 1u;
    }
    if (len <= 0xFFu)
    {
        return 2u;
    }
    return 3u;
}

bool DerWriteTagLen(u8 tag, usize len, u8* out, usize cap, usize* pos)
{
    if (len > 0xFFFFu)
    {
        return false;
    }
    const usize need = 1u + DerLenSize(len);
    if (*pos > cap || need > cap - *pos)
    {
        return false;
    }
    out[(*pos)++] = tag;
    if (len < 128u)
    {
        out[(*pos)++] = static_cast<u8>(len);
    }
    else if (len <= 0xFFu)
    {
        out[(*pos)++] = 0x81u;
        out[(*pos)++] = static_cast<u8>(len);
    }
    else
    {
        out[(*pos)++] = 0x82u;
        out[(*pos)++] = static_cast<u8>((len >> 8u) & 0xFFu);
        out[(*pos)++] = static_cast<u8>(len & 0xFFu);
    }
    return true;
}

bool DerReadTlv(const u8* buf, usize buf_len, usize* pos, u8* out_tag, const u8** out_val, usize* out_val_len)
{
    if (buf == nullptr || pos == nullptr || *pos >= buf_len)
    {
        return false;
    }
    if (buf_len - *pos < 2u)
    {
        return false;
    }
    const u8 tag = buf[(*pos)++];
    const u8 first = buf[(*pos)++];
    usize len = 0u;
    if ((first & 0x80u) == 0u)
    {
        len = first;
    }
    else
    {
        const u8 num_octets = static_cast<u8>(first & 0x7Fu);
        if (num_octets == 0u || num_octets > 2u || buf_len - *pos < num_octets)
        {
            return false;
        }
        for (u8 i = 0; i < num_octets; ++i)
        {
            len = (len << 8u) | buf[(*pos)++];
        }
        // Reject non-minimal DER length encodings.
        if (len < 128u || (num_octets == 2u && len <= 0xFFu))
        {
            return false;
        }
    }
    if (len > buf_len - *pos)
    {
        return false;
    }
    *out_tag = tag;
    *out_val = buf + *pos;
    *out_val_len = len;
    *pos += len;
    return true;
}

} // namespace

// ===========================================================================
// RFC 1320 MD4
// ===========================================================================

void Md4Init(Md4Ctx& ctx)
{
    ctx.state[0] = 0x67452301u;
    ctx.state[1] = 0xEFCDAB89u;
    ctx.state[2] = 0x98BADCFEu;
    ctx.state[3] = 0x10325476u;
    ctx.bit_len = 0u;
    ctx.buffered = 0u;
    ZeroBytes(ctx.block, sizeof(ctx.block));
}

void Md4Update(Md4Ctx& ctx, const u8* data, usize len)
{
    if (data == nullptr || len == 0u)
    {
        return;
    }
    ctx.bit_len += static_cast<u64>(len) * 8u;
    usize offset = 0u;

    if (ctx.buffered > 0u)
    {
        const usize take = (len < (kMd4BlockBytes - ctx.buffered)) ? len : (kMd4BlockBytes - ctx.buffered);
        CopyBytes(ctx.block + ctx.buffered, data, take);
        ctx.buffered += static_cast<u32>(take);
        offset += take;
        if (ctx.buffered == kMd4BlockBytes)
        {
            Md4ProcessBlock(ctx, ctx.block);
            ctx.buffered = 0u;
        }
    }

    while (len - offset >= kMd4BlockBytes)
    {
        Md4ProcessBlock(ctx, data + offset);
        offset += kMd4BlockBytes;
    }

    if (offset < len)
    {
        const usize rem = len - offset;
        CopyBytes(ctx.block, data + offset, rem);
        ctx.buffered = static_cast<u32>(rem);
    }
}

void Md4Final(Md4Ctx& ctx, u8 out[kMd4DigestBytes])
{
    ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    ctx.block[ctx.buffered++] = 0x80u;
    if (ctx.buffered > 56u)
    {
        ZeroBytes(ctx.block + ctx.buffered, kMd4BlockBytes - ctx.buffered);
        Md4ProcessBlock(ctx, ctx.block);
        ctx.buffered = 0u;
    }
    ZeroBytes(ctx.block + ctx.buffered, 56u - ctx.buffered);
    StoreLe64(ctx.block + 56u, ctx.bit_len);
    Md4ProcessBlock(ctx, ctx.block);

    for (u32 i = 0; i < 4u; ++i)
    {
        StoreLe32(out + static_cast<usize>(i) * 4u, ctx.state[i]);
    }
}

void Md4Hash(const u8* data, usize len, u8 out[kMd4DigestBytes])
{
    Md4Ctx ctx{};
    Md4Init(ctx);
    Md4Update(ctx, data, len);
    Md4Final(ctx, out);
}

// ===========================================================================
// RFC 1321 MD5 & RFC 2104 HMAC-MD5
// ===========================================================================

void Md5Init(Md5Ctx& ctx)
{
    ctx.state[0] = 0x67452301u;
    ctx.state[1] = 0xEFCDAB89u;
    ctx.state[2] = 0x98BADCFEu;
    ctx.state[3] = 0x10325476u;
    ctx.bit_len = 0u;
    ctx.buffered = 0u;
    ZeroBytes(ctx.block, sizeof(ctx.block));
}

void Md5Update(Md5Ctx& ctx, const u8* data, usize len)
{
    if (data == nullptr || len == 0u)
    {
        return;
    }
    ctx.bit_len += static_cast<u64>(len) * 8u;
    usize offset = 0u;

    if (ctx.buffered > 0u)
    {
        const usize take = (len < (kMd5BlockBytes - ctx.buffered)) ? len : (kMd5BlockBytes - ctx.buffered);
        CopyBytes(ctx.block + ctx.buffered, data, take);
        ctx.buffered += static_cast<u32>(take);
        offset += take;
        if (ctx.buffered == kMd5BlockBytes)
        {
            Md5ProcessBlock(ctx, ctx.block);
            ctx.buffered = 0u;
        }
    }

    while (len - offset >= kMd5BlockBytes)
    {
        Md5ProcessBlock(ctx, data + offset);
        offset += kMd5BlockBytes;
    }

    if (offset < len)
    {
        const usize rem = len - offset;
        CopyBytes(ctx.block, data + offset, rem);
        ctx.buffered = static_cast<u32>(rem);
    }
}

void Md5Final(Md5Ctx& ctx, u8 out[kMd5DigestBytes])
{
    ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    ctx.block[ctx.buffered++] = 0x80u;
    if (ctx.buffered > 56u)
    {
        ZeroBytes(ctx.block + ctx.buffered, kMd5BlockBytes - ctx.buffered);
        Md5ProcessBlock(ctx, ctx.block);
        ctx.buffered = 0u;
    }
    ZeroBytes(ctx.block + ctx.buffered, 56u - ctx.buffered);
    StoreLe64(ctx.block + 56u, ctx.bit_len);
    Md5ProcessBlock(ctx, ctx.block);

    for (u32 i = 0; i < 4u; ++i)
    {
        StoreLe32(out + static_cast<usize>(i) * 4u, ctx.state[i]);
    }
}

void Md5Hash(const u8* data, usize len, u8 out[kMd5DigestBytes])
{
    Md5Ctx ctx{};
    Md5Init(ctx);
    Md5Update(ctx, data, len);
    Md5Final(ctx, out);
}

void HmacMd5Init(HmacMd5Ctx& ctx, const u8* key, usize key_len)
{
    u8 k0[kMd5BlockBytes] = {};
    u8 ipad[kMd5BlockBytes] = {};
    ScopeWipe wipe_k0{k0, sizeof(k0)};
    ScopeWipe wipe_ipad{ipad, sizeof(ipad)};

    if (key != nullptr && key_len > 0u)
    {
        if (key_len > kMd5BlockBytes)
        {
            Md5Hash(key, key_len, k0);
        }
        else
        {
            CopyBytes(k0, key, key_len);
        }
    }

    for (u32 i = 0; i < kMd5BlockBytes; ++i)
    {
        ipad[i] = static_cast<u8>(k0[i] ^ 0x36u);
        ctx.opad[i] = static_cast<u8>(k0[i] ^ 0x5Cu);
    }

    Md5Init(ctx.inner);
    Md5Update(ctx.inner, ipad, kMd5BlockBytes);
}

void HmacMd5Update(HmacMd5Ctx& ctx, const u8* data, usize len)
{
    Md5Update(ctx.inner, data, len);
}

void HmacMd5Final(HmacMd5Ctx& ctx, u8 out[kMd5DigestBytes])
{
    ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    u8 inner_digest[kMd5DigestBytes] = {};
    ScopeWipe wipe_inner{inner_digest, sizeof(inner_digest)};
    Md5Final(ctx.inner, inner_digest);

    Md5Ctx outer{};
    Md5Init(outer);
    Md5Update(outer, ctx.opad, kMd5BlockBytes);
    Md5Update(outer, inner_digest, kMd5DigestBytes);
    Md5Final(outer, out);
}

void HmacMd5(const u8* key, usize key_len, const u8* data, usize data_len, u8 out[kMd5DigestBytes])
{
    HmacMd5Ctx ctx{};
    HmacMd5Init(ctx, key, key_len);
    HmacMd5Update(ctx, data, data_len);
    HmacMd5Final(ctx, out);
}

// ===========================================================================
// UTF-16LE Helpers
// ===========================================================================

bool AsciiToUtf16Le(const char* src, usize src_len, bool uppercase, u8* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (src_len > 0u && (src == nullptr || out == nullptr))
    {
        return false;
    }
    if (src_len > (out_cap / 2u))
    {
        return false;
    }
    for (usize i = 0; i < src_len; ++i)
    {
        u8 ch = static_cast<u8>(src[i]);
        if (uppercase && ch >= static_cast<u8>('a') && ch <= static_cast<u8>('z'))
        {
            ch = static_cast<u8>(ch - static_cast<u8>('a' - 'A'));
        }
        out[i * 2u] = ch;
        out[i * 2u + 1u] = 0u;
    }
    if (out_len != nullptr)
    {
        *out_len = src_len * 2u;
    }
    return true;
}

bool Utf16LeToAscii(const u8* src, usize src_len, char* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || out_cap == 0u || (src_len & 1u) != 0u)
    {
        return false;
    }
    if (src_len > 0u && src == nullptr)
    {
        return false;
    }
    const usize chars = src_len / 2u;
    if (chars + 1u > out_cap)
    {
        out[0] = '\0';
        return false;
    }
    for (usize i = 0; i < chars; ++i)
    {
        const u16 code = LoadLe16(src + i * 2u);
        out[i] = (code < 0x80u) ? static_cast<char>(code) : '?';
    }
    out[chars] = '\0';
    if (out_len != nullptr)
    {
        *out_len = chars;
    }
    return true;
}

// ===========================================================================
// MS-NLMP NTLMv2 Core Functions
// ===========================================================================

bool Ntlmv2Hash(const u8* password_utf16le, usize password_utf16le_len, const char* username, const char* domain,
                u8 out_key[kMd5DigestBytes])
{
    if (out_key == nullptr)
    {
        return false;
    }
    if (password_utf16le_len > 0u && password_utf16le == nullptr)
    {
        return false;
    }
    u8 nt_hash[kMd4DigestBytes] = {};
    ScopeWipe wipe_nt{nt_hash, sizeof(nt_hash)};
    Md4Hash(password_utf16le, password_utf16le_len, nt_hash);

    HmacMd5Ctx hmac{};
    HmacMd5Init(hmac, nt_hash, sizeof(nt_hash));

    // Stream UNICODE(UPPER(username)) followed by UNICODE(domain) without heap or big stack buffers.
    const usize user_len = LocalStrLen(username);
    for (usize i = 0; i < user_len; ++i)
    {
        u8 ch = static_cast<u8>(username[i]);
        if (ch >= static_cast<u8>('a') && ch <= static_cast<u8>('z'))
        {
            ch = static_cast<u8>(ch - static_cast<u8>('a' - 'A'));
        }
        const u8 pair[2] = {ch, 0u};
        HmacMd5Update(hmac, pair, 2u);
    }

    const usize dom_len = LocalStrLen(domain);
    for (usize i = 0; i < dom_len; ++i)
    {
        const u8 pair[2] = {static_cast<u8>(domain[i]), 0u};
        HmacMd5Update(hmac, pair, 2u);
    }

    HmacMd5Final(hmac, out_key);
    return true;
}

bool Ntlmv2HashAscii(const char* password, const char* username, const char* domain, u8 out_key[kMd5DigestBytes])
{
    if (out_key == nullptr)
    {
        return false;
    }
    const usize pw_len = LocalStrLen(password);
    if (pw_len > 128u)
    {
        return false;
    }
    u8 pw_utf16[256] = {};
    ScopeWipe wipe_pw{pw_utf16, sizeof(pw_utf16)};
    usize pw_utf16_len = 0u;
    if (!AsciiToUtf16Le(password, pw_len, false, pw_utf16, sizeof(pw_utf16), &pw_utf16_len))
    {
        return false;
    }
    return Ntlmv2Hash(pw_utf16, pw_utf16_len, username, domain, out_key);
}

bool NtlmComputeProofv2(const u8 response_key_nt[kMd5DigestBytes], const u8 server_challenge[kNtlmChallengeBytes],
                        const u8 client_challenge[kNtlmChallengeBytes], u64 timestamp, const u8* target_info,
                        usize target_info_len, u8 out_nt_proof[kMd5DigestBytes],
                        u8 out_session_base_key[kMd5DigestBytes], u8* out_nt_response, usize out_nt_response_cap,
                        usize* out_nt_response_len)
{
    if (response_key_nt == nullptr || server_challenge == nullptr || client_challenge == nullptr ||
        out_nt_proof == nullptr || out_session_base_key == nullptr || out_nt_response == nullptr ||
        out_nt_response_len == nullptr)
    {
        return false;
    }
    if (target_info_len > 0u && target_info == nullptr)
    {
        return false;
    }
    if (target_info_len > kNtlmMaxTargetInfoBytes + 32u)
    {
        return false;
    }

    // NTLMv2 temp blob: 28-byte header + target_info + 4-byte trailing zero.
    const usize temp_len = 28u + target_info_len + 4u;
    const usize total_len = kMd5DigestBytes + temp_len;
    if (total_len > out_nt_response_cap)
    {
        return false;
    }

    u8* temp = out_nt_response + kMd5DigestBytes;
    temp[0] = 0x01u; // RespType
    temp[1] = 0x01u; // HiRespType
    StoreLe16(temp + 2u, 0u);
    StoreLe32(temp + 4u, 0u);
    StoreLe64(temp + 8u, timestamp);
    CopyBytes(temp + 16u, client_challenge, kNtlmChallengeBytes);
    StoreLe32(temp + 24u, 0u);
    if (target_info_len > 0u)
    {
        CopyBytes(temp + 28u, target_info, target_info_len);
    }
    StoreLe32(temp + 28u + target_info_len, 0u);

    // NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || temp)
    HmacMd5Ctx hmac{};
    HmacMd5Init(hmac, response_key_nt, kMd5DigestBytes);
    HmacMd5Update(hmac, server_challenge, kNtlmChallengeBytes);
    HmacMd5Update(hmac, temp, temp_len);
    HmacMd5Final(hmac, out_nt_proof);

    CopyBytes(out_nt_response, out_nt_proof, kMd5DigestBytes);
    *out_nt_response_len = total_len;

    // SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)
    HmacMd5(response_key_nt, kMd5DigestBytes, out_nt_proof, kMd5DigestBytes, out_session_base_key);
    return true;
}

void NtlmComputeLmv2Response(const u8 response_key[kMd5DigestBytes], const u8 server_challenge[kNtlmChallengeBytes],
                             const u8 client_challenge[kNtlmChallengeBytes], u8 out_lm_response[24])
{
    HmacMd5Ctx hmac{};
    HmacMd5Init(hmac, response_key, kMd5DigestBytes);
    HmacMd5Update(hmac, server_challenge, kNtlmChallengeBytes);
    HmacMd5Update(hmac, client_challenge, kNtlmChallengeBytes);
    HmacMd5Final(hmac, out_lm_response);
    CopyBytes(out_lm_response + 16u, client_challenge, kNtlmChallengeBytes);
}

// ===========================================================================
// NTLMSSP Message Codecs
// ===========================================================================

bool NtlmBuildNegotiate(u32 flags, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr)
    {
        return false;
    }
    const bool with_version = (flags & kNtlmFlagVersion) != 0u;
    const usize msg_len = with_version ? 40u : 32u;
    if (out_cap < msg_len)
    {
        return false;
    }

    ZeroBytes(out, msg_len);
    CopyBytes(out, kNtlmSignature, 8u);
    StoreLe32(out + 8u, kNtlmMsgNegotiate);
    StoreLe32(out + 12u, flags);
    // DomainNameFields (16..23) & WorkstationFields (24..31) left zero.
    if (with_version)
    {
        // Windows 10 / SMB3 compatible NTLMSSP VERSION (major=10, minor=0, build=19041, rev=15)
        out[32] = 10u;
        out[33] = 0u;
        StoreLe16(out + 34u, 19041u);
        out[39] = 15u;
    }
    *out_len = msg_len;
    return true;
}

bool NtlmParseChallenge(const u8* msg, usize msg_len, NtlmChallengeInfo* out)
{
    if (msg == nullptr || out == nullptr || msg_len < 48u)
    {
        return false;
    }
    *out = NtlmChallengeInfo{};

    if (!BytesEq(msg, kNtlmSignature, 8u) || LoadLe32(msg + 8u) != kNtlmMsgChallenge)
    {
        return false;
    }

    const u16 target_name_len = LoadLe16(msg + 12u);
    const u32 target_name_off = LoadLe32(msg + 16u);
    out->negotiate_flags = LoadLe32(msg + 20u);
    CopyBytes(out->server_challenge, msg + 24u, kNtlmChallengeBytes);

    if (target_name_len > 0u)
    {
        if (target_name_off < 32u || !ValidateSlice(msg_len, target_name_off, target_name_len))
        {
            return false;
        }
        if ((out->negotiate_flags & kNtlmFlagUnicode) != 0u)
        {
            if ((target_name_len & 1u) != 0u)
            {
                return false;
            }
            const usize max_bytes = (sizeof(out->target_name) - 1u) * 2u;
            const usize copy_len = (target_name_len <= max_bytes) ? target_name_len : max_bytes;
            (void)Utf16LeToAscii(msg + target_name_off, copy_len, out->target_name, sizeof(out->target_name), nullptr);
        }
        else
        {
            const usize copy_len =
                (target_name_len < sizeof(out->target_name)) ? target_name_len : (sizeof(out->target_name) - 1u);
            for (usize i = 0; i < copy_len; ++i)
            {
                out->target_name[i] = static_cast<char>(msg[target_name_off + i]);
            }
            out->target_name[copy_len] = '\0';
        }
    }

    // TargetInfoFields sit at offset 40..47.
    const u16 ti_len = LoadLe16(msg + 40u);
    const u32 ti_off = LoadLe32(msg + 44u);
    if (ti_len > 0u)
    {
        if (ti_off < 48u || !ValidateSlice(msg_len, ti_off, ti_len))
        {
            return false;
        }
        if (ti_len > kNtlmMaxTargetInfoBytes)
        {
            return false;
        }
        CopyBytes(out->raw_target_info, msg + ti_off, ti_len);
        out->raw_target_info_len = ti_len;

        // Parse AV_PAIR stream strictly within [ti_off, ti_off + ti_len).
        usize pos = 0u;
        bool saw_eol = false;
        while (pos < ti_len)
        {
            if (ti_len - pos < 4u)
            {
                return false;
            }
            const u16 av_id = LoadLe16(out->raw_target_info + pos);
            const u16 av_len = LoadLe16(out->raw_target_info + pos + 2u);
            pos += 4u;
            if (av_len > ti_len - pos)
            {
                return false;
            }
            const u8* av_val = out->raw_target_info + pos;
            pos += av_len;

            if (av_id == kMsvAvEOL)
            {
                if (av_len != 0u)
                {
                    return false;
                }
                saw_eol = true;
                break;
            }
            else if (av_id == kMsvAvNbComputerName)
            {
                if ((av_len & 1u) != 0u)
                {
                    return false;
                }
                const usize cap_bytes = (sizeof(out->nb_computer_name) - 1u) * 2u;
                (void)Utf16LeToAscii(av_val, (av_len <= cap_bytes) ? av_len : cap_bytes, out->nb_computer_name,
                                     sizeof(out->nb_computer_name), nullptr);
            }
            else if (av_id == kMsvAvNbDomainName)
            {
                if ((av_len & 1u) != 0u)
                {
                    return false;
                }
                const usize cap_bytes = (sizeof(out->nb_domain_name) - 1u) * 2u;
                (void)Utf16LeToAscii(av_val, (av_len <= cap_bytes) ? av_len : cap_bytes, out->nb_domain_name,
                                     sizeof(out->nb_domain_name), nullptr);
            }
            else if (av_id == kMsvAvDnsComputerName)
            {
                if ((av_len & 1u) != 0u)
                {
                    return false;
                }
                const usize cap_bytes = (sizeof(out->dns_computer_name) - 1u) * 2u;
                (void)Utf16LeToAscii(av_val, (av_len <= cap_bytes) ? av_len : cap_bytes, out->dns_computer_name,
                                     sizeof(out->dns_computer_name), nullptr);
            }
            else if (av_id == kMsvAvDnsDomainName)
            {
                if ((av_len & 1u) != 0u)
                {
                    return false;
                }
                const usize cap_bytes = (sizeof(out->dns_domain_name) - 1u) * 2u;
                (void)Utf16LeToAscii(av_val, (av_len <= cap_bytes) ? av_len : cap_bytes, out->dns_domain_name,
                                     sizeof(out->dns_domain_name), nullptr);
            }
            else if (av_id == kMsvAvFlags)
            {
                if (av_len != 4u)
                {
                    return false;
                }
                out->av_flags = LoadLe32(av_val);
                out->has_av_flags = true;
            }
            else if (av_id == kMsvAvTimestamp)
            {
                if (av_len != 8u)
                {
                    return false;
                }
                out->timestamp = LoadLe64(av_val);
                out->has_timestamp = true;
            }
        }
        if (!saw_eol)
        {
            return false;
        }
    }

    return true;
}

bool NtlmBuildAuthenticate(const NtlmChallengeInfo& challenge, const NtlmAuthParams& params, u8* out, usize out_cap,
                           usize* out_len, NtlmAuthResult* out_result)
{
    if (out == nullptr || out_len == nullptr || out_result == nullptr)
    {
        return false;
    }
    *out_result = NtlmAuthResult{};

    const char* user = (params.username != nullptr) ? params.username : "";
    const char* dom = (params.domain != nullptr) ? params.domain : "";
    const char* wks = (params.workstation != nullptr) ? params.workstation : "";

    const usize user_chars = LocalStrLen(user);
    const usize dom_chars = LocalStrLen(dom);
    const usize wks_chars = LocalStrLen(wks);
    if (user_chars > kNtlmMaxNameChars || dom_chars > kNtlmMaxNameChars || wks_chars > kNtlmMaxNameChars)
    {
        return false;
    }

    // 1. Compute NTOWFv2 ResponseKeyNT.
    u8 response_key_nt[kMd5DigestBytes] = {};
    ScopeWipe wipe_rk{response_key_nt, sizeof(response_key_nt)};
    if (params.password_utf16le != nullptr)
    {
        if (!Ntlmv2Hash(params.password_utf16le, params.password_utf16le_len, user, dom, response_key_nt))
        {
            return false;
        }
    }
    else
    {
        if (!Ntlmv2HashAscii((params.password != nullptr) ? params.password : "", user, dom, response_key_nt))
        {
            return false;
        }
    }

    // 2. Determine whether MIC will be computed (MS-NLMP §3.1.5.1.2).
    const bool compute_mic = challenge.has_timestamp && params.negotiate_msg != nullptr &&
                             params.negotiate_msg_len > 0u && params.challenge_msg != nullptr &&
                             params.challenge_msg_len > 0u;

    // Prepare client TargetInfo copy: if computing MIC, ensure MsvAvFlags has bit 0x02 set before MsvAvEOL.
    if (challenge.raw_target_info_len > kNtlmMaxTargetInfoBytes)
    {
        return false;
    }
    u8 client_ti[kNtlmMaxTargetInfoBytes + 16u] = {};
    usize client_ti_len = 0u;
    if (challenge.raw_target_info_len > 0u)
    {
        if (!compute_mic)
        {
            CopyBytes(client_ti, challenge.raw_target_info, challenge.raw_target_info_len);
            client_ti_len = challenge.raw_target_info_len;
        }
        else
        {
            usize pos = 0u;
            bool patched_flags = false;
            bool saw_eol = false;
            while (pos + 4u <= challenge.raw_target_info_len)
            {
                const u16 av_id = LoadLe16(challenge.raw_target_info + pos);
                const u16 av_len = LoadLe16(challenge.raw_target_info + pos + 2u);
                if (av_len > challenge.raw_target_info_len - pos - 4u)
                {
                    return false;
                }
                if (av_id == kMsvAvEOL)
                {
                    if (av_len != 0u)
                    {
                        return false;
                    }
                    if (!patched_flags)
                    {
                        if (client_ti_len + 8u + 4u > sizeof(client_ti))
                        {
                            return false;
                        }
                        StoreLe16(client_ti + client_ti_len, kMsvAvFlags);
                        StoreLe16(client_ti + client_ti_len + 2u, 4u);
                        StoreLe32(client_ti + client_ti_len + 4u, kMsvAvFlagMicProvided);
                        client_ti_len += 8u;
                    }
                    if (client_ti_len + 4u > sizeof(client_ti))
                    {
                        return false;
                    }
                    StoreLe16(client_ti + client_ti_len, kMsvAvEOL);
                    StoreLe16(client_ti + client_ti_len + 2u, 0u);
                    client_ti_len += 4u;
                    saw_eol = true;
                    break;
                }
                if (client_ti_len + 4u + av_len > sizeof(client_ti))
                {
                    return false;
                }
                CopyBytes(client_ti + client_ti_len, challenge.raw_target_info + pos, 4u + av_len);
                if (av_id == kMsvAvFlags && av_len == 4u)
                {
                    const u32 existing = LoadLe32(client_ti + client_ti_len + 4u);
                    StoreLe32(client_ti + client_ti_len + 4u, existing | kMsvAvFlagMicProvided);
                    patched_flags = true;
                }
                client_ti_len += 4u + av_len;
                pos += 4u + av_len;
            }
            if (!saw_eol)
            {
                if (pos != challenge.raw_target_info_len)
                {
                    return false;
                }
                if (!patched_flags)
                {
                    if (client_ti_len + 8u + 4u > sizeof(client_ti))
                    {
                        return false;
                    }
                    StoreLe16(client_ti + client_ti_len, kMsvAvFlags);
                    StoreLe16(client_ti + client_ti_len + 2u, 4u);
                    StoreLe32(client_ti + client_ti_len + 4u, kMsvAvFlagMicProvided);
                    client_ti_len += 8u;
                }
                if (client_ti_len + 4u > sizeof(client_ti))
                {
                    return false;
                }
                StoreLe16(client_ti + client_ti_len, kMsvAvEOL);
                StoreLe16(client_ti + client_ti_len + 2u, 0u);
                client_ti_len += 4u;
            }
        }
    }
    else
    {
        StoreLe16(client_ti, kMsvAvEOL);
        StoreLe16(client_ti + 2u, 0u);
        client_ti_len = 4u;
    }

    const u64 ts = challenge.has_timestamp ? challenge.timestamp : params.fallback_timestamp;

    // 3. Layout AUTHENTICATE_MESSAGE header (88 bytes with Version + MIC).
    const bool use_key_exch = params.enable_key_exch && ((challenge.negotiate_flags & kNtlmFlagKeyExch) != 0u);
    u32 neg_flags = kNtlmFlagUnicode | kNtlmFlagRequestTarget | kNtlmFlagNtlm | kNtlmFlagAlwaysSign |
                    kNtlmFlagExtendedSessionSecurity | kNtlmFlagVersion | kNtlmFlag128 | kNtlmFlag56;
    if (challenge.raw_target_info_len > 0u)
    {
        neg_flags |= kNtlmFlagTargetInfo;
    }
    if (use_key_exch)
    {
        neg_flags |= kNtlmFlagKeyExch;
    }

    const usize header_len = 88u; // 64 base + 8 Version + 16 MIC
    const usize lm_len = 24u;
    const usize nt_len_expected = kMd5DigestBytes + 28u + client_ti_len + 4u;
    const usize dom_bytes = dom_chars * 2u;
    const usize user_bytes = user_chars * 2u;
    const usize wks_bytes = wks_chars * 2u;
    const usize enc_key_bytes = use_key_exch ? kNtlmSessionKeyBytes : 0u;

    const usize total_len = header_len + dom_bytes + user_bytes + wks_bytes + lm_len + nt_len_expected + enc_key_bytes;
    if (total_len > out_cap)
    {
        return false;
    }
    ZeroBytes(out, total_len);

    usize cursor = header_len;
    const usize dom_off = cursor;
    if (!AsciiToUtf16Le(dom, dom_chars, false, out + dom_off, dom_bytes, nullptr))
    {
        return false;
    }
    cursor += dom_bytes;

    const usize user_off = cursor;
    if (!AsciiToUtf16Le(user, user_chars, false, out + user_off, user_bytes, nullptr))
    {
        return false;
    }
    cursor += user_bytes;

    const usize wks_off = cursor;
    if (!AsciiToUtf16Le(wks, wks_chars, false, out + wks_off, wks_bytes, nullptr))
    {
        return false;
    }
    cursor += wks_bytes;

    const usize lm_off = cursor;
    if (!compute_mic)
    {
        NtlmComputeLmv2Response(response_key_nt, challenge.server_challenge, params.client_challenge, out + lm_off);
    }
    // Else per MS-NLMP §3.1.5.1.2, LmChallengeResponse is Z(24) when MsvAvTimestamp is present.
    cursor += lm_len;

    const usize nt_off = cursor;
    usize nt_written = 0u;
    if (!NtlmComputeProofv2(response_key_nt, challenge.server_challenge, params.client_challenge, ts, client_ti,
                            client_ti_len, out_result->nt_proof_str, out_result->session_base_key, out + nt_off,
                            nt_len_expected, &nt_written) ||
        nt_written != nt_len_expected)
    {
        return false;
    }
    cursor += nt_written;

    const usize enc_key_off = cursor;
    if (use_key_exch)
    {
        CopyBytes(out_result->exported_session_key, params.random_session_key, kNtlmSessionKeyBytes);
        Rc4Crypt(out_result->session_base_key, kNtlmSessionKeyBytes, out_result->exported_session_key,
                 out + enc_key_off, kNtlmSessionKeyBytes);
        cursor += kNtlmSessionKeyBytes;
    }
    else
    {
        CopyBytes(out_result->exported_session_key, out_result->session_base_key, kNtlmSessionKeyBytes);
    }

    // Write fixed header fields.
    CopyBytes(out, kNtlmSignature, 8u);
    StoreLe32(out + 8u, kNtlmMsgAuthenticate);

    // LmChallengeResponseFields (12..19)
    StoreLe16(out + 12u, static_cast<u16>(lm_len));
    StoreLe16(out + 14u, static_cast<u16>(lm_len));
    StoreLe32(out + 16u, static_cast<u32>(lm_off));

    // NtChallengeResponseFields (20..27)
    StoreLe16(out + 20u, static_cast<u16>(nt_written));
    StoreLe16(out + 22u, static_cast<u16>(nt_written));
    StoreLe32(out + 24u, static_cast<u32>(nt_off));

    // DomainNameFields (28..35)
    StoreLe16(out + 28u, static_cast<u16>(dom_bytes));
    StoreLe16(out + 30u, static_cast<u16>(dom_bytes));
    StoreLe32(out + 32u, static_cast<u32>(dom_off));

    // UserNameFields (36..43)
    StoreLe16(out + 36u, static_cast<u16>(user_bytes));
    StoreLe16(out + 38u, static_cast<u16>(user_bytes));
    StoreLe32(out + 40u, static_cast<u32>(user_off));

    // WorkstationFields (44..51)
    StoreLe16(out + 44u, static_cast<u16>(wks_bytes));
    StoreLe16(out + 46u, static_cast<u16>(wks_bytes));
    StoreLe32(out + 48u, static_cast<u32>(wks_off));

    // EncryptedRandomSessionKeyFields (52..59)
    StoreLe16(out + 52u, static_cast<u16>(enc_key_bytes));
    StoreLe16(out + 54u, static_cast<u16>(enc_key_bytes));
    StoreLe32(out + 56u, static_cast<u32>(enc_key_off));

    // NegotiateFlags (60..63)
    StoreLe32(out + 60u, neg_flags);

    // Version (64..71)
    out[64] = 10u;
    out[65] = 0u;
    StoreLe16(out + 66u, 19041u);
    out[71] = 15u;

    // MIC (72..87): computed over Negotiate || Challenge || Authenticate(with zero MIC).
    if (compute_mic)
    {
        HmacMd5Ctx mic_ctx{};
        HmacMd5Init(mic_ctx, out_result->exported_session_key, kNtlmSessionKeyBytes);
        HmacMd5Update(mic_ctx, params.negotiate_msg, params.negotiate_msg_len);
        HmacMd5Update(mic_ctx, params.challenge_msg, params.challenge_msg_len);
        HmacMd5Update(mic_ctx, out, total_len);
        HmacMd5Final(mic_ctx, out_result->mic);
        CopyBytes(out + 72u, out_result->mic, kNtlmMicBytes);
        out_result->has_mic = true;
    }

    *out_len = total_len;
    return true;
}

bool NtlmBuildChallenge(u32 flags, const u8 server_challenge[kNtlmChallengeBytes], const char* nb_domain,
                        const char* nb_computer, u64 timestamp, bool include_timestamp, u8* out, usize out_cap,
                        usize* out_len)
{
    if (server_challenge == nullptr || out == nullptr || out_len == nullptr)
    {
        return false;
    }
    const char* dom = (nb_domain != nullptr) ? nb_domain : "";
    const char* comp = (nb_computer != nullptr) ? nb_computer : "";
    const usize dom_chars = LocalStrLen(dom);
    const usize comp_chars = LocalStrLen(comp);
    if (dom_chars > kNtlmMaxNameChars || comp_chars > kNtlmMaxNameChars)
    {
        return false;
    }

    const usize dom_bytes = dom_chars * 2u;
    const usize comp_bytes = comp_chars * 2u;

    // Build TargetInfo: NbDomainName + NbComputerName + [Timestamp] + EOL.
    const usize ti_len = (4u + dom_bytes) + (4u + comp_bytes) + (include_timestamp ? 12u : 0u) + 4u;
    const usize hdr_len = 56u; // 48 base + 8 Version
    const usize target_name_off = hdr_len;
    const usize ti_off = target_name_off + dom_bytes;
    const usize total_len = ti_off + ti_len;
    if (total_len > out_cap || ti_len > kNtlmMaxTargetInfoBytes)
    {
        return false;
    }

    ZeroBytes(out, total_len);
    CopyBytes(out, kNtlmSignature, 8u);
    StoreLe32(out + 8u, kNtlmMsgChallenge);
    StoreLe16(out + 12u, static_cast<u16>(dom_bytes));
    StoreLe16(out + 14u, static_cast<u16>(dom_bytes));
    StoreLe32(out + 16u, static_cast<u32>(target_name_off));
    StoreLe32(out + 20u, flags | kNtlmFlagUnicode | kNtlmFlagTargetInfo | kNtlmFlagVersion);
    CopyBytes(out + 24u, server_challenge, kNtlmChallengeBytes);
    StoreLe16(out + 40u, static_cast<u16>(ti_len));
    StoreLe16(out + 42u, static_cast<u16>(ti_len));
    StoreLe32(out + 44u, static_cast<u32>(ti_off));
    out[48] = 10u;
    out[49] = 0u;
    StoreLe16(out + 50u, 19041u);
    out[55] = 15u;

    if (!AsciiToUtf16Le(dom, dom_chars, false, out + target_name_off, dom_bytes, nullptr))
    {
        return false;
    }

    usize p = ti_off;
    StoreLe16(out + p, kMsvAvNbDomainName);
    StoreLe16(out + p + 2u, static_cast<u16>(dom_bytes));
    p += 4u;
    (void)AsciiToUtf16Le(dom, dom_chars, false, out + p, dom_bytes, nullptr);
    p += dom_bytes;

    StoreLe16(out + p, kMsvAvNbComputerName);
    StoreLe16(out + p + 2u, static_cast<u16>(comp_bytes));
    p += 4u;
    (void)AsciiToUtf16Le(comp, comp_chars, false, out + p, comp_bytes, nullptr);
    p += comp_bytes;

    if (include_timestamp)
    {
        StoreLe16(out + p, kMsvAvTimestamp);
        StoreLe16(out + p + 2u, 8u);
        StoreLe64(out + p + 4u, timestamp);
        p += 12u;
    }

    StoreLe16(out + p, kMsvAvEOL);
    StoreLe16(out + p + 2u, 0u);
    p += 4u;

    *out_len = p;
    return true;
}

// ===========================================================================
// SPNEGO GSS-API / NTLMSSP Token Wrapping (RFC 2743 / RFC 4178)
// ===========================================================================

bool SpnegoWrapNegTokenInit(const u8* ntlm_token, usize ntlm_len, u8* out, usize out_cap, usize* out_len)
{
    if (ntlm_token == nullptr || ntlm_len == 0u || out == nullptr || out_len == nullptr || ntlm_len > 16384u)
    {
        return false;
    }

    // Inner-out lengths:
    // mechTypes: [0] (0xA0) -> SEQUENCE (0x30) -> OID_NTLMSSP (12 bytes)
    const usize mech_seq_content = sizeof(kOidNtlmssp);
    const usize mech_seq_total = 1u + DerLenSize(mech_seq_content) + mech_seq_content;
    const usize mech_ctx_total = 1u + DerLenSize(mech_seq_total) + mech_seq_total;

    // mechToken: [2] (0xA2) -> OCTET STRING (0x04) -> ntlm_token
    const usize oct_total = 1u + DerLenSize(ntlm_len) + ntlm_len;
    const usize tok_ctx_total = 1u + DerLenSize(oct_total) + oct_total;

    // NegTokenInit SEQUENCE (0x30)
    const usize init_seq_content = mech_ctx_total + tok_ctx_total;
    const usize init_seq_total = 1u + DerLenSize(init_seq_content) + init_seq_content;

    // [0] negTokenInit (0xA0)
    const usize spnego_ctx_total = 1u + DerLenSize(init_seq_total) + init_seq_total;

    // GSS-API APPLICATION [0] (0x60) -> OID_SPNEGO + [0] negTokenInit
    const usize gss_content = sizeof(kOidSpnego) + spnego_ctx_total;
    const usize total = 1u + DerLenSize(gss_content) + gss_content;
    if (total > out_cap)
    {
        return false;
    }

    usize pos = 0u;
    if (!DerWriteTagLen(0x60u, gss_content, out, out_cap, &pos))
    {
        return false;
    }
    CopyBytes(out + pos, kOidSpnego, sizeof(kOidSpnego));
    pos += sizeof(kOidSpnego);

    if (!DerWriteTagLen(0xA0u, init_seq_total, out, out_cap, &pos) ||
        !DerWriteTagLen(0x30u, init_seq_content, out, out_cap, &pos) ||
        !DerWriteTagLen(0xA0u, mech_seq_total, out, out_cap, &pos) ||
        !DerWriteTagLen(0x30u, mech_seq_content, out, out_cap, &pos))
    {
        return false;
    }
    CopyBytes(out + pos, kOidNtlmssp, sizeof(kOidNtlmssp));
    pos += sizeof(kOidNtlmssp);

    if (!DerWriteTagLen(0xA2u, oct_total, out, out_cap, &pos) || !DerWriteTagLen(0x04u, ntlm_len, out, out_cap, &pos))
    {
        return false;
    }
    CopyBytes(out + pos, ntlm_token, ntlm_len);
    pos += ntlm_len;

    *out_len = pos;
    return true;
}

bool SpnegoWrapNegTokenResp(const u8* ntlm_token, usize ntlm_len, bool include_state, u8 neg_state,
                            bool include_supported_mech, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr || ntlm_len > 16384u)
    {
        return false;
    }
    if (ntlm_len > 0u && ntlm_token == nullptr)
    {
        return false;
    }

    usize seq_content = 0u;
    // [0] negState ENUMERATED (0xA0 0x03 0x0A 0x01 <state>) = 5 bytes
    if (include_state)
    {
        seq_content += 5u;
    }
    // [1] supportedMech OID_NTLMSSP
    const usize mech_ctx_total =
        include_supported_mech ? (1u + DerLenSize(sizeof(kOidNtlmssp)) + sizeof(kOidNtlmssp)) : 0u;
    seq_content += mech_ctx_total;

    // [2] responseToken OCTET STRING
    usize oct_total = 0u;
    usize tok_ctx_total = 0u;
    if (ntlm_len > 0u)
    {
        oct_total = 1u + DerLenSize(ntlm_len) + ntlm_len;
        tok_ctx_total = 1u + DerLenSize(oct_total) + oct_total;
        seq_content += tok_ctx_total;
    }

    const usize seq_total = 1u + DerLenSize(seq_content) + seq_content;
    const usize total = 1u + DerLenSize(seq_total) + seq_total;
    if (total > out_cap)
    {
        return false;
    }

    usize pos = 0u;
    if (!DerWriteTagLen(0xA1u, seq_total, out, out_cap, &pos) ||
        !DerWriteTagLen(0x30u, seq_content, out, out_cap, &pos))
    {
        return false;
    }
    if (include_state)
    {
        out[pos++] = 0xA0u;
        out[pos++] = 0x03u;
        out[pos++] = 0x0Au;
        out[pos++] = 0x01u;
        out[pos++] = neg_state;
    }
    if (include_supported_mech)
    {
        if (!DerWriteTagLen(0xA1u, sizeof(kOidNtlmssp), out, out_cap, &pos))
        {
            return false;
        }
        CopyBytes(out + pos, kOidNtlmssp, sizeof(kOidNtlmssp));
        pos += sizeof(kOidNtlmssp);
    }
    if (ntlm_len > 0u)
    {
        if (!DerWriteTagLen(0xA2u, oct_total, out, out_cap, &pos) ||
            !DerWriteTagLen(0x04u, ntlm_len, out, out_cap, &pos))
        {
            return false;
        }
        CopyBytes(out + pos, ntlm_token, ntlm_len);
        pos += ntlm_len;
    }

    *out_len = pos;
    return true;
}

bool SpnegoUnwrapToken(const u8* spnego, usize spnego_len, const u8** out_ntlm, usize* out_ntlm_len, u8* out_neg_state,
                       bool* out_has_state)
{
    if (out_ntlm != nullptr)
    {
        *out_ntlm = nullptr;
    }
    if (out_ntlm_len != nullptr)
    {
        *out_ntlm_len = 0u;
    }
    if (out_neg_state != nullptr)
    {
        *out_neg_state = 0u;
    }
    if (out_has_state != nullptr)
    {
        *out_has_state = false;
    }
    if (spnego == nullptr || spnego_len == 0u || out_ntlm == nullptr || out_ntlm_len == nullptr)
    {
        return false;
    }

    // Direct raw NTLMSSP token?
    if (spnego_len >= 8u && BytesEq(spnego, kNtlmSignature, 8u))
    {
        *out_ntlm = spnego;
        *out_ntlm_len = spnego_len;
        return true;
    }

    usize pos = 0u;
    u8 top_tag = 0u;
    const u8* top_val = nullptr;
    usize top_len = 0u;
    if (!DerReadTlv(spnego, spnego_len, &pos, &top_tag, &top_val, &top_len) || pos != spnego_len)
    {
        return false;
    }

    const u8* seq_val = nullptr;
    usize seq_len = 0u;

    if (top_tag == 0x60u)
    {
        // GSS-API InitialContextToken -> SPNEGO OID + [0] negTokenInit -> SEQUENCE
        usize gp = 0u;
        u8 oid_tag = 0u;
        const u8* oid_val = nullptr;
        usize oid_len = 0u;
        if (!DerReadTlv(top_val, top_len, &gp, &oid_tag, &oid_val, &oid_len) || oid_tag != 0x06u || oid_len != 6u ||
            !BytesEq(oid_val, kOidSpnego + 2u, 6u))
        {
            return false;
        }
        u8 ctx_tag = 0u;
        const u8* ctx_val = nullptr;
        usize ctx_len = 0u;
        if (!DerReadTlv(top_val, top_len, &gp, &ctx_tag, &ctx_val, &ctx_len) || ctx_tag != 0xA0u || gp != top_len)
        {
            return false;
        }
        usize sp = 0u;
        u8 stag = 0u;
        if (!DerReadTlv(ctx_val, ctx_len, &sp, &stag, &seq_val, &seq_len) || stag != 0x30u || sp != ctx_len)
        {
            return false;
        }
    }
    else if (top_tag == 0xA1u)
    {
        // SPNEGO negTokenResp -> SEQUENCE
        usize sp = 0u;
        u8 stag = 0u;
        if (!DerReadTlv(top_val, top_len, &sp, &stag, &seq_val, &seq_len) || stag != 0x30u || sp != top_len)
        {
            return false;
        }
    }
    else
    {
        return false;
    }

    // Walk SEQUENCE fields looking for [0] negState (in negTokenResp) and [2] mechToken/responseToken.
    bool has_state = false;
    usize fp = 0u;
    while (fp < seq_len)
    {
        u8 ftag = 0u;
        const u8* fval = nullptr;
        usize flen = 0u;
        if (!DerReadTlv(seq_val, seq_len, &fp, &ftag, &fval, &flen))
        {
            return false;
        }
        if (top_tag == 0xA1u && ftag == 0xA0u)
        {
            usize ep = 0u;
            u8 etag = 0u;
            const u8* eval = nullptr;
            usize elen = 0u;
            if (!DerReadTlv(fval, flen, &ep, &etag, &eval, &elen) || etag != 0x0Au || elen != 1u || ep != flen)
            {
                return false;
            }
            if (out_neg_state != nullptr)
            {
                *out_neg_state = eval[0];
            }
            has_state = true;
            if (out_has_state != nullptr)
            {
                *out_has_state = true;
            }
        }
        else if (ftag == 0xA2u)
        {
            usize op = 0u;
            u8 otag = 0u;
            const u8* oval = nullptr;
            usize olen = 0u;
            if (!DerReadTlv(fval, flen, &op, &otag, &oval, &olen) || otag != 0x04u || op != flen)
            {
                return false;
            }
            *out_ntlm = oval;
            *out_ntlm_len = olen;
        }
    }

    return (*out_ntlm != nullptr) || (top_tag == 0xA1u && has_state);
}

} // namespace duetos::net::smb2
