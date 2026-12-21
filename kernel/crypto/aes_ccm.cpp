#include "crypto/aes_ccm.h"

#include "crypto/aes.h"
#include "crypto/wipe.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "log/klog.h"
#endif

namespace duetos::crypto
{

namespace
{

bool ParamsValid(u32 nonce_len, u32 aad_len, u32 msg_len, u32 tag_len)
{
    if (nonce_len < kCcmMinNonceBytes || nonce_len > kCcmMaxNonceBytes)
        return false;
    if (tag_len < 4u || tag_len > kCcmMaxTagBytes || (tag_len & 1u) != 0u)
        return false;
    if (aad_len > kCcmMaxAadBytes)
        return false;
    const u32 l = 15u - nonce_len; // length-field bytes, 2..8
    if (l < 4u && (static_cast<u64>(msg_len) >> (8u * l)) != 0u)
        return false;
    return true;
}

// Big-endian `value` into the trailing `l` bytes of `block`.
void PutBe(u8 block[kAesBlockBytes], u32 l, u32 value)
{
    u64 v = value;
    for (u32 i = 0; i < l; ++i)
    {
        block[kAesBlockBytes - 1u - i] = static_cast<u8>(v & 0xFFu);
        v >>= 8;
    }
}

// CBC-chain `data` into `x`; the final partial block is implicitly zero-padded.
void Cbc(const AesCtx& ctx, u8 x[kAesBlockBytes], const u8* data, u32 len)
{
    u32 off = 0;
    while (off < len)
    {
        const u32 n = (len - off < kAesBlockBytes) ? len - off : kAesBlockBytes;
        for (u32 i = 0; i < n; ++i)
            x[i] ^= data[off + i];
        AesEncryptBlock(ctx, x, x);
        off += n;
    }
}

void CbcMac(const AesCtx& ctx, const u8* nonce, u32 nonce_len, const u8* aad, u32 aad_len, const u8* msg, u32 msg_len,
            u32 tag_len, u8 x[kAesBlockBytes])
{
    const u32 l = 15u - nonce_len;
    u8 b0[kAesBlockBytes] = {};
    b0[0] = static_cast<u8>((aad_len != 0u ? 0x40u : 0u) | (((tag_len - 2u) / 2u) << 3) | (l - 1u));
    for (u32 i = 0; i < nonce_len; ++i)
        b0[1u + i] = nonce[i];
    PutBe(b0, l, msg_len);
    AesEncryptBlock(ctx, b0, x);
    if (aad_len != 0u)
    {
        // First AAD block: 2-byte big-endian length, then up to 14 AAD bytes.
        u8 first[kAesBlockBytes] = {};
        first[0] = static_cast<u8>(aad_len >> 8);
        first[1] = static_cast<u8>(aad_len & 0xFFu);
        const u32 head = (aad_len < kAesBlockBytes - 2u) ? aad_len : kAesBlockBytes - 2u;
        for (u32 i = 0; i < head; ++i)
            first[2u + i] = aad[i];
        Cbc(ctx, x, first, kAesBlockBytes);
        Cbc(ctx, x, aad + head, aad_len - head);
        VolatileZero(first, sizeof(first));
    }
    Cbc(ctx, x, msg, msg_len);
    VolatileZero(b0, sizeof(b0));
}

void CounterBlock(const u8* nonce, u32 nonce_len, u32 counter, u8 a[kAesBlockBytes])
{
    const u32 l = 15u - nonce_len;
    for (u32 i = 0; i < kAesBlockBytes; ++i)
        a[i] = 0u;
    a[0] = static_cast<u8>(l - 1u);
    for (u32 i = 0; i < nonce_len; ++i)
        a[1u + i] = nonce[i];
    PutBe(a, l, counter);
}

// CTR keystream starting at counter 1 (counter 0 masks the tag).
void Ctr(const AesCtx& ctx, const u8* nonce, u32 nonce_len, const u8* in, u32 len, u8* out)
{
    u8 a[kAesBlockBytes];
    u8 s[kAesBlockBytes];
    u32 counter = 1u;
    u32 off = 0;
    while (off < len)
    {
        CounterBlock(nonce, nonce_len, counter, a);
        AesEncryptBlock(ctx, a, s);
        const u32 n = (len - off < kAesBlockBytes) ? len - off : kAesBlockBytes;
        for (u32 i = 0; i < n; ++i)
            out[off + i] = static_cast<u8>(in[off + i] ^ s[i]);
        off += n;
        ++counter;
    }
    VolatileZero(a, sizeof(a));
    VolatileZero(s, sizeof(s));
}

void TagMask(const AesCtx& ctx, const u8* nonce, u32 nonce_len, u8 s0[kAesBlockBytes])
{
    u8 a0[kAesBlockBytes];
    CounterBlock(nonce, nonce_len, 0u, a0);
    AesEncryptBlock(ctx, a0, s0);
    VolatileZero(a0, sizeof(a0));
}

} // namespace

bool AesCcm128Encrypt(const u8 key[16], const u8* nonce, u32 nonce_len, const u8* aad, u32 aad_len, const u8* pt,
                      u32 pt_len, u8* ct, u8* tag, u32 tag_len)
{
    if (key == nullptr || nonce == nullptr || tag == nullptr)
        return false;
    if ((aad_len != 0u && aad == nullptr) || (pt_len != 0u && (pt == nullptr || ct == nullptr)))
        return false;
    if (!ParamsValid(nonce_len, aad_len, pt_len, tag_len))
        return false;

    AesCtx ctx;
    AesKeyExpand128(ctx, key);
    u8 t[kAesBlockBytes];
    u8 s0[kAesBlockBytes];
    CbcMac(ctx, nonce, nonce_len, aad, aad_len, pt, pt_len, tag_len, t); // before CTR: pt may alias ct
    Ctr(ctx, nonce, nonce_len, pt, pt_len, ct);
    TagMask(ctx, nonce, nonce_len, s0);
    for (u32 i = 0; i < tag_len; ++i)
        tag[i] = static_cast<u8>(t[i] ^ s0[i]);

    VolatileZero(&ctx, sizeof(ctx));
    VolatileZero(t, sizeof(t));
    VolatileZero(s0, sizeof(s0));
    return true;
}

bool AesCcm128Decrypt(const u8 key[16], const u8* nonce, u32 nonce_len, const u8* aad, u32 aad_len, const u8* ct,
                      u32 ct_len, const u8* tag, u32 tag_len, u8* pt)
{
    if (key == nullptr || nonce == nullptr || tag == nullptr)
        return false;
    if ((aad_len != 0u && aad == nullptr) || (ct_len != 0u && (pt == nullptr || ct == nullptr)))
        return false;
    if (!ParamsValid(nonce_len, aad_len, ct_len, tag_len))
        return false;

    AesCtx ctx;
    AesKeyExpand128(ctx, key);
    u8 t[kAesBlockBytes];
    u8 s0[kAesBlockBytes];
    u8 expected_tag[kCcmMaxTagBytes];
    Ctr(ctx, nonce, nonce_len, ct, ct_len, pt);
    CbcMac(ctx, nonce, nonce_len, aad, aad_len, pt, ct_len, tag_len, t);
    TagMask(ctx, nonce, nonce_len, s0);
    for (u32 i = 0; i < tag_len; ++i)
        expected_tag[i] = static_cast<u8>(t[i] ^ s0[i]);
    const bool ok = ConstTimeEqual(expected_tag, tag, tag_len);

    VolatileZero(&ctx, sizeof(ctx));
    VolatileZero(t, sizeof(t));
    VolatileZero(s0, sizeof(s0));
    VolatileZero(expected_tag, sizeof(expected_tag));
    if (!ok)
    {
        if (ct_len != 0u)
            VolatileZero(pt, ct_len); // never hand back unauthenticated plaintext
        return false;
    }
    return true;
}

#if !defined(DUETOS_HOST_TEST)

namespace
{
void AesCcmSelfTestFail(const char* what, u64 code)
{
    KLOG_WARN_V("crypto/aes_ccm", what, code);
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, code);
}
} // namespace

void AesCcmSelfTest()
{
    // RFC 3610 section 8 Packet Vector #1 (L=2, M=8, AAD=8, PT=23).
    static const u8 kKey[16] = {0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
                                0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF};
    static const u8 kNonce[13] = {0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5};
    static const u8 kAad[8] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    static const u8 kPt[23] = {0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13,
                               0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E};
    static const u8 kExpectCt[23] = {0x58, 0x8C, 0x97, 0x9A, 0x61, 0xC6, 0x63, 0xD2, 0xF0, 0x66, 0xD0, 0xC2,
                                     0xC0, 0xF9, 0x89, 0x80, 0x6D, 0x5F, 0x6B, 0x61, 0xDA, 0xC3, 0x84};
    static const u8 kExpectTag[8] = {0x17, 0xE8, 0xD1, 0x2C, 0xFD, 0xF9, 0x26, 0xE0};

    u8 ct[23] = {};
    u8 tag[8] = {};
    if (!AesCcm128Encrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), kPt, sizeof(kPt), ct, tag, sizeof(tag)))
    {
        AesCcmSelfTestFail("RFC 3610 #1 encrypt returned false", 1);
        return;
    }
    for (u32 i = 0; i < sizeof(kExpectCt); ++i)
    {
        if (ct[i] != kExpectCt[i])
        {
            AesCcmSelfTestFail("RFC 3610 #1 ciphertext mismatch", 2);
            return;
        }
    }
    for (u32 i = 0; i < sizeof(kExpectTag); ++i)
    {
        if (tag[i] != kExpectTag[i])
        {
            AesCcmSelfTestFail("RFC 3610 #1 tag mismatch", 3);
            return;
        }
    }

    u8 dec[23] = {};
    if (!AesCcm128Decrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), ct, sizeof(ct), tag, sizeof(tag), dec))
    {
        AesCcmSelfTestFail("RFC 3610 #1 decrypt returned false", 4);
        return;
    }
    for (u32 i = 0; i < sizeof(kPt); ++i)
    {
        if (dec[i] != kPt[i])
        {
            AesCcmSelfTestFail("RFC 3610 #1 plaintext mismatch", 5);
            return;
        }
    }

    tag[7] ^= 0x01u;
    if (AesCcm128Decrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), ct, sizeof(ct), tag, sizeof(tag), dec))
    {
        AesCcmSelfTestFail("RFC 3610 #1 tampered tag accepted", 6);
        return;
    }
    for (u32 i = 0; i < sizeof(dec); ++i)
    {
        if (dec[i] != 0u)
        {
            AesCcmSelfTestFail("plaintext not wiped on tag mismatch", 7);
            return;
        }
    }
    arch::SerialWrite("[aes-ccm] PASS - RFC 3610 #1 KAT + tamper-wipe\n");
}

#else

void AesCcmSelfTest() {}

#endif

} // namespace duetos::crypto
