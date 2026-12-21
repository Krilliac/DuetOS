#include "crypto/aes_ccm.h"

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include <cstring>

namespace
{

using duetos::u32;
using duetos::u8;
using duetos::crypto::AesCcm128Decrypt;
using duetos::crypto::AesCcm128Encrypt;

void TestRfc3610Vector1()
{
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
    EXPECT_TRUE(
        AesCcm128Encrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), kPt, sizeof(kPt), ct, tag, sizeof(tag)));
    EXPECT_EQ(std::memcmp(ct, kExpectCt, sizeof(kExpectCt)), 0);
    EXPECT_EQ(std::memcmp(tag, kExpectTag, sizeof(kExpectTag)), 0);

    u8 dec[23] = {};
    EXPECT_TRUE(
        AesCcm128Decrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), ct, sizeof(ct), tag, sizeof(tag), dec));
    EXPECT_EQ(std::memcmp(dec, kPt, sizeof(kPt)), 0);

    // Tamper tag -> must fail AND wipe dec to all zero.
    u8 bad_tag[8];
    std::memcpy(bad_tag, tag, sizeof(bad_tag));
    bad_tag[0] ^= 0x80u;
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), ct, sizeof(ct), bad_tag,
                                  sizeof(bad_tag), dec));
    for (u32 i = 0; i < sizeof(dec); ++i)
        EXPECT_EQ(dec[i], static_cast<u8>(0u));

    // Tamper ciphertext -> must fail AND wipe dec.
    std::memset(dec, 0xA5, sizeof(dec));
    u8 bad_ct[23];
    std::memcpy(bad_ct, ct, sizeof(bad_ct));
    bad_ct[11] ^= 0x01u;
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, sizeof(kNonce), kAad, sizeof(kAad), bad_ct, sizeof(bad_ct), tag,
                                  sizeof(tag), dec));
    for (u32 i = 0; i < sizeof(dec); ++i)
        EXPECT_EQ(dec[i], static_cast<u8>(0u));

    // Tamper AAD -> must fail AND wipe dec.
    std::memset(dec, 0x5A, sizeof(dec));
    u8 bad_aad[8];
    std::memcpy(bad_aad, kAad, sizeof(bad_aad));
    bad_aad[7] ^= 0x01u;
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, sizeof(kNonce), bad_aad, sizeof(bad_aad), ct, sizeof(ct), tag,
                                  sizeof(tag), dec));
    for (u32 i = 0; i < sizeof(dec); ++i)
        EXPECT_EQ(dec[i], static_cast<u8>(0u));
}

void TestBoundaryLengthsAndInPlace()
{
    static const u8 kKey[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    u8 nonce[13];
    for (u32 i = 0; i < sizeof(nonce); ++i)
        nonce[i] = static_cast<u8>(0x30u + i);
    u8 aad[64];
    for (u32 i = 0; i < sizeof(aad); ++i)
        aad[i] = static_cast<u8>(0xA0u ^ i);
    u8 pt[65];
    for (u32 i = 0; i < sizeof(pt); ++i)
        pt[i] = static_cast<u8>(0x40u + i);

    // Empty AAD and empty plaintext (both nullptr and non-null pointers).
    u8 tag[16] = {};
    EXPECT_TRUE(AesCcm128Encrypt(kKey, nonce, 13u, nullptr, 0u, nullptr, 0u, nullptr, tag, 8u));
    EXPECT_TRUE(AesCcm128Decrypt(kKey, nonce, 13u, nullptr, 0u, nullptr, 0u, tag, 8u, nullptr));
    tag[0] ^= 0x01u;
    EXPECT_FALSE(AesCcm128Decrypt(kKey, nonce, 13u, nullptr, 0u, nullptr, 0u, tag, 8u, nullptr));

    // AAD boundary lengths around the 14-byte first-block split (14, 15, 30, 31, 32).
    const u32 kAadLens[] = {0u, 1u, 13u, 14u, 15u, 16u, 30u, 31u, 32u};
    const u32 kPtLens[] = {0u, 1u, 15u, 16u, 17u, 32u, 65u};
    for (u32 al : kAadLens)
    {
        for (u32 pl : kPtLens)
        {
            u8 buf[65] = {};
            if (pl > 0u)
                std::memcpy(buf, pt, pl);
            // In-place encrypt (pt == ct).
            EXPECT_TRUE(AesCcm128Encrypt(kKey, nonce, 13u, al ? aad : nullptr, al, pl ? buf : nullptr, pl,
                                         pl ? buf : nullptr, tag, 8u));
            // In-place decrypt (ct == pt).
            EXPECT_TRUE(AesCcm128Decrypt(kKey, nonce, 13u, al ? aad : nullptr, al, pl ? buf : nullptr, pl, tag, 8u,
                                         pl ? buf : nullptr));
            if (pl > 0u)
                EXPECT_EQ(std::memcmp(buf, pt, pl), 0);
        }
    }

    // All valid nonce lengths (7..13) and even tag lengths (4..16).
    for (u32 nlen = 7u; nlen <= 13u; ++nlen)
    {
        for (u32 tlen = 4u; tlen <= 16u; tlen += 2u)
        {
            u8 ct[33] = {};
            u8 rec[33] = {};
            EXPECT_TRUE(AesCcm128Encrypt(kKey, nonce, nlen, aad, 20u, pt, 33u, ct, tag, tlen));
            EXPECT_TRUE(AesCcm128Decrypt(kKey, nonce, nlen, aad, 20u, ct, 33u, tag, tlen, rec));
            EXPECT_EQ(std::memcmp(rec, pt, 33u), 0);
            tag[tlen - 1u] ^= 0x02u;
            EXPECT_FALSE(AesCcm128Decrypt(kKey, nonce, nlen, aad, 20u, ct, 33u, tag, tlen, rec));
        }
    }
}

void TestParameterRejects()
{
    static const u8 kKey[16] = {1};
    static const u8 kNonce[13] = {2};
    static const u8 kAad[8] = {3};
    static const u8 kPt[8] = {4};
    u8 ct[8] = {};
    u8 tag[16] = {};

    // Null required arguments.
    EXPECT_FALSE(AesCcm128Encrypt(nullptr, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 8u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, nullptr, 13u, kAad, 8u, kPt, 8u, ct, tag, 8u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, nullptr, 8u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, nullptr, 8u, kPt, 8u, ct, tag, 8u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, nullptr, 8u, ct, tag, 8u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, nullptr, tag, 8u));

    EXPECT_FALSE(AesCcm128Decrypt(nullptr, kNonce, 13u, kAad, 8u, ct, 8u, tag, 8u, ct));
    EXPECT_FALSE(AesCcm128Decrypt(kKey, nullptr, 13u, kAad, 8u, ct, 8u, tag, 8u, ct));
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, 13u, kAad, 8u, ct, 8u, nullptr, 8u, ct));
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, 13u, nullptr, 8u, ct, 8u, tag, 8u, ct));
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, 13u, kAad, 8u, nullptr, 8u, tag, 8u, ct));
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, 13u, kAad, 8u, ct, 8u, tag, 8u, nullptr));

    // Invalid nonce lengths.
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 6u, kAad, 8u, kPt, 8u, ct, tag, 8u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 14u, kAad, 8u, kPt, 8u, ct, tag, 8u));

    // Invalid tag lengths (odd, < 4, > 16).
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 0u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 2u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 5u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 7u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 15u));
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 8u, ct, tag, 18u));

    // AAD exceeding 2-byte encoding cap (0xFEFF).
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 0xFF00u, kPt, 8u, ct, tag, 8u));

    // L=2 (nonce_len=13) message length exceeding 65535 bytes must reject before reading pt.
    EXPECT_FALSE(AesCcm128Encrypt(kKey, kNonce, 13u, kAad, 8u, kPt, 65536u, ct, tag, 8u));
    EXPECT_FALSE(AesCcm128Decrypt(kKey, kNonce, 13u, kAad, 8u, ct, 65536u, tag, 8u, ct));
}

} // namespace

int main()
{
    TestRfc3610Vector1();
    TestBoundaryLengthsAndInPlace();
    TestParameterRejects();
    return ::duetos_host_test::finish_main("aes_ccm");
}
