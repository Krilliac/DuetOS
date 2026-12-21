#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "security/chacha20_poly1305.h"

#include <cstdio>
#include <cstring>

namespace
{
using duetos::u32;
using duetos::u8;
namespace sec = duetos::security;

constexpr u8 kKey[32] = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a,
                         0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
                         0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};
constexpr u8 kNonce[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
constexpr u8 kAd[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
constexpr char kPt[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
                       "the future, sunscreen would be it.";
constexpr u32 kPtLen = static_cast<u32>(sizeof(kPt) - 1);
constexpr u8 kWantTag[16] = {0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
                             0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91};

const u8* Pt()
{
    return reinterpret_cast<const u8*>(kPt);
}

bool AllEq(const u8* p, u32 n, u8 v)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (p[i] != v)
            return false;
    }
    return true;
}
} // namespace

int main()
{
    using namespace duetos_host_test;
    u8 ct[114];
    u8 tag[16];
    EXPECT_TRUE(sec::ChaCha20Poly1305Encrypt(kKey, kNonce, kAd, 12, Pt(), kPtLen, ct, tag));
    EXPECT_TRUE(std::memcmp(tag, kWantTag, sizeof(tag)) == 0);

    u8 bad_tag[16];
    u8 bad_ct[114];
    std::memset(bad_ct, 0x5A, sizeof(bad_ct));

    std::memset(bad_tag, 0xA5, 16);
    EXPECT_FALSE(sec::ChaCha20Poly1305Encrypt(kKey, kNonce, nullptr, 12, Pt(), kPtLen, bad_ct, bad_tag));
    EXPECT_TRUE(AllEq(bad_tag, 16, 0));
    std::memset(bad_tag, 0xA5, 16);
    EXPECT_FALSE(sec::ChaCha20Poly1305Encrypt(kKey, kNonce, kAd, 12, Pt(), kPtLen, nullptr, bad_tag));
    EXPECT_TRUE(AllEq(bad_tag, 16, 0));
    std::memset(bad_tag, 0xA5, 16);
    EXPECT_FALSE(sec::ChaCha20Poly1305Encrypt(kKey, kNonce, kAd, 12, nullptr, kPtLen, bad_ct, bad_tag));
    EXPECT_TRUE(AllEq(bad_tag, 16, 0));
    std::memset(bad_tag, 0xA5, 16);
    EXPECT_FALSE(sec::ChaCha20Poly1305Encrypt(nullptr, kNonce, kAd, 12, Pt(), kPtLen, bad_ct, bad_tag));
    EXPECT_TRUE(AllEq(bad_tag, 16, 0));
    std::memset(bad_tag, 0xA5, 16);
    EXPECT_FALSE(sec::ChaCha20Poly1305Encrypt(kKey, nullptr, kAd, 12, Pt(), kPtLen, bad_ct, bad_tag));
    EXPECT_TRUE(AllEq(bad_tag, 16, 0));
    EXPECT_FALSE(sec::ChaCha20Poly1305Encrypt(kKey, kNonce, kAd, 12, Pt(), kPtLen, bad_ct, nullptr));

    u8 pt_out[114];
    std::memset(pt_out, 0x33, sizeof(pt_out));
    EXPECT_FALSE(sec::ChaCha20Poly1305Decrypt(kKey, kNonce, nullptr, 12, ct, kPtLen, tag, pt_out));
    EXPECT_TRUE(AllEq(pt_out, 114, 0x33));

    u8 flipped[16];
    std::memcpy(flipped, tag, 16);
    flipped[0] ^= 1;
    EXPECT_FALSE(sec::ChaCha20Poly1305Decrypt(kKey, kNonce, kAd, 12, ct, kPtLen, flipped, pt_out));
    EXPECT_TRUE(AllEq(pt_out, 114, 0x33));
    EXPECT_TRUE(sec::ChaCha20Poly1305Decrypt(kKey, kNonce, kAd, 12, ct, kPtLen, tag, pt_out));
    EXPECT_TRUE(std::memcmp(pt_out, kPt, kPtLen) == 0);

    u8 ad_only_tag[16];
    EXPECT_TRUE(sec::ChaCha20Poly1305Encrypt(kKey, kNonce, kAd, 12, nullptr, 0, nullptr, ad_only_tag));
    EXPECT_TRUE(sec::ChaCha20Poly1305Decrypt(kKey, kNonce, kAd, 12, nullptr, 0, ad_only_tag, nullptr));

    sec::ChaCha20Poly1305SelfTest(); // Panic stub aborts on regression (incl. bad-argument leg)

    return finish_main("chacha_aead_result");
}
