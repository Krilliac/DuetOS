// dp22b: RSA-4096 PKCS#1 v1.5 verify through the REAL crypto (rsa.cpp on the
// 128-limb / 4096-bit BigInt in bigint.cpp). The firmware / privileged-origin
// trust roots accept 2048-, 3072- and 4096-bit production keys
// (firmware_package_trust.h FwTrustRootKeyShapeOk), and 4096 is exactly the
// BigInt's fixed width, so the widest legal key must verify - and a single
// flipped bit in the signature, the message or the modulus must not.

#include "host_test_helper.h"

#include "crypto/rsa.h"
#include "crypto/sha256.h"
#include "rsa4096_vector_dp22b.h"

#include <cstring>

namespace
{
using duetos::u32;
using duetos::u8;
namespace crypto = duetos::crypto;

constexpr u8 kExponent[3] = {0x01, 0x00, 0x01};

bool Verify(const u8* modulus, const u8* sig, const char* msg, u32 msgLen)
{
    crypto::RsaPublicKey key{};
    if (!crypto::RsaPublicKeyFromBE(&key, modulus, sizeof(kRsa4096ModulusBE), kExponent, sizeof(kExponent)))
        return false;
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(reinterpret_cast<const u8*>(msg), msgLen, digest);
    return crypto::RsaPkcs1V15Verify(key, sig, sizeof(kRsa4096Signature), crypto::kPkcs1Sha256DigestPrefix,
                                     crypto::kPkcs1Sha256DigestPrefixLen, digest, sizeof(digest));
}

void TestRsa4096()
{
    static_assert(sizeof(kRsa4096ModulusBE) == 512u && sizeof(kRsa4096Signature) == 512u, "RSA-4096 vector");
    const u32 msgLen = static_cast<u32>(sizeof(kRsa4096Message) - 1u);

    crypto::RsaPublicKey key{};
    EXPECT_TRUE(
        crypto::RsaPublicKeyFromBE(&key, kRsa4096ModulusBE, sizeof(kRsa4096ModulusBE), kExponent, sizeof(kExponent)));
    EXPECT_EQ(key.n_bytes, 512u);
    EXPECT_TRUE(Verify(kRsa4096ModulusBE, kRsa4096Signature, kRsa4096Message, msgLen));

    u8 sig[sizeof(kRsa4096Signature)];
    std::memcpy(sig, kRsa4096Signature, sizeof(sig));
    sig[0] ^= 0x01u; // most significant limb
    EXPECT_FALSE(Verify(kRsa4096ModulusBE, sig, kRsa4096Message, msgLen));
    std::memcpy(sig, kRsa4096Signature, sizeof(sig));
    sig[sizeof(sig) - 1u] ^= 0x80u; // least significant limb
    EXPECT_FALSE(Verify(kRsa4096ModulusBE, sig, kRsa4096Message, msgLen));

    char msg[sizeof(kRsa4096Message)];
    std::memcpy(msg, kRsa4096Message, sizeof(msg));
    msg[0] = static_cast<char>(msg[0] ^ 0x20);
    EXPECT_FALSE(Verify(kRsa4096ModulusBE, kRsa4096Signature, msg, msgLen));

    u8 mod[sizeof(kRsa4096ModulusBE)];
    std::memcpy(mod, kRsa4096ModulusBE, sizeof(mod));
    mod[256] ^= 0x10u;
    EXPECT_FALSE(Verify(mod, kRsa4096Signature, kRsa4096Message, msgLen));
}
} // namespace

int main()
{
    TestRsa4096();
    return ::duetos_host_test::finish_main("rsa4096_bigint_dp22b");
}
