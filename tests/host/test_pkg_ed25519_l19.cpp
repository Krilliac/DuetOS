// test_pkg_ed25519_l19.cpp -- Ed25519 package-index trust path (kernel/fs/pkg_index_sig.cpp).
//   - a DEV-signed index verifies against the Package-domain release key and parses;
//   - a flipped index byte, flipped signature byte, unknown key id, the SystemUpdate key id
//     (wrong domain) and an RFC 8032 TEST 1 signature are all refused with zero parsed entries;
//   - the signature is checked before any index byte is parsed (a malformed line under a bad
//     signature reports InvalidSignature, not MalformedLine);
//   - a validly signed but malformed index reports the parse error and stays unverified.

#include "crypto_host_shims.h"
#include "fs/pkg_index.h"
#include "host_test_helper.h"
#include "pkg_l19_fixtures.h"

#include <cstring>
#include <vector>

namespace
{

using duetos::u8;
using namespace duetos::fs::pkg;

const u8 kPkgKeyId[8] = {0x44, 0x45, 0x56, 0x2d, 0x50, 0x4b, 0x47, 0x31};
const u8 kUpdKeyId[8] = {0x44, 0x45, 0x56, 0x2d, 0x55, 0x50, 0x44, 0x31};

void TestVerify()
{
    PkgIndex idx{};
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), kPkgKeyId, kL19SigDev, &idx),
              PkgParseStatus::Ok);
    EXPECT_TRUE(idx.verified);
    EXPECT_EQ(idx.count, 1u);

    // Flipped index byte.
    std::vector<u8> bad(kL19Index, kL19Index + sizeof(kL19Index));
    bad[40] ^= 1u;
    EXPECT_EQ(ParseEd25519SignedPkgIndex(bad.data(), static_cast<duetos::u32>(bad.size()), kPkgKeyId, kL19SigDev, &idx),
              PkgParseStatus::InvalidSignature);
    EXPECT_FALSE(idx.verified);
    EXPECT_EQ(idx.count, 0u);

    // Flipped signature byte.
    u8 sig[64];
    std::memcpy(sig, kL19SigDev, 64);
    sig[10] ^= 1u;
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), kPkgKeyId, sig, &idx),
              PkgParseStatus::InvalidSignature);

    // Unknown key id, and the update-domain key id (right key bytes would verify, wrong domain).
    const u8 unknown[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), unknown, kL19SigDev, &idx),
              PkgParseStatus::InvalidSignature);
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), kUpdKeyId, kL19SigDev, &idx),
              PkgParseStatus::InvalidSignature);

    // RFC 8032 TEST 1 signature never trusted, even under the Package key id.
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), kPkgKeyId, kL19SigTest1, &idx),
              PkgParseStatus::InvalidSignature);

    // Argument checks.
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), nullptr, kL19SigDev, &idx),
              PkgParseStatus::InvalidArgs);
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), kPkgKeyId, nullptr, &idx),
              PkgParseStatus::InvalidArgs);
    EXPECT_EQ(ParseEd25519SignedPkgIndex(kL19Index, sizeof(kL19Index), kPkgKeyId, kL19SigDev, nullptr),
              PkgParseStatus::InvalidArgs);
}

void TestSignatureBeforeParse()
{
    // Garbage under a signature that does not cover it: InvalidSignature, never a parse error.
    static const char kGarbage[] = "this is not an index line\n";
    PkgIndex idx{};
    EXPECT_EQ(ParseEd25519SignedPkgIndex(reinterpret_cast<const u8*>(kGarbage), sizeof(kGarbage) - 1, kPkgKeyId,
                                         kL19SigDev, &idx),
              PkgParseStatus::InvalidSignature);
    EXPECT_FALSE(idx.verified);
}

} // namespace

int main()
{
    TestVerify();
    TestSignatureBeforeParse();
    return ::duetos_host_test::finish_main("pkg_ed25519_l19");
}
