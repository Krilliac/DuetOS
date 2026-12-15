// dp22b: the privileged-origin policy in a RELEASE build (DUETOS_BUILD_FLAVOR=2).
//
// Compiled twice by tests/host/CMakeLists.txt ("# dp22b"):
//   priv_origin_policy_release_dp22b          no DUETOS_FW_TRUST_ROOT_HEADER
//   priv_origin_policy_release_prodroot_dp22b DUETOS_FW_TRUST_ROOT_HEADER =
//                                             tests/host/priv_origin_prod_root_dp22b.h
// Both link the REAL parser, firmware-package verifier and crypto.
//
// Both are built with DUETOS_FW_REQUIRE_SIGNATURE=1, the release default.
//
// Release without a production root: no firmware root and no
// privileged-origin root at all, so a correctly dev-signed policy or firmware
// package is refused (unknown key) - the exploit "sign with the committed dev
// key" yields nothing - and an unsigned package is refused too.
//
// Release with a production root: only packages/policies signed by THAT key
// are accepted; dev-signed ones are still refused.

#include "host_test_helper.h"

#include "loader/firmware_package.h"
#include "web/priv_origin_policy.h"
#include "web/priv_origin_policy_test_vectors.h"
#include "web/priv_origin_policy_trust.h"

#include <cstring>

#if !defined(DUETOS_BUILD_FLAVOR) || DUETOS_BUILD_FLAVOR != 2
#error "this test must be built as a release flavour (DUETOS_BUILD_FLAVOR=2)"
#endif

namespace
{
using duetos::u32;
namespace core = duetos::core;
namespace wp = duetos::web::priv;
namespace tv = duetos::web::priv::testvec;

void TestDevKeyIsNotAPolicyRoot()
{
    EXPECT_FALSE(wp::kPrivOriginDevRootFlavour);
    if (wp::kPrivOriginHasTrustRoot)
    {
        EXPECT_TRUE(wp::kPrivOriginTrustRoot->pubkey_id != core::kFwPubkeyIdDev);
        EXPECT_TRUE(wp::kPrivOriginTrustRoot->modulus_len != core::kFwTrustRootModulusLen ||
                    std::memcmp(wp::kPrivOriginTrustRoot->modulus_be, core::kFwTrustRootModulusBE,
                                core::kFwTrustRootModulusLen) != 0);
    }
    // Outside Debug the dev key is not a firmware root either: a dev-signed
    // DUETFWPK package fails as an unknown key, and so does the policy.
    EXPECT_FALSE(core::kFwDevRootTrusted);
    EXPECT_TRUE(core::FwPackageSignatureRequired());
    for (const core::FwTrustRoot& r : core::kFwTrustRoots)
        EXPECT_TRUE(r.modulus_be == nullptr || r.pubkey_id != core::kFwPubkeyIdDev);
    core::FwPackageParsed pkg{};
    const auto fw = core::FwPackageParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes, &pkg);
    EXPECT_FALSE(fw.has_value());
    EXPECT_TRUE(!fw.has_value() && fw.error() == core::ErrorCode::PermissionDenied);
    EXPECT_FALSE(pkg.signature_verified);
    EXPECT_FALSE(core::FwPackageLoadAllowed(pkg, /*allow_custom_lab_image=*/true));
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadSignature));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(p.count, 0u);
    // Unsigned packages are refused (signature required).
    core::FwPackageParsed unsignedPkg{};
    const auto un = core::FwPackageParse(tv::kPolicyFixtureUnsigned, tv::kPolicyFixtureUnsignedBytes, &unsignedPkg);
    EXPECT_TRUE(!un.has_value() && un.error() == core::ErrorCode::PermissionDenied);
}

void TestProductionRoot()
{
    wp::PrivOriginPolicy p{};
    const wp::PolicyStatus st =
        wp::PrivOriginPolicyParse(tv::kPolicyFixtureProd, tv::kPolicyFixtureProdBytes, wp::kPolicyMinVersion, &p);
#if defined(DUETOS_FW_TRUST_ROOT_HEADER)
    EXPECT_TRUE(core::kFwHasProductionTrustRoot);
    EXPECT_EQ(core::kFwTrustRootCount, 1u);
    EXPECT_TRUE(wp::kPrivOriginTrustRoot == &core::kFwProductionTrustRoot);
    EXPECT_EQ(static_cast<u32>(st), static_cast<u32>(wp::PolicyStatus::Ok));
    EXPECT_TRUE(p.valid);
    EXPECT_EQ(p.count, 2u);
    EXPECT_STREQ(p.origins[0].host, "claude.ai");
    // One flipped signature byte under the production key: refused.
    unsigned char copy[tv::kPolicyFixtureProdBytes];
    std::memcpy(copy, tv::kPolicyFixtureProd, sizeof(copy));
    copy[sizeof(copy) - 9u] ^= 0x01u;
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(copy, sizeof(copy), wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadSignature));
#else
    // No production root compiled in: no firmware root, no privileged-origin
    // root, and the production-signed policy is an unknown key.
    EXPECT_FALSE(core::kFwHasProductionTrustRoot);
    EXPECT_EQ(core::kFwTrustRootCount, 0u);
    EXPECT_FALSE(wp::kPrivOriginHasTrustRoot);
    EXPECT_TRUE(wp::kPrivOriginTrustRoot == nullptr);
    EXPECT_EQ(static_cast<u32>(st), static_cast<u32>(wp::PolicyStatus::BadSignature));
    EXPECT_FALSE(p.valid);
#endif
}
} // namespace

int main()
{
    TestDevKeyIsNotAPolicyRoot();
    TestProductionRoot();
#if defined(DUETOS_FW_TRUST_ROOT_HEADER)
    return ::duetos_host_test::finish_main("priv_origin_policy_release_prodroot_dp22b");
#else
    return ::duetos_host_test::finish_main("priv_origin_policy_release_dp22b");
#endif
}
