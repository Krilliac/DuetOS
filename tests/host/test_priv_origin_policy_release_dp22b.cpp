// dp22b: the privileged-origin policy in a RELEASE build (DUETOS_BUILD_FLAVOR=2).
//
// Compiled twice by tests/host/CMakeLists.txt ("# dp22b"):
//   priv_origin_policy_release_dp22b          no DUETOS_FW_TRUST_ROOT_HEADER
//   priv_origin_policy_release_prodroot_dp22b DUETOS_FW_TRUST_ROOT_HEADER =
//                                             tests/host/priv_origin_prod_root_dp22b.h
// Both link the REAL parser, firmware-package verifier and crypto.
//
// Release without a production root: there is NO privileged-origin root, so
// even a correctly dev-signed policy is refused (UntrustedKey) - the exploit
// "sign a policy with the committed dev key" yields nothing. The firmware set
// still holds the dev root (firmware behaviour unchanged).
//
// Release with a production root: only a policy signed by THAT key is
// accepted; the dev-signed one is still UntrustedKey.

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
    if (wp::kPrivOriginTrustRoot != nullptr)
    {
        EXPECT_TRUE(wp::kPrivOriginTrustRoot->pubkey_id != core::kFwPubkeyIdDev);
        EXPECT_TRUE(wp::kPrivOriginTrustRoot->modulus_len != core::kFwTrustRootModulusLen ||
                    std::memcmp(wp::kPrivOriginTrustRoot->modulus_be, core::kFwTrustRootModulusBE,
                                core::kFwTrustRootModulusLen) != 0);
    }
    // The dev-signed policy verifies as a firmware package (the firmware set
    // keeps the dev root) but is refused as a privileged-origin policy.
    core::FwPackageParsed pkg{};
    EXPECT_TRUE(core::FwPackageParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes, &pkg).has_value());
    EXPECT_TRUE(pkg.signature_verified);
    EXPECT_EQ(static_cast<u32>(pkg.signature_pubkey_id), static_cast<u32>(core::kFwPubkeyIdDev));
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::UntrustedKey));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(p.count, 0u);
}

void TestProductionRoot()
{
    wp::PrivOriginPolicy p{};
    const wp::PolicyStatus st =
        wp::PrivOriginPolicyParse(tv::kPolicyFixtureProd, tv::kPolicyFixtureProdBytes, wp::kPolicyMinVersion, &p);
#if defined(DUETOS_FW_TRUST_ROOT_HEADER)
    EXPECT_TRUE(core::kFwHasProductionTrustRoot);
    EXPECT_EQ(core::kFwTrustRootCount, 2u);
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
    // No production root compiled in: no privileged-origin root at all, and
    // the production-signed policy is an unknown key to the firmware set.
    EXPECT_FALSE(core::kFwHasProductionTrustRoot);
    EXPECT_EQ(core::kFwTrustRootCount, 1u);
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
