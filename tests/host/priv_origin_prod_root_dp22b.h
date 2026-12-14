#pragma once

// dp22b: a stand-in for a production DUETOS_FW_TRUST_ROOT_HEADER, used only by
// the release-flavour host test (tests/host/CMakeLists.txt "# dp22b"). It
// follows the contract in kernel/loader/firmware_package_trust.h: included at
// global scope after FwTrustRoot is defined, it defines
// duetos::core::kFwProductionTrustRoot from PUBLIC key material only. The key
// is the throwaway one tools/build/priv-origin-sign.py --emit-test-fixture
// generated for kPolicyFixtureProd (its private half was never written).

#include "web/priv_origin_policy_test_vectors.h"

namespace duetos::core
{
inline constexpr u8 kDp22bTestProdExponentBE[3] = {0x01, 0x00, 0x01};
inline constexpr FwTrustRoot kFwProductionTrustRoot = {
    web::priv::testvec::kPolicyFixtureProdPubkeyId, web::priv::testvec::kPolicyFixtureProdModulus,
    web::priv::testvec::kPolicyFixtureProdModulusBytes, kDp22bTestProdExponentBE, 3u};
} // namespace duetos::core
