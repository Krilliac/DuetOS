// Hosted test, lane cl-sec item (4): a Strict IOMMU boot whose default domain
// is not unity-only refuses strict isolation. IommuEnableAtBoot used to return
// success after that refusal even under DUETOS_IOMMU_REQUIRE, so the
// deployment gate ("never run without the protection asked for") let the boot
// continue non-strict. The verdict now lives in
// IommuApplyStrictDefaultDomainVerdict (real kernel/drivers/iommu/iommu.cpp,
// linked with DUETOS_HOST_TEST=1), which IommuEnableAtBoot returns from.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/iommu/iommu.h"

#include <cstdlib>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;
using duetos::core::ErrorCode;

// Strict policy with translation on (the state IommuEnableAtBoot is in when it
// reaches the verdict).
void StrictTranslationOn()
{
    IommuResetForHostTest();
    IommuSetDetectedVendorForHostTest(IommuVendor::Intel);
    IommuSetEnableResultForHostTest(true);
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    EXPECT_TRUE(IommuEnableAtBoot().has_value());
    EXPECT_TRUE(IommuStrictIsolationActive());
}

void TestUnityOnlyKeepsStrict()
{
    StrictTranslationOn();
    EXPECT_TRUE(IommuApplyStrictDefaultDomainVerdict(/*unity_only=*/true, /*require=*/true).has_value());
    EXPECT_TRUE(IommuApplyStrictDefaultDomainVerdict(true, false).has_value());
    EXPECT_TRUE(IommuStrictIsolationActive());
}

// Without DUETOS_IOMMU_REQUIRE the boot continues non-strict (unchanged).
void TestRefusedWithoutRequireContinuesNonStrict()
{
    StrictTranslationOn();
    EXPECT_TRUE(IommuApplyStrictDefaultDomainVerdict(/*unity_only=*/false, /*require=*/false).has_value());
    EXPECT_FALSE(IommuStrictIsolationActive());
    EXPECT_TRUE(IommuDmaOps() == nullptr);
}

// With DUETOS_IOMMU_REQUIRE the refusal is a failed enable: boot_bringup
// panics on it instead of running without isolation.
void TestRefusedUnderRequireFailsClosed()
{
    StrictTranslationOn();
    auto r = IommuApplyStrictDefaultDomainVerdict(/*unity_only=*/false, /*require=*/true);
    EXPECT_FALSE(r.has_value());
    if (!r.has_value())
        EXPECT_TRUE(r.error() == ErrorCode::BadState);
    // Strict isolation stays refused either way: no per-device ops are handed out.
    EXPECT_FALSE(IommuStrictIsolationActive());
    EXPECT_TRUE(IommuDmaOps() == nullptr);
}

} // namespace

int main()
{
    TestUnityOnlyKeepsStrict();
    TestRefusedWithoutRequireContinuesNonStrict();
    TestRefusedUnderRequireFailsClosed();
    return duetos_host_test::finish_main("clsec_iommu_strict_require");
}
