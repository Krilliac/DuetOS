#include "drivers/iommu/iommu.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"

namespace duetos::drivers::iommu
{

void IommuInit()
{
    // Intel side: DMAR parse → VtdInit (register decode) →
    // VtdPagingInit (page tables). Each is a no-op when its
    // predecessor produced no data.
    DmarInit();
    VtdInit();
    if (VtdAvailable())
    {
        auto paging = vtd_paging::VtdPagingInit();
        if (!paging.has_value())
        {
            arch::SerialWrite("[iommu] VtdPagingInit failed — VT-d enable path will be unavailable\n");
        }
    }

    // AMD side: IVRS parse → AmdViInit (MMIO map + EFR decode) →
    // AmdViPagingInit (shared Device Table + 4-level identity page tables).
    // Each stage is a no-op when its predecessor produced no data.
    IvrsInit();
    AmdViInit();
    if (AmdViAvailable())
    {
        auto paging = AmdViPagingInit();
        if (!paging.has_value())
        {
            arch::SerialWrite("[iommu] AmdViPagingInit failed — AMD-Vi enable path will be unavailable\n");
        }
    }
}

IommuVendor IommuDetectedVendor()
{
    const bool intel = DmarPresent();
    const bool amd = IvrsPresent();
    if (intel && amd)
        return IommuVendor::Both;
    if (intel)
        return IommuVendor::Intel;
    if (amd)
        return IommuVendor::Amd;
    return IommuVendor::None;
}

bool IommuEnableEffective()
{
    return VtdEnableRequested() && IommuDetectedVendor() != IommuVendor::None;
}

bool IommuRequireEffective()
{
#if defined(DUETOS_IOMMU_REQUIRE) && DUETOS_IOMMU_REQUIRE
    return true;
#else
    return false;
#endif
}

::duetos::core::Result<void> IommuEnableAtBoot()
{
    const IommuVendor v = IommuDetectedVendor();
    if (v == IommuVendor::None)
    {
        arch::SerialWrite("[iommu] no IOMMU present — nothing to enable\n");
        return {};
    }
    if (v == IommuVendor::Amd)
    {
        return AmdViProgramAndEnable();
    }
    if (v == IommuVendor::Both)
    {
        auto intel_r = VtdProgramAndEnable();
        auto amd_r = AmdViProgramAndEnable();
        if (!intel_r.has_value())
            return intel_r;
        return amd_r;
    }
    // Intel only: VT-d path unchanged.
    return VtdProgramAndEnable();
}

} // namespace duetos::drivers::iommu
