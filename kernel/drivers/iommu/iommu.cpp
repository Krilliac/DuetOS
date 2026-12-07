#include "drivers/iommu/iommu.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "sync/spinlock.h"
#else
#include <mutex>
#endif

namespace duetos::drivers::iommu
{

namespace
{

constinit IommuPolicyMode g_policy_mode = IommuPolicyMode::Strict;
constinit IommuUnityRegion g_critical_unity[kMaxCriticalUnityRegions]{};
constinit u32 g_critical_unity_count = 0u;

#if defined(DUETOS_HOST_TEST)
std::mutex g_unity_lock;
#else
constinit sync::SpinLock g_unity_lock{};
#endif

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != '\0' && *b != '\0')
    {
        if (*a != *b)
            return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void CopyTag(char (&dst)[kUnityTagMaxBytes], const char* src)
{
    u32 i = 0u;
    if (src != nullptr)
    {
        while (i + 1u < kUnityTagMaxBytes && src[i] != '\0')
        {
            dst[i] = src[i];
            ++i;
        }
    }
    while (i < kUnityTagMaxBytes)
    {
        dst[i] = '\0';
        ++i;
    }
}

#if !defined(DUETOS_HOST_TEST)
void SerialWriteHex64(u64 v)
{
    char buf[19] = {'0', 'x'};
    for (int i = 0; i < 16; ++i)
    {
        const u8 nibble = static_cast<u8>((v >> ((15 - i) * 4)) & 0xFu);
        buf[2 + i] = nibble < 10u ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10u);
    }
    buf[18] = '\0';
    arch::SerialWrite(buf);
}

void SerialWriteDec(u32 v)
{
    char buf[12] = {0};
    if (v == 0u)
    {
        buf[0] = '0';
        arch::SerialWrite(buf);
        return;
    }
    char rev[12];
    int rl = 0;
    while (v != 0u)
    {
        rev[rl++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    }
    int bi = 0;
    while (rl > 0)
        buf[bi++] = rev[--rl];
    arch::SerialWrite(buf);
}
#endif

} // namespace

void IommuSetPolicyMode(IommuPolicyMode mode)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_unity_lock);
#else
    sync::SpinLockGuard guard(g_unity_lock);
#endif
    g_policy_mode = mode;
}

IommuPolicyMode IommuGetPolicyMode()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_unity_lock);
#else
    sync::SpinLockGuard guard(g_unity_lock);
#endif
    return g_policy_mode;
}

const char* IommuPolicyModeName(IommuPolicyMode mode)
{
    switch (mode)
    {
    case IommuPolicyMode::Strict:
        return "strict";
    case IommuPolicyMode::Passthrough:
        return "passthrough";
    case IommuPolicyMode::Off:
        return "off";
    }
    return "unknown";
}

bool IommuParsePolicyMode(const char* text, IommuPolicyMode* out)
{
    if (text == nullptr || out == nullptr)
        return false;
    if (StrEq(text, "strict"))
    {
        *out = IommuPolicyMode::Strict;
        return true;
    }
    if (StrEq(text, "passthrough") || StrEq(text, "pt"))
    {
        *out = IommuPolicyMode::Passthrough;
        return true;
    }
    if (StrEq(text, "off") || StrEq(text, "disabled"))
    {
        *out = IommuPolicyMode::Off;
        return true;
    }
    return false;
}

bool IommuRegisterCriticalUnityRegion(u64 phys_base, u64 bytes, const char* tag)
{
    u64 aligned_start = 0ULL;
    u64 aligned_end = 0ULL;
    if (!NormalizeUnityBounds(phys_base, bytes, &aligned_start, &aligned_end))
        return false;

    bool inserted = false;
    bool duplicate = false;
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_unity_lock);
#else
        sync::SpinLockGuard guard(g_unity_lock);
#endif
        for (u32 i = 0u; i < g_critical_unity_count; ++i)
        {
            if (g_critical_unity[i].phys_start == aligned_start && g_critical_unity[i].phys_end == aligned_end)
            {
                duplicate = true;
                break;
            }
        }
        if (!duplicate && g_critical_unity_count < kMaxCriticalUnityRegions)
        {
            IommuUnityRegion& dst = g_critical_unity[g_critical_unity_count++];
            dst = IommuUnityRegion{};
            dst.phys_start = aligned_start;
            dst.phys_end = aligned_end;
            dst.segment = kUnitySegmentAll;
            dst.devid_start = 0x0000u;
            dst.devid_end = 0xFFFFu;
            dst.read = true;
            dst.write = true;
            dst.global = true;
            CopyTag(dst.tag, (tag != nullptr) ? tag : "critical");
            inserted = true;
        }
    }

    if (duplicate)
        return true;
    if (!inserted)
        return false;

#if !defined(DUETOS_HOST_TEST)
    arch::SerialWrite("[iommu] registered critical unity region tag=");
    arch::SerialWrite((tag != nullptr) ? tag : "critical");
    arch::SerialWrite(" start=");
    SerialWriteHex64(aligned_start);
    arch::SerialWrite(" end=");
    SerialWriteHex64(aligned_end);
    if (aligned_end > kIdentityWindow512GiB)
        arch::SerialWrite(" (>512GiB)");
    arch::SerialWrite("\n");
#endif
    return true;
}

u32 IommuCriticalUnityRegionCount()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_unity_lock);
#else
    sync::SpinLockGuard guard(g_unity_lock);
#endif
    return g_critical_unity_count;
}

const IommuUnityRegion* IommuCriticalUnityRegion(u32 index)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_unity_lock);
#else
    sync::SpinLockGuard guard(g_unity_lock);
#endif
    if (index >= g_critical_unity_count)
        return nullptr;
    return &g_critical_unity[index];
}

u32 IommuCopyCriticalUnityRanges(UnityRange* out, u32 out_capacity)
{
    if (out == nullptr || out_capacity == 0u)
        return 0u;
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_unity_lock);
#else
    sync::SpinLockGuard guard(g_unity_lock);
#endif
    const u32 n = (g_critical_unity_count < out_capacity) ? g_critical_unity_count : out_capacity;
    for (u32 i = 0u; i < n; ++i)
    {
        UnityRange r{};
        r.phys_start = g_critical_unity[i].phys_start;
        r.phys_end = g_critical_unity[i].phys_end;
        r.segment = g_critical_unity[i].segment;
        r.devid_start = g_critical_unity[i].devid_start;
        r.devid_end = g_critical_unity[i].devid_end;
        r.read = g_critical_unity[i].read;
        r.write = g_critical_unity[i].write;
        r.global = g_critical_unity[i].global;
        out[i] = r;
    }
    return n;
}

void IommuInit()
{
#if !defined(DUETOS_HOST_TEST)
    // Intel side: DMAR parse -> VtdInit (register decode) ->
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

    // AMD side: IVRS parse -> AmdViInit (MMIO map + EFR decode) ->
    // AmdViPagingInit (shared Device Table + 4-level identity/unity page tables).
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
#endif
}

IommuVendor IommuDetectedVendor()
{
#if !defined(DUETOS_HOST_TEST)
    const bool intel = DmarPresent();
    const bool amd = IvrsPresent();
    if (intel && amd)
        return IommuVendor::Both;
    if (intel)
        return IommuVendor::Intel;
    if (amd)
        return IommuVendor::Amd;
#endif
    return IommuVendor::None;
}

bool IommuEnableEffective()
{
    if (IommuGetPolicyMode() == IommuPolicyMode::Off)
        return false;
#if !defined(DUETOS_HOST_TEST)
    return VtdEnableRequested() && IommuDetectedVendor() != IommuVendor::None;
#else
    return false;
#endif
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
    const IommuPolicyMode policy = IommuGetPolicyMode();
    if (policy == IommuPolicyMode::Off)
    {
#if !defined(DUETOS_HOST_TEST)
        arch::SerialWrite("[iommu] policy=off — skipping IOMMU enable\n");
#endif
        return {};
    }

#if !defined(DUETOS_HOST_TEST)
    const IommuVendor v = IommuDetectedVendor();
    if (v == IommuVendor::None)
    {
        arch::SerialWrite("[iommu] no IOMMU present — nothing to enable\n");
        return {};
    }

    arch::SerialWrite("[iommu] enabling IOMMU policy=");
    arch::SerialWrite(IommuPolicyModeName(policy));
    arch::SerialWrite(" critical_unity=");
    SerialWriteDec(IommuCriticalUnityRegionCount());
    arch::SerialWrite("\n");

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
    return VtdProgramAndEnable();
#else
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> MapDevicePages(u16 bdf, u64 iova, u64 phys, u32 page_count, bool read, bool write)
{
#if !defined(DUETOS_HOST_TEST)
    const u8 bus = static_cast<u8>((bdf >> 8u) & 0xFFu);
    const u8 dev = static_cast<u8>((bdf >> 3u) & 0x1Fu);
    const u8 func = static_cast<u8>(bdf & 0x7u);
    const IommuVendor v = IommuDetectedVendor();
    if (v == IommuVendor::Intel)
        return vtd_paging::VtdMapDevicePages(bus, dev, func, iova, phys, page_count, read, write);
    if (v == IommuVendor::Amd)
        return AmdViMapDevicePages(bdf, iova, phys, page_count, read, write);
    if (v == IommuVendor::Both)
    {
        if (vtd_paging::VtdLookupDeviceDomain(bus, dev, func) != nullptr)
            return vtd_paging::VtdMapDevicePages(bus, dev, func, iova, phys, page_count, read, write);
        if (AmdViLookupDeviceDomain(bdf) != nullptr)
            return AmdViMapDevicePages(bdf, iova, phys, page_count, read, write);
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
#else
    (void)bdf;
    (void)iova;
    (void)phys;
    (void)page_count;
    (void)read;
    (void)write;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> UnmapDevicePages(u16 bdf, u64 iova, u32 page_count)
{
#if !defined(DUETOS_HOST_TEST)
    const u8 bus = static_cast<u8>((bdf >> 8u) & 0xFFu);
    const u8 dev = static_cast<u8>((bdf >> 3u) & 0x1Fu);
    const u8 func = static_cast<u8>(bdf & 0x7u);
    const IommuVendor v = IommuDetectedVendor();
    if (v == IommuVendor::Intel)
        return vtd_paging::VtdUnmapDevicePages(bus, dev, func, iova, page_count);
    if (v == IommuVendor::Amd)
        return AmdViUnmapDevicePages(bdf, iova, page_count);
    if (v == IommuVendor::Both)
    {
        if (vtd_paging::VtdLookupDeviceDomain(bus, dev, func) != nullptr)
            return vtd_paging::VtdUnmapDevicePages(bus, dev, func, iova, page_count);
        if (AmdViLookupDeviceDomain(bdf) != nullptr)
            return AmdViUnmapDevicePages(bdf, iova, page_count);
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
#else
    (void)bdf;
    (void)iova;
    (void)page_count;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

#if defined(DUETOS_HOST_TEST)
void IommuResetForHostTest()
{
    std::lock_guard<std::mutex> guard(g_unity_lock);
    g_policy_mode = IommuPolicyMode::Strict;
    for (u32 i = 0u; i < kMaxCriticalUnityRegions; ++i)
        g_critical_unity[i] = IommuUnityRegion{};
    g_critical_unity_count = 0u;
}
#endif

} // namespace duetos::drivers::iommu
