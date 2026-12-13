#include "drivers/iommu/iommu.h"

#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "sync/spinlock.h"
#else
#include <atomic>
#include <mutex>
#endif

namespace duetos::drivers::iommu
{

namespace
{

constexpr u16 kFirstUnifiedDomainId = 2u;
constexpr u32 kMaxAttachedAmdIrTables = 32u;

// Registry slot lifecycle (all transitions under g_domain_registry_lock):
//   free -> creating (bdf reserved, no handle yet) -> active | free
//   active -> destroying (claimed by one destroyer) -> free | active (M2)
struct UnifiedDomainSlot
{
    bool active = false;
    bool destroying = false;
    bool creating = false;
    IommuVendor vendor = IommuVendor::None;
    u16 domain_id = 0u;
    u16 backend_domain_id = 0u;
    u16 pci_segment = 0u;
    u16 bdf = 0u;
};

constinit IommuPolicyMode g_policy_mode = IommuPolicyMode::Strict;
constinit IommuUnityRegion g_critical_unity[kMaxCriticalUnityRegions]{};
constinit u32 g_critical_unity_count = 0u;

constinit UnifiedDomainSlot g_unified_domains[kIommuMaxDeviceDomains]{};
constinit u16 g_next_unified_domain_id = kFirstUnifiedDomainId;
constinit VtdIntrRemapTable* g_vtd_ir_table = nullptr;
constinit AmdViIntrRemapTable* g_amd_ir_tables[kMaxAttachedAmdIrTables]{};
constinit bool g_ir_requested = false;
constinit bool g_ir_active = false;
// True only after IommuEnableAtBoot's vendor enable path returned Ok,
// i.e. DMA translation is verified on. Eligibility (policy + build flag
// + firmware tables) is IommuEnableEffective; this is the outcome. Read
// and written under g_ir_lock.
constinit bool g_translation_active = false;

#if defined(DUETOS_HOST_TEST)
std::mutex g_unity_lock;
std::mutex g_domain_registry_lock;
std::mutex g_host_backend_lock;
std::mutex g_ir_lock;
// Host stand-in for the vendor ProgramAndEnable outcome, so a test can
// drive IommuEnableAtBoot through a failing or succeeding enable.
bool g_host_enable_ok = false;
bool g_host_enable_set = false;
std::atomic<u64> g_host_backend_destroy_calls{0ULL};
bool g_host_ir_wait_hw_ready = false;

struct HostVtdBackend
{
    bool attached = false;
    PageTableMemOps ops{};
    vtd_paging::VtdPagingState* state = nullptr;
    vtd_paging::VtdDeviceDomain domains[vtd_paging::kMaxIsolatedDomains]{};
    UnityRange extra_unity[kMaxMergeUnityInputs]{};
    u32 extra_unity_count = 0u;
};

struct HostAmdBackend
{
    bool attached = false;
    PageTableMemOps ops{};
    amdvi::AmdViDte* dte_table = nullptr;
    u32 dte_entries = 0u;
    const AmdViPagingState* state = nullptr;
    AmdViDeviceDomain domains[kAmdViMaxIsolatedDomains]{};
    UnityRange extra_unity[kMaxMergeUnityInputs]{};
    u32 extra_unity_count = 0u;
    AmdViIommuInfo* flush_iommu = nullptr;
};

IommuVendor g_host_vendor_override = IommuVendor::None;
HostVtdBackend g_host_vtd{};
HostAmdBackend g_host_amd{};
#else
constinit sync::SpinLock g_unity_lock{};
constinit sync::SpinLock g_domain_registry_lock{};
constinit sync::SpinLock g_ir_lock{};
#endif

inline u16 EncodeBdf(u8 bus, u8 dev, u8 func)
{
    return static_cast<u16>((static_cast<u16>(bus) << 8u) | (static_cast<u16>(dev & 0x1Fu) << 3u) |
                            static_cast<u16>(func & 0x7u));
}

// Allocate the next monotonic non-passthrough unified domain handle under
// g_domain_registry_lock so immediate slot reuse cannot cause handle-ID ABA
// against a racing stale destroyer.
u16 AllocUnifiedDomainIdLocked()
{
    constexpr u16 kMaxUnifiedDomainId = 0xFFFEu;
    static_assert(kFirstUnifiedDomainId > kIommuPassthroughDomainId && kMaxUnifiedDomainId > kFirstUnifiedDomainId,
                  "unified domain ID range must sit strictly above passthrough ID");
    constexpr u32 kIdSpan = static_cast<u32>(kMaxUnifiedDomainId - kFirstUnifiedDomainId) + 1u;
    for (u32 probe = 0u; probe < kIdSpan; ++probe)
    {
        const u16 candidate = g_next_unified_domain_id;
        g_next_unified_domain_id =
            (candidate >= kMaxUnifiedDomainId) ? kFirstUnifiedDomainId : static_cast<u16>(candidate + 1u);
        bool in_use = false;
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
        {
            if ((g_unified_domains[i].active || g_unified_domains[i].destroying || g_unified_domains[i].creating) &&
                g_unified_domains[i].domain_id == candidate)
            {
                in_use = true;
                break;
            }
        }
        if (!in_use)
            return candidate;
    }
    return 0u;
}

// Whether interrupt-remapping hardware waits are bounded-polled. Always true
// in the kernel; host tests choose. Must be called WITHOUT g_ir_lock held.
bool IrWaitHwReady()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
    return g_host_ir_wait_hw_ready;
#else
    return true;
#endif
}

inline VtdIrteDeliveryMode ToVtdDeliveryMode(IommuIntrDeliveryMode mode)
{
    switch (mode)
    {
    case IommuIntrDeliveryMode::Fixed:
        return VtdIrteDeliveryMode::Fixed;
    case IommuIntrDeliveryMode::LowestPriority:
        return VtdIrteDeliveryMode::LowestPriority;
    case IommuIntrDeliveryMode::Smi:
        return VtdIrteDeliveryMode::Smi;
    case IommuIntrDeliveryMode::Nmi:
        return VtdIrteDeliveryMode::Nmi;
    case IommuIntrDeliveryMode::Init:
        return VtdIrteDeliveryMode::Init;
    case IommuIntrDeliveryMode::ExtInt:
        return VtdIrteDeliveryMode::ExtInt;
    }
    return VtdIrteDeliveryMode::Fixed;
}

inline AmdViIntType ToAmdIntType(IommuIntrDeliveryMode mode)
{
    switch (mode)
    {
    case IommuIntrDeliveryMode::Fixed:
        return AmdViIntType::Fixed;
    case IommuIntrDeliveryMode::LowestPriority:
        return AmdViIntType::Arbitrated;
    case IommuIntrDeliveryMode::Smi:
        return AmdViIntType::Smi;
    case IommuIntrDeliveryMode::Nmi:
        return AmdViIntType::Nmi;
    case IommuIntrDeliveryMode::Init:
        return AmdViIntType::Init;
    case IommuIntrDeliveryMode::ExtInt:
        return AmdViIntType::ExtInt;
    }
    return AmdViIntType::Fixed;
}

bool CriticalUnityOverlaps(u64 start, u64 end)
{
    UnityRange crit[kMaxCriticalUnityRegions]{};
    const u32 count = IommuCopyCriticalUnityRanges(crit, kMaxCriticalUnityRegions);
    return UnityRegionsOverlapSpan(crit, count, start, end);
}

#if defined(DUETOS_HOST_TEST)
u32 CollectHostVtdUnity(UnityRange* out, u32 cap)
{
    u32 count = 0u;
    for (u32 i = 0u; i < g_host_vtd.extra_unity_count && count < cap; ++i)
        out[count++] = g_host_vtd.extra_unity[i];
    if (count < cap)
        count += DmarCollectUnityRegions(out + count, cap - count);
    if (count < cap)
        count += IommuCopyCriticalUnityRanges(out + count, cap - count);
    return count;
}

u32 CollectHostAmdUnity(UnityRange* out, u32 cap)
{
    u32 count = 0u;
    for (u32 i = 0u; i < g_host_amd.extra_unity_count && count < cap; ++i)
        out[count++] = g_host_amd.extra_unity[i];
    if (count < cap)
        count += IommuCopyCriticalUnityRanges(out + count, cap - count);
    return count;
}

vtd_paging::VtdDeviceDomain* FindHostVtdDomainById(u16 backend_domain_id)
{
    for (u32 i = 0u; i < vtd_paging::kMaxIsolatedDomains; ++i)
    {
        if (g_host_vtd.domains[i].active && g_host_vtd.domains[i].domain_id == backend_domain_id)
            return &g_host_vtd.domains[i];
    }
    return nullptr;
}

AmdViDeviceDomain* FindHostAmdDomainById(u16 backend_domain_id)
{
    for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
    {
        if (g_host_amd.domains[i].active && g_host_amd.domains[i].domain_id == backend_domain_id)
            return &g_host_amd.domains[i];
    }
    return nullptr;
}
#endif

// True while the vendor backend still tracks `backend_domain_id` as an active
// isolated domain. Takes the backend's own lock; call without it held.
bool BackendDomainExists(IommuVendor vendor, u16 backend_domain_id)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> bguard(g_host_backend_lock);
    if (vendor == IommuVendor::Intel)
        return FindHostVtdDomainById(backend_domain_id) != nullptr;
    if (vendor == IommuVendor::Amd)
        return FindHostAmdDomainById(backend_domain_id) != nullptr;
#else
    if (vendor == IommuVendor::Intel)
        return vtd_paging::VtdLookupDeviceDomainById(backend_domain_id) != nullptr;
    if (vendor == IommuVendor::Amd)
        return AmdViLookupDeviceDomainById(backend_domain_id) != nullptr;
#endif
    return false;
}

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

void SetTranslationActive(bool active)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    g_translation_active = active;
}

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

    // Read-only Interrupt Remapping capability summary (never writes IRTA/GCMD.IRE
    // or fails boot when virtual chipsets do not advertise IR).
    const IommuIntrRemapProbeSummary ir_probe = IommuProbeIntrRemap();
    if (ir_probe.vendor != IommuVendor::None)
    {
        arch::SerialWrite("[iommu] intremap probe: supported=");
        arch::SerialWrite(ir_probe.supported ? "yes" : "no");
        arch::SerialWrite(" x2apic=");
        arch::SerialWrite(ir_probe.x2apic_supported ? "yes" : "no");
        arch::SerialWrite(" ga16b=");
        arch::SerialWrite(ir_probe.ga_16b_supported ? "yes" : "no");
        arch::SerialWrite(" ready=");
        SerialWriteDec(ir_probe.ir_ready_units);
        arch::SerialWrite("/");
        SerialWriteDec(ir_probe.unit_count);
        if (ir_probe.special_device_count > 0u)
        {
            arch::SerialWrite(" special_devs=");
            SerialWriteDec(ir_probe.special_device_count);
        }
        arch::SerialWrite("\n");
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
    return IommuVendor::None;
#else
    std::lock_guard<std::mutex> guard(g_host_backend_lock);
    if (g_host_vendor_override != IommuVendor::None)
        return g_host_vendor_override;
    const bool intel = g_host_vtd.attached || VtdAvailable();
    const bool amd = g_host_amd.attached || AmdViAvailable();
    if (intel && amd)
        return IommuVendor::Both;
    if (intel)
        return IommuVendor::Intel;
    if (amd)
        return IommuVendor::Amd;
    return IommuVendor::None;
#endif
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

    ::duetos::core::Result<void> enable_r{};
    if (v == IommuVendor::Amd)
    {
        enable_r = AmdViProgramAndEnable();
    }
    else if (v == IommuVendor::Both)
    {
        auto intel_r = VtdProgramAndEnable();
        auto amd_r = AmdViProgramAndEnable();
        enable_r = intel_r.has_value() ? amd_r : intel_r;
    }
    else
    {
        enable_r = VtdProgramAndEnable();
    }

    if (!enable_r.has_value())
        return enable_r;
    SetTranslationActive(true);

    // Activate live Interrupt Remapping ONLY when explicitly opted-in via
    // `iommu=intremap` AND IOMMU translation succeeded above. Default boots
    // without `iommu=intremap` perform zero IRTA / GCMD.IRE writes.
    if (IommuIntrRemapRequested())
    {
        auto ir_r = IommuEnableIntrRemapAtBoot();
        if (!ir_r.has_value())
        {
            arch::SerialWrite("[iommu] intremap activation skipped/unsupported — DMA translation remains active\n");
        }
    }

    return {};
#else
    if (IommuDetectedVendor() == IommuVendor::None)
        return {};
    bool ok = false;
    {
        std::lock_guard<std::mutex> guard(g_ir_lock);
        if (!g_host_enable_set)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        ok = g_host_enable_ok;
    }
    if (!ok)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    SetTranslationActive(true);
    return {};
#endif
}

bool IommuTranslationActive()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    return g_translation_active;
}

void IommuSetIntrRemapRequested(bool requested)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    g_ir_requested = requested;
}

bool IommuIntrRemapRequested()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    return g_ir_requested;
}

bool IommuIntrRemapActive()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    return g_ir_active;
}

::duetos::core::Result<void> IommuEnableIntrRemapAtBoot()
{
    if (!IommuIntrRemapRequested())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    if (IommuGetPolicyMode() == IommuPolicyMode::Off)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    const IommuVendor v = IommuDetectedVendor();
    if (v == IommuVendor::None)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

#if defined(DUETOS_HOST_TEST)
    bool wait_hw = false;
    {
        std::lock_guard<std::mutex> guard(g_ir_lock);
        wait_hw = g_host_ir_wait_hw_ready;
    }
#else
    constexpr bool wait_hw = true;
#endif

    bool intel_ok = false;
    bool amd_ok = false;
    bool amd_partial = false; // per-device IRT(s) live, not every IOAPIC remapped (I3)
    ::duetos::core::ErrorCode last_err = ::duetos::core::ErrorCode::Unsupported;

    if (v == IommuVendor::Intel || v == IommuVendor::Both)
    {
        auto r = VtdEnableIntrRemapAll(wait_hw);
        if (r.has_value())
        {
            intel_ok = true;
            if (VtdIntrRemapTable* live_tbl = VtdLiveIntrRemapTable(); live_tbl != nullptr)
                IommuAttachVtdIntrRemapTable(live_tbl);
        }
        else
        {
            last_err = r.error();
        }
    }

    if (v == IommuVendor::Amd || v == IommuVendor::Both)
    {
        auto r = AmdViEnableIntrRemapAtBoot(wait_hw);
        if (r.has_value())
        {
            // Full coverage only when the backend says so; otherwise the
            // per-device tables are still attached for their own devices but
            // IR must not be reported active.
            amd_ok = AmdViIntrRemapActive();
            amd_partial = !amd_ok;
            const u32 live_n = AmdViLiveIntrRemapTableCount();
            for (u32 i = 0u; i < live_n; ++i)
            {
                if (AmdViIntrRemapTable* live_tbl = AmdViLiveIntrRemapTableAt(i); live_tbl != nullptr)
                    (void)IommuAttachAmdViIntrRemapTable(live_tbl);
            }
        }
        else
        {
            if (!intel_ok)
                last_err = r.error();
        }
    }

#if !defined(DUETOS_HOST_TEST)
    if (amd_partial)
        arch::SerialWrite("[iommu] intremap partial vendor=amd (not every IOAPIC remapped; see the [amdvi] line)\n");
#endif

    if (!intel_ok && !amd_ok)
    {
        {
#if defined(DUETOS_HOST_TEST)
            std::lock_guard<std::mutex> guard(g_ir_lock);
#else
            sync::SpinLockGuard guard(g_ir_lock);
#endif
            g_ir_active = false;
        }
        // Partial AMD coverage is not a failure (nothing was rolled back), but
        // it is not "active" either: Ok with IommuIntrRemapActive() == false.
        if (amd_partial)
            return {};
        return ::duetos::core::Err{last_err};
    }

    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_ir_lock);
#else
        sync::SpinLockGuard guard(g_ir_lock);
#endif
        g_ir_active = true;
    }

#if !defined(DUETOS_HOST_TEST)
    const char* vendor_str = (intel_ok && amd_ok) ? "both" : (intel_ok ? "intel" : "amd");
    arch::SerialWrite("[iommu] intremap active vendor=");
    arch::SerialWrite(vendor_str);
    arch::SerialWrite("\n");
#endif
    return {};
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
    {
        std::lock_guard<std::mutex> guard(g_unity_lock);
        g_policy_mode = IommuPolicyMode::Strict;
        for (u32 i = 0u; i < kMaxCriticalUnityRegions; ++i)
            g_critical_unity[i] = IommuUnityRegion{};
        g_critical_unity_count = 0u;
    }
    {
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
            g_unified_domains[i] = UnifiedDomainSlot{};
        g_next_unified_domain_id = kFirstUnifiedDomainId;
    }
    {
        std::lock_guard<std::mutex> guard(g_host_backend_lock);
        g_host_vendor_override = IommuVendor::None;
        g_host_vtd = HostVtdBackend{};
        g_host_amd = HostAmdBackend{};
        g_host_backend_destroy_calls.store(0ULL, std::memory_order_relaxed);
    }
    {
        std::lock_guard<std::mutex> guard(g_ir_lock);
        g_vtd_ir_table = nullptr;
        for (u32 i = 0u; i < kMaxAttachedAmdIrTables; ++i)
            g_amd_ir_tables[i] = nullptr;
        g_ir_requested = false;
        g_ir_active = false;
        g_host_ir_wait_hw_ready = false;
        g_translation_active = false;
        g_host_enable_ok = false;
        g_host_enable_set = false;
    }
}

void IommuSetEnableResultForHostTest(bool ok)
{
    std::lock_guard<std::mutex> guard(g_ir_lock);
    g_host_enable_ok = ok;
    g_host_enable_set = true;
}

void IommuSetDetectedVendorForHostTest(IommuVendor vendor)
{
    std::lock_guard<std::mutex> guard(g_host_backend_lock);
    g_host_vendor_override = vendor;
}

void IommuSetIntrRemapWaitHwForHostTest(bool wait_hw_ready)
{
    std::lock_guard<std::mutex> guard(g_ir_lock);
    g_host_ir_wait_hw_ready = wait_hw_ready;
}

u64 IommuHostBackendDestroyCountForTest()
{
    return g_host_backend_destroy_calls.load(std::memory_order_acquire);
}

void IommuAttachVtdHostBackend(const PageTableMemOps& ops, vtd_paging::VtdPagingState* state,
                               const UnityRange* extra_unity, u32 extra_unity_count)
{
    std::lock_guard<std::mutex> guard(g_host_backend_lock);
    g_host_vtd = HostVtdBackend{};
    if (state == nullptr || ops.alloc_frame == nullptr || ops.phys_to_virt == nullptr)
        return;
    g_host_vtd.attached = true;
    g_host_vtd.ops = ops;
    g_host_vtd.state = state;
    const u32 n = (extra_unity != nullptr && extra_unity_count > 0u)
                      ? ((extra_unity_count < kMaxMergeUnityInputs) ? extra_unity_count : kMaxMergeUnityInputs)
                      : 0u;
    for (u32 i = 0u; i < n; ++i)
        g_host_vtd.extra_unity[i] = extra_unity[i];
    g_host_vtd.extra_unity_count = n;
}

void IommuAttachAmdViHostBackend(const PageTableMemOps& ops, amdvi::AmdViDte* dte_table, u32 dte_entries,
                                 const AmdViPagingState* state, const UnityRange* extra_unity, u32 extra_unity_count,
                                 AmdViIommuInfo* flush_iommu)
{
    std::lock_guard<std::mutex> guard(g_host_backend_lock);
    g_host_amd = HostAmdBackend{};
    if (dte_table == nullptr || dte_entries == 0u || state == nullptr || ops.alloc_frame == nullptr ||
        ops.phys_to_virt == nullptr)
    {
        return;
    }
    g_host_amd.attached = true;
    g_host_amd.ops = ops;
    g_host_amd.dte_table = dte_table;
    g_host_amd.dte_entries = dte_entries;
    g_host_amd.state = state;
    g_host_amd.flush_iommu = flush_iommu;
    const u32 n = (extra_unity != nullptr && extra_unity_count > 0u)
                      ? ((extra_unity_count < kMaxMergeUnityInputs) ? extra_unity_count : kMaxMergeUnityInputs)
                      : 0u;
    for (u32 i = 0u; i < n; ++i)
        g_host_amd.extra_unity[i] = extra_unity[i];
    g_host_amd.extra_unity_count = n;
}
#endif

::duetos::core::Result<void> IommuCreateDeviceDomain(u16 pci_segment, u8 bus, u8 dev, u8 func, u16* out_domain_id)
{
    if (out_domain_id == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out_domain_id = 0u;
    if (dev >= 32u || func >= 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const IommuPolicyMode policy = IommuGetPolicyMode();
    if (policy == IommuPolicyMode::Off)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    const IommuVendor detected = IommuDetectedVendor();
    if (detected == IommuVendor::None)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

    if (policy == IommuPolicyMode::Passthrough)
    {
        *out_domain_id = kIommuPassthroughDomainId;
        return {};
    }

    const u16 bdf = EncodeBdf(bus, dev, func);

    // First pass (I5): idempotent return for an active domain, Busy while a
    // destroy or another create owns this (segment, bdf), otherwise RESERVE a
    // slot as `creating` under g_domain_registry_lock before touching the
    // backend. The reservation makes the backend assign + registration atomic
    // with respect to other creators and destroyers of the same device: no
    // other slot for this bdf can become active or destroying until the
    // reservation is resolved, so the second pass can never bind a backend
    // domain that a racing destroyer is tearing down.
    u32 reserved_index = kIommuMaxDeviceDomains;
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        u32 free_slot = kIommuMaxDeviceDomains;
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
        {
            const UnifiedDomainSlot& s = g_unified_domains[i];
            const bool in_use = s.active || s.destroying || s.creating;
            if (in_use && s.pci_segment == pci_segment && s.bdf == bdf)
            {
                if (s.active)
                {
                    *out_domain_id = s.domain_id;
                    return {};
                }
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
            }
            if (!in_use && free_slot == kIommuMaxDeviceDomains)
                free_slot = i;
        }
        if (free_slot == kIommuMaxDeviceDomains)
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        UnifiedDomainSlot& slot = g_unified_domains[free_slot];
        slot = UnifiedDomainSlot{};
        slot.creating = true;
        slot.pci_segment = pci_segment;
        slot.bdf = bdf;
        reserved_index = free_slot;
    }

    const auto release_reservation = [reserved_index]()
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        g_unified_domains[reserved_index] = UnifiedDomainSlot{};
    };

    IommuVendor chosen = detected;
    if (chosen == IommuVendor::Both)
    {
#if defined(DUETOS_HOST_TEST)
        {
            std::lock_guard<std::mutex> bguard(g_host_backend_lock);
            chosen = g_host_vtd.attached ? IommuVendor::Intel : IommuVendor::Amd;
        }
#else
        chosen = VtdAvailable() ? IommuVendor::Intel : IommuVendor::Amd;
#endif
    }

    ::duetos::core::Result<u16> backend_r = ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    if (chosen == IommuVendor::Intel)
    {
#if !defined(DUETOS_HOST_TEST)
        backend_r = vtd_paging::VtdAssignDeviceDomain(bus, dev, func, pci_segment);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        if (!g_host_vtd.attached || g_host_vtd.state == nullptr)
        {
            backend_r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        else
        {
            UnityRange all_unity[kMaxMergeUnityInputs]{};
            const u32 all_unity_count = CollectHostVtdUnity(all_unity, kMaxMergeUnityInputs);
            VtdContextChange change{};
            backend_r = vtd_paging::VtdAssignDeviceDomainWithOps(g_host_vtd.ops, *g_host_vtd.state, g_host_vtd.domains,
                                                                 vtd_paging::kMaxIsolatedDomains, pci_segment, bus, dev,
                                                                 func, all_unity, all_unity_count, &change);
            if (backend_r.has_value())
            {
                // Same contract as VtdAssignDeviceDomain: a failed flush fails the
                // create but keeps the (idempotent) backend domain for a retry.
                auto flush_r = VtdFlushContextChangeAllIommus(change, /*wait_hw_ready=*/false);
                if (!flush_r.has_value())
                    backend_r = ::duetos::core::Err{flush_r.error()};
            }
        }
#endif
    }
    else if (chosen == IommuVendor::Amd)
    {
#if !defined(DUETOS_HOST_TEST)
        backend_r = AmdViAssignDeviceDomain(bdf, pci_segment);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        if (!g_host_amd.attached || g_host_amd.dte_table == nullptr)
        {
            backend_r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        else
        {
            UnityRange all_unity[kMaxMergeUnityInputs]{};
            const u32 all_unity_count = CollectHostAmdUnity(all_unity, kMaxMergeUnityInputs);
            backend_r = AmdViAssignDeviceDomainWithOps(g_host_amd.ops, g_host_amd.dte_table, g_host_amd.dte_entries,
                                                       g_host_amd.domains, kAmdViMaxIsolatedDomains, pci_segment, bdf,
                                                       all_unity, all_unity_count);
            if (backend_r.has_value() && g_host_amd.flush_iommu != nullptr)
            {
                (void)AmdViCompletePaging(*g_host_amd.flush_iommu, bdf, backend_r.value(), 0ULL,
                                          /*invalidate_devtab=*/true,
                                          /*all_pages=*/true, /*wait_hw_ready=*/false);
            }
        }
#endif
    }

    if (!backend_r.has_value())
    {
        release_reservation();
        return ::duetos::core::Err{backend_r.error()};
    }

    // Second pass: publish the reserved slot. Defensive conflict checks
    // (unreachable while the reservation invariant holds):
    //   - another in-use slot for this bdf      -> Busy, roll the backend back;
    //   - an ACTIVE slot already bound to this backend domain -> Busy, keep
    //     the backend domain (it belongs to that slot).
    // A DESTROYING slot carrying the same backend id is not a conflict: the
    // backend only hands an id out again after that slot's teardown freed it.
    const u16 backend_dom_id = backend_r.value();
    u16 assigned_id = 0u;
    bool rollback_backend = true;
    ::duetos::core::ErrorCode fail_code = ::duetos::core::ErrorCode::OutOfMemory;
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        bool conflict = false;
        for (u32 i = 0u; i < kIommuMaxDeviceDomains && !conflict; ++i)
        {
            if (i == reserved_index)
                continue;
            const UnifiedDomainSlot& s = g_unified_domains[i];
            const bool in_use = s.active || s.destroying || s.creating;
            if (in_use && s.pci_segment == pci_segment && s.bdf == bdf)
            {
                conflict = true;
                fail_code = ::duetos::core::ErrorCode::Busy;
            }
            else if (s.active && s.vendor == chosen && s.backend_domain_id == backend_dom_id)
            {
                conflict = true;
                rollback_backend = false;
                fail_code = ::duetos::core::ErrorCode::Busy;
            }
        }
        const u16 new_id = conflict ? 0u : AllocUnifiedDomainIdLocked();
        UnifiedDomainSlot& slot = g_unified_domains[reserved_index];
        if (new_id != 0u)
        {
            slot.creating = false;
            slot.active = true;
            slot.destroying = false;
            slot.vendor = chosen;
            slot.domain_id = new_id;
            slot.backend_domain_id = backend_dom_id;
            slot.pci_segment = pci_segment;
            slot.bdf = bdf;
            assigned_id = new_id;
        }
        else
        {
            slot = UnifiedDomainSlot{};
        }
    }

    if (assigned_id == 0u)
    {
        if (rollback_backend && chosen == IommuVendor::Intel)
        {
#if !defined(DUETOS_HOST_TEST)
            (void)vtd_paging::VtdDestroyDeviceDomain(backend_dom_id, IommuDetachMode::RestoreDefault);
#else
            std::lock_guard<std::mutex> bguard(g_host_backend_lock);
            if (g_host_vtd.attached && g_host_vtd.state != nullptr)
            {
                (void)vtd_paging::VtdDestroyDeviceDomainWithOps(g_host_vtd.ops, *g_host_vtd.state, g_host_vtd.domains,
                                                                vtd_paging::kMaxIsolatedDomains, backend_dom_id,
                                                                IommuDetachMode::RestoreDefault);
            }
#endif
        }
        else if (rollback_backend && chosen == IommuVendor::Amd)
        {
#if !defined(DUETOS_HOST_TEST)
            (void)AmdViDestroyDeviceDomain(backend_dom_id, IommuDetachMode::RestoreDefault);
#else
            std::lock_guard<std::mutex> bguard(g_host_backend_lock);
            if (g_host_amd.attached && g_host_amd.dte_table != nullptr && g_host_amd.state != nullptr)
            {
                (void)AmdViDestroyDeviceDomainWithOps(g_host_amd.ops, g_host_amd.dte_table, g_host_amd.dte_entries,
                                                      *g_host_amd.state, g_host_amd.domains, kAmdViMaxIsolatedDomains,
                                                      backend_dom_id, IommuDetachMode::RestoreDefault);
            }
#endif
        }
        return ::duetos::core::Err{fail_code};
    }

    *out_domain_id = assigned_id;
    return {};
}

::duetos::core::Result<void> IommuMapDeviceRange(u16 domain_id, u64 iova, u64 phys, u64 size, u32 perm_flags)
{
    if (domain_id == 0u || size == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((iova & (kUnityPageBytes - 1ULL)) != 0ULL || (phys & (kUnityPageBytes - 1ULL)) != 0ULL ||
        (size & (kUnityPageBytes - 1ULL)) != 0ULL)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if ((perm_flags & ~kIommuPermReadWrite) != 0u || (perm_flags & kIommuPermReadWrite) == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (iova > (~0ULL - size) || phys > (~0ULL - size))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u64 pages64 = size / kUnityPageBytes;
    if (pages64 == 0ULL || pages64 > 0xFFFFFFFFULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    const u32 page_count = static_cast<u32>(pages64);
    const bool read = (perm_flags & kIommuPermRead) != 0u;
    const bool write = (perm_flags & kIommuPermWrite) != 0u;

    const IommuPolicyMode policy = IommuGetPolicyMode();
    if (policy == IommuPolicyMode::Off)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    if (domain_id == kIommuPassthroughDomainId)
    {
        if (policy != IommuPolicyMode::Passthrough)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (iova + size > kIommuMaxPhys52 || phys + size > kIommuMaxPhys52)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (iova != phys && CriticalUnityOverlaps(iova, iova + size))
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        return {};
    }

    UnifiedDomainSlot slot{};
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
        {
            if (g_unified_domains[i].active && g_unified_domains[i].domain_id == domain_id)
            {
                slot = g_unified_domains[i];
                break;
            }
        }
    }
    if (!slot.active)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    if (slot.vendor == IommuVendor::Intel)
    {
#if !defined(DUETOS_HOST_TEST)
        return vtd_paging::VtdMapDeviceDomainPages(slot.backend_domain_id, iova, phys, page_count, read, write);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        vtd_paging::VtdDeviceDomain* dom = FindHostVtdDomainById(slot.backend_domain_id);
        if (dom == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        auto r = vtd_paging::VtdMapDevicePagesWithOps(g_host_vtd.ops, *dom, iova, phys, page_count, read, write);
        if (r.has_value() || r.error() == ::duetos::core::ErrorCode::OutOfMemory)
        {
            auto flush_r =
                VtdFlushAllIommusDomain(slot.backend_domain_id, /*inv_context=*/false, /*wait_hw_ready=*/false);
            if (r.has_value() && !flush_r.has_value())
                return flush_r;
        }
        return r;
#endif
    }
    if (slot.vendor == IommuVendor::Amd)
    {
#if !defined(DUETOS_HOST_TEST)
        return AmdViMapDeviceDomainPages(slot.backend_domain_id, iova, phys, page_count, read, write);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        AmdViDeviceDomain* dom = FindHostAmdDomainById(slot.backend_domain_id);
        if (dom == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        auto r = AmdViMapDevicePagesWithOps(g_host_amd.ops, *dom, iova, phys, page_count, read, write);
        if ((r.has_value() || r.error() == ::duetos::core::ErrorCode::OutOfMemory) && g_host_amd.flush_iommu != nullptr)
        {
            (void)AmdViCompletePaging(*g_host_amd.flush_iommu, slot.bdf, slot.backend_domain_id, iova,
                                      /*invalidate_devtab=*/false, /*all_pages=*/(!r.has_value() || page_count > 1u),
                                      /*wait_hw_ready=*/false);
        }
        return r;
#endif
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
}

::duetos::core::Result<void> IommuUnmapDeviceRange(u16 domain_id, u64 iova, u64 size)
{
    if (domain_id == 0u || size == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((iova & (kUnityPageBytes - 1ULL)) != 0ULL || (size & (kUnityPageBytes - 1ULL)) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (iova > (~0ULL - size))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u64 pages64 = size / kUnityPageBytes;
    if (pages64 == 0ULL || pages64 > 0xFFFFFFFFULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    const u32 page_count = static_cast<u32>(pages64);

    const IommuPolicyMode policy = IommuGetPolicyMode();
    if (policy == IommuPolicyMode::Off)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    if (domain_id == kIommuPassthroughDomainId)
    {
        if (policy != IommuPolicyMode::Passthrough)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (CriticalUnityOverlaps(iova, iova + size))
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        return {};
    }

    UnifiedDomainSlot slot{};
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
        {
            if (g_unified_domains[i].active && g_unified_domains[i].domain_id == domain_id)
            {
                slot = g_unified_domains[i];
                break;
            }
        }
    }
    if (!slot.active)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    if (slot.vendor == IommuVendor::Intel)
    {
#if !defined(DUETOS_HOST_TEST)
        return vtd_paging::VtdUnmapDeviceDomainPages(slot.backend_domain_id, iova, page_count);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        vtd_paging::VtdDeviceDomain* dom = FindHostVtdDomainById(slot.backend_domain_id);
        if (dom == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        auto r = vtd_paging::VtdUnmapDevicePagesWithOps(g_host_vtd.ops, *dom, iova, page_count);
        if (r.has_value())
        {
            // A failed IOTLB flush means the device may still reach the old
            // pages: report it so the caller keeps the buffers alive.
            return VtdFlushAllIommusDomain(slot.backend_domain_id, /*inv_context=*/false, /*wait_hw_ready=*/false);
        }
        return r;
#endif
    }
    if (slot.vendor == IommuVendor::Amd)
    {
#if !defined(DUETOS_HOST_TEST)
        return AmdViUnmapDeviceDomainPages(slot.backend_domain_id, iova, page_count);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        AmdViDeviceDomain* dom = FindHostAmdDomainById(slot.backend_domain_id);
        if (dom == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        auto r = AmdViUnmapDevicePagesWithOps(g_host_amd.ops, *dom, iova, page_count);
        if (r.has_value() && g_host_amd.flush_iommu != nullptr)
        {
            (void)AmdViCompletePaging(*g_host_amd.flush_iommu, slot.bdf, slot.backend_domain_id, iova,
                                      /*invalidate_devtab=*/false, /*all_pages=*/(page_count > 1u),
                                      /*wait_hw_ready=*/false);
        }
        return r;
#endif
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
}

::duetos::core::Result<void> IommuDestroyDeviceDomain(u16 domain_id, IommuDetachMode detach_mode)
{
    if (domain_id == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (domain_id == kIommuPassthroughDomainId)
    {
        if (IommuGetPolicyMode() == IommuPolicyMode::Passthrough)
            return {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // FL-10 fix: atomically claim & transition the matching unified slot from
    // `active` -> `destroying` under g_domain_registry_lock BEFORE invoking
    // backend teardown so two concurrent destroyers can never double-destroy or
    // race a reused backend_domain_id, and release the slot only after backend
    // teardown finishes. Monotonic unified domain IDs also prevent handle ABA.
    UnifiedDomainSlot slot{};
    u32 claimed_index = kIommuMaxDeviceDomains;
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
        {
            if (g_unified_domains[i].active && g_unified_domains[i].domain_id == domain_id)
            {
                slot = g_unified_domains[i];
                g_unified_domains[i].active = false;
                g_unified_domains[i].destroying = true;
                claimed_index = i;
                break;
            }
        }
    }
    if (!slot.active || claimed_index >= kIommuMaxDeviceDomains)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    ::duetos::core::Result<void> destroy_r = ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    if (slot.vendor == IommuVendor::Intel)
    {
#if !defined(DUETOS_HOST_TEST)
        destroy_r = vtd_paging::VtdDestroyDeviceDomain(slot.backend_domain_id, detach_mode);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        g_host_backend_destroy_calls.fetch_add(1ULL, std::memory_order_acq_rel);
        if (!g_host_vtd.attached || g_host_vtd.state == nullptr)
        {
            destroy_r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        else
        {
            PageTableMemOps phys_only = g_host_vtd.ops;
            phys_only.free_frame = nullptr;
            u64 detached_root = 0ULL;
            u32 detached_agaw = 0u;
            destroy_r = vtd_paging::VtdDestroyDeviceDomainWithOps(
                phys_only, *g_host_vtd.state, g_host_vtd.domains, vtd_paging::kMaxIsolatedDomains,
                slot.backend_domain_id, detach_mode, &detached_root, &detached_agaw);
            if (destroy_r.has_value())
            {
                auto flush_r =
                    VtdFlushAllIommusDomain(slot.backend_domain_id, /*inv_context=*/true, /*wait_hw_ready=*/false);
                if (!flush_r.has_value())
                    destroy_r = flush_r; // quarantine: hardware may still cache the detached tree
                else if (detached_root != 0ULL)
                    vtd_paging::VtdFreeSlptTreeWithOps(g_host_vtd.ops, detached_root, detached_agaw);
            }
        }
#endif
    }
    else if (slot.vendor == IommuVendor::Amd)
    {
#if !defined(DUETOS_HOST_TEST)
        destroy_r = AmdViDestroyDeviceDomain(slot.backend_domain_id, detach_mode);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        g_host_backend_destroy_calls.fetch_add(1ULL, std::memory_order_acq_rel);
        if (!g_host_amd.attached || g_host_amd.dte_table == nullptr || g_host_amd.state == nullptr)
        {
            destroy_r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        else
        {
            PageTableMemOps phys_only = g_host_amd.ops;
            phys_only.free_frame = nullptr;
            u16 detached_devid = 0u;
            u64 detached_pml4 = 0ULL;
            destroy_r = AmdViDestroyDeviceDomainWithOps(
                phys_only, g_host_amd.dte_table, g_host_amd.dte_entries, *g_host_amd.state, g_host_amd.domains,
                kAmdViMaxIsolatedDomains, slot.backend_domain_id, detach_mode, &detached_devid, &detached_pml4);
            if (destroy_r.has_value())
            {
                if (g_host_amd.flush_iommu != nullptr)
                {
                    (void)AmdViCompletePaging(*g_host_amd.flush_iommu, detached_devid, slot.backend_domain_id, 0ULL,
                                              /*invalidate_devtab=*/true, /*all_pages=*/true, /*wait_hw_ready=*/false);
                }
                if (detached_pml4 != 0ULL)
                    AmdViFreeIoPtTreeWithOps(g_host_amd.ops, detached_pml4);
            }
        }
#endif
    }

    // M2: a backend failure other than NotFound that left the backend domain
    // in place must not orphan it -- revert the claim (destroying -> active) so
    // the handle stays usable and a later destroy can retry. When the backend
    // domain is already gone (NotFound, or a post-detach flush failure) the
    // slot is released so it can never dangle.
    const bool keep_slot = !destroy_r.has_value() && destroy_r.error() != ::duetos::core::ErrorCode::NotFound &&
                           BackendDomainExists(slot.vendor, slot.backend_domain_id);
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        if (keep_slot)
        {
            g_unified_domains[claimed_index].destroying = false;
            g_unified_domains[claimed_index].active = true;
        }
        else
        {
            g_unified_domains[claimed_index] = UnifiedDomainSlot{};
        }
    }

    return destroy_r;
}

bool IommuGetDeviceDomainInfo(u16 domain_id, IommuDomainInfo* out_info)
{
    if (out_info == nullptr || domain_id == 0u)
        return false;
    *out_info = IommuDomainInfo{};

    if (domain_id == kIommuPassthroughDomainId)
    {
        if (IommuGetPolicyMode() != IommuPolicyMode::Passthrough)
            return false;
        out_info->active = true;
        out_info->passthrough = true;
        out_info->vendor = IommuDetectedVendor();
        out_info->domain_id = kIommuPassthroughDomainId;
        out_info->backend_domain_id = kIommuPassthroughDomainId;
        out_info->unity_region_count = IommuCriticalUnityRegionCount();
        return true;
    }

    UnifiedDomainSlot slot{};
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
        for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
        {
            if (g_unified_domains[i].active && g_unified_domains[i].domain_id == domain_id)
            {
                slot = g_unified_domains[i];
                break;
            }
        }
    }
    if (!slot.active)
        return false;

    out_info->active = true;
    out_info->passthrough = false;
    out_info->vendor = slot.vendor;
    out_info->domain_id = slot.domain_id;
    out_info->backend_domain_id = slot.backend_domain_id;
    out_info->pci_segment = slot.pci_segment;
    out_info->bdf = slot.bdf;

    if (slot.vendor == IommuVendor::Intel)
    {
#if !defined(DUETOS_HOST_TEST)
        const auto* d = vtd_paging::VtdLookupDeviceDomainById(slot.backend_domain_id);
        if (d == nullptr)
        {
            *out_info = IommuDomainInfo{};
            return false;
        }
        out_info->unity_region_count = d->unity_count;
        out_info->mapped_page_count = d->mapped_page_count;
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        const auto* d = FindHostVtdDomainById(slot.backend_domain_id);
        if (d == nullptr)
        {
            *out_info = IommuDomainInfo{};
            return false;
        }
        out_info->unity_region_count = d->unity_count;
        out_info->mapped_page_count = d->mapped_page_count;
#endif
    }
    else if (slot.vendor == IommuVendor::Amd)
    {
#if !defined(DUETOS_HOST_TEST)
        const auto* d = AmdViLookupDeviceDomainById(slot.backend_domain_id);
        if (d == nullptr)
        {
            *out_info = IommuDomainInfo{};
            return false;
        }
        out_info->unity_region_count = d->unity_count;
        out_info->mapped_page_count = d->mapped_page_count;
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        const auto* d = FindHostAmdDomainById(slot.backend_domain_id);
        if (d == nullptr)
        {
            *out_info = IommuDomainInfo{};
            return false;
        }
        out_info->unity_region_count = d->unity_count;
        out_info->mapped_page_count = d->mapped_page_count;
#endif
    }
    return true;
}

IommuIntrRemapProbeSummary IommuProbeIntrRemap()
{
    IommuIntrRemapProbeSummary s{};
    s.vendor = IommuDetectedVendor();
    s.probed = true;

    if (s.vendor == IommuVendor::Intel || s.vendor == IommuVendor::Both)
    {
        const u32 n = VtdIommuCount();
        const u8 dmar_flags = DmarPresent() ? DmarHeaderFlags() : kVtdDmarFlagIntrRemap;
        bool all_x2apic = (n > 0u);
        for (u32 i = 0u; i < n; ++i)
        {
            const VtdIommuInfo* info = VtdGetIommu(i);
            if (info == nullptr)
                continue;
            ++s.unit_count;
            if (VtdInterruptRemapReady(*info, dmar_flags, /*require_x2apic=*/false))
                ++s.ir_ready_units;
            if (!VtdInterruptRemapReady(*info, dmar_flags, /*require_x2apic=*/true))
                all_x2apic = false;
        }
        if (n > 0u && s.ir_ready_units > 0u)
        {
            s.supported = true;
            s.x2apic_supported = all_x2apic;
        }
    }

    if (s.vendor == IommuVendor::Amd || s.vendor == IommuVendor::Both)
    {
        const u32 n = AmdViIommuCount();
        u32 amd_ready = 0u;
        bool all_ga = (n > 0u);
        bool all_x2apic = (n > 0u);
        for (u32 i = 0u; i < n; ++i)
        {
            const AmdViIommuInfo* info = AmdViGetIommu(i);
            if (info == nullptr)
                continue;
            ++s.unit_count;
            if (AmdViInterruptRemapReady(*info, /*require_x2apic=*/false, /*require_16b_ga=*/false))
                ++amd_ready;
            if (!AmdViInterruptRemapReady(*info, /*require_x2apic=*/false, /*require_16b_ga=*/true))
                all_ga = false;
            if (!AmdViInterruptRemapReady(*info, /*require_x2apic=*/true, /*require_16b_ga=*/true))
                all_x2apic = false;
        }
        s.ir_ready_units += amd_ready;
        s.special_device_count = IvrsSpecialDeviceCount();
        if (amd_ready > 0u)
        {
            s.supported = true;
            s.ga_16b_supported = all_ga;
            s.x2apic_supported = s.x2apic_supported || all_x2apic;
        }
    }

    return s;
}

void IommuAttachVtdIntrRemapTable(VtdIntrRemapTable* table)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    g_vtd_ir_table = table;
}

bool IommuAttachAmdViIntrRemapTable(AmdViIntrRemapTable* table)
{
    if (table == nullptr || !table->Initialized())
        return false;
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    u32 free_slot = kMaxAttachedAmdIrTables;
    for (u32 i = 0u; i < kMaxAttachedAmdIrTables; ++i)
    {
        if (g_amd_ir_tables[i] != nullptr)
        {
            if (g_amd_ir_tables[i]->DeviceId() == table->DeviceId())
            {
                g_amd_ir_tables[i] = table;
                return true;
            }
        }
        else if (free_slot == kMaxAttachedAmdIrTables)
        {
            free_slot = i;
        }
    }
    if (free_slot >= kMaxAttachedAmdIrTables)
        return false;
    g_amd_ir_tables[free_slot] = table;
    return true;
}

bool IommuDetachAmdViIntrRemapTable(u16 device_id)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_ir_lock);
#else
    sync::SpinLockGuard guard(g_ir_lock);
#endif
    for (u32 i = 0u; i < kMaxAttachedAmdIrTables; ++i)
    {
        if (g_amd_ir_tables[i] != nullptr && g_amd_ir_tables[i]->DeviceId() == device_id)
        {
            g_amd_ir_tables[i] = nullptr;
            return true;
        }
    }
    return false;
}

::duetos::core::Result<IommuIntrRemapHandle> IommuAllocIntrRemapEntry(const IommuIntrRemapRequest& req)
{
    if (IommuGetPolicyMode() == IommuPolicyMode::Off)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    if ((req.delivery_mode == IommuIntrDeliveryMode::Fixed ||
         req.delivery_mode == IommuIntrDeliveryMode::LowestPriority) &&
        req.vector < 0x10u)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const IommuVendor detected = IommuDetectedVendor();

    IommuIntrRemapHandle out{};
    bool allocated_amd = false;
    bool allocated_vtd = false;
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> guard(g_ir_lock);
#else
        sync::SpinLockGuard guard(g_ir_lock);
#endif

        AmdViIntrRemapTable* amd_tbl = nullptr;
        for (u32 i = 0u; i < kMaxAttachedAmdIrTables; ++i)
        {
            if (g_amd_ir_tables[i] != nullptr && g_amd_ir_tables[i]->Initialized() &&
                g_amd_ir_tables[i]->DeviceId() == req.source_id)
            {
                amd_tbl = g_amd_ir_tables[i];
                break;
            }
        }

        const bool use_vtd = (g_vtd_ir_table != nullptr && g_vtd_ir_table->Initialized()) &&
                             (detected == IommuVendor::Intel || (detected == IommuVendor::Both && amd_tbl == nullptr) ||
                              (detected == IommuVendor::None && amd_tbl == nullptr));
        if (use_vtd)
        {
            VtdIrteConfig cfg{};
            cfg.present = true;
            cfg.fpd = false;
            cfg.logical_dest = req.logical_dest;
            cfg.redir_hint = req.redir_hint;
            cfg.level_trigger = req.level_trigger;
            cfg.delivery_mode = ToVtdDeliveryMode(req.delivery_mode);
            cfg.vector = req.vector;
            cfg.dest_apic_id = req.dest_apic_id;
            cfg.x2apic = g_vtd_ir_table->IsX2Apic();
            cfg.source_id = req.source_id;
            cfg.sq = req.source_qualifier;
            cfg.svt = VtdIrteSvt::ExactSid;

            auto slot_r = g_vtd_ir_table->AllocAndProgram(cfg);
            if (!slot_r.has_value())
                return ::duetos::core::Err{slot_r.error()};

            const u16 handle = slot_r.value();
            out.vendor = IommuVendor::Intel;
            out.handle = handle;
            out.source_id = req.source_id;
            out.msi_addr_lo = VtdEncodeRemappableMsiAddress(handle, /*shv=*/false);
            out.msi_addr_hi = 0u;
            out.msi_data = VtdEncodeRemappableMsiData(0u);
            if (req.is_ioapic)
            {
                out.ioapic_rte =
                    VtdEncodeRemappableIoapicRte(handle, req.vector, req.level_trigger, req.active_low, req.masked);
            }
            out.x2apic = g_vtd_ir_table->IsX2Apic();
            allocated_vtd = true;
        }

        if (!allocated_vtd && amd_tbl != nullptr)
        {
            AmdViIrteConfig cfg{};
            cfg.remap_en = true;
            cfg.sup_iopf = false;
            cfg.int_type = ToAmdIntType(req.delivery_mode);
            cfg.rq_eoi = req.level_trigger;
            cfg.logical_dest = req.logical_dest;
            cfg.guest_mode = false;
            cfg.dest_apic_id = req.dest_apic_id;
            cfg.vector = req.vector;

            auto slot_r = amd_tbl->AllocAndProgram(cfg);
            if (!slot_r.has_value())
                return ::duetos::core::Err{slot_r.error()};

            const u16 handle = slot_r.value();
            out.vendor = IommuVendor::Amd;
            out.handle = handle;
            out.source_id = req.source_id;
            out.msi_addr_lo = AmdViEncodeMsiAddress();
            out.msi_addr_hi = 0u;
            out.msi_data = AmdViEncodeMsiDataForIrte(handle);
            if (req.is_ioapic)
                out.ioapic_rte = AmdViEncodeIoapicRteForIrte(handle, req.level_trigger, req.active_low, req.masked);
            out.x2apic = (amd_tbl->Mode() == AmdViIrteMode::Ga16B);
            allocated_amd = true;
        }
    }

    if (allocated_vtd)
    {
        // The IEC may hold a stale copy of this index: invalidate it (queued,
        // with a wait descriptor) before handing the entry out. On failure the
        // entry is released again rather than returned half-visible.
        const bool wait_hw = IrWaitHwReady();
        auto iec_r = VtdInvalidateIecAll(out.handle, 0u, wait_hw);
        if (!iec_r.has_value())
        {
            {
#if defined(DUETOS_HOST_TEST)
                std::lock_guard<std::mutex> guard(g_ir_lock);
#else
                sync::SpinLockGuard guard(g_ir_lock);
#endif
                if (g_vtd_ir_table != nullptr && g_vtd_ir_table->Initialized())
                    (void)g_vtd_ir_table->FreeSlot(out.handle);
            }
            (void)VtdInvalidateIecAll(out.handle, 0u, wait_hw);
            return ::duetos::core::Err{iec_r.error()};
        }
        return out;
    }

    if (allocated_amd)
    {
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        if (g_host_amd.flush_iommu != nullptr)
            (void)AmdViInvalidateInterruptTable(*g_host_amd.flush_iommu, req.source_id, /*wait_hw_ready=*/false);
#else
        AmdViFlushAllInterruptTables(req.source_id, /*wait_hw_ready=*/true);
#endif
        return out;
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

::duetos::core::Result<void> IommuFreeIntrRemapEntry(const IommuIntrRemapHandle& entry)
{
    if (entry.vendor == IommuVendor::Intel)
    {
        ::duetos::core::Result<void> free_r{};
        {
#if defined(DUETOS_HOST_TEST)
            std::lock_guard<std::mutex> guard(g_ir_lock);
#else
            sync::SpinLockGuard guard(g_ir_lock);
#endif
            if (g_vtd_ir_table == nullptr || !g_vtd_ir_table->Initialized())
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
            free_r = g_vtd_ir_table->FreeSlot(entry.handle);
        }
        if (!free_r.has_value())
            return free_r;
        // Drop any cached copy of the now-cleared IRTE (queued IEC + wait).
        return VtdInvalidateIecAll(entry.handle, 0u, IrWaitHwReady());
    }

    if (entry.vendor == IommuVendor::Amd)
    {
        ::duetos::core::Result<void> free_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        {
#if defined(DUETOS_HOST_TEST)
            std::lock_guard<std::mutex> guard(g_ir_lock);
#else
            sync::SpinLockGuard guard(g_ir_lock);
#endif
            for (u32 i = 0u; i < kMaxAttachedAmdIrTables; ++i)
            {
                if (g_amd_ir_tables[i] != nullptr && g_amd_ir_tables[i]->Initialized() &&
                    g_amd_ir_tables[i]->DeviceId() == entry.source_id)
                {
                    free_r = g_amd_ir_tables[i]->FreeSlot(entry.handle);
                    break;
                }
            }
        }
#if defined(DUETOS_HOST_TEST)
        if (free_r.has_value())
        {
            std::lock_guard<std::mutex> bguard(g_host_backend_lock);
            if (g_host_amd.flush_iommu != nullptr)
                (void)AmdViInvalidateInterruptTable(*g_host_amd.flush_iommu, entry.source_id, /*wait_hw_ready=*/false);
        }
#else
        if (free_r.has_value())
            AmdViFlushAllInterruptTables(entry.source_id, /*wait_hw_ready=*/true);
#endif
        return free_r;
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
}

} // namespace duetos::drivers::iommu
