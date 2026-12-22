#include "drivers/iommu/iommu.h"

#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/pci/pci_dma_alias.h"
#include "mm/dma.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#else
#include <atomic>
#include <cstdlib>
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
// Set once by IommuEnableAtBoot when policy is Strict but the default domain
// is not unity-only (it still identity-maps RAM): per-device domains would
// then isolate nothing for any device left on the default domain, so the
// boot is reported and run as non-strict. Written before drivers probe, read
// with acquire by IommuStrictIsolationActive.
constinit bool g_strict_default_domain_unsafe = false;

#if defined(DUETOS_HOST_TEST)
std::mutex g_unity_lock;
std::mutex g_domain_registry_lock;
std::mutex g_host_backend_lock;
std::mutex g_ir_lock;
std::mutex g_alias_lock; // DMA requester-id claims (see the DP-20 alias block)
// Host stand-in for the vendor ProgramAndEnable outcome, so a test can
// drive IommuEnableAtBoot through a failing or succeeding enable.
bool g_host_enable_ok = false;
bool g_host_enable_set = false;
std::atomic<u64> g_host_backend_destroy_calls{0ULL};
// Unified domain id whose IommuDestroyDeviceDomain fails with IoError before
// the backend is touched (0 = none). Guarded by g_host_backend_lock.
u16 g_host_fail_destroy_domain_id = 0u;
// Unified domain ids whose IommuDestroyDeviceDomain detaches the backend
// domain and then fails the post-detach flush with Timeout (0 = empty slot):
// the backend id is quarantined and the unified slot is released, as on
// hardware whose invalidation hangs. Guarded by g_host_backend_lock.
constexpr u32 kHostFailDestroyFlushIds = 4u;
u16 g_host_fail_destroy_flush_ids[kHostFailDestroyFlushIds] = {};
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
    AmdViDidAllocator did_alloc{};
};

IommuVendor g_host_vendor_override = IommuVendor::None;
HostVtdBackend g_host_vtd{};
HostAmdBackend g_host_amd{};
void ResetFaultStateForHostTest();    // defined with the fault ring below
void ResetDmaAliasStateForHostTest(); // defined with the DP-20 alias block below
#else
constinit sync::SpinLock g_unity_lock{};
constinit sync::SpinLock g_domain_registry_lock{};
constinit sync::SpinLock g_ir_lock{};
// DMA requester-id claims (see the DP-20 alias block). Taken before
// g_domain_registry_lock, never after; never held across an Iommu* call.
constinit sync::SpinLock g_alias_lock{};
#endif

inline u16 EncodeBdf(u8 bus, u8 dev, u8 func)
{
    return static_cast<u16>((static_cast<u16>(bus) << 8u) | (static_cast<u16>(dev & 0x1Fu) << 3u) |
                            static_cast<u16>(func & 0x7u));
}

// True when any active or detach-pending DMA alias claim still names
// `candidate` (as a live handle, live alias domain, or pending retry_handle).
// Caller holds g_alias_lock. Defined in the DP-20 alias block below.
bool AliasClaimReservesDomainIdLocked(u16 candidate);

// Allocate the next monotonic non-passthrough unified domain handle under
// g_alias_lock -> g_domain_registry_lock so immediate slot reuse cannot cause
// handle-ID ABA against a racing stale destroyer or collide with a pending
// DmaIdClaim::retry_handle (FL-l18-alias-retry-handle-ambiguous).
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
        bool in_use = AliasClaimReservesDomainIdLocked(candidate);
        for (u32 i = 0u; i < kIommuMaxDeviceDomains && !in_use; ++i)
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

::duetos::core::Result<void> IommuApplyStrictDefaultDomainVerdict(bool unity_only, bool require)
{
    if (unity_only)
        return {};
    // Unclaimed devices would keep the full identity map while the boot read
    // as Strict: refuse strict isolation instead (IommuDmaOps then returns
    // nullptr and mm/dma stays bookkeeping, as in passthrough).
    __atomic_store_n(&g_strict_default_domain_unsafe, true, __ATOMIC_RELEASE);
#if !defined(DUETOS_HOST_TEST)
    arch::SerialWrite("[iommu] strict: default domain NOT unity-only (paging state mismatch) -- "
                      "strict isolation REFUSED, devices stay on the default domain (non-strict)\n");
    KLOG_WARN("iommu", "strict policy refused: default domain is not unity-only");
#endif
    if (require)
    {
        // DUETOS_IOMMU_REQUIRE promises a boot that never runs without the
        // protection it asked for: a refused Strict is a failed enable.
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    return {};
}

bool IommuTableMaybeHidden()
{
#if !defined(DUETOS_HOST_TEST)
    return IommuDetectedVendor() == IommuVendor::None && (DmarTableUnreadable() || IvrsTableUnreadable());
#else
    return false;
#endif
}

::duetos::core::Result<void> IommuApplyFirmwareTableVerdict(bool require, bool dmar_rejected, bool ivrs_rejected,
                                                            bool maybe_hidden)
{
    if (require && (dmar_rejected || ivrs_rejected || maybe_hidden))
    {
        // A table that exists but was refused (malformed, truncated, overflowed)
        // or cannot even be read leaves no usable remapping unit;
        // DUETOS_IOMMU_REQUIRE promises a boot that never runs without the
        // protection it asked for.
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    return {};
}

::duetos::core::Result<void> IommuApplyUnitCoverageVerdict(IommuPolicyMode policy, bool require, u32 skipped_units)
{
    if (skipped_units == 0u)
        return {};
    if (policy == IommuPolicyMode::Strict || require)
    {
        // A firmware-listed IOMMU unit was skipped (null/zero base, MMIO map
        // failure, or unit table overflow): devices behind that unit would be
        // untranslated. Refuse Strict / DUETOS_IOMMU_REQUIRE enable fail-closed
        // (db:s13:02).
        __atomic_store_n(&g_strict_default_domain_unsafe, true, __ATOMIC_RELEASE);
#if !defined(DUETOS_HOST_TEST)
        arch::SerialWrite("[iommu] strict enable REFUSED: skipped_units=");
        SerialWriteDec(skipped_units);
        arch::SerialWrite(" firmware IOMMU unit(s) could not be initialized\n");
        KLOG_WARN_V("iommu", "strict enable refused: skipped firmware IOMMU units", skipped_units);
#endif
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
#if !defined(DUETOS_HOST_TEST)
    arch::SerialWrite("[iommu] WARN: skipped_units=");
    SerialWriteDec(skipped_units);
    arch::SerialWrite(" firmware IOMMU unit(s) could not be initialized (non-strict)\n");
#endif
    return {};
}

namespace
{

u32 SkippedUnitsForVendor(IommuVendor v)
{
    u32 skipped = 0u;
    if (v == IommuVendor::Intel || v == IommuVendor::Both)
        skipped += VtdSkippedUnitCount();
    if (v == IommuVendor::Amd || v == IommuVendor::Both)
        skipped += AmdViSkippedUnitCount();
    return skipped;
}

void LogLegacyIdentityDevicesSummary(u32 count)
{
#if !defined(DUETOS_HOST_TEST)
    arch::SerialLineGuard line;
    arch::SerialWrite("[iommu] legacy-identity devices=");
    SerialWriteDec(count);
    arch::SerialWrite("\n");
#else
    (void)count;
#endif
}

} // namespace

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

    auto cov_r = IommuApplyUnitCoverageVerdict(policy, IommuRequireEffective(), SkippedUnitsForVendor(v));
    if (!cov_r.has_value())
        return cov_r;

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
    IommuInstallFaultSinks();

    if (policy == IommuPolicyMode::Strict)
    {
        bool unity_only = true;
        if (v == IommuVendor::Intel || v == IommuVendor::Both)
        {
            auto st = vtd_paging::VtdPagingGet();
            unity_only = unity_only && st.has_value() && st.value().default_unity_only;
        }
        if (v == IommuVendor::Amd || v == IommuVendor::Both)
        {
            auto st = AmdViPagingGet();
            unity_only = unity_only && st.has_value() && st.value().default_unity_only;
        }
        auto verdict = IommuApplyStrictDefaultDomainVerdict(unity_only, IommuRequireEffective());
        if (!verdict.has_value())
            return verdict;
        if (unity_only)
        {
            arch::SerialWrite("[iommu] strict: default domain unity-only\n");
            // Boot-time PCI-class scan grants 0 legacy-identity domains
            // (db:s13:01); unconverted drivers opt in explicitly after binding
            // via IommuRequestLegacyIdentity.
            const u32 legacy_devices = IommuAssignLegacyIdentityDevices();
            LogLegacyIdentityDevicesSummary(legacy_devices);
        }
    }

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
    const IommuVendor v = IommuDetectedVendor();
    if (v == IommuVendor::None)
        return {};
    auto cov_r = IommuApplyUnitCoverageVerdict(policy, IommuRequireEffective(), SkippedUnitsForVendor(v));
    if (!cov_r.has_value())
        return cov_r;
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
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[iommu] intremap active vendor=");
        arch::SerialWrite(vendor_str);
        arch::SerialWrite("\n");
    }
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
    VtdIoapicHookResetForHostTest();
    {
        std::lock_guard<std::mutex> guard(g_unity_lock);
        g_policy_mode = IommuPolicyMode::Strict;
        __atomic_store_n(&g_strict_default_domain_unsafe, false, __ATOMIC_RELEASE);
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
        g_host_fail_destroy_domain_id = 0u;
        for (u32 i = 0u; i < kHostFailDestroyFlushIds; ++i)
            g_host_fail_destroy_flush_ids[i] = 0u;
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
    ResetFaultStateForHostTest();
    ResetDmaAliasStateForHostTest();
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

void IommuFailDomainDestroyForHostTest(u16 domain_id)
{
    std::lock_guard<std::mutex> guard(g_host_backend_lock);
    g_host_fail_destroy_domain_id = domain_id;
}

void IommuFailDomainDestroyFlushForHostTest(u16 domain_id)
{
    std::lock_guard<std::mutex> guard(g_host_backend_lock);
    for (u32 i = 0u; i < kHostFailDestroyFlushIds; ++i)
    {
        if (domain_id == 0u)
            g_host_fail_destroy_flush_ids[i] = 0u;
        else if (g_host_fail_destroy_flush_ids[i] == 0u || g_host_fail_destroy_flush_ids[i] == domain_id)
        {
            g_host_fail_destroy_flush_ids[i] = domain_id;
            return;
        }
    }
    if (domain_id != 0u)
        std::abort(); // more injected ids than the seam holds: a test bug
}

void IommuSetNextUnifiedDomainIdForHostTest(u16 next)
{
    std::lock_guard<std::mutex> guard(g_domain_registry_lock);
    g_next_unified_domain_id = next;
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
                                                       all_unity, all_unity_count, &g_host_amd.did_alloc);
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
        // Lock order: g_alias_lock -> g_domain_registry_lock (needed so
        // AllocUnifiedDomainIdLocked skips pending DmaIdClaim::retry_handle
        // values atomically without inverting lock order).
#if defined(DUETOS_HOST_TEST)
        std::lock_guard<std::mutex> alias_guard(g_alias_lock);
        std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
        sync::SpinLockGuard alias_guard(g_alias_lock);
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
            // Mirrors AmdViMapDeviceDomainPages: a failed flush after a
            // successful page-table write is reported.
            auto flush_r = AmdViCompletePaging(*g_host_amd.flush_iommu, slot.bdf, slot.backend_domain_id, iova,
                                               /*invalidate_devtab=*/false,
                                               /*all_pages=*/(!r.has_value() || page_count > 1u),
                                               /*wait_hw_ready=*/false);
            if (r.has_value() && !flush_r.has_value())
                return flush_r;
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
            // Mirrors AmdViUnmapDeviceDomainPages: until the invalidation
            // completes the device may still reach the old pages, so a failed
            // flush is the caller's error (it must not free them).
            return AmdViCompletePaging(*g_host_amd.flush_iommu, slot.bdf, slot.backend_domain_id, iova,
                                       /*invalidate_devtab=*/false, /*all_pages=*/(page_count > 1u),
                                       /*wait_hw_ready=*/false);
        }
        return r;
#endif
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
}

// IommuDestroyDeviceDomain, also reporting whether the unified slot of
// `domain_id` was released by this call. A released slot's id is free for
// AllocUnifiedDomainIdLocked again, whatever the result says: a post-detach
// flush failure returns an error AND releases the slot. A caller that keeps
// the id (the DMA-id claims) must decide "gone" from *slot_released, never
// from the error code. *slot_released is false on every early return
// (including NotFound: this call released nothing).
static ::duetos::core::Result<void> DestroyDeviceDomainReportSlot(u16 domain_id, IommuDetachMode detach_mode,
                                                                  bool* slot_released)
{
    *slot_released = false;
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
#if defined(DUETOS_HOST_TEST)
    bool host_fail_destroy = false;
    bool host_fail_flush = false;
    {
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        host_fail_destroy = g_host_fail_destroy_domain_id == domain_id;
        for (u32 i = 0u; i < kHostFailDestroyFlushIds; ++i)
            host_fail_flush = host_fail_flush || g_host_fail_destroy_flush_ids[i] == domain_id;
    }
#else
    constexpr bool host_fail_destroy = false; // host-test seam only
#endif
    if (host_fail_destroy)
    {
        // Injected backend failure that leaves the backend domain in place
        // (the keep_slot path below puts the slot back to active).
        destroy_r = ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    }
    else if (slot.vendor == IommuVendor::Intel)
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
                ::duetos::core::Result<void> flush_r =
                    VtdFlushAllIommusDomain(slot.backend_domain_id, /*inv_context=*/true, /*wait_hw_ready=*/false);
                if (host_fail_flush)
                    flush_r = ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
                if (!flush_r.has_value())
                {
                    // Quarantine: hardware may still cache the detached tree and
                    // translations tagged with this DID, so neither is reused.
                    destroy_r = flush_r;
                    (void)vtd_paging::VtdQuarantineDomainId(*g_host_vtd.state, slot.backend_domain_id);
                }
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
                bool flushed = true;
                ::duetos::core::Result<void> flush_r{};
                if (g_host_amd.flush_iommu != nullptr)
                {
                    flush_r = AmdViCompletePaging(*g_host_amd.flush_iommu, detached_devid, slot.backend_domain_id, 0ULL,
                                                  /*invalidate_devtab=*/true, /*all_pages=*/true,
                                                  /*wait_hw_ready=*/false);
                }
                if (host_fail_flush)
                    flush_r = ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
                if (!flush_r.has_value())
                {
                    flushed = false;
                    destroy_r = flush_r;
                    (void)AmdViQuarantineDomainId(g_host_amd.did_alloc, slot.backend_domain_id);
                }
                if (flushed && detached_pml4 != 0ULL)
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
            *slot_released = true;
        }
    }

    return destroy_r;
}

::duetos::core::Result<void> IommuDestroyDeviceDomain(u16 domain_id, IommuDetachMode detach_mode)
{
    bool slot_released = false;
    return DestroyDeviceDomainReportSlot(domain_id, detach_mode, &slot_released);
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
        ::duetos::core::Result<void> flush_r{};
#if defined(DUETOS_HOST_TEST)
        {
            std::lock_guard<std::mutex> bguard(g_host_backend_lock);
            if (g_host_amd.flush_iommu != nullptr)
                flush_r = AmdViInvalidateInterruptTable(*g_host_amd.flush_iommu, req.source_id,
                                                        /*wait_hw_ready=*/false);
        }
#else
        flush_r = AmdViFlushAllInterruptTablesChecked(req.source_id, /*wait_hw_ready=*/true);
#endif
        if (!flush_r.has_value())
        {
            {
#if defined(DUETOS_HOST_TEST)
                std::lock_guard<std::mutex> guard(g_ir_lock);
#else
                sync::SpinLockGuard guard(g_ir_lock);
#endif
                for (u32 i = 0u; i < kMaxAttachedAmdIrTables; ++i)
                {
                    if (g_amd_ir_tables[i] != nullptr && g_amd_ir_tables[i]->Initialized() &&
                        g_amd_ir_tables[i]->DeviceId() == req.source_id)
                    {
                        (void)g_amd_ir_tables[i]->FreeSlot(out.handle);
                        break;
                    }
                }
            }
#if defined(DUETOS_HOST_TEST)
            {
                std::lock_guard<std::mutex> bguard(g_host_backend_lock);
                if (g_host_amd.flush_iommu != nullptr)
                    (void)AmdViInvalidateInterruptTable(*g_host_amd.flush_iommu, req.source_id,
                                                        /*wait_hw_ready=*/false);
            }
#else
            (void)AmdViFlushAllInterruptTablesChecked(req.source_id, /*wait_hw_ready=*/true);
#endif
            return ::duetos::core::Err{flush_r.error()};
        }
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
        if (!free_r.has_value())
            return free_r;
#if defined(DUETOS_HOST_TEST)
        {
            std::lock_guard<std::mutex> bguard(g_host_backend_lock);
            if (g_host_amd.flush_iommu != nullptr)
                return AmdViInvalidateInterruptTable(*g_host_amd.flush_iommu, entry.source_id,
                                                     /*wait_hw_ready=*/false);
        }
        return {};
#else
        return AmdViFlushAllInterruptTablesChecked(entry.source_id, /*wait_hw_ready=*/true);
#endif
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
}

// ---------------------------------------------------------------------------
// VT-d IOAPIC redirection-entry remapping (queue i, DP-20). One IRTE per
// routed (IOAPIC, pin); the source-id comes from the IOAPIC's DRHD scope.
// ---------------------------------------------------------------------------

namespace
{

struct VtdIoapicPin
{
    bool used;
    u8 ioapic_id;
    u32 pin;
    IommuIntrRemapHandle entry;
};

// Guarded by g_vtd_ioapic_lock (taken before g_ir_lock, never after).
constinit VtdIoapicPin g_vtd_ioapic_pins[kVtdMaxRemappedIoapicPins]{};
#if defined(DUETOS_HOST_TEST)
std::mutex g_vtd_ioapic_lock;
using VtdIoapicLockGuard = std::lock_guard<std::mutex>;
#else
constinit sync::SpinLock g_vtd_ioapic_lock{};
using VtdIoapicLockGuard = sync::SpinLockGuard;
#endif

IommuIntrDeliveryMode CompatRteDeliveryMode(u64 rte)
{
    switch ((rte >> 8) & 0x7ULL)
    {
    case 1ULL:
        return IommuIntrDeliveryMode::LowestPriority;
    case 2ULL:
        return IommuIntrDeliveryMode::Smi;
    case 4ULL:
        return IommuIntrDeliveryMode::Nmi;
    case 5ULL:
        return IommuIntrDeliveryMode::Init;
    case 7ULL:
        return IommuIntrDeliveryMode::ExtInt;
    default:
        return IommuIntrDeliveryMode::Fixed;
    }
}

} // namespace

bool VtdIoapicRteRemapHook(u8 ioapic_id, u32 pin, u64 compat_rte, u64* out_rte)
{
    if (out_rte == nullptr)
        return false;
    u16 sid = 0u;
    if (!DmarIoapicSourceId(ioapic_id, &sid))
        return false; // no DRHD scope: no trustworthy source-id to verify

    IommuIntrRemapRequest req{};
    req.pci_segment = 0u;
    req.source_id = sid;
    req.vector = static_cast<u8>(compat_rte & 0xFFULL);
    req.dest_apic_id = static_cast<u32>((compat_rte >> 56) & 0xFFULL);
    req.delivery_mode = CompatRteDeliveryMode(compat_rte);
    req.logical_dest = ((compat_rte >> 11) & 1ULL) != 0ULL;
    req.active_low = ((compat_rte >> 13) & 1ULL) != 0ULL;
    req.level_trigger = ((compat_rte >> 15) & 1ULL) != 0ULL;
    req.masked = ((compat_rte >> 16) & 1ULL) != 0ULL;
    req.is_ioapic = true;
    req.source_qualifier = 0u; // verify all 16 bits of the source-id

    VtdIoapicLockGuard guard(g_vtd_ioapic_lock);
    VtdIoapicPin* slot = nullptr;
    VtdIoapicPin* free_slot = nullptr;
    for (u32 i = 0u; i < kVtdMaxRemappedIoapicPins; ++i)
    {
        VtdIoapicPin& p = g_vtd_ioapic_pins[i];
        if (p.used && p.ioapic_id == ioapic_id && p.pin == pin)
        {
            slot = &p;
            break;
        }
        if (!p.used && free_slot == nullptr)
            free_slot = &p;
    }
    if (slot == nullptr && free_slot == nullptr)
        return false;

    // IommuAllocIntrRemapEntry programs the IRTE and waits for its IEC
    // invalidation before returning, so the entry is live before the caller
    // writes the remappable RTE and restores the mask bit.
    auto alloc_r = IommuAllocIntrRemapEntry(req);
    if (!alloc_r.has_value() || alloc_r.value().vendor != IommuVendor::Intel)
    {
        if (alloc_r.has_value())
            (void)IommuFreeIntrRemapEntry(alloc_r.value());
        return false;
    }
    if (slot != nullptr)
    {
        // The pin is masked and about to point at the new IRTE; the old one
        // is no longer referenced.
        (void)IommuFreeIntrRemapEntry(slot->entry);
    }
    else
    {
        slot = free_slot;
        slot->used = true;
        slot->ioapic_id = ioapic_id;
        slot->pin = pin;
    }
    slot->entry = alloc_r.value();
    *out_rte = alloc_r.value().ioapic_rte;
    return true;
}

bool VtdIoapicPinHandle(u8 ioapic_id, u32 pin, u16* handle_out)
{
    VtdIoapicLockGuard guard(g_vtd_ioapic_lock);
    for (u32 i = 0u; i < kVtdMaxRemappedIoapicPins; ++i)
    {
        const VtdIoapicPin& p = g_vtd_ioapic_pins[i];
        if (p.used && p.ioapic_id == ioapic_id && p.pin == pin)
        {
            if (handle_out != nullptr)
                *handle_out = p.entry.handle;
            return true;
        }
    }
    return false;
}

#if defined(DUETOS_HOST_TEST)
void VtdIoapicHookResetForHostTest()
{
    VtdIoapicLockGuard guard(g_vtd_ioapic_lock);
    for (u32 i = 0u; i < kVtdMaxRemappedIoapicPins; ++i)
        g_vtd_ioapic_pins[i] = VtdIoapicPin{};
}
#endif

// ---------------------------------------------------------------------------
// DP-20: mm/dma seam, legacy identity for unconverted classes, fault reporting.
// ---------------------------------------------------------------------------

namespace
{

#if !defined(DUETOS_HOST_TEST)
void SerialWriteBdf(u16 bdf)
{
    constexpr char kHex[] = "0123456789abcdef";
    const u8 bus = static_cast<u8>(bdf >> 8u);
    const u8 dev = static_cast<u8>((bdf >> 3u) & 0x1Fu);
    const u8 func = static_cast<u8>(bdf & 0x7u);
    char buf[8] = {kHex[bus >> 4u],
                   kHex[bus & 0xFu],
                   ':',
                   kHex[dev >> 4u],
                   kHex[dev & 0xFu],
                   '.',
                   static_cast<char>('0' + func),
                   '\0'};
    arch::SerialWrite(buf);
}

void SerialWriteHex8(u8 v)
{
    constexpr char kHex[] = "0123456789abcdef";
    char buf[3] = {kHex[v >> 4u], kHex[v & 0xFu], '\0'};
    arch::SerialWrite(buf);
}
#endif

// ---- Requester-id aliasing --------------------------------------------------
//
// A conventional PCI function behind a PCIe-to-PCI bridge reaches the IOMMU
// with the bridge's alias id (secondary bus, 00.0); behind a conventional
// PCI-to-PCI chain, with the topmost bridge's own id (pci_dma_alias.h). Every
// DmaOpsAttach claims the requester ids its function can use: its own id and,
// when aliased, the alias id. The alias id gets a second domain and every
// map / unmap on the handle (the own domain id, the only thing mm/dma holds)
// is mirrored there, so both ids translate exactly the driver's buffers.
//
// Two functions on one requester id cannot be isolated from each other, and
// IommuCreateDeviceDomain would hand the second the first's domain (it is
// idempotent per id). So a claim is refused, fail closed, when either of its
// ids is already claimed by another function (as own id or alias), was given
// identity by the legacy walk, or already has a domain created outside these
// ops.
// GAP: two functions behind one PCIe-to-PCI bridge share its alias id; the
// second to attach is refused (no iommu groups) -- revisit when a supported
// board needs both bound.
// GAP: a function on the same conventional bus that never attaches (no
// driver, or a hostile card) also emits the alias id, so under iommu=strict
// it can reach every buffer the bound driver maps (they are mirrored into the
// alias domain). Before aliasing such a function was blocked outright. Same
// exposure as a Linux iommu group; there is no switch to refuse alias
// attaches yet -- revisit with a cmdline policy (refuse, or bind only when
// the function is the bus's sole occupant).
//
// Lock order: g_alias_lock -> g_domain_registry_lock. g_alias_lock is never
// held across an Iommu* call (those may wait for an IOTLB / context flush).
struct DmaIdClaim
{
    bool used;
    u16 segment;
    u16 device_bdf;
    u16 alias_bdf;       // == device_bdf when the function has no alias
    u16 handle;          // own domain id; 0 while the attach holds the ids, and
                         // again once a failed detach destroyed the own domain
    u16 alias_domain;    // 0 = no alias domain (or it is already destroyed)
    bool detach_busy;    // a DmaOpsDetach is tearing the domains down
    bool detach_pending; // a detach failed: ids stay reserved until a retry succeeds
    u16 retry_handle;    // detach_pending with the own domain gone: the handle the
                         // caller still holds, matched only by a DmaOpsDetach retry
};

constinit DmaIdClaim g_dma_id_claims[kIommuMaxDeviceDomains]{};

// Ids explicitly granted legacy identity by trusted drivers
// (IommuRequestLegacyIdentity) and their bridge aliases. They have no unified
// domain behind them, so the registry cannot refuse a later converted attach at
// the same id: this table does. Written and read under g_alias_lock.
constexpr u32 kMaxLegacyIdentityIds = 32u;
constinit u16 g_legacy_identity_ids[kMaxLegacyIdentityIds]{};
constinit u32 g_legacy_identity_count = 0u;

struct LegacyIdentityGrant
{
    bool used;
    u16 bdf;
    const char* driver_tag;
};
constinit LegacyIdentityGrant g_legacy_grants[kMaxLegacyIdentityIds]{};
constinit u32 g_legacy_grant_count = 0u;

struct AliasLockGuard
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard{g_alias_lock};
#else
    sync::SpinLockGuard guard{g_alias_lock};
#endif
};

#if defined(DUETOS_HOST_TEST)
constexpr u32 kHostAliasSlots = 8u;
struct HostAlias
{
    bool used;
    u16 bdf;
    u16 alias_bdf;
};
HostAlias g_host_aliases[kHostAliasSlots]{};
// When non-empty, ResolveDmaAlias runs the real resolver over this table for
// a function with no HostAlias override (IommuSetDmaAliasBridgesForHostTest).
constexpr u32 kHostAliasBridgeSlots = 16u;
pci::DmaAliasBridge g_host_alias_bridges[kHostAliasBridgeSlots]{};
u32 g_host_alias_bridge_count = 0u;
bool g_host_alias_topology_busy = false;
constexpr u32 kHostAliasSiblingSlots = 16u;
IommuHostAliasSibling g_host_alias_siblings[kHostAliasSiblingSlots]{};
u32 g_host_alias_sibling_count = 0u;
constexpr u32 kHostPciFunctionSlots = 16u;
IommuHostPciFunction g_host_pci_functions[kHostPciFunctionSlots]{};
u32 g_host_pci_function_count = 0u;
#endif

enum class AliasLookup : u8
{
    OwnId,     // DMA carries the function's own id
    Alias,     // *alias_bdf set: DMA carries this other id
    Busy,      // topology unreadable right now (rescan in flight)
    Untrusted, // duplicate / out-of-range bus claims, or a truncated table
};

// Requester id DMA from (bus, dev, func) reaches the IOMMU with. Busy and
// Untrusted mean the alias is unknown; the caller refuses the attach (the
// own id alone would leave the real alias id free for another function).
AliasLookup ResolveDmaAlias(u16 segment, u8 bus, u8 dev, u8 func, u16* alias_bdf)
{
#if defined(DUETOS_HOST_TEST)
    (void)segment;
    const u16 bdf = EncodeBdf(bus, dev, func);
    if (g_host_alias_topology_busy)
        return AliasLookup::Busy;
    for (const HostAlias& h : g_host_aliases)
    {
        if (h.used && h.bdf == bdf)
        {
            *alias_bdf = h.alias_bdf;
            return h.alias_bdf != bdf ? AliasLookup::Alias : AliasLookup::OwnId;
        }
    }
    if (g_host_alias_bridge_count == 0u)
        return AliasLookup::OwnId;
    u16 alias = bdf;
    constexpr pci::DmaAliasRootBuses kSingleRoot{nullptr, 0u, true};
    if (pci::DmaAliasResolve(bdf, g_host_alias_bridges, g_host_alias_bridge_count, kSingleRoot, &alias) !=
        pci::DmaAliasStatus::Resolved)
        return AliasLookup::Untrusted;
    if (alias == bdf)
        return AliasLookup::OwnId;
    *alias_bdf = alias;
    return AliasLookup::Alias;
#else
    // The PCI layer walks segment group 0 only; no driver binds elsewhere.
    if (segment != 0u)
        return AliasLookup::OwnId;
    pci::DeviceAddress alias{};
    switch (pci::PciDmaAlias(pci::DeviceAddress{bus, dev, func, 0u}, &alias))
    {
    case pci::PciDmaAliasResult::OwnId:
        return AliasLookup::OwnId;
    case pci::PciDmaAliasResult::Alias:
        *alias_bdf = EncodeBdf(alias.bus, alias.device, alias.function);
        return AliasLookup::Alias;
    case pci::PciDmaAliasResult::Busy:
        return AliasLookup::Busy;
    case pci::PciDmaAliasResult::Untrusted:
        return AliasLookup::Untrusted;
    }
    return AliasLookup::Untrusted;
#endif
}

// Caller holds g_alias_lock.
bool IdClaimedLocked(u16 segment, u16 id)
{
    if (segment == 0u)
    {
        for (u32 i = 0u; i < g_legacy_identity_count; ++i)
        {
            if (g_legacy_identity_ids[i] == id)
                return true;
        }
    }
    for (const DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.segment == segment && (c.device_bdf == id || c.alias_bdf == id))
            return true;
    }
    return false;
}

// Caller holds g_alias_lock.
bool AliasClaimReservesDomainIdLocked(u16 candidate)
{
    for (const DmaIdClaim& c : g_dma_id_claims)
    {
        if (!c.used)
            continue;
        if (c.handle == candidate || c.alias_domain == candidate || (c.detach_pending && c.retry_handle == candidate))
            return true;
    }
    return false;
}

// Caller holds g_alias_lock (lock order alias -> registry).
bool RegistryHasDomainAt(u16 segment, u16 bdf)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_domain_registry_lock);
#else
    sync::SpinLockGuard guard(g_domain_registry_lock);
#endif
    for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
    {
        const UnifiedDomainSlot& s = g_unified_domains[i];
        if ((s.active || s.destroying || s.creating) && s.pci_segment == segment && s.bdf == bdf)
            return true;
    }
    return false;
}

enum class ClaimResult : u8
{
    Claimed,  // ids reserved; the caller creates the domains
    Existing, // this function is already attached: *existing_handle
    Refused,  // *why
};

ClaimResult ClaimDmaIds(u16 segment, u16 bdf, u16 alias_bdf, u16* existing_handle, ::duetos::core::ErrorCode* why)
{
    AliasLockGuard g;
    for (const DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.segment == segment && c.device_bdf == bdf)
        {
            if (c.handle != 0u && !c.detach_busy && !c.detach_pending && c.alias_bdf == alias_bdf)
            {
                *existing_handle = c.handle; // idempotent re-attach, as before aliasing
                return ClaimResult::Existing;
            }
            *why = ::duetos::core::ErrorCode::Busy; // attach or failed detach in flight
            return ClaimResult::Refused;
        }
    }
    if (IdClaimedLocked(segment, bdf) ||
        (alias_bdf != bdf && (IdClaimedLocked(segment, alias_bdf) || RegistryHasDomainAt(segment, alias_bdf))))
    {
        *why = ::duetos::core::ErrorCode::BadState;
        return ClaimResult::Refused;
    }
    for (DmaIdClaim& c : g_dma_id_claims)
    {
        if (!c.used)
        {
            c = DmaIdClaim{true, segment, bdf, alias_bdf, 0u, 0u, false, false, 0u};
            return ClaimResult::Claimed;
        }
    }
    *why = ::duetos::core::ErrorCode::OutOfMemory;
    return ClaimResult::Refused;
}

void PublishDmaIds(u16 segment, u16 bdf, u16 handle, u16 alias_domain)
{
    AliasLockGuard g;
    for (DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.segment == segment && c.device_bdf == bdf)
        {
            c.handle = handle;
            c.alias_domain = alias_domain;
            return;
        }
    }
}

void DropDmaIds(u16 segment, u16 bdf)
{
    AliasLockGuard g;
    for (DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.segment == segment && c.device_bdf == bdf)
        {
            c = DmaIdClaim{};
            return;
        }
    }
}

// Alias domain that mirrors live DMA handle `handle`, or 0. A claim matches
// only through `handle`, which names a domain whose unified slot still
// exists: a failed detach that released the own slot zeroes it (the value
// moves to retry_handle), and one that released the alias slot zeroes
// alias_domain, so a later function that is handed the same id by the
// wrapped 16-bit cursor is never mirrored into the leftover alias domain. A
// pending claim whose own domain survived keeps its handle, so an unmap
// still reaches both domains.
u16 AliasDomainOf(u16 handle)
{
    if (handle == 0u)
        return 0u; // an attach in progress, never a live DMA handle
    AliasLockGuard g;
    for (const DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.handle == handle)
            return c.alias_domain;
    }
    return 0u;
}

// Device id that owns alias id `sid`, or `sid` itself (fault-tag lookup).
u16 AliasOwnerSid(u16 segment, u16 sid)
{
    AliasLockGuard g;
    for (const DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.alias_domain != 0u && c.segment == segment && c.alias_bdf == sid)
            return c.device_bdf;
    }
    return sid;
}

// Alias id a live attach of (segment, bdf) claimed and mirrors, or `bdf`
// itself when it has none.
u16 ClaimedAliasOf(u16 segment, u16 bdf)
{
    AliasLockGuard g;
    for (const DmaIdClaim& c : g_dma_id_claims)
    {
        if (c.used && c.alias_domain != 0u && c.segment == segment && c.device_bdf == bdf)
            return c.alias_bdf;
    }
    return bdf;
}

#if defined(DUETOS_HOST_TEST)
// Record an id the legacy-identity walk gave identity. False when it is
// already recorded or claimed, or the table is full (host test helper).
bool RecordLegacyAlias(u16 id)
{
    AliasLockGuard g;
    if (IdClaimedLocked(0u, id) || g_legacy_identity_count >= kMaxLegacyIdentityIds)
        return false;
    g_legacy_identity_ids[g_legacy_identity_count++] = id;
    return true;
}
#endif

// Fence every sibling PCI function sharing `alias_bdf` with `bdf` before
// creating or exposing an alias domain (db:s13:03): clear PCI Command Bus
// Master Enable (bit 2 at offset 0x04) and read-back verify BME == 0.
// Ancestor type-1 bridges that forward `bdf`'s own DMA are excluded. Fails
// closed if topology is truncated/busy, config space is unreadable, or any
// sibling refuses to drop BME.
::duetos::core::Result<void> FenceAliasSiblings(u16 segment, u16 bdf, u16 alias_bdf)
{
    constexpr u32 kPciCmdBusMaster = 1u << 2u;
    if (alias_bdf == bdf)
        return {};
#if defined(DUETOS_HOST_TEST)
    (void)segment;
    for (u32 i = 0u; i < g_host_alias_sibling_count; ++i)
    {
        IommuHostAliasSibling& sib = g_host_alias_siblings[i];
        if (sib.bdf == bdf)
            continue;
        if (sib.alias_bdf != alias_bdf && sib.bdf != alias_bdf)
            continue;
        if (sib.is_ancestor_bridge)
            continue;
        if (sib.unreadable || (sib.cmd_reg & 0xFFFFu) == 0xFFFFu)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if ((sib.cmd_reg & kPciCmdBusMaster) != 0u)
        {
            if (!sib.sticky_bme)
                sib.cmd_reg = (sib.cmd_reg & 0xFFFFu) & ~kPciCmdBusMaster;
            if ((sib.cmd_reg & kPciCmdBusMaster) != 0u)
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
    }
    return {};
#else
    if (segment != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    const u8 target_bus = static_cast<u8>(bdf >> 8u);
    const u64 dev_count = pci::PciDeviceCount();
    if (dev_count >= pci::kMaxDevices)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    auto fence_one = [&](const pci::DeviceAddress& addr, u16 other_bdf, bool is_bridge) -> ::duetos::core::Result<void>
    {
        if (other_bdf == bdf)
            return {};
        if (is_bridge)
        {
            const pci::DmaAliasBridge br = pci::PciDescribeDmaAliasBridge(addr);
            if (br.secondary_bus <= target_bus && target_bus <= br.subordinate_bus)
                return {}; // ancestor bridge forwards `bdf`'s own DMA
        }
        const u32 cmd_status = pci::PciConfigRead32(addr, 0x04u);
        if ((cmd_status & 0xFFFFu) == 0xFFFFu)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if ((cmd_status & kPciCmdBusMaster) != 0u)
        {
            // Upper 16 bits are Status (RW1C); write 0 there so we do not clear
            // unrelated status latches while dropping BME.
            pci::PciConfigWrite32(addr, 0x04u, (cmd_status & 0xFFFFu) & ~kPciCmdBusMaster);
            const u32 rb = pci::PciConfigRead32(addr, 0x04u);
            if ((rb & 0xFFFFu) == 0xFFFFu || (rb & kPciCmdBusMaster) != 0u)
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
            arch::SerialLineGuard line;
            arch::SerialWrite("[iommu] alias sibling BME fenced bdf=");
            SerialWriteBdf(other_bdf);
            arch::SerialWrite(" alias=");
            SerialWriteBdf(alias_bdf);
            arch::SerialWrite(" for bdf=");
            SerialWriteBdf(bdf);
            arch::SerialWrite("\n");
        }
        return {};
    };

    // Pass 1: every enumerated function that resolves to `alias_bdf` (covers
    // multi-bus subordinate chains behind a conventional bridge).
    for (u64 i = 0u; i < dev_count; ++i)
    {
        pci::Device d{};
        if (!pci::PciDeviceSnapshot(i, &d))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        const u16 other_bdf = EncodeBdf(d.addr.bus, d.addr.device, d.addr.function);
        if (other_bdf == bdf)
            continue;
        bool shares = (other_bdf == alias_bdf);
        if (!shares)
        {
            pci::DeviceAddress other_alias{};
            const auto res = pci::PciDmaAlias(d.addr, &other_alias);
            if (res == pci::PciDmaAliasResult::Busy)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
            if (res == pci::PciDmaAliasResult::Untrusted)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            if (res == pci::PciDmaAliasResult::Alias &&
                EncodeBdf(other_alias.bus, other_alias.device, other_alias.function) == alias_bdf)
            {
                shares = true;
            }
        }
        if (!shares)
            continue;
        const bool is_bridge = (d.header_type & 0x7Fu) == pci::kDmaAliasHeaderTypeBridge;
        auto fr = fence_one(d.addr, other_bdf, is_bridge);
        if (!fr.has_value())
            return fr;
    }

    // Pass 2: direct single-bus config scan of `target_bus` so a sibling
    // arriving after PciEnumerate (or hidden multifunction peer) on the same
    // conventional bus cannot escape fencing.
    for (u8 dev = 0u; dev < 32u; ++dev)
    {
        const pci::DeviceAddress f0{target_bus, dev, 0u, 0u};
        if ((pci::PciConfigRead32(f0, 0x00u) & 0xFFFFu) == 0xFFFFu)
            continue;
        const bool multi = (pci::PciConfigRead8(f0, 0x0Eu) & 0x80u) != 0u;
        for (u8 func = 0u; func < (multi ? 8u : 1u); ++func)
        {
            const pci::DeviceAddress a{target_bus, dev, func, 0u};
            if ((pci::PciConfigRead32(a, 0x00u) & 0xFFFFu) == 0xFFFFu)
                continue;
            const u16 other_bdf = EncodeBdf(target_bus, dev, func);
            if (other_bdf == bdf)
                continue;
            const bool is_bridge = (pci::PciConfigRead8(a, 0x0Eu) & 0x7Fu) == pci::kDmaAliasHeaderTypeBridge;
            auto fr = fence_one(a, other_bdf, is_bridge);
            if (!fr.has_value())
                return fr;
        }
    }
    return {};
#endif
}

#if defined(DUETOS_HOST_TEST)
void ResetDmaAliasStateForHostTest()
{
    for (HostAlias& h : g_host_aliases)
        h = HostAlias{};
    for (pci::DmaAliasBridge& b : g_host_alias_bridges)
        b = pci::DmaAliasBridge{};
    g_host_alias_bridge_count = 0u;
    g_host_alias_topology_busy = false;
    for (IommuHostAliasSibling& s : g_host_alias_siblings)
        s = IommuHostAliasSibling{};
    g_host_alias_sibling_count = 0u;
    for (IommuHostPciFunction& f : g_host_pci_functions)
        f = IommuHostPciFunction{};
    g_host_pci_function_count = 0u;
    AliasLockGuard g;
    for (DmaIdClaim& c : g_dma_id_claims)
        c = DmaIdClaim{};
    for (u32 i = 0u; i < kMaxLegacyIdentityIds; ++i)
    {
        g_legacy_identity_ids[i] = 0u;
        g_legacy_grants[i] = LegacyIdentityGrant{};
    }
    g_legacy_identity_count = 0u;
    g_legacy_grant_count = 0u;
}
#endif

#if !defined(DUETOS_HOST_TEST)
void LogDmaRefusal(const char* what, u16 bdf, u16 alias_bdf, const char* tag)
{
    arch::SerialLineGuard line; // one physical line for the smoke greps
    arch::SerialWrite(what);
    SerialWriteBdf(bdf);
    if (alias_bdf != bdf)
    {
        arch::SerialWrite(" alias=");
        SerialWriteBdf(alias_bdf);
    }
    arch::SerialWrite(" driver=");
    arch::SerialWrite(tag != nullptr ? tag : "?");
    arch::SerialWrite(" -- driver must not bind\n");
}
#endif

::duetos::core::Result<u16> DmaOpsAttach(u16 segment, u8 bus, u8 dev, u8 func, const char* tag)
{
    const u16 bdf = EncodeBdf(bus, dev, func);
    u16 alias_bdf = bdf;
    const AliasLookup lookup = ResolveDmaAlias(segment, bus, dev, func, &alias_bdf);
    if (lookup == AliasLookup::Busy || lookup == AliasLookup::Untrusted)
    {
        // Fail closed: without the alias the own-id attach would leave the
        // id this function's DMA really carries unclaimed.
#if !defined(DUETOS_HOST_TEST)
        LogDmaRefusal(lookup == AliasLookup::Busy ? "[iommu] domain REFUSED (PCI rescan in flight) bdf="
                                                  : "[iommu] domain REFUSED (untrusted bridge topology) bdf=",
                      bdf, bdf, tag);
#endif
        return ::duetos::core::Err{lookup == AliasLookup::Busy ? ::duetos::core::ErrorCode::Busy
                                                               : ::duetos::core::ErrorCode::Corrupt};
    }
    if (lookup == AliasLookup::OwnId)
        alias_bdf = bdf;

    u16 existing = 0u;
    ::duetos::core::ErrorCode why = ::duetos::core::ErrorCode::BadState;
    const ClaimResult claim = ClaimDmaIds(segment, bdf, alias_bdf, &existing, &why);
    if (claim == ClaimResult::Existing)
        return existing;
    if (claim == ClaimResult::Refused)
    {
#if !defined(DUETOS_HOST_TEST)
        LogDmaRefusal("[iommu] domain REFUSED (requester id shared with another function) bdf=", bdf, alias_bdf, tag);
#endif
        return ::duetos::core::Err{why};
    }

    // Fence every other function sharing `alias_bdf` (clear + verify BME=0)
    // BEFORE creating or exposing the mirrored alias domain (db:s13:03).
    if (alias_bdf != bdf)
    {
        auto fence_r = FenceAliasSiblings(segment, bdf, alias_bdf);
        if (!fence_r.has_value())
        {
            DropDmaIds(segment, bdf);
#if !defined(DUETOS_HOST_TEST)
            LogDmaRefusal("[iommu] domain REFUSED (alias sibling could not be BME-fenced) bdf=", bdf, alias_bdf, tag);
#endif
            return ::duetos::core::Err{fence_r.error()};
        }
    }

    u16 domain_id = 0u;
    auto r = IommuCreateDeviceDomain(segment, bus, dev, func, &domain_id);
    if (!r.has_value())
    {
        DropDmaIds(segment, bdf);
#if !defined(DUETOS_HOST_TEST)
        LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);
#endif
        return ::duetos::core::Err{r.error()};
    }

    u16 alias_domain = 0u;
    if (alias_bdf != bdf)
    {
        auto a = IommuCreateDeviceDomain(segment, static_cast<u8>(alias_bdf >> 8u),
                                         static_cast<u8>((alias_bdf >> 3u) & 0x1Fu), static_cast<u8>(alias_bdf & 0x7u),
                                         &alias_domain);
        if (!a.has_value())
        {
            // Fail closed: drop the own domain too; the driver must not bind.
            (void)IommuDestroyDeviceDomain(domain_id, IommuDetachMode::FailClosed);
            DropDmaIds(segment, bdf);
#if !defined(DUETOS_HOST_TEST)
            LogDmaRefusal("[iommu] alias domain create FAILED bdf=", bdf, alias_bdf, tag);
#endif
            return ::duetos::core::Err{a.error()};
        }
    }
    PublishDmaIds(segment, bdf, domain_id, alias_domain);

#if !defined(DUETOS_HOST_TEST)
    // One guard for both lines: a klog line from another context must not
    // land inside them (seen splitting the virtio-rng line on AMD strict).
    arch::SerialLineGuard line;
    arch::SerialWrite("[iommu] domain bdf=");
    SerialWriteBdf(bdf);
    arch::SerialWrite(" driver=");
    arch::SerialWrite(tag != nullptr ? tag : "?");
    arch::SerialWrite(" id=");
    SerialWriteDec(domain_id);
    arch::SerialWrite("\n");
    if (alias_domain != 0u)
    {
        arch::SerialWrite("[iommu] alias bdf=");
        SerialWriteBdf(alias_bdf);
        arch::SerialWrite(" for bdf=");
        SerialWriteBdf(bdf);
        arch::SerialWrite(" driver=");
        arch::SerialWrite(tag != nullptr ? tag : "?");
        arch::SerialWrite(" id=");
        SerialWriteDec(alias_domain);
        arch::SerialWrite("\n");
    }
#else
    (void)tag;
#endif
    return domain_id;
}

::duetos::core::Result<void> DmaOpsMap(u16 domain, u64 phys, u64 bytes, bool write)
{
    // Identity IOVA: the device-visible address is the physical address.
    const auto perm = write ? kIommuPermReadWrite : kIommuPermRead;
    auto r = IommuMapDeviceRange(domain, phys, phys, bytes, perm);
    if (!r.has_value())
        return r;
    const u16 alias_domain = AliasDomainOf(domain);
    if (alias_domain == 0u)
        return r;
    auto a = IommuMapDeviceRange(alias_domain, phys, phys, bytes, perm);
    if (!a.has_value())
        (void)IommuUnmapDeviceRange(domain, phys, bytes); // all or nothing
    return a;
}

::duetos::core::Result<void> DmaOpsUnmap(u16 domain, u64 phys, u64 bytes)
{
    const u16 alias_domain = AliasDomainOf(domain);
    ::duetos::core::Result<void> a{};
    if (alias_domain != 0u)
        a = IommuUnmapDeviceRange(alias_domain, phys, bytes);
    auto r = IommuUnmapDeviceRange(domain, phys, bytes);
    // Either failure means the frame may still be reachable: report it so
    // mm/dma keeps the frame.
    if (!a.has_value())
        return a;
    return r;
}

// A destroy with nothing left to report: the domain was destroyed and
// flushed, or it was not there (NotFound).
bool DestroyClean(const ::duetos::core::Result<void>& r)
{
    return r.has_value() || r.error() == ::duetos::core::ErrorCode::NotFound;
}

// A domain id the claim must stop naming as a live handle: its unified slot is
// no longer this claim's. Decided from the slot, not only from the result code:
// a destroy whose post-detach flush failed returns that error but has released
// the slot (the backend id is quarantined). Moving the caller's handle to
// retry_handle keeps it reserved in AllocUnifiedDomainIdLocked until the
// pending claim is retired, while stopping live map/unmap mirroring on it.
bool DomainGone(const ::duetos::core::Result<void>& r, bool slot_released)
{
    return slot_released || DestroyClean(r);
}

::duetos::core::Result<void> DmaOpsDetach(u16 domain)
{
    u16 segment = 0u;
    u16 bdf = 0u;
    u16 alias_domain = 0u;
    bool claimed = false;
    bool own_already_gone = false;
    if (domain != 0u)
    {
        AliasLockGuard g;
        // A claim whose own domain is live owns the handle. When a prior
        // detach already destroyed the own domain (handle zeroed, caller's
        // value kept in retry_handle), AllocUnifiedDomainIdLocked keeps
        // retry_handle out of rotation until this pending claim is retired,
        // so the second loop matches unambiguously.
        DmaIdClaim* found = nullptr;
        for (DmaIdClaim& c : g_dma_id_claims)
        {
            if (c.used && c.handle == domain)
            {
                found = &c;
                break;
            }
        }
        if (found == nullptr)
        {
            for (DmaIdClaim& c : g_dma_id_claims)
            {
                if (c.used && c.handle == 0u && c.detach_pending && c.retry_handle == domain)
                {
                    found = &c;
                    own_already_gone = true;
                    break;
                }
            }
        }
        if (found != nullptr)
        {
            if (found->detach_busy)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy}; // peer detach in flight
            segment = found->segment;
            bdf = found->device_bdf;
            alias_domain = found->alias_domain;
            // The claim stays so a retry after a failure finds it; ids stay
            // reserved until both domains are gone.
            found->detach_busy = true;
            claimed = true;
        }
    }
    ::duetos::core::Result<void> a{};
    bool alias_released = false;
    if (alias_domain != 0u)
        a = DestroyDeviceDomainReportSlot(alias_domain, IommuDetachMode::FailClosed, &alias_released);
    // On a retry with the own domain already destroyed, `domain` no longer
    // names this claim's domain (it may be another function's by now).
    ::duetos::core::Result<void> r{};
    bool own_released = false;
    if (!own_already_gone)
        r = DestroyDeviceDomainReportSlot(domain, IommuDetachMode::FailClosed, &own_released);
    if (!claimed)
    {
        if (!a.has_value())
            return a;
        return r;
    }
    const bool alias_gone = alias_domain == 0u || DomainGone(a, alias_released);
    const bool own_gone = own_already_gone || DomainGone(r, own_released);
    // Both slots gone but a flush failed: the hardware may still translate
    // through the detached tables, so the claim stays pending (both requester
    // ids reserved, re-attach refused Busy) with no domain id left in it, and
    // the caller gets the error. A retry finds nothing to destroy and
    // releases the claim, as the NotFound retry did before.
    const bool alias_clean = alias_domain == 0u || DestroyClean(a);
    const bool own_clean = own_already_gone || DestroyClean(r);
    {
        AliasLockGuard g;
        for (DmaIdClaim& c : g_dma_id_claims)
        {
            // detach_busy was set above by this call; a peer returns Busy.
            if (c.used && c.segment == segment && c.device_bdf == bdf && c.detach_busy)
            {
                if (alias_gone && own_gone && alias_clean && own_clean)
                {
                    c = DmaIdClaim{};
                }
                else
                {
                    if (alias_gone)
                        c.alias_domain = 0u;
                    if (own_gone && !own_already_gone)
                    {
                        // Stop answering to the destroyed id as a live handle
                        // (AliasDomainOf returns 0), while keeping retry_handle
                        // reserved in AllocUnifiedDomainIdLocked until retired.
                        c.handle = 0u;
                        c.retry_handle = domain;
                    }
                    c.detach_busy = false;
                    c.detach_pending = true;
                }
                break;
            }
        }
    }
    if (!alias_clean)
        return a;
    if (!own_clean)
        return r;
    return {};
}

constexpr ::duetos::mm::DmaIommuOps kDmaIommuOps{&DmaOpsAttach, &DmaOpsMap, &DmaOpsUnmap, &DmaOpsDetach};

// ---- Fault ring --------------------------------------------------------------
//
// Multi-producer (VT-d fault IRQ and AMD-Vi event-log IRQ on any CPU, plus
// the process-context drains below),
// single consumer (IommuFaultPoll, process context; the heartbeat and the
// AHCI fault probe both call it, so the consumer side is a try-lock,
// g_fault_consumer_busy: a second caller returns 0 and the holder drains
// everything). A producer takes a
// ticket with one atomic add, clears the slot's sequence, writes the payload
// and publishes sequence = ticket + 1. The consumer accepts a slot only when
// its sequence equals ticket + 1 before AND after reading the payload; a
// lapped slot (sequence moved past) is counted as dropped.

constexpr u32 kFaultRingSlots = 64u;
constexpr u32 kFaultLogBurst = 4u;     // per-source WARN lines before rate limiting
constexpr u32 kFaultSourceSlots = 32u; // per-source state (last fault, count)
// Fault lines per IommuFaultPoll call across ALL sources. Bounds the serial
// flood from faults spread over more requester ids than the source table
// holds (each evicted-and-recreated source would otherwise re-earn its burst).
constexpr u32 kFaultLogPollBudget = 8u;

struct FaultSlot
{
    u64 seq;
    u64 addr;
    u32 sid_seg; // (segment << 16) | sid
    u8 vendor;
    u8 reason;
    u8 write;
};

struct FaultSource
{
    bool valid;
    bool suppressed;
    u64 last_use; ///< g_fault_source_clock at the last fault (LRU eviction)
    IommuFaultInfo last;
};

constinit FaultSlot g_fault_ring[kFaultRingSlots]{};
constinit u64 g_fault_head = 0ULL; // next ticket (producers)
constinit u64 g_fault_tail = 0ULL; // next ticket to consume (consumer only)
constinit u64 g_fault_drops = 0ULL;
constinit IommuFaultTagResolver g_fault_resolver = nullptr;
// Per-source table: written by the consumer, read by IommuLastFaultFor.
constinit FaultSource g_fault_sources[kFaultSourceSlots]{};
constinit u64 g_fault_source_clock = 0ULL; // bumped per consumed fault, under g_fault_lock
constinit bool g_fault_consumer_busy = false;
#if defined(DUETOS_HOST_TEST)
std::mutex g_fault_lock;
#else
constinit sync::SpinLock g_fault_lock{};
#endif

#if defined(DUETOS_HOST_TEST)
void ResetFaultStateForHostTest()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> fault_guard_(g_fault_lock);
#else
    sync::SpinLockGuard fault_guard_(g_fault_lock);
#endif
    for (u32 i = 0u; i < kFaultRingSlots; ++i)
        g_fault_ring[i] = FaultSlot{};
    for (u32 i = 0u; i < kFaultSourceSlots; ++i)
        g_fault_sources[i] = FaultSource{};
    g_fault_source_clock = 0ULL;
    __atomic_store_n(&g_fault_consumer_busy, false, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fault_head, 0ULL, __ATOMIC_RELAXED);
    g_fault_tail = 0ULL;
    __atomic_store_n(&g_fault_drops, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fault_resolver, static_cast<IommuFaultTagResolver>(nullptr), __ATOMIC_RELAXED);
}
#endif

void VtdSinkThunk(u16 sid, u64 addr, u8 reason, bool write)
{
    // GAP: segment 0 only (pci::DeviceAddress carries no segment) — revisit
    // with multi-segment DRHD support.
    IommuFaultRecord(IommuVendor::Intel, 0u, sid, addr, reason, write);
}

void AmdSinkThunk(u16 device_id, u16 segment, u64 addr, u16 flags, bool write)
{
    IommuFaultRecord(IommuVendor::Amd, segment, device_id, addr, static_cast<u8>(flags & 0xFFu), write);
}

FaultSource* FaultSourceForLocked(u16 segment, u16 sid, bool create)
{
    for (u32 i = 0u; i < kFaultSourceSlots; ++i)
    {
        if (g_fault_sources[i].valid && g_fault_sources[i].last.sid == sid &&
            g_fault_sources[i].last.segment == segment)
            return &g_fault_sources[i];
    }
    if (!create)
        return nullptr;
    // Replacement once full: an empty slot, else the least recently faulting
    // source that is NOT suppressed. Suppressed sources are pinned so a device
    // already switched off cannot be evicted and re-earn its log burst and a
    // second suppression; only when every slot is suppressed does the oldest
    // of them go (its hardware suppression stays in force regardless).
    FaultSource* slot = nullptr;
    FaultSource* oldest_suppressed = nullptr;
    for (u32 i = 0u; i < kFaultSourceSlots; ++i)
    {
        FaultSource& c = g_fault_sources[i];
        if (!c.valid)
        {
            slot = &c;
            break;
        }
        if (c.suppressed)
        {
            if (oldest_suppressed == nullptr || c.last_use < oldest_suppressed->last_use)
                oldest_suppressed = &c;
        }
        else if (slot == nullptr || c.last_use < slot->last_use)
        {
            slot = &c;
        }
    }
    if (slot == nullptr)
        slot = oldest_suppressed;
    *slot = FaultSource{};
    slot->valid = true;
    slot->last.segment = segment;
    slot->last.sid = sid;
    return slot;
}

// Switch fault reporting off for one source (the device stays blocked).
::duetos::core::Result<void> SuppressSourceFaults(IommuVendor vendor, u16 sid)
{
    const u8 bus = static_cast<u8>(sid >> 8u);
    const u8 dev = static_cast<u8>((sid >> 3u) & 0x1Fu);
    const u8 func = static_cast<u8>(sid & 0x7u);
#if !defined(DUETOS_HOST_TEST)
    if (vendor == IommuVendor::Intel)
        return vtd_paging::VtdSuppressDeviceFaults(bus, dev, func);
    if (vendor == IommuVendor::Amd)
        return AmdViSuppressDeviceFaults(sid);
#else
    std::lock_guard<std::mutex> bguard(g_host_backend_lock);
    if (vendor == IommuVendor::Intel && g_host_vtd.attached && g_host_vtd.state != nullptr)
    {
        VtdContextChange change{};
        auto r = vtd_paging::VtdSetContextFpdWithOps(g_host_vtd.ops, *g_host_vtd.state, bus, dev, func, &change);
        if (!r.has_value())
            return r;
        return VtdFlushContextChangeAllIommus(change, /*wait_hw_ready=*/false);
    }
    if (vendor == IommuVendor::Amd && g_host_amd.attached && g_host_amd.dte_table != nullptr)
    {
        auto r = AmdViSetDteSuppressFaultWithOps(g_host_amd.dte_table, g_host_amd.dte_entries, sid);
        if (!r.has_value())
            return r;
        if (g_host_amd.flush_iommu != nullptr)
        {
            const u16 did = static_cast<u16>(g_host_amd.dte_table[sid].qword[1] & amdvi::kDteQ1DomainIdMask);
            return AmdViCompletePaging(*g_host_amd.flush_iommu, sid, did, 0ULL, /*invalidate_devtab=*/true,
                                       /*all_pages=*/false, /*wait_hw_ready=*/false);
        }
        return {};
    }
    (void)bus;
    (void)dev;
    (void)func;
#endif
    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
}

void ReportFault(const IommuFaultInfo& f, const char* tag, bool log_line, bool storm)
{
#if !defined(DUETOS_HOST_TEST)
    if (log_line)
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[iommu] DMA fault vendor=");
            arch::SerialWrite(f.vendor == IommuVendor::Amd ? "amd" : "intel");
            arch::SerialWrite(" sid=");
            SerialWriteBdf(f.sid);
            arch::SerialWrite(" driver=");
            arch::SerialWrite(tag != nullptr ? tag : "none");
            arch::SerialWrite(" addr=");
            SerialWriteHex64(f.addr);
            arch::SerialWrite(" reason=");
            SerialWriteHex8(f.reason);
            arch::SerialWrite(f.write ? " rw=w\n" : " rw=r\n");
        }
        KLOG_WARN_2V("iommu", "DMA fault blocked", "sid", f.sid, "addr", f.addr);
    }
    KLOG_DEBUG_V("iommu", "DMA fault reason", f.reason);
    KLOG_DEBUG_V("iommu", "DMA fault count for source", f.count);
    KBP_PROBE_V(::duetos::debug::ProbeId::kIommuDmaFault,
                (static_cast<u64>(f.sid) << 48u) | (f.addr & 0xFFFFFFFFFFFFULL));
    if (storm)
    {
        arch::SerialWrite("[iommu] DMA fault storm sid=");
        SerialWriteBdf(f.sid);
        arch::SerialWrite(" driver=");
        arch::SerialWrite(tag != nullptr ? tag : "none");
        arch::SerialWrite(" -- fault reporting suppressed, device stays blocked\n");
    }
#else
    (void)f;
    (void)tag;
    (void)log_line;
    (void)storm;
#endif
}

} // namespace

const ::duetos::mm::DmaIommuOps* IommuDmaOps()
{
    return IommuStrictIsolationActive() ? &kDmaIommuOps : nullptr;
}

bool IommuStrictIsolationActive()
{
    return IommuGetPolicyMode() == IommuPolicyMode::Strict && IommuTranslationActive() &&
           !__atomic_load_n(&g_strict_default_domain_unsafe, __ATOMIC_ACQUIRE);
}

u32 IommuAssignLegacyIdentityDevices()
{
    // db:s13:01: self-reported PCI class/vendor bytes must never auto-grant a
    // full 512 GiB identity DMA domain at boot under Strict policy. Unconverted
    // drivers explicitly opt in after binding via IommuRequestLegacyIdentity.
    return 0u;
}

::duetos::core::Result<void> IommuRequestLegacyIdentity(u16 segment, u8 bus, u8 dev, u8 func, const char* driver_tag)
{
    if (!IommuStrictIsolationActive())
        return {};
    if (segment != 0u || dev >= 32u || func >= 8u || driver_tag == nullptr || driver_tag[0] == '\0')
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u16 bdf = EncodeBdf(bus, dev, func);
    u16 vendor_id = 0xFFFFu;
    u8 class_code = 0u;
    u8 subclass = 0u;
    u8 prog_if = 0u;
#if !defined(DUETOS_HOST_TEST)
    const pci::DeviceAddress addr{bus, dev, func, 0u};
    vendor_id = static_cast<u16>(pci::PciConfigRead32(addr, 0x00u) & 0xFFFFu);
    if (vendor_id == 0xFFFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    const u32 cls = pci::PciConfigRead32(addr, 0x08u);
    class_code = static_cast<u8>(cls >> 24u);
    subclass = static_cast<u8>(cls >> 16u);
    prog_if = static_cast<u8>(cls >> 8u);
#else
    bool found_fn = false;
    for (u32 i = 0u; i < g_host_pci_function_count; ++i)
    {
        if (g_host_pci_functions[i].bdf == bdf)
        {
            vendor_id = g_host_pci_functions[i].vendor_id;
            class_code = g_host_pci_functions[i].class_code;
            subclass = g_host_pci_functions[i].subclass;
            prog_if = g_host_pci_functions[i].prog_if;
            found_fn = true;
            break;
        }
    }
    if (!found_fn || vendor_id == 0xFFFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
#endif

    if (!IommuLegacyIdentityDriverAllowed(driver_tag, vendor_id, class_code, subclass, prog_if))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    // Idempotent for driver restarts (e.g. xHCI fault-domain restart): the same
    // driver re-requesting legacy identity for its already-granted BDF succeeds
    // without double-counting or double-logging.
    {
        AliasLockGuard g;
        for (u32 i = 0u; i < g_legacy_grant_count; ++i)
        {
            if (g_legacy_grants[i].used && g_legacy_grants[i].bdf == bdf)
            {
                if (detail::StrEq(g_legacy_grants[i].driver_tag, driver_tag))
                    return {};
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
            }
        }
    }

    u16 alias = bdf;
    const AliasLookup lookup = ResolveDmaAlias(segment, bus, dev, func, &alias);
    if (lookup == AliasLookup::Busy)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    if (lookup == AliasLookup::Untrusted)
    {
#if !defined(DUETOS_HOST_TEST)
        arch::SerialLineGuard line;
        arch::SerialWrite("[iommu] legacy-identity alias REFUSED (untrusted bridge topology) bdf=");
        SerialWriteBdf(bdf);
        arch::SerialWrite("\n");
#endif
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (lookup == AliasLookup::OwnId)
        alias = bdf;

    // Reserve requester IDs before assigning the identity domain so no
    // converted attach can collide with them.
    {
        AliasLockGuard g;
        if (IdClaimedLocked(segment, bdf) || RegistryHasDomainAt(segment, bdf))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        if (alias != bdf && (IdClaimedLocked(segment, alias) || RegistryHasDomainAt(segment, alias)))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        const u32 need = (alias != bdf) ? 2u : 1u;
        if (g_legacy_identity_count + need > kMaxLegacyIdentityIds || g_legacy_grant_count >= kMaxLegacyIdentityIds)
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        g_legacy_identity_ids[g_legacy_identity_count++] = bdf;
        if (alias != bdf)
            g_legacy_identity_ids[g_legacy_identity_count++] = alias;
    }

    auto erase_identity_id_locked = [](u16 target)
    {
        for (u32 i = 0u; i < g_legacy_identity_count; ++i)
        {
            if (g_legacy_identity_ids[i] == target)
            {
                --g_legacy_identity_count;
                g_legacy_identity_ids[i] = g_legacy_identity_ids[g_legacy_identity_count];
                g_legacy_identity_ids[g_legacy_identity_count] = 0u;
                return;
            }
        }
    };
    auto rollback_ids = [&]()
    {
        AliasLockGuard g;
        erase_identity_id_locked(bdf);
        if (alias != bdf)
            erase_identity_id_locked(alias);
    };

    if (alias != bdf)
    {
        auto fence_r = FenceAliasSiblings(segment, bdf, alias);
        if (!fence_r.has_value())
        {
            rollback_ids();
            return fence_r;
        }
    }

    auto assign_id = [&](u16 target_bdf) -> ::duetos::core::Result<void>
    {
        const u8 tb = static_cast<u8>(target_bdf >> 8u);
        const u8 td = static_cast<u8>((target_bdf >> 3u) & 0x1Fu);
        const u8 tf = static_cast<u8>(target_bdf & 0x7u);
        const IommuVendor v = IommuDetectedVendor();
#if !defined(DUETOS_HOST_TEST)
        const bool use_vtd = (v == IommuVendor::Intel) || (v == IommuVendor::Both && VtdAvailable());
        return use_vtd ? vtd_paging::VtdAssignLegacyIdentity(tb, td, tf) : AmdViAssignLegacyIdentity(target_bdf);
#else
        std::lock_guard<std::mutex> bguard(g_host_backend_lock);
        const bool use_vtd = (v == IommuVendor::Intel) || (v == IommuVendor::Both && g_host_vtd.attached);
        if (use_vtd)
        {
            if (!g_host_vtd.attached || g_host_vtd.state == nullptr)
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
            return vtd_paging::VtdAssignLegacyIdentityWithOps(g_host_vtd.ops, *g_host_vtd.state, tb, td, tf, nullptr);
        }
        if (!g_host_amd.attached || g_host_amd.dte_table == nullptr || g_host_amd.state == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        return AmdViAssignLegacyIdentityWithOps(g_host_amd.dte_table, g_host_amd.dte_entries, *g_host_amd.state,
                                                target_bdf);
#endif
    };

    auto r = assign_id(bdf);
#if !defined(DUETOS_HOST_TEST)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite(r.has_value() ? "[iommu] legacy-identity bdf=" : "[iommu] legacy-identity FAILED bdf=");
        SerialWriteBdf(bdf);
        arch::SerialWrite(" class=");
        SerialWriteHex8(class_code);
        arch::SerialWrite("/");
        SerialWriteHex8(subclass);
        arch::SerialWrite("/");
        SerialWriteHex8(prog_if);
        arch::SerialWrite(" driver=");
        arch::SerialWrite(driver_tag);
        arch::SerialWrite(r.has_value() ? " (driver not converted to a per-device domain)\n"
                                        : " -- device stays in the unity-only default domain\n");
    }
#endif
    if (!r.has_value())
    {
        rollback_ids();
        return r;
    }

    if (alias != bdf)
    {
        auto ar = assign_id(alias);
#if !defined(DUETOS_HOST_TEST)
        {
            arch::SerialLineGuard line;
            arch::SerialWrite(ar.has_value() ? "[iommu] legacy-identity alias="
                                             : "[iommu] legacy-identity alias FAILED alias=");
            SerialWriteBdf(alias);
            arch::SerialWrite(" for bdf=");
            SerialWriteBdf(bdf);
            arch::SerialWrite("\n");
        }
#endif
        if (!ar.has_value())
            return ar;
    }

    u32 total_grants = 0u;
    {
        AliasLockGuard g;
        g_legacy_grants[g_legacy_grant_count++] = LegacyIdentityGrant{true, bdf, driver_tag};
        total_grants = g_legacy_grant_count;
    }
#if !defined(DUETOS_HOST_TEST)
    KLOG_WARN_V("iommu", "driver-requested legacy identity domain, bdf", bdf);
#endif
    LogLegacyIdentityDevicesSummary(total_grants);
    return {};
}

#if defined(DUETOS_HOST_TEST)
void IommuSetDmaAliasForHostTest(u16 bdf, u16 alias_bdf)
{
    for (HostAlias& h : g_host_aliases)
    {
        if (!h.used || h.bdf == bdf)
        {
            h = HostAlias{alias_bdf != bdf, bdf, alias_bdf};
            return;
        }
    }
}

void IommuSetDmaAliasBridgesForHostTest(const pci::DmaAliasBridge* bridges, u32 count)
{
    g_host_alias_bridge_count = 0u;
    for (u32 i = 0u; bridges != nullptr && i < count && i < kHostAliasBridgeSlots; ++i)
        g_host_alias_bridges[g_host_alias_bridge_count++] = bridges[i];
}

void IommuAddHostAliasSiblingForHostTest(const IommuHostAliasSibling& sib)
{
    for (u32 i = 0u; i < g_host_alias_sibling_count; ++i)
    {
        if (g_host_alias_siblings[i].bdf == sib.bdf)
        {
            g_host_alias_siblings[i] = sib;
            return;
        }
    }
    if (g_host_alias_sibling_count < kHostAliasSiblingSlots)
        g_host_alias_siblings[g_host_alias_sibling_count++] = sib;
}

bool IommuGetHostAliasSiblingCmdForHostTest(u16 bdf, u32* cmd_out)
{
    for (u32 i = 0u; i < g_host_alias_sibling_count; ++i)
    {
        if (g_host_alias_siblings[i].bdf == bdf)
        {
            if (cmd_out != nullptr)
                *cmd_out = g_host_alias_siblings[i].cmd_reg;
            return true;
        }
    }
    return false;
}

void IommuRegisterHostPciFunctionForHostTest(const IommuHostPciFunction& fn)
{
    for (u32 i = 0u; i < g_host_pci_function_count; ++i)
    {
        if (g_host_pci_functions[i].bdf == fn.bdf)
        {
            g_host_pci_functions[i] = fn;
            return;
        }
    }
    if (g_host_pci_function_count < kHostPciFunctionSlots)
        g_host_pci_functions[g_host_pci_function_count++] = fn;
}

void IommuSetDmaAliasTopologyBusyForHostTest(bool busy)
{
    g_host_alias_topology_busy = busy;
}

u16 IommuDmaAliasDomainForHostTest(u16 handle)
{
    return AliasDomainOf(handle);
}

bool IommuRecordLegacyIdForHostTest(u16 id)
{
    return RecordLegacyAlias(id);
}

#endif

void IommuFaultRecord(IommuVendor vendor, u16 segment, u16 sid, u64 addr, u8 reason, bool write)
{
    const u64 ticket = __atomic_fetch_add(&g_fault_head, 1ULL, __ATOMIC_RELAXED);
    FaultSlot& slot = g_fault_ring[ticket % kFaultRingSlots];
    __atomic_store_n(&slot.seq, 0ULL, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&slot.addr, addr, __ATOMIC_RELAXED);
    __atomic_store_n(&slot.sid_seg, (static_cast<u32>(segment) << 16u) | sid, __ATOMIC_RELAXED);
    __atomic_store_n(&slot.vendor, static_cast<u8>(vendor), __ATOMIC_RELAXED);
    __atomic_store_n(&slot.reason, reason, __ATOMIC_RELAXED);
    __atomic_store_n(&slot.write, static_cast<u8>(write ? 1u : 0u), __ATOMIC_RELAXED);
    __atomic_store_n(&slot.seq, ticket + 1ULL, __ATOMIC_RELEASE);
}

void IommuInstallFaultSinks()
{
    VtdSetFaultSink(&VtdSinkThunk);
    AmdViSetFaultSink(&AmdSinkThunk);
}

void IommuSetFaultTagResolver(IommuFaultTagResolver resolver)
{
    __atomic_store_n(&g_fault_resolver, resolver, __ATOMIC_RELEASE);
}

u32 IommuFaultPoll()
{
    // Single consumer: g_fault_tail and the hardware drains below are not
    // safe to run twice at once. A caller that loses the race returns 0; the
    // holder consumes everything published, including the loser's records.
    if (__atomic_exchange_n(&g_fault_consumer_busy, true, __ATOMIC_ACQUIRE))
        return 0u;

    // Pull pending hardware records into the ring. Both vendors' interrupts
    // already push as they drain (VtdInstallFaultIrqHandler, AmdViArmEventIrq):
    // the IRQ captures into the ring, so the hardware log does not overflow;
    // this catches anything left and is the only drain on a unit whose
    // interrupt could not be armed. Reporting (WARN lines, storm suppression)
    // stays here at heartbeat cadence, and ring-lap drops stay counted.
    VtdFaultPoll();
    (void)AmdViPollEvents();

    u32 consumed = 0u;
    u32 lines = 0u;
    u32 lines_dropped = 0u;
    const u64 head = __atomic_load_n(&g_fault_head, __ATOMIC_ACQUIRE);
    while (g_fault_tail < head)
    {
        const u64 ticket = g_fault_tail;
        FaultSlot& slot = g_fault_ring[ticket % kFaultRingSlots];
        const u64 s1 = __atomic_load_n(&slot.seq, __ATOMIC_ACQUIRE);
        if (s1 < ticket + 1ULL)
            break; // producer has the ticket but has not published yet
        if (head - ticket > kFaultRingSlots || s1 != ticket + 1ULL)
        {
            ++g_fault_tail; // lapped by a newer producer: this record is gone
            __atomic_add_fetch(&g_fault_drops, 1ULL, __ATOMIC_RELAXED);
            continue;
        }
        IommuFaultInfo f{};
        f.addr = __atomic_load_n(&slot.addr, __ATOMIC_RELAXED);
        const u32 sid_seg = __atomic_load_n(&slot.sid_seg, __ATOMIC_RELAXED);
        f.vendor = static_cast<IommuVendor>(__atomic_load_n(&slot.vendor, __ATOMIC_RELAXED));
        f.reason = __atomic_load_n(&slot.reason, __ATOMIC_RELAXED);
        f.write = __atomic_load_n(&slot.write, __ATOMIC_RELAXED) != 0u;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const u64 s2 = __atomic_load_n(&slot.seq, __ATOMIC_RELAXED);
        ++g_fault_tail;
        if (s2 != s1)
        {
            __atomic_add_fetch(&g_fault_drops, 1ULL, __ATOMIC_RELAXED);
            continue;
        }
        f.sid = static_cast<u16>(sid_seg & 0xFFFFu);
        f.segment = static_cast<u16>(sid_seg >> 16u);

        u64 dev_count = 0ULL;
        const IommuFaultTagResolver resolver = __atomic_load_n(&g_fault_resolver, __ATOMIC_ACQUIRE);
        // An alias id (function behind a PCIe-to-PCI bridge) is reported under
        // the function that owns it, so the line names the right driver. The
        // record's sid is unchanged: IommuLastFaultFor and storm suppression
        // stay keyed on the id that faulted.
        const u16 owner_sid = AliasOwnerSid(f.segment, f.sid);
        const char* tag = (resolver != nullptr) ? resolver(f.segment, owner_sid, &dev_count) : nullptr;

        bool storm = false;
        {
#if defined(DUETOS_HOST_TEST)
            std::lock_guard<std::mutex> fault_guard_(g_fault_lock);
#else
            sync::SpinLockGuard fault_guard_(g_fault_lock);
#endif
            FaultSource* src = FaultSourceForLocked(f.segment, f.sid, /*create=*/true);
            f.count = src->last.count + 1ULL;
            src->last = f;
            src->last_use = ++g_fault_source_clock;
            // An attached device's registry count survives source-table
            // eviction, so it decides the storm too.
            const u64 storm_count = (dev_count > f.count) ? dev_count : f.count;
            if (!src->suppressed && storm_count >= ::duetos::mm::kDmaFaultStormThreshold)
            {
                src->suppressed = true;
                storm = true;
            }
        }
        if (storm)
            (void)SuppressSourceFaults(f.vendor, f.sid);
        bool log_line = f.count <= kFaultLogBurst;
        if (log_line && lines >= kFaultLogPollBudget)
        {
            log_line = false;
            ++lines_dropped;
        }
        if (log_line)
            ++lines;
        ReportFault(f, tag, log_line, storm);
        ++consumed;
    }
#if !defined(DUETOS_HOST_TEST)
    if (lines_dropped != 0u)
        KLOG_WARN_V("iommu", "DMA fault lines rate-limited this poll (faults spread over many sources)", lines_dropped);
#else
    (void)lines_dropped;
#endif
    __atomic_store_n(&g_fault_consumer_busy, false, __ATOMIC_RELEASE);
    return consumed;
}

bool IommuLastFaultFor(u16 bdf, IommuFaultInfo* out)
{
    if (out == nullptr)
        return false;
    // A function behind a bridge faults with its alias id: look that up first
    // (g_alias_lock, released before g_fault_lock; never nested).
    const u16 alias = ClaimedAliasOf(0u, bdf);
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> fault_guard_(g_fault_lock);
#else
    sync::SpinLockGuard fault_guard_(g_fault_lock);
#endif
    const FaultSource* src = FaultSourceForLocked(0u, bdf, /*create=*/false);
    const FaultSource* alias_src = (alias != bdf) ? FaultSourceForLocked(0u, alias, /*create=*/false) : nullptr;
    if (src == nullptr || (alias_src != nullptr && alias_src->last_use > src->last_use))
        src = alias_src; // the more recent of the two
    if (src == nullptr)
        return false;
    *out = src->last;
    return true;
}

u64 IommuFaultDropCount()
{
    return __atomic_load_n(&g_fault_drops, __ATOMIC_RELAXED);
}

} // namespace duetos::drivers::iommu
